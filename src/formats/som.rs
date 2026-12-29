//! HP-UX SOM (System Object Model) loader for PA-RISC containers,
//! big-endian throughout.
//!
//! Header layout verified against `<som/aout.h>` ([`system_id` at offset
//! 0: 0x020B PA-RISC 1.0, 0x0210 PA-RISC 1.1, 0x0214 PA-RISC 2.0;
//! `a_magic` at offset 2: library 0x0104, relocatable 0x0106, executable
//! 0x0107, shared 0x0108, demand-loaded 0x010B, dynamic library 0x010D,
//! shared library 0x010E; `version_id` at offset 4: old 85082112 or new
//! 87102412]) and Ghidra's SOM model. The 128-byte header is followed
//! by optional auxiliary headers (8-byte id+length records; the exec
//! aux header type 4 carries text/data/bss sizes, memory/file offsets
//! and the entry address), 36-byte space dictionary records, 40-byte
//! subspace dictionary records, 20-byte symbol dictionary records and
//! their string tables.
//!
//! Spaces and subspaces are mapped to segments: loadable subspaces use
//! `subspace_start` as their address, non-loadable ones get a synthetic
//! non-overlapping address after the loadable range. Initialised bytes
//! come from `file_loc_init_value` (length `initialization_length`),
//! zero-filled to `subspace_length`; access-control bits select
//! executable (type >= 2) and writable (type 1 or 3). Symbol records
//! are parsed for code/entry/millicode functions, data symbols and stub
//! imports. Fixup requests, loader fixups, dynamic loader `$SHLIB_INFO$`
//! data, DLT/PLT tables and relocations are not decoded or applied.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

pub struct SomLoader;

pub const HEADER_SIZE: usize = 128;
pub const AUX_ID_SIZE: usize = 8;
pub const SPACE_RECORD_SIZE: usize = 36;
pub const SUBSPACE_RECORD_SIZE: usize = 40;
pub const SYMBOL_RECORD_SIZE: usize = 20;

pub const SYSTEM_PA_RISC_1_0: u16 = 0x020b;
pub const SYSTEM_PA_RISC_1_1: u16 = 0x0210;
pub const SYSTEM_PA_RISC_2_0: u16 = 0x0214;

pub const MAGIC_LIBRARY: u16 = 0x0104;
pub const MAGIC_RELOCATABLE: u16 = 0x0106;
pub const MAGIC_NON_SHAREABLE_EXE: u16 = 0x0107;
pub const MAGIC_SHAREABLE_EXE: u16 = 0x0108;
pub const MAGIC_SHMEM: u16 = 0x0109;
pub const MAGIC_DEMAND_LOADABLE: u16 = 0x010b;
pub const MAGIC_DYNAMIC_LOAD_LIBRARY: u16 = 0x010d;
pub const MAGIC_SHARED_LIBRARY: u16 = 0x010e;
pub const MAGIC_RELOCATABLE_LIBRARY: u16 = 0x0619;

pub const VERSION_OLD: u32 = 85082112;
pub const VERSION_NEW: u32 = 87102412;

const MAX_STRINGS_BYTES: usize = 16 * 1024 * 1024;
const MAX_SPACES: usize = 1 << 16;
const MAX_SUBSPACES: usize = 1 << 16;
const MAX_SYMBOLS: usize = 1 << 20;
const MAX_AUX_HEADERS: usize = 1024;
const MAX_SUBSPACE_BYTES: usize = 32 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const SYNTHETIC_BASE: u64 = 0x100000;

struct SomHeader {
    system_id: u16,
    magic: u16,
    version_id: u32,
    entry_space: u32,
    entry_subspace: u32,
    entry_offset: u32,
    aux_header_location: u32,
    aux_header_size: u32,
    som_length: u32,
    space_location: u32,
    space_total: u32,
    subspace_location: u32,
    subspace_total: u32,
    loader_fixup_total: u32,
    space_strings_location: u32,
    space_strings_size: u32,
    compiler_total: u32,
    symbol_location: u32,
    symbol_total: u32,
    fixup_request_total: u32,
    symbol_strings_location: u32,
    symbol_strings_size: u32,
    unloadable_sp_size: u32,
}

struct SomSpace {
    name: String,
    flags: u32,
    space_number: u32,
    subspace_index: u32,
    subspace_quantity: u32,
}

struct SomSubspace {
    file_loc_init_value: u32,
    initialization_length: u32,
    subspace_start: u32,
    subspace_length: u32,
    name: String,
    is_loadable: bool,
    executable: bool,
    writable: bool,
}

struct SomAuxHeader {
    typ: u16,
    length: u32,
}

struct SomExecAux {
    tsize: u32,
    tmem: u32,
    tfile: u32,
    dsize: u32,
    dmem: u32,
    dfile: u32,
    bsize: u32,
    entry: u32,
    flags: u32,
    bfill: u32,
}

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn valid_system_id(id: u16) -> bool {
    matches!(
        id,
        SYSTEM_PA_RISC_1_0 | SYSTEM_PA_RISC_1_1 | SYSTEM_PA_RISC_2_0
    )
}

fn valid_magic(magic: u16) -> bool {
    matches!(
        magic,
        MAGIC_LIBRARY
            | MAGIC_RELOCATABLE
            | MAGIC_NON_SHAREABLE_EXE
            | MAGIC_SHAREABLE_EXE
            | MAGIC_SHMEM
            | MAGIC_DEMAND_LOADABLE
            | MAGIC_DYNAMIC_LOAD_LIBRARY
            | MAGIC_SHARED_LIBRARY
            | MAGIC_RELOCATABLE_LIBRARY
    )
}

fn valid_version(version: u32) -> bool {
    version == VERSION_OLD || version == VERSION_NEW
}

fn header_magic_ok(bytes: &[u8]) -> bool {
    if bytes.len() < HEADER_SIZE {
        return false;
    }
    let Some(system_id) = rd16(bytes, 0) else {
        return false;
    };
    let Some(magic) = rd16(bytes, 2) else {
        return false;
    };
    let Some(version) = rd32(bytes, 4) else {
        return false;
    };
    valid_system_id(system_id) && valid_magic(magic) && valid_version(version)
}

fn parse_header(bytes: &[u8]) -> Result<SomHeader, String> {
    if bytes.len() < HEADER_SIZE {
        return Err(format!(
            "som: truncated SOM header ({} bytes, need {HEADER_SIZE})",
            bytes.len()
        ));
    }
    let system_id = rd16(bytes, 0).ok_or("som: truncated system_id")?;
    let magic = rd16(bytes, 2).ok_or("som: truncated a_magic")?;
    let version_id = rd32(bytes, 4).ok_or("som: truncated version_id")?;
    if !valid_system_id(system_id) {
        return Err(format!(
            "som: unsupported system_id 0x{system_id:04x} (expected PA-RISC 0x020b/0x0210/0x0214)"
        ));
    }
    if !valid_magic(magic) {
        return Err(format!("som: unsupported a_magic 0x{magic:04x}"));
    }
    if !valid_version(version_id) {
        return Err(format!(
            "som: unsupported version_id 0x{version_id:08x} \
             (expected {VERSION_OLD} or {VERSION_NEW})"
        ));
    }
    Ok(SomHeader {
        system_id,
        magic,
        version_id,
        entry_space: rd32(bytes, 16).unwrap_or(0),
        entry_subspace: rd32(bytes, 20).unwrap_or(0),
        entry_offset: rd32(bytes, 24).unwrap_or(0),
        aux_header_location: rd32(bytes, 28).unwrap_or(0),
        aux_header_size: rd32(bytes, 32).unwrap_or(0),
        som_length: rd32(bytes, 36).unwrap_or(0),
        space_location: rd32(bytes, 44).unwrap_or(0),
        space_total: rd32(bytes, 48).unwrap_or(0),
        subspace_location: rd32(bytes, 52).unwrap_or(0),
        subspace_total: rd32(bytes, 56).unwrap_or(0),
        loader_fixup_total: rd32(bytes, 64).unwrap_or(0),
        space_strings_location: rd32(bytes, 68).unwrap_or(0),
        space_strings_size: rd32(bytes, 72).unwrap_or(0),
        compiler_total: rd32(bytes, 88).unwrap_or(0),
        symbol_location: rd32(bytes, 92).unwrap_or(0),
        symbol_total: rd32(bytes, 96).unwrap_or(0),
        fixup_request_total: rd32(bytes, 104).unwrap_or(0),
        symbol_strings_location: rd32(bytes, 108).unwrap_or(0),
        symbol_strings_size: rd32(bytes, 112).unwrap_or(0),
        unloadable_sp_size: rd32(bytes, 120).unwrap_or(0),
    })
}

fn string_table<'a>(
    bytes: &'a [u8],
    location: u32,
    size: u32,
    what: &str,
) -> Result<&'a [u8], String> {
    if size == 0 {
        return Ok(&[]);
    }
    let size = size as usize;
    if size > MAX_STRINGS_BYTES {
        return Err(format!(
            "som: {what} size {size} exceeds cap {MAX_STRINGS_BYTES}"
        ));
    }
    let start = location as usize;
    if start < HEADER_SIZE {
        return Err(format!(
            "som: {what} location {start:#x} overlaps the header"
        ));
    }
    let end = start
        .checked_add(size)
        .ok_or_else(|| format!("som: {what} size overflow"))?;
    let table = bytes.get(start..end).ok_or_else(|| {
        format!(
            "som: {what} {start:#x}..{end:#x} exceeds file size {}",
            bytes.len()
        )
    })?;
    Ok(table)
}

fn cstring_at(table: &[u8], offset: u32) -> String {
    let start = offset as usize;
    if start >= table.len() {
        return String::new();
    }
    let tail = &table[start..];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

fn parse_aux_headers(
    bytes: &[u8],
    header: &SomHeader,
) -> Result<(Vec<SomAuxHeader>, Option<SomExecAux>), String> {
    if header.aux_header_location == 0 || header.aux_header_size == 0 {
        return Ok((Vec::new(), None));
    }
    let start = header.aux_header_location as usize;
    if start < HEADER_SIZE {
        return Err(format!(
            "som: auxiliary header location {start:#x} overlaps the header"
        ));
    }
    let end = start
        .checked_add(header.aux_header_size as usize)
        .ok_or_else(|| "som: auxiliary header region overflow".to_string())?;
    if end > bytes.len() {
        return Err(format!(
            "som: auxiliary header region {start:#x}..{end:#x} exceeds file size {}",
            bytes.len()
        ));
    }
    let mut auxs = Vec::new();
    let mut exec_aux = None;
    let mut pos = start;
    while pos < end {
        if end - pos < AUX_ID_SIZE {
            return Err(format!(
                "som: truncated auxiliary header id at offset {pos:#x}"
            ));
        }
        if auxs.len() >= MAX_AUX_HEADERS {
            return Err(format!(
                "som: auxiliary header count exceeds cap {MAX_AUX_HEADERS}"
            ));
        }
        let flags = rd32(bytes, pos).unwrap_or(0);
        let length = rd32(bytes, pos + 4).unwrap_or(0);
        let typ = (flags & 0xffff) as u16;
        let payload_start = pos + AUX_ID_SIZE;
        let payload_end = payload_start
            .checked_add(length as usize)
            .ok_or_else(|| "som: auxiliary header length overflow".to_string())?;
        if payload_end > end {
            return Err(format!(
                "som: auxiliary header type {typ} length {length} exceeds region end {end:#x}"
            ));
        }
        if typ == 4 {
            if length < 40 {
                return Err(format!(
                    "som: truncated exec auxiliary header ({length} bytes, need 40)"
                ));
            }
            let fields: Vec<u32> = (0..10)
                .map(|i| rd32(bytes, payload_start + i * 4).unwrap_or(0))
                .collect();
            exec_aux = Some(SomExecAux {
                tsize: fields[0],
                tmem: fields[1],
                tfile: fields[2],
                dsize: fields[3],
                dmem: fields[4],
                dfile: fields[5],
                bsize: fields[6],
                entry: fields[7],
                flags: fields[8],
                bfill: fields[9],
            });
        }
        auxs.push(SomAuxHeader { typ, length });
        pos = payload_end;
    }
    Ok((auxs, exec_aux))
}

fn parse_spaces(bytes: &[u8], header: &SomHeader, strings: &[u8]) -> Result<Vec<SomSpace>, String> {
    let count = header.space_total as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_SPACES {
        return Err(format!("som: space count {count} exceeds cap {MAX_SPACES}"));
    }
    let start = header.space_location as usize;
    if start < HEADER_SIZE {
        return Err(format!(
            "som: space dictionary location {start:#x} overlaps the header"
        ));
    }
    let size = count
        .checked_mul(SPACE_RECORD_SIZE)
        .ok_or_else(|| "som: space dictionary size overflow".to_string())?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| "som: space dictionary size overflow".to_string())?;
    if end > bytes.len() {
        return Err(format!(
            "som: space dictionary {start:#x}..{end:#x} exceeds file size {}",
            bytes.len()
        ));
    }
    let mut spaces = Vec::with_capacity(count);
    for i in 0..count {
        let base = start + i * SPACE_RECORD_SIZE;
        spaces.push(SomSpace {
            name: cstring_at(strings, rd32(bytes, base).unwrap_or(0)),
            flags: rd32(bytes, base + 4).unwrap_or(0),
            space_number: rd32(bytes, base + 8).unwrap_or(0),
            subspace_index: rd32(bytes, base + 12).unwrap_or(0),
            subspace_quantity: rd32(bytes, base + 16).unwrap_or(0),
        });
    }
    Ok(spaces)
}

fn parse_subspaces(
    bytes: &[u8],
    header: &SomHeader,
    spaces: &[SomSpace],
    strings: &[u8],
) -> Result<Vec<SomSubspace>, String> {
    let count = header.subspace_total as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_SUBSPACES {
        return Err(format!(
            "som: subspace count {count} exceeds cap {MAX_SUBSPACES}"
        ));
    }
    let start = header.subspace_location as usize;
    if start < HEADER_SIZE {
        return Err(format!(
            "som: subspace dictionary location {start:#x} overlaps the header"
        ));
    }
    let size = count
        .checked_mul(SUBSPACE_RECORD_SIZE)
        .ok_or_else(|| "som: subspace dictionary size overflow".to_string())?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| "som: subspace dictionary size overflow".to_string())?;
    if end > bytes.len() {
        return Err(format!(
            "som: subspace dictionary {start:#x}..{end:#x} exceeds file size {}",
            bytes.len()
        ));
    }
    let mut subspaces = Vec::with_capacity(count);
    for i in 0..count {
        let base = start + i * SUBSPACE_RECORD_SIZE;
        let space_index = rd32(bytes, base).unwrap_or(0);
        if space_index as usize >= spaces.len() {
            return Err(format!(
                "som: subspace {i} references space {space_index}, only {} spaces defined",
                spaces.len()
            ));
        }
        let flags = rd32(bytes, base + 4).unwrap_or(0);
        let access_bits = (flags >> 25) & 0x7f;
        let access_type = ((access_bits >> 4) & 0x3) as u8;
        let is_loadable = flags & (1 << 21) != 0;
        subspaces.push(SomSubspace {
            file_loc_init_value: rd32(bytes, base + 8).unwrap_or(0),
            initialization_length: rd32(bytes, base + 12).unwrap_or(0),
            subspace_start: rd32(bytes, base + 16).unwrap_or(0),
            subspace_length: rd32(bytes, base + 20).unwrap_or(0),
            name: cstring_at(strings, rd32(bytes, base + 28).unwrap_or(0)),
            is_loadable,
            executable: access_type >= 2,
            writable: matches!(access_type, 1 | 3),
        });
    }
    Ok(subspaces)
}

fn align_up(value: u64, alignment: u64) -> u64 {
    if alignment <= 1 {
        return value;
    }
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value + (alignment - rem)
    }
}

impl BinaryFormat for SomLoader {
    fn id(&self) -> &'static str {
        "som"
    }
    fn name(&self) -> &'static str {
        "SOM (HP-UX System Object Model)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        header_magic_ok(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let header = parse_header(bytes)?;
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "som".to_string());
        let mut db = Database::new(&title, "PA-RISC (HP-UX SOM)");
        db.path = path;
        db.format = self.id().to_string();
        db.isa = "hppa".to_string();

        let (auxs, exec_aux) = parse_aux_headers(bytes, &header)?;
        let space_strings = string_table(
            bytes,
            header.space_strings_location,
            header.space_strings_size,
            "space string table",
        )?;
        let symbol_strings = string_table(
            bytes,
            header.symbol_strings_location,
            header.symbol_strings_size,
            "symbol string table",
        )?;
        let spaces = parse_spaces(bytes, &header, space_strings)?;
        let subspaces = parse_subspaces(bytes, &header, &spaces, space_strings)?;

        let mut max_load_end = 0u64;
        for sub in &subspaces {
            if sub.is_loadable && sub.subspace_length > 0 {
                let end =
                    u64::from(sub.subspace_start).saturating_add(u64::from(sub.subspace_length));
                max_load_end = max_load_end.max(end);
            }
        }
        let mut next_synthetic = align_up(max_load_end.max(SYNTHETIC_BASE), 0x10000);
        let mut total_bytes = 0usize;
        let mut subspace_addrs: Vec<Option<u64>> = vec![None; subspaces.len()];
        let mut dropped_bytes = false;
        for (i, sub) in subspaces.iter().enumerate() {
            if sub.subspace_length == 0 {
                if sub.is_loadable {
                    subspace_addrs[i] = Some(u64::from(sub.subspace_start));
                }
                continue;
            }
            let addr = if sub.is_loadable {
                u64::from(sub.subspace_start)
            } else {
                let addr = next_synthetic;
                next_synthetic =
                    next_synthetic.saturating_add(align_up(u64::from(sub.subspace_length), 0x10));
                addr
            };
            subspace_addrs[i] = Some(addr);
            let remaining = MAX_TOTAL_BYTES.saturating_sub(total_bytes);
            let requested = (sub.subspace_length as usize).min(MAX_SUBSPACE_BYTES);
            let materialised = requested.min(remaining);
            if materialised < sub.subspace_length as usize {
                dropped_bytes = true;
            }
            if materialised == 0 {
                continue;
            }
            let init_len = (sub.initialization_length as usize).min(materialised);
            let mut data = if init_len > 0 {
                let file_start = sub.file_loc_init_value as usize;
                let file_end = file_start
                    .checked_add(init_len)
                    .ok_or_else(|| format!("som: subspace {i} file offset overflow"))?;
                if file_end > bytes.len() {
                    return Err(format!(
                        "som: subspace {i} initialisation data {file_start:#x}..{file_end:#x} \
                         exceeds file size {}",
                        bytes.len()
                    ));
                }
                bytes[file_start..file_end].to_vec()
            } else {
                Vec::new()
            };
            if data.len() < materialised {
                data.resize(materialised, 0);
            }
            total_bytes += data.len();
            let name = if sub.name.is_empty() {
                format!("subspace{i}")
            } else {
                sub.name.clone()
            };
            db.segments.push(segment(
                &name,
                addr,
                data,
                u64::from(sub.file_loc_init_value),
                sub.executable,
                sub.writable,
            ));
        }
        for (i, space) in spaces.iter().enumerate() {
            db.load_messages.push(format!(
                "[SOM] space {i}: \"{}\" flags {:#010x} space_number {} \
                 subs {}+{}",
                space.name,
                space.flags,
                space.space_number,
                space.subspace_index,
                space.subspace_quantity
            ));
        }
        if !auxs.is_empty() {
            let types: Vec<String> = auxs
                .iter()
                .map(|a| format!("{}:{}", a.typ, a.length))
                .collect();
            db.load_messages.push(format!(
                "[SOM] {} auxiliary headers (type:payload [{}])",
                auxs.len(),
                types.join(",")
            ));
        }
        if let Some(exec) = &exec_aux {
            db.load_messages.push(format!(
                "[SOM] exec aux: text size={} mem={:#x} file={:#x}, data size={} mem={:#x} \
                 file={:#x}, bss size={}, entry={:#x}, flags={:#x}, bfill={:#x}",
                exec.tsize,
                exec.tmem,
                exec.tfile,
                exec.dsize,
                exec.dmem,
                exec.dfile,
                exec.bsize,
                exec.entry,
                exec.flags,
                exec.bfill
            ));
        }

        let mut entry = 0u64;
        if let Some(exec) = &exec_aux
            && exec.entry != 0
        {
            entry = u64::from(exec.entry);
        }
        if entry == 0 {
            if let Some(space) = spaces.get(header.entry_space as usize) {
                let sub_index =
                    (space.subspace_index as usize).checked_add(header.entry_subspace as usize);
                if let Some(sub_index) = sub_index
                    && let Some(sub) = subspaces.get(sub_index)
                {
                    let base = if sub.is_loadable {
                        u64::from(sub.subspace_start)
                    } else {
                        subspace_addrs[sub_index].unwrap_or(u64::from(sub.subspace_start))
                    };
                    entry = base.saturating_add(u64::from(header.entry_offset));
                }
            }
            if entry == 0 && header.entry_offset != 0 {
                entry = u64::from(header.entry_offset);
            }
        }
        db.entry = entry;

        let mut code_symbols: Vec<(u64, String)> = Vec::new();
        let mut symbol_count = 0usize;
        let sym_count = header.symbol_total as usize;
        if sym_count > 0 {
            if sym_count > MAX_SYMBOLS {
                return Err(format!(
                    "som: symbol count {sym_count} exceeds cap {MAX_SYMBOLS}"
                ));
            }
            let start = header.symbol_location as usize;
            if start < HEADER_SIZE {
                return Err(format!(
                    "som: symbol dictionary location {start:#x} overlaps the header"
                ));
            }
            let size = sym_count
                .checked_mul(SYMBOL_RECORD_SIZE)
                .ok_or_else(|| "som: symbol dictionary size overflow".to_string())?;
            let end = start
                .checked_add(size)
                .ok_or_else(|| "som: symbol dictionary size overflow".to_string())?;
            if end > bytes.len() {
                return Err(format!(
                    "som: symbol dictionary {start:#x}..{end:#x} exceeds file size {}",
                    bytes.len()
                ));
            }
            for i in 0..sym_count {
                let base = start + i * SYMBOL_RECORD_SIZE;
                let flags = rd32(bytes, base).unwrap_or(0);
                let typ = ((flags >> 24) & 0x3f) as u8;
                let scope = ((flags >> 20) & 0x0f) as u8;
                if scope == 0 {
                    continue;
                }
                let name = cstring_at(symbol_strings, rd32(bytes, base + 4).unwrap_or(0));
                if name.is_empty() {
                    continue;
                }
                let value = rd32(bytes, base + 16).unwrap_or(0);
                symbol_count += 1;
                match typ {
                    3 | 4 | 5 | 6 | 12 => {
                        code_symbols.push((u64::from(value & !3), name));
                    }
                    2 => db.data_symbols.push((u64::from(value), name)),
                    1 => db.data_symbols.push((u64::from(value), name)),
                    8 => {
                        let addr = if value == 0 {
                            None
                        } else {
                            Some(u64::from(value & !3))
                        };
                        db.imports.push(Import { name, addr });
                    }
                    _ => {}
                }
            }
        }
        code_symbols.sort();
        code_symbols.dedup_by(|a, b| a.0 == b.0);
        let isa_dec = crate::isa::by_id("hppa").unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
        for (index, (addr, name)) in code_symbols.iter().enumerate() {
            let Some(segment) = db.segments.iter().find(|s| s.contains(*addr)) else {
                db.data_symbols.push((*addr, name.clone()));
                continue;
            };
            let seg_end = segment.end();
            let next = code_symbols
                .get(index + 1)
                .map(|(a, _)| *a)
                .unwrap_or(seg_end);
            let bound = next.min(seg_end);
            let want = (bound.saturating_sub(*addr)).min(0x8000) as usize;
            let code = db.bytes_at(*addr, want);
            let instructions = if code.is_empty() {
                Vec::new()
            } else {
                isa_dec.sweep(&code, *addr)
            };
            let end = instructions
                .last()
                .map(|x| x.addr + x.bytes.len() as u64)
                .unwrap_or(*addr);
            db.functions.push(Function {
                addr: *addr,
                end,
                name: name.clone(),
                instructions,
                pseudo: Vec::new(),
                prototype: String::new(),
                debug_locals: Vec::new(),
                library: None,
            });
        }
        db.data_symbols.sort_by_key(|(a, _)| *a);
        db.data_symbols.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        let entry_addr = db.entry;
        if entry_addr != 0 && db.function_index_exact(entry_addr).is_none() {
            if let Some(segment) = db
                .segments
                .iter()
                .find(|s| s.executable && s.contains(entry_addr))
            {
                let want = (segment.end().saturating_sub(entry_addr)).min(0x8000) as usize;
                let code = db.bytes_at(entry_addr, want);
                let instructions = if code.is_empty() {
                    Vec::new()
                } else {
                    isa_dec.sweep(&code, entry_addr)
                };
                let end = instructions
                    .last()
                    .map(|x| x.addr + x.bytes.len() as u64)
                    .unwrap_or(entry_addr);
                db.functions.push(Function {
                    addr: entry_addr,
                    end,
                    name: "entry".to_string(),
                    instructions,
                    pseudo: Vec::new(),
                    prototype: String::new(),
                    debug_locals: Vec::new(),
                    library: None,
                });
            }
        }

        let _ = (
            header.loader_fixup_total,
            header.compiler_total,
            header.fixup_request_total,
            header.unloadable_sp_size,
            header.som_length,
        );
        db.load_messages.push(format!(
            "[SOM] HP-UX SOM (system 0x{:04x}, magic 0x{:04x}, version 0x{:08x}): \
             {} spaces, {} subspaces ({} segments, {total_bytes} bytes), {} symbols, \
             entry {entry:#x}; fixups, relocations and dynamic loader tables not parsed{}",
            header.system_id,
            header.magic,
            header.version_id,
            spaces.len(),
            subspaces.len(),
            db.segments.len(),
            symbol_count,
            if dropped_bytes {
                "; size caps truncated materialised data"
            } else {
                ""
            }
        ));
        Ok(db)
    }
}
