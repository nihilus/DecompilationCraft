//! AmigaDOS hunk (load-module) executable loader: `HUNK_HEADER`
//! executables (programs, `.library`, `.device`) as produced by
//! AmigaDOS `LoadSeg` consumers. Relocatable object files
//! (`HUNK_UNIT`, 0x3E7) and static libraries (`HUNK_LIB`, 0x3FA) are
//! not load modules and are rejected here.
//!
//! Format verified against `dos/doshunks.h` (NDK 3.9) and public
//! references (AmigaDOS file-format notes, binutils-style parsers):
//! all fields are big-endian longwords, sizes are in longwords.
//!
//! ```text
//! HUNK_HEADER (0x3F3)
//!   resident names: repeated {u32 longs, padded name}, 0 ends
//!   u32 table_size, u32 first_hunk, u32 last_hunk
//!   u32 size[first..=last]  (bits 31-30 memory, bits 29-0 longs;
//!                            value 3 consumes one extra flags long)
//! per hunk: HUNK_CODE|DATA|BSS, u32 longs, payload (none for BSS),
//!   then RELOC32/SYMBOL/DEBUG/... blocks, then HUNK_END (0x3F2)
//! ```
//!
//! Constants (decimal in doshunks.h): CODE 1001 (0x3E9), DATA 1002
//! (0x3EA), BSS 1003 (0x3EB), RELOC32 1004 (0x3EC), RELOC16 1005
//! (0x3ED), RELOC8 1006 (0x3EE), EXT 1007 (0x3EF, object files only),
//! SYMBOL 1008 (0x3F0), DEBUG 1009 (0x3F1), END 1010 (0x3F2),
//! HEADER 1011 (0x3F3), OVERLAY 1013 (0x3F5), BREAK 1014 (0x3F6),
//! DREL32 1015 (0x3F7), RELOC32SHORT 1020 (0x3FC), RELRELOC32 1021
//! (0x3FD), ABSRELOC16 1022 (0x3FE).
//!
//! Header size-word memory bits are bits 31-30: 0 = any, 1 = chip
//! (`HUNKB_CHIP`, bit 30, 0x4000_0000), 2 = fast (`HUNKB_FAST`,
//! bit 31, 0x8000_0000), 3 = extended (extra flags longword).
//!
//! Address convention: hunks carry no load address in the file (the
//! OS allocator chose them at `LoadSeg` time), so absolute addresses
//! are meaningless until relocated. This loader assigns synthetic
//! bases as cumulative offsets from 0 in header order
//! (`base[i+1] = base[i] + header_size_i * 4`), i.e. one flat image.
//! Segment names are `HUNK_CODE_<index>` / `HUNK_DATA_<index>` /
//! `HUNK_BSS_<index>` with the logical hunk index. RELOC32 fixups
//! are applied against these bases (`word += target_base`), which
//! keeps intra-image references consistent under this convention.
//!
//! The format carries no architecture: classic Amiga executables
//! are MC68000, but AROS/native ports reuse hunk files for x86.
//! Default ISA is therefore `mc68k`; see the load message.
//! Register before `raw::RawLoader` in `formats::loaders()`
//! (snippet handed to the integrator; this file does not edit
//! `formats/mod.rs`).

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct AmigaLoader;

pub const HUNK_CODE: u32 = 0x3E9;
pub const HUNK_DATA: u32 = 0x3EA;
pub const HUNK_BSS: u32 = 0x3EB;
pub const HUNK_RELOC32: u32 = 0x3EC;
const HUNK_RELOC16: u32 = 0x3ED;
const HUNK_RELOC8: u32 = 0x3EE;
const HUNK_EXT: u32 = 0x3EF;
pub const HUNK_SYMBOL: u32 = 0x3F0;
pub const HUNK_DEBUG: u32 = 0x3F1;
pub const HUNK_END: u32 = 0x3F2;
pub const HUNK_HEADER: u32 = 0x3F3;
const HUNK_OVERLAY: u32 = 0x3F5;
const HUNK_BREAK: u32 = 0x3F6;
pub const HUNK_DREL32: u32 = 0x3F7;
const HUNK_RELOC32SHORT: u32 = 0x3FC;
const HUNK_RELRELOC32: u32 = 0x3FD;
const HUNK_ABSRELOC16: u32 = 0x3FE;

/// Bit 29 of a block type word: payload is length-prefixed and may
/// be skipped when the block kind is not understood (doshunks.h).
const HUNKF_ADVISORY: u32 = 0x2000_0000;
/// Block type with the two memory bits (31-30) cleared.
const HUNK_TYPE_MASK: u32 = 0x3FFF_FFFF;
/// Header size words: memory bits above, size below.
const SIZE_MASK: u32 = 0x3FFF_FFFF;
/// Name lengths are longword counts in the low 24 bits.
const NAME_LEN_MASK: u32 = 0x00FF_FFFF;

const MAX_HUNKS: usize = 4096;
pub const MAX_BSS_BYTES: usize = 16 * 1024 * 1024;
const MAX_RELOCS: usize = 1_000_000;
const MAX_SYMBOLS: usize = 100_000;

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Result<u32, String> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| format!("amiga: truncated file at offset {:#X}", self.pos))?;
        let raw = self.bytes.get(self.pos..end).ok_or_else(|| {
            format!(
                "amiga: truncated file at offset {:#X} (need a longword)",
                self.pos
            )
        })?;
        self.pos = end;
        Ok(u32::from_be_bytes(raw.try_into().unwrap()))
    }

    fn u16(&mut self) -> Result<u16, String> {
        let end = self
            .pos
            .checked_add(2)
            .ok_or_else(|| format!("amiga: truncated file at offset {:#X}", self.pos))?;
        let raw = self.bytes.get(self.pos..end).ok_or_else(|| {
            format!(
                "amiga: truncated file at offset {:#X} (need a word)",
                self.pos
            )
        })?;
        self.pos = end;
        Ok(u16::from_be_bytes(raw.try_into().unwrap()))
    }

    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        let start = self.pos;
        let end = start
            .checked_add(n)
            .ok_or_else(|| format!("amiga: {what} size {n} overflows at offset {start:#X}"))?;
        let out = self.bytes.get(start..end).ok_or_else(|| {
            format!(
                "amiga: truncated {what} at offset {start:#X} (need {n} bytes, \
                 {} remain)",
                self.bytes.len().saturating_sub(start)
            )
        })?;
        self.pos = end;
        Ok(out)
    }
}

fn longs_to_bytes(longs: u32, what: &str) -> Result<usize, String> {
    (longs as usize)
        .checked_mul(4)
        .ok_or_else(|| format!("amiga: {what} size {longs} longwords overflows"))
}

/// Read a padded name body whose length in longwords was just read.
fn read_name(r: &mut Reader, longs: u32) -> Result<String, String> {
    let n = longs_to_bytes(longs & NAME_LEN_MASK, "name")?;
    let raw = r.take(n, "name")?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Ok(String::from_utf8_lossy(&raw[..end]).into_owned())
}

struct HunkSeg {
    kind: &'static str,
    index: u32,
    base: u64,
    data: Vec<u8>,
    file_offset: u64,
    executable: bool,
    writable: bool,
}

struct Parsed {
    hunks: Vec<HunkSeg>,
    symbols: Vec<(u64, String)>,
    resident: Vec<String>,
    first: u32,
    last: u32,
    mem_counts: (usize, usize, usize, usize),
    relocs_applied: usize,
    relocs_skipped: usize,
    debug_blocks: usize,
    size_mismatches: usize,
    trailing_bytes: usize,
}

fn target_base(bases: &[(u32, u64)], target: u32) -> Result<u64, String> {
    bases
        .iter()
        .find(|(index, _)| *index == target)
        .map(|(_, base)| *base)
        .ok_or_else(|| format!("amiga: relocation targets unknown hunk {target}"))
}

fn apply_reloc(
    data: &mut [u8],
    offset: u32,
    width: usize,
    add: u32,
    hunk_index: u32,
) -> Result<(), String> {
    let off = offset as usize;
    let end = off.checked_add(width).ok_or_else(|| {
        format!("amiga: relocation offset {offset:#X} overflows in hunk {hunk_index}")
    })?;
    if end > data.len() {
        return Err(format!(
            "amiga: relocation offset {offset:#X} (width {width}) out of range \
             for hunk {hunk_index} (size {:#X})",
            data.len()
        ));
    }
    match width {
        4 => {
            let old = u32::from_be_bytes(data[off..end].try_into().unwrap());
            data[off..end].copy_from_slice(&old.wrapping_add(add).to_be_bytes());
        }
        2 => {
            let old = u16::from_be_bytes(data[off..end].try_into().unwrap());
            data[off..end].copy_from_slice(&old.wrapping_add(add as u16).to_be_bytes());
        }
        _ => {
            data[off] = data[off].wrapping_add(add as u8);
        }
    }
    Ok(())
}

/// Parse `{count, target, offsets...}` groups of longwords until a
/// zero count. Applies at `width`, or only counts when `apply` is
/// false (RELRELOC32: framing known, patch rule not applied here).
fn reloc_groups_long(
    r: &mut Reader,
    data: &mut [u8],
    bases: &[(u32, u64)],
    width: usize,
    apply: bool,
    hunk_index: u32,
    applied: &mut usize,
    skipped: &mut usize,
) -> Result<(), String> {
    loop {
        let count = r.u32()?;
        if count == 0 {
            return Ok(());
        }
        let target = r.u32()?;
        let add = target_base(bases, target)? as u32;
        for _ in 0..count {
            let off = r.u32()?;
            if apply {
                apply_reloc(data, off, width, add, hunk_index)?;
                *applied += 1;
                if *applied > MAX_RELOCS {
                    return Err(format!(
                        "amiga: relocation count exceeds cap ({MAX_RELOCS})"
                    ));
                }
            } else {
                *skipped += 1;
            }
        }
    }
}

/// Word-sized version of [`reloc_groups_long`] (DREL32 /
/// RELOC32SHORT, and ABSRELOC16 framing), padded back to a
/// longword boundary after the terminating zero word when the
/// word count is odd.
fn reloc_groups_short(
    r: &mut Reader,
    data: &mut [u8],
    bases: &[(u32, u64)],
    apply: bool,
    hunk_index: u32,
    applied: &mut usize,
    skipped: &mut usize,
) -> Result<(), String> {
    let mut words = 0usize;
    loop {
        let count = r.u16()?;
        words += 1;
        if count == 0 {
            break;
        }
        let target = r.u16()?;
        words += 1;
        let add = target_base(bases, target as u32)? as u32;
        for _ in 0..count {
            let off = r.u16()?;
            words += 1;
            if apply {
                apply_reloc(data, off as u32, 4, add, hunk_index)?;
                *applied += 1;
                if *applied > MAX_RELOCS {
                    return Err(format!(
                        "amiga: relocation count exceeds cap ({MAX_RELOCS})"
                    ));
                }
            } else {
                *skipped += 1;
            }
        }
    }
    if words % 2 == 1 {
        r.take(2, "short-relocation padding")?;
    }
    Ok(())
}

fn skip_debug_block(r: &mut Reader) -> Result<(), String> {
    let longs = r.u32()? & SIZE_MASK;
    let n = longs_to_bytes(longs, "HUNK_DEBUG")?;
    r.take(n, "HUNK_DEBUG payload")?;
    Ok(())
}

fn parse_amiga(bytes: &[u8]) -> Result<Parsed, String> {
    let mut r = Reader { bytes, pos: 0 };
    let magic = r.u32()?;
    if magic == 0x3E7 {
        return Err("amiga: HUNK_UNIT object file is not a loadable executable \
             (expected HUNK_HEADER 0x000003F3)"
            .to_string());
    }
    if magic != HUNK_HEADER {
        return Err(format!(
            "amiga: bad magic {magic:#010X} (expected HUNK_HEADER 0x000003F3)"
        ));
    }

    // Resident names: length-in-longwords prefixed padded strings.
    let mut resident = Vec::new();
    loop {
        let longs = r.u32()?;
        if longs & NAME_LEN_MASK == 0 {
            break;
        }
        resident.push(read_name(&mut r, longs)?);
        if resident.len() > MAX_HUNKS {
            return Err("amiga: resident name list exceeds cap".to_string());
        }
    }

    let table_size = r.u32()?;
    let first = r.u32()?;
    let last = r.u32()?;
    if table_size == 0 {
        return Err("amiga: hunk table size is 0".to_string());
    }
    if first > last {
        return Err(format!(
            "amiga: first hunk {first} is after last hunk {last}"
        ));
    }
    if last >= table_size {
        return Err(format!(
            "amiga: last hunk {last} is not below table size {table_size}"
        ));
    }
    let num_hunks = (last - first + 1) as usize;
    if num_hunks > MAX_HUNKS {
        return Err(format!(
            "amiga: hunk count {num_hunks} exceeds cap ({MAX_HUNKS})"
        ));
    }

    // Header size table, with cumulative synthetic bases.
    let mut header_longs: Vec<u32> = Vec::with_capacity(num_hunks);
    let mut bases: Vec<(u32, u64)> = Vec::with_capacity(num_hunks);
    let mut mem_counts = (0usize, 0usize, 0usize, 0usize);
    let mut base: u64 = 0;
    for i in 0..num_hunks {
        let raw = r.u32()?;
        let size_longs = raw & SIZE_MASK;
        match (raw >> 30) & 3 {
            0 => mem_counts.0 += 1,
            1 => mem_counts.1 += 1,
            2 => mem_counts.2 += 1,
            _ => {
                mem_counts.3 += 1;
                r.u32()?;
            }
        }
        bases.push((first + i as u32, base));
        base = base
            .checked_add(
                (size_longs as u64)
                    .checked_mul(4)
                    .ok_or_else(|| format!("amiga: hunk {} size overflows", first + i as u32))?,
            )
            .ok_or_else(|| "amiga: cumulative hunk base overflows".to_string())?;
        header_longs.push(size_longs);
    }

    let mut hunks: Vec<HunkSeg> = Vec::new();
    let mut symbols: Vec<(u64, String)> = Vec::new();
    let mut relocs_applied = 0usize;
    let mut relocs_skipped = 0usize;
    let mut debug_blocks = 0usize;
    let mut size_mismatches = 0usize;
    let mut stop = false;

    for slot in 0..num_hunks {
        if stop {
            break;
        }
        let index = first + slot as u32;
        let seg_base = bases[slot].1;

        // Leading standalone blocks (file-level DEBUG / advisory)
        // do not consume a hunk slot.
        let kind_word;
        loop {
            let raw = r.u32().map_err(|_| {
                format!(
                    "amiga: truncated file: expected hunk {index} at offset {:#X}",
                    r.pos
                )
            })?;
            let t = raw & HUNK_TYPE_MASK;
            match t {
                HUNK_CODE | HUNK_DATA | HUNK_BSS => {
                    kind_word = t;
                    break;
                }
                HUNK_DEBUG => {
                    skip_debug_block(&mut r)?;
                    debug_blocks += 1;
                }
                HUNK_OVERLAY | HUNK_BREAK => {
                    stop = true;
                    kind_word = 0;
                    break;
                }
                _ if raw & HUNKF_ADVISORY != 0 => {
                    skip_debug_block(&mut r)?;
                    debug_blocks += 1;
                }
                _ => {
                    return Err(format!(
                        "amiga: unexpected block type {t:#X} at offset {:#X} \
                         (expected HUNK_CODE/DATA/BSS for hunk {index})",
                        r.pos - 4
                    ));
                }
            }
        }
        if stop {
            break;
        }

        let (kind, executable, writable): (&'static str, bool, bool) = match kind_word {
            HUNK_CODE => ("CODE", true, false),
            HUNK_DATA => ("DATA", false, true),
            _ => ("BSS", false, true),
        };
        let longs = r.u32()? & SIZE_MASK;
        if longs != header_longs[slot] {
            size_mismatches += 1;
        }
        let nbytes = longs_to_bytes(longs, kind)?;
        let file_offset = r.pos as u64;
        let mut data: Vec<u8> = if kind_word == HUNK_BSS {
            if nbytes > MAX_BSS_BYTES {
                return Err(format!(
                    "amiga: hunk {index} BSS size {nbytes} bytes exceeds \
                     {MAX_BSS_BYTES} byte (16 MiB) cap"
                ));
            }
            vec![0u8; nbytes]
        } else {
            r.take(nbytes, kind)?.to_vec()
        };

        // Trailer blocks until HUNK_END.
        loop {
            let raw = r.u32().map_err(|_| {
                format!(
                    "amiga: truncated file: expected block or HUNK_END \
                     for hunk {index} at offset {:#X}",
                    r.pos
                )
            })?;
            let t = raw & HUNK_TYPE_MASK;
            match t {
                HUNK_END => break,
                HUNK_RELOC32 => reloc_groups_long(
                    &mut r,
                    &mut data,
                    &bases,
                    4,
                    true,
                    index,
                    &mut relocs_applied,
                    &mut relocs_skipped,
                )?,
                HUNK_RELOC16 => reloc_groups_long(
                    &mut r,
                    &mut data,
                    &bases,
                    2,
                    true,
                    index,
                    &mut relocs_applied,
                    &mut relocs_skipped,
                )?,
                HUNK_RELOC8 => reloc_groups_long(
                    &mut r,
                    &mut data,
                    &bases,
                    1,
                    true,
                    index,
                    &mut relocs_applied,
                    &mut relocs_skipped,
                )?,
                HUNK_DREL32 | HUNK_RELOC32SHORT => reloc_groups_short(
                    &mut r,
                    &mut data,
                    &bases,
                    true,
                    index,
                    &mut relocs_applied,
                    &mut relocs_skipped,
                )?,
                HUNK_RELRELOC32 => reloc_groups_long(
                    &mut r,
                    &mut data,
                    &bases,
                    4,
                    false,
                    index,
                    &mut relocs_applied,
                    &mut relocs_skipped,
                )?,
                HUNK_ABSRELOC16 => reloc_groups_short(
                    &mut r,
                    &mut data,
                    &bases,
                    false,
                    index,
                    &mut relocs_applied,
                    &mut relocs_skipped,
                )?,
                HUNK_SYMBOL => loop {
                    let longs = r.u32()?;
                    if longs & NAME_LEN_MASK == 0 {
                        break;
                    }
                    let name = read_name(&mut r, longs)?;
                    let value = r.u32()?;
                    symbols.push((seg_base.wrapping_add(value as u64), name));
                    if symbols.len() > MAX_SYMBOLS {
                        return Err(format!("amiga: symbol count exceeds cap ({MAX_SYMBOLS})"));
                    }
                },
                HUNK_DEBUG => {
                    skip_debug_block(&mut r)?;
                    debug_blocks += 1;
                }
                HUNK_EXT => {
                    return Err(format!(
                        "amiga: HUNK_EXT in hunk {index} is an object-file \
                         block and is not valid in a load module"
                    ));
                }
                HUNK_OVERLAY | HUNK_BREAK => {
                    stop = true;
                    break;
                }
                _ if raw & HUNKF_ADVISORY != 0 => {
                    skip_debug_block(&mut r)?;
                    debug_blocks += 1;
                }
                _ => {
                    return Err(format!(
                        "amiga: unknown block type {t:#X} in hunk {index} \
                         at offset {:#X}",
                        r.pos - 4
                    ));
                }
            }
            if stop {
                break;
            }
        }

        hunks.push(HunkSeg {
            kind,
            index,
            base: seg_base,
            data,
            file_offset,
            executable,
            writable,
        });
    }

    Ok(Parsed {
        hunks,
        symbols,
        resident,
        first,
        last,
        mem_counts,
        relocs_applied,
        relocs_skipped,
        debug_blocks,
        size_mismatches,
        trailing_bytes: bytes.len().saturating_sub(r.pos),
    })
}

impl BinaryFormat for AmigaLoader {
    fn id(&self) -> &'static str {
        "amiga-hunk"
    }
    fn name(&self) -> &'static str {
        "AmigaDOS Hunk Executable"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 4 && u32::from_be_bytes(bytes[0..4].try_into().unwrap()) == HUNK_HEADER
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let parsed = parse_amiga(bytes)?;
        let entry_seg = parsed
            .hunks
            .iter()
            .find(|h| h.kind == "CODE")
            .ok_or_else(|| "amiga: no HUNK_CODE hunk (no entry point)".to_string())?;
        let entry = entry_seg.base;
        let entry_end_hint = entry.saturating_add(entry_seg.data.len() as u64);

        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.amiga".into());
        let mut db = Database::new(&title, "MC68000 (AmigaDOS hunk)");
        db.path = path;
        db.format = self.id().to_string();
        db.isa = "mc68k".to_string();
        db.entry = entry;

        for h in &parsed.hunks {
            db.segments.push(segment(
                &format!("HUNK_{}_{}", h.kind, h.index),
                h.base,
                h.data.clone(),
                h.file_offset,
                h.executable,
                h.writable,
            ));
            if !h.executable && db.strings.len() < 2000 {
                let mut found = super::scan_ascii_strings(
                    &h.data,
                    h.base,
                    h.data.len().min(4 * 1024 * 1024),
                    2000 - db.strings.len(),
                );
                db.strings.append(&mut found);
            }
        }
        db.data_symbols = parsed.symbols.clone();

        let instructions = crate::isa::m68k::sweep(&entry_seg.data, entry, false);
        let end = instructions
            .last()
            .map(|i| i.addr + i.bytes.len() as u64)
            .unwrap_or(entry_end_hint);
        let fname = parsed
            .symbols
            .iter()
            .find(|(addr, _)| *addr == entry)
            .map(|(_, name)| name.clone())
            .unwrap_or_else(|| "start".to_string());
        db.functions.push(Function {
            addr: entry,
            end,
            name: fname,
            instructions,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });

        let (n_any, n_chip, n_fast, n_ext) = parsed.mem_counts;
        let mut header_msg = format!(
            "[AMIGA] AmigaDOS hunk executable: {} hunk(s) (first {}, last {}); \
             memory requests: {n_any} any, {n_chip} chip, {n_fast} fast, \
             {n_ext} extended",
            parsed.hunks.len(),
            parsed.first,
            parsed.last
        );
        if !parsed.resident.is_empty() {
            header_msg.push_str(&format!(
                "; resident libraries: {}",
                parsed.resident.join(", ")
            ));
        }
        db.load_messages.push(header_msg);
        db.load_messages.push(
            "[AMIGA] ISA assumed MC68000 (mc68k): the hunk format carries no \
             architecture (AROS also ships x86 hunk executables with the same \
             format); override with --isa if the listing is wrong."
                .to_string(),
        );
        db.load_messages.push(format!(
            "[AMIGA] {} segment(s), {} relocation(s) applied, {} skipped \
             (RELRELOC32/ABSRELOC16), {} symbol(s), {} HUNK_DEBUG block(s) \
             skipped; entry 0x{entry:X}.",
            db.segments.len(),
            parsed.relocs_applied,
            parsed.relocs_skipped,
            parsed.symbols.len(),
            parsed.debug_blocks
        ));
        if parsed.size_mismatches > 0 {
            db.load_messages.push(format!(
                "[AMIGA] {} hunk(s) whose block size differs from the header \
                 size table (header bases retained).",
                parsed.size_mismatches
            ));
        }
        if parsed.trailing_bytes > 0 {
            db.load_messages.push(format!(
                "[AMIGA] {} trailing byte(s) after the last hunk ignored.",
                parsed.trailing_bytes
            ));
        }
        Ok(db)
    }
}
