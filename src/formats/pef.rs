//! Classic Mac OS PEF (Preferred Executable Format) loader:
//! `Joy!peff` container header, section headers and section name
//! table, section bytes as segments, and the loader section's import
//! table, entry point and exported symbol/key/hash tables (big-endian).
//!
//! Container header (40 bytes, Mac OS Runtime Architectures ch. 8):
//! `Joy!` + `peff`, architecture (`pwpc` or `m68k`), format version 1,
//! timestamp, old/new compatibility versions, section count,
//! instantiated-section count and a reserved word. Each section header
//! is 28 bytes: name offset (relative to the section name table that
//! immediately follows the headers; -1 means unnamed), preferred
//! address, total/unpacked/packed sizes, container offset, kind,
//! sharing kind, alignment and reserved byte. Section kinds 0 code,
//! 1 unpacked data, 2 pattern data, 3 constant, 4 loader, 5 debug,
//! 6 executable data, 7 exception and 8 traceback are recognised.
//!
//! The loader section begins with the 56-byte loader header (main/init/
//! term section+offset, import library/symbol counts, relocation count
//! and offset, string table offset, export hash offset/power and export
//! count). Exported symbols are read directly from the export key table
//! (name lengths) and the 10-byte exported symbol entries (class/name
//! offset, value, signed section index; -2 absolute, -3 re-export),
//! which is reliable; export table bounds are checked but hash chains
//! are not used for lookup, relocation headers/instructions and code
//! image relocations are not decoded or applied, and pattern-initialised
//! (kind 2) data is kept in its packed pattern form rather than expanded.
//! The main entry and code/glue exports become functions (init/term
//! header fields are recorded but not turned into functions);
//! data/TOC/transition-vector exports become data symbols; imports
//! become `db.imports` names.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

pub struct PefLoader;

pub const PEF_HEADER_SIZE: usize = 40;
pub const PEF_SECTION_HEADER_SIZE: usize = 28;
pub const PEF_LOADER_HEADER_SIZE: usize = 56;
pub const PEF_IMPORT_LIBRARY_SIZE: usize = 24;
pub const PEF_IMPORT_SYMBOL_SIZE: usize = 4;
pub const PEF_EXPORT_HASH_ENTRY_SIZE: usize = 4;
pub const PEF_EXPORT_KEY_SIZE: usize = 4;
pub const PEF_EXPORTED_SYMBOL_SIZE: usize = 10;

const MAX_SECTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXPORTS: usize = 1 << 18;
const MAX_IMPORTS: usize = 1 << 20;
const MAX_HASH_POWER: u32 = 30;

struct PefHeader {
    arch: [u8; 4],
    format_version: u32,
    section_count: usize,
    inst_section_count: usize,
}

struct PefSectionInfo {
    name: String,
    default_address: u32,
    total_size: u32,
    unpacked_size: u32,
    packed_size: u32,
    container_offset: u32,
    kind: u8,
}

struct PefLoaderHeader {
    main_section: i32,
    main_offset: u32,
    init_section: i32,
    init_offset: u32,
    term_section: i32,
    term_offset: u32,
    library_count: usize,
    symbol_count: usize,
    reloc_section_count: usize,
    reloc_instr_offset: u32,
    strings_offset: u32,
    export_hash_offset: u32,
    export_hash_table_power: u32,
    exported_symbol_count: usize,
}

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn parse_header(bytes: &[u8]) -> Result<PefHeader, String> {
    if bytes.len() < PEF_HEADER_SIZE {
        return Err(format!(
            "pef: truncated header ({} bytes, need {PEF_HEADER_SIZE})",
            bytes.len()
        ));
    }
    if bytes.get(0..4) != Some(b"Joy!") {
        return Err("pef: bad tag1 (expected \"Joy!\")".to_string());
    }
    if bytes.get(4..8) != Some(b"peff") {
        return Err("pef: bad tag2 (expected \"peff\")".to_string());
    }
    let arch: [u8; 4] = bytes[8..12].try_into().unwrap_or([0; 4]);
    if arch != *b"pwpc" && arch != *b"m68k" {
        return Err(format!(
            "pef: unsupported architecture {:?}",
            String::from_utf8_lossy(&arch)
        ));
    }
    let format_version = rd32(bytes, 12).unwrap_or(0);
    if format_version != 1 {
        return Err(format!(
            "pef: unsupported PEF format version {format_version} (expected 1)"
        ));
    }
    let section_count = rd16(bytes, 32).unwrap_or(0) as usize;
    let inst_section_count = rd16(bytes, 34).unwrap_or(0) as usize;
    if inst_section_count > section_count {
        return Err(format!(
            "pef: instantiated section count {inst_section_count} exceeds section count {section_count}"
        ));
    }
    let table_end = section_count
        .checked_mul(PEF_SECTION_HEADER_SIZE)
        .and_then(|n| PEF_HEADER_SIZE.checked_add(n))
        .ok_or_else(|| "pef: section count overflow".to_string())?;
    if table_end > bytes.len() {
        return Err(format!(
            "pef: truncated section table ({section_count} sections need {table_end} bytes, \
             file has {})",
            bytes.len()
        ));
    }
    Ok(PefHeader {
        arch,
        format_version,
        section_count,
        inst_section_count,
    })
}

fn section_name(
    bytes: &[u8],
    table_start: usize,
    table_limit: usize,
    name_offset: i32,
    index: usize,
) -> String {
    if name_offset < 0 {
        return format!("section{index}");
    }
    let Some(abs) = table_start.checked_add(name_offset as usize) else {
        return format!("section{index}");
    };
    if abs >= table_limit {
        return format!("section{index}");
    }
    let tail = &bytes[abs..table_limit];
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let name = String::from_utf8_lossy(&tail[..end]).into_owned();
    if name.is_empty() {
        format!("section{index}")
    } else {
        name
    }
}

fn parse_sections(bytes: &[u8], header: &PefHeader) -> Result<Vec<PefSectionInfo>, String> {
    let table_start = PEF_HEADER_SIZE + header.section_count * PEF_SECTION_HEADER_SIZE;
    let mut min_content = bytes.len();
    let mut raw: Vec<(i32, u32, u32, u32, u32, u32, u8)> = Vec::with_capacity(header.section_count);
    for i in 0..header.section_count {
        let base = PEF_HEADER_SIZE + i * PEF_SECTION_HEADER_SIZE;
        let name_offset = rd32(bytes, base).unwrap_or(0) as i32;
        let default_address = rd32(bytes, base + 4).unwrap_or(0);
        let total_size = rd32(bytes, base + 8).unwrap_or(0);
        let unpacked_size = rd32(bytes, base + 12).unwrap_or(0);
        let packed_size = rd32(bytes, base + 16).unwrap_or(0);
        let container_offset = rd32(bytes, base + 20).unwrap_or(0);
        let kind = bytes.get(base + 24).copied().unwrap_or(0);
        let c_off = usize::try_from(container_offset)
            .map_err(|_| format!("pef: section {i} container offset overflow"))?;
        let p_size = packed_size as usize;
        let c_end = c_off
            .checked_add(p_size)
            .ok_or_else(|| format!("pef: section {i} contents size overflow"))?;
        if c_end > bytes.len() {
            return Err(format!(
                "pef: section {i} contents {c_off:#x}..{c_end:#x} exceed file size {}",
                bytes.len()
            ));
        }
        if c_off < min_content {
            min_content = c_off;
        }
        raw.push((
            name_offset,
            default_address,
            total_size,
            unpacked_size,
            packed_size,
            container_offset,
            kind,
        ));
    }
    let name_limit = min_content.max(table_start).min(bytes.len());
    let sections = raw
        .into_iter()
        .enumerate()
        .map(
            |(
                i,
                (
                    name_offset,
                    default_address,
                    total_size,
                    unpacked_size,
                    packed_size,
                    container_offset,
                    kind,
                ),
            )| {
                PefSectionInfo {
                    name: section_name(bytes, table_start, name_limit, name_offset, i),
                    default_address,
                    total_size,
                    unpacked_size,
                    packed_size,
                    container_offset,
                    kind,
                }
            },
        )
        .collect();
    Ok(sections)
}

fn parse_loader_header(loader: &[u8]) -> Result<PefLoaderHeader, String> {
    if loader.len() < PEF_LOADER_HEADER_SIZE {
        return Err(format!(
            "pef: truncated loader section ({} bytes, need {PEF_LOADER_HEADER_SIZE})",
            loader.len()
        ));
    }
    let main_section = rd32(loader, 0).unwrap_or(0) as i32;
    let init_section = rd32(loader, 8).unwrap_or(0) as i32;
    let term_section = rd32(loader, 16).unwrap_or(0) as i32;
    let library_count = rd32(loader, 24).unwrap_or(0) as usize;
    let symbol_count = rd32(loader, 28).unwrap_or(0) as usize;
    Ok(PefLoaderHeader {
        main_section,
        main_offset: rd32(loader, 4).unwrap_or(0),
        init_section,
        init_offset: rd32(loader, 12).unwrap_or(0),
        term_section,
        term_offset: rd32(loader, 20).unwrap_or(0),
        library_count,
        symbol_count,
        reloc_section_count: rd32(loader, 32).unwrap_or(0) as usize,
        reloc_instr_offset: rd32(loader, 36).unwrap_or(0),
        strings_offset: rd32(loader, 40).unwrap_or(0),
        export_hash_offset: rd32(loader, 44).unwrap_or(0),
        export_hash_table_power: rd32(loader, 48).unwrap_or(0),
        exported_symbol_count: rd32(loader, 52).unwrap_or(0) as usize,
    })
}

fn cstring_at(table: &[u8], offset: u32) -> Option<String> {
    let start = offset as usize;
    if start >= table.len() {
        return None;
    }
    let tail = &table[start..];
    let end = tail.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

impl BinaryFormat for PefLoader {
    fn id(&self) -> &'static str {
        "pef"
    }
    fn name(&self) -> &'static str {
        "PEF (Preferred Executable Format)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        if bytes.len() < PEF_HEADER_SIZE
            || bytes.get(0..4) != Some(b"Joy!")
            || bytes.get(4..8) != Some(b"peff")
        {
            return false;
        }
        if bytes.get(8..12) != Some(b"pwpc") && bytes.get(8..12) != Some(b"m68k") {
            return false;
        }
        if rd32(bytes, 12) != Some(1) {
            return false;
        }
        let section_count = rd16(bytes, 32).unwrap_or(0) as usize;
        let inst_count = rd16(bytes, 34).unwrap_or(0) as usize;
        if section_count == 0 || inst_count > section_count {
            return false;
        }
        section_count
            .checked_mul(PEF_SECTION_HEADER_SIZE)
            .and_then(|n| PEF_HEADER_SIZE.checked_add(n))
            .is_some_and(|end| end <= bytes.len())
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let header = parse_header(bytes)?;
        if header.section_count == 0 {
            return Err("pef: container has no sections".to_string());
        }
        let sections = parse_sections(bytes, &header)?;
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "pef".to_string());
        let is_ppc = header.arch == *b"pwpc";
        let arch = if is_ppc {
            "PowerPC 32 (PEF)"
        } else {
            "Motorola 68000 (PEF)"
        };
        let mut db = Database::new(&title, arch);
        db.path = path;
        db.format = self.id().to_string();
        db.isa = if is_ppc { "ppc32" } else { "m68k" }.to_string();

        let loader_section = sections.iter().find(|s| s.kind == 4).map(|s| {
            let start = s.container_offset as usize;
            let len = (s.packed_size as usize).min(bytes.len().saturating_sub(start));
            &bytes[start..start + len]
        });
        let loader_count = sections.iter().filter(|s| s.kind == 4).count();
        if loader_count > 1 {
            db.load_messages.push(format!(
                "[PEF] {loader_count} loader sections present; using the first"
            ));
        }
        let loader_header = match loader_section {
            Some(loader) => match parse_loader_header(loader) {
                Ok(h) => Some(h),
                Err(e) => {
                    db.load_messages
                        .push(format!("[PEF] loader section ignored: {e}"));
                    None
                }
            },
            None => {
                db.load_messages
                    .push("[PEF] no loader section; entry and exports not parsed".to_string());
                None
            }
        };
        let loader_bytes: &[u8] = loader_section.unwrap_or(&[]);
        let strings: &[u8] = match &loader_header {
            Some(h) if (h.strings_offset as usize) <= loader_bytes.len() => {
                let start = h.strings_offset as usize;
                let end = if (h.export_hash_offset as usize) > start
                    && (h.export_hash_offset as usize) <= loader_bytes.len()
                {
                    h.export_hash_offset as usize
                } else {
                    loader_bytes.len()
                };
                &loader_bytes[start..end]
            }
            _ => &[],
        };

        let mut section_bytes_summary = 0usize;
        for (i, section) in sections.iter().enumerate() {
            let start = section.container_offset as usize;
            let end = start + section.packed_size as usize;
            let mut data = bytes[start..end].to_vec();
            if data.len() > MAX_SECTION_BYTES {
                data.truncate(MAX_SECTION_BYTES);
                db.load_messages.push(format!(
                    "[PEF] section {i} ({}) truncated to {MAX_SECTION_BYTES} bytes",
                    section.name
                ));
            }
            if section.kind == 2 {
                db.load_messages.push(format!(
                    "[PEF] section {i} ({}) pattern-initialised data left packed \
                     ({} packed bytes, {} unpacked bytes not expanded)",
                    section.name, section.packed_size, section.unpacked_size
                ));
            } else {
                if section.unpacked_size != section.packed_size {
                    db.load_messages.push(format!(
                        "[PEF] section {i} ({}) packed/unpacked size mismatch \
                         ({} vs {})",
                        section.name, section.packed_size, section.unpacked_size
                    ));
                }
                let total = section.total_size as usize;
                if total > data.len() {
                    if total <= MAX_SECTION_BYTES {
                        data.resize(total, 0);
                    } else {
                        db.load_messages.push(format!(
                            "[PEF] section {i} ({}) total size {total} exceeds cap \
                             {MAX_SECTION_BYTES}; zero-fill not materialised",
                            section.name
                        ));
                    }
                }
            }
            section_bytes_summary += data.len();
            db.segments.push(segment(
                &section.name,
                u64::from(section.default_address),
                data,
                u64::from(section.container_offset),
                section.kind == 0 || section.kind == 6,
                matches!(section.kind, 1 | 2 | 6),
            ));
        }

        let mut import_names = 0usize;
        let mut export_count = 0usize;
        let mut skipped_exports = 0usize;
        let mut reexports = 0usize;
        if let Some(h) = &loader_header {
            let libs_bytes = h
                .library_count
                .checked_mul(PEF_IMPORT_LIBRARY_SIZE)
                .ok_or_else(|| "pef: import library count overflow".to_string())?;
            let syms_start = PEF_LOADER_HEADER_SIZE
                .checked_add(libs_bytes)
                .ok_or_else(|| "pef: import table offset overflow".to_string())?;
            let syms_bytes = h
                .symbol_count
                .checked_mul(PEF_IMPORT_SYMBOL_SIZE)
                .ok_or_else(|| "pef: import symbol count overflow".to_string())?;
            let syms_end = syms_start
                .checked_add(syms_bytes)
                .ok_or_else(|| "pef: import table size overflow".to_string())?;
            if h.symbol_count > MAX_IMPORTS {
                db.load_messages.push(format!(
                    "[PEF] imported symbol count {} exceeds cap {MAX_IMPORTS}; imports skipped",
                    h.symbol_count
                ));
            } else if syms_end > loader_bytes.len() {
                db.load_messages.push(format!(
                    "[PEF] import tables out of loader section bounds \
                     (need {syms_end}, have {})",
                    loader_bytes.len()
                ));
            } else {
                for i in 0..h.symbol_count {
                    let word =
                        rd32(loader_bytes, syms_start + i * PEF_IMPORT_SYMBOL_SIZE).unwrap_or(0);
                    let name_offset = word & 0x00ff_ffff;
                    if let Some(name) = cstring_at(strings, name_offset)
                        && !name.is_empty()
                    {
                        db.imports.push(Import { name, addr: None });
                        import_names += 1;
                    }
                }
            }
            if h.exported_symbol_count > 0 {
                let count = h.exported_symbol_count;
                let export_ok = if count > MAX_EXPORTS {
                    db.load_messages.push(format!(
                        "[PEF] exported symbol count {count} exceeds cap {MAX_EXPORTS}; \
                         exports skipped"
                    ));
                    false
                } else if h.export_hash_table_power > MAX_HASH_POWER {
                    db.load_messages.push(format!(
                        "[PEF] export hash table power {} exceeds cap {MAX_HASH_POWER}; \
                         exports skipped",
                        h.export_hash_table_power
                    ));
                    false
                } else {
                    let hash_off = h.export_hash_offset as usize;
                    let slots = 1usize << h.export_hash_table_power;
                    let needed = slots
                        .checked_mul(PEF_EXPORT_HASH_ENTRY_SIZE)
                        .and_then(|n| n.checked_add(count.checked_mul(PEF_EXPORT_KEY_SIZE)?))
                        .and_then(|n| n.checked_add(count.checked_mul(PEF_EXPORTED_SYMBOL_SIZE)?));
                    let table_end = needed.and_then(|n| hash_off.checked_add(n));
                    if hash_off > loader_bytes.len()
                        || table_end.is_none_or(|end| end > loader_bytes.len())
                    {
                        db.load_messages.push(format!(
                            "[PEF] export tables out of loader section bounds \
                             (hash offset {hash_off:#x}, {} symbols, loader {} bytes)",
                            count,
                            loader_bytes.len()
                        ));
                        false
                    } else {
                        true
                    }
                };
                if export_ok {
                    let hash_off = h.export_hash_offset as usize;
                    let slots = 1usize << h.export_hash_table_power;
                    let keys_off = hash_off + slots * PEF_EXPORT_HASH_ENTRY_SIZE;
                    let syms_off = keys_off + count * PEF_EXPORT_KEY_SIZE;
                    let mut code_exports: Vec<(u64, String)> = Vec::new();
                    for i in 0..count {
                        let key =
                            rd32(loader_bytes, keys_off + i * PEF_EXPORT_KEY_SIZE).unwrap_or(0);
                        let name_len = (key >> 16) as usize;
                        let class_and_name =
                            rd32(loader_bytes, syms_off + i * PEF_EXPORTED_SYMBOL_SIZE)
                                .unwrap_or(0);
                        let symbol_class = ((class_and_name >> 24) & 0x0f) as u8;
                        let name_off = (class_and_name & 0x00ff_ffff) as usize;
                        let value = rd32(loader_bytes, syms_off + i * PEF_EXPORTED_SYMBOL_SIZE + 4)
                            .unwrap_or(0);
                        let raw_section =
                            rd16(loader_bytes, syms_off + i * PEF_EXPORTED_SYMBOL_SIZE + 8)
                                .unwrap_or(0);
                        let section_index = raw_section as i16;
                        let Some(name_end) = name_off.checked_add(name_len) else {
                            skipped_exports += 1;
                            continue;
                        };
                        if name_end > strings.len() {
                            skipped_exports += 1;
                            continue;
                        }
                        let name =
                            String::from_utf8_lossy(&strings[name_off..name_end]).into_owned();
                        if name.is_empty() {
                            skipped_exports += 1;
                            continue;
                        }
                        if section_index >= 0 {
                            let Some(section) = sections.get(section_index as usize) else {
                                skipped_exports += 1;
                                continue;
                            };
                            let addr = u64::from(section.default_address) + u64::from(value);
                            if matches!(symbol_class, 0 | 4) {
                                code_exports.push((addr, name));
                            } else {
                                db.data_symbols.push((addr, name));
                            }
                            export_count += 1;
                        } else if section_index == -2 {
                            db.data_symbols.push((u64::from(value), name));
                            export_count += 1;
                        } else if section_index == -3 {
                            reexports += 1;
                        } else {
                            skipped_exports += 1;
                        }
                    }
                    code_exports.sort();
                    code_exports.dedup_by(|a, b| a.0 == b.0);
                    let isa_dec = crate::isa::by_id(&db.isa)
                        .unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
                    for (index, (addr, name)) in code_exports.iter().enumerate() {
                        let Some(segment) = db.segments.iter().find(|s| s.contains(*addr)) else {
                            db.data_symbols.push((*addr, name.clone()));
                            continue;
                        };
                        let seg_end = segment.end();
                        let next = code_exports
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
                }
            }
            if h.main_section >= 0 {
                if let Some(section) = sections.get(h.main_section as usize) {
                    if u64::from(h.main_offset) <= u64::from(section.total_size) {
                        db.entry = u64::from(section.default_address) + u64::from(h.main_offset);
                    } else {
                        db.load_messages.push(format!(
                            "[PEF] main offset {:#x} outside section {} (size {:#x})",
                            h.main_offset, h.main_section, section.total_size
                        ));
                    }
                } else {
                    db.load_messages.push(format!(
                        "[PEF] main section {} out of range",
                        h.main_section
                    ));
                }
            }
            if h.reloc_section_count > 0 {
                db.load_messages.push(format!(
                    "[PEF] {} relocation sections ({} bytes at {:#x}) not applied",
                    h.reloc_section_count, h.reloc_instr_offset, h.reloc_instr_offset
                ));
            }
            let _ = (h.init_section, h.init_offset, h.term_section, h.term_offset);
        }

        let entry = db.entry;
        if entry != 0 && db.function_index_exact(entry).is_none() {
            if let Some(segment) = db
                .segments
                .iter()
                .find(|s| s.executable && s.contains(entry))
            {
                let want = (segment.end().saturating_sub(entry)).min(0x8000) as usize;
                let code = db.bytes_at(entry, want);
                let isa_dec =
                    crate::isa::by_id(&db.isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
                let instructions = if code.is_empty() {
                    Vec::new()
                } else {
                    isa_dec.sweep(&code, entry)
                };
                let end = instructions
                    .last()
                    .map(|x| x.addr + x.bytes.len() as u64)
                    .unwrap_or(entry);
                db.functions.push(Function {
                    addr: entry,
                    end,
                    name: "start".to_string(),
                    instructions,
                    pseudo: Vec::new(),
                    prototype: String::new(),
                    debug_locals: Vec::new(),
                    library: None,
                });
            }
        }

        db.load_messages.push(format!(
            "[PEF] PEF container ({}, version {}) with {} sections ({} instantiated, \
             {section_bytes_summary} bytes), {import_names} imports, {export_count} exports, \
             {reexports} re-exports, {skipped_exports} skipped, entry {:#x}; \
             hash chains not used, relocations not applied",
            String::from_utf8_lossy(&header.arch),
            header.format_version,
            header.section_count,
            header.inst_section_count,
            db.entry
        ));
        Ok(db)
    }
}
