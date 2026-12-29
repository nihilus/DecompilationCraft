//! XCOFF (AIX) loaders: XCOFF32 and XCOFF64, both big-endian PowerPC.
//!
//! Layouts follow binutils `include/coff/rs6000.h` (XCOFF32: 20-byte
//! file header, 72-byte auxiliary header, 40-byte section headers) and
//! `include/coff/rs6k64.h` (XCOFF64: 24-byte file header, 120-byte
//! auxiliary header, 72-byte section headers), cross-checked against
//! IBM's "XCOFF Object File Format" (AIX 7.3) field-offset tables and
//! the gimli-rs `object` crate's `xcoff` definitions. There is no
//! separate machine field: `f_magic` is the machine/variant word --
//! 0x01DF (0737 octal, `U802TOCMAGIC`) for 32-bit and 0x01F7 (0767
//! octal, `U64_TOCMAGIC`) for 64-bit. The obsolete 64-bit magics
//! (0730/0735 32-bit, 0757 64-bit) and the 0x01F0/0x01F1 PE PowerPC
//! machine codes are not accepted here.
//!
//! Symbol entries are 18 bytes in both variants, but the name/value
//! fields differ: XCOFF32 carries an 8-byte inline name (or 4 zero
//! bytes plus a string-table offset) and a 32-bit value; XCOFF64
//! carries a 64-bit value and always names the symbol by a 32-bit
//! string-table offset. The string table follows the symbol table and
//! starts with its own total length (including the 4 length bytes).
//!
//! Functions come from defined symbols whose csect auxiliary entry
//! (the last auxiliary entry of a `C_EXT`/`C_HIDEXT`/`C_WEAKEXT`
//! symbol) marks an entry point (`XTY_LD`) or a text csect
//! (`XTY_SD` with `XMC_PR`/`XMC_GL`), from `DT_FCN` in `n_type`, from
//! `C_FCN` function-start symbols, and from `C_LABEL` symbols in
//! executable sections. Undefined externals become imports.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

/// XCOFF32 magic (`U802TOCMAGIC`, 0737 octal), big-endian.
pub const MAGIC_XCOFF32: u16 = 0x01DF;
/// XCOFF64 magic (`U64_TOCMAGIC`, 0767 octal), big-endian.
pub const MAGIC_XCOFF64: u16 = 0x01F7;

const FILEHDR32_SIZE: usize = 20;
const FILEHDR64_SIZE: usize = 24;
const SCNHDR32_SIZE: usize = 40;
const SCNHDR64_SIZE: usize = 72;
pub const SYM_SIZE: usize = 18;

const MAX_SECTIONS: usize = 512;
/// Symbol entries are also bounded by the bytes actually present.
const MAX_SYMBOLS: usize = 1_000_000;
/// Per-section materialised size; larger sections are truncated and
/// reported, not allocated from an untrusted header word.
const MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FUNCTION_BYTES: u64 = 0x10000;

// Section flag type field (`s_flags` low 16 bits; high bits subtype).
pub const STYP_TEXT: u32 = 0x0020;
pub const STYP_DATA: u32 = 0x0040;
const STYP_BSS: u32 = 0x0080;
const STYP_TDATA: u32 = 0x0400;
const STYP_TBSS: u32 = 0x0800;

// Storage classes (`n_sclass`, with the 0x80 debug-name bit masked off).
pub const C_EXT: u8 = 2;
const C_LABEL: u8 = 6;
const C_FCN: u8 = 101;
pub const C_HIDEXT: u8 = 107;
const C_WEAKEXT: u8 = 111;

// Csect auxiliary `x_smtyp` low 3 bits, and `x_smclas` values.
pub const XTY_SD: u8 = 1;
pub const XTY_LD: u8 = 2;
const XTY_CM: u8 = 3;
pub const XMC_PR: u8 = 0;
const XMC_GL: u8 = 6;
// XCOFF64 auxiliary-entry type bytes (`x_auxtype`, last aux byte).
pub const AUX_CSECT: u8 = 251;
const AUX_FCN: u8 = 254;
/// `DT_FCN` (2) shifted by `N_BTSHFT` (4) in `n_type`.
pub const SYM_DT_FCN: u16 = 0x0020;

fn rd16be(b: &[u8], off: usize) -> u16 {
    match b.get(off..off + 2) {
        Some(s) => u16::from_be_bytes(s.try_into().unwrap_or([0; 2])),
        None => 0,
    }
}
fn rd32be(b: &[u8], off: usize) -> u32 {
    match b.get(off..off + 4) {
        Some(s) => u32::from_be_bytes(s.try_into().unwrap_or([0; 4])),
        None => 0,
    }
}
fn rd64be(b: &[u8], off: usize) -> u64 {
    match b.get(off..off + 8) {
        Some(s) => u64::from_be_bytes(s.try_into().unwrap_or([0; 8])),
        None => 0,
    }
}
fn name8(b: &[u8], off: usize) -> String {
    match b.get(off..off + 8) {
        Some(s) => String::from_utf8_lossy(s)
            .trim_end_matches('\0')
            .to_string(),
        None => String::new(),
    }
}
fn title_of(path: &Option<PathBuf>, fallback: &str) -> String {
    path.as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback.to_string())
}

/// `len` bytes at `off`, clipped to the file; empty when outside it.
fn slice_at(b: &[u8], off: u64, len: u64) -> Vec<u8> {
    let Ok(start) = usize::try_from(off) else {
        return Vec::new();
    };
    let avail = b.len().saturating_sub(start);
    let want = usize::try_from(len).unwrap_or(usize::MAX).min(avail);
    b.get(start..start + want)
        .map_or_else(Vec::new, <[u8]>::to_vec)
}

#[derive(Clone, Copy)]
struct FileHdr {
    is64: bool,
    nscns: usize,
    symptr: u64,
    nsyms: u32,
    opthdr: usize,
    flags: u16,
}

#[derive(Clone, Copy, Default)]
struct AuxHdr {
    vstamp: u16,
    tsize: u64,
    dsize: u64,
    bsize: u64,
    entry: u64,
    text_start: u64,
    data_start: u64,
}

#[derive(Clone)]
struct Section {
    name: String,
    paddr: u64,
    vaddr: u64,
    size: u64,
    scnptr: u64,
    flags: u32,
}

impl Section {
    fn addr(&self) -> u64 {
        if self.vaddr != 0 {
            self.vaddr
        } else {
            self.paddr
        }
    }
    fn styp(&self) -> u32 {
        self.flags & 0xffff
    }
    fn executable(&self) -> bool {
        self.styp() == STYP_TEXT || self.name == ".text"
    }
    fn writable(&self) -> bool {
        matches!(self.styp(), STYP_DATA | STYP_BSS | STYP_TDATA | STYP_TBSS)
            || matches!(self.name.as_str(), ".data" | ".bss" | ".tdata" | ".tbss")
    }
}

fn parse_file_header(bytes: &[u8], is64: bool) -> Option<FileHdr> {
    let (hdr_size, magic) = if is64 {
        (FILEHDR64_SIZE, MAGIC_XCOFF64)
    } else {
        (FILEHDR32_SIZE, MAGIC_XCOFF32)
    };
    if bytes.len() < hdr_size || rd16be(bytes, 0) != magic {
        return None;
    }
    let (symptr, nsyms) = if is64 {
        // f_opthdr/f_flags precede f_nsyms in the 64-bit header.
        (rd64be(bytes, 8), rd32be(bytes, 20))
    } else {
        (rd32be(bytes, 8) as u64, rd32be(bytes, 12))
    };
    Some(FileHdr {
        is64,
        nscns: rd16be(bytes, 2) as usize,
        symptr,
        nsyms,
        opthdr: rd16be(bytes, 16) as usize,
        flags: rd16be(bytes, 18),
    })
}

fn parse_aux_header(bytes: &[u8], hdr: &FileHdr) -> Option<AuxHdr> {
    if hdr.opthdr == 0 {
        return None;
    }
    let base = if hdr.is64 {
        FILEHDR64_SIZE
    } else {
        FILEHDR32_SIZE
    };
    // A field counts only when it lies inside `f_opthdr` and the file;
    // AIX also writes short (28-byte) 32-bit auxiliary headers.
    let has = |rel: usize, len: usize| -> bool {
        rel + len <= hdr.opthdr && base + rel + len <= bytes.len()
    };
    let mut aux = AuxHdr {
        vstamp: if has(2, 2) {
            rd16be(bytes, base + 2)
        } else {
            0
        },
        ..AuxHdr::default()
    };
    if hdr.is64 {
        let a64 = |rel: usize| -> u64 {
            if has(rel, 8) {
                rd64be(bytes, base + rel)
            } else {
                0
            }
        };
        aux.text_start = a64(8);
        aux.data_start = a64(16);
        aux.tsize = a64(56);
        aux.dsize = a64(64);
        aux.bsize = a64(72);
        aux.entry = a64(80);
    } else {
        let a32 = |rel: usize| -> u64 {
            if has(rel, 4) {
                rd32be(bytes, base + rel) as u64
            } else {
                0
            }
        };
        aux.tsize = a32(4);
        aux.dsize = a32(8);
        aux.bsize = a32(12);
        aux.entry = a32(16);
        aux.text_start = a32(20);
        aux.data_start = a32(24);
    }
    Some(aux)
}

fn parse_sections(bytes: &[u8], hdr: &FileHdr, load_messages: &mut Vec<String>) -> Vec<Section> {
    let hdr_size = if hdr.is64 {
        FILEHDR64_SIZE
    } else {
        FILEHDR32_SIZE
    };
    let sec_size = if hdr.is64 {
        SCNHDR64_SIZE
    } else {
        SCNHDR32_SIZE
    };
    let sec_off = hdr_size + hdr.opthdr;
    let mut sections = Vec::new();
    for i in 0..hdr.nscns.min(MAX_SECTIONS) {
        let Some(base) = sec_off.checked_add(i * sec_size) else {
            break;
        };
        if base + sec_size > bytes.len() {
            load_messages.push(format!(
                "[XCOFF] section header {i} at {base:#x} is truncated; \
                 {} of {} sections kept",
                sections.len(),
                hdr.nscns
            ));
            break;
        }
        let sec = if hdr.is64 {
            Section {
                name: name8(bytes, base),
                paddr: rd64be(bytes, base + 8),
                vaddr: rd64be(bytes, base + 16),
                size: rd64be(bytes, base + 24),
                scnptr: rd64be(bytes, base + 32),
                flags: rd32be(bytes, base + 64),
            }
        } else {
            Section {
                name: name8(bytes, base),
                paddr: rd32be(bytes, base + 8) as u64,
                vaddr: rd32be(bytes, base + 12) as u64,
                size: rd32be(bytes, base + 16) as u64,
                scnptr: rd32be(bytes, base + 20) as u64,
                flags: rd32be(bytes, base + 36),
            }
        };
        sections.push(sec);
    }
    sections
}

/// String-table lookup: `strtab_off` points at the 4-byte total
/// length, and `offset` is relative to that length word.
fn string_at(bytes: &[u8], strtab_off: usize, offset: u32) -> String {
    if offset == 0 {
        return String::new();
    }
    let Some(start) = strtab_off.checked_add(offset as usize) else {
        return String::new();
    };
    let Some(declared) = bytes
        .get(strtab_off..strtab_off + 4)
        .map(|s| u32::from_be_bytes(s.try_into().unwrap_or([0; 4])) as usize)
    else {
        return String::new();
    };
    let limit = if declared >= 4 {
        strtab_off.saturating_add(declared).min(bytes.len())
    } else {
        bytes.len()
    };
    match bytes.get(start..limit) {
        Some(s) => {
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        }
        None => String::new(),
    }
}

/// Symbol value to address. Executables store absolute addresses;
/// relocatable objects store section-relative offsets (their
/// sections then carry a zero base, so both forms land alike).
fn symbol_addr(value: u64, sect: i16, sections: &[Section]) -> Option<u64> {
    if sect == -1 {
        return Some(value);
    }
    if sect <= 0 {
        return None;
    }
    let sec = sections.get((sect - 1) as usize)?;
    let base = sec.addr();
    if base != 0 && value >= base {
        Some(value)
    } else {
        Some(base + value)
    }
}

fn load_xcoff(bytes: &[u8], path: Option<PathBuf>, is64: bool) -> Result<Database, String> {
    let variant = if is64 { "XCOFF64" } else { "XCOFF32" };
    let hdr = parse_file_header(bytes, is64).ok_or_else(|| format!("not a {variant} file"))?;
    let (isa, arch) = if is64 {
        ("ppc64", "PowerPC64 (XCOFF64/AIX)")
    } else {
        ("ppc32", "PowerPC 32-bit (XCOFF32/AIX)")
    };
    let format = if is64 { "xcoff64" } else { "xcoff32" };

    let mut db = Database::new(&title_of(&path, variant), arch);
    db.path = path;
    db.isa = isa.to_string();
    db.format = format.to_string();

    let aux = parse_aux_header(bytes, &hdr);
    if let Some(aux) = &aux {
        db.entry = aux.entry;
    }

    let sections = parse_sections(bytes, &hdr, &mut db.load_messages);
    let sec_names: Vec<String> = sections.iter().map(|s| s.name.clone()).collect();
    let mut oversized = false;
    for sec in &sections {
        let want = sec.size.min(MAX_SEGMENT_BYTES);
        oversized |= sec.size > MAX_SEGMENT_BYTES;
        // `.bss`-family sections have no file data (`s_scnptr` 0);
        // truncated sections are zero-padded to their declared size.
        let mut data = if sec.scnptr == 0 {
            Vec::new()
        } else {
            slice_at(bytes, sec.scnptr, want)
        };
        if (data.len() as u64) < want {
            data.resize(want as usize, 0);
        }
        db.segments.push(segment(
            &sec.name,
            sec.addr(),
            data,
            sec.scnptr,
            sec.executable(),
            sec.writable(),
        ));
    }
    if oversized {
        db.load_messages.push(format!(
            "[XCOFF] a section exceeds {MAX_SEGMENT_BYTES} bytes and was truncated"
        ));
    }

    // Symbol table + string table (which follows it immediately).
    let symptr = hdr.symptr;
    let strtab_off = symptr.saturating_add(hdr.nsyms as u64 * SYM_SIZE as u64);
    let strtab_off = usize::try_from(strtab_off).unwrap_or(usize::MAX);
    let avail_syms = usize::try_from(symptr)
        .ok()
        .map(|p| bytes.len().saturating_sub(p) / SYM_SIZE)
        .unwrap_or(0);
    let nsyms = (hdr.nsyms as usize).min(MAX_SYMBOLS).min(avail_syms);
    if (hdr.nsyms as usize) > nsyms {
        db.load_messages.push(format!(
            "[XCOFF] symbol table truncated: {} of {} entries present",
            nsyms, hdr.nsyms
        ));
    }

    let mut candidates: Vec<(u64, String, u64)> = Vec::new();
    let mut i = 0usize;
    while i < nsyms {
        let base = symptr as usize + i * SYM_SIZE;
        if base + SYM_SIZE > bytes.len() {
            break;
        }
        let (name, value, sect, typ, sclass_raw, naux) = if is64 {
            let off = rd32be(bytes, base + 8);
            (
                string_at(bytes, strtab_off, off),
                rd64be(bytes, base),
                rd16be(bytes, base + 12) as i16,
                rd16be(bytes, base + 14),
                bytes[base + 16],
                bytes[base + 17] as usize,
            )
        } else {
            let name = if rd32be(bytes, base) == 0 {
                string_at(bytes, strtab_off, rd32be(bytes, base + 4))
            } else {
                name8(bytes, base)
            };
            (
                name,
                rd32be(bytes, base + 8) as u64,
                rd16be(bytes, base + 12) as i16,
                rd16be(bytes, base + 14),
                bytes[base + 16],
                bytes[base + 17] as usize,
            )
        };
        // 0x80 marks a debug-section name (`DBXMASK`); the storage
        // class proper is the low 7 bits.
        let sclass = sclass_raw & 0x7f;

        // Auxiliary entries follow the symbol. For the external
        // classes the csect entry is the last one; for `C_FCN` the
        // first entry carries the function size.
        let mut csect: Option<(u64, u8, u8)> = None; // (scnlen, smtyp, smclas)
        if matches!(sclass, C_EXT | C_HIDEXT | C_WEAKEXT) && naux > 0 {
            let abase = symptr as usize + (i + naux) * SYM_SIZE;
            if abase + SYM_SIZE <= bytes.len() {
                let ok64 = !is64 || bytes[abase + 17] == AUX_CSECT;
                if ok64 {
                    let csect_entry = if is64 {
                        let scnlen = ((rd32be(bytes, abase + 12) as u64) << 32)
                            | rd32be(bytes, abase) as u64;
                        (scnlen, bytes[abase + 10], bytes[abase + 11])
                    } else {
                        (
                            rd32be(bytes, abase) as u64,
                            bytes[abase + 10],
                            bytes[abase + 11],
                        )
                    };
                    csect = Some(csect_entry);
                }
            }
        }
        let mut fcn_size = 0u64;
        if sclass == C_FCN && naux > 0 {
            let abase = symptr as usize + (i + 1) * SYM_SIZE;
            if abase + SYM_SIZE <= bytes.len() {
                let ok64 = !is64 || bytes[abase + 17] == AUX_FCN;
                if ok64 {
                    fcn_size = if is64 {
                        rd32be(bytes, abase + 8) as u64
                    } else {
                        rd32be(bytes, abase + 4) as u64
                    };
                }
            }
        }

        let ty = csect.map(|(_, smtyp, _)| smtyp & 0x7);
        let is_csect_text = csect.is_some_and(|(_, smtyp, smclas)| {
            (smtyp & 0x7) == XTY_SD && matches!(smclas, XMC_PR | XMC_GL)
        });
        let is_entry_point = ty == Some(XTY_LD);
        // `DT_FCN` applies to the external classes; in XCOFF32 with
        // `o_vstamp` > 1 the high nibble is visibility instead, so
        // the bit is only trusted for vstamp 0/1 (always in XCOFF64
        // layouts written by modern binders, where the csect entry
        // is authoritative anyway).
        let vstamp_ok = is64 || aux.as_ref().map_or(true, |a| a.vstamp <= 1);
        let is_type_func = vstamp_ok && (typ & SYM_DT_FCN) != 0;
        let sec_name = if sect > 0 {
            sec_names.get((sect - 1) as usize)
        } else {
            None
        };
        let is_section_symbol = sec_name.is_some_and(|n| n == &name);
        let in_exec_section = sect > 0
            && sections
                .get((sect - 1) as usize)
                .is_some_and(Section::executable);

        let is_function = !name.is_empty()
            && !is_section_symbol
            && sect != 0
            && (sclass == C_FCN
                || (sclass == C_LABEL && in_exec_section)
                || (matches!(sclass, C_EXT | C_HIDEXT | C_WEAKEXT)
                    && (is_entry_point || is_csect_text || is_type_func)));

        if is_function && let Some(addr) = symbol_addr(value, sect, &sections) {
            // Entry-point (`XTY_LD`) csect lengths index the
            // containing csect symbol, not a byte size; only
            // `XTY_SD`/`XTY_CM` lengths and `C_FCN` sizes bound a sweep.
            let size_hint = if sclass == C_FCN {
                fcn_size
            } else if matches!(ty, Some(XTY_SD) | Some(XTY_CM)) {
                csect.map_or(0, |(scnlen, _, _)| scnlen)
            } else {
                0
            };
            candidates.push((addr, name.clone(), size_hint));
        } else if sect == 0
            && matches!(sclass, C_EXT | C_HIDEXT | C_WEAKEXT)
            && !name.is_empty()
            && !db.imports.iter().any(|imp| imp.name == name)
        {
            // `N_UNDEF` external: an imported (undefined) symbol.
            db.imports.push(Import {
                name: name.clone(),
                addr: None,
            });
        } else if sect != 0
            && !name.is_empty()
            && !is_section_symbol
            && sclass != C_FCN
            && let Some(addr) = symbol_addr(value, sect, &sections)
            && !in_exec_section
            && !db.data_symbols.iter().any(|(_, n)| *n == name)
        {
            db.data_symbols.push((addr, name.clone()));
        }

        i += 1 + naux;
    }

    let isa_dec = crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
    candidates.sort();
    candidates.dedup();
    for (j, (addr, name, size_hint)) in candidates.iter().enumerate() {
        let Some(seg) = db
            .segments
            .iter()
            .find(|s| s.executable && s.contains(*addr))
        else {
            continue;
        };
        let seg_end = seg.end();
        let next = candidates.get(j + 1).map(|c| c.0).unwrap_or(seg_end);
        let mut bound = next.min(seg_end);
        if *size_hint > 0 {
            bound = bound.min(addr.saturating_add(*size_hint));
        }
        let want = bound.saturating_sub(*addr).min(MAX_FUNCTION_BYTES) as usize;
        if want < 4 {
            continue;
        }
        let code = db.bytes_at(*addr, want);
        let instructions = isa_dec.sweep(&code, *addr);
        if instructions.is_empty() {
            continue;
        }
        let end = instructions
            .last()
            .map(|x| x.addr + x.bytes.len() as u64)
            .unwrap_or(*addr);
        if db.entry == 0 && matches!(name.as_str(), "main" | "_start" | "start" | "__start") {
            db.entry = *addr;
        }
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
    if db.entry == 0
        && let Some(f) = db.functions.first()
    {
        db.entry = f.addr;
    }

    let aux_msg = match &aux {
        Some(a) => format!(
            "aux entry {:#x}, text {:#x} ({} bytes), data {:#x} ({} bytes), bss {} bytes",
            a.entry, a.text_start, a.tsize, a.data_start, a.dsize, a.bsize
        ),
        None => "no auxiliary header".to_string(),
    };
    db.load_messages.push(format!(
        "[XCOFF] {variant} {} (magic {:#06x}, flags {:#06x}, {} sections, {} symbols); \
         {aux_msg}; entry {:#x}",
        if is64 {
            "64-bit PowerPC"
        } else {
            "32-bit PowerPC"
        },
        if is64 { MAGIC_XCOFF64 } else { MAGIC_XCOFF32 },
        hdr.flags,
        sections.len(),
        nsyms,
        db.entry,
    ));
    db.calling_convention = Some(
        if is64 {
            "AIX PowerPC64 (XCOFF64)"
        } else {
            "AIX PowerPC (XCOFF32)"
        }
        .to_string(),
    );
    Ok(db)
}

fn detects(bytes: &[u8], is64: bool) -> bool {
    let Some(hdr) = parse_file_header(bytes, is64) else {
        return false;
    };
    if hdr.nscns == 0 || hdr.nscns > MAX_SECTIONS {
        return false;
    }
    let hdr_size = if is64 { FILEHDR64_SIZE } else { FILEHDR32_SIZE };
    let sec_size = if is64 { SCNHDR64_SIZE } else { SCNHDR32_SIZE };
    match hdr_size
        .checked_add(hdr.opthdr)
        .and_then(|o| o.checked_add(hdr.nscns * sec_size))
    {
        Some(end) => bytes.len() >= end,
        None => false,
    }
}

pub struct Xcoff32Loader;
pub struct Xcoff64Loader;

impl BinaryFormat for Xcoff32Loader {
    fn id(&self) -> &'static str {
        "xcoff32"
    }
    fn name(&self) -> &'static str {
        "XCOFF32 (AIX, PowerPC)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        detects(bytes, false)
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        load_xcoff(bytes, path, false)
    }
}

impl BinaryFormat for Xcoff64Loader {
    fn id(&self) -> &'static str {
        "xcoff64"
    }
    fn name(&self) -> &'static str {
        "XCOFF64 (AIX, PowerPC64)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        detects(bytes, true)
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        load_xcoff(bytes, path, true)
    }
}
