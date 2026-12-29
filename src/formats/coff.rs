//! COFF (object and executable) and ECOFF (MIPS/Alpha) loaders.
//!
//! COFF: 20-byte file header, 40-byte section headers, 18-byte symbol
//! table entries with auxiliary-entry skipping and the string table.
//! BigObj (`ANON_OBJECT_HEADER_BIGOBJ`, 56-byte header, 20-byte symbols
//! with 32-bit section numbers/counts) is routed to the same loader.
//! ECOFF: COFF-shaped file/section headers (Linux `arch/mips/boot/
//! ecoff.h` layout: FILHDR 20 bytes, AOUTHDR with entry/tsize/...,
//! SCNHDR 40 bytes) under MIPS/Alpha magics; the symbolic-header
//! procedure tables (HDRR/PDR) are not walked - functions come from
//! the entry point and branch-target discovery in `finalize`.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

/// Cap on zero-padding past a section's raw data (see pe.rs).
const MAX_ZERO_PAD_BYTES: usize = 16 * 1024 * 1024;

fn rd16(b: &[u8], off: usize, le: bool) -> u16 {
    let s = &b[off..off + 2];
    if le {
        u16::from_le_bytes(s.try_into().unwrap_or([0; 2]))
    } else {
        u16::from_be_bytes(s.try_into().unwrap_or([0; 2]))
    }
}
fn rd32(b: &[u8], off: usize, le: bool) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    let s = &b[off..off + 4];
    if le {
        u32::from_le_bytes(s.try_into().unwrap_or([0; 4]))
    } else {
        u32::from_be_bytes(s.try_into().unwrap_or([0; 4]))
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

pub struct CoffLoader;
pub struct EcoffLoader;

/// BigObj `ClassID` (`ANON_OBJECT_HEADER_BIGOBJ`, PE/COFF spec):
/// GUID {D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8} in on-disk LE field order.
pub(crate) const BIGOBJ_CLASS_ID: [u8; 16] = [
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
];
const BIGOBJ_HEADER_LEN: usize = 56;

/// BigObj shares Sig1=0/Sig2=0xFFFF with import objects (and other
/// ANON_OBJECT_HEADER_V2/V3 payloads), and its Version (2) overlaps
/// import-object versions, so neither field alone discriminates:
/// the ClassID GUID at offset 12, plus Version >= 2, does.
pub(crate) fn is_bigobj(bytes: &[u8]) -> bool {
    bytes.len() >= BIGOBJ_HEADER_LEN
        && rd16(bytes, 0, true) == 0
        && rd16(bytes, 2, true) == 0xFFFF
        && rd16(bytes, 4, true) >= 2
        && bytes[12..28] == BIGOBJ_CLASS_ID
}

const COFF_MACHINES: [u16; 27] = [
    0x8664, 0xaa64, 0x014c, 0x0200, 0x01c0, 0x01c2, 0x01c4, 0x0166, 0x0169, 0x0184, 0x01a6, 0x01f0,
    0x01f1, 0x5032, 0x5064, 0x5128, 0x0162, 0x0168, 0x0366, 0x0160, 0x0266, 0x0466, 0x0284, 0x0520,
    0x6232, 0x6264, 0x00a0,
];

impl BinaryFormat for CoffLoader {
    fn id(&self) -> &'static str {
        "coff"
    }
    fn name(&self) -> &'static str {
        "COFF"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        if is_bigobj(bytes) {
            // u32 NumberOfSections at 44; the section table must fit.
            let nsec = rd32(bytes, 44, true) as usize;
            return nsec > 0
                && BIGOBJ_HEADER_LEN
                    .checked_add(nsec.saturating_mul(40))
                    .is_some_and(|end| end <= bytes.len());
        }
        if bytes.len() < 20 || bytes.starts_with(b"MZ") || bytes.starts_with(b"\x7fELF") {
            return false;
        }
        let machine = rd16(bytes, 0, true);
        if !COFF_MACHINES.contains(&machine) {
            return false;
        }
        let nsec = rd16(bytes, 2, true);
        let opt = rd16(bytes, 16, true);
        (1..=96).contains(&nsec) && bytes.len() >= 20 + opt as usize + nsec as usize * 40
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let le = true;
        // BigObj: 56-byte ANON_OBJECT_HEADER_BIGOBJ, u32 section/symbol
        // counts at 44/48/52, no optional header, 20-byte symbols with
        // a 32-bit SectionNumber. Classic COFF: 20-byte header, 18-byte
        // symbols. Sections and the string table follow as in COFF.
        let bigobj = is_bigobj(bytes);
        let (machine, nsec, symptr, nsyms, opthdr, header_len, sym_size) = if bigobj {
            (
                rd16(bytes, 6, le),
                rd32(bytes, 44, le) as usize,
                rd32(bytes, 48, le) as usize,
                rd32(bytes, 52, le) as usize,
                0usize,
                BIGOBJ_HEADER_LEN,
                20usize,
            )
        } else {
            (
                rd16(bytes, 0, le),
                rd16(bytes, 2, le) as usize,
                rd32(bytes, 8, le) as usize,
                rd32(bytes, 12, le) as usize,
                rd16(bytes, 16, le) as usize,
                20usize,
                18usize,
            )
        };
        let (isa, known_arch) = match machine {
            0x8664 => ("x86_64", "MetaPC (x86-64)"),
            0xaa64 => ("aarch64", "ARM AArch64"),
            0x014c => ("i386", "Intel 80386"),
            0x01c0 | 0x01c2 | 0x01c4 => ("aarch32", "ARM (Windows)"),
            0x5032 => ("rv32", "RISC-V 32"),
            0x5064 => ("rv64", "RISC-V 64"),
            // No RISC-V 128 decoder; decode as rv64.
            0x5128 => ("rv64", "RISC-V 128 (decoded as RISC-V 64)"),
            0x01f0 | 0x01f1 => ("ppc32", "PowerPC 32"),
            // MIPS little-endian: R3000/R4000/R10000/WCE-MIPSv2/FPU variants.
            0x0162 | 0x0166 | 0x0168 | 0x0169 | 0x0366 => ("mips", "MIPS"),
            0x0160 => ("mipsbe", "MIPS (big-endian)"),
            0x0266 | 0x0466 => ("mips16", "MIPS16"),
            0x0184 | 0x0284 => ("alpha", "Alpha"),
            0x0200 => ("ia64", "Intel IA-64"),
            0x01a6 => ("sh4", "SuperH4"),
            0x0520 => ("tricore", "TriCore"),
            0x6232 => ("loongarch32", "LoongArch32"),
            0x6264 => ("loongarch64", "LoongArch64"),
            // TI COFF (not a Windows PE machine; rizin/Ghidra COFF tables).
            0x00a0 => ("msp430", "TI MSP430"),
            _ => ("x86_64", "unknown machine"),
        };
        let arch = if known_arch == "unknown machine" {
            format!("unknown machine 0x{machine:04x}")
        } else {
            known_arch.to_string()
        };
        let mut db = Database::new(&title_of(&path, "COFF"), &arch);
        db.path = path;
        db.isa = isa.to_string();
        db.format = self.id().to_string();
        if arch.starts_with("unknown machine") {
            db.load_messages.push(format!(
                "[COFF] unknown machine 0x{machine:04x}; decoded as x86-64 (may be wrong)"
            ));
        }
        if bigobj {
            db.load_messages.push(format!(
                "[COFF] bigobj object: {nsec} sections, {nsyms} symbols (32-bit counts)"
            ));
        }

        // Optional PE-style header carries the entry point when present.
        let opt_off = 20;
        let image_base: u64 = if opthdr >= 32 {
            match rd16(bytes, opt_off, le) {
                0x20b => {
                    rd32(bytes, opt_off + 24, le) as u64
                        | ((rd32(bytes, opt_off + 28, le) as u64) << 32)
                }
                0x10b => rd32(bytes, opt_off + 28, le) as u64,
                _ => 0,
            }
        } else {
            0
        };
        let entry_rva: u64 = if opthdr >= 20 {
            rd32(bytes, opt_off + 16, le) as u64
        } else {
            0
        };

        let sec_off = header_len + opthdr;
        let mut sec_addr: Vec<u64> = Vec::new();
        let mut sec_vaddr: Vec<u64> = Vec::new();
        for i in 0..nsec {
            let base = sec_off + i * 40;
            if base + 40 > bytes.len() {
                break;
            }
            let name = name8(bytes, base);
            let vsize = rd32(bytes, base + 8, le) as u64;
            let vaddr = rd32(bytes, base + 12, le) as u64;
            let rawsize = rd32(bytes, base + 16, le) as u64;
            let rawptr = rd32(bytes, base + 20, le) as u64;
            let chars = rd32(bytes, base + 36, le);
            let addr = if vaddr != 0 {
                image_base + vaddr
            } else {
                0x400000 + (i as u64) * 0x10000
            };
            sec_addr.push(addr);
            sec_vaddr.push(vaddr);
            let data = bytes
                .get(rawptr as usize..(rawptr + rawsize) as usize)
                .map(|s| s.to_vec())
                .unwrap_or_default();
            let mut data = data;
            if (vsize as usize) > data.len() && vsize > 0 {
                let want = (vsize as usize).min(data.len() + MAX_ZERO_PAD_BYTES);
                data.resize(want, 0);
            }
            db.segments.push(segment(
                &name,
                addr,
                data,
                rawptr,
                chars & 0x20 != 0 || name == ".text",
                chars & 0x80 != 0,
            ));
        }
        if entry_rva != 0 {
            db.entry = image_base + entry_rva;
        }

        // Symbol table + string table.
        let strtab_off = symptr.saturating_add(nsyms.saturating_mul(sym_size));
        let str_at = |off: u32| -> String {
            if off == 0 {
                return String::new();
            }
            match bytes.get(strtab_off + off as usize..) {
                Some(s) => {
                    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                    String::from_utf8_lossy(&s[..end]).into_owned()
                }
                None => String::new(),
            }
        };
        let isa_dec = crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
        let mut i = 0usize;
        let mut candidates: Vec<(u64, String)> = Vec::new();
        while i < nsyms {
            let base = symptr.saturating_add(i.saturating_mul(sym_size));
            if base + sym_size > bytes.len() {
                break;
            }
            let first4 = rd32(bytes, base, le);
            let name = if first4 == 0 {
                str_at(rd32(bytes, base + 4, le))
            } else {
                name8(bytes, base)
            };
            let value = rd32(bytes, base + 8, le) as u64;
            // BigObj widens SectionNumber to 32 bits (symbol is 20 bytes).
            let (sect, typ, storage, naux) = if bigobj {
                (
                    rd32(bytes, base + 12, le) as i32,
                    rd16(bytes, base + 16, le),
                    bytes[base + 18],
                    bytes[base + 19] as usize,
                )
            } else {
                (
                    rd16(bytes, base + 12, le) as i16 as i32,
                    rd16(bytes, base + 14, le),
                    bytes[base + 16],
                    bytes[base + 17] as usize,
                )
            };
            let is_func = (typ >> 4) & 0xf == 2 || typ & 0xf == 2;
            if storage == 2 && !name.is_empty() {
                if sect > 0 && (sect as usize) <= sec_addr.len() {
                    let si = (sect - 1) as usize;
                    let addr = if sec_vaddr[si] != 0 && value >= sec_vaddr[si] {
                        image_base + value
                    } else {
                        sec_addr[si] + value
                    };
                    if is_func {
                        candidates.push((addr, name.clone()));
                    }
                } else if sect == 0 {
                    db.imports.push(Import {
                        name: name.clone(),
                        addr: None,
                    });
                }
            }
            i += 1 + naux;
        }
        candidates.sort();
        candidates.dedup();
        for (j, (addr, name)) in candidates.iter().enumerate() {
            let seg_end = db
                .segments
                .iter()
                .find(|s| s.contains(*addr))
                .map(|s| s.end())
                .unwrap_or(*addr);
            let next = candidates.get(j + 1).map(|c| c.0).unwrap_or(seg_end);
            let want = (next.min(seg_end).saturating_sub(*addr)).min(0x10000) as usize;
            if want < 2 {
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
            if db.entry == 0 && (name == "main" || name == "_start" || name == "start") {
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
        detect_coff_compiler(&mut db, bytes, machine);
        db.calling_convention = Some(coff_calling_convention(machine).to_string());
        Ok(db)
    }
}

fn coff_calling_convention(machine: u16) -> &'static str {
    match machine {
        0x8664 => "Microsoft x64",
        0xaa64 => "Windows ARM64 (AAPCS64)",
        0x014c => "x86 cdecl/fastcall (Windows)",
        0x01c0 | 0x01c2 | 0x01c4 => "Windows ARM (AAPCS)",
        0x0166 | 0x0169 => "MIPS o32 (heuristic)",
        0x0184 => "Alpha (Windows NT)",
        _ => "unknown",
    }
}

fn detect_coff_compiler(db: &mut Database, bytes: &[u8], _machine: u16) {
    // Scan ASCII strings from bytes (includes .comment/.drectve content).
    let limit = bytes.len().min(2 * 1024 * 1024);
    let mut hay = String::new();
    let mut cur = Vec::new();
    for &b in &bytes[..limit] {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
            if cur.len() > 256 {
                if let Ok(s) = std::str::from_utf8(&cur) {
                    hay.push_str(s);
                    hay.push('\n');
                }
                cur.clear();
            }
        } else {
            if cur.len() >= 4
                && let Ok(s) = std::str::from_utf8(&cur)
            {
                hay.push_str(s);
                hay.push('\n');
            }
            cur.clear();
        }
    }
    if cur.len() >= 4
        && let Ok(s) = std::str::from_utf8(&cur)
    {
        hay.push_str(s);
        hay.push('\n');
    }
    let lower = hay.to_lowercase();

    // Symbol-name hints.
    let mut has_msvc_sym = false;
    let mut has_gcc_sym = false;
    for imp in &db.imports {
        let n = imp.name.as_str();
        if n.contains("__mingw") || n.starts_with("__GNUC") {
            has_gcc_sym = true;
        }
        if n.starts_with("__imp_") || n.contains("MSVCR") || n.contains("VCRUNTIME") {
            has_msvc_sym = true;
        }
    }
    for f in &db.functions {
        let n = f.name.as_str();
        if n.contains("__mingw") {
            has_gcc_sym = true;
        }
        if n.starts_with("??") || n.contains("@@") {
            has_msvc_sym = true;
        }
    }

    let mut compiler = if hay.contains("clang version") {
        hay.lines()
            .find(|l| l.contains("clang version"))
            .map(|l| l.split('(').next().unwrap_or(l).trim().to_string())
    } else if lower.contains("rustc") {
        hay.lines()
            .find(|l| l.to_lowercase().contains("rustc"))
            .map(|l| l.trim().to_string())
    } else if hay.contains("GCC:")
        || lower.contains("mingw")
        || lower.contains("gnu c")
        || has_gcc_sym
    {
        if let Some(line) = hay.lines().find(|l| l.contains("GCC:")) {
            let rest = line.split("GCC:").nth(1).unwrap_or("").trim();
            let ver = rest.split_whitespace().next_back().unwrap_or("");
            if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                Some(format!("GCC {ver}"))
            } else {
                Some("GCC".to_string())
            }
        } else {
            Some("GCC/MinGW".to_string())
        }
    } else if lower.contains("microsoft")
        || lower.contains("msvc")
        || lower.contains("/defaultlib:")
        || has_msvc_sym
    {
        Some("MSVC".to_string())
    } else {
        None
    };
    if compiler.is_none() {
        // Weak whole-binary string signatures, shared with ELF/PE:
        // only when the banner/symbol signals above found nothing.
        let texts: Vec<String> = hay
            .lines()
            .filter(|l| l.len() >= 6)
            .map(|l| l.to_string())
            .collect();
        if let Some(sig) = super::compiler_from_string_signatures(&texts) {
            db.load_messages
                .push(format!("[COFF] compiler from string signature: {sig}"));
            compiler = Some(sig);
        }
    }
    db.compiler = compiler;

    let banners: Vec<String> = hay.lines().map(|l| l.to_string()).collect();
    let sections: Vec<String> = db
        .segments
        .iter()
        .map(|s| s.name.as_str().to_string())
        .collect();
    let msvc_link = has_msvc_sym
        || db
            .compiler
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains("microsoft") || c.contains("MSVC"));
    db.assembler = super::assembler::identify_assembler(&super::assembler::AssemblerEvidence {
        banners: &banners,
        sections: &sections,
        rich_products: &[],
        compiler: db.compiler.as_deref(),
        isa: &db.isa,
        msvc_link,
    });
}

const ECOFF_MAGICS_LE: [u16; 5] = [0x0162, 0x0166, 0x0142, 0x0180, 0x0169];
const ECOFF_MAGICS_BE: [u16; 5] = [0x0160, 0x0163, 0x0140, 0x0183, 0x0185];

fn ecoff_endian(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 2 {
        return None;
    }
    let le = u16::from_le_bytes([bytes[0], bytes[1]]);
    let be = u16::from_be_bytes([bytes[0], bytes[1]]);
    if ECOFF_MAGICS_LE.contains(&le) {
        Some(true)
    } else if ECOFF_MAGICS_BE.contains(&be) {
        Some(false)
    } else {
        None
    }
}

impl BinaryFormat for EcoffLoader {
    fn id(&self) -> &'static str {
        "ecoff"
    }
    fn name(&self) -> &'static str {
        "ECOFF"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        ecoff_endian(bytes).is_some()
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let le = ecoff_endian(bytes).ok_or("not ECOFF")?;
        let magic = rd16(bytes, 0, le);
        let nscns = rd16(bytes, 2, le) as usize;
        let opthdr = rd16(bytes, 16, le) as usize;
        // AOUTHDR at 20: magic i16, vstamp i16, tsize, dsize, bsize,
        // entry, text_start, data_start, bss_start (u32 each).
        let entry = rd32(bytes, 20 + 16, le) as u64;
        let (isa, arch) = match magic {
            0x0162 | 0x0166 | 0x0142 | 0x0169 => {
                if le {
                    ("mips", "MIPS (little-endian)")
                } else {
                    ("mips", "MIPS")
                }
            }
            0x0160 | 0x0163 | 0x0140 => ("mipsbe", "MIPS (big-endian)"),
            0x0183 | 0x0185 => ("alpha", "Alpha"),
            _ => ("mips", "MIPS"),
        };
        let mut db = Database::new(&title_of(&path, "ECOFF"), arch);
        db.path = path;
        db.isa = isa.to_string();
        db.format = self.id().to_string();
        db.entry = entry;

        let sec_off = 20 + opthdr;
        for i in 0..nscns {
            let base = sec_off + i * 40;
            if base + 40 > bytes.len() {
                break;
            }
            let name = name8(bytes, base);
            let paddr = rd32(bytes, base + 8, le) as u64;
            let vaddr = rd32(bytes, base + 12, le) as u64;
            let size = rd32(bytes, base + 16, le) as u64;
            let scnptr = rd32(bytes, base + 20, le) as u64;
            let flags = rd32(bytes, base + 36, le);
            let addr = if vaddr != 0 { vaddr } else { paddr };
            let data = bytes
                .get(scnptr as usize..(scnptr + size) as usize)
                .map(|s| s.to_vec())
                .unwrap_or_default();
            db.segments.push(segment(
                &name,
                addr,
                data,
                scnptr,
                name == ".text" || flags & 0x40 != 0,
                flags & 0x80 != 0,
            ));
        }
        // Entry function; branch discovery in finalize finds the rest.
        if entry != 0 {
            let isa_dec = crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
            if let Some(seg) = db.segments.iter().find(|s| s.contains(entry)) {
                let want = (seg.end() - entry).min(0x8000) as usize;
                let code = db.bytes_at(entry, want);
                let instructions = isa_dec.sweep(&code, entry);
                if !instructions.is_empty() {
                    let end = instructions
                        .last()
                        .map(|x| x.addr + x.bytes.len() as u64)
                        .unwrap_or(entry);
                    db.functions.push(Function {
                        addr: entry,
                        end,
                        name: "_start".to_string(),
                        instructions,
                        pseudo: Vec::new(),
                        prototype: String::new(),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
            }
        }
        db.calling_convention = Some(
            match db.isa.as_str() {
                "mips" | "mipsbe" => "MIPS o32 (heuristic)",
                "alpha" => "Alpha calling convention",
                _ => "unknown",
            }
            .to_string(),
        );
        Ok(db)
    }
}
