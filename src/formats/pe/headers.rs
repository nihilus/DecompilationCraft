//! DOS/COFF/optional headers, sections, data directories and the
//! shared little-endian readers.

use crate::formats::segment;
use crate::model::{Database, Segment};

/// Cap on zero-padding past a section's raw data when VirtualSize
/// exceeds it: a hostile VirtualSize must not force a multi-GiB
/// allocation (the xcoff/te loaders cap the same way).
const MAX_ZERO_PAD_BYTES: usize = 16 * 1024 * 1024;
pub(super) fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
pub(super) fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
pub(super) fn rd64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
pub(super) fn cstr(b: &[u8], off: usize) -> String {
    match b.get(off..) {
        Some(s) => {
            let end = s.iter().position(|&x| x == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        }
        None => String::new(),
    }
}

// IMAGE_FILE_MACHINE_* values (winnt.h). Unknown machines fall back to
// x86-64 decoding; `load` reports that instead of silently defaulting.
pub(super) fn isa_for_machine(machine: u16) -> (&'static str, &'static str) {
    match machine {
        0x8664 => ("x86_64", "MetaPC (x86-64)"),
        0x014c => ("i386", "Intel 80386"),
        0x01c0 | 0x01c2 | 0x01c4 => ("aarch32", "ARM (Windows)"),
        0xaa64 => ("aarch64", "ARM AArch64"),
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
        _ => ("x86_64", "unknown machine"),
    }
}

/// Parse the optional COFF symbol table (`PointerToSymbolTable` /
/// `NumberOfSymbols` in the COFF header): 18-byte entries, each followed
/// by `NumberOfAuxSymbols` auxiliary entries that are skipped, with the
/// string table immediately after the last entry. At most 200_000 entries
/// are parsed; out-of-file offsets yield no (further) symbols.
pub(super) fn parse_coff_symbols(bytes: &[u8], coff: usize) -> Vec<CoffSymbol> {
    let sym_ptr = rd32(bytes, coff + 8).unwrap_or(0) as usize;
    let n_raw = rd32(bytes, coff + 12).unwrap_or(0) as usize;
    if sym_ptr == 0 || n_raw == 0 {
        return Vec::new();
    }
    // The string table follows all `n_raw` entries, capped or not.
    let Some(strtab) = n_raw.checked_mul(18).and_then(|n| sym_ptr.checked_add(n)) else {
        return Vec::new();
    };
    let limit = n_raw.min(200_000);
    let mut symbols = Vec::new();
    let mut si = 0usize;
    while si < limit {
        let base = match si.checked_mul(18).and_then(|o| sym_ptr.checked_add(o)) {
            Some(v) => v,
            None => break,
        };
        let Some(end) = base.checked_add(18) else {
            break;
        };
        let Some(entry) = bytes.get(base..end) else {
            break;
        };
        let naux = entry[17] as usize;
        let name = if rd32(bytes, base).unwrap_or(0) == 0 {
            let off = rd32(bytes, base + 4).unwrap_or(0) as usize;
            match strtab.checked_add(off) {
                Some(at) if off != 0 => cstr(bytes, at),
                _ => String::new(),
            }
        } else {
            String::from_utf8_lossy(&entry[..8])
                .trim_end_matches('\0')
                .to_string()
        };
        if !name.is_empty() {
            symbols.push(CoffSymbol {
                name,
                value: rd32(bytes, base + 8).unwrap_or(0) as u64,
                section: rd16(bytes, base + 12).unwrap_or(0) as i16,
                storage_class: entry[16],
            });
        }
        si = match si.checked_add(1 + naux) {
            Some(v) => v,
            None => break,
        };
    }
    symbols
}

/// One COFF symbol-table entry; auxiliary entries are skipped by the parser.
pub(super) struct CoffSymbol {
    pub(super) name: String,
    pub(super) value: u64,
    pub(super) section: i16,
    pub(super) storage_class: u8,
}

#[derive(Clone)]
pub(super) struct Sec {
    pub(super) va: u64,
    pub(super) vsize: u64,
    pub(super) raw_ptr: u64,
    pub(super) raw_size: u64,
    chars: u32,
}

pub(super) struct PeInfo {
    pub(super) coff: usize,
    pub(super) machine: u16,
    pub(super) plus: bool,
    pub(super) image_base: u64,
    pub(super) entry_rva: u64,
    dirs_off: usize,
    ndirs: u32,
    pub(super) secs: Vec<Sec>,
}

impl PeInfo {
    pub(super) fn rva_to_off(&self, rva: u64) -> Option<usize> {
        for s in &self.secs {
            if rva >= s.va && rva < s.va + s.vsize.max(s.raw_size) {
                return Some((s.raw_ptr + (rva - s.va)) as usize);
            }
        }
        None
    }

    pub(super) fn dir(&self, bytes: &[u8], idx: u32) -> (u64, u64) {
        if idx >= self.ndirs {
            return (0, 0);
        }
        let at = self.dirs_off + idx as usize * 8;
        (
            rd32(bytes, at).unwrap_or(0) as u64,
            rd32(bytes, at + 4).unwrap_or(0) as u64,
        )
    }
}

pub(super) struct ParsedPe {
    pub(super) info: PeInfo,
    pub(super) segments: Vec<Segment>,
}

pub(super) fn parse_pe(bytes: &[u8]) -> Result<ParsedPe, String> {
    let pe = rd32(bytes, 0x3c).ok_or("bad DOS header")? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("not a PE file".to_string());
    }
    let coff = pe + 4;
    let machine = rd16(bytes, coff).ok_or("short COFF header")?;
    let nsections = rd16(bytes, coff + 2).unwrap_or(0) as usize;
    let opt_size = rd16(bytes, coff + 16).unwrap_or(0) as usize;
    let opt = coff + 20;
    let magic = rd16(bytes, opt).unwrap_or(0);
    let plus = magic == 0x20b;
    let (image_base, entry_rva, dirs_off, ndirs) = if plus {
        (
            rd64(bytes, opt + 24).unwrap_or(0),
            rd32(bytes, opt + 16).unwrap_or(0) as u64,
            opt + 112,
            rd32(bytes, opt + 108).unwrap_or(16),
        )
    } else {
        (
            rd32(bytes, opt + 28).unwrap_or(0) as u64,
            rd32(bytes, opt + 16).unwrap_or(0) as u64,
            opt + 96,
            rd32(bytes, opt + 92).unwrap_or(16),
        )
    };

    let sec_off = opt + opt_size;
    let mut secs: Vec<Sec> = Vec::new();
    let mut segments: Vec<Segment> = Vec::new();
    for i in 0..nsections {
        let base = sec_off + i * 40;
        let Some(name_bytes) = bytes.get(base..base + 8) else {
            continue;
        };
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();
        let vsize = rd32(bytes, base + 8).unwrap_or(0) as u64;
        let va = rd32(bytes, base + 12).unwrap_or(0) as u64;
        let raw_size = rd32(bytes, base + 16).unwrap_or(0) as u64;
        let raw_ptr = rd32(bytes, base + 20).unwrap_or(0) as u64;
        let chars = rd32(bytes, base + 36).unwrap_or(0);
        let data = bytes
            .get(raw_ptr as usize..(raw_ptr + raw_size) as usize)
            .map(|s| s.to_vec())
            .unwrap_or_default();
        let mut data = data;
        if (vsize as usize) > data.len() {
            let want = (vsize as usize).min(data.len() + MAX_ZERO_PAD_BYTES);
            data.resize(want, 0);
        }
        segments.push(segment(
            &name,
            image_base + va,
            data,
            raw_ptr,
            chars & 0x2000_0000 != 0,
            chars & 0x8000_0000 != 0,
        ));
        secs.push(Sec {
            va,
            vsize,
            raw_ptr,
            raw_size,
            chars,
        });
    }
    Ok(ParsedPe {
        info: PeInfo {
            coff,
            machine,
            plus,
            image_base,
            entry_rva,
            dirs_off,
            ndirs,
            secs,
        },
        segments,
    })
}

// COFF symbol table (optional in unstripped MinGW/MSVC PEs):
// publish every defined symbol as a data symbol so RTTI recovery
// (`rtti::apply`/`rtti_msvc::apply`, run after load) can find
// `_ZTI`/`_ZTV` objects. COFF `Value` is already an absolute VA
// in linked executables and an RVA in objects; use it as-is when
// it reaches `image_base`, otherwise add `image_base`.
pub(super) fn publish_coff_symbols(db: &mut Database, symbols: &[CoffSymbol], image_base: u64) {
    let mut seen = std::collections::HashSet::new();
    for sym in symbols {
        if sym.section <= 0 {
            continue;
        }
        let addr = if sym.value >= image_base {
            sym.value
        } else {
            image_base.wrapping_add(sym.value)
        };
        if seen.insert((addr, sym.name.clone())) {
            db.data_symbols.push((addr, sym.name.clone()));
        }
    }
}

pub(super) fn pe_calling_convention(machine: u16) -> &'static str {
    match machine {
        0x8664 => "Microsoft x64",
        0xaa64 => "Windows ARM64 (AAPCS64)",
        0x14c => "x86 cdecl/fastcall (Windows)",
        0x01c0 | 0x01c2 | 0x01c4 => "Windows ARM (AAPCS)",
        _ => "Windows (unknown ABI)",
    }
}
