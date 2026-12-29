//! Borland Turbo Pascal 16-bit .EXE loader (MZ image linked by TPC/BPC).
//!
//! Turbo Pascal's built-in linker writes a standard MZ header, not a private
//! magic at `e_cparhdr * 16`: that offset holds typed constants (starting with
//! the `OverlayCodeList` and `OverlayHeapSize` words), and `InitCS` is always
//! 0 while `InitIP` is the offset of the main program's entry inside the code
//! segment (reversed TP 7 compiler source, turbopascal.org,
//! "Creating Executable File" / "Linking Modules and Creating EXE File").
//! Detection therefore uses structural MZ constraints plus two independent
//! Turbo Pascal markers documented by Detect It Easy
//! (`db/MSDOS/compiler_Borland_Pascal.4.sg`) and Exhume
//! (`profiles/turbo-pascal/linker.md`): the `9A off16 seg16` far-call unit
//! initialization chain at CS:IP, and the Borland RTL banner
//! "Runtime error " / "Portions Copyright (c) 1983,.. Borland".
//!
//! Code/data/bss sizes are derived from the MZ load-module size, the maximum
//! segment value in the relocation table (`DataSegment`, to which typed
//! constant relocations point), and `InitSS:InitSP` (first free segment and
//! stack size in bytes). They are not direct header fields and are labelled
//! as derived in the load messages.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

const MAX_HEADER_PARAS: u16 = 0x1000;
const MAX_SCAN_BYTES: usize = 64 * 1024;
const MAX_RELOCATIONS: usize = 4096;
const INIT_CHAIN_BYTES: usize = 64;
const MAX_INIT_CALLS: usize = 16;
const FBOV_MAGIC: &[u8] = b"FBOV";
const TP_RUNTIME_ERROR: &[u8] = b"Runtime error ";
const TP_COPYRIGHT: &[u8] = b"Portions Copyright (c) 1983,";
const MAX_STACK_BYTES: usize = 0x10000;
const MAX_ENTRY_SWEEP: usize = 0x400;

pub struct TpExeLoader;

#[derive(Clone, Copy, Debug)]
struct MzHeader {
    reloc_count: u16,
    reloc_off: u16,
    ss: u16,
    sp: u16,
    ip: u16,
    cs: u16,
    min_alloc: u16,
    max_alloc: u16,
    header_bytes: usize,
    module_bytes: usize,
}

fn u16le(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}

fn parse_mz(bytes: &[u8]) -> Option<MzHeader> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let header_paras = u16le(bytes, 0x08)?;
    if !(2..=MAX_HEADER_PARAS).contains(&header_paras) {
        return None;
    }
    let header_bytes = header_paras as usize * 16;
    if header_bytes > bytes.len() {
        return None;
    }
    let reloc_count = u16le(bytes, 0x06)?;
    let reloc_off = u16le(bytes, 0x18)?;
    if reloc_off < 0x1C
        || reloc_count as usize > MAX_RELOCATIONS
        || reloc_off
            .checked_add(reloc_count.checked_mul(4)?)
            .map_or(true, |end| end as usize > header_bytes)
    {
        return None;
    }
    let pages = u16le(bytes, 0x04)?;
    let last_page_bytes = u16le(bytes, 0x02)?;
    let module = (pages as usize)
        .checked_mul(512)?
        .checked_sub(if last_page_bytes == 0 {
            0
        } else {
            512 - last_page_bytes as usize
        })?;
    Some(MzHeader {
        reloc_count,
        reloc_off,
        ss: u16le(bytes, 0x0E)?,
        sp: u16le(bytes, 0x10)?,
        ip: u16le(bytes, 0x14)?,
        cs: u16le(bytes, 0x16)?,
        min_alloc: u16le(bytes, 0x0A)?,
        max_alloc: u16le(bytes, 0x0C)?,
        header_bytes,
        module_bytes: module.min(bytes.len()),
    })
}

/// Reject MZ containers owned by NE/LE/LX/PE loaders before claiming TP.
fn is_foreign_mz(bytes: &[u8]) -> bool {
    let Some(pe_off) = u16le(bytes, 0x3C) else {
        return false;
    };
    if pe_off < 0x40 {
        return false;
    }
    let off = pe_off as usize;
    matches!(bytes.get(off..off + 2), Some(b"NE" | b"LE" | b"LX"))
        || bytes.get(off..off + 4) == Some(b"PE\0\0")
}

/// Count consecutive `9A off16 seg16` far calls at CS:IP: the unit
/// initialization chain TPC emits before the main program body
/// (Exhume profiles/turbo-pascal/linker.md, DIE compareEP("9A########...")).
fn tp_init_chain(bytes: &[u8], entry_off: usize, max_seg: u16) -> usize {
    let end = bytes.len().min(entry_off.saturating_add(INIT_CHAIN_BYTES));
    let Some(slice) = bytes.get(entry_off..end) else {
        return 0;
    };
    let mut count = 0usize;
    let mut pos = 0usize;
    while count < MAX_INIT_CALLS && pos + 5 <= slice.len() && slice[pos] == 0x9A {
        let seg = u16le(slice, pos + 3).unwrap_or(0);
        if seg == 0 || (max_seg != 0 && seg > max_seg.saturating_add(0x100)) {
            break;
        }
        count += 1;
        pos += 5;
    }
    count
}

fn contains_window(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Borland RTL banner: "Runtime error " followed by "Portions Copyright
/// (c) 1983,9[0/2] Borland" in the same data segment (DIE rules).
fn has_tp_runtime_banner(bytes: &[u8]) -> Option<&'static str> {
    let limit = bytes.len().min(MAX_SCAN_BYTES);
    let hay = &bytes[..limit];
    if !contains_window(hay, TP_RUNTIME_ERROR) {
        return None;
    }
    let Some(pos) = hay
        .windows(TP_COPYRIGHT.len())
        .position(|w| w == TP_COPYRIGHT)
    else {
        return None;
    };
    let tail = &hay[pos..hay.len().min(pos + 64)];
    if !tail.windows(b" Borland".len()).any(|w| w == b" Borland") {
        return None;
    }
    if contains_window(tail, b"1983,92") {
        Some("7.0")
    } else if contains_window(tail, b"1983,90") {
        Some("6.0")
    } else {
        None
    }
}

fn tp_markers(bytes: &[u8], mz: &MzHeader) -> Option<Option<&'static str>> {
    if mz.cs != 0 {
        return None;
    }
    let entry_off = mz.header_bytes.checked_add(mz.ip as usize)?;
    if entry_off + 5 > mz.module_bytes {
        return None;
    }
    if tp_init_chain(bytes, entry_off, mz.ss) >= 2 {
        return Some(None);
    }
    has_tp_runtime_banner(bytes).map(Some)
}

/// Maximum segment value in the MZ relocation table. TPC writes
/// `Segment := DataSegment` for typed-constant relocations, so when such a
/// relocation exists this is exactly the paragraph offset of the data
/// segment from the load start; otherwise it is a lower bound.
fn max_reloc_segment(bytes: &[u8], mz: &MzHeader) -> Option<u16> {
    let mut max_seg = 0u16;
    for i in 0..mz.reloc_count as usize {
        let off = mz.reloc_off as usize + i * 4;
        let seg = u16le(bytes, off + 2)?;
        max_seg = max_seg.max(seg);
    }
    (max_seg > 0).then_some(max_seg)
}

impl BinaryFormat for TpExeLoader {
    fn id(&self) -> &'static str {
        "tp_exe"
    }
    fn name(&self) -> &'static str {
        "Turbo Pascal EXE (16-bit DOS)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        let Some(mz) = parse_mz(bytes) else {
            return false;
        };
        !is_foreign_mz(bytes) && tp_markers(bytes, &mz).is_some()
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let mz = parse_mz(bytes).ok_or("not MZ: not a Turbo Pascal EXE")?;
        if is_foreign_mz(bytes) {
            return Err("MZ image belongs to NE/LE/LX/PE, not Turbo Pascal".into());
        }
        let banner_version = tp_markers(bytes, &mz)
            .ok_or("MZ image lacks Turbo Pascal entry chain and RTL banner")?;
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.exe".into());
        let mut db = Database::new(&title, "Intel 8086 (Turbo Pascal)");
        db.path = path;
        db.format = "tp_exe".to_string();
        db.isa = "i8086".to_string();
        db.compiler = Some(match banner_version {
            Some("7.0") => "Borland Turbo Pascal 7.0".to_string(),
            Some("6.0") => "Borland Turbo Pascal 6.0".to_string(),
            _ => "Borland Turbo Pascal (16-bit)".to_string(),
        });
        db.entry = mz.header_bytes as u64 + mz.ip as u64;

        let hdr_end = mz.header_bytes;
        let module_end = mz.module_bytes;
        let reloc_max = max_reloc_segment(bytes, &mz);
        let code_bytes = reloc_max
            .map(|s| s as usize * 16)
            .filter(|&c| c > 0 && c < module_end);
        let data_start = hdr_end + code_bytes.unwrap_or(0);
        let init_data_bytes = module_end.saturating_sub(hdr_end + code_bytes.unwrap_or(0));
        let ss_bytes = mz.ss as usize * 16;
        let bss_bytes = ss_bytes.saturating_sub(module_end);

        db.segments.push(segment(
            "MZ_HEADER",
            0,
            bytes[..hdr_end].to_vec(),
            0,
            false,
            false,
        ));
        if let Some(code) = code_bytes {
            let code_end = (hdr_end + code).min(bytes.len());
            db.segments.push(segment(
                "CODE",
                hdr_end as u64,
                bytes[hdr_end..code_end].to_vec(),
                hdr_end as u64,
                true,
                false,
            ));
            if init_data_bytes > 0 {
                let data_end = (data_start + init_data_bytes).min(bytes.len());
                if data_end > data_start {
                    db.segments.push(segment(
                        "DATA",
                        data_start as u64,
                        bytes[data_start..data_end].to_vec(),
                        data_start as u64,
                        false,
                        true,
                    ));
                }
            }
        } else {
            db.segments.push(segment(
                "LOAD_MODULE",
                hdr_end as u64,
                bytes[hdr_end..module_end].to_vec(),
                hdr_end as u64,
                true,
                false,
            ));
        }
        if bss_bytes > 0 {
            db.segments.push(segment(
                "BSS",
                hdr_end as u64 + module_end as u64,
                vec![0u8; bss_bytes.min(MAX_STACK_BYTES)],
                module_end as u64,
                false,
                true,
            ));
        }
        let stack_len = (mz.sp as usize).min(MAX_STACK_BYTES);
        if stack_len > 0 {
            db.segments.push(segment(
                "STACK",
                hdr_end as u64 + ss_bytes as u64,
                vec![0u8; stack_len],
                module_end as u64,
                false,
                true,
            ));
        }

        db.strings = super::scan_ascii_strings(bytes, 0, bytes.len().min(4 * 1024 * 1024), 2000);
        let sweep_end = (db.entry as usize + MAX_ENTRY_SWEEP).min(bytes.len());
        let instructions = crate::isa::i8086::sweep(&bytes[db.entry as usize..sweep_end], db.entry);
        db.functions.push(Function {
            addr: db.entry,
            end: db.entry + instructions.last().map_or(5, |i| i.bytes.len() as u64),
            name: "start".into(),
            instructions,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });

        db.load_messages.push(format!(
            "[Turbo Pascal] EXE: MZ header {} bytes, entry CS:IP={:04X}:{:04X} (flat 0x{:X}), {} relocations @ 0x{:X}.",
            hdr_end,
            mz.cs,
            mz.ip,
            db.entry,
            mz.reloc_count,
            mz.reloc_off
        ));
        match code_bytes {
            Some(code) => db.load_messages.push(format!(
                "[Turbo Pascal] derived from MZ load module ({} bytes) and relocation segments: code {} bytes, initialized data {} bytes, BSS {} bytes; initial stack SS:SP={:04X}:{:04X} ({} bytes); min/max alloc {:04X}/{:04X} paragraphs.",
                module_end,
                code,
                init_data_bytes,
                bss_bytes,
                mz.ss,
                mz.sp,
                mz.sp,
                mz.min_alloc,
                mz.max_alloc
            )),
            None => db.load_messages.push(format!(
                "[Turbo Pascal] no relocation table: code/data split not recoverable; MZ load module {} bytes, initial stack SS:SP={:04X}:{:04X} ({} bytes), BSS {} bytes, min/max alloc {:04X}/{:04X} paragraphs.",
                module_end,
                mz.ss,
                mz.sp,
                mz.sp,
                bss_bytes,
                mz.min_alloc,
                mz.max_alloc
            )),
        }
        if let Some(off) = (module_end..module_end.saturating_add(16))
            .find(|&o| bytes.get(o..o + 4) == Some(FBOV_MAGIC))
        {
            db.load_messages.push(format!(
                "[Turbo Pascal] FBOV overlay stream at 0x{off:X} (overlay contents not parsed)."
            ));
        }
        if let Some(ver) = banner_version {
            db.load_messages.push(format!(
                "[Turbo Pascal] Borland RTL copyright banner matches {ver}."
            ));
        }
        Ok(db)
    }
}
