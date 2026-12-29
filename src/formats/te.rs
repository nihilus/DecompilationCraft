//! Minimal UEFI Terse Executable (TE) loader: the PI-firmware image
//! form of a PE32/PE32+ file with its DOS/PE/COFF/optional headers
//! replaced by a 40-byte header. Sections become segments and the
//! entry point gets a swept `start` function (branch-target discovery
//! in `finalize` finds the rest); the base-relocation and debug data
//! directories carried in the header are not walked.
//!
//! Header layout (`EFI_TE_IMAGE_HEADER`, UEFI PI Specification
//! 1.10 §15.2.1; EDK2 `MdePkg/Include/IndustryStandard/PeImage.h`):
//! signature `VZ` (2 bytes, 0), Machine (2, 2), NumberOfSections
//! (1, 4), Subsystem (1, 5), StrippedSize (2, 6), AddressOfEntryPoint
//! (4, 8), BaseOfCode (4, 12), ImageBase (8, 16), DataDirectory[2]
//! (16, 24). There are no SectionAlignment/SizeOfImage fields -
//! those PE optional-header fields are dropped in TE, and bytes
//! 24..40 are the two data directories (0 = base relocations,
//! 1 = debug). The PE section table (40-byte headers, copied
//! verbatim from the original image by GenFw) follows at offset 40.
//!
//! StrippedSize is the number of bytes removed from the base of the
//! original image, not counting the TE header added in their place,
//! so a byte at pre-strip offset X sits at X - (StrippedSize - 40)
//! in the TE file (PI §15.2.1; EDK2 `BasePeCoff.c`:
//! `TeStrippedOffset = StrippedSize - sizeof(EFI_TE_IMAGE_HEADER)`,
//! `ImageRead(PointerToRawData - TeStrippedOffset)`). Section
//! VirtualAddress/PointerToRawData therefore still refer to the
//! pre-strip image: the effective file offset is
//! `PointerToRawData - StrippedSize + 40`. Virtual addresses are
//! `ImageBase + VirtualAddress` and the entry is
//! `ImageBase + AddressOfEntryPoint` (EDK2's loaded-address
//! arithmetic nets to the same: its image base is
//! `ImageBase + TeStrippedOffset` and the offset is subtracted
//! again when resolving a section/entry RVA).
//!
//! Status: RESEARCH (best-effort, see docs/ARCHITECTURE.md)

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct TeLoader;

pub const TE_HEADER_SIZE: usize = 40;
const SECTION_HEADER_SIZE: usize = 40;
/// Cap on materialised section bytes (raw data plus zero-fill to
/// VirtualSize); larger declared sections keep only this much.
const MAX_SECTION_BYTES: u64 = 64 * 1024 * 1024;

fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn rd64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

// IMAGE_FILE_MACHINE_* values, mirroring `pe.rs::isa_for_machine`
// (same id strings). Unknown machines fall back to x86-64 decoding;
// `detect` rejects them and `load` reports that instead of silently
// defaulting.
fn isa_for_machine(machine: u16) -> (&'static str, &'static str) {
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

fn title_of(path: &Option<PathBuf>, fallback: &str) -> String {
    path.as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback.to_string())
}

impl BinaryFormat for TeLoader {
    fn id(&self) -> &'static str {
        "te"
    }
    fn name(&self) -> &'static str {
        "TE"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        if bytes.len() < TE_HEADER_SIZE || !bytes.starts_with(b"VZ") {
            return false;
        }
        let machine = rd16(bytes, 2).unwrap_or(0);
        if isa_for_machine(machine).1 == "unknown machine" {
            return false;
        }
        let nsections = bytes[4] as usize;
        if nsections == 0 {
            return false;
        }
        // EDK2 rejects StrippedSize <= sizeof(EFI_TE_IMAGE_HEADER).
        if rd16(bytes, 6).unwrap_or(0) as usize <= TE_HEADER_SIZE {
            return false;
        }
        match nsections
            .checked_mul(SECTION_HEADER_SIZE)
            .and_then(|n| TE_HEADER_SIZE.checked_add(n))
        {
            Some(end) => end <= bytes.len(),
            None => false,
        }
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.len() < TE_HEADER_SIZE || !bytes.starts_with(b"VZ") {
            return Err("not a TE file".to_string());
        }
        let machine = rd16(bytes, 2).ok_or("short TE header")?;
        let nsections = bytes[4] as usize;
        let stripped_size = rd16(bytes, 6).ok_or("short TE header")? as usize;
        let entry_rva = rd32(bytes, 8).ok_or("short TE header")? as u64;
        let image_base = rd64(bytes, 16).ok_or("short TE header")?;
        if stripped_size <= TE_HEADER_SIZE {
            return Err(format!(
                "bad TE StrippedSize {stripped_size} (must exceed {TE_HEADER_SIZE})"
            ));
        }
        // Bytes removed from the pre-strip image, net of the TE
        // header written in their place (see module docs).
        let stripped_offset = (stripped_size - TE_HEADER_SIZE) as u64;

        let (isa, known_arch) = isa_for_machine(machine);
        let arch = if known_arch == "unknown machine" {
            format!("unknown machine 0x{machine:04x}")
        } else {
            known_arch.to_string()
        };
        let mut db = Database::new(&title_of(&path, "TE"), &arch);
        db.path = path;
        db.isa = isa.to_string();
        db.format = self.id().to_string();
        if arch.starts_with("unknown machine") {
            db.load_messages.push(format!(
                "[TE] unknown machine 0x{machine:04x}; decoded as x86-64 (may be wrong)"
            ));
        }
        db.entry = image_base.wrapping_add(entry_rva);

        for i in 0..nsections {
            let base = TE_HEADER_SIZE + i * SECTION_HEADER_SIZE;
            let Some(name_bytes) = bytes.get(base..base + 8) else {
                break;
            };
            let name = String::from_utf8_lossy(name_bytes)
                .trim_end_matches('\0')
                .to_string();
            let vsize = rd32(bytes, base + 8).unwrap_or(0) as u64;
            let va = rd32(bytes, base + 12).unwrap_or(0) as u64;
            let raw_size = rd32(bytes, base + 16).unwrap_or(0) as u64;
            let raw_ptr = rd32(bytes, base + 20).unwrap_or(0) as u64;
            let chars = rd32(bytes, base + 36).unwrap_or(0);
            // PointerToRawData indexes the pre-strip PE file.
            let file_offset = raw_ptr.checked_sub(stripped_offset);
            let mut data: Vec<u8> = match file_offset {
                Some(off) => {
                    let avail = bytes
                        .get(off as usize..)
                        .map(|s| s.len() as u64)
                        .unwrap_or(0);
                    let take = raw_size.min(avail).min(MAX_SECTION_BYTES);
                    bytes
                        .get(off as usize..off as usize + take as usize)
                        .map(|s| s.to_vec())
                        .unwrap_or_default()
                }
                None => Vec::new(),
            };
            let want = vsize.min(MAX_SECTION_BYTES);
            if want > data.len() as u64 {
                data.resize(want as usize, 0);
            }
            db.segments.push(segment(
                &name,
                image_base.wrapping_add(va),
                data,
                file_offset.unwrap_or(0),
                chars & 0x2000_0000 != 0,
                chars & 0x8000_0000 != 0,
            ));
        }

        // Entry function, swept like the PE loader's: truncate after
        // the last ret/leave in the swept window.
        let entry_va = db.entry;
        if entry_va != 0 && db.function_index_exact(entry_va).is_none() {
            if let Some(seg) = db
                .segments
                .iter()
                .find(|s| s.executable && s.contains(entry_va))
            {
                let isa_dec =
                    crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
                let want = (seg.end() - entry_va).min(0x8000) as usize;
                if want > 0 {
                    let code = db.bytes_at(entry_va, want);
                    let mut instructions = isa_dec.sweep(&code, entry_va);
                    if let Some(pos) = instructions
                        .iter()
                        .rposition(|i| matches!(i.mnemonic.as_str(), "ret" | "leave"))
                    {
                        instructions.truncate(pos + 1);
                    }
                    if !instructions.is_empty() {
                        let end = instructions
                            .last()
                            .map(|x| x.addr + x.bytes.len() as u64)
                            .unwrap_or(entry_va);
                        db.functions.push(Function {
                            addr: entry_va,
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
            }
        }
        db.calling_convention = Some(te_calling_convention(machine).to_string());
        Ok(db)
    }
}

fn te_calling_convention(machine: u16) -> &'static str {
    match machine {
        0x8664 => "Microsoft x64",
        0xaa64 => "Windows ARM64 (AAPCS64)",
        0x14c => "x86 cdecl/fastcall (Windows)",
        0x01c0 | 0x01c2 | 0x01c4 => "Windows ARM (AAPCS)",
        _ => "Windows (unknown ABI)",
    }
}
