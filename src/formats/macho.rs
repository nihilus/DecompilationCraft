//! Minimal Mach-O loader (64-bit, either byte order): LC_SEGMENT_64
//! segments and LC_SYMTAB symbols, enough to list and decompile.
//! Universal (fat) files select one slice (see `load_fat`) and run
//! the thin parser on its bytes, so every segment file offset stays
//! slice-relative and `db.format` stays the thin loader's "macho".

use super::{BinaryFormat, segment};
use crate::disassembly::rtti::dispatch::{DispatchKind, DispatchSite};
use crate::model::{Database, Function, Import, LocalType};
use std::path::PathBuf;

pub struct MachoLoader;

/// Fat magics as stored on disk: FAT_MAGIC (0xCAFE_BABE) and
/// FAT_MAGIC_64 (0xCAFE_BABF) are big-endian, i.e. bytes `CA FE BA
/// BE` / `CA FE BA BF`; the byte-swapped spellings are accepted too,
/// with all fat fields then read little-endian. Returns
/// `(is64, fields_are_little_endian)`.
fn fat_magic(bytes: &[u8]) -> Option<(bool, bool)> {
    match bytes.get(..4) {
        Some(b"\xca\xfe\xba\xbe") => Some((false, false)),
        Some(b"\xca\xfe\xba\xbf") => Some((true, false)),
        Some(b"\xbe\xba\xfe\xca") => Some((false, true)),
        Some(b"\xbf\xba\xfe\xca") => Some((true, true)),
        _ => None,
    }
}

fn fat_cpu_name(cputype: u32) -> String {
    match cputype {
        0x0100_0007 => "x86_64".to_string(),
        0x0100_000c => "arm64".to_string(),
        0x0200_000c => "arm64_32".to_string(),
        0x0100_0012 => "ppc64".to_string(),
        18 => "ppc".to_string(),
        7 => "i386".to_string(),
        12 => "arm".to_string(),
        other => format!("cpu_type {other:#x}"),
    }
}

/// Slice CPU types for a forced ISA id (`load_with`'s `--isa`),
/// mirroring the cputype -> ISA table in `load_thin` (including its
/// aliases, e.g. `arm` for aarch32, `i386` riding the x86_64
/// decoder). Empty for ISAs no Mach-O slice carries.
fn fat_cputypes_for_isa(isa_id: &str) -> &'static [u32] {
    match isa_id {
        "x86_64" => &[0x0100_0007, 7],
        "i386" | "i486" | "i586" | "pentium" => &[7, 0x0100_0007],
        "aarch64" | "aarch64be" => &[0x0100_000c, 0x0200_000c],
        "aarch32" | "aarch32be" | "arm" => &[12],
        "ppc" | "ppc32" | "ppc32le" => &[18],
        "ppc64" | "ppc64le" => &[0x0100_0012],
        "sparc" | "sparc32" | "sparc64" => &[14],
        "hppa" | "parisc" | "pa-risc" => &[11],
        "mc68k" | "68000" | "m68k" | "coldfire" => &[6],
        "vax" => &[1],
        _ => &[],
    }
}

/// Registry ISA id a thin slice reports for its cputype and byte
/// order (`le` from the slice magic). Single source for `load_thin`
/// and for exact forced-ISA slice matching in `load_fat`: endian-only
/// pairs (`aarch64`/`aarch64be`, `ppc32`/`ppc32le`, ...) share a
/// cputype and differ only here.
fn thin_isa(cputype: u32, le: bool) -> &'static str {
    match cputype {
        0x0100_0007 => "x86_64", // CPU_TYPE_X86_64
        7 => "i386",             // CPU_TYPE_X86 / CPU_TYPE_I386
        // CPU_TYPE_ARM64 / CPU_TYPE_ARM64_32: ARM64_32 is the LP32
        // ABI on AArch64 hardware and uses AArch64 encodings, so it
        // shares the AArch64 decoder rather than the AArch32 one.
        0x0100_000c | 0x0200_000c => {
            if le {
                "aarch64"
            } else {
                "aarch64be"
            }
        }
        12 => {
            if le {
                "aarch32"
            } else {
                "aarch32be"
            }
        }
        18 => {
            if le {
                "ppc32le"
            } else {
                "ppc32"
            }
        }
        0x0100_0012 => {
            if le {
                "ppc64le"
            } else {
                "ppc64"
            }
        }
        14 => "sparc", // CPU_TYPE_SPARC
        11 => "hppa",  // CPU_TYPE_HPPA
        6 => "mc68k",  // CPU_TYPE_MC680x0
        1 => "vax",    // CPU_TYPE_VAX
        _ => "x86_64",
    }
}

/// A forced ISA id spelled as `thin_isa` would report it, for exact
/// slice matching: decoder aliases whose id is no thin name's pass
/// through unchanged (the cputype preference still applies to them).
fn forced_thin_isa(isa_id: &str) -> &str {
    match isa_id {
        "arm" => "aarch32",
        "ppc" => "ppc32",
        other => other,
    }
}

impl BinaryFormat for MachoLoader {
    fn id(&self) -> &'static str {
        "macho"
    }
    fn name(&self) -> &'static str {
        "Mach-O"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        if matches!(
            bytes.get(..4),
            // Thin magics, either byte order.
            Some(b"\xcf\xfa\xed\xfe")
                | Some(b"\xfe\xed\xfa\xcf")
                | Some(b"\xce\xfa\xed\xfe")
                | Some(b"\xfe\xed\xfa\xce")
        ) {
            return true;
        }
        match fat_magic(bytes) {
            // 64-bit and byte-swapped fat magics never collide with
            // another format's magic.
            Some((true, _)) | Some((_, true)) => true,
            // BE FAT_MAGIC (CA FE BA BE) also starts every Java class
            // file, whose version bytes read as >=45 fat slices.
            // Claim only plausible fat headers: few slices, header fits.
            Some((false, false)) => match bytes.get(4..8) {
                Some(n) => {
                    let nfat = u32::from_be_bytes(n.try_into().unwrap()) as usize;
                    (1..=16).contains(&nfat) && 8 + nfat * 20 <= bytes.len()
                }
                // Too short to read a slice count: keep the plain
                // magic claim (load_fat reports the truncation).
                None => true,
            },
            None => false,
        }
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        self.load_with_isa(bytes, path, None)
    }

    fn load_with_isa(
        &self,
        bytes: &[u8],
        path: Option<PathBuf>,
        isa: Option<&str>,
    ) -> Result<Database, String> {
        if let Some((fat64, le)) = fat_magic(bytes) {
            return self.load_fat(bytes, path, fat64, le, isa);
        }
        self.load_thin(bytes, path)
    }
}

impl MachoLoader {
    /// Parse a universal (fat) header (<mach-o/fat.h>) and load one
    /// slice through the thin parser on its extracted bytes, so all
    /// segment and section file offsets stay slice-relative.
    ///
    /// Deterministic slice preference: an exact thin-ISA match for a
    /// forced ISA (`load_with`'s `--isa`; endian-only pairs share a
    /// cputype, so this is the only pass that can tell `aarch64` from
    /// `aarch64be` slices), then slices matching the forced ISA's
    /// cputype (see `fat_cputypes_for_isa`), then
    /// the host arch (`cfg!(target_arch)`), then x86_64, aarch64,
    /// aarch64_32, ppc64, ppc, i386, arm, else the first slice. A
    /// slice is valid when its size is non-zero, its align exponent
    /// is at most 31, and `offset..offset+size` lies within the file;
    /// selection runs over valid slices only, and a fat file with
    /// none is an error.
    fn load_fat(
        &self,
        bytes: &[u8],
        path: Option<PathBuf>,
        fat64: bool,
        le: bool,
        forced_isa: Option<&str>,
    ) -> Result<Database, String> {
        struct FatSlice {
            cputype: u32,
            offset: usize,
            size: usize,
            thin_le: bool,
            valid: bool,
        }
        let rd32 = |off: usize| -> Option<u32> {
            let s = bytes.get(off..off + 4)?;
            Some(if le {
                u32::from_le_bytes(s.try_into().ok()?)
            } else {
                u32::from_be_bytes(s.try_into().ok()?)
            })
        };
        let rd64 = |off: usize| -> Option<u64> {
            let s = bytes.get(off..off + 8)?;
            Some(if le {
                u64::from_le_bytes(s.try_into().ok()?)
            } else {
                u64::from_be_bytes(s.try_into().ok()?)
            })
        };
        if bytes.len() < 8 {
            return Err(format!(
                "[macho] fat binary: truncated fat header ({} byte(s))",
                bytes.len()
            ));
        }
        let nfat_arch =
            rd32(4).ok_or_else(|| "[macho] fat binary: truncated fat header".to_string())?;
        let stride = if fat64 { 32 } else { 20 };
        let Some(header_end) = (nfat_arch as usize)
            .checked_mul(stride)
            .and_then(|entries| entries.checked_add(8))
        else {
            return Err("[macho] fat binary: fat header size overflow".to_string());
        };
        if header_end > bytes.len() {
            return Err(format!(
                "[macho] fat binary: truncated fat header: {nfat_arch} slice entrie(s) need {header_end} byte(s), file has {} byte(s)",
                bytes.len()
            ));
        }
        let mut slices: Vec<FatSlice> = Vec::new();
        for i in 0..nfat_arch as usize {
            let entry = 8 + i * stride;
            let cputype = rd32(entry).unwrap_or(0);
            let (offset, size, align) = if fat64 {
                (
                    rd64(entry + 8).unwrap_or(0),
                    rd64(entry + 16).unwrap_or(0),
                    rd32(entry + 24).unwrap_or(u32::MAX),
                )
            } else {
                (
                    u64::from(rd32(entry + 8).unwrap_or(0)),
                    u64::from(rd32(entry + 12).unwrap_or(0)),
                    rd32(entry + 16).unwrap_or(u32::MAX),
                )
            };
            let range = usize::try_from(offset).ok().and_then(|start| {
                usize::try_from(size)
                    .ok()
                    .and_then(|len| start.checked_add(len))
                    .filter(|&end| end <= bytes.len())
                    .map(|_| (start, usize::try_from(size).unwrap_or(0)))
            });
            let valid = size > 0 && align <= 31 && range.is_some();
            // Slice byte order from its own magic, as in `load_thin`.
            let thin_le = range
                .and_then(|(start, _)| bytes.get(start).copied())
                .is_some_and(|b| b == 0xcf || b == 0xce);
            let (offset, size) = range.unwrap_or((0, 0));
            slices.push(FatSlice {
                cputype,
                offset,
                size,
                thin_le,
                valid,
            });
        }
        let host_cputype = if cfg!(target_arch = "x86_64") {
            Some(0x0100_0007)
        } else if cfg!(target_arch = "aarch64") {
            Some(0x0100_000c)
        } else if cfg!(target_arch = "powerpc64") {
            Some(0x0100_0012)
        } else if cfg!(target_arch = "powerpc") {
            Some(18)
        } else if cfg!(target_arch = "x86") {
            Some(7)
        } else if cfg!(target_arch = "arm") {
            Some(12)
        } else {
            None
        };
        let mut preference: Vec<u32> = Vec::new();
        if let Some(isa) = forced_isa {
            preference.extend_from_slice(fat_cputypes_for_isa(isa));
        }
        if let Some(host) = host_cputype {
            preference.push(host);
        }
        preference.extend([
            0x0100_0007,
            0x0100_000c,
            0x0200_000c,
            0x0100_0012,
            18,
            7,
            12,
        ]);
        let forced_match = forced_isa.and_then(|isa| {
            let want = forced_thin_isa(isa);
            slices
                .iter()
                .find(|s| s.valid && thin_isa(s.cputype, s.thin_le) == want)
        });
        let chosen = forced_match
            .or_else(|| {
                preference
                    .iter()
                    .find_map(|&cpu| slices.iter().find(|s| s.valid && s.cputype == cpu))
            })
            .or_else(|| slices.iter().find(|s| s.valid));
        let Some(chosen) = chosen else {
            return Err(format!(
                "[macho] fat binary: no valid slices ({} declared)",
                slices.len()
            ));
        };
        let chosen_cputype = chosen.cputype;
        let slice_bytes = bytes
            .get(chosen.offset..chosen.offset + chosen.size)
            .ok_or_else(|| "[macho] fat binary: chosen slice outside file".to_string())?
            .to_vec();
        let mut db = self.load_thin(&slice_bytes, path)?;
        let names: Vec<String> = slices.iter().map(|s| fat_cpu_name(s.cputype)).collect();
        db.load_messages.insert(
            0,
            format!(
                "[macho] fat binary: {} slices ({}); using {}",
                slices.len(),
                names.join(", "),
                fat_cpu_name(chosen_cputype)
            ),
        );
        Ok(db)
    }

    fn load_thin(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let le = bytes.first().is_some_and(|b| *b == 0xcf || *b == 0xce);
        let is64 = matches!(
            bytes.get(..4),
            Some(b"\xcf\xfa\xed\xfe") | Some(b"\xfe\xed\xfa\xcf")
        );
        let rd32 = |off: usize| -> Option<u32> {
            let s = bytes.get(off..off + 4)?;
            Some(if le {
                u32::from_le_bytes(s.try_into().ok()?)
            } else {
                u32::from_be_bytes(s.try_into().ok()?)
            })
        };
        let rd64 = |off: usize| -> Option<u64> {
            let s = bytes.get(off..off + 8)?;
            Some(if le {
                u64::from_le_bytes(s.try_into().ok()?)
            } else {
                u64::from_be_bytes(s.try_into().ok()?)
            })
        };
        let cputype = rd32(4).ok_or("short Mach-O header")?;
        let ncmds = rd32(16).unwrap_or(0) as usize;
        let mut off = if is64 { 32 } else { 28 };
        let isa = thin_isa(cputype, le);
        let arch = match cputype {
            0x0100_0007 => "MetaPC (x86-64)",
            0x0100_000c => "ARM AArch64",
            _ => "Mach-O",
        };
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Mach-O".to_string());
        let mut db = Database::new(&title, arch);
        db.path = path;
        db.isa = isa.to_string();
        db.format = self.id().to_string();

        let mut symtab: Option<(usize, usize, usize, usize)> = None;
        let mut exports_trie_range: Option<(usize, usize)> = None;
        let mut dyld_info_exports_range: Option<(usize, usize)> = None;
        let mut function_starts_range: Option<(usize, usize)> = None;
        let mut chained_fixups_range: Option<(usize, usize)> = None;
        let mut bind_ranges: Vec<(&'static str, usize, usize)> = Vec::new();
        let mut objc_sections: Vec<MachoSection> = Vec::new();
        let mut macho_uuid: Option<[u8; 16]> = None;
        let mut text_vmaddr: u64 = 0;
        let mut lc_main_entryoff: Option<u64> = None;
        let mut thread_entry: Option<u64> = None;
        let mut symtab_entry: Option<u64> = None;
        let mut routines_init_addrs: Vec<u64> = Vec::new();
        for _ in 0..ncmds {
            let cmd = rd32(off).unwrap_or(0);
            let cmdsize = rd32(off + 4).unwrap_or(0) as usize;
            if cmdsize == 0 {
                break;
            }
            match cmd {
                0x19 => {
                    // LC_SEGMENT_64
                    let name_bytes = bytes.get(off + 8..off + 24).unwrap_or(&[]);
                    let name = String::from_utf8_lossy(name_bytes)
                        .trim_end_matches('\0')
                        .to_string();
                    let (vmaddr, vmsize, fileoff, filesize, initprot) = if is64 {
                        (
                            rd64(off + 24).unwrap_or(0),
                            rd64(off + 32).unwrap_or(0),
                            rd64(off + 40).unwrap_or(0),
                            rd64(off + 48).unwrap_or(0),
                            rd32(off + 60).unwrap_or(0),
                        )
                    } else {
                        (
                            rd32(off + 24).unwrap_or(0) as u64,
                            rd32(off + 28).unwrap_or(0) as u64,
                            rd32(off + 32).unwrap_or(0) as u64,
                            rd32(off + 36).unwrap_or(0) as u64,
                            rd32(off + 44).unwrap_or(0),
                        )
                    };
                    let _ = vmsize;
                    let data = bytes
                        .get(fileoff as usize..(fileoff + filesize) as usize)
                        .map(|s| s.to_vec())
                        .unwrap_or_default();
                    if name == "__TEXT" {
                        text_vmaddr = vmaddr;
                    }
                    db.segments.push(segment(
                        &name,
                        vmaddr,
                        data,
                        fileoff,
                        initprot & 4 != 0,
                        initprot & 2 != 0,
                    ));
                    if is64 {
                        // Section headers follow the 72-byte command
                        // (80 bytes each); keep them for the
                        // __objc_* pointer chasing below.
                        let nsects = rd32(off + 64).unwrap_or(0) as usize;
                        for i in 0..nsects {
                            let Some(soff) = off
                                .checked_add(72)
                                .and_then(|b| b.checked_add(i.saturating_mul(80)))
                            else {
                                break;
                            };
                            if soff + 80 > off + cmdsize || bytes.get(soff..soff + 80).is_none() {
                                break;
                            }
                            let sect = |from: usize, to: usize| -> String {
                                String::from_utf8_lossy(
                                    bytes.get(soff + from..soff + to).unwrap_or(&[]),
                                )
                                .trim_end_matches('\0')
                                .to_string()
                            };
                            objc_sections.push(MachoSection {
                                sectname: sect(0, 16),
                                segname: sect(16, 32),
                                addr: rd64(soff + 32).unwrap_or(0),
                                size: rd64(soff + 40).unwrap_or(0),
                                offset: rd32(soff + 48).unwrap_or(0) as u64,
                            });
                        }
                    }
                }
                0x1 => {
                    // LC_SEGMENT (32-bit): collect section names only,
                    // so a 32-bit __objc_classlist can be reported as
                    // not parsed instead of silently missed.
                    let nsects = rd32(off + 48).unwrap_or(0) as usize;
                    for i in 0..nsects {
                        let Some(soff) = off
                            .checked_add(56)
                            .and_then(|b| b.checked_add(i.saturating_mul(68)))
                        else {
                            break;
                        };
                        if soff + 68 > off + cmdsize || bytes.get(soff..soff + 68).is_none() {
                            break;
                        }
                        let sect = |from: usize, to: usize| -> String {
                            String::from_utf8_lossy(
                                bytes.get(soff + from..soff + to).unwrap_or(&[]),
                            )
                            .trim_end_matches('\0')
                            .to_string()
                        };
                        objc_sections.push(MachoSection {
                            sectname: sect(0, 16),
                            segname: sect(16, 32),
                            addr: rd32(soff + 32).unwrap_or(0) as u64,
                            size: rd32(soff + 36).unwrap_or(0) as u64,
                            offset: rd32(soff + 40).unwrap_or(0) as u64,
                        });
                    }
                }
                0x8000_0028 => {
                    // LC_MAIN (entry_point_command; 64-bit executables
                    // only): entryoff is the "file (__TEXT) offset of
                    // main()" (<mach-o/loader.h>); dyld returns
                    // entryoff + image base and __TEXT (fileoff 0 in
                    // executables) sits at the image base, so the entry
                    // VA is __TEXT.vmaddr + entryoff. Resolved after the
                    // command loop, as LC_MAIN may precede __TEXT.
                    if cmdsize >= 16 {
                        lc_main_entryoff = Some(rd64(off + 8).unwrap_or(0));
                    }
                }
                0x4 | 0x5 => {
                    // LC_THREAD / LC_UNIXTHREAD (thread_command):
                    // repeated {flavor, count, state} triples follow the
                    // 8-byte command header; the GPR flavor's PC word is
                    // the saved entry point (x86_THREAD_STATE64 rip at
                    // byte 128, ARM_THREAD_STATE64 pc at byte 256,
                    // x86_THREAD_STATE eip at byte 40, ARM_THREAD_STATE
                    // r15 at byte 60).
                    let (flavors, pc_off, wide): (&[u32], usize, bool) = match cputype {
                        0x0100_0007 => (&[4], 16 * 8, true),
                        0x0100_000c | 0x0200_000c => (&[6], 32 * 8, true),
                        7 => (&[1], 10 * 4, false),
                        12 => (&[1, 9], 15 * 4, false),
                        _ => (&[], 0, false),
                    };
                    if cmdsize >= 16 && !flavors.is_empty() {
                        let word = if wide { 8 } else { 4 };
                        let cmd_end = off.saturating_add(cmdsize).min(bytes.len());
                        let mut pos = off + 8;
                        while pos + 8 <= cmd_end {
                            let flavor = rd32(pos).unwrap_or(0);
                            let count = rd32(pos + 4).unwrap_or(0) as usize;
                            let state = pos + 8;
                            if flavors.contains(&flavor) {
                                if count.saturating_mul(4) >= pc_off + word
                                    && let Some(pc_at) = state.checked_add(pc_off)
                                    && pc_at + word <= cmd_end
                                {
                                    thread_entry = if wide {
                                        rd64(pc_at)
                                    } else {
                                        rd32(pc_at).map(u64::from)
                                    };
                                }
                                break;
                            }
                            let Some(state_bytes) = count.checked_mul(4) else {
                                break;
                            };
                            let Some(next) = state.checked_add(state_bytes) else {
                                break;
                            };
                            pos = next;
                        }
                    }
                }
                0x11 => {
                    // LC_ROUTINES (routines_command): init_address (u32)
                    // at +8 is the image initialization routine;
                    // init_module at +12 is a module-table index.
                    let init_address = rd32(off + 8).unwrap_or(0) as u64;
                    if init_address != 0 {
                        routines_init_addrs.push(init_address);
                    }
                }
                0x1a => {
                    // LC_ROUTINES_64 (routines_command_64): init_address
                    // (u64) at +8; init_module at +16 is an index.
                    let init_address = rd64(off + 8).unwrap_or(0);
                    if init_address != 0 {
                        routines_init_addrs.push(init_address);
                    }
                }
                0x2 => {
                    // LC_SYMTAB
                    symtab = Some((
                        rd32(off + 8).unwrap_or(0) as usize,
                        rd32(off + 12).unwrap_or(0) as usize,
                        rd32(off + 16).unwrap_or(0) as usize,
                        rd32(off + 20).unwrap_or(0) as usize,
                    ));
                }
                0x8000_0033 => {
                    // LC_DYLD_EXPORTS_TRIE (linkedit_data_command)
                    exports_trie_range = Some((
                        rd32(off + 8).unwrap_or(0) as usize,
                        rd32(off + 12).unwrap_or(0) as usize,
                    ));
                }
                0x20 | 0x8000_0022 => {
                    // LC_DYLD_INFO / LC_DYLD_INFO_ONLY (dyld_info_command):
                    // bind at +16/+20, weak bind at +24/+28, lazy bind at
                    // +32/+36, export at +40/+44.
                    if cmdsize >= 48 {
                        let bind_off = rd32(off + 16).unwrap_or(0) as usize;
                        let bind_size = rd32(off + 20).unwrap_or(0) as usize;
                        let weak_bind_off = rd32(off + 24).unwrap_or(0) as usize;
                        let weak_bind_size = rd32(off + 28).unwrap_or(0) as usize;
                        let lazy_bind_off = rd32(off + 32).unwrap_or(0) as usize;
                        let lazy_bind_size = rd32(off + 36).unwrap_or(0) as usize;
                        let export_off = rd32(off + 40).unwrap_or(0) as usize;
                        let export_size = rd32(off + 44).unwrap_or(0) as usize;
                        if bind_size != 0 {
                            bind_ranges.push(("bind", bind_off, bind_size));
                        }
                        if weak_bind_size != 0 {
                            bind_ranges.push(("weak", weak_bind_off, weak_bind_size));
                        }
                        if lazy_bind_size != 0 {
                            bind_ranges.push(("lazy", lazy_bind_off, lazy_bind_size));
                        }
                        if export_size != 0 {
                            dyld_info_exports_range = Some((export_off, export_size));
                        }
                    }
                }
                0x26 => {
                    // LC_FUNCTION_STARTS (linkedit_data_command)
                    function_starts_range = Some((
                        rd32(off + 8).unwrap_or(0) as usize,
                        rd32(off + 12).unwrap_or(0) as usize,
                    ));
                }
                0x8000_0034 => {
                    // LC_DYLD_CHAINED_FIXUPS (linkedit_data_command)
                    chained_fixups_range = Some((
                        rd32(off + 8).unwrap_or(0) as usize,
                        rd32(off + 12).unwrap_or(0) as usize,
                    ));
                }
                0x1d => {
                    // LC_CODE_SIGNATURE (linkedit_data_command)
                    let dataoff = rd32(off + 8).unwrap_or(0) as usize;
                    let datasize = rd32(off + 12).unwrap_or(0) as usize;
                    parse_code_signature(bytes, dataoff, datasize, &mut db.load_messages);
                }
                0x21 | 0x2c => {
                    // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
                    let cryptoff = rd32(off + 8).unwrap_or(0);
                    let cryptsize = rd32(off + 12).unwrap_or(0);
                    let cryptid = rd32(off + 16).unwrap_or(0);
                    if cryptid != 0 {
                        db.load_messages.push(format!(
                            "[macho] FairPlay encrypted: cryptoff={cryptoff:#x} cryptsize={cryptsize:#x} cryptid={cryptid} (encrypted range not decrypted)"
                        ));
                    }
                }
                0x1b => {
                    // LC_UUID (uuid_command: 16-byte uuid at +8)
                    if cmdsize >= 24
                        && let Some(raw) = bytes.get(off + 8..off + 24)
                        && raw.len() == 16
                    {
                        let mut uuid_bytes = [0u8; 16];
                        uuid_bytes.copy_from_slice(raw);
                        macho_uuid = Some(uuid_bytes);
                    }
                }
                0x8000_001c => {
                    // LC_RPATH (rpath_command: path.offset at +8)
                    let path_off = rd32(off + 8).unwrap_or(0) as usize;
                    if cmdsize >= 12 && path_off < cmdsize {
                        let start = off.saturating_add(path_off);
                        let limit = off.saturating_add(cmdsize).min(bytes.len());
                        let path = cs_cstr(bytes, start, limit);
                        if !path.is_empty() {
                            db.load_messages.push(format!("[macho] rpath: {path}"));
                        }
                    }
                }
                _ => {}
            }
            off += cmdsize;
        }

        // `Database` has no build-id field, so LC_UUID surfaces as a
        // load message only.
        if let Some(uuid) = macho_uuid {
            db.load_messages
                .push(format!("[macho] UUID {}", format_macho_uuid(&uuid)));
        }
        // DWARF sections: stash under the debug_* keys `symbols::apply`
        // looks up (Mach-O names them __debug_info/.debug_info etc.),
        // bounds-checked against each section's file offset/size.
        let mut has_dwarf_segment = false;
        for sec in &objc_sections {
            let Some(key) = macho_debug_section_key(&sec.sectname) else {
                continue;
            };
            if sec.segname == "__DWARF" {
                has_dwarf_segment = true;
            }
            if db.debug_sections.iter().any(|(n, _)| n == &key) {
                continue;
            }
            let (Ok(start), Some(end)) = (
                usize::try_from(sec.offset),
                sec.offset.checked_add(sec.size),
            ) else {
                continue;
            };
            let Ok(end) = usize::try_from(end) else {
                continue;
            };
            if let Some(data) = bytes.get(start..end) {
                db.debug_sections.push((key, data.to_vec()));
            }
        }
        if has_dwarf_segment {
            db.load_messages
                .push("[macho] dSYM companion (DWARF in __DWARF segment)".to_string());
        }
        // Sibling dSYM bundle: <exe>.dSYM/Contents/Resources/DWARF/<exe>,
        // matched by LC_UUID. Its DWARF is stashed only when this file
        // carries none, so `symbols::apply` can consume it.
        if let Some(uuid) = macho_uuid
            && let Some(exe_path) = db.path.clone()
            && let Some(basename) = exe_path.file_name().map(|n| n.to_os_string())
            && let Some(dir) = exe_path.parent().map(|p| p.to_path_buf())
        {
            let mut dsym_path = dir.join(format!("{}.dSYM", basename.to_string_lossy()));
            dsym_path.push("Contents/Resources/DWARF");
            dsym_path.push(basename);
            if dsym_path.exists()
                && let Ok(sibling) = std::fs::read(&dsym_path)
            {
                let (sibling_uuid, sibling_debug) = macho_uuid_and_debug_sections(&sibling);
                if sibling_uuid == Some(uuid) {
                    db.load_messages.push(format!(
                        "[macho] matching dSYM found at {} (UUID match)",
                        dsym_path.display()
                    ));
                    if !db.debug_sections.iter().any(|(n, _)| n == "debug_info") {
                        for (key, data) in sibling_debug {
                            if !db.debug_sections.iter().any(|(n, _)| n == &key) {
                                db.debug_sections.push((key, data));
                            }
                        }
                    }
                }
            }
        }

        if let Some((symoff, nsyms, stroff, strsize)) = symtab {
            let _ = strsize;
            let entsize = if is64 { 16 } else { 12 };
            let mut funcs: Vec<(u64, String)> = Vec::new();
            for i in 0..nsyms {
                let base = symoff + i * entsize;
                let strx = rd32(base).unwrap_or(0) as usize;
                if strx == 0 {
                    continue;
                }
                let n_type = bytes.get(base + 4).copied().unwrap_or(0);
                let n_sect = bytes.get(base + 5).copied().unwrap_or(0);
                let value = if is64 {
                    rd64(base + 8).unwrap_or(0)
                } else {
                    rd32(base + 8).unwrap_or(0) as u64
                };
                let name_off = stroff + strx;
                let name = bytes
                    .get(name_off..)
                    .map(|s| {
                        let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                        String::from_utf8_lossy(&s[..end]).into_owned()
                    })
                    .unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                let clean = name.trim_start_matches('_').to_string();
                if n_sect != 0 && value != 0 {
                    funcs.push((value, clean));
                } else if n_type & 0x0e == 0 {
                    db.imports.push(Import {
                        name: clean,
                        addr: None,
                    });
                }
            }
            funcs.sort();
            funcs.dedup();
            // Names are already stripped of leading underscores.
            symtab_entry = funcs
                .iter()
                .find(|(_, name)| name == "main")
                .or_else(|| funcs.iter().find(|(_, name)| name == "start"))
                .map(|(addr, _)| *addr);
            let isa_dec = crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
            for (j, (addr, name)) in funcs.iter().enumerate() {
                let seg_end = db
                    .segments
                    .iter()
                    .find(|s| s.contains(*addr))
                    .map(|s| s.end())
                    .unwrap_or(*addr);
                let next = funcs.get(j + 1).map(|f| f.0).unwrap_or(seg_end);
                let want = (next.min(seg_end).saturating_sub(*addr)).min(0x10000) as usize;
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
        }

        // Entry-point precedence: LC_MAIN (modern executables) >
        // LC_THREAD/LC_UNIXTHREAD saved PC (older executables) >
        // LC_SYMTAB _main/_start > __TEXT.vmaddr + 0x100 last resort
        // for an executable carrying none of the above.
        if text_vmaddr != 0
            && let Some(entryoff) = lc_main_entryoff
        {
            let entry = text_vmaddr.saturating_add(entryoff);
            db.entry = entry;
            db.load_messages.push(format!(
                "[macho] LC_MAIN: entry {entry:#x} (__TEXT {text_vmaddr:#x} + entryoff {entryoff:#x})"
            ));
        } else if let Some(pc) = thread_entry {
            db.entry = pc;
        } else if let Some(addr) = symtab_entry {
            db.entry = addr;
        } else if text_vmaddr != 0 {
            db.entry = text_vmaddr + 0x100;
        }

        fn uleb_at(data: &[u8], pos: &mut usize) -> Option<u64> {
            let mut result: u64 = 0;
            let mut shift: u32 = 0;
            loop {
                let byte = *data.get(*pos)?;
                *pos += 1;
                if shift < 64 {
                    result |= u64::from(byte & 0x7f) << shift;
                }
                shift += 7;
                if byte & 0x80 == 0 {
                    return Some(result);
                }
                if shift >= 70 {
                    return None;
                }
            }
        }

        // Dyld bind opcodes (bind/weak/lazy streams): high nibble is the
        // opcode, low nibble the immediate (<mach-o/loader.h>
        // BIND_OPCODE_*). A bind records the current symbol at
        // segment[seg_index].vmaddr + seg_offset; DO_BIND then advances
        // seg_offset by a pointer plus any ULEB/skip/immediate amount.
        const MAX_BINDS: usize = 100_000;
        const MAX_BIND_SYMBOL_BYTES: usize = 8192;
        let pointer_size: u64 = if is64 { 8 } else { 4 };
        let segment_vmaddrs: Vec<u64> = db.segments.iter().map(|s| s.addr).collect();
        let mut bound: Vec<(String, Option<u64>, &'static str)> = Vec::new();
        for &(kind, stream_off, stream_size) in &bind_ranges {
            let Some(stream) = bytes.get(stream_off..stream_off.saturating_add(stream_size)) else {
                continue;
            };
            let is_lazy = kind == "lazy";
            let mut symbol = String::new();
            let mut seg_index: usize = 0;
            let mut seg_offset: u64 = 0;
            let mut seg_set = false;
            let mut pos = 0usize;
            'stream: while pos < stream.len() {
                let byte = stream[pos];
                pos += 1;
                let opcode = byte & 0xf0;
                let imm = u64::from(byte & 0x0f);
                let mut do_bind = false;
                let mut advance: u64 = 0;
                match opcode {
                    0x00 => {
                        // DONE ends a normal/weak stream; a lazy stream
                        // holds one record per DONE-terminated entry.
                        if is_lazy {
                            symbol.clear();
                            seg_index = 0;
                            seg_offset = 0;
                            seg_set = false;
                            continue 'stream;
                        }
                        break 'stream;
                    }
                    0x10 | 0x30 | 0x50 => {}
                    0x20 | 0x60 => {
                        // Dylib ordinal ULEB / addend SLEB: consume only.
                        if uleb_at(stream, &mut pos).is_none() {
                            break 'stream;
                        }
                    }
                    0x40 => {
                        let Some(rest) = stream.get(pos..) else {
                            break 'stream;
                        };
                        let Some(nul) = rest.iter().position(|&b| b == 0) else {
                            break 'stream;
                        };
                        if nul > MAX_BIND_SYMBOL_BYTES {
                            break 'stream;
                        }
                        symbol = String::from_utf8_lossy(&rest[..nul]).into_owned();
                        pos += nul + 1;
                    }
                    0x70 => {
                        let Some(off_val) = uleb_at(stream, &mut pos) else {
                            break 'stream;
                        };
                        seg_index = imm as usize;
                        seg_offset = off_val;
                        seg_set = true;
                    }
                    0x80 => {
                        let Some(delta) = uleb_at(stream, &mut pos) else {
                            break 'stream;
                        };
                        seg_offset = seg_offset.saturating_add(delta);
                    }
                    0x90 => {
                        do_bind = true;
                        advance = pointer_size;
                    }
                    0xa0 => {
                        let Some(delta) = uleb_at(stream, &mut pos) else {
                            break 'stream;
                        };
                        do_bind = true;
                        advance = delta.saturating_add(pointer_size);
                    }
                    0xb0 => {
                        do_bind = true;
                        advance = imm
                            .saturating_mul(pointer_size)
                            .saturating_add(pointer_size);
                    }
                    0xc0 => {
                        let Some(count) = uleb_at(stream, &mut pos) else {
                            break 'stream;
                        };
                        let Some(skip) = uleb_at(stream, &mut pos) else {
                            break 'stream;
                        };
                        let remaining = MAX_BINDS.saturating_sub(bound.len()) as u64;
                        for _ in 0..count.min(remaining) {
                            if !symbol.is_empty() && bound.len() < MAX_BINDS {
                                let addr = if seg_set {
                                    segment_vmaddrs
                                        .get(seg_index)
                                        .and_then(|&base| base.checked_add(seg_offset))
                                } else {
                                    None
                                };
                                bound.push((
                                    symbol.trim_start_matches('_').to_string(),
                                    addr,
                                    kind,
                                ));
                            }
                            seg_offset =
                                seg_offset.saturating_add(skip).saturating_add(pointer_size);
                        }
                    }
                    _ => break 'stream,
                }
                if do_bind {
                    if !symbol.is_empty() && bound.len() < MAX_BINDS {
                        let addr = if seg_set {
                            segment_vmaddrs
                                .get(seg_index)
                                .and_then(|&base| base.checked_add(seg_offset))
                        } else {
                            None
                        };
                        bound.push((symbol.trim_start_matches('_').to_string(), addr, kind));
                    }
                    seg_offset = seg_offset.saturating_add(advance);
                }
                if bound.len() >= MAX_BINDS {
                    break 'stream;
                }
            }
            if bound.len() >= MAX_BINDS {
                break;
            }
        }
        if !bind_ranges.is_empty() {
            for (name, addr, _) in &bound {
                let existing = db.imports.iter_mut().find(|i| {
                    i.name == *name && (i.addr == *addr || (i.addr.is_none() && addr.is_some()))
                });
                if let Some(existing) = existing {
                    if existing.addr.is_none() {
                        existing.addr = *addr;
                    }
                    continue;
                }
                db.imports.push(Import {
                    name: name.clone(),
                    addr: *addr,
                });
            }
            let n_bind = bound.iter().filter(|b| b.2 == "bind").count();
            let n_weak = bound.iter().filter(|b| b.2 == "weak").count();
            let n_lazy = bound.iter().filter(|b| b.2 == "lazy").count();
            db.load_messages.push(format!(
                "[macho] dyld bind opcodes: {} bind(s) ({} normal, {} weak, {} lazy)",
                bound.len(),
                n_bind,
                n_weak,
                n_lazy
            ));
        }

        // Export-trie and function-start values are offsets from the
        // __TEXT/image base; a value that already lands in a segment
        // (absolute encoding) is kept as-is.
        let seg_ranges: Vec<(u64, u64)> = db.segments.iter().map(|s| (s.addr, s.end())).collect();
        let resolve_addr = |off: u64| -> u64 {
            if seg_ranges
                .iter()
                .any(|&(start, end)| off >= start && off < end)
            {
                off
            } else {
                text_vmaddr.saturating_add(off)
            }
        };

        // Export trie (LC_DYLD_EXPORTS_TRIE / LC_DYLD_INFO export range):
        // each node is a ULEB128 terminal size (0 = not terminal), the
        // terminal info when nonzero, a ULEB128 child count, then per
        // child a NUL-terminated label edge and a ULEB128 child-node
        // offset from the trie start. Terminal info starts with a ULEB128
        // flags word: 0x08 = re-export (ULEB128 library ordinal, then the
        // imported-name C string), 0x10 = stub-and-resolver (stub and
        // resolver ULEB128 offsets), otherwise a regular/weak symbol
        // whose ULEB128 address offset follows.
        const MAX_EXPORT_SYMBOLS: usize = 100_000;
        const MAX_EXPORT_TRIE_NODES: usize = 1_000_000;
        const MAX_SYMBOL_BYTES: usize = 8192;
        let mut export_ranges: Vec<(usize, usize)> = Vec::new();
        for range in [exports_trie_range, dyld_info_exports_range]
            .into_iter()
            .flatten()
        {
            if range.1 != 0 && !export_ranges.contains(&range) {
                export_ranges.push(range);
            }
        }
        let mut exported: Vec<(u64, String)> = Vec::new();
        let mut reexport_count = 0usize;
        for (trie_off, trie_size) in export_ranges {
            let Some(trie) = bytes.get(trie_off..trie_off.saturating_add(trie_size)) else {
                continue;
            };
            if trie.is_empty() {
                continue;
            }
            let mut stack: Vec<(usize, Vec<u8>)> = vec![(0, Vec::new())];
            let mut nodes = 0usize;
            while let Some((node_off, prefix)) = stack.pop() {
                nodes += 1;
                if nodes > MAX_EXPORT_TRIE_NODES {
                    break;
                }
                let mut pos = node_off;
                let Some(term_size) = uleb_at(trie, &mut pos).map(|v| v as usize) else {
                    continue;
                };
                let Some(term_end) = pos.checked_add(term_size).filter(|&end| end <= trie.len())
                else {
                    continue;
                };
                if term_size > 0 {
                    let name = String::from_utf8_lossy(&prefix).into_owned();
                    let clean = name.trim_start_matches('_').to_string();
                    let mut tpos = pos;
                    if let Some(flags) = uleb_at(trie, &mut tpos).filter(|_| tpos <= term_end) {
                        if flags & 0x08 != 0 {
                            // Re-export: no local address; the exported
                            // name is an import from another library.
                            let _ = uleb_at(trie, &mut tpos);
                            if !clean.is_empty() && !db.imports.iter().any(|i| i.name == clean) {
                                db.imports.push(Import {
                                    name: clean.clone(),
                                    addr: None,
                                });
                            }
                            reexport_count += 1;
                        } else if flags & 0x10 != 0 {
                            let stub = uleb_at(trie, &mut tpos);
                            let _resolver = uleb_at(trie, &mut tpos);
                            if tpos <= term_end
                                && !clean.is_empty()
                                && exported.len() < MAX_EXPORT_SYMBOLS
                                && let Some(stub) = stub
                            {
                                exported.push((resolve_addr(stub), clean.clone()));
                            }
                        } else {
                            let addr_off = uleb_at(trie, &mut tpos);
                            if tpos <= term_end
                                && !clean.is_empty()
                                && exported.len() < MAX_EXPORT_SYMBOLS
                                && let Some(addr_off) = addr_off
                            {
                                exported.push((resolve_addr(addr_off), clean.clone()));
                            }
                        }
                    }
                    pos = term_end;
                }
                let Some(children) = uleb_at(trie, &mut pos) else {
                    continue;
                };
                let mut child_edges: Vec<(usize, Vec<u8>)> = Vec::new();
                for _ in 0..children {
                    let Some(rest) = trie.get(pos..) else { break };
                    let Some(nul_rel) = rest.iter().position(|&b| b == 0) else {
                        break;
                    };
                    let label = &rest[..nul_rel];
                    pos += nul_rel + 1;
                    let Some(child_off) = uleb_at(trie, &mut pos).map(|v| v as usize) else {
                        break;
                    };
                    if child_off < trie.len() && prefix.len() + label.len() <= MAX_SYMBOL_BYTES {
                        let mut new_prefix = prefix.clone();
                        new_prefix.extend_from_slice(label);
                        child_edges.push((child_off, new_prefix));
                    }
                }
                for edge in child_edges.into_iter().rev() {
                    stack.push(edge);
                }
            }
        }

        // LC_FUNCTION_STARTS: a ULEB128 delta stream; the cumulative sum
        // is each function start's offset from the __TEXT/image base.
        const MAX_FUNCTION_STARTS: usize = 100_000;
        let mut function_start_addrs: Vec<u64> = Vec::new();
        if let Some((fs_off, fs_size)) = function_starts_range {
            if let Some(stream) = bytes.get(fs_off..fs_off.saturating_add(fs_size)) {
                let mut pos = 0usize;
                let mut cum: u64 = 0;
                while pos < stream.len() && function_start_addrs.len() < MAX_FUNCTION_STARTS {
                    let Some(delta) = uleb_at(stream, &mut pos) else {
                        break;
                    };
                    let Some(next) = cum.checked_add(delta) else {
                        break;
                    };
                    cum = next;
                    function_start_addrs.push(resolve_addr(cum));
                }
            }
        }
        if !function_start_addrs.is_empty() {
            db.load_messages.push(format!(
                "[macho] LC_FUNCTION_STARTS: {} function start(s)",
                function_start_addrs.len()
            ));
        }

        // Exported symbols are recorded in data_symbols (so data/tls
        // exports name their address); an export inside an executable
        // segment also becomes (or renames) a function below, as does
        // every LC_FUNCTION_STARTS address and every LC_ROUTINES
        // init_address with no other source.
        let mut pending: Vec<(u64, String)> = Vec::new();
        for (addr, name) in &exported {
            if !name.is_empty() && !db.data_symbols.contains(&(*addr, name.clone())) {
                db.data_symbols.push((*addr, name.clone()));
            }
            pending.push((*addr, name.clone()));
        }
        for addr in &function_start_addrs {
            pending.push((*addr, Database::sub_name(*addr)));
        }
        for addr in &routines_init_addrs {
            pending.push((*addr, Database::sub_name(*addr)));
        }
        if !routines_init_addrs.is_empty() {
            db.load_messages.push(format!(
                "[macho] LC_ROUTINES: {} initialization routine(s)",
                routines_init_addrs.len()
            ));
        }
        if !exported.is_empty() || reexport_count > 0 {
            db.load_messages.push(format!(
                "[macho] export trie: {} exported symbol(s) ({} re-export(s))",
                exported.len(),
                reexport_count
            ));
        }
        pending.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.starts_with("sub_").cmp(&b.1.starts_with("sub_")))
                .then_with(|| a.1.cmp(&b.1))
        });
        pending.dedup_by_key(|f| f.0);
        let mut all_starts: Vec<u64> = db
            .functions
            .iter()
            .map(|f| f.addr)
            .chain(pending.iter().map(|f| f.0))
            .collect();
        all_starts.sort_unstable();
        all_starts.dedup();
        let isa_dec = crate::isa::by_id(isa).unwrap_or_else(|| Box::new(crate::isa::X86_64Isa));
        for (addr, name) in &pending {
            if let Some(f) = db.functions.iter_mut().find(|f| f.addr == *addr) {
                if f.name == Database::sub_name(*addr) && !name.starts_with("sub_") {
                    f.name = name.clone();
                }
                continue;
            }
            let seg_end = {
                let Some(seg) = db
                    .segments
                    .iter()
                    .find(|s| s.executable && s.contains(*addr))
                else {
                    continue;
                };
                seg.end()
            };
            let next_idx = all_starts.partition_point(|a| a <= addr);
            let bound = if next_idx < all_starts.len() {
                all_starts[next_idx].min(seg_end)
            } else {
                seg_end
            };
            if bound <= *addr {
                continue;
            }
            let want = (bound - *addr).min(0x10000) as usize;
            let code = db.bytes_at(*addr, want);
            let instructions = isa_dec.sweep(&code, *addr);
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

        // LC_DYLD_CHAINED_FIXUPS: decode dyld_chained_fixups_header,
        // the dyld_chained_starts_in_image/_in_segment tables, the
        // imports pool and, for DYLD_CHAINED_PTR_ARM64E (1), the chains
        // themselves. Layouts are <mach-o/fixup-chains.h> (dyld):
        //   header: fixups_version, starts_offset, imports_offset,
        //     symbols_offset, imports_count, imports_format,
        //     symbols_format (0 = uncompressed names, 1 = zlib).
        //   dyld_chained_import (format 1, 4 bytes) is a u32 bitfield
        //     lib_ordinal:8, weak_import:1, name_offset:23; format 2
        //     appends an i32 addend (8 bytes); format 3 is a u64
        //     lib_ordinal:16, weak_import:1, reserved:15,
        //     name_offset:32 plus a u64 addend (16 bytes). name_offset
        //     indexes a plain C-string symbols pool at symbols_offset
        //     (dyld ChainedFixups::forEachBindTarget); there is no
        //     symbols_count and no length prefix.
        //   starts_in_segment: size, page_size, pointer_format,
        //     segment_offset, max_valid_pointer, page_count, then
        //     page_start[page_count]: 0xFFFF = no chain on the page,
        //     0x8000|index = multi-start overflow entries following
        //     page_start[] in the same struct (last one also carries
        //     0x8000), per dyld forEachFixupChainStartLocation.
        //   ARM64E pointer (stride 8): next is bits 51..61 in stride
        //     units (0 terminates), bind is bit 62, auth is bit 63.
        //     Unauth bind: ordinal bits 0..15, addend bits 32..50
        //     (19-bit signed). Auth bind: ordinal bits 0..15. Unauth
        //     rebase: target bits 0..42 plus high8 at bits 43..50.
        //     Auth rebase: 32-bit runtime-offset target. Other pointer
        //     formats are counted and skipped, not decoded.
        if let Some((cf_off, cf_size)) = chained_fixups_range {
            let rd16 = |off: usize| -> Option<u16> {
                let s = bytes.get(off..off + 2)?;
                Some(if le {
                    u16::from_le_bytes(s.try_into().ok()?)
                } else {
                    u16::from_be_bytes(s.try_into().ok()?)
                })
            };
            const MAX_CHAINED_SEGMENTS: usize = 1024;
            const MAX_CHAINED_PAGES: usize = 1_000_000;
            const MAX_CHAINED_BINDS: usize = 100_000;
            const MAX_CHAINED_IMPORTS: usize = 1_000_000;
            const MAX_CHAINED_STEPS: usize = 1_000_000;
            const MAX_CHAINED_NAME_BYTES: usize = 8192;
            const CHAINED_PTR_START_NONE: u16 = 0xFFFF;
            const CHAINED_PTR_START_MULTI: u16 = 0x8000;
            const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
            let slice_len = bytes
                .get(cf_off..cf_off.saturating_add(cf_size))
                .map(|s| s.len())
                .unwrap_or(0);
            let cf_limit = cf_off.saturating_add(slice_len).min(bytes.len());
            if slice_len < 28 {
                db.load_messages.push(format!(
                    "[macho] LC_DYLD_CHAINED_FIXUPS present but truncated ({slice_len} byte(s)); fixups not decoded"
                ));
            } else {
                let version = rd32(cf_off).unwrap_or(0);
                let starts_offset = rd32(cf_off + 4).unwrap_or(0) as usize;
                let imports_offset = rd32(cf_off + 8).unwrap_or(0) as usize;
                let symbols_offset = rd32(cf_off + 12).unwrap_or(0) as usize;
                let imports_count = rd32(cf_off + 16).unwrap_or(0);
                let imports_format = rd32(cf_off + 20).unwrap_or(0);
                let symbols_format = rd32(cf_off + 24).unwrap_or(0);

                // Imports pool: ordinal -> cleaned symbol name (the
                // pool's lib ordinal / weak flag / addend have no
                // field in `Import`, so only name_offset is kept).
                let mut import_names: Vec<Option<String>> = Vec::new();
                let import_entry_size: usize = match imports_format {
                    1 => 4,
                    2 => 8,
                    3 => 16,
                    _ => 0,
                };
                if import_entry_size != 0
                    && symbols_format == 0
                    && imports_offset <= slice_len
                    && symbols_offset <= slice_len
                {
                    let avail = (slice_len - imports_offset) / import_entry_size;
                    let n_imports = (imports_count as usize).min(avail).min(MAX_CHAINED_IMPORTS);
                    import_names.reserve(n_imports);
                    for i in 0..n_imports {
                        let Some(entry_rel) = i
                            .checked_mul(import_entry_size)
                            .and_then(|d| imports_offset.checked_add(d))
                        else {
                            break;
                        };
                        let name_offset = if imports_format == 3 {
                            rd64(cf_off + entry_rel)
                                .map(|v| ((v >> 32) & 0xffff_ffff) as usize)
                                .unwrap_or(usize::MAX)
                        } else {
                            rd32(cf_off + entry_rel)
                                .map(|v| ((v >> 9) & 0x7f_ffff) as usize)
                                .unwrap_or(usize::MAX)
                        };
                        let name = symbols_offset
                            .checked_add(name_offset)
                            .and_then(|name_rel| {
                                if name_rel > slice_len {
                                    return None;
                                }
                                let name = cs_cstr(bytes, cf_off + name_rel, cf_limit);
                                if name.is_empty() || name.len() > MAX_CHAINED_NAME_BYTES {
                                    None
                                } else {
                                    Some(name.trim_start_matches('_').to_string())
                                }
                            });
                        import_names.push(name);
                    }
                }
                let n_named_imports = import_names.iter().filter(|n| n.is_some()).count();

                // Segment (vmaddr, file offset, file size) by segment
                // index: seg_info_offset[i] and the slots of chain i
                // both index LC_SEGMENT(_64) order, as in dyld.
                let seg_map: Vec<(u64, u64, usize)> = db
                    .segments
                    .iter()
                    .map(|s| (s.addr, s.file_offset, s.data.len()))
                    .collect();

                let mut seg_count: u32 = 0;
                let mut segs_with_starts = 0usize;
                let mut chained_pages = 0usize;
                let mut unsupported_segments = 0usize;
                let mut rebases = 0usize;
                let mut steps = 0usize;
                let mut bound_chained: Vec<(String, u64)> = Vec::new();
                if starts_offset
                    .checked_add(4)
                    .is_some_and(|end| end <= slice_len)
                {
                    let avail_segs = (slice_len - starts_offset - 4) / 4;
                    let starts_base = cf_off + starts_offset;
                    seg_count = rd32(starts_base).unwrap_or(0);
                    let n_segs = (seg_count as usize)
                        .min(MAX_CHAINED_SEGMENTS)
                        .min(avail_segs);
                    for i in 0..n_segs {
                        let Some(seg_info_off) = rd32(starts_base + 4 + 4 * i)
                            .map(|v| v as usize)
                            .filter(|&v| v != 0)
                        else {
                            continue;
                        };
                        let Some(seg_rel) = starts_offset.checked_add(seg_info_off) else {
                            continue;
                        };
                        if seg_rel.checked_add(22).is_none_or(|end| end > slice_len) {
                            continue;
                        }
                        let seg_base = cf_off + seg_rel;
                        let seg_size = rd32(seg_base).unwrap_or(0) as usize;
                        let page_size_raw = rd16(seg_base + 4).unwrap_or(0);
                        let pointer_format = rd16(seg_base + 6).unwrap_or(0);
                        let page_count = rd16(seg_base + 20).unwrap_or(0) as usize;
                        let mut total_entries = (slice_len - seg_rel - 22) / 2;
                        if seg_size >= 22 {
                            total_entries = total_entries.min((seg_size - 22) / 2);
                        }
                        let n_pages = page_count.min(total_entries).min(MAX_CHAINED_PAGES);
                        segs_with_starts += 1;
                        if pointer_format != DYLD_CHAINED_PTR_ARM64E {
                            unsupported_segments += 1;
                            for p in 0..n_pages {
                                if rd16(seg_base + 22 + 2 * p).unwrap_or(CHAINED_PTR_START_NONE)
                                    != CHAINED_PTR_START_NONE
                                {
                                    chained_pages += 1;
                                }
                            }
                            continue;
                        }
                        let page_size = if page_size_raw == 0 {
                            0x1000
                        } else {
                            page_size_raw as usize
                        };
                        if page_size > 0x1_0000 {
                            continue;
                        }
                        let Some(&(seg_vmaddr, seg_fileoff, seg_filesize)) = seg_map.get(i) else {
                            continue;
                        };
                        for p in 0..n_pages {
                            let page_start =
                                rd16(seg_base + 22 + 2 * p).unwrap_or(CHAINED_PTR_START_NONE);
                            if page_start == CHAINED_PTR_START_NONE {
                                continue;
                            }
                            chained_pages += 1;
                            // Chain starts on this page: the plain
                            // offset, or the MULTI overflow list.
                            let mut starts: Vec<u16> = Vec::new();
                            if page_start & CHAINED_PTR_START_MULTI != 0 {
                                let mut idx = (page_start & !CHAINED_PTR_START_MULTI) as usize;
                                loop {
                                    if idx >= total_entries {
                                        break;
                                    }
                                    let Some(entry) = rd16(seg_base + 22 + 2 * idx) else {
                                        break;
                                    };
                                    starts.push(entry & !CHAINED_PTR_START_MULTI);
                                    if entry & CHAINED_PTR_START_MULTI != 0 {
                                        break;
                                    }
                                    idx += 1;
                                }
                            } else {
                                starts.push(page_start);
                            }
                            for start_off in starts {
                                let mut offset_in_page = start_off as usize;
                                if offset_in_page >= page_size {
                                    continue;
                                }
                                loop {
                                    if steps >= MAX_CHAINED_STEPS
                                        || bound_chained.len() >= MAX_CHAINED_BINDS
                                    {
                                        break;
                                    }
                                    let slot_delta = p * page_size + offset_in_page;
                                    if slot_delta
                                        .checked_add(8)
                                        .is_none_or(|end| end > seg_filesize)
                                    {
                                        break;
                                    }
                                    let Some(file_pos) = usize::try_from(seg_fileoff)
                                        .ok()
                                        .and_then(|f| f.checked_add(slot_delta))
                                    else {
                                        break;
                                    };
                                    let Some(raw) = rd64(file_pos) else {
                                        break;
                                    };
                                    steps += 1;
                                    let auth = (raw >> 63) & 1;
                                    let bind = (raw >> 62) & 1;
                                    let next = ((raw >> 51) & 0x7ff) as usize;
                                    if bind != 0 {
                                        let ordinal = (raw & 0xffff) as usize;
                                        if auth == 0 {
                                            // 19-bit signed embedded
                                            // addend; `Import` carries
                                            // only name + slot address.
                                            let emb = ((raw >> 32) & 0x7_ffff) as i64;
                                            let _embedded_addend = if emb & (1 << 18) != 0 {
                                                emb - (1 << 19)
                                            } else {
                                                emb
                                            };
                                        }
                                        if let Some(Some(name)) = import_names.get(ordinal)
                                            && bound_chained.len() < MAX_CHAINED_BINDS
                                        {
                                            bound_chained.push((
                                                name.clone(),
                                                seg_vmaddr.saturating_add(slot_delta as u64),
                                            ));
                                        }
                                    } else {
                                        rebases += 1;
                                        // Rebase targets have no symbol
                                        // name to record (unauth: 43-bit
                                        // target + high8; auth: 32-bit
                                        // runtime offset), so they are
                                        // counted, not stored.
                                        let _target = if auth == 0 {
                                            (raw & ((1u64 << 43) - 1))
                                                | (((raw >> 43) & 0xff) << 43)
                                        } else {
                                            raw & 0xffff_ffff
                                        };
                                    }
                                    if next == 0 {
                                        break;
                                    }
                                    let Some(advance) = next.checked_mul(8) else {
                                        break;
                                    };
                                    let Some(new_off) = offset_in_page.checked_add(advance) else {
                                        break;
                                    };
                                    if new_off >= page_size {
                                        break;
                                    }
                                    offset_in_page = new_off;
                                }
                                if steps >= MAX_CHAINED_STEPS
                                    || bound_chained.len() >= MAX_CHAINED_BINDS
                                {
                                    break;
                                }
                            }
                        }
                    }
                }
                let binds_decoded = bound_chained.len();
                for (name, slot_va) in &bound_chained {
                    let addr = Some(*slot_va);
                    let existing = db.imports.iter_mut().find(|imp| {
                        imp.name == *name
                            && (imp.addr == addr || (imp.addr.is_none() && addr.is_some()))
                    });
                    if let Some(existing) = existing {
                        if existing.addr.is_none() {
                            existing.addr = addr;
                        }
                        continue;
                    }
                    db.imports.push(Import {
                        name: name.clone(),
                        addr,
                    });
                }
                let mut skip_note = String::new();
                if unsupported_segments != 0 {
                    skip_note.push_str(&format!(
                        "; pointer_format other than DYLD_CHAINED_PTR_ARM64E (1) skipped for {unsupported_segments} segment(s)"
                    ));
                }
                if symbols_format != 0 {
                    skip_note.push_str(&format!(
                        "; symbols_format {symbols_format} import names not decoded"
                    ));
                } else if import_entry_size == 0 && imports_count != 0 {
                    skip_note.push_str(&format!("; imports_format {imports_format} not decoded"));
                }
                db.load_messages.push(format!(
                    "[macho] LC_DYLD_CHAINED_FIXUPS chained fixups: {binds_decoded} binds decoded ({n_named_imports} imports, {rebases} rebase(s), {chained_pages} chained-pointer start page(s)); fixups v{version}, imports_format {imports_format}, symbols_format {symbols_format}, {imports_count} import pool entr(ies), {seg_count} starts-in-image segment(s), {segs_with_starts} with chained starts{skip_note}"
                ));
            }
        }

        // Objective-C metadata (64-bit): __objc_classlist holds pointers
        // to class_t structs. Each class_t's data word points at a
        // class_ro_t with flag bits in its low bits (and PAC/tag bits
        // above the virtual address on arm64e), naming the class and
        // listing its ivars, methods and protocols. Every pointer is
        // chased through the section table, bounds-checked per read.
        if !is64 {
            if objc_sections
                .iter()
                .any(|s| s.sectname == "__objc_classlist")
            {
                db.load_messages.push(
                    "[ObjC] 32-bit Objective-C metadata (__objc_classlist present) not parsed"
                        .to_string(),
                );
            }
        } else if let Some((classlist_addr, classlist_size)) = objc_sections
            .iter()
            .find(|s| {
                s.sectname == "__objc_classlist"
                    && (s.segname == "__DATA" || s.segname == "__DATA_CONST")
            })
            .or_else(|| {
                objc_sections
                    .iter()
                    .find(|s| s.sectname == "__objc_classlist")
            })
            .map(|s| (s.addr, s.size))
        {
            const MAX_CLASSES: usize = 10_000;
            const MAX_METHODS: usize = 100_000;
            const MAX_IVARS_PER_CLASS: usize = 4_096;
            const CLASS_DATA_MASK: u64 = 0x0000_ffff_ffff_fff8;
            let sections = &objc_sections;
            let mut recovered = 0usize;
            let mut swift_classes = 0usize;
            let mut method_budget = MAX_METHODS;
            let mut method_funcs: Vec<(u64, String)> = Vec::new();
            let mut dispatch_sites: Vec<DispatchSite> = Vec::new();
            let mut protocol_names: Vec<String> = Vec::new();
            let n_classes = (classlist_size / 8).min(MAX_CLASSES as u64) as usize;
            for i in 0..n_classes {
                let Some(class_addr) = classlist_addr
                    .checked_add(i as u64 * 8)
                    .and_then(|a| objc_u64(bytes, sections, le, a))
                else {
                    continue;
                };
                if class_addr == 0 {
                    continue;
                }
                // class_t: isa +0, superclass +8, cache +16..32,
                // vtable +32, data +40.
                let data_bits = objc_u64(bytes, sections, le, class_addr + 40).unwrap_or(0);
                let ro_addr = data_bits & CLASS_DATA_MASK;
                if ro_addr == 0 {
                    continue;
                }
                // class_ro_t: flags +0, instanceSize +8, ivarLayout +16,
                // name +24, baseMethods +32, baseProtocols +40, ivars +48.
                let Some(class_name) = objc_u64(bytes, sections, le, ro_addr + 24)
                    .and_then(|p| objc_cstr(bytes, sections, p))
                    .filter(|n| !n.is_empty())
                else {
                    continue;
                };
                let instance_size = objc_u32(bytes, sections, le, ro_addr + 8).unwrap_or(0);
                let is_swift = data_bits & 1 != 0;
                let mut fields: Vec<(String, String, usize)> = Vec::new();
                if let Some(ivars_addr) =
                    objc_u64(bytes, sections, le, ro_addr + 48).filter(|&a| a != 0)
                {
                    let raw_stride =
                        objc_u32(bytes, sections, le, ivars_addr).unwrap_or(0) as usize;
                    let stride = if raw_stride >= 32 { raw_stride } else { 32 };
                    let count = objc_u32(bytes, sections, le, ivars_addr + 4).unwrap_or(0) as usize;
                    for j in 0..count.min(MAX_IVARS_PER_CLASS) {
                        let Some(entry) = ivars_addr
                            .checked_add(8)
                            .and_then(|b| b.checked_add(j as u64 * stride as u64))
                        else {
                            break;
                        };
                        let Some(ivar_name) = objc_u64(bytes, sections, le, entry + 8)
                            .and_then(|p| objc_cstr(bytes, sections, p))
                        else {
                            continue;
                        };
                        let type_enc = objc_u64(bytes, sections, le, entry + 16)
                            .and_then(|p| objc_cstr(bytes, sections, p))
                            .unwrap_or_default();
                        // ivar_t.offset points at the storage holding
                        // this ivar's byte offset within an instance.
                        let offset = objc_u64(bytes, sections, le, entry)
                            .and_then(|p| objc_i32(bytes, sections, le, p))
                            .map(|v| v.max(0) as usize)
                            .unwrap_or(0);
                        fields.push((objc_type_name(&type_enc), ivar_name, offset));
                    }
                }
                if let Some(protocols_addr) =
                    objc_u64(bytes, sections, le, ro_addr + 40).filter(|&a| a != 0)
                    && let Some(count) = objc_u64(bytes, sections, le, protocols_addr)
                {
                    for k in 0..count.min(64) as usize {
                        let Some(proto_addr) = protocols_addr
                            .checked_add(8 + k as u64 * 8)
                            .and_then(|a| objc_u64(bytes, sections, le, a))
                        else {
                            break;
                        };
                        if let Some(pname) = objc_u64(bytes, sections, le, proto_addr + 8)
                            .and_then(|p| objc_cstr(bytes, sections, p))
                            && !pname.is_empty()
                            && protocol_names.len() < 64
                        {
                            protocol_names.push(pname);
                        }
                    }
                }
                if !db.data_symbols.contains(&(class_addr, class_name.clone())) {
                    db.data_symbols.push((class_addr, class_name.clone()));
                }
                db.local_types.push(LocalType {
                    name: class_name.clone(),
                    size: instance_size as usize,
                    fields,
                });
                recovered += 1;
                if is_swift {
                    swift_classes += 1;
                }
                if let Some(methods_addr) = objc_u64(bytes, sections, le, ro_addr + 32) {
                    method_funcs.extend(objc_method_list(
                        bytes,
                        sections,
                        le,
                        methods_addr,
                        &class_name,
                        false,
                        &mut method_budget,
                        &mut dispatch_sites,
                    ));
                }
                // Class methods live on the metaclass (isa's class_ro_t).
                if let Some(meta_ro) = objc_u64(bytes, sections, le, class_addr)
                    .filter(|&a| a != 0)
                    .and_then(|isa| objc_u64(bytes, sections, le, isa + 40))
                    .map(|bits| bits & CLASS_DATA_MASK)
                    .filter(|&a| a != 0 && a != ro_addr)
                    && let Some(methods_addr) = objc_u64(bytes, sections, le, meta_ro + 32)
                {
                    method_funcs.extend(objc_method_list(
                        bytes,
                        sections,
                        le,
                        methods_addr,
                        &class_name,
                        true,
                        &mut method_budget,
                        &mut dispatch_sites,
                    ));
                }
            }
            for site in dispatch_sites {
                DispatchSite::push_unique(&mut db.dispatch_sites, site);
            }
            db.load_messages
                .push(format!("[ObjC] {recovered} classes recovered"));
            if swift_classes > 0 {
                db.load_messages.push(format!(
                    "[ObjC] {swift_classes} Swift class(es) noted (FAST_DATA_IS_SWIFT set in class data bits)"
                ));
            }
            if !protocol_names.is_empty() {
                db.load_messages.push(format!(
                    "[ObjC] {} protocol(s) referenced: {}",
                    protocol_names.len(),
                    protocol_names.join(", ")
                ));
            }
            let n_methods = method_funcs.len();
            if n_methods > 0 {
                db.load_messages
                    .push(format!("[ObjC] {n_methods} method(s) recovered"));
            }
            let mut method_starts: Vec<u64> = db.functions.iter().map(|f| f.addr).collect();
            method_starts.extend(method_funcs.iter().map(|f| f.0));
            method_starts.sort_unstable();
            method_starts.dedup();
            for (imp, display) in &method_funcs {
                if !db.data_symbols.contains(&(*imp, display.clone())) {
                    db.data_symbols.push((*imp, display.clone()));
                }
                if let Some(f) = db.functions.iter_mut().find(|f| f.addr == *imp) {
                    if f.name == Database::sub_name(*imp) {
                        f.name = display.clone();
                    }
                    continue;
                }
                let Some(seg_end) = db
                    .segments
                    .iter()
                    .find(|s| s.executable && s.contains(*imp))
                    .map(|s| s.end())
                else {
                    continue;
                };
                let next_idx = method_starts.partition_point(|a| a <= imp);
                let bound = if next_idx < method_starts.len() {
                    method_starts[next_idx].min(seg_end)
                } else {
                    seg_end
                };
                if bound <= *imp {
                    continue;
                }
                let want = (bound - *imp).min(0x10000) as usize;
                let code = db.bytes_at(*imp, want);
                let instructions = isa_dec.sweep(&code, *imp);
                if instructions.is_empty() {
                    continue;
                }
                let end = instructions
                    .last()
                    .map(|x| x.addr + x.bytes.len() as u64)
                    .unwrap_or(*imp);
                db.functions.push(Function {
                    addr: *imp,
                    end,
                    name: display.clone(),
                    instructions,
                    pseudo: Vec::new(),
                    prototype: String::new(),
                    debug_locals: Vec::new(),
                    library: None,
                });
            }
        }
        parse_swift_metadata(&mut db, bytes, &objc_sections, le, is64);
        Ok(db)
    }
}

/// One section header from a segment command, for ObjC chasing.
struct MachoSection {
    segname: String,
    sectname: String,
    addr: u64,
    size: u64,
    offset: u64,
}

fn format_macho_uuid(uuid: &[u8; 16]) -> String {
    let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Map a Mach-O section name to the `debug_*` key `symbols::` uses:
/// `__debug_info` and `.debug_info` both become `debug_info`.
fn macho_debug_section_key(sectname: &str) -> Option<String> {
    let trimmed = sectname.trim_start_matches(|c| c == '_' || c == '.');
    trimmed.starts_with("debug_").then(|| trimmed.to_string())
}

/// LC_UUID and DWARF debug sections of a thin Mach-O, for matching a
/// sibling dSYM against the loaded file's UUID.
fn macho_uuid_and_debug_sections(bytes: &[u8]) -> (Option<[u8; 16]>, Vec<(String, Vec<u8>)>) {
    let mut uuid: Option<[u8; 16]> = None;
    let mut debug_sections: Vec<(String, Vec<u8>)> = Vec::new();
    let Some(magic) = bytes.get(..4) else {
        return (uuid, debug_sections);
    };
    let (le, is64) = match magic {
        b"\xcf\xfa\xed\xfe" => (true, true),
        b"\xfe\xed\xfa\xcf" => (false, true),
        b"\xce\xfa\xed\xfe" => (true, false),
        b"\xfe\xed\xfa\xce" => (false, false),
        _ => return (uuid, debug_sections),
    };
    let rd32 = |off: usize| -> Option<u32> {
        let s = bytes.get(off..off + 4)?;
        Some(if le {
            u32::from_le_bytes(s.try_into().ok()?)
        } else {
            u32::from_be_bytes(s.try_into().ok()?)
        })
    };
    let rd64 = |off: usize| -> Option<u64> {
        let s = bytes.get(off..off + 8)?;
        Some(if le {
            u64::from_le_bytes(s.try_into().ok()?)
        } else {
            u64::from_be_bytes(s.try_into().ok()?)
        })
    };
    let Some(ncmds) = rd32(16) else {
        return (uuid, debug_sections);
    };
    let mut off = if is64 { 32 } else { 28 };
    for _ in 0..ncmds {
        let Some(cmd) = rd32(off) else { break };
        let Some(cmdsize) = rd32(off + 4).map(|v| v as usize) else {
            break;
        };
        if cmdsize == 0 {
            break;
        }
        match cmd {
            0x1b if cmdsize >= 24 => {
                if let Some(raw) = bytes.get(off + 8..off + 24)
                    && raw.len() == 16
                {
                    let mut uuid_bytes = [0u8; 16];
                    uuid_bytes.copy_from_slice(raw);
                    uuid = Some(uuid_bytes);
                }
            }
            0x19 if is64 => {
                let nsects = rd32(off + 64).unwrap_or(0) as usize;
                for i in 0..nsects {
                    let Some(soff) = off
                        .checked_add(72)
                        .and_then(|b| b.checked_add(i.saturating_mul(80)))
                    else {
                        break;
                    };
                    if soff + 80 > off + cmdsize || bytes.get(soff..soff + 80).is_none() {
                        break;
                    }
                    let sectname =
                        String::from_utf8_lossy(bytes.get(soff..soff + 16).unwrap_or(&[]))
                            .trim_end_matches('\0')
                            .to_string();
                    let Some(key) = macho_debug_section_key(&sectname) else {
                        continue;
                    };
                    if debug_sections.iter().any(|(n, _)| n == &key) {
                        continue;
                    }
                    let size = rd64(soff + 40).unwrap_or(0);
                    let offset = rd32(soff + 48).unwrap_or(0) as u64;
                    let (Ok(start), Some(end)) =
                        (usize::try_from(offset), offset.checked_add(size))
                    else {
                        continue;
                    };
                    let Ok(end) = usize::try_from(end) else {
                        continue;
                    };
                    if let Some(data) = bytes.get(start..end) {
                        debug_sections.push((key, data.to_vec()));
                    }
                }
            }
            0x1 if !is64 => {
                let nsects = rd32(off + 48).unwrap_or(0) as usize;
                for i in 0..nsects {
                    let Some(soff) = off
                        .checked_add(56)
                        .and_then(|b| b.checked_add(i.saturating_mul(68)))
                    else {
                        break;
                    };
                    if soff + 68 > off + cmdsize || bytes.get(soff..soff + 68).is_none() {
                        break;
                    }
                    let sectname =
                        String::from_utf8_lossy(bytes.get(soff..soff + 16).unwrap_or(&[]))
                            .trim_end_matches('\0')
                            .to_string();
                    let Some(key) = macho_debug_section_key(&sectname) else {
                        continue;
                    };
                    if debug_sections.iter().any(|(n, _)| n == &key) {
                        continue;
                    }
                    let size = rd32(soff + 36).unwrap_or(0) as u64;
                    let offset = rd32(soff + 40).unwrap_or(0) as u64;
                    let (Ok(start), Some(end)) =
                        (usize::try_from(offset), offset.checked_add(size))
                    else {
                        continue;
                    };
                    let Ok(end) = usize::try_from(end) else {
                        continue;
                    };
                    if let Some(data) = bytes.get(start..end) {
                        debug_sections.push((key, data.to_vec()));
                    }
                }
            }
            _ => {}
        }
        let Some(next) = off.checked_add(cmdsize) else {
            break;
        };
        off = next;
    }
    (uuid, debug_sections)
}

/// Map a virtual address to (file offset, bytes left in its section).
fn objc_locate(sections: &[MachoSection], addr: u64) -> Option<(usize, u64)> {
    for s in sections {
        if s.size == 0 {
            continue;
        }
        if let Some(rel) = addr.checked_sub(s.addr)
            && rel < s.size
            && let Some(foff) = s.offset.checked_add(rel)
        {
            return Some((foff as usize, s.size - rel));
        }
    }
    None
}

fn objc_bytes<'a>(
    bytes: &'a [u8],
    sections: &[MachoSection],
    addr: u64,
    len: u64,
) -> Option<&'a [u8]> {
    let (foff, remaining) = objc_locate(sections, addr)?;
    if len <= remaining {
        bytes.get(foff..foff.checked_add(len as usize)?)
    } else {
        None
    }
}

fn objc_u32(bytes: &[u8], sections: &[MachoSection], le: bool, addr: u64) -> Option<u32> {
    let s = objc_bytes(bytes, sections, addr, 4)?;
    Some(if le {
        u32::from_le_bytes(s.try_into().ok()?)
    } else {
        u32::from_be_bytes(s.try_into().ok()?)
    })
}

fn objc_i32(bytes: &[u8], sections: &[MachoSection], le: bool, addr: u64) -> Option<i32> {
    objc_u32(bytes, sections, le, addr).map(|v| v as i32)
}

fn objc_u64(bytes: &[u8], sections: &[MachoSection], le: bool, addr: u64) -> Option<u64> {
    let s = objc_bytes(bytes, sections, addr, 8)?;
    Some(if le {
        u64::from_le_bytes(s.try_into().ok()?)
    } else {
        u64::from_be_bytes(s.try_into().ok()?)
    })
}

fn objc_cstr(bytes: &[u8], sections: &[MachoSection], addr: u64) -> Option<String> {
    const MAX_CSTR: u64 = 8192;
    let (foff, remaining) = objc_locate(sections, addr)?;
    let avail = remaining.min(MAX_CSTR) as usize;
    let slice = bytes.get(foff..foff.checked_add(avail)?)?;
    let end = slice.iter().position(|&b| b == 0)?;
    let text = String::from_utf8_lossy(&slice[..end]).into_owned();
    if text.chars().all(|c| !c.is_control() || c == '\t') {
        Some(text)
    } else {
        None
    }
}

/// Map an Objective-C type encoding to a readable field type.
fn objc_type_name(enc: &str) -> String {
    if enc.len() > 3 && enc.starts_with("@\"") && enc.ends_with('"') {
        return format!("{} *", &enc[2..enc.len() - 1]);
    }
    match enc {
        "c" => "char".to_string(),
        "i" => "int".to_string(),
        "s" => "short".to_string(),
        "l" => "long".to_string(),
        "q" => "long long".to_string(),
        "C" => "unsigned char".to_string(),
        "I" => "unsigned int".to_string(),
        "S" => "unsigned short".to_string(),
        "L" => "unsigned long".to_string(),
        "Q" => "unsigned long long".to_string(),
        "f" => "float".to_string(),
        "d" => "double".to_string(),
        "B" => "bool".to_string(),
        "v" => "void".to_string(),
        "*" => "char *".to_string(),
        "@" => "id".to_string(),
        "#" => "Class".to_string(),
        ":" => "SEL".to_string(),
        _ if enc.is_empty() => "id".to_string(),
        _ => enc.to_string(),
    }
}

/// Parse a method_list_t: header (entsize_and_flags, count) then entries.
/// Relative lists (flag 0x8000_0000) hold three i32 offsets per method,
/// each relative to that method_t's own address; plain lists hold
/// (name, types, imp) pointer triples. Returns (imp, "-[Class sel]") and
/// appends one [`DispatchSite`] per valid method at its exact `method_t`
/// byte offset from the list header.
fn objc_method_list(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    addr: u64,
    class_name: &str,
    is_class_method: bool,
    budget: &mut usize,
    dispatch_sites: &mut Vec<DispatchSite>,
) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    if addr == 0 || *budget == 0 {
        return out;
    }
    let Some(entsize_and_flags) = objc_u32(bytes, sections, le, addr) else {
        return out;
    };
    let Some(count) = objc_u32(bytes, sections, le, addr + 4) else {
        return out;
    };
    let relative = entsize_and_flags & 0x8000_0000 != 0;
    let min_stride: usize = if relative { 12 } else { 24 };
    let mut stride = (entsize_and_flags & 0xffff) as usize;
    if stride < min_stride {
        stride = min_stride;
    }
    let prefix = if is_class_method { "+" } else { "-" };
    for i in 0..(count as usize).min(*budget) {
        let Some(entry) = addr
            .checked_add(8)
            .and_then(|b| b.checked_add(i as u64 * stride as u64))
        else {
            break;
        };
        *budget -= 1;
        let (sel, imp) = if relative {
            let (Some(name_off), Some(imp_off)) = (
                objc_i32(bytes, sections, le, entry),
                objc_i32(bytes, sections, le, entry + 8),
            ) else {
                continue;
            };
            let Some(name_addr) = (entry as i64)
                .checked_add(name_off as i64)
                .filter(|&a| a >= 0)
                .map(|a| a as u64)
            else {
                continue;
            };
            let imp = (entry as i64)
                .checked_add(imp_off as i64)
                .filter(|&a| a >= 0)
                .map(|a| a as u64)
                .unwrap_or(0);
            (
                objc_cstr(bytes, sections, name_addr).unwrap_or_default(),
                imp,
            )
        } else {
            let sel = objc_u64(bytes, sections, le, entry)
                .and_then(|p| objc_cstr(bytes, sections, p))
                .unwrap_or_default();
            let imp = objc_u64(bytes, sections, le, entry + 16).unwrap_or(0);
            (sel, imp)
        };
        if !sel.is_empty() && imp != 0 {
            out.push((imp, format!("{prefix}[{class_name} {sel}]")));
            DispatchSite::push_unique(
                dispatch_sites,
                DispatchSite::new(
                    class_name.to_string(),
                    sel,
                    entry - addr,
                    imp,
                    if is_class_method {
                        DispatchKind::ObjcClassMethodList
                    } else {
                        DispatchKind::ObjcInstanceMethodList
                    },
                    is_class_method,
                ),
            );
        }
    }
    out
}

const MAX_SWIFT_TYPES: usize = 10_000;
const MAX_SWIFT_PROTOCOLS: usize = 10_000;
const MAX_SWIFT_FIELDS: usize = 100_000;
const MAX_SWIFT_FIELDS_PER_TYPE: usize = 4_096;
const MAX_SWIFT_NAME_BYTES: usize = 256;
const MAX_SWIFT_TYPE_BYTES: usize = 512;
const MAX_SWIFT_DEPTH: usize = 16;

struct SwiftProtocolInfo {
    addr: u64,
    name: String,
    requirement_signature_count: u32,
    requirement_count: u32,
    associated_type_names: Option<String>,
}

fn swift_u16(bytes: &[u8], sections: &[MachoSection], le: bool, addr: u64) -> Option<u16> {
    let s = objc_bytes(bytes, sections, addr, 2)?;
    Some(if le {
        u16::from_le_bytes(s.try_into().ok()?)
    } else {
        u16::from_be_bytes(s.try_into().ok()?)
    })
}

fn swift_rel_direct_target(field_addr: u64, raw: u32, low_mask: u32) -> Option<u64> {
    let offset = (raw & !low_mask) as i32;
    if offset == 0 {
        return None;
    }
    field_addr.checked_add_signed(i64::from(offset))
}

fn swift_rel_direct_addr(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    field_addr: u64,
    low_mask: u32,
) -> Option<u64> {
    let raw = objc_u32(bytes, sections, le, field_addr)?;
    swift_rel_direct_target(field_addr, raw, low_mask)
}

fn swift_strip_pac(ptr: u64) -> u64 {
    if ptr <= 0x0000_ffff_ffff_ffff {
        ptr
    } else {
        ptr & 0x0000_ffff_ffff_ffff
    }
}

fn swift_rel_parent(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    field_addr: u64,
) -> Option<u64> {
    let raw = objc_u32(bytes, sections, le, field_addr)?;
    if raw == 0 {
        return None;
    }
    let indirect = raw & 1 != 0;
    let offset = (raw & !1) as i32;
    if offset == 0 {
        return None;
    }
    let addr = field_addr.checked_add_signed(i64::from(offset))?;
    if indirect {
        objc_u64(bytes, sections, le, addr).map(swift_strip_pac)
    } else {
        Some(addr)
    }
}

fn swift_cstr(bytes: &[u8], sections: &[MachoSection], addr: u64, max: usize) -> Option<String> {
    let (foff, remaining) = objc_locate(sections, addr)?;
    let avail = remaining.min(max as u64) as usize;
    let slice = bytes.get(foff..foff.checked_add(avail)?)?;
    let end = slice.iter().position(|&b| b == 0)?;
    let text = String::from_utf8_lossy(&slice[..end]).into_owned();
    if text.is_empty() || text.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(text)
}

fn swift_rel_cstr(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    field_addr: u64,
    max: usize,
) -> Option<String> {
    let raw = objc_u32(bytes, sections, le, field_addr)?;
    if raw == 0 {
        return None;
    }
    let target = field_addr.checked_add_signed(i64::from(raw as i32))?;
    swift_cstr(bytes, sections, target, max)
}

fn swift_context_name(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    addr: u64,
    depth: usize,
    seen: &mut Vec<u64>,
) -> Option<String> {
    if depth == 0 || seen.len() >= MAX_SWIFT_DEPTH || seen.contains(&addr) {
        return None;
    }
    let flags = objc_u32(bytes, sections, le, addr)?;
    let kind = (flags & 0x1f) as u8;
    if !matches!(kind, 0 | 3 | 16 | 17 | 18) {
        return None;
    }
    let own = swift_rel_cstr(
        bytes,
        sections,
        le,
        addr.checked_add(8)?,
        MAX_SWIFT_NAME_BYTES,
    )?;
    seen.push(addr);
    let parent_name = if kind == 0 {
        None
    } else {
        swift_rel_parent(bytes, sections, le, addr.checked_add(4)?)
            .and_then(|parent| swift_context_name(bytes, sections, le, parent, depth - 1, seen))
    };
    seen.pop();
    let full = match parent_name {
        Some(parent) if !parent.is_empty() => format!("{parent}.{own}"),
        _ => own,
    };
    if full.len() > MAX_SWIFT_NAME_BYTES * 2 {
        return None;
    }
    Some(full)
}

fn swift_protocol_at(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    addr: u64,
) -> Option<SwiftProtocolInfo> {
    let flags = objc_u32(bytes, sections, le, addr)?;
    if flags & 0x1f != 3 {
        return None;
    }
    let mut seen = Vec::new();
    let name = swift_context_name(bytes, sections, le, addr, MAX_SWIFT_DEPTH, &mut seen)?;
    let requirement_signature_count = addr
        .checked_add(12)
        .and_then(|a| objc_u32(bytes, sections, le, a))
        .unwrap_or(0);
    let requirement_count = addr
        .checked_add(16)
        .and_then(|a| objc_u32(bytes, sections, le, a))
        .unwrap_or(0);
    let associated_type_names = addr
        .checked_add(20)
        .and_then(|a| swift_rel_cstr(bytes, sections, le, a, MAX_SWIFT_NAME_BYTES));
    Some(SwiftProtocolInfo {
        addr,
        name,
        requirement_signature_count,
        requirement_count,
        associated_type_names,
    })
}

fn swift_field_type_name(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    field_addr: u64,
) -> String {
    let Some(raw) = swift_rel_cstr(bytes, sections, le, field_addr, MAX_SWIFT_TYPE_BYTES) else {
        return "?".to_string();
    };
    if let Some(name) = crate::symbols::demangle::swift_type_name(&raw) {
        return name;
    }
    if raw.len() <= 128 && raw.chars().all(|c| c.is_ascii_graphic()) {
        raw
    } else {
        "?".to_string()
    }
}

fn swift_parse_fields(
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    type_addr: u64,
    context_kind: u8,
    budget: &mut usize,
) -> Vec<(String, String, usize)> {
    let mut out = Vec::new();
    if *budget == 0 {
        return out;
    }
    let Some(desc_addr) = type_addr
        .checked_add(16)
        .and_then(|field| swift_rel_direct_addr(bytes, sections, le, field, 0))
    else {
        return out;
    };
    let Some(desc_kind) = desc_addr
        .checked_add(8)
        .and_then(|a| swift_u16(bytes, sections, le, a))
    else {
        return out;
    };
    let kind_ok = match context_kind {
        16 => matches!(desc_kind, 1 | 7),
        17 => desc_kind == 0,
        18 => matches!(desc_kind, 2 | 3),
        _ => false,
    };
    if !kind_ok
        || desc_addr
            .checked_add(10)
            .and_then(|a| swift_u16(bytes, sections, le, a))
            != Some(12)
    {
        return out;
    }
    let count = desc_addr
        .checked_add(12)
        .and_then(|a| objc_u32(bytes, sections, le, a))
        .unwrap_or(0) as usize;
    let Some((_, desc_remaining)) = objc_locate(sections, desc_addr) else {
        return out;
    };
    let section_records = usize::try_from(desc_remaining.saturating_sub(16) / 12).unwrap_or(0);
    let count = count
        .min(MAX_SWIFT_FIELDS_PER_TYPE)
        .min(section_records)
        .min(*budget);
    for i in 0..count {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Some(record) = (i as u64)
            .checked_mul(12)
            .and_then(|off| desc_addr.checked_add(16)?.checked_add(off))
        else {
            break;
        };
        let Some(name) = record
            .checked_add(8)
            .and_then(|f| swift_rel_cstr(bytes, sections, le, f, MAX_SWIFT_NAME_BYTES))
        else {
            continue;
        };
        let type_name = record
            .checked_add(4)
            .map(|f| swift_field_type_name(bytes, sections, le, f))
            .unwrap_or_else(|| "?".to_string());
        out.push((type_name, name, 0));
    }
    out
}

fn parse_swift_metadata(
    db: &mut Database,
    bytes: &[u8],
    sections: &[MachoSection],
    le: bool,
    is64: bool,
) {
    let has_swift_metadata = sections.iter().any(|s| {
        matches!(
            s.sectname.as_str(),
            "__swift5_types"
                | "__swift5_types2"
                | "__swift5_protos"
                | "__swift5_fieldmd"
                | "__swift5_proto"
        )
    });
    if !has_swift_metadata {
        return;
    }
    if !is64 {
        db.load_messages
            .push("[Swift] 32-bit Swift 5 metadata sections present; not parsed".to_string());
        return;
    }
    let types_sections: Vec<&MachoSection> = sections
        .iter()
        .filter(|s| matches!(s.sectname.as_str(), "__swift5_types" | "__swift5_types2"))
        .collect();
    let protos_section = sections.iter().find(|s| s.sectname == "__swift5_protos");
    let fieldmd_present = sections.iter().any(|s| s.sectname == "__swift5_fieldmd");
    let proto_conformance_section = sections.iter().find(|s| s.sectname == "__swift5_proto");

    let mut classes = 0usize;
    let mut structs = 0usize;
    let mut enums = 0usize;
    let mut types_recovered = 0usize;
    let mut fields_recovered = 0usize;
    let mut malformed = 0usize;
    let mut seen_types: Vec<u64> = Vec::new();
    let mut seen_protocols: Vec<u64> = Vec::new();
    let mut protocol_infos: Vec<SwiftProtocolInfo> = Vec::new();
    let mut field_budget = MAX_SWIFT_FIELDS;
    let mut type_entry_budget = MAX_SWIFT_TYPES;

    for section in &types_sections {
        if section.size % 4 != 0 {
            db.load_messages.push(format!(
                "[Swift] {} size {} is not a multiple of 4; trailing byte(s) ignored",
                section.sectname, section.size
            ));
        }
        let raw_entries = section.size / 4;
        let n_entries = raw_entries.min(type_entry_budget as u64) as usize;
        if raw_entries > n_entries as u64 {
            malformed = malformed.saturating_add(1);
        }
        type_entry_budget -= n_entries;
        for i in 0..n_entries {
            let Some(entry_addr) = (i as u64)
                .checked_mul(4)
                .and_then(|off| section.addr.checked_add(off))
            else {
                break;
            };
            let Some(raw) = objc_u32(bytes, sections, le, entry_addr) else {
                malformed += 1;
                continue;
            };
            if raw == 0 {
                continue;
            }
            let ref_kind = raw & 3;
            if ref_kind > 1 {
                continue;
            }
            let Some(mut target) = swift_rel_direct_target(entry_addr, raw, 3) else {
                malformed += 1;
                continue;
            };
            if ref_kind == 1 {
                let Some(ptr) = objc_u64(bytes, sections, le, target) else {
                    malformed += 1;
                    continue;
                };
                target = swift_strip_pac(ptr);
            }
            let Some(flags) = objc_u32(bytes, sections, le, target) else {
                malformed += 1;
                continue;
            };
            let context_kind = (flags & 0x1f) as u8;
            match context_kind {
                16 | 17 | 18 => {
                    if seen_types.contains(&target) {
                        continue;
                    }
                    seen_types.push(target);
                    let mut seen = Vec::new();
                    let Some(name) =
                        swift_context_name(bytes, sections, le, target, MAX_SWIFT_DEPTH, &mut seen)
                    else {
                        malformed += 1;
                        continue;
                    };
                    let fields = swift_parse_fields(
                        bytes,
                        sections,
                        le,
                        target,
                        context_kind,
                        &mut field_budget,
                    );
                    fields_recovered += fields.len();
                    match context_kind {
                        16 => classes += 1,
                        17 => structs += 1,
                        18 => enums += 1,
                        _ => {}
                    }
                    if !db
                        .data_symbols
                        .iter()
                        .any(|(addr, existing)| *addr == target && *existing == name)
                    {
                        db.data_symbols.push((target, name.clone()));
                    }
                    if let Some(existing) = db.local_types.iter_mut().find(|t| t.name == name) {
                        if existing.fields.is_empty() {
                            existing.fields = fields;
                        }
                    } else {
                        db.local_types.push(LocalType {
                            name,
                            size: 0,
                            fields,
                        });
                    }
                    types_recovered += 1;
                }
                3 => {
                    if let Some(info) = swift_protocol_at(bytes, sections, le, target) {
                        if !seen_protocols.contains(&info.addr) {
                            seen_protocols.push(info.addr);
                            if !db.data_symbols.iter().any(|(addr, existing)| {
                                *addr == info.addr && *existing == info.name
                            }) {
                                db.data_symbols.push((info.addr, info.name.clone()));
                            }
                            protocol_infos.push(info);
                        }
                    } else {
                        malformed += 1;
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(section) = protos_section {
        if section.size % 4 != 0 {
            db.load_messages.push(format!(
                "[Swift] {} size {} is not a multiple of 4; trailing byte(s) ignored",
                section.sectname, section.size
            ));
        }
        let raw_entries = section.size / 4;
        if raw_entries > MAX_SWIFT_PROTOCOLS as u64 {
            malformed = malformed.saturating_add(1);
        }
        let n_entries = raw_entries.min(MAX_SWIFT_PROTOCOLS as u64) as usize;
        for i in 0..n_entries {
            let Some(entry_addr) = (i as u64)
                .checked_mul(4)
                .and_then(|off| section.addr.checked_add(off))
            else {
                break;
            };
            let Some(raw) = objc_u32(bytes, sections, le, entry_addr) else {
                malformed += 1;
                continue;
            };
            if raw == 0 {
                continue;
            }
            let indirect = raw & 1 != 0;
            let Some(mut target) = swift_rel_direct_target(entry_addr, raw, 3) else {
                malformed += 1;
                continue;
            };
            if indirect {
                let Some(ptr) = objc_u64(bytes, sections, le, target) else {
                    malformed += 1;
                    continue;
                };
                target = swift_strip_pac(ptr);
            }
            if let Some(info) = swift_protocol_at(bytes, sections, le, target) {
                if !seen_protocols.contains(&info.addr) {
                    seen_protocols.push(info.addr);
                    if !db
                        .data_symbols
                        .iter()
                        .any(|(addr, existing)| *addr == info.addr && *existing == info.name)
                    {
                        db.data_symbols.push((info.addr, info.name.clone()));
                    }
                    protocol_infos.push(info);
                }
            } else {
                malformed += 1;
            }
        }
    }

    let associated_types_count: usize = protocol_infos
        .iter()
        .map(|p| {
            p.associated_type_names
                .as_deref()
                .map(|s| s.split_whitespace().count())
                .unwrap_or(0)
        })
        .sum();
    if !types_sections.is_empty() {
        let mut msg = format!(
            "[Swift] {types_recovered} type(s) recovered ({} class(es), {} struct(s), {} enum(s), {fields_recovered} field(s))",
            classes, structs, enums
        );
        if fieldmd_present && fields_recovered > 0 {
            msg.push_str("; field byte offsets not decoded");
        }
        if malformed > 0 {
            msg.push_str(&format!("; {malformed} malformed reference(s) skipped"));
        }
        db.load_messages.push(msg);
    } else if fieldmd_present {
        db.load_messages.push(
            "[Swift] __swift5_fieldmd present but no __swift5_types descriptor list".to_string(),
        );
    }
    if protos_section.is_some() || !protocol_infos.is_empty() {
        if protocol_infos.is_empty() {
            db.load_messages.push(format!(
                "[Swift] 0 protocol(s) recovered from __swift5_protos{}",
                if malformed > 0 {
                    format!("; {malformed} malformed reference(s) skipped")
                } else {
                    String::new()
                }
            ));
        } else {
            let names: Vec<&str> = protocol_infos
                .iter()
                .take(32)
                .map(|p| p.name.as_str())
                .collect();
            let more = if protocol_infos.len() > names.len() {
                format!(", ... (+{})", protocol_infos.len() - names.len())
            } else {
                String::new()
            };
            let req: u64 = protocol_infos
                .iter()
                .map(|p| u64::from(p.requirement_count))
                .sum();
            let req_sig: u64 = protocol_infos
                .iter()
                .map(|p| u64::from(p.requirement_signature_count))
                .sum();
            let mut detail = String::new();
            if req > 0 || req_sig > 0 {
                detail.push_str(&format!(
                    " ({req} requirement(s), {req_sig} signature requirement(s))"
                ));
            }
            if associated_types_count > 0 {
                detail.push_str(&format!(
                    ", {associated_types_count} associated type name(s)"
                ));
            }
            db.load_messages.push(format!(
                "[Swift] {} protocol(s) recovered: {}{}{}",
                protocol_infos.len(),
                names.join(", "),
                more,
                detail
            ));
        }
    }
    if let Some(section) = proto_conformance_section {
        db.load_messages.push(format!(
            "[Swift] __swift5_proto: {} protocol conformance record(s) not decoded",
            section.size / 4
        ));
    }
}

fn be32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes(slice.try_into().ok()?))
}

fn cs_cstr(bytes: &[u8], start: usize, limit: usize) -> String {
    let Some(slice) = bytes.get(start..limit.min(bytes.len())) else {
        return String::new();
    };
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn parse_code_directory(blob: &[u8], slot: u32, messages: &mut Vec<String>) {
    if blob.len() < 44 {
        messages.push(format!(
            "[macho] code signature: CodeDirectory slot {slot} truncated ({} byte(s))",
            blob.len()
        ));
        return;
    }
    let version = be32_at(blob, 8).unwrap_or(0);
    let flags = be32_at(blob, 12).unwrap_or(0);
    let ident_off = be32_at(blob, 20).unwrap_or(0) as usize;
    let hash_size = blob[36];
    let hash_type = blob[37];
    let ident = if ident_off != 0 && ident_off < blob.len() {
        cs_cstr(blob, ident_off, blob.len())
    } else {
        String::new()
    };
    messages.push(format!(
        "[macho] code signature: signed CodeDirectory slot {slot} version={version:#x} flags={flags:#x} hashType={hash_type} hashSize={hash_size} ident=\"{ident}\""
    ));
}

fn parse_entitlements(blob: &[u8], slot: u32, messages: &mut Vec<String>) {
    let payload: &[u8] = if blob.first().is_some_and(|&b| b == b'<') {
        blob
    } else if blob.len() > 8 {
        &blob[8..]
    } else {
        blob
    };
    let xml = String::from_utf8_lossy(payload).into_owned();
    let key_count = xml.matches("<key>").count();
    let mut keys: Vec<String> = Vec::new();
    let mut rest = xml.as_str();
    while keys.len() < 64 {
        let Some(open) = rest.find("<key>") else {
            break;
        };
        let after = &rest[open + "<key>".len()..];
        let Some(close) = after.find("</key>") else {
            break;
        };
        let key = after[..close].trim();
        if !key.is_empty() {
            keys.push(key.chars().take(64).collect());
        }
        rest = &after[close + "</key>".len()..];
    }
    let truncated: String = xml.chars().take(1024).collect();
    messages.push(format!(
        "[macho] code signature: entitlements slot {slot} ({} byte(s), {key_count} key(s)): {truncated}",
        payload.len()
    ));
    if !keys.is_empty() {
        messages.push(format!(
            "[macho] code signature: entitlement keys: {}",
            keys.join(", ")
        ));
    }
}

fn parse_code_signature(bytes: &[u8], dataoff: usize, datasize: usize, messages: &mut Vec<String>) {
    const CS_MAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
    const CS_MAGIC_EMBEDDED_SIGNATURE_OLD: u32 = 0xfade_0b02;
    const CS_MAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
    const CS_MAGIC_REQUIREMENT: u32 = 0xfade_0c00;
    const CS_MAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
    const CS_MAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
    const CS_MAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
    const CSSLOT_SIGNATURESLOT: u32 = 0x1_0000;

    if datasize < 12 || dataoff >= bytes.len() {
        messages.push(format!(
            "[macho] code signature: truncated superblob at {dataoff:#x} ({datasize} byte(s))"
        ));
        return;
    }
    let magic = be32_at(bytes, dataoff).unwrap_or(0);
    if magic != CS_MAGIC_EMBEDDED_SIGNATURE && magic != CS_MAGIC_EMBEDDED_SIGNATURE_OLD {
        messages.push(format!(
            "[macho] code signature: unexpected superblob magic {magic:#010x} at {dataoff:#x}"
        ));
        return;
    }
    let declared_len = be32_at(bytes, dataoff + 4).unwrap_or(0) as usize;
    let count = be32_at(bytes, dataoff + 8).unwrap_or(0) as usize;
    let file_end = dataoff
        .checked_add(datasize)
        .map(|end| end.min(bytes.len()))
        .unwrap_or(bytes.len());
    let mut superblob_end = file_end;
    if declared_len >= 12 {
        superblob_end = dataoff
            .checked_add(declared_len)
            .map(|end| end.min(superblob_end))
            .unwrap_or(superblob_end);
    }
    let Some(index_end_rel) = count
        .checked_mul(8)
        .and_then(|entries| entries.checked_add(12))
    else {
        messages.push("[macho] code signature: superblob index overflow".to_string());
        return;
    };
    if dataoff
        .checked_add(index_end_rel)
        .is_none_or(|end| end > superblob_end)
    {
        messages.push(format!(
            "[macho] code signature: truncated superblob index ({count} entries)"
        ));
        return;
    }
    messages.push(format!(
        "[macho] code signature: superblob {} byte(s), {count} blob(s)",
        superblob_end - dataoff
    ));
    for i in 0..count {
        let entry_off = dataoff + 12 + i * 8;
        let slot = be32_at(bytes, entry_off).unwrap_or(0);
        let blob_rel = be32_at(bytes, entry_off + 4).unwrap_or(0) as usize;
        let Some(blob_start) = dataoff.checked_add(blob_rel) else {
            messages.push(format!(
                "[macho] code signature: slot {slot} offset overflow"
            ));
            continue;
        };
        if blob_start
            .checked_add(8)
            .is_none_or(|end| end > superblob_end)
        {
            messages.push(format!(
                "[macho] code signature: slot {slot} blob truncated at {blob_start:#x}"
            ));
            continue;
        }
        let blob_magic = be32_at(bytes, blob_start).unwrap_or(0);
        let blob_len = be32_at(bytes, blob_start + 4).unwrap_or(0) as usize;
        if blob_len < 8 {
            messages.push(format!(
                "[macho] code signature: slot {slot} blob length {blob_len} too small"
            ));
            continue;
        }
        let blob_end = blob_start
            .checked_add(blob_len)
            .map(|end| end.min(superblob_end))
            .unwrap_or(superblob_end);
        let Some(blob) = bytes.get(blob_start..blob_end) else {
            continue;
        };
        let is_code_directory = blob_magic == CS_MAGIC_CODEDIRECTORY
            || (slot == 0
                || (0x1000..0x1006).contains(&slot) && blob_magic == CS_MAGIC_CODEDIRECTORY);
        let payload_is_xml = blob.get(8..).is_some_and(|payload| {
            payload.iter().find(|&&b| !b.is_ascii_whitespace()) == Some(&b'<')
        }) || blob.first() == Some(&b'<');
        if is_code_directory {
            parse_code_directory(blob, slot, messages);
        } else if blob_magic == CS_MAGIC_EMBEDDED_ENTITLEMENTS || payload_is_xml {
            parse_entitlements(blob, slot, messages);
        } else if blob_magic == CS_MAGIC_BLOBWRAPPER || slot == CSSLOT_SIGNATURESLOT {
            messages.push(format!(
                "[macho] code signature: CMS signature present (slot {slot:#x}, {} byte(s))",
                blob.len()
            ));
        } else if blob_magic == CS_MAGIC_REQUIREMENT
            || blob_magic == CS_MAGIC_REQUIREMENTS
            || slot == 2
        {
            messages.push(format!(
                "[macho] code signature: requirements blob present (slot {slot}, magic {blob_magic:#010x}, {} byte(s))",
                blob.len()
            ));
        } else {
            messages.push(format!(
                "[macho] code signature: slot {slot} blob magic {blob_magic:#010x} ({} byte(s))",
                blob.len()
            ));
        }
    }
}
