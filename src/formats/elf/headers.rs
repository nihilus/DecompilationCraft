//! ELF header, program-header and section-header parsing plus shared
//! reading primitives.

use crate::formats::segment;
use crate::model::Database;

// MIPS e_flags ASE bits (binutils-gdb include/elf/mips.h, "Processor
// specific flags for the ELF header e_flags field"):
//   EF_MIPS_ARCH_ASE            0x0f000000 (mask, bits 24-27)
//   EF_MIPS_ARCH_ASE_MDMX       0x08000000
//   EF_MIPS_ARCH_ASE_M16        0x04000000
//   EF_MIPS_ARCH_ASE_MICROMIPS  0x02000000
//   EF_MIPS_ARCH                0xf0000000 (bits 28-31: _1 0x00000000,
//     _2 0x10000000, _3 0x20000000, _4 0x30000000, _5 0x40000000,
//     _32 0x50000000, _64 0x60000000, _32R2 0x70000000,
//     _64R2 0x80000000, _32R6 0x90000000, _64R6 0xa0000000)
// There is no DSP bit in e_flags: DSP is AFL_ASE_DSP (0x00000001) in
// the ases word of .MIPS.abiflags, which is not consulted here.
pub(super) const EF_MIPS_ARCH_ASE_MDMX: u32 = 0x0800_0000;
pub(super) const EF_MIPS_ARCH_ASE_M16: u32 = 0x0400_0000;
pub(super) const EF_MIPS_ARCH_ASE_MICROMIPS: u32 = 0x0200_0000;

pub(super) const ET_REL: u16 = 1;
pub(super) const ET_CORE: u16 = 4;
pub(super) const ET_EXEC: u16 = 2;
pub(super) const ET_DYN: u16 = 3;
pub(super) const SHT_RELA: u32 = 4;
pub(super) const SHT_REL: u32 = 9;
pub(super) const STB_GLOBAL: u8 = 1;
pub(super) const STT_NOTYPE: u8 = 0;
pub(super) const STT_FUNC: u8 = 2;
pub(super) const STT_SECTION: u8 = 3;
pub(super) const STT_TLS: u8 = 6;
// Program-header hardening types and PF_X (<elf.h>).
pub(super) const PT_INTERP: u32 = 3;
pub(super) const PT_TLS: u32 = 7;
pub(super) const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
pub(super) const PT_GNU_STACK: u32 = 0x6474_e551;
pub(super) const PT_GNU_RELRO: u32 = 0x6474_e552;
pub(super) const PF_X: u32 = 1;

pub(super) struct Header {
    pub(super) e_type: u16,
    pub(super) machine: u16,
    pub(super) entry: u64,
    pub(super) phoff: u64,
    pub(super) shoff: u64,
    pub(super) phentsize: u64,
    pub(super) phnum: u64,
    pub(super) shentsize: u64,
    pub(super) shnum: u64,
    pub(super) shstrndx: u64,
    pub(super) e_flags: u32,
}

pub(super) struct Reader<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) is64: bool,
    pub(super) le: bool,
}

impl<'a> Reader<'a> {
    pub(super) fn slice(&self, off: u64, len: u64) -> Option<&'a [u8]> {
        let start = usize::try_from(off).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.bytes.get(start..end)
    }
    pub(super) fn u16(&self, off: u64) -> Option<u16> {
        let s = self.slice(off, 2)?;
        Some(if self.le {
            u16::from_le_bytes(s.try_into().ok()?)
        } else {
            u16::from_be_bytes(s.try_into().ok()?)
        })
    }
    pub(super) fn u32(&self, off: u64) -> Option<u32> {
        let s = self.slice(off, 4)?;
        Some(if self.le {
            u32::from_le_bytes(s.try_into().ok()?)
        } else {
            u32::from_be_bytes(s.try_into().ok()?)
        })
    }
    pub(super) fn u64(&self, off: u64) -> Option<u64> {
        let s = self.slice(off, 8)?;
        Some(if self.le {
            u64::from_le_bytes(s.try_into().ok()?)
        } else {
            u64::from_be_bytes(s.try_into().ok()?)
        })
    }
    pub(super) fn word(&self, off: u64) -> Option<u64> {
        if self.is64 {
            self.u64(off)
        } else {
            self.u32(off).map(u64::from)
        }
    }
    pub(super) fn cstr(&self, off: u64) -> String {
        match usize::try_from(off).ok().and_then(|o| self.bytes.get(o..)) {
            Some(slice) => {
                let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
                String::from_utf8_lossy(&slice[..end]).into_owned()
            }
            None => String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct Sym {
    pub(super) name: String,
    pub(super) value: u64,
    pub(super) size: u64,
    pub(super) info: u8,
    pub(super) shndx: u16,
}

#[derive(Clone, Debug)]
pub(super) struct Section {
    pub(super) name: String,
    pub(super) shtype: u32,
    pub(super) flags: u64,
    pub(super) addr: u64,
    pub(super) offset: u64,
    pub(super) size: u64,
    pub(super) link: u32,
    pub(super) info: u32,
    pub(super) entsize: u64,
}

pub(super) fn parse_header(r: &Reader<'_>) -> Result<Header, &'static str> {
    let e_type = r.u16(16).ok_or("short ELF header")?;
    let machine = r.u16(18).ok_or("short ELF header")?;
    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum, shstrndx) = if r.is64 {
        (
            r.u64(24).ok_or("short ELF64 header")?,
            r.u64(32).ok_or("short ELF64 header")?,
            r.u64(40).ok_or("short ELF64 header")?,
            r.u16(54).ok_or("short ELF64 header")? as u64,
            r.u16(56).ok_or("short ELF64 header")? as u64,
            r.u16(58).ok_or("short ELF64 header")? as u64,
            r.u16(60).ok_or("short ELF64 header")? as u64,
            r.u16(62).ok_or("short ELF64 header")? as u64,
        )
    } else {
        (
            r.u32(24).ok_or("short ELF32 header")? as u64,
            r.u32(28).ok_or("short ELF32 header")? as u64,
            r.u32(32).ok_or("short ELF32 header")? as u64,
            r.u16(42).ok_or("short ELF32 header")? as u64,
            r.u16(44).ok_or("short ELF32 header")? as u64,
            r.u16(46).ok_or("short ELF32 header")? as u64,
            r.u16(48).ok_or("short ELF32 header")? as u64,
            r.u16(50).ok_or("short ELF32 header")? as u64,
        )
    };
    // e_flags: ELF64 at offset 48, ELF32 at 36 (both just after
    // e_shoff). Kept on the database for ABI variant selection.
    let e_flags = r.u32(if r.is64 { 48 } else { 36 }).unwrap_or(0);
    Ok(Header {
        e_type,
        machine,
        entry,
        phoff,
        shoff,
        phentsize,
        phnum,
        shentsize,
        shnum,
        shstrndx,
        e_flags,
    })
}

pub(super) fn machine_isa(
    machine: u16,
    is64: bool,
    le: bool,
    mips_e_flags: u32,
) -> (&'static str, &'static str) {
    match machine {
        62 => ("x86_64", "MetaPC (x86-64)"),
        3 => ("i386", "Intel 80386"),
        183 => {
            if le {
                ("aarch64", "ARM AArch64")
            } else {
                ("aarch64be", "ARM AArch64 (big-endian)")
            }
        }
        40 => {
            if le {
                ("aarch32", "ARM")
            } else {
                ("aarch32be", "ARM (big-endian)")
            }
        }
        243 => {
            if is64 {
                ("rv64", "RISC-V 64")
            } else {
                ("rv32", "RISC-V 32")
            }
        }
        8 => {
            if mips_e_flags & EF_MIPS_ARCH_ASE_MICROMIPS != 0 {
                if le {
                    ("micromips", "MIPS microMIPS (little-endian)")
                } else {
                    ("micromipsbe", "MIPS microMIPS (big-endian)")
                }
            } else if mips_e_flags & EF_MIPS_ARCH_ASE_M16 != 0 {
                if le {
                    ("mips16", "MIPS16e (little-endian)")
                } else {
                    ("mips16be", "MIPS16e (big-endian)")
                }
            } else if le {
                ("mips", "MIPS (little-endian)")
            } else {
                ("mipsbe", "MIPS (big-endian)")
            }
        }
        20 => {
            if le {
                ("ppc32le", "PowerPC 32 (little-endian)")
            } else {
                ("ppc32", "PowerPC 32 (ELFv1)")
            }
        }
        21 => {
            if le {
                ("ppc64le", "PowerPC64 (ELFv2)")
            } else {
                ("ppc64", "PowerPC64 (ELFv1)")
            }
        }
        22 => ("s390x", "IBM s390x"),
        50 => ("ia64", "Intel IA-64"),
        42 => ("sh4", "SuperH4"),
        45 | 93 | 195 => ("arc", "ARC"),
        83 => ("avr8", "AVR8"),
        94 => ("xtensa", "Xtensa"),
        15 => ("hppa", "PA-RISC"),
        // EM_ALPHA 0x9026; 41 is EM_FAKE_ALPHA/EM_OLD_ALPHA. The old
        // arm used 38 (EM_RH32) and 36938, neither of which is Alpha.
        41 | 0x9026 => ("alpha", "Alpha"),
        4 => ("mc68k", "MC68000"),
        // Values verified against glibc elf.h and binutils-gdb
        // include/elf/common.h (plus QEMU include/elf.h for
        // EM_NANOMIPS and the Qualcomm Hexagon ABI for EM_QDSP6).
        // Ids without a registered decoder yet rely on the by_id
        // fallback in load(); no EM_ is defined for the Z8K (COFF
        // only in binutils), so it is deliberately unmapped.
        2 | 18 => ("sparc", "SPARC"),
        43 => ("sparc64", "SPARC64"),
        10 => {
            if le {
                ("mips", "MIPS (little-endian)")
            } else {
                ("mipsbe", "MIPS (big-endian)")
            }
        }
        167 => {
            if le {
                ("nds32", "NDS32")
            } else {
                ("nds32be", "NDS32 (big-endian)")
            }
        }
        249 => {
            if le {
                ("nanomips", "nanoMIPS")
            } else {
                ("nanomipsbe", "nanoMIPS (big-endian)")
            }
        }
        258 => {
            if is64 {
                ("loongarch64", "LoongArch64")
            } else {
                ("loongarch32", "LoongArch32")
            }
        }
        65 => ("pdp11", "PDP-11"),
        75 => ("vax", "VAX"),
        44 => ("tricore", "TriCore"),
        87 => ("v850", "V850"),
        105 => ("msp430", "MSP430"),
        247 => ("bpf", "BPF"),
        177 => ("cr16", "CR16"),
        117 => ("m16c", "M16C"),
        161 => ("m8c", "M8C"),
        165 => ("8051", "8051"),
        254 => ("6502", "MOS 6502"),
        53 => ("hcs12", "HCS12"),
        71 => ("hcs08", "HCS08"),
        220 => ("z80", "Z80"),
        52 => ("coldfire", "ColdFire"),
        164 => ("hexagon", "Qualcomm Hexagon"),
        76 => ("cris", "CRIS"),
        0xad45 => ("xstormy16", "XStormy16"),
        85 => ("d10v", "D10V"),
        84 | 0x3330 => ("fr30", "FR30"),
        0x5441 => ("frv", "FR-V"),
        46 | 47 | 48 => ("h8300", "H8/300"),
        88 | 0x9041 => ("m32r", "M32R"),
        90 => ("mn10200", "MN10200"),
        89 => ("mn10300", "MN10300"),
        189 => ("microblaze", "MicroBlaze"),
        113 => ("nios2", "Nios II"),
        138 => ("lm32", "LM32 (LatticeMico32)"),
        197 => ("rl78", "RL78"),
        173 => ("rx", "RX"),
        116 | 0x4688 => ("xc16x", "XC16x"),
        23 => ("spu", "SPU"),
        80 => ("mmix", "MMIX"),
        223 => ("moxie", "Moxie"),
        135 => ("score", "S+core"),
        191 => ("tilegx", "TILE-Gx"),
        144 => ("pru", "TI PRU"),
        120 => ("m32c", "M32C"),
        7 => ("i860", "Intel 80860"),
        51 => ("mipsx", "MIPS-X"),
        _ => ("x86_64", "ELF"),
    }
}

pub(super) fn load_segments(
    db: &mut Database,
    bytes: &[u8],
    r: &Reader<'_>,
    phoff: u64,
    phnum: u64,
    phentsize: u64,
) {
    // PT_LOAD segments.
    for i in 0..phnum {
        let Some(base) = i
            .checked_mul(phentsize)
            .and_then(|step| phoff.checked_add(step))
        else {
            continue;
        };
        let Some(ptype) = r.u32(base) else { continue };
        if ptype != 1 {
            continue;
        }
        let (off, vaddr, filesz, flags) = if r.is64 {
            (
                r.u64(base + 8).unwrap_or(0),
                r.u64(base + 16).unwrap_or(0),
                r.u64(base + 32).unwrap_or(0),
                r.u32(base + 4).unwrap_or(0),
            )
        } else {
            (
                r.u32(base + 4).unwrap_or(0) as u64,
                r.u32(base + 8).unwrap_or(0) as u64,
                r.u32(base + 16).unwrap_or(0) as u64,
                r.u32(base + 24).unwrap_or(0),
            )
        };
        let data = off
            .checked_add(filesz)
            .and_then(|end| bytes.get(off as usize..end as usize))
            .map(|s| s.to_vec())
            .unwrap_or_default();
        db.segments.push(segment(
            &format!("LOAD{i}"),
            vaddr,
            data,
            off,
            flags & 1 != 0,
            flags & 2 != 0,
        ));
    }
}

pub(super) fn parse_sections(
    r: &Reader<'_>,
    shoff: u64,
    shnum: u64,
    shentsize: u64,
    shstrndx: u64,
) -> Vec<Section> {
    // Sections.
    let mut sections: Vec<Section> = Vec::new();
    for i in 0..shnum {
        let Some(base) = i
            .checked_mul(shentsize)
            .and_then(|step| shoff.checked_add(step))
        else {
            continue;
        };
        let Some(name_off) = r.u32(base) else {
            continue;
        };
        let (shtype, flags, addr, offset, size, link, info, entsize) = if r.is64 {
            (
                r.u32(base + 4).unwrap_or(0),
                r.u64(base + 8).unwrap_or(0),
                r.u64(base + 16).unwrap_or(0),
                r.u64(base + 24).unwrap_or(0),
                r.u64(base + 32).unwrap_or(0),
                r.u32(base + 40).unwrap_or(0),
                r.u32(base + 44).unwrap_or(0),
                r.u64(base + 56).unwrap_or(0),
            )
        } else {
            (
                r.u32(base + 4).unwrap_or(0),
                r.u32(base + 8).unwrap_or(0) as u64,
                r.u32(base + 12).unwrap_or(0) as u64,
                r.u32(base + 16).unwrap_or(0) as u64,
                r.u32(base + 20).unwrap_or(0) as u64,
                r.u32(base + 24).unwrap_or(0),
                r.u32(base + 28).unwrap_or(0),
                r.u32(base + 36).unwrap_or(0) as u64,
            )
        };
        sections.push(Section {
            name: String::new(),
            shtype,
            flags,
            addr,
            offset,
            size,
            link,
            info,
            entsize,
        });
        // Store the name offset in the first section slot temporarily by
        // re-reading below; simpler: keep a parallel vec.
        let _ = name_off;
    }
    // Resolve names through the section-name string table.
    if (shstrndx as usize) < sections.len() && shoff > 0 {
        let strsec = sections[shstrndx as usize].clone();
        for (i, sec) in sections.iter_mut().enumerate() {
            let Some(base) = (i as u64)
                .checked_mul(shentsize)
                .and_then(|step| shoff.checked_add(step))
            else {
                continue;
            };
            if let Some(noff) = r.u32(base)
                && let Some(name_at) = strsec.offset.checked_add(u64::from(noff))
            {
                sec.name = r.cstr(name_at);
            }
        }
    }
    sections
}
