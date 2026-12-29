//! Signature-only identification of PE runtime packers and protectors.
//!
//! This module deliberately does **not** claim to unpack these
//! families: their custom stub/import-rebuilding layouts need real
//! samples to verify, so the honest result is a named identification
//! in `load_messages` for the reverse engineer. UPX is handled by
//! `unpackers::upx` instead; Launch4j is handled by
//! `unpackers::launch4j`, whose bounded overlay/JAR manifest checks
//! need richer detail than `PackerInfo`'s static name/detail pair.
//!
//! Signature sources (public, widely mirroring PEiD/DIE rule bases):
//! * PE section-name mapping in DidierStevensSuite `pecheck.py`
//!   (`.MPRESS1`, `.MPRESS2`, `.aspack`, `.adata`, `MEW`, `FSG!`,
//!   `.pec`, `.petite`, `.themida`, `.vmp0`, `NsPack` / `NSP0`).
//! * PEiD `userdb.txt` entry-point patterns, e.g.
//!   `ASPack v2.11x -> Alexey Solodovnikov`
//!   (`60 E8 02 00 00 00 EB 09 5D 55 81 ED 39 39 44 00 C3 E9 ?? 04 00 00`)
//!   and `PEtite 2.x`
//!   (`90 90 90 90 68 ?? ?? ?? ?? 67 64 FF 36 00 00 ...`).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackerKind {
    Packer,
    Protector,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackerInfo {
    pub name: &'static str,
    pub detail: &'static str,
    pub kind: PackerKind,
}

struct SectionRule {
    section: &'static str,
    info: PackerInfo,
}

const SECTION_RULES: &[SectionRule] = &[
    SectionRule {
        section: ".MPRESS1",
        info: PackerInfo {
            name: "MPRESS",
            detail: "MPRESS section (.MPRESS1/.MPRESS2)",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: ".MPRESS2",
        info: PackerInfo {
            name: "MPRESS",
            detail: "MPRESS section (.MPRESS2)",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: ".aspack",
        info: PackerInfo {
            name: "ASPack",
            detail: ".aspack / .adata sections",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: ".adata",
        info: PackerInfo {
            name: "ASPack",
            detail: ".adata section",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: "MEW",
        info: PackerInfo {
            name: "MEW",
            detail: "MEW section",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: "FSG!",
        info: PackerInfo {
            name: "FSG",
            detail: "FSG! section",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: "NSP0",
        info: PackerInfo {
            name: "NSPack",
            detail: "North Star NSP0/NSP1 sections",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: "NSP1",
        info: PackerInfo {
            name: "NSPack",
            detail: "North Star NSP1 section",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: ".pec",
        info: PackerInfo {
            name: "PECompact",
            detail: ".pec section",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: ".petite",
        info: PackerInfo {
            name: "Petite",
            detail: ".petite section",
            kind: PackerKind::Packer,
        },
    },
    SectionRule {
        section: ".themida",
        info: PackerInfo {
            name: "Themida",
            detail: ".themida virtualisation protector section",
            kind: PackerKind::Protector,
        },
    },
    SectionRule {
        section: ".vmp0",
        info: PackerInfo {
            name: "VMProtect",
            detail: ".vmp0/.vmp1 virtualisation protector section",
            kind: PackerKind::Protector,
        },
    },
];

struct EpRule {
    pattern: &'static [u8],
    info: PackerInfo,
}

const EP_RULES: &[EpRule] = &[
    EpRule {
        pattern: &[
            0x60, 0xe8, 0x02, 0x00, 0x00, 0x00, 0xeb, 0x09, 0x5d, 0x55, 0x81, 0xed, 0x39, 0x39,
            0x44, 0x00, 0xc3, 0xe9, 0xff, 0xff, 0x04, 0x00, 0x00,
        ],
        // PEiD masks bytes 18..19 as wildcards (E9 ?? ?? 04 00 00).
        info: PackerInfo {
            name: "ASPack",
            detail: "ASPack 2.11x entry-point stub (PEiD userdb)",
            kind: PackerKind::Packer,
        },
    },
    EpRule {
        pattern: &[
            0x90, 0x90, 0x90, 0x90, 0x68, 0xff, 0xff, 0xff, 0xff, 0x67, 0x64, 0xff, 0x36, 0x00,
            0x00, 0x67, 0x64, 0x89, 0x26, 0x00, 0x00, 0xf1, 0x90, 0x90, 0x90, 0x90, 0xb8, 0x00,
            0x90, 0x90, 0x00, 0x6a, 0x00, 0x68, 0x90, 0x90, 0x90, 0x00, 0x64, 0xff, 0x35, 0x00,
            0x00, 0x00, 0x00, 0x64, 0x89, 0x25,
        ],
        // PEiD masks the two 0x68 operands as wildcards.
        info: PackerInfo {
            name: "Petite",
            detail: "PEtite 2.x entry-point stub (PEiD userdb)",
            kind: PackerKind::Packer,
        },
    },
];

/// Match a PEiD-style byte pattern where `0xff` positions marked by
/// `wildcard` are ignored.
fn matches_ep(ep: &[u8], pattern: &[u8], wildcard: &[usize]) -> bool {
    ep.len() >= pattern.len()
        && pattern
            .iter()
            .enumerate()
            .all(|(i, &b)| wildcard.contains(&i) || ep[i] == b)
}

fn section_name(raw: &[u8]) -> [u8; 8] {
    let mut name = [0u8; 8];
    let n = raw.len().min(8);
    name[..n].copy_from_slice(&raw[..n]);
    name
}

fn name_eq(name: &[u8; 8], rule: &str) -> bool {
    let r = rule.as_bytes();
    if r.len() > 8 {
        return false;
    }
    let mut padded = [0u8; 8];
    padded[..r.len()].copy_from_slice(r);
    name.eq_ignore_ascii_case(&padded)
}

struct PeInfo {
    sections: Vec<([u8; 8], u32, u32, u32)>, // name, vaddr, raw size, raw ptr
    entry_rva: u32,
}

fn parse_pe_info(bytes: &[u8]) -> Option<PeInfo> {
    if !bytes.starts_with(b"MZ") || bytes.len() < 0x40 {
        return None;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
    if bytes.get(pe_off..pe_off + 24)?.get(0..4) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let coff = pe_off + 4;
    let nsects = usize::from(u16::from_le_bytes([bytes[coff + 2], bytes[coff + 3]]));
    let opt_size = usize::from(u16::from_le_bytes([bytes[coff + 16], bytes[coff + 17]]));
    if nsects > 96 || opt_size < 20 {
        return None;
    }
    let opt = coff + 20;
    let opt_head = bytes.get(opt..opt + 20)?;
    let entry_rva = u32::from_le_bytes([opt_head[16], opt_head[17], opt_head[18], opt_head[19]]);
    let sect_off = opt.checked_add(opt_size)?;
    let mut sections = Vec::with_capacity(nsects);
    for i in 0..nsects {
        let o = sect_off.checked_add(i * 40)?;
        let s = bytes.get(o..o + 40)?;
        sections.push((
            section_name(&s[0..8]),
            u32::from_le_bytes([s[12], s[13], s[14], s[15]]),
            u32::from_le_bytes([s[16], s[17], s[18], s[19]]),
            u32::from_le_bytes([s[20], s[21], s[22], s[23]]),
        ));
    }
    Some(PeInfo {
        sections,
        entry_rva,
    })
}

/// Map an RVA to a file offset through the section table.
fn rva_to_offset(pe: &PeInfo, rva: u32) -> Option<usize> {
    for (_, vaddr, raw_size, raw_ptr) in &pe.sections {
        if *raw_size > 0 && rva >= *vaddr && rva - *vaddr < *raw_size {
            return usize::try_from(raw_ptr.checked_add(rva - *vaddr)?).ok();
        }
    }
    None
}

/// Identify a known PE runtime packer/protector from section names
/// and entry-point stub patterns. Returns `None` for ordinary PE and
/// non-PE files.
pub fn detect(bytes: &[u8]) -> Option<PackerInfo> {
    let pe = parse_pe_info(bytes)?;
    for (name, _, _, _) in &pe.sections {
        for rule in SECTION_RULES {
            if name_eq(name, rule.section) {
                return Some(rule.info.clone());
            }
        }
    }
    if pe.entry_rva != 0
        && let Some(off) = rva_to_offset(&pe, pe.entry_rva)
        && let Some(ep) = bytes.get(off..off.saturating_add(64))
    {
        if matches_ep(ep, EP_RULES[0].pattern, &[18, 19]) {
            return Some(EP_RULES[0].info.clone());
        }
        if matches_ep(ep, EP_RULES[1].pattern, &[5, 6, 7, 8, 34, 35, 36]) {
            return Some(EP_RULES[1].info.clone());
        }
    }
    None
}
