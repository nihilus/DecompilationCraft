//! ELF relocation handling: ET_REL sites, dynamic relocation
//! summaries and GOT slot names.

use super::bounded_name;
use super::headers::{
    ET_REL, Reader, SHT_REL, SHT_RELA, STB_GLOBAL, STT_FUNC, STT_NOTYPE, STT_SECTION, Section, Sym,
};
use super::push_load_message;
use crate::model::{Database, Import};
use std::collections::HashMap;

pub(super) const MAX_RELOCATION_ENTRIES: usize = 100_000;
pub(super) const MAX_RELOCATION_MESSAGE_NAMES: usize = 16;

pub(super) fn relocation_entsize(sec: &Section, is64: bool) -> u64 {
    if sec.entsize > 0 {
        return sec.entsize;
    }
    match (is64, sec.shtype) {
        (true, SHT_RELA) => 24,
        (true, _) => 16,
        (false, SHT_RELA) => 12,
        (false, _) => 8,
    }
}

pub(super) fn collect_got_names(
    db: &mut Database,
    sections: &[Section],
    r: &Reader<'_>,
    bytes: &[u8],
    machine: u16,
    syms: &[Sym],
    sym_by_index: &[Option<usize>],
) {
    let is64 = r.is64;
    // GOT slot names from .rela.plt/.rela.dyn GLOB_DAT/JUMP_SLOT
    // relocations: r_offset (the GOT slot VA) -> symbol name.
    // x86-64 (machine 62) types GLOB_DAT=6 / JUMP_SLOT=7, with
    // r_type = r_info & 0xffffffff on ELF64 (low byte on ELF32).
    // Only machine 62 is recorded: on other arches that low-32
    // r_type field has different meanings (e.g. AArch64 uses 1025
    // for GLOB_DAT and 1024 for JUMP_SLOT), so recording 6/7 there
    // would create wrong-type GOT maps. On other arches the low32
    // mask still yields r_type per the ELF64 gABI, but those values
    // are deliberately not interpreted as GOT relocations here.
    if machine == 62 {
        for sec in sections {
            if sec.shtype != 4 && sec.shtype != 9 {
                continue; // SHT_RELA / SHT_REL
            }
            if !(sec.name.contains("rela.plt")
                || sec.name.contains("rela.dyn")
                || sec.name.contains("rel.plt")
                || sec.name.contains("rel.dyn"))
            {
                continue;
            }
            let entsize = if sec.entsize > 0 {
                sec.entsize
            } else if is64 {
                if sec.shtype == 4 { 24 } else { 16 }
            } else if sec.shtype == 4 {
                12
            } else {
                8
            };
            // Cap by bytes present (see the symtab loop above).
            let count = (sec.size / entsize.max(1))
                .min((bytes.len() as u64).saturating_sub(sec.offset) / entsize.max(1));
            for i in 0..count {
                let base = sec.offset + i * entsize;
                let Some(r_offset) = r.word(base) else {
                    continue;
                };
                let info = if is64 {
                    r.u64(base + 8).unwrap_or(0)
                } else {
                    r.u32(base + 4).unwrap_or(0) as u64
                };
                let r_type = if is64 {
                    info & 0xffff_ffff
                } else {
                    info & 0xff
                };
                if r_type != 6 && r_type != 7 {
                    continue; // not GLOB_DAT / JUMP_SLOT
                }
                if r_offset == 0 {
                    continue;
                }
                let symidx = if is64 {
                    (info >> 32) as usize
                } else {
                    (info >> 8) as usize
                };
                let Some(Some(sym_idx)) = sym_by_index.get(symidx) else {
                    continue;
                };
                let Some(sym) = syms.get(*sym_idx) else {
                    continue;
                };
                let clean = sym.name.trim_end_matches("@plt").to_string();
                if clean.is_empty() {
                    continue;
                }
                if !db.got_names.iter().any(|(a, _)| *a == r_offset) {
                    db.got_names.push((r_offset, clean));
                }
            }
        }
    }
}

/// Surface relocations that the PLT/GOT handling in `load` does not cover.
///
/// ET_REL: every SHT_REL/SHT_RELA entry is resolved through the symtab
/// its `sh_link` names (raw index, so section symbols included) and
/// recorded in `db.data_symbols` at the relocation site. Address
/// convention: target section `sh_addr + r_offset`, the target section
/// taken from the relocation section's `sh_info`. ET_REL sections have
/// `sh_addr == 0`, so these are 0-based section offsets used as-is;
/// sites in different sections can therefore share a numeric address,
/// and the addr-only data-symbol dedup keeps the first name for such a
/// collision. Section-symbol relocations are named `<section>` plus
/// the addend (`<section>+0x4` / `<section>-0x4`), or just `<section>`
/// when the addend is 0. An undefined GLOBAL NOTYPE/FUNC symbol also
/// becomes an `Import` at the site address (first site wins, matching
/// the name-only dedup for undefined imports in `load`). `r_type` is
/// not interpreted: its meaning is per-machine and the loader is
/// arch-generic here.
///
/// Other types (ET_EXEC/ET_DYN/...): `r_offset` is an image VA (often
/// a GOT slot already named by the `.rela.plt`/`.rela.dyn` GOT
/// handling), so no per-site entries are added; only the
/// `.rela.dyn`/`.rel.dyn` entry count is summarised.
pub(super) fn surface_relocations(
    db: &mut Database,
    sections: &[Section],
    r: &Reader<'_>,
    e_type: u16,
    syms_by_section: &HashMap<usize, Vec<Sym>>,
) {
    if e_type != ET_REL {
        let mut total = 0usize;
        for sec in sections {
            if sec.shtype != SHT_RELA && sec.shtype != SHT_REL {
                continue;
            }
            if !(sec.name.contains("rela.dyn") || sec.name.contains("rel.dyn")) {
                continue;
            }
            let entsize = relocation_entsize(sec, r.is64);
            if entsize == 0 {
                continue;
            }
            total = total.saturating_add((sec.size / entsize) as usize);
            if total >= MAX_RELOCATION_ENTRIES {
                total = MAX_RELOCATION_ENTRIES;
                break;
            }
        }
        if total > 0 {
            push_load_message(
                db,
                format!("[ELF] {total} dynamic relocation(s) in .rela.dyn/.rel.dyn"),
            );
        }
        return;
    }

    let mut total = 0usize;
    let mut undefined_entries = 0usize;
    let mut undefined_names: Vec<String> = Vec::new();
    let mut capped = false;
    'reloc: for sec in sections {
        if sec.shtype != SHT_RELA && sec.shtype != SHT_REL {
            continue;
        }
        let is_rela = sec.shtype == SHT_RELA;
        let entsize = relocation_entsize(sec, r.is64);
        if entsize == 0 {
            continue;
        }
        let Some(target) = sections.get(sec.info as usize) else {
            continue;
        };
        let linked = syms_by_section.get(&(sec.link as usize));
        let count = sec.size / entsize;
        for i in 0..count {
            if total >= MAX_RELOCATION_ENTRIES {
                capped = true;
                break 'reloc;
            }
            total += 1;
            let Some(base) = i
                .checked_mul(entsize)
                .and_then(|off| sec.offset.checked_add(off))
            else {
                continue;
            };
            let Some(r_offset) = r.word(base) else {
                continue;
            };
            let info = if r.is64 {
                r.u64(base + 8)
            } else {
                r.u32(base + 4).map(u64::from)
            }
            .unwrap_or(0);
            let symidx = if r.is64 {
                (info >> 32) as usize
            } else {
                (info >> 8) as usize
            };
            let addend: i64 = if is_rela {
                if r.is64 {
                    r.u64(base + 16).map(|v| v as i64)
                } else {
                    r.u32(base + 8).map(|v| i64::from(v as i32))
                }
                .unwrap_or(0)
            } else {
                0
            };
            let Some(addr) = target.addr.checked_add(r_offset) else {
                continue;
            };
            let Some(sym) = linked.and_then(|v| v.get(symidx)) else {
                continue;
            };
            let sym_type = sym.info & 0xf;
            let bind = sym.info >> 4;
            let is_section = sym_type == STT_SECTION;
            let is_undefined = sym.shndx == 0;
            let clean = sym.name.trim_end_matches("@plt").to_string();
            if !is_section && clean.is_empty() {
                continue;
            }
            let display = if is_section {
                let sec_name = sections
                    .get(sym.shndx as usize)
                    .filter(|s| !s.name.is_empty())
                    .map(|s| s.name.clone())
                    .or_else(|| (!clean.is_empty()).then(|| clean.clone()))
                    .unwrap_or_else(|| format!("section{}", sym.shndx));
                if addend == 0 {
                    sec_name
                } else if addend > 0 {
                    format!("{sec_name}+{addend:#x}")
                } else {
                    format!("{sec_name}-{:#x}", addend.unsigned_abs())
                }
            } else {
                clean.clone()
            };
            let display = bounded_name(display);
            if is_undefined && !is_section && !clean.is_empty() {
                undefined_entries += 1;
                if !undefined_names.contains(&clean) {
                    undefined_names.push(clean.clone());
                }
            }
            if !db.data_symbols.iter().any(|(a, _)| *a == addr) {
                db.data_symbols.push((addr, display));
            }
            if is_undefined
                && !is_section
                && bind == STB_GLOBAL
                && (sym_type == STT_NOTYPE || sym_type == STT_FUNC)
                && !clean.is_empty()
                && !db.imports.iter().any(|imp| imp.name == clean)
            {
                db.imports.push(Import {
                    name: clean,
                    addr: Some(addr),
                });
            }
        }
    }
    if total == 0 {
        return;
    }
    let capped_note = if capped {
        format!(" (capped at {MAX_RELOCATION_ENTRIES})")
    } else {
        String::new()
    };
    if undefined_entries == 0 {
        push_load_message(
            db,
            format!("[ELF] {total} relocations (0 undefined){capped_note}"),
        );
    } else {
        let shown = undefined_names
            .iter()
            .take(MAX_RELOCATION_MESSAGE_NAMES)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = if undefined_names.len() > MAX_RELOCATION_MESSAGE_NAMES {
            format!(
                " (+{} more)",
                undefined_names.len() - MAX_RELOCATION_MESSAGE_NAMES
            )
        } else {
            String::new()
        };
        push_load_message(
            db,
            format!(
                "[ELF] {total} relocations ({undefined_entries} undefined: {shown}{more}){capped_note}"
            ),
        );
    }
}
