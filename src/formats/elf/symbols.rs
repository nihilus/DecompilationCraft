//! ELF symbol tables (`.symtab`/`.dynsym`), PLT addresses and symbol
//! version annotations.

use super::bounded_name;
use super::headers::{Reader, STT_TLS, Section, Sym};
use crate::model::Database;
use std::collections::HashMap;

// Section types for symbol versioning (<elf.h>).
const SHT_GNU_VERDEF: u32 = 0x6fff_fffd;
const SHT_GNU_VERNEED: u32 = 0x6fff_fffe;
const SHT_GNU_VERSYM: u32 = 0x6fff_ffff;
const MAX_VERSION_CHAIN: usize = 1024;
const MAX_VERSION_ANNOTATIONS: usize = 4096;

pub(super) fn parse_symbols(
    db: &mut Database,
    sections: &[Section],
    r: &Reader<'_>,
    bytes: &[u8],
) -> (Vec<Sym>, Vec<Option<usize>>, HashMap<usize, Vec<Sym>>) {
    let is64 = r.is64;
    // Symbols from .symtab (2) and .dynsym (11).
    let mut syms: Vec<Sym> = Vec::new();
    // Parallel to raw .dynsym entries: `sym_by_index[i]` is the index
    // into `syms` for dynsym entry `i`, or `None` for an empty-name
    // entry (e.g. the null symbol at index 0), so relocation symbol
    // indices index it directly.
    let mut sym_by_index: Vec<Option<usize>> = Vec::new();
    // Raw-indexed symbols per symtab/dynsym section (section index ->
    // entry index), including empty-name entries such as section
    // symbols that `syms` below skips. Relocation `sh_link` selects
    // the table, so ET_REL `.symtab` indices resolve through this.
    let mut syms_by_section: HashMap<usize, Vec<Sym>> = HashMap::new();
    for (sec_idx, sec) in sections.iter().enumerate() {
        if sec.shtype != 2 && sec.shtype != 11 {
            continue;
        }
        let Some(strsec) = sections.get(sec.link as usize) else {
            continue;
        };
        let entsize = if sec.entsize > 0 {
            sec.entsize
        } else if is64 {
            24
        } else {
            16
        };
        // Cap by the bytes actually present: entries past EOF
        // read as zeros, so an inflated sh_size must not loop
        // (or push zero symbols) far beyond the file.
        let count = (sec.size / entsize.max(1))
            .min((bytes.len() as u64).saturating_sub(sec.offset) / entsize.max(1));
        for i in 0..count {
            let base = sec.offset + i * entsize;
            let name_off = r.u32(base).unwrap_or(0);
            let (info, shndx, value, size) = if is64 {
                (
                    bytes.get(base as usize + 4).copied().unwrap_or(0),
                    r.u16(base + 6).unwrap_or(0),
                    r.u64(base + 8).unwrap_or(0),
                    r.u64(base + 16).unwrap_or(0),
                )
            } else {
                (
                    bytes.get(base as usize + 12).copied().unwrap_or(0),
                    r.u16(base + 14).unwrap_or(0),
                    r.u32(base + 4).unwrap_or(0) as u64,
                    r.u32(base + 8).unwrap_or(0) as u64,
                )
            };
            let name = if name_off > 0 {
                strsec
                    .offset
                    .checked_add(u64::from(name_off))
                    .map_or_else(String::new, |at| r.cstr(at))
            } else {
                String::new()
            };
            syms_by_section.entry(sec_idx).or_default().push(Sym {
                name: name.clone(),
                value,
                size,
                info,
                shndx,
            });
            if name.is_empty() {
                if sec.shtype == 11 {
                    sym_by_index.push(None);
                }
                continue;
            }
            // Defined data symbols: STT_OBJECT (1) / STT_NOTYPE (0)
            // with a section and a value, plus defined STT_TLS (6):
            // thread-local variables are data, never functions (the
            // TLS template holds their initial values, not names).
            // `data_symbols` carries no size, so st_size is not
            // retained, as for OBJECT symbols. GNU_IFUNC (10) is a
            // function type and is deliberately excluded.
            let sym_type = info & 0xf;
            if ((sym_type == 1 || sym_type == 0) && shndx != 0 && value != 0)
                || (sym_type == STT_TLS && shndx != 0)
            {
                if !db.data_symbols.iter().any(|(a, _)| *a == value) {
                    db.data_symbols.push((value, name.clone()));
                }
            }
            let idx = syms.len();
            syms.push(Sym {
                name,
                value,
                size,
                info,
                shndx,
            });
            if sec.shtype == 11 {
                sym_by_index.push(Some(idx));
            }
        }
    }
    (syms, sym_by_index, syms_by_section)
}

pub(super) fn plt_addresses(
    sections: &[Section],
    r: &Reader<'_>,
    bytes: &[u8],
    sym_by_index: &[Option<usize>],
) -> HashMap<usize, u64> {
    let is64 = r.is64;
    // Import addresses from .rela.plt/.rel.plt: PLT stub i+1.
    let mut plt_addr_by_sym: HashMap<usize, u64> = HashMap::new();
    if let Some(plt) = sections.iter().find(|s| s.name == ".plt") {
        for sec in sections {
            if sec.shtype != 4 && sec.shtype != 9 {
                continue; // SHT_RELA / SHT_REL
            }
            if !(sec.name.contains("rela.plt") || sec.name.contains("rel.plt")) {
                continue;
            }
            let entsize = if sec.entsize > 0 {
                sec.entsize
            } else if is64 {
                if sec.shtype == 4 { 24 } else { 16 }
            } else {
                if sec.shtype == 4 { 12 } else { 8 }
            };
            // Cap by bytes present (see the symtab loop above).
            let count = (sec.size / entsize.max(1))
                .min((bytes.len() as u64).saturating_sub(sec.offset) / entsize.max(1));
            for i in 0..count {
                let base = sec.offset + i * entsize;
                let info = if is64 {
                    r.u64(base + 8).unwrap_or(0)
                } else {
                    r.u32(base + 4).unwrap_or(0) as u64
                };
                // r_info packs the symbol in the high bits: >>32 for
                // ELF64, >>8 for ELF32.
                let symidx = if is64 {
                    (info >> 32) as usize
                } else {
                    (info >> 8) as usize
                };
                if let Some(Some(sym)) = sym_by_index.get(symidx) {
                    let stub = plt.addr + 16 * (i as u64 + 1);
                    plt_addr_by_sym.insert(*sym, stub);
                }
            }
        }
    }
    plt_addr_by_sym
}

pub(super) fn annotate_symbol_versions(
    db: &mut Database,
    sections: &[Section],
    r: &Reader<'_>,
    syms: &[Sym],
    sym_by_index: &[Option<usize>],
) {
    // .gnu.version: one u16 per .dynsym entry; the index (& 0x7fff)
    // selects a Verneed (undefined) or Verdef (defined) version name.
    let mut vers: Vec<u16> = Vec::new();
    for sec in sections {
        if sec.name == ".gnu.version" || sec.shtype == SHT_GNU_VERSYM {
            let count = ((sec.size / 2) as usize).min(sym_by_index.len());
            for i in 0..count {
                vers.push(r.u16(sec.offset + 2 * i as u64).unwrap_or(0) & 0x7fff);
            }
            break;
        }
    }
    if vers.is_empty() {
        return;
    }
    // version index -> (version name, needed file); Verdef has no file.
    let mut verneed: HashMap<u16, (String, String)> = HashMap::new();
    for sec in sections {
        if sec.name != ".gnu.version_r" && sec.shtype != SHT_GNU_VERNEED {
            continue;
        }
        let Some(strsec) = sections.get(sec.link as usize) else {
            continue;
        };
        let mut pos = 0u64;
        let mut steps = 0usize;
        while pos + 16 <= sec.size && steps < MAX_VERSION_CHAIN {
            steps += 1;
            let eoff = sec.offset + pos;
            let (Some(vn_cnt), Some(vn_file), Some(vn_aux), Some(vn_next)) = (
                r.u16(eoff + 2),
                r.u32(eoff + 4),
                r.u32(eoff + 8),
                r.u32(eoff + 12),
            ) else {
                break;
            };
            let file = bounded_name(r.cstr(strsec.offset + u64::from(vn_file)));
            let mut apos = pos + u64::from(vn_aux);
            let mut asteps = 0usize;
            while u64::from(vn_aux) > 0
                && apos + 16 <= sec.size
                && asteps < usize::from(vn_cnt)
                && asteps < MAX_VERSION_CHAIN
            {
                asteps += 1;
                let aoff = sec.offset + apos;
                let (Some(other), Some(vna_name), Some(vna_next)) =
                    (r.u16(aoff + 6), r.u32(aoff + 8), r.u32(aoff + 12))
                else {
                    break;
                };
                let name = bounded_name(r.cstr(strsec.offset + u64::from(vna_name)));
                if other != 0 && !name.is_empty() {
                    verneed.insert(other, (name, file.clone()));
                }
                if vna_next == 0 {
                    break;
                }
                apos += u64::from(vna_next);
            }
            if vn_next == 0 {
                break;
            }
            pos += u64::from(vn_next);
        }
    }
    let mut verdef: HashMap<u16, (String, String)> = HashMap::new();
    for sec in sections {
        if sec.name != ".gnu.version_d" && sec.shtype != SHT_GNU_VERDEF {
            continue;
        }
        let Some(strsec) = sections.get(sec.link as usize) else {
            continue;
        };
        let mut pos = 0u64;
        let mut steps = 0usize;
        while pos + 20 <= sec.size && steps < MAX_VERSION_CHAIN {
            steps += 1;
            let eoff = sec.offset + pos;
            let (Some(vd_ndx), Some(vd_aux), Some(vd_next)) =
                (r.u16(eoff + 4), r.u32(eoff + 12), r.u32(eoff + 16))
            else {
                break;
            };
            let apos = pos + u64::from(vd_aux);
            if vd_aux > 0 && apos + 8 <= sec.size {
                let aoff = sec.offset + apos;
                if let Some(vda_name) = r.u32(aoff) {
                    let name = bounded_name(r.cstr(strsec.offset + u64::from(vda_name)));
                    if vd_ndx != 0 && !name.is_empty() {
                        verdef.insert(vd_ndx, (name, String::new()));
                    }
                }
            }
            if vd_next == 0 {
                break;
            }
            pos += u64::from(vd_next);
        }
    }
    let mut dyn_by_sym: HashMap<usize, usize> = HashMap::new();
    for (dyn_idx, sym_idx) in sym_by_index.iter().enumerate() {
        if let Some(sym_idx) = sym_idx {
            dyn_by_sym.insert(*sym_idx, dyn_idx);
        }
    }
    // Import has no version field and imports are matched by plain name
    // elsewhere, so keep `name` plain: record `name@@VER` in
    // data_symbols at the PLT stub and summarise in load_messages.
    let mut summary: Vec<String> = Vec::new();
    for (idx, sym) in syms.iter().enumerate() {
        if summary.len() >= MAX_VERSION_ANNOTATIONS {
            break;
        }
        let Some(dyn_idx) = dyn_by_sym.get(&idx) else {
            continue;
        };
        let Some(vidx) = vers.get(*dyn_idx).copied() else {
            continue;
        };
        if vidx == 0 {
            continue;
        }
        let clean = sym.name.trim_end_matches("@plt");
        if clean.is_empty() || clean.contains('@') {
            continue;
        }
        let found = if sym.shndx == 0 {
            verneed.get(&vidx)
        } else {
            verdef.get(&vidx).or_else(|| verneed.get(&vidx))
        };
        let Some((ver, file)) = found else {
            continue;
        };
        if ver.is_empty() {
            continue;
        }
        let addrs: Vec<Option<u64>> = db
            .imports
            .iter()
            .filter(|i| i.name == clean)
            .map(|i| i.addr)
            .collect();
        if addrs.is_empty() {
            continue;
        }
        let versioned = format!("{clean}@@{ver}");
        for addr in &addrs {
            if let Some(addr) = addr {
                if !db.data_symbols.iter().any(|(a, _)| a == addr) {
                    db.data_symbols.push((*addr, versioned.clone()));
                }
            }
        }
        let entry = if file.is_empty() {
            versioned
        } else {
            format!("{versioned} ({file})")
        };
        if !summary.contains(&entry) {
            summary.push(entry);
        }
    }
    if !summary.is_empty()
        && !db
            .load_messages
            .iter()
            .any(|m| m.starts_with("[ELF versions]"))
    {
        let shown = summary
            .iter()
            .take(16)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = if summary.len() > 16 {
            format!(" (+{} more)", summary.len() - 16)
        } else {
            String::new()
        };
        db.load_messages.push(format!(
            "[ELF versions] {} versioned import(s): {shown}{more}",
            summary.len()
        ));
    }
}
