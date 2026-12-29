//! Dynamic section tags, init/fini arrays and constructor candidates.

use super::headers::{Reader, Section};
use crate::model::Database;

// Dynamic tags (<elf.h>).
pub(super) const DT_INIT: i64 = 12;
pub(super) const DT_FINI: i64 = 13;
pub(super) const DT_INIT_ARRAY: i64 = 25;
pub(super) const DT_FINI_ARRAY: i64 = 26;
pub(super) const DT_INIT_ARRAYSZ: i64 = 27;
pub(super) const DT_FINI_ARRAYSZ: i64 = 28;
pub(super) const DT_PREINIT_ARRAY: i64 = 32;
pub(super) const DT_PREINIT_ARRAYSZ: i64 = 33;
const SHT_DYNAMIC: u32 = 6;
const PT_DYNAMIC: u32 = 2;
const MAX_DYNAMIC_ENTRIES: usize = 4096;
const MAX_INIT_ARRAY_ENTRIES: usize = 1024;
fn push_init_candidate(out: &mut Vec<(u64, String)>, addr: u64, name: String) {
    if addr != 0 && addr != u64::MAX && !out.iter().any(|(a, _)| *a == addr) {
        out.push((addr, name));
    }
}

pub(super) fn init_function_candidates(
    sections: &[Section],
    r: &Reader<'_>,
    phoff: u64,
    phnum: u64,
    phentsize: u64,
    db: &Database,
) -> Vec<(u64, String)> {
    let wordsize = if r.is64 { 8u64 } else { 4u64 };
    let entsize = wordsize * 2;
    let read_tag = |off: u64| -> Option<(i64, u64)> {
        let tag = if r.is64 {
            r.u64(off).map(|v| v as i64)?
        } else {
            r.u32(off).map(|v| v as i32 as i64)?
        };
        let val = r.word(off + wordsize)?;
        Some((tag, val))
    };
    let mut dyn_entries: Vec<(i64, u64)> = Vec::new();
    for i in 0..phnum.min(1024) {
        let Some(base) = i
            .checked_mul(phentsize)
            .and_then(|step| phoff.checked_add(step))
        else {
            continue;
        };
        if r.u32(base).unwrap_or(0) != PT_DYNAMIC {
            continue;
        }
        let (off, filesz) = if r.is64 {
            (r.u64(base + 8).unwrap_or(0), r.u64(base + 32).unwrap_or(0))
        } else {
            (
                r.u32(base + 4).unwrap_or(0) as u64,
                r.u32(base + 16).unwrap_or(0) as u64,
            )
        };
        let count = (filesz / entsize.max(1)).min(MAX_DYNAMIC_ENTRIES as u64);
        for j in 0..count {
            if let Some(entry) = read_tag(off + j * entsize) {
                dyn_entries.push(entry);
            }
        }
    }
    if dyn_entries.is_empty() {
        for sec in sections {
            if sec.shtype != SHT_DYNAMIC && sec.name != ".dynamic" {
                continue;
            }
            let count = (sec.size / entsize.max(1)).min(MAX_DYNAMIC_ENTRIES as u64);
            for j in 0..count {
                if let Some(entry) = read_tag(sec.offset + j * entsize) {
                    dyn_entries.push(entry);
                }
            }
        }
    }
    let dyn_val = |tag: i64| dyn_entries.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let mut out: Vec<(u64, String)> = Vec::new();
    if let Some(addr) = dyn_val(DT_INIT) {
        push_init_candidate(&mut out, addr, "_init".to_string());
    }
    if let Some(addr) = dyn_val(DT_FINI) {
        push_init_candidate(&mut out, addr, "_fini".to_string());
    }
    let va_to_off = |va: u64| {
        db.segments
            .iter()
            .find(|s| s.contains(va))
            .map(|s| s.file_offset + (va - s.addr))
    };
    for (arr_tag, sz_tag, label) in [
        (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, "_preinit_array"),
        (DT_INIT_ARRAY, DT_INIT_ARRAYSZ, "_init_array"),
        (DT_FINI_ARRAY, DT_FINI_ARRAYSZ, "_fini_array"),
    ] {
        let Some(arr) = dyn_val(arr_tag) else {
            continue;
        };
        let Some(arr_off) = va_to_off(arr) else {
            continue;
        };
        let mut count = match dyn_val(sz_tag) {
            Some(size) if size > 0 => (size / wordsize).min(MAX_INIT_ARRAY_ENTRIES as u64),
            _ => {
                let section_name = format!(".{}", label.trim_start_matches('_'));
                sections
                    .iter()
                    .find(|s| s.name == section_name)
                    .map(|s| (s.size / wordsize).min(MAX_INIT_ARRAY_ENTRIES as u64))
                    .unwrap_or(0)
            }
        };
        if count == 0 {
            continue;
        }
        count = count.min(MAX_INIT_ARRAY_ENTRIES as u64);
        for i in 0..count {
            if let Some(addr) = r.word(arr_off + i * wordsize) {
                if !r.is64 && addr == 0xffff_ffff {
                    continue;
                }
                push_init_candidate(&mut out, addr, format!("{label}[{i}]"));
            }
        }
    }
    for sec in sections {
        let label = match sec.name.as_str() {
            ".preinit_array" => "_preinit_array",
            ".init_array" => "_init_array",
            ".fini_array" => "_fini_array",
            _ => continue,
        };
        let count = (sec.size / wordsize).min(MAX_INIT_ARRAY_ENTRIES as u64);
        for i in 0..count {
            if let Some(addr) = r.word(sec.offset + i * wordsize) {
                if !r.is64 && addr == 0xffff_ffff {
                    continue;
                }
                push_init_candidate(&mut out, addr, format!("{label}[{i}]"));
            }
        }
    }
    out
}
