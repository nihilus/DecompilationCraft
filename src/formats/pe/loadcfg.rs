//! Load configuration directory (10): SafeSEH and GuardCF entries.

use super::headers::{PeInfo, rd32, rd64};
use crate::model::Database;

pub(super) fn apply_load_config(db: &mut Database, bytes: &[u8], info: &PeInfo) {
    // Load configuration (directory 10): the trailing fields are
    // gated by the struct `Size` field (+0; the directory size
    // mirrors it, so the smaller nonzero size wins). Offsets are
    // PE32 / PE32+: SEHandlerTable/Count at +64/+68 or +96/+104,
    // GuardCFCheckFunction at +72 or +112 (GuardCFCheckDispatch
    // follows it), GuardCFFunctionTable/Count at +80/+84 or
    // +128/+136. CHPE metadata is skipped. Handler and GuardCF
    // table entries may hold VAs or RVAs; both are normalised.
    let (lc_rva, lc_dir_size) = info.dir(bytes, 10);
    if lc_rva != 0 {
        if let Some(at) = info.rva_to_off(lc_rva) {
            let struct_size = rd32(bytes, at).unwrap_or(0) as u64;
            let effective_size = match (struct_size != 0, lc_dir_size != 0) {
                (true, true) => Some(struct_size.min(lc_dir_size)),
                (true, false) => Some(struct_size),
                (false, true) => Some(lc_dir_size),
                (false, false) => None,
            };
            let present = |end: u64| effective_size.is_none_or(|s| end <= s);
            let ptr_size = if info.plus { 8u64 } else { 4u64 };
            let rd_ptr = |off: usize| -> Option<u64> {
                let at = at.checked_add(off)?;
                if info.plus {
                    rd64(bytes, at)
                } else {
                    rd32(bytes, at).map(u64::from)
                }
            };
            let to_rva = |v: u64| -> u64 {
                if info.image_base != 0 && v >= info.image_base {
                    v - info.image_base
                } else {
                    v
                }
            };
            let to_va = |v: u64| -> u64 {
                if info.image_base != 0 && v >= info.image_base {
                    v
                } else {
                    info.image_base.wrapping_add(v)
                }
            };
            let (seh_table_off, seh_count_off, cf_check_off, cf_table_off, cf_count_off) =
                if info.plus {
                    (96usize, 104usize, 112usize, 128usize, 136usize)
                } else {
                    (64usize, 68usize, 72usize, 80usize, 84usize)
                };
            let mut lc_symbols: Vec<(u64, String)> = Vec::new();
            let mut seh_found = 0u64;
            if present(seh_count_off as u64 + ptr_size) {
                if let (Some(table), Some(count)) = (rd_ptr(seh_table_off), rd_ptr(seh_count_off)) {
                    if table != 0 && count != 0 {
                        if let Some(mut t) = info.rva_to_off(to_rva(table)) {
                            for _ in 0..count.min(100_000) {
                                let raw = if info.plus {
                                    rd64(bytes, t)
                                } else {
                                    rd32(bytes, t).map(u64::from)
                                };
                                let Some(raw) = raw else { break };
                                t += ptr_size as usize;
                                if raw == 0 {
                                    continue;
                                }
                                seh_found += 1;
                                let addr = to_va(raw);
                                lc_symbols.push((addr, format!("se_handler_{addr:X}")));
                            }
                        }
                    }
                }
            }
            let mut cf_found = 0u64;
            if present(cf_check_off as u64 + ptr_size) {
                if let Some(check) = rd_ptr(cf_check_off) {
                    if check != 0 {
                        let addr = to_va(check);
                        lc_symbols.push((addr, format!("guard_cf_check_{addr:X}")));
                        cf_found += 1;
                    }
                }
            }
            if present(cf_count_off as u64 + ptr_size) {
                if let (Some(table), Some(count)) = (rd_ptr(cf_table_off), rd_ptr(cf_count_off)) {
                    if table != 0 && count != 0 {
                        if let Some(mut t) = info.rva_to_off(to_rva(table)) {
                            for _ in 0..count.min(100_000) {
                                let raw = if info.plus {
                                    rd64(bytes, t)
                                } else {
                                    rd32(bytes, t).map(u64::from)
                                };
                                let Some(raw) = raw else { break };
                                t += ptr_size as usize;
                                if raw == 0 {
                                    continue;
                                }
                                let addr = to_va(raw);
                                lc_symbols.push((addr, format!("guard_cf_function_{addr:X}")));
                                cf_found += 1;
                            }
                        }
                    }
                }
            }
            for (addr, name) in lc_symbols {
                if !db.data_symbols.contains(&(addr, name.clone())) {
                    db.data_symbols.push((addr, name));
                }
            }
            if seh_found != 0 {
                db.load_messages
                    .push(format!("[PE] SafeSEH: {seh_found} handlers"));
            }
            if cf_found != 0 {
                db.load_messages
                    .push(format!("[PE] CFG: {cf_found} guard CF entries"));
            }
        }
    }
}
