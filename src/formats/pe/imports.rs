//! Import (1), delay-load import (13) and bound-import (11) directories.

use super::headers::{PeInfo, cstr, rd16, rd32, rd64};
use crate::model::{Database, Import};

pub(super) fn apply_imports(db: &mut Database, bytes: &[u8], info: &PeInfo) {
    // Imports (directory 1): walk descriptors, ILT names, IAT slots.
    let (imp_rva, _) = info.dir(bytes, 1);
    if imp_rva != 0 {
        if let Some(mut at) = info.rva_to_off(imp_rva) {
            loop {
                let oft = rd32(bytes, at).unwrap_or(0);
                let name_rva = rd32(bytes, at + 12).unwrap_or(0);
                let ft = rd32(bytes, at + 16).unwrap_or(0);
                if oft == 0 && name_rva == 0 && ft == 0 {
                    break;
                }
                let thunk_rva = if oft != 0 { oft } else { ft };
                if let Some(mut t) = info.rva_to_off(thunk_rva as u64) {
                    let mut slot = 0u64;
                    loop {
                        let val = if info.plus {
                            rd64(bytes, t).unwrap_or(0)
                        } else {
                            rd32(bytes, t).unwrap_or(0) as u64
                        };
                        let step: usize = if info.plus { 8 } else { 4 };
                        if val == 0 {
                            break;
                        }
                        let ordinal_mask = if info.plus {
                            0x8000_0000_0000_0000
                        } else {
                            0x8000_0000
                        };
                        if val & ordinal_mask == 0 {
                            if let Some(noff) = info.rva_to_off(val & 0x7fff_ffff) {
                                let nm = cstr(bytes, noff + 2);
                                if !nm.is_empty() {
                                    db.imports.push(Import {
                                        name: nm,
                                        addr: Some(
                                            info.image_base + ft as u64 + slot * step as u64,
                                        ),
                                    });
                                }
                            }
                        }
                        t += step;
                        slot += 1;
                        if slot > 100_000 {
                            break;
                        }
                    }
                }
                at += 20;
            }
        }
    }

    // Delay-load imports (directory 13): 32-byte ImgDelayDescr
    // entries (attributes +0, DLL name RVA +4, module handle +8,
    // INT RVA +16, IAT RVA +12, bound IAT +20, unload IAT +24,
    // timestamp +28). `Import` has no delay-load flag, so record
    // the imports plainly and name the DLLs in `load_messages`.
    // Attributes bit 0 (RvaBased) selects RVA fields; otherwise
    // the fields hold image-base-relative VAs.
    let (delay_rva, _) = info.dir(bytes, 13);
    if delay_rva != 0 {
        if let Some(mut at) = info.rva_to_off(delay_rva) {
            for _ in 0..4096 {
                let attrs = rd32(bytes, at).unwrap_or(0);
                let name_field = rd32(bytes, at + 4).unwrap_or(0);
                let iat_field = rd32(bytes, at + 12).unwrap_or(0);
                let int_field = rd32(bytes, at + 16).unwrap_or(0);
                if attrs == 0 && name_field == 0 && iat_field == 0 && int_field == 0 {
                    break;
                }
                let resolve = |v: u32| -> u64 {
                    if attrs & 1 != 0 {
                        u64::from(v)
                    } else if info.image_base != 0 && u64::from(v) >= info.image_base {
                        u64::from(v) - info.image_base
                    } else {
                        u64::from(v)
                    }
                };
                let dll_name = info
                    .rva_to_off(resolve(name_field))
                    .map(|o| cstr(bytes, o))
                    .unwrap_or_default();
                let thunk_rva = if int_field != 0 { int_field } else { iat_field };
                let iat_rva = resolve(iat_field);
                let mut names: Vec<String> = Vec::new();
                if let Some(mut t) = info.rva_to_off(resolve(thunk_rva)) {
                    let mut slot = 0u64;
                    loop {
                        let val = if info.plus {
                            rd64(bytes, t).unwrap_or(0)
                        } else {
                            rd32(bytes, t).unwrap_or(0) as u64
                        };
                        let step: usize = if info.plus { 8 } else { 4 };
                        if val == 0 {
                            break;
                        }
                        let ordinal_mask = if info.plus {
                            0x8000_0000_0000_0000
                        } else {
                            0x8000_0000
                        };
                        if val & ordinal_mask == 0 {
                            if let Some(noff) = info.rva_to_off(val & 0x7fff_ffff) {
                                let nm = cstr(bytes, noff + 2);
                                if !nm.is_empty() {
                                    names.push(nm.clone());
                                    db.imports.push(Import {
                                        name: nm,
                                        addr: Some(info.image_base + iat_rva + slot * step as u64),
                                    });
                                }
                            }
                        }
                        t += step;
                        slot += 1;
                        if slot > 100_000 {
                            break;
                        }
                    }
                }
                if !dll_name.is_empty() {
                    if names.is_empty() {
                        db.load_messages
                            .push(format!("[PE] delay-load imports from {dll_name}"));
                    } else {
                        db.load_messages.push(format!(
                            "[PE] delay-load imports from {dll_name}: {}",
                            names.join(", ")
                        ));
                    }
                }
                at += 32;
            }
        }
    }

    // Bound imports (directory 11): each 8-byte descriptor
    // (timestamp, module-name offset from the directory start,
    // ref count) is followed by that many 8-byte forwarder refs.
    // Only the DLL names are surfaced, as load messages.
    let (bound_rva, bound_size) = info.dir(bytes, 11);
    if bound_rva != 0 {
        if let Some(base) = info.rva_to_off(bound_rva) {
            let mut rel = 0usize;
            for _ in 0..4096 {
                if bound_size != 0 && rel + 8 > bound_size as usize {
                    break;
                }
                let Some(at) = base.checked_add(rel) else {
                    break;
                };
                let timestamp = rd32(bytes, at).unwrap_or(0);
                let name_off = rd16(bytes, at + 4).unwrap_or(0) as usize;
                let nrefs = rd16(bytes, at + 6).unwrap_or(0) as usize;
                if timestamp == 0 && name_off == 0 && nrefs == 0 {
                    break;
                }
                if name_off != 0 && (bound_size == 0 || name_off < bound_size as usize) {
                    if let Some(name_at) = base.checked_add(name_off) {
                        let dll_name = cstr(bytes, name_at);
                        if !dll_name.is_empty() {
                            db.load_messages
                                .push(format!("[PE] bound import: {dll_name}"));
                        }
                    }
                }
                rel = match rel
                    .checked_add(8)
                    .and_then(|v| v.checked_add(nrefs.saturating_mul(8)))
                {
                    Some(v) => v,
                    None => break,
                };
            }
        }
    }
}
