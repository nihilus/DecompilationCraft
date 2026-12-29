//! TLS callback directory (9).

use super::headers::{PeInfo, rd32, rd64};
use crate::model::Database;

pub(super) fn apply_tls_callbacks(
    db: &mut Database,
    bytes: &[u8],
    info: &PeInfo,
    isa_dec: &dyn crate::isa::Isa,
) {
    // TLS callbacks (directory 9): IMAGE_TLS_DIRECTORY carries the
    // VA of a null-terminated pointer array (+24 PE32+, +12 PE32).
    // Resolve each callback before the entry sweep below so the
    // entry bound stops at the first callback; `db.entry` is
    // unchanged. An exact existing function keeps a meaningful
    // name (a generic one is renamed); a callback inside a
    // function range is annotated as a data symbol rather than
    // splitting that function; anything else in an executable
    // segment becomes a new `tls_callback_<addr>` function, which
    // survives the sort/dedup in `finalize`.
    let (tls_rva, _) = info.dir(bytes, 9);
    if tls_rva != 0 {
        if let Some(at) = info.rva_to_off(tls_rva) {
            let callbacks_field = if info.plus {
                rd64(bytes, at + 24).unwrap_or(0)
            } else {
                rd32(bytes, at + 12).unwrap_or(0) as u64
            };
            let to_rva = |v: u64| -> u64 {
                if info.image_base != 0 && v >= info.image_base {
                    v - info.image_base
                } else {
                    v
                }
            };
            if let Some(mut ct) = info.rva_to_off(to_rva(callbacks_field)) {
                for _ in 0..1024 {
                    let raw = if info.plus {
                        rd64(bytes, ct).unwrap_or(0)
                    } else {
                        rd32(bytes, ct).unwrap_or(0) as u64
                    };
                    let step: usize = if info.plus { 8 } else { 4 };
                    if raw == 0 {
                        break;
                    }
                    ct += step;
                    let addr = if info.image_base != 0 && raw >= info.image_base {
                        raw
                    } else {
                        info.image_base.wrapping_add(to_rva(raw))
                    };
                    let name = format!("tls_callback_{addr:X}");
                    if let Some(idx) = db.function_index_exact(addr) {
                        if db.functions[idx].name.starts_with("sub_")
                            || db.functions[idx].name == "start"
                        {
                            db.functions[idx].name = name.clone();
                        }
                        if !db
                            .data_symbols
                            .iter()
                            .any(|(a, n)| *a == addr && *n == name)
                        {
                            db.data_symbols.push((addr, name));
                        }
                        continue;
                    }
                    if db.functions.iter().any(|f| addr > f.addr && addr < f.end) {
                        if !db
                            .data_symbols
                            .iter()
                            .any(|(a, n)| *a == addr && *n == name)
                        {
                            db.data_symbols.push((addr, name));
                        }
                        continue;
                    }
                    let Some(seg) = db
                        .segments
                        .iter()
                        .find(|s| s.executable && s.contains(addr))
                    else {
                        continue;
                    };
                    let mut bound = seg.end();
                    for f in &db.functions {
                        if f.addr > addr && f.addr < bound {
                            bound = f.addr;
                        }
                    }
                    let want = (bound - addr).min(0x8000) as usize;
                    if want == 0 {
                        continue;
                    }
                    let code = db.bytes_at(addr, want);
                    let mut instructions = isa_dec.sweep(&code, addr);
                    if instructions.is_empty() {
                        continue;
                    }
                    if let Some(pos) = instructions
                        .iter()
                        .rposition(|i| matches!(i.mnemonic.as_str(), "ret" | "leave"))
                    {
                        instructions.truncate(pos + 1);
                    }
                    let end = instructions
                        .last()
                        .map(|x| x.addr + x.bytes.len() as u64)
                        .unwrap_or(addr);
                    db.functions.push(crate::model::Function {
                        addr,
                        end,
                        name,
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
}
