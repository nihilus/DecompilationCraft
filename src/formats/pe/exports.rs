//! Export directory (0): functions and forwarded-export annotations.

use super::headers::{PeInfo, cstr, rd16, rd32};
use crate::model::Database;

pub(super) fn apply_exports(
    db: &mut Database,
    bytes: &[u8],
    info: &PeInfo,
    isa_dec: &dyn crate::isa::Isa,
) {
    // Exports (directory 0) as functions, except forwarders (see
    // below), which name another DLL's export rather than code here.
    let (exp_rva, exp_size) = info.dir(bytes, 0);
    if exp_rva != 0 {
        if let Some(at) = info.rva_to_off(exp_rva) {
            let nfuncs = rd32(bytes, at + 20).unwrap_or(0);
            let names_rva = rd32(bytes, at + 32).unwrap_or(0);
            let ord_rva = rd32(bytes, at + 36).unwrap_or(0);
            let funcs_rva = rd32(bytes, at + 28).unwrap_or(0);
            for i in 0..nfuncs.min(100_000) {
                let name_rva = info
                    .rva_to_off(names_rva as u64)
                    .and_then(|no| rd32(bytes, no + i as usize * 4).map(|v| v as u64))
                    .unwrap_or(0);
                let ord = info
                    .rva_to_off(ord_rva as u64)
                    .and_then(|oo| rd16(bytes, oo + i as usize * 2).map(u32::from))
                    .unwrap_or(0);
                let frva = info
                    .rva_to_off(funcs_rva as u64)
                    .and_then(|fo| {
                        if info.plus {
                            rd32(bytes, fo + ord as usize * 4).map(u32::from)
                        } else {
                            rd32(bytes, fo + ord as usize * 4).map(u32::from)
                        }
                    })
                    .unwrap_or(0) as u64;
                if frva == 0 || name_rva == 0 {
                    continue;
                }
                let name = info
                    .rva_to_off(name_rva)
                    .map(|o| cstr(bytes, o))
                    .unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                // A forwarded export's "function RVA" points inside
                // the export directory at a "DLL.Func" string, not at
                // code: annotate it instead of sweeping the string
                // bytes as a bogus function.
                if exp_size != 0 && frva >= exp_rva && frva < exp_rva + exp_size {
                    let forwarder = info
                        .rva_to_off(frva)
                        .map(|o| cstr(bytes, o))
                        .unwrap_or_default();
                    if forwarder.is_empty() {
                        db.load_messages
                            .push(format!("[PE] forwarded export {name}"));
                    } else {
                        db.load_messages
                            .push(format!("[PE] forwarded export {name} -> {forwarder}"));
                    }
                    let addr = info.image_base + frva;
                    if !db
                        .data_symbols
                        .iter()
                        .any(|(a, n)| *a == addr && *n == name)
                    {
                        db.data_symbols.push((addr, name));
                    }
                    continue;
                }
                let addr = info.image_base + frva;
                let want = 0x1000usize.min(
                    db.segments
                        .iter()
                        .find(|s| s.contains(addr))
                        .map(|s| (s.end() - addr) as usize)
                        .unwrap_or(0),
                );
                if want < 4 {
                    continue;
                }
                let code = db.bytes_at(addr, want);
                let instructions = isa_dec.sweep(&code, addr);
                if instructions.is_empty() {
                    continue;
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
