//! Classic a.out loader: 32-byte exec header (magic, text/data/bss sizes,
//! entry, symbol and relocation sizes), text/data segments, and the
//! nlist symbol table that follows text+data+relocations.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::path::PathBuf;

pub struct AoutLoader;

/// (magic as stored little-endian, our byte order) for each a.out magic.
fn magic_info(bytes: &[u8]) -> Option<(u32, bool)> {
    if bytes.len() < 4 {
        return None;
    }
    let le = u32::from_le_bytes(bytes[..4].try_into().ok()?);
    let be = u32::from_be_bytes(bytes[..4].try_into().ok()?);
    // OMAGIC 0x107, NMAGIC 0x108, SMAGIC 0x109, ZMAGIC 0x10b.
    if [0x107u32, 0x108, 0x109, 0x10b].contains(&le) {
        Some((le, true))
    } else if [0x107u32, 0x108, 0x109, 0x10b].contains(&be) {
        Some((be, false))
    } else {
        None
    }
}

impl BinaryFormat for AoutLoader {
    fn id(&self) -> &'static str {
        "aout"
    }
    fn name(&self) -> &'static str {
        "a.out"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        magic_info(bytes).is_some() && !bytes.starts_with(b"\x7fELF") && !bytes.starts_with(b"MZ")
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let (magic, le) = magic_info(bytes).ok_or("not an a.out file")?;
        let u32at = |off: usize| -> u32 {
            if off + 4 > bytes.len() {
                return 0;
            }
            let s = &bytes[off..off + 4];
            if le {
                u32::from_le_bytes(s.try_into().unwrap())
            } else {
                u32::from_be_bytes(s.try_into().unwrap())
            }
        };
        let text_size = u32at(4) as u64;
        let data_size = u32at(8) as u64;
        let _bss_size = u32at(12) as u64;
        let sym_size = u32at(16) as u64;
        let entry = u32at(20) as u64;
        let trsize = u32at(24) as u64;
        let drsize = u32at(28) as u64;
        let omagic = magic == 0x107;
        let text_base: u64 = if omagic {
            entry.saturating_sub(32)
        } else {
            entry & !0xfff
        };
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "a.out".to_string());
        let mut db = Database::new(&title, "a.out (i386)");
        db.path = path;
        db.isa = "x86_64".to_string();
        db.format = self.id().to_string();
        db.entry = entry;

        let align = |v: u64| (v + 0xfff) & !0xfff;
        let data_base = if omagic {
            text_base + text_size
        } else {
            align(text_base + text_size)
        };
        let text_data_off = 32usize;
        let text_data = bytes
            .get(text_data_off..text_data_off + text_size as usize)
            .map(|s| s.to_vec())
            .unwrap_or_default();
        db.segments.push(segment(
            ".text",
            text_base,
            text_data,
            text_data_off as u64,
            true,
            false,
        ));
        let data_off = text_data_off + text_size as usize;
        let data_seg = bytes
            .get(data_off..data_off + data_size as usize)
            .map(|s| s.to_vec())
            .unwrap_or_default();
        if data_size > 0 {
            db.segments.push(segment(
                ".data",
                data_base,
                data_seg,
                data_off as u64,
                false,
                true,
            ));
        }

        // nlist symbols after text+data+relocations.
        let sym_off = data_off + data_size as usize + trsize as usize + drsize as usize;
        let strtab_off = sym_off + sym_size as usize;
        let str_at = |off: u32| -> String {
            match bytes.get(strtab_off + off as usize..) {
                Some(s) => {
                    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                    String::from_utf8_lossy(&s[..end]).into_owned()
                }
                None => String::new(),
            }
        };
        let nlist_size = 12u64;
        let count = sym_size / nlist_size;
        let mut funcs: Vec<(u64, String)> = Vec::new();
        for i in 0..count {
            let base = sym_off + i as usize * nlist_size as usize;
            if base + 12 > bytes.len() {
                break;
            }
            let strx = u32at(base);
            let n_type = bytes[base + 4];
            let value = u32at(base + 8) as u64;
            let name = str_at(strx);
            if name.is_empty() {
                continue;
            }
            let typ = n_type & 0x0e;
            if typ == 0x02 && value != 0 {
                funcs.push((value, name));
            } else if typ == 0x00 && n_type & 0x10 != 0 {
                db.imports.push(Import { name, addr: None });
            }
        }
        funcs.sort();
        funcs.dedup();
        let isa_dec = crate::isa::X86_64Isa;
        use crate::isa::Isa as _;
        for (j, (addr, name)) in funcs.iter().enumerate() {
            let seg_end = db
                .segments
                .iter()
                .find(|s| s.contains(*addr))
                .map(|s| s.end())
                .unwrap_or(*addr);
            let next = funcs.get(j + 1).map(|f| f.0).unwrap_or(seg_end);
            let want = (next.min(seg_end).saturating_sub(*addr)).min(0x10000) as usize;
            if want < 2 {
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
        Ok(db)
    }
}
