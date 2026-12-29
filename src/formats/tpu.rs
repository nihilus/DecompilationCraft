//! Borland Turbo Pascal compiled unit (.TPU) loader.
//!
//! A TPU begins with the four ASCII bytes `TPU` + version tag (`6`, `9`, `Q`),
//! not a binary `0xBA 0xAB` magic. Documented layouts:
//!
//! - `TPU6` (TP 5.5): William L. Peavy, "Inside Turbo Pascal 5.5 Units"
//!   (textfiles.com/programming/tpudoc1.txt, §3.1): 64-byte header,
//!   `UDirE` at +0x08 (unit dictionary header), `UGHsh` at +0x0A (interface
//!   hash header), `UndNC` at +0x1A (end of non-code part / symbol table
//!   size), `ULCod` at +0x1C (code size), `ULTCon` at +0x1E, `ULPtch` at
//!   +0x20, `ULVars` at +0x24. Code starts at `align16(UndNC)` (§3.2).
//! - `TPU9` (TP 6.0 / TPW 1.5) and `TPUQ` (BP 7.0): DosWorld/intrfc
//!   `HEAD.PAS` (`tpu_file_id`, `header_rec`), `LOADER.PAS` (`obj_rec`,
//!   `build_list`): `ofs_this_unit` at +0x08, `ofs_hashtable` at +0x0A,
//!   `sym_size` at +0x1C/+0x1E, `code_size` at +0x1E/+0x22, `const_size`
//!   at +0x20/+0x24, `var_size` at +0x26/+0x2A.
//!
//! In all three layouts the symbol dictionary starts at file offset 0 (the
//! unit header is read into the start of the main symbol table by `ReadUnit`,
//! turbopascal.org/reading-unit-file). A hash table is `[u16 byte_len]` plus
//! `byte_len/2 + 1` `u16` slots; each non-zero slot points to an `obj_rec`:
//! `[u16 next_obj][u8 category][Pascal ShortString name]` (Peavy §4.4.1-4.4.2,
//! INTRFC `LOADER.PAS`). This yields the unit name and interface symbol names;
//! full type-descriptor and routine-body decoding is not implemented.

use super::{BinaryFormat, segment};
use crate::model::Database;
use std::collections::HashSet;
use std::path::PathBuf;

const MAGIC: &[u8] = b"TPU";
const MAX_SYMBOLS: usize = 256;
const MAX_CHAIN: usize = 64;
const MAX_NAME_LEN: usize = 63;
const MAX_HASH_BYTES: usize = 0x4000;

pub struct TpuLoader;

#[derive(Clone, Copy, Debug)]
struct Layout {
    label: &'static str,
    compiler: &'static str,
    header_len: usize,
    sym_size_off: usize,
    code_size_off: usize,
    const_size_off: usize,
    reloc_size_off: usize,
    var_size_off: usize,
    code_after_symbols: bool,
}

const TPU6: Layout = Layout {
    // Peavy labels TPU6 as TP 5.5; GladIR labels it TP 6.0, so use a neutral
    // compiler string until a version-specific banner is available.
    label: "TPU6",
    compiler: "Borland Turbo Pascal (TPU6)",
    header_len: 0x40,
    sym_size_off: 0x1A,
    code_size_off: 0x1C,
    const_size_off: 0x1E,
    reloc_size_off: 0x20,
    var_size_off: 0x24,
    code_after_symbols: true,
};

const TPU9: Layout = Layout {
    label: "TPU9",
    compiler: "Borland Turbo Pascal 6.0",
    header_len: 0x40,
    sym_size_off: 0x1C,
    code_size_off: 0x1E,
    const_size_off: 0x20,
    reloc_size_off: 0x22,
    var_size_off: 0x26,
    code_after_symbols: false,
};

const TPUQ: Layout = Layout {
    label: "TPUQ",
    compiler: "Borland Pascal 7.0",
    header_len: 0x60,
    sym_size_off: 0x1E,
    code_size_off: 0x22,
    const_size_off: 0x24,
    reloc_size_off: 0x26,
    var_size_off: 0x2A,
    code_after_symbols: false,
};

fn layout_for(tag: u8) -> Option<Layout> {
    match tag {
        b'6' => Some(TPU6),
        b'9' => Some(TPU9),
        b'Q' => Some(TPUQ),
        _ => None,
    }
}

fn u16le(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}

fn read_short_name(bytes: &[u8], obj_off: usize) -> Option<(String, u8)> {
    let category = *bytes.get(obj_off + 2)?;
    let len = *bytes.get(obj_off + 3)? as usize;
    if len == 0 || len > MAX_NAME_LEN {
        return None;
    }
    let name_bytes = bytes.get(obj_off + 4..obj_off + 4 + len)?;
    if !name_bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }
    Some((String::from_utf8_lossy(name_bytes).into_owned(), category))
}

/// Walk the interface hash table and its collision chains (Peavy §4.4,
/// INTRFC `build_list`), bounded and cycle-safe.
fn interface_symbols(bytes: &[u8], hash_off: u16, header_len: usize) -> Vec<(u64, String, u8)> {
    let mut out = Vec::new();
    let ht = hash_off as usize;
    if ht < header_len {
        return out;
    }
    let Some(byte_len) = u16le(bytes, ht) else {
        return out;
    };
    if byte_len as usize > MAX_HASH_BYTES || byte_len % 2 != 0 {
        return out;
    }
    let slot_count = byte_len as usize / 2 + 1;
    let Some(slots) = bytes.get(ht + 2..ht + 2 + slot_count * 2) else {
        return out;
    };
    let mut seen = HashSet::new();
    for i in 0..slot_count {
        let mut obj_off = u16::from_le_bytes([slots[i * 2], slots[i * 2 + 1]]) as usize;
        for _ in 0..MAX_CHAIN {
            if obj_off == 0 || obj_off >= bytes.len() || !seen.insert(obj_off) {
                break;
            }
            if let Some((name, category)) = read_short_name(bytes, obj_off) {
                out.push((obj_off as u64, name, category));
                if out.len() >= MAX_SYMBOLS {
                    return out;
                }
            }
            let Some(next) = u16le(bytes, obj_off) else {
                break;
            };
            obj_off = next as usize;
        }
    }
    out
}

impl BinaryFormat for TpuLoader {
    fn id(&self) -> &'static str {
        "tpu"
    }
    fn name(&self) -> &'static str {
        "Turbo Pascal Unit (TPU)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 4
            && bytes.starts_with(MAGIC)
            && (bytes[3].is_ascii_digit() || bytes[3].is_ascii_uppercase())
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if !self.detect(bytes) {
            return Err("not a Turbo Pascal unit".into());
        }
        let tag = bytes[3];
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unit.tpu".into());
        let mut db = Database::new(&title, "Intel 8086 (Turbo Pascal Unit)");
        db.path = path;
        db.format = "tpu".to_string();
        db.isa = "i8086".to_string();
        db.entry = 0;

        let Some(layout) = layout_for(tag) else {
            db.segments
                .push(segment("TPU", 0, bytes.to_vec(), 0, false, false));
            db.load_messages.push(format!(
                "[TPU] signature {} recognized, but the header layout for version '{}' is not modelled: symbol table not parsed.",
                &String::from_utf8_lossy(&bytes[..4]),
                tag as char
            ));
            return Ok(db);
        };
        if bytes.len() < layout.header_len {
            return Err(format!(
                "truncated {} header: {} bytes, expected at least {}",
                layout.label,
                bytes.len(),
                layout.header_len
            ));
        }
        db.compiler = Some(layout.compiler.to_string());

        let mut warnings = Vec::new();
        let mut field = |off: usize, name: &str| -> usize {
            let val = u16le(bytes, off).unwrap_or(0) as usize;
            if val > bytes.len() {
                warnings.push(format!(
                    "{} field at +0x{:02X} ({} bytes) exceeds file length ({} bytes)",
                    name,
                    off,
                    val,
                    bytes.len()
                ));
                bytes.len()
            } else {
                val
            }
        };
        let ofs_this_unit = u16le(bytes, 0x08).unwrap_or(0);
        let ofs_hashtable = u16le(bytes, 0x0A).unwrap_or(0);
        let sym_size = field(layout.sym_size_off, "symbol table size");
        let code_size = field(layout.code_size_off, "code size");
        let const_size = field(layout.const_size_off, "typed constant size");
        let reloc_size = field(layout.reloc_size_off, "relocation size");
        let var_size = field(layout.var_size_off, "global variable size");
        for w in &warnings {
            db.load_messages
                .push(format!("[TPU] warning: {w} (clamped)."));
        }

        let mut unit_name = None;
        if ofs_this_unit as usize >= layout.header_len {
            if let Some((name, category)) = read_short_name(bytes, ofs_this_unit as usize) {
                db.title = name.clone();
                db.data_symbols.push((ofs_this_unit as u64, name.clone()));
                unit_name = Some((name, category));
            }
        }
        let symbols = interface_symbols(bytes, ofs_hashtable, layout.header_len);
        let mut seen_names: HashSet<String> = HashSet::new();
        if let Some((name, _)) = &unit_name {
            seen_names.insert(name.clone());
        }
        for (addr, name, _) in &symbols {
            if seen_names.insert(name.clone()) {
                db.data_symbols.push((*addr, name.clone()));
            }
        }
        db.data_symbols.sort_by_key(|(addr, _)| *addr);

        let code_off = (sym_size + 15) & !15;
        let code_end = (code_off + code_size).min(bytes.len());
        if layout.code_after_symbols && code_size > 0 && code_off < code_end {
            db.segments.push(segment(
                "HEADER_SYMBOLS",
                0,
                bytes[..code_off].to_vec(),
                0,
                false,
                false,
            ));
            db.segments.push(segment(
                "CODE",
                code_off as u64,
                bytes[code_off..code_end].to_vec(),
                code_off as u64,
                true,
                false,
            ));
        } else {
            db.segments.push(segment(
                "HEADER",
                0,
                bytes[..layout.header_len].to_vec(),
                0,
                false,
                false,
            ));
            if bytes.len() > layout.header_len {
                db.segments.push(segment(
                    "SYMBOLS",
                    layout.header_len as u64,
                    bytes[layout.header_len..].to_vec(),
                    layout.header_len as u64,
                    false,
                    false,
                ));
            }
        }

        let name_msg = match unit_name {
            Some((name, cat)) => format!("unit '{name}' (dictionary category '{}')", cat as char),
            None => "unit name not recoverable from dictionary header".to_string(),
        };
        db.load_messages.push(format!(
            "[TPU] {} unit ({} bytes): {}, symbol table {} bytes @ 0x0 ({} interface symbols), code {} bytes, typed constants {} bytes, relocations {} bytes, global variables {} bytes.",
            layout.label,
            bytes.len(),
            name_msg,
            sym_size,
            symbols.len(),
            code_size,
            const_size,
            reloc_size,
            var_size
        ));
        if !symbols.is_empty() {
            let names: Vec<&str> = symbols
                .iter()
                .take(24)
                .map(|(_, n, _)| n.as_str())
                .collect();
            let more = if symbols.len() > names.len() {
                format!(" (+{} more)", symbols.len() - names.len())
            } else {
                String::new()
            };
            db.load_messages.push(format!(
                "[TPU] interface symbols: {}{}; type descriptors and routine bodies not decoded.",
                names.join(", "),
                more
            ));
        } else {
            db.load_messages.push(
                "[TPU] interface symbol table not parsed (hash table absent or invalid).".into(),
            );
        }
        Ok(db)
    }
}
