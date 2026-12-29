//! Raw binary fallback: the whole file mapped at `0x400000` as one
//! executable segment with a single function at the base, the way IDA
//! loads a bare binary when you accept its defaults.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct RawLoader;

pub const RAW_BASE: u64 = 0x400000;

impl BinaryFormat for RawLoader {
    fn id(&self) -> &'static str {
        "raw"
    }
    fn name(&self) -> &'static str {
        "Raw binary"
    }
    fn detect(&self, _bytes: &[u8]) -> bool {
        false // fallback only; `formats::load` uses it last
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.is_empty() {
            return Err("empty file".to_string());
        }
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "raw.bin".to_string());
        let mut db = Database::new(&title, "MetaPC (x86-64)");
        db.path = path;
        db.isa = "x86_64".to_string();
        db.format = self.id().to_string();
        db.entry = RAW_BASE;
        let cap = bytes.len().min(1024 * 1024);
        db.segments.push(segment(
            "ROM",
            RAW_BASE,
            bytes[..cap].to_vec(),
            0,
            true,
            false,
        ));
        let instructions = crate::isa::x86_64::linear_sweep(&bytes[..cap], RAW_BASE);
        let end = instructions
            .last()
            .map(|i| i.addr + i.bytes.len() as u64)
            .unwrap_or(RAW_BASE);
        db.functions.push(Function {
            addr: RAW_BASE,
            end,
            name: "start".to_string(),
            instructions,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
        Ok(db)
    }
}
