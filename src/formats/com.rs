//! MS-DOS .COM loader (16-bit, loaded at 0x100).

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct ComLoader;

impl BinaryFormat for ComLoader {
    fn id(&self) -> &'static str {
        "com"
    }
    fn name(&self) -> &'static str {
        "MS-DOS COM"
    }
    fn detect(&self, _bytes: &[u8]) -> bool {
        // Heuristic: not MZ/ELF/PE/etc, smallish, and ends/starts like 16-bit code; extension-less cannot be known here.
        // We only claim .COM by a weak signature: starts with common 8086 patterns? Better: detect via size<=0xFF00 and no other magic.
        // Use conservative: false (COM is selected by raw fallback or explicit future path hint).
        false
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.com".into());
        let mut db = Database::new(&title, "Intel 8086 (COM)");
        db.path = path;
        db.format = "com".to_string();
        db.isa = "i8086".to_string(); // 16-bit subset decoder (isa::i8086)
        db.entry = 0x100;
        db.segments
            .push(segment("COM", 0x100, bytes.to_vec(), 0, true, true));
        db.strings =
            super::scan_ascii_strings(bytes, 0x100, bytes.len().min(4 * 1024 * 1024), 2000);
        db.functions.push(Function {
            addr: 0x100,
            end: 0x100u64.saturating_add(bytes.len() as u64),
            name: "start".into(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
        db.load_messages
            .push("[COM] MS-DOS COM image loaded at 0x100 (16-bit decode limited).".into());
        Ok(db)
    }
}
