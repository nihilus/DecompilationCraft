//! b.out loader: GNU BFD `b.out` (Intel i80960) object/executable.
//!
//! Distinct magic, verified in GNU binutils BFD sources
//! (`bfd/bout.c`, `bfd/obj-bout.h`, cygwin `include/bout.h`):
//! `BMAGIC` is `0415` octal = 0x10D, and BFD's b.out `N_BADMAG` is
//! `(a_info != BMAGIC)` -- the whole first word. Classic a.out packs
//! the magic in the low 16 bits of `a_info`, but this loader's claim
//! is still disjoint from `aout.rs`, which accepts only
//! 0x107/0x108/0x109/0x10B: neither loader steals the other's files.
//! `b_out_object_p` in `bout.c` reads `EXEC_BYTES_SIZE` bytes, tests
//! `N_BADMAG`, and sets the architecture to i960 (`b.out only used
//! on i960`); `obj-bout.h` gives `OBJ_DEFAULT_OUTPUT_FILE_NAME` as
//! `"b.out"`.
//!
//! The external header is 44 bytes: the eight classic exec words
//! (`a_info`, `a_text`, `a_data`, `a_bss`, `a_syms`, `a_entry`,
//! `a_trsize`, `a_drsize`) plus the i960 words `a_tload`/`a_dload`
//! and the four alignment bytes `a_talign`/`a_dalign`/`a_balign`/
//! `a_relaxable`. Text follows the header, then data, text and data
//! relocations, the 12-byte `nlist` symbol table, and the string
//! table (`N_TXTOFF`/`N_DATOFF`/`N_SYMOFF`/`N_STROFF` in `bout.h`).
//! BFD notes b.out originated little-endian (i960) but can be written
//! and read in either byte order; both readings of 0x10D are disjoint
//! byte patterns, so both are accepted.
//!
//! No i960 decoder exists in this tree: text is exposed as a raw
//! segment with its symbols and strings, not disassembled -- the same
//! limitation the COM/NE loaders note for 16-bit code.

use super::{BinaryFormat, segment};
use crate::model::{Database, Import};
use std::path::PathBuf;

pub struct BoutLoader;

/// `BMAGIC`, 0415 octal.
pub const BMAGIC: u32 = 0x10d;
const HEADER_SIZE: u64 = 44;
const NLIST_SIZE: u64 = 12;
/// Largest BSS run materialised as a zero-filled segment; larger
/// sizes are reported in the load message, not allocated from an
/// untrusted header word.
const MAX_BSS_MATERIALISED: u64 = 16 * 1024 * 1024;

/// Byte order of a BMAGIC first word: `true` = little-endian.
fn magic_info(bytes: &[u8]) -> Option<bool> {
    let raw = bytes.get(..4)?;
    if u32::from_le_bytes(raw.try_into().ok()?) == BMAGIC {
        Some(true)
    } else if u32::from_be_bytes(raw.try_into().ok()?) == BMAGIC {
        Some(false)
    } else {
        None
    }
}

fn word(bytes: &[u8], off: usize, le: bool) -> u32 {
    let Some(end) = off.checked_add(4) else {
        return 0;
    };
    let Some(s) = bytes.get(off..end) else {
        return 0;
    };
    if le {
        u32::from_le_bytes(s.try_into().unwrap_or([0; 4]))
    } else {
        u32::from_be_bytes(s.try_into().unwrap_or([0; 4]))
    }
}

fn word_at(bytes: &[u8], off: u64, le: bool) -> u32 {
    usize::try_from(off).map_or(0, |o| word(bytes, o, le))
}

/// `len` bytes at `off`, clipped to the file; empty when outside it.
fn slice_at(bytes: &[u8], off: u64, len: u64) -> Vec<u8> {
    let Ok(start) = usize::try_from(off) else {
        return Vec::new();
    };
    let avail = bytes.len().saturating_sub(start);
    let want = usize::try_from(len).unwrap_or(usize::MAX).min(avail);
    bytes
        .get(start..start + want)
        .map_or_else(Vec::new, <[u8]>::to_vec)
}

fn str_at(bytes: &[u8], base: u64, off: u32) -> String {
    let Ok(start) = usize::try_from(base.saturating_add(off as u64)) else {
        return String::new();
    };
    match bytes.get(start..) {
        Some(s) => {
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        }
        None => String::new(),
    }
}

impl BinaryFormat for BoutLoader {
    fn id(&self) -> &'static str {
        "bout"
    }
    fn name(&self) -> &'static str {
        "b.out (GNU BFD, i80960)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        magic_info(bytes).is_some()
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let le = magic_info(bytes).ok_or("not a b.out file")?;
        let w = |off: u64| word_at(bytes, off, le);
        let text_size = w(4) as u64;
        let data_size = w(8) as u64;
        let bss_size = w(12) as u64;
        let sym_size = w(16) as u64;
        let entry = w(20) as u64;
        let trsize = w(24) as u64;
        let drsize = w(28) as u64;
        let tload = w(32) as u64;
        let dload = w(36) as u64;

        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "b.out".to_string());
        let mut db = Database::new(&title, "Intel i80960 (b.out)");
        db.path = path;
        db.isa = "i960".to_string();
        db.format = self.id().to_string();
        db.entry = entry;

        let data_off = HEADER_SIZE.saturating_add(text_size);
        if text_size > 0 {
            db.segments.push(segment(
                ".text",
                tload,
                slice_at(bytes, HEADER_SIZE, text_size),
                HEADER_SIZE,
                true,
                false,
            ));
        }
        if data_size > 0 {
            db.segments.push(segment(
                ".data",
                dload,
                slice_at(bytes, data_off, data_size),
                data_off,
                false,
                true,
            ));
        }
        let bss_materialised = bss_size > 0 && bss_size <= MAX_BSS_MATERIALISED;
        if bss_materialised {
            db.segments.push(segment(
                ".bss",
                dload.saturating_add(data_size),
                vec![0u8; bss_size as usize],
                data_off.saturating_add(data_size),
                false,
                true,
            ));
        }

        // nlist symbols after text+data+relocations, string table
        // after them. Names/addresses are recorded; with no i960
        // decoder, text symbols are not turned into functions.
        let sym_off = data_off
            .saturating_add(data_size)
            .saturating_add(trsize)
            .saturating_add(drsize);
        let str_off = sym_off.saturating_add(sym_size);
        let mut named = 0usize;
        for i in 0..sym_size / NLIST_SIZE {
            let Ok(base) = usize::try_from(sym_off.saturating_add(i.saturating_mul(NLIST_SIZE)))
            else {
                break;
            };
            let Some(end) = base.checked_add(NLIST_SIZE as usize) else {
                break;
            };
            if end > bytes.len() {
                break;
            }
            let strx = word(bytes, base, le);
            let n_type = bytes[base + 4];
            let value = word(bytes, base + 8, le) as u64;
            let name = str_at(bytes, str_off, strx);
            if name.is_empty() {
                continue;
            }
            named += 1;
            // N_UNDF (type bits 0, mask 036 octal) possibly OR'd
            // with N_EXT, at value 0: an undefined external.
            if n_type & 0x1e == 0 && value == 0 {
                db.imports.push(Import { name, addr: None });
            } else if value != 0 {
                db.data_symbols.push((value, name));
            }
        }

        db.load_messages.push(format!(
            "[b.out] b.out object/executable (BMAGIC 0415/0x10D, Intel i80960, {}-endian) \
             text {text_size} bytes at {tload:#x}, data {data_size} bytes at {dload:#x}, \
             bss {bss_size} bytes, entry {entry:#x}, {named} symbols; \
             no i960 decoder, segments/symbols shown undecoded.",
            if le { "little" } else { "big" }
        ));
        if bss_size > MAX_BSS_MATERIALISED {
            db.load_messages.push(format!(
                "[b.out] bss of {bss_size} bytes not materialised (cap {MAX_BSS_MATERIALISED})."
            ));
        }
        Ok(db)
    }
}
