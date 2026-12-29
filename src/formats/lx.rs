//! LX/LE (Linear Executable) 32-bit OS/2 loader.
//!
//! Page-map derivation (IBM, "OS/2 16/32-bit Linear Executable Module
//! Format (LX) Specification", EDM2 reprint; LE entry bits per UPX's
//! `lefile.h`):
//!
//! * Header offsets are relative to the LX/LE header itself, except
//!   the two page-section offsets, which are file-relative: `+0x28`
//!   page size, `+0x40` object-table offset, `+0x44` object count,
//!   `+0x48` object-page-table offset, `+0x4C` iterated-pages offset,
//!   `+0x80` data-pages offset. The dword at `+0x2C` is a union: the
//!   page-offset shift for LX, the byte count of the last physical
//!   page for LE.
//! * Object-table entries (24 bytes) name a 1-based index into the
//!   object page table (`+0x0C`) and a count of entries (`+0x10`);
//!   logical pages are numbered from 1 across the whole module, so
//!   the entry for logical page N sits at slot N-1. Pages of an
//!   object beyond its entry count (or beyond the module page count
//!   at `+0x14`) are implicit zero/invalid pages.
//! * LX entries are 8 bytes: u32 page-data offset, u16 data size,
//!   u16 flags. The file offset is the section base plus the offset
//!   shifted left by the page-offset shift; the section is the
//!   data-pages section for legal pages (flags 0) and the iterated
//!   section for iterated pages (1). Flags 2 (invalid) and 3
//!   (zero-filled) have no bytes in the file; the rest of a legal
//!   page past its data size is zero-filled. Range (4), compressed
//!   (5) and unknown flags carry no bytes this loader expands, so
//!   they load as zero pages rather than as raw file slices.
//! * LE entries are 4 bytes: a 24-bit big-endian physical page
//!   number (1-based into the data-pages section, which holds the
//!   enumerated pages consecutively) and a flag byte whose top two
//!   bits are the page type (0 legal, 1 iterated, 2 invalid,
//!   3 zero-filled); the low bits (valid/preloaded/IE) do not
//!   change the type. An LE iterated page's records occupy its
//!   enumerated slot. Every physical page but the highest stored
//!   page number occupies a full page in the file; that last one
//!   occupies the byte count at `+0x2C` (a zero there means a
//!   full page).

use super::{BinaryFormat, segment};
use crate::model::Database;
use std::path::PathBuf;

/// LX object-page-table flag values (the u16 at entry+6).
const LX_PAGE_LEGAL: u16 = 0;
const LX_PAGE_ITERATED: u16 = 1;
const LX_PAGE_INVALID: u16 = 2;
const LX_PAGE_ZEROED: u16 = 3;

/// LE flag byte: page type in the top two bits.
const LE_PAGE_ITERATED: u8 = 0x40;
const LE_PAGE_INVALID: u8 = 0x80;
const LE_PAGE_ZEROED: u8 = 0xC0;

/// Bound one object's in-memory image (cf. `te.rs` section cap):
/// a hostile virtual size must not force a giant allocation for
/// zero-fill that is not in the file at all.
const MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OBJECT_PAGES: usize = 65536;
const MAX_PAGE_SIZE: u32 = 1 << 20;

pub struct LxLoader;
fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

#[derive(Clone, Copy)]
enum PageKind {
    /// `stored` bytes resident in the file at `file_off`.
    Legal { file_off: u64, stored: usize },
    /// Iteration records at `file_off`, `stored` bytes of them,
    /// expanding to one full page.
    Iterated { file_off: u64, stored: usize },
    /// No bytes in the file: an all-zero page.
    Zero,
}

struct Header {
    is_lx: bool,
    module_pages: u32,
    page_size: usize,
    /// LX page-offset shift, or LE last-page byte count (`+0x2C`).
    shift_or_last_page: u32,
    obj_count: u32,
    obj_table_off: usize,
    page_table_off: usize,
    data_pages_off: u64,
    iter_pages_off: u64,
    /// Highest stored (legal/iterated) LE page number, 0 for LX.
    le_last_page: u32,
}

fn parse_header(bytes: &[u8]) -> Option<Header> {
    if bytes.len() < 0x40 || &bytes[..2] != b"MZ" {
        return None;
    }
    let off = u32le(bytes, 0x3c)? as usize;
    let is_lx = match bytes.get(off..off + 2)? {
        b"LX" => true,
        b"LE" => false,
        _ => return None,
    };
    let at = |rel: usize| off.checked_add(rel);
    let raw_page_size = u32le(bytes, at(0x28)?)?;
    let page_size = if raw_page_size == 0 || raw_page_size > MAX_PAGE_SIZE {
        4096
    } else {
        raw_page_size as usize
    };
    let iter_pages_off = u32le(bytes, at(0x4c)?).unwrap_or(0) as u64;
    let data_pages_off = u32le(bytes, at(0x80)?).unwrap_or(0) as u64;
    let module_pages = u32le(bytes, at(0x14)?).unwrap_or(0);
    let obj_table_off = at(u32le(bytes, at(0x40)?).unwrap_or(0) as usize)?;
    let page_table_off = at(u32le(bytes, at(0x48)?).unwrap_or(0) as usize)?;
    // Highest stored (legal/iterated) LE page number: that slot,
    // not necessarily the last logical entry, is the short page.
    let mut le_last_page = 0u32;
    if !is_lx {
        let avail = bytes.len().saturating_sub(page_table_off) / 4;
        for idx in 0..(module_pages as usize).min(avail) {
            let e = page_table_off + idx * 4;
            let Some(entry) = bytes.get(e..e + 4) else {
                break;
            };
            if matches!(entry[3] & 0xC0, 0 | LE_PAGE_ITERATED) {
                let num = ((entry[0] as u32) << 16) | ((entry[1] as u32) << 8) | entry[2] as u32;
                le_last_page = le_last_page.max(num);
            }
        }
    }
    Some(Header {
        is_lx,
        module_pages,
        page_size,
        shift_or_last_page: u32le(bytes, at(0x2c)?).unwrap_or(0),
        obj_count: u32le(bytes, at(0x44)?).unwrap_or(0),
        obj_table_off,
        page_table_off,
        data_pages_off,
        le_last_page,
        // OS/2 2.0 permits 0 here (iterated pages then sit in the
        // data-pages section); fall back to that base.
        iter_pages_off: if iter_pages_off != 0 {
            iter_pages_off
        } else {
            data_pages_off
        },
    })
}

/// Decode the object-page-table entry for 1-based logical page
/// `logical` into where its resident bytes live, if anywhere.
fn logical_page(bytes: &[u8], h: &Header, logical: u32) -> PageKind {
    if logical == 0 || (h.module_pages != 0 && logical > h.module_pages) {
        return PageKind::Zero;
    }
    let idx = (logical - 1) as usize;
    if h.is_lx {
        let Some(e) = h
            .page_table_off
            .checked_add(idx.checked_mul(8).unwrap_or(usize::MAX))
        else {
            return PageKind::Zero;
        };
        let (Some(data_off), Some(stored), Some(flags)) =
            (u32le(bytes, e), u16le(bytes, e + 4), u16le(bytes, e + 6))
        else {
            return PageKind::Zero;
        };
        let Some(shifted) = (data_off as u64).checked_shl(h.shift_or_last_page) else {
            return PageKind::Zero;
        };
        match flags {
            LX_PAGE_LEGAL => PageKind::Legal {
                file_off: h.data_pages_off.saturating_add(shifted),
                stored: stored as usize,
            },
            LX_PAGE_ITERATED => PageKind::Iterated {
                file_off: h.iter_pages_off.saturating_add(shifted),
                stored: stored as usize,
            },
            // Invalid and zero-filled pages have no file bytes;
            // range/compressed/unknown are not expanded here.
            LX_PAGE_INVALID | LX_PAGE_ZEROED => PageKind::Zero,
            _ => PageKind::Zero,
        }
    } else {
        let Some(e) = h
            .page_table_off
            .checked_add(idx.checked_mul(4).unwrap_or(usize::MAX))
        else {
            return PageKind::Zero;
        };
        let Some(entry) = bytes.get(e..e + 4) else {
            return PageKind::Zero;
        };
        // 24-bit big-endian physical page number, then flag byte.
        // The low flag bits (valid/preloaded/IE) do not change the
        // type in the top two bits.
        let page_num = ((entry[0] as u32) << 16) | ((entry[1] as u32) << 8) | entry[2] as u32;
        let flags = entry[3];
        match flags & 0xC0 {
            0 | LE_PAGE_ITERATED => {}
            // Invalid and zero-filled LE pages: no resident bytes.
            LE_PAGE_INVALID | LE_PAGE_ZEROED => return PageKind::Zero,
            _ => return PageKind::Zero,
        }
        if page_num == 0 || (h.module_pages != 0 && page_num > h.module_pages) {
            return PageKind::Zero;
        }
        let file_off = h
            .data_pages_off
            .saturating_add((page_num as u64 - 1) * h.page_size as u64);
        let stored = le_stored_len(h, page_num);
        if flags & 0xC0 == LE_PAGE_ITERATED {
            PageKind::Iterated { file_off, stored }
        } else {
            PageKind::Legal { file_off, stored }
        }
    }
}

fn le_stored_len(h: &Header, page_num: u32) -> usize {
    let last = h.shift_or_last_page;
    if h.le_last_page != 0
        && page_num == h.le_last_page
        && last != 0
        && (last as usize) < h.page_size
    {
        last as usize
    } else {
        h.page_size
    }
}

/// Append one logical page to `data`, always emitting a full page
/// (zero-padded) but never past `target` bytes in total, so a
/// partial final page lands at its true virtual length.
fn push_page(data: &mut Vec<u8>, bytes: &[u8], page: PageKind, page_size: usize, target: usize) {
    let room = target.saturating_sub(data.len());
    if room == 0 {
        return;
    }
    let emit = room.min(page_size);
    let start = data.len();
    match page {
        PageKind::Zero => {}
        PageKind::Legal { file_off, stored } => {
            let take = stored.min(emit);
            if let Ok(off) = usize::try_from(file_off)
                && let Some(chunk) = bytes.get(off..)
            {
                data.extend_from_slice(&chunk[..take.min(chunk.len())]);
            }
        }
        PageKind::Iterated { file_off, stored } => {
            expand_iterated(data, bytes, file_off, stored, start + emit);
        }
    }
    data.resize(start + emit, 0);
}

/// Expand LX iteration records (u16 repeat count, u16 pattern
/// length, pattern bytes) until `end` or the records run out;
/// malformed records stop the expansion and leave zeros behind.
fn expand_iterated(data: &mut Vec<u8>, bytes: &[u8], file_off: u64, stored: usize, end: usize) {
    let Ok(mut off) = usize::try_from(file_off) else {
        return;
    };
    let stored_end = off.saturating_add(stored);
    while off + 4 <= stored_end && data.len() < end {
        let (Some(reps), Some(len)) = (u16le(bytes, off), u16le(bytes, off + 2)) else {
            return;
        };
        off += 4;
        let (reps, len) = (reps as usize, len as usize);
        if reps == 0 || len == 0 || off + len > stored_end {
            return;
        }
        let Some(pattern) = bytes.get(off..off + len) else {
            return;
        };
        for _ in 0..reps {
            let room = end - data.len();
            if room == 0 {
                return;
            }
            data.extend_from_slice(&pattern[..room.min(len)]);
        }
        off += len;
    }
}

impl BinaryFormat for LxLoader {
    fn id(&self) -> &'static str {
        "lx"
    }
    fn name(&self) -> &'static str {
        "LX/LE (OS/2 Linear Executable)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        parse_header(bytes).is_some()
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let h = parse_header(bytes).ok_or("short LX header")?;
        let off = u32le(bytes, 0x3c).unwrap_or(0) as usize;
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "lx.exe".into());
        let mut db = Database::new(&title, "OS/2 LX/LE");
        db.path = path;
        db.format = "lx".to_string();
        db.isa = "x86_64".to_string();
        for i in 0..h.obj_count.min(4096) as usize {
            let e = h.obj_table_off + i * 24; // LX object table entry is 24 bytes
            if e + 24 > bytes.len() {
                break;
            }
            let vsize = u32le(bytes, e).unwrap_or(0) as u64;
            let base = u32le(bytes, e + 4).unwrap_or(0) as u64;
            let first_page = u32le(bytes, e + 12).unwrap_or(0);
            let page_count = u32le(bytes, e + 16).unwrap_or(0) as usize;
            let described =
                (page_count.min(MAX_OBJECT_PAGES) as u64).saturating_mul(h.page_size as u64);
            let target = if vsize > 0 { vsize } else { described }.min(MAX_OBJECT_BYTES) as usize;
            let mut data: Vec<u8> = Vec::new();
            let mut file_offset = h.data_pages_off;
            for p in 0..page_count.min(MAX_OBJECT_PAGES) {
                if data.len() >= target {
                    break;
                }
                // Object page-table indices are 1-based; a zero
                // index describes no pages, so they stay zero.
                let page = if first_page == 0 {
                    PageKind::Zero
                } else {
                    logical_page(bytes, &h, first_page.saturating_add(p as u32))
                };
                if p == 0
                    && let PageKind::Legal { file_off, .. } = page
                {
                    file_offset = file_off;
                }
                push_page(&mut data, bytes, page, h.page_size, target);
            }
            // Trailing virtual pages with no page-table entry are
            // zero-filled (or invalid, which reads the same here).
            data.resize(target, 0);
            db.segments.push(segment(
                &format!("obj{i}"),
                base,
                data,
                file_offset,
                true,
                true,
            ));
        }
        if db.segments.is_empty() {
            db.segments
                .push(segment("file", 0, bytes.to_vec(), 0, false, false));
        }
        let entry_obj = u32le(bytes, off + 0x18).unwrap_or(0) as u64;
        let entry_eip = u32le(bytes, off + 0x1c).unwrap_or(0) as u64;
        db.entry = entry_obj.saturating_sub(1) * 0x10000 + entry_eip;
        db.load_messages.push(format!(
            "[{}] Linear Executable detected ({} objects).",
            if h.is_lx { "LX" } else { "LE" },
            db.segments.len()
        ));
        db.strings = super::scan_ascii_strings(bytes, 0, 4 * 1024 * 1024, 2000);
        Ok(db)
    }
}
