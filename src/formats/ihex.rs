//! Intel HEX (.hex/.ihex) loader: ASCII records mapped at their
//! absolute addresses, arch-neutral (ISA assumed x86_64, see `load`).
//! Register before `raw::RawLoader` in `formats::loaders()` (snippet
//! handed to the integrator; this file does not edit `formats/mod.rs`).
//!
//! Audited against libbfd's reader, `bfd/ihex.c` from
//! <https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=bfd/ihex.c;hb=HEAD>
//! (line refs below are to that fetched copy). Aligned with BFD:
//! bad checksum is fatal, not warn-and-skip (`ihex_scan` checksum
//! check, ihex.c:330-343); a missing EOF record is tolerated when
//! the file ends cleanly at a record boundary (ihex.c:473-477);
//! EOF (type 01) sets the start address from its address field when
//! still zero and stops the scan, ignoring later records
//! (ihex.c:380-385); type 05 accepts a 2-byte upper-half length as
//! well as 4 (ihex.c:441-456); type 03 and type-05-length-2 add to
//! the start address while type-05-length-4 assigns it
//! (ihex.c:417,453-456); a zero-length data record creates no
//! section (ihex.c:347-378); hex digits are `0-9a-fA-F` only
//! (ihex.c:295-302,321-328 via libiberty `hex_p`).
//! Intentionally not matched: whitespace around/within a record is
//! tolerated (BFD accepts only CR/LF between records,
//! ihex.c:263-276, and contiguous header bytes, ihex.c:292-302);
//! records are sorted and overlapping bytes are last-in-file wins
//! (BFD creates a section per contiguous run in file order and
//! never merges out-of-order records, ihex.c:236-237,347-378);
//! a 02/03/04/05 record does not force a new region when the next
//! data is contiguous (BFD clears its current section there,
//! ihex.c:401,419,437,458); a start address of zero reads back as
//! `None` (BFD's `start_address` starts at 0, ihex.c:254, so
//! explicit zero is indistinguishable from unset, and the loader
//! then defaults the entry to the lowest region instead).

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct IhexLoader;

/// Cap on zero-padding past the raw bytes present when a record
/// bridges a gap between regions (see pe.rs): a hostile gap must
/// not force a multi-GiB allocation. An oversize merge is clamped
/// to the raw bytes plus this pad, as pe.rs does for oversize
/// VirtualSize.
const MAX_ZERO_PAD_BYTES: usize = 16 * 1024 * 1024;

/// Parse Intel HEX text into sorted, gap-split memory regions.
///
/// Each record is `:LLAAAATT[DD..]CC`: byte count, 16-bit address,
/// type, data, and a two's-complement checksum over every preceding
/// byte including the checksum byte (the total sums to `0x00`).
/// Whitespace (incl. CRLF) around/within a line is ignored and blank
/// lines are skipped. Types: `00` data at `base + AAAA`, `01` EOF,
/// `02` extended segment (`base = value << 4`), `03` start segment
/// (entry `+= CS << 4 | IP`, as in libbfd), `04` extended linear
/// (`base = value << 16`), `05` start linear (4-byte value assigns
/// the entry; 2-byte value adds `value << 16`). A `02`/`04` record
/// replaces the current base; a bad checksum, truncated or
/// otherwise malformed record is an error naming its 1-based line.
/// A missing EOF record is tolerated, but the first EOF record
/// stops the scan (its address field becomes the entry when no
/// nonzero start was set) and any byte count is accepted there.
/// Contiguous/overlapping records merge in file order (later-file
/// bytes win overlaps, regardless of address order); gaps start a
/// new region. A zero start address reads back as `None`.
pub fn parse_ihex(bytes: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, String> {
    Ok(parse_ihex_with_entry(bytes)?.0)
}

/// [`parse_ihex`] plus the entry point from a type `03`/`05` record,
/// when present.
pub fn parse_ihex_with_entry(bytes: &[u8]) -> Result<(Vec<(u64, Vec<u8>)>, Option<u64>), String> {
    let mut base: u64 = 0;
    // Mirrors libbfd's `start_address` (ihex.c:254,417,453-456):
    // type 03 and 2-byte type 05 add, 4-byte type 05 assigns, and
    // EOF fills it from its address field only while still zero
    // (ihex.c:382-383). Zero therefore means "unset" here too.
    let mut start: u64 = 0;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut saw_record = false;
    'records: for (idx, raw_line) in bytes.split(|b| *b == b'\n').enumerate() {
        let line_no = idx + 1;
        let line: Vec<u8> = raw_line
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if line.is_empty() {
            continue;
        }
        saw_record = true;
        if line[0] != b':' {
            return Err(format!(
                "ihex: line {line_no}: expected ':' record start, got {:?}",
                String::from_utf8_lossy(&line[..line.len().min(16)])
            ));
        }
        let hex = &line[1..];
        if hex.len() % 2 != 0 {
            return Err(format!("ihex: line {line_no}: odd number of hex digits"));
        }
        if hex.len() < 10 {
            return Err(format!(
                "ihex: line {line_no}: truncated record ({} hex digits, need at least 10)",
                hex.len()
            ));
        }
        let mut decoded: Vec<u8> = Vec::with_capacity(hex.len() / 2);
        let mut i = 0;
        while i < hex.len() {
            let hi = hex_val(hex[i], line_no)?;
            let lo = hex_val(hex[i + 1], line_no)?;
            decoded.push((hi << 4) | lo);
            i += 2;
        }
        let byte_count = decoded[0] as usize;
        let expected = 5 + byte_count;
        if decoded.len() < expected {
            return Err(format!(
                "ihex: line {line_no}: truncated record (byte count {byte_count}, \
                 {} bytes present, need {expected})",
                decoded.len()
            ));
        }
        if decoded.len() > expected {
            return Err(format!(
                "ihex: line {line_no}: record has {} trailing bytes beyond byte count {byte_count}",
                decoded.len() - expected
            ));
        }
        let sum: u8 = decoded.iter().fold(0u8, |acc, b| acc.wrapping_add(*b));
        if sum != 0 {
            let want = decoded[..decoded.len() - 1]
                .iter()
                .fold(0u8, |acc, b| acc.wrapping_add(*b))
                .wrapping_neg();
            return Err(format!(
                "ihex: line {line_no}: bad checksum (got {:02X}, expected {want:02X})",
                decoded[decoded.len() - 1]
            ));
        }
        let addr16 = ((decoded[1] as u64) << 8) | decoded[2] as u64;
        let data = &decoded[4..4 + byte_count];
        match decoded[3] {
            0x00 => {
                if !data.is_empty() {
                    chunks.push((base.wrapping_add(addr16), data.to_vec()));
                }
            }
            0x01 => {
                // Any byte count is accepted and its data ignored
                // (the checksum above already covered it), the
                // address field is the transfer address, and the
                // scan stops here (libbfd ihex.c:380-385).
                if start == 0 {
                    start = addr16;
                }
                break 'records;
            }
            0x02 => {
                let value = exact_u16(data, byte_count, line_no, "extended segment")?;
                base = (value as u64) << 4;
            }
            0x03 => {
                let fields = exact_u32(data, byte_count, line_no, "start segment")?;
                let cs = (fields >> 16) as u64;
                let ip = (fields & 0xFFFF) as u64;
                start = start.wrapping_add((cs << 4).wrapping_add(ip));
            }
            0x04 => {
                let value = exact_u16(data, byte_count, line_no, "extended linear")?;
                base = (value as u64) << 16;
            }
            0x05 => match byte_count {
                // 2-byte form carries only the upper half and adds
                // to the start address (libbfd ihex.c:453-454);
                // the 4-byte form assigns it (ihex.c:456).
                2 => {
                    let value = exact_u16(data, byte_count, line_no, "start linear")?;
                    start = start.wrapping_add((value as u64) << 16);
                }
                4 => {
                    start = exact_u32(data, byte_count, line_no, "start linear")? as u64;
                }
                _ => {
                    return Err(format!(
                        "ihex: line {line_no}: start linear record with byte count \
                         {byte_count} (need 2 or 4)"
                    ));
                }
            },
            other => {
                return Err(format!(
                    "ihex: line {line_no}: unsupported record type 0x{other:02X}"
                ));
            }
        }
    }
    if !saw_record {
        return Err("ihex: empty input (no records)".to_string());
    }
    // No EOF record is not an error (libbfd ihex.c:473-477); the
    // loop above simply ran out of lines.
    let entry = (start != 0).then_some(start);
    Ok((merge_chunks(chunks), entry))
}

fn hex_val(b: u8, line_no: usize) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        // Only a-f: libbfd's `hex_p` rejects g-z (libiberty hex.c).
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "ihex: line {line_no}: non-hex character {:?}",
            b as char
        )),
    }
}

fn exact_u16(data: &[u8], byte_count: usize, line_no: usize, what: &str) -> Result<u16, String> {
    if byte_count != 2 {
        return Err(format!(
            "ihex: line {line_no}: {what} record with byte count {byte_count} (need 2)"
        ));
    }
    Ok(((data[0] as u16) << 8) | data[1] as u16)
}

fn exact_u32(data: &[u8], byte_count: usize, line_no: usize, what: &str) -> Result<u32, String> {
    if byte_count != 4 {
        return Err(format!(
            "ihex: line {line_no}: {what} record with byte count {byte_count} (need 4)"
        ));
    }
    Ok(((data[0] as u32) << 24)
        | ((data[1] as u32) << 16)
        | ((data[2] as u32) << 8)
        | data[3] as u32)
}

/// Merge data records in file order into sorted, disjoint regions:
/// contiguous or overlapping records coalesce, later-in-file bytes
/// overwrite earlier ones at any overlap (libbfd instead makes a
/// separate section per contiguous run in file order and never
/// merges, ihex.c:347-378; merging is the documented local choice).
fn merge_chunks(chunks: Vec<(u64, Vec<u8>)>) -> Vec<(u64, Vec<u8>)> {
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    for (addr, data) in chunks {
        insert_chunk(&mut out, addr, data);
    }
    out
}

/// Copy `src` into `dst` at `off`, truncated to fit `dst` (a merge
/// clamped by `MAX_ZERO_PAD_BYTES` may be shorter than the union).
fn copy_fit(dst: &mut [u8], off: usize, src: &[u8]) {
    if off >= dst.len() {
        return;
    }
    let n = src.len().min(dst.len() - off);
    dst[off..off + n].copy_from_slice(&src[..n]);
}

/// Insert one record into the sorted, disjoint `regions`, merging
/// with every region it touches or overlaps and overwriting their
/// bytes where they intersect. Regions stay sorted and disjoint.
/// A merge whose zero-filled gap exceeds `MAX_ZERO_PAD_BYTES` is
/// clamped to the raw bytes plus that pad instead of materialising
/// the whole gap.
fn insert_chunk(regions: &mut Vec<(u64, Vec<u8>)>, addr: u64, data: Vec<u8>) {
    if data.is_empty() {
        return;
    }
    let end = addr.saturating_add(data.len() as u64);
    // First region not ending strictly before `addr` (a region
    // ending exactly at `addr` touches and merges).
    let lo = regions.partition_point(|(s, b)| s.saturating_add(b.len() as u64) < addr);
    // First region starting strictly after `end`.
    let hi = regions.partition_point(|(s, _)| *s <= end);
    if lo == hi {
        regions.insert(lo, (addr, data));
        return;
    }
    if hi - lo == 1 {
        let (start, buf) = &mut regions[lo];
        if addr >= *start {
            let off = (addr - *start) as usize;
            let want = (off + data.len()).min(buf.len() + MAX_ZERO_PAD_BYTES);
            if buf.len() < want {
                buf.resize(want, 0);
            }
            copy_fit(buf, off, &data);
        } else {
            // Record starts before the region: shift the region
            // right, then overlay the record on top of it.
            let old = std::mem::take(buf);
            let region_end = (*start).saturating_add(old.len() as u64);
            let new_end = end.max(region_end);
            let want = ((new_end - addr) as usize).min(old.len() + data.len() + MAX_ZERO_PAD_BYTES);
            let mut merged = vec![0u8; want];
            let old_off = (*start - addr) as usize;
            copy_fit(&mut merged, old_off, &old);
            copy_fit(&mut merged, 0, &data);
            *start = addr;
            *buf = merged;
        }
        return;
    }
    // Record touches several regions (and fills any gap between
    // them): rebuild the union, existing bytes first, record last.
    let new_start = addr.min(regions[lo].0);
    let last_end = regions[hi - 1]
        .0
        .saturating_add(regions[hi - 1].1.len() as u64);
    let new_end = end.max(last_end);
    let raw_len = regions[lo..hi].iter().map(|(_, b)| b.len()).sum::<usize>() + data.len();
    let want = ((new_end - new_start) as usize).min(raw_len + MAX_ZERO_PAD_BYTES);
    let mut merged = vec![0u8; want];
    for (s, b) in &regions[lo..hi] {
        copy_fit(&mut merged, (s - new_start) as usize, b);
    }
    copy_fit(&mut merged, (addr - new_start) as usize, &data);
    for _ in regions.splice(lo..hi, std::iter::once((new_start, merged))) {}
}

impl BinaryFormat for IhexLoader {
    fn id(&self) -> &'static str {
        "ihex"
    }
    fn name(&self) -> &'static str {
        "Intel HEX"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        // Every non-blank line is ':' + an even run of >= 10 hex
        // digits (whitespace tolerated). Structural only: a bad
        // checksum still detects here and errors out in `load`,
        // rather than silently falling through to the raw loader.
        let mut saw = false;
        for raw_line in bytes.split(|b| *b == b'\n') {
            let start = match raw_line.iter().position(|b| !b.is_ascii_whitespace()) {
                Some(s) => s,
                None => continue,
            };
            let end = match raw_line.iter().rposition(|b| !b.is_ascii_whitespace()) {
                Some(e) => e + 1,
                None => continue,
            };
            let line = &raw_line[start..end];
            if line[0] != b':' {
                return false;
            }
            let hex_digits = line[1..]
                .iter()
                .filter(|b| !b.is_ascii_whitespace())
                .count();
            let hex_ok = line[1..]
                .iter()
                .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace());
            if !hex_ok || hex_digits < 10 || hex_digits % 2 != 0 {
                return false;
            }
            saw = true;
        }
        saw
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let (regions, record_entry) = parse_ihex_with_entry(bytes)?;
        if regions.is_empty() {
            return Err("ihex: no data records".to_string());
        }
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.hex".into());
        // Intel HEX carries no architecture; assume x86_64 like the
        // raw loader. A later `--isa` selection overrides `db.isa`.
        let mut db = Database::new(&title, "Intel HEX (x86_64 assumed)");
        db.path = path;
        db.format = self.id().to_string();
        db.isa = "x86_64".to_string();
        let entry = record_entry.unwrap_or(regions[0].0);
        db.entry = entry;
        let mut total = 0usize;
        for (i, (addr, data)) in regions.iter().enumerate() {
            total += data.len();
            let name = if i == 0 {
                "ROM".to_string()
            } else {
                format!("ROM{i}")
            };
            db.segments
                .push(segment(&name, *addr, data.clone(), 0, true, false));
            if db.strings.len() < 2000 {
                let mut found = super::scan_ascii_strings(
                    data,
                    *addr,
                    data.len().min(4 * 1024 * 1024),
                    2000 - db.strings.len(),
                );
                db.strings.append(&mut found);
            }
        }
        let (instructions, end) = match regions
            .iter()
            .find(|(addr, data)| entry >= *addr && entry < addr.saturating_add(data.len() as u64))
        {
            Some((addr, data)) => {
                let off = (entry - *addr) as usize;
                let instructions = crate::isa::x86_64::linear_sweep(&data[off..], entry);
                let end = instructions
                    .last()
                    .map(|i| i.addr + i.bytes.len() as u64)
                    .unwrap_or_else(|| addr.saturating_add(data.len() as u64));
                (instructions, end)
            }
            None => (Vec::new(), entry),
        };
        db.functions.push(Function {
            addr: entry,
            end,
            name: "start".into(),
            instructions,
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
        db.load_messages.push(format!(
            "[IHEX] {} region(s), {total} bytes loaded; entry 0x{entry:X}.",
            db.segments.len()
        ));
        Ok(db)
    }
}
