//! Extended Tektronix HEX (.tekhex/.thx) loader: ASCII records
//! mapped at their absolute addresses, arch-neutral (ISA assumed
//! x86_64, see `load`).
//!
//! Layout and behaviour follow binutils `bfd/tekhex.c` (master,
//! fetched from gnu.googlesource.com): a record is
//! `%<LL><type><CC><payload>`, where `LL` is two hex digits counting
//! every character after the `%` (tekhex.c:54-59, `pass_over`
//! tekhex.c:538-558, writer `out` tekhex.c:756-773) and `CC` is two
//! hex digits. Record types are `3` symbol, `6` data and `8`
//! termination (tekhex.c:60-64) -- there is no type `7` or `9`
//! record (`7`/`9` appear only inside a type `3` payload or not at
//! all). The two-hex-digit checksum is the low byte of the
//! `sum_block` weights (tekhex.c:203-228) of the length digits, the
//! type char and every payload char, `%` excluded (writer:
//! tekhex.c:767-773). BFD's reader never verifies it -- `pass_over`
//! discards the checksum chars and `first_phase` does not check
//! them -- so validating it here is stricter than BFD; a mismatch
//! is an error naming its 1-based line.
//!
//! Addresses and symbol values are `getvalue` fields
//! (tekhex.c:269-295): one hex digit giving the *count* of hex
//! digits that follow (count `0` means 16), then that many hex
//! digits. Each data record therefore carries its own absolute
//! address of up to 64 bits; there is no segment/extended-linear
//! base and no 16-bit wrap. Type `8` carries the same address
//! field as its payload: BFD's reader ignores type `8`
//! (`first_phase` has no case for it, tekhex.c:369-510) and its
//! writer always emits entry 0 (`%0781010`, tekhex.c:882-884);
//! this loader parses the field as the entry point, as other
//! Tektronix implementations do, and an empty payload leaves the
//! entry unset. Type `3` payloads (section name, then `1` section
//! ranges and symbol sub-records, tekhex.c:385-506) are validated
//! structurally and discarded. Unlike BFD, whose `insert_byte`
//! skips zero bytes (tekhex.c:341-355), zero data bytes are kept
//! so region extents match the records as written. Whitespace
//! (incl. CRLF) around/within a line is ignored and blank lines
//! are skipped; unlike BFD's stream scan for `%`, each line must
//! match its `LL` exactly. Contiguous/overlapping data records
//! merge (later bytes win overlaps); gaps start a new region.

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct TekhexLoader;

/// Parse Extended Tektronix HEX text into sorted, merged memory
/// regions plus the entry point from a type `8` record, when present.
pub fn parse_tekhex(bytes: &[u8]) -> Result<(Vec<(u64, Vec<u8>)>, Option<u64>), String> {
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entry: Option<u64> = None;
    let mut saw_record = false;
    for (idx, raw_line) in bytes.split(|b| *b == b'\n').enumerate() {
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
        if line[0] != b'%' {
            return Err(format!(
                "tekhex: line {line_no}: expected '%' record start, got {:?}",
                String::from_utf8_lossy(&line[..line.len().min(16)])
            ));
        }
        if line.len() < 6 {
            return Err(format!(
                "tekhex: line {line_no}: truncated record ({} chars, need at least 6)",
                line.len()
            ));
        }
        let record_len =
            ((hex_val(line[1], line_no)? as usize) << 4) | hex_val(line[2], line_no)? as usize;
        if record_len < 5 {
            return Err(format!(
                "tekhex: line {line_no}: record length {record_len} too small (need at least 5)"
            ));
        }
        if line.len() - 1 != record_len {
            return Err(format!(
                "tekhex: line {line_no}: record length mismatch (length field {record_len}, \
                 {} chars after '%')",
                line.len() - 1
            ));
        }
        // Checksum over the length digits, type char and payload
        // (never the '%' or the checksum itself), `sum_block` weights.
        let stored = ((hex_val(line[4], line_no)? as u32) << 4) | hex_val(line[5], line_no)? as u32;
        let want: u32 = line[1..4]
            .iter()
            .chain(&line[6..])
            .map(|b| sum_block(*b))
            .sum::<u32>()
            & 0xFF;
        if stored != want {
            return Err(format!(
                "tekhex: line {line_no}: bad checksum (got {stored:02X}, expected {want:02X})"
            ));
        }
        let payload = &line[6..];
        match line[3] {
            b'6' => {
                let mut pos = 0usize;
                let addr = getvalue(payload, &mut pos, line_no, "data record address")?;
                let hex = &payload[pos..];
                if hex.len() % 2 != 0 {
                    return Err(format!(
                        "tekhex: line {line_no}: odd number of data hex digits"
                    ));
                }
                let mut data: Vec<u8> = Vec::with_capacity(hex.len() / 2);
                let mut i = 0;
                while i < hex.len() {
                    let hi = hex_val(hex[i], line_no)?;
                    let lo = hex_val(hex[i + 1], line_no)?;
                    data.push((hi << 4) | lo);
                    i += 2;
                }
                if !data.is_empty() {
                    chunks.push((addr, data));
                }
            }
            b'3' => {
                // Section name, then '1' ranges / symbol sub-records.
                // Validated and discarded (see module docs).
                let mut pos = 0usize;
                getsym(payload, &mut pos, line_no)?;
                while pos < payload.len() {
                    match payload[pos] {
                        b'1' => {
                            pos += 1;
                            getvalue(payload, &mut pos, line_no, "section range start")?;
                            getvalue(payload, &mut pos, line_no, "section range end")?;
                        }
                        b'0' | b'2' | b'3' | b'4' | b'6' | b'7' | b'8' => {
                            pos += 1;
                            getsym(payload, &mut pos, line_no)?;
                            getvalue(payload, &mut pos, line_no, "symbol value")?;
                        }
                        other => {
                            return Err(format!(
                                "tekhex: line {line_no}: unsupported symbol sub-record {:?}",
                                other as char
                            ));
                        }
                    }
                }
            }
            b'8' => {
                if !payload.is_empty() {
                    let mut pos = 0usize;
                    let value = getvalue(payload, &mut pos, line_no, "termination address")?;
                    if pos != payload.len() {
                        return Err(format!(
                            "tekhex: line {line_no}: trailing characters after termination address"
                        ));
                    }
                    entry = Some(value);
                }
            }
            other => {
                return Err(format!(
                    "tekhex: line {line_no}: unsupported record type {:?}",
                    other as char
                ));
            }
        }
    }
    if !saw_record {
        return Err("tekhex: empty input (no records)".to_string());
    }
    Ok((merge_chunks(chunks), entry))
}

fn hex_val(b: u8, line_no: usize) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "tekhex: line {line_no}: non-hex character {:?}",
            b as char
        )),
    }
}

/// BFD `sum_block` weight (tekhex.c:214-226): digits 0-9,
/// `A`-`Z` 10-35, `$` 36, `%` 37, `.` 38, `_` 39, `a`-`z` 40-65,
/// anything else 0. Weights are case-sensitive, so a lowercase
/// record validates only with a checksum computed over its
/// original case (as BFD's writer computes it).
fn sum_block(b: u8) -> u32 {
    match b {
        b'0'..=b'9' => (b - b'0') as u32,
        b'A'..=b'Z' => (b - b'A') as u32 + 10,
        b'$' => 36,
        b'%' => 37,
        b'.' => 38,
        b'_' => 39,
        b'a'..=b'z' => (b - b'a') as u32 + 40,
        _ => 0,
    }
}

/// One `getvalue` field (tekhex.c:269-295): a hex digit counting
/// the hex digits that follow (`0` means 16), then the value.
fn getvalue(payload: &[u8], pos: &mut usize, line_no: usize, what: &str) -> Result<u64, String> {
    if *pos >= payload.len() {
        return Err(format!(
            "tekhex: line {line_no}: truncated record (missing {what})"
        ));
    }
    let count = hex_val(payload[*pos], line_no)? as usize;
    *pos += 1;
    let digits = if count == 0 { 16 } else { count };
    if *pos + digits > payload.len() {
        return Err(format!(
            "tekhex: line {line_no}: truncated record ({what} needs {digits} hex digits)"
        ));
    }
    let mut value: u64 = 0;
    for &b in &payload[*pos..*pos + digits] {
        value = (value << 4) | hex_val(b, line_no)? as u64;
    }
    *pos += digits;
    Ok(value)
}

/// One `getsym` field (tekhex.c:297-316): a hex digit counting the
/// raw characters that follow (`0` means 16). The name itself is
/// discarded; only its extent is validated.
fn getsym(payload: &[u8], pos: &mut usize, line_no: usize) -> Result<(), String> {
    if *pos >= payload.len() {
        return Err(format!(
            "tekhex: line {line_no}: truncated record (missing symbol name)"
        ));
    }
    let count = hex_val(payload[*pos], line_no)? as usize;
    *pos += 1;
    let len = if count == 0 { 16 } else { count };
    if *pos + len > payload.len() {
        return Err(format!(
            "tekhex: line {line_no}: truncated record (symbol name needs {len} chars)"
        ));
    }
    *pos += len;
    Ok(())
}

/// Sort records by address and merge contiguous/overlapping ones;
/// a later record's bytes overwrite an earlier record's on overlap.
fn merge_chunks(mut chunks: Vec<(u64, Vec<u8>)>) -> Vec<(u64, Vec<u8>)> {
    chunks.sort_by_key(|chunk| chunk.0);
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    for (addr, data) in chunks {
        if data.is_empty() {
            continue;
        }
        let merged = match out.last_mut() {
            Some((start, buf)) => {
                let end = start.saturating_add(buf.len() as u64);
                if addr <= end {
                    let off = (addr - *start) as usize;
                    for (i, b) in data.iter().enumerate() {
                        let pos = off + i;
                        if pos < buf.len() {
                            buf[pos] = *b;
                        } else {
                            buf.push(*b);
                        }
                    }
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if !merged {
            out.push((addr, data));
        }
    }
    out
}

impl BinaryFormat for TekhexLoader {
    fn id(&self) -> &'static str {
        "tekhex"
    }
    fn name(&self) -> &'static str {
        "Tektronix Extended HEX"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        // Every non-blank line is '%' + a length matching the line,
        // a type in {3,6,8} and two hex checksum digits (whitespace
        // tolerated). Structural only: a bad checksum value still
        // detects here and errors out in `load`, rather than
        // silently falling through to the raw loader.
        let mut saw = false;
        for raw_line in bytes.split(|b| *b == b'\n') {
            let line: Vec<u8> = raw_line
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if line.is_empty() {
                continue;
            }
            if line.len() < 6 || line[0] != b'%' || !matches!(line[3], b'3' | b'6' | b'8') {
                return false;
            }
            let hex_nibble = |b: u8| -> Option<usize> {
                match b {
                    b'0'..=b'9' => Some((b - b'0') as usize),
                    b'A'..=b'F' => Some((b - b'A') as usize + 10),
                    b'a'..=b'f' => Some((b - b'a') as usize + 10),
                    _ => None,
                }
            };
            let len_ok = match (hex_nibble(line[1]), hex_nibble(line[2])) {
                (Some(hi), Some(lo)) => (hi << 4 | lo) == line.len() - 1,
                _ => false,
            };
            if !len_ok || !line[4].is_ascii_hexdigit() || !line[5].is_ascii_hexdigit() {
                return false;
            }
            saw = true;
        }
        saw
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let (regions, record_entry) = parse_tekhex(bytes)?;
        if regions.is_empty() {
            return Err("tekhex: no data records".to_string());
        }
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.tekhex".into());
        // Tektronix HEX carries no architecture; assume x86_64 like
        // the raw loader. A later `--isa` selection overrides `db.isa`.
        let mut db = Database::new(&title, "Tektronix HEX (x86_64 assumed)");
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
            "[TEKHEX] {} region(s), {total} bytes loaded; entry 0x{entry:X}.",
            db.segments.len()
        ));
        Ok(db)
    }
}
