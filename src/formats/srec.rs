//! Motorola S-Record (.srec/.s19/.s28/.s37) loader: ASCII `S` records
//! mapped at their absolute addresses, arch-neutral (ISA assumed
//! x86_64, see `load`). Register before `raw::RawLoader` in
//! `formats::loaders()` (snippet handed to the integrator; this file
//! does not edit `formats/mod.rs`).

use super::{BinaryFormat, segment};
use crate::model::{Database, Function};
use std::path::PathBuf;

pub struct SrecLoader;

/// Parse Motorola S-Record text into sorted, merged memory regions
/// plus the termination entry point, when present.
///
/// Each record is `S<type><count><address><data><checksum>`, all
/// fields after the type as hex pairs. `count` is the number of
/// bytes that follow it (address + data + checksum; it does not
/// count the count byte itself), so a record decodes to
/// `count + 1` bytes. The checksum is the ones-complement low byte
/// of the sum of the count byte, address bytes and data bytes, and
/// is validated on every line of the strict parser; a mismatch
/// is an error naming its 1-based line. Address sizes
/// (big-endian): S0/S1/S9 2 bytes, S2/S8 3 bytes, S3/S7 4 bytes,
/// S5 2 bytes. S0 header data is ignored, S1/S2/S3 carry data,
/// S5 declares the number of S1/S2/S3 records in the file
/// (strict mode validates it against the records actually
/// present), and S7/S8/S9 give the entry point.
/// Whitespace (incl. CRLF) around/within a line is ignored and
/// blank lines are skipped. Contiguous/overlapping data records
/// merge (later bytes win overlaps); gaps start a new region.
///
/// Strictness: this parser stays strict (every checksum checked,
/// S5 count validated at EOF, unknown types and trailing records
/// after a termination record are errors). `SrecLoader::load` uses
/// [`parse_srec_lenient`], which mirrors libbfd's tolerances.
pub fn parse_srec(bytes: &[u8]) -> Result<(Vec<(u64, Vec<u8>)>, Option<u64>), String> {
    let (regions, entry, _) = parse_srec_inner(bytes, false)?;
    Ok((regions, entry))
}

/// Lenient variant mirroring libbfd `srec_scan` (`bfd/srec.c`),
/// returning a warning per tolerated defect instead of failing:
///
/// - S0/S5 checksums are not validated (bfd only checksums
///   S1/S2/S3 and S7/S8/S9, srec.c:569-584 and 609-618; the S0/S5
///   case at 513-518 just breaks), and the S5 record count is
///   never compared against the data records present.
/// - A record type outside 0/1/2/3/5/7/8/9 is consumed by its byte
///   count and skipped: the type switch at srec.c:511-622 has no
///   `default`, so e.g. S4/S6 vanish silently (byte count < 3
///   still errors, srec.c:480-492).
/// - Scanning stops at the first S7/S8/S9 termination record
///   (`return true`, srec.c:620-621); later lines are ignored.
///   A missing termination record is tolerated (EOF returns
///   success, srec.c:628-632), in strict mode too.
/// - `$$` module lines (srec.c:329-341) and space-led symbol
///   definitions (srec.c:343-451) are skipped.
///
/// Everything else matches strict mode, in particular a bad
/// checksum on a data or termination record is still an error,
/// as in bfd. Lowercase hex digits are accepted by both (libiberty
/// `hex.c` maps a-f); a lowercase `s` record start is accepted
/// here only (bfd's switch is on uppercase `S`, srec.c:453).
/// Whitespace anywhere in a line is ignored here, where bfd is a
/// stream parser that treats a leading space as a symbol line
/// and a leading tab as a bad byte (srec.c:309-451).
pub fn parse_srec_lenient(
    bytes: &[u8],
) -> Result<(Vec<(u64, Vec<u8>)>, Option<u64>, Vec<String>), String> {
    parse_srec_inner(bytes, true)
}

fn parse_srec_inner(
    bytes: &[u8],
    lenient: bool,
) -> Result<(Vec<(u64, Vec<u8>)>, Option<u64>, Vec<String>), String> {
    let mut warnings: Vec<String> = Vec::new();
    let mut terminated_at: Option<usize> = None;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut entry: Option<u64> = None;
    let mut data_records: u64 = 0;
    let mut declared_count: Option<u64> = None;
    let mut declared_line: usize = 0;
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
        if lenient && line[0] == b'$' {
            saw_record = true;
            warnings.push(format!(
                "srec: line {line_no}: module-name line skipped (bfd ignores it)"
            ));
            continue;
        }
        if lenient && is_symbol_line(raw_line) {
            saw_record = true;
            warnings.push(format!(
                "srec: line {line_no}: symbol definition skipped (bfd stores it as a symbol)"
            ));
            continue;
        }
        saw_record = true;
        if line.len() < 4 {
            return Err(format!(
                "srec: line {line_no}: truncated record ({} chars, need at least 4)",
                line.len()
            ));
        }
        if line[0] != b'S' && line[0] != b's' {
            return Err(format!(
                "srec: line {line_no}: expected 'S' record start, got {:?}",
                String::from_utf8_lossy(&line[..line.len().min(16)])
            ));
        }
        let kind = line[1];
        if !kind.is_ascii_digit() && !lenient {
            return Err(format!(
                "srec: line {line_no}: expected record type digit after 'S', got {:?}",
                kind as char
            ));
        }
        let hex = &line[2..];
        if hex.len() % 2 != 0 {
            return Err(format!("srec: line {line_no}: odd number of hex digits"));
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
        let expected = byte_count + 1;
        if decoded.len() < expected {
            return Err(format!(
                "srec: line {line_no}: truncated record (byte count {byte_count}, \
                 {} bytes present, need {expected})",
                decoded.len()
            ));
        }
        if decoded.len() > expected {
            return Err(format!(
                "srec: line {line_no}: record has {} trailing bytes beyond byte count {byte_count}",
                decoded.len() - expected
            ));
        }
        // Unknown types: bfd's switch has no default, so the record
        // is consumed by its byte count and skipped (srec.c:511-622).
        let known = matches!(kind, b'0' | b'1' | b'2' | b'3' | b'5' | b'7' | b'8' | b'9');
        if lenient && !known {
            if byte_count < 3 {
                return Err(format!(
                    "srec: line {line_no}: byte count {byte_count} too small"
                ));
            }
            warnings.push(format!(
                "srec: line {line_no}: unsupported record type S{} skipped (bfd ignores it)",
                kind as char
            ));
            continue;
        }
        // Ones-complement low byte over count + address + data.
        let sum = decoded[..decoded.len() - 1]
            .iter()
            .fold(0u8, |acc, b| acc.wrapping_add(*b));
        let want = !sum;
        if decoded[decoded.len() - 1] != want {
            // bfd checksums only S1/S2/S3/S7/S8/S9; lenient mode
            // likewise ignores a bad S0/S5 checksum.
            if lenient && matches!(kind, b'0' | b'5') {
                warnings.push(format!(
                    "srec: line {line_no}: bad checksum on S{} record ignored \
                     (bfd does not validate S0/S5 checksums)",
                    kind as char
                ));
            } else {
                return Err(format!(
                    "srec: line {line_no}: bad checksum (got {:02X}, expected {want:02X})",
                    decoded[decoded.len() - 1]
                ));
            }
        }
        let addr_len = match kind {
            b'0' | b'1' | b'5' | b'9' => 2,
            b'2' | b'8' => 3,
            b'3' | b'7' => 4,
            other => {
                return Err(format!(
                    "srec: line {line_no}: unsupported record type S{}",
                    other as char
                ));
            }
        };
        if byte_count < addr_len + 1 {
            return Err(format!(
                "srec: line {line_no}: truncated record (byte count {byte_count}, \
                 need at least {})",
                addr_len + 1
            ));
        }
        let addr = decoded[1..1 + addr_len]
            .iter()
            .fold(0u64, |acc, b| (acc << 8) | *b as u64);
        let data = &decoded[1 + addr_len..decoded.len() - 1];
        match kind {
            b'0' => {}
            b'1' | b'2' | b'3' => {
                data_records += 1;
                if !data.is_empty() {
                    chunks.push((addr, data.to_vec()));
                }
            }
            b'5' => {
                if !lenient && byte_count != 3 {
                    return Err(format!(
                        "srec: line {line_no}: S5 count record with byte count {byte_count} (need 3)"
                    ));
                }
                declared_count = Some(addr);
                declared_line = line_no;
            }
            b'7' | b'8' | b'9' => {
                if byte_count != addr_len + 1 {
                    return Err(format!(
                        "srec: line {line_no}: termination record with byte count {byte_count} (need {})",
                        addr_len + 1
                    ));
                }
                entry = Some(addr);
                if lenient {
                    terminated_at = Some(line_no);
                }
            }
            _ => {}
        }
        if terminated_at.is_some() {
            break;
        }
    }
    if !saw_record {
        return Err("srec: empty input (no records)".to_string());
    }
    if let Some(declared) = declared_count
        && declared != data_records
    {
        let msg = format!(
            "srec: line {declared_line}: S5 count mismatch (declared {declared} \
             data records, file contains {data_records})"
        );
        if lenient {
            warnings.push(format!("{msg} (bfd ignores the S5 count; tolerated)"));
        } else {
            return Err(msg);
        }
    }
    if let Some(term_line) = terminated_at
        && bytes
            .split(|b| *b == b'\n')
            .skip(term_line)
            .any(|l| l.iter().any(|b| !b.is_ascii_whitespace()))
    {
        warnings.push(format!(
            "srec: line {term_line}: records after termination record ignored \
             (bfd stops scanning there)"
        ));
    }
    Ok((merge_chunks(chunks), entry, warnings))
}

/// BFD symbol definition (srec.c:343-451): a line starting with a
/// space, a name, an optional `$` and a hex value, nothing else.
fn is_symbol_line(raw_line: &[u8]) -> bool {
    if raw_line.first() != Some(&b' ') {
        return false;
    }
    let tokens: Vec<&[u8]> = raw_line
        .split(|b| b.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() != 2 {
        return false;
    }
    let value = if tokens[1].first() == Some(&b'$') {
        &tokens[1][1..]
    } else {
        tokens[1]
    };
    !value.is_empty() && value.iter().all(|b| b.is_ascii_hexdigit())
}

fn hex_val(b: u8, line_no: usize) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "srec: line {line_no}: non-hex character {:?}",
            b as char
        )),
    }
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

impl BinaryFormat for SrecLoader {
    fn id(&self) -> &'static str {
        "srec"
    }
    fn name(&self) -> &'static str {
        "Motorola S-Record"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        // Every non-blank line is 'S' + a type digit + an even run
        // of >= 6 hex digits (whitespace tolerated), apart from
        // bfd's `$$` module lines and symbol definitions, which
        // `load` skips. Any digit type detects: bfd skips unknown
        // types (srec.c:511-622) and the lenient loader does too.
        // Structural only: a bad checksum still detects here and
        // errors out in `load`, rather than silently falling
        // through to the raw loader.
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
            if line[0] == b'$' || is_symbol_line(raw_line) {
                continue;
            }
            if line.len() < 8 || (line[0] != b'S' && line[0] != b's') || !line[1].is_ascii_digit() {
                return false;
            }
            let hex_digits = line[2..]
                .iter()
                .filter(|b| !b.is_ascii_whitespace())
                .count();
            let hex_ok = line[2..]
                .iter()
                .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace());
            if !hex_ok || hex_digits < 6 || hex_digits % 2 != 0 {
                return false;
            }
            saw = true;
        }
        saw
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        // Loader path is lenient where libbfd is (see
        // `parse_srec_lenient`); tolerated defects are reported in
        // `load_messages` with a count.
        let (regions, record_entry, warnings) = parse_srec_lenient(bytes)?;
        if regions.is_empty() {
            return Err("srec: no data records".to_string());
        }
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "program.srec".into());
        // S-Record carries no architecture; assume x86_64 like the
        // raw loader. A later `--isa` selection overrides `db.isa`.
        let mut db = Database::new(&title, "Motorola SREC (x86_64 assumed)");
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
            "[SREC] {} region(s), {total} bytes loaded; entry 0x{entry:X}.",
            db.segments.len()
        ));
        for warning in &warnings {
            db.load_messages.push(format!("[SREC] {warning}"));
        }
        if !warnings.is_empty() {
            db.load_messages.push(format!(
                "[SREC] {} BFD-tolerated issue(s) tolerated (see above).",
                warnings.len()
            ));
        }
        Ok(db)
    }
}
