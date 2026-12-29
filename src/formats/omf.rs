//! Intel OMF (Relocatable Object Module Format) loader: 16-bit and
//! 32-bit records (TIS OMF 1.1), structural parsing only.
//!
//! Records are `[type u8][length u16 LE][contents][checksum u8]`; the
//! length counts the contents plus checksum, and a nonzero checksum must
//! make the whole record sum to zero modulo 256 (a zero checksum is
//! accepted, as the specification permits compilers that do not compute
//! it). Odd record types carry 32-bit offsets/lengths, even types 16-bit.
//!
//! Parsed records: THEADR/LHEADR (0x80/0x82), COMENT (0x88), LNAMES
//! (0x96), SEGDEF (0x98/0x99), GRPDEF (0x9A), LEDATA (0xA0/0xA1),
//! LIDATA (0xA2/0xA3), MODEND (0x8A/0x8B). Other record types are
//! framed, checksum-checked and skipped (FIXUPP relocations, PUBDEF
//! symbols, EXTDEF/COMDEF/COMDAT are not extracted or applied).
//!
//! Segments are relocatable pieces without final addresses, so they are
//! placed consecutively from the synthetic base [`BASE_ADDR`], each
//! aligned per its SEGDEF alignment attribute. Segment names, class
//! names, declared sizes and LEDATA/LIDATA bytes are kept; `class` is
//! reported in load messages (the model's `Segment` has no class field).
//! Executable/writable flags are inferred from class/segment names
//! because OMF does not encode code versus data directly.
//!
//! MODEND's entry point is resolved only for explicit non-threaded
//! SEGDEF/GRPDEF/previous-data forms; threaded, external, absolute (X=0)
//! and unsupported fixup forms are reported unresolved. Maximum record
//! length, segment count, segment bytes, total materialised bytes and
//! LIDATA expansion depth/size are capped, and malformed or truncated
//! records are load errors.

use super::{BinaryFormat, segment};
use crate::model::Database;
use std::path::PathBuf;

pub struct OmfLoader;

pub const BASE_ADDR: u64 = 0x400000;
const MAX_RECORD_LEN: usize = 1024 * 1024;
const MAX_NAMES: usize = 1 << 16;
const MAX_SEGMENTS: usize = 4096;
const MAX_GROUPS: usize = 1024;
const MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_LIDATA_DEPTH: usize = 8;

const THEADR: u8 = 0x80;
const LHEADR: u8 = 0x82;
const COMENT: u8 = 0x88;
const MODEND: u8 = 0x8a;
const MODEND32: u8 = 0x8b;
const LNAMES: u8 = 0x96;
const SEGDEF: u8 = 0x98;
const SEGDEF32: u8 = 0x99;
const GRPDEF: u8 = 0x9a;
const LEDATA: u8 = 0xa0;
const LEDATA32: u8 = 0xa1;
const LIDATA: u8 = 0xa2;
const LIDATA32: u8 = 0xa3;

struct OmfSegment {
    name: String,
    class_name: String,
    declared_len: u64,
    use32: bool,
    alignment: u64,
    data: Vec<u8>,
    file_offset: Option<u64>,
    executable: bool,
    writable: bool,
}

struct OmfGroup {
    name: String,
    segments: Vec<usize>,
}

struct ModEndStart {
    x_bit: bool,
    frame_thread: bool,
    frame_method: u8,
    frame_datum: Option<u32>,
    target_thread: bool,
    target_method: u8,
    target_datum: Option<u32>,
    target_disp: Option<u32>,
    prev_segment: Option<usize>,
}

fn read_u8(data: &[u8], pos: &mut usize, what: &str) -> Result<u8, String> {
    let byte = *data
        .get(*pos)
        .ok_or_else(|| format!("omf: truncated {what}"))?;
    *pos += 1;
    Ok(byte)
}

fn read_u16(data: &[u8], pos: &mut usize, what: &str) -> Result<u16, String> {
    let start = *pos;
    let end = start
        .checked_add(2)
        .ok_or_else(|| format!("omf: {what} offset overflow"))?;
    let bytes = data
        .get(start..end)
        .ok_or_else(|| format!("omf: truncated {what}"))?;
    *pos = end;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], pos: &mut usize, what: &str) -> Result<u32, String> {
    let start = *pos;
    let end = start
        .checked_add(4)
        .ok_or_else(|| format!("omf: {what} offset overflow"))?;
    let bytes = data
        .get(start..end)
        .ok_or_else(|| format!("omf: truncated {what}"))?;
    *pos = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// OMF index field: high bit of the first byte selects a two-byte
/// (15-bit) index, otherwise it is a one-byte index.
fn read_index(data: &[u8], pos: &mut usize, what: &str) -> Result<u16, String> {
    let first = read_u8(data, pos, what)?;
    if first & 0x80 != 0 {
        let second = read_u8(data, pos, what)?;
        Ok((u16::from(first & 0x7f) << 8) | u16::from(second))
    } else {
        Ok(u16::from(first))
    }
}

fn read_name(data: &[u8], pos: &mut usize, what: &str) -> Result<String, String> {
    let len = read_u8(data, pos, what)? as usize;
    let start = *pos;
    let end = start
        .checked_add(len)
        .ok_or_else(|| format!("omf: {what} length overflow"))?;
    let bytes = data
        .get(start..end)
        .ok_or_else(|| format!("omf: truncated {what} ({len} bytes)"))?;
    *pos = end;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn name_from_table(names: &[String], index: u16, what: &str) -> Result<String, String> {
    if index == 0 {
        return Ok(String::new());
    }
    names
        .get(index as usize - 1)
        .cloned()
        .ok_or_else(|| format!("omf: {what} index {index} exceeds {} names", names.len()))
}

fn append_repeated(
    out: &mut Vec<u8>,
    pattern: &[u8],
    repeat: usize,
    limit: usize,
) -> Result<(), String> {
    if repeat == 0 || pattern.is_empty() {
        return Ok(());
    }
    let total = pattern
        .len()
        .checked_mul(repeat)
        .ok_or_else(|| "omf: LIDATA size overflow".to_string())?;
    let new_len = out
        .len()
        .checked_add(total)
        .ok_or_else(|| "omf: LIDATA size overflow".to_string())?;
    if new_len > limit {
        return Err(format!(
            "omf: LIDATA expansion exceeds cap of {limit} bytes"
        ));
    }
    let base = out.len();
    out.extend_from_slice(pattern);
    let mut done = 1usize;
    while done < repeat {
        let take = done.min(repeat - done);
        let byte_len = take * pattern.len();
        out.extend_from_within(base..base + byte_len);
        done += take;
    }
    Ok(())
}

fn expand_lidata(
    data: &[u8],
    pos: &mut usize,
    big: bool,
    depth: usize,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<(), String> {
    if depth > MAX_LIDATA_DEPTH {
        return Err(format!(
            "omf: LIDATA nesting exceeds depth {MAX_LIDATA_DEPTH}"
        ));
    }
    let repeat = if big {
        read_u32(data, pos, "LIDATA repeat count")? as usize
    } else {
        read_u16(data, pos, "LIDATA repeat count")? as usize
    };
    let block_count = read_u16(data, pos, "LIDATA block count")? as usize;
    if block_count == 0 {
        let count = read_u8(data, pos, "LIDATA byte count")? as usize;
        let start = *pos;
        let end = start
            .checked_add(count)
            .ok_or_else(|| "omf: LIDATA byte count overflow".to_string())?;
        let bytes = data
            .get(start..end)
            .ok_or_else(|| format!("omf: truncated LIDATA data ({count} bytes)"))?;
        *pos = end;
        append_repeated(out, bytes, repeat, limit)
    } else {
        if block_count > data.len().saturating_sub(*pos) {
            return Err(format!(
                "omf: LIDATA block count {block_count} exceeds record contents"
            ));
        }
        let block_start = out.len();
        for _ in 0..block_count {
            expand_lidata(data, pos, big, depth + 1, out, limit)?;
        }
        let unit = out[block_start..].to_vec();
        out.truncate(block_start);
        append_repeated(out, &unit, repeat, limit)
    }
}

fn apply_segment_data(
    segments: &mut [OmfSegment],
    seg_index: u16,
    offset: u64,
    data: &[u8],
    record_offset: usize,
    total_bytes: &mut usize,
) -> Result<(), String> {
    if seg_index == 0 {
        return Err("omf: data record references segment index 0".to_string());
    }
    let segment = segments
        .get_mut(seg_index as usize - 1)
        .ok_or_else(|| format!("omf: data references unknown segment {seg_index}"))?;
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or_else(|| "omf: data offset overflow".to_string())?;
    if end > MAX_SEGMENT_BYTES as u64 {
        return Err(format!(
            "omf: segment {seg_index} data ends at {end:#x}, exceeds cap {MAX_SEGMENT_BYTES}"
        ));
    }
    let end = end as usize;
    if end > segment.data.len() {
        let grow = end - segment.data.len();
        if total_bytes.saturating_add(grow) > MAX_TOTAL_BYTES {
            return Err(format!(
                "omf: segment data exceeds total cap of {MAX_TOTAL_BYTES} bytes"
            ));
        }
        *total_bytes += grow;
        segment.data.resize(end, 0);
    }
    let start = offset as usize;
    segment.data[start..end].copy_from_slice(data);
    if segment.file_offset.is_none() && !data.is_empty() {
        segment.file_offset = Some(record_offset as u64);
    }
    Ok(())
}

fn align_up(value: u64, alignment: u64) -> u64 {
    if alignment <= 1 {
        return value;
    }
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value + (alignment - rem)
    }
}

fn resolve_index_datum(
    threaded: bool,
    method: u8,
    datum: Option<u32>,
    groups: &[OmfGroup],
) -> Option<usize> {
    if threaded {
        return None;
    }
    match method {
        0 | 4 => datum.and_then(|i| (i > 0).then(|| i as usize - 1)),
        1 | 5 => datum.and_then(|g| {
            let group_index = (g > 0).then(|| g as usize - 1)?;
            groups.get(group_index)?.segments.first().copied()
        }),
        _ => None,
    }
}

fn resolve_start(start: &ModEndStart, groups: &[OmfGroup]) -> Option<usize> {
    if !start.x_bit {
        return None;
    }
    let target_seg = resolve_index_datum(
        start.target_thread,
        start.target_method,
        start.target_datum,
        groups,
    );
    let frame_seg = if start.frame_thread {
        None
    } else {
        match start.frame_method {
            0 | 1 => resolve_index_datum(false, start.frame_method, start.frame_datum, groups),
            4 => start.prev_segment,
            5 => target_seg,
            _ => None,
        }
    };
    frame_seg.or(target_seg)
}

fn omf_structure_ok(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || !matches!(bytes[0], THEADR | LHEADR) {
        return false;
    }
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 3 {
            return false;
        }
        let record_type = bytes[offset];
        let length = u16::from_le_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
        if length == 0 || length > MAX_RECORD_LEN {
            return false;
        }
        let Some(end) = offset.checked_add(3).and_then(|v| v.checked_add(length)) else {
            return false;
        };
        if end > bytes.len() {
            return false;
        }
        let record = &bytes[offset..end];
        let checksum = record[record.len() - 1];
        if checksum != 0 && record.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
            return false;
        }
        if count == 0 {
            if !matches!(record_type, THEADR | LHEADR) || length < 2 {
                return false;
            }
            let content = &record[3..record.len() - 1];
            let name_len = content[0] as usize;
            if 1 + name_len > content.len() {
                return false;
            }
        }
        count += 1;
        offset = end;
        if matches!(record_type, MODEND | MODEND32) {
            return offset == bytes.len() && count >= 2;
        }
    }
    false
}

impl BinaryFormat for OmfLoader {
    fn id(&self) -> &'static str {
        "omf"
    }
    fn name(&self) -> &'static str {
        "OMF (Relocatable Object Module Format)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        omf_structure_ok(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.is_empty() {
            return Err("omf: empty input".to_string());
        }
        let mut offset = 0usize;
        let mut record_count = 0usize;
        let mut saw_modend = false;
        let mut module_name = String::new();
        let mut names: Vec<String> = Vec::new();
        let mut segments: Vec<OmfSegment> = Vec::new();
        let mut groups: Vec<OmfGroup> = Vec::new();
        let mut entry_start: Option<ModEndStart> = None;
        let mut last_data_segment: Option<usize> = None;
        let mut total_data_bytes = 0usize;
        let mut saw_32 = false;
        let mut translator: Option<String> = None;

        while offset < bytes.len() {
            if bytes.len() - offset < 3 {
                return Err(format!(
                    "omf: truncated record header at file offset {offset:#x}"
                ));
            }
            let record_type = bytes[offset];
            let length = u16::from_le_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
            if length == 0 {
                return Err(format!(
                    "omf: record type 0x{record_type:02x} at {offset:#x} has zero length"
                ));
            }
            if length > MAX_RECORD_LEN {
                return Err(format!(
                    "omf: record type 0x{record_type:02x} at {offset:#x} length {length} \
                     exceeds cap {MAX_RECORD_LEN}"
                ));
            }
            let end = offset
                .checked_add(3)
                .and_then(|v| v.checked_add(length))
                .ok_or_else(|| format!("omf: record at {offset:#x} length overflow"))?;
            if end > bytes.len() {
                return Err(format!(
                    "omf: record type 0x{record_type:02x} at {offset:#x} truncated \
                     (needs {length} bytes, {} remain)",
                    bytes.len().saturating_sub(offset + 3)
                ));
            }
            let record = &bytes[offset..end];
            let checksum = record[record.len() - 1];
            if checksum != 0 && record.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != 0 {
                return Err(format!(
                    "omf: record type 0x{record_type:02x} at {offset:#x} has bad checksum \
                     0x{checksum:02x}"
                ));
            }
            let content = &record[3..record.len() - 1];
            if record_count == 0 && !matches!(record_type, THEADR | LHEADR) {
                return Err(format!(
                    "omf: first record must be THEADR/LHEADR, got 0x{record_type:02x}"
                ));
            }
            if record_type & 1 != 0 {
                saw_32 = true;
            }
            match record_type {
                THEADR | LHEADR => {
                    let mut pos = 0usize;
                    let name = read_name(content, &mut pos, "THEADR/LHEADR name")?;
                    if pos != content.len() {
                        return Err(format!(
                            "omf: THEADR/LHEADR at {offset:#x} has {} trailing bytes",
                            content.len() - pos
                        ));
                    }
                    if module_name.is_empty() {
                        module_name = name;
                    }
                }
                COMENT => {
                    if content.len() < 2 {
                        return Err(format!(
                            "omf: COMENT at {offset:#x} is shorter than type/class ({} bytes)",
                            content.len()
                        ));
                    }
                    let comment_class = content[1];
                    if comment_class == 0 && translator.is_none() && content.len() > 2 {
                        translator = Some(String::from_utf8_lossy(&content[2..]).into_owned());
                    }
                }
                LNAMES => {
                    let mut pos = 0usize;
                    while pos < content.len() {
                        if names.len() >= MAX_NAMES {
                            return Err(format!(
                                "omf: name table exceeds cap of {MAX_NAMES} entries"
                            ));
                        }
                        let name = read_name(content, &mut pos, "LNAMES entry")?;
                        names.push(name);
                    }
                }
                SEGDEF | SEGDEF32 => {
                    if segments.len() >= MAX_SEGMENTS {
                        return Err(format!("omf: segment count exceeds cap of {MAX_SEGMENTS}"));
                    }
                    let big_fields = record_type == SEGDEF32;
                    let mut pos = 0usize;
                    let acbp = read_u8(content, &mut pos, "SEGDEF attributes")?;
                    let align_code = (acbp >> 5) & 0x7;
                    let big_flag = (acbp >> 1) & 1;
                    let use32 = acbp & 1 != 0;
                    if use32 {
                        saw_32 = true;
                    }
                    if align_code == 0 {
                        let _frame = read_u16(content, &mut pos, "SEGDEF absolute frame")?;
                        let _offset = read_u8(content, &mut pos, "SEGDEF absolute offset")?;
                    }
                    let raw_len = if big_fields {
                        u64::from(read_u32(content, &mut pos, "SEGDEF length")?)
                    } else {
                        u64::from(read_u16(content, &mut pos, "SEGDEF length")?)
                    };
                    let declared_len = if big_flag == 1 {
                        if big_fields { 0x1_0000_0000 } else { 0x1_0000 }
                    } else {
                        raw_len
                    };
                    let name_index = read_index(content, &mut pos, "SEGDEF name index")?;
                    let class_index = read_index(content, &mut pos, "SEGDEF class index")?;
                    let overlay_index = read_index(content, &mut pos, "SEGDEF overlay index")?;
                    let name = name_from_table(&names, name_index, "SEGDEF segment name")?;
                    let class_name = name_from_table(&names, class_index, "SEGDEF class name")?;
                    let _overlay = name_from_table(&names, overlay_index, "SEGDEF overlay name")?;
                    let upper_name = name.to_ascii_uppercase();
                    let upper_class = class_name.to_ascii_uppercase();
                    let executable = upper_class.contains("CODE")
                        || upper_class.contains("TEXT")
                        || upper_name.contains("CODE")
                        || upper_name.contains("TEXT");
                    let read_only = upper_class.contains("CONST")
                        || upper_class.contains("RODATA")
                        || upper_name.contains("CONST")
                        || upper_name.contains("RODATA");
                    let alignment = match align_code {
                        1 => 1,
                        2 => 2,
                        3 => 16,
                        4 => 256,
                        5 => 4,
                        _ => 1,
                    };
                    let name = if name.is_empty() {
                        format!("seg{}", segments.len() + 1)
                    } else {
                        name
                    };
                    segments.push(OmfSegment {
                        name,
                        class_name,
                        declared_len,
                        use32,
                        alignment,
                        data: Vec::new(),
                        file_offset: None,
                        executable,
                        writable: !executable && !read_only,
                    });
                }
                GRPDEF => {
                    if groups.len() >= MAX_GROUPS {
                        return Err(format!("omf: group count exceeds cap of {MAX_GROUPS}"));
                    }
                    let mut pos = 0usize;
                    let name_index = read_index(content, &mut pos, "GRPDEF group name index")?;
                    let name = name_from_table(&names, name_index, "GRPDEF group name")?;
                    let mut members = Vec::new();
                    while pos < content.len() {
                        let component = read_u8(content, &mut pos, "GRPDEF component type")?;
                        match component {
                            0xff => {
                                let index = read_index(content, &mut pos, "GRPDEF segment index")?;
                                if index == 0 {
                                    return Err(
                                        "omf: GRPDEF references segment index 0".to_string()
                                    );
                                }
                                members.push(index as usize - 1);
                            }
                            0xfe => {
                                let _ = read_index(content, &mut pos, "GRPDEF external index")?;
                            }
                            0xfd => {
                                for what in [
                                    "GRPDEF segment name index",
                                    "GRPDEF class name index",
                                    "GRPDEF overlay name index",
                                ] {
                                    let _ = read_index(content, &mut pos, what)?;
                                }
                            }
                            0xfa => {
                                let _ = read_u16(content, &mut pos, "GRPDEF frame number")?;
                                let _ = read_u16(content, &mut pos, "GRPDEF frame offset")?;
                            }
                            other => {
                                return Err(format!(
                                    "omf: unsupported GRPDEF component type 0x{other:02x}"
                                ));
                            }
                        }
                    }
                    groups.push(OmfGroup {
                        name,
                        segments: members,
                    });
                }
                LEDATA | LEDATA32 => {
                    let big_fields = record_type == LEDATA32;
                    let mut pos = 0usize;
                    let seg_index = read_index(content, &mut pos, "LEDATA segment index")?;
                    let data_offset = if big_fields {
                        u64::from(read_u32(content, &mut pos, "LEDATA offset")?)
                    } else {
                        u64::from(read_u16(content, &mut pos, "LEDATA offset")?)
                    };
                    let data = &content[pos..];
                    apply_segment_data(
                        &mut segments,
                        seg_index,
                        data_offset,
                        data,
                        offset,
                        &mut total_data_bytes,
                    )?;
                    last_data_segment = Some(seg_index as usize - 1);
                }
                LIDATA | LIDATA32 => {
                    let big_fields = record_type == LIDATA32;
                    let mut pos = 0usize;
                    let seg_index = read_index(content, &mut pos, "LIDATA segment index")?;
                    let data_offset = if big_fields {
                        u64::from(read_u32(content, &mut pos, "LIDATA offset")?)
                    } else {
                        u64::from(read_u16(content, &mut pos, "LIDATA offset")?)
                    };
                    if data_offset > MAX_SEGMENT_BYTES as u64 {
                        return Err(format!(
                            "omf: LIDATA offset {data_offset:#x} exceeds cap {MAX_SEGMENT_BYTES}"
                        ));
                    }
                    let limit = MAX_SEGMENT_BYTES - data_offset as usize;
                    let mut expanded = Vec::new();
                    while pos < content.len() {
                        expand_lidata(content, &mut pos, big_fields, 0, &mut expanded, limit)?;
                    }
                    apply_segment_data(
                        &mut segments,
                        seg_index,
                        data_offset,
                        &expanded,
                        offset,
                        &mut total_data_bytes,
                    )?;
                    last_data_segment = Some(seg_index as usize - 1);
                }
                MODEND | MODEND32 => {
                    let big_fields = record_type == MODEND32;
                    let mut pos = 0usize;
                    let module_type = read_u8(content, &mut pos, "MODEND module type")?;
                    let has_start = module_type & 0x40 != 0;
                    if has_start {
                        let end_data = read_u8(content, &mut pos, "MODEND end data")?;
                        let frame_thread = end_data & 0x80 != 0;
                        let frame_method = (end_data >> 4) & 0x7;
                        let target_thread = end_data & 0x08 != 0;
                        let p_bit = (end_data >> 2) & 0x01;
                        let targt = end_data & 0x03;
                        let target_method = (p_bit << 2) | targt;
                        let frame_datum = if !frame_thread && frame_method <= 2 {
                            Some(u32::from(read_index(
                                content,
                                &mut pos,
                                "MODEND frame datum",
                            )?))
                        } else {
                            None
                        };
                        let target_datum =
                            if !target_thread && matches!(target_method, 0 | 1 | 2 | 4 | 5 | 6) {
                                Some(u32::from(read_index(
                                    content,
                                    &mut pos,
                                    "MODEND target datum",
                                )?))
                            } else {
                                None
                            };
                        let target_disp = if p_bit == 0 {
                            Some(if big_fields {
                                read_u32(content, &mut pos, "MODEND target displacement")?
                            } else {
                                u32::from(read_u16(
                                    content,
                                    &mut pos,
                                    "MODEND target displacement",
                                )?)
                            })
                        } else {
                            None
                        };
                        if pos != content.len() {
                            return Err(format!(
                                "omf: MODEND at {offset:#x} has {} trailing bytes",
                                content.len() - pos
                            ));
                        }
                        entry_start = Some(ModEndStart {
                            x_bit: module_type & 0x01 != 0,
                            frame_thread,
                            frame_method,
                            frame_datum,
                            target_thread,
                            target_method,
                            target_datum,
                            target_disp,
                            prev_segment: last_data_segment,
                        });
                    } else if pos != content.len() {
                        return Err(format!(
                            "omf: MODEND at {offset:#x} has {} trailing bytes",
                            content.len() - pos
                        ));
                    }
                    saw_modend = true;
                }
                _ => {
                    // Framed, checksum-validated and intentionally not decoded.
                }
            }
            record_count += 1;
            offset = end;
            if matches!(record_type, MODEND | MODEND32) {
                break;
            }
        }
        if record_count == 0 {
            return Err("omf: no records found".to_string());
        }
        if !saw_modend {
            return Err("omf: missing MODEND record".to_string());
        }

        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| {
                if module_name.is_empty() {
                    "module.obj".to_string()
                } else {
                    module_name.clone()
                }
            });
        let arch = if saw_32 {
            "Intel OMF (16/32-bit)"
        } else {
            "Intel OMF (16-bit)"
        };
        let mut db = Database::new(&title, arch);
        db.path = path;
        db.format = self.id().to_string();
        db.isa = if saw_32 { "i386" } else { "i8086" }.to_string();

        let mut seg_addrs: Vec<u64> = Vec::with_capacity(segments.len());
        let mut next_addr = BASE_ADDR;
        let mut total_materialised = total_data_bytes;
        let mut truncated_declared = false;
        for (index, seg) in segments.iter_mut().enumerate() {
            let addr = align_up(next_addr, seg.alignment);
            let mut want = seg.declared_len.max(seg.data.len() as u64);
            if want > MAX_SEGMENT_BYTES as u64 {
                truncated_declared = true;
                want = MAX_SEGMENT_BYTES as u64;
            }
            let want = want as usize;
            if want > seg.data.len() {
                let grow = want - seg.data.len();
                if total_materialised.saturating_add(grow) > MAX_TOTAL_BYTES {
                    truncated_declared = true;
                } else {
                    total_materialised += grow;
                    seg.data.resize(want, 0);
                }
            }
            let data_len = seg.data.len() as u64;
            db.load_messages.push(format!(
                "[OMF] segment {}: name=\"{}\" class=\"{}\" declared={} bytes \
                 loaded={} bytes addr={addr:#x} use32={} executable={}",
                index + 1,
                seg.name,
                seg.class_name,
                seg.declared_len,
                data_len,
                seg.use32,
                seg.executable
            ));
            db.segments.push(segment(
                &seg.name,
                addr,
                std::mem::take(&mut seg.data),
                seg.file_offset.unwrap_or(0),
                seg.executable,
                seg.writable,
            ));
            seg_addrs.push(addr);
            next_addr = addr.saturating_add(data_len.max(1));
        }
        for (index, group) in groups.iter().enumerate() {
            db.load_messages.push(format!(
                "[OMF] group {}: \"{}\" ({} segments)",
                index + 1,
                group.name,
                group.segments.len()
            ));
        }
        if let Some(start) = &entry_start {
            if let Some(seg_index) = resolve_start(start, &groups) {
                if let Some(base) = seg_addrs.get(seg_index) {
                    db.entry = base.saturating_add(u64::from(start.target_disp.unwrap_or(0)));
                    db.load_messages.push(format!(
                        "[OMF] MODEND entry: segment {} + {:#x} -> {:#x}",
                        seg_index + 1,
                        start.target_disp.unwrap_or(0),
                        db.entry
                    ));
                } else {
                    db.load_messages.push(format!(
                        "[OMF] MODEND start references undefined segment {}; entry not resolved",
                        seg_index + 1
                    ));
                }
            } else {
                db.load_messages.push(
                    "[OMF] MODEND start address form not resolved \
                           (threaded, external, absolute or unsupported)"
                        .to_string(),
                );
            }
        }
        if let Some(translator) = translator {
            db.load_messages.push(format!(
                "[OMF] translator: {}",
                translator.trim_end_matches('\0')
            ));
        }
        if offset < bytes.len() {
            db.load_messages.push(format!(
                "[OMF] {} trailing bytes after MODEND ignored",
                bytes.len() - offset
            ));
        }
        if truncated_declared {
            db.load_messages.push(format!(
                "[OMF] declared segment sizes exceeded materialisation caps \
                 (segment {MAX_SEGMENT_BYTES} bytes, total {MAX_TOTAL_BYTES} bytes)"
            ));
        }
        db.load_messages.push(format!(
            "[OMF] {} records, {} segments, {} groups; fixups and symbol records not applied",
            record_count,
            db.segments.len(),
            groups.len()
        ));
        Ok(db)
    }
}
