//! Resource directory (2), version info (16) and Authenticode (4).

use super::headers::{PeInfo, rd16, rd32};
use crate::model::Database;

pub(super) fn apply_resources(
    db: &mut Database,
    bytes: &[u8],
    info: &PeInfo,
) -> Option<PeVersionInfo> {
    // Filled from an `RT_VERSION` leaf below and applied after
    // `detect_pe_compiler`, so Rich/banner evidence keeps
    // precedence for `db.compiler`.
    let mut pe_version_info: Option<PeVersionInfo> = None;

    // Resource directory (2): IMAGE_RESOURCE_DIRECTORY trees,
    // three levels (type -> name/id -> language) ending in
    // IMAGE_RESOURCE_DATA_ENTRY records (data RVA, size,
    // codepage). Directory and data-entry offsets are relative
    // to the start of the resource directory; every translation
    // goes through `rva_to_off`, and directory offsets are also
    // bounded by the directory size when it is nonzero. The
    // walk is iterative with an explicit stack and a visited
    // set of directory offsets so a cyclic tree terminates;
    // at most 4096 leaves are collected and 65_536 directory
    // entries are examined.
    let (rsrc_rva, rsrc_size) = info.dir(bytes, 2);
    if rsrc_rva != 0 {
        if info.rva_to_off(rsrc_rva).is_some() {
            let rt_type_name = |id: u32| -> String {
                let name = match id {
                    1 => "CURSOR",
                    2 => "BITMAP",
                    3 => "ICON",
                    4 => "MENU",
                    5 => "DIALOG",
                    6 => "STRING",
                    7 => "FONTDIR",
                    8 => "FONT",
                    9 => "ACCELERATOR",
                    10 => "RCDATA",
                    11 => "MESSAGETABLE",
                    12 => "GROUP_CURSOR",
                    14 => "GROUP_ICON",
                    16 => "VERSION",
                    17 => "DLGINCLUDE",
                    19 => "PLUGPLAY",
                    20 => "VXD",
                    21 => "ANICURSOR",
                    22 => "ANIICON",
                    23 => "HTML",
                    24 => "MANIFEST",
                    _ => return format!("type {id}"),
                };
                name.to_string()
            };
            #[derive(Clone)]
            enum RsrcEntryName {
                Id(u32),
                Named(String),
            }
            struct RsrcFrame {
                rel: u32,
                level: u8,
                type_id: Option<u32>,
                type_name: String,
                res_name: RsrcEntryName,
            }
            struct RsrcLeaf {
                type_id: Option<u32>,
                type_name: String,
                res_name: RsrcEntryName,
                lang_name: RsrcEntryName,
                data_rva: u32,
                size: u32,
                codepage: u32,
            }
            let format_entry_name = |name: &RsrcEntryName| -> String {
                match name {
                    RsrcEntryName::Id(id) => format!("{id}"),
                    RsrcEntryName::Named(s) => s.clone(),
                }
            };
            // IMAGE_RESOURCE_DIR_STRING_U: u16 length followed
            // by that many UTF-16LE code units.
            let decode_named = |rel: u32| -> Option<String> {
                if rsrc_size != 0
                    && u64::from(rel)
                        .checked_add(2)
                        .is_none_or(|end| end > rsrc_size)
                {
                    return None;
                }
                let str_rva = rsrc_rva.checked_add(u64::from(rel))?;
                let off = info.rva_to_off(str_rva)?;
                let len = rd16(bytes, off)? as usize;
                let start = off.checked_add(2)?;
                let end = start.checked_add(len.checked_mul(2)?)?;
                let raw = bytes.get(start..end)?;
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                Some(String::from_utf16_lossy(&units))
            };
            let mut leaves: Vec<RsrcLeaf> = Vec::new();
            let mut visited = std::collections::HashSet::new();
            let mut stack: Vec<RsrcFrame> = Vec::new();
            visited.insert(0u32);
            stack.push(RsrcFrame {
                rel: 0,
                level: 0,
                type_id: None,
                type_name: String::new(),
                res_name: RsrcEntryName::Id(0),
            });
            let mut truncated = false;
            let mut entries_seen = 0usize;
            while let Some(frame) = stack.pop() {
                if frame.level > 2 {
                    continue;
                }
                if rsrc_size != 0
                    && u64::from(frame.rel)
                        .checked_add(16)
                        .is_none_or(|end| end > rsrc_size)
                {
                    continue;
                }
                let Some(dir_rva) = rsrc_rva.checked_add(u64::from(frame.rel)) else {
                    continue;
                };
                let Some(dir_off) = info.rva_to_off(dir_rva) else {
                    continue;
                };
                let (Some(named_count), Some(id_count)) =
                    (rd16(bytes, dir_off + 12), rd16(bytes, dir_off + 14))
                else {
                    continue;
                };
                let entry_count = u32::from(named_count) + u32::from(id_count);
                let mut child_frames: Vec<RsrcFrame> = Vec::new();
                for i in 0..entry_count {
                    if entries_seen >= 65_536 {
                        truncated = true;
                        break;
                    }
                    entries_seen += 1;
                    let Some(entry_off) = dir_off.checked_add(16).and_then(|base| {
                        (i as usize)
                            .checked_mul(8)
                            .and_then(|o| base.checked_add(o))
                    }) else {
                        break;
                    };
                    let (Some(raw_name), Some(raw_data)) =
                        (rd32(bytes, entry_off), rd32(bytes, entry_off + 4))
                    else {
                        break;
                    };
                    let entry_name = if raw_name & 0x8000_0000 != 0 {
                        let Some(named) = decode_named(raw_name & 0x7fff_ffff) else {
                            continue;
                        };
                        let cleaned: String = named
                            .chars()
                            .map(|c| if c.is_control() { ' ' } else { c })
                            .collect();
                        RsrcEntryName::Named(cleaned.trim().to_string())
                    } else {
                        RsrcEntryName::Id(raw_name & 0x7fff_ffff)
                    };
                    let is_dir = raw_data & 0x8000_0000 != 0;
                    let target_rel = raw_data & 0x7fff_ffff;
                    if frame.level < 2 {
                        if !is_dir {
                            continue;
                        }
                        if rsrc_size != 0
                            && u64::from(target_rel)
                                .checked_add(16)
                                .is_none_or(|end| end > rsrc_size)
                        {
                            continue;
                        }
                        let child = if frame.level == 0 {
                            match &entry_name {
                                RsrcEntryName::Id(id) => RsrcFrame {
                                    rel: target_rel,
                                    level: 1,
                                    type_id: Some(*id),
                                    type_name: rt_type_name(*id),
                                    res_name: RsrcEntryName::Id(0),
                                },
                                RsrcEntryName::Named(s) => RsrcFrame {
                                    rel: target_rel,
                                    level: 1,
                                    type_id: None,
                                    type_name: s.clone(),
                                    res_name: RsrcEntryName::Id(0),
                                },
                            }
                        } else {
                            RsrcFrame {
                                rel: target_rel,
                                level: frame.level + 1,
                                type_id: frame.type_id,
                                type_name: frame.type_name.clone(),
                                res_name: entry_name.clone(),
                            }
                        };
                        child_frames.push(child);
                    } else {
                        if is_dir {
                            continue;
                        }
                        if leaves.len() >= 4096 {
                            truncated = true;
                            break;
                        }
                        if rsrc_size != 0
                            && u64::from(target_rel)
                                .checked_add(16)
                                .is_none_or(|end| end > rsrc_size)
                        {
                            continue;
                        }
                        let Some(de_rva) = rsrc_rva.checked_add(u64::from(target_rel)) else {
                            continue;
                        };
                        let Some(de_off) = info.rva_to_off(de_rva) else {
                            continue;
                        };
                        let (Some(data_rva), Some(size)) =
                            (rd32(bytes, de_off), rd32(bytes, de_off + 4))
                        else {
                            continue;
                        };
                        let codepage = rd32(bytes, de_off + 8).unwrap_or(0);
                        leaves.push(RsrcLeaf {
                            type_id: frame.type_id,
                            type_name: frame.type_name.clone(),
                            res_name: frame.res_name.clone(),
                            lang_name: entry_name.clone(),
                            data_rva,
                            size,
                            codepage,
                        });
                    }
                }
                for child in child_frames.into_iter().rev() {
                    if visited.insert(child.rel) {
                        stack.push(child);
                    }
                }
                if truncated {
                    break;
                }
            }
            if !leaves.is_empty() {
                let mut counts: Vec<(String, usize)> = Vec::new();
                for leaf in &leaves {
                    if let Some(e) = counts.iter_mut().find(|(n, _)| *n == leaf.type_name) {
                        e.1 += 1;
                    } else {
                        counts.push((leaf.type_name.clone(), 1));
                    }
                }
                let mut type_parts: Vec<String> = counts
                    .iter()
                    .take(8)
                    .map(|(name, count)| format!("{name}×{count}"))
                    .collect();
                if counts.len() > 8 {
                    type_parts.push(format!("+{} more", counts.len() - 8));
                }
                let mut summary = format!(
                    "[PE] resources: {} entries (types: {})",
                    leaves.len(),
                    type_parts.join(", ")
                );
                if truncated {
                    summary.push_str(" (truncated)");
                }
                db.load_messages.push(summary);
            }
            // Manifest (type 24): a UTF-8-ish XML document, shown
            // as a sanitised single-line snippet of at most 200
            // characters from the first manifest leaf.
            for leaf in leaves.iter().filter(|l| l.type_id == Some(24)) {
                let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                    continue;
                };
                let take = (leaf.size as usize)
                    .min(8192)
                    .min(bytes.len().saturating_sub(off));
                if take == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&bytes[off..off + take]);
                let text = raw.trim_start_matches('\u{feff}').trim_start();
                if !text.starts_with('<') {
                    continue;
                }
                let single: String = text
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect::<String>()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                let snippet: String = single.chars().take(200).collect();
                if snippet.is_empty() {
                    continue;
                }
                let res = format_entry_name(&leaf.res_name);
                let lang = format_entry_name(&leaf.lang_name);
                db.load_messages.push(format!(
                    "[PE] manifest: {snippet} (id {res}, lang {lang}, {} bytes, codepage {})",
                    leaf.size, leaf.codepage
                ));
                break;
            }
            // Delphi/Lazarus forms in RCDATA (type 10) or *.dfm /
            // *.lfm named resources: object headers and property
            // lines are decoded by the Delphi/FPC RTTI modules.
            for leaf in leaves.iter() {
                let res = format_entry_name(&leaf.res_name);
                let low = res.to_ascii_lowercase();
                if low.ends_with(".lfm") || leaf.type_id == Some(10) || low.ends_with(".dfm") {
                    let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                        continue;
                    };
                    let take = (leaf.size as usize).min(bytes.len().saturating_sub(off));
                    let Some(blob) = bytes.get(off..off + take) else {
                        continue;
                    };
                    let msg = if low.ends_with(".lfm") {
                        crate::rtti_fpc::lfm_message(&res, blob)
                    } else {
                        crate::rtti_delphi::dfm_message(&res, blob)
                    };
                    if let Some(msg) = msg {
                        db.load_messages.push(msg);
                    }
                }
            }
            // String tables (type 6): up to 16 length-prefixed
            // UTF-16LE strings per block; string ids are
            // (block << 4) + slot.
            let mut string_count = 0usize;
            let mut string_samples: Vec<String> = Vec::new();
            for leaf in leaves.iter().filter(|l| l.type_id == Some(6)) {
                let RsrcEntryName::Id(block_id) = leaf.res_name else {
                    continue;
                };
                let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                    continue;
                };
                let data_end = off
                    .checked_add((leaf.size as usize).min(bytes.len().saturating_sub(off)))
                    .unwrap_or(bytes.len());
                let mut cur = off;
                for slot in 0..16u32 {
                    if cur.checked_add(2).is_none_or(|end| end > data_end) {
                        break;
                    }
                    let Some(len) = rd16(bytes, cur) else {
                        break;
                    };
                    cur += 2;
                    let Some(byte_len) = (len as usize).checked_mul(2) else {
                        break;
                    };
                    if cur.checked_add(byte_len).is_none_or(|end| end > data_end) {
                        break;
                    }
                    let raw = &bytes[cur..cur + byte_len];
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    let text = String::from_utf16_lossy(&units);
                    cur += byte_len;
                    string_count += 1;
                    if string_samples.len() < 3 {
                        let id = block_id.wrapping_shl(4).wrapping_add(slot);
                        let sample_text: String = text
                            .chars()
                            .map(|c| if c.is_control() { ' ' } else { c })
                            .take(64)
                            .collect();
                        string_samples.push(format!("0x{id:04X}: {sample_text:?}"));
                    }
                }
            }
            if string_count != 0 {
                db.load_messages.push(format!(
                    "[PE] resources: {string_count} strings (sample: {})",
                    string_samples.join(", ")
                ));
            }
            // Group icons (type 14): GRPICONDIR (reserved, type,
            // count) followed by 14-byte GRPICONDIRENTRY records
            // (width, height, colour count, reserved, planes,
            // bit count, bytes in resource, icon id). Shown for
            // the first few group leaves, first 8 entries each;
            // a 0 width/height byte means 256.
            let mut group_icons_shown = 0usize;
            for leaf in leaves.iter().filter(|l| l.type_id == Some(14)) {
                if group_icons_shown >= 4 {
                    break;
                }
                let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                    continue;
                };
                let take = (leaf.size as usize).min(bytes.len().saturating_sub(off));
                let Some(blob) = bytes.get(off..off + take) else {
                    continue;
                };
                if blob.len() < 6 || rd16(blob, 2) != Some(1) {
                    continue;
                }
                let count = rd16(blob, 4).unwrap_or(0) as usize;
                let avail = ((blob.len() - 6) / 14).min(count);
                if avail == 0 {
                    continue;
                }
                let mut parts: Vec<String> = Vec::new();
                for i in 0..avail.min(8) {
                    let e = 6 + i * 14;
                    let width = match blob[e] {
                        0 => 256u32,
                        w => u32::from(w),
                    };
                    let height = match blob[e + 1] {
                        0 => 256u32,
                        h => u32::from(h),
                    };
                    let bit_count = rd16(blob, e + 6).unwrap_or(0);
                    let icon_id = rd16(blob, e + 12).unwrap_or(0);
                    parts.push(format!("{icon_id}: {width}x{height} {bit_count}bpp"));
                }
                if count > parts.len() {
                    parts.push(format!("+{} more", count - parts.len()));
                }
                let res = format_entry_name(&leaf.res_name);
                let lang = format_entry_name(&leaf.lang_name);
                db.load_messages.push(format!(
                    "[PE] group icon: id {res} (lang {lang}): {count} icons ({})",
                    parts.join(", ")
                ));
                group_icons_shown += 1;
            }
            // Icons (type 3): dimensions from the PNG IHDR or
            // the BITMAPINFOHEADER (whose height counts XOR+AND
            // masks, so it is halved) of the first few leaves
            // that carry a recognisable image.
            let mut icon_samples: Vec<String> = Vec::new();
            for leaf in leaves.iter().filter(|l| l.type_id == Some(3)) {
                if icon_samples.len() >= 3 {
                    break;
                }
                let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                    continue;
                };
                let take = (leaf.size as usize).min(bytes.len().saturating_sub(off));
                let Some(blob) = bytes.get(off..off + take) else {
                    continue;
                };
                let dims = if blob.len() >= 24
                    && blob[..8] == [137, 80, 78, 71, 13, 10, 26, 10]
                    && blob.get(12..16) == Some(b"IHDR")
                {
                    let w = u32::from_be_bytes([blob[16], blob[17], blob[18], blob[19]]);
                    let h = u32::from_be_bytes([blob[20], blob[21], blob[22], blob[23]]);
                    (w > 0 && h > 0 && w <= 100_000 && h <= 100_000).then(|| format!("PNG {w}x{h}"))
                } else if blob.len() >= 40 && rd32(blob, 0).is_some_and(|s| s >= 40) {
                    let w = rd32(blob, 4).unwrap_or(0) as i32;
                    let raw_h = rd32(blob, 8).unwrap_or(0) as i32;
                    let h = raw_h.unsigned_abs() / 2;
                    let bit_count = rd16(blob, 14).unwrap_or(0);
                    (w > 0 && h > 0).then(|| format!("DIB {}x{h} {bit_count}bpp", w as u32))
                } else {
                    None
                };
                if let Some(dims) = dims {
                    let res = format_entry_name(&leaf.res_name);
                    icon_samples.push(format!("{res}: {dims}"));
                }
            }
            if !icon_samples.is_empty() {
                db.load_messages.push(format!(
                    "[PE] resources: icons (sample: {})",
                    icon_samples.join(", ")
                ));
            }
            // Message tables (type 11): MESSAGE_RESOURCE_DATA
            // (block count, then LowId/HighId/entries-offset
            // blocks) whose entries are length/flags-prefixed
            // UTF-16LE (flags & 1) or ANSI text on DWORD
            // boundaries. Parsed entries are counted; the
            // first non-empty text is sampled.
            let mut message_count = 0usize;
            let mut message_sample: Option<String> = None;
            for leaf in leaves.iter().filter(|l| l.type_id == Some(11)) {
                let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                    continue;
                };
                let take = (leaf.size as usize).min(bytes.len().saturating_sub(off));
                let Some(blob) = bytes.get(off..off + take) else {
                    continue;
                };
                if blob.len() < 4 {
                    continue;
                }
                let blocks = (rd32(blob, 0).unwrap_or(0) as usize).min(256);
                for bi in 0..blocks {
                    let bh: usize = 4 + bi * 12;
                    if bh.checked_add(12).is_none_or(|e| e > blob.len()) {
                        break;
                    }
                    let low_id = rd32(blob, bh).unwrap_or(0);
                    let high_id = rd32(blob, bh + 4).unwrap_or(0);
                    let entries_off = rd32(blob, bh + 8).unwrap_or(0) as usize;
                    if high_id < low_id {
                        continue;
                    }
                    let span = (high_id - low_id).saturating_add(1).min(4096);
                    let mut cur = entries_off;
                    for slot in 0..span {
                        if message_count >= 65_536 {
                            break;
                        }
                        if cur.checked_add(4).is_none_or(|e| e > blob.len()) {
                            break;
                        }
                        let entry_len = rd16(blob, cur).unwrap_or(0) as usize;
                        let flags = rd16(blob, cur + 2).unwrap_or(0);
                        if entry_len < 4 {
                            break;
                        }
                        let entry_end = cur
                            .checked_add(entry_len)
                            .map_or(blob.len(), |e| e.min(blob.len()));
                        let text_raw = &blob[cur + 4..entry_end];
                        let text = if flags & 1 != 0 {
                            let units: Vec<u16> = text_raw
                                .chunks_exact(2)
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .collect();
                            String::from_utf16_lossy(&units)
                        } else {
                            String::from_utf8_lossy(text_raw).into_owned()
                        };
                        message_count += 1;
                        if message_sample.is_none() {
                            let single: String = text
                                .chars()
                                .map(|c| if c.is_control() { ' ' } else { c })
                                .collect::<String>()
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .join(" ");
                            let snippet: String = single.chars().take(64).collect();
                            if !snippet.is_empty() {
                                let id = low_id.saturating_add(slot);
                                message_sample = Some(format!("0x{id:04X}: {snippet:?}"));
                            }
                        }
                        let Some(next) = cur
                            .checked_add(entry_len)
                            .map(|e| e.checked_add(3).map(|v| v & !3))
                            .flatten()
                        else {
                            break;
                        };
                        if next <= cur {
                            break;
                        }
                        cur = next;
                    }
                }
            }
            if message_count != 0 {
                match &message_sample {
                    Some(sample) => db.load_messages.push(format!(
                        "[PE] resources: {message_count} messages (sample: {sample})"
                    )),
                    None => db
                        .load_messages
                        .push(format!("[PE] resources: {message_count} messages")),
                }
            }
            // Version info (type 16): the VS_VERSIONINFO blob
            // of the first leaf that parses, bounded by the
            // leaf size.
            if pe_version_info.is_none() {
                for leaf in leaves.iter().filter(|l| l.type_id == Some(16)) {
                    let Some(off) = info.rva_to_off(u64::from(leaf.data_rva)) else {
                        continue;
                    };
                    let take = (leaf.size as usize).min(bytes.len().saturating_sub(off));
                    if take == 0 {
                        continue;
                    }
                    if let Some(end) = off.checked_add(take) {
                        if let Some(info) = parse_vs_version_info(&bytes[off..end]) {
                            pe_version_info = Some(info);
                            break;
                        }
                    }
                }
            }
        }
    }
    pe_version_info
}

/// Version strings surfaced from an `RT_VERSION` leaf.
pub(super) struct PeVersionInfo {
    pub(super) company_name: Option<String>,
    pub(super) product_name: Option<String>,
    pub(super) file_version: Option<String>,
}

/// One `VS_VERSIONINFO` node: `wLength`/`wValueLength`/`wType`, the
/// NUL-terminated UTF-16LE key, and the declared end clamped to the
/// enclosing limit. Lengths are in bytes; value lengths are in
/// WCHARs for text (`wType` 1) nodes and in bytes for binary ones.
/// Everything is relative to the start of the version blob, which
/// is where DWORD alignment padding is measured from.
struct VerNode {
    len: usize,
    value_len: usize,
    ty: usize,
    key: String,
    key_end: usize,
    end: usize,
}

fn ver_align4(at: usize) -> Option<usize> {
    at.checked_add(3).map(|v| v & !3)
}

fn ver_node(b: &[u8], off: usize, limit: usize) -> Option<VerNode> {
    let limit = limit.min(b.len());
    if off.checked_add(6).is_none_or(|e| e > limit) {
        return None;
    }
    let len = rd16(b, off)? as usize;
    if len < 6 {
        return None;
    }
    let value_len = rd16(b, off + 2)? as usize;
    let ty = rd16(b, off + 4)? as usize;
    let end = off.checked_add(len)?.min(limit);
    let mut cur = off + 6;
    let mut units: Vec<u16> = Vec::new();
    let key_end = loop {
        if cur.checked_add(2).is_none_or(|e| e > end) {
            return None;
        }
        let unit = rd16(b, cur)?;
        cur += 2;
        if unit == 0 {
            break cur;
        }
        units.push(unit);
    };
    Some(VerNode {
        len,
        value_len,
        ty,
        key: String::from_utf16_lossy(&units),
        key_end,
        end,
    })
}

fn ver_value_start(node: &VerNode) -> Option<usize> {
    ver_align4(node.key_end)
}

fn ver_value_bytes(node: &VerNode) -> Option<usize> {
    if node.ty == 1 {
        node.value_len.checked_mul(2)
    } else {
        Some(node.value_len)
    }
}

/// Offset of a node's first child: past its key padding and value.
fn ver_children_start(node: &VerNode) -> Option<usize> {
    let start = ver_value_start(node)?;
    let bytes = ver_value_bytes(node)?;
    ver_align4(start.checked_add(bytes)?)
}

/// Offset of the sibling after a node: its declared length rounded
/// up to a DWORD boundary.
fn ver_next(off: usize, node: &VerNode) -> Option<usize> {
    ver_align4(off.checked_add(node.len)?)
}

/// A text node's value as a lossy string: `wValueLength` WCHARs,
/// or a NUL-terminated string when the length reads as zero.
fn ver_string_value(b: &[u8], node: &VerNode) -> Option<String> {
    let start = ver_value_start(node)?;
    if start > node.end {
        return None;
    }
    let units: Vec<u16> = if node.value_len == 0 {
        let mut units = Vec::new();
        let mut cur = start;
        while cur.checked_add(2).is_some_and(|e| e <= node.end) {
            let unit = rd16(b, cur)?;
            cur += 2;
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        units
    } else {
        let take = ver_value_bytes(node)?;
        let end = start.checked_add(take)?.min(node.end);
        b.get(start..end)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    };
    Some(String::from_utf16_lossy(&units))
}

/// Cap a version string at 128 characters, replacing control
/// characters with spaces; empty results count as absent.
fn ver_clean(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(128)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn ver_fixed_version(ms: u32, ls: u32) -> Option<String> {
    if ms == 0 && ls == 0 {
        return None;
    }
    Some(format!(
        "{}.{}.{}.{}",
        ms >> 16,
        ms & 0xffff,
        ls >> 16,
        ls & 0xffff
    ))
}

struct VerTable {
    key: String,
    entries: Vec<(String, String)>,
}

/// Parse a `VS_VERSIONINFO` blob: check the `VS_VERSION_INFO` key
/// and the fixed-file-info signature (`0xFEEF04BD`), walk the
/// `StringFileInfo` string tables and the `VarFileInfo`
/// translations, and pick the en-US (`040904b0`) table when present,
/// else the first translated table, else the first table. Every
/// offset is checked against the blob (leaf) bounds.
fn parse_vs_version_info(b: &[u8]) -> Option<PeVersionInfo> {
    let root = ver_node(b, 0, b.len())?;
    if root.key != "VS_VERSION_INFO" {
        return None;
    }
    let value_at = ver_value_start(&root)?;
    if rd32(b, value_at)? != 0xfeef_04bd {
        return None;
    }
    let fv_ms = rd32(b, value_at.checked_add(8)?)?;
    let fv_ls = rd32(b, value_at.checked_add(12)?)?;
    let fixed_file_version = ver_fixed_version(fv_ms, fv_ls);

    let mut tables: Vec<VerTable> = Vec::new();
    let mut translations: Vec<(u16, u16)> = Vec::new();
    let mut cur = ver_children_start(&root)?;
    while cur < root.end {
        let Some(child) = ver_node(b, cur, root.end) else {
            break;
        };
        match child.key.as_str() {
            "StringFileInfo" => {
                let Some(mut tcur) = ver_children_start(&child) else {
                    break;
                };
                while tcur < child.end {
                    let Some(table) = ver_node(b, tcur, child.end) else {
                        break;
                    };
                    let mut entries: Vec<(String, String)> = Vec::new();
                    if let Some(mut ecur) = ver_children_start(&table) {
                        while ecur < table.end {
                            let Some(entry) = ver_node(b, ecur, table.end) else {
                                break;
                            };
                            if entry.ty == 1 {
                                if let Some(raw) = ver_string_value(b, &entry) {
                                    entries.push((entry.key.clone(), raw));
                                }
                            }
                            let Some(next) = ver_next(ecur, &entry) else {
                                break;
                            };
                            if next <= ecur {
                                break;
                            }
                            ecur = next;
                        }
                    }
                    tables.push(VerTable {
                        key: table.key.clone(),
                        entries,
                    });
                    let Some(next) = ver_next(tcur, &table) else {
                        break;
                    };
                    if next <= tcur {
                        break;
                    }
                    tcur = next;
                }
            }
            "VarFileInfo" => {
                let Some(mut vcur) = ver_children_start(&child) else {
                    break;
                };
                while vcur < child.end {
                    let Some(var) = ver_node(b, vcur, child.end) else {
                        break;
                    };
                    if var.key == "Translation" {
                        if let (Some(start), Some(take)) =
                            (ver_value_start(&var), ver_value_bytes(&var))
                        {
                            if let Some(end) = start.checked_add(take).map(|e| e.min(var.end)) {
                                if let Some(raw) = b.get(start..end) {
                                    for pair in raw.chunks_exact(4) {
                                        translations.push((
                                            u16::from_le_bytes([pair[0], pair[1]]),
                                            u16::from_le_bytes([pair[2], pair[3]]),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    let Some(next) = ver_next(vcur, &var) else {
                        break;
                    };
                    if next <= vcur {
                        break;
                    }
                    vcur = next;
                }
            }
            _ => {}
        }
        let Some(next) = ver_next(cur, &child) else {
            break;
        };
        if next <= cur {
            break;
        }
        cur = next;
    }

    let selected = tables
        .iter()
        .find(|t| t.key.eq_ignore_ascii_case("040904b0"))
        .or_else(|| {
            translations.iter().find_map(|(lang, cp)| {
                let want = format!("{:04x}{:04x}", *lang, *cp);
                tables.iter().find(|t| t.key.eq_ignore_ascii_case(&want))
            })
        })
        .or_else(|| tables.first());
    if selected.is_none() && fixed_file_version.is_none() {
        return None;
    }
    let get = |name: &str| -> Option<String> {
        selected
            .and_then(|t| {
                t.entries
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            })
            .and_then(|raw| ver_clean(&raw))
    };
    Some(PeVersionInfo {
        file_version: get("FileVersion").or(fixed_file_version),
        company_name: get("CompanyName"),
        product_name: get("ProductName"),
    })
}

pub(super) fn apply_authenticode(db: &mut Database, bytes: &[u8], info: &PeInfo) {
    // Security directory (4): Authenticode. Unlike every other
    // data directory, its address field is a file offset, not an
    // RVA (PE/COFF spec quirk), so it is used directly. Entries
    // are WIN_CERTIFICATE records (dwLength u32, wRevision u16,
    // wCertificateType u16, then the certificate), 8-byte
    // aligned within the table; the walk is capped by both the
    // directory size and the file length. A PKCS#7 (type 2)
    // payload is walked structurally (see `parse_pkcs7`) to
    // surface its certificates and signer; a bare X.509 payload
    // (type 1) is walked as one certificate. This is parsing
    // and reporting only: no cryptographic verification is done
    // (signature, chain, and the Authenticode file hash are not
    // checked), so a reported signer/thumbprint proves presence
    // of the structure, not its validity.
    let (sec_off, sec_size) = info.dir(bytes, 4);
    if sec_off != 0 && sec_size >= 8 {
        if let Ok(start) = usize::try_from(sec_off) {
            let end = start
                .checked_add(sec_size as usize)
                .map(|e| e.min(bytes.len()))
                .unwrap_or(bytes.len());
            struct CertEntry {
                len: usize,
                revision: u16,
                cert_type: u16,
                truncated: bool,
                payload_start: usize,
            }
            let mut entries: Vec<CertEntry> = Vec::new();
            let mut at = start;
            for _ in 0..4096 {
                if at.checked_add(8).is_none_or(|next| next > end) {
                    break;
                }
                let dw_length = rd32(bytes, at).unwrap_or(0) as usize;
                if dw_length < 8 {
                    break;
                }
                let len = dw_length.min(end - at);
                entries.push(CertEntry {
                    len,
                    revision: rd16(bytes, at + 4).unwrap_or(0),
                    cert_type: rd16(bytes, at + 6).unwrap_or(0),
                    truncated: dw_length > end - at,
                    payload_start: at + 8,
                });
                let Some(advance) = dw_length.checked_add(7).map(|v| v / 8 * 8) else {
                    break;
                };
                at = match at.checked_add(advance) {
                    Some(v) => v,
                    None => break,
                };
            }
            let multi = entries.len() > 1;
            for (idx, entry) in entries.iter().enumerate() {
                // WIN_CERT_REVISION_2_0 (0x0200) is the current
                // revision; anything else is reported, not hidden.
                let rev_part = if entry.revision == 0x0200 {
                    String::new()
                } else {
                    format!(", revision 0x{:04X}", entry.revision)
                };
                let trunc_part = if entry.truncated { ", truncated" } else { "" };
                let idx_part = if multi {
                    format!(" #{}", idx + 1)
                } else {
                    String::new()
                };
                let payload = bytes
                    .get(entry.payload_start..entry.payload_start + entry.len.saturating_sub(8))
                    .unwrap_or(&[]);
                match entry.cert_type {
                        0x0002 | 0x0004 => {
                            let label = if entry.cert_type == 0x0002 {
                                "PKCS#7"
                            } else {
                                "TS_STACK_SIGNED"
                            };
                            let detail = parse_pkcs7(payload)
                                .map(|info| format!(", {}", pkcs7_detail(&info)))
                                .unwrap_or_default();
                            db.load_messages.push(format!(
                                "[PE] Authenticode signature present ({label}{idx_part}, {} bytes{rev_part}{trunc_part}{detail})",
                                entry.len
                            ));
                        }
                        0x0001 => {
                            let detail = parse_x509_cert(payload)
                                .map(|cert| format!(", {}", cert_detail(&cert)))
                                .unwrap_or_default();
                            db.load_messages.push(format!(
                                "[PE] Authenticode signature present (X509{idx_part}, {} bytes{rev_part}{trunc_part}{detail})",
                                entry.len
                            ));
                        }
                        other => db.load_messages.push(format!(
                            "[PE] Authenticode certificate present (type 0x{other:04X}{idx_part}, {} bytes{rev_part}{trunc_part})",
                            entry.len
                        )),
                    }
            }
        }
    }
}

// --- Authenticode DER walking (parse/report only) -------------------
//
// Minimal definite-length DER reader for the structures inside a
// `WIN_CERTIFICATE`: a PKCS#7 `ContentInfo` wrapping `SignedData`
// (certificates under `[0]`, `SignerInfo`s in the trailing SET) and
// X.509 `Certificate`s (issuerAndSerialNumber matching is by the
// issuer Name DER bytes plus the serial INTEGER). Multi-byte tags
// and indefinite lengths are rejected. No cryptographic
// verification is performed anywhere below: the SHA-1 digest is
// only a certificate thumbprint (an identifier), never a check.

struct DerElem<'a> {
    tag: u8,
    content: &'a [u8],
    raw: &'a [u8],
}

fn der_one(buf: &[u8]) -> Option<(DerElem<'_>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let tag = buf[0];
    if tag & 0x1f == 0x1f {
        return None; // multi-byte tag: none occurs in these structures
    }
    let (len, header_len) = match buf[1] {
        b if b < 0x80 => (usize::from(b), 2usize),
        b => {
            let n = usize::from(b & 0x7f);
            if n == 0 || n > 4 || buf.len() < 2 + n {
                return None;
            }
            let mut v = 0usize;
            for &byte in &buf[2..2 + n] {
                v = v.checked_shl(8)?.checked_add(usize::from(byte))?;
            }
            (v, 2 + n)
        }
    };
    let end = header_len.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((
        DerElem {
            tag,
            content: &buf[header_len..end],
            raw: &buf[..end],
        },
        end,
    ))
}

fn der_children(content: &[u8]) -> Option<Vec<DerElem<'_>>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < content.len() {
        let (elem, used) = der_one(&content[off..])?;
        if used == 0 {
            return None;
        }
        out.push(elem);
        off = off.checked_add(used)?;
    }
    Some(out)
}

fn der_oid(content: &[u8]) -> Option<String> {
    let first = *content.first()?;
    let mut parts: Vec<String> = match first {
        0..=39 => vec!["0".to_string(), first.to_string()],
        40..=79 => vec!["1".to_string(), (first - 40).to_string()],
        _ => vec!["2".to_string(), (first - 80).to_string()],
    };
    let mut i = 1usize;
    while i < content.len() {
        let mut v: u64 = 0;
        let mut done = false;
        while i < content.len() {
            let b = content[i];
            i += 1;
            v = v.checked_shl(7)?.checked_add(u64::from(b & 0x7f))?;
            if b & 0x80 == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return None;
        }
        parts.push(v.to_string());
    }
    Some(parts.join("."))
}

fn der_int_norm(content: &[u8]) -> Vec<u8> {
    let mut v = content;
    while v.len() > 1 && v[0] == 0 {
        v = &v[1..];
    }
    v.to_vec()
}

fn der_int_hex(content: &[u8]) -> String {
    der_int_norm(content)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

fn der_string_value(elem: &DerElem) -> Option<String> {
    let content = elem.content;
    Some(match elem.tag {
        0x0c => String::from_utf8_lossy(content).into_owned(),
        0x13 | 0x14 | 0x16 | 0x1a => String::from_utf8_lossy(content).into_owned(),
        0x1e => {
            let units: Vec<u16> = content
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        0x1c => content
            .chunks_exact(4)
            .map(|c| {
                char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).unwrap_or('\u{fffd}')
            })
            .collect(),
        0x02 => der_int_hex(content),
        _ => return None,
    })
}

fn der_name_attr(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "CN".to_string(),
        "2.5.4.4" => "surname".to_string(),
        "2.5.4.5" => "serialNumber".to_string(),
        "2.5.4.6" => "C".to_string(),
        "2.5.4.7" => "L".to_string(),
        "2.5.4.8" => "ST".to_string(),
        "2.5.4.9" => "street".to_string(),
        "2.5.4.10" => "O".to_string(),
        "2.5.4.11" => "OU".to_string(),
        "2.5.4.12" => "title".to_string(),
        "2.5.4.17" => "postalCode".to_string(),
        "1.2.840.113549.1.9.1" => "emailAddress".to_string(),
        "0.9.2342.19200300.100.1.25" => "DC".to_string(),
        "0.9.2342.19200300.100.1.1" => "UID".to_string(),
        other => other.to_string(),
    }
}

/// One X.509 `Name` (RDNSequence) as `CN=..., O=...`; AVAs sharing a
/// SET join with `+`. Control characters become spaces and each
/// value is capped, so a hostile name cannot flood the message.
fn der_name_string(name: &DerElem) -> Option<String> {
    if name.tag != 0x30 {
        return None;
    }
    let rdns = der_children(name.content)?;
    let mut parts: Vec<String> = Vec::new();
    for rdn in &rdns {
        if rdn.tag != 0x31 {
            continue;
        }
        let mut avas: Vec<String> = Vec::new();
        if let Some(pairs) = der_children(rdn.content) {
            for pair in &pairs {
                if pair.tag != 0x30 {
                    continue;
                }
                let Some(kv) = der_children(pair.content) else {
                    continue;
                };
                if kv.len() != 2 || kv[0].tag != 0x06 {
                    continue;
                }
                let Some(oid) = der_oid(kv[0].content) else {
                    continue;
                };
                let Some(raw_value) = der_string_value(&kv[1]) else {
                    continue;
                };
                let cleaned: String = raw_value
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .take(64)
                    .collect::<String>()
                    .trim()
                    .to_string();
                if !cleaned.is_empty() {
                    avas.push(format!("{}={cleaned}", der_name_attr(&oid)));
                }
            }
        }
        if !avas.is_empty() {
            parts.push(avas.join("+"));
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(", ");
    Some(joined.chars().take(192).collect())
}

fn der_time_string(elem: &DerElem) -> Option<String> {
    let raw = String::from_utf8_lossy(elem.content).into_owned();
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let num = |at: usize, len: usize| -> Option<u32> { digits.get(at..at + len)?.parse().ok() };
    let fields = match elem.tag {
        0x17 if digits.len() >= 10 => {
            let yy = num(0, 2)?;
            Some((
                if yy >= 50 { 1900 + yy } else { 2000 + yy },
                num(2, 2)?,
                num(4, 2)?,
                num(6, 2)?,
                num(8, 2)?,
                if digits.len() >= 12 { num(10, 2)? } else { 0 },
            ))
        }
        0x18 if digits.len() >= 12 => Some((
            num(0, 4)?,
            num(4, 2)?,
            num(6, 2)?,
            num(8, 2)?,
            num(10, 2)?,
            if digits.len() >= 14 { num(12, 2)? } else { 0 },
        )),
        _ => None,
    };
    fields.map(|(y, mo, d, h, mi, s)| format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z"))
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | (!b & d), 0x5A82_7999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6)
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn sha1_thumbprint(data: &[u8]) -> String {
    sha1_digest(data)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

struct CertInfo {
    subject: Option<String>,
    issuer: Option<String>,
    serial_hex: String,
    issuer_raw: Vec<u8>,
    serial_norm: Vec<u8>,
    validity: Option<String>,
    thumbprint: String,
}

fn parse_x509_cert(raw: &[u8]) -> Option<CertInfo> {
    let (top, _) = der_one(raw)?;
    if top.tag != 0x30 {
        return None;
    }
    let thumbprint = sha1_thumbprint(top.raw);
    let parts = der_children(top.content)?;
    if parts.len() < 3 || parts[0].tag != 0x30 {
        return None;
    }
    let fields = der_children(parts[0].content)?;
    let base = if fields.first().is_some_and(|f| f.tag == 0xa0) {
        1
    } else {
        0
    };
    if fields.len() < base + 5 || fields[base].tag != 0x02 || fields[base + 2].tag != 0x30 {
        return None;
    }
    let issuer_elem = &fields[base + 2];
    let validity = if fields[base + 3].tag == 0x30 {
        der_children(fields[base + 3].content).and_then(|times| {
            if times.len() == 2 {
                let from = der_time_string(&times[0])?;
                let to = der_time_string(&times[1])?;
                Some(format!("{from}..{to}"))
            } else {
                None
            }
        })
    } else {
        None
    };
    Some(CertInfo {
        subject: der_name_string(&fields[base + 4]),
        issuer: der_name_string(issuer_elem),
        serial_hex: der_int_hex(fields[base].content),
        issuer_raw: issuer_elem.raw.to_vec(),
        serial_norm: der_int_norm(fields[base].content),
        validity,
        thumbprint,
    })
}

fn cert_detail(cert: &CertInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(subject) = &cert.subject {
        parts.push(format!("subject {subject:?}"));
    }
    if let Some(issuer) = &cert.issuer {
        parts.push(format!("issuer {issuer:?}"));
    }
    parts.push(format!("serial {}", cert.serial_hex));
    if let Some(validity) = &cert.validity {
        parts.push(format!("valid {validity}"));
    }
    parts.push(format!("thumbprint {}", cert.thumbprint));
    parts.join(", ")
}

struct Pkcs7Info {
    content_oid: Option<String>,
    cert_count: usize,
    certs: Vec<CertInfo>,
    signer_issuer: Option<String>,
    signer_serial_hex: Option<String>,
    signer_present: bool,
    signer_cert_index: Option<usize>,
}

/// Structural walk of a PKCS#7 `SignedData`: content OID, the
/// certificates under `[0]`, and the first `SignerInfo` matched
/// back to a certificate by issuer DER bytes + serial (falling
/// back to a unique serial alone). Returns `None` when the blob
/// is not a signedData `ContentInfo`, leaving the plain
/// "signature present" report in place.
fn parse_pkcs7(payload: &[u8]) -> Option<Pkcs7Info> {
    let (top, _) = der_one(payload)?;
    if top.tag != 0x30 {
        return None;
    }
    let outer = der_children(top.content)?;
    if outer.len() < 2 || outer[0].tag != 0x06 || outer[1].tag != 0xa0 {
        return None;
    }
    if der_oid(outer[0].content).as_deref() != Some("1.2.840.113549.1.7.2") {
        return None;
    }
    let explicit = der_children(outer[1].content)?;
    let signed_data = explicit.first()?;
    if signed_data.tag != 0x30 {
        return None;
    }
    let fields = der_children(signed_data.content)?;
    if fields.len() < 4 || fields[2].tag != 0x30 {
        return None;
    }
    let content_oid = der_children(fields[2].content).and_then(|ch| {
        ch.first()
            .filter(|e| e.tag == 0x06)
            .and_then(|e| der_oid(e.content))
    });
    let mut info = Pkcs7Info {
        content_oid,
        cert_count: 0,
        certs: Vec::new(),
        signer_issuer: None,
        signer_serial_hex: None,
        signer_present: false,
        signer_cert_index: None,
    };
    let mut signer_issuer_raw: Option<Vec<u8>> = None;
    let mut signer_serial_norm: Option<Vec<u8>> = None;
    for field in &fields[3..] {
        match field.tag {
            0xa0 => {
                if let Some(certs) = der_children(field.content) {
                    for cert in certs.iter().filter(|e| e.tag == 0x30) {
                        info.cert_count += 1;
                        if let Some(parsed) = parse_x509_cert(cert.raw) {
                            info.certs.push(parsed);
                        }
                    }
                }
            }
            0x31 => {
                let Some(signers) = der_children(field.content) else {
                    continue;
                };
                let Some(signer) = signers.first().filter(|e| e.tag == 0x30) else {
                    continue;
                };
                let Some(sparts) = der_children(signer.content) else {
                    continue;
                };
                if sparts.len() < 2 || sparts[1].tag != 0x30 {
                    continue;
                }
                let Some(ias) = der_children(sparts[1].content) else {
                    continue;
                };
                if ias.len() != 2 || ias[0].tag != 0x30 || ias[1].tag != 0x02 {
                    continue;
                }
                info.signer_present = true;
                info.signer_issuer = der_name_string(&ias[0]);
                signer_issuer_raw = Some(ias[0].raw.to_vec());
                info.signer_serial_hex = Some(der_int_hex(ias[1].content));
                signer_serial_norm = Some(der_int_norm(ias[1].content));
            }
            _ => {}
        }
    }
    if let (Some(raw), Some(serial)) = (&signer_issuer_raw, &signer_serial_norm) {
        info.signer_cert_index = info
            .certs
            .iter()
            .position(|c| &c.issuer_raw == raw && &c.serial_norm == serial)
            .or_else(|| {
                let hits: Vec<usize> = info
                    .certs
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| &c.serial_norm == serial)
                    .map(|(i, _)| i)
                    .collect();
                if hits.len() == 1 {
                    hits.first().copied()
                } else {
                    None
                }
            });
    }
    Some(info)
}

fn pkcs7_detail(info: &Pkcs7Info) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(oid) = &info.content_oid {
        parts.push(format!("content {oid}"));
    }
    parts.push(format!("certificates {}", info.cert_count));
    match info.signer_cert_index.and_then(|i| info.certs.get(i)) {
        Some(cert) => {
            if let Some(subject) = &cert.subject {
                parts.push(format!("signer {subject:?}"));
            } else {
                parts.push("signer certificate".to_string());
            }
            if let Some(issuer) = &cert.issuer {
                parts.push(format!("issuer {issuer:?}"));
            }
            parts.push(format!("serial {}", cert.serial_hex));
            if let Some(validity) = &cert.validity {
                parts.push(format!("valid {validity}"));
            }
            parts.push(format!("thumbprint {}", cert.thumbprint));
        }
        None if info.signer_present => match (&info.signer_issuer, &info.signer_serial_hex) {
            (Some(issuer), Some(serial)) => parts.push(format!(
                "signer issuer {issuer:?} serial {serial} (no matching certificate)"
            )),
            (Some(issuer), None) => parts.push(format!(
                "signer issuer {issuer:?} (no matching certificate)"
            )),
            (None, Some(serial)) => {
                parts.push(format!("signer serial {serial} (no matching certificate)"))
            }
            (None, None) => parts.push("signer (no matching certificate)".to_string()),
        },
        None => parts.push("no SignerInfo".to_string()),
    }
    parts.join(", ")
}
