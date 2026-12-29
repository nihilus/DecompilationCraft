//! Android Package (`.apk`) loader.
//!
//! An APK is a ZIP archive holding `AndroidManifest.xml` and one or more
//! root-level `classes*.dex` entries. Detection requires a readable ZIP
//! end-of-central-directory and central directory containing either a
//! root `AndroidManifest.xml` or a root `classes*.dex` entry; a `.apk`
//! path is also dispatched to this loader by extension in
//! `formats::load_inner`.
//!
//! Each DEX entry is loaded through [`super::dex::DexLoader`] and merged
//! into one database. DEX #N gets the base `N * DEX_ADDR_STRIDE` (64 MiB,
//! the DEX loader's file-size cap), so its segment, string addresses,
//! function addresses and branch targets stay unique and stable across
//! multidex packages. Segment names are prefixed with the entry name
//! (`classes.dex:DEX`), DEX load messages with `[APK:{entry}]`, and
//! `db.format` is `apk` with the `dalvik` ISA. A single-DEX package
//! therefore keeps `classes.dex`'s original base-0 addresses.
//!
//! `AndroidManifest.xml` is extracted and reported in load messages:
//! whether it is binary AXML or text XML, the `package`, `versionCode`
//! and `versionName` attributes when present, and a bounded summary of
//! manifest strings. Binary AXML parsing covers the resource chunk
//! header, string pool and `manifest` start-element attributes; other
//! AXML chunks are skipped. Entry extraction is bounded (stored or
//! DEFLATE, CRC-checked, per-entry and cumulative caps, capped DEX
//! count) and malformed/truncated input is reported without panics.

use super::dex::DexLoader;
use super::inflate::inflate_bounded_consumed;
use super::{BinaryFormat, zip};
use crate::model::{Database, Function};
use crate::symbols::dwarf::crc32_ieee;
use std::path::{Path, PathBuf};

pub struct ApkLoader;

/// Maximum `classes*.dex` entries loaded from one APK.
pub const MAX_DEX_FILES: usize = 64;
/// Maximum uncompressed size of one DEX entry (matches the DEX loader cap).
pub const MAX_DEX_BYTES: usize = 64 * 1024 * 1024;
/// Maximum cumulative uncompressed size of all DEX entries.
pub const MAX_TOTAL_DEX_BYTES: usize = 128 * 1024 * 1024;
/// Maximum uncompressed size of `AndroidManifest.xml`.
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Address stride between successive DEX files in a multidex package.
pub const DEX_ADDR_STRIDE: u64 = MAX_DEX_BYTES as u64;

const MAX_MANIFEST_STRINGS: usize = 4096;
const MAX_MANIFEST_STRING_LEN: usize = 4096;
const MAX_MANIFEST_ATTRS: usize = 256;
const MAX_REPORTED_MANIFEST_STRINGS: usize = 8;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const NO_INDEX: u32 = 0xFFFF_FFFF;
const UTF8_FLAG: u32 = 0x100;
const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    Some(u16::from_le_bytes(b.get(off..end)?.try_into().ok()?))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    Some(u32::from_le_bytes(b.get(off..end)?.try_into().ok()?))
}

/// Root-level `classes*.dex` entry name (Android multidex convention).
pub fn is_dex_entry_name(name: &str) -> bool {
    !name.contains(['/', '\\'])
        && name.starts_with("classes")
        && name.ends_with(".dex")
        && name.len() >= "classes.dex".len()
}

fn is_manifest_entry_name(name: &str) -> bool {
    name == "AndroidManifest.xml"
}

fn is_zip_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(zip::LFH_SIG) || bytes.starts_with(zip::EOCD_SIG)
}

/// True when a path has the `.apk` extension (case-insensitive).
pub fn is_apk_path(path: Option<&Path>) -> bool {
    path.and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
}

/// Byte-only detection: a readable ZIP central directory with a root
/// `AndroidManifest.xml` and/or root `classes*.dex` entry.
pub fn detect_apk(bytes: &[u8]) -> bool {
    if !is_zip_magic(bytes) {
        return false;
    }
    let Ok(eocd) = zip::find_eocd(bytes) else {
        return false;
    };
    let Ok(entries) = zip::central_entries(bytes, &eocd) else {
        return false;
    };
    entries
        .iter()
        .any(|e| is_manifest_entry_name(&e.name) || is_dex_entry_name(&e.name))
}

fn dex_sort_key(name: &str) -> (u64, String) {
    let middle = name
        .strip_prefix("classes")
        .and_then(|s| s.strip_suffix(".dex"))
        .unwrap_or("");
    if middle.is_empty() {
        (1, name.to_string())
    } else if middle.bytes().all(|b| b.is_ascii_digit()) {
        (middle.parse::<u64>().unwrap_or(u64::MAX), name.to_string())
    } else {
        (u64::MAX, name.to_string())
    }
}

fn read_apk_entry(
    bytes: &[u8],
    entry: &zip::CentralEntry<'_>,
    cap: usize,
) -> Result<Vec<u8>, String> {
    if zip::is_unsafe_path(&entry.name) {
        return Err("unsafe path".to_string());
    }
    if entry.flags & 1 != 0 {
        return Err("encrypted entry".to_string());
    }
    if entry.comp_size == u32::MAX as usize
        || entry.uncomp_size == u32::MAX as usize
        || zip::has_zip64_extra(entry.extra)
    {
        return Err("Zip64 entry not supported".to_string());
    }
    if entry.uncomp_size > cap {
        return Err(format!(
            "declared size {} exceeds {cap}-byte cap",
            entry.uncomp_size
        ));
    }
    let range = zip::entry_data_range(bytes, entry)?;
    let compressed = &bytes[range];
    let data = match entry.method {
        0 => {
            if compressed.len() != entry.uncomp_size {
                return Err(format!(
                    "stored size {} != declared {} bytes",
                    compressed.len(),
                    entry.uncomp_size
                ));
            }
            compressed.to_vec()
        }
        8 => {
            let (data, consumed) = inflate_bounded_consumed(compressed, Some(cap))
                .map_err(|e| format!("DEFLATE failed: {e}"))?;
            if consumed != compressed.len() {
                return Err(format!(
                    "DEFLATE stream consumed {consumed} of {} bytes",
                    compressed.len()
                ));
            }
            if data.len() != entry.uncomp_size {
                return Err(format!(
                    "deflated to {} bytes but declared {} bytes",
                    data.len(),
                    entry.uncomp_size
                ));
            }
            data
        }
        method => return Err(format!("unsupported compression method {method}")),
    };
    let actual_crc = crc32_ieee(&data);
    if actual_crc != entry.crc32 {
        return Err(format!(
            "CRC-32 mismatch (stored {:08X}, computed {actual_crc:08X})",
            entry.crc32
        ));
    }
    Ok(data)
}

#[derive(Default)]
struct ManifestInfo {
    binary: bool,
    text: bool,
    package: Option<String>,
    version_code: Option<String>,
    version_name: Option<String>,
    strings: Vec<String>,
    strings_total: usize,
    truncated: bool,
    note: Option<String>,
}

fn is_binary_axml(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let Some(ctype) = le_u16(data, 0) else {
        return false;
    };
    let Some(hsize) = le_u16(data, 2).map(|v| v as usize) else {
        return false;
    };
    ctype == RES_XML_TYPE && (8..=data.len()).contains(&hsize)
}

fn is_text_xml(data: &[u8]) -> bool {
    let rest = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    rest.iter()
        .find(|&&b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'<')
}

fn clean_manifest_value(raw: &str) -> Option<String> {
    let value: String = raw
        .chars()
        .filter(|&c| c == '\t' || !c.is_control())
        .take(256)
        .collect();
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn decode_basic_entities(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn find_manifest_tag(text: &str) -> Option<(usize, usize)> {
    let mut from = 0usize;
    while let Some(rel) = text[from..].find("<manifest") {
        let start = from + rel;
        let after = start + "<manifest".len();
        if text
            .as_bytes()
            .get(after)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
        {
            let bytes = text.as_bytes();
            let mut quote: Option<u8> = None;
            let mut i = after;
            while i < bytes.len() {
                let b = bytes[i];
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'>' => return Some((start, i + 1)),
                    None => {}
                }
                i += 1;
            }
            return None;
        }
        from = after;
    }
    None
}

fn parse_tag_attrs(tag: &str) -> Vec<(String, String)> {
    let bytes = tag.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 1usize;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    while i < bytes.len() && attrs.len() < MAX_MANIFEST_ATTRS {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = tag[name_start..i].to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            if i < bytes.len() && bytes[i] != b'>' && bytes[i] != b'/' {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some(&quote) = bytes.get(i) else {
            break;
        };
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        i += 1;
        let value_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let value = decode_basic_entities(&tag[value_start..i]);
        if i < bytes.len() {
            i += 1;
        }
        attrs.push((name, value));
    }
    attrs
}

fn scan_text_strings(text: &str, info: &mut ManifestInfo) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some(&quote) = bytes.get(i)
                && (quote == b'"' || quote == b'\'')
            {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let value = decode_basic_entities(&text[start..i]);
                if !value.is_empty() {
                    info.strings_total = info.strings_total.saturating_add(1);
                    if info.strings.len() < MAX_MANIFEST_STRINGS {
                        info.strings.push(value);
                    } else {
                        info.truncated = true;
                    }
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }
}

fn parse_text_manifest(data: &[u8], info: &mut ManifestInfo) {
    let text = String::from_utf8_lossy(data);
    if let Some((start, end)) = find_manifest_tag(&text) {
        for (name, value) in parse_tag_attrs(&text[start..end]) {
            let local = name.rsplit(':').next().unwrap_or(&name);
            let Some(value) = clean_manifest_value(&value) else {
                continue;
            };
            match local {
                "package" if info.package.is_none() => info.package = Some(value),
                "versionCode" if info.version_code.is_none() => info.version_code = Some(value),
                "versionName" if info.version_name.is_none() => info.version_name = Some(value),
                _ => {}
            }
        }
    } else {
        info.note = Some("no <manifest> element found".to_string());
    }
    scan_text_strings(&text, info);
}

struct StringPool {
    entries: Vec<Option<String>>,
    total: usize,
    truncated: bool,
}

fn read_len8(data: &[u8], pos: &mut usize, end: usize) -> Option<usize> {
    if *pos >= end {
        return None;
    }
    let b0 = *data.get(*pos)?;
    *pos += 1;
    if b0 & 0x80 != 0 {
        if *pos >= end {
            return None;
        }
        let b1 = *data.get(*pos)?;
        *pos += 1;
        Some(((b0 & 0x7f) as usize) << 8 | b1 as usize)
    } else {
        Some(b0 as usize)
    }
}

fn decode_pool_utf8(data: &[u8], start: usize, end: usize) -> Option<String> {
    let mut pos = start;
    let _utf16_len = read_len8(data, &mut pos, end)?;
    let byte_len = read_len8(data, &mut pos, end)?;
    if byte_len > MAX_MANIFEST_STRING_LEN {
        return None;
    }
    let str_end = pos.checked_add(byte_len)?;
    if str_end > end {
        return None;
    }
    Some(String::from_utf8_lossy(data.get(pos..str_end)?).into_owned())
}

fn decode_pool_utf16(data: &[u8], start: usize, end: usize) -> Option<String> {
    let mut pos = start;
    let u0 = le_u16(data, pos)?;
    pos += 2;
    let units = if u0 & 0x8000 != 0 {
        let u1 = le_u16(data, pos)?;
        pos += 2;
        (((u0 & 0x7fff) as usize) << 16) | u1 as usize
    } else {
        u0 as usize
    };
    if units > MAX_MANIFEST_STRING_LEN / 2 {
        return None;
    }
    let byte_len = units.checked_mul(2)?;
    let str_end = pos.checked_add(byte_len)?;
    if str_end > end {
        return None;
    }
    let mut code_units = Vec::with_capacity(units);
    for i in 0..units {
        code_units.push(le_u16(data, pos + 2 * i)?);
    }
    Some(String::from_utf16_lossy(&code_units))
}

fn parse_string_pool(data: &[u8], pos: usize, hsize: usize, csize: usize) -> Option<StringPool> {
    if hsize < 28 || csize < hsize {
        return None;
    }
    let chunk_end = pos.checked_add(csize)?;
    if chunk_end > data.len() {
        return None;
    }
    let count = le_u32(data, pos + 8)? as usize;
    let flags = le_u32(data, pos + 16)?;
    let strings_start = le_u32(data, pos + 20)? as usize;
    let table_bytes = count.checked_mul(4)?;
    if hsize.checked_add(table_bytes)? > csize {
        return None;
    }
    let strings_base = pos.checked_add(strings_start)?;
    if strings_base > chunk_end {
        return None;
    }
    let utf8 = flags & UTF8_FLAG != 0;
    let parse_count = count.min(MAX_MANIFEST_STRINGS);
    let truncated = count > parse_count;
    let mut entries = Vec::with_capacity(parse_count);
    for i in 0..parse_count {
        let Some(offset) = le_u32(data, pos + hsize + i * 4) else {
            break;
        };
        let Some(abs) = strings_base.checked_add(offset as usize) else {
            entries.push(None);
            continue;
        };
        if abs >= chunk_end {
            entries.push(None);
            continue;
        }
        let decoded = if utf8 {
            decode_pool_utf8(data, abs, chunk_end)
        } else {
            decode_pool_utf16(data, abs, chunk_end)
        };
        entries.push(decoded);
    }
    Some(StringPool {
        entries,
        total: count,
        truncated,
    })
}

fn pool_str<'a>(pool: &'a [Option<String>], idx: u32) -> Option<&'a str> {
    if idx == NO_INDEX {
        return None;
    }
    pool.get(idx as usize).and_then(|s| s.as_deref())
}

fn attr_value(data: &[u8], off: usize, pool: &[Option<String>]) -> Option<String> {
    let raw_idx = le_u32(data, off + 8)?;
    if raw_idx != NO_INDEX
        && let Some(Some(s)) = pool.get(raw_idx as usize)
    {
        return Some(s.clone());
    }
    let dtype = *data.get(off + 15)?;
    let value = le_u32(data, off + 16)?;
    match dtype {
        TYPE_STRING => pool.get(value as usize).and_then(|s| s.clone()),
        TYPE_INT_DEC => Some((value as i32).to_string()),
        TYPE_INT_HEX => Some(format!("0x{value:x}")),
        TYPE_INT_BOOLEAN => Some(if value != 0 { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn parse_manifest_start_element(
    data: &[u8],
    pos: usize,
    hsize: usize,
    csize: usize,
    pool: &[Option<String>],
    info: &mut ManifestInfo,
) {
    if hsize < 36 || csize < hsize {
        info.note = Some("malformed start-element header".to_string());
        return;
    }
    let Some(chunk_end) = pos.checked_add(csize) else {
        return;
    };
    if chunk_end > data.len() {
        return;
    }
    let Some(name) = le_u32(data, pos + 20).and_then(|idx| pool_str(pool, idx)) else {
        return;
    };
    if name != "manifest" {
        return;
    }
    let (Some(attr_start), Some(attr_size), Some(attr_count)) = (
        le_u16(data, pos + 24).map(|v| v as usize),
        le_u16(data, pos + 26).map(|v| v as usize),
        le_u16(data, pos + 28).map(|v| v as usize),
    ) else {
        return;
    };
    if attr_count > MAX_MANIFEST_ATTRS {
        info.note = Some(format!(
            "manifest attribute count {attr_count} exceeds cap {MAX_MANIFEST_ATTRS}"
        ));
        return;
    }
    if attr_count == 0 {
        return;
    }
    if attr_size < 20 || attr_start < 20 {
        info.note = Some("malformed manifest attribute table".to_string());
        return;
    }
    let Some(attrs_base) = pos.checked_add(16).and_then(|p| p.checked_add(attr_start)) else {
        return;
    };
    let Some(attrs_end) = attr_count
        .checked_mul(attr_size)
        .and_then(|len| attrs_base.checked_add(len))
    else {
        return;
    };
    if attrs_end > chunk_end {
        info.note = Some("manifest attributes overrun start-element chunk".to_string());
        return;
    }
    for i in 0..attr_count {
        let off = attrs_base + i * attr_size;
        let ns_idx = le_u32(data, off).unwrap_or(NO_INDEX);
        let attr_name_idx = le_u32(data, off + 4).unwrap_or(NO_INDEX);
        let Some(attr_name) = pool_str(pool, attr_name_idx) else {
            continue;
        };
        let local = attr_name.rsplit(':').next().unwrap_or(attr_name);
        let ns = pool_str(pool, ns_idx).unwrap_or("");
        let android_ns = ns.is_empty() || ns.contains("android");
        let Some(value) = attr_value(data, off, pool).and_then(|v| clean_manifest_value(&v)) else {
            continue;
        };
        match local {
            "package" if ns.is_empty() && info.package.is_none() => info.package = Some(value),
            "versionCode" if android_ns && info.version_code.is_none() => {
                info.version_code = Some(value);
            }
            "versionName" if android_ns && info.version_name.is_none() => {
                info.version_name = Some(value);
            }
            _ => {}
        }
    }
}

fn parse_binary_axml(data: &[u8], info: &mut ManifestInfo) {
    let (Some(root_hsize), Some(root_size)) = (
        le_u16(data, 2).map(|v| v as usize),
        le_u32(data, 4).map(|v| v as usize),
    ) else {
        return;
    };
    if root_hsize < 8 || root_hsize > data.len() {
        info.note = Some("truncated AXML header".to_string());
        return;
    }
    let root_end = root_size.min(data.len());
    if root_size > data.len() {
        info.note = Some("truncated AXML payload".to_string());
    }
    if root_size < root_hsize || root_hsize > root_end {
        info.note = Some("malformed AXML root chunk".to_string());
        return;
    }
    let mut pool: Option<StringPool> = None;
    let mut pos = root_hsize;
    while pos.checked_add(8).is_some_and(|end| end <= root_end) {
        let (Some(ctype), Some(hsize), Some(csize)) = (
            le_u16(data, pos),
            le_u16(data, pos + 2).map(|v| v as usize),
            le_u32(data, pos + 4).map(|v| v as usize),
        ) else {
            break;
        };
        if csize < 8 || hsize < 8 || hsize > csize {
            info.note = Some("malformed AXML chunk header".to_string());
            break;
        }
        let Some(end) = pos.checked_add(csize) else {
            break;
        };
        if end > root_end {
            info.note = Some("truncated AXML chunk".to_string());
            break;
        }
        match ctype {
            RES_STRING_POOL_TYPE if pool.is_none() => {
                match parse_string_pool(data, pos, hsize, csize) {
                    Some(parsed) => {
                        info.strings_total = parsed.total;
                        info.truncated = parsed.truncated;
                        info.strings = parsed
                            .entries
                            .iter()
                            .filter_map(|s| s.clone())
                            .take(MAX_REPORTED_MANIFEST_STRINGS)
                            .collect();
                        pool = Some(parsed);
                    }
                    None => info.note = Some("malformed AXML string pool".to_string()),
                }
            }
            RES_XML_START_ELEMENT_TYPE => {
                if let Some(parsed_pool) = &pool {
                    parse_manifest_start_element(
                        data,
                        pos,
                        hsize,
                        csize,
                        &parsed_pool.entries,
                        info,
                    );
                } else if info.note.is_none() {
                    info.note = Some("AXML start element precedes string pool".to_string());
                }
                break;
            }
            _ => {}
        }
        pos = end;
    }
}

fn parse_manifest(data: &[u8]) -> ManifestInfo {
    if is_binary_axml(data) {
        let mut info = ManifestInfo {
            binary: true,
            ..Default::default()
        };
        parse_binary_axml(data, &mut info);
        info
    } else if is_text_xml(data) {
        let mut info = ManifestInfo {
            text: true,
            ..Default::default()
        };
        parse_text_manifest(data, &mut info);
        info
    } else {
        ManifestInfo {
            note: Some("unrecognised manifest format (not text XML or binary AXML)".to_string()),
            ..Default::default()
        }
    }
}

fn short_report_string(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    for ch in chars.by_ref().take(60) {
        match ch {
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push('?'),
            c => out.push(c),
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    format!("\"{out}\"")
}

fn report_manifest(db: &mut Database, info: &ManifestInfo, byte_len: usize) {
    let kind = if info.binary {
        "binary AXML"
    } else if info.text {
        "text XML"
    } else {
        "unrecognised format"
    };
    let mut parts = Vec::new();
    if let Some(package) = &info.package {
        parts.push(format!("package={package}"));
    }
    if let Some(code) = &info.version_code {
        parts.push(format!("versionCode={code}"));
    }
    if let Some(name) = &info.version_name {
        parts.push(format!("versionName={name}"));
    }
    let attrs = if parts.is_empty() {
        "package/version attributes not found".to_string()
    } else {
        parts.join(" ")
    };
    let mut line = format!(
        "[APK] manifest: {kind} ({byte_len} bytes, {} strings); {attrs}",
        info.strings_total
    );
    if info.truncated {
        line.push_str(" (strings truncated at cap)");
    }
    if let Some(note) = &info.note {
        line.push_str(&format!("; {note}"));
    }
    db.load_messages.push(line);
    if !info.strings.is_empty() {
        let shown: Vec<String> = info
            .strings
            .iter()
            .take(MAX_REPORTED_MANIFEST_STRINGS)
            .map(|s| short_report_string(s))
            .collect();
        let more = info.strings_total.saturating_sub(shown.len());
        let suffix = if more > 0 {
            format!(", ... (+{more} more)")
        } else {
            String::new()
        };
        db.load_messages.push(format!(
            "[APK] manifest strings: {}{suffix}",
            shown.join(", ")
        ));
    }
}

fn rebase_function(func: &mut Function, base: u64) {
    func.addr = func.addr.saturating_add(base);
    func.end = func.end.saturating_add(base);
    for ins in &mut func.instructions {
        ins.addr = ins.addr.saturating_add(base);
        if let Some(target) = ins.target {
            let new_target = target.saturating_add(base);
            let old_text = format!("0x{target:X}");
            let new_text = format!("0x{new_target:X}");
            if let Some(prefix) = ins.operands.strip_suffix(&old_text) {
                ins.operands = format!("{prefix}{new_text}");
            }
            ins.target = Some(new_target);
        }
        if let Some(rip) = ins.rip_target {
            ins.rip_target = Some(rip.saturating_add(base));
        }
    }
}

fn merge_dex_database(
    db: &mut Database,
    mut dex_db: Database,
    entry_name: &str,
    base: u64,
    file_offset: u64,
) -> (usize, usize) {
    let funcs = dex_db.functions.len();
    let strings = dex_db.strings.len();
    for mut seg in dex_db.segments.drain(..) {
        seg.addr = seg.addr.saturating_add(base);
        seg.file_offset = seg.file_offset.saturating_add(file_offset);
        seg.name = if seg.name.is_empty() {
            entry_name.to_string()
        } else {
            format!("{entry_name}:{}", seg.name)
        };
        db.segments.push(seg);
    }
    for mut func in dex_db.functions.drain(..) {
        rebase_function(&mut func, base);
        db.functions.push(func);
    }
    for mut data_str in dex_db.strings.drain(..) {
        data_str.addr = data_str.addr.saturating_add(base);
        let duplicate = db
            .strings
            .iter()
            .any(|s| s.addr == data_str.addr && s.text == data_str.text);
        if !duplicate {
            db.strings.push(data_str);
        }
    }
    for local_type in dex_db.local_types.drain(..) {
        if !db.local_types.iter().any(|t| t.name == local_type.name) {
            db.local_types.push(local_type);
        }
    }
    for msg in dex_db.load_messages.drain(..) {
        db.load_messages.push(format!("[APK:{entry_name}] {msg}"));
    }
    (funcs, strings)
}

impl BinaryFormat for ApkLoader {
    fn id(&self) -> &'static str {
        "apk"
    }

    fn name(&self) -> &'static str {
        "Android Package (APK)"
    }

    fn detect(&self, bytes: &[u8]) -> bool {
        detect_apk(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if !is_zip_magic(bytes) {
            return Err("[APK] not a ZIP archive (missing PK signature)".to_string());
        }
        let eocd = zip::find_eocd(bytes).map_err(|e| format!("[APK] {e}"))?;
        let entries = zip::central_entries(bytes, &eocd).map_err(|e| format!("[APK] {e}"))?;
        let manifest_entry = entries.iter().find(|e| is_manifest_entry_name(&e.name));
        let mut dex_entries: Vec<&zip::CentralEntry<'_>> = entries
            .iter()
            .filter(|e| is_dex_entry_name(&e.name))
            .collect();
        dex_entries.sort_by_key(|e| dex_sort_key(&e.name));
        let extra_dex = dex_entries.len().saturating_sub(MAX_DEX_FILES);
        dex_entries.truncate(MAX_DEX_FILES);
        let extension_apk = is_apk_path(path.as_deref());
        if manifest_entry.is_none() && dex_entries.is_empty() && !extension_apk {
            return Err(
                "[APK] not an Android package (no AndroidManifest.xml or classes*.dex)".to_string(),
            );
        }
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "application.apk".to_string());
        let mut db = Database::new(&title, "Dalvik");
        db.path = path;
        db.isa = "dalvik".to_string();
        db.format = "apk".to_string();
        db.calling_convention = Some("Dalvik register machine".to_string());

        if extra_dex > 0 {
            db.load_messages.push(format!(
                "[APK] {extra_dex} classes*.dex entr{} beyond cap {MAX_DEX_FILES} skipped",
                if extra_dex == 1 { "y" } else { "ies" }
            ));
        }
        db.load_messages.push(format!(
            "[APK] Android package: {} DEX entr{}, manifest {}",
            dex_entries.len(),
            if dex_entries.len() == 1 { "y" } else { "ies" },
            if manifest_entry.is_some() {
                "present"
            } else {
                "absent"
            }
        ));

        if let Some(entry) = manifest_entry {
            match read_apk_entry(bytes, entry, MAX_MANIFEST_BYTES) {
                Ok(data) => {
                    let info = parse_manifest(&data);
                    report_manifest(&mut db, &info, data.len());
                }
                Err(e) => db
                    .load_messages
                    .push(format!("[APK] AndroidManifest.xml: not extracted: {e}")),
            }
        }

        let mut loaded_dex = 0usize;
        let mut total_functions = 0usize;
        let mut total_strings = 0usize;
        let mut total_dex_bytes = 0usize;
        for (index, entry) in dex_entries.iter().enumerate() {
            let remaining = MAX_TOTAL_DEX_BYTES.saturating_sub(total_dex_bytes);
            if remaining == 0 {
                db.load_messages.push(format!(
                    "[APK] {}: skipped: cumulative DEX cap {MAX_TOTAL_DEX_BYTES} bytes reached",
                    entry.name
                ));
                continue;
            }
            let cap = MAX_DEX_BYTES.min(remaining);
            let range = match zip::entry_data_range(bytes, entry) {
                Ok(range) => range,
                Err(e) => {
                    db.load_messages
                        .push(format!("[APK] {}: not extracted: {e}", entry.name));
                    continue;
                }
            };
            let file_offset = range.start as u64;
            let data = match read_apk_entry(bytes, entry, cap) {
                Ok(data) => data,
                Err(e) => {
                    db.load_messages
                        .push(format!("[APK] {}: not extracted: {e}", entry.name));
                    continue;
                }
            };
            total_dex_bytes = total_dex_bytes.saturating_add(data.len());
            let dex_db = match DexLoader.load(&data, None) {
                Ok(db) => db,
                Err(e) => {
                    db.load_messages
                        .push(format!("[APK] {}: failed to parse DEX: {e}", entry.name));
                    continue;
                }
            };
            let base = index as u64 * DEX_ADDR_STRIDE;
            let (funcs, strings) =
                merge_dex_database(&mut db, dex_db, &entry.name, base, file_offset);
            total_functions += funcs;
            total_strings += strings;
            loaded_dex += 1;
        }
        if loaded_dex == 0 && dex_entries.is_empty() {
            db.load_messages
                .push("[APK] no classes*.dex entries found".to_string());
        }
        db.load_messages.push(format!(
            "[APK] loaded {loaded_dex}/{} DEX entr{}, {total_functions} method(s), {total_strings} string(s)",
            dex_entries.len(),
            if dex_entries.len() == 1 { "y" } else { "ies" }
        ));
        Ok(db)
    }
}
