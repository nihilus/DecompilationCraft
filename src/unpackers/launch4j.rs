//! Detection and bounded JAR recovery for Launch4j-wrapped Windows PE
//! executables.
//!
//! Layout and marker sources (verified against upstream Launch4j):
//! * `src/net/sf/launch4j/Builder.java` links a PE header/stub with `ld`,
//!   then `if (!c.isDontWrapJar())` appends the raw JAR file to the output
//!   executable with `new FileOutputStream(outfile, true)`.
//! * `head_src/head.h` defines `LAUNCH4j "Launch4j"` (compiled into the
//!   error title and used as the debug environment-variable name);
//!   `head_src/head.c` also contains `"launch4j.log"`, `"--l4j-debug"`
//!   and the `"--l4j-"` command-line prefix.
//! * `web/docs.html` documents the `<launch4jConfig>` XML configuration
//!   file with `<mainClass>` and `<jre>` elements, and `.l4j.ini` runtime
//!   options; `head_src/resource.h` / `RcBuilder.java` compile config
//!   values into numbered `RCDATA` resources (e.g. `WRAPPER = 17`,
//!   `MAIN_CLASS = 15`, `JAVA_MIN_VER = 2`).
//! * `chessgod101/Launch4j-Unpacker` (`MainFrm.pas`,
//!   `GetOffsetOfAppendedData`) and "Unpacking Launch4j 3.5" place the
//!   appended JAR directly after the last PE section's
//!   `PointerToRawData + SizeOfRawData`, starting with `PK\x03\x04`.
//!
//! Detection requires all of: a valid MZ/PE stub, a Launch4j-specific
//! string marker inside that stub, and a bounded appended ZIP/JAR whose
//! EOCD parses cleanly and which contains `META-INF/MANIFEST.MF`. A bare
//! `PK` overlay (generic SFX ZIP) is never called Launch4j.

use crate::formats::inflate::inflate_bounded_consumed;
use crate::formats::zip;
use crate::symbols::dwarf::crc32_ieee;

/// Cap on the appended JAR size (matches `sfx::MAX_TOTAL_BYTES`).
pub const MAX_JAR_BYTES: usize = 64 * 1024 * 1024;
/// Cap on the PE stub region searched for Launch4j markers.
pub const MAX_STUB_SCAN: usize = 4 * 1024 * 1024;
/// Maximum gap between the last PE section and the JAR local header
/// (alignment padding / configured offset).
pub const MAX_OVERLAY_GAP: usize = 64 * 1024;
/// Cap on the `META-INF/MANIFEST.MF` entry for `Main-Class` extraction.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Launch4j-specific strings, checked case-insensitively inside the PE
/// stub. Deliberately excludes generic Java words (`jre`, `mainClass`,
/// `L4J`) that would produce false positives on ordinary PE+JAR SFX.
const MARKERS: &[(&str, &[u8])] = &[
    ("<launch4jConfig>", b"<launch4jConfig"),
    ("Launch4j", b"Launch4j"),
    ("launch4j.log", b"launch4j.log"),
    ("--l4j-", b"--l4j-"),
    (".launch4j", b".launch4j"),
    (".l4j.ini", b".l4j.ini"),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch4jInfo {
    /// Launch4j-specific string found in the PE stub.
    pub marker: &'static str,
    /// File offset of the appended JAR's first local file header.
    pub jar_offset: usize,
    /// Length of the appended JAR (`bytes.len() - jar_offset`).
    pub jar_size: usize,
    /// `Main-Class` from the JAR's stored/deflated manifest, if present.
    pub manifest_main_class: Option<String>,
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

/// End of the PE image's raw data: maximum `PointerToRawData +
/// SizeOfRawData` over the section table, or the end of the section
/// table itself. Rejects truncated or malformed PE headers.
fn pe_raw_end(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let pe_off = u32le(bytes, 0x3c)? as usize;
    if !bytes
        .get(pe_off..pe_off.checked_add(4)?)?
        .starts_with(b"PE\0\0")
    {
        return None;
    }
    let coff = pe_off.checked_add(4)?;
    let nsects = usize::from(u16le(bytes, coff.checked_add(2)?)?);
    let opt_size = usize::from(u16le(bytes, coff.checked_add(16)?)?);
    if nsects == 0 || nsects > 96 || opt_size < 20 {
        return None;
    }
    let sect_off = coff.checked_add(20)?.checked_add(opt_size)?;
    let mut end = sect_off.checked_add(nsects.checked_mul(40)?)?;
    for i in 0..nsects {
        let s = bytes.get(sect_off + i * 40..sect_off + i * 40 + 40)?;
        let raw_size = u32le(s, 16)? as usize;
        let raw_ptr = u32le(s, 20)? as usize;
        if raw_size > 0 {
            end = end.max(raw_ptr.checked_add(raw_size)?);
        }
    }
    (end <= bytes.len()).then_some(end)
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
}

fn find_marker(bytes: &[u8], pe_end: usize) -> Option<&'static str> {
    let stub = bytes.get(..pe_end.min(MAX_STUB_SCAN))?;
    MARKERS
        .iter()
        .find(|(_, needle)| contains_ascii_ci(stub, needle))
        .map(|(label, _)| *label)
}

/// Locate the JAR's first local file header just past the PE image.
fn find_jar_offset(bytes: &[u8], pe_end: usize) -> Option<usize> {
    let window_end = pe_end
        .checked_add(MAX_OVERLAY_GAP)
        .unwrap_or(bytes.len())
        .min(bytes.len());
    let window = bytes.get(pe_end..window_end)?;
    let rel = window
        .windows(zip::LFH_SIG.len())
        .position(|w| w == zip::LFH_SIG)?;
    pe_end.checked_add(rel)
}

/// Decode one bounded ZIP entry (stored or deflated, CRC-checked).
fn read_entry(bytes: &[u8], entry: &zip::CentralEntry<'_>) -> Option<Vec<u8>> {
    if entry.flags & 1 != 0
        || entry.comp_size == u32::MAX as usize
        || entry.uncomp_size == u32::MAX as usize
        || zip::has_zip64_extra(entry.extra)
        || entry.uncomp_size > MAX_MANIFEST_BYTES
    {
        return None;
    }
    let range = zip::entry_data_range(bytes, entry).ok()?;
    let comp = &bytes[range];
    let data = match entry.method {
        0 => {
            if comp.len() != entry.uncomp_size {
                return None;
            }
            comp.to_vec()
        }
        8 => {
            let (data, consumed) = inflate_bounded_consumed(comp, Some(MAX_MANIFEST_BYTES)).ok()?;
            if consumed != comp.len() || data.len() != entry.uncomp_size {
                return None;
            }
            data
        }
        _ => return None,
    };
    (crc32_ieee(&data) == entry.crc32).then_some(data)
}

/// Parse `Main-Class:` from the manifest's main section, folding RFC 822
/// continuation lines. Returns `None` for missing, malformed or
/// non-UTF-8 values.
fn parse_main_class(manifest: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(manifest).ok()?;
    let mut value: Option<String> = None;
    let mut in_main_class = false;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') {
            if in_main_class && let Some(ref mut v) = value {
                v.push_str(line.trim());
            }
            continue;
        }
        in_main_class = false;
        let bytes = line.as_bytes();
        if bytes.len() >= 11 && bytes[..11].eq_ignore_ascii_case(b"Main-Class:") {
            value = Some(line[11..].trim().to_string());
            in_main_class = true;
        }
    }
    let class = value?;
    if class.is_empty() || class.len() > 1024 || class.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(class)
}

/// Identify a Launch4j PE wrapper with a valid appended JAR and manifest.
/// Returns `None` for ordinary PEs, non-PE files, generic SFX ZIPs and
/// truncated/corrupt overlays.
pub fn detect(bytes: &[u8]) -> Option<Launch4jInfo> {
    let pe_end = pe_raw_end(bytes)?;
    let marker = find_marker(bytes, pe_end)?;
    let jar_offset = find_jar_offset(bytes, pe_end)?;
    let jar_size = bytes.len().checked_sub(jar_offset)?;
    if jar_size < zip::EOCD_SIG.len() || jar_size > MAX_JAR_BYTES {
        return None;
    }
    let eocd = zip::find_eocd(bytes).ok()?;
    let entries = zip::central_entries(bytes, &eocd).ok()?;
    if eocd.offset < jar_offset || entries.iter().any(|e| e.local_offset < jar_offset) {
        return None;
    }
    let manifest = entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case("META-INF/MANIFEST.MF"))?;
    let main_class = read_entry(bytes, manifest).and_then(|data| parse_main_class(&data));
    Some(Launch4jInfo {
        marker,
        jar_offset,
        jar_size,
        manifest_main_class: main_class,
    })
}

/// Return the raw embedded JAR bytes `[jar_offset .. jar_offset +
/// jar_size]`, bounded by `cap` and `MAX_JAR_BYTES` and validated against
/// the EOCD and central directory.
pub fn extract_jar(bytes: &[u8], info: &Launch4jInfo, cap: usize) -> Result<Vec<u8>, String> {
    let end = info
        .jar_offset
        .checked_add(info.jar_size)
        .ok_or_else(|| "launch4j: JAR offset + size overflow".to_string())?;
    if end > bytes.len() {
        return Err(format!(
            "launch4j: JAR range 0x{:x}..0x{:x} exceeds input size {}",
            info.jar_offset,
            end,
            bytes.len()
        ));
    }
    let limit = cap.min(MAX_JAR_BYTES);
    if info.jar_size > limit {
        return Err(format!(
            "launch4j: JAR size {} exceeds {limit}-byte cap",
            info.jar_size
        ));
    }
    let jar = &bytes[info.jar_offset..end];
    if !jar.starts_with(zip::LFH_SIG) {
        return Err("launch4j: no ZIP local file header at JAR offset".to_string());
    }
    let eocd = zip::find_eocd(bytes).map_err(|e| format!("launch4j: {e}"))?;
    if eocd
        .offset
        .checked_add(22)
        .is_none_or(|eocd_end| eocd_end > end)
    {
        return Err("launch4j: ZIP EOCD lies outside the declared JAR range".to_string());
    }
    let entries = zip::central_entries(bytes, &eocd).map_err(|e| format!("launch4j: {}", e))?;
    if entries.iter().any(|e| e.local_offset < info.jar_offset) {
        return Err(
            "launch4j: ZIP central directory references data before JAR offset".to_string(),
        );
    }
    Ok(jar.to_vec())
}
