//! Shared ZIP container primitives (PKWARE APPNOTE.TXT), used by the
//! Java/JAR loader and the WinZip/PKWARE SFX extractor.
//!
//! The parser is bounded and checked: no `* 46` or `+ size` can wrap,
//! the end-of-central-directory (EOCD) comment must terminate exactly
//! at EOF, and Zip64 / multi-disk archives are reported as unsupported
//! instead of being misread.

/// Backward search window for the EOCD record: 22-byte fixed record
/// plus the maximum 65535-byte comment, rounded up.
pub const MAX_EOCD_SEARCH: usize = 66 * 1024;
pub const MAX_CENTRAL_DIR_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 4096;

pub const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
pub const CD_SIG: &[u8; 4] = b"PK\x01\x02";
pub const LFH_SIG: &[u8; 4] = b"PK\x03\x04";

/// ZIP64 sentinel values in 16/32-bit EOCD and central-directory fields.
pub const ZIP64_U16: u16 = 0xFFFF;
pub const ZIP64_U32: u32 = 0xFFFF_FFFF;

fn u16le(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0)
}

fn u32le(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct Eocd {
    pub offset: usize,
    /// Actual offset of the central directory in the input bytes.
    pub cd_offset: usize,
    pub cd_size: usize,
    pub entries: usize,
    /// Offset added to central/local offsets for SFX overlays whose ZIP
    /// offsets are measured from the start of the appended archive.
    pub zip_base: usize,
    pub comment: String,
}

/// Find the EOCD by scanning backwards from EOF, requiring its comment
/// to end exactly at EOF (so an embedded EOCD inside file data cannot
/// shadow the real one).
pub fn find_eocd(bytes: &[u8]) -> Result<Eocd, String> {
    if bytes.len() < 22 {
        return Err("ZIP: file too short for an EOCD record".to_string());
    }
    let floor = bytes.len().saturating_sub(MAX_EOCD_SEARCH);
    let mut pos = bytes.len() - 22;
    loop {
        if bytes[pos..].starts_with(EOCD_SIG) {
            let comment_len = u16le(bytes, pos + 20) as usize;
            if pos.checked_add(22).and_then(|e| e.checked_add(comment_len)) == Some(bytes.len()) {
                return parse_eocd(bytes, pos);
            }
        }
        if pos == floor {
            break;
        }
        pos -= 1;
    }
    Err("ZIP: no end-of-central-directory record at end of file".to_string())
}

fn parse_eocd(bytes: &[u8], pos: usize) -> Result<Eocd, String> {
    let disk = u16le(bytes, pos + 4);
    let cd_disk = u16le(bytes, pos + 6);
    let on_disk = u16le(bytes, pos + 8);
    let total = u16le(bytes, pos + 10);
    let cd_size = u32le(bytes, pos + 12);
    let cd_off = u32le(bytes, pos + 16);
    let comment_len = u16le(bytes, pos + 20) as usize;
    if total == ZIP64_U16 || cd_size == ZIP64_U32 || cd_off == ZIP64_U32 {
        return Err("ZIP64 archive is not supported".to_string());
    }
    if disk != 0 || cd_disk != 0 {
        return Err("multi-disk ZIP archive is not supported".to_string());
    }
    if on_disk != total {
        return Err(format!(
            "ZIP EOCD entry count mismatch ({on_disk} on disk, {total} total)"
        ));
    }
    let total = usize::from(total);
    if total > MAX_ENTRIES {
        return Err(format!(
            "ZIP entry count {total} exceeds the cap of {MAX_ENTRIES}"
        ));
    }
    let cd_size = cd_size as usize;
    let cd_off = cd_off as usize;
    if cd_size > MAX_CENTRAL_DIR_BYTES {
        return Err(format!(
            "ZIP central directory size {cd_size} exceeds {MAX_CENTRAL_DIR_BYTES}-byte cap"
        ));
    }
    if total.checked_mul(46).is_none_or(|min| min > cd_size) {
        return Err("ZIP central directory too small for declared entries".to_string());
    }
    // Offsets may be relative to the whole file (plain ZIP, or an SFX
    // adjusted with `zip -A`), or relative to the appended ZIP overlay
    // (WinZip/PKWARE SFX), in which case the central directory ends
    // immediately before the EOCD.
    let direct = cd_off.checked_add(cd_size).is_some_and(|end| {
        end <= pos && (cd_size == 0 || bytes.get(cd_off..cd_off + 4) == Some(CD_SIG))
    });
    let (zip_base, cd_start) = if direct {
        (0usize, cd_off)
    } else {
        let start = pos
            .checked_sub(cd_size)
            .ok_or("ZIP central directory size exceeds EOCD offset")?;
        let base = start
            .checked_sub(cd_off)
            .ok_or("ZIP central directory offset exceeds archive prefix")?;
        if bytes.get(start..start + 4) != Some(CD_SIG) {
            return Err("ZIP central directory signature missing before EOCD".to_string());
        }
        (base, start)
    };
    let comment = String::from_utf8_lossy(&bytes[pos + 22..pos + 22 + comment_len]).into_owned();
    Ok(Eocd {
        offset: pos,
        cd_offset: cd_start,
        cd_size,
        entries: total,
        zip_base,
        comment,
    })
}

#[derive(Clone, Debug)]
pub struct CentralEntry<'a> {
    pub name: String,
    pub extra: &'a [u8],
    pub flags: u16,
    pub method: u16,
    pub crc32: u32,
    pub comp_size: usize,
    pub uncomp_size: usize,
    pub local_offset: usize,
}

/// Walk the central directory using the EOCD's exact entry count and
/// size. A bad signature or an out-of-bounds field is an error, never a
/// silent truncation.
pub fn central_entries<'a>(bytes: &'a [u8], eocd: &Eocd) -> Result<Vec<CentralEntry<'a>>, String> {
    let cd_end = eocd.cd_offset + eocd.cd_size;
    let mut p = eocd.cd_offset;
    let mut out = Vec::with_capacity(eocd.entries);
    for i in 0..eocd.entries {
        if p.checked_add(46).is_none_or(|end| end > cd_end) {
            return Err(format!("truncated ZIP central directory entry {i}"));
        }
        if !bytes[p..].starts_with(CD_SIG) {
            return Err(format!("bad ZIP central directory signature at offset {p}"));
        }
        let flags = u16le(bytes, p + 8);
        let method = u16le(bytes, p + 10);
        let crc32 = u32le(bytes, p + 16);
        let cs = u32le(bytes, p + 20);
        let us = u32le(bytes, p + 24);
        if cs == ZIP64_U32 || us == ZIP64_U32 {
            return Err("ZIP64 entry sizes are not supported".to_string());
        }
        let name_len = u16le(bytes, p + 28) as usize;
        let extra_len = u16le(bytes, p + 30) as usize;
        let comment_len = u16le(bytes, p + 32) as usize;
        let local_offset = (u32le(bytes, p + 42) as usize)
            .checked_add(eocd.zip_base)
            .ok_or("ZIP local header offset overflow")?;
        let name_end = p
            .checked_add(46)
            .and_then(|n| n.checked_add(name_len))
            .ok_or("ZIP central directory entry name overflow")?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or("ZIP central directory extra overflow")?;
        let next = extra_end
            .checked_add(comment_len)
            .ok_or("ZIP central directory comment overflow")?;
        if next > cd_end {
            return Err(format!(
                "ZIP central directory entry {i} overruns directory"
            ));
        }
        let name = String::from_utf8_lossy(&bytes[p + 46..name_end]).into_owned();
        out.push(CentralEntry {
            name,
            extra: &bytes[name_end..extra_end],
            flags,
            method,
            crc32,
            comp_size: cs as usize,
            uncomp_size: us as usize,
            local_offset,
        });
        p = next;
    }
    Ok(out)
}

/// Resolve a central-directory entry's local header (`PK\x03\x04`)
/// and return the byte range of its compressed payload.
pub fn entry_data_range(
    bytes: &[u8],
    entry: &CentralEntry<'_>,
) -> Result<std::ops::Range<usize>, String> {
    let loff = entry.local_offset;
    if loff.checked_add(30).is_none_or(|end| end > bytes.len())
        || !bytes[loff..].starts_with(LFH_SIG)
    {
        return Err("local file header missing or truncated".to_string());
    }
    let name_len = u16le(bytes, loff + 26) as usize;
    let extra_len = u16le(bytes, loff + 28) as usize;
    let start = loff
        .checked_add(30)
        .and_then(|s| s.checked_add(name_len))
        .and_then(|s| s.checked_add(extra_len))
        .ok_or("local file header length overflow")?;
    let end = start
        .checked_add(entry.comp_size)
        .ok_or("ZIP entry data range overflow")?;
    if end > bytes.len() {
        return Err("ZIP entry data out of bounds".to_string());
    }
    Ok(start..end)
}

/// True when an extra-field block carries the ZIP64 extended-information
/// header (0x0001).
pub fn has_zip64_extra(extra: &[u8]) -> bool {
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let id = u16le(extra, p);
        let len = u16le(extra, p + 2) as usize;
        if id == 0x0001 {
            return true;
        }
        match p.checked_add(4).and_then(|q| q.checked_add(len)) {
            Some(next) if next <= extra.len() => p = next,
            _ => break,
        }
    }
    false
}

/// Reject entry names that cannot be safely interpreted as a relative
/// path: absolute paths, drive prefixes, parent-directory traversal or
/// NUL/control characters.
pub fn is_unsafe_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') {
        return true;
    }
    if name.bytes().any(|b| b == 0 || b < 0x20) {
        return true;
    }
    let first = name.split(['/', '\\']).next().unwrap_or("");
    if first.len() >= 2 && first.as_bytes()[1] == b':' {
        return true;
    }
    name.split(['/', '\\']).any(|part| part == "..")
}
