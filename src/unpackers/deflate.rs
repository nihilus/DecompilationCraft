//! Bounded DEFLATE-family decompression layer (gzip, zlib, raw
//! DEFLATE) for payloads wrapped around or inside a binary.
//!
//! Uses the in-tree RFC 1951 decoder (`crate::formats::inflate`) with
//! an output cap (`MAX_DEFLATE_OUT`) so a compressed bomb fails early
//! instead of exhausting memory. Detection is deliberately strict:
//! gzip and zlib validate their RFC 1952 / RFC 1950 headers and
//! trailers; raw DEFLATE is claimed only on a `.deflate`/`.raw`/`.dfl`
//! path hint, or when a bounded trial inflate produces a recognised
//! binary container header.

use crate::formats::inflate::inflate_bounded_consumed;
use std::path::Path;

/// Hard cap on unpacked bytes for any one input.
pub const MAX_DEFLATE_OUT: usize = 32 * 1024 * 1024;

/// Upper bound on the input size considered for a heuristic raw
/// DEFLATE probe in `detect`.
const RAW_PROBE_MAX_IN: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeflateKind {
    Gzip,
    Zlib,
    Raw,
}

impl DeflateKind {
    pub fn label(self) -> &'static str {
        match self {
            DeflateKind::Gzip => "gzip (RFC 1952)",
            DeflateKind::Zlib => "zlib (RFC 1950)",
            DeflateKind::Raw => "raw DEFLATE (RFC 1951)",
        }
    }
}

fn le16(bytes: &[u8], off: usize) -> Result<u16, String> {
    let s = bytes
        .get(off..off + 2)
        .ok_or_else(|| "deflate: truncated input".to_string())?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let s = bytes
        .get(off..off + 4)
        .ok_or_else(|| "deflate: truncated input".to_string())?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn crc32_table() -> &'static [u32; 256] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xedb8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    })
}

/// Standard CRC-32 (IEEE 802.3 / RFC 1952). `crc` is a previous
/// CRC-32 result (already inverted), or 0 for a fresh stream.
fn crc32(data: &[u8], crc: u32) -> u32 {
    let table = crc32_table();
    let mut state = !crc;
    for &b in data {
        state = table[((state ^ u32::from(b)) & 0xff) as usize] ^ (state >> 8);
    }
    !state
}

pub(crate) fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut a = 1u32;
    let mut b = 0u32;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

fn valid_deflate_start(b: u8) -> bool {
    // BFINAL is bit 0; BTYPE is bits 1..2; BTYPE=3 is reserved.
    ((b >> 1) & 3) != 3
}

fn is_raw_hint(path: Option<&Path>) -> bool {
    path.and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .is_some_and(|e| {
            e.eq_ignore_ascii_case("deflate")
                || e.eq_ignore_ascii_case("raw")
                || e.eq_ignore_ascii_case("dfl")
        })
}

/// Container magics accepted as evidence of a genuine raw-DEFLATE
/// payload during heuristic detection.
fn looks_like_binary(data: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"MZ",
        b"\x7fELF",
        b"PK\x03\x04",
        b"\x89PNG\r\n\x1a\n",
        b"\x1f\x8b\x08",
        b"\xfd7zXZ\0",
        b"7z\xbc\xaf\x27\x1c",
        b"\xca\xfe\xba\xbe",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\x00asm",
        b"\x7fFBC",
        b"\x04\x22\x4d\x18",
    ];
    MAGICS.iter().any(|m| data.starts_with(m))
}

/// Detect a DEFLATE-family stream. UPX detection runs before this in
/// `formats::load_inner`, so an already-unpacked UPX image is not
/// re-examined here.
pub fn detect(bytes: &[u8], path: Option<&Path>) -> Option<DeflateKind> {
    if bytes.len() >= 18 && bytes[0] == 0x1f && bytes[1] == 0x8b && bytes[2] == 8 {
        let flg = bytes[3];
        if flg & 0xe0 == 0 && valid_deflate_start(bytes[10]) {
            return Some(DeflateKind::Gzip);
        }
    }
    if bytes.len() >= 8 {
        let (cmf, flg) = (bytes[0], bytes[1]);
        if cmf & 0x0f == 8
            && cmf >> 4 <= 7
            && flg & 0x20 == 0
            && (u32::from(cmf) << 8 | u32::from(flg)) % 31 == 0
            && valid_deflate_start(bytes[2])
        {
            return Some(DeflateKind::Zlib);
        }
    }
    if bytes.len() >= 8 && valid_deflate_start(bytes[0]) {
        if is_raw_hint(path) {
            return Some(DeflateKind::Raw);
        }
        if bytes.len() <= RAW_PROBE_MAX_IN {
            if let Ok((out, _)) = inflate_bounded_consumed(bytes, Some(MAX_DEFLATE_OUT)) {
                if out.len() >= 16 && looks_like_binary(&out) {
                    return Some(DeflateKind::Raw);
                }
            }
        }
    }
    None
}

/// Parse an RFC 1952 gzip member header and return the offset of its
/// DEFLATE body. Supports FEXTRA, FNAME, FCOMMENT and FHCRC.
fn parse_gzip_header(bytes: &[u8], start: usize) -> Result<usize, String> {
    if bytes.get(start..start + 10).is_none() {
        return Err("gzip: truncated header".into());
    }
    if bytes[start] != 0x1f || bytes[start + 1] != 0x8b {
        return Err("gzip: bad magic".into());
    }
    if bytes[start + 2] != 8 {
        return Err(format!("gzip: unsupported method {}", bytes[start + 2]));
    }
    let flg = bytes[start + 3];
    if flg & 0xe0 != 0 {
        return Err("gzip: reserved header flags set".into());
    }
    let header_end = start + 10;
    let mut p = header_end;
    if flg & 0x04 != 0 {
        let xlen = usize::from(le16(bytes, p)?);
        p = p
            .checked_add(2)
            .and_then(|q| q.checked_add(xlen))
            .filter(|&q| q <= bytes.len())
            .ok_or("gzip: truncated FEXTRA")?;
    }
    for (bit, what) in [(0x08, "FNAME"), (0x10, "FCOMMENT")] {
        if flg & bit != 0 {
            let rest = bytes
                .get(p..)
                .ok_or_else(|| format!("gzip: truncated {what}"))?;
            let nul = rest
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| format!("gzip: unterminated {what}"))?;
            p += nul + 1;
        }
    }
    if flg & 0x02 != 0 {
        let want = u32::from(le16(bytes, p)?);
        if crc32(&bytes[start..p], 0) as u16 != want as u16 {
            return Err("gzip: FHCRC mismatch".into());
        }
        p += 2;
    }
    Ok(p)
}

fn unpack_gzip(bytes: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut members = 0usize;
    while pos < bytes.len() && bytes[pos..].iter().any(|&b| b != 0) {
        let body = parse_gzip_header(bytes, pos)?;
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            return Err(format!("gzip: output exceeds {cap}-byte cap"));
        }
        let (chunk, consumed) = inflate_bounded_consumed(&bytes[body..], Some(remaining))
            .map_err(|e| format!("gzip: {e}"))?;
        let trailer = body
            .checked_add(consumed)
            .and_then(|q| q.checked_add(8))
            .filter(|&q| q <= bytes.len())
            .ok_or("gzip: truncated trailer")?;
        let want_crc = le32(bytes, body + consumed)?;
        let want_size = le32(bytes, body + consumed + 4)?;
        if crc32(&chunk, 0) != want_crc {
            return Err("gzip: CRC32 mismatch".into());
        }
        if chunk.len() as u64 != u64::from(want_size) {
            return Err("gzip: ISIZE mismatch".into());
        }
        out.extend_from_slice(&chunk);
        pos = trailer;
        members += 1;
        if members > 1024 {
            return Err("gzip: too many members".into());
        }
    }
    if members == 0 {
        return Err("gzip: no members".into());
    }
    Ok(out)
}

fn unpack_zlib(bytes: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    if bytes.len() < 6 {
        return Err("zlib: truncated input".into());
    }
    let (cmf, flg) = (bytes[0], bytes[1]);
    if cmf & 0x0f != 8
        || cmf >> 4 > 7
        || flg & 0x20 != 0
        || (u32::from(cmf) << 8 | u32::from(flg)) % 31 != 0
    {
        return Err("zlib: invalid header".into());
    }
    let (out, consumed) =
        inflate_bounded_consumed(&bytes[2..], Some(cap)).map_err(|e| format!("zlib: {e}"))?;
    let trailer = 2usize
        .checked_add(consumed)
        .and_then(|q| q.checked_add(4))
        .filter(|&q| q <= bytes.len())
        .ok_or("zlib: truncated Adler-32 trailer")?;
    let t = trailer - 4;
    let want = u32::from_be_bytes([bytes[t], bytes[t + 1], bytes[t + 2], bytes[t + 3]]);
    if adler32(&out) != want {
        return Err("zlib: Adler-32 mismatch".into());
    }
    Ok(out)
}

/// Unpack a DEFLATE-family stream with the 32 MiB output cap.
pub fn try_unpack(bytes: &[u8], path: Option<&Path>) -> Result<Vec<u8>, String> {
    match detect(bytes, path) {
        Some(DeflateKind::Gzip) => unpack_gzip(bytes, MAX_DEFLATE_OUT),
        Some(DeflateKind::Zlib) => unpack_zlib(bytes, MAX_DEFLATE_OUT),
        Some(DeflateKind::Raw) => inflate_bounded_consumed(bytes, Some(MAX_DEFLATE_OUT))
            .map(|(out, _)| out)
            .map_err(|e| format!("raw DEFLATE: {e}")),
        None => Err("deflate: no gzip/zlib/raw DEFLATE stream detected".into()),
    }
}
