//! Binary IDA `.sig` (LibMatch-style, FLIRT-compatible format) parser:
//! header + signature trie, flattened
//! to one [`SigPattern`] per leaf module.
//!
//! This module is pure `std`: no `crate::` types, no built-in
//! compression. Real `.sig` bodies are usually zlib-compressed
//! (`features & 0x10`); [`parse`] rejects those with
//! [`SigError::CompressedUnsupported`] instead of mis-parsing them.
//! [`parse_compressed`] takes a caller-supplied inflate function and
//! handles both shapes, so the crate's own inflater can be wired in
//! by the caller without this file depending on it.
//!
//! # Format as understood
//!
//! Confidence is high for the header, variable-length integers, edge
//! mask and leaf-flag layout: three independent public implementations
//! (lancelot-flirt, fast-flirt, angr) agree on them. The v10
//! `vint16` edge length rests on two of them. No real `.sig` sample was
//! available in this tree to run against IDA itself; the tree walk was
//! re-derived from the sources below and exercised here only on
//! synthetic buffers.
//!
//! Sources, in the order they were most relied on:
//!
//! - lancelot-flirt `flirt/src/sig/mod.rs` (williballenthin/lancelot):
//!   header field order, `vint16`/`vint32`, edge mask bit order, leaf
//!   parsing flags, tail-byte and reference sections.
//! - fast-flirt 0.2.2 `src/sig.rs` and `src/crc16.rs` (docs.rs): header
//!   offset table, the same leaf layout, count/depth caps, and CRC-16/X-25
//!   (`"123456789"` -> `0x906E`) over the `crc_len` bytes after the pattern.
//! - ReverseEngineering.wiki, "Format:FLIRT signature files (.pat, .sig)":
//!   header/`IDASGN`/compressed-bit summary, tree and leaf outline.
//! - angr `angr/analyses/flirt/{flirt_sig,flirt_utils,consts}.py`:
//!   cross-check. Where angr differs (always-`u8` edge length, `u8`
//!   tail/reference counts at v8+, mask payload masked with `0x3F`
//!   instead of `0x1F` — equivalent there since bit 5 is a prefix
//!   bit and therefore 0), this file follows lancelot + fast-flirt.
//! - Hex-Rays FLIRT docs (`docs.hex-rays.com/core/flirt`): high-level
//!   model only — patterns are the first bytes of a function with
//!   variant bytes masked, plus CRC, length and names.
//!
//! Layout (all header integers little-endian; all tree integers
//! big-endian variable-length):
//!
//! ```text
//! "IDASGN" | version u8 (5..=10) | arch u8 | file_types u32
//! os_types u16 | app_types u16 | features u16 (0x10 = zlib body)
//! old_n_functions u16 | crc16 u16 | ctype 12 bytes
//! library_name_len u8 | ctypes_crc16 u16
//! [v>=6] n_functions u32 | [v>=8] pattern_size u16 (else 32)
//! [v>=10] unknown u16 | library_name (library_name_len bytes)
//! then the tree (optionally zlib-inflated)
//! ```
//!
//! Tree: a node starts with a `vint16` child count. `0` means leaf.
//! Otherwise each child is an edge followed by a subtree. An edge is a
//! length (`u8`, or `vint16` at v10), a wildcard mask (`vint16` for
//! length < 16, `vint32` for length <= 32, two `vint32` above that;
//! most-significant bit is the first element, set bit = wildcard),
//! then the literal bytes of the non-wildcard elements. A leaf holds
//! CRC groups: `crc_len u8`, `crc16 u16` big-endian, then modules —
//! each `function_len` (a word: `vint16` before v9, `vint32` from v9),
//! one or more names (offset word, optional flags byte `< 0x20`, name
//! bytes `>= 0x20` up to the `< 0x20` parsing-flags terminator; flag
//! `0x01` = more names, `0x02` = tail bytes follow, `0x04` = references
//! follow, `0x08` = more modules with this CRC, `0x10` = more CRC
//! groups), then optional tail bytes and references. Tail/reference
//! counts are an implicit 1 before v8 and a word from v8. A reference
//! name is length-prefixed: a `0` length byte is the long-name escape
//! and a `vint16` length follows.
//!
//! # Using it with `libmatch::apply`
//!
//! `SigPattern` deliberately mirrors the `(bytes, mask)` shape rather
//! than depending on `crate::signatures::libmatch`, so this file compiles
//! standalone. Registration (owned by whoever wires this into
//! `signatures/mod.rs`) is a one-line `pub mod sigbin;` plus a
//! conversion for `libmatch::apply`, e.g.:
//!
//! ```text
//! let file = sigbin::parse(&bytes)?;
//! let mut sigs = Vec::new();
//! for p in &file.patterns {
//!     for name in std::iter::once(&p.name).chain(&p.aliases) {
//!         sigs.push(libmatch::LibMatchSignature {
//!             name: name.clone(),
//!             module: file.header.library_name.clone(),
//!             prototype: None,
//!             header: None,
//!             lang: libmatch::SignatureLang::default(),
//!             calling_convention: libmatch::SignatureConv::default(),
//!             pattern: p.bytes.iter().zip(&p.mask)
//!                 .map(|(b, m)| if *m == 0xFF {
//!                     libmatch::PatByte::Wild
//!                 } else {
//!                     libmatch::PatByte::Byte(*b)
//!                 }).collect(),
//!         });
//!     }
//! }
//! let msgs = libmatch::apply(db, &sigs);
//! ```
//!
//! Caveat: `LibMatchSignature` carries only pattern, module and names from
//! the binary `.sig`, so conversion drops the CRC16 window check,
//! `function_len`, tail bytes and
//! references, and matching degrades to the prefix test in
//! [`SigPattern::matches_prefix`]. [`SigPattern::matches_at`] keeps the
//! CRC check for callers that match themselves.

use std::fmt;

/// Header magic: `49 44 41 53 47 4E`.
pub const MAGIC: &[u8; 6] = b"IDASGN";
/// `features` bit: the tree body after the header is zlib-compressed.
pub const FEATURE_COMPRESSED: u16 = 0x10;
/// Every feature bit defined up to FLIRT v10; anything else is rejected.
pub const ALL_FEATURES: u16 = 0x3F;

/// Default cap on emitted leaf modules ([`SigPattern`] count).
pub const MAX_RECORDS: usize = 1 << 20;
/// Default cap on one accumulated pattern, root edge to leaf.
pub const MAX_PATTERN_LEN: usize = 1024;
/// Default cap on trie recursion depth.
pub const MAX_DEPTH: u32 = 512;
/// Default cap on a single name (public or referenced).
pub const MAX_NAME_LEN: usize = 4096;
/// Default cap on any wire-encoded count (children, tail bytes, refs).
pub const MAX_COUNT: u64 = 1 << 20;

/// Parsing limits for [`parse_with_limits`]; see the `MAX_*` constants
/// for the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_records: usize,
    pub max_pattern_len: usize,
    pub max_depth: u32,
    pub max_name_len: usize,
    pub max_count: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_records: MAX_RECORDS,
            max_pattern_len: MAX_PATTERN_LEN,
            max_depth: MAX_DEPTH,
            max_name_len: MAX_NAME_LEN,
            max_count: MAX_COUNT,
        }
    }
}

/// The fixed `.sig` header. `pattern_size` is already resolved to 32
/// for versions before v8.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigHeader {
    pub version: u8,
    pub arch: u8,
    pub file_types: u32,
    pub os_types: u16,
    pub app_types: u16,
    pub features: u16,
    pub old_n_functions: u16,
    pub crc16: u16,
    pub ctype: [u8; 12],
    pub ctypes_crc16: u16,
    /// v6+ only; `None` for v5.
    pub n_functions: Option<u32>,
    pub pattern_size: u16,
    /// v10 only.
    pub unknown_v10: Option<u16>,
    pub library_name: String,
}

impl SigHeader {
    pub fn is_compressed(&self) -> bool {
        self.features & FEATURE_COMPRESSED != 0
    }
}

/// One leaf module, flattened out of the trie: the accumulated pattern
/// from the root edge to the leaf, plus the module data stored there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigPattern {
    /// First public name, or the first name when the module has only
    /// local names (then `is_local` is true).
    pub name: String,
    /// Pattern bytes; wildcard positions hold 0.
    pub bytes: Vec<u8>,
    /// Parallel to `bytes`: `0xFF` = wildcard byte, `0x00` = literal.
    pub mask: Vec<u8>,
    /// Bytes after the pattern that `crc16` covers; 0 = no CRC window.
    pub crc_len: u8,
    pub crc16: u16,
    pub function_len: u64,
    /// Offset of `name` within the function (usually 0).
    pub name_offset: i64,
    /// Raw flags byte of `name` (bit `0x02` = local, `0x10` = negative
    /// offset); 0 when the file stores no flags byte for it.
    pub name_flags: u8,
    pub is_local: bool,
    /// Further public names of the same module, in file order.
    pub aliases: Vec<String>,
    /// `(offset, value)` discriminators; offsets are relative to the
    /// end of the CRC window (`pattern_size + crc_len`).
    pub tail_bytes: Vec<(u64, u8)>,
    /// `(offset, name)` references from wildcard positions.
    pub references: Vec<(u64, String)>,
}

impl SigPattern {
    /// Pattern length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Mask test only, at the start of `bytes` — the same test
    /// `libmatch::matches_at` performs after conversion.
    pub fn matches_prefix(&self, bytes: &[u8]) -> bool {
        self.bytes.len() <= bytes.len()
            && self
                .bytes
                .iter()
                .zip(&self.mask)
                .zip(bytes.iter())
                .all(|((b, m), at)| *m != 0 || b == at)
    }

    /// Prefix test plus, when `crc_len > 0`, the CRC-16/X-25 check
    /// over the `crc_len` bytes immediately after the pattern.
    /// Requires `bytes` to cover pattern + CRC window.
    pub fn matches_at(&self, bytes: &[u8]) -> bool {
        let crc_len = self.crc_len as usize;
        if bytes.len() < self.bytes.len() + crc_len || !self.matches_prefix(bytes) {
            return false;
        }
        crc_len == 0
            || crc16_x25(&bytes[self.bytes.len()..self.bytes.len() + crc_len]) == self.crc16
    }
}

/// A parsed `.sig` file: header plus every leaf module, in tree order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigFile {
    pub header: SigHeader,
    pub patterns: Vec<SigPattern>,
    /// Bytes after the end of the tree (normally 0; padding or junk).
    pub trailing_bytes: usize,
}

impl SigFile {
    pub fn library_name(&self) -> &str {
        &self.header.library_name
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigError {
    Truncated {
        offset: usize,
        needed: usize,
    },
    BadMagic {
        magic: [u8; 6],
    },
    UnsupportedVersion(u8),
    BadFeatures(u16),
    /// The body is zlib-compressed; inflate it (see module docs) and
    /// call `parse_tree`, or report it to the caller as unsupported.
    CompressedUnsupported,
    /// The caller-supplied inflate function failed on a compressed body.
    Inflate(String),
    InvalidUtf8 {
        offset: usize,
    },
    BadEdgeLength {
        offset: usize,
        length: u32,
    },
    BadMask {
        offset: usize,
        length: u32,
        mask: u64,
    },
    BadParsingFlags {
        offset: usize,
        flags: u8,
    },
    PatternTooLong {
        offset: usize,
        length: usize,
        max: usize,
    },
    TooDeep {
        offset: usize,
        depth: u32,
        max: u32,
    },
    TooManyRecords {
        max: usize,
    },
    CountTooLarge {
        offset: usize,
        count: u64,
        max: u64,
    },
    NameTooLong {
        offset: usize,
        max: usize,
    },
    Corrupt {
        offset: usize,
        what: &'static str,
    },
}

impl fmt::Display for SigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SigError::Truncated { offset, needed } => {
                write!(
                    f,
                    "truncated .sig at offset {offset}: need {needed} byte(s)"
                )
            }
            SigError::BadMagic { magic } => {
                write!(f, "bad .sig magic {magic:02X?}, expected IDASGN")
            }
            SigError::UnsupportedVersion(v) => {
                write!(f, "unsupported .sig version {v} (expected 5..=10)")
            }
            SigError::BadFeatures(flags) => {
                write!(f, "unknown .sig feature bits in {flags:#06X}")
            }
            SigError::CompressedUnsupported => {
                write!(f, ".sig body is zlib-compressed; inflate it first")
            }
            SigError::Inflate(msg) => write!(f, "zlib inflate of .sig body failed: {msg}"),
            SigError::InvalidUtf8 { offset } => {
                write!(f, "invalid UTF-8 string at offset {offset}")
            }
            SigError::BadEdgeLength { offset, length } => {
                write!(f, "bad edge length {length} at offset {offset}")
            }
            SigError::BadMask {
                offset,
                length,
                mask,
            } => {
                write!(
                    f,
                    "bad wildcard mask {mask:#X} for length {length} at offset {offset}"
                )
            }
            SigError::BadParsingFlags { offset, flags } => {
                write!(f, "bad parsing flags {flags:#04X} at offset {offset}")
            }
            SigError::PatternTooLong {
                offset,
                length,
                max,
            } => write!(
                f,
                "pattern of {length} byte(s) at offset {offset} exceeds cap {max}"
            ),
            SigError::TooDeep { offset, depth, max } => {
                write!(f, "trie depth {depth} at offset {offset} exceeds cap {max}")
            }
            SigError::TooManyRecords { max } => {
                write!(f, "more than {max} signature records")
            }
            SigError::CountTooLarge { offset, count, max } => {
                write!(f, "count {count} at offset {offset} exceeds cap {max}")
            }
            SigError::NameTooLong { offset, max } => {
                write!(f, "name over {max} byte(s) at offset {offset}")
            }
            SigError::Corrupt { offset, what } => {
                write!(f, "corrupt .sig at offset {offset}: {what}")
            }
        }
    }
}

impl std::error::Error for SigError {}

/// CRC-16/X-25 (poly `0x1021` reflected `0x8408`, init/xorout
/// `0xFFFF`): `"123456789"` -> `0x906E`, empty -> `0`.
pub fn crc16_x25(buf: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in buf {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Parse an uncompressed `.sig` file.
pub fn parse(data: &[u8]) -> Result<SigFile, SigError> {
    parse_with_limits(data, Limits::default())
}

pub fn parse_with_limits(data: &[u8], limits: Limits) -> Result<SigFile, SigError> {
    let (header, header_len) = parse_header(data)?;
    if header.is_compressed() {
        return Err(SigError::CompressedUnsupported);
    }
    let body = &data[header_len..];
    let (patterns, consumed) = parse_tree_counted(&header, body, &limits)?;
    Ok(SigFile {
        header,
        patterns,
        trailing_bytes: body.len() - consumed,
    })
}

/// Parse a `.sig` file, inflating the body with `inflate` when the
/// header sets the compressed flag. `inflate` maps the zlib stream
/// after the header to the plain tree bytes; it is not called for
/// uncompressed files.
pub fn parse_compressed<F>(data: &[u8], inflate: F) -> Result<SigFile, SigError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    parse_compressed_with_limits(data, Limits::default(), inflate)
}

pub fn parse_compressed_with_limits<F>(
    data: &[u8],
    limits: Limits,
    inflate: F,
) -> Result<SigFile, SigError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    let (header, header_len) = parse_header(data)?;
    let owned;
    let body: &[u8] = if header.is_compressed() {
        owned = inflate(&data[header_len..]).map_err(SigError::Inflate)?;
        &owned
    } else {
        &data[header_len..]
    };
    let (patterns, consumed) = parse_tree_counted(&header, body, &limits)?;
    Ok(SigFile {
        header,
        patterns,
        trailing_bytes: body.len() - consumed,
    })
}

/// Parse the trie of an already-inflated `.sig` body (the bytes after
/// the header), e.g. from [`parse_header`] plus the caller's own
/// zlib inflate of a compressed file.
pub fn parse_tree(header: &SigHeader, body: &[u8]) -> Result<Vec<SigPattern>, SigError> {
    parse_tree_counted(header, body, &Limits::default()).map(|(patterns, _)| patterns)
}

/// Parse and validate the fixed header. Returns the header and the
/// number of bytes it occupied, i.e. where the (possibly compressed)
/// body starts.
pub fn parse_header(data: &[u8]) -> Result<(SigHeader, usize), SigError> {
    let mut cur = Cursor::new(data);
    let magic_bytes = cur.take(6)?;
    let mut magic = [0u8; 6];
    magic.copy_from_slice(magic_bytes);
    if magic != *MAGIC {
        return Err(SigError::BadMagic { magic });
    }
    let version = cur.u8()?;
    if !(5..=10).contains(&version) {
        return Err(SigError::UnsupportedVersion(version));
    }
    let arch = cur.u8()?;
    let file_types = cur.le_u32()?;
    let os_types = cur.le_u16()?;
    let app_types = cur.le_u16()?;
    let features = cur.le_u16()?;
    if features & !ALL_FEATURES != 0 {
        return Err(SigError::BadFeatures(features));
    }
    let old_n_functions = cur.le_u16()?;
    let crc16 = cur.le_u16()?;
    let mut ctype = [0u8; 12];
    ctype.copy_from_slice(cur.take(12)?);
    let library_name_len = cur.u8()? as usize;
    let ctypes_crc16 = cur.le_u16()?;

    let n_functions = if version >= 6 {
        Some(cur.le_u32()?)
    } else {
        None
    };
    let pattern_size = if version >= 8 { cur.le_u16()? } else { 32 };
    let unknown_v10 = if version >= 10 {
        Some(cur.le_u16()?)
    } else {
        None
    };

    let name_offset = cur.pos();
    let library_name = utf8_string(cur.take(library_name_len)?, name_offset)?;

    let header = SigHeader {
        version,
        arch,
        file_types,
        os_types,
        app_types,
        features,
        old_n_functions,
        crc16,
        ctype,
        ctypes_crc16,
        n_functions,
        pattern_size,
        unknown_v10,
        library_name,
    };
    Ok((header, cur.pos()))
}

fn utf8_string(bytes: &[u8], offset: usize) -> Result<String, SigError> {
    std::str::from_utf8(bytes)
        .map(|s| s.to_string())
        .map_err(|_| SigError::InvalidUtf8 { offset })
}

/// Bounds-checked byte cursor over one slice. Every read past the end
/// is `Truncated`; there is no indexing without a preceding `take`.
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    fn pos(&self) -> usize {
        self.pos
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SigError> {
        if self.remaining() < n {
            return Err(SigError::Truncated {
                offset: self.pos,
                needed: n,
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, SigError> {
        match self.take(1)?.first() {
            Some(b) => Ok(*b),
            None => Err(SigError::Truncated {
                offset: self.pos,
                needed: 1,
            }),
        }
    }

    fn peek_u8(&self) -> Result<u8, SigError> {
        match self.buf.get(self.pos) {
            Some(b) => Ok(*b),
            None => Err(SigError::Truncated {
                offset: self.pos,
                needed: 1,
            }),
        }
    }

    fn le_u16(&mut self) -> Result<u16, SigError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn le_u32(&mut self) -> Result<u32, SigError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn be_u16(&mut self) -> Result<u16, SigError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// `0xxxxxxx` (7 bits) or `1xxxxxxx xxxxxxxx` (15 bits).
    pub fn vint16(&mut self) -> Result<u16, SigError> {
        let high = self.u8()?;
        if high & 0x80 == 0 {
            return Ok(u16::from(high));
        }
        let low = self.u8()?;
        Ok((u16::from(high & 0x7F) << 8) | u16::from(low))
    }

    /// `0xxxxxxx`; `10xxxxxx` + 1 byte; `110xxxxx` + 3 bytes;
    /// `111xxxxx` + 4 bytes (payload of the last form is unused,
    /// matching all reference parsers).
    pub fn vint32(&mut self) -> Result<u32, SigError> {
        let first = self.u8()?;
        if first & 0x80 == 0 {
            return Ok(u32::from(first));
        }
        if first & 0xC0 != 0xC0 {
            let low = self.u8()?;
            return Ok((u32::from(first & 0x7F) << 8) | u32::from(low));
        }
        if first & 0xE0 != 0xE0 {
            let mid = self.u8()?;
            let low = self.be_u16()?;
            return Ok(((u32::from(first & 0x1F) << 8) | u32::from(mid)) << 16 | u32::from(low));
        }
        let high = self.be_u16()?;
        let low = self.be_u16()?;
        Ok((u32::from(high) << 16) | u32::from(low))
    }

    /// A tree count/offset: `vint16` before v9, `vint32` from v9.
    fn word(&mut self, version: u8) -> Result<u64, SigError> {
        if version < 9 {
            Ok(u64::from(self.vint16()?))
        } else {
            Ok(u64::from(self.vint32()?))
        }
    }
}

fn parse_tree_counted(
    header: &SigHeader,
    body: &[u8],
    limits: &Limits,
) -> Result<(Vec<SigPattern>, usize), SigError> {
    let mut cur = Cursor::new(body);
    let mut patterns = Vec::new();
    let mut prefix_bytes: Vec<u8> = Vec::new();
    let mut prefix_mask: Vec<u8> = Vec::new();
    walk(
        &mut cur,
        header.version,
        limits,
        &mut prefix_bytes,
        &mut prefix_mask,
        &mut patterns,
        0,
    )?;
    Ok((patterns, cur.pos()))
}

fn bound_count(count: u64, cur: &Cursor<'_>, limits: &Limits) -> Result<usize, SigError> {
    let max = limits.max_count.min(cur.remaining() as u64);
    if count > max {
        return Err(SigError::CountTooLarge {
            offset: cur.pos(),
            count,
            max,
        });
    }
    Ok(count as usize)
}

fn walk(
    cur: &mut Cursor<'_>,
    version: u8,
    limits: &Limits,
    prefix_bytes: &mut Vec<u8>,
    prefix_mask: &mut Vec<u8>,
    out: &mut Vec<SigPattern>,
    depth: u32,
) -> Result<(), SigError> {
    if depth > limits.max_depth {
        return Err(SigError::TooDeep {
            offset: cur.pos(),
            depth,
            max: limits.max_depth,
        });
    }
    let child_count = u64::from(cur.vint16()?);
    if child_count == 0 {
        return leaf(cur, version, limits, prefix_bytes, prefix_mask, out);
    }
    let child_count = bound_count(child_count, cur, limits)?;
    for _ in 0..child_count {
        let edge = edge(cur, version)?;
        let new_len = prefix_bytes.len() + edge.len();
        if new_len > limits.max_pattern_len {
            return Err(SigError::PatternTooLong {
                offset: cur.pos(),
                length: new_len,
                max: limits.max_pattern_len,
            });
        }
        let prev_len = prefix_bytes.len();
        for (byte, mask) in edge {
            prefix_bytes.push(byte);
            prefix_mask.push(mask);
        }
        walk(
            cur,
            version,
            limits,
            prefix_bytes,
            prefix_mask,
            out,
            depth + 1,
        )?;
        prefix_bytes.truncate(prev_len);
        prefix_mask.truncate(prev_len);
    }
    Ok(())
}

/// One edge as `(byte, mask-byte)` pairs, mask byte `0xFF` for a
/// wildcard. The mask's most-significant bit is the first element.
fn edge(cur: &mut Cursor<'_>, version: u8) -> Result<Vec<(u8, u8)>, SigError> {
    let length_offset = cur.pos();
    let length = if version < 10 {
        u32::from(cur.u8()?)
    } else {
        u32::from(cur.vint16()?)
    };
    if length == 0 || length > 64 {
        return Err(SigError::BadEdgeLength {
            offset: length_offset,
            length,
        });
    }
    let mask_offset = cur.pos();
    let mask: u64 = if length < 0x10 {
        u64::from(cur.vint16()?)
    } else if length <= 0x20 {
        u64::from(cur.vint32()?)
    } else {
        (u64::from(cur.vint32()?) << 32) | u64::from(cur.vint32()?)
    };
    if length < 64 && mask >> length != 0 {
        return Err(SigError::BadMask {
            offset: mask_offset,
            length,
            mask,
        });
    }
    let popcount = mask.count_ones();
    if popcount > length {
        return Err(SigError::BadMask {
            offset: mask_offset,
            length,
            mask,
        });
    }
    let literals = cur.take((length - popcount) as usize)?;
    let mut literals = literals.iter();
    let mut elements = Vec::with_capacity(length as usize);
    for i in 0..length {
        if mask >> (length - 1 - i) & 1 != 0 {
            elements.push((0, 0xFF));
        } else {
            match literals.next() {
                Some(b) => elements.push((*b, 0)),
                None => {
                    return Err(SigError::Corrupt {
                        offset: cur.pos(),
                        what: "edge literals exhausted",
                    });
                }
            }
        }
    }
    Ok(elements)
}

/// Leaf parsing flags (the byte after a name; also the module flags
/// for what follows the names).
const PFLAG_MORE_PUBLIC_NAMES: u8 = 0x01;
const PFLAG_TAIL_BYTES: u8 = 0x02;
const PFLAG_REFERENCED_FUNCTIONS: u8 = 0x04;
const PFLAG_MORE_MODULES_WITH_SAME_CRC: u8 = 0x08;
const PFLAG_MORE_MODULES: u8 = 0x10;
const PFLAG_ALL: u8 = PFLAG_MORE_PUBLIC_NAMES
    | PFLAG_TAIL_BYTES
    | PFLAG_REFERENCED_FUNCTIONS
    | PFLAG_MORE_MODULES_WITH_SAME_CRC
    | PFLAG_MORE_MODULES;
/// Name flag: the name is a local label, not a public name.
const NFLAG_LOCAL: u8 = 0x02;
/// Name flag: `delta` subtracts from the running offset.
const NFLAG_NEGATIVE_OFFSET: u8 = 0x10;

struct NameRec {
    name: String,
    offset: i64,
    name_flags: u8,
    pflags: u8,
}

/// One public/local name: offset word (cumulative, `--` `0x10`),
/// optional flags byte when the next byte is `< 0x20`, name bytes
/// `>= 0x20`, then the parsing-flags terminator byte.
fn parse_name(
    cur: &mut Cursor<'_>,
    version: u8,
    limits: &Limits,
    base_offset: &mut i64,
) -> Result<NameRec, SigError> {
    let delta = cur.word(version)? as i64;
    let name_flags = if cur.peek_u8()? < 0x20 { cur.u8()? } else { 0 };
    let offset = if name_flags & NFLAG_NEGATIVE_OFFSET != 0 {
        *base_offset - delta
    } else {
        *base_offset + delta
    };
    *base_offset = offset;

    let start = cur.pos();
    loop {
        if cur.peek_u8()? < 0x20 {
            break;
        }
        cur.pos += 1;
        if cur.pos - start > limits.max_name_len {
            return Err(SigError::NameTooLong {
                offset: start,
                max: limits.max_name_len,
            });
        }
    }
    let name = utf8_string(&cur.buf[start..cur.pos], start)?;

    let flags_offset = cur.pos();
    let pflags = cur.u8()?;
    if pflags & !PFLAG_ALL != 0 {
        return Err(SigError::BadParsingFlags {
            offset: flags_offset,
            flags: pflags,
        });
    }
    Ok(NameRec {
        name,
        offset,
        name_flags,
        pflags,
    })
}

fn read_tail_bytes(
    cur: &mut Cursor<'_>,
    version: u8,
    limits: &Limits,
) -> Result<Vec<(u64, u8)>, SigError> {
    let count_raw = if version < 8 { 1 } else { cur.word(version)? };
    let count = bound_count(count_raw, cur, limits)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = cur.word(version)?;
        let value = cur.u8()?;
        out.push((offset, value));
    }
    Ok(out)
}

fn read_references(
    cur: &mut Cursor<'_>,
    version: u8,
    limits: &Limits,
) -> Result<Vec<(u64, String)>, SigError> {
    let count_raw = if version < 8 { 1 } else { cur.word(version)? };
    let count = bound_count(count_raw, cur, limits)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let offset = cur.word(version)?;
        let first = cur.u8()?;
        let length = if first == 0 {
            u64::from(cur.vint16()?)
        } else {
            u64::from(first)
        };
        if length > limits.max_name_len as u64 {
            return Err(SigError::NameTooLong {
                offset: cur.pos(),
                max: limits.max_name_len,
            });
        }
        let name_offset = cur.pos();
        let name = utf8_string(cur.take(length as usize)?, name_offset)?;
        out.push((offset, name));
    }
    Ok(out)
}

fn leaf(
    cur: &mut Cursor<'_>,
    version: u8,
    limits: &Limits,
    prefix_bytes: &[u8],
    prefix_mask: &[u8],
    out: &mut Vec<SigPattern>,
) -> Result<(), SigError> {
    loop {
        let crc_len = cur.u8()?;
        let crc16 = cur.be_u16()?;

        let group_flags = loop {
            let function_len = cur.word(version)?;

            let mut names: Vec<NameRec> = Vec::new();
            let mut offset: i64 = 0;
            let pflags = loop {
                let rec = parse_name(cur, version, limits, &mut offset)?;
                let done = rec.pflags & PFLAG_MORE_PUBLIC_NAMES == 0;
                let flags = rec.pflags;
                names.push(rec);
                if done {
                    break flags;
                }
            };

            let tail_bytes = if pflags & PFLAG_TAIL_BYTES != 0 {
                read_tail_bytes(cur, version, limits)?
            } else {
                Vec::new()
            };
            let references = if pflags & PFLAG_REFERENCED_FUNCTIONS != 0 {
                read_references(cur, version, limits)?
            } else {
                Vec::new()
            };

            if out.len() >= limits.max_records {
                return Err(SigError::TooManyRecords {
                    max: limits.max_records,
                });
            }
            let first = names.first().ok_or(SigError::Corrupt {
                offset: cur.pos(),
                what: "module with no names",
            })?;
            // The pattern's name is the first public name when there
            // is one; a module with only local names uses its first.
            let named = names
                .iter()
                .position(|n| n.name_flags & NFLAG_LOCAL == 0)
                .map_or(first, |i| &names[i]);
            let aliases = names
                .iter()
                .filter(|n| n.name_flags & NFLAG_LOCAL == 0 && !std::ptr::eq(*n, named))
                .map(|n| n.name.clone())
                .collect();
            out.push(SigPattern {
                name: named.name.clone(),
                bytes: prefix_bytes.to_vec(),
                mask: prefix_mask.to_vec(),
                crc_len,
                crc16,
                function_len,
                name_offset: named.offset,
                name_flags: named.name_flags,
                is_local: named.name_flags & NFLAG_LOCAL != 0,
                aliases,
                tail_bytes,
                references,
            });

            if pflags & PFLAG_MORE_MODULES_WITH_SAME_CRC == 0 {
                break pflags;
            }
        };

        if group_flags & PFLAG_MORE_MODULES == 0 {
            return Ok(());
        }
    }
}
