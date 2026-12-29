//! UPX detection and unpacking (native pure-Rust first, system
//! `upx -d` as fallback).
//!
//! Native support, honestly scoped:
//!
//! * PackHeader: the modern 32-byte little-endian header (version
//!   >= 10, formats < 128) stored after `UPX!` — version, format,
//!   method, level, u/c adler32, u/c lengths, original file size,
//!   filter id/cto, and the byte checksum (sum of bytes 4..31 mod
//!   251). Older (pre-v10) and big-endian PackHeaders are rejected.
//! * Methods: NRV2B/NRV2D/NRV2E in all three bit-buffer widths the
//!   format defines — LE32 (methods 2/5/8, what current UPX emits
//!   on LE targets), 8-bit (3/6/9) and LE16 (4/7/10), and LZMA
//!   (method 14, via `decompress_upx_lzma`). A native failure of
//!   any method still falls back to a system `upx` binary.
//! * ELF (32/64-bit, little-endian): the main-program layout used
//!   for PIE/executable images — trailing PackHeader, `l_info`,
//!   `p_info`, then a stream of 12-byte `b_info` blocks prefixed
//!   to the compressed ELF headers and to each PT_LOAD extent and
//!   inter-PT_LOAD gap. A block whose `sz_cpr == sz_unc` is a
//!   literal block. Shared-library (`is_shlib`) layouts, which
//!   keep uncompressed bytes below `xct_off` for the runtime
//!   linker and relocate writable segments differently, are
//!   rejected. Per-block filters (`b_ftid != 0`) are supported
//!   only for the call/jmp-trick filters listed in
//!   `unfilter_block`. The accumulated adler32 of the compressed
//!   and uncompressed block streams is verified against the
//!   PackHeader, as `upx -d` does.
//! * PE (PE32/PE32+): the classic (non-exact, PackHeader version
//!   <= 13) layout — `UPX0`/`UPX1`(/`UPX2`) sections, one
//!   compressed block holding the whole original image, the
//!   original header/section table stored at the image tail
//!   (`skip` = LE32 at `u_len - 4`), optional unfiltering of the
//!   code segment, import and relocation rebuilding, IAT/bound-
//!   import directory clearing, checksum/header-size fixups, and
//!   overlay (bytes past the last packed section) copying. The
//!   "exact" layout (version 14), export-directory rebuilding
//!   and resource-directory rebuilding are rejected (fallback to
//!   a system `upx`).
//!
//! Malformed input must produce `Err`, never a panic: every read
//! is bounds-checked and decompressor lookbehind/output overruns
//! are errors modelled on the UCL "safe" decompressors.

#[derive(Clone, Debug)]
pub struct UpxInfo {
    pub packed: bool,
    pub version_hint: Option<String>,
}

pub fn detect(bytes: &[u8]) -> UpxInfo {
    let packed = bytes.windows(3).any(|w| w == b"UPX") || bytes.windows(4).any(|w| w == b"UPX!");
    let version_hint = bytes
        .windows(7)
        .position(|w| w.starts_with(b"UPX!"))
        .map(|i| {
            let s = &bytes[i..bytes.len().min(i + 32)];
            String::from_utf8_lossy(s)
                .trim_matches(char::from(0))
                .to_string()
        });
    UpxInfo {
        packed,
        version_hint,
    }
}

// ---------------------------------------------------------------------
// Small helpers

fn le16(bytes: &[u8], off: usize) -> Result<u16, String> {
    let s = bytes
        .get(off..off + 2)
        .ok_or_else(|| "upx: truncated input".to_string())?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let s = bytes
        .get(off..off + 4)
        .ok_or_else(|| "upx: truncated input".to_string())?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le64(bytes: &[u8], off: usize) -> Result<u64, String> {
    let s = bytes
        .get(off..off + 8)
        .ok_or_else(|| "upx: truncated input".to_string())?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn put_le16(buf: &mut [u8], off: usize, v: u16) -> Result<(), String> {
    let s = buf
        .get_mut(off..off + 2)
        .ok_or_else(|| "upx: offset out of range".to_string())?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_le32(buf: &mut [u8], off: usize, v: u32) -> Result<(), String> {
    let s = buf
        .get_mut(off..off + 4)
        .ok_or_else(|| "upx: offset out of range".to_string())?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_le64(buf: &mut [u8], off: usize, v: u64) -> Result<(), String> {
    let s = buf
        .get_mut(off..off + 8)
        .ok_or_else(|| "upx: offset out of range".to_string())?;
    s.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Adler-32 with UPX/UCL chaining: the initial value is 1
/// (`upx_adler32(NULL, 0)`), empty input returns the input unchanged.
fn adler32(data: &[u8], adler: u32) -> u32 {
    const MOD: u32 = 65521;
    let mut a = adler & 0xffff;
    let mut b = (adler >> 16) & 0xffff;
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

fn align_up(v: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    v.checked_add(align - 1).map(|x| x & !(align - 1))
}

// ---------------------------------------------------------------------
// PackHeader (modern 32-byte LE form, see packhead.cpp/header.S)

const UPX_MAGIC: &[u8; 4] = b"UPX!";
// UPX_MAGIC_LE32 stored in b_info.sz_cpr of the EOF block.
const UPX_MAGIC_LE32: u32 = 0x2158_5055;

#[derive(Clone, Debug)]
#[allow(dead_code)] // level kept as parsed; not needed to unpack
struct PackHeader {
    version: u8,
    format: u8,
    method: u8,
    level: u8,
    u_adler: u32,
    c_adler: u32,
    u_len: u32,
    c_len: u32,
    u_file_size: u32,
    filter: u8,
    filter_cto: u8,
}

const PACK_HEADER_SIZE: usize = 32;

/// Parse the PackHeader at `off`. Only version >= 10, little-endian
/// (format < 128), non-DOS formats are accepted; see module docs.
fn parse_packheader(bytes: &[u8], off: usize) -> Result<PackHeader, String> {
    let p = bytes
        .get(off..off + PACK_HEADER_SIZE)
        .ok_or_else(|| "upx: truncated PackHeader".to_string())?;
    if &p[0..4] != UPX_MAGIC {
        return Err("upx: no UPX! PackHeader magic".into());
    }
    let version = p[4];
    let format = p[5];
    if version < 10 {
        return Err(format!(
            "upx: PackHeader version {version} (< 10) is not supported natively"
        ));
    }
    if format >= 128 {
        return Err("upx: big-endian PackHeader is not supported natively".into());
    }
    if matches!(format, 1 | 2 | 3 | 7) {
        return Err("upx: DOS PackHeader layout is not supported natively".into());
    }
    // header checksum: sum of bytes 4..31 (i.e. all but magic and
    // the checksum byte itself) modulo 251.
    let sum: u32 = p[4..31].iter().map(|&b| u32::from(b)).sum();
    if (sum % 251) as u8 != p[31] {
        return Err("upx: PackHeader checksum mismatch".into());
    }
    Ok(PackHeader {
        version,
        format,
        method: p[6],
        level: p[7],
        u_adler: le32(p, 8)?,
        c_adler: le32(p, 12)?,
        u_len: le32(p, 16)?,
        c_len: le32(p, 20)?,
        u_file_size: le32(p, 24)?,
        filter: p[28],
        filter_cto: p[29],
    })
}

// ---------------------------------------------------------------------
// NRV2B / NRV2D / NRV2E decompressors
//
// Transcribed from the UCL reference decompressors (n2b_d.c,
// n2d_d.c, n2e_d.c; Oberhumer, UCL 1.03), which are also the
// algorithms the UPX stub assembly implements. The three formats
// share the literal scheme (bit 1 = literal byte follows; bit 0 =
// match) and differ in offset/length decoding:
//
// * All: m_off starts at 1; a bit-coded prefix (interleaved
//   data/continue bits) is read, then either the previous offset
//   is reused (prefix == 2) or a low offset byte follows and the
//   full offset is ((prefix - 3) << 8) | byte, with 0xffffffff
//   marking end-of-stream.
// * NRV2B: the prefix loop appends one data bit and one continue
//   bit per iteration (`off = off*2 + bit` while continue == 0);
//   the distance is the decoded value + 1. Length: two bits, or
//   an extended Elias-style form; a far match (distance > 0xd00)
//   adds one.
// * NRV2D/E: the prefix loop appends two data bits per iteration
//   (`off = (off-1)*2 + bit` on continuation); the low bit of the
//   full offset is actually the first length bit, the distance
//   is (value >> 1) + 1, and a far match (distance > 0x500) adds
//   one. NRV2D and NRV2E differ only in short-length decoding.
//
// A match copies m_len + 1 bytes (the reference copies one byte
// and then loops while decrementing m_len), overlapping allowed.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BitWidth {
    W8,
    W16,
    W32,
}

struct BitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bb: u32,
    bc: u32,
    width: BitWidth,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8], width: BitWidth) -> Self {
        BitReader {
            src,
            pos: 0,
            bb: 0,
            bc: 0,
            width,
        }
    }

    fn get_byte(&mut self) -> Result<u8, String> {
        let b = *self
            .src
            .get(self.pos)
            .ok_or_else(|| "nrv: truncated input (byte)".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    /// Next bit, following UCL getbit.h exactly for each width.
    fn getbit(&mut self) -> Result<u32, String> {
        match self.width {
            BitWidth::W32 => {
                if self.bc > 0 {
                    self.bc -= 1;
                    Ok((self.bb >> self.bc) & 1)
                } else {
                    let w = self
                        .src
                        .get(self.pos..self.pos + 4)
                        .ok_or_else(|| "nrv: truncated input (bit word)".to_string())?;
                    self.bb = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                    self.pos += 4;
                    self.bc = 31;
                    Ok((self.bb >> 31) & 1)
                }
            }
            BitWidth::W16 => {
                self.bb = self.bb.wrapping_mul(2);
                if self.bb & 0xffff != 0 {
                    Ok((self.bb >> 16) & 1)
                } else {
                    let lo = u32::from(self.get_byte()?);
                    let hi = u32::from(self.get_byte()?);
                    self.bb = (lo | (hi << 8)) * 2 + 1;
                    Ok((self.bb >> 16) & 1)
                }
            }
            BitWidth::W8 => {
                if self.bb & 0x7f != 0 {
                    self.bb = self.bb.wrapping_mul(2);
                } else {
                    self.bb = u32::from(self.get_byte()?) * 2 + 1;
                }
                Ok((self.bb >> 8) & 1)
            }
        }
    }
}

/// Append a match of `m_len + 1` bytes from `m_off` back,
/// with all overrun conditions as errors.
fn copy_match(out: &mut Vec<u8>, expected: usize, m_off: u64, m_len: u64) -> Result<(), String> {
    let total = m_len
        .checked_add(1)
        .ok_or_else(|| "nrv: match length overflow".to_string())?;
    let off = usize::try_from(m_off).map_err(|_| "nrv: match offset overflow".to_string())?;
    if off == 0 || off > out.len() {
        return Err("nrv: lookbehind overrun".into());
    }
    let total = usize::try_from(total).map_err(|_| "nrv: match length overflow".to_string())?;
    if out.len() + total > expected {
        return Err("nrv: output overrun".into());
    }
    for _ in 0..total {
        let b = out[out.len() - off];
        out.push(b);
    }
    Ok(())
}

fn finish_nrv(out: Vec<u8>, expected: usize) -> Result<Vec<u8>, String> {
    if out.len() != expected {
        return Err(format!(
            "nrv: decoded {} bytes, PackHeader says {expected}",
            out.len()
        ));
    }
    Ok(out)
}

/// Pure-Rust NRV2B decompressor (LE32 bit stream; methods 2/3/4
/// in their respective widths go through `decompress_block`).
pub fn decompress_nrv2b(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    decompress_nrv2b_width(src, expected_len, BitWidth::W32)
}

/// Pure-Rust NRV2D decompressor (LE32 bit stream).
pub fn decompress_nrv2d(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    decompress_nrv2d_width(src, expected_len, BitWidth::W32)
}

/// Pure-Rust NRV2E decompressor (LE32 bit stream).
pub fn decompress_nrv2e(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    decompress_nrv2e_width(src, expected_len, BitWidth::W32)
}

fn decompress_nrv2b_width(
    src: &[u8],
    expected_len: usize,
    width: BitWidth,
) -> Result<Vec<u8>, String> {
    let mut br = BitReader::new(src, width);
    let mut out: Vec<u8> = Vec::new();
    let mut last_m_off: u64 = 1;
    'outer: loop {
        while br.getbit()? == 1 {
            let b = br.get_byte()?;
            if out.len() >= expected_len {
                return Err("nrv2b: output overrun".into());
            }
            out.push(b);
        }
        let mut m_off: u64 = 1;
        loop {
            m_off = m_off * 2 + u64::from(br.getbit()?);
            if m_off > 0xffffff + 3 {
                return Err("nrv2b: offset prefix overrun".into());
            }
            if br.getbit()? != 0 {
                break;
            }
        }
        if m_off == 2 {
            m_off = last_m_off;
        } else {
            let low = u64::from(br.get_byte()?);
            m_off = (m_off - 3) * 256 + low;
            if m_off == 0xffff_ffff {
                break 'outer;
            }
            m_off += 1;
            last_m_off = m_off;
        }
        let mut m_len: u64 = u64::from(br.getbit()?);
        m_len = m_len * 2 + u64::from(br.getbit()?);
        if m_len == 0 {
            m_len += 1;
            loop {
                m_len = m_len * 2 + u64::from(br.getbit()?);
                if m_len > expected_len as u64 {
                    return Err("nrv2b: length overrun".into());
                }
                if br.getbit()? != 0 {
                    break;
                }
            }
            m_len += 2;
        }
        if m_off > 0xd00 {
            m_len += 1;
        }
        copy_match(&mut out, expected_len, m_off, m_len)
            .map_err(|e| e.replacen("nrv:", "nrv2b:", 1))?;
    }
    finish_nrv(out, expected_len)
}

fn decompress_nrv2d_width(
    src: &[u8],
    expected_len: usize,
    width: BitWidth,
) -> Result<Vec<u8>, String> {
    let mut br = BitReader::new(src, width);
    let mut out: Vec<u8> = Vec::new();
    let mut last_m_off: u64 = 1;
    'outer: loop {
        while br.getbit()? == 1 {
            let b = br.get_byte()?;
            if out.len() >= expected_len {
                return Err("nrv2d: output overrun".into());
            }
            out.push(b);
        }
        let mut m_off: u64 = 1;
        loop {
            m_off = m_off * 2 + u64::from(br.getbit()?);
            if m_off > 0xffffff + 3 {
                return Err("nrv2d: offset prefix overrun".into());
            }
            if br.getbit()? != 0 {
                break;
            }
            m_off = (m_off - 1) * 2 + u64::from(br.getbit()?);
            if m_off > 0xffffff + 3 {
                return Err("nrv2d: offset prefix overrun".into());
            }
        }
        let mut m_len: u64;
        if m_off == 2 {
            m_off = last_m_off;
            m_len = u64::from(br.getbit()?);
        } else {
            let low = u64::from(br.get_byte()?);
            m_off = (m_off - 3) * 256 + low;
            if m_off == 0xffff_ffff {
                break 'outer;
            }
            m_len = (!m_off) & 1;
            m_off >>= 1;
            m_off += 1;
            last_m_off = m_off;
        }
        m_len = m_len * 2 + u64::from(br.getbit()?);
        if m_len == 0 {
            m_len += 1;
            loop {
                m_len = m_len * 2 + u64::from(br.getbit()?);
                if m_len > expected_len as u64 {
                    return Err("nrv2d: length overrun".into());
                }
                if br.getbit()? != 0 {
                    break;
                }
            }
            m_len += 2;
        }
        if m_off > 0x500 {
            m_len += 1;
        }
        copy_match(&mut out, expected_len, m_off, m_len)
            .map_err(|e| e.replacen("nrv:", "nrv2d:", 1))?;
    }
    finish_nrv(out, expected_len)
}

fn decompress_nrv2e_width(
    src: &[u8],
    expected_len: usize,
    width: BitWidth,
) -> Result<Vec<u8>, String> {
    let mut br = BitReader::new(src, width);
    let mut out: Vec<u8> = Vec::new();
    let mut last_m_off: u64 = 1;
    'outer: loop {
        while br.getbit()? == 1 {
            let b = br.get_byte()?;
            if out.len() >= expected_len {
                return Err("nrv2e: output overrun".into());
            }
            out.push(b);
        }
        let mut m_off: u64 = 1;
        loop {
            m_off = m_off * 2 + u64::from(br.getbit()?);
            if m_off > 0xffffff + 3 {
                return Err("nrv2e: offset prefix overrun".into());
            }
            if br.getbit()? != 0 {
                break;
            }
            m_off = (m_off - 1) * 2 + u64::from(br.getbit()?);
            if m_off > 0xffffff + 3 {
                return Err("nrv2e: offset prefix overrun".into());
            }
        }
        let mut m_len: u64;
        if m_off == 2 {
            m_off = last_m_off;
            m_len = u64::from(br.getbit()?);
        } else {
            let low = u64::from(br.get_byte()?);
            m_off = (m_off - 3) * 256 + low;
            if m_off == 0xffff_ffff {
                break 'outer;
            }
            m_len = (!m_off) & 1;
            m_off >>= 1;
            m_off += 1;
            last_m_off = m_off;
        }
        if m_len != 0 {
            m_len = 1 + u64::from(br.getbit()?);
        } else if br.getbit()? != 0 {
            m_len = 3 + u64::from(br.getbit()?);
        } else {
            m_len += 1;
            loop {
                m_len = m_len * 2 + u64::from(br.getbit()?);
                if m_len > expected_len as u64 {
                    return Err("nrv2e: length overrun".into());
                }
                if br.getbit()? != 0 {
                    break;
                }
            }
            m_len += 3;
        }
        if m_off > 0x500 {
            m_len += 1;
        }
        copy_match(&mut out, expected_len, m_off, m_len)
            .map_err(|e| e.replacen("nrv:", "nrv2e:", 1))?;
    }
    finish_nrv(out, expected_len)
}

/// Decompress one UPX LZMA block (method 14).
///
/// A UPX LZMA block does not carry the 5-byte LZMA-Alone header:
/// it starts with two UPX-style property bytes (see
/// `upx_lzma_decompress` in UPX's `compress_lzma.cpp`), followed
/// by the raw LZMA1 stream. Byte 0 packs `pb` in its low 3 bits
/// and, as a convenience for the stub decompressor, `lc + lp` in
/// the high 5 bits; byte 1 packs `lp` in its high nibble and `lc`
/// in its low nibble. No dictionary size is stored in the block
/// (it is an encoder-side parameter only), so 0 is passed for
/// `dict_size`, which the LZMA1 decoder ignores.
fn decompress_upx_lzma(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let b0 = *src.get(0).ok_or("lzma block: truncated properties")?;
    let b1 = *src.get(1).ok_or("lzma block: truncated properties")?;
    let pb = b0 & 7;
    let lp = b1 >> 4;
    let lc = b1 & 15;
    if pb >= 5 || lp >= 5 || lc >= 9 || (b0 >> 3) != lc + lp {
        return Err(format!(
            "lzma block: invalid UPX LZMA properties {b0:#04x} {b1:#04x}"
        ));
    }
    let props = (u16::from(pb) * 45 + u16::from(lp) * 9 + u16::from(lc)) as u8;
    let out = crate::unpackers::lzma::decompress_lzma1(props, 0, &src[2..], Some(expected_len))
        .map_err(|e| format!("lzma block: {e}"))?;
    if out.len() != expected_len {
        return Err(format!(
            "lzma block: expected {expected_len} bytes, got {}",
            out.len()
        ));
    }
    Ok(out)
}

/// Decompress one UPX block by its method byte.
///
/// Methods (conf.h): 2/3/4 = NRV2B LE32/8/LE16, 5/6/7 = NRV2D,
/// 8/9/10 = NRV2E, 14 = LZMA (see `decompress_upx_lzma`).
pub fn decompress_block(method: u8, src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    match method {
        2 => decompress_nrv2b_width(src, expected_len, BitWidth::W32),
        3 => decompress_nrv2b_width(src, expected_len, BitWidth::W8),
        4 => decompress_nrv2b_width(src, expected_len, BitWidth::W16),
        5 => decompress_nrv2d_width(src, expected_len, BitWidth::W32),
        6 => decompress_nrv2d_width(src, expected_len, BitWidth::W8),
        7 => decompress_nrv2d_width(src, expected_len, BitWidth::W16),
        8 => decompress_nrv2e_width(src, expected_len, BitWidth::W32),
        9 => decompress_nrv2e_width(src, expected_len, BitWidth::W8),
        10 => decompress_nrv2e_width(src, expected_len, BitWidth::W16),
        14 => decompress_upx_lzma(src, expected_len),
        other => Err(format!("upx: unsupported compression method {other}")),
    }
}

// ---------------------------------------------------------------------
// UPX call/jmp-trick filters (unfilter direction)
//
// Filters rewrite relative call/jmp displacements to absolute
// targets so the block compresses better; unfiltering restores
// them. Implemented, from UPX filter/ct.h, cto.h, ctoj.h, ctok.h:
//   0x11/0x12/0x13  ct32 (E8 / E9 / either, LE operand)
//   0x14/0x15/0x16  ct32_bswap_le (BE operand on disk)
//   0x24/0x25/0x26  cto32 (E8 / E9 / either, cto marker byte)
//   0x36/0x46       ctoj32 (E8/E9, cto marker byte)
//   0x49            ctok32 (E8/E9 plus near Jcc, cto marker byte)
// All arithmetic wraps in u32, exactly as the C code.

fn cond_op(op: u8, kind: u32) -> bool {
    // kind: 0 = E8 only, 1 = E9 only, 2 = either
    match kind {
        0 => op == 0xe8,
        1 => op == 0xe9,
        _ => op == 0xe8 || op == 0xe9,
    }
}

fn unfilter_ct32(buf: &mut [u8], addvalue: u32, kind: u32, bswap: bool) -> Result<(), String> {
    if buf.len() <= 5 {
        return Ok(());
    }
    let end = buf.len() - 5;
    let mut ic = 0usize;
    while ic < end {
        if cond_op(buf[ic], kind) {
            let a = (ic + 1) as u32;
            let delta = 0u32.wrapping_sub(a).wrapping_sub(addvalue);
            let at = ic + 1;
            let v = if bswap {
                u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
            } else {
                le32(buf, at)?
            };
            let nv = v.wrapping_add(delta);
            if bswap {
                buf[at..at + 4].copy_from_slice(&nv.to_le_bytes());
            } else {
                put_le32(buf, at, nv)?;
            }
            ic += 4;
        }
        ic += 1;
    }
    Ok(())
}

fn unfilter_cto(
    buf: &mut [u8],
    addvalue: u32,
    cto8: u8,
    kind: u32,
    with_jcc: bool,
) -> Result<(), String> {
    if buf.len() <= 5 {
        return Ok(());
    }
    let size5 = buf.len() - 5;
    let cto = u32::from(cto8) << 24;
    let mut lastcall: usize = 0;
    let mut ic = 0usize;
    while ic < size5 {
        let op = buf[ic];
        let mut is_call = cond_op(op, if with_jcc { 2 } else { kind });
        if !is_call && with_jcc {
            // COND2 of ctok.h: near Jcc (0F 8x) whose displacement
            // starts at ic, not part of a previous call's operand.
            is_call =
                lastcall != ic && ic > 0 && buf[ic - 1] == 0x0f && (0x80..=0x8f).contains(&op);
        }
        if is_call {
            let at = ic + 1;
            if buf[at] == cto8 {
                let jc = u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
                let nv = jc
                    .wrapping_sub(ic as u32)
                    .wrapping_sub(1)
                    .wrapping_sub(addvalue)
                    .wrapping_sub(cto);
                put_le32(buf, at, nv)?;
                ic += 4;
                lastcall = ic + 1;
            }
        }
        ic += 1;
    }
    Ok(())
}

/// Reverse a UPX filter in place. `addvalue` is the filter's
/// addvalue (PE: codebase - rvamin; ELF blocks: 0).
fn unfilter_block(buf: &mut [u8], filter_id: u8, cto8: u8, addvalue: u32) -> Result<(), String> {
    match filter_id {
        0x11 => unfilter_ct32(buf, addvalue, 0, false),
        0x12 => unfilter_ct32(buf, addvalue, 1, false),
        0x13 => unfilter_ct32(buf, addvalue, 2, false),
        0x14 => unfilter_ct32(buf, addvalue, 0, true),
        0x15 => unfilter_ct32(buf, addvalue, 1, true),
        0x16 => unfilter_ct32(buf, addvalue, 2, true),
        0x24 => unfilter_cto(buf, addvalue, cto8, 0, false),
        0x25 => unfilter_cto(buf, addvalue, cto8, 1, false),
        0x26 | 0x36 | 0x46 => unfilter_cto(buf, addvalue, cto8, 2, false),
        0x49 => unfilter_cto(buf, addvalue, cto8, 2, true),
        other => Err(format!(
            "upx: unsupported filter 0x{other:02x} (native unfilter)"
        )),
    }
}

// ---------------------------------------------------------------------
// ELF unpacking (main-program layout, LE 32/64-bit)
//
// Layout (see p_lx_elf.cpp PackLinuxElf64::unpack / p_unix.cpp):
//   [packed ELF headers + loader stub + ...]
//   l_info (12) | p_info (12) | b_info block (ELF headers) | ...
//   compressed PT_LOAD extents in original Phdr order, then the
//   loader (skipped), then compressed gaps between PT_LOADs in
//   original Phdr order, then an EOF b_info (sz_unc 0,
//   sz_cpr = UPX_MAGIC_LE32), the 32-byte PackHeader, and the
//   4-byte overlay_offset pointing just past l_info.

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PF_X: u32 = 1;

#[derive(Clone, Copy, Debug)]
struct Phdr {
    typ: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

#[derive(Clone, Debug)]
struct EhdrInfo {
    is64: bool,
    typ: u16,
    machine: u16,
    version: u32,
    flags: u32,
    ehsize: u16,
    entry: u64,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
}

fn parse_ehdr(buf: &[u8]) -> Result<EhdrInfo, String> {
    if buf.get(0..4) != Some(b"\x7fELF".as_slice()) {
        return Err("elf: bad magic".into());
    }
    let is64 = match buf.get(4) {
        Some(2) => true,
        Some(1) => false,
        _ => return Err("elf: unknown EI_CLASS".into()),
    };
    if buf.get(5) != Some(&1) {
        return Err("elf: big-endian ELF is not supported natively".into());
    }
    let typ = le16(buf, 16)?;
    let machine = le16(buf, 18)?;
    let version = le32(buf, 20)?;
    if is64 {
        Ok(EhdrInfo {
            is64,
            typ,
            machine,
            version,
            entry: le64(buf, 24)?,
            phoff: usize::try_from(le64(buf, 32)?)
                .map_err(|_| "elf: e_phoff overflow".to_string())?,
            flags: le32(buf, 48)?,
            ehsize: le16(buf, 52)?,
            phentsize: usize::from(le16(buf, 54)?),
            phnum: usize::from(le16(buf, 56)?),
        })
    } else {
        Ok(EhdrInfo {
            is64,
            typ,
            machine,
            version,
            entry: u64::from(le32(buf, 24)?),
            phoff: le32(buf, 28)? as usize,
            flags: le32(buf, 36)?,
            ehsize: le16(buf, 40)?,
            phentsize: usize::from(le16(buf, 42)?),
            phnum: usize::from(le16(buf, 44)?),
        })
    }
}

fn parse_phdrs(
    buf: &[u8],
    phoff: usize,
    phnum: usize,
    phentsize: usize,
    is64: bool,
) -> Result<Vec<Phdr>, String> {
    let want = if is64 { 56 } else { 32 };
    if phentsize != want {
        return Err(format!("elf: e_phentsize {phentsize} != expected {want}"));
    }
    let mut out = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff
            .checked_add(i * phentsize)
            .ok_or_else(|| "elf: phdr offset overflow".to_string())?;
        let p = if is64 {
            Phdr {
                typ: le32(buf, off)?,
                flags: le32(buf, off + 4)?,
                offset: le64(buf, off + 8)?,
                vaddr: le64(buf, off + 16)?,
                filesz: le64(buf, off + 32)?,
                memsz: le64(buf, off + 40)?,
            }
        } else {
            Phdr {
                typ: le32(buf, off)?,
                offset: u64::from(le32(buf, off + 4)?),
                vaddr: u64::from(le32(buf, off + 8)?),
                filesz: u64::from(le32(buf, off + 16)?),
                memsz: u64::from(le32(buf, off + 20)?),
                flags: le32(buf, off + 24)?,
            }
        };
        out.push(p);
    }
    Ok(out)
}

struct BInfo {
    sz_unc: u32,
    sz_cpr: u32,
    method: u8,
    ftid: u8,
    cto8: u8,
    data_off: usize,
}

fn read_binfo(bytes: &[u8], pos: usize) -> Result<BInfo, String> {
    Ok(BInfo {
        sz_unc: le32(bytes, pos)?,
        sz_cpr: le32(bytes, pos + 4)?,
        method: *bytes.get(pos + 8).ok_or("upx elf: truncated b_info")?,
        ftid: *bytes.get(pos + 9).ok_or("upx elf: truncated b_info")?,
        cto8: *bytes.get(pos + 10).ok_or("upx elf: truncated b_info")?,
        data_off: pos + 12,
    })
}

/// Decompress (or copy, for incompressible blocks) one b_info block.
fn decode_binfo(bytes: &[u8], b: &BInfo) -> Result<Vec<u8>, String> {
    let comp = bytes
        .get(b.data_off..b.data_off + b.sz_cpr as usize)
        .ok_or_else(|| "upx elf: truncated block data".to_string())?;
    if b.sz_cpr < b.sz_unc {
        let mut block = decompress_block(b.method, comp, b.sz_unc as usize)?;
        if b.ftid != 0 {
            unfilter_block(&mut block, b.ftid, b.cto8, 0)?;
        }
        Ok(block)
    } else if b.sz_cpr == b.sz_unc {
        Ok(comp.to_vec())
    } else {
        Err("upx elf: b_info sz_cpr > sz_unc".into())
    }
}

/// Read `wanted` bytes of b_info blocks starting at `pos` into
/// `out[dest..dest + wanted]`; returns the position after the
/// last consumed block. Adler32 of compressed data (block data
/// only) and of uncompressed data are accumulated in order.
#[allow(clippy::too_many_arguments)]
fn unpack_extent(
    bytes: &[u8],
    mut pos: usize,
    wanted: usize,
    dest: usize,
    out: &mut [u8],
    blocksize: u32,
    c_adler: &mut u32,
    u_adler: &mut u32,
) -> Result<usize, String> {
    let mut remaining = wanted as u64;
    let mut written = 0usize;
    while remaining > 0 {
        let b = read_binfo(bytes, pos)?;
        if b.sz_unc == 0 {
            return Err("upx elf: EOF b_info inside an extent".into());
        }
        if b.sz_cpr > b.sz_unc {
            return Err("upx elf: corrupt b_info (sz_cpr > sz_unc)".into());
        }
        if blocksize != 0 && b.sz_unc > blocksize {
            return Err("upx elf: corrupt b_info (sz_unc > blocksize)".into());
        }
        if u64::from(b.sz_unc) > remaining {
            return Err("upx elf: block overruns its extent".into());
        }
        let comp = bytes
            .get(b.data_off..b.data_off + b.sz_cpr as usize)
            .ok_or_else(|| "upx elf: truncated block data".to_string())?;
        *c_adler = adler32(comp, *c_adler);
        let block = decode_binfo(bytes, &b)?;
        *u_adler = adler32(&block, *u_adler);
        let d0 = dest + written;
        let d1 = d0 + b.sz_unc as usize;
        let slot = out
            .get_mut(d0..d1)
            .ok_or_else(|| "upx elf: extent write out of range".to_string())?;
        slot.copy_from_slice(&block);
        written += b.sz_unc as usize;
        remaining -= u64::from(b.sz_unc);
        pos = b.data_off + b.sz_cpr as usize;
    }
    Ok(pos)
}

/// Length of the file gap following PT_LOAD `k` (to the closest
/// following PT_LOAD start, or EOF), mirroring `find_LOAD_gap`.
fn load_gap(phdrs: &[Phdr], k: usize, orig_file_size: u64) -> Result<Option<(u64, u64)>, String> {
    let p = &phdrs[k];
    if p.typ != PT_LOAD || p.filesz == 0 {
        return Ok(None);
    }
    let hi = p
        .offset
        .checked_add(p.filesz)
        .ok_or_else(|| "elf: PT_LOAD offset overflow".to_string())?;
    if hi > orig_file_size {
        return Err("elf: PT_LOAD beyond EOF".into());
    }
    let mut lo = orig_file_size;
    for (j, q) in phdrs.iter().enumerate() {
        if j == k || q.typ != PT_LOAD || q.filesz == 0 {
            continue;
        }
        if q.offset >= hi && q.offset < lo {
            lo = q.offset;
        }
    }
    if lo > hi {
        Ok(Some((hi, lo - hi)))
    } else {
        Ok(None)
    }
}

fn unpack_elf(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let packed = parse_ehdr(bytes)?;
    if packed.phnum < 2 {
        return Err("upx elf: packed e_phnum < 2".into());
    }
    let packed_phdrs = parse_phdrs(
        bytes,
        packed.phoff,
        packed.phnum,
        packed.phentsize,
        packed.is64,
    )?;
    if packed_phdrs.iter().any(|p| p.typ == PT_DYNAMIC) {
        return Err("upx elf: shared-library (PT_DYNAMIC) layout is not supported natively".into());
    }

    // Trailing PackHeader + overlay_offset, near EOF (allow
    // zero padding after it, as find_overlay_offset does for
    // signed images). Mirroring UPX, only the last window of
    // the file is searched, from the end: the real PackHeader
    // is the last validating UPX! there; stray UPX! bytes in
    // compressed data earlier in the file are not candidates.
    let mut ph: Option<PackHeader> = None;
    let mut overlay_offset: usize = 0;
    {
        let win_start = bytes.len().saturating_sub(65536);
        let mut cand = bytes.len();
        while cand > win_start {
            cand -= 1;
            if !bytes[cand..].starts_with(UPX_MAGIC.as_slice()) {
                continue;
            }
            if cand + PACK_HEADER_SIZE + 4 > bytes.len()
                || bytes[cand + PACK_HEADER_SIZE + 4..].iter().any(|&b| b != 0)
            {
                continue;
            }
            let Ok(h) = parse_packheader(bytes, cand) else {
                continue;
            };
            let Ok(ov32) = le32(bytes, cand + PACK_HEADER_SIZE) else {
                continue;
            };
            let ov = ov32 as usize;
            // l_info sits at ov - 12; its magic is the second LE32.
            if ov < 12 || ov >= bytes.len() {
                continue;
            }
            if bytes.get(ov - 8..ov - 4) != Some(UPX_MAGIC.as_slice()) {
                continue;
            }
            ph = Some(h);
            overlay_offset = ov;
            break;
        }
    }
    let ph = ph.ok_or_else(|| "upx elf: no trailing PackHeader found".to_string())?;

    let l_off = overlay_offset - 12;
    let l_lsize = usize::from(le16(bytes, l_off + 8)?);
    let p_off = overlay_offset;
    let orig_file_size = le32(bytes, p_off + 4)?;
    let blocksize = le32(bytes, p_off + 8)?;
    if orig_file_size == 0 || blocksize == 0 || blocksize > orig_file_size {
        return Err("upx elf: corrupt p_info".into());
    }
    // Anti-fuzz ratio checks mirroring PackLinuxElf64::unpack.
    if (orig_file_size >> 8) as usize > bytes.len() || (blocksize >> 8) as usize > bytes.len() {
        return Err("upx elf: corrupt p_info (size ratio)".into());
    }

    // Peek the first block: compressed original ELF headers.
    let first_binfo = p_off + 12;
    let bh = read_binfo(bytes, first_binfo)?;
    if bh.sz_unc == 0 || bh.sz_cpr > bh.sz_unc {
        return Err("upx elf: corrupt first b_info".into());
    }
    let hdr_block = decode_binfo(bytes, &bh)?;
    let orig = parse_ehdr(&hdr_block)?;
    if orig.typ != packed.typ
        || orig.machine != packed.machine
        || orig.version != packed.version
        || orig.flags != packed.flags
        || orig.ehsize != packed.ehsize
        || orig.is64 != packed.is64
        || hdr_block.get(0..7) != bytes.get(0..7)
    {
        return Err("upx elf: decompressed ELF header does not match packed header".into());
    }
    let orig_phdrs = parse_phdrs(
        &hdr_block,
        orig.phoff,
        orig.phnum,
        orig.phentsize,
        orig.is64,
    )?;
    let orig_len = orig_file_size as usize;
    let mut out = vec![0u8; orig_len];
    let mut c_adler = 1u32;
    let mut u_adler = 1u32;

    // PT_LOAD extents, in original Phdr order, stream starts
    // again at the first b_info (headers block included).
    let mut pos = first_binfo;
    for p in &orig_phdrs {
        if p.typ != PT_LOAD || p.filesz == 0 {
            continue;
        }
        let off = usize::try_from(p.offset).map_err(|_| "elf: PT_LOAD offset overflow")?;
        let sz = usize::try_from(p.filesz).map_err(|_| "elf: PT_LOAD size overflow")?;
        if off.checked_add(sz).is_none_or(|e| e > orig_len) {
            return Err("elf: PT_LOAD beyond original file size".into());
        }
        pos = unpack_extent(
            bytes,
            pos,
            sz,
            off,
            &mut out,
            blocksize,
            &mut c_adler,
            &mut u_adler,
        )?;
    }

    // Skip the loader to reach the gap blocks.
    let c_base = packed_phdrs.len() >= 2
        && packed_phdrs[0].filesz == 0x1000
        && packed_phdrs[1].offset == 0
        && packed_phdrs[0].offset == 0
        && packed_phdrs[1].filesz == packed_phdrs[1].memsz;
    if c_base {
        let m = align_up(packed_phdrs[1].memsz, 4)
            .ok_or_else(|| "upx elf: loader skip overflow".to_string())?;
        pos = usize::try_from(m).map_err(|_| "upx elf: loader skip overflow")?;
    } else {
        // Generic (pre-C_BASE) path: d_info sits just before the
        // entry point; the loader follows it.
        let mut off_entry: Option<u64> = None;
        for p in &packed_phdrs {
            if p.typ == PT_LOAD && packed.entry.wrapping_sub(p.vaddr) < p.filesz {
                off_entry = Some(packed.entry - p.vaddr + p.offset);
                break;
            }
        }
        let off_entry = off_entry.ok_or("upx elf: entry point not in any packed PT_LOAD")?;
        let sz_d_info: u64 = if packed_phdrs[0].flags & PF_X != 0 {
            match packed.machine {
                62 => 8,   // EM_X86_64
                183 => 16, // EM_AARCH64
                21 => 12,  // EM_PPC64
                m => {
                    return Err(format!(
                        "upx elf: old-style loader for machine {m} is not supported natively"
                    ));
                }
            }
        } else {
            24
        };
        let loader_cond = {
            let a = align_up(l_lsize as u64, 4).unwrap_or(u64::MAX);
            off_entry
                .checked_add(a)
                .and_then(|v| v.checked_add(PACK_HEADER_SIZE as u64 + 4))
                .is_some_and(|v| v < align_up(bytes.len() as u64, 4).unwrap_or(u64::MAX))
        };
        if loader_cond {
            let loader_offset = off_entry
                .checked_sub(sz_d_info)
                .ok_or_else(|| "upx elf: loader offset underflow".to_string())?;
            let np = loader_offset
                .checked_add(l_lsize as u64)
                .ok_or_else(|| "upx elf: loader skip overflow".to_string())?;
            pos = usize::try_from(np).map_err(|_| "upx elf: loader skip overflow")?;
        } else {
            pos = (pos + 3) & !3;
        }
    }
    if pos > bytes.len() {
        return Err("upx elf: gap blocks start past EOF".into());
    }

    // Gaps between PT_LOADs, in original Phdr order.
    for k in 0..orig_phdrs.len() {
        if let Some((dest, size)) = load_gap(&orig_phdrs, k, u64::from(orig_file_size))? {
            let d = usize::try_from(dest).map_err(|_| "elf: gap offset overflow")?;
            let s = usize::try_from(size).map_err(|_| "elf: gap size overflow")?;
            pos = unpack_extent(
                bytes,
                pos,
                s,
                d,
                &mut out,
                blocksize,
                &mut c_adler,
                &mut u_adler,
            )?;
        }
    }

    // EOF b_info marker.
    let eof = read_binfo(bytes, pos)?;
    if eof.sz_unc != 0 || eof.sz_cpr != UPX_MAGIC_LE32 {
        return Err("upx elf: missing EOF b_info after gap extents".into());
    }
    if c_adler != ph.c_adler || u_adler != ph.u_adler {
        return Err("upx elf: adler32 mismatch against PackHeader".into());
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// PE unpacking (classic non-exact layout, PE32/PE32+)
//
// Mirrors PeFile::unpack0 in pefile.cpp for version <= 13:
// decompress the single block in UPX1, read the original header
// (oh) and section table from the tail of the decompressed
// image, unfilter the code segment, rebuild imports and
// relocations, clear the IAT/bound-import directories, fix the
// checksum and SizeOfHeaders, then write DOS stub + oh +
// sections at their raw pointers and append the overlay.

#[derive(Clone, Debug)]
#[allow(dead_code)] // vsize kept as parsed
struct PeSection {
    vsize: u32,
    vaddr: u32,
    size: u32,
    rawptr: u32,
}

const PEDIR_EXPORT: usize = 0;
const PEDIR_IMPORT: usize = 1;
const PEDIR_RESOURCE: usize = 2;
const PEDIR_BASERELOC: usize = 5;
const PEDIR_BOUND_IMPORT: usize = 11;
const PEDIR_IAT: usize = 12;

fn pe_dir_get(
    obuf: &[u8],
    oh_off: usize,
    dirs_off_in_oh: usize,
    idx: usize,
) -> Result<(u32, u32), String> {
    let at = oh_off + dirs_off_in_oh + idx * 8;
    Ok((le32(obuf, at)?, le32(obuf, at + 4)?))
}

fn pe_dir_set(
    obuf: &mut [u8],
    oh_off: usize,
    dirs_off_in_oh: usize,
    idx: usize,
    addr: Option<u32>,
    size: Option<u32>,
) -> Result<(), String> {
    let at = oh_off + dirs_off_in_oh + idx * 8;
    if let Some(a) = addr {
        put_le32(obuf, at, a)?;
    }
    if let Some(s) = size {
        put_le32(obuf, at + 4, s)?;
    }
    Ok(())
}

fn thunk_get(buf: &[u8], off: usize, plus: bool) -> Result<u64, String> {
    if plus {
        le64(buf, off)
    } else {
        Ok(u64::from(le32(buf, off)?))
    }
}

fn thunk_put(buf: &mut [u8], off: usize, plus: bool, v: u64) -> Result<(), String> {
    if plus {
        put_le64(buf, off, v)
    } else {
        put_le32(buf, off, v as u32)
    }
}

fn cstr_at(buf: &[u8], off: usize) -> Result<&[u8], String> {
    let s = buf
        .get(off..)
        .ok_or_else(|| "upx pe: string offset out of range".to_string())?;
    let end = s
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| "upx pe: unterminated string".to_string())?;
    Ok(&s[..end])
}

/// PeFile::rebuildImports (non-exact): rebuild the import
/// directory in `obuf` from the compressed import data at the
/// image tail (`imdata`) and the plain names/thunks in the
/// UPX2 section (`ibuf`). Returns the new extra_info offset.
#[allow(clippy::too_many_arguments)]
fn rebuild_imports(
    obuf: &mut Vec<u8>,
    extra: &mut usize,
    ibuf: &[u8],
    id_import_rva: u32,
    isect2_vaddr: u32,
    od_import_rva: u32,
    plus: bool,
    ord_mask: u64,
    set_oft: bool,
    rvamin: u32,
) -> Result<(), String> {
    let imdata_off = le32(obuf, *extra)? as usize;
    let inamespos = le32(obuf, *extra + 4)?;
    *extra += 8;
    let my_base: i64 = i64::from(id_import_rva) - i64::from(isect2_vaddr);
    let ibuf_at = |off: i64| -> Result<usize, String> {
        usize::try_from(off).map_err(|_| "upx pe: import offset underflow".to_string())
    };

    // First walk: total DLL name length (for the inamespos layout).
    let mut sdllnames: usize = 0;
    {
        let mut p = imdata_off;
        loop {
            if le32(obuf, p)? == 0 {
                break;
            }
            let dname = cstr_at(ibuf, ibuf_at(my_base + i64::from(le32(obuf, p)?))?)?;
            sdllnames += dname.len() + 1;
            p += 8;
            loop {
                let t = *obuf
                    .get(p)
                    .ok_or_else(|| "upx pe: truncated compressed imports".to_string())?;
                if t == 0 {
                    break;
                } else if t == 1 {
                    let nm = cstr_at(obuf, p + 1)?;
                    p += 1 + nm.len() + 1;
                } else if t == 0xff {
                    p += 3;
                } else {
                    p += 5;
                }
            }
            p += 1;
        }
    }
    sdllnames = sdllnames.div_ceil(2) * 2;

    let mut im = od_import_rva.wrapping_sub(rvamin) as usize;
    let mut dllnames_pos: Option<usize> = if inamespos != 0 {
        Some(inamespos.wrapping_sub(rvamin) as usize)
    } else {
        None
    };
    let mut impnames_pos: Option<usize> = dllnames_pos.map(|d| d + sdllnames);
    let thunk_size: usize = if plus { 8 } else { 4 };
    let mut p = imdata_off;
    loop {
        if le32(obuf, p)? == 0 {
            break;
        }
        let dname_off = ibuf_at(my_base + i64::from(le32(obuf, p)?))?;
        let dname: Vec<u8> = cstr_at(ibuf, dname_off)?.to_vec();
        let dlen = dname.len();
        let iatoffs = le32(obuf, p + 4)?.wrapping_add(rvamin);
        if let Some(dpos) = dllnames_pos {
            let slot = obuf
                .get_mut(dpos..dpos + dlen + 1)
                .ok_or_else(|| "upx pe: dll name write out of range".to_string())?;
            slot[..dlen].copy_from_slice(&dname);
            slot[dlen] = 0;
            put_le32(obuf, im + 12, (dpos as u32).wrapping_add(rvamin))?;
            dllnames_pos = Some(dpos + dlen + 1);
        } else {
            let dest_rva = le32(obuf, im + 12)?;
            let dest = dest_rva.wrapping_sub(rvamin) as usize;
            let slot = obuf
                .get_mut(dest..dest + dlen + 1)
                .ok_or_else(|| "upx pe: dll name write out of range".to_string())?;
            slot[..dlen].copy_from_slice(&dname);
            slot[dlen] = 0;
        }
        put_le32(obuf, im + 16, iatoffs)?;
        if set_oft {
            put_le32(obuf, im, iatoffs)?;
        }
        let mut newiat = iatoffs.wrapping_sub(rvamin) as usize;
        p += 8;
        loop {
            let t = *obuf
                .get(p)
                .ok_or_else(|| "upx pe: truncated compressed imports".to_string())?;
            if t == 0 {
                break;
            } else if t == 1 {
                p += 1;
                let nm: Vec<u8> = cstr_at(obuf, p)?.to_vec();
                let ilen = nm.len() + 1;
                if let Some(mut ipos) = impnames_pos {
                    if ipos & 1 != 0 {
                        ipos -= 1;
                    }
                    let slot = obuf
                        .get_mut(ipos + 2..ipos + 2 + ilen)
                        .ok_or_else(|| "upx pe: import name write out of range".to_string())?;
                    slot[..nm.len()].copy_from_slice(&nm);
                    slot[nm.len()] = 0;
                    thunk_put(
                        obuf,
                        newiat,
                        plus,
                        u64::from(ipos as u32).wrapping_add(u64::from(rvamin)),
                    )?;
                    impnames_pos = Some(ipos + 2 + ilen);
                } else {
                    let hint_rva = thunk_get(obuf, newiat, plus)?;
                    let dest = (hint_rva as u32).wrapping_add(2).wrapping_sub(rvamin) as usize;
                    let slot = obuf
                        .get_mut(dest..dest + ilen)
                        .ok_or_else(|| "upx pe: import name write out of range".to_string())?;
                    slot[..nm.len()].copy_from_slice(&nm);
                    slot[nm.len()] = 0;
                }
                p += ilen;
            } else if t == 0xff {
                let v = u64::from(le16(obuf, p + 1)?) + ord_mask;
                thunk_put(obuf, newiat, plus, v)?;
                p += 3;
            } else {
                let src = ibuf_at(my_base + i64::from(le32(obuf, p + 1)?))?;
                let v = thunk_get(ibuf, src, plus)?;
                thunk_put(obuf, newiat, plus, v)?;
                p += 5;
            }
            newiat += thunk_size;
        }
        thunk_put(obuf, newiat, plus, 0)?;
        im += 20;
        p += 1;
    }
    Ok(())
}

/// Reloc::finish: group sorted (pos, type) relocations into
/// page blocks, padding each block to a multiple of 4 bytes.
fn finish_relocs(relocs: &[(u32, u32)]) -> Result<Vec<u8>, String> {
    let mut sorted: Vec<(u32, u32)> = relocs.to_vec();
    sorted.sort();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0usize;
    let mut prev: Option<u32> = None;
    while i < sorted.len() {
        let page = sorted[i].0 & !0xfff;
        let start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        while i < sorted.len() && sorted[i].0.wrapping_sub(page) < 0x1000 {
            let (pos, typ) = sorted[i];
            if typ == 0 || typ >= 16 {
                return Err(format!("upx pe: bad reloc type {typ}"));
            }
            if prev == Some(pos) {
                return Err("upx pe: duplicate relocation".into());
            }
            prev = Some(pos);
            let entry = (((typ << 12) | (pos & 0xfff)) as u16).to_le_bytes();
            out.extend_from_slice(&entry);
            i += 1;
        }
        while (out.len() - start) % 4 != 0 {
            out.push(0);
        }
        let sob = (out.len() - start) as u32;
        out[start + 4..start + 8].copy_from_slice(&sob.to_le_bytes());
    }
    Ok(out)
}

fn unpack_pe(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(b"MZ") {
        return Err("upx pe: bad MZ magic".into());
    }
    let pe_off = le32(bytes, 0x3c)? as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0".as_slice()) {
        return Err("upx pe: bad PE signature".into());
    }
    let coff = pe_off + 4;
    let nsects = usize::from(le16(bytes, coff + 2)?);
    let psym_flags = le16(bytes, coff + 18)?;
    let opt_size = usize::from(le16(bytes, coff + 16)?);
    let opt = coff + 20;
    let magic = le16(bytes, opt)?;
    let plus = match magic {
        0x20b => true,
        0x10b => false,
        _ => return Err(format!("upx pe: unknown optional-header magic {magic:#x}")),
    };
    let dirs_off_in_opt = if plus { 112 } else { 96 };
    let ndirs_field = le32(bytes, opt + dirs_off_in_opt - 4)?;
    let ndirs = (ndirs_field.min(16)) as usize;
    // pe_header_t starts at the PE signature.
    let sizeof_oh = (opt + dirs_off_in_opt - pe_off) + ndirs * 8;
    let dirs_off_in_oh = 24 + dirs_off_in_opt;
    let filealign_packed = le32(bytes, opt + 36)?;
    let subsystem = le16(bytes, opt + 68)?;
    let isefi = matches!(subsystem, 10 | 11 | 12 | 13);
    let min_sections = if isefi { 2 } else { 3 };
    if nsects < min_sections {
        return Err("upx pe: too few packed sections".into());
    }
    let sect_off = opt + opt_size;
    let mut isects: Vec<PeSection> = Vec::new();
    let mut isect_names: Vec<[u8; 8]> = Vec::new();
    for i in 0..nsects {
        let o = sect_off + i * 40;
        let mut name = [0u8; 8];
        name.copy_from_slice(
            bytes
                .get(o..o + 8)
                .ok_or_else(|| "upx pe: truncated section table".to_string())?,
        );
        isect_names.push(name);
        isects.push(PeSection {
            vsize: le32(bytes, o + 8)?,
            vaddr: le32(bytes, o + 12)?,
            size: le32(bytes, o + 16)?,
            rawptr: le32(bytes, o + 20)?,
        });
    }
    if &isect_names[0][0..3] != b"UPX" {
        return Err("upx pe: first packed section is not UPX0".into());
    }

    // PackHeader: search 1024 bytes starting 64 bytes before
    // UPX1 raw data (Packer::canUnpack0/readPackHeader).
    let search_start = (isects[1].rawptr as usize)
        .checked_sub(64)
        .ok_or_else(|| "upx pe: UPX1 raw pointer underflow".to_string())?;
    if search_start > bytes.len() {
        return Err("upx pe: PackHeader search starts past EOF".into());
    }
    let search_end = (search_start + 1024).min(bytes.len());
    let mut ph: Option<PackHeader> = None;
    let mut ph_off = 0usize;
    let mut s = search_start;
    while s + 4 <= search_end {
        if &bytes[s..s + 4] == UPX_MAGIC {
            if let Ok(h) = parse_packheader(bytes, s) {
                ph = Some(h);
                ph_off = s;
                break;
            }
        }
        s += 1;
    }
    let ph = ph.ok_or_else(|| "upx pe: PackHeader not found near UPX1".to_string())?;
    if ph.version == 14 {
        return Err(
            "upx pe: exact-layout (PackHeader version 14) is not supported natively".into(),
        );
    }
    if ph.version > 14 {
        return Err(format!(
            "upx pe: PackHeader version {} is not supported natively",
            ph.version
        ));
    }

    let comp_off = ph_off + PACK_HEADER_SIZE;
    let comp = bytes
        .get(comp_off..comp_off + ph.c_len as usize)
        .ok_or_else(|| "upx pe: truncated compressed block".to_string())?;
    if adler32(comp, 1) != ph.c_adler {
        return Err("upx pe: compressed adler32 mismatch".into());
    }
    let mut obuf = decompress_block(ph.method, comp, ph.u_len as usize)?;
    if adler32(&obuf, 1) != ph.u_adler {
        return Err("upx pe: uncompressed adler32 mismatch".into());
    }

    // Original header at the tail: skip = LE32 at u_len - 4.
    let skip = le32(&obuf, obuf.len() - 4)? as usize;
    if skip + sizeof_oh > obuf.len() {
        return Err("upx pe: original header offset out of range".to_string());
    }
    let oh_off = skip;
    let oh_objects = usize::from(le16(&obuf, oh_off + 6)?);
    if oh_objects == 0 || oh_objects > 96 {
        return Err("upx pe: implausible original section count".into());
    }
    let opt_in_oh = oh_off + 24;
    let oh_codesize = le32(&obuf, opt_in_oh + 4)?;
    let oh_codebase = le32(&obuf, opt_in_oh + 20)?;
    let oh_filealign = le32(&obuf, opt_in_oh + 36)?;
    let oh_imagebase: u64 = if plus {
        le64(&obuf, opt_in_oh + 24)?
    } else {
        u64::from(le32(&obuf, opt_in_oh + 28)?)
    };
    let osect_off = skip + sizeof_oh;
    let mut osections: Vec<PeSection> = Vec::new();
    for i in 0..oh_objects {
        let o = osect_off + i * 40;
        osections.push(PeSection {
            vsize: le32(&obuf, o + 8)?,
            vaddr: le32(&obuf, o + 12)?,
            size: le32(&obuf, o + 16)?,
            rawptr: le32(&obuf, o + 20)?,
        });
    }
    let rvamin = osections[0].vaddr;
    let mut extra = osect_off + oh_objects * 40;
    if extra > obuf.len() {
        return Err("upx pe: extra-info offset out of range".into());
    }

    // Packed (ih) and original (oh) directory values.
    let id_dir = |idx: usize| -> (u32, u32) {
        if idx >= ndirs {
            (0, 0)
        } else {
            let at = opt + dirs_off_in_opt + idx * 8;
            (
                le32(bytes, at).unwrap_or(0),
                le32(bytes, at + 4).unwrap_or(0),
            )
        }
    };
    let od_dir = |ob: &[u8], idx: usize| -> Result<(u32, u32), String> {
        // Directories past the stored oh header read as zero
        // (C memcpy's a zero-padded struct); bound by sizeof_oh.
        if dirs_off_in_oh + idx * 8 + 8 > sizeof_oh {
            return Ok((0, 0));
        }
        pe_dir_get(ob, oh_off, dirs_off_in_oh, idx)
    };

    // Export/resource rebuilding is out of scope (see module docs).
    {
        let (od_addr, od_size) = od_dir(&obuf, PEDIR_EXPORT)?;
        if od_size != 0 && od_addr != id_dir(PEDIR_EXPORT).0 {
            return Err("upx pe: export-directory rebuilding is not supported natively".into());
        }
        let (od_addr, od_size) = od_dir(&obuf, PEDIR_RESOURCE)?;
        if od_size != 0 && id_dir(PEDIR_RESOURCE).1 != 0 {
            let _ = od_addr;
            return Err("upx pe: resource-directory rebuilding is not supported natively".into());
        }
    }

    // RELOCS_STRIPPED fixup from the packed header flags.
    if psym_flags & 0x0001 != 0 {
        let oh_flags_now = le16(&obuf, oh_off + 22)?;
        put_le16(&mut obuf, oh_off + 22, oh_flags_now | 0x0001)?;
        pe_dir_set(
            &mut obuf,
            oh_off,
            dirs_off_in_oh,
            PEDIR_BASERELOC,
            Some(0),
            Some(0),
        )?;
    }

    // Unfilter the code segment.
    if ph.filter != 0 {
        let region = oh_codebase.wrapping_sub(rvamin) as usize;
        let rlen = oh_codesize as usize;
        let end = region
            .checked_add(rlen)
            .filter(|&e| e <= obuf.len())
            .ok_or_else(|| "upx pe: filter region out of range".to_string())?;
        unfilter_block(
            &mut obuf[region..end],
            ph.filter,
            ph.filter_cto,
            region as u32,
        )?;
    }

    // Rebuild imports.
    {
        let (od_addr, od_size) = od_dir(&obuf, PEDIR_IMPORT)?;
        if od_addr != 0 && od_size > 20 {
            if nsects < 3 {
                return Err("upx pe: imports present but no UPX2 section".into());
            }
            let ibuf_start = isects[2].rawptr as usize;
            let ibuf_end = ibuf_start
                .checked_add(isects[2].size as usize)
                .filter(|&e| e <= bytes.len())
                .ok_or_else(|| "upx pe: UPX2 section out of range".to_string())?;
            let ibuf: Vec<u8> = bytes[ibuf_start..ibuf_end].to_vec();
            let ord_mask: u64 = if plus { 1u64 << 63 } else { 1u64 << 31 };
            let set_oft = ph.format == 21; // UPX_F_WINCE_ARM
            rebuild_imports(
                &mut obuf,
                &mut extra,
                &ibuf,
                id_dir(PEDIR_IMPORT).0,
                isects[2].vaddr,
                od_addr,
                plus,
                ord_mask,
                set_oft,
                rvamin,
            )?;
        }
    }

    // Rebuild relocations.
    {
        let (od_addr, od_size) = od_dir(&obuf, PEDIR_BASERELOC)?;
        let oh_flags = le16(&obuf, oh_off + 22)?;
        if od_addr != 0 && od_size != 0 && oh_flags & 0x0001 == 0 {
            if od_size == 8 {
                let dest = od_addr.wrapping_sub(rvamin) as usize;
                let slot = obuf
                    .get_mut(dest..dest + 8)
                    .ok_or_else(|| "upx pe: reloc stub write out of range".to_string())?;
                slot.copy_from_slice(&[0, 0, 0, 0, 8, 0, 0, 0]);
            } else {
                let remaining = obuf.len() - extra;
                let mut orig_crelocs: usize = 0;
                let mut big: u8 = 0;
                if remaining >= 8 {
                    orig_crelocs = le32(&obuf, extra)? as usize;
                    extra += 4;
                    if remaining >= 9 {
                        big = *obuf
                            .get(extra)
                            .ok_or_else(|| "upx pe: truncated extra info".to_string())?;
                    }
                }
                if orig_crelocs > obuf.len() {
                    return Err("upx pe: compressed reloc offset out of range".into());
                }
                // Count pass (unoptimizeReloc).
                let mut relocnum: usize = 0;
                {
                    let mut q = orig_crelocs;
                    loop {
                        let b = *obuf
                            .get(q)
                            .ok_or_else(|| "upx pe: truncated compressed relocs".to_string())?;
                        if b == 0 {
                            break;
                        }
                        relocnum += 1;
                        if b >= 0xf0 {
                            if b == 0xf0 && le16(&obuf, q + 1)? == 0 {
                                q += 4;
                            }
                            q += 2;
                        }
                        q += 1;
                    }
                }
                // Delta-decode pass; byte-swap values back to LE.
                let mut pcs: Vec<u32> = Vec::with_capacity(relocnum);
                let mut pc: u32 = u32::MAX; // -4
                let mut q = orig_crelocs;
                for _ in 0..relocnum {
                    let b = *obuf
                        .get(q)
                        .ok_or_else(|| "upx pe: truncated compressed relocs".to_string())?;
                    let delta: u32 = if b < 0xf0 {
                        q += 1;
                        u32::from(b)
                    } else {
                        let mut d = u32::from(b & 0x0f) * 0x10000 + u32::from(le16(&obuf, q + 1)?);
                        q += 3;
                        if d == 0 {
                            d = le32(&obuf, q)?;
                            q += 4;
                        }
                        d
                    };
                    if delta < 4 {
                        return Err("upx pe: overlapping reloc fixups".into());
                    }
                    pc = pc.wrapping_add(delta);
                    if (pc as usize)
                        .checked_add(4)
                        .is_none_or(|e| e > orig_crelocs)
                    {
                        return Err("upx pe: reloc pc out of range".into());
                    }
                    pcs.push(pc);
                    let at = pc as usize;
                    if plus {
                        let v = le64(&obuf, at)?;
                        put_le64(&mut obuf, at, v.swap_bytes())?;
                    } else {
                        let v = le32(&obuf, at)?;
                        put_le32(&mut obuf, at, v.swap_bytes())?;
                    }
                }
                let mut rdata = q + 1;
                let mut relocs: Vec<(u32, u32)> = Vec::new();
                if big & 6 != 0 {
                    // 16-bit reloc lists: zero-terminated LE32s.
                    let read_list = |ob: &[u8], pos: &mut usize| -> Result<Vec<u32>, String> {
                        let mut v = Vec::new();
                        loop {
                            let x = le32(ob, *pos)?;
                            *pos += 4;
                            if x == 0 {
                                break;
                            }
                            v.push(x);
                        }
                        Ok(v)
                    };
                    let low_type: u32 = if big & 4 != 0 { 2 } else { 1 }; // LOW / HIGH
                    for v in read_list(&obuf, &mut rdata)? {
                        relocs.push((v.wrapping_add(rvamin), low_type));
                    }
                    if big & 6 == 6 {
                        for v in read_list(&obuf, &mut rdata)? {
                            relocs.push((v.wrapping_add(rvamin), 1)); // HIGH
                        }
                    }
                }
                for &pc in &pcs {
                    if plus {
                        let v = le64(&obuf, pc as usize)?
                            .wrapping_add(oh_imagebase)
                            .wrapping_add(u64::from(rvamin));
                        put_le64(&mut obuf, pc as usize, v)?;
                        relocs.push((pc.wrapping_add(rvamin), 10)); // DIR64
                    } else {
                        let v = le32(&obuf, pc as usize)?
                            .wrapping_add(oh_imagebase as u32)
                            .wrapping_add(rvamin);
                        put_le32(&mut obuf, pc as usize, v)?;
                        relocs.push((pc.wrapping_add(rvamin), 3)); // HIGHLOW
                    }
                }
                let oxrel = finish_relocs(&relocs)?;
                let dest = od_addr.wrapping_sub(rvamin) as usize;
                let slot = obuf
                    .get_mut(dest..dest + oxrel.len())
                    .ok_or_else(|| "upx pe: reloc directory write out of range".to_string())?;
                slot.copy_from_slice(&oxrel);
                pe_dir_set(
                    &mut obuf,
                    oh_off,
                    dirs_off_in_oh,
                    PEDIR_BASERELOC,
                    None,
                    Some(oxrel.len() as u32),
                )?;
            }
        }
    }

    // Clear IAT and bound-import directories; zero checksum;
    // recompute SizeOfHeaders (all non-exact UPX behaviour).
    for idx in [PEDIR_IAT, PEDIR_BOUND_IMPORT] {
        if dirs_off_in_oh + idx * 8 + 8 <= sizeof_oh {
            pe_dir_set(&mut obuf, oh_off, dirs_off_in_oh, idx, Some(0), Some(0))?;
        }
    }
    put_le32(&mut obuf, opt_in_oh + 64, 0)?;
    let headersize = align_up(
        (pe_off + sizeof_oh + oh_objects * 40) as u64,
        u64::from(oh_filealign),
    )
    .ok_or_else(|| "upx pe: bad original file alignment".to_string())?;
    put_le32(&mut obuf, opt_in_oh + 60, headersize as u32)?;

    // Assemble the output file.
    let overlay_start = align_up(
        u64::from(isects[nsects - 1].rawptr) + u64::from(isects[nsects - 1].size),
        u64::from(filealign_packed),
    )
    .ok_or_else(|| "upx pe: bad packed file alignment".to_string())?;
    let overlay_start = usize::try_from(overlay_start)
        .map_err(|_| "upx pe: overlay offset overflow".to_string())?;
    if overlay_start > bytes.len() {
        return Err("upx pe: overlay starts past EOF".into());
    }
    let overlay = &bytes[overlay_start..];

    let mut sections_end: usize = pe_off + sizeof_oh + oh_objects * 40;
    for s in &osections {
        if s.rawptr != 0 {
            let seclen = align_up(u64::from(s.size), u64::from(oh_filealign))
                .ok_or_else(|| "upx pe: bad original file alignment".to_string())?;
            let end = (s.rawptr as u64)
                .checked_add(seclen)
                .ok_or_else(|| "upx pe: section end overflow".to_string())?;
            let end = usize::try_from(end).map_err(|_| "upx pe: section end overflow")?;
            sections_end = sections_end.max(end);
        }
    }
    let want_len = sections_end
        .checked_add(overlay.len())
        .ok_or_else(|| "upx pe: output size overflow".to_string())?;
    let out_len = (ph.u_file_size as usize).max(want_len);
    if ph.u_file_size as usize > want_len.saturating_add(64 * 1024 * 1024) {
        return Err("upx pe: PackHeader u_file_size implausible".into());
    }
    let mut out = vec![0u8; out_len];
    out[..pe_off].copy_from_slice(&bytes[..pe_off]);
    out[pe_off..pe_off + sizeof_oh + oh_objects * 40]
        .copy_from_slice(&obuf[oh_off..oh_off + sizeof_oh + oh_objects * 40]);
    for s in &osections {
        if s.rawptr == 0 {
            continue;
        }
        let seclen = align_up(u64::from(s.size), u64::from(oh_filealign))
            .ok_or_else(|| "upx pe: bad original file alignment".to_string())?
            as usize;
        let src_off = s.vaddr.wrapping_sub(rvamin) as usize;
        let src = obuf
            .get(src_off..src_off + seclen)
            .ok_or_else(|| "upx pe: section data out of range".to_string())?;
        let dst = s.rawptr as usize;
        out[dst..dst + seclen].copy_from_slice(src);
    }
    if !overlay.is_empty() {
        out[sections_end..sections_end + overlay.len()].copy_from_slice(overlay);
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Dispatch + system fallback

fn native_unpack(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.starts_with(b"\x7fELF") {
        unpack_elf(bytes)
    } else if bytes.starts_with(b"MZ") {
        unpack_pe(bytes)
    } else {
        Err("upx: not an ELF or PE image (no native UPX layout)".into())
    }
}

/// The pre-existing shell-out: run `upx -d` on a temp file.
/// Tries `upx` on PATH first, then the local download used by
/// the test harness at /tmp/opencode/upxbin/upx if present.
fn system_upx_unpack(bytes: &[u8]) -> Result<Vec<u8>, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = std::env::temp_dir();
    let id = std::process::id();
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let src = tmp.join(format!("decompcraft-upx-{id}-{n}.bin"));
    let dst = tmp.join(format!("decompcraft-upx-{id}-{n}-unpacked.bin"));
    std::fs::write(&src, bytes).map_err(|e| e.to_string())?;

    let mut last_err: Option<String> = None;
    for candidate in ["upx", "/tmp/opencode/upxbin/upx"] {
        if candidate == "/tmp/opencode/upxbin/upx" && !std::path::Path::new(candidate).is_file() {
            continue;
        }
        let status = std::process::Command::new(candidate)
            .arg("-d")
            .arg("-o")
            .arg(&dst)
            .arg(&src)
            .status();
        match status {
            Ok(s) if s.success() => {
                let out = std::fs::read(&dst).map_err(|e| e.to_string());
                let _ = std::fs::remove_file(&src);
                let _ = std::fs::remove_file(&dst);
                return out;
            }
            Ok(s) => {
                last_err = Some(format!(
                    "system `upx -d` ({candidate}) failed (exit {s}); install upx or unpack manually"
                ));
                break;
            }
            Err(e) => {
                last_err = Some(format!(
                    "system `upx` ({candidate}) could not be run ({e}); install upx to auto-unpack"
                ));
                // Spawn failure (e.g. not on PATH): try next candidate.
                continue;
            }
        }
    }
    let _ = std::fs::remove_file(&src);
    let _ = std::fs::remove_file(&dst);
    Err(last_err
        .unwrap_or_else(|| "system `upx` not found on PATH; install upx to auto-unpack".into()))
}

/// Unpack a UPX-packed image. Tries the native pure-Rust
/// unpacker first; on failure, falls back to shelling out to
/// a system `upx` binary. The error message says which path(s)
/// failed.
pub fn try_unpack(bytes: &[u8], _path_hint: Option<&std::path::Path>) -> Result<Vec<u8>, String> {
    match native_unpack(bytes) {
        Ok(v) => Ok(v),
        Err(native_err) => match system_upx_unpack(bytes) {
            Ok(v) => Ok(v),
            Err(sys_err) => Err(format!(
                "native UPX unpack failed ({native_err}); system upx fallback failed ({sys_err})"
            )),
        },
    }
}
