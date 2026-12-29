//! Bounded LZ4 frame and block decompression, std-only.
//!
//! Encodings follow Yann Collet's "LZ4 Frame Format" (v1.4,
//! github.com/lz4/lz4/doc/lz4_Frame_format.md) and "LZ4 Block Format"
//! (github.com/lz4/lz4/doc/lz4_Block_format.md), including XXH32
//! header/block/content checksums. Skippable frames and the legacy
//! 0x184C2102 magic are accepted; linked-block frames
//! (B.Indep = 0) are rejected because they need a rolling dictionary.
//!
//! Decompression is bounded by `MAX_LZ4_OUT` and every read is
//! bounds-checked, so malformed input returns `Err` rather than
//! panicking or exhausting memory.

/// Hard cap on unpacked bytes for any one input.
pub const MAX_LZ4_OUT: usize = 32 * 1024 * 1024;

const FRAME_MAGIC: u32 = 0x184d_2204;
const LEGACY_MAGIC: u32 = 0x184c_2102;
const SKIPPABLE_BASE: u32 = 0x184d_2a50;
const SKIPPABLE_LAST: u32 = 0x184d_2a5f;

const XXH_P1: u32 = 2654435761;
const XXH_P2: u32 = 2246822519;
const XXH_P3: u32 = 3266489917;
const XXH_P4: u32 = 668265263;
const XXH_P5: u32 = 374761393;

fn le16(bytes: &[u8], off: usize) -> Result<u16, String> {
    let s = bytes
        .get(off..off + 2)
        .ok_or_else(|| "lz4: truncated input".to_string())?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let s = bytes
        .get(off..off + 4)
        .ok_or_else(|| "lz4: truncated input".to_string())?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// XXH32 (Yann Collet, public domain algorithm), used by the LZ4
/// frame header, block and content checksums.
pub fn xxh32(data: &[u8]) -> u32 {
    fn round(acc: u32, input: u32) -> u32 {
        acc.wrapping_add(input.wrapping_mul(XXH_P2))
            .rotate_left(13)
            .wrapping_mul(XXH_P1)
    }
    let mut pos = 0usize;
    let len = data.len();
    let mut h = if len >= 16 {
        let mut v1 = XXH_P1.wrapping_add(XXH_P2);
        let mut v2 = XXH_P2;
        let mut v3 = 0u32;
        let mut v4 = XXH_P1.wrapping_neg();
        while pos + 16 <= len {
            let w = &data[pos..pos + 16];
            v1 = round(v1, u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            v2 = round(v2, u32::from_le_bytes([w[4], w[5], w[6], w[7]]));
            v3 = round(v3, u32::from_le_bytes([w[8], w[9], w[10], w[11]]));
            v4 = round(v4, u32::from_le_bytes([w[12], w[13], w[14], w[15]]));
            pos += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        XXH_P5
    };
    h = h.wrapping_add(len as u32);
    while pos + 4 <= len {
        let v = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        h = h
            .wrapping_add(v.wrapping_mul(XXH_P3))
            .rotate_left(17)
            .wrapping_mul(XXH_P4);
        pos += 4;
    }
    while pos < len {
        h = h
            .wrapping_add(u32::from(data[pos]).wrapping_mul(XXH_P5))
            .rotate_left(11)
            .wrapping_mul(XXH_P1);
        pos += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(XXH_P2);
    h ^= h >> 13;
    h = h.wrapping_mul(XXH_P3);
    h ^= h >> 16;
    h
}

/// Decode one LZ4 block (token + literal run + offset/length
/// sequences) with an output cap.
pub fn decompress_lz4_block(src: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    loop {
        let token = *src
            .get(pos)
            .ok_or_else(|| "lz4: truncated token".to_string())?;
        pos += 1;
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                let b = *src.get(pos).ok_or("lz4: truncated literal length")?;
                pos += 1;
                lit_len = lit_len
                    .checked_add(usize::from(b))
                    .ok_or("lz4: literal length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        let lit_end = pos
            .checked_add(lit_len)
            .filter(|&e| e <= src.len())
            .ok_or("lz4: truncated literals")?;
        if out.len().checked_add(lit_len).is_none_or(|n| n > max_out) {
            return Err(format!("lz4: output exceeds {max_out}-byte cap"));
        }
        out.extend_from_slice(&src[pos..lit_end]);
        pos = lit_end;
        if pos >= src.len() {
            break;
        }
        let offset = usize::from(le16(src, pos)?);
        pos += 2;
        if offset == 0 || offset > out.len() {
            return Err(format!("lz4: invalid match offset {offset}"));
        }
        let mut match_len = usize::from(token & 0x0f) + 4;
        if token & 0x0f == 15 {
            loop {
                let b = *src.get(pos).ok_or("lz4: truncated match length")?;
                pos += 1;
                match_len = match_len
                    .checked_add(usize::from(b))
                    .ok_or("lz4: match length overflow")?;
                if b != 255 {
                    break;
                }
            }
        }
        if out.len().checked_add(match_len).is_none_or(|n| n > max_out) {
            return Err(format!("lz4: output exceeds {max_out}-byte cap"));
        }
        for _ in 0..match_len {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(out)
}

/// Cheap magic check for an LZ4 frame (modern, skippable or legacy).
pub fn detect(bytes: &[u8]) -> bool {
    let Some(magic) = bytes
        .get(..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    else {
        return false;
    };
    magic == FRAME_MAGIC
        || magic == LEGACY_MAGIC
        || (SKIPPABLE_BASE..=SKIPPABLE_LAST).contains(&magic)
}

struct FrameHeader {
    block_max: usize,
    block_checksum: bool,
    content_checksum: bool,
    header_end: usize,
}

fn parse_frame_header(bytes: &[u8], start: usize) -> Result<FrameHeader, String> {
    let flg = *bytes
        .get(start)
        .ok_or_else(|| "lz4: truncated frame header".to_string())?;
    let bd = *bytes
        .get(start + 1)
        .ok_or_else(|| "lz4: truncated frame header".to_string())?;
    if flg >> 6 != 1 {
        return Err(format!("lz4: unsupported frame version {}", flg >> 6));
    }
    if flg & 0x01 != 0 || flg & 0x20 == 0 {
        return Err("lz4: reserved flag set or linked blocks (B.Indep=0)".into());
    }
    if bd & 0x0f != 0 {
        return Err("lz4: invalid block descriptor".into());
    }
    let code = bd >> 4;
    if !(4..=7).contains(&code) {
        return Err(format!("lz4: invalid block maximum size code {code}"));
    }
    let block_max = 64 * 1024usize << (code - 4);
    let mut p = start + 2;
    if flg & 0x08 != 0 {
        p = p
            .checked_add(8)
            .filter(|&q| q <= bytes.len())
            .ok_or("lz4: truncated content size")?;
    }
    if flg & 0x02 != 0 {
        p = p
            .checked_add(4)
            .filter(|&q| q <= bytes.len())
            .ok_or("lz4: truncated dictionary id")?;
    }
    let hc = *bytes.get(p).ok_or("lz4: truncated header checksum")?;
    if ((xxh32(&bytes[start..p]) >> 8) & 0xff) as u8 != hc {
        return Err("lz4: header checksum mismatch".into());
    }
    Ok(FrameHeader {
        block_max,
        block_checksum: flg & 0x10 != 0,
        content_checksum: flg & 0x04 != 0,
        header_end: p + 1,
    })
}

/// Returns the decoded frame payload and the offset just past the
/// frame's endmark / optional content checksum.
fn unpack_frame(bytes: &[u8], start: usize, cap: usize) -> Result<(Vec<u8>, usize), String> {
    let hdr = parse_frame_header(bytes, start)?;
    let mut out = Vec::new();
    let mut pos = hdr.header_end;
    loop {
        let size_word = le32(bytes, pos)?;
        pos += 4;
        if size_word == 0 {
            break;
        }
        let uncompressed = size_word & 0x8000_0000 != 0;
        let size = (size_word & 0x7fff_ffff) as usize;
        if size > hdr.block_max || size > bytes.len() - pos {
            return Err("lz4: block size out of range".into());
        }
        let data = &bytes[pos..pos + size];
        pos += size;
        if hdr.block_checksum {
            if le32(bytes, pos)? != xxh32(data) {
                return Err("lz4: block checksum mismatch".into());
            }
            pos += 4;
        }
        let block = if uncompressed {
            data.to_vec()
        } else {
            decompress_lz4_block(data, hdr.block_max.min(cap.saturating_sub(out.len())))
                .map_err(|e| format!("lz4: {e}"))?
        };
        if block.len() > hdr.block_max || out.len().saturating_add(block.len()) > cap {
            return Err(format!("lz4: output exceeds {cap}-byte cap"));
        }
        out.extend_from_slice(&block);
    }
    if hdr.content_checksum {
        if le32(bytes, pos)? != xxh32(&out) {
            return Err("lz4: content checksum mismatch".into());
        }
        pos += 4;
    }
    Ok((out, pos))
}

fn unpack_legacy(bytes: &[u8], cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 4usize;
    while pos < bytes.len() {
        let size = le32(bytes, pos)? as usize;
        pos += 4;
        if size > bytes.len() - pos {
            return Err("lz4: truncated legacy block".into());
        }
        let block = decompress_lz4_block(&bytes[pos..pos + size], cap.saturating_sub(out.len()))
            .map_err(|e| format!("lz4: {e}"))?;
        out.extend_from_slice(&block);
        pos += size;
    }
    if out.is_empty() {
        return Err("lz4: empty legacy frame".into());
    }
    Ok(out)
}

/// Unpack an LZ4 frame (with skippable frames and legacy frames) under
/// the 32 MiB output cap.
pub fn try_unpack(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if !detect(bytes) {
        return Err("lz4: no LZ4 frame magic".into());
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut frames = 0usize;
    while pos + 4 <= bytes.len() {
        let magic =
            u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        if (SKIPPABLE_BASE..=SKIPPABLE_LAST).contains(&magic) {
            let size = le32(bytes, pos + 4)? as usize;
            pos = pos
                .checked_add(8)
                .and_then(|q| q.checked_add(size))
                .filter(|&q| q <= bytes.len())
                .ok_or("lz4: truncated skippable frame")?;
            continue;
        }
        if magic == LEGACY_MAGIC && frames == 0 {
            return unpack_legacy(bytes, MAX_LZ4_OUT);
        }
        if magic != FRAME_MAGIC {
            return Err(format!("lz4: unexpected magic {magic:#010x} after frame"));
        }
        let (chunk, end) = unpack_frame(bytes, pos + 4, MAX_LZ4_OUT.saturating_sub(out.len()))
            .map_err(|e| format!("lz4: {e}"))?;
        out.extend_from_slice(&chunk);
        pos = end;
        frames += 1;
        if frames > 1024 {
            return Err("lz4: too many concatenated frames".into());
        }
    }
    if frames == 0 && out.is_empty() {
        return Err("lz4: no complete frame".into());
    }
    Ok(out)
}
