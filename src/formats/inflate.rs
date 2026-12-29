//! Pure-Rust DEFLATE (RFC 1951) decoder, std-only, bounds-checked:
//! every malformed stream (bad block type, bad or oversubscribed
//! Huffman code, distance too far back, truncated input) is an `Err`,
//! never a panic. Register with `pub mod inflate;` in `formats/mod.rs`
//! (that file is not edited here); consumers call
//! `crate::formats::inflate::inflate` / `::inflate_zlib`.

/// Decode a raw DEFLATE stream (RFC 1951, no zlib/gzip wrapper).
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
    inflate_bounded(data, None)
}

/// Decode a raw DEFLATE stream with an optional output cap. The cap is
/// checked before every literal or match copy so a compressed bomb
/// fails early instead of exhausting memory.
pub fn inflate_bounded(data: &[u8], max_out: Option<usize>) -> Result<Vec<u8>, String> {
    inflate_bounded_consumed(data, max_out).map(|(out, _)| out)
}

/// Like [`inflate_bounded`], also returning the number of input bytes
/// consumed up to the end of the final DEFLATE block. Callers can use
/// that to validate a gzip/zlib trailer or parse concatenated members.
pub fn inflate_bounded_consumed(
    data: &[u8],
    max_out: Option<usize>,
) -> Result<(Vec<u8>, usize), String> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => decode_stored_block(&mut reader, &mut out, max_out)?,
            1 => {
                let (litlen, dist) = fixed_tables()?;
                decode_compressed_block(&mut reader, &litlen, &dist, &mut out, max_out)?;
            }
            2 => {
                let (litlen, dist) = dynamic_tables(&mut reader)?;
                decode_compressed_block(&mut reader, &litlen, &dist, &mut out, max_out)?;
            }
            _ => return Err(format!("inflate: invalid block type {btype}")),
        }
        if bfinal == 1 {
            let consumed = reader.byte_pos + usize::from(reader.bit_pos != 0);
            return Ok((out, consumed));
        }
    }
}

/// Decode a zlib stream (RFC 1950): validate the 2-byte header
/// (check bits, method 8, window), skip a preset-dictionary id when
/// present, inflate the raw DEFLATE body, and ignore the trailing
/// Adler-32 (decoding stops at the final block, before it).
pub fn inflate_zlib(data: &[u8]) -> Result<Vec<u8>, String> {
    let header = data
        .get(..2)
        .ok_or_else(|| "inflate: truncated zlib header".to_string())?;
    let (cmf, flg) = (header[0], header[1]);
    if (u32::from(cmf) << 8 | u32::from(flg)) % 31 != 0 {
        return Err("inflate: invalid zlib header check bits".to_string());
    }
    if cmf & 0x0f != 8 {
        return Err(format!(
            "inflate: invalid zlib compression method {}",
            cmf & 0x0f
        ));
    }
    if cmf >> 4 > 7 {
        return Err("inflate: invalid zlib window size".to_string());
    }
    let start = if flg & 0x20 != 0 {
        // FDICT: a 4-byte preset-dictionary id follows the header.
        data.get(..6)
            .ok_or_else(|| "inflate: truncated zlib preset dictionary id".to_string())?;
        6
    } else {
        2
    };
    inflate(&data[start..])
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    /// Read `n` bits, least-significant bit first (RFC 1951 3.1.1).
    fn read_bits(&mut self, n: u32) -> Result<u32, String> {
        let mut value = 0u32;
        let mut shift = 0u32;
        while shift < n {
            let byte = *self
                .data
                .get(self.byte_pos)
                .ok_or_else(|| "inflate: truncated stream".to_string())?;
            let take = (8 - self.bit_pos).min(n - shift);
            let mask = ((1u32 << take) - 1) << self.bit_pos;
            value |= (u32::from(byte) & mask) >> self.bit_pos << shift;
            shift += take;
            self.bit_pos += take;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Ok(value)
    }

    /// Discard bits up to the next byte boundary.
    fn align_to_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos += 1;
        }
    }

    /// Read `n` bytes; the reader must be byte-aligned (stored blocks
    /// align first, then read LEN/NLEN/data through here).
    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .byte_pos
            .checked_add(n)
            .ok_or_else(|| "inflate: truncated stream".to_string())?;
        let bytes = self
            .data
            .get(self.byte_pos..end)
            .ok_or_else(|| "inflate: truncated stream".to_string())?;
        self.byte_pos = end;
        Ok(bytes)
    }
}

const MAX_CODE_LENGTH: usize = 15;

struct Huffman {
    counts: [u16; MAX_CODE_LENGTH + 1],
    first_code: [u32; MAX_CODE_LENGTH + 1],
    // Symbols sorted by (code length, symbol value); first_code and
    // counts locate the run for a decoded length.
    symbols: Vec<u16>,
}

impl Huffman {
    /// Build a canonical Huffman decoder from code lengths.
    ///
    /// Oversubscribed sets are rejected. Incomplete sets are rejected
    /// too, except the single 1-bit code (the usual one-distance-code
    /// case, allowed by RFC 1951 3.2.7 / zlib) and an empty distance
    /// code (decoding a symbol from it always fails, so a block that
    /// never uses a distance still decodes).
    fn new(lengths: &[u8], is_distance: bool) -> Result<Huffman, String> {
        let mut counts = [0u16; MAX_CODE_LENGTH + 1];
        let mut total = 0usize;
        let mut max_len = 0usize;
        for &len in lengths {
            if usize::from(len) > MAX_CODE_LENGTH {
                return Err(format!("inflate: code length {len} exceeds 15"));
            }
            counts[usize::from(len)] += 1;
            if len != 0 {
                total += 1;
                max_len = max_len.max(usize::from(len));
            }
        }
        // Kraft sum: `left` is the number of unused codes at this depth.
        let mut left: i32 = 1;
        for len in 1..=MAX_CODE_LENGTH {
            left <<= 1;
            left -= i32::from(counts[len]);
            if left < 0 {
                return Err("inflate: oversubscribed Huffman code".to_string());
            }
        }
        if left > 0 && !(max_len == 1 && total == 1) && !(is_distance && total == 0) {
            return Err("inflate: incomplete Huffman code".to_string());
        }
        let mut first_code = [0u32; MAX_CODE_LENGTH + 1];
        let mut code = 0u32;
        for len in 1..=MAX_CODE_LENGTH {
            // counts[0] (unused symbols) does not enter the recurrence.
            let prev = if len > 1 {
                u32::from(counts[len - 1])
            } else {
                0
            };
            code = (code + prev) << 1;
            first_code[len] = code;
        }
        let mut offsets = [0usize; MAX_CODE_LENGTH + 2];
        for len in 1..=MAX_CODE_LENGTH {
            offsets[len + 1] = offsets[len] + usize::from(counts[len]);
        }
        let mut symbols = vec![0u16; total];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = &mut offsets[usize::from(len)];
                if let Some(dst) = symbols.get_mut(*slot) {
                    *dst = symbol as u16;
                }
                *slot += 1;
            }
        }
        Ok(Huffman {
            counts,
            first_code,
            symbols,
        })
    }

    fn decode(&self, reader: &mut BitReader) -> Result<u16, String> {
        let mut code = 0u32;
        let mut index = 0usize;
        for len in 1..=MAX_CODE_LENGTH {
            code = (code << 1) | reader.read_bits(1)?;
            let count = u32::from(self.counts[len]);
            if count > 0 && code >= self.first_code[len] && code - self.first_code[len] < count {
                let pos = index + (code - self.first_code[len]) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or_else(|| "inflate: invalid Huffman code".to_string());
            }
            index += count as usize;
        }
        Err("inflate: invalid Huffman code".to_string())
    }
}

fn decode_stored_block(
    reader: &mut BitReader,
    out: &mut Vec<u8>,
    max_out: Option<usize>,
) -> Result<(), String> {
    reader.align_to_byte();
    let header = reader.read_bytes(4)?;
    let len = usize::from(u16::from_le_bytes([header[0], header[1]]));
    let nlen = u16::from_le_bytes([header[2], header[3]]);
    if u16::from_le_bytes([header[0], header[1]]) != !nlen {
        return Err("inflate: stored block LEN/NLEN mismatch".to_string());
    }
    if let Some(cap) = max_out
        && out.len().saturating_add(len) > cap
    {
        return Err(format!("inflate: output exceeds {cap}-byte cap"));
    }
    let bytes = reader.read_bytes(len)?;
    out.extend_from_slice(bytes);
    Ok(())
}

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn decode_compressed_block(
    reader: &mut BitReader,
    litlen: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    max_out: Option<usize>,
) -> Result<(), String> {
    loop {
        let symbol = litlen.decode(reader)?;
        match symbol {
            0..=255 => {
                if let Some(cap) = max_out
                    && out.len() >= cap
                {
                    return Err(format!("inflate: output exceeds {cap}-byte cap"));
                }
                out.push(symbol as u8)
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = (symbol - 257) as usize;
                let length = LENGTH_BASE[idx] + reader.read_bits(LENGTH_EXTRA[idx])? as usize;
                let dist_symbol = dist.decode(reader)?;
                if dist_symbol > 29 {
                    return Err(format!("inflate: invalid distance symbol {dist_symbol}"));
                }
                let dist_idx = dist_symbol as usize;
                let distance =
                    DIST_BASE[dist_idx] + reader.read_bits(DIST_EXTRA[dist_idx])? as usize;
                if distance > out.len() {
                    return Err(format!(
                        "inflate: distance too far back (distance {distance}, output {})",
                        out.len()
                    ));
                }
                if let Some(cap) = max_out
                    && out.len().saturating_add(length) > cap
                {
                    return Err(format!("inflate: output exceeds {cap}-byte cap"));
                }
                let start = out.len() - distance;
                for i in 0..length {
                    let byte = out
                        .get(start + i)
                        .copied()
                        .ok_or_else(|| "inflate: distance too far back".to_string())?;
                    out.push(byte);
                }
            }
            _ => return Err(format!("inflate: invalid literal/length symbol {symbol}")),
        }
    }
}

fn fixed_tables() -> Result<(Huffman, Huffman), String> {
    let mut litlen_lengths = [0u8; 288];
    for (symbol, len) in litlen_lengths.iter_mut().enumerate() {
        *len = match symbol {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let dist_lengths = [5u8; 32];
    Ok((
        Huffman::new(&litlen_lengths, false)?,
        Huffman::new(&dist_lengths, true)?,
    ))
}

const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn dynamic_tables(reader: &mut BitReader) -> Result<(Huffman, Huffman), String> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 {
        return Err(format!("inflate: invalid literal/length count {hlit}"));
    }
    if hdist > 30 {
        return Err(format!("inflate: invalid distance count {hdist}"));
    }
    let mut cl_lengths = [0u8; 19];
    for &order_pos in CODE_LENGTH_ORDER.iter().take(hclen) {
        cl_lengths[order_pos] = reader.read_bits(3)? as u8;
    }
    let cl = Huffman::new(&cl_lengths, false)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut idx = 0usize;
    while idx < total {
        let symbol = cl.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[idx] = symbol as u8;
                idx += 1;
            }
            16 => {
                let repeat = 3 + reader.read_bits(2)? as usize;
                if idx == 0 {
                    return Err("inflate: repeat with no previous code length".to_string());
                }
                if idx + repeat > total {
                    return Err("inflate: code length repeat overruns header".to_string());
                }
                let previous = lengths[idx - 1];
                for _ in 0..repeat {
                    lengths[idx] = previous;
                    idx += 1;
                }
            }
            17 | 18 => {
                let repeat = if symbol == 17 {
                    3 + reader.read_bits(3)? as usize
                } else {
                    11 + reader.read_bits(7)? as usize
                };
                if idx + repeat > total {
                    return Err("inflate: code length repeat overruns header".to_string());
                }
                idx += repeat;
            }
            _ => return Err(format!("inflate: invalid code-length symbol {symbol}")),
        }
    }
    if lengths[256] == 0 {
        return Err("inflate: missing end-of-block code".to_string());
    }
    let litlen = Huffman::new(&lengths[..hlit], false)?;
    let dist = Huffman::new(&lengths[hlit..], true)?;
    Ok((litlen, dist))
}
