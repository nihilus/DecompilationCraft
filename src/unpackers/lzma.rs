//! Pure-Rust LZMA1 decoder for raw LZMA1 streams and the legacy
//! 13-byte `.lzma` (LZMA_Alone) header.
//!
//! This covers the LZMA1 range-coder probability model only: 12
//! states, literal / match / rep-match decoding, the two length
//! coders, the position-slot decoder, spec-pos and align decoders,
//! and the end-of-stream (end-of-payload) marker. LZMA2 chunking,
//! `.xz` containers and BCJ/delta filters are out of scope here; a
//! stream in those formats must be demultiplexed to a raw LZMA1
//! stream by the caller first.

use std::fmt;

pub const LZMA1_HEADER_SIZE: usize = 13;

const PROB_INIT: u16 = 1024;
const NUM_STATES: usize = 12;
const NUM_POS_STATES: usize = 16;
const NUM_LEN_SLOTS: usize = 4;
const NUM_POS_SLOT_BITS: u32 = 6;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_ALIGN_BITS: u32 = 4;
const LITERAL_PROBS_PER_CONTEXT: usize = 0x300;
const SPEC_POS_PROBS: usize = 128;
const EOS_DISTANCE: u32 = u32::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lzma1Header {
    pub props: u8,
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
    pub dict_size: u32,
    pub uncompressed_size: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LzmaError {
    TruncatedInput,
    InvalidProperties(u8),
    InvalidDistance { distance: u64, position: usize },
    SizeMismatch { expected: usize, actual: usize },
    UncompressedSizeTooLarge(u64),
    CorruptStream,
}

impl fmt::Display for LzmaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            LzmaError::TruncatedInput => write!(f, "truncated LZMA1 input"),
            LzmaError::InvalidProperties(props) => {
                write!(f, "invalid LZMA properties byte {props:#04x}")
            }
            LzmaError::InvalidDistance { distance, position } => write!(
                f,
                "LZMA distance {distance} too far back at output position {position}"
            ),
            LzmaError::SizeMismatch { expected, actual } => write!(
                f,
                "LZMA output size mismatch: expected {expected} bytes, stream produced {actual}"
            ),
            LzmaError::UncompressedSizeTooLarge(size) => {
                write!(f, "LZMA uncompressed size {size} does not fit usize")
            }
            LzmaError::CorruptStream => write!(f, "corrupt LZMA1 stream"),
        }
    }
}

impl std::error::Error for LzmaError {}

fn decode_properties(props: u8) -> Result<(u8, u8, u8), LzmaError> {
    if props > 224 {
        return Err(LzmaError::InvalidProperties(props));
    }
    let pb = props / 45;
    let rest = props % 45;
    let lp = rest / 9;
    let lc = rest % 9;
    Ok((lc, lp, pb))
}

/// Parse the 13-byte `.lzma` header: properties byte, dictionary
/// size (little endian) and uncompressed size (little endian,
/// `u64::MAX` meaning unknown / end-marker terminated).
pub fn parse_lzma1_header(input: &[u8]) -> Result<Lzma1Header, LzmaError> {
    let header = input
        .get(..LZMA1_HEADER_SIZE)
        .ok_or(LzmaError::TruncatedInput)?;
    let props = header[0];
    let (lc, lp, pb) = decode_properties(props)?;
    let dict_size = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
    let size = u64::from_le_bytes([
        header[5], header[6], header[7], header[8], header[9], header[10], header[11], header[12],
    ]);
    Ok(Lzma1Header {
        props,
        lc,
        lp,
        pb,
        dict_size,
        uncompressed_size: if size == u64::MAX { None } else { Some(size) },
    })
}

struct RangeDecoder<'a> {
    input: &'a [u8],
    position: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(input: &'a [u8]) -> Result<Self, LzmaError> {
        let mut decoder = Self {
            input,
            position: 0,
            range: u32::MAX,
            code: 0,
        };
        for _ in 0..5 {
            let byte = decoder.read_byte()?;
            decoder.code = (decoder.code << 8) | u32::from(byte);
        }
        Ok(decoder)
    }

    fn read_byte(&mut self) -> Result<u8, LzmaError> {
        let byte = *self
            .input
            .get(self.position)
            .ok_or(LzmaError::TruncatedInput)?;
        self.position += 1;
        Ok(byte)
    }

    fn normalize(&mut self) -> Result<(), LzmaError> {
        if self.range < 0x0100_0000 {
            self.range <<= 8;
            let byte = self.read_byte()?;
            self.code = (self.code << 8) | u32::from(byte);
        }
        Ok(())
    }

    fn decode_bit(&mut self, prob: &mut u16) -> Result<u32, LzmaError> {
        let bound = (self.range >> 11) * u32::from(*prob);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            *prob -= *prob >> 5;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    fn decode_direct_bits(&mut self, count: u32) -> Result<u32, LzmaError> {
        let mut result = 0u32;
        for _ in 0..count {
            self.range >>= 1;
            if self.code >= self.range {
                self.code -= self.range;
                result = (result << 1) | 1;
            } else {
                result <<= 1;
            }
            self.normalize()?;
        }
        Ok(result)
    }
}

fn decode_prob(
    decoder: &mut RangeDecoder<'_>,
    probs: &mut [u16],
    index: usize,
) -> Result<u32, LzmaError> {
    let prob = probs.get_mut(index).ok_or(LzmaError::CorruptStream)?;
    decoder.decode_bit(prob)
}

fn decode_bit_tree(
    decoder: &mut RangeDecoder<'_>,
    probs: &mut [u16],
    num_bits: u32,
) -> Result<u32, LzmaError> {
    let mut node = 1usize;
    for _ in 0..num_bits {
        let bit = decode_prob(decoder, probs, node)?;
        node = (node << 1) | bit as usize;
    }
    Ok((node - (1usize << num_bits)) as u32)
}

fn decode_reverse_bit_tree(
    decoder: &mut RangeDecoder<'_>,
    probs: &mut [u16],
    start_index: usize,
    num_bits: u32,
) -> Result<u32, LzmaError> {
    let mut node = 1usize;
    let mut value = 0u32;
    for i in 0..num_bits {
        let bit = decode_prob(decoder, probs, start_index + node - 1)?;
        node = (node << 1) | bit as usize;
        value |= bit << i;
    }
    Ok(value)
}

#[derive(Clone)]
struct LengthCoder {
    choice: u16,
    choice2: u16,
    low_coder: [[u16; 8]; NUM_POS_STATES],
    mid_coder: [[u16; 8]; NUM_POS_STATES],
    high_coder: [u16; 256],
}

impl LengthCoder {
    fn new() -> Self {
        Self {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low_coder: [[PROB_INIT; 8]; NUM_POS_STATES],
            mid_coder: [[PROB_INIT; 8]; NUM_POS_STATES],
            high_coder: [PROB_INIT; 256],
        }
    }
}

fn decode_length(
    decoder: &mut RangeDecoder<'_>,
    coder: &mut LengthCoder,
    pos_state: usize,
) -> Result<u32, LzmaError> {
    if decoder.decode_bit(&mut coder.choice)? == 0 {
        decode_bit_tree(decoder, &mut coder.low_coder[pos_state], 3)
    } else if decoder.decode_bit(&mut coder.choice2)? == 0 {
        Ok(8 + decode_bit_tree(decoder, &mut coder.mid_coder[pos_state], 3)?)
    } else {
        Ok(16 + decode_bit_tree(decoder, &mut coder.high_coder, 8)?)
    }
}

struct Decoder<'a> {
    range_decoder: RangeDecoder<'a>,
    state: usize,
    reps: [u32; 4],
    lc: u8,
    literal_probs: Vec<u16>,
    lp_mask: usize,
    pos_mask: usize,
    is_match: [[u16; NUM_POS_STATES]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep_long: [[u16; NUM_POS_STATES]; NUM_STATES],
    len_coder: LengthCoder,
    rep_len_coder: LengthCoder,
    pos_slot_probs: [[u16; 64]; NUM_LEN_SLOTS],
    spec_pos_probs: [u16; SPEC_POS_PROBS],
    align_probs: [u16; 16],
}

impl<'a> Decoder<'a> {
    fn new(lc: u8, lp: u8, pb: u8, input: &'a [u8]) -> Result<Self, LzmaError> {
        let num_literal_contexts = 1usize << (u32::from(lc) + u32::from(lp));
        Ok(Self {
            range_decoder: RangeDecoder::new(input)?,
            state: 0,
            reps: [0; 4],
            lc,
            literal_probs: vec![PROB_INIT; num_literal_contexts * LITERAL_PROBS_PER_CONTEXT],
            lp_mask: (1usize << lp) - 1,
            pos_mask: (1usize << pb) - 1,
            is_match: [[PROB_INIT; NUM_POS_STATES]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep_long: [[PROB_INIT; NUM_POS_STATES]; NUM_STATES],
            len_coder: LengthCoder::new(),
            rep_len_coder: LengthCoder::new(),
            pos_slot_probs: [[PROB_INIT; 64]; NUM_LEN_SLOTS],
            spec_pos_probs: [PROB_INIT; SPEC_POS_PROBS],
            align_probs: [PROB_INIT; 16],
        })
    }

    fn decode_literal(&mut self, output: &[u8]) -> Result<u8, LzmaError> {
        let previous_byte = output.last().copied().unwrap_or(0);
        let high = if self.lc == 0 {
            0
        } else {
            usize::from(previous_byte >> (8 - self.lc))
        };
        let context = ((output.len() & self.lp_mask) << self.lc) | high;
        let base = context * LITERAL_PROBS_PER_CONTEXT;

        if self.state < 7 {
            let mut node = 1usize;
            while node < 0x100 {
                let bit = decode_prob(
                    &mut self.range_decoder,
                    &mut self.literal_probs,
                    base + node,
                )?;
                node = (node << 1) | bit as usize;
            }
            return Ok((node - 0x100) as u8);
        }

        let distance = self.reps[0] as usize;
        let source_position =
            output
                .len()
                .checked_sub(distance + 1)
                .ok_or_else(|| LzmaError::InvalidDistance {
                    distance: u64::from(self.reps[0]) + 1,
                    position: output.len(),
                })?;
        let mut match_byte =
            *output
                .get(source_position)
                .ok_or_else(|| LzmaError::InvalidDistance {
                    distance: u64::from(self.reps[0]) + 1,
                    position: output.len(),
                })?;

        let mut node = 1usize;
        loop {
            let match_bit = usize::from(match_byte >> 7);
            match_byte <<= 1;
            let index = base + 0x100 + (match_bit << 8) + node;
            let bit = decode_prob(&mut self.range_decoder, &mut self.literal_probs, index)?;
            node = (node << 1) | bit as usize;
            if bit as usize != match_bit || node >= 0x100 {
                break;
            }
        }
        while node < 0x100 {
            let bit = decode_prob(
                &mut self.range_decoder,
                &mut self.literal_probs,
                base + node,
            )?;
            node = (node << 1) | bit as usize;
        }
        Ok((node - 0x100) as u8)
    }

    fn decode_distance(&mut self, len_symbol: u32) -> Result<u32, LzmaError> {
        let len_slot = usize::try_from(len_symbol.min(3)).map_err(|_| LzmaError::CorruptStream)?;
        let slot = decode_bit_tree(
            &mut self.range_decoder,
            &mut self.pos_slot_probs[len_slot],
            NUM_POS_SLOT_BITS,
        )?;
        if slot < 4 {
            return Ok(slot);
        }
        let num_direct_bits = (slot >> 1) - 1;
        let mut distance = (2 | (slot & 1)) << num_direct_bits;
        if slot < END_POS_MODEL_INDEX {
            let start_index = (distance - slot) as usize;
            distance += decode_reverse_bit_tree(
                &mut self.range_decoder,
                &mut self.spec_pos_probs,
                start_index,
                num_direct_bits,
            )?;
        } else {
            distance += self
                .range_decoder
                .decode_direct_bits(num_direct_bits - NUM_ALIGN_BITS)?
                << NUM_ALIGN_BITS;
            distance += decode_reverse_bit_tree(
                &mut self.range_decoder,
                &mut self.align_probs,
                1,
                NUM_ALIGN_BITS,
            )?;
        }
        Ok(distance)
    }
}

fn literal_state_update(state: usize) -> usize {
    if state < 4 {
        0
    } else if state < 10 {
        state - 3
    } else {
        state - 6
    }
}

fn copy_from_distance(
    output: &mut Vec<u8>,
    distance_minus_one: u32,
    length: u32,
    expected_size: Option<usize>,
) -> Result<(), LzmaError> {
    let position = output.len();
    let distance = distance_minus_one as usize;
    if distance >= position {
        return Err(LzmaError::InvalidDistance {
            distance: u64::from(distance_minus_one) + 1,
            position,
        });
    }
    if let Some(expected) = expected_size {
        let remaining = expected
            .checked_sub(position)
            .ok_or(LzmaError::SizeMismatch {
                expected,
                actual: position,
            })?;
        if (length as usize) > remaining {
            return Err(LzmaError::SizeMismatch {
                expected,
                actual: position + length as usize,
            });
        }
    }
    for _ in 0..length {
        let index = output.len() - distance - 1;
        let byte = output[index];
        output.push(byte);
    }
    Ok(())
}

/// Decode a raw LZMA1 stream (no 13-byte header).
///
/// `props` is the encoded properties byte, `dict_size` the header
/// dictionary size. The full output is retained while decoding, so
/// distances are validated against the produced output rather than
/// `dict_size`; the parameter is kept for parity with the `.lzma`
/// header. Decoding stops at the end marker, or as soon as
/// `expected_size` bytes have been produced when it is `Some` (the
/// known-size `.lzma` variant, which may omit the end marker).
/// `None` requires the end marker.
pub fn decompress_lzma1(
    props: u8,
    dict_size: u32,
    input: &[u8],
    expected_size: Option<usize>,
) -> Result<Vec<u8>, LzmaError> {
    let (lc, lp, pb) = decode_properties(props)?;
    let _ = dict_size;
    if expected_size == Some(0) {
        return Ok(Vec::new());
    }

    let mut decoder = Decoder::new(lc, lp, pb, input)?;
    let mut output = Vec::new();

    loop {
        if let Some(expected) = expected_size {
            if output.len() >= expected {
                break;
            }
        }
        let state = decoder.state;
        let pos_state = output.len() & decoder.pos_mask;

        if decode_prob(
            &mut decoder.range_decoder,
            &mut decoder.is_match[state],
            pos_state,
        )? == 0
        {
            let byte = decoder.decode_literal(&output)?;
            output.push(byte);
            decoder.state = literal_state_update(state);
            continue;
        }

        if decode_prob(&mut decoder.range_decoder, &mut decoder.is_rep, state)? != 0 {
            // Rep match.
            let distance =
                if decode_prob(&mut decoder.range_decoder, &mut decoder.is_rep_g0, state)? == 0 {
                    if decode_prob(
                        &mut decoder.range_decoder,
                        &mut decoder.is_rep_long[state],
                        pos_state,
                    )? == 0
                    {
                        decoder.state = if state < 7 { 9 } else { 11 };
                        copy_from_distance(&mut output, decoder.reps[0], 1, expected_size)?;
                        continue;
                    }
                    decoder.reps[0]
                } else {
                    let chosen =
                        if decode_prob(&mut decoder.range_decoder, &mut decoder.is_rep_g1, state)?
                            == 0
                        {
                            decoder.reps[1]
                        } else {
                            let chosen = if decode_prob(
                                &mut decoder.range_decoder,
                                &mut decoder.is_rep_g2,
                                state,
                            )? == 0
                            {
                                decoder.reps[2]
                            } else {
                                let chosen = decoder.reps[3];
                                decoder.reps[3] = decoder.reps[2];
                                chosen
                            };
                            decoder.reps[2] = decoder.reps[1];
                            chosen
                        };
                    decoder.reps[1] = decoder.reps[0];
                    decoder.reps[0] = chosen;
                    chosen
                };

            let len_symbol = {
                let pos_state = pos_state;
                decode_length(
                    &mut decoder.range_decoder,
                    &mut decoder.rep_len_coder,
                    pos_state,
                )?
            };
            decoder.state = if state < 7 { 8 } else { 11 };
            copy_from_distance(&mut output, distance, len_symbol + 2, expected_size)?;
            continue;
        }

        // Simple match.
        decoder.reps[3] = decoder.reps[2];
        decoder.reps[2] = decoder.reps[1];
        decoder.reps[1] = decoder.reps[0];
        let len_symbol = decode_length(
            &mut decoder.range_decoder,
            &mut decoder.len_coder,
            pos_state,
        )?;
        decoder.state = if state < 7 { 7 } else { 10 };
        let distance = decoder.decode_distance(len_symbol)?;
        if distance == EOS_DISTANCE {
            if let Some(expected) = expected_size {
                if output.len() != expected {
                    return Err(LzmaError::SizeMismatch {
                        expected,
                        actual: output.len(),
                    });
                }
            }
            break;
        }
        decoder.reps[0] = distance;
        copy_from_distance(&mut output, distance, len_symbol + 2, expected_size)?;
    }

    Ok(output)
}

/// Decode a complete `.lzma` stream: 13-byte header followed by the
/// raw LZMA1 stream. Bytes after the end marker (when the header
/// size is unknown) are ignored by the raw decoder.
pub fn decompress_lzma1_stream(input: &[u8]) -> Result<Vec<u8>, LzmaError> {
    let header = parse_lzma1_header(input)?;
    let expected_size = match header.uncompressed_size {
        Some(size) => {
            Some(usize::try_from(size).map_err(|_| LzmaError::UncompressedSizeTooLarge(size))?)
        }
        None => None,
    };
    let raw = input
        .get(LZMA1_HEADER_SIZE..)
        .ok_or(LzmaError::TruncatedInput)?;
    decompress_lzma1(header.props, header.dict_size, raw, expected_size)
}
