//! LLVM bitcode (`.bc`) loader: honest container walk, no IR decode.
//!
//! Detects a plain LLVM bitstream (`BC\xc0\xde`, written by
//! `writeBitcodeHeader` in `BitcodeWriter.cpp` as `'B'`, `'C'`, then the
//! nibbles `0x0, 0xC, 0xE, 0xD`) and the 20-byte wrapper header
//! (`0x0B17C0DE` little-endian, then version, offset, size and CPU type
//! as LE u32s; the Apple/Darwin `<arch>` wrapper uses the same header —
//! `emitDarwinBCHeaderAndTrailer` in `BitcodeWriter.cpp`). The parser
//! core, [`parse_bitcode`], is std-only and returns a [`BitcodeInfo`].
//!
//! What is walked, length-accurately, so the stream stays in sync:
//! `ENTER_SUBBLOCK` (block id VBR-8, new abbrev width VBR-4, align-32,
//! block length in 32-bit words), `END_BLOCK` (align-32, checked
//! against the declared block length), `DEFINE_ABBREV` (operand kinds
//! literal / Fixed / VBR / Array / Char6 / Blob, including the reader's
//! Fixed(0)/VBR(0)-as-literal-0 rule from `ReadAbbrevRecord` in
//! `BitstreamReader.cpp`), `UNABBREV_RECORD` (code and operands as
//! VBR-6), and abbreviated records (see `readRecord` in
//! `BitstreamReader.cpp`: Array is second-to-last with its element
//! encoding last; Blob is a VBR-6 byte count, align-32, the bytes, then
//! tail padding to a 4-byte multiple). Abbreviations defined inside a
//! `BLOCKINFO_BLOCK` (id 0) are routed to the block named by the
//! preceding `SETBID` record and seed every later block of that id
//! (`ReadBlockInfoBlock` moves them out of the BLOCKINFO frame; the
//! writer does the same in `EmitBlockInfoAbbrev`). Clang-written files
//! rely on this: `BLOCKINFO` sits inside `MODULE_BLOCK` and defines the
//! abbreviations its sub-blocks (TYPE, CONSTANTS, FUNCTION, ...) use.
//!
//! Record extraction is limited to what can be cited from
//! `LLVMBitCodes.h` (llvmorg-18.1.3): block ids `MODULE_BLOCK_ID`=8,
//! `PARAMATTR_BLOCK_ID`=9, `PARAMATTR_GROUP_BLOCK_ID`=10,
//! `CONSTANTS_BLOCK_ID`=11, `FUNCTION_BLOCK_ID`=12,
//! `IDENTIFICATION_BLOCK_ID`=13, `VALUE_SYMTAB_BLOCK_ID`=14,
//! `METADATA_BLOCK_ID`=15, `METADATA_ATTACHMENT_ID`=16,
//! `TYPE_BLOCK_ID_NEW`=17, `USELIST_BLOCK_ID`=18,
//! `MODULE_STRTAB_BLOCK_ID`=19, `GLOBALVAL_SUMMARY_BLOCK_ID`=20,
//! `OPERAND_BUNDLE_TAGS_BLOCK_ID`=21, `METADATA_KIND_BLOCK_ID`=22,
//! `STRTAB_BLOCK_ID`=23, `FULL_LTO_GLOBALVAL_SUMMARY_BLOCK_ID`=24,
//! `SYMTAB_BLOCK_ID`=25, `SYNC_SCOPE_NAMES_BLOCK_ID`=26 (counting the
//! `BlockIDs` enum from `FIRST_APPLICATION_BLOCKID`=8), and standard
//! block 0 (`BLOCKINFO_BLOCK_ID` in `BitCodeEnums.h`). From
//! `MODULE_BLOCK` (8): `VERSION` (code 1, first wins),
//! `TRIPLE` (2) and `SOURCE_FILENAME` (16) as byte strings, and
//! `FUNCTION` (8) records. Since module version 2 the first two
//! FUNCTION operands are a string-table offset and size naming the
//! function (`MODULE_CODE_FUNCTION` in the LLVM BitCodeFormat doc);
//! they are resolved against the `STRTAB_BLOCK` (23) blob
//! (`STRTAB_BLOB`, code 1, a single Blob operand; strings are not
//! NUL-terminated) when the walk reaches it. For version < 2 records
//! there is no strtab pair, so functions are only counted — names then
//! live in `VALUE_SYMTAB_BLOCK` FNENTRY records, which this loader
//! does not read. From `TYPE_BLOCK` (17): `NUMENTRY` (code 1) declares
//! the type count; failing that, every other record adds one type.
//! From `IDENTIFICATION_BLOCK` (13): the `STRING` record (code 1, a
//! producer string such as `LLVM18.1.3`; there is no
//! MODULE_IDENTIFIER record in `LLVMBitCodes.h`).
//!
//! Explicit limits: `FUNCTION_BLOCK` (12) bodies are stepped over
//! record by record to stay in sync but their instructions are not
//! decoded, and neither are `CONSTANTS_BLOCK` / `METADATA_BLOCK`
//! records interpreted. Full LLVM IR decode is research-level work
//! and is not faked here. The native-object-file wrapper (bitcode
//! embedded in a Mach-O/ELF object) and clang offload bundles are not
//! recognised. Multi-module concatenations report first-wins
//! version/triple/source fields.
//!
//! Registration (the integrator adds this to `formats/mod.rs`):
//! `pub mod bitcode;` and `Box::new(bitcode::BitcodeLoader),` in
//! `loaders()` before `raw::RawLoader`.
//!
//! Status: RESEARCH (container walk verified against clang-18 output
//! with `llvm-bcanalyzer-18`, see the tests).

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, PseudoLine};
use std::collections::HashMap;
use std::path::PathBuf;

pub struct BitcodeLoader;

/// Plain bitstream magic: bytes `B C 0xC0 0xDE`.
const BC_MAGIC: [u8; 4] = [b'B', b'C', 0xC0, 0xDE];
/// Wrapper magic as a little-endian u32 (`0x0B17C0DE`, bytes DE C0 17 0B).
pub const WRAPPER_MAGIC: u32 = 0x0B17_C0DE;
/// Wrapper header size in bytes (five LE u32 fields, `BWH_HeaderSize`).
const WRAPPER_HEADER_SIZE: usize = 20;

// Standard abbrev ids (`FixedAbbrevIDs` in BitCodeEnums.h).
pub const ABBREV_END_BLOCK: u32 = 0;
pub const ABBREV_ENTER_SUBBLOCK: u32 = 1;
pub const ABBREV_DEFINE_ABBREV: u32 = 2;
pub const ABBREV_UNABBREV_RECORD: u32 = 3;
const FIRST_APPLICATION_ABBREV: u32 = 4;

// Block ids (`StandardBlockIDs` / `BlockIDs`; see module docs).
pub const BLOCKINFO_BLOCK_ID: u32 = 0;
pub const MODULE_BLOCK_ID: u32 = 8;
pub const FUNCTION_BLOCK_ID: u32 = 12;
pub const IDENTIFICATION_BLOCK_ID: u32 = 13;
pub const TYPE_BLOCK_ID: u32 = 17;
pub const STRTAB_BLOCK_ID: u32 = 23;
/// Sentinel for the synthetic root frame (above any real block id).
const ROOT_BLOCK_ID: u32 = u32::MAX;

// Record codes used here (`BlockInfoCodes`, `ModuleCodes`,
// `IdentificationCodes`, TYPE_CODE_NUMENTRY, STRTAB_BLOB).
pub const BLOCKINFO_CODE_SETBID: u64 = 1;
pub const MODULE_CODE_VERSION: u64 = 1;
pub const MODULE_CODE_TRIPLE: u64 = 2;
pub const MODULE_CODE_FUNCTION: u64 = 8;
pub const MODULE_CODE_SOURCE_FILENAME: u64 = 16;
pub const IDENTIFICATION_CODE_STRING: u64 = 1;
pub const TYPE_CODE_NUMENTRY: u64 = 1;
pub const STRTAB_BLOB: u64 = 1;

// Caps: anything past these is malformed for this walker's purposes.
const MAX_BLOCKS: usize = 100_000;
const MAX_RECORDS: usize = 10_000_000;
const MAX_BLOCK_DEPTH: usize = 128;
const MAX_ABBREVS_PER_BLOCK: usize = 8_192;
const MAX_ABBREV_OPS: u64 = 256;
const MAX_OPS_PER_RECORD: u64 = 1_000_000;
const MAX_BLOB_BYTES: u64 = 256 * 1024 * 1024;
/// Placeholder functions materialised by the loader (the parser
/// itself keeps every FUNCTION record it walks).
const MAX_PLACEHOLDER_FUNCTIONS: usize = 4_096;
const MAX_NAMES_IN_MESSAGE: usize = 20;

/// The 20-byte wrapper header (`BitcodeWrapperHeader` offsets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrapperInfo {
    pub version: u32,
    pub offset: u32,
    pub size: u32,
    pub cpu_type: u32,
}

/// One `MODULE_CODE_FUNCTION` record, in file order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionRecordInfo {
    /// Resolved via the string table (module version >= 2), when the
    /// offset/size pair lies inside a STRTAB blob seen by the walk.
    pub name: Option<String>,
    /// First two operands for version >= 2; `None` for older layouts.
    pub strtab_offset: Option<u64>,
    pub strtab_size: Option<u64>,
    /// Function type index (operand 2 for v2, operand 0 for v1).
    pub type_index: Option<u64>,
    /// The `isproto` operand: true for declarations.
    pub is_declaration: bool,
    /// Byte offset of the record start in the original file
    /// (wrapper offset plus inner stream byte offset).
    pub file_offset: u64,
    /// Number of STRTAB blobs completed before this record; the name
    /// is resolved against that blob first, then earlier ones.
    pub strtab_index_hint: usize,
}

/// What the container walk found. No instruction-level information:
/// function bodies are counted (`function_block_count`), not decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BitcodeInfo {
    pub wrapper: Option<WrapperInfo>,
    /// First `MODULE_CODE_VERSION` operand seen (clang 18 writes 2).
    pub module_version: Option<u64>,
    pub triple: Option<String>,
    pub source_filename: Option<String>,
    /// IDENTIFICATION_BLOCK producer string, when present.
    pub identification_string: Option<String>,
    /// ENTER_SUBBLOCK records seen with id 8.
    pub module_count: usize,
    /// ENTER_SUBBLOCK records seen with id 12 (defined bodies).
    pub function_block_count: usize,
    /// Every FUNCTION record in MODULE_BLOCK, in order.
    pub functions: Vec<FunctionRecordInfo>,
    /// Declared by TYPE_CODE_NUMENTRY when present, else the count of
    /// non-NUMENTRY records across TYPE_BLOCKs.
    pub type_count: u64,
    pub block_count: usize,
    pub record_count: usize,
    /// DEFINE_ABBREV records parsed, BLOCKINFO ones included.
    pub abbrev_count: usize,
}

impl BitcodeInfo {
    pub fn function_count(&self) -> usize {
        self.functions.len()
    }

    pub fn named_function_count(&self) -> usize {
        self.functions.iter().filter(|f| f.name.is_some()).count()
    }
}

/// Structural detection: plain `BC\xc0\xde` magic, or the wrapper
/// magic as the first little-endian u32.
pub fn detect_bitcode(bytes: &[u8]) -> bool {
    if bytes.starts_with(&BC_MAGIC) {
        return true;
    }
    bytes.len() >= 4 && u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == WRAPPER_MAGIC
}

/// Parse an LLVM bitcode stream (plain or wrapper-headed) into a
/// [`BitcodeInfo`]. Errs on bad magic, truncated or mis-sized blocks,
/// invalid abbreviations, implausible counts, and anything past the
/// caps in this module.
pub fn parse_bitcode(bytes: &[u8]) -> Result<BitcodeInfo, String> {
    let (inner, wrapper, base_offset) = unwrap_stream(bytes)?;
    if inner.len() < 4 {
        return Err("bitcode stream shorter than its 4-byte magic".to_string());
    }
    // LLVM's reader rejects streams whose size is not a multiple of 4
    // (`initStream` in BitcodeReader.cpp).
    if inner.len() % 4 != 0 {
        return Err(format!(
            "bitcode stream size {} is not a multiple of 4 bytes",
            inner.len()
        ));
    }
    if &inner[0..4] != &BC_MAGIC {
        return Err("bitcode stream does not start with 'BC\\xc0\\xde'".to_string());
    }

    let mut reader = BitReader {
        bytes: inner,
        bit_pos: 32,
    };
    let total_bits = reader.total_bits();
    let mut frames: Vec<Frame> = vec![Frame {
        block_id: ROOT_BLOCK_ID,
        abbrev_width: 2,
        abbrevs: Vec::new(),
        end_bit: total_bits,
        set_bid: None,
        module_version: None,
        type_records: 0,
        type_declared: None,
    }];
    let mut block_info: HashMap<u32, Vec<Abbrev>> = HashMap::new();
    let mut state = State::default();

    loop {
        if reader.bit_pos >= total_bits {
            if frames.len() == 1 {
                break;
            }
            return Err(format!(
                "unexpected end of bitstream inside block {} at bit {}",
                frames.last().unwrap().block_id,
                reader.bit_pos
            ));
        }
        let record_start_bit = reader.bit_pos;
        let cur_width = frames.last().unwrap().abbrev_width;
        let abbrev_id = reader.read_bits(cur_width)? as u32;
        match abbrev_id {
            ABBREV_END_BLOCK => {
                if frames.len() == 1 {
                    // Trailing zero padding after the last top-level
                    // block: accept an all-zero rest of stream.
                    let aligned = align_up(reader.bit_pos, 32);
                    if aligned >= total_bits || reader.bits_from(reader.bit_pos).all(|b| b == 0) {
                        break;
                    }
                    return Err(format!("END_BLOCK at top level at bit {record_start_bit}"));
                }
                reader.align32()?;
                let frame = frames.pop().unwrap();
                if reader.bit_pos != frame.end_bit {
                    return Err(format!(
                        "block {} ended at bit {} but its block length declares end bit {}",
                        frame.block_id, reader.bit_pos, frame.end_bit
                    ));
                }
                if frame.block_id == TYPE_BLOCK_ID {
                    state.type_count += frame.type_declared.unwrap_or(frame.type_records);
                }
            }
            ABBREV_ENTER_SUBBLOCK => {
                let block_id = reader.read_vbr(8)?;
                if block_id > u32::MAX as u64 {
                    return Err(format!("ENTER_SUBBLOCK block id {block_id} out of range"));
                }
                let block_id = block_id as u32;
                let new_width = reader.read_vbr(4)?;
                if new_width == 0 || new_width > 32 {
                    return Err(format!(
                        "ENTER_SUBBLOCK for block {block_id} has abbrev width {new_width}"
                    ));
                }
                reader.align32()?;
                let words = reader.read_bits(32)?;
                let end_bit = reader
                    .bit_pos
                    .checked_add(words.checked_mul(32).ok_or("block length overflow")?)
                    .ok_or("block length overflow")?;
                if end_bit > total_bits {
                    return Err(format!(
                        "block {block_id} declares end bit {end_bit} past stream end {total_bits}"
                    ));
                }
                state.block_count += 1;
                if state.block_count > MAX_BLOCKS {
                    return Err(format!("too many blocks (cap {MAX_BLOCKS})"));
                }
                if frames.len() > MAX_BLOCK_DEPTH {
                    return Err(format!("block nesting past depth cap {MAX_BLOCK_DEPTH}"));
                }
                let abbrevs = block_info.get(&block_id).cloned().unwrap_or_default();
                if block_id == MODULE_BLOCK_ID {
                    state.module_count += 1;
                }
                if block_id == FUNCTION_BLOCK_ID {
                    state.function_block_count += 1;
                }
                frames.push(Frame {
                    block_id,
                    abbrev_width: new_width as u32,
                    abbrevs,
                    end_bit,
                    set_bid: None,
                    module_version: None,
                    type_records: 0,
                    type_declared: None,
                });
            }
            ABBREV_DEFINE_ABBREV => {
                let abbrev = read_abbrev_def(&mut reader)?;
                state.abbrev_count += 1;
                let frame = frames.last_mut().unwrap();
                if frame.block_id == BLOCKINFO_BLOCK_ID {
                    let target = frame.set_bid.ok_or_else(|| {
                        "DEFINE_ABBREV in BLOCKINFO before any SETBID".to_string()
                    })?;
                    let list = block_info.entry(target).or_default();
                    if list.len() >= MAX_ABBREVS_PER_BLOCK {
                        return Err(format!(
                            "too many BLOCKINFO abbrevs for block {target} (cap {MAX_ABBREVS_PER_BLOCK})"
                        ));
                    }
                    list.push(abbrev);
                } else {
                    if frame.abbrevs.len() >= MAX_ABBREVS_PER_BLOCK {
                        return Err(format!(
                            "too many abbrevs in block {} (cap {MAX_ABBREVS_PER_BLOCK})",
                            frame.block_id
                        ));
                    }
                    frame.abbrevs.push(abbrev);
                }
            }
            ABBREV_UNABBREV_RECORD => {
                let (code, ops, blob) = read_unabbrev_record(&mut reader)?;
                state.record_count += 1;
                check_record_cap(&state)?;
                handle_record(
                    &mut frames,
                    &mut state,
                    base_offset,
                    code,
                    &ops,
                    blob.as_deref(),
                    record_start_bit,
                );
            }
            _ => {
                let idx = (abbrev_id - FIRST_APPLICATION_ABBREV) as usize;
                let abbrev = frames
                    .last()
                    .unwrap()
                    .abbrevs
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "invalid abbrev id {abbrev_id} in block {} at bit {record_start_bit}",
                            frames.last().unwrap().block_id
                        )
                    })?;
                let (code, ops, blob) = read_abbreviated_record(&mut reader, &abbrev)?;
                state.record_count += 1;
                check_record_cap(&state)?;
                handle_record(
                    &mut frames,
                    &mut state,
                    base_offset,
                    code,
                    &ops,
                    blob.as_deref(),
                    record_start_bit,
                );
            }
        }
    }

    resolve_function_names(&mut state);
    Ok(BitcodeInfo {
        wrapper,
        module_version: state.module_version,
        triple: state.triple,
        source_filename: state.source_filename,
        identification_string: state.identification_string,
        module_count: state.module_count,
        function_block_count: state.function_block_count,
        functions: state.functions,
        type_count: state.type_count,
        block_count: state.block_count,
        record_count: state.record_count,
        abbrev_count: state.abbrev_count,
    })
}

fn check_record_cap(state: &State) -> Result<(), String> {
    if state.record_count > MAX_RECORDS {
        return Err(format!("too many records (cap {MAX_RECORDS})"));
    }
    Ok(())
}

/// Strip the wrapper header if present; returns the inner stream, the
/// wrapper fields, and the inner stream's file offset.
fn unwrap_stream(bytes: &[u8]) -> Result<(&[u8], Option<WrapperInfo>, u64), String> {
    if bytes.starts_with(&BC_MAGIC) {
        return Ok((bytes, None, 0));
    }
    if bytes.len() >= 4 && u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == WRAPPER_MAGIC {
        if bytes.len() < WRAPPER_HEADER_SIZE {
            return Err("truncated bitcode wrapper header".to_string());
        }
        let le32 = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let wrapper = WrapperInfo {
            version: le32(4),
            offset: le32(8),
            size: le32(12),
            cpu_type: le32(16),
        };
        let start = wrapper.offset as usize;
        let end = (wrapper.offset as usize)
            .checked_add(wrapper.size as usize)
            .ok_or("wrapper offset+size overflow")?;
        if start < WRAPPER_HEADER_SIZE || wrapper.size < 4 || end > bytes.len() {
            return Err(format!(
                "invalid bitcode wrapper header: offset {} size {} in {}-byte file",
                wrapper.offset,
                wrapper.size,
                bytes.len()
            ));
        }
        let inner = &bytes[start..end];
        if !inner.starts_with(&BC_MAGIC) {
            return Err("bitcode wrapper does not point at a 'BC\\xc0\\xde' stream".to_string());
        }
        return Ok((inner, Some(wrapper), wrapper.offset as u64));
    }
    Err("not LLVM bitcode (bad magic)".to_string())
}

fn align_up(pos: u64, alignment: u64) -> u64 {
    pos.saturating_add(alignment - 1) & !(alignment - 1)
}

/// LSB-first bit reader over a byte slice (the BitCodeFormat
/// primitive: bits are read starting with the least significant bit
/// of each byte; a VBR-n value is n-1 data bits per chunk, low chunk
/// first, with the chunk's high bit as the continuation flag).
struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: u64,
}

impl BitReader<'_> {
    fn total_bits(&self) -> u64 {
        self.bytes.len() as u64 * 8
    }

    fn read_bits(&mut self, count: u32) -> Result<u64, String> {
        if count > 32 {
            return Err(format!(
                "read of {count} bits exceeds the 32-bit chunk limit"
            ));
        }
        if self.bit_pos + count as u64 > self.total_bits() {
            return Err(format!(
                "unexpected end of bitstream reading {count} bits at bit {}",
                self.bit_pos
            ));
        }
        let mut result: u64 = 0;
        for i in 0..count {
            let byte = self.bytes[(self.bit_pos / 8) as usize];
            let bit = (byte >> (self.bit_pos % 8)) & 1;
            result |= (bit as u64) << i;
            self.bit_pos += 1;
        }
        Ok(result)
    }

    fn read_vbr(&mut self, chunk_bits: u32) -> Result<u64, String> {
        if !(2..=32).contains(&chunk_bits) {
            return Err(format!("invalid VBR chunk width {chunk_bits}"));
        }
        let data_mask = (1u64 << (chunk_bits - 1)) - 1;
        let cont_bit = 1u64 << (chunk_bits - 1);
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let piece = self.read_bits(chunk_bits)?;
            result |= (piece & data_mask) << shift;
            if piece & cont_bit == 0 {
                return Ok(result);
            }
            shift += chunk_bits - 1;
            if shift >= 64 {
                return Err("unterminated VBR".to_string());
            }
        }
    }

    fn align32(&mut self) -> Result<(), String> {
        let aligned = align_up(self.bit_pos, 32);
        if aligned > self.total_bits() {
            return Err("32-bit alignment past end of bitstream".to_string());
        }
        self.bit_pos = aligned;
        Ok(())
    }

    fn remaining_bits(&self) -> u64 {
        self.total_bits().saturating_sub(self.bit_pos)
    }

    fn bits_from(&self, from: u64) -> impl Iterator<Item = u8> + '_ {
        let bytes = self.bytes;
        (from..self.total_bits()).map(move |pos| (bytes[(pos / 8) as usize] >> (pos % 8)) & 1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AbbrevOp {
    Literal(u64),
    Fixed(u32),
    Vbr(u32),
    Array,
    Char6,
    Blob,
}

#[derive(Clone, Debug)]
struct Abbrev {
    ops: Vec<AbbrevOp>,
}

struct Frame {
    block_id: u32,
    abbrev_width: u32,
    abbrevs: Vec<Abbrev>,
    end_bit: u64,
    /// BLOCKINFO only: block id named by the last SETBID record.
    set_bid: Option<u32>,
    /// MODULE_BLOCK only: version declared inside this frame.
    module_version: Option<u64>,
    /// TYPE_BLOCK only: non-NUMENTRY records seen in this frame.
    type_records: u64,
    type_declared: Option<u64>,
}

#[derive(Default)]
struct State {
    module_version: Option<u64>,
    triple: Option<String>,
    source_filename: Option<String>,
    identification_string: Option<String>,
    module_count: usize,
    function_block_count: usize,
    type_count: u64,
    functions: Vec<FunctionRecordInfo>,
    strtabs: Vec<Vec<u8>>,
    block_count: usize,
    record_count: usize,
    abbrev_count: usize,
}

/// Parse one DEFINE_ABBREV body (the abbrev id itself is already read):
/// operand count as VBR-5, then per operand a literal bit; literals
/// carry a VBR-8 value, encodings a 3-bit kind (1..=5) plus, for
/// Fixed/VBR, a VBR-5 width. Mirrors `ReadAbbrevRecord`, including
/// turning Fixed(0) and VBR(0) into a literal 0.
fn read_abbrev_def(reader: &mut BitReader<'_>) -> Result<Abbrev, String> {
    let num_ops = reader.read_vbr(5)?;
    if num_ops == 0 {
        return Err("abbrev definition with no operands".to_string());
    }
    if num_ops > MAX_ABBREV_OPS {
        return Err(format!(
            "abbrev definition with {num_ops} operands (cap {MAX_ABBREV_OPS})"
        ));
    }
    let mut ops = Vec::with_capacity(num_ops as usize);
    for _ in 0..num_ops {
        if reader.read_bits(1)? == 1 {
            ops.push(AbbrevOp::Literal(reader.read_vbr(8)?));
            continue;
        }
        let encoding = reader.read_bits(3)?;
        let op = match encoding {
            1 | 2 => {
                let data = reader.read_vbr(5)?;
                if data > 32 {
                    return Err(format!(
                        "Fixed/VBR abbrev operand wider than 32 bits ({data})"
                    ));
                }
                if data == 0 {
                    AbbrevOp::Literal(0)
                } else if encoding == 1 {
                    AbbrevOp::Fixed(data as u32)
                } else {
                    AbbrevOp::Vbr(data as u32)
                }
            }
            3 => AbbrevOp::Array,
            4 => AbbrevOp::Char6,
            5 => AbbrevOp::Blob,
            other => return Err(format!("invalid abbrev operand encoding {other}")),
        };
        ops.push(op);
    }
    Ok(Abbrev { ops })
}

fn check_plausible(reader: &BitReader<'_>, count: u64, what: &str) -> Result<(), String> {
    if count > MAX_OPS_PER_RECORD || count > reader.remaining_bits() {
        return Err(format!(
            "{what} count {count} is not plausible in the remaining {} bits",
            reader.remaining_bits()
        ));
    }
    Ok(())
}

/// UNABBREV_RECORD body: code VBR-6, operand count VBR-6, operands
/// each VBR-6.
fn read_unabbrev_record(
    reader: &mut BitReader<'_>,
) -> Result<(u64, Vec<u64>, Option<Vec<u8>>), String> {
    let code = reader.read_vbr(6)?;
    let num_ops = reader.read_vbr(6)?;
    check_plausible(reader, num_ops, "UNABBREV_RECORD")?;
    let mut ops = Vec::with_capacity(num_ops as usize);
    for _ in 0..num_ops {
        ops.push(reader.read_vbr(6)?);
    }
    Ok((code, ops, None))
}

fn decode_char6(value: u64) -> u64 {
    const TABLE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._";
    TABLE[(value & 63) as usize] as u64
}

fn read_abbreviated_field(reader: &mut BitReader<'_>, op: AbbrevOp) -> Result<u64, String> {
    match op {
        AbbrevOp::Fixed(width) => reader.read_bits(width),
        AbbrevOp::Vbr(chunk) => reader.read_vbr(chunk),
        AbbrevOp::Char6 => Ok(decode_char6(reader.read_bits(6)?)),
        AbbrevOp::Literal(_) | AbbrevOp::Array | AbbrevOp::Blob => {
            Err("internal: not a plain abbrev field".to_string())
        }
    }
}

/// Decode one abbreviated record against its abbreviation, following
/// `readRecord` in `BitstreamReader.cpp`. Returns the record code,
/// the operand values (literal operands included, the code operand
/// excluded; Blob bytes are appended as values too), and the Blob
/// bytes when the abbreviation has a Blob operand.
fn read_abbreviated_record(
    reader: &mut BitReader<'_>,
    abbrev: &Abbrev,
) -> Result<(u64, Vec<u64>, Option<Vec<u8>>), String> {
    let Some((&code_op, rest)) = abbrev.ops.split_first() else {
        return Err("abbrev with no operands".to_string());
    };
    let code = match code_op {
        AbbrevOp::Literal(value) => value,
        AbbrevOp::Array | AbbrevOp::Blob => {
            return Err("abbreviation starts with an Array or Blob operand".to_string());
        }
        other => read_abbreviated_field(reader, other)?,
    };
    let mut ops: Vec<u64> = Vec::new();
    let mut blob: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i < rest.len() {
        let op = rest[i];
        match op {
            AbbrevOp::Literal(value) => ops.push(value),
            AbbrevOp::Fixed(_) | AbbrevOp::Vbr(_) | AbbrevOp::Char6 => {
                ops.push(read_abbreviated_field(reader, op)?);
            }
            AbbrevOp::Array => {
                // `i + 2 == e` in reader terms (total-op indices):
                // Array is second to last, its element encoding last.
                if i + 2 != rest.len() {
                    return Err("Array abbrev operand is not second to last".to_string());
                }
                let num_elts = reader.read_vbr(6)?;
                check_plausible(reader, num_elts, "abbrev Array")?;
                let element = rest[i + 1];
                match element {
                    AbbrevOp::Fixed(_) | AbbrevOp::Vbr(_) | AbbrevOp::Char6 => {
                        for _ in 0..num_elts {
                            ops.push(read_abbreviated_field(reader, element)?);
                        }
                    }
                    _ => {
                        return Err(
                            "Array element encoding must be Fixed, VBR or Char6".to_string()
                        );
                    }
                }
                i += 1;
            }
            AbbrevOp::Blob => {
                if i + 1 != rest.len() {
                    return Err("Blob abbrev operand is not last".to_string());
                }
                let len = reader.read_vbr(6)?;
                if len > MAX_BLOB_BYTES {
                    return Err(format!("Blob of {len} bytes past cap {MAX_BLOB_BYTES}"));
                }
                reader.align32()?;
                let start = (reader.bit_pos / 8) as usize;
                let end = start
                    .checked_add(len as usize)
                    .ok_or("Blob size overflow")?;
                if end > reader.bytes.len() {
                    return Err(format!(
                        "Blob of {len} bytes at byte {start} runs past the {}-byte stream",
                        reader.bytes.len()
                    ));
                }
                let bytes = reader.bytes[start..end].to_vec();
                ops.extend(bytes.iter().map(|b| *b as u64));
                reader.bit_pos += len * 8;
                reader.align32()?;
                blob = Some(bytes);
            }
        }
        i += 1;
    }
    Ok((code, ops, blob))
}

fn bytes_from_ops(ops: &[u64]) -> Option<Vec<u8>> {
    ops.iter().map(|&op| u8::try_from(op).ok()).collect()
}

fn string_from_ops(ops: &[u64]) -> Option<String> {
    bytes_from_ops(ops).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Record dispatch for the handful of (block, code) pairs this loader
/// interprets; everything else is counted and stepped over.
#[allow(clippy::too_many_arguments)]
fn handle_record(
    frames: &mut [Frame],
    state: &mut State,
    base_offset: u64,
    code: u64,
    ops: &[u64],
    blob: Option<&[u8]>,
    record_start_bit: u64,
) {
    let frame = frames.last_mut().expect("root frame always present");
    match frame.block_id {
        BLOCKINFO_BLOCK_ID => {
            if code == BLOCKINFO_CODE_SETBID {
                frame.set_bid = ops.first().map(|v| *v as u32);
            }
        }
        MODULE_BLOCK_ID => match code {
            MODULE_CODE_VERSION => {
                frame.module_version = ops.first().copied();
                if state.module_version.is_none() {
                    state.module_version = frame.module_version;
                }
            }
            MODULE_CODE_TRIPLE => {
                if state.triple.is_none() {
                    state.triple = string_from_ops(ops);
                }
            }
            MODULE_CODE_SOURCE_FILENAME => {
                if state.source_filename.is_none() {
                    state.source_filename = string_from_ops(ops);
                }
            }
            MODULE_CODE_FUNCTION => {
                let version2 = frame.module_version.is_some_and(|v| v >= 2) && ops.len() >= 2;
                let (strtab_offset, strtab_size, type_index, isproto) = if version2 {
                    (
                        Some(ops[0]),
                        Some(ops[1]),
                        ops.get(2).copied(),
                        ops.get(4).copied(),
                    )
                } else {
                    (None, None, ops.first().copied(), ops.get(2).copied())
                };
                state.functions.push(FunctionRecordInfo {
                    name: None,
                    strtab_offset,
                    strtab_size,
                    type_index,
                    is_declaration: isproto.is_some_and(|v| v != 0),
                    file_offset: base_offset + record_start_bit / 8,
                    strtab_index_hint: state.strtabs.len(),
                });
            }
            _ => {}
        },
        IDENTIFICATION_BLOCK_ID => {
            if code == IDENTIFICATION_CODE_STRING && state.identification_string.is_none() {
                let text = match blob {
                    Some(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
                    None => string_from_ops(ops),
                };
                state.identification_string = text;
            }
        }
        TYPE_BLOCK_ID => {
            if code == TYPE_CODE_NUMENTRY {
                frame.type_declared = ops.first().copied();
            } else {
                frame.type_records += 1;
            }
        }
        STRTAB_BLOCK_ID => {
            if code == STRTAB_BLOB {
                let bytes = match blob {
                    Some(bytes) => bytes.to_vec(),
                    None => bytes_from_ops(ops).unwrap_or_default(),
                };
                state.strtabs.push(bytes);
            }
        }
        _ => {}
    }
}

/// Resolve version >= 2 FUNCTION name pairs against STRTAB blobs.
/// Candidate order: the first blob completed after the record, then
/// the most recent earlier blob, then the last blob overall. An
/// out-of-bounds pair simply leaves the name unresolved.
fn resolve_function_names(state: &mut State) {
    let strtabs = &state.strtabs;
    if strtabs.is_empty() {
        return;
    }
    for func in &mut state.functions {
        let (Some(offset), Some(size)) = (func.strtab_offset, func.strtab_size) else {
            continue;
        };
        let (Ok(offset), Ok(size)) = (usize::try_from(offset), usize::try_from(size)) else {
            continue;
        };
        let mut candidates: Vec<usize> = Vec::new();
        let mut push_candidate = |idx: Option<usize>| {
            if let Some(idx) = idx {
                if idx < strtabs.len() && !candidates.contains(&idx) {
                    candidates.push(idx);
                }
            }
        };
        push_candidate(Some(func.strtab_index_hint));
        push_candidate(func.strtab_index_hint.checked_sub(1));
        push_candidate(Some(strtabs.len() - 1));
        for idx in candidates {
            if let Some(slice) = strtabs[idx].get(offset..offset.saturating_add(size)) {
                func.name = Some(String::from_utf8_lossy(slice).into_owned());
                break;
            }
        }
    }
}

impl BinaryFormat for BitcodeLoader {
    fn id(&self) -> &'static str {
        "llvm-bitcode"
    }

    fn name(&self) -> &'static str {
        "LLVM bitcode"
    }

    fn detect(&self, bytes: &[u8]) -> bool {
        detect_bitcode(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        // `parse_bitcode` validates the wrapper bounds and the inner
        // magic before any of this; its errors name the problem.
        let info = parse_bitcode(bytes)?;
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| info.source_filename.clone())
            .unwrap_or_else(|| "module.bc".to_string());
        let mut db = Database::new(&title, "LLVM IR bitcode");
        db.path = path;
        db.format = self.id().to_string();
        // No native instruction set: LLVM IR instructions are not
        // decoded (see module docs), so `isa` stays empty. `finalize`
        // copes with that: `isa::for_database("")` falls back to
        // x86-64, but the placeholder functions below carry no
        // instructions and no branch targets, so `discover` finds
        // nothing to sweep and the decompiler renders an empty body
        // instead of crashing. The vb/java source loaders use the
        // same placeholder-function shape for text they do not lift.
        db.isa = String::new();
        db.entry = 0;
        // One raw segment holding the whole file (wrapper included)
        // at address 0, so `finalize`'s string scan surfaces the
        // strtab contents (function names, triple, source file).
        db.segments
            .push(segment("BITCODE", 0, bytes.to_vec(), 0, false, false));

        if let Some(w) = &info.wrapper {
            db.load_messages.push(format!(
                "[llvm-bitcode] wrapper header: version={} offset={} size={} cpu=0x{:08X}",
                w.version, w.offset, w.size, w.cpu_type
            ));
        }
        let mut module_line = format!(
            "[llvm-bitcode] module: {} block(s), {} record(s) walked, {} type(s)",
            info.module_count, info.record_count, info.type_count
        );
        if let Some(version) = info.module_version {
            module_line.push_str(&format!(", module version {version}"));
        }
        if let Some(triple) = &info.triple {
            module_line.push_str(&format!(", triple {triple}"));
        }
        if let Some(source) = &info.source_filename {
            module_line.push_str(&format!(", source {source}"));
        }
        if let Some(ident) = &info.identification_string {
            module_line.push_str(&format!(", producer {ident}"));
        }
        db.load_messages.push(module_line);

        let named: Vec<&str> = info
            .functions
            .iter()
            .filter_map(|f| f.name.as_deref())
            .collect();
        if info.functions.is_empty() {
            db.load_messages.push(format!(
                "[llvm-bitcode] no FUNCTION records found ({} FUNCTION_BLOCK bodies)",
                info.function_block_count
            ));
        } else {
            let mut line = format!(
                "[llvm-bitcode] {} function record(s), {} named",
                info.functions.len(),
                named.len()
            );
            if !named.is_empty() {
                let shown: Vec<&str> = named.iter().take(MAX_NAMES_IN_MESSAGE).copied().collect();
                line.push_str(&format!(": {}", shown.join(", ")));
                if named.len() > shown.len() {
                    line.push_str(&format!(" (+{} more)", named.len() - shown.len()));
                }
            } else if info.module_version.is_some_and(|v| v < 2) {
                line.push_str(
                    " (module version < 2: names are in VALUE_SYMTAB, not resolved here)",
                );
            }
            line.push_str(&format!(
                "; {} FUNCTION_BLOCK bodies not decoded",
                info.function_block_count
            ));
            db.load_messages.push(line);
        }
        db.load_messages.push(
            "[llvm-bitcode] container walk only: instruction records are stepped over, \
             not decoded (no LLVM IR decompilation)"
                .to_string(),
        );

        // One placeholder Function per FUNCTION record, in the
        // vb/java-source shape (no instructions, summary pseudo);
        // synthetic spaced addresses like the java class loader's.
        for (i, func) in info
            .functions
            .iter()
            .take(MAX_PLACEHOLDER_FUNCTIONS)
            .enumerate()
        {
            let addr = 0x1_0000u64 + i as u64 * 0x1000;
            let name = func
                .name
                .clone()
                .unwrap_or_else(|| format!("llvm_function_{i}"));
            let mut pseudo = vec![
                PseudoLine::new(
                    0,
                    format!("// LLVM FUNCTION record {i}: {name}"),
                    Some(addr),
                ),
                PseudoLine::new(
                    1,
                    format!(
                        "// type index {:?}, declaration={}, file offset {:#X}; \
                         LLVM IR body not decoded",
                        func.type_index, func.is_declaration, func.file_offset
                    ),
                    Some(addr),
                ),
                PseudoLine::new(1, "/* no instruction decode */".to_string(), Some(addr)),
            ];
            if func.name.is_none() {
                pseudo[0].text =
                    format!("// LLVM FUNCTION record {i} (unnamed: no strtab name resolved)");
            }
            db.functions.push(Function {
                addr,
                end: addr,
                name,
                instructions: Vec::new(),
                pseudo,
                prototype: String::new(),
                debug_locals: Vec::new(),
                library: None,
            });
        }
        if info.functions.len() > MAX_PLACEHOLDER_FUNCTIONS {
            db.load_messages.push(format!(
                "[llvm-bitcode] placeholder cap reached ({} of {} functions materialised)",
                MAX_PLACEHOLDER_FUNCTIONS,
                info.functions.len()
            ));
        }
        if db.functions.is_empty() {
            db.functions.push(Function {
                addr: 0,
                end: 0,
                name: "llvm_module".to_string(),
                instructions: Vec::new(),
                pseudo: vec![
                    PseudoLine::new(
                        0,
                        "// LLVM bitcode module (no FUNCTION records)".to_string(),
                        None,
                    ),
                    PseudoLine::new(0, "/* no instruction decode */".to_string(), None),
                ],
                prototype: "// LLVM bitcode module".to_string(),
                debug_locals: Vec::new(),
                library: None,
            });
        }
        Ok(db)
    }
}
