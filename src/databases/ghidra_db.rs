//! Ghidra database loader (.gzf packed program, bare .gbf, gzip members).
//!
//! Container (confirmed in Ghidra source, NationalSecurityAgency/ghidra):
//! a `.gzf` is *not* gzip and does not start with "GZF". It is an
//! `ItemSerializer` packed file (`Framework/FileSystem/.../store/local/
//! ItemSerializer.java`): a Java object stream (`AC ED 00 05`, then
//! block-data) holding BE `writeLong(MAGIC_NUMBER = 0x2e30212634e92c20)`,
//! `writeInt(FORMAT_VERSION = 1)`, `writeUTF(itemName)`,
//! `writeUTF(contentType)`, `writeInt(fileType)`, `writeLong(length)`,
//! followed by a ZIP stream whose single entry is named "FOLDER_ITEM"
//! (`ItemDeserializer.java` reads exactly that layout, checks the
//! 225x compression-ratio cap, and requires the first entry to be
//! "FOLDER_ITEM"). `GzfExporter`/`GzfLoader` pack/unpack `ProgramDB`
//! through `PackedDatabase`, which stores the raw buffer file as the
//! entry content, DEFLATED.
//!
//! Inner database file (confirmed): a `LocalBufferFile`
//! (`Framework/DB/.../db/buffers/LocalBufferFile.java`) - BE header
//! magic `0x2f30312c34292c2a`, header version 1, block size
//! 512..=65536 (`DataBuffer.MAX_BUFFER_SIZE`), file length a multiple
//! of the block size. Buffer *i* lives in block *i+1* behind a 5-byte
//! prefix (empty flag + BE buffer id). Buffer 0 is `DBParms`
//! (`db/DBParms.java`): node-type byte 9, data length, version 1, then
//! BE int parameters; parameter 0 is the master-table root buffer id.
//!
//! Tables are long-key B-trees (`db/NodeMgr.java` node types 0/1:
//! interior / variable-record leaf, layouts in `LongKeyInteriorNode`
//! and `VarRecNode`), plus string-keyed tables (`VarKeyInteriorNode` /
//! `VarKeyRecordNode`, types 3/4) used by the "Program" string map.
//! Records are big-endian fields (`db/Field.java` type bytes:
//! 0 byte, 1 short, 2 int, 3 long, 4 string = BE i32 length + UTF-8,
//! 5 binary, 6 boolean, 7 fixed-10); sparse columns trail after a
//! count byte (`db/SparseRecord.java`). The master table
//! (`db/TableRecord.java`) lists every table: name, schema version,
//! root buffer id, key type, encoded field types (with `-1, 1, cols...`
//! sparse extension, `db/Schema.java`), `;`-packed field names,
//! index column (-1 = primary), record count.
//!
//! Functions are recovered by joining two tables:
//! - "Symbols" (`SymbolDatabaseAdapterV6`, schema v6): key = symbol id,
//!   columns Name / Address / Namespace / Symbol Type / Flags (+ sparse);
//!   symbol type 5 is FUNCTION (`SymbolType.java`).
//! - "Function Data" (`FunctionAdapter`, table name "Function Data"):
//!   record keys are symbol ids, so a type-5 symbol with a record here
//!   is a function.
//! Symbol addresses are `AddressMapDB.getKey` encodings, not raw VAs:
//! top nibble is the address type (1 absolute, 2 relocatable for
//! RAM-like spaces - `getKey` uses the relocatable form), bits
//! 32..60 hold the base index into the "ADDRESS MAP" table
//! (space name, segment; base = segment << 32), low 32 bits the offset.
//! Relocatable keys in the default space add the stored image base
//! (`ProgramDB.getStoredBaseImageOffset`: "Program" table, key
//! "Image Offset", hex string from `Long.toHexString`, default 0).
//! We treat a base whose space is named "ram" (or the sole
//! non-deleted base) as the default space for that adjustment.
//!
//! Implemented subset: packed-header parse, ZIP "FOLDER_ITEM" entry
//! (stored, or DEFLATE via the in-tree raw inflate,
//! `crate::formats::inflate::inflate`), gzip members (header fields,
//! FHCRC, CRC32/ISIZE validation, multi-member; stored blocks keep
//! the precise consumed-length path, compressed blocks go through
//! the same raw inflate once the gzip wrapper is stripped),
//! LocalBufferFile + DBParms validation, master-table walk, long-key
//! table walk, string-key walk for the "Program" table, and the
//! Symbols x Function Data join above. An inflate failure is
//! reported honestly and falls back to a strings-only view of the
//! raw file. Fixed-record
//! and fixed-key B-tree nodes and chained-buffer (indirect) records
//! are likewise reported, not guessed. Function bodies/instructions
//! are not reconstructed (they live in code-manager tables and the
//! original binary's bytes); recovered functions carry name+entry.
//!
//! The historical "GZF" + version-byte magic this loader used to
//! check does not occur in Ghidra source; files with it (e.g. the
//! synthetic `fake.gzf` fixture) still load as a strings-only view,
//! with a message saying the header was not recognised as packed.

use crate::formats::{BinaryFormat, scan_ascii_strings, segment};
use crate::model::{Database, Function};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub struct GhidraDbLoader;

// ItemSerializer packed-file constants (see module doc).
const PACKED_MAGIC: u64 = 0x2e30_2126_34e9_2c20;
const PACKED_FORMAT_VERSION: i32 = 1;
const PACKED_MAGIC_OFFSET: usize = 6;
const MAX_COMPRESSION_RATIO: u64 = 225; // ItemDeserializer cap
const ZIP_ENTRY_NAME: &[u8] = b"FOLDER_ITEM";

// LocalBufferFile (.gbf) constants.
const GBF_MAGIC: u64 = 0x2f30_312c_3429_2c2a;
const GBF_HEADER_VERSION: i32 = 1;
const GBF_MIN_BLOCK_SIZE: i32 = 512;
const GBF_MAX_BLOCK_SIZE: i32 = 65_536; // DataBuffer.MAX_BUFFER_SIZE
const BUFFER_PREFIX_SIZE: usize = 5;
const EMPTY_BUFFER_FLAG: u8 = 0x01;

// DBParms / node types.
const DBPARMS_NODE_TYPE: u8 = 9; // NodeMgr.CHAINED_BUFFER_DATA_NODE
const NODE_LONGKEY_INTERIOR: u8 = 0;
const NODE_LONGKEY_VAR_REC: u8 = 1;
const NODE_VARKEY_INTERIOR: u8 = 3;
const NODE_VARKEY_REC: u8 = 4;

// Field type bytes (db/Field.java).
const FIELD_BYTE: u8 = 0;
const FIELD_SHORT: u8 = 1;
const FIELD_INT: u8 = 2;
const FIELD_LONG: u8 = 3;
const FIELD_STRING: u8 = 4;
const FIELD_BINARY: u8 = 5;
const FIELD_BOOLEAN: u8 = 6;
const FIELD_FIXED_10: u8 = 7;
const FIELD_EXTENSION_INDICATOR: u8 = 0xFF; // -1 as byte

const SYMBOL_TYPE_FUNCTION: i8 = 5; // SymbolType.FUNCTION
const SYMBOL_TYPE_LABEL: i8 = 0;
const SYMBOL_TYPE_GLOBAL_VAR: i8 = 8;

const MAX_INNER_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 262_144;
const MAX_RECORDS: usize = 4_000_000;
const MAX_NODES: usize = 1_000_000;
const MAX_DEPTH: usize = 64;
const MAX_NAME_BYTES: usize = 8192;

fn title_of(path: &Option<PathBuf>, fallback: &str) -> String {
    path.as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback.to_string())
}

fn be_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}

fn be_i32(b: &[u8], off: usize) -> Option<i32> {
    b.get(off..off + 4)
        .map(|s| i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be_i64(b: &[u8], off: usize) -> Option<i64> {
    b.get(off..off + 8)
        .map(|s| i64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

// ---- CRC32 (IEEE, for gzip member trailers and ZIP entry CRCs) ----

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

// ---- DEFLATE stored blocks (precise consumed length) ----

struct BitReader<'a> {
    data: &'a [u8],
    byte: usize,
    bit: u32, // next bit index within data[byte], 0..8
}

impl BitReader<'_> {
    fn get_bits(&mut self, n: u32) -> Result<u32, String> {
        let mut v = 0u32;
        for i in 0..n {
            let byte = self.data.get(self.byte).ok_or("truncated DEFLATE stream")?;
            v |= u32::from((byte >> self.bit) & 1) << i;
            self.bit += 1;
            if self.bit == 8 {
                self.bit = 0;
                self.byte += 1;
            }
        }
        Ok(v)
    }

    fn align_to_byte(&mut self) {
        if self.bit != 0 {
            self.bit = 0;
            self.byte += 1;
        }
    }
}

/// Inflate a raw DEFLATE stream containing only stored blocks.
/// Returns the output and the number of input bytes consumed
/// (padding bits of the final block excluded), which callers need
/// to locate a following gzip trailer or ZIP data descriptor.
/// A compressed block is an error containing
/// "compressed DEFLATE block"; callers fall back to
/// `crate::formats::inflate::inflate` for those streams.
fn inflate_stored(data: &[u8], out_limit: usize) -> Result<(Vec<u8>, usize), String> {
    let mut rd = BitReader {
        data,
        byte: 0,
        bit: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        if out.len() > out_limit {
            return Err("DEFLATE output exceeds the size limit".to_string());
        }
        let bfinal = rd.get_bits(1)?;
        let btype = rd.get_bits(2)?;
        match btype {
            0 => {
                rd.align_to_byte();
                let len = le_u16(data, rd.byte).ok_or("truncated stored block length")? as usize;
                let nlen =
                    le_u16(data, rd.byte + 2).ok_or("truncated stored block length complement")?;
                if len as u16 != !nlen {
                    return Err(format!(
                        "stored DEFLATE block LEN {len} does not match NLEN complement {nlen:#06x}"
                    ));
                }
                let start = rd.byte + 4;
                let end = start
                    .checked_add(len)
                    .ok_or("stored DEFLATE block length overflows")?;
                let chunk = data
                    .get(start..end)
                    .ok_or("truncated stored DEFLATE block data")?;
                rd.byte = end;
                out.extend_from_slice(chunk);
            }
            1 | 2 => {
                return Err(format!(
                    "compressed DEFLATE block (BTYPE={btype}) needs the in-tree inflate"
                ));
            }
            _ => return Err("reserved DEFLATE block type 3".to_string()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok((out, rd.byte))
}

// ---- gzip members (CRC/ISIZE validated) ----

/// Inflate one gzip member whose DEFLATE stream holds compressed
/// blocks. `crate::formats::inflate::inflate` returns no consumed length,
/// so the member is located by its trailer: candidate trailer
/// starts are just before the next member header, or at the end
/// of input for the last member. A candidate is accepted only
/// when the inflate succeeds and its CRC32/ISIZE match the
/// trailer, so a header-like pattern inside the stream cannot be
/// mistaken for a boundary. Returns the chunk and the offset
/// just past the trailer (next member start, or end of input).
fn inflate_gzip_member_compressed(
    bytes: &[u8],
    header_end: usize,
    member: usize,
) -> Result<(Vec<u8>, usize), String> {
    let mut candidates: Vec<usize> = Vec::new();
    let mut scan = header_end;
    while let Some(rel) = bytes[scan..].windows(3).position(|w| w == [0x1F, 0x8B, 8]) {
        let at = scan + rel;
        if at >= header_end + 8 {
            candidates.push(at - 8);
        }
        scan = at + 1;
    }
    if bytes.len() >= header_end + 8 {
        candidates.push(bytes.len() - 8);
    }
    candidates.dedup();
    let mut last_err = format!("gzip member {member} has no room for a trailer");
    for trailer in candidates {
        let (Some(stored_crc), Some(stored_isize)) =
            (le_u32(bytes, trailer), le_u32(bytes, trailer + 4))
        else {
            continue;
        };
        if u64::from(stored_isize) > MAX_INNER_BYTES {
            last_err = format!(
                "gzip member {member} ISIZE {stored_isize} exceeds the {MAX_INNER_BYTES}-byte limit"
            );
            continue;
        }
        let chunk = match crate::formats::inflate::inflate(&bytes[header_end..trailer]) {
            Ok(c) => c,
            Err(e) => {
                last_err = format!("gzip member {member} DEFLATE stream failed to inflate: {e}");
                continue;
            }
        };
        if chunk.len() as u64 > MAX_INNER_BYTES {
            last_err = format!(
                "gzip member {member} decompressed data exceeds the {MAX_INNER_BYTES}-byte limit"
            );
            continue;
        }
        let actual_crc = crc32(&chunk);
        if stored_crc != actual_crc {
            last_err = format!(
                "gzip member {member} CRC32 mismatch: stored {stored_crc:#010x}, computed {actual_crc:#010x}"
            );
            continue;
        }
        if stored_isize as u64 != (chunk.len() as u64 & 0xFFFF_FFFF) {
            last_err = format!(
                "gzip member {member} ISIZE mismatch: stored {stored_isize}, computed {}",
                chunk.len()
            );
            continue;
        }
        return Ok((chunk, trailer + 8));
    }
    Err(last_err)
}

fn gunzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut out: Vec<u8> = Vec::new();
    let mut members = 0usize;
    while pos < bytes.len() {
        if !bytes[pos..].starts_with(&[0x1F, 0x8B]) {
            return Err(format!(
                "gzip member {members} header missing at offset {pos} (trailing data after last member?)"
            ));
        }
        let cm = *bytes.get(pos + 2).ok_or("truncated gzip member header")?;
        if cm != 8 {
            return Err(format!(
                "gzip member uses compression method {cm}, not DEFLATE (8)"
            ));
        }
        let flg = *bytes.get(pos + 3).ok_or("truncated gzip member header")?;
        if flg & 0xE0 != 0 {
            return Err(format!("gzip member FLG {flg:#04x} sets reserved bits"));
        }
        let mut p = pos + 10;
        if flg & 0x04 != 0 {
            let xlen = le_u16(bytes, p).ok_or("truncated gzip FEXTRA length")? as usize;
            p = p
                .checked_add(2 + xlen)
                .ok_or("gzip FEXTRA overflows file")?;
            if p > bytes.len() {
                return Err("truncated gzip FEXTRA field".to_string());
            }
        }
        for flag in [0x08u8, 0x10u8] {
            if flg & flag != 0 {
                let end = bytes[p..]
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("unterminated gzip header string")?;
                p += end + 1;
            }
        }
        if flg & 0x02 != 0 {
            let stored = le_u16(bytes, p).ok_or("truncated gzip FHCRC")?;
            let actual = (crc32(&bytes[pos..p]) & 0xFFFF) as u16;
            if stored != actual {
                return Err(format!(
                    "gzip header CRC16 mismatch: stored {stored:#06x}, computed {actual:#06x}"
                ));
            }
            p += 2;
        }
        let (chunk, after) = match inflate_stored(&bytes[p..], MAX_INNER_BYTES as usize) {
            Ok((chunk, consumed)) => {
                let trailer = p + consumed;
                let stored_crc = le_u32(bytes, trailer).ok_or("truncated gzip CRC32 trailer")?;
                let stored_isize =
                    le_u32(bytes, trailer + 4).ok_or("truncated gzip ISIZE trailer")?;
                let actual_crc = crc32(&chunk);
                if stored_crc != actual_crc {
                    return Err(format!(
                        "gzip member CRC32 mismatch: stored {stored_crc:#010x}, computed {actual_crc:#010x}"
                    ));
                }
                if stored_isize as u64 != (chunk.len() as u64 & 0xFFFF_FFFF) {
                    return Err(format!(
                        "gzip member ISIZE mismatch: stored {stored_isize}, computed {}",
                        chunk.len()
                    ));
                }
                (chunk, trailer + 8)
            }
            Err(e) if e.contains("compressed DEFLATE block") => {
                inflate_gzip_member_compressed(bytes, p, members)?
            }
            Err(e) => return Err(e),
        };
        out.extend_from_slice(&chunk);
        if out.len() as u64 > MAX_INNER_BYTES {
            return Err("decompressed gzip data exceeds the size limit".to_string());
        }
        members += 1;
        pos = after;
    }
    if members == 0 {
        return Err("no gzip member found".to_string());
    }
    Ok(out)
}

// ---- ItemSerializer packed header + ZIP FOLDER_ITEM entry ----

struct PackedHeader {
    item_name: String,
    content_type: String,
    file_type: i32,
    length: i64,
    zip_start: usize,
}

fn read_utf(payload: &[u8], cur: &mut usize) -> Result<String, String> {
    let len = be_u16(payload, *cur).ok_or("truncated readUTF length")? as usize;
    *cur += 2;
    let bytes = payload
        .get(*cur..*cur + len)
        .ok_or("truncated readUTF data")?;
    *cur += len;
    // Java modified UTF-8; item/content names are ASCII in practice.
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn parse_packed_fields(payload: &[u8]) -> Result<(String, String, i32, i64, usize), String> {
    let magic = be_i64(payload, 0).ok_or("truncated packed magic")?;
    if magic as u64 != PACKED_MAGIC {
        return Err(format!(
            "bad packed-file magic {magic:#018x} (expected {PACKED_MAGIC:#018x})"
        ));
    }
    let mut cur = 8usize;
    let version = be_i32(payload, cur).ok_or("truncated packed format version")?;
    cur += 4;
    if version != PACKED_FORMAT_VERSION {
        return Err(format!(
            "unsupported packed format version {version} (expected {PACKED_FORMAT_VERSION})"
        ));
    }
    let item_name = read_utf(payload, &mut cur)?;
    let content_type = read_utf(payload, &mut cur)?;
    let file_type = be_i32(payload, cur).ok_or("truncated packed file type")?;
    cur += 4;
    let length = be_i64(payload, cur).ok_or("truncated packed length")?;
    cur += 8;
    Ok((item_name, content_type, file_type, length, cur))
}

fn parse_packed_header(bytes: &[u8]) -> Result<PackedHeader, String> {
    if bytes.starts_with(&[0xAC, 0xED, 0x00, 0x05]) {
        // ObjectOutputStream: primitive header writes arrive as
        // TC_BLOCKDATA (0x77 + u8 len) or TC_BLOCKDATALONG (0x7A + BE
        // i32 len) chunks until the flush before the ZIP stream.
        let mut payload: Vec<u8> = Vec::new();
        let mut p = 4usize;
        loop {
            match bytes.get(p) {
                Some(0x77) => {
                    let n = *bytes.get(p + 1).ok_or("truncated Java block-data header")? as usize;
                    p += 2;
                    let chunk = bytes
                        .get(p..p + n)
                        .ok_or("truncated Java block-data chunk")?;
                    payload.extend_from_slice(chunk);
                    p += n;
                }
                Some(0x7A) => {
                    let n = be_i32(bytes, p + 1).ok_or("truncated Java block-data-long header")?;
                    if n < 0 {
                        return Err("negative Java block-data-long length".to_string());
                    }
                    p += 5;
                    let chunk = bytes
                        .get(p..p + n as usize)
                        .ok_or("truncated Java block-data-long chunk")?;
                    payload.extend_from_slice(chunk);
                    p += n as usize;
                }
                _ => break,
            }
        }
        let (item_name, content_type, file_type, length, end) = parse_packed_fields(&payload)?;
        if end != payload.len() {
            return Err(format!(
                "packed header fields end at {end} but block data holds {} bytes",
                payload.len()
            ));
        }
        return Ok(PackedHeader {
            item_name,
            content_type,
            file_type,
            length,
            zip_start: p,
        });
    }
    // ItemSerializer.isPackedFile only guarantees the magic at
    // offset 6; accept that bare layout too (fields follow directly).
    let (item_name, content_type, file_type, length, end) =
        parse_packed_fields(&bytes[PACKED_MAGIC_OFFSET..])?;
    Ok(PackedHeader {
        item_name,
        content_type,
        file_type,
        length,
        zip_start: PACKED_MAGIC_OFFSET + end,
    })
}

/// Read the first ZIP local-file entry at `start`. Returns the
/// decompressed bytes plus method/CRC/size info.
fn zip_first_entry(bytes: &[u8], start: usize) -> Result<(u16, Vec<u8>, u64, u32), String> {
    if !bytes[start..].starts_with(b"PK\x03\x04") {
        return Err(format!("expected ZIP local file header at offset {start}"));
    }
    let flags = le_u16(bytes, start + 6).unwrap_or(0);
    let method = le_u16(bytes, start + 8).ok_or("truncated ZIP entry header")?;
    let mut crc = le_u32(bytes, start + 14).unwrap_or(0);
    let mut csize = le_u32(bytes, start + 18).unwrap_or(0) as usize;
    let mut usize_decl = le_u32(bytes, start + 22).unwrap_or(0) as u64;
    let nlen = le_u16(bytes, start + 26).unwrap_or(0) as usize;
    let elen = le_u16(bytes, start + 28).unwrap_or(0) as usize;
    let name_start = start + 30;
    let name = bytes
        .get(name_start..name_start + nlen)
        .ok_or("truncated ZIP entry name")?;
    if name != ZIP_ENTRY_NAME {
        return Err(format!(
            "first ZIP entry is '{}', expected 'FOLDER_ITEM'",
            String::from_utf8_lossy(name)
        ));
    }
    let data_start = name_start + nlen + elen;
    let has_descriptor = flags & 0x08 != 0;
    if method == 0 {
        if has_descriptor {
            // Data descriptor: sizes/CRC follow the data (PK\x07\x08).
            let scan = data_start;
            let at = bytes[scan..]
                .windows(4)
                .position(|w| w == b"PK\x07\x08")
                .map(|i| scan + i)
                .ok_or("ZIP data descriptor signature not found")?;
            csize = at - data_start;
            crc = le_u32(bytes, at + 4).unwrap_or(0);
            usize_decl = le_u32(bytes, at + 8).unwrap_or(0) as u64;
        }
        let data = bytes
            .get(data_start..data_start + csize)
            .ok_or("truncated ZIP stored entry data")?
            .to_vec();
        if usize_decl != 0 && usize_decl != data.len() as u64 {
            return Err(format!(
                "ZIP stored entry size mismatch: header says {usize_decl}, data holds {} bytes",
                data.len()
            ));
        }
        if crc != 0 || has_descriptor {
            let actual = crc32(&data);
            if crc != actual {
                return Err(format!(
                    "ZIP entry CRC32 mismatch: stored {crc:#010x}, computed {actual:#010x}"
                ));
            }
        }
        return Ok((method, data, usize_decl, crc));
    }
    if method == 8 {
        // Raw DEFLATE via the in-tree inflate. ZIP entries carry no
        // zlib/gzip wrapper, so `inflate` (not `inflate_zlib`) applies.
        // The declared size is checked before inflating and the
        // result against the same cap afterwards; the packed-file
        // length/ratio caps in `unpack_packed` apply on top.
        if usize_decl > MAX_INNER_BYTES {
            return Err(format!(
                "ZIP entry 'FOLDER_ITEM' (DEFLATED, method 8) declares {usize_decl} bytes, exceeding the {MAX_INNER_BYTES}-byte limit"
            ));
        }
        let inflate_err = |e: String| {
            format!("ZIP entry 'FOLDER_ITEM' (DEFLATED, method 8) failed to inflate: {e}")
        };
        let (data, consumed) = if has_descriptor {
            // The descriptor follows the compressed data and its
            // offset needs the consumed length: a stored-blocks
            // stream reports it exactly, a compressed stream is
            // sliced at the descriptor signature instead (the CRC
            // and size checks below validate the result).
            match inflate_stored(&bytes[data_start..], MAX_INNER_BYTES as usize) {
                Ok((data, consumed)) => (data, consumed),
                Err(e) if e.contains("compressed DEFLATE block") => {
                    let at = bytes[data_start..]
                        .windows(4)
                        .position(|w| w == b"PK\x07\x08")
                        .map(|i| data_start + i)
                        .ok_or_else(|| inflate_err(e.clone()))?;
                    let data = crate::formats::inflate::inflate(&bytes[data_start..at])
                        .map_err(inflate_err)?;
                    (data, at - data_start)
                }
                Err(e) => return Err(inflate_err(e)),
            }
        } else if csize > 0 {
            let comp = bytes
                .get(data_start..data_start + csize)
                .ok_or_else(|| inflate_err("truncated DEFLATED entry data".to_string()))?;
            (
                crate::formats::inflate::inflate(comp).map_err(inflate_err)?,
                csize,
            )
        } else {
            // No size anywhere: inflate to the final block and ignore
            // the central directory that follows it.
            (
                crate::formats::inflate::inflate(&bytes[data_start..]).map_err(inflate_err)?,
                0,
            )
        };
        if data.len() as u64 > MAX_INNER_BYTES {
            return Err(format!(
                "ZIP entry 'FOLDER_ITEM' (DEFLATED, method 8) decompressed data exceeds the {MAX_INNER_BYTES}-byte limit"
            ));
        }
        let mut crc = crc;
        let mut usize_decl = usize_decl;
        if has_descriptor {
            let at = data_start + consumed;
            if bytes.get(at..at + 4) == Some(b"PK\x07\x08") {
                crc = le_u32(bytes, at + 4).unwrap_or(0);
                usize_decl = le_u32(bytes, at + 8).unwrap_or(0) as u64;
            }
        }
        if crc != 0 && crc != crc32(&data) {
            return Err("ZIP entry 'FOLDER_ITEM' (DEFLATED) CRC32 mismatch".to_string());
        }
        if usize_decl != 0 && usize_decl != data.len() as u64 {
            return Err("ZIP entry 'FOLDER_ITEM' (DEFLATED) size mismatch".to_string());
        }
        return Ok((method, data, usize_decl, crc));
    }
    Err(format!(
        "ZIP entry uses unsupported compression method {method}"
    ))
}

fn unpack_packed(bytes: &[u8]) -> Result<(Vec<u8>, String), String> {
    let hdr = parse_packed_header(bytes)?;
    if hdr.length <= 0 {
        return Err("packed header declares a non-positive content length".to_string());
    }
    let length = hdr.length as u64;
    if length > MAX_INNER_BYTES {
        return Err(format!(
            "packed content length {length} exceeds the {MAX_INNER_BYTES}-byte limit"
        ));
    }
    let file_len = bytes.len() as u64;
    if file_len > 0 && length / file_len > MAX_COMPRESSION_RATIO {
        return Err(format!(
            "suspicious packed compression ratio {} (>{MAX_COMPRESSION_RATIO})",
            length / file_len
        ));
    }
    let (method, data, usize_decl, _crc) = zip_first_entry(bytes, hdr.zip_start)?;
    if usize_decl != 0 && usize_decl != data.len() as u64 {
        return Err(format!(
            "unpacked length {} does not match header length {length}",
            data.len()
        ));
    }
    if data.len() as u64 != length {
        return Err(format!(
            "unpacked length {} does not match header length {length} (truncated?)",
            data.len()
        ));
    }
    let desc = format!(
        "ItemSerializer packed file (item '{}', content-type '{}', file-type {}, content {} bytes, ZIP entry FOLDER_ITEM method {})",
        hdr.item_name, hdr.content_type, hdr.file_type, length, method
    );
    Ok((data, desc))
}

// ---- LocalBufferFile (.gbf) ----

fn parse_gbf_block_size(data: &[u8]) -> Result<usize, String> {
    let magic = be_i64(data, 0).ok_or("buffer file too short for header")?;
    if magic as u64 != GBF_MAGIC {
        return Err(format!(
            "bad LocalBufferFile magic {magic:#018x} (expected {GBF_MAGIC:#018x})"
        ));
    }
    let version = be_i32(data, 16).ok_or("truncated buffer file header")?;
    if version != GBF_HEADER_VERSION {
        return Err(format!(
            "unsupported buffer file header version {version} (expected {GBF_HEADER_VERSION})"
        ));
    }
    let block_size = be_i32(data, 20).ok_or("truncated buffer file header")?;
    if !(GBF_MIN_BLOCK_SIZE..=GBF_MAX_BLOCK_SIZE).contains(&block_size) {
        return Err(format!(
            "unsupported buffer block size {block_size} (expected {GBF_MIN_BLOCK_SIZE}..={GBF_MAX_BLOCK_SIZE})"
        ));
    }
    let bs = block_size as usize;
    if data.len() % bs != 0 {
        return Err(format!(
            "buffer file length {} is not a multiple of block size {bs}",
            data.len()
        ));
    }
    if data.len() < 2 * bs {
        return Err("buffer file holds no user buffer".to_string());
    }
    Ok(bs)
}

fn buffer_payload<'a>(data: &'a [u8], bs: usize, id: i32) -> Option<&'a [u8]> {
    if id < 0 {
        return None;
    }
    let idx = id as usize;
    let count = data.len() / bs - 1;
    if idx >= count {
        return None;
    }
    let start = (idx + 1) * bs;
    if data[start] & EMPTY_BUFFER_FLAG != 0 {
        return None;
    }
    if be_i32(data, start + 1)? != id {
        return None;
    }
    data.get(start + BUFFER_PREFIX_SIZE..start + bs)
}

fn master_table_root(data: &[u8], bs: usize) -> Result<i32, String> {
    let buf = buffer_payload(data, bs, 0).ok_or("buffer 0 (DBParms) is empty or missing")?;
    if buf.first() != Some(&DBPARMS_NODE_TYPE) {
        return Err(format!(
            "DBParms buffer node type {:?} (expected {DBPARMS_NODE_TYPE})",
            buf.first()
        ));
    }
    if buf.get(5) != Some(&1) {
        return Err("unsupported DBParms version (expected 1)".to_string());
    }
    let data_len = be_i32(buf, 1).ok_or("truncated DBParms data length")?;
    if data_len < 5 || 6 + (data_len - 1) as usize > buf.len() {
        return Err(format!(
            "DBParms data length {data_len} does not fit the buffer"
        ));
    }
    be_i32(buf, 6).ok_or_else(|| "truncated DBParms master root parameter".to_string())
}

// ---- field values and record decoding ----

#[derive(Clone, Debug)]
enum FieldVal {
    Null,
    Byte(i8),
    Short(i16),
    Int(i32),
    Long(i64),
    Str(String),
    Bin(Vec<u8>),
    Bool(bool),
    Fixed,
}

impl FieldVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            FieldVal::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_long(&self) -> Option<i64> {
        match self {
            FieldVal::Long(v) => Some(*v),
            FieldVal::Int(v) => Some(i64::from(*v)),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<i32> {
        match self {
            FieldVal::Int(v) => Some(*v),
            FieldVal::Byte(v) => Some(i32::from(*v)),
            FieldVal::Short(v) => Some(i32::from(*v)),
            _ => None,
        }
    }
    fn as_byte(&self) -> Option<i8> {
        match self {
            FieldVal::Byte(v) => Some(*v),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            FieldVal::Bool(v) => Some(*v),
            _ => None,
        }
    }
    fn as_bin(&self) -> Option<&[u8]> {
        match self {
            FieldVal::Bin(b) => Some(b),
            _ => None,
        }
    }
}

fn read_field_at(typ: u8, buf: &[u8], pos: &mut usize) -> Option<FieldVal> {
    if typ == 0x88 {
        return None; // reserved encoding (Field.getField)
    }
    let indexed = typ & 0xF0 != 0;
    let base = typ & 0x0F;
    let val = match base {
        FIELD_BYTE => {
            let v = *buf.get(*pos)? as i8;
            *pos += 1;
            FieldVal::Byte(v)
        }
        FIELD_SHORT => {
            let v = i16::from_be_bytes([*buf.get(*pos)?, *buf.get(*pos + 1)?]);
            *pos += 2;
            FieldVal::Short(v)
        }
        FIELD_INT => {
            let v = be_i32(buf, *pos)?;
            *pos += 4;
            FieldVal::Int(v)
        }
        FIELD_LONG => {
            let v = be_i64(buf, *pos)?;
            *pos += 8;
            FieldVal::Long(v)
        }
        FIELD_STRING => {
            let len = be_i32(buf, *pos)?;
            *pos += 4;
            if len < 0 {
                FieldVal::Null
            } else {
                let end = (*pos).checked_add(len as usize)?;
                let bytes = buf.get(*pos..end)?;
                *pos = end;
                FieldVal::Str(String::from_utf8_lossy(bytes).into_owned())
            }
        }
        FIELD_BINARY => {
            let len = be_i32(buf, *pos)?;
            *pos += 4;
            if len < 0 {
                FieldVal::Null
            } else {
                let end = (*pos).checked_add(len as usize)?;
                let bytes = buf.get(*pos..end)?.to_vec();
                *pos = end;
                FieldVal::Bin(bytes)
            }
        }
        FIELD_BOOLEAN => {
            let v = *buf.get(*pos)? != 0;
            *pos += 1;
            FieldVal::Bool(v)
        }
        FIELD_FIXED_10 => {
            buf.get(*pos..*pos + 10)?;
            *pos += 10;
            FieldVal::Fixed
        }
        _ => return None,
    };
    if indexed {
        // IndexField: indexed value followed by the 8-byte primary key.
        buf.get(*pos..*pos + 8)?;
        *pos += 8;
    }
    Some(val)
}

#[derive(Clone, Debug)]
struct TableSchema {
    types: Vec<u8>,
    sparse: HashSet<u8>,
    has_sparse: bool,
    names: Vec<String>,
    version: i32,
}

impl TableSchema {
    fn col(&self, name: &str, fallback: usize) -> usize {
        self.names
            .iter()
            .position(|n| n == name)
            .unwrap_or(fallback)
    }
}

fn parse_schema(
    encoded_types: &[u8],
    packed_names: &str,
    version: i32,
) -> Result<TableSchema, String> {
    // FieldNames are packed as "KeyName;Field0;Field1;...;".
    let mut tokens: Vec<&str> = packed_names.split(';').filter(|t| !t.is_empty()).collect();
    if tokens.is_empty() {
        return Err("schema has no key name".to_string());
    }
    let _key_name = tokens.remove(0);
    let names: Vec<String> = tokens.iter().map(|s| s.to_string()).collect();

    let mut types: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while pos < encoded_types.len() {
        let b = encoded_types[pos];
        pos += 1;
        if b == FIELD_EXTENSION_INDICATOR {
            break;
        }
        types.push(b);
    }
    let mut sparse: HashSet<u8> = HashSet::new();
    let mut has_sparse = false;
    while pos < encoded_types.len() {
        let ext = encoded_types[pos];
        pos += 1;
        if ext == 1 {
            // SPARSE_FIELD_LIST_EXTENSION: column indexes until -1/end.
            has_sparse = true;
            while pos < encoded_types.len() && encoded_types[pos] != FIELD_EXTENSION_INDICATOR {
                sparse.insert(encoded_types[pos]);
                pos += 1;
            }
            if pos < encoded_types.len() {
                pos += 1; // separator
            }
        } else {
            return Err(format!("unsupported schema field extension type {ext}"));
        }
    }
    if names.len() != types.len() {
        return Err(format!(
            "schema field name count {} != field type count {}",
            names.len(),
            types.len()
        ));
    }
    Ok(TableSchema {
        types,
        sparse,
        has_sparse,
        names,
        version,
    })
}

fn parse_record(schema: &TableSchema, rec: &[u8]) -> Option<Vec<FieldVal>> {
    let mut vals = vec![FieldVal::Null; schema.types.len()];
    let mut pos = 0usize;
    for (i, &typ) in schema.types.iter().enumerate() {
        if schema.sparse.contains(&(i as u8)) {
            continue;
        }
        vals[i] = read_field_at(typ, rec, &mut pos)?;
    }
    if schema.has_sparse {
        let count = *rec.get(pos)? as usize;
        pos += 1;
        for _ in 0..count {
            let col = *rec.get(pos)?;
            pos += 1;
            let ci = col as usize;
            if ci >= schema.types.len() || !schema.sparse.contains(&col) {
                return None;
            }
            vals[ci] = read_field_at(schema.types[ci], rec, &mut pos)?;
        }
    }
    if pos != rec.len() {
        return None;
    }
    Some(vals)
}

#[derive(Default)]
struct WalkStats {
    nodes: usize,
    records: usize,
    parse_failures: usize,
    indirect: usize,
}

/// Walk a long-key table (interior type 0 / variable-record leaf
/// type 1) rooted at `root`. With `parse_records` false only the
/// keys are collected (record bytes still offset-validated).
fn walk_longkey_table(
    data: &[u8],
    bs: usize,
    root: i32,
    schema: &TableSchema,
    parse_records: bool,
    stats: &mut WalkStats,
) -> Result<Vec<(i64, Option<Vec<FieldVal>>)>, String> {
    let mut out = Vec::new();
    if root < 0 {
        return Ok(out);
    }
    let mut visited: HashSet<i32> = HashSet::new();
    walk_longkey_node(
        data,
        bs,
        root,
        schema,
        parse_records,
        stats,
        &mut visited,
        0,
        &mut out,
    )?;
    Ok(out)
}

fn walk_longkey_node(
    data: &[u8],
    bs: usize,
    id: i32,
    schema: &TableSchema,
    parse_records: bool,
    stats: &mut WalkStats,
    visited: &mut HashSet<i32>,
    depth: usize,
    out: &mut Vec<(i64, Option<Vec<FieldVal>>)>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("B-tree depth exceeds the safety cap (corrupt links)".to_string());
    }
    if !visited.insert(id) {
        return Err(format!("B-tree buffer {id} referenced twice"));
    }
    stats.nodes += 1;
    if stats.nodes > MAX_NODES {
        return Err("B-tree node count exceeds the safety cap".to_string());
    }
    let buf = buffer_payload(data, bs, id)
        .ok_or_else(|| format!("B-tree buffer {id} is empty or missing"))?;
    match buf.first().copied() {
        Some(NODE_LONGKEY_INTERIOR) => {
            let kc = be_i32(buf, 1).ok_or("truncated interior node header")?;
            if kc < 0 || 5 + (kc as usize) * 12 > buf.len() {
                return Err(format!("interior node {id} key count {kc} does not fit"));
            }
            for i in 0..kc as usize {
                let child = be_i32(buf, 5 + i * 12 + 8).ok_or("truncated interior node entry")?;
                walk_longkey_node(
                    data,
                    bs,
                    child,
                    schema,
                    parse_records,
                    stats,
                    visited,
                    depth + 1,
                    out,
                )?;
            }
            Ok(())
        }
        Some(NODE_LONGKEY_VAR_REC) => {
            let kc = be_i32(buf, 1).ok_or("truncated leaf node header")?;
            if kc < 0 || 13 + (kc as usize) * 13 > buf.len() {
                return Err(format!("leaf node {id} key count {kc} does not fit"));
            }
            let mut offsets: Vec<usize> = Vec::with_capacity(kc as usize);
            for i in 0..kc as usize {
                let off = be_i32(buf, 13 + i * 13 + 8).ok_or("truncated leaf node entry")?;
                if off < 0 {
                    return Err(format!("leaf node {id} record offset {off} is negative"));
                }
                offsets.push(off as usize);
            }
            for i in 0..kc as usize {
                let key = be_i64(buf, 13 + i * 13).ok_or("truncated leaf key")?;
                let start = offsets[i];
                let end = if i == 0 { buf.len() } else { offsets[i - 1] };
                if start > end || end > buf.len() || start < 13 + (kc as usize) * 13 {
                    return Err(format!(
                        "leaf node {id} record {i} span {start}..{end} is corrupt"
                    ));
                }
                stats.records += 1;
                if stats.records > MAX_RECORDS {
                    return Err("B-tree record count exceeds the safety cap".to_string());
                }
                let indirect = buf[13 + i * 13 + 12] != 0;
                if indirect {
                    stats.indirect += 1;
                    out.push((key, None));
                    continue;
                }
                if !parse_records {
                    out.push((key, None));
                    continue;
                }
                let rec = &buf[start..end];
                match parse_record(schema, rec) {
                    Some(vals) => out.push((key, Some(vals))),
                    None => {
                        stats.parse_failures += 1;
                        out.push((key, None));
                    }
                }
            }
            Ok(())
        }
        other => Err(format!(
            "unsupported B-tree node type {:?} in buffer {id} (only long-key interior/variable-record nodes are walked)",
            other.map(|b| b as i32)
        )),
    }
}

/// Walk a string-keyed table (types 3/4) - used only for the
/// "Program" string map. Returns (key, values) pairs.
fn walk_varkey_string_table(
    data: &[u8],
    bs: usize,
    root: i32,
    schema: &TableSchema,
    stats: &mut WalkStats,
) -> Result<Vec<(String, Vec<FieldVal>)>, String> {
    let mut out = Vec::new();
    if root < 0 {
        return Ok(out);
    }
    let mut visited: HashSet<i32> = HashSet::new();
    walk_varkey_node(data, bs, root, schema, stats, &mut visited, 0, &mut out)?;
    Ok(out)
}

fn walk_varkey_node(
    data: &[u8],
    bs: usize,
    id: i32,
    schema: &TableSchema,
    stats: &mut WalkStats,
    visited: &mut HashSet<i32>,
    depth: usize,
    out: &mut Vec<(String, Vec<FieldVal>)>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("B-tree depth exceeds the safety cap (corrupt links)".to_string());
    }
    if !visited.insert(id) {
        return Err(format!("B-tree buffer {id} referenced twice"));
    }
    stats.nodes += 1;
    if stats.nodes > MAX_NODES {
        return Err("B-tree node count exceeds the safety cap".to_string());
    }
    let buf = buffer_payload(data, bs, id)
        .ok_or_else(|| format!("B-tree buffer {id} is empty or missing"))?;
    match buf.first().copied() {
        Some(NODE_VARKEY_INTERIOR) => {
            if buf.get(1) != Some(&FIELD_STRING) {
                return Err("variable-key interior node key type is not String".to_string());
            }
            let kc = be_i32(buf, 2).ok_or("truncated interior node header")?;
            if kc < 0 || 6 + (kc as usize) * 8 > buf.len() {
                return Err(format!("interior node {id} key count {kc} does not fit"));
            }
            for i in 0..kc as usize {
                let child = be_i32(buf, 6 + i * 8 + 4).ok_or("truncated interior node entry")?;
                walk_varkey_node(data, bs, child, schema, stats, visited, depth + 1, out)?;
            }
            Ok(())
        }
        Some(NODE_VARKEY_REC) => {
            if buf.get(1) != Some(&FIELD_STRING) {
                return Err("variable-key leaf node key type is not String".to_string());
            }
            let kc = be_i32(buf, 2).ok_or("truncated leaf node header")?;
            if kc < 0 || 14 + (kc as usize) * 5 > buf.len() {
                return Err(format!("leaf node {id} key count {kc} does not fit"));
            }
            let mut offsets: Vec<usize> = Vec::with_capacity(kc as usize);
            for i in 0..kc as usize {
                let off = be_i32(buf, 14 + i * 5).ok_or("truncated leaf node entry")?;
                if off < 0 {
                    return Err(format!("leaf node {id} key offset {off} is negative"));
                }
                offsets.push(off as usize);
            }
            for i in 0..kc as usize {
                let key_off = offsets[i];
                let span_end = if i == 0 { buf.len() } else { offsets[i - 1] };
                if span_end > buf.len() || key_off >= span_end {
                    return Err(format!("leaf node {id} entry {i} span is corrupt"));
                }
                let mut kp = key_off;
                let key = match read_field_at(FIELD_STRING, buf, &mut kp) {
                    Some(FieldVal::Str(s)) => s,
                    _ => return Err(format!("leaf node {id} entry {i} key is not a string")),
                };
                stats.records += 1;
                if stats.records > MAX_RECORDS {
                    return Err("B-tree record count exceeds the safety cap".to_string());
                }
                if buf[14 + i * 5 + 4] != 0 {
                    stats.indirect += 1;
                    continue;
                }
                let rec = &buf[kp..span_end];
                match parse_record(schema, rec) {
                    Some(vals) => out.push((key, vals)),
                    None => stats.parse_failures += 1,
                }
            }
            Ok(())
        }
        other => Err(format!(
            "unsupported variable-key B-tree node type {:?} in buffer {id}",
            other.map(|b| b as i32)
        )),
    }
}

// ---- master table and recovery ----

struct TableInfo {
    name: String,
    root: i32,
    key_type: u8,
    schema: TableSchema,
    index_col: i32,
}

fn read_master_tables(
    data: &[u8],
    bs: usize,
    master_root: i32,
    stats: &mut WalkStats,
) -> Result<(Vec<TableInfo>, usize), String> {
    // TableRecord schema (db/TableRecord.java), non-sparse:
    // String, Int, Int, Byte, Binary, String, Int, Long, Int.
    let master_schema = parse_schema(
        &[
            FIELD_STRING,
            FIELD_INT,
            FIELD_INT,
            FIELD_BYTE,
            FIELD_BINARY,
            FIELD_STRING,
            FIELD_INT,
            FIELD_LONG,
            FIELD_INT,
        ],
        "TableNum;TableName;SchemaVersion;RootBufferId;KeyType;FieldTypes;\
         FieldNames;IndexColumn;MaxKey;RecordCount;",
        0,
    )?;
    let records = walk_longkey_table(data, bs, master_root, &master_schema, true, stats)?;
    let mut tables = Vec::new();
    let mut skipped = 0usize;
    for (_key, vals) in records {
        let Some(vals) = vals else {
            skipped += 1;
            continue;
        };
        let (Some(name), Some(version), Some(root), Some(key_type), Some(ft), Some(fn_)) = (
            vals[0].as_str(),
            vals[1].as_int(),
            vals[2].as_int(),
            vals[3].as_byte(),
            vals[4].as_bin(),
            vals[5].as_str(),
        ) else {
            skipped += 1;
            continue;
        };
        let index_col = vals[6].as_int().unwrap_or(-1);
        let Ok(schema) = parse_schema(ft, fn_, version) else {
            skipped += 1;
            continue;
        };
        tables.push(TableInfo {
            name: name.to_string(),
            root,
            key_type: key_type as u8,
            schema,
            index_col,
        });
    }
    if tables.is_empty() {
        return Err("master table lists no readable tables".to_string());
    }
    Ok((tables, skipped))
}

#[derive(Clone)]
struct AddrBase {
    space: String,
    segment: i32,
    deleted: bool,
}

fn decode_address_key(key: i64, bases: &HashMap<i64, AddrBase>, image_base: u64) -> Option<u64> {
    let v = key as u64;
    let ty = (v >> 60) & 0xF;
    let base_index = ((v >> 32) & 0x0FFF_FFFF) as i64;
    let offset = v & 0xFFFF_FFFF;
    let base = bases.get(&base_index)?;
    if base.deleted {
        return None;
    }
    let base_offset = ((base.segment as i64) << 32) as u64;
    match ty {
        1 => Some(base_offset.wrapping_add(offset)),
        2 => {
            let mut va = base_offset.wrapping_add(offset);
            let live: Vec<&AddrBase> = bases.values().filter(|b| !b.deleted).collect();
            if base.space.eq_ignore_ascii_case("ram") || live.len() == 1 {
                va = va.wrapping_add(image_base);
            }
            Some(va)
        }
        _ => None,
    }
}

fn valid_symbol_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && !name.chars().any(|c| c.is_control())
}

struct Recovered {
    functions: Vec<Function>,
    data_symbols: Vec<(u64, String)>,
    tables: usize,
    master_skipped: usize,
    symbol_records: usize,
    function_records: usize,
    skipped_bad_address: usize,
    parse_failures: usize,
    indirect_skipped: usize,
    image_base_from_program_table: bool,
    symbols_schema_version: i32,
}

fn recover_functions(inner: &[u8]) -> Result<Recovered, String> {
    let bs = parse_gbf_block_size(inner)?;
    let root = master_table_root(inner, bs)?;
    let mut stats = WalkStats::default();
    let (tables, master_skipped) = read_master_tables(inner, bs, root, &mut stats)?;
    let primary = |name: &str| tables.iter().find(|t| t.name == name && t.index_col == -1);

    // Stored image base ("Program" string map, key "Image Offset").
    let mut image_base: u64 = 0;
    let mut image_from_program = false;
    if let Some(prog) = primary("Program")
        && prog.key_type == FIELD_STRING
        && let Ok(recs) = walk_varkey_string_table(inner, bs, prog.root, &prog.schema, &mut stats)
    {
        for (k, vals) in &recs {
            if k == "Image Offset"
                && let Some(s) = vals.first().and_then(|v| v.as_str())
                && let Ok(v) = u64::from_str_radix(s.trim(), 16)
            {
                image_base = v;
                image_from_program = true;
            }
        }
    }

    // Address-map bases ("ADDRESS MAP": Space Name, Segment, Deleted).
    let mut bases: HashMap<i64, AddrBase> = HashMap::new();
    if let Some(am) = primary("ADDRESS MAP") {
        let c_space = am.schema.col("Space Name", 0);
        let c_seg = am.schema.col("Segment", 1);
        let c_del = am.schema.col("Deleted", 2);
        let recs = walk_longkey_table(inner, bs, am.root, &am.schema, true, &mut stats)?;
        for (key, vals) in recs {
            let Some(vals) = vals else { continue };
            let space = vals
                .get(c_space)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let segment = vals.get(c_seg).and_then(|v| v.as_int()).unwrap_or(0);
            let deleted = vals.get(c_del).and_then(|v| v.as_bool()).unwrap_or(false);
            bases.insert(
                key,
                AddrBase {
                    space,
                    segment,
                    deleted,
                },
            );
        }
    }

    let sym = primary("Symbols").ok_or("master table has no primary 'Symbols' table")?;
    let c_name = sym.schema.col("Name", 0);
    let c_addr = sym.schema.col("Address", 1);
    let c_type = sym.schema.col("Symbol Type", 3);
    let sym_records = walk_longkey_table(inner, bs, sym.root, &sym.schema, true, &mut stats)?;
    let symbol_records = sym_records.len();

    // "Function Data" record keys are symbol ids (FunctionAdapterV3).
    let function_ids: Option<HashSet<i64>> = match primary("Function Data") {
        Some(fd) => {
            let recs = walk_longkey_table(inner, bs, fd.root, &fd.schema, false, &mut stats)?;
            Some(recs.iter().map(|(k, _)| *k).collect())
        }
        None => None,
    };
    let function_records = function_ids.as_ref().map(|s| s.len()).unwrap_or(0);

    let mut functions: Vec<Function> = Vec::new();
    let mut data_symbols: Vec<(u64, String)> = Vec::new();
    let mut skipped_bad_address = 0usize;
    for (id, vals) in &sym_records {
        let Some(vals) = vals else { continue };
        let Some(name) = vals.get(c_name).and_then(|v| v.as_str()) else {
            continue;
        };
        if !valid_symbol_name(name) {
            continue;
        }
        let Some(addr_key) = vals.get(c_addr).and_then(|v| v.as_long()) else {
            continue;
        };
        let sym_type = vals.get(c_type).and_then(|v| v.as_byte()).unwrap_or(0);
        let is_function = sym_type == SYMBOL_TYPE_FUNCTION
            && function_ids.as_ref().is_none_or(|ids| ids.contains(id));
        let Some(addr) = decode_address_key(addr_key, &bases, image_base) else {
            skipped_bad_address += 1;
            continue;
        };
        if is_function {
            if functions.len() < MAX_FUNCTIONS {
                functions.push(Function {
                    addr,
                    end: addr, // body bounds live in code-manager tables
                    name: name.to_string(),
                    instructions: Vec::new(),
                    pseudo: Vec::new(),
                    prototype: String::new(),
                    debug_locals: Vec::new(),
                    library: None,
                });
            }
        } else if sym_type == SYMBOL_TYPE_LABEL || sym_type == SYMBOL_TYPE_GLOBAL_VAR {
            data_symbols.push((addr, name.to_string()));
        }
    }
    functions.sort_by_key(|f| f.addr);
    functions.dedup_by(|a, b| a.addr == b.addr);
    data_symbols.sort();
    data_symbols.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

    Ok(Recovered {
        functions,
        data_symbols,
        tables: tables.len(),
        master_skipped,
        symbol_records,
        function_records,
        skipped_bad_address,
        parse_failures: stats.parse_failures,
        indirect_skipped: stats.indirect,
        image_base_from_program_table: image_from_program,
        symbols_schema_version: sym.schema.version,
    })
}

fn is_packed_magic(bytes: &[u8]) -> bool {
    // ItemSerializer.isPackedFile: skip 6 bytes, read BE magic.
    bytes.len() >= PACKED_MAGIC_OFFSET + 8
        && be_i64(bytes, PACKED_MAGIC_OFFSET).is_some_and(|m| m as u64 == PACKED_MAGIC)
}

fn is_gzf_magic(bytes: &[u8]) -> bool {
    // Legacy/fake header ("GZF" + version byte): no such magic in
    // Ghidra source, but files carrying it still load strings-only.
    bytes.len() >= 4 && bytes.starts_with(b"GZF")
}

fn is_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0x1F && bytes[1] == 0x8B && bytes[2] == 8
}

fn is_gbf_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && be_i64(bytes, 0).is_some_and(|m| m as u64 == GBF_MAGIC)
}

impl BinaryFormat for GhidraDbLoader {
    fn id(&self) -> &'static str {
        "ghidra"
    }

    fn name(&self) -> &'static str {
        "Ghidra database"
    }

    fn detect(&self, bytes: &[u8]) -> bool {
        is_packed_magic(bytes) || is_gzip_magic(bytes) || is_gbf_magic(bytes) || is_gzf_magic(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let title = title_of(&path, "ghidra-database");
        let mut db = Database::new(&title, "unknown (Ghidra DB)");
        db.path = path;
        db.format = "ghidra-db".to_string();
        db.isa = "x86_64".to_string();
        db.entry = 0;

        // Synthetic segment covering the whole file bytes (not executable).
        db.segments
            .push(segment("GZF", 0, bytes.to_vec(), 0, false, false));

        // Bounded ASCII string scan for the Strings pane (first 4MiB, max 2000, len>=6).
        db.strings = scan_ascii_strings(bytes, 0, 4 * 1024 * 1024, 2000);

        let unpacked: Result<(Vec<u8>, String), String> = if is_packed_magic(bytes) {
            unpack_packed(bytes)
        } else if is_gzip_magic(bytes) {
            gunzip(bytes).map(|inner| {
                let len = inner.len();
                (
                    inner,
                    format!(
                        "gzip member(s) validated (header fields, FHCRC, CRC32/ISIZE; DEFLATE stored or compressed blocks), {len} bytes decompressed"
                    ),
                )
            })
        } else if is_gbf_magic(bytes) {
            Ok((
                bytes.to_vec(),
                "bare LocalBufferFile (.gbf) image (no packed/gzip container)".to_string(),
            ))
        } else {
            Err(
                "no ItemSerializer packed header, gzip member, or LocalBufferFile header found"
                    .to_string(),
            )
        };

        match unpacked {
            Ok((inner, desc)) => match recover_functions(&inner) {
                Ok(rec) => {
                    let join_note = if rec.function_records > 0 {
                        format!(
                            "joined 'Symbols' (schema v{}) x 'Function Data' ({} function records)",
                            rec.symbols_schema_version, rec.function_records
                        )
                    } else {
                        "no 'Function Data' table found; type-Function symbols used".to_string()
                    };
                    let image_note = if rec.image_base_from_program_table {
                        "relocatable addresses rebased with the stored 'Image Offset'"
                    } else {
                        "no stored 'Image Offset' found (image base treated as 0)"
                    };
                    db.load_messages.push(format!(
                        "[GZF] Ghidra serialized program database detected; unpacked {desc} and walked {} readable master-table entries ({} skipped unreadable): {} functions, {} data symbols from {} symbol records; {} skipped with undecodable address keys; {} record parse failures, {} indirect (chained-buffer) records skipped; {image_note}; {join_note}. Function bodies/code bytes are not in these tables - load the original binary for disassembly. File size {} bytes.",
                        rec.tables,
                        rec.master_skipped,
                        rec.functions.len(),
                        rec.data_symbols.len(),
                        rec.symbol_records,
                        rec.skipped_bad_address,
                        rec.parse_failures,
                        rec.indirect_skipped,
                        bytes.len()
                    ));
                    if !rec.functions.is_empty() {
                        let listed: Vec<String> = rec
                            .functions
                            .iter()
                            .take(16)
                            .map(|f| format!("{} @ {:#x}", f.name, f.addr))
                            .collect();
                        let more = if rec.functions.len() > 16 {
                            format!(", +{} more", rec.functions.len() - 16)
                        } else {
                            String::new()
                        };
                        db.load_messages.push(format!(
                            "[GZF] recovered functions: {}{more}",
                            listed.join(", ")
                        ));
                    }
                    db.functions = rec.functions;
                    db.data_symbols = rec.data_symbols;
                }
                Err(reason) => {
                    db.load_messages.push(format!(
                        "[GZF] Ghidra serialized program database detected; {desc}, but the inner buffer-file tables were not recovered ({reason}) - strings-only view of the raw file. Full Ghidra DB restore is not implemented; export the binary or a listing from Ghidra. File size {} bytes.",
                        bytes.len()
                    ));
                }
            },
            Err(reason) => {
                if is_packed_magic(bytes) || is_gzip_magic(bytes) {
                    db.load_messages.push(format!(
                        "[GZF] Ghidra serialized program database detected; container unpack failed ({reason}) - strings-only view of the raw file. Full Ghidra DB restore is not implemented; export the binary or a listing from Ghidra. File size {} bytes.",
                        bytes.len()
                    ));
                } else {
                    db.load_messages.push(format!(
                        "[GZF] Ghidra serialized program database detected; unrecognised container header ({reason}) - strings-only view; full Ghidra DB restore is not implemented - export the binary or a listing, or use Ghidra headless to export. File size {} bytes.",
                        bytes.len()
                    ));
                }
            }
        }

        Ok(db)
    }
}
