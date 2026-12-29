//! IDA Pro database loader (.idb/.i64 and unpacked .id0 components).
//!
//! Container layout (packed form): a small header ("IDA0"/"IDA1"/"IDA2",
//! version word at 0x1E, magic 0xAABBCCDD at 0x1A) with offsets to six
//! sections (id0, id1, nam, seg, til, id2). Version 6 headers carry u64
//! offsets, version 4 headers u32 offsets. Each section starts with a
//! compression byte (0 = none, 2 = zlib) and a length (u32 in v4, u64 in
//! v6); method-2 sections are decompressed with `inflate_zlib`. Sources:
//! python-idb `idb/fileformat.py` (FileHeader, Section) and
//! the ReverseEngineering.wiki "Format:IDA database (IDB, I64)" page.
//!
//! The id0 section is a B-tree of netnode records (page 0 holds: next-free
//! u32 at 0, page size u16 at 4, root page u32 at 6, record count u32 at
//! 10, page count u32 at 14, signature at 19: "B-tree v2" or
//! "B-tree v 1.6 (C) Pol 1990"). Page n starts at page_size*n. A page is
//! preceding-page u32 + entry-count u16, then 6-byte entry pointers, then
//! records (keylen u16, key, vallen u16, value); leaf keys are
//! prefix-compressed against the previous key. Sources: python-idb
//! `idb/fileformat.py` (ID0, Page, LeafEntry, BranchEntry) and
//! nlitsme/pyidbutil `idblib.py` (BTree.Page20/Page16), which agree.
//!
//! Netnode keys (python-idb `idb/netnode.py`, pyidbutil ID0File):
//! - "N"+name -> LE nodeid (string-named nodes such as "$ funcs", "$ segs")
//! - "."+BE(nodeid)+tag[+BE(index)] -> value; tag 'N' with no index is an
//!   item name with nodeid = effective address. A name value starting
//!   with 0x00 holds a BE long-name id; the text is blob-chunked under
//!   (nodebase, 'S', nameid*256) (pyidbutil ID0File.name).
//! - "$ funcs" supvals ('S', index = EA) hold func_t: startEA, size, flags
//!   (word, word, u32); flag 0x8000 marks a function tail (python-idb
//!   `idb/analysis.py` class func_t).
//! - "$ segs" supvals hold segment_t prefixes: startEA, size, name-index
//!   into "$ segstrings" (a packed PString list at 'S' index 0), sclass,
//!   orgbase, then u32 flags/align/comb/perm (analysis.py class Seg).
//!
//! ZIP-packed databases (IDA 7+): the .idb/.i64 file is a ZIP archive
//! whose entries are the unpacked components (basenames such as
//! "prog.id0", ".id0" or bare "id0", likewise id1/id2/nam/til). Entries
//! are located through the end-of-central-directory record (searched
//! back from EOF honouring the comment length), falling back to a
//! local-header walk from offset 0. Stored (method 0) and DEFLATE
//! (method 8, raw, via `crate::formats::inflate`) entries are extracted
//! with CRC-32 validation; entry count and total decompressed size are
//! capped. The extracted id0 bytes feed the same B-tree recovery.
//!
//! The id1 component does contain the program bytes, packed one
//! little-endian u32 flags word per byte: the low 8 bits are the byte
//! value (python-idb `idb/fileformat.py` class ID1: "contains flags for
//! each byte", `get_flags` at `4*(ea-start)`; pyidbutil `idblib.py`
//! class ID1File agrees). Its header is "VA*\0" (segment count u32 at
//! 8, (start,end) word pairs at 20, flags buffer at 0x2000, segments
//! laid out consecutively at 4 bytes per address) or "Va4\0" and
//! earlier Va0-Va3 (count u16 at 4, (start,end,flags-offset) triples
//! at 8). Bytes are carved per segment range — the ID1 bounds locate
//! the flags words, the "$ segs" records supply name/permissions when
//! they match — into executable Database segments. `finalize`'s
//! discover step only sweeps new call/jump targets, never pre-existing
//! functions, so this loader sweeps each recovered function from its
//! ID1-backed segment itself. Without a usable id1 entry, recovered
//! functions carry names and boundaries but no instructions.
//!
//! The nam component is a word array of the addresses of named items
//! (python-idb class NAM: page count and dword count in a "VA*\0"
//! header, then words at 0x2000) — it holds no name strings, so when
//! id0 recovery fails it can only contribute a named-item count to the
//! fallback message, not symbols.

use crate::formats::{BinaryFormat, scan_ascii_strings, segment};
use crate::model::{Database, Function};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub struct IdaDbLoader;

const SIG2: u32 = 0xAABBCCDD;
const SECTION_NAMES: [&str; 6] = ["id0", "id1", "nam", "seg", "til", "id2"];
const MAX_PAGES: u64 = 1_000_000;
const MAX_RECORDS: usize = 4_000_000;
const MAX_FUNCTIONS: usize = 262_144;
const MAX_SEGMENTS: usize = 10_000;
const MAX_NAME_BYTES: usize = 0x8_0000;
const MAX_DEPTH: usize = 64;
const FUNC_TAIL: u32 = 0x8000;
const MAX_ZIP_ENTRIES: usize = 64;
const MAX_ZIP_DECOMPRESSED: u64 = 512 * 1024 * 1024;
const MAX_ID1_PROGRAM_BYTES: u64 = 512 * 1024 * 1024;
const SEGPERM_EXEC: u32 = 1;
const SEGPERM_WRITE: u32 = 2;

fn title_of(path: &Option<PathBuf>, fallback: &str) -> String {
    path.as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback.to_string())
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64le(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

fn word_le(b: &[u8], ws: usize) -> Option<u64> {
    match ws {
        4 => u32le(b, 0).map(|v| v as u64),
        8 => u64le(b, 0),
        _ => None,
    }
}

fn word_be(b: &[u8], ws: usize) -> Option<u64> {
    match ws {
        4 => b
            .get(..4)
            .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64),
        8 => b
            .get(..8)
            .map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])),
        _ => None,
    }
}

fn word_at_le(b: &[u8], off: usize, ws: usize) -> Option<u64> {
    b.get(off..off + ws).and_then(|s| word_le(s, ws))
}

fn is_btree_header(bytes: &[u8]) -> bool {
    if bytes.len() < 28 {
        return false;
    }
    let Some(page_size) = u16le(bytes, 4) else {
        return false;
    };
    (512..=65536u32).contains(&(page_size as u32))
        && bytes[19..].starts_with(b"B-tree v")
        && u32le(bytes, 6).is_some_and(|root| root >= 1)
}

fn is_ida_magic(bytes: &[u8]) -> bool {
    if bytes.len() <= 6 {
        return false;
    }
    if bytes.starts_with(b"IDA0") || bytes.starts_with(b"IDA1") || bytes.starts_with(b"IDA2") {
        return true;
    }
    if is_btree_header(bytes) {
        return true;
    }
    // IDA 7+ packed databases are ZIP containers holding .id0/.id1/.nam/.til.
    if bytes.starts_with(b"PK\x03\x04") {
        if let Ok(entries) = parse_zip(bytes)
            && entries.iter().any(|e| e.key.is_some())
        {
            return true;
        }
        let probe = &bytes[..bytes.len().min(131072)];
        return probe
            .windows(4)
            .any(|w| w == b".id0" || w == b".id1" || w == b".id2" || w == b".nam" || w == b".til");
    }
    false
}

// ---- packed-form file header and section walk ----

struct FileHeader {
    version: u16,
    wordsize: usize,
    offsets: [u64; 6],
}

fn parse_file_header(bytes: &[u8]) -> Result<FileHeader, String> {
    let magic = bytes.get(..4).ok_or("file too short for IDA header")?;
    if magic != b"IDA0" && magic != b"IDA1" && magic != b"IDA2" {
        return Err("bad IDA magic".to_string());
    }
    let sig2 = u32le(bytes, 0x1A).ok_or("truncated header (no sig2 at 0x1A)")?;
    if sig2 != SIG2 {
        return Err(format!(
            "bad header magic 0x{sig2:08X} at 0x1A (expected 0x{SIG2:08X})"
        ));
    }
    let version = u16le(bytes, 0x1E).ok_or("truncated header (no version at 0x1E)")?;
    let wordsize = if magic == b"IDA2" { 8 } else { 4 };
    let offsets: [u64; 6] = if version >= 6 {
        // u64 offsets: id0@6, id1@0xE, nam@0x20, seg@0x28, til@0x30, id2@0x4C.
        let at = [6usize, 0x0E, 0x20, 0x28, 0x30, 0x4C];
        let mut o = [0u64; 6];
        for (i, &a) in at.iter().enumerate() {
            o[i] = u64le(bytes, a).ok_or("truncated version-6 header")?;
        }
        o
    } else if version == 4 {
        // u32 offsets: five at 6..0x1A, sixth (id2) at 0x38.
        let at = [6usize, 10, 14, 18, 22, 0x38];
        let mut o = [0u64; 6];
        for (i, &a) in at.iter().enumerate() {
            o[i] = u32le(bytes, a).ok_or("truncated version-4 header")? as u64;
        }
        o
    } else {
        return Err(format!("unsupported header version word {version}"));
    };
    Ok(FileHeader {
        version,
        wordsize,
        offsets,
    })
}

struct SectionInfo {
    name: &'static str,
    method: u8,
    data: (usize, usize),
}

fn walk_sections(bytes: &[u8], hdr: &FileHeader) -> Result<Vec<SectionInfo>, String> {
    let (hdr_len, len_size) = if hdr.version >= 6 {
        (9usize, 8usize)
    } else {
        (5, 4)
    };
    let mut out = Vec::new();
    for (i, &off) in hdr.offsets.iter().enumerate() {
        if off == 0 {
            continue;
        }
        let name = SECTION_NAMES[i];
        let start = usize::try_from(off)
            .map_err(|_| format!("section {name} offset {off} does not fit"))?;
        if start.checked_add(hdr_len).is_none_or(|e| e > bytes.len()) {
            return Err(format!("section {name} header at {off} is truncated"));
        }
        let method = bytes[start];
        if method != 0 && method != 2 {
            return Err(format!(
                "section {name} has unsupported compression method {method}"
            ));
        }
        let length = if len_size == 8 {
            u64le(bytes, start + 1)
        } else {
            u32le(bytes, start + 1).map(|v| v as u64)
        }
        .ok_or_else(|| format!("section {name} length field is truncated"))?;
        let data_start = start + hdr_len;
        let data_end = u64::try_from(data_start)
            .ok()
            .and_then(|s| s.checked_add(length))
            .ok_or_else(|| format!("section {name} range overflows"))?;
        if data_end > bytes.len() as u64 {
            return Err(format!(
                "section {name} at {off} declares {length} bytes, past end of file"
            ));
        }
        out.push(SectionInfo {
            name,
            method,
            data: (data_start, data_end as usize),
        });
    }
    Ok(out)
}

fn section_data(bytes: &[u8], sec: &SectionInfo) -> Result<Vec<u8>, String> {
    let comp = &bytes[sec.data.0..sec.data.1];
    match sec.method {
        0 => Ok(comp.to_vec()),
        2 => {
            let out = crate::formats::inflate::inflate_zlib(comp)
                .map_err(|e| format!("section {} zlib stream rejected: {e}", sec.name))?;
            if out.len() as u64 > MAX_ZIP_DECOMPRESSED {
                return Err(format!(
                    "section {} decompresses to {} bytes, over the {}-byte cap",
                    sec.name,
                    out.len(),
                    MAX_ZIP_DECOMPRESSED
                ));
            }
            Ok(out)
        }
        m => Err(format!(
            "section {} has unsupported compression method {m}",
            sec.name
        )),
    }
}

// ---- ZIP container (IDA 7+): central-directory parse, CRC-checked extraction ----

const CRC32_TABLE: [u32; 256] = {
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

fn zip_crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC32_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

struct ZipEntry {
    name: String,
    key: Option<&'static str>,
    method: u16,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_off: u64,
}

/// Component key for a ZIP entry name: the basename lowercased, with a
/// leading dot stripped ("prog.id0", ".id0" and "id0" all key as "id0").
fn zip_entry_key(name: &str) -> Option<&'static str> {
    let base = name.rsplit('/').next().unwrap_or(name);
    let lower = base.to_ascii_lowercase();
    let bare = lower.strip_prefix('.').unwrap_or(&lower);
    let cand = if bare.contains('.') {
        bare.rsplit('.').next().unwrap_or(bare)
    } else {
        bare
    };
    match cand {
        "id0" => Some("id0"),
        "id1" => Some("id1"),
        "id2" => Some("id2"),
        "nam" => Some("nam"),
        "seg" => Some("seg"),
        "til" => Some("til"),
        _ => None,
    }
}

fn parse_zip_central(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    if bytes.len() < 22 {
        return Err("file too short for a ZIP end-of-central-directory record".to_string());
    }
    // EOCD sits at EOF minus its comment: search backwards for a
    // PK\x05\x06 whose comment length lands exactly on EOF.
    let floor = bytes.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    let mut pos = bytes.len() - 22;
    loop {
        if &bytes[pos..pos + 4] == b"PK\x05\x06" {
            let comment = u16le(bytes, pos + 20).unwrap_or(0) as usize;
            if pos + 22 + comment == bytes.len() {
                eocd = Some(pos);
                break;
            }
        }
        if pos == floor {
            break;
        }
        pos -= 1;
    }
    let eocd = eocd.ok_or("no ZIP end-of-central-directory record at end of file")?;
    let total = u16le(bytes, eocd + 10).unwrap_or(0);
    if total == 0xFFFF {
        return Err("ZIP64 end-of-central-directory is not supported".to_string());
    }
    if total as usize > MAX_ZIP_ENTRIES {
        return Err(format!(
            "ZIP entry count {total} exceeds the cap of {MAX_ZIP_ENTRIES}"
        ));
    }
    let cd_off = u32le(bytes, eocd + 16).unwrap_or(0);
    if cd_off == 0xFFFF_FFFF {
        return Err("ZIP64 central directory is not supported".to_string());
    }
    let mut entries = Vec::with_capacity(total as usize);
    let mut off = cd_off as usize;
    for _ in 0..total {
        let hdr = bytes
            .get(off..off + 46)
            .ok_or("truncated ZIP central directory entry")?;
        if &hdr[..4] != b"PK\x01\x02" {
            return Err(format!(
                "bad ZIP central directory signature at offset {off}"
            ));
        }
        let method = u16le(hdr, 10).unwrap_or(99);
        let crc32 = u32le(hdr, 16).unwrap_or(0);
        let comp_size = u32le(hdr, 20).unwrap_or(0) as u64;
        let uncomp_size = u32le(hdr, 24).unwrap_or(0) as u64;
        if comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
            return Err("ZIP64 entry sizes are not supported".to_string());
        }
        let nlen = u16le(hdr, 28).unwrap_or(0) as usize;
        let elen = u16le(hdr, 30).unwrap_or(0) as usize;
        let clen = u16le(hdr, 32).unwrap_or(0) as usize;
        let name_start = off + 46;
        let name_end = name_start + nlen;
        let next = name_end + elen + clen;
        if next > bytes.len() {
            return Err("ZIP central directory entry overruns the file".to_string());
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_end]).into_owned();
        let key = zip_entry_key(&name);
        entries.push(ZipEntry {
            name,
            key,
            method,
            crc32,
            comp_size,
            uncomp_size,
            local_off: u32le(hdr, 42).unwrap_or(0) as u64,
        });
        off = next;
    }
    Ok(entries)
}

fn parse_zip_local(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 30 <= bytes.len() && &bytes[off..off + 4] == b"PK\x03\x04" {
        if entries.len() >= MAX_ZIP_ENTRIES {
            return Err(format!(
                "ZIP entry count exceeds the cap of {MAX_ZIP_ENTRIES}"
            ));
        }
        let flags = u16le(bytes, off + 6).unwrap_or(0);
        let method = u16le(bytes, off + 8).unwrap_or(99);
        let crc32 = u32le(bytes, off + 14).unwrap_or(0);
        let comp_size = u32le(bytes, off + 18).unwrap_or(0) as u64;
        let uncomp_size = u32le(bytes, off + 22).unwrap_or(0) as u64;
        let nlen = u16le(bytes, off + 26).unwrap_or(0) as usize;
        let elen = u16le(bytes, off + 28).unwrap_or(0) as usize;
        let name_start = off + 30;
        let data_start = name_start + nlen + elen;
        if data_start > bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_start + nlen]).into_owned();
        let key = zip_entry_key(&name);
        entries.push(ZipEntry {
            name,
            key,
            method,
            crc32,
            comp_size,
            uncomp_size,
            local_off: off as u64,
        });
        // With a data descriptor (flag bit 3) the local sizes are zero
        // and the next header cannot be located by walking; the
        // central directory is the reliable path for those archives.
        if flags & 0x08 != 0 {
            break;
        }
        off = data_start + comp_size as usize;
    }
    if entries.is_empty() {
        return Err("no ZIP local file headers at offset 0".to_string());
    }
    Ok(entries)
}

fn parse_zip(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    match parse_zip_central(bytes) {
        Ok(entries) if !entries.is_empty() => Ok(entries),
        Ok(_) => parse_zip_local(bytes),
        Err(central_err) => match parse_zip_local(bytes) {
            Ok(entries) if !entries.is_empty() => Ok(entries),
            _ => Err(central_err),
        },
    }
}

fn zip_extract(bytes: &[u8], entry: &ZipEntry, remaining: &mut u64) -> Result<Vec<u8>, String> {
    let name = &entry.name;
    let loff = usize::try_from(entry.local_off)
        .map_err(|_| format!("zip entry {name} local offset does not fit"))?;
    let hdr = bytes
        .get(loff..loff + 30)
        .ok_or_else(|| format!("zip entry {name} local header is truncated"))?;
    if &hdr[..4] != b"PK\x03\x04" {
        return Err(format!(
            "zip entry {name} has no local header at its offset"
        ));
    }
    let nlen = u16le(hdr, 26).unwrap_or(0) as usize;
    let elen = u16le(hdr, 28).unwrap_or(0) as usize;
    let data_start = loff + 30 + nlen + elen;
    let csize = usize::try_from(entry.comp_size)
        .map_err(|_| format!("zip entry {name} compressed size does not fit"))?;
    let data_end = data_start
        .checked_add(csize)
        .ok_or_else(|| format!("zip entry {name} range overflows"))?;
    if data_end > bytes.len() {
        return Err(format!("zip entry {name} is truncated"));
    }
    if entry.uncomp_size > *remaining {
        return Err(format!(
            "zip entry {name} decompresses to {} bytes, over the remaining {}-byte cap",
            entry.uncomp_size, MAX_ZIP_DECOMPRESSED
        ));
    }
    let comp = &bytes[data_start..data_end];
    let out = match entry.method {
        0 => {
            if comp.len() as u64 != entry.uncomp_size {
                return Err(format!(
                    "zip entry {name} stored size {} != declared {} bytes",
                    comp.len(),
                    entry.uncomp_size
                ));
            }
            comp.to_vec()
        }
        8 => crate::formats::inflate::inflate(comp)
            .map_err(|e| format!("zip entry {name} DEFLATE stream rejected: {e}"))?,
        m => {
            return Err(format!(
                "zip entry {name} uses unsupported compression method {m}"
            ));
        }
    };
    if out.len() as u64 != entry.uncomp_size {
        return Err(format!(
            "zip entry {name} decompressed to {} bytes, declared {}",
            out.len(),
            entry.uncomp_size
        ));
    }
    let actual = zip_crc32(&out);
    if actual != entry.crc32 {
        return Err(format!(
            "zip entry {name} CRC-32 mismatch (stored {:#010X}, computed {actual:#010X})",
            entry.crc32
        ));
    }
    *remaining -= out.len() as u64;
    Ok(out)
}

// ---- ID0 B-tree ----

#[derive(Clone, Copy, PartialEq)]
enum BtreeVersion {
    V20,
    V16,
}

struct BtreeInfo {
    version: BtreeVersion,
    page_size: usize,
    root: u32,
    page_count: u32,
}

fn parse_btree_header(id0: &[u8]) -> Result<BtreeInfo, String> {
    if id0.len() < 28 {
        return Err("ID0 section too short for a B-tree page-0 header".to_string());
    }
    let version = if id0[19..].starts_with(b"B-tree v2") {
        BtreeVersion::V20
    } else if id0[19..].starts_with(b"B-tree v 1.6") {
        BtreeVersion::V16
    } else {
        return Err("ID0 page-0 signature is not \"B-tree v2\" or \"B-tree v 1.6\"".to_string());
    };
    let page_size = u16le(id0, 4).unwrap_or(0) as usize;
    if !(512..=65536).contains(&page_size) {
        return Err(format!("implausible B-tree page size {page_size}"));
    }
    let root = u32le(id0, 6).unwrap_or(0);
    let page_count = u32le(id0, 14).unwrap_or(0);
    let available = id0.len() / page_size;
    if page_count == 0 || page_count as usize > available || page_count as u64 > MAX_PAGES {
        return Err(format!(
            "B-tree page count {page_count} does not fit the {}-byte ID0 section",
            id0.len()
        ));
    }
    if root == 0 || root >= page_count {
        return Err(format!("B-tree root page {root} out of range"));
    }
    Ok(BtreeInfo {
        version,
        page_size,
        root,
        page_count,
    })
}

struct PageRecord {
    key: Vec<u8>,
    value: Vec<u8>,
    child: Option<u32>,
}

fn parse_page(
    id0: &[u8],
    info: &BtreeInfo,
    page_no: u32,
) -> Result<(bool, Vec<PageRecord>), String> {
    let start = page_no as usize * info.page_size;
    let page = id0
        .get(start..start + info.page_size)
        .ok_or_else(|| format!("page {page_no} lies outside the ID0 section"))?;
    let preceding = u32le(page, 0).unwrap_or(0);
    let count = u16le(page, 4).unwrap_or(0) as usize;
    if 6 + count * 6 > info.page_size {
        return Err(format!(
            "page {page_no} claims {count} entries, pointers exceed the page"
        ));
    }
    let leaf = preceding == 0;
    let skip = if info.version == BtreeVersion::V16 {
        1
    } else {
        0
    };
    let mut prev_key: Vec<u8> = Vec::new();
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let p = 6 + i * 6;
        let (indent, recofs_raw, child) = if leaf {
            if info.version == BtreeVersion::V20 {
                (
                    u16le(page, p).unwrap_or(0) as usize,
                    u16le(page, p + 4).unwrap_or(0) as usize,
                    None,
                )
            } else {
                let ind = page.get(p).copied().unwrap_or(0) as usize;
                (ind, u16le(page, p + 4).unwrap_or(0) as usize, None)
            }
        } else {
            let ch = u32le(page, p).unwrap_or(0);
            (0, u16le(page, p + 4).unwrap_or(0) as usize, Some(ch))
        };
        let rec = recofs_raw + skip;
        let keylen = u16le(page, rec).ok_or_else(|| {
            format!("page {page_no} entry {i} record offset {rec} is outside the page")
        })? as usize;
        let kstart = rec + 2;
        let kend = kstart + keylen;
        let vallen = u16le(page, kend)
            .ok_or_else(|| format!("page {page_no} entry {i} key overruns the page"))?
            as usize;
        let vstart = kend + 2;
        let vend = vstart + vallen;
        if vend > info.page_size {
            return Err(format!("page {page_no} entry {i} value overruns the page"));
        }
        let suffix = &page[kstart..kend];
        let key: Vec<u8> = if leaf {
            if indent > prev_key.len() {
                return Err(format!(
                    "page {page_no} entry {i} indent {indent} exceeds previous key length {}",
                    prev_key.len()
                ));
            }
            let mut k = prev_key[..indent].to_vec();
            k.extend_from_slice(suffix);
            k
        } else {
            suffix.to_vec()
        };
        if i > 0 && key <= prev_key {
            return Err(format!("page {page_no} keys are not strictly ascending"));
        }
        prev_key = key.clone();
        out.push(PageRecord {
            key,
            value: page[vstart..vend].to_vec(),
            child,
        });
    }
    Ok((leaf, out))
}

fn collect_records(id0: &[u8], info: &BtreeInfo) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    fn walk(
        id0: &[u8],
        info: &BtreeInfo,
        page_no: u32,
        depth: usize,
        visited: &mut HashSet<u32>,
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
        pages: &mut u64,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err("B-tree depth exceeds 64 (corrupt page links)".to_string());
        }
        if page_no == 0 {
            return Err("B-tree page link points at page 0".to_string());
        }
        if !visited.insert(page_no) {
            return Err(format!("B-tree page {page_no} referenced twice"));
        }
        *pages += 1;
        if *pages > MAX_PAGES {
            return Err("B-tree page count exceeds the safety cap".to_string());
        }
        let (leaf, entries) = parse_page(id0, info, page_no)?;
        if out.len() + entries.len() > MAX_RECORDS {
            return Err("B-tree record count exceeds the safety cap".to_string());
        }
        if leaf {
            for e in entries {
                out.push((e.key, e.value));
            }
            return Ok(());
        }
        let preceding = u32le(
            &id0[page_no as usize * info.page_size..page_no as usize * info.page_size + 4],
            0,
        )
        .unwrap_or(0);
        walk(id0, info, preceding, depth + 1, visited, out, pages)?;
        for e in &entries {
            walk(
                id0,
                info,
                e.child.unwrap_or(0),
                depth + 1,
                visited,
                out,
                pages,
            )?;
        }
        Ok(())
    }
    let mut visited = HashSet::new();
    let mut out = Vec::new();
    let mut pages = 0u64;
    walk(id0, info, info.root, 0, &mut visited, &mut out, &mut pages)?;
    Ok(out)
}

// ---- netnode decoding ----

struct ComplexKey {
    nodeid: u64,
    tag: u8,
    index: Option<i64>,
}

fn parse_complex_key(key: &[u8], ws: usize) -> Option<ComplexKey> {
    if key.first() != Some(&b'.') || key.len() < 1 + ws + 1 {
        return None;
    }
    let nodeid = word_be(&key[1..], ws)?;
    let tag = key[1 + ws];
    let exact = 1 + ws + 1;
    let index = if key.len() == exact + ws {
        let raw = &key[exact..];
        match ws {
            4 => Some(i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64),
            _ => Some(i64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ])),
        }
    } else if key.len() == exact {
        None
    } else {
        return None;
    };
    Some(ComplexKey { nodeid, tag, index })
}

fn nodebase(ws: usize) -> u64 {
    if ws == 8 {
        0xFF00_0000_0000_0000
    } else {
        0xFF00_0000
    }
}

fn valid_name(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s.to_string())
}

fn decode_name_value(value: &[u8], ws: usize, blobs: &HashMap<i64, &[u8]>) -> Option<String> {
    if value.len() >= 1 + ws && value[0] == 0 {
        // Long name: BE nameid, text blob-chunked at (nodebase, 'S', id*256).
        let nameid = word_be(&value[1..], ws)?;
        let start = i64::try_from(nameid).ok()?.checked_mul(256)?;
        let mut buf: Vec<u8> = Vec::new();
        let mut idx = start;
        loop {
            let chunk = blobs.get(&idx)?;
            match chunk.iter().position(|&b| b == 0) {
                Some(end) => {
                    buf.extend_from_slice(&chunk[..end]);
                    break;
                }
                None => {
                    buf.extend_from_slice(chunk);
                    if buf.len() > MAX_NAME_BYTES {
                        return None;
                    }
                    idx = idx.checked_add(1)?;
                }
            }
        }
        return valid_name(&buf);
    }
    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    valid_name(&value[..end])
}

struct RecoveredSeg {
    name: String,
    start: u64,
    end: u64,
    perm: u32,
}

struct Recovered {
    functions: Vec<Function>,
    data_symbols: Vec<(u64, String)>,
    segments: Vec<RecoveredSeg>,
    segment_source: &'static str,
    names: usize,
    tails_skipped: usize,
    id1_note: String,
}

fn recover_from_records(
    records: &[(Vec<u8>, Vec<u8>)],
    ws: usize,
    id1_bounds: Vec<(u64, u64)>,
) -> Recovered {
    let base = nodebase(ws);
    // String-named nodes: "N"+name -> LE nodeid.
    let mut string_nodes: HashMap<String, u64> = HashMap::new();
    for (key, value) in records {
        if key.first() == Some(&b'N')
            && key.len() > 1
            && !(key.len() == 2 + ws && key[1] == 0)
            && let Ok(name) = std::str::from_utf8(&key[1..])
            && let Some(id) = word_le(value, value.len())
        {
            string_nodes.entry(name.to_string()).or_insert(id);
        }
    }
    // Long-name blob chunks under the nodebase node, tag 'S'.
    let mut blobs: HashMap<i64, &[u8]> = HashMap::new();
    for (key, value) in records {
        if let Some(ck) = parse_complex_key(key, ws)
            && ck.nodeid == base
            && ck.tag == b'S'
            && let Some(idx) = ck.index
        {
            blobs.entry(idx).or_insert(value);
        }
    }
    // Item names: tag 'N', no index, nodeid in EA space.
    let mut names: HashMap<u64, String> = HashMap::new();
    for (key, value) in records {
        if let Some(ck) = parse_complex_key(key, ws)
            && ck.tag == b'N'
            && ck.index.is_none()
            && ck.nodeid < base
            && let Some(name) = decode_name_value(value, ws, &blobs)
        {
            names.entry(ck.nodeid).or_insert(name);
        }
    }

    // Functions from "$ funcs" supvals.
    let mut funcs: Vec<(u64, u64)> = Vec::new();
    let mut tails_skipped = 0usize;
    if let Some(&fnode) = string_nodes.get("$ funcs") {
        let mut seen: HashSet<u64> = HashSet::new();
        for (key, value) in records {
            if funcs.len() >= MAX_FUNCTIONS {
                break;
            }
            let Some(ck) = parse_complex_key(key, ws) else {
                continue;
            };
            if ck.nodeid != fnode || ck.tag != b'S' || ck.index.is_none_or(|i| i < 0) {
                continue;
            }
            let Some(start) = word_at_le(value, 0, ws) else {
                continue;
            };
            let Some(size) = word_at_le(value, ws, ws) else {
                continue;
            };
            let flags = u32le(value, 2 * ws).unwrap_or(0);
            let start = if start == 0 {
                ck.index.unwrap_or(0) as u64
            } else {
                start
            };
            if start == 0 || size == 0 {
                continue;
            }
            if flags & FUNC_TAIL != 0 {
                tails_skipped += 1;
                continue;
            }
            let Some(end) = start.checked_add(size) else {
                continue;
            };
            if seen.insert(start) {
                funcs.push((start, end));
            }
        }
        funcs.sort_unstable();
    }

    // Segments from "$ segs" supvals, names via "$ segstrings".
    let mut seg_strings: Vec<String> = Vec::new();
    if let Some(&ssnode) = string_nodes.get("$ segstrings") {
        for (key, value) in records {
            let Some(ck) = parse_complex_key(key, ws) else {
                continue;
            };
            if ck.nodeid != ssnode || ck.tag != b'S' || ck.index != Some(0) {
                continue;
            }
            let mut off = 0usize;
            while off < value.len() && seg_strings.len() < MAX_SEGMENTS {
                let len = value[off] as usize;
                if len == 0 || off + 1 + len > value.len() {
                    break;
                }
                seg_strings
                    .push(String::from_utf8_lossy(&value[off + 1..off + 1 + len]).into_owned());
                off += 1 + len;
            }
            break;
        }
    }
    let mut segments: Vec<RecoveredSeg> = Vec::new();
    if let Some(&snode) = string_nodes.get("$ segs") {
        for (key, value) in records {
            if segments.len() >= MAX_SEGMENTS {
                break;
            }
            let Some(ck) = parse_complex_key(key, ws) else {
                continue;
            };
            if ck.nodeid != snode || ck.tag != b'S' {
                continue;
            }
            let Some(start) = word_at_le(value, 0, ws) else {
                continue;
            };
            let Some(size) = word_at_le(value, ws, ws) else {
                continue;
            };
            let name_index = word_at_le(value, 2 * ws, ws).unwrap_or(0);
            // segment_t after the five address words: flags, align,
            // comb, perm as u32s (python-idb analysis.py class Seg);
            // perm bit 0 (SEGPERM_EXEC) marks executable segments.
            let perm = u32le(value, 5 * ws + 12).unwrap_or(0);
            let Some(end) = start.checked_add(size) else {
                continue;
            };
            if size == 0 && end <= start {
                continue;
            }
            let name = usize::try_from(name_index)
                .ok()
                .and_then(|i| seg_strings.get(i).cloned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("seg_{start:X}"));
            segments.push(RecoveredSeg {
                name,
                start,
                end,
                perm,
            });
        }
        segments.sort_by_key(|s| s.start);
    }
    let segment_source = if !segments.is_empty() {
        "$ segs"
    } else if !id1_bounds.is_empty() {
        "ID1"
    } else {
        ""
    };
    if segments.is_empty() {
        for (start, end) in id1_bounds {
            segments.push(RecoveredSeg {
                name: format!("seg_{start:X}"),
                start,
                end,
                perm: 0,
            });
        }
    }

    let mut functions: Vec<Function> = Vec::with_capacity(funcs.len());
    let mut consumed: HashSet<u64> = HashSet::new();
    for (start, end) in &funcs {
        let name = if let Some(n) = names.get(start) {
            consumed.insert(*start);
            n.clone()
        } else {
            Database::sub_name(*start)
        };
        functions.push(Function {
            addr: *start,
            end: *end,
            name,
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
    }
    let mut data_symbols: Vec<(u64, String)> = names
        .iter()
        .filter(|(addr, _)| !consumed.contains(addr))
        .map(|(a, n)| (*a, n.clone()))
        .collect();
    data_symbols.sort_unstable();
    Recovered {
        functions,
        data_symbols,
        segments,
        segment_source,
        names: names.len(),
        tails_skipped,
        id1_note: String::new(),
    }
}

// ---- ID1: per-byte flags words, low byte is the program byte ----

struct Id1Segment {
    start: u64,
    end: u64,
    /// Offset of this segment's first flags word inside the id1 entry.
    flags_off: u64,
}

fn parse_id1_segments(id1: &[u8], ws: usize) -> Result<Vec<Id1Segment>, String> {
    let mut out = Vec::new();
    if id1.starts_with(b"VA*\x00") {
        // python-idb ID1 / pyidbutil ID1File: seglist at 20, (start,end)
        // pairs, flags buffer at 0x2000, consecutive per segment.
        let count = u32le(id1, 8).ok_or("truncated VA* id1 header")? as usize;
        if count > MAX_SEGMENTS {
            return Err(format!("id1 segment count {count} exceeds the cap"));
        }
        let mut flags_off = 0x2000u64;
        for i in 0..count {
            let base = 20 + i * 2 * ws;
            let start = word_at_le(id1, base, ws).ok_or("truncated VA* id1 segment table")?;
            let end = word_at_le(id1, base + ws, ws).ok_or("truncated VA* id1 segment table")?;
            if end < start {
                return Err("id1 segment ends before it starts".to_string());
            }
            out.push(Id1Segment {
                start,
                end,
                flags_off,
            });
            flags_off = flags_off
                .checked_add(4 * end.saturating_sub(start))
                .ok_or("id1 flags offsets overflow")?;
        }
    } else if id1.len() >= 4 && &id1[..2] == b"Va" && (b'0'..=b'4').contains(&id1[2]) && id1[3] == 0
    {
        // Va0-Va4: seglist at 8, (start,end,flags-offset) triples; the
        // offset word is the segment's flags location in the entry.
        let count = u16le(id1, 4).ok_or("truncated Va id1 header")? as usize;
        if count > MAX_SEGMENTS {
            return Err(format!("id1 segment count {count} exceeds the cap"));
        }
        for i in 0..count {
            let base = 8 + i * 3 * ws;
            let start = word_at_le(id1, base, ws).ok_or("truncated Va id1 segment table")?;
            let end = word_at_le(id1, base + ws, ws).ok_or("truncated Va id1 segment table")?;
            let flags_off =
                word_at_le(id1, base + 2 * ws, ws).ok_or("truncated Va id1 segment table")?;
            if end < start {
                return Err("id1 segment ends before it starts".to_string());
            }
            out.push(Id1Segment {
                start,
                end,
                flags_off,
            });
        }
    } else {
        return Err("id1 entry has no VA* or Va0-Va4 header".to_string());
    }
    Ok(out)
}

struct CarvedSegment {
    name: String,
    start: u64,
    data: Vec<u8>,
    executable: bool,
    writable: bool,
}

/// Carve program bytes out of the id1 flags words. The ID1 bounds
/// locate the flags; a matching "$ segs" record (same start, else
/// containing range) supplies name/permissions and clamps the range.
/// Returns the carved segments and a note for any skipped/clamped part.
fn carve_id1_segments(
    id1: &[u8],
    bounds: &[Id1Segment],
    records: &[RecoveredSeg],
    func_starts: &[u64],
) -> (Vec<CarvedSegment>, String) {
    let mut carved: Vec<CarvedSegment> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut total: u64 = 0;
    for seg in bounds {
        let matched = records.iter().find(|r| r.start == seg.start).or_else(|| {
            records
                .iter()
                .find(|r| seg.start >= r.start && seg.end <= r.end)
        });
        let (range_start, range_end) = match matched {
            Some(r) => (r.start.max(seg.start), r.end.min(seg.end)),
            None => (seg.start, seg.end),
        };
        if range_end <= range_start {
            continue;
        }
        let mut len = range_end - range_start;
        let flags_base = seg.flags_off + 4 * (range_start - seg.start);
        // Clamp to the flags words actually present in the entry.
        let avail = if flags_base < id1.len() as u64 {
            (id1.len() as u64 - flags_base) / 4
        } else {
            0
        };
        if avail < len {
            skipped.push(format!(
                "segment {:#X} truncated to {} of {} bytes in ID1",
                range_start, avail, len
            ));
            len = avail;
        }
        if len == 0 {
            continue;
        }
        if total + len > MAX_ID1_PROGRAM_BYTES {
            skipped.push(format!(
                "segment {:#X} skipped over the carved-bytes cap",
                range_start
            ));
            continue;
        }
        let name = matched
            .map(|r| r.name.clone())
            .unwrap_or_else(|| format!("seg_{seg_start:X}", seg_start = seg.start));
        let lower = name.to_ascii_lowercase();
        let has_func = func_starts
            .iter()
            .any(|&f| f >= range_start && f < range_start + len);
        let executable = matched.is_some_and(|r| r.perm & SEGPERM_EXEC != 0)
            || lower.contains("text")
            || lower.contains("code")
            || has_func;
        let writable = matched.is_some_and(|r| r.perm & SEGPERM_WRITE != 0);
        let mut data = Vec::with_capacity(len as usize);
        for i in 0..len {
            // Low 8 bits of each LE u32 flags word are the byte value.
            data.push(id1[(flags_base + 4 * i) as usize]);
        }
        total += len;
        carved.push(CarvedSegment {
            name,
            start: range_start,
            data,
            executable,
            writable,
        });
    }
    carved.sort_by_key(|s| s.start);
    (carved, skipped.join("; "))
}

/// Named-item count from a nam entry: "VA*\0" header with the dword
/// count at 20+wordsize (python-idb class NAM); names themselves are
/// words in the buffer after the first 0x2000 page, with no strings.
fn nam_named_count(nam: &[u8], ws: usize) -> Option<u64> {
    if !nam.starts_with(b"VA*\x00") || ws == 0 {
        return None;
    }
    let dwords = u32le(nam, 20 + ws)? as u64;
    Some(dwords * 4 / ws as u64)
}

impl BinaryFormat for IdaDbLoader {
    fn id(&self) -> &'static str {
        "idb"
    }

    fn name(&self) -> &'static str {
        "IDA database"
    }

    fn detect(&self, bytes: &[u8]) -> bool {
        is_ida_magic(bytes)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let title = title_of(&path, "ida-database");
        let mut db = Database::new(&title, "MetaPC (x86-64)");
        db.path = path;
        db.format = "ida-db".to_string();
        db.isa = "x86_64".to_string();
        db.entry = 0;

        // Synthetic segment covering the whole file bytes (not executable).
        db.segments
            .push(segment("IDB", 0, bytes.to_vec(), 0, false, false));

        // Bounded ASCII string scan for the Strings pane (first 4MiB, max 2000, len>=6).
        db.strings = scan_ascii_strings(bytes, 0, 4 * 1024 * 1024, 2000);

        match try_recover(bytes) {
            Ok((desc, rec, carved)) => {
                let seg_part = if rec.segments.is_empty() {
                    String::new()
                } else {
                    format!(", {} segment records", rec.segments.len())
                };
                let tail_part = if rec.tails_skipped > 0 {
                    format!("; {} function-tail records skipped", rec.tails_skipped)
                } else {
                    String::new()
                };
                db.functions = rec.functions;
                db.data_symbols = rec.data_symbols;
                let mut code_sentence = String::from(
                    "Code bytes are not stored in the database file - load the original binary for disassembly.",
                );
                if !rec.id1_note.is_empty() {
                    code_sentence = format!("{} {}", rec.id1_note, code_sentence);
                }
                if !carved.is_empty() {
                    // ID1-backed segments replace the synthetic
                    // whole-file segment: bytes_at returns the first
                    // containing segment, and the file bytes at a
                    // program address are not the program bytes.
                    let carved_bytes: usize = carved.iter().map(|s| s.data.len()).sum();
                    let nsegs = carved.len();
                    db.segments = carved
                        .into_iter()
                        .map(|s| segment(&s.name, s.start, s.data, 0, s.executable, s.writable))
                        .collect();
                    // finalize/discover never sweeps pre-existing
                    // functions, so sweep each recovered function
                    // from its ID1-backed segment here.
                    let swept = {
                        let isa = crate::isa::for_database(&db);
                        let mut n = 0usize;
                        for idx in 0..db.functions.len() {
                            let (addr, want) = {
                                let f = &db.functions[idx];
                                if !f.instructions.is_empty() {
                                    continue;
                                }
                                let span = f.end.saturating_sub(f.addr);
                                if span == 0 {
                                    continue;
                                }
                                (f.addr, usize::try_from(span).unwrap_or(usize::MAX))
                            };
                            let fbytes = db.bytes_at(addr, want);
                            if fbytes.is_empty() {
                                continue;
                            }
                            let ins = isa.sweep(&fbytes, addr);
                            if !ins.is_empty() {
                                db.functions[idx].instructions = ins;
                                n += 1;
                            }
                        }
                        n
                    };
                    code_sentence = format!(
                        "Code/data bytes recovered from ID1 ({} segment(s), {} bytes; {} function(s) swept from ID1 bytes).",
                        nsegs, carved_bytes, swept
                    );
                }
                db.load_messages.push(format!(
                    "[IDB] IDA database detected; recovered ID0 B-tree ({desc}): {} functions, {} names{seg_part}{tail_part}. {code_sentence} File size {} bytes.",
                    db.functions.len(),
                    rec.names,
                    bytes.len()
                ));
                if !rec.segments.is_empty() {
                    let listed: Vec<String> = rec
                        .segments
                        .iter()
                        .take(16)
                        .map(|s| format!("{} {:#X}-{:#X}", s.name, s.start, s.end))
                        .collect();
                    let more = if rec.segments.len() > 16 {
                        format!(", +{} more", rec.segments.len() - 16)
                    } else {
                        String::new()
                    };
                    db.load_messages.push(format!(
                        "[IDB] segment records (from {}): {}{}",
                        rec.segment_source,
                        listed.join(", "),
                        more
                    ));
                }
            }
            Err(reason) => {
                db.load_messages.push(format!(
                    "[IDB] IDA database detected; strings-only view - ID0 B-tree not recovered ({reason}). Load the original binary for disassembly, or export a .c/.asm from IDA. File size {} bytes.",
                    bytes.len()
                ));
            }
        }
        Ok(db)
    }
}

fn try_recover(bytes: &[u8]) -> Result<(String, Recovered, Vec<CarvedSegment>), String> {
    let mut nam_note = String::new();
    let (id0, desc, mut wordsize, id1, mut id1_note, nam_bytes) =
        if bytes.starts_with(b"IDA0") || bytes.starts_with(b"IDA1") || bytes.starts_with(b"IDA2") {
            let hdr = parse_file_header(bytes)?;
            let sections = walk_sections(bytes, &hdr)?;
            let id0sec = sections
                .iter()
                .find(|s| s.name == "id0")
                .ok_or("header has no id0 section offset")?;
            let id0 = section_data(bytes, id0sec)?;
            let (id1, id1_note) = match sections.iter().find(|s| s.name == "id1") {
                Some(s) => match section_data(bytes, s) {
                    Ok(d) => (Some(d), String::new()),
                    Err(e) => (None, format!("ID1 section not recovered ({e}).")),
                },
                None => (None, String::new()),
            };
            let comp_part = if id0sec.method == 2 {
                ", id0 section zlib-compressed"
            } else {
                ""
            };
            (
                id0,
                format!(
                    "version {} header, {} sections, {}-bit words{comp_part}",
                    hdr.version,
                    sections.len(),
                    hdr.wordsize * 8
                ),
                Some(hdr.wordsize),
                id1,
                id1_note,
                None,
            )
        } else if bytes.starts_with(b"PK\x03\x04") {
            let entries = parse_zip(bytes)?;
            let find = |k: &str| entries.iter().find(|e| e.key == Some(k));
            let mut budget = MAX_ZIP_DECOMPRESSED;
            let mut notes: Vec<String> = Vec::new();
            let id0_entry = match find("id0") {
                Some(e) => e,
                None => {
                    let nam_part = if find("nam").is_some() {
                        "; a .nam entry is present, but it holds only named-item \
                         addresses (no name strings) and cannot rebuild functions"
                    } else {
                        ""
                    };
                    return Err(format!("zip container has no .id0 entry{nam_part}"));
                }
            };
            let id0 = zip_extract(bytes, id0_entry, &mut budget)?;
            let id0_desc = format!(
                "zip container (IDA 7+), {} entries, {} .id0 entry",
                entries.len(),
                if id0_entry.method == 8 {
                    "deflated"
                } else {
                    "stored"
                }
            );
            let mut id1 = None;
            if let Some(e) = find("id1") {
                match zip_extract(bytes, e, &mut budget) {
                    Ok(data) => id1 = Some(data),
                    Err(e2) => notes.push(format!("ID1 entry not recovered ({e2}).")),
                }
            }
            let mut nam_bytes = None;
            if let Some(e) = find("nam") {
                match zip_extract(bytes, e, &mut budget) {
                    Ok(data) => nam_bytes = Some(data),
                    Err(e2) => notes.push(format!(".nam entry not recovered ({e2}).")),
                }
            }
            (id0, id0_desc, None, id1, notes.join(" "), nam_bytes)
        } else if is_btree_header(bytes) {
            (
                bytes.to_vec(),
                "standalone .id0 component".to_string(),
                None,
                None,
                String::new(),
                None,
            )
        } else {
            return Err("unrecognised IDA database layout".into());
        };

    if nam_bytes.is_some() {
        nam_note = ".nam entry present (named-item address list; names are in ID0)".to_string();
    }
    let info = parse_btree_header(&id0).map_err(|e| {
        if nam_note.is_empty() {
            e
        } else {
            format!("{e}; {nam_note}")
        }
    })?;
    let records = collect_records(&id0, &info)?;
    if wordsize.is_none() {
        // Standalone/zip ID0: wordsize from the "$ MAX NODE" record value length.
        wordsize = records
            .iter()
            .find(|(k, _)| k.as_slice() == b"$ MAX NODE")
            .and_then(|(_, v)| (v.len() == 4 || v.len() == 8).then_some(v.len()))
            .or(Some(4));
    }
    let ws = wordsize.unwrap_or(4);
    if let Some(nam) = &nam_bytes
        && let Some(count) = nam_named_count(nam, ws)
    {
        nam_note = format!(".nam entry lists {count} named-item addresses (names are in ID0)");
    }
    let (id1_segs, parse_note) = match &id1 {
        Some(data) => match parse_id1_segments(data, ws) {
            Ok(segs) => (segs, String::new()),
            Err(e) => (Vec::new(), format!("ID1 present but not usable ({e}).")),
        },
        None => (Vec::new(), String::new()),
    };
    if !parse_note.is_empty() {
        id1_note = if id1_note.is_empty() {
            parse_note
        } else {
            format!("{id1_note} {parse_note}")
        };
    }
    let id1_bounds: Vec<(u64, u64)> = id1_segs.iter().map(|s| (s.start, s.end)).collect();
    let mut rec = recover_from_records(&records, ws, id1_bounds);
    let carved = match &id1 {
        Some(data) if !id1_segs.is_empty() => {
            let starts: Vec<u64> = rec.functions.iter().map(|f| f.addr).collect();
            let (carved, note) = carve_id1_segments(data, &id1_segs, &rec.segments, &starts);
            if !note.is_empty() {
                id1_note = if id1_note.is_empty() {
                    format!("ID1 carving incomplete ({note}).")
                } else {
                    format!("{id1_note} ID1 carving incomplete ({note}).")
                };
            }
            carved
        }
        _ => Vec::new(),
    };
    rec.id1_note = id1_note;
    let mut desc = format!(
        "{desc}; {} records, {} declared pages",
        records.len(),
        info.page_count
    );
    if !nam_note.is_empty() {
        desc = format!("{desc}; {nam_note}");
    }
    Ok((desc, rec, carved))
}
