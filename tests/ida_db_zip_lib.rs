//! Library tests for IDA 7.0+ ZIP-packed databases (src/databases/ida_db.rs):
//! a synthetic ZIP archive holding .id0/.id1/.nam entries, built
//! byte-by-byte and loaded through `decompilation_craft::formats::load`.
//!
//! The id0 payload reuses the synthetic B-tree builder patterns from
//! tests/ida_db_lib.rs (page0 header + one leaf page, word size 8).
//! The id1 payload follows the real VA* layout (python-idb
//! `idb/fileformat.py` class ID1): header "VA*\0", segment count, then
//! (start,end) pairs padded to 0x2000, then one little-endian u32
//! flags word per program byte whose low 8 bits are the byte value.
//! ZIP entries are written by a local writer (local + central + EOCD,
//! CRC over the plain bytes); the DEFLATE entry uses stored blocks
//! (valid DEFLATE, BTYPE=0) so the inflate path is exercised without
//! external compressed vectors.

use decompilation_craft::formats::load;

const PAGE_SIZE: usize = 0x1000;
const NODEBASE: u64 = 0xFF00_0000_0000_0000;
const FUNCS_NODE: u64 = 0x1000;
const SEGS_NODE: u64 = 0x2000;
const SEGSTRINGS_NODE: u64 = 0x3000;
const TEXT_START: u64 = 0x401000;
const TEXT_SIZE: u64 = 0x1000;
const DATA_START: u64 = 0x402000;
const DATA_SIZE: u64 = 0x800;

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn word_le(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}
fn word_be(v: u64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn string_node_key(name: &str) -> Vec<u8> {
    let mut k = b"N".to_vec();
    k.extend_from_slice(name.as_bytes());
    k
}

fn complex_key(nodeid: u64, tag: u8, index: Option<i64>) -> Vec<u8> {
    let mut k = vec![b'.'];
    k.extend_from_slice(&word_be(nodeid));
    k.push(tag);
    if let Some(i) = index {
        k.extend_from_slice(&word_be(i as u64));
    }
    k
}

fn func_value(start: u64, size: u64, flags: u32) -> Vec<u8> {
    let mut v = word_le(start);
    v.extend_from_slice(&word_le(size));
    v.extend_from_slice(&flags.to_le_bytes());
    v
}

fn seg_value(start: u64, size: u64, name_index: u64, perm: u32) -> Vec<u8> {
    // startEA, size, name_index, sclass, orgbase (words), then
    // flags, align, comb, perm (u32 each).
    let mut v = Vec::new();
    for w in [start, size, name_index, 0, 0] {
        v.extend_from_slice(&word_le(w));
    }
    v.extend_from_slice(&0u32.to_le_bytes()); // flags
    v.extend_from_slice(&0u32.to_le_bytes()); // align
    v.extend_from_slice(&0u32.to_le_bytes()); // comb
    v.extend_from_slice(&perm.to_le_bytes());
    v
}

fn pstring_list(words: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for s in words {
        v.push(s.len() as u8);
        v.extend_from_slice(s.as_bytes());
    }
    v
}

/// ID0 B-tree section bytes (page 0 header + one leaf page 1), copied
/// from the minimal builder in tests/ida_db_lib.rs.
fn build_id0(records: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut recs: Vec<(Vec<u8>, Vec<u8>)> = records.to_vec();
    recs.sort();
    recs.dedup();
    let count = recs.len();
    let ptr_bytes = 6 + count * 6;
    assert!(ptr_bytes < PAGE_SIZE);
    let mut page1 = vec![0u8; PAGE_SIZE];
    put_u32(&mut page1, 0, 0); // preceding = 0 -> leaf
    put_u16(&mut page1, 4, count as u16);
    let mut prev: Vec<u8> = Vec::new();
    let mut cursor = ptr_bytes;
    for (i, (key, value)) in recs.iter().enumerate() {
        let indent = key
            .iter()
            .zip(prev.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = &key[indent..];
        put_u16(&mut page1, cursor, suffix.len() as u16);
        page1[cursor + 2..cursor + 2 + suffix.len()].copy_from_slice(suffix);
        let voff = cursor + 2 + suffix.len();
        put_u16(&mut page1, voff, value.len() as u16);
        page1[voff + 2..voff + 2 + value.len()].copy_from_slice(value);
        let p = 6 + i * 6;
        put_u16(&mut page1, p, indent as u16);
        put_u16(&mut page1, p + 2, 0);
        put_u16(&mut page1, p + 4, cursor as u16);
        cursor = voff + 2 + value.len();
        prev = key.clone();
    }
    assert!(cursor <= PAGE_SIZE, "records overflow the leaf page");
    let mut page0 = vec![0u8; PAGE_SIZE];
    put_u32(&mut page0, 0, 0);
    put_u16(&mut page0, 4, PAGE_SIZE as u16);
    put_u32(&mut page0, 6, 1); // root page
    put_u32(&mut page0, 10, count as u32);
    put_u32(&mut page0, 14, 2); // page count
    page0[19..19 + 9].copy_from_slice(b"B-tree v2");
    let mut out = page0;
    out.extend_from_slice(&page1);
    out
}

fn synthetic_records() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut r: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    r.push((string_node_key("$ funcs"), word_le(FUNCS_NODE)));
    r.push((string_node_key("$ segs"), word_le(SEGS_NODE)));
    r.push((string_node_key("$ segstrings"), word_le(SEGSTRINGS_NODE)));
    r.push((b"$ MAX NODE".to_vec(), vec![0u8; 8]));
    r.push((
        complex_key(FUNCS_NODE, b'S', Some(0x401000)),
        func_value(0x401000, 0x40, 0),
    ));
    r.push((
        complex_key(FUNCS_NODE, b'S', Some(0x401100)),
        func_value(0x401100, 0x20, 0),
    ));
    r.push((
        complex_key(SEGSTRINGS_NODE, b'S', Some(0)),
        pstring_list(&[".text", ".data"]),
    ));
    // .text perm 5 = SEGPERM_READ|SEGPERM_EXEC, .data perm 6 = READ|WRITE.
    r.push((
        complex_key(SEGS_NODE, b'S', Some(TEXT_START as i64)),
        seg_value(TEXT_START, TEXT_SIZE, 0, 5),
    ));
    r.push((
        complex_key(SEGS_NODE, b'S', Some(DATA_START as i64)),
        seg_value(DATA_START, DATA_SIZE, 1, 6),
    ));
    r.push((complex_key(0x401000, b'N', None), b"main".to_vec()));
    r.push((complex_key(0x401100, b'N', None), b"helper_func".to_vec()));
    r.push((complex_key(0x402000, b'N', None), b"global_buffer".to_vec()));
    let _ = NODEBASE;
    r
}

/// Real VA* id1 entry (word size 8): one u32 flags word per byte, low
/// byte = program byte; upper bits carry a dummy flag bit to prove the
/// loader masks them off.
fn build_id1() -> Vec<u8> {
    let mut text = vec![0u8; TEXT_SIZE as usize];
    // main @0x401000: push rbp; mov rbp, rsp; xor eax, eax; nop; nop; ret
    text[..9].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x90, 0x90, 0xc3]);
    // helper_func @0x401100: xor eax, eax; ret
    text[0x100..0x103].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    let mut data = vec![0u8; DATA_SIZE as usize];
    data[..16].copy_from_slice(b"global-buffer-da");

    let segs: [(u64, u64, &[u8]); 2] = [
        (TEXT_START, TEXT_START + TEXT_SIZE, &text),
        (DATA_START, DATA_START + DATA_SIZE, &data),
    ];
    let flags_bytes = 4 * ((TEXT_SIZE + DATA_SIZE) as usize);
    let page_count = ((flags_bytes + 0x1FFF) / 0x2000) as u32;
    let mut out = vec![0u8; 0x2000];
    out[0..4].copy_from_slice(b"VA*\x00");
    put_u32(&mut out, 4, 3);
    put_u32(&mut out, 8, segs.len() as u32);
    put_u32(&mut out, 12, 0x800);
    put_u32(&mut out, 16, page_count);
    for (i, (start, end, _)) in segs.iter().enumerate() {
        put_u64(&mut out, 20 + i * 16, *start);
        put_u64(&mut out, 20 + i * 16 + 8, *end);
    }
    for (_, _, bytes) in &segs {
        for &b in bytes.iter() {
            out.extend_from_slice(&(u32::from(b) | 0x100).to_le_bytes());
        }
    }
    out
}

/// Minimal VA* nam header (word size 8) listing 2 named items:
/// dword_count = 4 (two qword addresses at wordsize 8).
fn build_nam() -> Vec<u8> {
    let mut out = vec![0u8; 0x40];
    out[0..4].copy_from_slice(b"VA*\x00");
    put_u32(&mut out, 4, 3);
    put_u32(&mut out, 8, 1);
    put_u32(&mut out, 12, 0x800);
    put_u32(&mut out, 16, 1);
    put_u32(&mut out, 28, 4);
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    c ^ 0xFFFF_FFFF
}

/// DEFLATE stream of stored blocks only (BTYPE=0): one header byte
/// (BFINAL in bit 0, zero padding to the byte boundary), LEN, NLEN,
/// then the raw chunk. Valid DEFLATE; exercises the inflate path.
fn deflate_stored_blocks(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if data.is_empty() {
        return vec![0x01, 0x00, 0x00, 0xFF, 0xFF];
    }
    let mut chunks = data.chunks(0xFFFF).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        out.push(if last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

struct ZipEntry {
    name: String,
    method: u16,
    /// Bytes stored in the file (DEFLATE-compressed when method == 8).
    payload: Vec<u8>,
    /// Plain (decompressed) bytes, for CRC-32 and the size fields.
    plain: Vec<u8>,
}

fn build_zip(entries: &[ZipEntry], comment: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for e in entries {
        let crc = crc32_ieee(&e.plain);
        let local_off = out.len() as u32;
        // Local file header (30 bytes + name + payload).
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(e.payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.plain.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&e.payload);
        // Central directory entry (46 bytes + name).
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // made by
        central.extend_from_slice(&20u16.to_le_bytes()); // needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&e.method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(e.payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(e.plain.len() as u32).to_le_bytes());
        central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(e.name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory (22 bytes + comment).
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

fn assert_recovered(db: &decompilation_craft::model::Database) {
    assert_eq!(db.format, "ida-db");
    let joined = db.load_messages.join("\n");
    assert!(joined.contains("zip"), "messages mention zip: {joined}");
    assert!(joined.contains("ID1"), "messages mention ID1: {joined}");
    assert!(
        joined.contains("bytes recovered from ID1"),
        "messages say bytes recovered from ID1: {joined}"
    );
    let main = db
        .functions
        .iter()
        .find(|f| f.addr == 0x401000)
        .expect("main function present");
    assert_eq!(main.name, "main");
    assert_eq!(main.end, 0x401040);
    assert!(!main.instructions.is_empty(), "main instructions swept");
    assert_eq!(
        main.instructions[0].mnemonic, "push",
        "first instruction at main: {:?}",
        main.instructions[0]
    );
    let helper = db
        .functions
        .iter()
        .find(|f| f.addr == 0x401100)
        .expect("helper_func present");
    assert_eq!(helper.name, "helper_func");
    assert!(
        helper.instructions.iter().any(|i| i.mnemonic == "ret"),
        "helper swept with ret: {:?}",
        helper.instructions
    );
    let text = db
        .segments
        .iter()
        .find(|s| s.name == ".text")
        .expect(".text segment present");
    assert!(text.executable, ".text marked executable");
    assert_eq!(text.addr, TEXT_START);
    assert_eq!(text.data.len(), TEXT_SIZE as usize);
    assert_eq!(text.data[0], 0x55, "push rbp byte carved from ID1");
    assert_eq!(text.data[0x100], 0x31, "helper first byte carved from ID1");
    let data_at = db.bytes_at(DATA_START, 16);
    assert_eq!(&data_at, b"global-buffer-da", ".data bytes carved from ID1");
}

#[test]
fn zip_deflated_id0_id1_with_eocd_comment_recovers() {
    let id0 = build_id0(&synthetic_records());
    // Sanity: 0x2000-byte payload fits a single stored DEFLATE block.
    let id0_payload = deflate_stored_blocks(&id0);
    let id1 = build_id1();
    let nam = build_nam();
    // Entries deliberately out of component order (id1 first), names
    // in "prog.<ext>" form, id0 DEFLATE-compressed (stored blocks),
    // and an EOCD comment to exercise the backward EOCD search.
    let entries = vec![
        ZipEntry {
            name: "prog.id1".to_string(),
            method: 0,
            payload: id1.clone(),
            plain: id1,
        },
        ZipEntry {
            name: "prog.id0".to_string(),
            method: 8,
            payload: id0_payload,
            plain: id0,
        },
        ZipEntry {
            name: "prog.nam".to_string(),
            method: 0,
            payload: nam.clone(),
            plain: nam,
        },
    ];
    let bytes = build_zip(&entries, b"synthetic ida zip comment");
    let db = load(&bytes, Some("prog.i64".into())).expect("zip .i64 loads");
    assert_recovered(&db);
}

#[test]
fn plain_zip_at_zero_stored_bare_names_recovers() {
    let id0 = build_id0(&synthetic_records());
    let id1 = build_id1();
    let entries = vec![
        ZipEntry {
            name: "id0".to_string(),
            method: 0,
            payload: id0.clone(),
            plain: id0,
        },
        ZipEntry {
            name: "id1".to_string(),
            method: 0,
            payload: id1.clone(),
            plain: id1,
        },
    ];
    let bytes = build_zip(&entries, b"");
    assert!(bytes.starts_with(b"PK\x03\x04"), "zip at offset 0");
    let db = load(&bytes, Some("prog.i64".into())).expect("plain zip .i64 loads");
    assert_recovered(&db);
}

#[test]
fn nam_only_zip_falls_back_with_nam_note() {
    let nam = build_nam();
    let entries = vec![ZipEntry {
        name: "prog.nam".to_string(),
        method: 0,
        payload: nam.clone(),
        plain: nam,
    }];
    let bytes = build_zip(&entries, b"");
    let db = load(&bytes, Some("prog.i64".into())).expect("nam-only zip loads");
    assert_eq!(db.format, "ida-db");
    assert_eq!(db.functions.len(), 0);
    let joined = db.load_messages.join("\n");
    assert!(
        joined.contains("strings-only"),
        "fallback message: {joined}"
    );
    assert!(
        joined.contains(".nam"),
        "message notes .nam entry: {joined}"
    );
}
