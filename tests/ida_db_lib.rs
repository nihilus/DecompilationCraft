//! Library tests for the IDA database loader: a synthetic packed IDA2
//! (.i64) file built byte-by-byte following the real ID0 layout, loaded
//! through `decompilation_craft::formats::load`.
//!
//! Layout implemented by the builder (all offsets little-endian unless
//! noted; sources cited in src/formats/ida_db.rs):
//! - File header v6 (88 bytes): "IDA2" @0, u16 @4 = 0, id0 u64 @6,
//!   id1 u64 @0xE, sig2 0xAABBCCDD u32 @0x1A, version u16 6 @0x1E,
//!   nam/seg/til u64 @0x20/0x28/0x30 (0 = absent), id2 u64 @0x4C (0).
//! - id0 section @88: compression byte 0 @88, u64 length @89, then the
//!   B-tree bytes.
//! - B-tree page 0 (0x1000 bytes): firstfree u32 @0, page size u16
//!   0x1000 @4, root page u32 1 @6, record count u32 @10, page count
//!   u32 2 @14, signature "B-tree v2" @19.
//! - B-tree page 1 (root, leaf): preceding u32 0 @0, entry count u16 @4,
//!   6-byte leaf pointers @6 (indent u16, unk u16, recofs u16; v2.0 has
//!   no +1 skip), records after the pointer array:
//!   keylen u16, key suffix, vallen u16, value. Leaf keys are
//!   prefix-compressed against the previous key via `indent`.
//! - Netnode keys: "N"+name -> LE64 nodeid; "."+BE64(nodeid)+tag+BE64
//!   index (signed). Word size 8 (IDA2).

use decompilation_craft::formats::load;

const WS: usize = 8;
const PAGE_SIZE: usize = 0x1000;
const NODEBASE: u64 = 0xFF00_0000_0000_0000;
const FUNCS_NODE: u64 = 0x1000;
const SEGS_NODE: u64 = 0x2000;
const SEGSTRINGS_NODE: u64 = 0x3000;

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

/// Build the ID0 B-tree section bytes (page 0 header + one leaf page 1).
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
        put_u16(&mut page1, p, indent as u16); // common prefix
        put_u16(&mut page1, p + 2, 0); // unknown
        put_u16(&mut page1, p + 4, cursor as u16); // recofs (v2.0: absolute page offset)
        cursor = voff + 2 + value.len();
        prev = key.clone();
    }
    assert!(cursor <= PAGE_SIZE, "records overflow the leaf page");
    let mut page0 = vec![0u8; PAGE_SIZE];
    put_u32(&mut page0, 0, 0); // next free page
    put_u16(&mut page0, 4, PAGE_SIZE as u16);
    put_u32(&mut page0, 6, 1); // root page
    put_u32(&mut page0, 10, count as u32); // record count
    put_u32(&mut page0, 14, 2); // page count
    page0[19..19 + 9].copy_from_slice(b"B-tree v2");
    let mut out = page0;
    out.extend_from_slice(&page1);
    out
}

fn synthetic_records() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut r: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    // String-named bookkeeping nodes ("N"+name -> LE64 nodeid).
    r.push((string_node_key("$ funcs"), word_le(FUNCS_NODE)));
    r.push((string_node_key("$ segs"), word_le(SEGS_NODE)));
    r.push((string_node_key("$ segstrings"), word_le(SEGSTRINGS_NODE)));
    r.push((b"$ MAX NODE".to_vec(), vec![0u8; 8]));
    // "$ funcs" supvals: index = EA, value = func_t(start, size, flags).
    r.push((
        complex_key(FUNCS_NODE, b'S', Some(0x401000)),
        func_value(0x401000, 0x40, 0),
    ));
    r.push((
        complex_key(FUNCS_NODE, b'S', Some(0x401100)),
        func_value(0x401100, 0x20, 0),
    ));
    // "$ segstrings" supval index 0: packed PString list.
    r.push((
        complex_key(SEGSTRINGS_NODE, b'S', Some(0)),
        pstring_list(&[".text", ".data"]),
    ));
    // "$ segs" supvals: index = start EA.
    r.push((
        complex_key(SEGS_NODE, b'S', Some(0x401000)),
        seg_value(0x401000, 0x1000, 0, 5),
    ));
    r.push((
        complex_key(SEGS_NODE, b'S', Some(0x402000)),
        seg_value(0x402000, 0x800, 1, 3),
    ));
    // Item names: tag 'N', no index, key nodeid = EA, value = name text.
    r.push((complex_key(0x401000, b'N', None), b"main".to_vec()));
    r.push((complex_key(0x401100, b'N', None), b"helper_func".to_vec()));
    r.push((complex_key(0x402000, b'N', None), b"global_buffer".to_vec()));
    // Long name: value = 0x00 || BE64(nameid 3); text chunked under
    // (NODEBASE, 'S', 3*256).
    let mut long_val = vec![0u8];
    long_val.extend_from_slice(&word_be(3));
    r.push((complex_key(0x401200, b'N', None), long_val));
    let mut blob = b"a_very_long_function_name_here".to_vec();
    blob.push(0);
    r.push((complex_key(NODEBASE, b'S', Some(3 * 256)), blob));
    let _ = WS;
    r
}

fn synthetic_packed() -> Vec<u8> {
    let id0 = build_id0(&synthetic_records());
    // A printable string so the strings scan has something to find.
    let mut id0 = id0;
    // File header v6, 88 bytes; id0 section right after it.
    let mut file = vec![0u8; 88];
    file[0..4].copy_from_slice(b"IDA2");
    put_u16(&mut file, 4, 0);
    put_u64(&mut file, 6, 88); // id0 offset
    put_u32(&mut file, 0x1A, 0xAABBCCDD); // sig2
    put_u16(&mut file, 0x1E, 6); // version
    file.push(0); // id0 compression method: none
    file.extend_from_slice(&(id0.len() as u64).to_le_bytes());
    let trailing = b"hello from synthetic ida database";
    let mut payload = id0.clone();
    payload.extend_from_slice(trailing);
    file.extend_from_slice(&payload);
    file
}

#[test]
fn recovers_names_functions_and_segments_from_synthetic_id0() {
    let bytes = synthetic_packed();
    let db = load(&bytes, Some("synthetic.i64".into())).expect("synthetic IDA2 loads");
    assert_eq!(db.format, "ida-db");
    assert!(
        db.load_messages[0].contains("IDA database detected"),
        "msg0: {}",
        db.load_messages[0]
    );
    assert!(
        db.load_messages[0].contains("recovered ID0 B-tree"),
        "msg0: {}",
        db.load_messages[0]
    );
    let funcs: Vec<(u64, &str, u64)> = db
        .functions
        .iter()
        .map(|f| (f.addr, f.name.as_str(), f.end))
        .collect();
    assert!(
        funcs.contains(&(0x401000, "main", 0x401040)),
        "functions: {funcs:?}"
    );
    assert!(
        funcs.contains(&(0x401100, "helper_func", 0x401120)),
        "functions: {funcs:?}"
    );
    // Non-function item names land in data_symbols; the long-name
    // indirect encoding resolves through the nodebase blob chunk.
    assert!(
        db.data_symbols
            .contains(&(0x402000, "global_buffer".to_string())),
        "data_symbols: {:?}",
        db.data_symbols
    );
    assert!(
        db.data_symbols
            .contains(&(0x401200, "a_very_long_function_name_here".to_string())),
        "data_symbols: {:?}",
        db.data_symbols
    );
    // Recovered segment records are reported with names from $ segstrings.
    let seg_msg = db
        .load_messages
        .iter()
        .find(|m| m.starts_with("[IDB] segment records"))
        .expect("segment message present");
    assert!(seg_msg.contains(".text"), "seg msg: {seg_msg}");
    assert!(seg_msg.contains("0x401000"), "seg msg: {seg_msg}");
    assert!(seg_msg.contains(".data"), "seg msg: {seg_msg}");
}

#[test]
fn standalone_id0_component_recovers_names() {
    let id0 = build_id0(&synthetic_records());
    let db = load(&id0, Some("synthetic.id0".into())).expect("standalone .id0 loads");
    assert_eq!(db.format, "ida-db");
    assert!(
        db.functions
            .iter()
            .any(|f| f.addr == 0x401000 && f.name == "main"),
        "functions: {:?}",
        db.functions
            .iter()
            .map(|f| (f.addr, &f.name))
            .collect::<Vec<_>>()
    );
    assert!(
        db.load_messages[0].contains("recovered ID0 B-tree"),
        "msg0: {}",
        db.load_messages[0]
    );
}

#[test]
fn invalid_header_falls_back_to_strings_only() {
    // IDA1 magic but no valid v6/v4 header (sig2/version are junk):
    // honest strings-only fallback, no fabricated functions.
    let mut bytes = vec![0u8; 128];
    bytes[0..4].copy_from_slice(b"IDA1");
    bytes[16..28].copy_from_slice(b"hello world\0");
    let db = load(&bytes, Some("sample.i64".into())).expect("fallback loads");
    assert_eq!(db.format, "ida-db");
    assert_eq!(db.functions.len(), 0);
    assert!(
        db.load_messages[0].contains("strings-only"),
        "msg0: {}",
        db.load_messages[0]
    );
    assert!(db.strings.iter().any(|s| s.text == "hello world"));
}

#[test]
fn existing_fake_ida_fixtures_still_load() {
    for name in ["fake_ida.idb", "fake_ida.i64"] {
        let path = format!("/tmp/opencode/{name}");
        if let Ok(bytes) = std::fs::read(&path) {
            let db = load(&bytes, Some(name.into()))
                .unwrap_or_else(|e| panic!("{name} must still load: {e}"));
            assert_eq!(db.format, "ida-db", "{name} format");
            assert!(
                db.load_messages[0].contains("IDA database detected"),
                "{name} msg0: {}",
                db.load_messages[0]
            );
        }
    }
}

#[test]
fn zip_detected_but_unstored_or_missing_id0_falls_back() {
    // PK container mentioning .id0 bytes but with no parseable stored
    // entry: still loads as ida-db via the strings fallback.
    let mut bytes = b"PK\x03\x04junk".to_vec();
    bytes.extend_from_slice(b"sample.id0 payload with some printable text");
    let db = load(&bytes, Some("packed.i64".into())).expect("zip fallback loads");
    assert_eq!(db.format, "ida-db");
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// zlib stream (RFC 1950) wrapping DEFLATE stored blocks, as in
/// tests/ida_db_zip_lib.rs `deflate_stored_blocks`.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x9C];
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let mut chunks = data.chunks(0xFFFF).peekable();
        while let Some(chunk) = chunks.next() {
            let last = chunks.peek().is_none();
            out.push(if last { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn synthetic_packed_zlib_id0() -> Vec<u8> {
    let id0 = build_id0(&synthetic_records());
    // File header v6, 88 bytes; id0 section right after it.
    let mut file = vec![0u8; 88];
    file[0..4].copy_from_slice(b"IDA2");
    put_u16(&mut file, 4, 0);
    put_u64(&mut file, 6, 88); // id0 offset
    put_u32(&mut file, 0x1A, 0xAABBCCDD); // sig2
    put_u16(&mut file, 0x1E, 6); // version
    file.push(2); // id0 compression method: zlib
    let comp = zlib_stored(&id0);
    file.extend_from_slice(&(comp.len() as u64).to_le_bytes());
    file.extend_from_slice(&comp);
    file
}

#[test]
fn packed_zlib_id0_section_recovers() {
    // Packed-form (IDA2) id0 section with compression method 2:
    // the loader decompresses it instead of falling back to strings.
    let bytes = synthetic_packed_zlib_id0();
    let db = load(&bytes, Some("synthetic-zlib.i64".into())).expect("zlib-packed IDA2 loads");
    assert_eq!(db.format, "ida-db");
    assert!(
        db.load_messages[0].contains("recovered ID0 B-tree"),
        "msg0: {}",
        db.load_messages[0]
    );
    assert!(
        db.load_messages[0].contains("zlib"),
        "msg0: {}",
        db.load_messages[0]
    );
    assert!(
        db.functions
            .iter()
            .any(|f| f.addr == 0x401000 && f.name == "main" && f.end == 0x401040),
        "functions: {:?}",
        db.functions
            .iter()
            .map(|f| (f.addr, &f.name))
            .collect::<Vec<_>>()
    );
    assert!(
        db.data_symbols
            .contains(&(0x402000, "global_buffer".to_string())),
        "data_symbols: {:?}",
        db.data_symbols
    );
}
