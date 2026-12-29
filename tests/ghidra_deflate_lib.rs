//! DEFLATE tests for the Ghidra database loader.
//!
//! The synthetic `LocalBufferFile` builder below is copied from
//! `tests/ghidra_db_lib.rs` (same GBF payload, same expected
//! functions: `helper_func` @ 0x401000 and `absolute_func` @
//! 0x402000). The difference is the container compression: the
//! `FOLDER_ITEM` entry is DEFLATED (ZIP method 8, raw DEFLATE) and
//! a gzip variant wraps the same compressed stream, instead of the
//! stored entries the older tests use.

mod common;
use common::hex_decode;

use decompilation_craft::formats::ghidra_db::GhidraDbLoader;
use decompilation_craft::formats::{BinaryFormat, load};
use std::path::PathBuf;

const BLOCK_SIZE: usize = 4096;
const PAYLOAD_SIZE: usize = BLOCK_SIZE - 5;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn fld_str(s: &str) -> Vec<u8> {
    let mut v = (s.len() as i32).to_be_bytes().to_vec();
    v.extend_from_slice(s.as_bytes());
    v
}

fn fld_bin(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as i32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

fn fld_long(v: i64) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn fld_int(v: i32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

fn fld_byte(v: i8) -> Vec<u8> {
    vec![v as u8]
}

/// Long-key variable-record leaf payload (node type 1).
fn var_leaf(records: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 1;
    p[1..5].copy_from_slice(&(records.len() as i32).to_be_bytes());
    p[5..9].copy_from_slice(&(-1i32).to_be_bytes());
    p[9..13].copy_from_slice(&(-1i32).to_be_bytes());
    let mut cursor = PAYLOAD_SIZE;
    let mut offs = vec![0usize; records.len()];
    for i in 0..records.len() {
        cursor -= records[i].1.len();
        p[cursor..cursor + records[i].1.len()].copy_from_slice(&records[i].1);
        offs[i] = cursor;
    }
    for i in 0..records.len() {
        p[13 + i * 13..13 + i * 13 + 8].copy_from_slice(&records[i].0.to_be_bytes());
        p[13 + i * 13 + 8..13 + i * 13 + 12].copy_from_slice(&(offs[i] as i32).to_be_bytes());
        p[13 + i * 13 + 12] = 0;
    }
    p
}

/// String-keyed leaf payload (node type 4, single String column).
fn varkey_leaf(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 4;
    p[1] = 4;
    p[2..6].copy_from_slice(&(entries.len() as i32).to_be_bytes());
    p[6..10].copy_from_slice(&(-1i32).to_be_bytes());
    p[10..14].copy_from_slice(&(-1i32).to_be_bytes());
    let mut cursor = PAYLOAD_SIZE;
    let mut offs = vec![0usize; entries.len()];
    for i in 0..entries.len() {
        let mut blob = fld_str(entries[i].0);
        blob.extend(fld_str(entries[i].1));
        cursor -= blob.len();
        p[cursor..cursor + blob.len()].copy_from_slice(&blob);
        offs[i] = cursor;
    }
    for i in 0..entries.len() {
        p[14 + i * 5..14 + i * 5 + 4].copy_from_slice(&(offs[i] as i32).to_be_bytes());
        p[14 + i * 5 + 4] = 0;
    }
    p
}

/// LocalBufferFile image: header block + one block per payload.
fn gbf(payloads: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = vec![0u8; BLOCK_SIZE * (payloads.len() + 1)];
    out[0..8].copy_from_slice(&0x2f30_312c_3429_2c2au64.to_be_bytes());
    out[8..16].copy_from_slice(&0x1122_3344_5566_7788i64.to_be_bytes());
    out[16..20].copy_from_slice(&1i32.to_be_bytes());
    out[20..24].copy_from_slice(&(BLOCK_SIZE as i32).to_be_bytes());
    out[24..28].copy_from_slice(&(-1i32).to_be_bytes());
    out[28..32].copy_from_slice(&0i32.to_be_bytes());
    for (idx, pay) in payloads.iter().enumerate() {
        assert_eq!(pay.len(), PAYLOAD_SIZE);
        let start = (idx + 1) * BLOCK_SIZE;
        out[start] = 0;
        out[start + 1..start + 5].copy_from_slice(&(idx as i32).to_be_bytes());
        out[start + 5..start + BLOCK_SIZE].copy_from_slice(pay);
    }
    out
}

fn master_record(
    name: &str,
    version: i32,
    root: i32,
    key_type: i8,
    types: &[u8],
    packed_names: &str,
) -> Vec<u8> {
    let mut v = fld_str(name);
    v.extend(fld_int(version));
    v.extend(fld_int(root));
    v.extend(fld_byte(key_type));
    v.extend(fld_bin(types));
    v.extend(fld_str(packed_names));
    v.extend(fld_int(-1));
    v.extend(fld_long(0));
    v.extend(fld_int(0));
    v
}

/// Buffer ids: 0 DBParms (master root 1), 1 master, 2 Symbols,
/// 3 Function Data, 4 ADDRESS MAP, 5 Program.
fn synthetic_inner() -> Vec<u8> {
    let mut dbparms = vec![0u8; PAYLOAD_SIZE];
    dbparms[0] = 9;
    dbparms[1..5].copy_from_slice(&13i32.to_be_bytes());
    dbparms[5] = 1;
    dbparms[6..10].copy_from_slice(&1i32.to_be_bytes());

    let sym_types: Vec<u8> = vec![
        4, 3, 3, 0, 0, 3, 3, 3, 2, 4, 4, 4, 4, 2, 3, 0xFF, 1, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
    ];
    let sym_packed = "Key;Name;Address;Namespace;Symbol Type;Flags;Locator Hash;Primary;\
                      Datatype;Variable Offset;ExtOrigImportName;ExtProgAddr;Comment;LibPath;\
                      LibOrdinal;LIBRARY_ID;";
    let fd_types: Vec<u8> = vec![3, 2, 2, 2, 0, 0, 4];
    let fd_packed = "ID;Return DataType ID;StackPurge;StackReturnOffset;StackLocalSize;\
                     Flags;Calling Convention ID;Return Storage;";
    let am_types: Vec<u8> = vec![4, 2, 6];

    let master = var_leaf(&[
        (0, master_record("Symbols", 6, 2, 3, &sym_types, sym_packed)),
        (
            1,
            master_record("Function Data", 3, 3, 3, &fd_types, fd_packed),
        ),
        (
            2,
            master_record(
                "ADDRESS MAP",
                1,
                4,
                3,
                &am_types,
                "Key;Space Name;Segment;Deleted;",
            ),
        ),
        (3, master_record("Program", 0, 5, 4, &[4], "Key;Value;")),
    ]);

    let reloc =
        |va: u64| -> i64 { ((2u64 << 60) | (va.wrapping_sub(0x400000) & 0xFFFF_FFFF)) as i64 };
    let absol = |va: u64| -> i64 { ((1u64 << 60) | (va & 0xFFFF_FFFF)) as i64 };
    let sym_rec = |name: &str, addr_key: i64, typ: i8| -> Vec<u8> {
        let mut v = fld_str(name);
        v.extend(fld_long(addr_key));
        v.extend(fld_long(0));
        v.extend(fld_byte(typ));
        v.extend(fld_byte(0));
        v.push(1); // sparse count
        v.push(5); // sparse column: Locator Hash
        v.extend(fld_long(777));
        v
    };
    let symbols = var_leaf(&[
        (11, sym_rec("helper_func", reloc(0x401000), 5)),
        (12, sym_rec("absolute_func", absol(0x402000), 5)),
        (13, sym_rec("orphan_typed_func", reloc(0x404000), 5)),
        (14, sym_rec("some_label", reloc(0x403000), 0)),
    ]);
    let fd_rec = {
        let mut v = fld_long(0);
        v.extend(fld_int(0));
        v.extend(fld_int(0));
        v.extend(fld_int(0));
        v.extend(fld_byte(0));
        v.extend(fld_byte(0));
        v.extend(fld_str(""));
        v
    };
    let funcs = var_leaf(&[(11, fd_rec.clone()), (12, fd_rec)]);
    let am_rec = {
        let mut v = fld_str("ram");
        v.extend(fld_int(0));
        v.push(0);
        v
    };
    let addr_map = var_leaf(&[(0, am_rec)]);
    let program = varkey_leaf(&[("Image Offset", "400000"), ("Program Name", "synthetic")]);

    gbf(vec![dbparms, master, symbols, funcs, addr_map, program])
}

// Raw DEFLATE (RFC 1951, `wbits=-15`) of `synthetic_inner()` as
// built above: 28672 bytes, CRC32 0x672f85ff. Generated with
// python3 `zlib.compressobj(6, zlib.DEFLATED, -15)` over that
// exact payload; the stream is 679 bytes and its first block is
// dynamic-Huffman (BTYPE=2), i.e. genuinely compressed, not stored.
// The parity asserts in `raw_deflate()` pin the Rust builder to
// the bytes this hex was made from.
const INNER_LEN: usize = 28672;
const INNER_CRC32: u32 = 0x672f_85ff;
const RAW_DEFLATE_HEX: &str = concat!(
    "eddc4d6ed3401407f089ed24b449fab1608510163b502582e8ce1b42d3aa1185",
    "46315462154d928963756c47e309104ec02d58701524b65c810d5b8e50e6d949",
    "5b24572090288afe3fa976def8d99e9974f394b11f341feeecdedbb9bf7df751",
    "fbe5f8cd7bc65889b12d76663000000000000000581d6be6af61ca7e2afd0100",
    "0000000000602595a8ec77ce162eda376f9e6730b6912c03cb04b79781cd58e3",
    "db3fea27000000000000fcae6a572581e2d1222c3b6653a2cdfa5331f74eb89c",
    "09af60e577add56ef7f67ddf7dd6eab2fc5762c7147ecc76ac8ad9dda193fd29",
    "1f0af7398f84e78b2012b1f6da420a2d4645576c1ccce2a10e93d86d73cd5956",
    "47329b3655dbb24c85499d8a3a6daf27f44ce5592fe653e19a265ff3e16977a6",
    "02917fcc538ec7e354e8bce5281972e987ef84772079907a7b5cca300edcbd24",
    "7e6d3a46b7bdb8b4af13c583c27157fd793448646a3ed2382deadf2d87ba69db",
    "b6e518967d562a57aa37d6d66bf5c68639fc81e6229b85d668a4449a66414a93",
    "e3e55773691c8b8e5147cdeddd439e4ebcae0a23aee61e8d5553ce0957211f48",
    "e12ec6b6ff561fab30e844d344e9ec1ea685be51ba95b79744d9ac1f85832ed7",
    "13da1fab511873e91d759ef45abd577d33e8a275fd5651fd5f33f5ff976546dd",
    "041fcfbf3b13a86560c6bc79f8eb7f3c0000000000008095b29e2691e84b3e10",
    "d2cd1a9a970e96caf9dea605f7db899a4e78dca7527fd41fcfe2617ec2e3f3f4",
    "f2cf2734f8204de44c8b2c792bcb75af4aae4d849c0a75e9ba5b57a5329bea7f",
    "aba0feffba3c83eaffcf7f301b00000000000000f0bf70b247ff0bd6ff7fbfb6",
    "2e01000000000000c0dfb32f1e02a1c740e8698b4b0b00b21ffe373f5d5bef00",
    "000000000000e04af5c5db1db2b73098782d9dc77a227438a4839d8807cb5709",
    "98b8b2db243f00",
);

fn raw_deflate() -> Vec<u8> {
    let inner = synthetic_inner();
    assert_eq!(inner.len(), INNER_LEN, "builder parity: inner length");
    assert_eq!(crc32(&inner), INNER_CRC32, "builder parity: inner CRC32");
    let comp = hex_decode(RAW_DEFLATE_HEX);
    // First block header: bit 0 = BFINAL, bits 1..3 = BTYPE.
    assert_eq!((comp[0] >> 1) & 3, 2, "first DEFLATE block is dynamic");
    comp
}

/// ItemSerializer packed file whose FOLDER_ITEM entry is `comp`
/// (raw DEFLATE of `inner`), ZIP method 8. Same layout as
/// `packed()` in `tests/ghidra_db_lib.rs`, except the entry CRC32
/// is over the uncompressed `inner` (there it coincides with the
/// stored data) and the compressed size is `comp.len()`.
fn packed_deflated(inner: &[u8], comp: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend(0x2e30_2126_34e9_2c20u64.to_be_bytes());
    fields.extend(1i32.to_be_bytes());
    for s in ["synthetic-prog", "ProgramDB"] {
        fields.extend((s.len() as u16).to_be_bytes());
        fields.extend(s.as_bytes());
    }
    fields.extend(0i32.to_be_bytes());
    fields.extend((inner.len() as i64).to_be_bytes());

    let mut out = vec![0xAC, 0xED, 0x00, 0x05];
    if fields.len() < 256 {
        out.push(0x77);
        out.push(fields.len() as u8);
    } else {
        out.push(0x7A);
        out.extend((fields.len() as i32).to_be_bytes());
    }
    out.extend(&fields);

    let crc = crc32(inner);
    let local_off = out.len();
    out.extend(b"PK\x03\x04");
    out.extend(20u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(8u16.to_le_bytes()); // method 8: DEFLATED
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(crc.to_le_bytes());
    out.extend((comp.len() as u32).to_le_bytes());
    out.extend((inner.len() as u32).to_le_bytes());
    out.extend((b"FOLDER_ITEM".len() as u16).to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(b"FOLDER_ITEM");
    out.extend(comp);

    let cd_off = out.len();
    out.extend(b"PK\x01\x02");
    out.extend(20u16.to_le_bytes());
    out.extend(20u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(8u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(crc.to_le_bytes());
    out.extend((comp.len() as u32).to_le_bytes());
    out.extend((inner.len() as u32).to_le_bytes());
    out.extend((b"FOLDER_ITEM".len() as u16).to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend((local_off as u32).to_le_bytes());
    out.extend(b"FOLDER_ITEM");
    let cd_size = out.len() - cd_off;
    out.extend(b"PK\x05\x06");
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend((cd_size as u32).to_le_bytes());
    out.extend((cd_off as u32).to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

/// One gzip member: 10-byte header + raw DEFLATE of `inner` +
/// CRC32/ISIZE trailer over the uncompressed data.
fn gzip_deflated(inner: &[u8], comp: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    out.extend(comp);
    out.extend(crc32(inner).to_le_bytes());
    out.extend((inner.len() as u32).to_le_bytes());
    out
}

fn expected_functions() -> Vec<(u64, String)> {
    vec![
        (0x401000, "helper_func".to_string()),
        (0x402000, "absolute_func".to_string()),
    ]
}

fn assert_helper_recovered(db: &decompilation_craft::model::Database) {
    let got: Vec<(u64, String)> = db
        .functions
        .iter()
        .map(|f| (f.addr, f.name.clone()))
        .collect();
    assert_eq!(
        got,
        expected_functions(),
        "messages: {:?}",
        db.load_messages
    );
    assert!(db.functions.iter().any(|f| f.name == "helper_func"));
    assert!(!db.functions.iter().any(|f| f.name == "orphan_typed_func"));
}

#[test]
fn packed_deflated_entry_extracts_functions_via_load() {
    let inner = synthetic_inner();
    let comp = raw_deflate();
    let bytes = packed_deflated(&inner, &comp);
    assert!(GhidraDbLoader.detect(&bytes));

    let db = load(&bytes, Some(PathBuf::from("prog.gzf"))).unwrap();
    assert_eq!(db.format, "ghidra-db");
    assert_helper_recovered(&db);
    assert!(
        db.load_messages[0].contains("method 8"),
        "messages: {:?}",
        db.load_messages
    );
}

#[test]
fn gzip_deflated_member_extracts_functions_via_load() {
    let inner = synthetic_inner();
    let comp = raw_deflate();
    let bytes = gzip_deflated(&inner, &comp);
    assert!(GhidraDbLoader.detect(&bytes));

    let db = load(&bytes, Some(PathBuf::from("prog.gzf"))).unwrap();
    assert_eq!(db.format, "ghidra-db");
    assert_helper_recovered(&db);
}
