//! Library tests for the Ghidra database loader.
//!
//! Synthetic files follow the layouts confirmed in Ghidra source
//! (see `src/formats/ghidra_db.rs` module doc): an `ItemSerializer`
//! packed header + ZIP `FOLDER_ITEM` entry, or gzip members with
//! stored DEFLATE blocks, wrapping a `LocalBufferFile` image whose
//! master table lists "Symbols", "Function Data", "ADDRESS MAP" and
//! the string-keyed "Program" table. Function symbols join to
//! "Function Data" records by symbol id; addresses are
//! `AddressMapDB` keys (relocatable type 2 rebased by the stored
//! "Image Offset", absolute type 1 direct).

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
    packed: &str,
) -> Vec<u8> {
    let mut v = fld_str(name);
    v.extend(fld_int(version));
    v.extend(fld_int(root));
    v.extend(fld_byte(key_type));
    v.extend(fld_bin(types));
    v.extend(fld_str(packed));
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

/// ItemSerializer packed file around `entry_data` (the FOLDER_ITEM
/// content). `usize_decl` in the ZIP entry is `inner_len`.
fn packed(inner_len: usize, method: u16, entry_data: &[u8]) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend(0x2e30_2126_34e9_2c20u64.to_be_bytes());
    fields.extend(1i32.to_be_bytes());
    for s in ["synthetic-prog", "ProgramDB"] {
        fields.extend((s.len() as u16).to_be_bytes());
        fields.extend(s.as_bytes());
    }
    fields.extend(0i32.to_be_bytes());
    fields.extend((inner_len as i64).to_be_bytes());

    let mut out = vec![0xAC, 0xED, 0x00, 0x05];
    if fields.len() < 256 {
        out.push(0x77);
        out.push(fields.len() as u8);
    } else {
        out.push(0x7A);
        out.extend((fields.len() as i32).to_be_bytes());
    }
    out.extend(&fields);

    let crc = crc32(entry_data);
    let local_off = out.len();
    out.extend(b"PK\x03\x04");
    out.extend(20u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(method.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(crc.to_le_bytes());
    out.extend((entry_data.len() as u32).to_le_bytes());
    out.extend((inner_len as u32).to_le_bytes());
    out.extend((b"FOLDER_ITEM".len() as u16).to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(b"FOLDER_ITEM");
    out.extend(entry_data);

    let cd_off = out.len();
    out.extend(b"PK\x01\x02");
    out.extend(20u16.to_le_bytes());
    out.extend(20u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(method.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out.extend(crc.to_le_bytes());
    out.extend((entry_data.len() as u32).to_le_bytes());
    out.extend((inner_len as u32).to_le_bytes());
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

/// One gzip member holding `data` as DEFLATE stored blocks.
fn gzip_member(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF];
    if data.is_empty() {
        out.push(1);
        out.extend(0u16.to_le_bytes());
        out.extend(0xFFFFu16.to_le_bytes());
    } else {
        let chunks: Vec<&[u8]> = data.chunks(65535).collect();
        for (i, ch) in chunks.iter().enumerate() {
            out.push(if i + 1 == chunks.len() { 1 } else { 0 });
            out.extend((ch.len() as u16).to_le_bytes());
            out.extend((!(ch.len() as u16)).to_le_bytes());
            out.extend(*ch);
        }
    }
    out.extend(crc32(data).to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out
}

fn load_via_loader(bytes: &[u8]) -> decompilation_craft::model::Database {
    GhidraDbLoader
        .load(bytes, Some(PathBuf::from("prog.gzf")))
        .unwrap()
}

fn expected_functions() -> Vec<(u64, String)> {
    vec![
        (0x401000, "helper_func".to_string()),
        (0x402000, "absolute_func".to_string()),
    ]
}

#[test]
fn detects_legacy_gzf_magic_and_extracts_strings() {
    let bytes = b"GZF\x03\x00\x00\x00more";
    assert!(GhidraDbLoader.detect(bytes));
    let db = load_via_loader(bytes);
    assert_eq!(db.format, "ghidra-db");
    assert_eq!(db.arch, "unknown (Ghidra DB)");
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].name, "GZF");
    assert!(!db.segments[0].executable);
    assert!(db.load_messages[0].contains("Ghidra serialized program database detected"));

    let mut bytes = b"GZF\x03".to_vec();
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend_from_slice(b"some ghidra string\0");
    let db = load_via_loader(&bytes);
    assert_eq!(db.functions.len(), 0);
    assert!(db.strings.iter().any(|s| s.text == "some ghidra string"));
    assert!(db.load_messages[0].contains(&format!("File size {} bytes.", bytes.len())));
}

#[test]
fn rejects_non_gzf() {
    assert!(!GhidraDbLoader.detect(b"IDA1xxxx"));
    assert!(!GhidraDbLoader.detect(b"PK\x03\x04rest"));
    assert!(!GhidraDbLoader.detect(b"GZF")); // too short
    assert!(!GhidraDbLoader.detect(b""));
}

#[test]
fn packed_stored_entry_extracts_functions() {
    let inner = synthetic_inner();
    let bytes = packed(inner.len(), 0, &inner);
    assert!(GhidraDbLoader.detect(&bytes));
    let db = load_via_loader(&bytes);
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
    // The type-Function symbol without a "Function Data" record is
    // not promoted; the label lands in data_symbols.
    assert!(!db.functions.iter().any(|f| f.name == "orphan_typed_func"));
    assert!(
        db.data_symbols
            .iter()
            .any(|(a, n)| *a == 0x403000 && n == "some_label")
    );
    assert!(db.load_messages[0].contains("ItemSerializer packed file"));

    // Same file through the format registry.
    let db = load(&bytes, Some(PathBuf::from("prog.gzf"))).unwrap();
    assert_eq!(db.format, "ghidra-db");
    assert!(db.functions.iter().any(|f| f.name == "helper_func"));
    assert!(db.functions.iter().any(|f| f.name == "absolute_func"));
}

#[test]
fn bare_gbf_extracts_functions() {
    let inner = synthetic_inner();
    assert!(GhidraDbLoader.detect(&inner));
    let db = load_via_loader(&inner);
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
}

#[test]
fn gzip_stored_extracts_functions() {
    let inner = synthetic_inner();
    let bytes = gzip_member(&inner);
    assert!(GhidraDbLoader.detect(&bytes));
    let db = load_via_loader(&bytes);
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
}

#[test]
fn gzip_multi_member_extracts_functions() {
    let inner = synthetic_inner();
    let mid = inner.len() / 2;
    let mut bytes = gzip_member(&inner[..mid]);
    bytes.extend(gzip_member(&inner[mid..]));
    let db = load_via_loader(&bytes);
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
}

#[test]
fn gzip_crc_mismatch_is_rejected_honestly() {
    let inner = synthetic_inner();
    let mut bytes = gzip_member(&inner);
    let n = bytes.len();
    bytes[n - 8] ^= 0xFF; // first CRC32 trailer byte
    let db = load_via_loader(&bytes);
    assert_eq!(db.functions.len(), 0);
    assert!(db.load_messages[0].contains("CRC32 mismatch"));
}

#[test]
fn packed_deflated_entry_falls_back_honestly() {
    // Final fixed-Huffman block holding only the end-of-block code:
    // a real DEFLATED entry that inflates to empty, so its CRC32
    // does not match the stored CRC and loading falls back honestly.
    let inner = synthetic_inner();
    let bytes = packed(inner.len(), 8, &[0x03, 0x00]);
    let db = load_via_loader(&bytes);
    assert_eq!(db.functions.len(), 0);
    assert!(db.load_messages[0].contains("DEFLATED"));
    assert!(db.load_messages[0].contains("CRC32 mismatch"));
}

/// Long-key interior payload (node type 0): entry = 8-byte key +
/// BE i32 child buffer id (`walk_longkey_node` interior arm).
fn interior_longkey(children: &[i32]) -> Vec<u8> {
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 0;
    p[1..5].copy_from_slice(&(children.len() as i32).to_be_bytes());
    for (i, child) in children.iter().enumerate() {
        p[5 + i * 12 + 8..5 + i * 12 + 12].copy_from_slice(&child.to_be_bytes());
    }
    p
}

/// String-key interior payload (node type 3): entry = i32 key offset
/// + BE i32 child buffer id (`walk_varkey_node` interior arm).
fn interior_varkey(children: &[i32]) -> Vec<u8> {
    let mut p = vec![0u8; PAYLOAD_SIZE];
    p[0] = 3;
    p[1] = 4;
    p[2..6].copy_from_slice(&(children.len() as i32).to_be_bytes());
    for (i, child) in children.iter().enumerate() {
        p[6 + i * 8 + 4..6 + i * 8 + 8].copy_from_slice(&child.to_be_bytes());
    }
    p
}

/// Like `synthetic_inner`, but: Symbols and Program roots are
/// interior nodes over two leaves each; ADDRESS MAP has a second
/// base (index 1, segment 1) addressed by an absolute (type 1)
/// segmented symbol; a type-8 global lands in data symbols; and
/// the master table carries one unreadable entry (field-type count
/// != field-name count) that must be reported as skipped.
/// Buffer ids: 0 DBParms, 1 master, 2 Symbols leaf A, 3 Function
/// Data, 4 ADDRESS MAP, 5 Program leaf A, 6 Symbols leaf B,
/// 7 Symbols interior, 8 Program leaf B, 9 Program interior.
fn synthetic_inner_interior() -> Vec<u8> {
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
        (0, master_record("Symbols", 6, 7, 3, &sym_types, sym_packed)),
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
        (3, master_record("Program", 0, 9, 4, &[4], "Key;Value;")),
        // Unreadable: 2 field types vs 1 field name -> skipped+counted.
        (
            4,
            master_record("Broken", 1, 99, 3, &[4, 2], "Key;OnlyName;"),
        ),
    ]);

    let reloc =
        |va: u64| -> i64 { ((2u64 << 60) | (va.wrapping_sub(0x400000) & 0xFFFF_FFFF)) as i64 };
    let absol = |va: u64| -> i64 { ((1u64 << 60) | (va & 0xFFFF_FFFF)) as i64 };
    // Absolute key in base 1 (segment 1): (1<<32) | offset.
    let segmented = ((1u64 << 60) | (1u64 << 32) | 0x2000) as i64;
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
    let symbols_a = var_leaf(&[
        (11, sym_rec("helper_func", reloc(0x401000), 5)),
        (12, sym_rec("absolute_func", absol(0x402000), 5)),
    ]);
    let symbols_b = var_leaf(&[
        (15, sym_rec("segmented_func", segmented, 5)),
        (13, sym_rec("orphan_typed_func", reloc(0x404000), 5)),
        (16, sym_rec("some_global", reloc(0x405000), 8)),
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
    let funcs = var_leaf(&[(11, fd_rec.clone()), (12, fd_rec.clone()), (15, fd_rec)]);
    let am_rec = |space: &str, segment: i32| -> Vec<u8> {
        let mut v = fld_str(space);
        v.extend(fld_int(segment));
        v.push(0);
        v
    };
    let addr_map = var_leaf(&[(0, am_rec("ram", 0)), (1, am_rec("segspace", 1))]);
    let program_a = varkey_leaf(&[("Image Offset", "400000")]);
    let program_b = varkey_leaf(&[("Program Name", "synthetic")]);

    gbf(vec![
        dbparms,
        master,
        symbols_a,
        funcs,
        addr_map,
        program_a,
        symbols_b,
        interior_longkey(&[2, 6]),
        program_b,
        interior_varkey(&[5, 8]),
    ])
}

#[test]
fn interior_roots_segmented_base_and_skipped_master_entry() {
    let inner = synthetic_inner_interior();
    let db = load_via_loader(&inner);
    let got: Vec<(u64, String)> = db
        .functions
        .iter()
        .map(|f| (f.addr, f.name.clone()))
        .collect();
    assert_eq!(
        got,
        vec![
            (0x401000, "helper_func".to_string()),
            (0x402000, "absolute_func".to_string()),
            (0x1_0000_2000, "segmented_func".to_string()),
        ],
        "messages: {:?}",
        db.load_messages
    );
    assert!(!db.functions.iter().any(|f| f.name == "orphan_typed_func"));
    assert!(
        db.data_symbols
            .iter()
            .any(|(a, n)| *a == 0x405000 && n == "some_global"),
        "data symbols: {:?}",
        db.data_symbols
    );
    assert!(
        db.load_messages[0].contains("4 readable master-table entries (1 skipped unreadable)"),
        "messages: {:?}",
        db.load_messages
    );
}

#[test]
fn fake_gzf_fixture_still_loads_when_present() {
    let Ok(bytes) = std::fs::read("/tmp/opencode/fake.gzf") else {
        return; // fixture is a local scratch file, not a repo asset
    };
    let db = load_via_loader(&bytes);
    assert_eq!(db.format, "ghidra-db");
    assert!(
        db.strings
            .iter()
            .any(|s| s.text == "fake Ghidra database string")
    );
}
