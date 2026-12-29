//! Binary `.sig` (LibMatch-style, FLIRT-compatible format) wiring: a
//! zlib-compressed synthetic file (generated with Python
//! `zlib.compress(body, 9)`) parses through `sigbin::parse_compressed`
//! with the crate inflater, converts to `libmatch` signatures, and
//! renames a matching `sub_*` function via `signatures::apply_sigbin`.

mod common;
use common::hex_decode;

use decompilation_craft::formats::inflate::inflate_zlib;
use decompilation_craft::model::{Database, Function, Instruction};
use decompilation_craft::signatures::libmatch::PatByte;
use decompilation_craft::signatures::{apply_sigbin, sigbin, to_libmatch_signatures};

/// v8, features `0x10` (zlib body), library `libc`. Body: one root
/// child, edge `55 ?? 48 89`, leaf with names `_memcpy` / `_memmove`.
const COMPRESSED_HEX: &str = "49444153474e080000080000000000001000000000000000000000000000000000000400000000000020006c69626378da63646109f5e86400020586f8dcd4dce4824a46302337bf2c9501005ed00790";
/// Same file with features `0` and the plain body.
const PLAIN_HEX: &str = "49444153474e080000080000000000000000000000000000000000000000000000000400000000000020006c6962630104045548890000000020005f6d656d63707901005f6d656d6d6f766500";

fn db_with(bytes: &[u8]) -> Database {
    let mut db = Database::new("t", "x86_64");
    db.functions.push(Function {
        addr: 0x401000,
        end: 0x401000 + bytes.len() as u64,
        name: Database::sub_name(0x401000),
        instructions: vec![Instruction::new(0x401000, bytes.to_vec(), "push", "rbp")],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    db
}

#[test]
fn compressed_sig_parses_converts_and_applies() {
    let bytes = hex_decode(COMPRESSED_HEX);

    // The plain parser refuses compressed bodies instead of mis-parsing.
    assert_eq!(
        sigbin::parse(&bytes),
        Err(sigbin::SigError::CompressedUnsupported)
    );

    let file = sigbin::parse_compressed(&bytes, inflate_zlib).unwrap();
    assert!(file.header.is_compressed());
    assert_eq!(file.header.library_name, "libc");
    assert_eq!(file.trailing_bytes, 0);
    assert_eq!(file.patterns.len(), 1);
    let p = &file.patterns[0];
    assert_eq!(p.name, "_memcpy");
    assert_eq!(p.aliases, ["_memmove"]);
    assert_eq!(p.bytes, [0x55, 0x00, 0x48, 0x89]);
    assert_eq!(p.mask, [0x00, 0xFF, 0x00, 0x00]);

    // One libmatch signature per name; module from the header.
    let sigs = to_libmatch_signatures(&file);
    assert_eq!(sigs.len(), 2);
    assert_eq!(sigs[0].name, "_memcpy");
    assert_eq!(sigs[1].name, "_memmove");
    assert!(sigs.iter().all(|s| s.module == "libc"));
    assert_eq!(
        sigs[0].pattern,
        [
            PatByte::Byte(0x55),
            PatByte::Wild,
            PatByte::Byte(0x48),
            PatByte::Byte(0x89),
        ]
    );

    // End to end through the crate inflater: the wildcard byte
    // differs, the literals match.
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin(&mut db, &bytes);
    assert_eq!(msgs.len(), 1);
    assert!(msgs[0].contains("_memcpy"), "{msgs:?}");
    assert_eq!(db.functions[0].name, "_memcpy");
    assert_eq!(
        db.functions[0].library,
        Some(("_memcpy".to_string(), "libc".to_string()))
    );
}

#[test]
fn uncompressed_sig_applies_via_apply_sigbin() {
    let bytes = hex_decode(PLAIN_HEX);
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin(&mut db, &bytes);
    assert_eq!(msgs.len(), 1);
    assert_eq!(db.functions[0].name, "_memcpy");

    // One literal byte off: no match, no rename, no messages.
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x88]);
    let msgs = apply_sigbin(&mut db, &bytes);
    assert!(msgs.is_empty());
    assert_eq!(db.functions[0].name, Database::sub_name(0x401000));
}

#[test]
fn bad_sig_bytes_are_diagnostic_not_misparse() {
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin(&mut db, b"not a sig at all");
    assert_eq!(msgs.len(), 1);
    assert!(msgs[0].contains("not applied"), "{msgs:?}");
    assert_eq!(db.functions[0].name, Database::sub_name(0x401000));
    assert!(db.functions[0].library.is_none());
}

// Migrated parser unit tests from src/signatures/sigbin.rs `mod tests`
// (Cursor/vint* widened to pub; bodies otherwise verbatim).

fn header_bytes(version: u8, features: u16, lib: &str) -> Vec<u8> {
    let mut b = sigbin::MAGIC.to_vec();
    b.push(version);
    b.push(0); // arch
    b.extend_from_slice(&0x800u32.to_le_bytes()); // file_types
    b.extend_from_slice(&0u16.to_le_bytes()); // os_types
    b.extend_from_slice(&0u16.to_le_bytes()); // app_types
    b.extend_from_slice(&features.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // old_n_functions
    b.extend_from_slice(&0u16.to_le_bytes()); // crc16
    b.extend_from_slice(&[0u8; 12]); // ctype
    b.push(lib.len() as u8);
    b.extend_from_slice(&0u16.to_le_bytes()); // ctypes_crc16
    if version >= 6 {
        b.extend_from_slice(&0u32.to_le_bytes()); // n_functions
    }
    if version >= 8 {
        b.extend_from_slice(&32u16.to_le_bytes()); // pattern_size
    }
    if version >= 10 {
        b.extend_from_slice(&0u16.to_le_bytes()); // unknown
    }
    b.extend_from_slice(lib.as_bytes());
    b
}

fn two_record_sig() -> Vec<u8> {
    let crc = sigbin::crc16_x25(&[0xAA, 0xBB]);
    let mut b = header_bytes(8, 0, "libc");
    b.push(0x02); // root child count, vint16
    // Edge 1: length 4, mask 0b0100 (wildcard at index 1).
    b.push(0x04);
    b.push(0x04); // mask as vint16
    b.extend_from_slice(&[0x55, 0x48, 0x89]); // literals
    b.push(0x00); // leaf
    b.push(0x02); // crc_len
    b.extend_from_slice(&crc.to_be_bytes());
    b.push(0x20); // function_len, word = vint16 at v8
    b.push(0x00); // name delta
    b.extend_from_slice(b"_memcpy");
    b.push(0x00); // parsing flags: end of module
    // Edge 2: length 2, mask 0.
    b.push(0x02);
    b.push(0x00);
    b.extend_from_slice(&[0xC3, 0x90]);
    b.push(0x00); // leaf
    b.push(0x00); // crc_len
    b.extend_from_slice(&0u16.to_be_bytes());
    b.push(0x02); // function_len
    b.push(0x00); // name delta
    b.extend_from_slice(b"ret");
    b.push(0x00);
    b
}

fn nested_sig() -> Vec<u8> {
    let mut b = header_bytes(8, 0, "lib");
    b.push(0x01); // root: one child
    // Edge: length 2, mask 0, literals 55 48.
    b.extend_from_slice(&[0x02, 0x00, 0x55, 0x48]);
    b.push(0x01); // one child
    // Edge: length 2, mask 0b10 (wildcard first), literal E5.
    b.extend_from_slice(&[0x02, 0x02, 0xE5]);
    b.push(0x00); // leaf
    // CRC group 1.
    b.push(0x00);
    b.extend_from_slice(&0u16.to_be_bytes());
    // Module A: 0x10 bytes, two public names, tail + refs, more
    // modules with same CRC.
    b.push(0x10);
    b.push(0x00); // delta 0
    b.extend_from_slice(b"_alias1");
    b.push(0x01); // more public names
    b.push(0x03); // delta 3
    b.extend_from_slice(b"_alias2");
    b.push(0x02 | 0x04 | 0x08); // tail, refs, more same CRC
    b.push(0x02); // tail count (word at v8)
    b.extend_from_slice(&[0x03, 0xAA, 0x05, 0xBB]); // (off3,AA) (off5,BB)
    b.push(0x02); // reference count
    b.push(0x02); // ref offset 2
    b.push(0x03); // short name length
    b.extend_from_slice(b"ext");
    b.push(0x04); // ref offset 4
    b.push(0x00); // long-name escape
    b.push(0x04); // vint16 length 4
    b.extend_from_slice(b"long");
    // Module B: local name, then more modules (new CRC group).
    b.push(0x08);
    b.push(0x00); // delta 0
    b.push(0x02); // name flags: local
    b.extend_from_slice(b"loc");
    b.push(0x10); // more modules, other CRC
    // CRC group 2, one module.
    b.push(0x00);
    b.extend_from_slice(&0u16.to_be_bytes());
    b.push(0x03);
    b.push(0x00);
    b.extend_from_slice(b"third");
    b.push(0x00);
    b
}

#[test]
fn two_records() {
    let file = sigbin::parse(&two_record_sig()).unwrap();
    assert_eq!(file.header.version, 8);
    assert_eq!(file.header.library_name, "libc");
    assert_eq!(file.header.pattern_size, 32);
    assert_eq!(file.header.n_functions, Some(0));
    assert_eq!(file.trailing_bytes, 0);
    assert_eq!(file.patterns.len(), 2);

    let p = &file.patterns[0];
    assert_eq!(p.name, "_memcpy");
    assert_eq!(p.bytes, [0x55, 0x00, 0x48, 0x89]);
    assert_eq!(p.mask, [0x00, 0xFF, 0x00, 0x00]);
    assert_eq!(p.crc_len, 2);
    assert_eq!(p.crc16, sigbin::crc16_x25(&[0xAA, 0xBB]));
    assert_eq!(p.function_len, 0x20);
    assert_eq!(p.name_offset, 0);
    assert!(!p.is_local);
    assert!(p.aliases.is_empty());

    let q = &file.patterns[1];
    assert_eq!(q.name, "ret");
    assert_eq!(q.bytes, [0xC3, 0x90]);
    assert_eq!(q.mask, [0x00, 0x00]);
    assert_eq!(q.crc_len, 0);
}

#[test]
fn matching_and_crc() {
    let file = sigbin::parse(&two_record_sig()).unwrap();
    let p = &file.patterns[0];
    let good = [0x55, 0x99, 0x48, 0x89, 0xAA, 0xBB];
    assert!(p.matches_prefix(&good));
    assert!(p.matches_at(&good));
    let bad_crc = [0x55, 0x99, 0x48, 0x89, 0xAA, 0xBC];
    assert!(p.matches_prefix(&bad_crc));
    assert!(!p.matches_at(&bad_crc));
    assert!(!p.matches_prefix(&[0x55, 0x99, 0x48]));
    assert!(!p.matches_at(&[0x55, 0x99, 0x48, 0x89])); // CRC window short
}

#[test]
fn nested_leaf_modules() {
    let file = sigbin::parse(&nested_sig()).unwrap();
    assert_eq!(file.patterns.len(), 3);
    for p in &file.patterns {
        assert_eq!(p.bytes, [0x55, 0x48, 0x00, 0xE5]);
        assert_eq!(p.mask, [0x00, 0x00, 0xFF, 0x00]);
    }
    let a = &file.patterns[0];
    assert_eq!(a.name, "_alias1");
    assert_eq!(a.aliases, ["_alias2"]);
    assert_eq!(a.function_len, 0x10);
    assert_eq!(a.tail_bytes, [(3, 0xAA), (5, 0xBB)]);
    assert_eq!(
        a.references,
        [(2, "ext".to_string()), (4, "long".to_string())]
    );
    let b = &file.patterns[1];
    assert_eq!(b.name, "loc");
    assert!(b.is_local);
    assert_eq!(b.name_flags, 0x02);
    assert_eq!(b.function_len, 0x08);
    assert_eq!(file.patterns[2].name, "third");
}

#[test]
fn v10_header_and_vint16_edge() {
    let mut b = header_bytes(10, 0, "libx");
    b.push(0x01); // root child count
    b.push(0x03); // edge length as vint16 (single byte form)
    b.push(0x01); // mask vint16: wildcard at index 2
    b.extend_from_slice(&[0x90, 0x90]); // literals
    b.push(0x00); // leaf
    b.extend_from_slice(&[0x00, 0x00, 0x00]); // crc_len + crc16
    b.push(0x05); // function_len as vint32 (word at v10)
    b.push(0x00); // delta as vint32
    b.extend_from_slice(b"v10fn");
    b.push(0x00);
    let file = sigbin::parse(&b).unwrap();
    assert_eq!(file.header.unknown_v10, Some(0));
    assert_eq!(file.patterns.len(), 1);
    let p = &file.patterns[0];
    assert_eq!(p.name, "v10fn");
    assert_eq!(p.bytes, [0x90, 0x90, 0x00]);
    assert_eq!(p.mask, [0x00, 0x00, 0xFF]);
    assert_eq!(p.function_len, 5);
}

#[test]
fn v5_header_and_implicit_tail_count() {
    let mut b = header_bytes(5, 0, "old");
    b.push(0x01);
    b.extend_from_slice(&[0x01, 0x00, 0xC3]); // len 1, mask 0, literal
    b.push(0x00);
    b.extend_from_slice(&[0x00, 0x00, 0x00]); // crc group
    b.push(0x01); // function_len, vint16
    b.push(0x00); // delta
    b.extend_from_slice(b"r");
    b.push(0x02); // tail bytes follow (implicit count 1 pre-v8)
    b.extend_from_slice(&[0x00, 0x90]); // (offset 0, value 0x90)
    let file = sigbin::parse(&b).unwrap();
    assert_eq!(file.header.n_functions, None);
    assert_eq!(file.header.pattern_size, 32);
    assert_eq!(file.patterns[0].tail_bytes, [(0, 0x90)]);
}

#[test]
fn vint_encodings() {
    let mut c = sigbin::Cursor::new(&[0x81, 0x42]);
    assert_eq!(c.vint16().unwrap(), 0x142);
    let mut c = sigbin::Cursor::new(&[0x81, 0xAB]);
    assert_eq!(c.vint32().unwrap(), 0x1AB);
    let mut c = sigbin::Cursor::new(&[0xC1, 0x02, 0x03, 0x04]);
    assert_eq!(c.vint32().unwrap(), 0x0102_0304);
    let mut c = sigbin::Cursor::new(&[0xE0, 0x12, 0x34, 0x56, 0x78]);
    assert_eq!(c.vint32().unwrap(), 0x1234_5678);
    let mut c = sigbin::Cursor::new(&[0x80]);
    assert!(c.vint16().is_err());
    let mut c = sigbin::Cursor::new(&[0xC1, 0x02]);
    assert!(c.vint32().is_err());
}

// Migrated remaining parser unit tests from src/signatures/sigbin.rs `mod tests`
// (wrap8 helper plus tests not in the first copy; bodies otherwise verbatim).

fn wrap8(body: &[u8]) -> Vec<u8> {
    let mut b = header_bytes(8, 0, "lib");
    b.extend_from_slice(body);
    b
}

#[test]
fn crc16_x25_check_values() {
    assert_eq!(sigbin::crc16_x25(b"123456789"), 0x906E);
    assert_eq!(sigbin::crc16_x25(b""), 0x0000);
    assert_eq!(sigbin::crc16_x25(&[0x00]), 0xF078);
    assert_eq!(sigbin::crc16_x25(&[0xFF]), 0xFF00);
}

#[test]
fn negatives() {
    // Bad magic and truncated header.
    assert!(matches!(
        sigbin::parse(b"NOTSIGxxxx"),
        Err(sigbin::SigError::BadMagic { .. })
    ));
    assert!(matches!(
        sigbin::parse(b"IDASGN"),
        Err(sigbin::SigError::Truncated { .. })
    ));
    // Versions outside 5..=10.
    for v in [4u8, 11u8] {
        assert_eq!(
            sigbin::parse(&header_bytes(v, 0, "x")),
            Err(sigbin::SigError::UnsupportedVersion(v))
        );
    }
    // Unknown feature bits.
    let mut bad_features = header_bytes(8, 0x40, "x");
    bad_features.extend_from_slice(&[0x00]);
    assert_eq!(
        sigbin::parse(&bad_features),
        Err(sigbin::SigError::BadFeatures(0x40))
    );
    // Compressed body: rejected, never mis-parsed.
    let mut compressed = header_bytes(8, sigbin::FEATURE_COMPRESSED, "x");
    compressed.extend_from_slice(&[0x78, 0x9C, 0x00]);
    assert_eq!(
        sigbin::parse(&compressed),
        Err(sigbin::SigError::CompressedUnsupported)
    );
    // Truncated tree (cut inside the first name).
    let mut cut = two_record_sig();
    cut.truncate(cut.len() - 8);
    assert!(sigbin::parse(&cut).is_err());
    // Stray mask bit above the edge length (length 4, mask 0x10).
    let stray = wrap8(&[0x01, 0x04, 0x10, 0x55, 0x48, 0x89]);
    assert!(matches!(
        sigbin::parse(&stray),
        Err(sigbin::SigError::BadMask { .. })
    ));
    // Popcount above the edge length (length 2, mask 0b111).
    let fat = wrap8(&[0x01, 0x02, 0x07]);
    assert!(matches!(
        sigbin::parse(&fat),
        Err(sigbin::SigError::BadMask { .. })
    ));
    // Edge lengths 0 and 65.
    for len in [0u8, 65u8] {
        let bad = wrap8(&[0x01, len]);
        assert!(matches!(
            sigbin::parse(&bad),
            Err(sigbin::SigError::BadEdgeLength { .. })
        ));
    }
    // Unterminated name: 0x20 (space) is a name byte, not the
    // <0x20 terminator, so this name runs into EOF.
    let mut bad_flags = header_bytes(8, 0, "lib");
    bad_flags.extend_from_slice(&[0x01, 0x01, 0x00, 0xC3, 0x00]);
    bad_flags.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00]);
    bad_flags.extend_from_slice(b"x");
    bad_flags.push(0x20);
    assert!(matches!(
        sigbin::parse(&bad_flags),
        Err(sigbin::SigError::Truncated { .. })
    ));
    // Record cap via limits (two records, cap one).
    let limits = sigbin::Limits {
        max_records: 1,
        ..sigbin::Limits::default()
    };
    assert_eq!(
        sigbin::parse_with_limits(&two_record_sig(), limits),
        Err(sigbin::SigError::TooManyRecords { max: 1 })
    );
}

#[test]
fn pattern_too_long() {
    // Chain of 64-byte edges, each followed by child count 1;
    // the 17th edge takes the pattern to 1088 > 1024.
    let mut b = header_bytes(8, 0, "lib");
    b.push(0x01);
    for _ in 0..17 {
        b.push(64); // edge length
        b.extend_from_slice(&[0x00, 0x00]); // two vint32 masks = 0
        b.extend_from_slice(&[0u8; 64]); // literals
        b.push(0x01); // child count
    }
    assert!(matches!(
        sigbin::parse(&b),
        Err(sigbin::SigError::PatternTooLong { .. })
    ));
}

#[test]
fn inflated_body_path() {
    // parse_header + parse_tree, the route for a compressed file
    // after the caller inflates the body.
    let buf = two_record_sig();
    let (header, header_len) = sigbin::parse_header(&buf).unwrap();
    let patterns = sigbin::parse_tree(&header, &buf[header_len..]).unwrap();
    assert_eq!(patterns.len(), 2);
    assert_eq!(patterns[0].name, "_memcpy");
}

#[test]
fn compressed_body_via_inflate_fn() {
    // Compressed header + body bytes behind a fake inflate that
    // hands back the plain tree; plumbing only, no real zlib here.
    let plain = two_record_sig();
    let (_, header_len) = sigbin::parse_header(&plain).unwrap();
    let body = plain[header_len..].to_vec();
    let mut buf = header_bytes(8, sigbin::FEATURE_COMPRESSED, "libc");
    buf.extend_from_slice(b"not-really-zlib");
    let file = sigbin::parse_compressed(&buf, |stream| {
        assert_eq!(stream, b"not-really-zlib");
        Ok(body.clone())
    })
    .unwrap();
    assert!(file.header.is_compressed());
    assert_eq!(file.patterns.len(), 2);
    assert_eq!(file.patterns[0].name, "_memcpy");
    // Uncompressed input never calls inflate.
    let file = sigbin::parse_compressed(&plain, |_| panic!("inflate called")).unwrap();
    assert_eq!(file.patterns.len(), 2);
    // Inflate failure surfaces as the Inflate error, not a panic.
    let err = sigbin::parse_compressed(&buf, |_| Err("bad stream".to_string())).unwrap_err();
    assert_eq!(err, sigbin::SigError::Inflate("bad stream".to_string()));
}
