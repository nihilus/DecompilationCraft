//! Library test: a hand-built Unix `ar` archive loads through
//! `decompilation_craft::formats::load` as format `archive`, with the
//! member named in `load_messages`.
//!
//! Archive layout: `!<arch>\n`, then per member a 60-byte header
//! (16-byte name, 12-byte timestamp, 6-byte uid, 6-byte gid, 8-byte
//! mode, 10-byte decimal size, `` `\n `` terminator) followed by the
//! data, padded to an even boundary. The archive loader merges each
//! recognisable member (prefixed with the member name) and skips the
//! rest with a `[archive] member 'fake.o' ... skipped` message; both
//! paths still yield an `archive` database.

use decompilation_craft::formats::load;

/// One `ar` member: 60-byte header plus `data`, padded to even length.
fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(60);
    header.extend_from_slice(name.as_bytes());
    header.resize(16, b' ');
    header.extend(format!("{:<12}", 0u32).as_bytes()); // timestamp
    header.extend(format!("{:<6}", 0u32).as_bytes()); // uid
    header.extend(format!("{:<6}", 0u32).as_bytes()); // gid
    header.extend(format!("{:<8}", "100644").as_bytes()); // mode
    header.extend(format!("{:<10}", data.len()).as_bytes()); // size
    header.extend(b"`\n");
    assert_eq!(header.len(), 60);

    let mut out = header;
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn archive_with_fake_o(data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    out.extend(ar_member("fake.o/", data));
    out
}

/// Minimal COFF object (x86-64, one `.text` section, one `myfunc`
/// symbol), following the `fake_coff` pattern in the `archive.rs`
/// unit tests; `coff.rs` tests only cover machine detection.
fn minimal_coff() -> Vec<u8> {
    let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let mut b = vec![0u8; 90];
    b[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[2..4].copy_from_slice(&1u16.to_le_bytes());
    b[8..12].copy_from_slice(&68u32.to_le_bytes());
    b[12..16].copy_from_slice(&1u32.to_le_bytes());
    b[20..28].copy_from_slice(b".text\0\0\0");
    b[28..32].copy_from_slice(&8u32.to_le_bytes());
    b[36..40].copy_from_slice(&8u32.to_le_bytes());
    b[40..44].copy_from_slice(&60u32.to_le_bytes());
    b[56..60].copy_from_slice(&0x20u32.to_le_bytes());
    b[60..68].copy_from_slice(&code);
    b[68..76].copy_from_slice(b"myfunc\0\0");
    b[80..82].copy_from_slice(&1i16.to_le_bytes());
    b[82..84].copy_from_slice(&0x20u16.to_le_bytes());
    b[84] = 2;
    b[86..90].copy_from_slice(&4u32.to_le_bytes());
    b
}

#[test]
fn archive_with_coff_member_loads_as_archive() {
    let bytes = archive_with_fake_o(&minimal_coff());
    assert!(bytes.starts_with(b"!<arch>\n"));
    assert_eq!(&bytes[8 + 58..8 + 60], b"`\n");

    let db = load(&bytes, None).expect("archive with COFF member should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.load_messages.iter().any(|m| m.contains("fake.o")),
        "expected a load message naming fake.o, got {:?}",
        db.load_messages
    );
    assert!(
        db.functions.iter().any(|f| f.name == "fake.o::myfunc"),
        "expected merged fake.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.segments.iter().any(|s| s.name == "fake.o:.text"),
        "expected merged fake.o:.text segment, got {:?}",
        db.segments.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
}

#[test]
fn archive_with_unrecognised_member_loads_and_skips_it() {
    let bytes = archive_with_fake_o(b"hello world, this is stored text\n");

    let db = load(&bytes, None).expect("archive should load even if member is skipped");
    assert_eq!(db.format, "archive");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("fake.o") && m.contains("skipped")),
        "expected a skipped-member message naming fake.o, got {:?}",
        db.load_messages
    );
    assert!(db.functions.is_empty());
}
