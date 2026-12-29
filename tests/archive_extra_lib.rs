//! Extended `ar` variants through `decompilation_craft::formats::load`:
//! BSD long names (`#1/<len>` prefixing the member data, including a
//! BSD-encoded `__.SYMDEF`), thin archives (`!<thin>\n`, whose regular
//! members name external files and carry no inline data), plus GNU
//! long-name and plain-archive regressions. Builders follow
//! `tests/archive_lib.rs`.
//!
//! Variant audit coverage (encodings cross-checked against system
//! GNU `ar` 2.42 and `llvm-ar-18` output): GNU `//` entries with and
//! without the trailing `/` (COFF `.lib` tables omit it), spaces in
//! short, table and BSD names, exactly-16-char short names, BSD
//! NUL-padded `#1/` names, Darwin members whose size includes
//! trailing pad bytes after the object, `/SYM64/` symbol tables
//! (regular and thin-inline), deterministic headers with blank
//! timestamp/uid/gid/mode fields, absolute thin member paths, and a
//! COFF import object under a BSD long name. BSD thin archives are
//! not produced by either writer (`llvm-ar`: "only the gnu format
//! has a thin mode"), so the loader's named skip for `#1/` thin
//! members stands.

mod common;
use common::unique_temp_dir as temp_dir;

use decompilation_craft::formats::load;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// 60-byte `ar` header for a member of `size` bytes.
fn ar_header(name: &str, size: usize) -> Vec<u8> {
    let mut header = Vec::with_capacity(60);
    header.extend_from_slice(name.as_bytes());
    header.resize(16, b' ');
    header.extend(format!("{:<12}", 0u32).as_bytes()); // timestamp
    header.extend(format!("{:<6}", 0u32).as_bytes()); // uid
    header.extend(format!("{:<6}", 0u32).as_bytes()); // gid
    header.extend(format!("{:<8}", "100644").as_bytes()); // mode
    header.extend(format!("{:<10}", size).as_bytes()); // size
    header.extend(b"`\n");
    assert_eq!(header.len(), 60);
    header
}

/// One inline `ar` member: header plus `data`, padded to even length.
fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = ar_header(name, data.len());
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

/// One thin-archive regular member: header only, no data follows.
/// `declared_size` is the external file's size, as GNU/LLVM write it.
fn thin_member(name: &str, declared_size: usize) -> Vec<u8> {
    ar_header(name, declared_size)
}

/// One inline member with blank (all-space) timestamp/uid/gid/mode
/// fields, as deterministic writers leave the `//` member; only the
/// size field is populated.
fn ar_member_blank_fields(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(60);
    header.extend_from_slice(name.as_bytes());
    header.resize(16, b' ');
    header.extend([b' '; 32]); // timestamp, uid, gid, mode
    header.extend(format!("{:<10}", data.len()).as_bytes());
    header.extend(b"`\n");
    assert_eq!(header.len(), 60);
    let mut out = header;
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

/// Minimal COFF import object (`IMPORT_OBJECT_HEADER`, 20 bytes,
/// then symbol and DLL C strings), as in `tests/coff_bigobj_lib.rs`.
fn import_object_bytes() -> Vec<u8> {
    let mut body = b"CreateFileA\x00kernel32.dll\x00".to_vec();
    let mut b = vec![0u8; 20];
    b[2..4].copy_from_slice(&0xFFFFu16.to_le_bytes()); // Sig2
    b[6..8].copy_from_slice(&0x8664u16.to_le_bytes()); // machine: AMD64
    b[12..16].copy_from_slice(&(body.len() as u32).to_le_bytes()); // SizeOfData
    b[18..20].copy_from_slice(&(1u16 << 2).to_le_bytes()); // type code, name-type NAME
    b.append(&mut body);
    b
}

fn wrap(magic: &[u8], members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = magic.to_vec();
    for member in members {
        out.extend_from_slice(member);
    }
    out
}

/// Minimal COFF object (see `tests/archive_lib.rs`).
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

/// Thin archive naming `fake.o` (via the `//` table) with a `/`
/// symbol-table member inline, as GNU `ar rcT` writes it.
fn thin_archive(coff_len: usize) -> Vec<u8> {
    wrap(
        b"!<thin>\n",
        &[
            ar_member("/", &[0, 0, 0, 0]),
            ar_member("//", b"fake.o/\n"),
            thin_member("/0", coff_len),
        ],
    )
}

#[test]
fn plain_archive_regression_loads_coff_member() {
    let bytes = wrap(b"!<arch>\n", &[ar_member("fake.o/", &minimal_coff())]);

    let db = load(&bytes, None).expect("plain archive should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.functions.iter().any(|f| f.name == "fake.o::myfunc"),
        "expected merged fake.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(db.segments.iter().any(|s| s.name == "fake.o:.text"));
}

#[test]
fn gnu_long_name_and_symbol_table_regression() {
    let bytes = wrap(
        b"!<arch>\n",
        &[
            ar_member("/", &[0, 0, 0, 0]),
            ar_member("//", b"longmembername.o/\n"),
            ar_member("/0", &minimal_coff()),
        ],
    );

    let db = load(&bytes, None).expect("GNU long-name archive should load");
    assert_eq!(db.format, "archive");
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "longmembername.o::myfunc");
    assert!(
        db.load_messages.iter().any(|m| m.contains("symbol table")),
        "expected the / member to be skipped as a symbol table, got {:?}",
        db.load_messages
    );
}

#[test]
fn bsd_long_name_member_loads_coff() {
    let name = "bsdlongmembername.o";
    let mut payload = name.as_bytes().to_vec();
    payload.extend_from_slice(&minimal_coff());
    let bytes = wrap(
        b"!<arch>\n",
        &[ar_member(&format!("#1/{}", name.len()), &payload)],
    );

    let db = load(&bytes, None).expect("BSD long-name archive should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "bsdlongmembername.o::myfunc"),
        "expected merged bsdlongmembername.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.segments
            .iter()
            .any(|s| s.name == "bsdlongmembername.o:.text")
    );
}

#[test]
fn bsd_symdef_member_is_skipped_not_loaded_as_object() {
    // BSD writers encode the `__.SYMDEF` member as `#1/12` with the
    // name (NUL padded to 12 bytes) prefixing its data.
    let mut symdef = b"__.SYMDEF\0\0\0".to_vec();
    symdef.extend_from_slice(&[0xAB; 16]);
    let bytes = wrap(
        b"!<arch>\n",
        &[
            ar_member("#1/12", &symdef),
            ar_member("fake.o/", &minimal_coff()),
        ],
    );

    let db = load(&bytes, None).expect("archive with BSD SYMDEF should load");
    assert_eq!(db.format, "archive");
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "fake.o::myfunc");
    assert!(
        db.load_messages.iter().any(|m| m.contains("symbol table")),
        "expected the __.SYMDEF member to be skipped as a symbol table, got {:?}",
        db.load_messages
    );
}

#[test]
fn thin_archive_loads_external_member_beside_archive() {
    let coff = minimal_coff();
    let dir = temp_dir("thin-load");
    std::fs::write(dir.join("fake.o"), &coff).expect("write external thin member");
    let bytes = thin_archive(coff.len());
    let archive_path = dir.join("libthin.a");
    std::fs::write(&archive_path, &bytes).expect("write thin archive beside its member");

    let db = load(&bytes, Some(archive_path)).expect("thin archive should load");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(db.format, "archive");
    assert!(
        db.functions.iter().any(|f| f.name == "fake.o::myfunc"),
        "expected merged fake.o::myfunc from the external file, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(db.segments.iter().any(|s| s.name == "fake.o:.text"));
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("fake.o") && m.contains("thin")),
        "expected a thin-archive message naming fake.o, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("thin")),
        "expected the summary to mark the archive thin, got {:?}",
        db.load_messages
    );
}

#[test]
fn thin_archive_without_archive_path_skips_member_by_name() {
    let bytes = thin_archive(minimal_coff().len());

    let db = load(&bytes, None).expect("thin archive without a path should still load");
    assert_eq!(db.format, "archive");
    assert!(db.functions.is_empty());
    assert!(
        db.load_messages
            .iter()
            .any(|m| { m.contains("fake.o") && m.contains("thin") && m.contains("skipped") }),
        "expected a named thin-skip message, got {:?}",
        db.load_messages
    );
}

#[test]
fn thin_archive_missing_external_member_skips_by_name() {
    let dir = temp_dir("thin-missing");
    let bytes = thin_archive(minimal_coff().len());
    let archive_path = dir.join("libthin.a");
    std::fs::write(&archive_path, &bytes).expect("write thin archive");

    let db = load(&bytes, Some(archive_path)).expect("thin archive should load");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(db.format, "archive");
    assert!(db.functions.is_empty());
    assert!(
        db.load_messages
            .iter()
            .any(|m| { m.contains("fake.o") && m.contains("thin") && m.contains("skipped") }),
        "expected a named thin-skip message for the missing file, got {:?}",
        db.load_messages
    );
}

#[test]
fn gnu_long_table_without_trailing_slash_or_final_newline() {
    // COFF `.lib` string tables terminate entries with `\n` only (no
    // `/`), and the last entry here has no terminator at all.
    let table = b"firstlongname.o\nsecondlongname.o";
    let bytes = wrap(
        b"!<arch>\n",
        &[
            ar_member("//", table),
            ar_member("/0", &minimal_coff()),
            ar_member("/16", b"stored text payload here\n"),
        ],
    );

    let db = load(&bytes, None).expect("no-slash GNU long-name archive should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "firstlongname.o::myfunc"),
        "expected merged firstlongname.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("secondlongname.o")),
        "expected a message naming the unterminated table entry, got {:?}",
        db.load_messages
    );
}

#[test]
fn gnu_long_table_name_with_spaces_slash_terminated() {
    // The form GNU/llvm `ar` write for a >16-char name with spaces.
    let bytes = wrap(
        b"!<arch>\n",
        &[
            ar_member("//", b"my very long file.o/\n"),
            ar_member("/0", &minimal_coff()),
        ],
    );

    let db = load(&bytes, None).expect("spaced GNU long-name archive should load");
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "my very long file.o::myfunc"),
        "expected merged 'my very long file.o::myfunc', got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[test]
fn gnu_short_names_with_spaces_and_exactly_sixteen_chars() {
    // Short space name keeps its `/` terminator; a 16-char name fills
    // the name field with no terminator and no padding (BSD short form).
    let bytes = wrap(
        b"!<arch>\n",
        &[
            ar_member("my file.o/", &minimal_coff()),
            ar_member("sixteencharslong", b"stored text payload here\n"),
        ],
    );

    let db = load(&bytes, None).expect("short-name archive should load");
    assert!(
        db.functions.iter().any(|f| f.name == "my file.o::myfunc"),
        "expected merged my file.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("sixteencharslong")),
        "expected a message naming the 16-char member, got {:?}",
        db.load_messages
    );
}

#[test]
fn bsd_long_names_nul_padded_with_spaces() {
    // llvm-ar BSD style: every member is `#1/<len>` and the name field
    // is NUL-padded beyond the name (19-char name at `#1/26`, 7-char
    // name at `#1/12`).
    let mut spaced = b"my very long file.o".to_vec();
    spaced.resize(26, 0);
    spaced.extend_from_slice(&minimal_coff());
    let mut short = b"short.o".to_vec();
    short.resize(12, 0);
    short.extend_from_slice(b"stored text payload here\n");
    let bytes = wrap(
        b"!<arch>\n",
        &[ar_member("#1/26", &spaced), ar_member("#1/12", &short)],
    );

    let db = load(&bytes, None).expect("padded BSD archive should load");
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "my very long file.o::myfunc"),
        "expected merged 'my very long file.o::myfunc', got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("short.o")),
        "expected a message naming the padded short.o member, got {:?}",
        db.load_messages
    );
}

#[test]
fn darwin_bsd_member_size_includes_trailing_pad() {
    // llvm-ar Darwin style: `#1/12` NUL-padded name, object data, then
    // 6 trailing pad bytes counted in the member size (108 = 12+90+6).
    let mut payload = b"short.o".to_vec();
    payload.resize(12, 0);
    payload.extend_from_slice(&minimal_coff());
    payload.extend_from_slice(&[0u8; 6]);
    assert_eq!(payload.len(), 108);
    let bytes = wrap(b"!<arch>\n", &[ar_member("#1/12", &payload)]);

    let db = load(&bytes, None).expect("Darwin-style archive should load");
    assert!(
        db.functions.iter().any(|f| f.name == "short.o::myfunc"),
        "expected merged short.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(db.segments.iter().any(|s| s.name == "short.o:.text"));
}

#[test]
fn sym64_symbol_table_member_is_skipped() {
    let bytes = wrap(
        b"!<arch>\n",
        &[
            ar_member("/SYM64/", &[0u8; 16]),
            ar_member("fake.o/", &minimal_coff()),
        ],
    );

    let db = load(&bytes, None).expect("SYM64 archive should load");
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "fake.o::myfunc");
    assert!(
        db.load_messages.iter().any(|m| m.contains("symbol table")),
        "expected the /SYM64/ member to be skipped as a symbol table, got {:?}",
        db.load_messages
    );
}

#[test]
fn sym64_symbol_table_member_is_inline_in_thin_archive() {
    let coff = minimal_coff();
    let dir = temp_dir("thin-sym64");
    std::fs::write(dir.join("fake.o"), &coff).expect("write external thin member");
    let bytes = wrap(
        b"!<thin>\n",
        &[
            ar_member("/SYM64/", &[0u8; 16]),
            ar_member("//", b"fake.o/\n"),
            thin_member("/0", coff.len()),
        ],
    );
    let archive_path = dir.join("libthin64.a");
    std::fs::write(&archive_path, &bytes).expect("write thin archive");
    let db = load(&bytes, Some(archive_path)).expect("thin SYM64 archive should load");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        db.functions.iter().any(|f| f.name == "fake.o::myfunc"),
        "expected merged fake.o::myfunc after the inline SYM64 member, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[test]
fn deterministic_blank_header_fields_load_coff() {
    let bytes = wrap(
        b"!<arch>\n",
        &[ar_member_blank_fields("fake.o/", &minimal_coff())],
    );

    let db = load(&bytes, None).expect("blank-field deterministic archive should load");
    assert!(
        db.functions.iter().any(|f| f.name == "fake.o::myfunc"),
        "expected merged fake.o::myfunc, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[test]
fn thin_long_name_no_slash_with_spaces_resolves_external() {
    let coff = minimal_coff();
    let dir = temp_dir("thin-spaces");
    std::fs::write(dir.join("fake file.o"), &coff).expect("write external thin member");
    let bytes = wrap(
        b"!<thin>\n",
        &[
            ar_member("//", b"fake file.o\n"),
            thin_member("/0", coff.len()),
        ],
    );
    let archive_path = dir.join("libthinsp.a");
    std::fs::write(&archive_path, &bytes).expect("write thin archive");
    let db = load(&bytes, Some(archive_path)).expect("thin spaced archive should load");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        db.functions.iter().any(|f| f.name == "fake file.o::myfunc"),
        "expected merged 'fake file.o::myfunc', got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[test]
fn thin_absolute_path_member_loads_without_archive_path() {
    let coff = minimal_coff();
    let dir = temp_dir("thin-abs");
    let external = dir.join("fake.o");
    std::fs::write(&external, &coff).expect("write external thin member");
    let expected = format!("{}::myfunc", external.display());
    let table = format!("{}/\n", external.display());
    let bytes = wrap(
        b"!<thin>\n",
        &[
            ar_member("//", table.as_bytes()),
            thin_member("/0", coff.len()),
        ],
    );

    let db = load(&bytes, None).expect("thin absolute-path archive should load");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        db.functions.iter().any(|f| f.name == expected),
        "expected merged {expected}, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
}

#[test]
fn bsd_long_name_import_object_member_records_import() {
    let name = "importlongname.o";
    let mut payload = name.as_bytes().to_vec();
    payload.extend_from_slice(&import_object_bytes());
    let bytes = wrap(
        b"!<arch>\n",
        &[ar_member(&format!("#1/{}", name.len()), &payload)],
    );

    let db = load(&bytes, Some("kernel32.lib".into())).expect("BSD import archive should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.imports.iter().any(|i| i.name == "CreateFileA"),
        "expected a CreateFileA import, got {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("kernel32.dll!CreateFileA")),
        "expected a kernel32.dll!CreateFileA message, got {:?}",
        db.load_messages
    );
    assert!(db.functions.is_empty());
}
