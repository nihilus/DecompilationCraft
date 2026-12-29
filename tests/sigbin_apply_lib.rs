//! Binary `.sig` discovery on the load path: `apply_sigbin_dir`
//! applies every `*.sig` in a directory (bad files are reported and
//! skipped), and `apply_sigbin_files` finds
//! `<db.path dir>/signatures/*.sig` with no environment involved.
//! Tests use the explicit-dir entry points so none of them mutate
//! `DC_SIG_PATH` and they can run in parallel.

mod common;
use common::unique_temp_dir as temp_dir;

use std::path::Path;

use decompilation_craft::model::{Database, Function, Instruction};
use decompilation_craft::signatures::{apply_sigbin, apply_sigbin_dir, apply_sigbin_files};

/// Minimal v8 `.sig` for library `libc` with one record, mirroring
/// the builder in `sigbin.rs`'s own tests: root child count 1, edge
/// length 4 with mask `0b0100` (wildcard at index 1) and literals
/// `55 48 89`, leaf with no CRC window, function length `0x20`,
/// name delta 0, name `_memcpy`, end-of-module flags.
fn sig_bytes() -> Vec<u8> {
    sig_bytes_arch(0)
}

fn sig_bytes_arch(arch: u8) -> Vec<u8> {
    let mut b = b"IDASGN".to_vec();
    b.push(8); // version
    b.push(arch); // IDA FLIRT arch id: 0 = x86, 13 = ARM/ARM64
    b.extend_from_slice(&0x800u32.to_le_bytes()); // file_types
    b.extend_from_slice(&0u16.to_le_bytes()); // os_types
    b.extend_from_slice(&0u16.to_le_bytes()); // app_types
    b.extend_from_slice(&0u16.to_le_bytes()); // features: uncompressed
    b.extend_from_slice(&0u16.to_le_bytes()); // old_n_functions
    b.extend_from_slice(&0u16.to_le_bytes()); // crc16
    b.extend_from_slice(&[0u8; 12]); // ctype
    b.push(4); // library name length
    b.extend_from_slice(&0u16.to_le_bytes()); // ctypes_crc16
    b.extend_from_slice(&0u32.to_le_bytes()); // n_functions (v6+)
    b.extend_from_slice(&32u16.to_le_bytes()); // pattern_size (v8+)
    b.extend_from_slice(b"libc");
    b.push(0x01); // root child count
    b.push(0x04); // edge length
    b.push(0x04); // mask as vint16: wildcard at index 1
    b.extend_from_slice(&[0x55, 0x48, 0x89]); // literals
    b.push(0x00); // leaf
    b.push(0x00); // crc_len
    b.extend_from_slice(&0u16.to_be_bytes()); // crc16
    b.push(0x20); // function_len
    b.push(0x00); // name delta
    b.extend_from_slice(b"_memcpy");
    b.push(0x00); // parsing flags: end of module
    b
}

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

fn write_sig(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).unwrap();
}

#[test]
fn dir_apply_renames_matching_function() {
    let dir = temp_dir("rename");
    write_sig(&dir, "memcpy.sig", &sig_bytes());

    // Wildcard byte differs, literals match.
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin_dir(&mut db, &dir);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(msgs[0].contains("_memcpy"), "{msgs:?}");
    assert_eq!(db.functions[0].name, "_memcpy");
    assert_eq!(
        db.functions[0].library,
        Some(("_memcpy".to_string(), "libc".to_string()))
    );

    // One literal byte off: no match, no rename.
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x88]);
    let msgs = apply_sigbin_dir(&mut db, &dir);
    assert!(msgs.is_empty(), "{msgs:?}");
    assert_eq!(db.functions[0].name, Database::sub_name(0x401000));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dir_apply_bad_file_reports_and_continues() {
    let dir = temp_dir("badgood");
    // Name order: the bad file is applied (and reported) first.
    write_sig(&dir, "a_bad.sig", b"not a sig at all");
    write_sig(&dir, "z_good.sig", &sig_bytes());
    write_sig(&dir, "notes.txt", &sig_bytes());

    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin_dir(&mut db, &dir);
    assert!(
        msgs.iter()
            .any(|m| m.contains("a_bad.sig") && m.contains("not applied")),
        "{msgs:?}"
    );
    assert_eq!(db.functions[0].name, "_memcpy");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn files_discovery_via_db_path_signatures_dir() {
    let root = temp_dir("discovery");
    let sigs = root.join("signatures");
    std::fs::create_dir_all(&sigs).unwrap();
    write_sig(&sigs, "memcpy.sig", &sig_bytes());

    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    db.path = Some(root.join("prog"));
    let msgs = apply_sigbin_files(&mut db);
    assert_eq!(db.functions[0].name, "_memcpy", "{msgs:?}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn arch_mismatch_is_reported_and_matching_arch_applies() {
    let arm_sig = sig_bytes_arch(13);
    let mut x86 = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin(&mut x86, &arm_sig);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(
        msgs[0].contains("not applied") && msgs[0].contains("ARM") && msgs[0].contains("x86_64"),
        "{msgs:?}"
    );
    assert_eq!(x86.functions[0].name, Database::sub_name(0x401000));
    assert!(x86.functions[0].library.is_none());

    let dir = temp_dir("arch");
    write_sig(&dir, "arm.sig", &arm_sig);
    let mut arm = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    arm.isa = "aarch64".to_string();
    arm.format = "elf".to_string();
    let msgs = apply_sigbin_dir(&mut arm, &dir);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert_eq!(arm.functions[0].name, "_memcpy");

    let mut arm_dir_reject = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    let msgs = apply_sigbin_dir(&mut arm_dir_reject, &dir);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert!(msgs[0].contains("not applied"), "{msgs:?}");
    assert_eq!(
        arm_dir_reject.functions[0].name,
        Database::sub_name(0x401000)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_sig_files_no_messages() {
    let dir = temp_dir("empty");
    write_sig(&dir, "notes.txt", &sig_bytes());
    let mut db = db_with(&[0x55, 0xAA, 0x48, 0x89]);
    assert!(apply_sigbin_dir(&mut db, &dir).is_empty());
    assert!(apply_sigbin_dir(&mut db, &dir.join("missing")).is_empty());
    assert_eq!(db.functions[0].name, Database::sub_name(0x401000));

    let _ = std::fs::remove_dir_all(&dir);
}
