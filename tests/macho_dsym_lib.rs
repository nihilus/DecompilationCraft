//! Library test: a synthetic thin 64-bit Mach-O (x86_64, little-endian)
//! carrying LC_UUID and a __DWARF segment with a `.debug_info` section
//! loads with the UUID and dSYM-companion messages, and its DWARF is
//! stashed under `debug_info`. A sibling `<exe>.dSYM/Contents/Resources/
//! DWARF/<exe>` file with the same UUID is reported as matching, and
//! its DWARF is stashed when the loaded file carries none of its own.

mod common;

use decompilation_craft::formats::load;
use std::fs;
use std::path::PathBuf;

const TEXT: u64 = 0x1_0000_0000;
const UUID_BYTES: [u8; 16] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
];
const UUID_TEXT: &str = "12345678-9abc-def0-1234-56789abcdef0";
const DWARF_OFF: usize = 0x800;
const DWARF_DATA: &[u8] = b"dummy-debug-info";

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_segment_64(
    b: &mut [u8],
    off: usize,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    initprot: u32,
) {
    put32(b, off, 0x19); // LC_SEGMENT_64
    put32(b, off + 4, 72);
    b[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
    put64(b, off + 24, vmaddr);
    put64(b, off + 32, vmsize);
    put64(b, off + 40, fileoff);
    put64(b, off + 48, filesize);
    put32(b, off + 56, 7); // maxprot rwx
    put32(b, off + 60, initprot);
}

/// LC_SEGMENT_64 for __DWARF with one section header: `.debug_info`
/// at DWARF_OFF holding DWARF_DATA.
fn put_dwarf_segment_64(b: &mut [u8], off: usize) {
    put32(b, off, 0x19); // LC_SEGMENT_64
    put32(b, off + 4, 72 + 80);
    b[off + 8..off + 8 + "__DWARF".len()].copy_from_slice(b"__DWARF");
    put64(b, off + 24, 0); // vmaddr
    put64(b, off + 32, DWARF_DATA.len() as u64); // vmsize
    put64(b, off + 40, DWARF_OFF as u64); // fileoff
    put64(b, off + 48, DWARF_DATA.len() as u64); // filesize
    put32(b, off + 56, 7); // maxprot rwx
    put32(b, off + 60, 1); // initprot r
    put32(b, off + 64, 1); // nsects
    let sect = off + 72;
    b[sect..sect + ".debug_info".len()].copy_from_slice(b".debug_info");
    b[sect + 16..sect + 16 + "__DWARF".len()].copy_from_slice(b"__DWARF");
    put64(b, sect + 32, 0); // addr
    put64(b, sect + 40, DWARF_DATA.len() as u64); // size
    put32(b, sect + 48, DWARF_OFF as u32); // offset
}

/// Thin Mach-O 64: __TEXT (r-x), optionally __DWARF/.debug_info, LC_UUID.
fn build_macho(with_dwarf: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    if with_dwarf {
        b[DWARF_OFF..DWARF_OFF + DWARF_DATA.len()].copy_from_slice(DWARF_DATA);
    }

    let mut off = 32usize;
    put_segment_64(&mut b, off, "__TEXT", TEXT, 0x200, 0, 0x200, 5);
    off += 72;
    let mut ncmds = 2u32;
    if with_dwarf {
        put_dwarf_segment_64(&mut b, off);
        off += 72 + 80;
        ncmds += 1;
    }
    put32(&mut b, off, 0x1b); // LC_UUID
    put32(&mut b, off + 4, 24);
    b[off + 8..off + 24].copy_from_slice(&UUID_BYTES);
    off += 24;

    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 (little-endian)
    put32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut b, 8, 3); // CPU_SUBTYPE_X86_64_ALL
    put32(&mut b, 12, 2); // MH_EXECUTE
    put32(&mut b, 16, ncmds);
    put32(&mut b, 20, (off - 32) as u32); // sizeofcmds
    b
}

/// Write `sibling_bytes` at the sibling dSYM path derived from the exe
/// path `<dir>/myprog`; returns that dSYM file path.
fn write_sibling_dsym(dir: &std::path::Path, sibling_bytes: &[u8]) -> PathBuf {
    let dsym_file = dir.join("myprog.dSYM/Contents/Resources/DWARF/myprog");
    fs::create_dir_all(dsym_file.parent().expect("dSYM parent")).expect("create dSYM dirs");
    fs::write(&dsym_file, sibling_bytes).expect("write sibling dSYM");
    dsym_file
}

fn has_message(db: &decompilation_craft::model::Database, needle: &str) -> bool {
    db.load_messages.iter().any(|m| m.contains(needle))
}

#[test]
fn uuid_and_dwarf_segment_messages() {
    let db = load(&build_macho(true), None).expect("synthetic Mach-O should load");
    assert_eq!(db.format, "macho");
    assert!(
        has_message(&db, &format!("[macho] UUID {UUID_TEXT}")),
        "expected the LC_UUID load message, got {:?}",
        db.load_messages
    );
    assert!(
        has_message(&db, "[macho] dSYM companion (DWARF in __DWARF segment)"),
        "expected the dSYM companion load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.debug_sections
            .iter()
            .any(|(n, d)| n == "debug_info" && d.as_slice() == DWARF_DATA),
        "expected DWARF stashed as debug_info, got {:?}",
        db.debug_sections
    );
}

#[test]
fn matching_sibling_dsym_found() {
    let dir = common::unique_temp_dir("match");
    let bytes = build_macho(true);
    let exe_path = dir.join("myprog");
    fs::write(&exe_path, &bytes).expect("write exe");
    // Copy of the same synthetic bytes: same LC_UUID.
    let dsym_file = write_sibling_dsym(&dir, &bytes);

    let db = load(&bytes, Some(exe_path)).expect("synthetic Mach-O should load");
    assert!(
        has_message(&db, "matching dSYM found at")
            && has_message(&db, &dsym_file.display().to_string())
            && has_message(&db, "(UUID match)"),
        "expected the matching-dSYM load message for {}, got {:?}",
        dsym_file.display(),
        db.load_messages
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sibling_dwarf_stashed_when_main_lacks_it() {
    let dir = common::unique_temp_dir("stash");
    let main_bytes = build_macho(false);
    let exe_path = dir.join("myprog");
    fs::write(&exe_path, &main_bytes).expect("write exe");
    // Sibling carries the DWARF the main file lacks; same LC_UUID.
    let _dsym_file = write_sibling_dsym(&dir, &build_macho(true));

    let db = load(&main_bytes, Some(exe_path)).expect("synthetic Mach-O should load");
    assert!(
        has_message(&db, "matching dSYM found at"),
        "expected the matching-dSYM load message, got {:?}",
        db.load_messages
    );
    assert!(
        !has_message(&db, "dSYM companion"),
        "the main file has no __DWARF segment, got {:?}",
        db.load_messages
    );
    assert!(
        db.debug_sections
            .iter()
            .any(|(n, d)| n == "debug_info" && d.as_slice() == DWARF_DATA),
        "expected sibling DWARF stashed as debug_info, got {:?}",
        db.debug_sections
    );
    let _ = fs::remove_dir_all(&dir);
}
