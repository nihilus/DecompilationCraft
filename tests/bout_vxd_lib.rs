//! Library tests for the b.out and VxD loaders behind
//! `decompilation_craft::formats::load`, using synthetic in-memory
//! fixtures only (no files on disk).
//!
//! * b.out: `BMAGIC` 0x10D as the first word (little-endian), a
//!   44-byte header (`a_text` at +4, `a_data` at +8, `a_entry` at
//!   +20, `a_tload`/`a_dload` at +32/+36 per `src/formats/bout.rs`),
//!   then text and data bytes.
//! * VxD: an `MZ` stub whose `e_lfanew` (u32 at 0x3C) points at an
//!   `LE` header at 0x80 with CPU 3 and target OS at +8/+0x0A and
//!   the dynamically loadable driver flag 0x38000 at +0x10 (per
//!   `src/formats/vxd.rs`). The same header with OS 1 (OS/2) is a
//!   generic LE file, not a VxD, and falls through to the LX loader.
//!
//! The header builders write through bounds-checked helpers, so a
//! malformed constant truncates/clips instead of panicking.

use decompilation_craft::formats::load;

const BOUT_MAGIC: u32 = 0x10d;
const BOUT_HEADER: usize = 44;
const BOUT_ENTRY: u64 = 0x1010;
const BOUT_TLOAD: u64 = 0x1000;
const BOUT_DLOAD: u64 = 0x2000;
const BOUT_TEXT: [u8; 4] = [0x90, 0x90, 0x90, 0xc3];
const BOUT_DATA: [u8; 2] = [1, 2];

const LE_OFF: usize = 0x80;
const VXD_PAGE_SIZE: u32 = 0x1000;
const VXD_OBJ_TABLE_REL: u32 = 0xd0;
const VXD_DATA_PAGES_OFF: u32 = 0x200;
const VXD_OBJ_BASE: u32 = 0x1000;
const VXD_OBJ_VSIZE: u32 = 4;
const VXD_PAGE_DATA: [u8; 4] = [0x90, 0xc3, 0, 0];

/// Copy `src` into `buf` at `off` only if the whole range fits.
fn put(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}

fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    put(buf, off, &value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    put(buf, off, &value.to_le_bytes());
}

/// 44-byte b.out header: BMAGIC first word (LE), `a_text`/`a_data`
/// sizes at +4/+8, `a_entry` at +20, `a_tload`/`a_dload` at
/// +32/+36, then the text and data bytes. `a_bss`, `a_syms`, the
/// relocation sizes and the four alignment bytes at +40 stay zero,
/// so no `.bss` segment, relocations or symbols are produced.
fn synthetic_bout() -> Vec<u8> {
    let mut buf = vec![0u8; BOUT_HEADER + BOUT_TEXT.len() + BOUT_DATA.len()];
    put_u32(&mut buf, 0, BOUT_MAGIC);
    put_u32(&mut buf, 4, BOUT_TEXT.len() as u32); // a_text
    put_u32(&mut buf, 8, BOUT_DATA.len() as u32); // a_data
    put_u32(&mut buf, 20, BOUT_ENTRY as u32); // a_entry
    put_u32(&mut buf, 32, BOUT_TLOAD as u32); // a_tload
    put_u32(&mut buf, 36, BOUT_DLOAD as u32); // a_dload
    put(&mut buf, BOUT_HEADER, &BOUT_TEXT);
    put(&mut buf, BOUT_HEADER + BOUT_TEXT.len(), &BOUT_DATA);
    buf
}

/// MZ stub plus an `LE` header at 0x80 for target OS `os`: CPU 3 at
/// +8, module flags 0x38000 at +0x10, page size at +0x28, object
/// table offset/count at +0x40/+0x44 and data pages at +0x80 (an
/// absolute file offset). The byte/word-order and format-level
/// words at +2/+4 stay zero, as the VxD parser requires, and the
/// VxD id/SDK words at +0xC0/+0xC2 stay zero, so with OS 4 the
/// flags leg alone is what claims the file as a VxD.
fn synthetic_vxd(os: u16) -> Vec<u8> {
    let mut buf = vec![0u8; 0x400];
    put(&mut buf, 0, b"MZ");
    put_u32(&mut buf, 0x3c, LE_OFF as u32); // e_lfanew
    put(&mut buf, LE_OFF, b"LE");
    put_u16(&mut buf, LE_OFF + 0x08, 3); // CPU 586 (VxD range 2..=4)
    put_u16(&mut buf, LE_OFF + 0x0a, os); // 4 = Windows 386 VxD, 1 = OS/2
    put_u32(&mut buf, LE_OFF + 0x10, 0x38000); // module flags: dynamic driver
    put_u32(&mut buf, LE_OFF + 0x18, 1); // entry object
    put_u32(&mut buf, LE_OFF + 0x1c, 0x10); // entry EIP
    put_u32(&mut buf, LE_OFF + 0x28, VXD_PAGE_SIZE); // page size
    put_u32(&mut buf, LE_OFF + 0x40, VXD_OBJ_TABLE_REL); // object table, rel. to LE header
    put_u32(&mut buf, LE_OFF + 0x44, 1); // object count
    put_u32(&mut buf, LE_OFF + 0x80, VXD_DATA_PAGES_OFF); // data pages, absolute
    let obj = LE_OFF + VXD_OBJ_TABLE_REL as usize;
    put_u32(&mut buf, obj, VXD_OBJ_VSIZE); // virtual size
    put_u32(&mut buf, obj + 4, VXD_OBJ_BASE); // base
    put_u32(&mut buf, obj + 12, 1); // page map
    put_u32(&mut buf, obj + 16, 1); // page count
    put(&mut buf, VXD_DATA_PAGES_OFF as usize, &VXD_PAGE_DATA);
    buf
}

#[test]
fn bout_bmagic_le_loads_as_bout() {
    let bytes = synthetic_bout();
    assert_eq!(&bytes[0..4], &BOUT_MAGIC.to_le_bytes());

    let db = load(&bytes, None).expect("synthetic b.out should load");
    assert_eq!(db.format, "bout");
    assert_eq!(db.isa, "i960");
    assert_eq!(db.entry, BOUT_ENTRY);
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, ".text");
    assert_eq!(db.segments[0].addr, BOUT_TLOAD);
    assert_eq!(db.segments[0].data, BOUT_TEXT.to_vec());
    assert_eq!(db.segments[1].name, ".data");
    assert_eq!(db.segments[1].addr, BOUT_DLOAD);
    assert_eq!(db.segments[1].data, BOUT_DATA.to_vec());
    assert!(
        db.load_messages.iter().any(|m| m.starts_with("[b.out]")),
        "expected a [b.out] load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn vxd_le_header_loads_as_vxd() {
    let bytes = synthetic_vxd(4);
    assert_eq!(&bytes[0..2], b"MZ");
    assert_eq!(&bytes[0x3c..0x40], &(LE_OFF as u32).to_le_bytes());
    assert_eq!(&bytes[LE_OFF..LE_OFF + 2], b"LE");
    assert_eq!(&bytes[LE_OFF + 0x08..LE_OFF + 0x0a], &3u16.to_le_bytes());
    assert_eq!(&bytes[LE_OFF + 0x0a..LE_OFF + 0x0c], &4u16.to_le_bytes());
    assert_eq!(
        &bytes[LE_OFF + 0x10..LE_OFF + 0x14],
        &0x38000u32.to_le_bytes()
    );

    let db = load(&bytes, None).expect("synthetic VxD should load");
    assert_eq!(db.format, "vxd");
    assert_eq!(db.isa, "i386");
    assert_eq!(db.entry, 0x10);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, VXD_OBJ_BASE as u64);
    assert_eq!(db.segments[0].data, VXD_PAGE_DATA.to_vec());
    assert!(
        db.load_messages.iter().any(|m| m.starts_with("[VxD]")),
        "expected a [VxD] load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn vxd_os1_le_header_falls_through_to_lx() {
    // Only the target OS differs from the VxD fixture: the flags leg
    // alone does not claim a VxD (the loader requires OS 4 too), so
    // the generic LE header falls through to the LX loader.
    let bytes = synthetic_vxd(1);
    assert_eq!(&bytes[LE_OFF + 0x0a..LE_OFF + 0x0c], &1u16.to_le_bytes());
    assert_eq!(
        &bytes[LE_OFF + 0x10..LE_OFF + 0x14],
        &0x38000u32.to_le_bytes()
    );

    let db = load(&bytes, None).expect("synthetic OS/2 LE should load");
    assert_ne!(db.format, "vxd");
    assert_eq!(db.format, "lx");
}
