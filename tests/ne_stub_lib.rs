//! Library tests for the NE loader's DOS stub handling behind
//! `decompilation_craft::formats::load`, using a synthetic in-memory
//! MZ+NE fixture only (no files on disk).
//!
//! MZ header: `e_cparhdr` (u16 at +8) is 4 paragraphs (0x40 bytes),
//! `e_lfanew` (u32 at +0x3C, read as u16 by the loader) points at
//! the `NE` header at 0x80, per `src/formats/ne.rs`. The stub code
//! at 0x40 is `mov ax, 0x4C00; int 0x21` (B8 00 4C CD 21), followed
//! optionally by the DOS-mode message and zero padding up to the
//! NE header. Segment count/entry CS stay at the loader's defaults
//! (0 segments, CS 1/IP 0), so the fallback MZ segment at 0 is used.

use decompilation_craft::formats::load;

const NE_OFF: usize = 0x80;
const STUB_START: usize = 0x40;
const STUB_CODE: [u8; 5] = [0xB8, 0x00, 0x4C, 0xCD, 0x21];
const DOS_MODE_MESSAGE: &str = "This program cannot be run in DOS mode";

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

fn synthetic_ne(with_dos_message: bool) -> Vec<u8> {
    let mut buf = vec![0u8; 0x200];
    put(&mut buf, 0, b"MZ");
    put_u16(&mut buf, 0x08, (STUB_START / 16) as u16); // e_cparhdr, paragraphs
    put_u32(&mut buf, 0x3c, NE_OFF as u32); // e_lfanew
    put(&mut buf, STUB_START, &STUB_CODE);
    if with_dos_message {
        put(
            &mut buf,
            STUB_START + STUB_CODE.len(),
            DOS_MODE_MESSAGE.as_bytes(),
        );
    }
    put(&mut buf, NE_OFF, b"NE");
    put_u16(&mut buf, NE_OFF + 0x16, 1); // entry CS (IP stays 0)
    buf
}

#[test]
fn dos_stub_decoded_from_mz_gap_to_ne_header() {
    let bytes = synthetic_ne(true);
    assert_eq!(&bytes[0x3c..0x40], &(NE_OFF as u32).to_le_bytes());
    assert_eq!(&bytes[NE_OFF..NE_OFF + 2], b"NE");

    let db = load(&bytes, None).expect("synthetic NE should load");
    assert_eq!(db.format, "ne");

    // `load` runs finalize/discover: exactly one dos_stub, and no
    // second function at its address.
    let stubs: Vec<_> = db
        .functions
        .iter()
        .filter(|f| f.name == "dos_stub")
        .collect();
    assert_eq!(
        stubs.len(),
        1,
        "expected one dos_stub, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    let stub = stubs[0];
    assert_eq!(stub.addr, STUB_START as u64);
    assert_eq!(stub.end, NE_OFF as u64);
    assert_eq!(
        db.functions.iter().filter(|f| f.addr == stub.addr).count(),
        1
    );
    assert_eq!(stub.instructions[0].mnemonic, "mov");
    assert_eq!(stub.instructions[0].operands, "ax, 0x4C00");
    assert_eq!(stub.instructions[1].mnemonic, "int");
    assert_eq!(stub.instructions[1].operands, "0x21");
    let last = stub.instructions.last().expect("stub has instructions");
    assert_eq!(last.addr + last.bytes.len() as u64, NE_OFF as u64);

    let stub_size = NE_OFF - STUB_START;
    assert!(
        db.load_messages
            .iter()
            .any(|m| { m.contains(&format!("{stub_size} bytes")) && m.contains(DOS_MODE_MESSAGE) }),
        "expected stub size + DOS-mode message load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn dos_stub_message_present_without_dos_string() {
    let bytes = synthetic_ne(false);
    let db = load(&bytes, None).expect("synthetic NE should load");
    assert_eq!(db.format, "ne");

    let stub = db
        .functions
        .iter()
        .find(|f| f.name == "dos_stub")
        .expect("dos_stub should exist without the DOS-mode string");
    assert_eq!(stub.instructions[0].mnemonic, "mov");

    let stub_size = NE_OFF - STUB_START;
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains(&format!("{stub_size} bytes"))),
        "expected stub size load message, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.contains(DOS_MODE_MESSAGE)),
        "DOS-mode string must not be reported when absent, got {:?}",
        db.load_messages
    );
}
