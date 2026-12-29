//! Library test: a hand-built minimal PE32+ whose DOS-stub area holds a
//! XOR-encoded Rich header loads through `decompilation_craft::formats::load`
//! with `Database::compiler` naming the decoded toolset and a `[PE] Rich:`
//! entry in `Database::load_messages`.
//!
//! Rich layout (pefile `parse_rich_header`): at `0x80`, `DanS ^ key`, three
//! key dwords, then `(compid ^ key, count ^ key)` pairs, then the plain
//! `Rich` signature followed by the key. Entries here: Utc1900 C++
//! (product `0x0105`, build 28729 → Visual Studio 2019 per RetDec's Rich
//! tables, count 42) and Linker1400 (product `0x0102`, count 3).

use decompilation_craft::formats;

/// `e_lfanew`; leaves room for the Rich block at `0x80..0xA8`.
const PE_OFF: usize = 0xc0;
const COFF_OFF: usize = PE_OFF + 4;
const OPT_OFF: usize = COFF_OFF + 20;
const OPT_SIZE: u16 = 240;
const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x100;

const RICH_OFF: usize = 0x80;
const RICH_KEY: u32 = 0xb4f3_d2a3;
const DANS: u32 = 0x536e_6144;
const PRODUCT_UTC1900_CPP: u16 = 0x0105;
const PRODUCT_LINKER1400: u16 = 0x0102;
const BUILD: u16 = 28729;
const CPP_COUNT: u32 = 42;

fn put(b: &mut [u8], off: usize, bytes: &[u8]) {
    let end = off
        .checked_add(bytes.len())
        .expect("builder write overflows usize");
    b.get_mut(off..end)
        .expect("builder write out of bounds")
        .copy_from_slice(bytes);
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    put(b, off, &v.to_le_bytes());
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    put(b, off, &v.to_le_bytes());
}

fn put_u64(b: &mut [u8], off: usize, v: u64) {
    put(b, off, &v.to_le_bytes());
}

fn compid(product: u16, build: u16) -> u32 {
    (u32::from(product) << 16) | u32::from(build)
}

/// Minimal PE32+; with `rich`, the Rich block above is present.
/// `section` is placed in the `.rdata` section.
fn pe_build(rich: bool, section: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    // Rich block at 0x80, XOR-encoded with RICH_KEY.
    if rich {
        put_u32(&mut b, RICH_OFF, DANS ^ RICH_KEY);
        for i in 1..4 {
            put_u32(&mut b, RICH_OFF + 4 * i, RICH_KEY);
        }
        let entries = [
            (compid(PRODUCT_UTC1900_CPP, BUILD), CPP_COUNT),
            (compid(PRODUCT_LINKER1400, BUILD), 3),
        ];
        let mut off = RICH_OFF + 16;
        for (id, count) in entries {
            put_u32(&mut b, off, id ^ RICH_KEY);
            put_u32(&mut b, off + 4, count ^ RICH_KEY);
            off += 8;
        }
        put(&mut b, off, b"Rich");
        put_u32(&mut b, off + 4, RICH_KEY);
    }

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF + PE32+ optional header, all data directories zero.
    put_u16(&mut b, COFF_OFF, 0x8664);
    put_u16(&mut b, COFF_OFF + 2, 1);
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);
    put_u16(&mut b, OPT_OFF, 0x20b);
    put_u32(&mut b, OPT_OFF + 16, 0);
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16);

    // One .rdata section.
    put(&mut b, SEC_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE);
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA);
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE);
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR);
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040);

    put(&mut b, (SECTION_RAW_PTR + 0x40) as usize, section);

    b
}

/// `pe_build` with the Rich block; `banner` additionally puts a
/// `Microsoft (R) C/C++ Optimizer` string in the section, the explicit
/// evidence the string detection keys on.
fn pe_with_rich(banner: bool) -> Vec<u8> {
    pe_build(
        true,
        if banner {
            b"Microsoft (R) C/C++ Optimizer\0"
        } else {
            &[]
        },
    )
}

#[test]
fn rich_header_names_visual_studio_2019() {
    let bytes = pe_with_rich(false);
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Microsoft Visual Studio 2019+"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] Rich: Microsoft Visual Studio 2019+ build 28729 (42 objects)"),
        "expected Rich load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn gcc_masm_att_flag_is_not_masm_assembler() {
    // A MinGW PE carries `-masm=att` in DWARF producer strings (the
    // GCC flag asking GNU AS for AT&T syntax); that must not read as
    // Microsoft's MASM assembler.
    let mut bytes = pe_with_rich(false);
    put(
        &mut bytes,
        (SECTION_RAW_PTR + 0x40) as usize,
        b"GCC: (GNU) 13-win32\0-masm=att\0",
    );
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.compiler.as_deref(), Some("GCC 13-win32"));
    assert_eq!(db.assembler.as_deref(), Some("GNU AS (inferred)"));
}

#[test]
fn rich_header_does_not_override_compiler_banner() {
    let bytes = pe_with_rich(true);
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Microsoft (R) C/C++ Optimizer"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] Rich: Microsoft Visual Studio 2019+ build 28729 (42 objects)"),
        "expected Rich load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn free_pascal_string_signature_names_compiler() {
    let bytes = pe_build(false, b"Free Pascal Compiler version 3.2.2\0");
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Free Pascal 3.2.2 (inferred)"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] compiler from string signature: Free Pascal 3.2.2 (inferred)"),
        "expected string-signature load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn borland_delphi_string_signature_names_compiler() {
    let bytes = pe_build(false, b"Borland Delphi\0System.SysUtils\0");
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Borland Delphi (inferred)"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] compiler from string signature: Borland Delphi (inferred)"),
        "expected string-signature load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn go_version_string_signature_names_compiler() {
    let bytes = pe_build(false, b"go1.21.5\0");
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Go 1.21.5 (inferred)"),
        "load_messages: {:?}",
        db.load_messages
    );
}

#[test]
fn rich_header_beats_contradictory_string_signature() {
    // Strong signal wins: a Rich header plus a contradictory weak
    // Free Pascal string keeps the Rich compiler, and the string
    // signature never runs (no signature message).
    let mut bytes = pe_with_rich(false);
    put(
        &mut bytes,
        (SECTION_RAW_PTR + 0x40) as usize,
        b"Free Pascal Compiler version 3.2.2\0",
    );
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Microsoft Visual Studio 2019+"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.contains("compiler from string signature")),
        "string signature must not run under a Rich compiler, got {:?}",
        db.load_messages
    );
}

#[test]
fn generic_vcl_class_name_alone_sets_no_compiler() {
    let bytes = pe_build(false, b"TForm1\0");
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(
        db.compiler, None,
        "a bare TForm string is too generic, load_messages: {:?}",
        db.load_messages
    );
}
