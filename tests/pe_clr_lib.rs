//! Library test: a hand-built minimal PE32+ whose CLR data directory
//! (index 14) holds an `IMAGE_COR20_HEADER` with flags
//! `IL_ONLY | STRONGNAMESIGNED`, a 128-byte strong-name signature in
//! the section, an entry-point token `0x06000001`, and two
//! `IMAGE_COR20_VTABLE_FIXUP` entries (3 + 2 methods), loads through
//! the PE loader forced with format `"pe"` (default dispatch prefers
//! the .NET loader in `dotnet.rs`, which owns the metadata parse)
//! and surfaces the CLR/strong-name facts in
//! `Database::load_messages`. Truncated CLR headers (directory size
//! or `cb` below the 72-byte header) load with no CLR message.

use decompilation_craft::formats;

/// `e_lfanew`; the `PE\0\0` signature lives here.
const PE_OFF: usize = 0x80;
/// COFF header: `pe + 4`.
const COFF_OFF: usize = PE_OFF + 4;
/// Optional header: `coff + 20`.
const OPT_OFF: usize = COFF_OFF + 20;
/// PE32+ optional header size with 16 directories: 112 + 16 * 8.
const OPT_SIZE: u16 = 240;
/// First (only) section header: `opt + OPT_SIZE`.
const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x200;

/// Section-relative offsets (RVA = `SECTION_RVA + off`,
/// file offset = `SECTION_RAW_PTR + off`).
const CLR_OFF: u32 = 0x00; // IMAGE_COR20_HEADER (72 bytes)
const SIG_OFF: u32 = 0x80; // strong-name signature, 128 bytes
const METADATA_OFF: u32 = 0x100; // dummy metadata directory target
const VTABLE_OFF: u32 = 0x180; // 2 x IMAGE_COR20_VTABLE_FIXUP (8 bytes)

const CLR_HEADER_SIZE: u32 = 72;
const SIG_SIZE: u32 = 128;
const METADATA_SIZE: u32 = 16;
const ENTRY_TOKEN: u32 = 0x0600_0001;
const FLAG_IL_ONLY: u32 = 0x1;
const FLAG_STRONGNAMESIGNED: u32 = 0x8;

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

fn rva_of(section_off: u32) -> u32 {
    SECTION_RVA
        .checked_add(section_off)
        .expect("section offset overflows RVA")
}

fn file_off(section_off: u32) -> usize {
    SECTION_RAW_PTR
        .checked_add(section_off)
        .expect("section offset overflows file offset") as usize
}

/// Minimal PE32+ (`.rdata` section, no entry point) with data
/// directory 14 pointing at the CLR header described by `cb`,
/// `clr_dir_size`, `flags` and `sig_size`; the signature bytes at
/// `SIG_OFF` are zero-filled (the buffer is zero-initialised).
fn pe32_plus_with_clr(flags: u32, sig_size: u32, clr_dir_size: u32, cb: u32) -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF + PE32+ optional header.
    put_u16(&mut b, COFF_OFF, 0x8664); // AMD64
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);
    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes
    // Data directory 14 (CLR runtime header).
    let clr_dir = OPT_OFF + 112 + 14 * 8;
    put_u32(&mut b, clr_dir, rva_of(CLR_OFF));
    put_u32(&mut b, clr_dir + 4, clr_dir_size);

    // Section header: `.rdata`, read-only initialized data.
    put(&mut b, SEC_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040); // initialized data | read

    // IMAGE_COR20_HEADER at RVA `SECTION_RVA + CLR_OFF`.
    let clr = file_off(CLR_OFF);
    put_u32(&mut b, clr, cb); // cb (+0)
    put_u16(&mut b, clr + 4, 2); // MajorRuntimeVersion (+4)
    put_u16(&mut b, clr + 6, 5); // MinorRuntimeVersion (+6)
    put_u32(&mut b, clr + 8, rva_of(METADATA_OFF)); // MetaData RVA (+8)
    put_u32(&mut b, clr + 12, METADATA_SIZE); // MetaData size (+12)
    put_u32(&mut b, clr + 16, flags); // Flags (+16)
    put_u32(&mut b, clr + 20, ENTRY_TOKEN); // EntryPointTokenOrRVA (+20)
    // Resources (+24 RVA, +28 size) stay zero.
    put_u32(&mut b, clr + 32, rva_of(SIG_OFF)); // StrongNameSignature RVA (+32)
    put_u32(&mut b, clr + 36, sig_size); // StrongNameSignature size (+36)
    // CodeManagerTable (+40/+44) stays zero.
    put_u32(&mut b, clr + 48, rva_of(VTABLE_OFF)); // VTableFixups RVA (+48)
    put_u32(&mut b, clr + 52, 16); // VTableFixups size (+52): 2 entries

    // Two VTableFixups: RVA, Count (u16) at +4, Type (u16) at +6.
    let vt0 = file_off(VTABLE_OFF);
    put_u32(&mut b, vt0, rva_of(METADATA_OFF));
    put_u16(&mut b, vt0 + 4, 3);
    put_u16(&mut b, vt0 + 6, 0);
    let vt1 = vt0 + 8;
    put_u32(&mut b, vt1, rva_of(METADATA_OFF));
    put_u16(&mut b, vt1 + 4, 2);
    put_u16(&mut b, vt1 + 6, 0);

    b
}

fn load_pe(bytes: &[u8]) -> decompilation_craft::model::Database {
    formats::load_with(bytes, None, None, Some("pe")).expect("minimal PE32+ should load")
}

#[test]
fn clr_header_and_strong_name_are_surfaced() {
    let bytes = pe32_plus_with_clr(
        FLAG_IL_ONLY | FLAG_STRONGNAMESIGNED,
        SIG_SIZE,
        CLR_HEADER_SIZE,
        CLR_HEADER_SIZE,
    );
    let db = load_pe(&bytes);
    assert_eq!(db.format, "pe");
    let clr_msg = format!(
        "[PE] .NET CLR header: runtime 2.5, cb {CLR_HEADER_SIZE}, metadata RVA 0x{:X} ({METADATA_SIZE} bytes), flags 0x{:08X} (IL_ONLY|STRONGNAMESIGNED), entry token/RVA 0x{ENTRY_TOKEN:08X}, resources RVA 0x0 (0 bytes)",
        rva_of(METADATA_OFF),
        FLAG_IL_ONLY | FLAG_STRONGNAMESIGNED,
    );
    assert!(
        db.load_messages.iter().any(|m| m == &clr_msg),
        "expected CLR load message {clr_msg:?}, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] strong-named (signature 128 bytes)"),
        "expected strong-named load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] .NET VTableFixups: 5 methods in 2 fixup(s) (16 bytes)"),
        "expected VTableFixups load message, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages.iter().any(|m| m.contains("mismatch")),
        "no mismatch expected, got {:?}",
        db.load_messages
    );
}

#[test]
fn truncated_clr_header_is_skipped_without_crashing() {
    // Directory size below the 72-byte header, and a `cb` below it:
    // both load cleanly with no CLR/strong-name message.
    for (clr_dir_size, cb) in [(16, CLR_HEADER_SIZE), (CLR_HEADER_SIZE, 16)] {
        let bytes = pe32_plus_with_clr(
            FLAG_IL_ONLY | FLAG_STRONGNAMESIGNED,
            SIG_SIZE,
            clr_dir_size,
            cb,
        );
        let db = load_pe(&bytes);
        assert!(
            !db.load_messages
                .iter()
                .any(|m| m.starts_with("[PE] .NET CLR")
                    || m.starts_with("[PE] strong-named")
                    || m.contains("mismatch")),
            "expected no CLR message for dir size {clr_dir_size} cb {cb}, got {:?}",
            db.load_messages
        );
    }
}

#[test]
fn strong_name_flag_and_signature_mismatches_are_reported() {
    // Flag set, no signature.
    let bytes = pe32_plus_with_clr(
        FLAG_IL_ONLY | FLAG_STRONGNAMESIGNED,
        0,
        CLR_HEADER_SIZE,
        CLR_HEADER_SIZE,
    );
    let db = load_pe(&bytes);
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] STRONGNAMESIGNED flag set but no strong-name signature (mismatch)"),
        "expected flag-without-signature mismatch, got {:?}",
        db.load_messages
    );

    // Signature present, flag clear.
    let bytes = pe32_plus_with_clr(FLAG_IL_ONLY, SIG_SIZE, CLR_HEADER_SIZE, CLR_HEADER_SIZE);
    let db = load_pe(&bytes);
    assert!(
        db.load_messages.iter().any(|m| m
            == "[PE] strong-name signature present (128 bytes) without STRONGNAMESIGNED flag (mismatch)"),
        "expected signature-without-flag mismatch, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.starts_with("[PE] strong-named")),
        "must not claim strong-named without the flag, got {:?}",
        db.load_messages
    );
}
