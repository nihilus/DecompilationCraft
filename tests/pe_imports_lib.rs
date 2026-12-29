//! Library test: a hand-built minimal PE32+ loads through
//! `decompilation_craft::formats::load` and its single import-by-name
//! (`printf`) appears in `Database::imports`.
//!
//! Offsets follow the walk in `src/formats/pe.rs`:
//! - `pe` is the `u32` at `0x3C` (DOS `e_lfanew`); the COFF header is at
//!   `pe + 4` and the optional header at `coff + 20` (lines 129-137).
//! - PE32+ (`magic == 0x20B`): entry RVA at `opt + 16`, `ImageBase` (u64)
//!   at `opt + 24`, `NumberOfRvaAndSizes` at `opt + 108`, and the data
//!   directories at `opt + 112`, 8 bytes each (lines 140-145).
//! - Section headers start at `opt + SizeOfOptionalHeader` (read from
//!   `coff + 16`); each is 40 bytes with `VirtualSize +8`,
//!   `VirtualAddress +12`, `SizeOfRawData +16`, `PointerToRawData +20`
//!   and `Characteristics +36` (lines 185-199). An RVA maps to a file
//!   offset via the section containing it (lines 224-231).
//! - Imports are data directory 1 (lines 267-317): 20-byte descriptors
//!   (`OriginalFirstThunk +0`, `Name +12`, `FirstThunk +16`, stride 20,
//!   all-zero terminator); the loader walks the ILT (`OFT`, falling back
//!   to `FT`) as u64 thunks for PE32+, reads an imported-by-name string
//!   at `thunk_rva + 2` (skipping the u16 hint), and records
//!   `addr = ImageBase + FT + slot * 8`.

use decompilation_craft::formats;

/// `e_lfanew` value written at `0x3C`; the `PE\0\0` signature lives here.
const PE_OFF: usize = 0x80;
/// COFF header: `pe + 4` (20 bytes).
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
const SECTION_SIZE: u32 = 0x100;

/// Section-relative offsets (RVA = `SECTION_RVA + off`,
/// file offset = `SECTION_RAW_PTR + off`).
const DESC_OFF: u32 = 0x00; // import descriptor, then a zeroed null one
const ILT_OFF: u32 = 0x30; // IMAGE_THUNK_DATA64 array, 2 entries
const IAT_OFF: u32 = 0x50; // IMAGE_THUNK_DATA64 array, 2 entries
const DLL_NAME_OFF: u32 = 0x70; // "msvcrt.dll\0"
const HINT_NAME_OFF: u32 = 0x80; // u16 hint + "printf\0"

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

/// Minimal PE32+: MZ + `PE\0\0` + COFF (1 section, no COFF symbol
/// table) + PE32+ optional header (import directory 1 set, all other
/// directories zero) + one `.rdata` section, initialised data only.
fn pe32_plus_with_printf_import() -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF header at `coff`: machine, section count, optional-header size.
    put_u16(&mut b, COFF_OFF, 0x8664); // AMD64
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);

    // Optional header (PE32+) at `opt`.
    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes
    // Data directory 1 (imports) at `opt + 112 + 1 * 8`, pointing at
    // the descriptor in the section; size covers it plus the null
    // descriptor (the loader ignores the size).
    let imp_dir = OPT_OFF + 112 + 8;
    put_u32(&mut b, imp_dir, rva_of(DESC_OFF));
    put_u32(&mut b, imp_dir + 4, 2 * 20);

    // Section header at `opt + OPT_SIZE`: `.rdata`, read-only data.
    put(&mut b, SEC_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040); // initialized data | read

    // Import descriptor at RVA `SECTION_RVA + DESC_OFF` (the buffer is
    // zero-filled, so the following 20 bytes are the null terminator).
    let desc = file_off(DESC_OFF);
    put_u32(&mut b, desc, rva_of(ILT_OFF)); // OriginalFirstThunk (+0)
    put_u32(&mut b, desc + 12, rva_of(DLL_NAME_OFF)); // Name (+12)
    put_u32(&mut b, desc + 16, rva_of(IAT_OFF)); // FirstThunk (+16)

    // ILT and IAT: one IMAGE_THUNK_DATA64 each pointing at the
    // hint/name entry (ordinal bit clear => imported by name),
    // followed by a zero terminator entry.
    let hint_name_rva = u64::from(rva_of(HINT_NAME_OFF));
    put_u64(&mut b, file_off(ILT_OFF), hint_name_rva);
    put_u64(&mut b, file_off(IAT_OFF), hint_name_rva);

    // DLL name (only its RVA is read, to test the descriptor shape).
    put(&mut b, file_off(DLL_NAME_OFF), b"msvcrt.dll\0");

    // Hint/name entry: u16 hint (skipped by the loader), then the name.
    put_u16(&mut b, file_off(HINT_NAME_OFF), 0);
    put(&mut b, file_off(HINT_NAME_OFF) + 2, b"printf\0");

    b
}

#[test]
fn pe32_plus_import_directory_yields_printf() {
    let bytes = pe32_plus_with_printf_import();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    assert!(
        db.imports.iter().any(|i| i.name == "printf"),
        "expected a printf import, got {:?}",
        db.imports
    );
    // Slot 0 of the IAT: IMAGE_BASE + FirstThunk RVA.
    assert!(
        db.imports
            .iter()
            .any(|i| i.name == "printf" && i.addr == Some(IMAGE_BASE + u64::from(rva_of(IAT_OFF)))),
        "expected printf at the IAT slot, got {:?}",
        db.imports
    );
}
