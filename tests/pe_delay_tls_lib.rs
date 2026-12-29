//! Library test: a hand-built minimal PE32+ loads through
//! `decompilation_craft::formats::load` and yields its delay-load
//! import (`user32.dll` / `GetCurrentProcess`, directory 13), its TLS
//! callback (directory 9) as a `tls_callback_<addr>` function, and its
//! bound import (directory 11) as a load message.
//!
//! The builder follows `tests/pe_imports_lib.rs`: `pe` at `0x3C` (DOS
//! `e_lfanew`), PE32+ entry RVA at `opt + 16`, `ImageBase` (u64) at
//! `opt + 24`, directories at `opt + 112` (8 bytes each), one section
//! header at `opt + SizeOfOptionalHeader` mapping section-relative
//! offsets to RVAs (`SECTION_RVA + off`) and file offsets
//! (`SECTION_RAW_PTR + off`). The section is executable so both the
//! entry sweep and the TLS callback sweep run from it.
//!
//! Directory layouts used:
//! - Delay-load (13), 32-byte `ImgDelayDescr`: attributes (RvaBased=1)
//!   at `+0`, DLL name RVA at `+4`, IAT RVA at `+12`, INT RVA at `+16`;
//!   the zeroed descriptor after it terminates the walk.
//! - TLS (9), PE32+ `IMAGE_TLS_DIRECTORY64`: `AddressOfCallBacks` (VA)
//!   at `+24`, pointing at a null-terminated array of callback VAs.
//! - Bound import (11): 8-byte descriptor (timestamp, name offset from
//!   the directory start, ref count 0), terminated by zero bytes.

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
const SECTION_SIZE: u32 = 0x300;

/// Section-relative offsets (RVA = `SECTION_RVA + off`,
/// file offset = `SECTION_RAW_PTR + off`).
const ENTRY_OFF: u32 = 0x00; // push rbp; mov rbp,rsp; pop rbp; ret
const CALLBACK_OFF: u32 = 0x10; // same 6-byte body as the entry code
const DELAY_DESC_OFF: u32 = 0x40; // ImgDelayDescr, then a zeroed null one
const DELAY_INT_OFF: u32 = 0x80; // IMAGE_THUNK_DATA64 array, 2 entries
const DELAY_IAT_OFF: u32 = 0x90; // IMAGE_THUNK_DATA64 array, 2 entries
const DELAY_DLL_OFF: u32 = 0xa0; // "user32.dll\0"
const DELAY_HINT_OFF: u32 = 0xb0; // u16 hint + "GetCurrentProcess\0"
const TLS_DIR_OFF: u32 = 0x100; // IMAGE_TLS_DIRECTORY64 (40 bytes)
const TLS_CALLBACKS_OFF: u32 = 0x140; // u64 callback VA, then a zero entry
const BOUND_OFF: u32 = 0x160; // bound descriptor (8 B) + zero terminator
const BOUND_NAME_OFF: u32 = BOUND_OFF + 0x20; // "kernel32.dll\0"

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

fn va_of(section_off: u32) -> u64 {
    IMAGE_BASE + u64::from(rva_of(section_off))
}

fn put_dir(b: &mut [u8], idx: usize, section_off: u32, size: u32) {
    let at = OPT_OFF + 112 + idx * 8;
    put_u32(b, at, rva_of(section_off));
    put_u32(b, at + 4, size);
}

/// Minimal PE32+: MZ + `PE\0\0` + COFF (1 section, no COFF symbol
/// table) + PE32+ optional header (delay-load directory 13, TLS
/// directory 9 and bound-import directory 11 set) + one executable
/// `.text` section holding both the entry code and the callback code.
fn pe32_plus_with_delay_load_and_tls() -> Vec<u8> {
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
    put_u32(&mut b, OPT_OFF + 16, rva_of(ENTRY_OFF)); // AddressOfEntryPoint
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes
    put_dir(&mut b, 9, TLS_DIR_OFF, 40); // TLS
    put_dir(&mut b, 11, BOUND_OFF, 0x30); // bound imports
    put_dir(&mut b, 13, DELAY_DESC_OFF, 2 * 32); // delay-load imports

    // Section header at `opt + OPT_SIZE`: `.text`, code | exec | read.
    put(&mut b, SEC_OFF, b".text\0\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x6000_0020); // code | exec | read

    // Entry and TLS-callback code bodies: push rbp; mov rbp,rsp;
    // pop rbp; ret.
    let body = [0x55u8, 0x48, 0x89, 0xe5, 0x5d, 0xc3];
    put(&mut b, file_off(ENTRY_OFF), &body);
    put(&mut b, file_off(CALLBACK_OFF), &body);

    // Delay-load descriptor at `DELAY_DESC_OFF` (the buffer is
    // zero-filled, so the following 32 bytes are the null terminator):
    // RvaBased attributes, then DLL name / IAT / INT RVAs (+4/+12/+16).
    let desc = file_off(DELAY_DESC_OFF);
    put_u32(&mut b, desc, 1); // Attributes: RvaBased
    put_u32(&mut b, desc + 4, rva_of(DELAY_DLL_OFF)); // szName
    put_u32(&mut b, desc + 12, rva_of(DELAY_IAT_OFF)); // IAT
    put_u32(&mut b, desc + 16, rva_of(DELAY_INT_OFF)); // INT

    // INT and IAT: one IMAGE_THUNK_DATA64 each pointing at the
    // hint/name entry (ordinal bit clear => imported by name),
    // followed by a zero terminator entry.
    let hint_name_rva = u64::from(rva_of(DELAY_HINT_OFF));
    put_u64(&mut b, file_off(DELAY_INT_OFF), hint_name_rva);
    put_u64(&mut b, file_off(DELAY_IAT_OFF), hint_name_rva);

    put(&mut b, file_off(DELAY_DLL_OFF), b"user32.dll\0");
    put_u16(&mut b, file_off(DELAY_HINT_OFF), 0);
    put(&mut b, file_off(DELAY_HINT_OFF) + 2, b"GetCurrentProcess\0");

    // TLS directory: only AddressOfCallBacks (+24) is read; it holds
    // the VA of the null-terminated callback array.
    put_u64(&mut b, file_off(TLS_DIR_OFF) + 24, va_of(TLS_CALLBACKS_OFF));
    put_u64(&mut b, file_off(TLS_CALLBACKS_OFF), va_of(CALLBACK_OFF));

    // Bound-import descriptor: timestamp, name offset from the
    // directory start, zero forwarder refs; the zeroed bytes right
    // after it terminate the walk.
    let bound = file_off(BOUND_OFF);
    put_u32(&mut b, bound, 0x1234_5678); // TimeDateStamp
    put_u16(&mut b, bound + 4, 0x20); // OffsetToModuleName
    put_u16(&mut b, bound + 6, 0); // NumberOfModuleRefs
    put(&mut b, file_off(BOUND_NAME_OFF), b"kernel32.dll\0");

    b
}

#[test]
fn pe32_plus_delay_load_tls_and_bound_imports() {
    let bytes = pe32_plus_with_delay_load_and_tls();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    // The TLS walk must not move the entry point.
    assert_eq!(db.entry, va_of(ENTRY_OFF));

    // Delay-load import recorded plainly, at its IAT slot.
    assert!(
        db.imports
            .iter()
            .any(|i| i.name == "GetCurrentProcess" && i.addr == Some(va_of(DELAY_IAT_OFF))),
        "expected GetCurrentProcess at the delay-load IAT slot, got {:?}",
        db.imports
    );
    // `Import` has no delay-load flag: the marking is a load message
    // naming the DLL and the imported function.
    assert!(
        db.load_messages.iter().any(|m| m.contains("delay-load")
            && m.contains("user32.dll")
            && m.contains("GetCurrentProcess")),
        "expected a delay-load message for user32.dll, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("bound import") && m.contains("kernel32.dll")),
        "expected a bound-import message for kernel32.dll, got {:?}",
        db.load_messages
    );

    // The TLS callback became its own named function.
    let callback_va = va_of(CALLBACK_OFF);
    let f = db
        .functions
        .iter()
        .find(|f| f.addr == callback_va)
        .expect("function at the TLS callback");
    assert_eq!(f.name, format!("tls_callback_{callback_va:X}"));
    assert!(!f.instructions.is_empty());
    assert_eq!(
        f.instructions.last().map(|i| i.mnemonic.as_str()),
        Some("ret")
    );
}
