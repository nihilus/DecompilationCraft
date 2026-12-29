//! Library test: hand-built minimal PE32+ files with assorted COFF
//! `Machine` values load through `decompilation_craft::formats::load`
//! and land on the registry ISA for that machine (`Database::isa`).
//!
//! Layout mirrors `tests/pe_imports_lib.rs`: `e_lfanew` at `0x3C`,
//! COFF header at `pe + 4`, PE32+ optional header (`0x20B`) at
//! `coff + 20` (entry RVA `opt + 16`, `ImageBase` u64 at `opt + 24`,
//! `NumberOfRvaAndSizes` at `opt + 108`), one section header right
//! after the 240-byte optional header. Entry RVA and all data
//! directories are zero, so no decoder sweep runs; only the machine
//! mapping is exercised.
//!
//! Machine values are `IMAGE_FILE_MACHINE_*` from Microsoft's PE
//! Format machine-types table (learn.microsoft.com/windows/win32/
//! debug/pe-format) and the winnt.h constants page (TriCore).

use decompilation_craft::formats;

const PE_OFF: usize = 0x80;
const COFF_OFF: usize = PE_OFF + 4;
const OPT_OFF: usize = COFF_OFF + 20;
const OPT_SIZE: u16 = 240;
const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x100;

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

/// Minimal PE32+ with one `.text` section and the given COFF machine.
fn pe32_plus_with_machine(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    put_u16(&mut b, COFF_OFF, machine);
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);

    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes, dirs zero

    put(&mut b, SEC_OFF, b".text\0\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x6000_0020); // code | exec | read

    b
}

#[test]
fn pe_machine_values_map_to_registry_isas() {
    // (IMAGE_FILE_MACHINE_*, expected registry id in `Database::isa`)
    let cases: &[(u16, &str)] = &[
        (0x8664, "x86_64"),      // IMAGE_FILE_MACHINE_AMD64
        (0x014c, "i386"),        // IMAGE_FILE_MACHINE_I386
        (0xaa64, "aarch64"),     // IMAGE_FILE_MACHINE_ARM64
        (0x01c4, "aarch32"),     // IMAGE_FILE_MACHINE_ARMNT
        (0x5064, "rv64"),        // IMAGE_FILE_MACHINE_RISCV64
        (0x0166, "mips"),        // IMAGE_FILE_MACHINE_R4000
        (0x0169, "mips"),        // IMAGE_FILE_MACHINE_WCEMIPSV2
        (0x0160, "mipsbe"),      // IMAGE_FILE_MACHINE_R3000BE
        (0x0266, "mips16"),      // IMAGE_FILE_MACHINE_MIPS16
        (0x0184, "alpha"),       // IMAGE_FILE_MACHINE_ALPHA
        (0x01a6, "sh4"),         // IMAGE_FILE_MACHINE_SH4
        (0x01f0, "ppc32"),       // IMAGE_FILE_MACHINE_POWERPC
        (0x0200, "ia64"),        // IMAGE_FILE_MACHINE_IA64
        (0x0520, "tricore"),     // IMAGE_FILE_MACHINE_TRICORE
        (0x6232, "loongarch32"), // IMAGE_FILE_MACHINE_LOONGARCH32
        (0x6264, "loongarch64"), // IMAGE_FILE_MACHINE_LOONGARCH64
    ];
    for &(machine, isa) in cases {
        let bytes = pe32_plus_with_machine(machine);
        let db = formats::load(&bytes, None)
            .unwrap_or_else(|e| panic!("machine 0x{machine:04x} should load: {e}"));
        assert_eq!(db.format, "pe", "machine 0x{machine:04x}");
        assert_eq!(db.isa, isa, "machine 0x{machine:04x}");
        assert!(
            !db.load_messages
                .iter()
                .any(|m| m.contains("unknown machine")),
            "machine 0x{machine:04x} reported unknown: {:?}",
            db.load_messages
        );
    }
}

#[test]
fn pe_unknown_machine_still_loads_as_x86_64_with_warning() {
    let bytes = pe32_plus_with_machine(0x9999);
    let db = formats::load(&bytes, None).expect("unknown machine still loads");
    assert_eq!(db.isa, "x86_64");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("unknown machine 0x9999")),
        "expected unknown-machine warning, got {:?}",
        db.load_messages
    );
}
