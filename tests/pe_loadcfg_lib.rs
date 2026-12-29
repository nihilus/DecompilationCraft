//! Library test: a hand-built minimal PE32 loads through
//! `decompilation_craft::formats::load` and its load configuration
//! (directory 10) surfaces two SafeSEH handlers and the GuardCF
//! check/table entries as `data_symbols` (with a SafeSEH count load
//! message), while its bound-import directory (11) yields the DLL
//! name as a load message. A second case pins the struct-size gate:
//! truncating the load-config `Size` field to the end of the SEH
//! pair drops the CFG fields even though their bytes are present.
//! A PE32+ case covers forwarded exports: an export whose function
//! RVA points inside the export directory at a "DLL.Func" string is
//! annotated, not swept as a bogus function.
//!
//! The PE32 builder follows `tests/pe_imports_lib.rs`, adjusted for
//! PE32: `ImageBase` (u32) at `opt + 28`, `NumberOfRvaAndSizes` at
//! `opt + 92`, data directories at `opt + 96` (8 bytes each), and a
//! 224-byte optional header (96 + 16 * 8).
//!
//! Load-config layouts used (`IMAGE_LOAD_CONFIG_DIRECTORY32`):
//! `Size` at +0, `SEHandlerTable` (VA) at +64, `SEHandlerCount` at
//! +68, `GuardCFCheckFunction` (VA) at +72, `GuardCFCheckDispatch`
//! at +76, `GuardCFFunctionTable` (VA) at +80, `GuardCFFunctionCount`
//! at +84, `GuardFlags` at +88 (struct end +92). The handler and
//! GuardCF tables hold VAs.

use decompilation_craft::formats;

/// `e_lfanew` value written at `0x3C`; the `PE\0\0` signature lives here.
const PE_OFF: usize = 0x80;
/// COFF header: `pe + 4` (20 bytes).
const COFF_OFF: usize = PE_OFF + 4;
/// Optional header: `coff + 20`.
const OPT_OFF: usize = COFF_OFF + 20;
const IMAGE_BASE32: u64 = 0x0040_0000;
/// PE32 optional header size with 16 directories: 96 + 16 * 8.
const OPT32_SIZE: u16 = 224;
/// PE32+ optional header size with 16 directories: 112 + 16 * 8.
const OPT64_SIZE: u16 = 240;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x200;

/// First section header for a PE32 optional header.
const SEC32_OFF: usize = OPT_OFF + OPT32_SIZE as usize;
/// First section header for a PE32+ optional header.
const SEC64_OFF: usize = OPT_OFF + OPT64_SIZE as usize;

// PE32 load-config fixture offsets (section-relative).
const LC_OFF: u32 = 0x00; // IMAGE_LOAD_CONFIG_DIRECTORY32 prefix (92 B)
const SEH_TABLE_OFF: u32 = 0x80; // u32 handler VA array, 2 entries
const CFG_TABLE_OFF: u32 = 0x90; // u32 GuardCF function VA array, 2 entries
const BOUND_OFF: u32 = 0x100; // bound descriptor (8 B) + zero terminator
const BOUND_NAME_OFF: u32 = BOUND_OFF + 0x20; // "kernel32.dll\0"
const HANDLER1_OFF: u32 = 0x140;
const HANDLER2_OFF: u32 = 0x150;
const CHECK_OFF: u32 = 0x160;
const DISPATCH_OFF: u32 = 0x170;
const CFGFUNC1_OFF: u32 = 0x180;
const CFGFUNC2_OFF: u32 = 0x190;

// PE32+ forwarded-export fixture offsets (section-relative).
const EXP_OFF: u32 = 0x00; // IMAGE_EXPORT_DIRECTORY (40 B)
const FUNCS_OFF: u32 = 0x40; // u32 function RVA array, 1 entry (the forwarder)
const NAMES_OFF: u32 = 0x50; // u32 name RVA array, 1 entry
const ORD_OFF: u32 = 0x60; // u16 ordinal array, 1 entry
const EXP_NAME_OFF: u32 = 0x70; // "ForwardedFunc\0"
const FWD_OFF: u32 = 0x80; // "NTDLL.RtlFoo\0"
const IMAGE_BASE64: u64 = 0x1_4000_0000;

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

fn va32_of(section_off: u32) -> u64 {
    IMAGE_BASE32 + u64::from(rva_of(section_off))
}

fn va64_of(section_off: u32) -> u64 {
    IMAGE_BASE64 + u64::from(rva_of(section_off))
}

fn put_dir32(b: &mut [u8], idx: usize, section_off: u32, size: u32) {
    let at = OPT_OFF + 96 + idx * 8;
    put_u32(b, at, rva_of(section_off));
    put_u32(b, at + 4, size);
}

fn put_dir64(b: &mut [u8], idx: usize, section_off: u32, size: u32) {
    let at = OPT_OFF + 112 + idx * 8;
    put_u32(b, at, rva_of(section_off));
    put_u32(b, at + 4, size);
}

/// Minimal PE32: MZ + `PE\0\0` + COFF (1 section, machine i386) +
/// PE32 optional header (load-configuration directory 10 and
/// bound-import directory 11 set) + one read-only `.rdata` section.
/// `struct_size` is written to the load-config `Size` field (+0) and
/// `dir_size` to the directory entry; the table bytes are always
/// present in the file, so a truncated size exercises the gate.
fn pe32_with_load_config(struct_size: u32, dir_size: u32) -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF header at `coff`: machine, section count, optional-header size.
    put_u16(&mut b, COFF_OFF, 0x014c); // I386
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT32_SIZE);

    // Optional header (PE32) at `opt`.
    put_u16(&mut b, OPT_OFF, 0x10b); // PE32 magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u32(&mut b, OPT_OFF + 28, IMAGE_BASE32 as u32); // ImageBase
    put_u32(&mut b, OPT_OFF + 92, 16); // NumberOfRvaAndSizes
    put_dir32(&mut b, 10, LC_OFF, dir_size); // load configuration
    put_dir32(&mut b, 11, BOUND_OFF, 0x30); // bound imports

    // Section header at `opt + OPT32_SIZE`: `.rdata`, read-only data.
    put(&mut b, SEC32_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC32_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC32_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC32_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC32_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC32_OFF + 36, 0x4000_0040); // initialized data | read

    // Load configuration at `LC_OFF`.
    let lc = file_off(LC_OFF);
    put_u32(&mut b, lc, struct_size); // Size (+0)
    put_u32(&mut b, lc + 64, va32_of(SEH_TABLE_OFF) as u32); // SEHandlerTable
    put_u32(&mut b, lc + 68, 2); // SEHandlerCount
    put_u32(&mut b, lc + 72, va32_of(CHECK_OFF) as u32); // GuardCFCheckFunction
    put_u32(&mut b, lc + 76, va32_of(DISPATCH_OFF) as u32); // GuardCFCheckDispatch
    put_u32(&mut b, lc + 80, va32_of(CFG_TABLE_OFF) as u32); // GuardCFFunctionTable
    put_u32(&mut b, lc + 84, 2); // GuardCFFunctionCount
    put_u32(&mut b, lc + 88, 0x5); // GuardFlags

    // SafeSEH handler table: two handler VAs.
    put_u32(
        &mut b,
        file_off(SEH_TABLE_OFF),
        va32_of(HANDLER1_OFF) as u32,
    );
    put_u32(
        &mut b,
        file_off(SEH_TABLE_OFF) + 4,
        va32_of(HANDLER2_OFF) as u32,
    );

    // GuardCF function table: two function VAs.
    put_u32(
        &mut b,
        file_off(CFG_TABLE_OFF),
        va32_of(CFGFUNC1_OFF) as u32,
    );
    put_u32(
        &mut b,
        file_off(CFG_TABLE_OFF) + 4,
        va32_of(CFGFUNC2_OFF) as u32,
    );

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

/// Minimal PE32+: MZ + `PE\0\0` + COFF (1 section, machine AMD64) +
/// PE32+ optional header (export directory 0 set, covering the
/// forwarder string) + one read-only `.rdata` section. The single
/// export `ForwardedFunc` forwards to `NTDLL.RtlFoo`.
fn pe32_plus_with_forwarded_export() -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF header at `coff`: machine, section count, optional-header size.
    put_u16(&mut b, COFF_OFF, 0x8664); // AMD64
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT64_SIZE);

    // Optional header (PE32+) at `opt`.
    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE64);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes
    // Export directory size spans EXP_OFF..FWD_OFF + len("NTDLL.RtlFoo\0").
    put_dir64(&mut b, 0, EXP_OFF, 0x90);

    // Section header at `opt + OPT64_SIZE`: `.rdata`, read-only data.
    put(&mut b, SEC64_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC64_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC64_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC64_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC64_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC64_OFF + 36, 0x4000_0040); // initialized data | read

    // Export directory: only the fields the loader walks are set.
    let exp = file_off(EXP_OFF);
    put_u32(&mut b, exp + 16, 1); // NumberOfNames
    put_u32(&mut b, exp + 20, 1); // NumberOfFunctions
    put_u32(&mut b, exp + 28, rva_of(FUNCS_OFF)); // AddressOfFunctions
    put_u32(&mut b, exp + 32, rva_of(NAMES_OFF)); // AddressOfNames
    put_u32(&mut b, exp + 36, rva_of(ORD_OFF)); // AddressOfNameOrdinals

    // The one "function" RVA points at the forwarder string inside
    // the export directory range, not at code.
    put_u32(&mut b, file_off(FUNCS_OFF), rva_of(FWD_OFF));
    put_u32(&mut b, file_off(NAMES_OFF), rva_of(EXP_NAME_OFF));
    put_u16(&mut b, file_off(ORD_OFF), 0);
    put(&mut b, file_off(EXP_NAME_OFF), b"ForwardedFunc\0");
    put(&mut b, file_off(FWD_OFF), b"NTDLL.RtlFoo\0");

    b
}

#[test]
fn pe32_load_config_safe_seh_cfg_and_bound_import() {
    // Struct Size 92 covers through GuardFlags (+88..+92).
    let bytes = pe32_with_load_config(92, 92);
    let db = formats::load(&bytes, None).expect("minimal PE32 should load");
    assert_eq!(db.format, "pe");

    for off in [HANDLER1_OFF, HANDLER2_OFF] {
        let addr = va32_of(off);
        assert!(
            db.data_symbols
                .contains(&(addr, format!("se_handler_{addr:X}"))),
            "expected se_handler symbol at {addr:X}, got {:?}",
            db.data_symbols
        );
    }
    let check_addr = va32_of(CHECK_OFF);
    assert!(
        db.data_symbols
            .contains(&(check_addr, format!("guard_cf_check_{check_addr:X}"))),
        "expected guard_cf_check symbol, got {:?}",
        db.data_symbols
    );
    for off in [CFGFUNC1_OFF, CFGFUNC2_OFF] {
        let addr = va32_of(off);
        assert!(
            db.data_symbols
                .contains(&(addr, format!("guard_cf_function_{addr:X}"))),
            "expected guard_cf_function symbol at {addr:X}, got {:?}",
            db.data_symbols
        );
    }
    // GuardCFCheckDispatch (+76) is not surfaced as a symbol.
    assert!(
        !db.data_symbols
            .iter()
            .any(|(a, _)| *a == va32_of(DISPATCH_OFF)),
        "dispatch pointer must not become a symbol, got {:?}",
        db.data_symbols
    );

    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("SafeSEH") && m.contains('2')),
        "expected a SafeSEH count message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("CFG")),
        "expected a CFG message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("bound import") && m.contains("kernel32.dll")),
        "expected a bound-import message for kernel32.dll, got {:?}",
        db.load_messages
    );
}

#[test]
fn pe32_load_config_size_gates_cfg_fields() {
    // Struct Size 72 ends at SEHandlerCount (+68..+72): the SEH pair
    // is present, the GuardCF fields are not, even though the
    // directory entry still says 92 and the bytes are in the file.
    let bytes = pe32_with_load_config(72, 92);
    let db = formats::load(&bytes, None).expect("minimal PE32 should load");
    assert_eq!(db.format, "pe");

    let handler_addr = va32_of(HANDLER1_OFF);
    assert!(
        db.data_symbols
            .contains(&(handler_addr, format!("se_handler_{handler_addr:X}"))),
        "expected the SafeSEH symbols to survive the gate, got {:?}",
        db.data_symbols
    );
    assert!(
        !db.data_symbols
            .iter()
            .any(|(_, n)| n.starts_with("guard_cf")),
        "truncated struct Size must gate out GuardCF symbols, got {:?}",
        db.data_symbols
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("SafeSEH")),
        "expected a SafeSEH message, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages.iter().any(|m| m.contains("CFG")),
        "truncated struct Size must gate out the CFG message, got {:?}",
        db.load_messages
    );
}

#[test]
fn pe32_plus_forwarded_export_is_not_a_function() {
    let bytes = pe32_plus_with_forwarded_export();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");

    let fwd_addr = va64_of(FWD_OFF);
    assert!(
        !db.functions.iter().any(|f| f.addr == fwd_addr),
        "forwarder string must not become a function, got {:?}",
        db.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
    );
    assert!(
        !db.functions.iter().any(|f| f.name == "ForwardedFunc"),
        "forwarded export must not become a named function, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("forwarded export")
                && m.contains("ForwardedFunc")
                && m.contains("NTDLL.RtlFoo")),
        "expected a forwarded-export message, got {:?}",
        db.load_messages
    );
    assert!(
        db.data_symbols
            .contains(&(fwd_addr, "ForwardedFunc".to_string())),
        "expected a data symbol for the forwarder string, got {:?}",
        db.data_symbols
    );
}
