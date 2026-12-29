//! Library test: BigObj COFF objects and archive import-object
//! members load through `decompilation_craft::formats::load`.
//!
//! BigObj layout (`ANON_OBJECT_HEADER_BIGOBJ`, PE/COFF spec): Sig1=0,
//! Sig2=0xFFFF, Version>=2, Machine, TimeDateStamp, the 16-byte
//! ClassID GUID {D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8} stored as
//! C7 A1 BA D1 EE BA A9 4B AF 20 FA F6 6A A4 DC B8, then SizeOfData,
//! Flags, MetaDataSize, MetaDataOffset, and u32 NumberOfSections /
//! PointerToSymbolTable / NumberOfSymbols at offsets 44/48/52
//! (56-byte header, no optional header). Section headers are the
//! usual 40 bytes; symbol records are 20 bytes with a 32-bit
//! SectionNumber at offset 12 (Type/StorageClass/NumAux at 16/18/19).
//! The ClassID GUID - not Version, which overlaps import objects at
//! 2 - is what distinguishes BigObj from an import object.
//!
//! Import objects (`IMPORT_OBJECT_HEADER`, 20 bytes): Sig1=0,
//! Sig2=0xFFFF, Version, Machine, TimeDateStamp, SizeOfData,
//! Ordinal/Hint, TypeInfo (type bits 0..2, name-type bits 2..5),
//! followed by the symbol-name and DLL-name C strings.

use decompilation_craft::formats::load;

const CODE: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
const BIGOBJ_CLASS_ID: [u8; 16] = [
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
];

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Synthetic BigObj: one `.text` section holding `CODE`, a function
/// symbol whose long name lives in the string table, and one
/// section-less external symbol recorded as an import.
fn bigobj_coff() -> Vec<u8> {
    let header_len = 56usize;
    let sec_off = header_len;
    let data_off = sec_off + 40;
    let sym_off = data_off + CODE.len();
    let sym_size = 20usize;
    let long_name = b"bigfunc_long_name\0";
    let strtab_off = sym_off + 2 * sym_size;
    let strtab_size = 4 + long_name.len();
    let mut b = vec![0u8; strtab_off + strtab_size];

    // ANON_OBJECT_HEADER_BIGOBJ.
    put_u16(&mut b, 0, 0x0000); // Sig1 = IMAGE_FILE_MACHINE_UNKNOWN
    put_u16(&mut b, 2, 0xFFFF); // Sig2
    put_u16(&mut b, 4, 2); // Version
    put_u16(&mut b, 6, 0x8664); // Machine: AMD64
    b[12..28].copy_from_slice(&BIGOBJ_CLASS_ID);
    put_u32(&mut b, 44, 1); // NumberOfSections (u32)
    put_u32(&mut b, 48, sym_off as u32); // PointerToSymbolTable
    put_u32(&mut b, 52, 2); // NumberOfSymbols (u32)

    // Section header (.text), as in classic COFF.
    b[sec_off..sec_off + 8].copy_from_slice(b".text\0\0\0");
    put_u32(&mut b, sec_off + 8, CODE.len() as u32); // VirtualSize
    put_u32(&mut b, sec_off + 16, CODE.len() as u32); // SizeOfRawData
    put_u32(&mut b, sec_off + 20, data_off as u32); // PointerToRawData
    put_u32(&mut b, sec_off + 36, 0x20); // Characteristics: code
    b[data_off..data_off + CODE.len()].copy_from_slice(&CODE);

    // Symbol 0: function in section 1, name via the string table.
    let s0 = sym_off;
    put_u32(&mut b, s0, 0); // zero name prefix -> string-table offset
    put_u32(&mut b, s0 + 4, 4); // offset just past the size field
    put_u32(&mut b, s0 + 8, 0); // Value
    put_u32(&mut b, s0 + 12, 1); // SectionNumber (32-bit in BigObj)
    put_u16(&mut b, s0 + 16, 0x20); // Type: function
    b[s0 + 18] = 2; // StorageClass: external

    // Symbol 1: external with no section -> import, short name.
    let s1 = sym_off + sym_size;
    b[s1..s1 + 8].copy_from_slice(b"extfunc\0");
    put_u32(&mut b, s1 + 12, 0); // SectionNumber: undefined/external
    put_u16(&mut b, s1 + 16, 0x20);
    b[s1 + 18] = 2;

    // String table: u32 total size, then the long name at offset 4.
    put_u32(&mut b, strtab_off, strtab_size as u32);
    b[strtab_off + 4..strtab_off + 4 + long_name.len()].copy_from_slice(long_name);
    b
}

/// Synthetic import object: `IMPORT_OBJECT_HEADER` plus the
/// symbol-name and DLL-name C strings it describes.
fn import_object(sym: &str, dll: &str, version: u16) -> Vec<u8> {
    let mut body = sym.as_bytes().to_vec();
    body.push(0);
    body.extend_from_slice(dll.as_bytes());
    body.push(0);
    let mut b = vec![0u8; 20 + body.len()];
    put_u16(&mut b, 0, 0x0000); // Sig1
    put_u16(&mut b, 2, 0xFFFF); // Sig2
    put_u16(&mut b, 4, version);
    put_u16(&mut b, 6, 0x8664); // Machine: AMD64
    put_u32(&mut b, 12, body.len() as u32); // SizeOfData
    put_u16(&mut b, 16, 0); // Ordinal/Hint
    put_u16(&mut b, 18, 1 << 2); // Type=code, NameType=NAME (1)
    b[20..].copy_from_slice(&body);
    b
}

/// One `ar` member: 60-byte header plus `data`, padded to even length.
fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(60);
    header.extend_from_slice(name.as_bytes());
    header.resize(16, b' ');
    header.extend(format!("{:<12}", 0u32).as_bytes());
    header.extend(format!("{:<6}", 0u32).as_bytes());
    header.extend(format!("{:<6}", 0u32).as_bytes());
    header.extend(format!("{:<8}", "100644").as_bytes());
    header.extend(format!("{:<10}", data.len()).as_bytes());
    header.extend(b"`\n");
    assert_eq!(header.len(), 60);
    let mut out = header;
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn archive_with(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    out.extend(ar_member(name, data));
    out
}

#[test]
fn bigobj_loads_sections_symbols_and_string_table() {
    let bytes = bigobj_coff();
    assert_eq!(&bytes[0..4], b"\x00\x00\xff\xff");
    assert_eq!(&bytes[12..28], &BIGOBJ_CLASS_ID);

    let db = load(&bytes, Some("big.o".into())).expect("bigobj should load");
    assert_eq!(db.format, "coff");
    assert_eq!(db.isa, "x86_64");
    assert!(
        db.segments.iter().any(|s| s.name == ".text"),
        "expected a .text segment, got {:?}",
        db.segments.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
    assert!(
        db.functions.iter().any(|f| f.name == "bigfunc_long_name"),
        "expected the string-table-named function, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.imports.iter().any(|i| i.name == "extfunc"),
        "expected the external symbol as an import, got {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("bigobj")),
        "expected a bigobj load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn archive_import_object_member_records_import() {
    let member = import_object("CreateFileA", "kernel32.dll", 0);
    let bytes = archive_with("CreateFileA/", &member);

    let db = load(&bytes, Some("kernel32.lib".into())).expect("archive should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.imports.iter().any(|i| i.name == "CreateFileA"),
        "expected a CreateFileA import, got {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("kernel32.dll!CreateFileA") && m.contains("import-object")),
        "expected a kernel32.dll!CreateFileA import-object message, got {:?}",
        db.load_messages
    );
    assert!(db.functions.is_empty());
}

/// Version 2 is where the import-object and BigObj version ranges
/// overlap; the ClassID GUID (absent here) must still decide for
/// import object, so a v2 import member is not routed to COFF.
#[test]
fn version2_import_object_is_not_bigobj() {
    let member = import_object("CreateFileA", "kernel32.dll", 2);
    let bytes = archive_with("CreateFileA/", &member);

    let db = load(&bytes, Some("kernel32.lib".into())).expect("archive should load");
    assert!(
        db.imports.iter().any(|i| i.name == "CreateFileA"),
        "expected a CreateFileA import, got {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert!(db.functions.is_empty());
}

/// A BigObj member inside an archive loads as a COFF object (with
/// member-prefixed names), not as an import object.
#[test]
fn archive_bigobj_member_loads_as_coff() {
    let bytes = archive_with("big.o/", &bigobj_coff());

    let db = load(&bytes, Some("big.lib".into())).expect("archive should load");
    assert_eq!(db.format, "archive");
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "big.o::bigfunc_long_name"),
        "expected merged big.o::bigfunc_long_name, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        db.segments.iter().any(|s| s.name == "big.o:.text"),
        "expected merged big.o:.text segment, got {:?}",
        db.segments.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
}

#[test]
fn free_pascal_string_signature_names_compiler() {
    // The string-table long name doubles as a distinctive runtime
    // string in the object bytes: with no banner/symbol signal, the
    // shared string-signature pass names Free Pascal.
    let mut bytes = bigobj_coff();
    let needle = b"bigfunc_long_name";
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("long name present");
    bytes[at..at + needle.len()].copy_from_slice(b"Free Pascal 3.2.2");
    let db = load(&bytes, Some("big.o".into())).expect("bigobj should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("Free Pascal (inferred)"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[COFF] compiler from string signature: Free Pascal (inferred)"),
        "expected string-signature load message, got {:?}",
        db.load_messages
    );
}
