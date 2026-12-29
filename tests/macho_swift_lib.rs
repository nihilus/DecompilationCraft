//! Library test: synthetic thin 64-bit Mach-O (x86_64, little-endian)
//! with Swift 5 metadata sections. `__swift5_types` points at a class and
//! a struct context descriptor (relative offsets, parent module link,
//! names), their field descriptors in `__swift5_fieldmd` point at field
//! names in `__swift5_reflstr` and type names in `__swift5_typeref`, and
//! `__swift5_protos` points at a protocol descriptor. Also checks
//! malformed/truncated section data stays bounded and panic-free.

use decompilation_craft::formats::load;

const TEXT: u64 = 0x1_0000_0000;
const MODULE_OFF: usize = 0x1000;
const CLASS_OFF: usize = 0x1020;
const STRUCT_OFF: usize = 0x1060;
const PROTOCOL_OFF: usize = 0x1100;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn put_cstr(b: &mut [u8], off: usize, s: &str) {
    b[off..off + s.len()].copy_from_slice(s.as_bytes());
    b[off + s.len()] = 0;
}
/// Relative pointer stored at `field_off` targeting `target_off`; both
/// offsets are relative to `TEXT` (the file's only segment base).
fn put_rel(b: &mut [u8], field_off: usize, target_off: usize) {
    let delta = target_off as i64 - field_off as i64;
    put32(b, field_off, (delta as i32) as u32);
}
fn put_section_64(
    b: &mut [u8],
    off: usize,
    sectname: &str,
    segname: &str,
    addr: u64,
    size: u64,
    fileoff: u32,
) {
    b[off..off + sectname.len()].copy_from_slice(sectname.as_bytes());
    b[off + 16..off + 16 + segname.len()].copy_from_slice(segname.as_bytes());
    put64(b, off + 32, addr);
    put64(b, off + 40, size);
    put32(b, off + 48, fileoff);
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
    nsects: u32,
) -> usize {
    let cmdsize = 72 + 80 * nsects as usize;
    put32(b, off, 0x19); // LC_SEGMENT_64
    put32(b, off + 4, cmdsize as u32);
    b[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
    put64(b, off + 24, vmaddr);
    put64(b, off + 32, vmsize);
    put64(b, off + 40, fileoff);
    put64(b, off + 48, filesize);
    put32(b, off + 56, 7); // maxprot
    put32(b, off + 60, initprot);
    put32(b, off + 64, nsects);
    cmdsize
}

fn build_macho() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // User-facing names in __cstring.
    put_cstr(&mut b, 0x600, "MyApp");
    put_cstr(&mut b, 0x610, "Point");
    put_cstr(&mut b, 0x620, "Size");
    put_cstr(&mut b, 0x630, "Drawable");
    // Field type manglings in __swift5_typeref.
    put_cstr(&mut b, 0xC00, "6MyApp5PointC");
    put_cstr(&mut b, 0xC10, "Si");
    put_cstr(&mut b, 0xC14, "SS");
    put_cstr(&mut b, 0xC20, "6MyApp4SizeV");
    // Field names in __swift5_reflstr.
    put_cstr(&mut b, 0xD00, "x");
    put_cstr(&mut b, 0xD04, "label");
    put_cstr(&mut b, 0xD10, "width");

    // __swift5_types: two relative type metadata records (direct kind 0).
    put32(&mut b, 0x800, (CLASS_OFF - 0x800) as u32);
    put32(&mut b, 0x804, (STRUCT_OFF - 0x804) as u32);
    // __swift5_protos: one relative protocol record to the descriptor.
    put32(&mut b, 0x820, (PROTOCOL_OFF - 0x820) as u32);

    // Context descriptors in __constg_swiftt:
    // Module: flags kind 0, null parent, name @ +8.
    put32(&mut b, MODULE_OFF, 0);
    put32(&mut b, MODULE_OFF + 4, 0);
    put_rel(&mut b, MODULE_OFF + 8, 0x600);

    // Class Point: flags kind 16 (Class), parent module, name @ +8,
    // access function @ +12, fields descriptor @ +16, then class layout.
    put32(&mut b, CLASS_OFF, 16);
    put_rel(&mut b, CLASS_OFF + 4, MODULE_OFF);
    put_rel(&mut b, CLASS_OFF + 8, 0x610);
    put32(&mut b, CLASS_OFF + 12, 0);
    put_rel(&mut b, CLASS_OFF + 16, 0x900);
    put32(&mut b, CLASS_OFF + 20, 0);
    put32(&mut b, CLASS_OFF + 24, 0);
    put32(&mut b, CLASS_OFF + 28, 0);
    put32(&mut b, CLASS_OFF + 32, 0);
    put32(&mut b, CLASS_OFF + 36, 2);
    put32(&mut b, CLASS_OFF + 40, 0);

    // Struct Size: flags kind 17 (Struct), fields descriptor @ +16,
    // NumFields @ +20, FieldOffsetVectorOffset @ +24.
    put32(&mut b, STRUCT_OFF, 17);
    put_rel(&mut b, STRUCT_OFF + 4, MODULE_OFF);
    put_rel(&mut b, STRUCT_OFF + 8, 0x620);
    put32(&mut b, STRUCT_OFF + 12, 0);
    put_rel(&mut b, STRUCT_OFF + 16, 0x980);
    put32(&mut b, STRUCT_OFF + 20, 1);
    put32(&mut b, STRUCT_OFF + 24, 0);

    // Protocol Drawable: flags kind 3 (Protocol), parent module, name @ +8,
    // requirement counts @ +12/+16, associated type names @ +20.
    put32(&mut b, PROTOCOL_OFF, 3);
    put_rel(&mut b, PROTOCOL_OFF + 4, MODULE_OFF);
    put_rel(&mut b, PROTOCOL_OFF + 8, 0x630);
    put32(&mut b, PROTOCOL_OFF + 12, 0);
    put32(&mut b, PROTOCOL_OFF + 16, 1);
    put32(&mut b, PROTOCOL_OFF + 20, 0);

    // FieldDescriptor for Point at 0x900: mangled type @0, superclass @4,
    // Kind u16 @8, FieldRecordSize u16 @10, NumFields u32 @12, records @16.
    put_rel(&mut b, 0x900, 0xC00);
    put32(&mut b, 0x904, 0);
    put16(&mut b, 0x908, 1); // Class
    put16(&mut b, 0x90A, 12);
    put32(&mut b, 0x90C, 2);
    put32(&mut b, 0x910, 2); // flags (var)
    put_rel(&mut b, 0x914, 0xC10);
    put_rel(&mut b, 0x918, 0xD00);
    put32(&mut b, 0x91C, 2);
    put_rel(&mut b, 0x920, 0xC14);
    put_rel(&mut b, 0x924, 0xD04);

    // FieldDescriptor for Size at 0x980, one record.
    put_rel(&mut b, 0x980, 0xC20);
    put32(&mut b, 0x984, 0);
    put16(&mut b, 0x988, 0); // Struct
    put16(&mut b, 0x98A, 12);
    put32(&mut b, 0x98C, 1);
    put32(&mut b, 0x990, 2);
    put_rel(&mut b, 0x994, 0xC10);
    put_rel(&mut b, 0x998, 0xD10);

    let mut off = 32usize;
    let text_cmdsize = put_segment_64(&mut b, off, "__TEXT", TEXT, 0x2000, 0, 0x2000, 5, 8);
    let mut sec = off + 72;
    for (sectname, addr, size, fileoff) in [
        ("__text", TEXT + 0x400, 0x100u64, 0x400u32),
        ("__cstring", TEXT + 0x600, 0x100, 0x600),
        ("__swift5_types", TEXT + 0x800, 8, 0x800),
        ("__swift5_protos", TEXT + 0x820, 4, 0x820),
        ("__swift5_fieldmd", TEXT + 0x900, 0x100, 0x900),
        ("__swift5_typeref", TEXT + 0xC00, 0x100, 0xC00),
        ("__swift5_reflstr", TEXT + 0xD00, 0x100, 0xD00),
        ("__constg_swiftt", TEXT + 0x1000, 0x200, 0x1000),
    ] {
        put_section_64(&mut b, sec, sectname, "__TEXT", addr, size, fileoff);
        sec += 80;
    }
    off += text_cmdsize;
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 LE
    put32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut b, 8, 3);
    put32(&mut b, 12, 2); // MH_EXECUTE
    put32(&mut b, 16, 1); // ncmds
    put32(&mut b, 20, (off - 32) as u32); // sizeofcmds
    b
}

fn patch_section_size(b: &mut [u8], sectname: &str, new_size: u64) {
    let ncmds = get32(b, 16) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        let cmd = get32(b, off);
        let cmdsize = get32(b, off + 4) as usize;
        if cmd == 0x19 {
            let nsects = get32(b, off + 64) as usize;
            for i in 0..nsects {
                let sec = off + 72 + i * 80;
                let name = std::str::from_utf8(&b[sec..sec + 16])
                    .unwrap()
                    .trim_end_matches('\0')
                    .to_string();
                if name == sectname {
                    put64(b, sec + 40, new_size);
                    return;
                }
            }
        }
        if cmdsize == 0 {
            break;
        }
        off += cmdsize;
    }
    panic!("section {sectname} not found");
}

#[test]
fn swift_metadata_types_protocols_and_fields() {
    let db = load(&build_macho(), None).expect("synthetic Mach-O should load");
    assert_eq!(db.format, "macho");
    assert!(
        db.load_messages.iter().any(|m| {
            m.contains(
                "[Swift] 2 type(s) recovered (1 class(es), 1 struct(s), 0 enum(s), 3 field(s))",
            ) && m.contains("field byte offsets not decoded")
        }),
        "expected Swift type summary, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages.iter().any(|m| {
            m.contains(
                "[Swift] 1 protocol(s) recovered: MyApp.Drawable (1 requirement(s), 0 signature requirement(s))",
            )
        }),
        "expected Swift protocol summary, got {:?}",
        db.load_messages
    );
    for (addr, name) in [
        (TEXT + CLASS_OFF as u64, "MyApp.Point"),
        (TEXT + STRUCT_OFF as u64, "MyApp.Size"),
        (TEXT + PROTOCOL_OFF as u64, "MyApp.Drawable"),
    ] {
        assert!(
            db.data_symbols.contains(&(addr, name.to_string())),
            "expected {name} at {addr:#x} in data_symbols, got {:?}",
            db.data_symbols
        );
    }
    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "MyApp.Point")
        .unwrap_or_else(|| panic!("expected MyApp.Point in {:?}", db.local_types));
    assert_eq!(point.size, 0);
    assert_eq!(
        point.fields,
        vec![
            ("Int".to_string(), "x".to_string(), 0),
            ("String".to_string(), "label".to_string(), 0),
        ]
    );
    let size = db
        .local_types
        .iter()
        .find(|t| t.name == "MyApp.Size")
        .unwrap_or_else(|| panic!("expected MyApp.Size in {:?}", db.local_types));
    assert_eq!(
        size.fields,
        vec![("Int".to_string(), "width".to_string(), 0)]
    );
}

#[test]
fn swift_malformed_section_sizes_are_reported_without_parsing() {
    let mut b = build_macho();
    patch_section_size(&mut b, "__swift5_types", 3);
    patch_section_size(&mut b, "__swift5_protos", 3);
    let db = load(&b, None).expect("synthetic Mach-O should load");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("__swift5_types size 3 is not a multiple of 4")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("__swift5_protos size 3 is not a multiple of 4")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[Swift] 0 type(s) recovered")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[Swift] 0 protocol(s) recovered")),
        "{:?}",
        db.load_messages
    );
    assert!(db.local_types.is_empty(), "{:?}", db.local_types);
}

#[test]
fn swift_wild_relative_offsets_are_skipped() {
    let mut b = build_macho();
    put32(&mut b, 0x800, 0x8000_0001); // indirect kind with wild offset
    put32(&mut b, 0x804, 0x7fff_fffc); // direct wild offset
    put32(&mut b, 0x820, 0xffff_fff0); // protocol offset lands in a gap
    let db = load(&b, None).expect("synthetic Mach-O should load");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[Swift] 0 type(s) recovered") && m.contains("malformed")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[Swift] 0 protocol(s) recovered")),
        "{:?}",
        db.load_messages
    );
    assert!(db.local_types.is_empty(), "{:?}", db.local_types);
}

#[test]
fn swift_bad_field_record_size_is_ignored() {
    let mut b = build_macho();
    put16(&mut b, 0x90A, 16); // FieldRecordSize != 12
    put32(&mut b, 0x90C, 0xffff_ffff); // huge NumFields
    let db = load(&b, None).expect("synthetic Mach-O should load");
    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "MyApp.Point")
        .unwrap_or_else(|| panic!("expected MyApp.Point in {:?}", db.local_types));
    assert!(point.fields.is_empty(), "{:?}", point.fields);
    let size = db
        .local_types
        .iter()
        .find(|t| t.name == "MyApp.Size")
        .unwrap();
    assert_eq!(size.fields.len(), 1);
}

#[test]
fn swift_huge_field_count_is_capped() {
    let mut b = build_macho();
    put32(&mut b, 0x90C, 0xffff_ffff);
    let db = load(&b, None).expect("synthetic Mach-O should load");
    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "MyApp.Point")
        .unwrap_or_else(|| panic!("expected MyApp.Point in {:?}", db.local_types));
    assert_eq!(point.fields.len(), 2, "{:?}", point.fields);
}
