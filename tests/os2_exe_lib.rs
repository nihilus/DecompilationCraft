//! Synthetic OS/2 and Windows executable loader tests (NE first, LX/LE
//! additions below) through `decompilation_craft::formats::load`.
//!
//! NE fixture layout (`synthetic_ne`): MZ header with `e_lfanew` 0x80,
//! NE header at 0x80 with a 16-byte alignment shift (4), two segments,
//! resident/non-resident names, a two-entry module-reference table,
//! imported names, fixed and movable entry-table bundles, three segment
//! relocation records (internal additive offset, import by ordinal,
//! import by name), and a Windows-format resource table. Hostile/truncated
//! cases only assert no panic and bounded/clamped results.

use decompilation_craft::formats::{BinaryFormat, load};

const NE_OFF: usize = 0x80;
const MZ_STUB_END: usize = 0x40;
const FILE_SIZE: usize = 0x800;
const SEG_TABLE_OFF: usize = 0xc0;
const SEG0_DATA_OFF: usize = 0x200;
const SEG1_DATA_OFF: usize = 0x300;
const ENTRY_TABLE_OFF: usize = 0x400;
const RES_TABLE_OFF: usize = 0x480;
const RESIDENT_NAMES_OFF: usize = 0x500;
const MODTAB_OFF: usize = 0x560;
const IMPTAB_OFF: usize = 0x580;
const NONRES_OFF: usize = 0x600;
const SEG_LEN: usize = 16;
const ENTRY_TABLE_LEN: usize = 14;
const IMPTAB_DOSEXIT_OFF: usize = 17;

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

fn put_pascal_name(buf: &mut [u8], off: usize, name: &str, ordinal: u16) -> usize {
    put(buf, off, &[name.len() as u8]);
    put(buf, off + 1, name.as_bytes());
    put_u16(buf, off + 1 + name.len(), ordinal);
    off + 1 + name.len() + 2
}

fn synthetic_ne(exetyp: u8) -> Vec<u8> {
    let os2 = exetyp == 1;
    let mut b = vec![0u8; FILE_SIZE];
    put(&mut b, 0, b"MZ");
    put_u16(&mut b, 0x08, (MZ_STUB_END / 16) as u16);
    put_u32(&mut b, 0x3c, NE_OFF as u32);
    put(&mut b, MZ_STUB_END, &[0xb8, 0x00, 0x4c, 0xcd, 0x21]);

    put(&mut b, NE_OFF, b"NE");
    put_u16(&mut b, NE_OFF + 0x04, (ENTRY_TABLE_OFF - NE_OFF) as u16);
    put_u16(&mut b, NE_OFF + 0x06, ENTRY_TABLE_LEN as u16);
    put_u16(&mut b, NE_OFF + 0x0c, 0x0b02); // program, multiple data, PM API, self-load
    put_u16(&mut b, NE_OFF + 0x0e, 2); // automatic data segment
    put_u16(&mut b, NE_OFF + 0x10, 0x0100); // heap
    put_u16(&mut b, NE_OFF + 0x12, 0x0800); // stack
    put_u16(&mut b, NE_OFF + 0x14, 4); // entry IP
    put_u16(&mut b, NE_OFF + 0x16, 2); // entry CS (segment 2)
    put_u16(&mut b, NE_OFF + 0x18, 0x0010); // SP
    put_u16(&mut b, NE_OFF + 0x1a, 2); // SS (segment 2)
    put_u16(&mut b, NE_OFF + 0x1c, 2); // segment count
    put_u16(&mut b, NE_OFF + 0x1e, 2); // module reference count
    put_u16(&mut b, NE_OFF + 0x20, 64); // non-resident table bound (either description fits)
    put_u16(&mut b, NE_OFF + 0x22, (SEG_TABLE_OFF - NE_OFF) as u16);
    put_u16(&mut b, NE_OFF + 0x24, (RES_TABLE_OFF - NE_OFF) as u16);
    put_u16(&mut b, NE_OFF + 0x26, (RESIDENT_NAMES_OFF - NE_OFF) as u16);
    put_u16(&mut b, NE_OFF + 0x28, (MODTAB_OFF - NE_OFF) as u16);
    put_u16(&mut b, NE_OFF + 0x2a, (IMPTAB_OFF - NE_OFF) as u16);
    put_u32(&mut b, NE_OFF + 0x2c, NONRES_OFF as u32);
    put_u16(&mut b, NE_OFF + 0x30, 2); // movable entries
    put_u16(&mut b, NE_OFF + 0x32, 4); // sector alignment shift 4 (16 bytes)
    put_u16(&mut b, NE_OFF + 0x34, 0); // no OS/2 resource segments
    b[NE_OFF + 0x36] = exetyp;
    put_u16(&mut b, NE_OFF + 0x3e, 0x0300); // expected Windows 3.00

    // Segment table: segment 1 code at sector 0x20 with relocations,
    // segment 2 data at sector 0x30 without.
    put_u16(&mut b, SEG_TABLE_OFF, (SEG0_DATA_OFF / 16) as u16);
    put_u16(&mut b, SEG_TABLE_OFF + 2, SEG_LEN as u16);
    put_u16(&mut b, SEG_TABLE_OFF + 4, 0x0100); // code + relocation info
    put_u16(&mut b, SEG_TABLE_OFF + 6, SEG_LEN as u16);
    put_u16(&mut b, SEG_TABLE_OFF + 8, (SEG1_DATA_OFF / 16) as u16);
    put_u16(&mut b, SEG_TABLE_OFF + 10, 8);
    put_u16(&mut b, SEG_TABLE_OFF + 12, 0x0000); // code (EXPORT2 target)
    put_u16(&mut b, SEG_TABLE_OFF + 14, 8);

    b[SEG0_DATA_OFF..SEG0_DATA_OFF + SEG_LEN].fill(0x90);
    put_u16(&mut b, SEG0_DATA_OFF + 4, 0x1000); // additive base value
    b[SEG1_DATA_OFF..SEG1_DATA_OFF + 8].fill(0xcc);

    // Relocations directly after segment 1 data.
    let rel = SEG0_DATA_OFF + SEG_LEN;
    put_u16(&mut b, rel, 3);
    // 1: internal, additive, 16-bit offset at +4, target seg 2 +0x20.
    put(&mut b, rel + 2, &[0x05, 0x04]);
    put_u16(&mut b, rel + 4, 4);
    put(&mut b, rel + 6, &[0x02, 0x00]);
    put_u16(&mut b, rel + 8, 0x0020);
    // 2: import by ordinal, KERNEL.42, at +6.
    put(&mut b, rel + 10, &[0x05, 0x01]);
    put_u16(&mut b, rel + 12, 6);
    put_u16(&mut b, rel + 14, 1);
    put_u16(&mut b, rel + 16, 42);
    // 3: import by name, DOSCALLS!DosExit, at +8.
    put(&mut b, rel + 18, &[0x05, 0x02]);
    put_u16(&mut b, rel + 20, 8);
    put_u16(&mut b, rel + 22, 2);
    put_u16(&mut b, rel + 24, IMPTAB_DOSEXIT_OFF as u16);

    // Entry table: ordinal 1 fixed in segment 1 at 0, ordinal 2 movable
    // in segment 2 at offset 2.
    let mut e = ENTRY_TABLE_OFF;
    put(&mut b, e, &[1, 1, 0x01]);
    put_u16(&mut b, e + 3, 0x0000);
    e += 5;
    put(&mut b, e, &[1, 0xff, 0x01, 0xcd, 0x3f, 0x02]);
    put_u16(&mut b, e + 6, 0x0002);
    e += 8;
    b[e] = 0;

    // Windows resource table: 2 types (Icon 3 and String 6), one each.
    let mut r = RES_TABLE_OFF;
    put_u16(&mut b, r, 4); // shift 4
    r += 2;
    put_u16(&mut b, r, 0x8003);
    put_u16(&mut b, r + 2, 1);
    put_u32(&mut b, r + 4, 0);
    put_u16(&mut b, r + 8, 0x20);
    put_u16(&mut b, r + 10, 1);
    put_u16(&mut b, r + 12, 0x1030);
    put_u16(&mut b, r + 14, 0x8001);
    r += 8 + 12;
    put_u16(&mut b, r, 0x8006);
    put_u16(&mut b, r + 2, 1);
    put_u32(&mut b, r + 4, 0);
    put_u16(&mut b, r + 8, 0x21);
    put_u16(&mut b, r + 10, 2);
    put_u16(&mut b, r + 12, 0x0030);
    put_u16(&mut b, r + 14, 0x8002);
    r += 8 + 12;
    put_u16(&mut b, r, 0);

    // Resident names: module name then two exports.
    let mut p = RESIDENT_NAMES_OFF;
    p = put_pascal_name(&mut b, p, if os2 { "OS2MOD" } else { "WINMOD" }, 0);
    p = put_pascal_name(&mut b, p, "STARTUP", 1);
    p = put_pascal_name(&mut b, p, "EXPORT2", 2);
    b[p] = 0;

    // Non-resident name table: description then one additional export name.
    let mut q = NONRES_OFF;
    let desc = if os2 {
        "OS/2 test module"
    } else {
        "Windows test module"
    };
    q = put_pascal_name(&mut b, q, desc, 0);
    q = put_pascal_name(&mut b, q, "NONRES", 1);
    b[q] = 0;

    // Module reference table entries point into the imported-name table.
    put_u16(&mut b, MODTAB_OFF, 1);
    put_u16(&mut b, MODTAB_OFF + 2, 8);
    put(&mut b, IMPTAB_OFF, &[0]); // offset 0: empty sentinel
    put(&mut b, IMPTAB_OFF + 1, &[6]);
    put(&mut b, IMPTAB_OFF + 2, b"KERNEL");
    put(&mut b, IMPTAB_OFF + 8, &[8]);
    put(&mut b, IMPTAB_OFF + 9, b"DOSCALLS");
    put(&mut b, IMPTAB_OFF + 17, &[7]);
    put(&mut b, IMPTAB_OFF + 18, b"DosExit");
    b
}

#[test]
fn os2_ne_parses_header_tables_relocations_and_resources() {
    let bytes = synthetic_ne(1);
    let db = load(&bytes, None).expect("synthetic OS/2 NE loads");
    assert_eq!(db.format, "ne");
    assert_eq!(db.isa, "i8086");
    assert!(db.arch.contains("OS/2"), "arch was {}", db.arch);
    assert_eq!(db.entry, 0x1_0004, "entry CS:IP maps through segment 2");

    // Two segments, segment 2 at 0x10000; the additive internal relocation
    // adds target offset 0x20 to the stored 0x1000 at segment 1 +4.
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].addr, 0);
    assert_eq!(db.segments[1].addr, 0x1_0000);
    assert_eq!(
        u16::from_le_bytes([db.segments[0].data[4], db.segments[0].data[5]]),
        0x1020
    );
    assert_eq!(&db.segments[1].data[..8], &[0xcc; 8]);

    let messages = db.load_messages.join("\n");
    for needle in [
        "target OS OS/2",
        "ne_exetyp=0x01",
        "module flags 0x0b02",
        "expected Windows version 3.00",
        "stack SS:SP=0x0002:0x0010 -> 0x10010",
        "module name: OS2MOD",
        "non-resident names: OS/2 test module",
        "exported names (3)",
        "imported modules (2): KERNEL, DOSCALLS",
        "entry table: 2 entries",
        "STARTUP@0x0",
        "EXPORT2@0x10002",
        "relocations/fixups: 3 record(s)",
        "internal 1",
        "import-ordinal 1",
        "import-name 1",
        "Windows resources: 2 resource(s) in 2 type(s)",
        "Icon(3) #1",
        "String(6) #2",
        "NONRES",
    ] {
        assert!(
            messages.contains(needle),
            "missing {needle:?} in:\n{messages}"
        );
    }

    let imports: Vec<&str> = db.imports.iter().map(|i| i.name.as_str()).collect();
    for name in ["KERNEL", "DOSCALLS", "KERNEL.42", "DOSCALLS!DosExit"] {
        assert!(
            imports.contains(&name),
            "missing import {name}; had {imports:?}"
        );
    }
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "STARTUP" && f.addr == 0)
    );
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "EXPORT2" && f.addr == 0x1_0002)
    );
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "start" && f.addr == 0x1_0004)
    );
}

#[test]
fn windows_ne_is_distinguished_from_os2_ne() {
    let db = load(&synthetic_ne(2), None).expect("synthetic Windows NE loads");
    assert_eq!(db.format, "ne");
    assert!(db.arch.contains("Windows"), "arch was {}", db.arch);
    let messages = db.load_messages.join("\n");
    assert!(messages.contains("target OS Windows"));
    assert!(messages.contains("ne_exetyp=0x02"));
    assert!(!messages.contains("target OS OS/2"));
    assert!(messages.contains("module name: WINMOD"));
    assert!(messages.contains("module flags 0x0b02"));
}

#[test]
fn os2_ne_resource_segment_table_is_summarised() {
    let mut bytes = synthetic_ne(1);
    put_u16(&mut bytes, NE_OFF + 0x34, 1); // ne_cres = 1
    put_u16(&mut bytes, RES_TABLE_OFF, 2); // RT_BITMAP
    put_u16(&mut bytes, RES_TABLE_OFF + 2, 7); // resource id 7
    let db = load(&bytes, None).expect("OS/2 resource-segment NE loads");
    let messages = db.load_messages.join("\n");
    assert!(messages.contains("OS/2 resources: 1 resource segment(s)"));
    assert!(messages.contains("Bitmap(2) id #7 -> seg 2"));
}

fn minimal_ne(extra: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, NE_OFF as u32);
    put(&mut b, NE_OFF, b"NE");
    b.extend_from_slice(extra);
    b
}

#[test]
fn truncated_and_hostile_ne_are_bounded() {
    // Only the signature and a few header bytes: header bounds warning,
    // no panic, fallback MZ segment.
    let mut short = vec![0u8; NE_OFF + 0x20];
    put(&mut short, 0, b"MZ");
    put_u32(&mut short, 0x3c, NE_OFF as u32);
    put(&mut short, NE_OFF, b"NE");
    let db = load(&short, None).expect("truncated NE loads gracefully");
    assert_eq!(db.format, "ne");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("truncated NE header"))
    );
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].name, "MZ");
    assert!(!db.functions.is_empty());

    // Hostile table counts/offsets: cap messages, no out-of-bounds panic.
    let mut hostile = minimal_ne(&vec![0u8; 0x200]);
    put_u16(&mut hostile, NE_OFF + 0x0c, 0xffff);
    put_u16(&mut hostile, NE_OFF + 0x1c, 0xffff); // segment count
    put_u16(&mut hostile, NE_OFF + 0x1e, 0xffff); // module ref count
    put_u16(&mut hostile, NE_OFF + 0x20, 0xffff); // nonres size
    put_u16(&mut hostile, NE_OFF + 0x22, 0xffff); // seg table offset
    put_u16(&mut hostile, NE_OFF + 0x24, 0xfff0); // resource table offset
    put_u16(&mut hostile, NE_OFF + 0x26, 0xfff1); // resident names offset
    put_u16(&mut hostile, NE_OFF + 0x28, 0xfff2); // mod table offset
    put_u16(&mut hostile, NE_OFF + 0x2a, 0xfff3); // import table offset
    put_u32(&mut hostile, NE_OFF + 0x2c, 0xffff_fff0); // nonres file offset
    put_u16(&mut hostile, NE_OFF + 0x32, 0xffff); // alignment shift
    put_u16(&mut hostile, NE_OFF + 0x34, 0xffff); // resource segments
    hostile[NE_OFF + 0x36] = 0xff;
    let db = load(&hostile, None).expect("hostile NE loads bounded");
    assert_eq!(db.format, "ne");
    assert_eq!(
        db.segments.len(),
        1,
        "only fallback segment after bad seg table"
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("segment table") || m.contains("truncated"))
    );

    // Detect rejects non-NE MZ and tiny buffers.
    let mut not_ne = vec![0u8; 0x40];
    put(&mut not_ne, 0, b"MZ");
    put_u32(&mut not_ne, 0x3c, NE_OFF as u32);
    assert!(!decompilation_craft::formats::ne::NeLoader.detect(&not_ne));
    assert!(!decompilation_craft::formats::ne::NeLoader.detect(b"MZ"));
}
