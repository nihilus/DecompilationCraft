//! Library test: a synthetic thin 64-bit Mach-O (x86_64, little-endian)
//! with Objective-C metadata in __DATA — one class `Widget` in
//! __objc_classlist (class_t + class_ro_t in __objc_data), one ivar
//! `_x` of type `i`, and two methods `init` / `draw:` whose IMPs point
//! into __TEXT, selector strings in __objc_methname — loads through
//! `decompilation_craft::formats::load` with the class in
//! `data_symbols` and `local_types`, the ivar as a field, and each
//! method naming its IMP in `data_symbols` and as a function. A
//! variant uses a relative method list (entsize_and_flags flag
//! 0x8000_0000, three i32 offsets per method_t).

use decompilation_craft::formats::load;

const TEXT: u64 = 0x1_0000_0000;
const DATA: u64 = TEXT + 0x4000;

const CODE_OFF: usize = 0x400;
const IMP_INIT: u64 = TEXT + 0x400;
const IMP_DRAW: u64 = TEXT + 0x410;
const NAME_OFF: usize = 0x800;
const WIDGET_NAME: u64 = TEXT + 0x800;
const IVAR_NAME: u64 = TEXT + 0x810;
const IVAR_TYPE: u64 = TEXT + 0x820;
const METHOD_TYPES: u64 = TEXT + 0x830;

const CLASSLIST_ADDR: u64 = DATA;
const CLASS_ADDR: u64 = DATA + 0x100;
const RO_ADDR: u64 = DATA + 0x140;
const METHODS_ADDR: u64 = DATA + 0x190;
const IVARS_ADDR: u64 = DATA + 0x210;
const IVAR_OFFSET_CELL: u64 = DATA + 0x200;
const METHNAME_ADDR: u64 = DATA + 0x300;
const SEL_INIT: u64 = DATA + 0x300;
const SEL_DRAW: u64 = DATA + 0x305;

const DATA_FILE: usize = 0x4000;

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_cstr(b: &mut [u8], off: usize, s: &str) {
    b[off..off + s.len()].copy_from_slice(s.as_bytes());
    b[off + s.len()] = 0;
}

/// File offset of a __DATA virtual address in this layout.
fn data_file(addr: u64) -> usize {
    DATA_FILE + (addr - DATA) as usize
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

fn build_macho(relative_methods: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x5000];
    // Method bodies in __TEXT.
    let init_code: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    b[CODE_OFF..CODE_OFF + init_code.len()].copy_from_slice(init_code);
    let draw_code: &[u8] = &[0x31, 0xc0, 0xc3];
    b[0x410..0x410 + draw_code.len()].copy_from_slice(draw_code);

    // __cstring strings.
    put_cstr(&mut b, NAME_OFF, "Widget");
    put_cstr(&mut b, NAME_OFF + 0x10, "_x");
    put_cstr(&mut b, NAME_OFF + 0x20, "i");
    put_cstr(&mut b, NAME_OFF + 0x30, "v@:");

    // __DATA payloads.
    put64(&mut b, data_file(CLASSLIST_ADDR), CLASS_ADDR);
    // class_t: isa 0, superclass 0, cache 0, vtable 0, data = class_ro_t.
    put64(&mut b, data_file(CLASS_ADDR + 40), RO_ADDR);
    // class_ro_t.
    let ro = data_file(RO_ADDR);
    put32(&mut b, ro, 0); // flags
    put32(&mut b, ro + 4, 8); // instanceStart
    put32(&mut b, ro + 8, 16); // instanceSize
    put64(&mut b, ro + 24, WIDGET_NAME);
    put64(&mut b, ro + 32, METHODS_ADDR);
    put64(&mut b, ro + 40, 0); // baseProtocols
    put64(&mut b, ro + 48, IVARS_ADDR);
    // method_list_t.
    let ml = data_file(METHODS_ADDR);
    if relative_methods {
        put32(&mut b, ml, 0x8000_000c);
        put32(&mut b, ml + 4, 2);
        let entries = [(SEL_INIT, IMP_INIT), (SEL_DRAW, IMP_DRAW)];
        for (i, (sel, imp)) in entries.iter().enumerate() {
            let entry = METHODS_ADDR + 8 + (i as u64) * 12;
            let eo = data_file(entry);
            put32(&mut b, eo, (*sel as i64 - entry as i64) as i32 as u32);
            put32(
                &mut b,
                eo + 4,
                (METHOD_TYPES as i64 - entry as i64) as i32 as u32,
            );
            put32(&mut b, eo + 8, (*imp as i64 - entry as i64) as i32 as u32);
        }
    } else {
        put32(&mut b, ml, 24);
        put32(&mut b, ml + 4, 2);
        let entries = [(SEL_INIT, IMP_INIT), (SEL_DRAW, IMP_DRAW)];
        for (i, (sel, imp)) in entries.iter().enumerate() {
            let eo = ml + 8 + i * 24;
            put64(&mut b, eo, *sel);
            put64(&mut b, eo + 8, METHOD_TYPES);
            put64(&mut b, eo + 16, *imp);
        }
    }
    // ivar_list_t + one ivar_t; the offset cell holds the instance offset.
    let il = data_file(IVARS_ADDR);
    put32(&mut b, il, 32);
    put32(&mut b, il + 4, 1);
    put64(&mut b, il + 8, IVAR_OFFSET_CELL);
    put64(&mut b, il + 16, IVAR_NAME);
    put64(&mut b, il + 24, IVAR_TYPE);
    put32(&mut b, il + 32, 2); // alignment_raw
    put32(&mut b, il + 36, 4); // size
    put32(&mut b, data_file(IVAR_OFFSET_CELL), 8);
    // __objc_methname strings.
    put_cstr(&mut b, data_file(METHNAME_ADDR), "init");
    put_cstr(&mut b, data_file(METHNAME_ADDR) + 5, "draw:");

    // Load commands: __TEXT has __text + __cstring, __DATA has the
    // three __objc_* sections.
    let mut off = 32usize;
    let text_cmdsize = put_segment_64(&mut b, off, "__TEXT", TEXT, 0x1000, 0, 0x1000, 5, 2);
    put_section_64(
        &mut b,
        off + 72,
        "__text",
        "__TEXT",
        TEXT + CODE_OFF as u64,
        0x100,
        CODE_OFF as u32,
    );
    put_section_64(
        &mut b,
        off + 72 + 80,
        "__cstring",
        "__TEXT",
        TEXT + NAME_OFF as u64,
        0x100,
        NAME_OFF as u32,
    );
    off += text_cmdsize;
    put_segment_64(
        &mut b,
        off,
        "__DATA",
        DATA,
        0x1000,
        DATA_FILE as u64,
        0x1000,
        3,
        3,
    );
    put_section_64(
        &mut b,
        off + 72,
        "__objc_classlist",
        "__DATA",
        CLASSLIST_ADDR,
        8,
        DATA_FILE as u32,
    );
    put_section_64(
        &mut b,
        off + 72 + 80,
        "__objc_data",
        "__DATA",
        DATA + 0x100,
        0x200,
        (DATA_FILE + 0x100) as u32,
    );
    put_section_64(
        &mut b,
        off + 72 + 160,
        "__objc_methname",
        "__DATA",
        METHNAME_ADDR,
        0x100,
        (DATA_FILE + 0x300) as u32,
    );

    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 LE
    put32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut b, 8, 3);
    put32(&mut b, 12, 2); // MH_EXECUTE
    put32(&mut b, 16, 2); // ncmds
    put32(&mut b, 20, (off - 32 + 72 + 240) as u32); // sizeofcmds
    b
}

fn check_loaded(db: &decompilation_craft::model::Database) {
    assert_eq!(db.format, "macho");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[ObjC] 1 classes recovered")),
        "expected '[ObjC] 1 classes recovered', got {:?}",
        db.load_messages
    );
    assert!(
        db.data_symbols
            .contains(&(CLASS_ADDR, "Widget".to_string())),
        "expected Widget class_t in data_symbols, got {:?}",
        db.data_symbols
    );
    let widget = db
        .local_types
        .iter()
        .find(|t| t.name == "Widget")
        .unwrap_or_else(|| panic!("expected Widget in local_types, got {:?}", db.local_types));
    assert_eq!(widget.size, 16, "Widget instanceSize");
    assert!(
        widget
            .fields
            .iter()
            .any(|(ty, name, off)| name == "_x" && *off == 8 && ty == "int"),
        "expected ivar _x (int) at instance offset 8, got {:?}",
        widget.fields
    );
    for (imp, sel) in [(IMP_INIT, "init"), (IMP_DRAW, "draw:")] {
        assert!(
            db.data_symbols
                .iter()
                .any(|(a, n)| *a == imp && n.contains(sel)),
            "expected method {sel} naming {imp:#X} in data_symbols, got {:?}",
            db.data_symbols
        );
        assert!(
            db.functions
                .iter()
                .any(|f| f.addr == imp && f.name.contains(sel)),
            "expected function for {sel} at {imp:#X}, got {:?}",
            db.functions
                .iter()
                .map(|f| (f.addr, &f.name))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn objc_class_ivars_and_methods() {
    let db = load(&build_macho(false), None).expect("synthetic Mach-O should load");
    check_loaded(&db);
}

#[test]
fn objc_relative_method_list() {
    let db = load(&build_macho(true), None).expect("synthetic Mach-O should load");
    check_loaded(&db);
}
