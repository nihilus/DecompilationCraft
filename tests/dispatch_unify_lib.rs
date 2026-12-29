//! Unified dispatch / method-slot model across Itanium C++ vtables, MSVC
//! vftables and Objective-C `class_ro_t` method lists (instance + metaclass).
//!
//! Fixtures reuse the byte layouts from `rtti_seh_unit_lib.rs` and
//! `macho_objc_lib.rs`. Assertions cover exact class/method/slot/EA mapping,
//! absence of cross-class collisions, exact frontend annotations, project
//! save/load, and negative truncated/unknown entries.

use decompilation_craft::decompiler::frontends::{cpp, objc};
use decompilation_craft::disassembly::rtti::dispatch::{
    DispatchIndex, DispatchKind, DispatchSite, append_annotation, collect_dispatch,
};
use decompilation_craft::formats::load;
use decompilation_craft::model::{Database, Function, InstrKind, Instruction, Segment};
use decompilation_craft::project;
use decompilation_craft::{rtti, rtti_msvc};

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

fn func(addr: u64, end: u64, name: &str) -> Function {
    Function {
        addr,
        end,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn has_site(
    sites: &[DispatchSite],
    class: &str,
    method: &str,
    slot: u64,
    ea: u64,
    kind: DispatchKind,
) -> bool {
    sites.iter().any(|s| {
        s.class_name == class
            && s.method_name == method
            && s.slot_offset == slot
            && s.ea == ea
            && s.kind == kind
    })
}

// ---------------------------------------------------------------------------
// Itanium C++ vtable fixture (from rtti_seh_unit_lib.rs::rtti_unit)
// ---------------------------------------------------------------------------
mod itanium {
    use super::*;

    const BASE: u64 = 0x4000;
    const TEXT: u64 = 0x5000;
    const TI_FOO: u64 = BASE;
    const TI_BAR: u64 = BASE + 0x20;
    const VT_FOO: u64 = BASE + 0x80;
    const VT_BAR: u64 = BASE + 0x100;
    pub const FOO_BAR: u64 = TEXT + 0x00;
    pub const FOO_BAZ: u64 = TEXT + 0x10;
    pub const FOO_UNK: u64 = TEXT + 0x20;
    pub const BAR_BAR: u64 = TEXT + 0x40;

    pub fn build(truncate: bool) -> Database {
        let mut data = vec![0u8; 0x180];
        // _ZTI3Foo: word0 = typeinfo vptr, word1 -> "3Foo", word2 = 0.
        put64(&mut data, 0x00, TEXT + 0x1000);
        put64(&mut data, 0x08, BASE + 0x40);
        put_str(&mut data, 0x40, "3Foo");
        // _ZTI3Bar at +0x20.
        put64(&mut data, 0x20, TEXT + 0x1000);
        put64(&mut data, 0x28, BASE + 0x60);
        put_str(&mut data, 0x60, "3Bar");

        // Foo vtable: offset-to-top, RTTI, 3 slots, then zero terminator.
        put64(&mut data, 0x80, 0);
        put64(&mut data, 0x88, TI_FOO);
        put64(&mut data, 0x90, FOO_BAR);
        put64(&mut data, 0x98, FOO_BAZ);
        put64(&mut data, 0xA0, FOO_UNK);
        // Bar vtable shares slot 0x10 with Foo but at a distinct EA.
        put64(&mut data, 0x100, 0);
        put64(&mut data, 0x108, TI_BAR);
        put64(&mut data, 0x110, BAR_BAR);
        if truncate {
            // Truncated .rodata: Bar vtable still readable; a third vtable
            // with offset-to-top + RTTI but no method slot sits at the end.
            put64(&mut data, 0x160, 0);
            put64(&mut data, 0x168, TI_FOO);
            data.truncate(0x170);
        }

        let mut db = Database::new("itanium", "x86_64");
        db.segments.push(Segment {
            name: ".rodata".to_string(),
            addr: BASE,
            data,
            file_offset: 0,
            executable: false,
            writable: false,
        });
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: TEXT,
            data: vec![0xC3; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.data_symbols = vec![
            (TI_FOO, "_ZTI3Foo".to_string()),
            (BASE + 0x40, "_ZTS3Foo".to_string()),
            (VT_FOO, "_ZTV3Foo".to_string()),
            (TI_BAR, "_ZTI3Bar".to_string()),
            (BASE + 0x60, "_ZTS3Bar".to_string()),
            (VT_BAR, "_ZTV3Bar".to_string()),
        ];
        if truncate {
            db.data_symbols.push((BASE + 0x160, "_ZTV3Baz".to_string()));
        }
        db.functions = vec![
            func(FOO_BAR, FOO_BAR + 0x10, "_ZN3Foo3barEv"),
            func(FOO_BAZ, FOO_BAZ + 0x10, "_ZN3Foo3bazEv"),
            func(FOO_UNK, FOO_UNK + 0x10, "sub_5020"),
            func(BAR_BAR, BAR_BAR + 0x10, "_ZN3Bar3barEv"),
        ];
        rtti::apply(&mut db);
        db
    }
}

fn put_str(b: &mut [u8], off: usize, s: &str) {
    put_cstr(b, off, s);
}

// ---------------------------------------------------------------------------
// MSVC vftable fixture (from rtti_seh_unit_lib.rs::msvc_unit)
// ---------------------------------------------------------------------------
mod msvc {
    use super::*;

    const SEG: u64 = 0x140001000;
    const TEXT: u64 = 0x140002000;
    pub const DRAW: u64 = TEXT;
    pub const UPDATE: u64 = TEXT + 0x20;

    pub fn build() -> Database {
        let mut data = vec![0u8; 0x400];
        // TypeDescriptor at SEG+0 with ".?AVGadget@@" at +16.
        put64(&mut data, 0, SEG + 0x200);
        put_str(&mut data, 16, ".?AVGadget@@");
        // COL at SEG+0x80 (image base = SEG), CHD at SEG+0x100 (zero).
        put32(&mut data, 0x80, 1);
        put32(&mut data, 0x80 + 12, 0);
        put32(&mut data, 0x80 + 16, 0x100);
        put32(&mut data, 0x80 + 20, 0x80);
        // vftable[-1] at SEG+0x180; 2 method slots then a non-code stop.
        put64(&mut data, 0x180, SEG + 0x80);
        put64(&mut data, 0x188, DRAW);
        put64(&mut data, 0x190, UPDATE);
        put64(&mut data, 0x198, SEG + 0x300);

        let mut db = Database::new("msvc", "x86_64");
        db.segments.push(Segment {
            name: ".rdata".to_string(),
            addr: SEG,
            data,
            file_offset: 0,
            executable: false,
            writable: true,
        });
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: TEXT,
            data: vec![0u8; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.functions = vec![
            func(DRAW, DRAW + 0x20, "Gadget::Draw"),
            func(UPDATE, UPDATE + 0x20, "Gadget::Update"),
        ];
        rtti_msvc::apply(&mut db);
        db
    }
}

// ---------------------------------------------------------------------------
// Thin 64-bit Mach-O Objective-C fixture (from macho_objc_lib.rs)
// ---------------------------------------------------------------------------
mod objc_macho {
    use super::*;

    const TEXT: u64 = 0x1_0000_0000;
    const DATA: u64 = TEXT + 0x4000;
    const DATA_FILE: usize = 0x4000;
    const CODE_OFF: usize = 0x400;
    pub const IMP_INIT: u64 = TEXT + 0x400;
    pub const IMP_DRAW: u64 = TEXT + 0x410;
    pub const IMP_SHARED: u64 = TEXT + 0x420;
    pub const IMP_GADGET_DRAW: u64 = TEXT + 0x430;
    const NAME_OFF: usize = 0x800;
    const WIDGET_NAME: u64 = TEXT + 0x800;
    const GADGET_NAME: u64 = TEXT + 0x810;
    const METHOD_TYPES: u64 = TEXT + 0x830;

    const CLASSLIST_ADDR: u64 = DATA;
    const CLASS_ADDR: u64 = DATA + 0x100;
    const GADGET_CLASS_ADDR: u64 = DATA + 0x120;
    const META_ADDR: u64 = DATA + 0x140;
    const RO_ADDR: u64 = DATA + 0x180;
    const META_RO_ADDR: u64 = DATA + 0x1C0;
    const GADGET_RO_ADDR: u64 = DATA + 0x280;
    const METHODS_ADDR: u64 = DATA + 0x200;
    const META_METHODS_ADDR: u64 = DATA + 0x260;
    const GADGET_METHODS_ADDR: u64 = DATA + 0x2A0;
    const METHNAME_ADDR: u64 = DATA + 0x300;
    const SEL_INIT: u64 = DATA + 0x300;
    const SEL_DRAW: u64 = DATA + 0x305;
    const SEL_SHARED: u64 = DATA + 0x30B;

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
        put32(b, off, 0x19);
        put32(b, off + 4, cmdsize as u32);
        b[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
        put64(b, off + 24, vmaddr);
        put64(b, off + 32, vmsize);
        put64(b, off + 40, fileoff);
        put64(b, off + 48, filesize);
        put32(b, off + 56, 7);
        put32(b, off + 60, initprot);
        put32(b, off + 64, nsects);
        cmdsize
    }

    fn put_method_list(b: &mut [u8], addr: u64, entries: &[(u64, u64)]) {
        let ml = data_file(addr);
        put32(b, ml, 24);
        put32(b, ml + 4, entries.len() as u32);
        for (i, &(sel, imp)) in entries.iter().enumerate() {
            let eo = ml + 8 + i * 24;
            put64(b, eo, sel);
            put64(b, eo + 8, METHOD_TYPES);
            put64(b, eo + 16, imp);
        }
    }

    pub fn build(truncated_methods: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x5000];
        for code_off in [CODE_OFF, CODE_OFF + 0x10, CODE_OFF + 0x20, CODE_OFF + 0x30] {
            b[code_off..code_off + 8]
                .copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
        }
        put_cstr(&mut b, NAME_OFF, "Widget");
        put_cstr(&mut b, NAME_OFF + 0x10, "Gadget");
        put_cstr(&mut b, NAME_OFF + 0x20, "v@:");

        // __objc_classlist: two classes.
        put64(&mut b, data_file(CLASSLIST_ADDR), CLASS_ADDR);
        put64(&mut b, data_file(CLASSLIST_ADDR) + 8, GADGET_CLASS_ADDR);
        // Widget class_t: isa -> metaclass, data -> class_ro_t.
        put64(&mut b, data_file(CLASS_ADDR), META_ADDR);
        put64(&mut b, data_file(CLASS_ADDR) + 40, RO_ADDR);
        // Widget metaclass class_t: data -> metaclass class_ro_t.
        put64(&mut b, data_file(META_ADDR) + 40, META_RO_ADDR);
        // Gadget class_t: data -> its class_ro_t.
        put64(&mut b, data_file(GADGET_CLASS_ADDR) + 40, GADGET_RO_ADDR);

        // Widget class_ro_t.
        let ro = data_file(RO_ADDR);
        put32(&mut b, ro + 8, 16);
        put64(&mut b, ro + 24, WIDGET_NAME);
        put64(&mut b, ro + 32, METHODS_ADDR);
        // Widget metaclass class_ro_t.
        let mro = data_file(META_RO_ADDR);
        put32(&mut b, mro + 8, 32);
        put64(&mut b, mro + 24, WIDGET_NAME);
        put64(&mut b, mro + 32, META_METHODS_ADDR);
        // Gadget class_ro_t.
        let gro = data_file(GADGET_RO_ADDR);
        put32(&mut b, gro + 8, 8);
        put64(&mut b, gro + 24, GADGET_NAME);
        put64(&mut b, gro + 32, GADGET_METHODS_ADDR);

        // Instance methods: init at +8, draw: at +32. When `truncated_methods`
        // a third count entry has no readable data (zero selector/IMP).
        put_method_list(
            &mut b,
            METHODS_ADDR,
            &[(SEL_INIT, IMP_INIT), (SEL_DRAW, IMP_DRAW)],
        );
        if truncated_methods {
            put32(&mut b, data_file(METHODS_ADDR) + 4, 3);
        }
        // Metaclass class methods: +[Widget shared] at +8.
        put_method_list(&mut b, META_METHODS_ADDR, &[(SEL_SHARED, IMP_SHARED)]);
        // Gadget instance method: draw: at +8, different IMP.
        put_method_list(&mut b, GADGET_METHODS_ADDR, &[(SEL_DRAW, IMP_GADGET_DRAW)]);

        put_cstr(&mut b, data_file(METHNAME_ADDR), "init");
        put_cstr(&mut b, data_file(METHNAME_ADDR) + 5, "draw:");
        put_cstr(&mut b, data_file(METHNAME_ADDR) + 0x0B, "shared");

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
            16,
            DATA_FILE as u32,
        );
        put_section_64(
            &mut b,
            off + 72 + 80,
            "__objc_data",
            "__DATA",
            DATA + 0x100,
            0x300,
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

        b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe");
        put32(&mut b, 4, 0x0100_0007);
        put32(&mut b, 8, 3);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, 2);
        put32(&mut b, 20, (off - 32 + 72 + 240) as u32);
        b
    }
}

#[test]
fn itanium_vtable_unified_sites_and_cpp_annotation() {
    let db = itanium::build(false);
    let sites = collect_dispatch(&db);
    assert!(
        has_site(
            &sites,
            "Foo",
            "Foo::bar",
            0x10,
            itanium::FOO_BAR,
            DispatchKind::ItaniumVtable
        ),
        "{sites:?}"
    );
    assert!(
        has_site(
            &sites,
            "Foo",
            "Foo::baz",
            0x18,
            itanium::FOO_BAZ,
            DispatchKind::ItaniumVtable
        ),
        "{sites:?}"
    );
    assert!(has_site(
        &sites,
        "Foo",
        "",
        0x20,
        itanium::FOO_UNK,
        DispatchKind::ItaniumVtable
    ));
    assert!(has_site(
        &sites,
        "Bar",
        "Bar::bar",
        0x10,
        itanium::BAR_BAR,
        DispatchKind::ItaniumVtable
    ));
    // Same slot offset in two classes maps to distinct EAs, no collision.
    let at_0x10: Vec<_> = sites.iter().filter(|s| s.slot_offset == 0x10).collect();
    assert_eq!(at_0x10.len(), 2);
    assert!(
        at_0x10
            .iter()
            .any(|s| s.class_name == "Foo" && s.ea == itanium::FOO_BAR)
    );
    assert!(
        at_0x10
            .iter()
            .any(|s| s.class_name == "Bar" && s.ea == itanium::BAR_BAR)
    );
    // Idempotent.
    assert_eq!(sites, collect_dispatch(&db));

    let mut caller = func(0x6000, 0x6020, "Foo::caller");
    caller.debug_locals = vec!["rtti-class:Foo".to_string()];
    caller.instructions = vec![
        {
            let mut i = Instruction::new(0x6000, vec![0xE8], "call", "Foo::bar");
            i.kind = InstrKind::Call;
            i.target = Some(itanium::FOO_BAR);
            i
        },
        {
            let mut i = Instruction::new(0x6005, vec![0xFF], "call", "qword ptr [rcx+0x18]");
            i.kind = InstrKind::Call;
            i
        },
        {
            let mut i = Instruction::new(0x600A, vec![0xE8], "call", "unknown");
            i.kind = InstrKind::Call;
            i.target = Some(0x9999);
            i
        },
    ];
    let rendered = cpp::decompile(&db, &caller);
    let text = rendered
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("/* vtable:Foo+0x10 */"), "{text}");
    assert!(text.contains("/* vtable:Foo+0x18 */"), "{text}");
    assert!(
        !text.contains("vtable:Bar"),
        "wrong class annotated: {text}"
    );
    assert!(
        !text.contains("0x9999")
            || !text
                .lines()
                .any(|l| l.contains("0x9999") && l.contains("vtable:")),
        "{text}"
    );
}

#[test]
fn msvc_vftable_unified_sites_and_cpp_annotation() {
    let db = msvc::build();
    let sites = collect_dispatch(&db);
    assert!(
        has_site(
            &sites,
            "Gadget",
            "Gadget::Draw",
            0x0,
            msvc::DRAW,
            DispatchKind::MsvcVftable
        ),
        "{sites:?}"
    );
    assert!(
        has_site(
            &sites,
            "Gadget",
            "Gadget::Update",
            0x8,
            msvc::UPDATE,
            DispatchKind::MsvcVftable
        ),
        "{sites:?}"
    );

    let mut caller = func(0x140003000, 0x140003010, "Gadget::Caller");
    caller.debug_locals = vec!["rtti-class:Gadget".to_string()];
    caller.instructions = vec![{
        let mut i = Instruction::new(0x140003000, vec![0xFF], "call", "qword ptr [rcx+0x8]");
        i.kind = InstrKind::Call;
        i
    }];
    let text = cpp::decompile(&db, &caller)
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("/* vftable:Gadget+0x8 */"), "{text}");
}

#[test]
fn objc_instance_and_class_method_lists_populate_dispatch_sites() {
    let db = load(&objc_macho::build(false), None).expect("synthetic Mach-O loads");
    let sites = collect_dispatch(&db);
    assert!(
        has_site(
            &sites,
            "Widget",
            "init",
            8,
            objc_macho::IMP_INIT,
            DispatchKind::ObjcInstanceMethodList
        ),
        "{sites:?}"
    );
    assert!(
        has_site(
            &sites,
            "Widget",
            "draw:",
            32,
            objc_macho::IMP_DRAW,
            DispatchKind::ObjcInstanceMethodList
        ),
        "{sites:?}"
    );
    assert!(
        has_site(
            &sites,
            "Widget",
            "shared",
            8,
            objc_macho::IMP_SHARED,
            DispatchKind::ObjcClassMethodList
        ),
        "{sites:?}"
    );
    assert!(
        has_site(
            &sites,
            "Gadget",
            "draw:",
            8,
            objc_macho::IMP_GADGET_DRAW,
            DispatchKind::ObjcInstanceMethodList
        ),
        "{sites:?}"
    );
    assert!(
        sites
            .iter()
            .any(|s| s.kind == DispatchKind::ObjcClassMethodList && s.is_class_method),
        "{sites:?}"
    );
    // Same slot 8 in Widget's instance list, Widget's metaclass list and
    // Gadget's instance list: distinct classes/kinds/selectors, no collision.
    let slot8: Vec<_> = sites.iter().filter(|s| s.slot_offset == 8).collect();
    assert_eq!(slot8.len(), 3, "{slot8:?}");
    assert_eq!(sites, collect_dispatch(&db));
}

#[test]
fn objc_frontend_annotates_exact_method_ea() {
    let db = load(&objc_macho::build(false), None).expect("synthetic Mach-O loads");
    let mut caller = func(0x1_0000_0500, 0x1_0000_0510, "-[Widget caller]");
    caller.instructions = vec![
        {
            let mut i = Instruction::new(0x1_0000_0500, vec![0xE8], "call", "objc_msgSend");
            i.kind = InstrKind::Call;
            i.target = Some(objc_macho::IMP_DRAW);
            i
        },
        {
            let mut i = Instruction::new(0x1_0000_0505, vec![0xE8], "call", "unknown");
            i.kind = InstrKind::Call;
            i.target = Some(0x9999);
            i
        },
    ];
    let text = objc::decompile(&db, &caller)
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("/* -[Widget draw:] */"), "{text}");
    assert!(
        !text
            .lines()
            .any(|l| l.contains("0x9999") && l.contains("Widget")),
        "{text}"
    );
}

#[test]
fn truncated_and_unknown_entries_produce_no_sites() {
    let it = itanium::build(true);
    let it_sites = collect_dispatch(&it);
    // The truncated _ZTV3Baz has offset-to-top + RTTI but no method slot.
    assert!(
        !it_sites.iter().any(|s| s.class_name == "Baz"),
        "{it_sites:?}"
    );
    // Truncated tail of Bar's vtable (slot 0x18 not present).
    assert!(
        !it_sites
            .iter()
            .any(|s| s.class_name == "Bar" && s.slot_offset == 0x18),
        "{it_sites:?}"
    );

    let ob = load(&objc_macho::build(true), None).expect("synthetic Mach-O loads");
    let ob_sites = collect_dispatch(&ob);
    assert_eq!(ob_sites.len(), 4, "{ob_sites:?}");
    assert!(!ob_sites.iter().any(|s| s.ea == 0), "{ob_sites:?}");
}

#[test]
fn project_save_load_preserves_dispatch_sites_and_older_files_remain_valid() {
    let db = load(&objc_macho::build(false), None).expect("synthetic Mach-O loads");
    let saved = project::save(&db, &project::ProjectState::default());
    assert!(saved.lines().any(|l| l.starts_with("dispatch\t")));
    let (loaded, _) = project::load(&saved).expect("saved project loads");
    assert_eq!(collect_dispatch(&loaded), collect_dispatch(&db));

    // A v1 file without `dispatch` lines still loads and reconstructs sites
    // from `data_symbols` markers (with slot 0 where the list is unknown).
    let legacy = saved
        .lines()
        .filter(|l| !l.starts_with("dispatch\t"))
        .collect::<Vec<_>>()
        .join("\n")
        .replacen("DCPROJ 3", "DCPROJ 1", 1);
    let (old, _) = project::load(&legacy).expect("v1 project loads");
    assert!(old.dispatch_sites.is_empty());
    let reconstructed = collect_dispatch(&old);
    assert!(
        reconstructed
            .iter()
            .any(|s| s.class_name == "Widget" && s.method_name == "draw:"),
        "{reconstructed:?}"
    );
    assert!(
        reconstructed
            .iter()
            .any(|s| s.class_name == "Gadget" && s.method_name == "draw:"),
        "{reconstructed:?}"
    );
}

#[test]
fn append_annotation_preserves_trailing_comments() {
    assert_eq!(
        append_annotation("x = 1; // note", "vtable:Foo+0x10"),
        "x = 1; /* vtable:Foo+0x10 */ // note"
    );
    assert_eq!(
        append_annotation("s = \"//\";", "vtable:Foo+0x10"),
        "s = \"//\"; /* vtable:Foo+0x10 */"
    );
}
