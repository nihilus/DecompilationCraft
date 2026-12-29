//! Unit tests relocated from `src/rtti.rs`, `src/rtti_msvc.rs`,
//! `src/rtti_delphi.rs` and `src/seh.rs`, exercised through the public
//! `decompilation_craft::{rtti, rtti_msvc, rtti_delphi, seh}` API.

mod rtti_unit {
    use decompilation_craft::model::{DataString, Database, Function, Segment};
    use decompilation_craft::rtti::apply;

    const BASE: u64 = 0x4000;

    fn segment() -> (Database, Vec<u8>) {
        (Database::default(), vec![0u8; 0x120])
    }

    fn put_word(data: &mut [u8], off: usize, val: u64) {
        data[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn put_str(data: &mut [u8], off: usize, s: &str) {
        data[off..off + s.len()].copy_from_slice(s.as_bytes());
        data[off + s.len()] = 0;
    }

    fn install(db: &mut Database, data: Vec<u8>) {
        db.segments.push(Segment {
            name: ".rodata".to_string(),
            addr: BASE,
            data,
            file_offset: 0,
            executable: false,
            writable: false,
        });
    }

    fn fake_func(addr: u64, name: &str) -> Function {
        Function {
            addr,
            end: addr + 0x10,
            name: name.to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        }
    }

    fn has_vptr(db: &Database, name: &str) -> bool {
        db.local_types.iter().any(|t| {
            t.name == name
                && t.fields
                    .iter()
                    .any(|f| f.0 == "void**" && f.1 == "_vptr" && f.2 == 0)
        })
    }

    #[test]
    fn recovers_class_from_typeinfo() {
        let (mut db, mut data) = segment();
        let ti = BASE;
        let name_ptr = BASE + 0x40;
        let vtable = BASE + 0x80;
        put_word(&mut data, 0x00, BASE + 0x1000); // word0: typeinfo vptr
        put_word(&mut data, 0x08, name_ptr); // word1: -> "3Foo"
        put_word(&mut data, 0x10, 0); // word2: no base
        put_str(&mut data, 0x40, "3Foo");
        install(&mut db, data);
        db.data_symbols = vec![
            (ti, "_ZTI3Foo".to_string()),
            (name_ptr, "_ZTS3Foo".to_string()),
            (vtable, "_ZTV3Foo".to_string()),
        ];

        let msgs = apply(&mut db);

        assert!(has_vptr(&db, "Foo"), "{:?}", db.local_types);
        assert!(
            msgs.iter().any(|m| m.contains("[RTTI] recovered class Foo")
                && m.contains("typeinfo @0x4000")
                && m.contains(&format!("vtable 0x{vtable:x}"))),
            "{msgs:?}"
        );
    }

    #[test]
    fn resolves_single_inheritance_base() {
        let (mut db, mut data) = segment();
        let base_ti = BASE;
        let derived_ti = BASE + 0x20;
        put_word(&mut data, 0x00, BASE + 0x1000);
        put_word(&mut data, 0x08, BASE + 0x40);
        put_word(&mut data, 0x10, 0);
        put_str(&mut data, 0x40, "4Base");
        put_word(&mut data, 0x20, BASE + 0x1008);
        put_word(&mut data, 0x28, BASE + 0x80);
        put_word(&mut data, 0x30, base_ti);
        put_str(&mut data, 0x80, "7Derived");
        install(&mut db, data);
        db.data_symbols = vec![
            (base_ti, "_ZTI4Base".to_string()),
            (derived_ti, "_ZTI7Derived".to_string()),
        ];

        let msgs = apply(&mut db);

        assert!(has_vptr(&db, "Base"), "{:?}", db.local_types);
        assert!(has_vptr(&db, "Derived"), "{:?}", db.local_types);
        assert!(
            msgs.iter()
                .any(|m| m.contains("recovered class Derived") && m.contains("base Base")),
            "{msgs:?}"
        );
    }

    #[test]
    fn stripped_string_recovers_name_only() {
        let mut db = Database::default();
        db.strings = vec![DataString {
            addr: 0x9000,
            text: "_ZTS3Foo".to_string(),
            ..Default::default()
        }];

        let msgs = apply(&mut db);

        assert!(has_vptr(&db, "Foo"), "{:?}", db.local_types);
        assert!(
            msgs.iter()
                .any(|m| m.starts_with("[RTTI] (stripped) class name Foo")),
            "{msgs:?}"
        );
    }

    #[test]
    fn zts_name_mentioned_by_method_creates_type() {
        let (mut db, mut data) = segment();
        put_str(&mut data, 0x40, "3Foo");
        install(&mut db, data);
        db.data_symbols = vec![(BASE + 0x40, "_ZTS3Foo".to_string())];
        db.functions = vec![Function {
            addr: 0x4010,
            end: 0x4020,
            name: "_ZN3Foo3barEv".to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        }];

        let _msgs = apply(&mut db);

        assert!(has_vptr(&db, "Foo"), "{:?}", db.local_types);
    }

    #[test]
    fn recovers_vtable_body_methods_markers_and_fields() {
        let (mut db, mut data) = segment();
        data.resize(0x200, 0);
        let ti = BASE;
        let vtable = BASE + 0x80;
        // _ZTI for Foo: word1 -> "3Foo" at +0x40.
        put_word(&mut data, 0x00, BASE + 0x1000);
        put_word(&mut data, 0x08, BASE + 0x40);
        put_word(&mut data, 0x10, 0);
        put_str(&mut data, 0x40, "3Foo");
        // Vtable: offset-to-top 0, RTTI ptr -> _ZTI, three methods;
        // the following zero word terminates the run.
        put_word(&mut data, 0x80, 0);
        put_word(&mut data, 0x88, ti);
        for (i, m) in [0x5000u64, 0x5010, 0x5020].iter().enumerate() {
            put_word(&mut data, 0x90 + i * 8, *m);
        }
        install(&mut db, data);
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: 0x5000,
            data: vec![0xC3; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.data_symbols = vec![
            (ti, "_ZTI3Foo".to_string()),
            (BASE + 0x40, "_ZTS3Foo".to_string()),
            (vtable, "_ZTV3Foo".to_string()),
        ];
        db.functions = vec![
            fake_func(0x5000, "Foo::bar"),
            fake_func(0x5010, "Foo::baz"),
            fake_func(0x5020, "sub_5020"),
        ];

        let msgs = apply(&mut db);

        let want_log = format!("[RTTI] vtable for Foo @0x{vtable:x}: 3 methods");
        assert!(msgs.iter().any(|m| m == &want_log), "{msgs:?}");
        let foo = db
            .local_types
            .iter()
            .find(|t| t.name == "Foo")
            .expect("Foo LocalType");
        assert_eq!(foo.fields.len(), 4, "{:?}", foo.fields); // _vptr + 3 slots
        assert_eq!(
            foo.fields[0],
            ("void**".to_string(), "_vptr".to_string(), 0)
        );
        assert_eq!(foo.fields[1].2, 0x10);
        assert_eq!(foo.fields[2].2, 0x18);
        assert_eq!(foo.fields[3].2, 0x20);
        assert!(
            foo.fields[1].1.starts_with("slot0_") && foo.fields[1].1.contains("Foo::bar"),
            "{:?}",
            foo.fields
        );
        for (i, f) in db.functions.iter().enumerate() {
            let want = format!("vtable:Foo+0x{:x}", 0x10 + i * 8);
            assert!(
                f.debug_locals.iter().any(|s| s == &want),
                "{:?}",
                f.debug_locals
            );
        }
        assert!(
            db.data_symbols
                .iter()
                .any(|(a, n)| *a == vtable && n == "vtable for Foo"),
            "{:?}",
            db.data_symbols
        );

        // Re-applying adds no duplicate fields, markers or symbols.
        let _ = apply(&mut db);
        let foo = db.local_types.iter().find(|t| t.name == "Foo").unwrap();
        assert_eq!(foo.fields.len(), 4, "{:?}", foo.fields);
        assert_eq!(
            db.functions[0]
                .debug_locals
                .iter()
                .filter(|s| *s == "vtable:Foo+0x10")
                .count(),
            1
        );
        assert_eq!(
            db.data_symbols
                .iter()
                .filter(|(a, n)| *a == vtable && n == "vtable for Foo")
                .count(),
            1
        );
    }

    #[test]
    fn propagates_vtable_method_names_and_types() {
        let (mut db, mut data) = segment();
        data.resize(0x200, 0);
        let ti = BASE;
        let vtable = BASE + 0x80;
        put_word(&mut data, 0x00, BASE + 0x1000);
        put_word(&mut data, 0x08, BASE + 0x40);
        put_word(&mut data, 0x10, 0);
        put_str(&mut data, 0x40, "3Foo");
        put_word(&mut data, 0x80, 0);
        put_word(&mut data, 0x88, ti);
        for (i, m) in [0x5000u64, 0x5010, 0x5020].iter().enumerate() {
            put_word(&mut data, 0x90 + i * 8, *m);
        }
        install(&mut db, data);
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: 0x5000,
            data: vec![0xC3; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.data_symbols = vec![
            (ti, "_ZTI3Foo".to_string()),
            (BASE + 0x40, "_ZTS3Foo".to_string()),
            (vtable, "_ZTV3Foo".to_string()),
        ];
        db.functions = vec![
            fake_func(0x5000, "Foo::bar"),
            fake_func(0x5010, "Foo::baz"),
            fake_func(0x5020, "sub_5020"),
        ];
        apply(&mut db);

        let msgs = decompilation_craft::rtti::propagate::apply(&mut db);
        assert!(
            msgs.iter()
                .any(|m| m.contains("named method Foo::method_2")),
            "{msgs:?}"
        );
        assert_eq!(db.functions[0].name, "Foo::bar");
        assert_eq!(db.functions[1].name, "Foo::baz");
        assert_eq!(db.functions[2].name, "Foo::method_2");
        let foo = db
            .local_types
            .iter()
            .find(|t| t.name == "Foo")
            .expect("Foo LocalType");
        assert_eq!(foo.fields[0].0, "Foo_vtable *");
        assert!(foo.fields[1].1.starts_with("slot0_") && foo.fields[1].1.contains("Foo::bar"));
        let vt = db
            .local_types
            .iter()
            .find(|t| t.name == "Foo_vtable")
            .expect("Foo_vtable LocalType");
        assert!(
            vt.fields
                .contains(&("long".into(), "offset_to_top".into(), 0))
        );
        assert!(vt.fields.contains(&("void*".into(), "typeinfo".into(), 8)));
        assert!(
            vt.fields
                .contains(&("void (*)(Foo *)".into(), "method_0".into(), 0x10))
        );
        assert!(
            vt.fields
                .contains(&("void (*)(Foo *)".into(), "method_2".into(), 0x20))
        );
        assert!(db.data_types.contains(&(vtable, "Foo_vtable".to_string())));
        assert!(db.dispatch_sites.iter().any(|s| {
            s.kind == decompilation_craft::rtti::dispatch::DispatchKind::ItaniumVtable
                && s.class_name == "Foo"
                && s.slot_offset == 0x20
                && s.method_name == "Foo::method_2"
        }));

        let before = (db.local_types.len(), db.data_types.len());
        let again = decompilation_craft::rtti::propagate::apply(&mut db);
        assert!(again.is_empty(), "{again:?}");
        assert_eq!((db.local_types.len(), db.data_types.len()), before);
    }

    #[test]
    fn no_rtti_no_types() {
        let (mut db, data) = segment();
        install(&mut db, data);

        let msgs = apply(&mut db);

        assert!(db.local_types.is_empty(), "{:?}", db.local_types);
        assert!(msgs.is_empty(), "{msgs:?}");
    }
}

mod rtti_msvc_unit {
    use decompilation_craft::model::{Database, Function, Segment};
    use decompilation_craft::rtti_msvc::apply;

    const SEG: u64 = 0x140001000;

    fn put_u64(data: &mut [u8], off: usize, val: u64) {
        data[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u32(data: &mut [u8], off: usize, val: u32) {
        data[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn put_str(data: &mut [u8], off: usize, s: &str) {
        data[off..off + s.len()].copy_from_slice(s.as_bytes());
    }

    fn func(addr: u64, name: &str) -> Function {
        Function {
            addr,
            end: addr + 0x10,
            name: name.to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        }
    }

    fn db_with(data: Vec<u8>) -> Database {
        let mut db = Database::new("test", "x86_64");
        db.segments.push(Segment {
            name: ".rdata".to_string(),
            addr: SEG,
            data,
            file_offset: 0,
            executable: false,
            writable: true,
        });
        db
    }

    #[test]
    fn recovers_class_from_descriptor() {
        let mut data = vec![0u8; 0x100];
        put_u64(&mut data, 0, SEG); // pVFTable: inside the image
        // +8 spare stays 0; name at +16.
        put_str(&mut data, 16, ".?AVMyClass@@");
        let mut db = db_with(data);
        db.functions.push(func(0x140002000, "MyClass::Method"));

        let msgs = apply(&mut db);

        assert!(
            msgs.iter()
                .any(|m| m == "[RTTI-MSVC] recovered class MyClass (descriptor @0x140001000)"),
            "{msgs:?}"
        );
        let class = db
            .local_types
            .iter()
            .find(|t| t.name == "MyClass")
            .expect("MyClass LocalType");
        assert_eq!(class.size, 8);
        assert_eq!(
            class.fields,
            vec![("void**".to_string(), "_vptr".to_string(), 0)]
        );
        assert!(
            db.functions[0]
                .debug_locals
                .iter()
                .any(|s| s == "rtti-class:MyClass"),
            "{:?}",
            db.functions[0].debug_locals
        );

        // Re-applying dedups the type and the marker.
        let _ = apply(&mut db);
        assert_eq!(
            db.local_types
                .iter()
                .filter(|t| t.name == "MyClass")
                .count(),
            1
        );
        assert_eq!(
            db.functions[0]
                .debug_locals
                .iter()
                .filter(|s| *s == "rtti-class:MyClass")
                .count(),
            1
        );
    }

    #[test]
    fn no_marker_recovers_nothing() {
        let mut data = vec![0u8; 0x100];
        put_str(&mut data, 16, "plain string data, no RTTI here");
        let mut db = db_with(data);
        db.functions.push(func(SEG + 0x80, "sub_140001080"));

        let msgs = apply(&mut db);
        assert!(msgs.is_empty(), "{msgs:?}");
        assert!(db.local_types.is_empty());
        assert!(db.functions[0].debug_locals.is_empty());
    }

    #[test]
    fn bare_name_string_without_header_is_rejected() {
        // ".?AV..." at offset 0 has no TypeDescriptor header before it.
        let mut data = vec![0u8; 0x100];
        put_str(&mut data, 0, ".?AVFake@@");
        let mut db = db_with(data);

        let msgs = apply(&mut db);
        assert!(msgs.is_empty(), "{msgs:?}");
        assert!(db.local_types.is_empty());
    }

    #[test]
    fn recovers_struct_and_enum() {
        let mut data = vec![0u8; 0x100];
        put_u64(&mut data, 0, SEG);
        put_str(&mut data, 16, ".?AUPoint@@");
        put_u64(&mut data, 0x80, SEG + 0x80);
        put_str(&mut data, 0x80 + 16, ".?AW4Color@@");
        let mut db = db_with(data);

        let msgs = apply(&mut db);

        assert!(
            msgs.iter()
                .any(|m| m.contains("recovered class Point (descriptor @0x140001000)"))
        );
        assert!(
            msgs.iter()
                .any(|m| m.contains("recovered enum Color (descriptor @0x140001080)"))
        );
        let point = db.local_types.iter().find(|t| t.name == "Point").unwrap();
        assert_eq!(point.size, 8);
        let color = db.local_types.iter().find(|t| t.name == "Color").unwrap();
        assert_eq!(color.size, 4);
        assert_eq!(
            color.fields,
            vec![("int".to_string(), "_value".to_string(), 0)]
        );
    }

    #[test]
    fn links_col_to_vtable() {
        let mut data = vec![0u8; 0x400];
        // TypeDescriptor at SEG+0, name at +16.
        put_u64(&mut data, 0, SEG + 0x200);
        put_str(&mut data, 16, ".?AVWidget@@");
        // ClassHierarchyDescriptor at SEG+0x100: signature dword 0 (already).
        // COL at SEG+0x80: sig 1, pTypeDescriptor RVA 0, pClassDescriptor
        // RVA 0x100, pSelf RVA 0x80 (image base = SEG).
        put_u32(&mut data, 0x80, 1);
        put_u32(&mut data, 0x80 + 12, 0);
        put_u32(&mut data, 0x80 + 16, 0x100);
        put_u32(&mut data, 0x80 + 20, 0x80);
        // vftable[-1] slot at SEG+0x180 holds the COL VA; first slot of
        // the vftable at SEG+0x188 points at a known function.
        put_u64(&mut data, 0x180, SEG + 0x80);
        put_u64(&mut data, 0x188, 0x140002000);
        let mut db = db_with(data);
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: 0x140002000,
            data: vec![0u8; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.functions.push(func(0x140002000, "Widget::Draw"));

        let msgs = apply(&mut db);

        assert!(
            msgs.iter()
                .any(|m| m.contains("COL for Widget @0x140001080")),
            "{msgs:?}"
        );
        assert!(
            msgs.iter()
                .any(|m| m.contains("vftable for Widget @0x140001188: 1 methods")),
            "{msgs:?}"
        );
        assert!(
            db.data_symbols
                .iter()
                .any(|(a, n)| *a == SEG + 0x188 && n == "vtable__Widget")
        );
        assert!(db.local_types.iter().any(|t| t.name == "Widget"));
    }

    #[test]
    fn enumerates_vftable_entries() {
        const TEXT: u64 = 0x140002000;
        let mut data = vec![0u8; 0x400];
        // TypeDescriptor at SEG+0, name at +16.
        put_u64(&mut data, 0, SEG + 0x200);
        put_str(&mut data, 16, ".?AVGadget@@");
        // COL at SEG+0x80 (image base = SEG), CHD at SEG+0x100 (zero).
        put_u32(&mut data, 0x80, 1);
        put_u32(&mut data, 0x80 + 12, 0);
        put_u32(&mut data, 0x80 + 16, 0x100);
        put_u32(&mut data, 0x80 + 20, 0x80);
        // vftable[-1] at SEG+0x180; entries at SEG+0x188 point into
        // the executable segment. A non-code slot (into .rdata) stops
        // the run, so the valid pointer after it is not followed.
        put_u64(&mut data, 0x180, SEG + 0x80);
        put_u64(&mut data, 0x188, TEXT);
        put_u64(&mut data, 0x190, TEXT + 0x20);
        put_u64(&mut data, 0x198, TEXT + 0x40);
        put_u64(&mut data, 0x1A0, SEG + 0x300);
        put_u64(&mut data, 0x1A8, TEXT);
        let mut db = db_with(data);
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: TEXT,
            data: vec![0u8; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.functions.push(func(TEXT, "sub_140002000"));
        db.functions.push(func(TEXT + 0x20, "sub_140002020"));
        db.functions.push(func(TEXT + 0x40, "sub_140002040"));

        let msgs = apply(&mut db);

        assert!(
            msgs.iter().any(|m| m
                == "[RTTI-MSVC] vftable for Gadget @0x140001188: 3 methods (COL @0x140001080, descriptor @0x140001000)"),
            "{msgs:?}"
        );
        // Markers carry the class/slot; sub_* names are left alone.
        assert_eq!(
            db.functions[0].name, "sub_140002000",
            "{:?}",
            db.functions[0]
        );
        assert_eq!(
            db.functions[0].debug_locals,
            vec!["vftable:Gadget+0x0".to_string()]
        );
        assert_eq!(
            db.functions[1].debug_locals,
            vec!["vftable:Gadget+0x8".to_string()]
        );
        assert_eq!(
            db.functions[2].debug_locals,
            vec!["vftable:Gadget+0x10".to_string()]
        );
        let gadget = db.local_types.iter().find(|t| t.name == "Gadget").unwrap();
        assert_eq!(
            gadget.fields,
            vec![
                ("void**".to_string(), "_vptr".to_string(), 0),
                ("void*".to_string(), "slot0".to_string(), 0),
                ("void*".to_string(), "slot1".to_string(), 8),
                ("void*".to_string(), "slot2".to_string(), 16),
            ]
        );
        assert!(
            db.data_symbols
                .iter()
                .any(|(a, n)| *a == SEG + 0x188 && n == "vtable__Gadget")
        );

        // Re-applying dedups markers and slot fields.
        let _ = apply(&mut db);
        assert_eq!(db.functions[0].debug_locals.len(), 1);
        assert_eq!(db.functions[1].debug_locals.len(), 1);
        assert_eq!(db.functions[2].debug_locals.len(), 1);
        let gadget = db.local_types.iter().find(|t| t.name == "Gadget").unwrap();
        assert_eq!(gadget.fields.len(), 4);
    }

    #[test]
    fn propagates_vftable_method_names_and_types() {
        const TEXT: u64 = 0x140002000;
        let mut data = vec![0u8; 0x400];
        put_u64(&mut data, 0, SEG + 0x200);
        put_str(&mut data, 16, ".?AVGadget@@");
        put_u32(&mut data, 0x80, 1);
        put_u32(&mut data, 0x80 + 12, 0);
        put_u32(&mut data, 0x80 + 16, 0x100);
        put_u32(&mut data, 0x80 + 20, 0x80);
        put_u64(&mut data, 0x180, SEG + 0x80);
        put_u64(&mut data, 0x188, TEXT);
        put_u64(&mut data, 0x190, TEXT + 0x20);
        put_u64(&mut data, 0x198, TEXT + 0x40);
        put_u64(&mut data, 0x1A0, SEG + 0x300);
        let mut db = db_with(data);
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: TEXT,
            data: vec![0u8; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.functions.push(func(TEXT, "sub_140002000"));
        db.functions.push(func(TEXT + 0x20, "sub_140002020"));
        db.functions.push(func(TEXT + 0x40, "sub_140002040"));
        apply(&mut db);

        let msgs = decompilation_craft::rtti::propagate::apply(&mut db);
        assert!(
            msgs.iter()
                .any(|m| m.contains("named method Gadget::method_1")),
            "{msgs:?}"
        );
        assert_eq!(db.functions[0].name, "Gadget::method_0");
        assert_eq!(db.functions[1].name, "Gadget::method_1");
        assert_eq!(db.functions[2].name, "Gadget::method_2");
        let gadget = db
            .local_types
            .iter()
            .find(|t| t.name == "Gadget")
            .expect("Gadget LocalType");
        assert_eq!(gadget.fields[0].0, "Gadget_vtable *");
        let vt = db
            .local_types
            .iter()
            .find(|t| t.name == "Gadget_vtable")
            .expect("Gadget_vtable LocalType");
        assert!(
            vt.fields
                .contains(&("void (*)(Gadget *)".into(), "method_0".into(), 0))
        );
        assert!(
            vt.fields
                .contains(&("void (*)(Gadget *)".into(), "method_2".into(), 16))
        );
        assert!(
            db.data_types
                .contains(&(SEG + 0x188, "Gadget_vtable".to_string()))
        );
        assert!(
            db.dispatch_sites
                .iter()
                .any(|s| s.ea == TEXT + 0x40 && s.method_name == "Gadget::method_2")
        );
        let before = (db.local_types.len(), db.data_types.len());
        assert!(decompilation_craft::rtti::propagate::apply(&mut db).is_empty());
        assert_eq!((db.local_types.len(), db.data_types.len()), before);
    }

    #[test]
    fn recovers_32bit_descriptor() {
        // isa without "64": 4-byte pointers, name at +8.
        let seg32 = 0x401000u64;
        let mut data = vec![0u8; 0x100];
        put_u32(&mut data, 0, seg32 as u32); // pVFTable
        // +4 spare stays 0.
        put_str(&mut data, 8, ".?AVLegacy@@");
        let mut db = Database::new("test", "x86");
        db.isa = "x86".to_string();
        db.segments.push(Segment {
            name: ".rdata".to_string(),
            addr: seg32,
            data,
            file_offset: 0,
            executable: false,
            writable: true,
        });

        let msgs = apply(&mut db);
        assert!(
            msgs.iter()
                .any(|m| m == "[RTTI-MSVC] recovered class Legacy (descriptor @0x401000)"),
            "{msgs:?}"
        );
        assert!(db.local_types.iter().any(|t| t.name == "Legacy"));
    }
}

mod rtti_delphi_unit {
    use decompilation_craft::model::{Database, Function, Segment};
    use decompilation_craft::rtti_delphi::apply;

    const TEXT: u64 = 0x140001000;
    const SEG: u64 = 0x140002000;

    fn put_u64(data: &mut [u8], off: usize, val: u64) {
        data[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u32(data: &mut [u8], off: usize, val: u32) {
        data[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn put_short_string(data: &mut [u8], off: usize, s: &str) {
        data[off] = s.len() as u8;
        data[off + 1..off + 1 + s.len()].copy_from_slice(s.as_bytes());
    }

    fn func(addr: u64) -> Function {
        Function {
            addr,
            end: addr + 0x10,
            name: format!("sub_{addr:X}"),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        }
    }

    fn text_seg() -> Segment {
        Segment {
            name: ".text".to_string(),
            addr: TEXT,
            data: vec![0xC3; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        }
    }

    fn rdata_seg(addr: u64, data: Vec<u8>) -> Segment {
        Segment {
            name: ".rdata".to_string(),
            addr,
            data,
            file_offset: 0,
            executable: false,
            writable: true,
        }
    }

    /// Win64 2009+ layout: anchor SEG+0x100, SelfPtr at anchor-176,
    /// ClassName at anchor-112, InstanceSize (u32) at anchor-104,
    /// Parent at anchor-96, three user virtuals at the anchor.
    fn db_with_2009_vmt() -> Database {
        let mut data = vec![0u8; 0x400];
        let anchor = SEG + 0x100;
        put_u64(&mut data, 0x100 - 176, anchor); // SelfPtr
        put_u64(&mut data, 0x100 - 112, SEG + 0x180); // ClassName
        put_u32(&mut data, 0x100 - 104, 0x20); // InstanceSize
        // Parent slot (anchor-96) stays 0: TObject-like root.
        put_u64(&mut data, 0x100, TEXT);
        put_u64(&mut data, 0x108, TEXT + 0x10);
        put_u64(&mut data, 0x110, TEXT + 0x20);
        put_short_string(&mut data, 0x180, "TMyClass");

        let mut db = Database::new("test", "x86_64");
        db.isa = "x86_64".to_string();
        db.compiler = Some("Borland Delphi (inferred)".to_string());
        db.segments.push(text_seg());
        db.segments.push(rdata_seg(SEG, data));
        db.functions.push(func(TEXT));
        db.functions.push(func(TEXT + 0x10));
        db.functions.push(func(TEXT + 0x20));
        db
    }

    #[test]
    fn recovers_class_from_2009_vmt() {
        let mut db = db_with_2009_vmt();

        let msgs = apply(&mut db);

        assert!(
            msgs.iter().any(|m| {
                m
                == "[RTTI-Delphi] recovered class TMyClass (VMT @0x140002100, parent -, 3 methods)"
            }),
            "{:?}",
            msgs
        );
        let class = db
            .local_types
            .iter()
            .find(|t| t.name == "TMyClass")
            .expect("TMyClass LocalType");
        assert_eq!(class.size, 0x20);
        assert_eq!(
            class.fields[0],
            ("Pointer".to_string(), "_vmt".to_string(), 0)
        );
        assert_eq!(class.fields.len(), 4);
        assert_eq!(
            class.fields[1],
            ("Pointer".to_string(), format!("method_{TEXT:X}"), 8)
        );
        assert_eq!(class.fields[3].2, 24);
        for f in &db.functions {
            assert!(
                f.debug_locals.iter().any(|s| s == "delphi-method:TMyClass"),
                "{:?}",
                f.debug_locals
            );
        }

        // Re-applying dedups the type and the markers.
        let _ = apply(&mut db);
        assert_eq!(
            db.local_types
                .iter()
                .filter(|t| t.name == "TMyClass")
                .count(),
            1
        );
        assert_eq!(
            db.functions[0]
                .debug_locals
                .iter()
                .filter(|s| *s == "delphi-method:TMyClass")
                .count(),
            1
        );
    }

    #[test]
    fn propagates_vmt_method_names_and_types() {
        let mut db = db_with_2009_vmt();
        apply(&mut db);

        let msgs = decompilation_craft::rtti::propagate::apply(&mut db);
        assert!(
            msgs.iter()
                .any(|m| m.contains("named method TMyClass::method_0")),
            "{msgs:?}"
        );
        assert_eq!(db.functions[0].name, "TMyClass::method_0");
        assert_eq!(db.functions[1].name, "TMyClass::method_1");
        assert_eq!(db.functions[2].name, "TMyClass::method_2");

        let class = db
            .local_types
            .iter()
            .find(|t| t.name == "TMyClass")
            .expect("TMyClass LocalType");
        assert_eq!(class.fields[0].0, "TMyClass_vtable *");
        let vt = db
            .local_types
            .iter()
            .find(|t| t.name == "TMyClass_vtable")
            .expect("TMyClass_vtable LocalType");
        assert!(
            vt.fields
                .contains(&("void (*)(TMyClass *)".into(), "method_0".into(), 0))
        );
        assert!(
            vt.fields
                .contains(&("void (*)(TMyClass *)".into(), "method_2".into(), 16))
        );
        assert!(
            db.data_types
                .contains(&(SEG + 0x100, "TMyClass_vtable".to_string()))
        );
        let before = (db.local_types.len(), db.data_types.len());
        assert!(decompilation_craft::rtti::propagate::apply(&mut db).is_empty());
        assert_eq!((db.local_types.len(), db.data_types.len()), before);
    }

    #[test]
    fn no_delphi_marker_no_recovery() {
        let mut db = db_with_2009_vmt();
        db.compiler = None;
        // No SysUtils/.bpl/VCL imports or strings: the marker gate fires.

        let msgs = apply(&mut db);

        assert!(msgs.is_empty(), "{:?}", msgs);
        assert!(db.local_types.is_empty());
        assert!(db.functions.iter().all(|f| f.debug_locals.is_empty()));
    }

    #[test]
    fn recovers_compact_header_without_selfptr() {
        // No SelfPtr slot matches (strong pass finds nothing); the
        // fallback pass uses the compact ClassName/InstanceSize/Parent
        // header immediately before the three method slots.
        let mut data = vec![0u8; 0x400];
        let anchor = SEG + 0x80;
        put_u64(&mut data, 0x80 - 24, SEG + 0x180); // ClassName
        put_u64(&mut data, 0x80 - 16, 0x18); // InstanceSize
        // Parent slot (anchor-8) stays 0.
        put_u64(&mut data, 0x80, TEXT);
        put_u64(&mut data, 0x88, TEXT + 0x10);
        put_u64(&mut data, 0x90, TEXT + 0x20);
        put_short_string(&mut data, 0x180, "TFallbackClass");

        let mut db = Database::new("test", "x86_64");
        db.isa = "x86_64".to_string();
        db.compiler = Some("Delphi 11 (inferred)".to_string());
        db.segments.push(text_seg());
        db.segments.push(rdata_seg(SEG, data));
        db.functions.push(func(TEXT + 0x20));

        let msgs = apply(&mut db);

        assert!(
            msgs.iter()
                .any(|m| m.contains("recovered class TFallbackClass")
                    && m.contains(&format!("VMT @0x{anchor:X}"))
                    && m.contains("3 methods")),
            "{:?}",
            msgs
        );
        let class = db
            .local_types
            .iter()
            .find(|t| t.name == "TFallbackClass")
            .expect("TFallbackClass LocalType");
        assert_eq!(class.size, 0x18);
        assert_eq!(
            db.functions[0].debug_locals,
            vec!["delphi-method:TFallbackClass".to_string()]
        );
    }

    #[test]
    fn resolves_indirect_parent() {
        // Child's Parent slot holds the address of a reference variable
        // whose value is the parent anchor (real Delphi encoding).
        let mut data = vec![0u8; 0x600];
        let parent = SEG + 0x100;
        let child = SEG + 0x200;
        // Parent VMT (2009+ layout).
        put_u64(&mut data, 0x100 - 176, parent);
        put_u64(&mut data, 0x100 - 112, SEG + 0x300);
        put_u32(&mut data, 0x100 - 104, 0x18);
        put_u64(&mut data, 0x100, TEXT);
        put_u64(&mut data, 0x108, TEXT + 0x10);
        put_u64(&mut data, 0x110, TEXT + 0x20);
        put_short_string(&mut data, 0x300, "TParent");
        // Reference variable holding the parent anchor.
        put_u64(&mut data, 0x380, parent);
        // Child VMT (2009+ layout).
        put_u64(&mut data, 0x200 - 176, child);
        put_u64(&mut data, 0x200 - 112, SEG + 0x340);
        put_u32(&mut data, 0x200 - 104, 0x28);
        put_u64(&mut data, 0x200 - 96, SEG + 0x380); // Parent reference
        put_u64(&mut data, 0x200, TEXT + 0x30);
        put_u64(&mut data, 0x208, TEXT + 0x40);
        put_u64(&mut data, 0x210, TEXT + 0x50);
        put_short_string(&mut data, 0x340, "TChild");

        let mut db = Database::new("test", "x86_64");
        db.isa = "x86_64".to_string();
        db.compiler = Some("Borland Delphi (inferred)".to_string());
        db.segments.push(text_seg());
        db.segments.push(rdata_seg(SEG, data));
        for off in [0u64, 0x10, 0x20, 0x30, 0x40, 0x50] {
            db.functions.push(func(TEXT + off));
        }

        let msgs = apply(&mut db);

        assert!(
            msgs.iter().any(|m| m.contains("recovered class TChild")
                && m.contains("parent TParent")
                && m.contains("3 methods")),
            "{:?}",
            msgs
        );
        assert!(db.local_types.iter().any(|t| t.name == "TParent"));
        assert!(db.local_types.iter().any(|t| t.name == "TChild"));
        let child_fn = db
            .functions
            .iter()
            .find(|f| f.addr == TEXT + 0x30)
            .expect("child method function");
        assert!(
            child_fn
                .debug_locals
                .iter()
                .any(|s| s == "delphi-method:TChild"),
            "{:?}",
            child_fn.debug_locals
        );
    }

    #[test]
    fn recovers_32bit_legacy_vmt() {
        // isa without "64": 4-byte pointers, legacy backs in bytes
        // {76, 44, 40, 36} = slots {19, 11, 10, 9}.
        let seg32 = 0x401000u64;
        let text32 = 0x402000u64;
        let mut data = vec![0u8; 0x200];
        let anchor = seg32 + 0x80;
        let put32 = |data: &mut [u8], off: usize, val: u32| {
            data[off..off + 4].copy_from_slice(&val.to_le_bytes());
        };
        put32(&mut data, 0x80 - 76, anchor as u32); // SelfPtr
        put32(&mut data, 0x80 - 44, (seg32 + 0x100) as u32); // ClassName
        put32(&mut data, 0x80 - 40, 0x10); // InstanceSize
        // Parent slot (anchor-36) stays 0.
        put32(&mut data, 0x80, text32 as u32);
        put32(&mut data, 0x84, (text32 + 0x10) as u32);
        put32(&mut data, 0x88, (text32 + 0x20) as u32);
        put_short_string(&mut data, 0x100, "TLegacy");

        let mut db = Database::new("test", "x86");
        db.isa = "x86".to_string();
        db.compiler = Some("Borland Delphi 7".to_string());
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: text32,
            data: vec![0xC3; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db.segments.push(rdata_seg(seg32, data));
        db.functions.push(func(text32));

        let msgs = apply(&mut db);

        assert!(
            msgs.iter().any(|m| m.contains("recovered class TLegacy")
                && m.contains(&format!("VMT @0x{anchor:X}"))),
            "{:?}",
            msgs
        );
        let class = db
            .local_types
            .iter()
            .find(|t| t.name == "TLegacy")
            .expect("TLegacy LocalType");
        assert_eq!(class.size, 0x10);
        assert_eq!(class.fields.len(), 4);
        assert_eq!(class.fields[1].2, 4);
    }
}

mod seh_unit {
    use decompilation_craft::model::{Database, Function, Import, Segment};
    use decompilation_craft::seh::{
        DW_EH_PE_PCREL, DW_EH_PE_SDATA4, DW_EH_PE_UDATA4, DW_EH_PE_UDATA8, apply, parse_eh_frame,
        parse_eh_frame_hdr, parse_fde, parse_pdata, recovered_ranges, unwind_info_summary,
    };

    fn hdr_abs_two_entries() -> Vec<u8> {
        // version=1, eh_frame_ptr_enc=udata4(0x03), fde_count_enc=udata4,
        // table_enc=udata4: two absolute (initial_location, fde_ptr) pairs.
        let mut b = vec![1, DW_EH_PE_UDATA4, DW_EH_PE_UDATA4, DW_EH_PE_UDATA4];
        b.extend_from_slice(&0x400u32.to_le_bytes()); // eh_frame_ptr
        b.extend_from_slice(&2u32.to_le_bytes()); // fde_count
        b.extend_from_slice(&0x401000u32.to_le_bytes());
        b.extend_from_slice(&0x403000u32.to_le_bytes());
        b.extend_from_slice(&0x401050u32.to_le_bytes());
        b.extend_from_slice(&0x403020u32.to_le_bytes());
        b
    }

    #[test]
    fn eh_frame_hdr_abs_udata4_table() {
        assert_eq!(
            parse_eh_frame_hdr(&hdr_abs_two_entries()),
            vec![(0x401000, 0x403000), (0x401050, 0x403020)]
        );
    }

    #[test]
    fn eh_frame_hdr_pcrel_table() {
        // eh_frame_ptr_enc=sdata4|pcrel (0x1b), table_enc=sdata4|pcrel,
        // fde_count_enc=udata4; base 0, so values are field offsets
        // in the slice (eh_frame_ptr field at 4, entry fields at 12, 16).
        let want_init = 0x401000i64;
        let want_fde = 0x403000i64;
        let mut b = vec![
            1,
            DW_EH_PE_SDATA4 | DW_EH_PE_PCREL,
            DW_EH_PE_UDATA4,
            DW_EH_PE_SDATA4 | DW_EH_PE_PCREL,
        ];
        b.extend_from_slice(&36i32.to_le_bytes()); // 0x40 - field offset 4
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&((want_init - 12) as i32).to_le_bytes());
        b.extend_from_slice(&((want_fde - 16) as i32).to_le_bytes());
        assert_eq!(parse_eh_frame_hdr(&b), vec![(0x401000, 0x403000)]);
    }

    #[test]
    fn eh_frame_hdr_unknown_enc_is_empty() {
        let mut b = hdr_abs_two_entries();
        b[3] = 0x07; // reserved format nibble
        assert!(parse_eh_frame_hdr(&b).is_empty());
        assert!(parse_eh_frame_hdr(&[1, 2]).is_empty());
        assert!(parse_eh_frame_hdr(&[]).is_empty());
    }

    #[test]
    fn pdata_triplet_parse() {
        let mut b = Vec::new();
        for v in [0x1000u32, 0x1050, 0x2000, 0x1060, 0x10a0, 0x2010] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[0xaa, 0xbb]); // trailing partial triplet
        assert_eq!(
            parse_pdata(&b),
            vec![(0x1000, 0x1050, 0x2000), (0x1060, 0x10a0, 0x2010)]
        );
        assert!(parse_pdata(&[]).is_empty());
    }

    #[test]
    fn unwind_info_summary_decodes_header() {
        // version=1, flags=EHANDLER(1<<3)=0x09, prolog=8, codes=3,
        // frame reg=rbp(5 in OpInfo numbering), frame offset nibble=2 (->32).
        let mut b = vec![0x09, 0x08, 3, 0x25];
        b.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        b.extend_from_slice(&0x1234u32.to_le_bytes()); // handler RVA after padded slots
        let s = unwind_info_summary(&b, 0);
        assert!(s.contains("v1"), "{s}");
        assert!(s.contains("EHANDLER"), "{s}");
        assert!(s.contains("prolog=0x8"), "{s}");
        assert!(s.contains("codes=3"), "{s}");
        assert!(s.contains("frame=rbp"), "{s}");
        assert!(s.contains("frame_off=0x20"), "{s}");
        assert!(s.contains("handler=0x1234"), "{s}");
        assert!(unwind_info_summary(&b, 0x100).contains("out-of-bounds"));
        assert!(unwind_info_summary(&[1], 0).contains("out-of-bounds"));
    }

    fn build_cie_zr_and_fde() -> Vec<u8> {
        // CIE: version 1, augmentation "zR", code_align=1,
        // data_align=-4 (0x7c), return reg 16, aug_len=1, fde_enc=0x1b.
        let mut cie = Vec::new();
        cie.extend_from_slice(&0u32.to_le_bytes()); // CIE_id = 0
        cie.push(1);
        cie.extend_from_slice(b"zR\0");
        cie.push(0x01);
        cie.push(0x7c);
        cie.push(16);
        cie.push(1);
        cie.push(DW_EH_PE_SDATA4 | DW_EH_PE_PCREL);
        cie.extend_from_slice(&[0x0c, 0x07, 0x08]); // illustrative CFI
        let mut out = Vec::new();
        out.extend_from_slice(&(cie.len() as u32).to_le_bytes());
        out.extend_from_slice(&cie);
        let cie_total = out.len();
        // FDE: CIE_pointer counts back from its field at cie_total+4.
        let mut fde = Vec::new();
        fde.extend_from_slice(&((cie_total + 4) as u32).to_le_bytes());
        let init_field = (cie_total + 8) as i64;
        fde.extend_from_slice(&((0x401000i64 - init_field) as i32).to_le_bytes());
        fde.extend_from_slice(&0x50i32.to_le_bytes()); // address_range
        fde.push(0); // augmentation length (CIE has z, no L)
        out.extend_from_slice(&(fde.len() as u32).to_le_bytes());
        out.extend_from_slice(&fde);
        out
    }

    #[test]
    fn eh_frame_zr_fde_range() {
        let bytes = build_cie_zr_and_fde();
        let fdes = parse_eh_frame(&bytes, 8);
        assert_eq!(fdes.len(), 1);
        assert_eq!(fdes[0].start, 0x401000);
        assert_eq!(fdes[0].end, 0x401050);
        assert_eq!(fdes[0].personality, None);
        assert_eq!(fdes[0].lsda, None);
        assert_eq!(fdes[0].fde_addr, 20);
    }

    #[test]
    fn eh_frame_zplr_personality_and_lsda() {
        // CIE: "zPLR", personality_enc=udata8 -> 0x402000,
        // lsda_enc=udata8, fde_enc=udata4 (abs).
        let mut cie = Vec::new();
        cie.extend_from_slice(&0u32.to_le_bytes());
        cie.push(1);
        cie.extend_from_slice(b"zPLR\0");
        cie.push(0x01);
        cie.push(0x7c);
        cie.push(16);
        cie.push(11); // aug data: 1 + 8 + 1 + 1
        cie.push(DW_EH_PE_UDATA8);
        cie.extend_from_slice(&0x402000u64.to_le_bytes());
        cie.push(DW_EH_PE_UDATA8);
        cie.push(DW_EH_PE_UDATA4);
        cie.extend_from_slice(&[0x0c, 0x07, 0x08]);
        let mut out = Vec::new();
        out.extend_from_slice(&(cie.len() as u32).to_le_bytes());
        out.extend_from_slice(&cie);
        let cie_total = out.len();
        let mut fde = Vec::new();
        fde.extend_from_slice(&((cie_total + 4) as u32).to_le_bytes());
        fde.extend_from_slice(&0x401000u32.to_le_bytes());
        fde.extend_from_slice(&0x40u32.to_le_bytes());
        fde.push(1); // augmentation length
        fde.extend_from_slice(&0x403000u64.to_le_bytes()); // LSDA pointer
        out.extend_from_slice(&(fde.len() as u32).to_le_bytes());
        out.extend_from_slice(&fde);

        let fdes = parse_eh_frame(&out, 8);
        assert_eq!(fdes.len(), 1);
        assert_eq!(fdes[0].start, 0x401000);
        assert_eq!(fdes[0].end, 0x401040);
        assert_eq!(fdes[0].personality, Some(0x402000));
        assert_eq!(fdes[0].lsda, Some(0x403000));
        assert_eq!(fdes[0].fde_addr, cie_total as u64);
    }

    #[test]
    fn parse_fde_absptr_single_record() {
        let mut fde = Vec::new();
        fde.extend_from_slice(&24u32.to_le_bytes()); // CIE_pointer (unused)
        fde.extend_from_slice(&0x401000u64.to_le_bytes());
        fde.extend_from_slice(&0x50u64.to_le_bytes());
        let mut rec = Vec::new();
        rec.extend_from_slice(&(fde.len() as u32).to_le_bytes());
        rec.extend_from_slice(&fde);
        let info = parse_fde(&rec, 0x403000).expect("absptr FDE");
        assert_eq!(info.start, 0x401000);
        assert_eq!(info.end, 0x401050);
        assert_eq!(info.fde_addr, 0x403000);
    }

    fn text_db() -> Database {
        let mut db = Database::new("t", "x86-64");
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: 0x401000,
            data: vec![0x90; 0x100],
            file_offset: 0,
            executable: true,
            writable: false,
        });
        db
    }

    #[test]
    fn apply_recovers_from_eh_frame_hdr_and_personality() {
        let mut db = text_db();
        db.functions.push(Function {
            addr: 0x401000,
            end: 0x401010,
            name: "known".to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        });
        db.imports.push(Import {
            name: "__gxx_personality_v0".to_string(),
            addr: None,
        });
        db.debug_sections
            .push((".eh_frame_hdr".to_string(), hdr_abs_two_entries()));
        // 0x401000 is an existing function start (excluded); the
        // 0x401050 entry is bounded by the segment end.
        assert_eq!(recovered_ranges(&db), vec![(0x401050, 0x401100)]);
        let msgs = apply(&mut db);
        assert!(
            msgs.iter()
                .any(|m| m == "[SEH] recovered function range 0x401050-0x401100 from .eh_frame"),
            "{msgs:?}"
        );
        assert!(
            msgs.iter()
                .any(|m| m == "[SEH] personality __gxx_personality_v0"),
            "{msgs:?}"
        );
        // Recovery only reports; it must not invent Function entries.
        assert_eq!(db.functions.len(), 1);
    }

    #[test]
    fn apply_recovers_from_pdata_section() {
        let mut db = Database::new("t", "MetaPC (x86-64)");
        db.format = "pe".to_string();
        db.segments.push(Segment {
            name: ".text".to_string(),
            addr: 0x140001000,
            data: vec![0x90; 0x1000],
            file_offset: 0x400,
            executable: true,
            writable: false,
        });
        let mut pdata = Vec::new();
        for v in [0x1000u32, 0x1050, 0x3000, 0x1060, 0x10a0, 0x3010] {
            pdata.extend_from_slice(&v.to_le_bytes());
        }
        db.segments.push(Segment {
            name: ".pdata".to_string(),
            addr: 0x140002000,
            data: pdata,
            file_offset: 0x1400,
            executable: false,
            writable: false,
        });
        assert_eq!(
            recovered_ranges(&db),
            vec![(0x140001000, 0x140001050), (0x140001060, 0x1400010a0)]
        );
        let msgs = apply(&mut db);
        assert!(
            msgs.iter()
                .any(|m| m == "[SEH] recovered function range 0x140001000-0x140001050 from .pdata"),
            "{msgs:?}"
        );
    }
}

mod rtti_layout_unit {
    use decompilation_craft::disassembly::rtti::layout::{
        BaseClassInfo, layout_for_class, register_layout, scan_ctor_field_writes,
    };
    use decompilation_craft::model::{Database, Instruction, LocalType};

    fn ins(mnemonic: &str, operands: &str) -> Instruction {
        Instruction::new(0x401000, Vec::new(), mnemonic, operands)
    }

    #[test]
    fn ctor_stores_after_base_prefix_become_own_fields() {
        // Base occupies [0,24): the stores at [this+8]/[this+16] are
        // base-internal; own fields start at the base end (24).
        let ctor = vec![
            ins("push", "rbp"),
            ins("mov", "rax, rdi"), // SysV this -> rax
            ins("mov", "[rax+8], ecx"),
            ins("mov", "[rax+0x10], edx"),
            ins("mov", "[rax+0x18], ecx"),
            ins("mov", "[rax+32], rdx"),
            ins("mov", "qword ptr [rax+40], 0"),
            ins("mov", "dword ptr [rax+48], 1"),
            ins("ret", ""),
        ];
        let raw = scan_ctor_field_writes(&ctor, 8);
        let raw_offsets: Vec<usize> = raw.iter().map(|f| f.offset).collect();
        assert_eq!(raw_offsets, vec![8, 16, 24, 32, 40, 48], "{raw:?}");

        let bases = vec![BaseClassInfo::new("Base", 0, 24)];
        let layout = layout_for_class(
            "Derived",
            &bases,
            2,
            &["Derived::foo".to_string(), "Derived::~Derived".to_string()],
            Some(&ctor),
            8,
        );

        assert_eq!(layout.base_end, 24);
        let got: Vec<(usize, usize, &str)> = layout
            .fields
            .iter()
            .map(|f| (f.offset, f.size_hint, f.name.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (24, 4, "field_0"),
                (32, 8, "field_1"),
                (40, 8, "field_2"),
                (48, 4, "field_3"),
            ],
            "{layout:?}"
        );
        // Last field ends at 52; the estimate rounds up to ptr alignment.
        assert_eq!(layout.size, 56);
        assert_eq!(layout.methods.len(), 2);
    }

    #[test]
    fn no_ctor_falls_back_to_base_prefix_and_vptr_floor() {
        let bases = vec![BaseClassInfo::new("Base", 0, 24)];
        // Vtable-only: slot count/method names say nothing about the
        // object size, so no own fields and no slot-derived size.
        let layout = layout_for_class(
            "Derived",
            &bases,
            3,
            &["m0".to_string(), "m1".to_string(), "m2".to_string()],
            None,
            8,
        );
        assert!(layout.fields.is_empty(), "{layout:?}");
        assert_eq!(layout.base_end, 24);
        assert_eq!(layout.size, 24);
        assert_eq!(layout.vtable_slot_count, 3);
        assert_eq!(layout.methods, vec!["m0", "m1", "m2"]);

        // Nothing at all: the stub convention's one-pointer floor.
        let bare = layout_for_class("Bare", &[], 2, &[], None, 8);
        assert!(bare.fields.is_empty());
        assert_eq!(bare.size, 8);
        let empty_ctor = layout_for_class("Bare", &[], 0, &[], Some(&[]), 8);
        assert_eq!(empty_ctor.size, 8);
        assert!(empty_ctor.fields.is_empty());
    }

    #[test]
    fn virtual_base_does_not_extend_the_prefix() {
        let bases = vec![BaseClassInfo::virtual_base("VBase", 8, 16)];
        let ctor = vec![
            ins("mov", "rax, rcx"),   // MSVC this -> rax
            ins("mov", "[rax], rdx"), // offset 0, no vtable: a real field
            ins("mov", "[rax+8], eax"),
            ins("ret", ""),
        ];
        let layout = layout_for_class("D", &bases, 0, &[], Some(&ctor), 8);
        assert_eq!(layout.base_end, 0, "{layout:?}");
        let got: Vec<usize> = layout.fields.iter().map(|f| f.offset).collect();
        assert_eq!(got, vec![0, 8]);
        assert_eq!(layout.size, 16); // end 12 rounds up to 16
    }

    #[test]
    fn call_clears_caller_saved_this_aliases_only() {
        let ctor = vec![
            ins("mov", "[rdi+8], eax"), // seeded SysV this, before any copy
            ins("mov", "rbx, rdi"),     // callee-saved copy survives calls
            ins("mov", "rax, rdi"),
            ins("call", "0x4010"),
            ins("mov", "[rax+16], ecx"), // rax clobbered by the call: ignored
            ins("mov", "[rbx+24], edx"), // rbx still holds this
            ins("mov", "rcx, [rbx+8]"),  // load: not a store, no demotion issue
            ins("ret", ""),
        ];
        let layout = layout_for_class("C", &[], 0, &[], Some(&ctor), 8);
        let got: Vec<(usize, usize)> = layout
            .fields
            .iter()
            .map(|f| (f.offset, f.size_hint))
            .collect();
        assert_eq!(got, vec![(8, 4), (24, 4)], "{layout:?}");
    }

    #[test]
    fn overlapping_stores_merge_to_the_widest_width() {
        let ctor = vec![
            ins("mov", "rax, rdi"),
            ins("mov", "[rax+8], eax"),
            ins("mov", "[rax+8], rax"),
            ins("mov", "byte ptr [rax+16], al"),
            ins("mov", "[rax+24], 0"), // unsized immediate: ptr-sized guess
            ins("ret", ""),
        ];
        let layout = layout_for_class("C", &[], 0, &[], Some(&ctor), 8);
        let got: Vec<(usize, usize)> = layout
            .fields
            .iter()
            .map(|f| (f.offset, f.size_hint))
            .collect();
        assert_eq!(got, vec![(8, 8), (16, 1), (24, 8)], "{layout:?}");
        assert_eq!(layout.size, 32);
    }

    #[test]
    fn register_layout_merges_into_the_rtti_stub() {
        // The shape rtti.rs leaves behind: size 8, _vptr at 0 plus
        // vtable slot pseudo-fields at their vtable offsets (16, 24).
        let mut db = Database::default();
        db.local_types.push(LocalType {
            name: "Derived".to_string(),
            size: 8,
            fields: vec![
                ("void**".to_string(), "_vptr".to_string(), 0),
                ("void*".to_string(), "slot0_m".to_string(), 16),
                ("void*".to_string(), "slot1_n".to_string(), 24),
            ],
        });
        let ctor = vec![
            ins("mov", "rax, rdi"),
            ins("mov", "[rax], rdx"),    // vptr store: suppressed (vtable)
            ins("mov", "[rax+8], ecx"),  // own field at 8
            ins("mov", "[rax+16], rdx"), // collides with slot0: stub wins
            ins("ret", ""),
        ];
        let layout = layout_for_class("Derived", &[], 2, &["m".to_string()], Some(&ctor), 8);
        assert!(!register_layout(&mut db, &layout)); // existing type

        let ty = &db.local_types[0];
        assert_eq!(ty.size, 24, "{ty:?}"); // grew from the stub's 8
        assert_eq!(
            ty.fields,
            vec![
                ("void**".to_string(), "_vptr".to_string(), 0),
                ("void*".to_string(), "slot0_m".to_string(), 16),
                ("void*".to_string(), "slot1_n".to_string(), 24),
                ("u32".to_string(), "field_0".to_string(), 8),
            ],
            "{ty:?}"
        );
        // Idempotent: a second registration adds nothing.
        assert!(!register_layout(&mut db, &layout));
        assert_eq!(db.local_types[0].fields.len(), 4);
    }

    #[test]
    fn register_layout_creates_the_type_when_missing() {
        let mut db = Database::default();
        let ctor = vec![
            ins("mov", "rax, rcx"),
            ins("mov", "qword ptr [rax+8], 0x1234"),
            ins("ret", ""),
        ];
        let layout = layout_for_class("New", &[], 0, &[], Some(&ctor), 8);
        assert!(register_layout(&mut db, &layout));
        let ty = &db.local_types[0];
        assert_eq!(ty.name, "New");
        assert_eq!(ty.size, 16);
        assert_eq!(
            ty.fields,
            vec![("void*".to_string(), "field_0".to_string(), 8)]
        );
    }
}
