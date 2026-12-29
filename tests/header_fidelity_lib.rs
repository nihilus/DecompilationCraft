//! Header-propagated types in decompiled output: prototype parameter
//! names from a header/DWARF prototype replace the lifter's `aN`, and
//! a deref of a typed base at a field offset renders as `base->field`
//! (pointer) or `base.field` (by value) when the offset matches
//! exactly one `LocalType` field.
//!
//! Synthetic cases use hand-encoded x86-64 (`format = "raw"`, so the
//! lifter runs) with `mov eax,[rdi+4]; add eax,[rdi]; ret` bodies.
//! The live case is env-gated (`DC_LIVE_EXE`/`DC_LIVE_HDR`, see
//! `live_mingw_header_example`) so a plain `cargo test` stays hermetic.

use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, LocalType};

fn point() -> LocalType {
    LocalType {
        name: "Point".to_string(),
        size: 16,
        fields: vec![
            ("int".to_string(), "x".to_string(), 0),
            ("int".to_string(), "y".to_string(), 4),
            ("long".to_string(), "z".to_string(), 8),
        ],
    }
}

fn make_func(name: &str, addr: u64, bytes: &[u8], prototype: &str) -> Function {
    Function {
        addr,
        end: addr + bytes.len() as u64,
        name: name.to_string(),
        instructions: linear_sweep(bytes, addr),
        pseudo: Vec::new(),
        prototype: prototype.to_string(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn load_y_then_x() -> Vec<u8> {
    vec![
        0x8B, 0x47, 0x04, // mov eax, [rdi+4]   (p->y)
        0x03, 0x07, //       add eax, [rdi]     (p->x)
        0xC3, //             ret
    ]
}

fn db_with(func: Function, types: Vec<LocalType>) -> Database {
    let mut db = Database::new("header-fidelity", "x86-64");
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.local_types = types;
    db.functions = vec![func];
    db
}

fn text_of(lines: &[decompilation_craft::model::PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn both_backends(db: &Database) -> (String, String) {
    let f = &db.functions[0];
    let hex = text_of(&decompilation_craft::decompilers::by_id("hexrays").decompile(db, f));
    let cpp = text_of(&decompilation_craft::decompilers::frontends::cpp::decompile(db, f));
    (hex, cpp)
}

#[test]
fn pointer_param_renders_arrow_fields_and_header_name() {
    let f = make_func("f", 0x1000, &load_y_then_x(), "int f(Point *p)");
    let db = db_with(f, vec![point()]);
    let (hex, cpp) = both_backends(&db);
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(
            text.contains("Point *p"),
            "{label} header name/type:\n{text}"
        );
        assert!(text.contains("p->y"), "{label} offset-4 field:\n{text}");
        assert!(text.contains("p->x"), "{label} offset-0 field:\n{text}");
        assert!(
            !text.contains("*(p + 4)"),
            "{label} raw deref remains:\n{text}"
        );
        assert!(
            !text.contains("a1"),
            "{label} lifter arg name remains:\n{text}"
        );
    }
}

#[test]
fn by_value_param_renders_dot_field() {
    let f = make_func("g", 0x1000, &load_y_then_x(), "int g(Point v)");
    let db = db_with(f, vec![point()]);
    let (hex, cpp) = both_backends(&db);
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(text.contains("Point v"), "{label} header:\n{text}");
        assert!(text.contains("v.y"), "{label} offset-4 field:\n{text}");
        assert!(text.contains("v.x"), "{label} offset-0 field:\n{text}");
        assert!(
            !text.contains("v->"),
            "{label} pointer access on value:\n{text}"
        );
    }
}

#[test]
fn no_prototype_keeps_raw_deref() {
    let f = make_func("f", 0x1000, &load_y_then_x(), "");
    let db = db_with(f, vec![point()]);
    let (hex, cpp) = both_backends(&db);
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(!text.contains("->y"), "{label} guessed a field:\n{text}");
        assert!(text.contains("a1"), "{label} lost the lifter name:\n{text}");
    }
}

#[test]
fn shared_offset_is_never_guessed() {
    // Union-shaped type: two fields share offset 0.
    let u = LocalType {
        name: "U".to_string(),
        size: 8,
        fields: vec![
            ("int".to_string(), "a".to_string(), 0),
            ("long".to_string(), "b".to_string(), 0),
        ],
    };
    let bytes = [0x8B, 0x07, 0xC3]; // mov eax, [rdi]; ret
    let f = make_func("h", 0x1000, &bytes, "int h(U *p)");
    let db = db_with(f, vec![u]);
    let (hex, cpp) = both_backends(&db);
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(!text.contains("->a"), "{label} picked a union arm:\n{text}");
        assert!(!text.contains("->b"), "{label} picked a union arm:\n{text}");
    }
}

#[test]
fn unknown_offset_is_left_alone() {
    // Offset 2 is inside `x` (bytes 0..4): no field starts there.
    let bytes = [0x8B, 0x47, 0x02, 0xC3]; // mov eax, [rdi+2]; ret
    let f = make_func("f", 0x1000, &bytes, "int f(Point *p)");
    let db = db_with(f, vec![point()]);
    let (hex, cpp) = both_backends(&db);
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(!text.contains("p->"), "{label} invented a field:\n{text}");
    }
}

#[test]
fn windows_rcx_param_renders_arrow_fields() {
    // PE x64 leaf: `mov eax,[rcx+4]; add eax,[rcx]; ret`. The lifter
    // numbers rcx as a4 (SysV order, no frame), so the header lists
    // a1..a4 placeholders; fidelity must map the sole prototype
    // parameter to a4, not a1.
    let bytes = [0x8B, 0x41, 0x04, 0x03, 0x01, 0xC3];
    let f = make_func("f", 0x1000, &bytes, "int f(Point *p)");
    let mut db = db_with(f, vec![point()]);
    db.format = "pe".to_string();
    let (hex, cpp) = both_backends(&db);
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(text.contains("Point *p"), "{label} header:\n{text}");
        assert!(text.contains("p->y"), "{label} rcx+4 field:\n{text}");
        assert!(text.contains("p->x"), "{label} rcx field:\n{text}");
        assert!(!text.contains("a4"), "{label} lifter name remains:\n{text}");
        assert!(
            !text.contains("field_"),
            "{label} generic field remains:\n{text}"
        );
    }
}

#[test]
fn demangled_name_matches_header_prototype() {
    // Loaders demangle Itanium names to `sum_point(Point*)`; the
    // header prototype `sum_point` must still match, and Point's
    // LP64 offsets (x@0, y@4, z@8) must land in local_types.
    let dir = std::env::temp_dir().join(format!("dc-hdrfid-{}-demangled", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let hdr = dir.join("point.hpp");
    std::fs::write(
        &hdr,
        "struct Point { int x; int y; long z; };\nint sum_point(Point *p);\n",
    )
    .expect("write header");
    let mut db = Database::new("demangled-match", "x86_64");
    db.format = "pe".to_string();
    db.functions = vec![
        make_func("sum_point(Point*)", 0x1000, &[0xC3], ""),
        make_func(
            "sum_point(Point*)",
            0x2000,
            &[0xC3],
            "__int64 __fastcall sum_point(Point*)(__int64 a1, __int64 a2)",
        ),
    ];
    let msgs = decompilation_craft::symbols::cheader::apply_cheader(&mut db, &hdr)
        .expect("header applies");
    assert!(
        msgs.iter().any(|m| m.contains("1 prototype(s) matched")),
        "prototype not matched: {msgs:?}"
    );
    let proto = &db.functions[0].prototype;
    assert!(
        proto.contains("sum_point") && proto.contains("Point") && proto.contains('p'),
        "prototype text: {proto}"
    );
    // A lifter-generated aN prototype (what finalize stores) is
    // replaced too; named DWARF-style prototypes are not.
    let generated = &db.functions[1].prototype;
    assert!(
        generated.contains("Point") && generated.contains('p') && !generated.contains("a1"),
        "generated prototype not replaced: {generated}"
    );
    let fields: Vec<(String, usize)> = db
        .local_types
        .iter()
        .find(|t| t.name == "Point")
        .map(|t| t.fields.iter().map(|f| (f.1.clone(), f.2)).collect())
        .expect("Point type parsed");
    assert_eq!(
        fields,
        vec![
            ("x".to_string(), 0),
            ("y".to_string(), 4),
            ("z".to_string(), 8),
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Live evidence: build with mingw g++ a program using a struct with
/// named fields plus a `.hpp` declaring it and prototypes, then run
/// with `DC_LIVE_EXE=/path/live.exe DC_LIVE_HDR=/path/point.hpp`.
/// Prints the hexrays + cpp rendering of `sum_point` for the record
/// and asserts the header fields show up. No env vars: passes trivially.
#[test]
fn live_mingw_header_example() {
    let (Ok(exe), Ok(hdr)) = (std::env::var("DC_LIVE_EXE"), std::env::var("DC_LIVE_HDR")) else {
        return;
    };
    let bytes = std::fs::read(&exe).expect("live exe readable");
    let mut db = decompilation_craft::formats::load_with(
        &bytes,
        Some(std::path::PathBuf::from(&exe)),
        None,
        None,
    )
    .expect("live exe loads");
    let msgs =
        decompilation_craft::symbols::cheader::apply_cheader(&mut db, std::path::Path::new(&hdr))
            .expect("live header parses");
    for m in &msgs {
        eprintln!("{m}");
    }
    let idx = db
        .functions
        .iter()
        .position(|f| f.name.contains("sum_point"))
        .expect("sum_point present");
    eprintln!("prototype: {}", db.functions[idx].prototype);
    eprintln!(
        "local_types: {:?}",
        db.local_types
            .iter()
            .map(|t| (t.name.clone(), t.fields.clone()))
            .collect::<Vec<_>>()
    );
    let (hex, cpp) = {
        let f = db.functions[idx].clone();
        (
            text_of(&decompilation_craft::decompilers::by_id("hexrays").decompile(&db, &f)),
            text_of(&decompilation_craft::decompilers::frontends::cpp::decompile(&db, &f)),
        )
    };
    eprintln!("--- hexrays sum_point ---\n{hex}\n--- cpp sum_point ---\n{cpp}");
    for (label, text) in [("hexrays", &hex), ("cpp", &cpp)] {
        assert!(text.contains("->y"), "{label} live field access:\n{text}");
        assert!(text.contains("->z"), "{label} live field access:\n{text}");
    }
}
