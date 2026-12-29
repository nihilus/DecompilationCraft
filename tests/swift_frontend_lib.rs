//! Swift frontend / backend (`src/decompiler/frontends/swift.rs`,
//! `SwiftBackend` in `src/decompiler/mod.rs`):
//!
//! - synthetic canonical lines (demo database preserves them verbatim) exercise
//!   header/type/declaration/comment/control-flow restyling;
//! - real x86-64 instructions exercise the shared IR path through `by_id`;
//! - no line is dropped and no C semicolon remains in emitted code.

use decompilation_craft::decompilers::{DecompilerBackend, all, by_id};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, PseudoLine};

fn demo_func(name: &str, lines: &[&str]) -> (Database, Function) {
    let mut db = Database::default();
    db.format = "demo".into();
    let f = Function {
        addr: 0x1000,
        end: 0x1100,
        name: name.into(),
        instructions: Vec::new(),
        pseudo: lines.iter().map(|s| PseudoLine::new(0, *s, None)).collect(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    db.functions.push(f.clone());
    (db, f)
}

fn texts(lines: &[PseudoLine]) -> Vec<String> {
    lines.iter().map(|l| l.text.clone()).collect()
}

fn swift(db: &Database, f: &Function) -> Vec<String> {
    texts(&by_id("swift").decompile(db, f))
}

#[test]
fn header_maps_c_types_and_parameters() {
    let (db, f) = demo_func(
        "compute",
        &[
            "__int64 __fastcall compute(__int64 a1, unsigned __int64 a2, char *a3)",
            "{",
            "  __int64 v1;",
            "  v1 = a1;",
            "  return v1;",
            "}",
        ],
    );
    let out = swift(&db, &f);
    assert_eq!(
        out[0], "func compute(param1: Int, param2: UInt, param3: String) -> Int {",
        "{out:?}"
    );
    assert_eq!(out[1], "var v1: Int", "{out:?}");
    assert_eq!(out[2], "param1 = param1", "{out:?}");
    assert_eq!(out[3], "return param1", "{out:?}");
    assert_eq!(out.last().unwrap(), "}");
    assert_eq!(out.len(), 6, "{out:?}");
}

#[test]
fn let_and_var_follow_subsequent_assignments() {
    let (db, f) = demo_func(
        "types",
        &[
            "void __fastcall types(__int32 a1, __int16 a2, __int8 a3, _Bool a4, float a5, double a6, void *a7, unsigned int a8)",
            "{",
            "  int v1 = 5;",
            "  unsigned __int64 v2 = 7;",
            "  double d1 = 2.5;",
            "  bool flag = 1;",
            "  int v3 = 1;",
            "  v3 = v3 + 1;",
            "  float f1;",
            "  f1 = a5;",
            "  __int16 s1 = a2;",
            "  __int8 c1 = a3;",
            "  char *name = 0;",
            "  return;",
            "}",
        ],
    );
    let out = swift(&db, &f);
    assert_eq!(
        out[0],
        "func types(param1: Int32, param2: Int16, param3: Int8, param4: Bool, param5: Float, param6: Double, param7: UnsafeMutableRawPointer, param8: UInt) {",
        "{out:?}"
    );
    assert!(out.contains(&"let v1: Int = 5".to_string()), "{out:?}");
    assert!(out.contains(&"let v2: UInt = 7".to_string()), "{out:?}");
    assert!(out.contains(&"let d1: Double = 2.5".to_string()), "{out:?}");
    assert!(out.contains(&"let flag: Bool = 1".to_string()), "{out:?}");
    assert!(out.contains(&"var v3: Int = 1".to_string()), "{out:?}");
    assert!(out.contains(&"var f1: Float".to_string()), "{out:?}");
    assert!(
        out.contains(&"let s1: Int16 = param2".to_string()),
        "{out:?}"
    );
    assert!(
        out.contains(&"let c1: Int8 = param3".to_string()),
        "{out:?}"
    );
    assert!(out.contains(&"var name: String = 0".to_string()), "{out:?}");
    assert!(out.iter().all(|l| !l.contains(';')), "{out:?}");
    assert_eq!(out.len(), 14, "{out:?}");
}

#[test]
fn comments_control_flow_guard_and_runtime_calls() {
    let (db, f) = demo_func(
        "flow",
        &[
            "__int64 __fastcall flow(__int64 a1, char *a2)",
            "{",
            "  // str: \"hello;world\"",
            "  if (!a1) return;",
            "  if ( a1 < 5 )",
            "  {",
            "    swift_allocObject(a1, 16, 7);",
            "    if (a2 == NULL) goto LABEL_1;",
            "  }",
            "  while (a1 > 0)",
            "  {",
            "    a1--;",
            "  }",
            "LABEL_1:",
            "  /* empty */",
            "  return a1;",
            "}",
        ],
    );
    let out = swift(&db, &f);
    assert_eq!(
        out[0], "func flow(param1: Int, param2: String) -> Int {",
        "{out:?}"
    );
    assert_eq!(out[2], "// str: \"hello;world\"", "{out:?}");
    assert_eq!(out[3], "guard param1 else { return }", "{out:?}");
    assert_eq!(out[6], "swift_allocObject(param1, 16, 7)", "{out:?}");
    assert!(out.contains(&"// jump to LABEL_1".to_string()), "{out:?}");
    assert!(out.contains(&"// LABEL_1:".to_string()), "{out:?}");
    assert!(out.contains(&"// empty".to_string()), "{out:?}");
    assert!(out.contains(&"param2 == nil".to_string()), "{out:?}");
    assert_eq!(out.len(), 17, "{out:?}");
}

#[test]
fn swift_init_symbol_and_mangled_callees_are_preserved() {
    let mangled = "$s7MyApp7PersonC4nameSS_tcfC";
    let (db, f) = demo_func(
        mangled,
        &[
            &format!("__int64 __fastcall {mangled}(__int64 a1)"),
            "{",
            &format!("  {mangled}(a1);"),
            "  return a1;",
            "}",
        ],
    );
    let out = swift(&db, &f);
    assert_eq!(out[0], "func init(param1: Int) {", "{out:?}");
    assert_eq!(out[2], format!("{mangled}(param1)"), "{out:?}");
}

#[test]
fn real_instructions_exercise_shared_ir_and_registry() {
    let backend = by_id("swift");
    assert_eq!(backend.id(), "swift");
    assert_eq!(backend.name(), "Swift style");
    assert!(all().iter().any(|b| b.id() == "swift"));

    let ins = linear_sweep(&[0x89, 0xf8, 0x01, 0xf0, 0xc3], 0x1000);
    assert!(!ins.is_empty());
    let f = Function {
        addr: 0x1000,
        end: 0x1005,
        name: "sub_1000".into(),
        instructions: ins,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut db = Database::default();
    db.isa = "x86_64".into();
    let out = texts(&backend.decompile(&db, &f));
    assert!(out[0].starts_with("func sub_1000("), "{out:?}");
    assert!(out[0].ends_with("-> Int {"), "{out:?}");
    assert_eq!(out.last().map(String::as_str), Some("}"), "{out:?}");
    assert!(out.len() >= 3, "{out:?}");
    assert!(out.iter().all(|l| !l.contains(';')), "{out:?}");
}
