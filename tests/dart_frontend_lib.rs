//! Dart frontend (`by_id("dart")` / `frontends::dart::dart_style`): synthetic
//! canonical lines and a full `decompile` pass over a demo-format database.

use decompilation_craft::decompilers::by_id;
use decompilation_craft::decompilers::frontends::dart::{
    dart_style, decompile, parse_dart_declaration, parse_dart_header, render_dart_decl,
};
use decompilation_craft::model::{Database, Function, PseudoLine};

fn stub_func(name: &str) -> Function {
    Function {
        addr: 0x401000,
        end: 0x401100,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn pl(indent: u8, text: &str, addr: Option<u64>) -> PseudoLine {
    PseudoLine::new(indent, text, addr)
}

fn joined(lines: &[PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn synthetic_lines() -> Vec<PseudoLine> {
    vec![
        pl(
            0,
            "int __fastcall check_port(const char *input, unsigned __int64 len)",
            Some(0x401000),
        ),
        pl(0, "{", Some(0x401000)),
        pl(1, "int total; // accumulator", Some(0x401002)),
        pl(1, "total = 0;", Some(0x401003)),
        pl(1, "unsigned int i;", Some(0x401004)),
        pl(1, "double ratio = 0.5;", Some(0x401006)),
        pl(1, "char *msg = \"ready\";", Some(0x401008)),
        pl(1, "; whole line note", Some(0x40100A)),
        pl(1, "/* block note */", Some(0x40100B)),
        pl(1, "if ( !input || len == 0 ) // guard", Some(0x40100C)),
        pl(2, "return 0; // empty", Some(0x40100E)),
        pl(1, "for ( i = 0; i < 10; ++i )", Some(0x401012)),
        pl(1, "{", Some(0x401014)),
        pl(2, "total = total + i;", Some(0x401016)),
        pl(1, "}", Some(0x401018)),
        pl(1, "dart_log(msg, len); // runtime", Some(0x40101A)),
        pl(1, "return (int)total;", Some(0x40101C)),
        pl(0, "LABEL_4:", Some(0x40101E)),
        pl(1, "goto LABEL_4;", Some(0x401020)),
        pl(0, "}", Some(0x401022)),
    ]
}

#[test]
fn backend_registration() {
    let backend = by_id("dart");
    assert_eq!(backend.id(), "dart");
    assert_eq!(backend.name(), "Dart style");
    assert!(
        decompilation_craft::decompilers::all()
            .iter()
            .any(|b| b.id() == "dart")
    );
}

#[test]
fn header_type_mapping_and_calling_conventions() {
    let func = stub_func("check_port");
    let hdr = parse_dart_header(
        "int __fastcall check_port(const char *input, unsigned __int64 len)",
        &func,
    );
    assert_eq!(hdr.render(), "int check_port(String input, int len) {");

    let wide = parse_dart_header(
        "__int64 __cdecl wide(unsigned char *buf, unsigned *flags, void *ctx, \
         __int8 small, __int32 n, short s, _Bool ok, float f, double d, void *unused)",
        &stub_func("wide"),
    );
    assert_eq!(
        wide.render(),
        "int wide(String buf, int flags, dynamic ctx, int small, int n, \
         int s, bool ok, double f, double d, dynamic unused) {"
    );

    let empty = parse_dart_header("void __fastcall nop(void)", &stub_func("nop"));
    assert_eq!(empty.render(), "void nop() {");
}

#[test]
fn declaration_parsing_and_final_var_rendering() {
    let final_decl = parse_dart_declaration("char *label = \"hi\";").expect("final decl");
    assert_eq!(final_decl.name, "label");
    assert_eq!(final_decl.ty, "String");
    assert_eq!(
        render_dart_decl(&final_decl, true),
        "final String label = \"hi\""
    );
    assert_eq!(render_dart_decl(&final_decl, false), "var label = \"hi\"");

    let mutable = parse_dart_declaration("unsigned int count;").expect("mutable decl");
    assert_eq!(mutable.ty, "int");
    assert_eq!(render_dart_decl(&mutable, false), "var count");

    let arr = parse_dart_declaration("char buf[16];").expect("array decl");
    assert_eq!(arr.ty, "List<int>");
    assert_eq!(render_dart_decl(&arr, true), "final List<int> buf");
}

#[test]
fn body_final_var_first_use_comments_and_semicolons() {
    let func = stub_func("check_port");
    let text = joined(&dart_style(synthetic_lines(), &func));
    assert!(
        text.contains("int check_port(String input, int len) {"),
        "{text}"
    );
    assert!(text.contains("// accumulator"), "{text}");
    assert!(text.contains("// guard"), "{text}");
    assert!(text.contains("// empty"), "{text}");
    assert!(text.contains("// runtime"), "{text}");
    assert!(text.contains("// whole line note"), "{text}");
    assert!(text.contains("// block note"), "{text}");
    assert!(text.contains("// LABEL_4:"), "{text}");
    assert!(text.contains("// jump to LABEL_4"), "{text}");
    assert!(text.contains("final double ratio = 0.5"), "{text}");
    assert!(text.contains("final String msg = \"ready\""), "{text}");
    assert!(text.contains("final int total = 0"), "{text}");
    assert!(text.contains("var i;"), "{text}");
    assert!(text.contains("dart_log(msg, len)"), "{text}");
    assert!(text.contains("return total"), "{text}");
    assert!(text.contains("for ( i = 0; i < 10; ++i )"), "{text}");
    assert!(!text.contains("(int)total"), "{text}");
    // Semicolons are dropped from statements (only `for (...)` separators stay).
    for line in text.lines() {
        if !line.trim_start().starts_with("for (") {
            assert!(
                !line.trim_end().ends_with(';'),
                "trailing semicolon: {line}"
            );
        }
    }
    assert!(text.trim_end().ends_with('}'), "{text}");
    let addr = dart_style(synthetic_lines(), &func)
        .into_iter()
        .find(|l| l.text.contains("dart_log"))
        .expect("dart_log line");
    assert_eq!(addr.addr, Some(0x40101A));
}

#[test]
fn decompile_full_path_and_mangled_calls() {
    let mut db = Database::default();
    db.format = "demo".into();
    let mut func = stub_func("_Z7computePKcm");
    func.pseudo = vec![
        pl(
            0,
            "__int64 __fastcall _Z7computePKcm(char *a1, __int64 a2)",
            Some(0x402000),
        ),
        pl(0, "{", Some(0x402000)),
        pl(1, "char *s = 'A';", Some(0x402002)),
        pl(1, "_Z4puti(a2); /* call */", Some(0x402004)),
        pl(1, "$s7myFuncyyF(a1); // dart mangled", Some(0x402006)),
        pl(1, "return 1;", Some(0x402008)),
        pl(0, "}", Some(0x40200A)),
    ];
    let text = joined(&decompile(&db, &func));
    assert!(text.contains("int compute(String a1, int a2) {"), "{text}");
    assert!(text.contains("final String s = 'A'"), "{text}");
    assert!(text.contains("puti(a2) // call"), "{text}");
    assert!(text.contains("$s7myFuncyyF(a1) // dart mangled"), "{text}");
    assert!(text.contains("return 1"), "{text}");
    assert!(!text.lines().any(|l| l.trim_end().ends_with(';')), "{text}");
}

#[test]
fn non_dart_input_never_panics_and_stays_dart_flavoured() {
    let func = stub_func("weird_name");
    let lines = vec![
        pl(0, "??? not a prototype", Some(0x10)),
        pl(1, "while ( x != 0 ) { some_unknown_op(a, b); }", Some(0x11)),
        pl(1, "do { x--; } while ( x > 0 );", Some(0x12)),
        pl(1, "else if ( z )", Some(0x13)),
        pl(1, "assert(x >= 0);", Some(0x14)),
        pl(0, "}", Some(0x15)),
    ];
    let text = joined(&dart_style(lines, &func));
    assert!(text.contains("void weird_name() {"), "{text}");
    assert!(text.contains("some_unknown_op(a, b)"), "{text}");
    assert!(text.contains("assert(x >= 0)"), "{text}");
    assert!(text.trim_end().ends_with('}'), "{text}");
}
