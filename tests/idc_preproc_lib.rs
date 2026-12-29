//! Tests for the IDC preprocessor (`#include <idc.idc>` no-op, local
//! `#include` inlining, `#define` object/function-like macros, `#undef`,
//! conditional inclusion) and for legacy PascalCase call-name resolution
//! (`NextHead`, `GetMnem`, ...), against a recording stub host.

mod common;
use common::unique_temp_dir as temp_script_dir;

use decompilation_craft::idc::{
    IdcHost, IdcValue, run_script_capturing, run_script_capturing_in_dir,
};

#[derive(Default)]
struct StubHost {
    calls: Vec<String>,
}

impl IdcHost for StubHost {
    fn call(&mut self, name: &str, args: &[IdcValue]) -> Result<IdcValue, String> {
        self.calls.push(name.to_string());
        Ok(match name {
            "next_head" => IdcValue::Int(0x401000),
            "prev_head" => IdcValue::Int(0x400000),
            "print_insn_mnem" => IdcValue::Str("mov".to_string()),
            "get_operand_value" => IdcValue::Int(7),
            "get_item_size" => IdcValue::Int(5),
            "get_segm_name" => IdcValue::Str(".text".to_string()),
            "get_first_seg" => IdcValue::Int(0x400000),
            "get_next_seg" => IdcValue::Int(0x402000),
            "get_strlit_contents" => IdcValue::Str("s3cr3t".to_string()),
            "get_cmt" => IdcValue::Str("note".to_string()),
            "set_cmt" => IdcValue::Int(1),
            "SegStart" => IdcValue::Int(0x400000),
            "SegEnd" => IdcValue::Int(0x401000),
            "MinEA" => IdcValue::Int(0x400000),
            "GetFunctionName" => IdcValue::Int(42),
            other => {
                let _ = args;
                return Err(format!("unknown IDC function {other}"));
            }
        })
    }
}

fn run_ok(source: &str) -> (IdcValue, Vec<String>, StubHost) {
    let mut host = StubHost::default();
    let (result, lines) = run_script_capturing(source, &mut host);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{source}"));
    (value, lines, host)
}

fn run_err(source: &str) -> String {
    let mut host = StubHost::default();
    run_script_capturing(source, &mut host)
        .0
        .expect_err("expected script error")
}

fn int_ok(source: &str) -> i64 {
    match run_ok(source).0 {
        IdcValue::Int(i) => i,
        other => panic!("expected int, got {other:?}\n{source}"),
    }
}

#[test]
fn builtin_idc_include_is_noop() {
    assert_eq!(int_ok("#include <idc.idc>\nreturn 5;"), 5);
    assert_eq!(int_ok("#include <idc/idc.idc>\nreturn 6;"), 6);
    assert_eq!(
        int_ok("  #include <idc.idc> // header\n#define __IDC_IDC__\nreturn 7;"),
        7
    );
    // The common guard idiom around script bodies.
    let src = "#ifndef __IDC_IDC__\n#define __IDC_IDC__\nreturn 8;\n#endif\n";
    assert_eq!(int_ok(src), 8);
}

#[test]
fn object_like_define_substitutes_in_arithmetic() {
    assert_eq!(
        int_ok("#define BASE 40\n#define STEP 2\nreturn BASE + STEP;"),
        42
    );
    assert_eq!(int_ok("#define OFF (-0x10)\nreturn 0x20 + OFF;"), 16);
    // Trailing comment on the define line must not leak into uses.
    assert_eq!(int_ok("#define V 5 // five\nreturn V;"), 5);
    // Not inside string or char literals.
    assert_eq!(int_ok("#define X 99\nreturn strlen(\"X\");"), 1);
    assert_eq!(int_ok("#define X 99\nreturn 'X';"), 88);
    // A commented-out define has no effect.
    assert_eq!(int_ok("//#define X 5\nreturn X;"), 0);
    // Redefinition replaces.
    assert_eq!(int_ok("#define X 1\n#define X 2\nreturn X;"), 2);
    // A self-referential body terminates: the inner use is left as the
    // (unset) variable, not expanded forever.
    assert_eq!(int_ok("#define X (X + 1)\nreturn X;"), 1);
}

#[test]
fn function_like_define_substitutes_parameters() {
    assert_eq!(
        int_ok("#define TWICE(x) ((x) + (x))\nreturn TWICE(21);"),
        42
    );
    assert_eq!(
        int_ok("#define ADD(a, b) ((a) + (b))\nreturn ADD(20, ADD(1, 1));"),
        22
    );
    assert_eq!(
        int_ok("#define LEN(s) strlen(s)\nreturn LEN(\"hello\") + LEN(\"\");"),
        5
    );
    // Object-like macro expanding through another macro.
    assert_eq!(
        int_ok("#define INNER 10\n#define OUTER (INNER + 1)\nreturn OUTER;"),
        11
    );
    // A function-like name without a following '(' is left alone.
    assert_eq!(int_ok("#define F(x) ((x) + 1)\nreturn F;"), 0);
}

#[test]
fn undef_removes_a_macro() {
    assert_eq!(
        int_ok("#define V 5\n#undef V\nreturn V;"),
        0,
        "after #undef the name is a plain (unset) variable again"
    );
    // Conditional inclusion sees the removal.
    let src = "#define V 5\n#undef V\n#ifdef V\nreturn 1;\n#else\nreturn 2;\n#endif\n";
    assert_eq!(int_ok(src), 2);
}

#[test]
fn conditional_inclusion_branches() {
    assert_eq!(
        int_ok("#ifdef NOPE\nreturn 1;\n#else\nreturn 3;\n#endif\n"),
        3
    );
    assert_eq!(
        int_ok("#define X\n#ifndef X\nreturn 1;\n#else\nreturn 4;\n#endif\n"),
        4
    );
    // Nested conditionals in a not-taken branch stay balanced.
    let src = "#ifdef NOPE\n#ifdef ALSO_NOPE\nreturn 1;\n#endif\n#else\nreturn 9;\n#endif\n";
    assert_eq!(int_ok(src), 9);
    // #if over a defined-as-0 flag, defined(), and negation.
    assert_eq!(
        int_ok("#define DEBUG 0\n#if DEBUG\nreturn 1;\n#else\nreturn 2;\n#endif\n"),
        2
    );
    assert_eq!(int_ok("#if !defined(NOPE)\nreturn 5;\n#endif\n"), 5);
    assert_eq!(
        int_ok("#define ON 1\n#if ON && defined(ON)\nreturn 6;\n#endif\n"),
        6
    );
    // #elif picks the first true branch; comparisons work.
    assert_eq!(
        int_ok(
            "#define V 2\n#if V == 1\nreturn 1;\n#elif V == 2\nreturn 12;\n#else\nreturn 3;\n#endif\n"
        ),
        12
    );
    // An unparseable #if expression is false, not an error.
    assert_eq!(
        int_ok("#if FOO(1) @@\nreturn 1;\n#else\nreturn 13;\n#endif\n"),
        13
    );
    // Integer literals follow C radix rules; arithmetic works, and a
    // function-like macro may appear in the expression.
    assert_eq!(
        int_ok("#if 010 == 8 && 0b101 == 5\nreturn 14;\n#else\nreturn 0;\n#endif\n"),
        14
    );
    assert_eq!(
        int_ok(
            "#define TWICE(x) ((x) + (x))\n#if TWICE(2) == 4 && (1 + 2) * 2 == 6\nreturn 15;\n#else\nreturn 0;\n#endif\n"
        ),
        15
    );
    // Division by zero in #if is unparseable, hence false.
    assert_eq!(
        int_ok("#if 1 / 0\nreturn 1;\n#else\nreturn 16;\n#endif\n"),
        16
    );
    // Blanking inactive lines keeps later error line numbers aligned.
    let err = run_err("#ifdef NOPE\nreturn 1;\n#else\nx = 2;\n#endif\nreturn NoSuchThing(1);");
    assert!(err.contains("line 6"), "{err}");
    let err = run_err("#ifdef X\nreturn 1;\n");
    assert!(err.contains("unterminated conditional"), "{err}");
    let err = run_err("#endif\nreturn 1;");
    assert!(err.contains("#endif without #if"), "{err}");
}

#[test]
fn top_level_return_stops_the_script() {
    let (value, lines, _host) = run_ok("msg(\"a\"); return 7; msg(\"b\");");
    assert_eq!(value, IdcValue::Int(7));
    assert_eq!(lines, vec!["a".to_string()]);
    let (value, _lines, _host) = run_ok("return;");
    assert_eq!(value, IdcValue::Invalid);
}

#[test]
fn legacy_aliases_reach_the_host_under_canonical_names() {
    let cases: [(&str, &str); 14] = [
        ("return NextHead(0);", "next_head"),
        ("return PrevHead(0);", "prev_head"),
        (r#"return GetMnem(0x401000);"#, "print_insn_mnem"),
        (
            r#"return GetOperandValue(0x401000, 0);"#,
            "get_operand_value",
        ),
        ("return ItemSize(0x401000);", "get_item_size"),
        ("return SegName(0x401000);", "get_segm_name"),
        ("return FirstSeg();", "get_first_seg"),
        ("return NextSeg(0);", "get_next_seg"),
        ("return GetString(0x401000);", "get_strlit_contents"),
        ("return GetComment(0x401000);", "get_cmt"),
        ("return get_function_name(0);", "GetFunctionName"),
        ("return GetImageBase();", "MinEA"),
        (r#"return SetComment(0x401000, "x");"#, "set_cmt"),
        ("return SegStart(0);", "SegStart"),
    ];
    for (source, want_name) in cases {
        let (_value, _lines, host) = run_ok(source);
        assert_eq!(host.calls, vec![want_name.to_string()], "script: {source}");
    }
    // Values come back through the canonical dispatch.
    assert_eq!(int_ok("return NextHead(0);"), 0x401000);
    assert_eq!(
        match run_ok(r#"return GetMnem(0x401000);"#).0 {
            IdcValue::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        },
        "mov"
    );
    // Case/underscore variants of the modern names resolve too.
    let (_v, _l, host) = run_ok("return NEXT_HEAD(0);");
    assert_eq!(host.calls, vec!["next_head".to_string()]);
    let (_v, _l, host) = run_ok("return NEXTHEAD(0);");
    assert_eq!(host.calls, vec!["next_head".to_string()]);
    // Exact host names are passed through untouched.
    let (_v, _l, host) = run_ok("return GetFunctionName(0);");
    assert_eq!(host.calls, vec!["GetFunctionName".to_string()]);
    // Unknown names still error with the written name.
    let err = run_err("return NoSuchThing(1);");
    assert!(err.contains("NoSuchThing"), "{err}");
}

#[test]
fn legacy_core_aliases_stay_in_the_core() {
    // Print -> print (core output), Quit -> exit (core stop).
    let (value, lines, host) = run_ok("Print(\"hi\"); return 1;");
    assert_eq!(value, IdcValue::Int(1));
    assert_eq!(lines, vec!["hi".to_string()]);
    assert!(host.calls.is_empty(), "delegated to host: {:?}", host.calls);
    let (value, lines, _host) = run_ok("msg(\"a\"); Quit(); msg(\"b\");");
    assert_eq!(value, IdcValue::Int(0));
    assert_eq!(lines, vec!["a".to_string()]);
    // Case variants of core names resolve inside the core.
    assert_eq!(int_ok("return STRLEN(\"abcd\");"), 4);
    assert_eq!(
        match run_ok(r#"return Sprintf("x=%d", 3);"#).0 {
            IdcValue::Str(s) => s,
            other => panic!("expected string, got {other:?}"),
        },
        "x=3"
    );
}

#[test]
fn case_variant_of_user_function_resolves() {
    assert_eq!(int_ok("static main() { return 42; } return MAIN();"), 42);
}

fn run_in_dir(dir: &std::path::Path, source: &str) -> (IdcValue, Vec<String>, StubHost) {
    let mut host = StubHost::default();
    let (result, lines) = run_script_capturing_in_dir(source, &mut host, dir);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{source}"));
    (value, lines, host)
}

#[test]
fn quoted_include_inlines_relative_to_script_dir() {
    let dir = temp_script_dir("basic");
    std::fs::write(
        dir.join("lib.idc"),
        "#define LIBVAL 42\nstatic libfn() { return LIBVAL + 1; }\n",
    )
    .unwrap();
    let (value, _lines, _host) = run_in_dir(&dir, "#include \"lib.idc\"\nreturn libfn() + LIBVAL;");
    assert_eq!(value, IdcValue::Int(43 + 42));
    // Angle include of a neighbouring file resolves the same way.
    let (value, _lines, _host) = run_in_dir(&dir, "#include <lib.idc>\nreturn LIBVAL;");
    assert_eq!(value, IdcValue::Int(42));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn include_guard_makes_double_include_idempotent() {
    let dir = temp_script_dir("guard");
    std::fs::write(
        dir.join("guarded.idc"),
        "#ifndef GUARDED_IDC\n#define GUARDED_IDC\ng_count = g_count + 1;\n#endif\n",
    )
    .unwrap();
    let (value, _lines, _host) = run_in_dir(
        &dir,
        "g_count = 0;\n#include \"guarded.idc\"\n#include \"guarded.idc\"\nreturn g_count;",
    );
    assert_eq!(value, IdcValue::Int(1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nested_include_resolves_relative_to_including_file() {
    let dir = temp_script_dir("nested");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/deep.idc"), "#define DEEP 7\n").unwrap();
    std::fs::write(
        dir.join("sub/mid.idc"),
        "#include \"deep.idc\"\n#define MIDDEEP (DEEP + 1)\n",
    )
    .unwrap();
    let (value, _lines, _host) = run_in_dir(&dir, "#include \"sub/mid.idc\"\nreturn MIDDEEP;");
    assert_eq!(value, IdcValue::Int(8));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_include_and_include_cycle_are_errors() {
    let dir = temp_script_dir("missing");
    let mut host = StubHost::default();
    let err = run_script_capturing_in_dir("#include \"nope.idc\"\nreturn 1;", &mut host, &dir)
        .0
        .expect_err("expected script error");
    assert!(err.contains("nope.idc"), "{err}");
    std::fs::write(dir.join("a.idc"), "#include \"b.idc\"\n").unwrap();
    std::fs::write(dir.join("b.idc"), "#include \"a.idc\"\n").unwrap();
    let err = run_script_capturing_in_dir("#include \"a.idc\"\nreturn 1;", &mut host, &dir)
        .0
        .expect_err("expected script error");
    assert!(err.contains("cycle"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_directive_is_an_error() {
    let err = run_err("#frobnicate x\nreturn 1;");
    assert!(err.contains("unsupported preprocessor directive"), "{err}");
}
