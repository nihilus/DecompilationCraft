//! Tests for seeded IDC constants (`BADADDR`, `here`, `FF_*`),
//! `RunScript` (nested execution sharing host/globals, includes
//! relative to the nested file, depth cap), the core flag predicates,
//! and the host's derived `GetFlags` (`SetFlags` unsupported).

mod common;
use common::unique_temp_dir as temp_script_dir;

use decompilation_craft::idc::{
    IdcHost, IdcValue, run_script_capturing, run_script_capturing_in_dir,
};
use decompilation_craft::idc_host::DatabaseIdcHost;
use decompilation_craft::model::{Database, Function, Instruction, Segment};

#[derive(Default)]
struct StubHost {
    calls: Vec<String>,
}

impl IdcHost for StubHost {
    fn call(&mut self, name: &str, _args: &[IdcValue]) -> Result<IdcValue, String> {
        self.calls.push(name.to_string());
        Err(format!("unknown IDC function {name}"))
    }
}

fn run_ok(source: &str) -> (IdcValue, Vec<String>, StubHost) {
    let mut host = StubHost::default();
    let (result, lines) = run_script_capturing(source, &mut host);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{source}"));
    (value, lines, host)
}

fn int_ok(source: &str) -> i64 {
    match run_ok(source).0 {
        IdcValue::Int(i) => i,
        other => panic!("expected int, got {other:?}\n{source}"),
    }
}

fn run_in_dir(dir: &std::path::Path, source: &str) -> (IdcValue, Vec<String>, StubHost) {
    let mut host = StubHost::default();
    let (result, lines) = run_script_capturing_in_dir(source, &mut host, dir);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{source}"));
    (value, lines, host)
}

#[test]
fn seeded_constants_are_present() {
    // BADADDR is Int(-1) (unsigned view 0xFFFFFFFFFFFFFFFF); here is 0
    // headless. FF_CODE is 0x600 per the IDA 9 SDK (bytes.hpp), not
    // the 0x800 older docs quote.
    assert_eq!(
        int_ok(
            "return BADADDR == -1 && here == 0 && FF_CODE == 0x600 && FF_DATA == 0x400 \
             && FF_TAIL == 0x200 && FF_UNK == 0 && FF_BYTE == 0 \
             && FF_DWORD == 0x20000000 && FF_STRLIT == 0x50000000 \
             && MS_CLS == 0x600 && DT_TYPE == 0xF0000000;"
        ),
        1
    );
    // Seeded in the core: nothing reached the host.
    let (_value, _lines, host) = run_ok("return FF_CODE + BADADDR + here;");
    assert!(host.calls.is_empty(), "delegated to host: {:?}", host.calls);
}

#[test]
fn flag_predicates_use_ms_cls_bits() {
    assert_eq!(
        int_ok(
            "return is_code(FF_CODE) * 1000 + is_data(FF_DATA) * 100 \
             + is_tail(FF_TAIL) * 10 + is_unknown(FF_UNK) \
             + is_head(FF_CODE) * 10000 + is_data(FF_CODE) * 100000 \
             + is_code(FF_DATA) * 1000000;"
        ),
        11111
    );
}

#[test]
fn runscript_returns_nested_value_and_shares_output() {
    let dir = temp_script_dir("runscript-basic");
    std::fs::write(dir.join("nested.idc"), "msg(\"inner\");\nreturn 42;\n").unwrap();
    let (value, lines, host) = run_in_dir(&dir, "return RunScript(\"nested.idc\");");
    assert_eq!(value, IdcValue::Int(42));
    assert_eq!(lines, vec!["inner".to_string()]);
    assert!(host.calls.is_empty(), "delegated to host: {:?}", host.calls);
    // Case/underscore variants resolve to the core RunScript.
    let (value, _lines, _host) = run_in_dir(&dir, "return RUNSCRIPT(\"nested.idc\");");
    assert_eq!(value, IdcValue::Int(42));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn runscript_shares_globals_and_functions() {
    let dir = temp_script_dir("runscript-share");
    std::fs::write(
        dir.join("lib.idc"),
        "g_val = 7;\nstatic nested_fn() { return 30; }\n",
    )
    .unwrap();
    let (value, _lines, _host) = run_in_dir(
        &dir,
        "auto r = RunScript(\"lib.idc\");\nreturn g_val + nested_fn();",
    );
    assert_eq!(value, IdcValue::Int(37));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn runscript_includes_resolve_relative_to_nested_file() {
    let dir = temp_script_dir("runscript-nested-include");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/deep.idc"), "#define DEEP 5\n").unwrap();
    std::fs::write(
        dir.join("sub/mid.idc"),
        "#include \"deep.idc\"\nreturn DEEP + 1;\n",
    )
    .unwrap();
    let (value, _lines, _host) = run_in_dir(&dir, "return RunScript(\"sub/mid.idc\");");
    assert_eq!(value, IdcValue::Int(6));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn runscript_depth_cap_and_missing_file_are_errors() {
    let dir = temp_script_dir("runscript-depth");
    std::fs::write(dir.join("loop.idc"), "return RunScript(\"loop.idc\");\n").unwrap();
    let mut host = StubHost::default();
    let err = run_script_capturing_in_dir("return RunScript(\"loop.idc\");", &mut host, &dir)
        .0
        .expect_err("expected depth error");
    assert!(err.contains("depth limit"), "{err}");
    assert!(err.contains("loop.idc"), "{err}");
    let err = run_script_capturing_in_dir("return RunScript(\"nope.idc\");", &mut host, &dir)
        .0
        .expect_err("expected missing-file error");
    assert!(err.contains("nope.idc"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn fixture_db() -> Database {
    let mut db = Database::new("runscript-test", "x86-64");
    db.entry = 0x1000;
    db.segments.push(Segment {
        name: ".text".to_string(),
        addr: 0x1000,
        data: vec![0x48, 0x8B, 0xC7, 0xC3],
        file_offset: 0,
        executable: true,
        writable: false,
    });
    db.functions.push(Function {
        addr: 0x1000,
        end: 0x1004,
        name: "f".to_string(),
        instructions: vec![Instruction::new(
            0x1000,
            vec![0x48, 0x8B, 0xC7],
            "mov",
            "rax, rdi",
        )],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    db
}

fn run_on_db(script: &str) -> Result<IdcValue, String> {
    let mut db = fixture_db();
    let mut host = DatabaseIdcHost::new(&mut db);
    run_script_capturing(script, &mut host).0
}

#[test]
fn getflags_maps_head_tail_and_unknown() {
    let value = run_on_db(
        "return sprintf(\"%d|%d|%d|%d|%d\", GetFlags(0x1000), GetFlags(0x1002), \
         GetFlags(0x1003), GetFlags(0x9999), is_code(GetFlags(0x1000)));",
    )
    .unwrap_or_else(|e| panic!("script failed: {e}"));
    // FF_CODE=0x600=1536 at the head, FF_TAIL=0x200=512 inside the
    // instruction, FF_UNK=0 past its end and outside any segment. No
    // data items exist in this model, so FF_DATA is never produced.
    assert_eq!(value.as_str(), "1536|512|0|0|1");
    let value = run_on_db("return get_flags(0x1000);").expect("get_flags failed");
    assert_eq!(value, IdcValue::Int(0x600));
}

#[test]
fn setflags_is_unsupported_not_faked() {
    let err = run_on_db("SetFlags(0x1000, FF_CODE);\nreturn 1;")
        .expect_err("expected SetFlags unsupported error");
    assert!(err.contains("unsupported"), "{err}");
}
