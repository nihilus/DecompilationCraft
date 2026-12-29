//! JavaScript frontend / backend (`src/decompiler/frontends/javascript.rs`,
//! `JavaScriptBackend` in `src/decompiler/mod.rs`):
//!
//! - real wasm instructions (mnemonics and operands exactly as `isa::wasm`
//!   renders them) decompile via `bytecode::webasm` and are restyled to JS;
//! - synthetic/native functions take the shared `canonical_lines` flavour,
//!   so the backend is never empty on other databases;
//! - live smoke through `--dump-pseudocode examples/wasm/add.wasm
//!   --backend javascript`.

use decompilation_craft::decompilers::{DecompilerBackend, JavaScriptBackend, all, by_id};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, Import, Instruction, PseudoLine};

fn ins(addr: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(addr, vec![0], mnemonic, operands)
}

fn func(name: &str, prototype: &str, instructions: Vec<Instruction>) -> Function {
    let end = instructions
        .last()
        .map(|i| i.addr + i.bytes.len() as u64)
        .unwrap_or(0x1000);
    Function {
        addr: 0x1000,
        end,
        name: name.to_string(),
        instructions,
        pseudo: Vec::new(),
        prototype: prototype.to_string(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn texts(lines: &[PseudoLine]) -> Vec<String> {
    lines.iter().map(|l| l.text.clone()).collect()
}

fn decompile(db: &Database, f: &Function) -> Vec<String> {
    texts(&by_id("javascript").decompile(db, f))
}

#[test]
fn wasm_body_restyles_to_js_function_with_let_and_return() {
    let f = func(
        "calc",
        "func calc(i32, i32) -> i32",
        vec![
            ins(0x1000, "local.get", "0"),
            ins(0x1002, "local.get", "1"),
            ins(0x1004, "i32.add", ""),
            ins(0x1005, "local.set", "2"),
            ins(0x1007, "local.get", "2"),
            ins(0x1009, "i32.const", "1"),
            ins(0x100B, "i32.add", ""),
            ins(0x100C, "return", ""),
            ins(0x100D, "end", ""),
        ],
    );
    let mut db = Database::default();
    db.isa = "wasm".to_string();
    let lines = decompile(&db, &f);
    assert_eq!(lines[0], "function calc(a0, a1) {", "{lines:?}");
    assert!(lines.iter().any(|l| l == "let v2;"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "v2 = (a0 + a1);"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "return (v2 + 1);"), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "}");
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("i32 V_") || l.contains("goto ")),
        "{lines:?}"
    );
}

#[test]
fn wasm_memory_and_math_builtins_become_helpers() {
    let f = func(
        "mem",
        "func mem(i32, i32) -> i32",
        vec![
            ins(0x1000, "local.get", "0"),
            ins(0x1002, "i32.load", "align=2 offset=16"),
            ins(0x1007, "local.set", "2"),
            ins(0x1009, "local.get", "0"),
            ins(0x100B, "local.get", "1"),
            ins(0x100D, "i32.store", "align=2 offset=4"),
            ins(0x1012, "local.get", "2"),
            ins(0x1014, "i32.clz", ""),
            ins(0x1016, "f64.sqrt", ""),
            ins(0x1018, "return", ""),
            ins(0x1019, "end", ""),
        ],
    );
    let db = Database::default();
    let lines = decompile(&db, &f);
    assert!(lines.iter().any(|l| l == "let v2;"), "{lines:?}");
    assert!(
        lines.iter().any(|l| l == "v2 = load_i32(a0 + 16);"),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l == "store_i32(a0 + 4, a1);"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "return Math.sqrt(Math.clz32(v2));"),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("*(i32*)") || l.contains("clz32(") && !l.contains("Math.")),
        "{lines:?}"
    );
}

#[test]
fn wasm_branches_stay_honest_comments() {
    let callee = func("helper", "func helper(i32, i32) -> i32", Vec::new());
    let f = func(
        "caller",
        "func caller(i32) -> i32",
        vec![
            ins(0x1000, "i32.const", "4"),
            ins(0x1002, "call", "0"),
            ins(0x1004, "drop", ""),
            ins(0x1005, "local.get", "0"),
            ins(0x1007, "i32.const", "3"),
            ins(0x1009, "call", "1"),
            ins(0x100B, "drop", ""),
            ins(0x100C, "local.get", "0"),
            ins(0x100E, "if", ""),
            ins(0x1010, "local.get", "0"),
            ins(0x1012, "br_if", "0"),
            ins(0x1014, "i32.const", "1"),
            ins(0x1016, "drop", ""),
            ins(0x1017, "end", ""),
            ins(0x1018, "local.get", "0"),
            ins(0x101A, "return", ""),
            ins(0x101B, "end", ""),
        ],
    );
    let mut db = Database::default();
    db.isa = "wasm".to_string();
    db.imports.push(Import {
        name: "env.log".to_string(),
        addr: None,
    });
    db.functions.push(callee);
    let lines = decompile(&db, &f);
    assert_eq!(lines[0], "function caller(a0) {", "{lines:?}");
    assert!(lines.iter().any(|l| l == "if (a0) {"), "{lines:?}");
    assert!(
        lines.iter().any(|l| l == "// jump to L0 if (a0 !== 0)"),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l == "// L0:"), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("/* drop */")), "{lines:?}");
    assert!(lines.iter().any(|l| l == "return a0;"), "{lines:?}");
    assert!(!lines.iter().any(|l| l.starts_with("goto ")), "{lines:?}");
}

#[test]
fn native_function_uses_canonical_lines_with_js_header_and_no_c_pointer_types() {
    // x86-64 `mov ebx, edi; add ebx, 42; mov eax, ebx; ret`
    let bytes = [0x89, 0xFB, 0x83, 0xC3, 0x2A, 0x89, 0xD8, 0xC3];
    let instructions = linear_sweep(&bytes, 0x1200);
    let f = Function {
        addr: 0x1200,
        end: 0x1208,
        name: "return_value".into(),
        instructions,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut db = Database::new("js_native", "x86-64");
    db.format = "raw".into();
    db.isa = "x86_64".into();
    db.functions = vec![f.clone()];
    let lines = decompile(&db, &f);
    assert!(lines[0].starts_with("function return_value("), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains("0x2A")), "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("return ")), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "}");
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("__int") || l.contains("_DWORD") || l.contains("goto ")),
        "{lines:?}"
    );
}

#[test]
fn registration_and_empty_function() {
    let backend = JavaScriptBackend;
    assert_eq!(backend.id(), "javascript");
    assert_eq!(backend.name(), "JavaScript (WASM)");
    assert!(
        all().iter().any(|b| b.id() == "javascript"),
        "javascript missing from all()"
    );
    let db = Database::default();
    let f = func("empty", "func empty()", Vec::new());
    let lines = decompile(&db, &f);
    assert_eq!(lines[0], "function empty() {", "{lines:?}");
    assert_eq!(lines.last().unwrap(), "}");
}

#[test]
fn live_smoke_dump_wasm_add() {
    let exe = match option_env!("CARGO_BIN_EXE_decompilation-craft") {
        Some(p) => std::path::PathBuf::from(p),
        None => return,
    };
    let out = std::process::Command::new(exe)
        .args([
            "--dump-pseudocode",
            "examples/wasm/add.wasm",
            "--backend",
            "javascript",
        ])
        .output()
        .expect("run decompilation-craft");
    assert!(
        out.status.success(),
        "rc={:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("function add"),
        "expected `function add` in output:\n{stdout}"
    );
}
