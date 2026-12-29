//! WebAssembly frontend (`src/decompiler/bytecode/webasm.rs`):
//! stack simulation over `wasm` sweep output (mnemonics and
//! operands exactly as `isa::wasm` renders them: decimal indices,
//! `align=A offset=O` memargs, `type T, table K` for
//! `call_indirect`, blocktypes as ``/`i32`).

use decompilation_craft::decompilers::{DecompilerBackend, HexRaysBackend};
use decompilation_craft::model::{Database, Function, Import, Instruction};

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

fn texts(db: &Database, f: &Function) -> Vec<String> {
    decompilation_craft::decompilers::webasm::decompile_webasm(db, f)
        .iter()
        .map(|l| l.text.clone())
        .collect()
}

#[test]
fn const_add_local_set_get_return() {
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
    let db = Database::default();
    let lines = texts(&db, &f);
    assert_eq!(lines[0], "func calc(i32, i32) -> i32", "{lines:?}");
    assert!(lines.iter().any(|l| l == "i32 V_2;"), "{lines:?}");
    assert!(
        !lines.iter().any(|l| l == "i32 V_0;"),
        "params are a<idx>, not declarations: {lines:?}"
    );
    assert!(lines.iter().any(|l| l == "V_2 = (a0 + a1);"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "return (V_2 + 1);"), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "}");
}

#[test]
fn call_args_and_if_br_if() {
    // Global func 0 is the env.log import (arity unknown: its type
    // index is discarded by the loader); global func 1 is the
    // defined helper at db.functions[0], arity from its prototype.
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
    db.imports.push(Import {
        name: "env.log".to_string(),
        addr: None,
    });
    db.functions.push(callee);
    let lines = texts(&db, &f);
    assert!(
        lines.iter().any(|l| l == "/* drop */ env_log(/* ... */);"),
        "import arity unknown, cil-style: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l == "/* drop */ helper(a0, 3);"),
        "defined callee pops its prototype arity: {lines:?}"
    );
    assert!(lines.iter().any(|l| l == "if (a0) {"), "{lines:?}");
    assert!(
        lines.iter().any(|l| l == "if (a0 != 0) goto L0;"),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l == "L0:"), "if label: {lines:?}");
    assert!(lines.iter().any(|l| l == "return a0;"), "{lines:?}");
}

#[test]
fn memory_load_store_with_offset() {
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
            ins(0x1014, "return", ""),
            ins(0x1015, "end", ""),
        ],
    );
    let db = Database::default();
    let lines = texts(&db, &f);
    assert!(lines.iter().any(|l| l == "i32 V_2;"), "{lines:?}");
    assert!(
        lines.iter().any(|l| l == "V_2 = *(i32*)(a0 + 16);"),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|l| l == "*(i32*)(a0 + 4) = a1;"),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l == "return V_2;"), "{lines:?}");
}

#[test]
fn hexrays_backend_dispatches_wasm_bodies() {
    let f = func(
        "add",
        "func add(i32, i32) -> i32",
        vec![
            ins(0x1000, "local.get", "0"),
            ins(0x1002, "local.get", "1"),
            ins(0x1004, "i32.add", ""),
            // No `return` opcode: like examples/wasm/add.wasm, the
            // result is left on the stack at the final `end`.
            ins(0x1005, "end", ""),
        ],
    );
    let mut db = Database::default();
    db.isa = "wasm".to_string();
    let lines = HexRaysBackend.decompile(&db, &f);
    let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
    assert!(texts.iter().any(|l| *l == "return (a0 + a1);"), "{texts:?}");
}

#[test]
fn empty_body_is_commented() {
    let f = func("nothing", "func nothing()", Vec::new());
    let db = Database::default();
    let lines = texts(&db, &f);
    assert!(lines.iter().any(|l| l == "// no wasm body"), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "}");
}
