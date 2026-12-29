//! VB5/VB6 p-code frontend (`src/decompiler/bytecode/pcode.rs`):
//! stack simulation over `vb_pcode` sweep output (mnemonics and
//! `0x…` / `loc_…` operands exactly as `isa::vb_pcode` renders them).

use decompilation_craft::decompilers::{DecompilerBackend, VbBackend};
use decompilation_craft::model::{Database, Function, Instruction};

fn ins(addr: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(addr, vec![0], mnemonic, operands)
}

fn func(name: &str, instructions: Vec<Instruction>) -> Function {
    let end = instructions
        .last()
        .map(|i| i.addr + i.bytes.len() as u64)
        .unwrap_or(0x401000);
    Function {
        addr: 0x401000,
        end,
        name: name.to_string(),
        instructions,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn texts(db: &Database, f: &Function) -> Vec<String> {
    decompilation_craft::decompilers::pcode::decompile_pcode(db, f)
        .iter()
        .map(|l| l.text.clone())
        .collect()
}

#[test]
fn lit_add_store_exit() {
    let f = func(
        "addstore",
        vec![
            ins(0x401000, "LitI2", "0x0007"),
            ins(0x401003, "LitI2", "0x0008"),
            ins(0x401006, "AddI2", ""),
            ins(0x401007, "FStI2", "0x0004"),
            ins(0x40100A, "ExitProcI2", ""),
        ],
    );
    let db = Database::default();
    let lines = texts(&db, &f);
    assert_eq!(lines[0], "Variant Function addstore()");
    assert!(lines.iter().any(|l| l == "var_4 = (7 + 8)"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "Exit Function"), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "End Function");
}

#[test]
fn branchf_label_and_store() {
    let mut branch = ins(0x401007, "BranchF", "loc_40100C");
    branch.target = Some(0x40100C);
    let f = func(
        "checkit",
        vec![
            ins(0x401000, "FLdI2", "0x0000"),
            ins(0x401003, "LitI2", "0x0000"),
            ins(0x401006, "EqI2", ""),
            branch,
            ins(0x40100C, "LitVar_TRUE", "0x0000"),
            ins(0x40100F, "FStVar", "0x0008"),
            ins(0x401012, "ExitProcHresult", ""),
        ],
    );
    let db = Database::default();
    let lines = texts(&db, &f);
    assert!(
        lines
            .iter()
            .any(|l| l == "If Not (var_0 = 0) Then GoTo loc_40100C"),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l == "loc_40100C:"), "{lines:?}");
    assert!(lines.iter().any(|l| l == "var_8 = True"), "{lines:?}");
}

#[test]
fn vb_backend_dispatches_pcode_bodies() {
    let f = func(
        "addstore",
        vec![
            ins(0x401000, "LitI2", "0x0007"),
            ins(0x401003, "LitI2", "0x0008"),
            ins(0x401006, "AddI2", ""),
            ins(0x401007, "FStI2", "0x0004"),
            ins(0x40100A, "ExitProcI2", ""),
        ],
    );
    let mut db = Database::default();
    db.isa = "vb_pcode".to_string();
    let lines = VbBackend.decompile(&db, &f);
    let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
    assert!(texts.iter().any(|l| *l == "var_4 = (7 + 8)"), "{texts:?}");
}

#[test]
fn c_prototype_becomes_vb_header() {
    let mut f = func("checkit", vec![ins(0x401000, "ExitProcHresult", "")]);
    f.prototype = "int checkit(int a)".to_string();
    let db = Database::default();
    let lines = texts(&db, &f);
    assert_eq!(lines[0], "Integer Function checkit(Integer a)");
    assert!(lines[0].contains("Function checkit("), "{lines:?}");
    assert!(!lines[0].starts_with("int "), "{lines:?}");
}

#[test]
fn vb_prototype_preserved_verbatim() {
    let mut f = func("checkit", vec![ins(0x401000, "ExitProcHresult", "")]);
    f.prototype = "Integer Function checkit(a As Integer)".to_string();
    let db = Database::default();
    let lines = texts(&db, &f);
    assert_eq!(lines[0], "Integer Function checkit(a As Integer)");
}

#[test]
fn empty_body_is_commented() {
    let f = func("nothing", Vec::new());
    let db = Database::default();
    let lines = texts(&db, &f);
    assert!(lines.iter().any(|l| l == "' no p-code body"), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "End Function");
}
