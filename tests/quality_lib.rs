//! Regression pins for current Hex-Rays-like quality features, through
//! public APIs only. Each test records what the code actually does
//! today (checked against `pattern.rs` / `ir.rs` sources), including
//! where a feature is absent.
//!
//! 1. x86 lifter: `pattern.rs`'s own `simple_return_function` test
//!    asserts only `"a1 + 1"` and `"return"` separately. Tracing the
//!    lifter: `add eax,1` on a setup register stores `(a1 + 1)` as
//!    rax's expression (`emit_alu`), and `emit_return` prints
//!    `return {expr};`, so the exact text is `return (a1 + 1);`.
//! 2. IR loop structuring: `ir.rs::render_function_structured` /
//!    `plan_loop` DOES structure hand-written IR with labelled
//!    header/body/exit statements into `while` (proven by the
//!    `loop_render_tests` inside `ir.rs`). Note the contrast in
//!    `tests/loop_render_lib.rs`: an x86-lifted single-block
//!    self-loop keeps the `goto` form, because `plan_loop` rejects
//!    `header == latch`.
//! 3. Switch: `ir.rs::plan_switch` reconstructs a compare chain into
//!    `switch (x) { case ... }` with a shared exit, so the chain test
//!    pins the structured switch rather than the old if-goto form.
//! 4. Demo `check_license`: for the demo database `by_id("hexrays")`
//!    returns the curated pseudocode verbatim (`decompile_via_ir`
//!    demo branch in `decompilers/mod.rs`), which contains both a
//!    `for (` loop and `goto LABEL_4;` / `return 0;`.

use decompilation_craft::decompilers::by_id;
use decompilation_craft::decompilers::pattern::lift;
use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::sample::demo_database;

fn assign(dst: &str, src: &str) -> IrStmt {
    IrStmt::Assign {
        dst: IrValue::Reg(dst.to_string()),
        src: IrValue::Expr(src.to_string()),
    }
}

fn label(name: &str) -> IrStmt {
    IrStmt::Label(name.to_string())
}

fn branch(cond: Option<&str>, target: &str) -> IrStmt {
    IrStmt::Branch {
        cond: cond.map(|c| c.to_string()),
        target: target.to_string(),
    }
}

fn func(stmts: Vec<IrStmt>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x1000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(0x1000),
            stmts,
        }],
    }
}

fn rendered(f: &IrFunction) -> String {
    f.render_pseudo()
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn simple_return_lifts_to_return_a1_plus_1() {
    // push rbp; mov rbp,rsp; mov [rbp-8], edi; mov eax,[rbp-8];
    // add eax,1; pop rbp; ret  (same bytes as pattern.rs's test)
    let bytes: [u8; 15] = [
        0x55, 0x48, 0x89, 0xE5, 0x89, 0x7D, 0xF8, 0x8B, 0x45, 0xF8, 0x83, 0xC0, 0x01, 0x5D, 0xC3,
    ];
    let ins = linear_sweep(&bytes, 0x401100);
    let text = lift("f", &ins, "x86_64", &|_| None, &|_| None)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(text.contains("a1 + 1"), "{text}");
    assert!(text.contains("return (a1 + 1)"), "{text}");
}

#[test]
fn hand_ir_while_loop_renders_structured() {
    // Same shape as ir.rs's `while_loop_renders_structured` test:
    // a single block split by labels into header/body/exit.
    let f = func(vec![
        assign("i", "0"),
        label("header"),
        assign("c", "1"),
        branch(Some("i < 10"), "exit"),
        label("body"),
        assign("i", "i + 1"),
        branch(None, "header"),
        label("exit"),
        IrStmt::Return(Some(IrValue::Imm(0))),
    ]);
    let text = rendered(&f);

    assert!(text.contains("while (i < 10)"), "{text}");
    assert!(text.contains("c = 1;"), "{text}");
    assert!(text.contains("i = i + 1;"), "{text}");
    assert!(!text.contains("goto header"), "{text}");
    assert!(!text.contains("header:"), "{text}");
}

#[test]
fn cmp_chain_renders_switch() {
    let f = func(vec![
        branch(Some("x == 1"), "case_1"),
        branch(Some("x == 2"), "case_2"),
        assign("r", "0"),
        branch(None, "done"),
        label("case_1"),
        assign("r", "10"),
        branch(None, "done"),
        label("case_2"),
        assign("r", "20"),
        label("done"),
        IrStmt::Return(Some(IrValue::Imm(0))),
    ]);
    let text = rendered(&f);

    assert!(text.contains("switch (x)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(!text.contains("if (x == 1) goto case_1;"), "{text}");
    assert!(!text.contains("if (x == 2) goto case_2;"), "{text}");
}

#[test]
fn demo_check_license_hexrays_has_for_and_label_4_return_0() {
    let db = demo_database();
    let idx = db
        .function_by_name("check_license")
        .expect("demo database has check_license");
    let func = &db.functions[idx];

    let lines = by_id("hexrays").decompile(&db, func);
    let text = lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(text.contains("for ("), "{text}");
    assert!(text.contains("goto LABEL_4;"), "{text}");
    assert!(text.contains("return 0;"), "{text}");
}
