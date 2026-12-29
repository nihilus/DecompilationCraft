//! Shared IR control-flow structuring through `IrFunction::render_pseudo`.
//!
//! The IR renderer structures natural loops and jump tables; these
//! tests pin the bounded acyclic/loop refinements: else-if chains,
//! short-circuit `&&`/`||` condition chains, ternary diamonds,
//! `break`/`continue` in natural loops, and conservative refusals
//! that keep `goto` for distinct exits or side-effecting arms.

use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};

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

fn ret_value(v: IrValue) -> IrStmt {
    IrStmt::Return(Some(v))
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
fn else_if_chain_renders_structured() {
    let f = func(vec![
        branch(Some("a"), "then_a"),
        branch(Some("b"), "then_b"),
        assign("x", "3"),
        branch(None, "join"),
        label("then_a"),
        assign("x", "1"),
        branch(None, "join"),
        label("then_b"),
        assign("x", "2"),
        branch(None, "join"),
        label("join"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("if (a) {"), "{text}");
    assert!(text.contains("} else if (b) {"), "{text}");
    assert!(text.contains("} else {"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("then_a:"), "{text}");
    let a = text.find("x = 1;").expect("then_a body");
    let b = text.find("x = 2;").expect("then_b body");
    let els = text.find("x = 3;").expect("else body");
    assert!(a < b && b < els, "{text}");
}

#[test]
fn while_loop_with_break_and_continue_renders_structured() {
    let f = func(vec![
        assign("i", "0"),
        label("header"),
        branch(Some("i < n"), "exit"),
        assign("x", "x + 1"),
        branch(Some("done"), "exit"),
        branch(Some("skip"), "header"),
        assign("i", "i + 1"),
        branch(None, "header"),
        label("exit"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("while (i < n) {"), "{text}");
    assert!(text.contains("if (done) break;"), "{text}");
    assert!(text.contains("if (skip) continue;"), "{text}");
    assert!(text.contains("i = i + 1;"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("header:"), "{text}");
    assert!(!text.contains("exit:"), "{text}");
}

#[test]
fn short_circuit_and_condition_renders_structured() {
    // `if (!a) goto end; if (!b) goto end; body;` merges to
    // `if (a && b) { body }`.
    let f = func(vec![
        branch(Some("!a"), "end"),
        branch(Some("!b"), "end"),
        assign("x", "1"),
        label("end"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("if (a && b) {"), "{text}");
    assert!(text.contains("x = 1;"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("end:"), "{text}");
}

#[test]
fn short_circuit_or_condition_renders_structured() {
    // `if (a) goto body; if (!b) goto end; body: x = 1; end:` merges
    // to `if (a || b) { x = 1; }`.
    let f = func(vec![
        branch(Some("a"), "body"),
        branch(Some("!b"), "end"),
        label("body"),
        assign("x", "1"),
        label("end"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("if (a || b) {"), "{text}");
    assert!(text.contains("x = 1;"), "{text}");
    assert!(!text.contains("goto"), "{text}");
}

#[test]
fn ternary_assignment_diamond_renders_select() {
    let f = func(vec![
        branch(Some("c"), "else_arm"),
        assign("y", "a"),
        branch(None, "join"),
        label("else_arm"),
        assign("y", "b"),
        branch(None, "join"),
        label("join"),
        ret_value(IrValue::reg("y")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("y = c ? b : a;"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("else_arm:"), "{text}");
}

#[test]
fn ternary_return_diamond_renders_select() {
    let f = func(vec![
        branch(Some("c"), "else_ret"),
        ret_value(IrValue::Expr("a".to_string())),
        label("else_ret"),
        ret_value(IrValue::Expr("b".to_string())),
    ]);
    let text = rendered(&f);
    assert!(text.contains("return c ? b : a;"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("else_ret:"), "{text}");
}

#[test]
fn ternary_with_side_effecting_arms_stays_unfolded() {
    let f = func(vec![
        branch(Some("c"), "else_arm"),
        assign("y", "foo(a)"),
        branch(None, "join"),
        label("else_arm"),
        assign("y", "bar(b)"),
        branch(None, "join"),
        label("join"),
        ret_value(IrValue::reg("y")),
    ]);
    let text = rendered(&f);
    assert!(!text.contains(" ? "), "{text}");
    assert!(text.contains("if (c) {"), "{text}");
}

#[test]
fn multi_exit_loop_keeps_exit_edges_as_goto() {
    let f = func(vec![
        assign("i", "0"),
        label("header"),
        branch(Some("i < n"), "exit_a"),
        assign("x", "x + 1"),
        branch(Some("stop_a"), "exit_a"),
        branch(Some("stop_b"), "exit_b"),
        assign("i", "i + 1"),
        branch(None, "header"),
        label("exit_a"),
        ret_value(IrValue::reg("x")),
        label("exit_b"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("while (i < n) {"), "{text}");
    assert!(text.contains("goto exit_a;"), "{text}");
    assert!(text.contains("goto exit_b;"), "{text}");
    assert!(!text.contains("break;"), "{text}");
}

#[test]
fn loop_exit_targeted_from_outside_keeps_break_as_goto() {
    let f = func(vec![
        branch(Some("z"), "exit"),
        assign("i", "0"),
        label("header"),
        branch(Some("i < n"), "exit"),
        assign("x", "x + 1"),
        branch(Some("done"), "exit"),
        assign("i", "i + 1"),
        branch(None, "header"),
        label("exit"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("while (i < n) {"), "{text}");
    assert!(text.contains("goto exit;"), "{text}");
    assert!(!text.contains("break;"), "{text}");
}

#[test]
fn diamond_with_distinct_arm_exits_stays_goto() {
    let f = func(vec![
        branch(Some("c"), "left"),
        assign("x", "1"),
        branch(None, "join_a"),
        label("left"),
        assign("x", "2"),
        branch(None, "join_b"),
        label("join_a"),
        ret_value(IrValue::reg("x")),
        label("join_b"),
        ret_value(IrValue::reg("x")),
    ]);
    let text = rendered(&f);
    assert!(text.contains("goto left;"), "{text}");
    assert!(text.contains("goto join_a;"), "{text}");
    assert!(text.contains("goto join_b;"), "{text}");
    assert!(!text.contains("else"), "{text}");
}
