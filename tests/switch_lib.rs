//! Rendering a compare chain through `IrFunction::render_pseudo`.
//!
//! `src/ir.rs` has switch rendering (`plan_switch` / `render_cfg_switch`),
//! exercised internally by `switch_render_tests`. This is the same
//! shape through the public library surface: a hand-built `IrFunction`
//! whose entry block branches on `x == 1` / `x == 2` to case labels,
//! with an unconditional default branch, should render as a C
//! `switch (x)` with `case` labels instead of a `goto` chain.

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

fn ret() -> IrStmt {
    IrStmt::Return(Some(IrValue::Imm(0)))
}

#[test]
fn cmp_chain_renders_switch_with_cases_and_default() {
    let f = func(vec![
        branch(Some("x == 1"), "L1"),
        branch(Some("x == 2"), "L2"),
        branch(None, "Ldef"),
        label("L1"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("L2"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = f
        .render_pseudo()
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(text.contains("switch"), "{text}");
    assert!(text.contains("case"), "{text}");
    assert!(text.contains("switch (x)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(!text.contains("goto L1"), "{text}");
    assert!(!text.contains("goto L2"), "{text}");
    assert!(!text.contains("goto Ldef"), "{text}");
}
