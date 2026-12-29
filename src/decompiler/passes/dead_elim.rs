use super::uses::{collect_stmt_uses, collect_text_uses, collect_value_uses, remove_reg_variants};
use crate::ir::{IrExpr, IrFunction, IrStmt, IrType, IrValue};
use std::collections::HashSet;

/// Remove `Assign`s to a register that no later statement in the same block
/// uses before the register is reassigned.
///
/// A backward scan per block keeps a live set: a register is live after its
/// last use and dies at its previous assignment. Uses are explicit register
/// operands everywhere (sources, store addresses/bases, call target and
/// arguments, `Mem` bases, return values) plus identifier tokens inside
/// `Expr`/`Unknown` strings, branch conditions, and `Raw` text, so e.g.
/// `y = "x + 3"` keeps the assignment to `x`. A dead assignment's own source
/// uses are not added, so chains of dead assignments collapse in one pass.
/// Only plain `Assign` to a `Reg` is ever removed; stores, calls, branches,
/// and returns are kept.
///
/// The live set at a block's end is seeded with every register used in any
/// *other* block. That over-approximates live-out registers (a use in an
/// unrelated block also keeps the assignment), which is conservative where
/// a purely block-local scan starting empty would be unsound.
pub fn dead_assign_elim(ir: &mut IrFunction) {
    let block_uses: Vec<HashSet<String>> = ir
        .blocks
        .iter()
        .map(|block| {
            let mut uses = HashSet::new();
            for stmt in &block.stmts {
                collect_stmt_uses(stmt, &mut uses);
            }
            uses
        })
        .collect();

    for (block_idx, block) in ir.blocks.iter_mut().enumerate() {
        let mut live: HashSet<String> = HashSet::new();
        for (other_idx, uses) in block_uses.iter().enumerate() {
            if other_idx != block_idx {
                live.extend(uses.iter().cloned());
            }
        }

        let mut keep = vec![true; block.stmts.len()];
        for idx in (0..block.stmts.len()).rev() {
            match &block.stmts[idx] {
                IrStmt::Assign {
                    dst: IrValue::Reg(reg),
                    src,
                } => {
                    if live.contains(reg) || value_has_float_evidence(src) {
                        remove_reg_variants(&mut live, reg);
                        collect_value_uses(src, &mut live);
                    } else {
                        keep[idx] = false;
                    }
                }
                IrStmt::Assign { dst, src } => {
                    collect_value_uses(dst, &mut live);
                    collect_value_uses(src, &mut live);
                }
                IrStmt::Store { dst, src } => {
                    collect_value_uses(dst, &mut live);
                    collect_value_uses(src, &mut live);
                }
                IrStmt::Call { target, args, ret } => {
                    if let Some(ret_val) = ret {
                        match ret_val {
                            IrValue::Reg(reg) => remove_reg_variants(&mut live, reg),
                            _ => collect_value_uses(ret_val, &mut live),
                        }
                    }
                    collect_value_uses(target, &mut live);
                    for arg in args {
                        collect_value_uses(arg, &mut live);
                    }
                }
                IrStmt::Phi { dst, args } => {
                    match dst {
                        IrValue::Reg(reg) if live.contains(reg) => {
                            remove_reg_variants(&mut live, reg);
                            for arg in args {
                                collect_value_uses(arg, &mut live);
                            }
                        }
                        // A dead phi is kept (only plain Assigns are
                        // removed); its arguments are not live either.
                        IrValue::Reg(_) => {}
                        _ => {
                            collect_value_uses(dst, &mut live);
                            for arg in args {
                                collect_value_uses(arg, &mut live);
                            }
                        }
                    }
                }
                IrStmt::Branch { cond, .. } => {
                    if let Some(cond) = cond {
                        collect_text_uses(cond, &mut live);
                    }
                }
                IrStmt::Switch { scrutinee, .. } => {
                    collect_text_uses(scrutinee, &mut live);
                }
                IrStmt::Return(Some(v)) => collect_value_uses(v, &mut live),
                IrStmt::Return(None) | IrStmt::Label(_) | IrStmt::Nop => {}
                IrStmt::Raw(s) => collect_text_uses(s, &mut live),
            }
        }

        let stmts = std::mem::take(&mut block.stmts);
        block.stmts = stmts
            .into_iter()
            .zip(keep)
            .filter_map(
                |(stmt, keep_stmt)| {
                    if keep_stmt { Some(stmt) } else { None }
                },
            )
            .collect();
    }
}

/// Whether a value carries `F32`/`F64` typing evidence. Typed FP
/// assignments are kept by `dead_assign_elim` even when their result
/// is otherwise dead, so type inference can still see the operation
/// and its operands.
fn value_has_float_evidence(value: &IrValue) -> bool {
    match value {
        IrValue::Typed { ty, inner } => {
            matches!(ty, IrType::F32 | IrType::F64) || value_has_float_evidence(inner)
        }
        IrValue::Tree(expr) => expr_has_float_evidence(expr),
        _ => false,
    }
}

fn expr_has_float_evidence(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Val(v) => value_has_float_evidence(v),
        IrExpr::BinOp { lhs, rhs, .. } => {
            expr_has_float_evidence(lhs) || expr_has_float_evidence(rhs)
        }
        IrExpr::UnOp { expr, .. } => expr_has_float_evidence(expr),
        IrExpr::Cast { ty, expr } => {
            matches!(ty, IrType::F32 | IrType::F64) || expr_has_float_evidence(expr)
        }
        IrExpr::Load { addr, ty } => {
            matches!(ty, IrType::F32 | IrType::F64) || expr_has_float_evidence(addr)
        }
        IrExpr::Select { cond, then, els } => {
            expr_has_float_evidence(cond)
                || expr_has_float_evidence(then)
                || expr_has_float_evidence(els)
        }
        IrExpr::Call { func, args } => {
            expr_has_float_evidence(func) || args.iter().any(expr_has_float_evidence)
        }
    }
}

/// CFG-wide backwards liveness dead-code elimination (Snowman
/// `ir/liveness` + Boomerang `InterferenceFinder` idea; docs §10 rank #5).
///
/// Unlike `dead_assign_elim`, whose live-out seed is the union of every
/// other block's uses, this computes a real fixpoint over `cfg::build_cfg`
/// successors: `live_in[b] = uses[b] ∪ (live_out[b] \ defs[b])`.
/// A pure `Assign { dst: Reg(r), src }` is removed only when `r` is
/// dead at that point. Calls, stores, raw statements, branches, switches,
/// returns and phis are never removed, and any expression that may read
/// memory or call a function (`Mem`, `Load`, `Deref`, `Expr` containing
/// `(`, `*` or `[`) is treated as side-effecting and kept. Dead chains
/// collapse in one backward sweep because a removed assignment does not
/// make its source live.
pub fn liveness_dce(ir: &mut IrFunction) {
    let cfg = crate::decompiler::cfg::build_cfg(ir);
    let n = cfg.blocks.len();
    if n == 0 {
        return;
    }
    let mut live_in: Vec<HashSet<String>> = vec![HashSet::new(); n];
    loop {
        let mut changed = false;
        for b in (0..n).rev() {
            let mut out = HashSet::new();
            for &s in &cfg.succs[b] {
                if s < n {
                    out.extend(live_in[s].iter().cloned());
                }
            }
            let next = backward_live_block(&cfg.blocks[b].stmts, out, None);
            if next != live_in[b] {
                live_in[b] = next;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut dead: HashSet<(usize, usize)> = HashSet::new();
    let normalized = crate::ir::normalized_for_cfg(ir);
    let mut cursor = (0usize, 0usize);
    for (cb, block) in cfg.blocks.iter().enumerate() {
        let mut out = HashSet::new();
        for &s in &cfg.succs[cb] {
            if s < n {
                out.extend(live_in[s].iter().cloned());
            }
        }
        let mut marks = vec![false; block.stmts.len()];
        let _ = backward_live_block(&block.stmts, out, Some(&mut marks));
        for &is_dead in &marks {
            if is_dead {
                dead.insert(cursor);
            }
            // `cfg.blocks` holds the normalized statements in order.
            cursor = advance_cursor(&normalized, cursor);
        }
    }
    if dead.is_empty() {
        return;
    }
    for (bi, block) in ir.blocks.iter_mut().enumerate() {
        let mut idx = 0usize;
        block.stmts.retain(|_| {
            let keep = !dead.contains(&(bi, idx));
            idx += 1;
            keep
        });
    }
}

fn advance_cursor(ir: &IrFunction, (b, s): (usize, usize)) -> (usize, usize) {
    if b >= ir.blocks.len() {
        return (b, s);
    }
    if s + 1 < ir.blocks[b].stmts.len() {
        (b, s + 1)
    } else {
        (b + 1, 0)
    }
}

/// Walk one CFG block backwards; when `marks` is given, record which
/// statement positions were dead. Returns live-in at the block start.
fn backward_live_block(
    stmts: &[IrStmt],
    mut live: HashSet<String>,
    mut marks: Option<&mut Vec<bool>>,
) -> HashSet<String> {
    for (idx, stmt) in stmts.iter().enumerate().rev() {
        match stmt {
            IrStmt::Assign {
                dst: IrValue::Reg(reg),
                src,
            } if is_pure_value(src) => {
                if live.contains(reg.as_str()) || live.contains(reg.trim_start_matches('%')) {
                    remove_reg_variants(&mut live, reg);
                    collect_value_uses(src, &mut live);
                } else if let Some(m) = marks.as_mut() {
                    m[idx] = true;
                }
            }
            IrStmt::Call {
                ret: Some(ret_val), ..
            } => {
                collect_stmt_uses(stmt, &mut live);
                if let IrValue::Reg(reg) = ret_val {
                    remove_reg_variants(&mut live, reg);
                }
            }
            _ => collect_stmt_uses(stmt, &mut live),
        }
    }
    live
}

fn is_pure_value(v: &IrValue) -> bool {
    match v {
        IrValue::Imm(_) | IrValue::Reg(_) | IrValue::Sym(_) => true,
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            !s.contains('(') && !s.contains('*') && !s.contains('[')
        }
        IrValue::Typed { inner, .. } => is_pure_value(inner),
        IrValue::Mem { .. } => false,
        IrValue::Tree(e) => is_pure_expr(e),
    }
}

fn is_pure_expr(e: &IrExpr) -> bool {
    match e {
        IrExpr::Val(v) => is_pure_value(v),
        IrExpr::BinOp { lhs, rhs, .. } => is_pure_expr(lhs) && is_pure_expr(rhs),
        IrExpr::UnOp {
            op: crate::ir::UnOp::Deref,
            ..
        }
        | IrExpr::Load { .. }
        | IrExpr::Call { .. } => false,
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => is_pure_expr(expr),
        IrExpr::Select { cond, then, els } => {
            is_pure_expr(cond) && is_pure_expr(then) && is_pure_expr(els)
        }
    }
}
