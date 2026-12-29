use super::uses::value_def_reg;
use crate::ir::{IrExpr, IrFunction, IrStmt, IrValue};
use std::collections::{HashMap, HashSet};

/// Propagate plain register copies within each block.
///
/// `Assign { dst: Reg(a), src: Reg(b) }` records `a -> b`. A later use of
/// `a` becomes `b`: an assign source, either side of a store, call
/// arguments, and a return value directly, and whole identifier tokens in
/// `Expr` strings and branch conditions. A definition of either register
/// (an assign or phi destination, or a call return register) drops every
/// copy naming it, and the map resets at every block boundary. At a `Call`
/// the arguments are substituted first, then only copies whose registers
/// are both SysV callee-saved (`rbx`, `rbp`, `r12`--`r15`) survive: a call
/// may clobber either side of any other copy, so either register being
/// caller-saved breaks the equality. `dead_assign_elim` (run after this
/// pass in the fixpoint loop) removes copy assignments that substitution
/// made dead.
pub fn copy_prop(ir: &mut IrFunction) {
    for block in &mut ir.blocks {
        let mut copies: HashMap<String, String> = HashMap::new();
        for stmt in &mut block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    *src = copy_substitute_value(src, &copies);
                    if let Some(dst_reg) = value_def_reg(dst) {
                        invalidate_copy(&mut copies, &dst_reg);
                        if let IrValue::Reg(src_reg) = src {
                            if !regs_equivalent(&dst_reg, src_reg) {
                                copies.insert(dst_reg, src_reg.clone());
                            }
                        }
                    }
                }
                IrStmt::Store { dst, src } => {
                    *dst = copy_substitute_value(dst, &copies);
                    *src = copy_substitute_value(src, &copies);
                }
                IrStmt::Call { args, ret, .. } => {
                    for arg in args.iter_mut() {
                        *arg = copy_substitute_value(arg, &copies);
                    }
                    copies.retain(|dst, src| is_callee_saved(dst) && is_callee_saved(src));
                    if let Some(ret_val) = ret {
                        if let Some(ret_reg) = value_def_reg(ret_val) {
                            invalidate_copy(&mut copies, &ret_reg);
                        }
                    }
                }
                IrStmt::Return(Some(v)) => {
                    *v = copy_substitute_value(v, &copies);
                }
                IrStmt::Branch { cond, .. } => {
                    if let Some(cond) = cond {
                        *cond = substitute_copy_tokens(cond, &copies);
                    }
                }
                // Phi arguments are predecessor-end values, so the
                // block-local copy map must not rewrite them; a phi
                // destination is a definition.
                IrStmt::Phi { dst, .. } => {
                    if let Some(dst_reg) = value_def_reg(dst) {
                        invalidate_copy(&mut copies, &dst_reg);
                    }
                }
                _ => {}
            }
        }
    }
}

fn regs_equivalent(a: &str, b: &str) -> bool {
    a.trim_start_matches('%') == b.trim_start_matches('%')
}

fn is_callee_saved(reg: &str) -> bool {
    matches!(
        reg.trim_start_matches('%'),
        "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15"
    )
}

fn invalidate_copy(copies: &mut HashMap<String, String>, reg: &str) {
    copies.retain(|dst, src| !regs_equivalent(dst, reg) && !regs_equivalent(src, reg));
}

/// The register `reg` is a copy of, following copies transitively.
/// `None` when `reg` is not a copy source, or the chain cycles (which
/// invalidation on definition should already prevent; be safe anyway).
fn copy_source(copies: &HashMap<String, String>, reg: &str) -> Option<String> {
    let mut current = reg.to_string();
    let mut seen: HashSet<String> = HashSet::new();
    loop {
        if !seen.insert(current.clone()) {
            return None;
        }
        let next = copies
            .iter()
            .find(|(dst, _)| regs_equivalent(dst, &current))
            .map(|(_, src)| src.clone());
        match next {
            Some(src) => current = src,
            None => break,
        }
    }
    if regs_equivalent(&current, reg) {
        None
    } else {
        Some(current)
    }
}

fn copy_substitute_value(v: &IrValue, copies: &HashMap<String, String>) -> IrValue {
    match v {
        IrValue::Reg(reg) => match copy_source(copies, reg) {
            Some(src) => IrValue::Reg(src),
            None => v.clone(),
        },
        IrValue::Expr(s) => IrValue::Expr(substitute_copy_tokens(s, copies)),
        IrValue::Typed { ty, inner } => IrValue::Typed {
            ty: *ty,
            inner: Box::new(copy_substitute_value(inner, copies)),
        },
        IrValue::Mem { base, offset, size } => IrValue::Mem {
            base: base
                .as_ref()
                .map(|base| Box::new(copy_substitute_value(base, copies))),
            offset: *offset,
            size: *size,
        },
        IrValue::Tree(e) => IrValue::Tree(Box::new(copy_substitute_expr(e, copies))),
        _ => v.clone(),
    }
}

fn copy_substitute_expr(expr: &IrExpr, copies: &HashMap<String, String>) -> IrExpr {
    match expr {
        IrExpr::Val(v) => copy_substitute_value(v, copies).into_expr(),
        IrExpr::BinOp { op, lhs, rhs } => IrExpr::BinOp {
            op: *op,
            lhs: Box::new(copy_substitute_expr(lhs, copies)),
            rhs: Box::new(copy_substitute_expr(rhs, copies)),
        },
        IrExpr::UnOp { op, expr } => IrExpr::UnOp {
            op: *op,
            expr: Box::new(copy_substitute_expr(expr, copies)),
        },
        IrExpr::Cast { ty, expr } => IrExpr::Cast {
            ty: *ty,
            expr: Box::new(copy_substitute_expr(expr, copies)),
        },
        IrExpr::Select { cond, then, els } => IrExpr::Select {
            cond: Box::new(copy_substitute_expr(cond, copies)),
            then: Box::new(copy_substitute_expr(then, copies)),
            els: Box::new(copy_substitute_expr(els, copies)),
        },
        IrExpr::Load { addr, ty } => IrExpr::Load {
            addr: Box::new(copy_substitute_expr(addr, copies)),
            ty: *ty,
        },
        IrExpr::Call { func, args } => IrExpr::Call {
            func: Box::new(copy_substitute_expr(func, copies)),
            args: args
                .iter()
                .map(|arg| copy_substitute_expr(arg, copies))
                .collect(),
        },
    }
}

/// Replace whole identifier tokens naming a copy destination with its
/// source register. Numeric tokens are copied atomically, as in
/// `substitute_tokens`.
fn substitute_copy_tokens(s: &str, copies: &HashMap<String, String>) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            while i < chars.len() && chars[i].is_ascii_alphanumeric() {
                out.push(chars[i]);
                i += 1;
            }
        } else if c.is_ascii_alphabetic() || c == '_' || c == '%' {
            let start = i;
            if c == '%' {
                i += 1;
            }
            if i < chars.len() && (chars[i].is_ascii_alphabetic() || chars[i] == '_') {
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric()
                        || chars[i] == '_'
                        || chars[i] == '.'
                        || chars[i] == '$')
                {
                    i += 1;
                }
                let token: String = chars[start..i].iter().collect();
                match copy_source(copies, &token) {
                    Some(src) => out.push_str(&src),
                    None => out.push_str(&token),
                }
            } else {
                out.push(c);
                i += 1;
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}
