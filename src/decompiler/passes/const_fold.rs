use super::uses::{parse_int_token, strip_outer_parens};
use crate::ir::{BinOp, IrExpr, IrFunction, IrStmt, IrValue};
use std::collections::HashMap;

/// Track known `i64` values per register within each block and fold uses.
///
/// A value becomes known at `Assign { dst: Reg(r), src: Imm(n) }` (or at an
/// assign whose source folds to an `Imm`, e.g. `y = x + 3` with `x = 5`).
/// Known values replace an operand that is exactly that register in an
/// assign source, a store source/destination, call arguments, and a return
/// value. Definitions (`Assign` dst, `Call` ret), `Mem` bases, symbols,
/// unknown values, call targets, branch conditions, and raw statements are
/// never rewritten.
///
/// An `Expr` such as `"x + 3"` or `"(0x10 << 2)"` folds to an `Imm` when,
/// after replacing whole identifier tokens naming known registers, the whole
/// string parses as one integer or as `<int> <op> <int>` for
/// `+ - * & | ^ << >>`. Comparisons fold only in the trivially safe
/// integer/integer case (`5 == 5` -> `1`); `x == x` with unknown `x` is
/// left alone. Division/modulo are not folded.
///
/// Invalidation: an `Assign` to a register with a non-constant source drops
/// that register. A `Call` drops every register afterwards -- simpler and
/// safer than honouring the SysV callee-saved set (`rbx`, `rbp`, `r12`--`r15`),
/// and ISA-agnostic. The known map also resets at every block boundary.
pub fn const_fold(ir: &mut IrFunction) {
    for block in &mut ir.blocks {
        let mut known: HashMap<String, i64> = HashMap::new();
        for stmt in &mut block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    *src = substitute_or_fold(src, &known);
                    if let IrValue::Reg(reg) = dst {
                        match src {
                            IrValue::Imm(n) => {
                                known.insert(reg.clone(), *n);
                            }
                            _ => {
                                known.remove(reg.as_str());
                            }
                        }
                    }
                }
                IrStmt::Store { dst, src } => {
                    *dst = substitute_or_fold(dst, &known);
                    *src = substitute_or_fold(src, &known);
                }
                IrStmt::Call { args, .. } => {
                    for arg in args.iter_mut() {
                        *arg = substitute_or_fold(arg, &known);
                    }
                    known.clear();
                }
                IrStmt::Return(v) => {
                    if let Some(val) = v {
                        *val = substitute_or_fold(val, &known);
                    }
                }
                // Phi arguments are predecessor-end values, so the
                // block-local known map must not rewrite them.
                IrStmt::Phi { .. } => {}
                _ => {}
            }
        }
    }
}

fn substitute_or_fold(v: &IrValue, known: &HashMap<String, i64>) -> IrValue {
    match v {
        IrValue::Reg(reg) => match known.get(reg) {
            Some(n) => IrValue::Imm(*n),
            None => v.clone(),
        },
        IrValue::Expr(s) => match fold_expr(s, known) {
            Some(n) => IrValue::Imm(n),
            None => v.clone(),
        },
        IrValue::Typed { ty, inner } => IrValue::Typed {
            ty: *ty,
            inner: Box::new(substitute_or_fold(inner, known)),
        },
        IrValue::Tree(e) => match eval_ir_expr(e, known) {
            Some(n) => IrValue::Imm(n),
            None => IrValue::Tree(Box::new(substitute_ir_expr(e, known))),
        },
        _ => v.clone(),
    }
}

fn eval_ir_value(v: &IrValue, known: &HashMap<String, i64>) -> Option<i64> {
    match v {
        IrValue::Reg(reg) => known.get(reg).copied(),
        IrValue::Imm(n) => Some(*n),
        IrValue::Expr(s) => fold_expr(s, known),
        IrValue::Typed { inner, .. } => eval_ir_value(inner, known),
        IrValue::Tree(e) => eval_ir_expr(e, known),
        _ => None,
    }
}

/// Evaluate a tree whose leaves are all known constants. Loads,
/// calls, dereferences and address-of never fold.
fn eval_ir_expr(expr: &IrExpr, known: &HashMap<String, i64>) -> Option<i64> {
    match expr {
        IrExpr::Val(v) => eval_ir_value(v, known),
        IrExpr::BinOp { op, lhs, rhs } => {
            let l = eval_ir_expr(lhs, known)?;
            let r = eval_ir_expr(rhs, known)?;
            Some(match op {
                BinOp::Add => l.wrapping_add(r),
                BinOp::Sub => l.wrapping_sub(r),
                BinOp::Mul => l.wrapping_mul(r),
                BinOp::Div => l.checked_div(r)?,
                BinOp::Rem => l.checked_rem(r)?,
                BinOp::And => l & r,
                BinOp::Or => l | r,
                BinOp::Xor => l ^ r,
                BinOp::Shl => l.checked_shl(u32::try_from(r).ok()?)?,
                BinOp::Shr | BinOp::AShr => l.checked_shr(u32::try_from(r).ok()?)?,
                BinOp::Eq => (l == r) as i64,
                BinOp::Ne => (l != r) as i64,
                BinOp::Lt => (l < r) as i64,
                BinOp::Le => (l <= r) as i64,
                BinOp::Gt => (l > r) as i64,
                BinOp::Ge => (l >= r) as i64,
                BinOp::Ult => ((l as u64) < (r as u64)) as i64,
                BinOp::Ule => ((l as u64) <= (r as u64)) as i64,
                BinOp::Ugt => ((l as u64) > (r as u64)) as i64,
                BinOp::Uge => ((l as u64) >= (r as u64)) as i64,
            })
        }
        IrExpr::UnOp { op, expr } => {
            let v = eval_ir_expr(expr, known)?;
            Some(match op {
                crate::ir::UnOp::Neg => v.wrapping_neg(),
                crate::ir::UnOp::Not => (v == 0) as i64,
                crate::ir::UnOp::BNot => !v,
                crate::ir::UnOp::Deref | crate::ir::UnOp::AddrOf => return None,
            })
        }
        IrExpr::Cast { ty, expr } => {
            let v = eval_ir_expr(expr, known)?;
            Some(match ty {
                crate::ir::IrType::Bool => (v != 0) as i64,
                crate::ir::IrType::I8 => v as i8 as i64,
                crate::ir::IrType::U8 => v as u8 as i64,
                crate::ir::IrType::I16 => v as i16 as i64,
                crate::ir::IrType::U16 => v as u16 as i64,
                crate::ir::IrType::I32 => v as i32 as i64,
                crate::ir::IrType::U32 => v as u32 as i64,
                _ => v,
            })
        }
        IrExpr::Select { cond, then, els } => match eval_ir_expr(cond, known)? {
            0 => eval_ir_expr(els, known),
            _ => eval_ir_expr(then, known),
        },
        IrExpr::Load { .. } | IrExpr::Call { .. } => None,
    }
}

/// Replace known registers inside a tree that did not fully fold.
fn substitute_ir_expr(expr: &IrExpr, known: &HashMap<String, i64>) -> IrExpr {
    match expr {
        IrExpr::Val(v) => substitute_or_fold(v, known).into_expr(),
        IrExpr::BinOp { op, lhs, rhs } => IrExpr::BinOp {
            op: *op,
            lhs: Box::new(substitute_ir_expr(lhs, known)),
            rhs: Box::new(substitute_ir_expr(rhs, known)),
        },
        IrExpr::UnOp { op, expr } => IrExpr::UnOp {
            op: *op,
            expr: Box::new(substitute_ir_expr(expr, known)),
        },
        IrExpr::Cast { ty, expr } => IrExpr::Cast {
            ty: *ty,
            expr: Box::new(substitute_ir_expr(expr, known)),
        },
        IrExpr::Select { cond, then, els } => IrExpr::Select {
            cond: Box::new(substitute_ir_expr(cond, known)),
            then: Box::new(substitute_ir_expr(then, known)),
            els: Box::new(substitute_ir_expr(els, known)),
        },
        IrExpr::Load { addr, ty } => IrExpr::Load {
            addr: Box::new(substitute_ir_expr(addr, known)),
            ty: *ty,
        },
        IrExpr::Call { func, args } => IrExpr::Call {
            func: Box::new(substitute_ir_expr(func, known)),
            args: args.iter().map(|a| substitute_ir_expr(a, known)).collect(),
        },
    }
}

/// Try to evaluate `s` as one integer or `<int> <op> <int>`.
///
/// Identifier tokens naming a known register are replaced by its value
/// first; the substitution is only committed when the whole expression then
/// folds, otherwise the caller keeps the original string untouched.
fn fold_expr(s: &str, known: &HashMap<String, i64>) -> Option<i64> {
    let substituted = substitute_tokens(s, known);
    let t = strip_outer_parens(substituted.trim());
    if let Some(n) = parse_int_token(t) {
        return Some(n);
    }
    const OPS: [&str; 14] = [
        "<<", ">>", "==", "!=", "<=", ">=", "+", "-", "*", "&", "|", "^", "<", ">",
    ];
    for (i, _) in t.char_indices() {
        for op in OPS {
            if let Some(rest) = t[i..].strip_prefix(op) {
                if (op == "&" || op == "|") && rest.starts_with(op) {
                    continue;
                }
                if op == "<" && rest.starts_with('<') {
                    continue;
                }
                if op == ">" && rest.starts_with('>') {
                    continue;
                }
                if let (Some(lhs), Some(rhs)) = (parse_int_token(&t[..i]), parse_int_token(rest)) {
                    return apply_op(lhs, op, rhs);
                }
                break;
            }
        }
    }
    None
}

fn apply_op(lhs: i64, op: &str, rhs: i64) -> Option<i64> {
    match op {
        "+" => Some(lhs.wrapping_add(rhs)),
        "-" => Some(lhs.wrapping_sub(rhs)),
        "*" => Some(lhs.wrapping_mul(rhs)),
        "&" => Some(lhs & rhs),
        "|" => Some(lhs | rhs),
        "^" => Some(lhs ^ rhs),
        "<<" => lhs.checked_shl(u32::try_from(rhs).ok()?),
        ">>" => lhs.checked_shr(u32::try_from(rhs).ok()?),
        "==" => Some((lhs == rhs) as i64),
        "!=" => Some((lhs != rhs) as i64),
        "<" => Some((lhs < rhs) as i64),
        "<=" => Some((lhs <= rhs) as i64),
        ">" => Some((lhs > rhs) as i64),
        ">=" => Some((lhs >= rhs) as i64),
        _ => None,
    }
}

/// Replace whole identifier tokens equal to a known register with its value.
/// Numeric tokens are copied atomically so `0x1a` never yields a token `a`.
fn substitute_tokens(s: &str, known: &HashMap<String, i64>) -> String {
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
                match lookup_known(&token, known) {
                    Some(n) => out.push_str(&n.to_string()),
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

fn lookup_known(token: &str, known: &HashMap<String, i64>) -> Option<i64> {
    if let Some(n) = known.get(token) {
        return Some(*n);
    }
    let stripped = token.trim_start_matches('%');
    if stripped != token {
        if let Some(n) = known.get(stripped) {
            return Some(*n);
        }
    }
    known.get(&format!("%{stripped}")).copied()
}
