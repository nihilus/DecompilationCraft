use crate::ir::{IrExpr, IrStmt, IrValue};
use std::collections::HashSet;

/// Parse a decimal or `0x` integer with an optional sign, e.g. `-0x10`.
pub(super) fn parse_int_token(s: &str) -> Option<i64> {
    let t = strip_outer_parens(s.trim());
    let (neg, rest) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => match t.strip_prefix('+') {
            Some(r) => (false, r),
            None => (false, t),
        },
    };
    let magnitude: u64 =
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else {
            if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            rest.parse::<u64>().ok()?
        };
    if neg {
        if magnitude == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else if magnitude <= i64::MAX as u64 {
            Some(-(magnitude as i64))
        } else {
            None
        }
    } else if magnitude <= i64::MAX as u64 {
        Some(magnitude as i64)
    } else {
        None
    }
}

pub(super) fn strip_outer_parens(s: &str) -> &str {
    let mut t = s.trim();
    while t.len() >= 2 && t.starts_with('(') && t.ends_with(')') && outer_parens_wrap(t) {
        t = t[1..t.len() - 1].trim();
    }
    t
}

pub(super) fn outer_parens_wrap(t: &str) -> bool {
    let mut depth: i32 = 0;
    for (i, c) in t.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 && i + 1 != t.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

/// The register a value defines, through any `Typed` wrapper.
pub(super) fn value_def_reg(v: &IrValue) -> Option<String> {
    match v {
        IrValue::Reg(reg) => Some(reg.clone()),
        IrValue::Typed { inner, .. } => value_def_reg(inner),
        _ => None,
    }
}

pub(super) fn identifier_tokens(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            while i < chars.len() && chars[i].is_ascii_alphanumeric() {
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
                out.push(chars[start..i].iter().collect());
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn insert_reg_variants(set: &mut HashSet<String>, name: &str) {
    set.insert(name.to_string());
    let stripped = name.trim_start_matches('%');
    if stripped != name {
        set.insert(stripped.to_string());
    }
    set.insert(format!("%{stripped}"));
}

pub(super) fn remove_reg_variants(set: &mut HashSet<String>, name: &str) {
    set.remove(name);
    let stripped = name.trim_start_matches('%');
    set.remove(stripped);
    set.remove(&format!("%{stripped}"));
}

pub(super) fn collect_value_uses(v: &IrValue, out: &mut HashSet<String>) {
    match v {
        IrValue::Reg(reg) => insert_reg_variants(out, reg),
        IrValue::Imm(_) | IrValue::Sym(_) => {}
        IrValue::Mem { base, .. } => {
            if let Some(base) = base {
                collect_value_uses(base, out);
            }
        }
        IrValue::Expr(s) | IrValue::Unknown(s) => collect_text_uses(s, out),
        IrValue::Typed { inner, .. } => collect_value_uses(inner, out),
        IrValue::Tree(e) => collect_expr_uses(e, out),
    }
}

fn collect_expr_uses(expr: &IrExpr, out: &mut HashSet<String>) {
    match expr {
        IrExpr::Val(v) => collect_value_uses(v, out),
        IrExpr::BinOp { lhs, rhs, .. } => {
            collect_expr_uses(lhs, out);
            collect_expr_uses(rhs, out);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => collect_expr_uses(expr, out),
        IrExpr::Select { cond, then, els } => {
            collect_expr_uses(cond, out);
            collect_expr_uses(then, out);
            collect_expr_uses(els, out);
        }
        IrExpr::Load { addr, .. } => collect_expr_uses(addr, out),
        IrExpr::Call { func, args } => {
            collect_expr_uses(func, out);
            for arg in args {
                collect_expr_uses(arg, out);
            }
        }
    }
}

pub(super) fn collect_text_uses(s: &str, out: &mut HashSet<String>) {
    for token in identifier_tokens(s) {
        insert_reg_variants(out, &token);
    }
}

pub(super) fn collect_stmt_uses(stmt: &IrStmt, out: &mut HashSet<String>) {
    match stmt {
        IrStmt::Assign { dst, src } => {
            if !matches!(dst, IrValue::Reg(_)) {
                collect_value_uses(dst, out);
            }
            collect_value_uses(src, out);
        }
        IrStmt::Store { dst, src } => {
            collect_value_uses(dst, out);
            collect_value_uses(src, out);
        }
        IrStmt::Call { target, args, ret } => {
            collect_value_uses(target, out);
            for arg in args {
                collect_value_uses(arg, out);
            }
            if let Some(ret_val) = ret {
                if !matches!(ret_val, IrValue::Reg(_)) {
                    collect_value_uses(ret_val, out);
                }
            }
        }
        IrStmt::Phi { dst, args } => {
            if !matches!(dst, IrValue::Reg(_)) {
                collect_value_uses(dst, out);
            }
            for arg in args {
                collect_value_uses(arg, out);
            }
        }
        IrStmt::Branch { cond, .. } => {
            if let Some(cond) = cond {
                collect_text_uses(cond, out);
            }
        }
        IrStmt::Switch { scrutinee, .. } => collect_text_uses(scrutinee, out),
        IrStmt::Return(Some(v)) => collect_value_uses(v, out),
        IrStmt::Return(None) | IrStmt::Label(_) | IrStmt::Nop => {}
        IrStmt::Raw(s) => collect_text_uses(s, out),
    }
}

/// Exposed for `semantics::apply_semantic_names` identifier collection.
pub fn collect_stmt_uses_pub(stmt: &IrStmt, out: &mut HashSet<String>) {
    collect_stmt_uses(stmt, out);
}

/// Exposed for `semantics::apply_semantic_names` identifier collection.
pub fn collect_value_uses_pub(v: &IrValue, out: &mut HashSet<String>) {
    collect_value_uses(v, out);
}
