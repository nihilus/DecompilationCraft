use super::uses::{outer_parens_wrap, parse_int_token};
use crate::ir::{IrFunction, IrStmt, IrValue};

/// Simplify whole `Expr` strings by the elementary algebra identities.
///
/// Only a whole expression of the form `<operand> <op> <operand>`, where
/// each operand is a single identifier or number token and the operator is
/// found at parenthesis depth zero, is rewritten; anything more complex
/// (multiple top-level operators, parenthesised operands, unary signs) is
/// left alone, so nothing is reassociated and no precedence is assumed.
/// The identities are `x + 0`, `0 + x`, `x - 0`, `x * 1`, `1 * x`,
/// `x * 0` and `0 * x` (to `0`), `x & 0` and `0 & x` (to `0`), `x | 0`,
/// `0 | x`, `x ^ 0`, `0 ^ x`, `x << 0`, `x >> 0`, `x - x` and `x ^ x` (to
/// `0`), plus unwrapping outer parentheses around the whole expression
/// when the inside contains no top-level comma. Matching is on the
/// written operand text, so an identity result is an `Expr` holding the
/// surviving operand (or `"0"`), never a converted `Reg`/`Imm`.
pub fn simplify_algebra(ir: &mut IrFunction) {
    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            match stmt {
                IrStmt::Assign { src, .. } => {
                    *src = simplify_value_algebra(src);
                }
                IrStmt::Store { dst, src } => {
                    *dst = simplify_value_algebra(dst);
                    *src = simplify_value_algebra(src);
                }
                IrStmt::Call { args, .. } => {
                    for arg in args.iter_mut() {
                        *arg = simplify_value_algebra(arg);
                    }
                }
                IrStmt::Return(Some(v)) => {
                    *v = simplify_value_algebra(v);
                }
                _ => {}
            }
        }
    }
}

fn simplify_value_algebra(v: &IrValue) -> IrValue {
    match v {
        IrValue::Expr(s) => IrValue::Expr(simplify_expr_str(s)),
        IrValue::Typed { ty, inner } => IrValue::Typed {
            ty: *ty,
            inner: Box::new(simplify_value_algebra(inner)),
        },
        IrValue::Mem { base, offset, size } => IrValue::Mem {
            base: base
                .as_ref()
                .map(|base| Box::new(simplify_value_algebra(base))),
            offset: *offset,
            size: *size,
        },
        _ => v.clone(),
    }
}

/// Simplify one `Expr` string to a fixpoint. Every rewrite (an outer
/// paren layer, or a binary identity) strictly shortens the string, so
/// this terminates; an unchanged string is returned as-is (trimmed).
fn simplify_expr_str(s: &str) -> String {
    let mut cur = s.trim().to_string();
    loop {
        let next = simplify_expr_once(&cur);
        if next == cur {
            return cur;
        }
        cur = next;
    }
}

fn simplify_expr_once(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('(') && t.ends_with(')') && outer_parens_wrap(t) {
        let inner = &t[1..t.len() - 1];
        if !has_top_level_comma(inner) {
            return inner.trim().to_string();
        }
        return t.to_string();
    }
    if let Some((start, end, op)) = find_top_level_algebra_op(t) {
        if let Some(simplified) = simplify_binary_operand(&t[..start], op, &t[end..]) {
            return simplified;
        }
    }
    t.to_string()
}

fn has_top_level_comma(s: &str) -> bool {
    let mut depth: i32 = 0;
    for c in s.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

/// The single top-level algebra operator in `s`, as a byte range and its
/// spelling, or `None` when there is none or more than one. `<<`/`>>`
/// are single operators; `&&`/`||` and comparisons are not algebra
/// operators and never count.
fn find_top_level_algebra_op(s: &str) -> Option<(usize, usize, &'static str)> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let byte_after = |idx: usize| chars.get(idx).map(|(pos, _)| *pos).unwrap_or(s.len());
    let next_char = |idx: usize| chars.get(idx).map(|(_, c)| *c);
    let mut depth: i32 = 0;
    let mut found: Option<(usize, usize, &'static str)> = None;
    let mut i = 0;
    while i < chars.len() {
        let (pos, c) = chars[i];
        match c {
            '(' | '[' => {
                depth += 1;
                i += 1;
            }
            ')' | ']' => {
                depth -= 1;
                i += 1;
            }
            '+' | '-' | '*' | '&' | '|' | '^' if depth == 0 => {
                if (c == '&' || c == '|') && next_char(i + 1) == Some(c) {
                    i += 2;
                    continue;
                }
                if found.is_some() {
                    return None;
                }
                let op = match c {
                    '+' => "+",
                    '-' => "-",
                    '*' => "*",
                    '&' => "&",
                    '|' => "|",
                    _ => "^",
                };
                found = Some((pos, byte_after(i + 1), op));
                i += 1;
            }
            '<' | '>' if depth == 0 => {
                if next_char(i + 1) == Some(c) {
                    if found.is_some() {
                        return None;
                    }
                    let op = if c == '<' { "<<" } else { ">>" };
                    found = Some((pos, byte_after(i + 2), op));
                    i += 2;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    found
}

fn simplify_binary_operand(lhs: &str, op: &str, rhs: &str) -> Option<String> {
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if !is_simple_operand(lhs) || !is_simple_operand(rhs) {
        return None;
    }
    if (op == "-" || op == "^") && lhs == rhs {
        return Some("0".to_string());
    }
    let lhs_value = parse_int_token(lhs);
    let rhs_value = parse_int_token(rhs);
    match op {
        "+" => {
            if rhs_value == Some(0) {
                Some(lhs.to_string())
            } else if lhs_value == Some(0) {
                Some(rhs.to_string())
            } else {
                None
            }
        }
        "-" => {
            if rhs_value == Some(0) {
                Some(lhs.to_string())
            } else {
                None
            }
        }
        "*" => {
            if rhs_value == Some(0) || lhs_value == Some(0) {
                Some("0".to_string())
            } else if rhs_value == Some(1) {
                Some(lhs.to_string())
            } else if lhs_value == Some(1) {
                Some(rhs.to_string())
            } else {
                None
            }
        }
        "&" => {
            if rhs_value == Some(0) || lhs_value == Some(0) {
                Some("0".to_string())
            } else {
                None
            }
        }
        "|" | "^" => {
            if rhs_value == Some(0) {
                Some(lhs.to_string())
            } else if lhs_value == Some(0) {
                Some(rhs.to_string())
            } else {
                None
            }
        }
        "<<" | ">>" => {
            if rhs_value == Some(0) {
                Some(lhs.to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A single identifier (optionally `%`-prefixed) or number token: no
/// whitespace, parentheses, or commas, so it cannot hide an operator.
fn is_simple_operand(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty()
        || t.chars()
            .any(|c| c.is_whitespace() || c == '(' || c == ')' || c == ',')
    {
        return false;
    }
    if parse_int_token(t).is_some() {
        return true;
    }
    let ident = t.strip_prefix('%').unwrap_or(t);
    !ident.is_empty()
        && ident
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && ident
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
}
