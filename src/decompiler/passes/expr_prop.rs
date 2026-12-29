use super::uses::{collect_value_uses, identifier_tokens, strip_outer_parens, value_def_reg};
use crate::ir::{IrExpr, IrFunction, IrStmt, IrValue};
use std::collections::{HashMap, HashSet};

/// Propagate simple expressions within each block (Van Emmerik-style
/// expression propagation, thesis Ch. 3.1/3.2).
///
/// `Assign { dst: Reg(r), src: Expr(s) }` (or a `Tree`, rendered with
/// `display()`) records `r -> s`. A later use of `r` is replaced by that
/// expression -- whole identifier tokens in `Expr` strings and branch
/// conditions, and a structured `Reg` operand becomes an `Expr` holding
/// the tracked text -- only when the definition is cheap: the register
/// has a single use in the block, or its expression has at most two
/// top-level operators and contains no call or memory deref-load text
/// (`"*("`). Uses are counted once per block up front, from structured
/// operands and from whole-word tokens in `Expr`/`Unknown` strings,
/// branch conditions, and `Raw` text.
///
/// A tracked expression dies when its register (or any register named
/// in the expression) is redefined, when a `Store` occurs and the
/// expression mentions memory (`[` or `*`), or when a `Call` occurs and
/// the expression mentions a caller-saved register (`rax`, `rcx`,
/// `rdx`, `rsi`, `rdi`, `r8`--`r11`); expressions over callee-saved
/// registers survive a call. The map resets at every block boundary.
/// Assignments made dead by substitution are left for
/// `dead_assign_elim` in the fixpoint loop.
pub fn expr_prop(ir: &mut IrFunction) {
    for block in &mut ir.blocks {
        // Count uses before rewriting anything: eligibility is a
        // property of the block as written, not of what remains.
        let mut uses: HashMap<String, usize> = HashMap::new();
        for stmt in &block.stmts {
            count_stmt_uses(stmt, &mut uses);
        }

        let mut tracked: HashMap<String, TrackedExpr> = HashMap::new();
        for stmt in &mut block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    *src = expr_substitute_value(src, &tracked);
                    let def_names = def_names_of(dst);
                    invalidate_tracked_for_defs(&mut tracked, &def_names);
                    if let Some(dst_reg) = value_def_reg(dst) {
                        if let Some(def) = tracked_expr_of(src) {
                            let key = normalized_reg_name(&dst_reg);
                            let use_count = uses.get(&key).copied().unwrap_or(0);
                            if tracked_expr_usable(use_count, &def) {
                                tracked.insert(key, def);
                            }
                        }
                    }
                }
                IrStmt::Store { dst, src } => {
                    *dst = expr_substitute_value(dst, &tracked);
                    *src = expr_substitute_value(src, &tracked);
                    // A store may alias any memory the expression
                    // mentions, so memory-shaped expressions die here.
                    tracked.retain(|_, def| !(def.text.contains('[') || def.text.contains('*')));
                }
                IrStmt::Call { args, ret, .. } => {
                    for arg in args.iter_mut() {
                        *arg = expr_substitute_value(arg, &tracked);
                    }
                    tracked.retain(|_, def| !tracked_mentions_caller_saved(def));
                    if let Some(ret_val) = ret.as_ref() {
                        let def_names = def_names_of(ret_val);
                        invalidate_tracked_for_defs(&mut tracked, &def_names);
                    }
                }
                IrStmt::Return(Some(v)) => {
                    *v = expr_substitute_value(v, &tracked);
                }
                IrStmt::Branch { cond, .. } => {
                    if let Some(cond) = cond {
                        *cond = substitute_tracked_tokens(cond, &tracked);
                    }
                }
                // Phi arguments are predecessor-end values, so the
                // block-local map must not rewrite them; a phi
                // destination is a definition.
                IrStmt::Phi { dst, .. } => {
                    let def_names = def_names_of(dst);
                    invalidate_tracked_for_defs(&mut tracked, &def_names);
                }
                _ => {}
            }
        }
    }
}

struct TrackedExpr {
    text: String,
    /// The expression contains a call or a deref-load, so it may only
    /// propagate to a single use.
    no_multi_use: bool,
}

fn tracked_expr_usable(uses: usize, def: &TrackedExpr) -> bool {
    if uses == 1 {
        return true;
    }
    if def.no_multi_use && uses > 1 {
        return false;
    }
    count_top_level_ops(&def.text) <= 2
}

fn tracked_expr_of(v: &IrValue) -> Option<TrackedExpr> {
    match v {
        IrValue::Expr(s) => Some(TrackedExpr {
            text: s.clone(),
            no_multi_use: expr_text_contains_call_or_load(s),
        }),
        IrValue::Tree(e) => {
            let text = e.display();
            Some(TrackedExpr {
                no_multi_use: expr_text_contains_call_or_load(&text)
                    || tree_contains_call_or_load(e),
                text,
            })
        }
        IrValue::Typed { inner, .. } => tracked_expr_of(inner),
        _ => None,
    }
}

/// Whether an expression tree contains a call or a memory load.
fn tree_contains_call_or_load(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Call { .. } | IrExpr::Load { .. } => true,
        IrExpr::Val(v) => value_contains_call_or_load(v),
        IrExpr::BinOp { lhs, rhs, .. } => {
            tree_contains_call_or_load(lhs) || tree_contains_call_or_load(rhs)
        }
        IrExpr::UnOp { op, expr } => {
            matches!(op, crate::ir::UnOp::Deref) || tree_contains_call_or_load(expr)
        }
        IrExpr::Cast { expr, .. } => tree_contains_call_or_load(expr),
        IrExpr::Select { cond, then, els } => {
            tree_contains_call_or_load(cond)
                || tree_contains_call_or_load(then)
                || tree_contains_call_or_load(els)
        }
    }
}

fn value_contains_call_or_load(v: &IrValue) -> bool {
    match v {
        IrValue::Mem { .. } => true,
        IrValue::Expr(s) => expr_text_contains_call_or_load(s),
        IrValue::Typed { inner, .. } => value_contains_call_or_load(inner),
        IrValue::Tree(e) => tree_contains_call_or_load(e),
        _ => false,
    }
}

/// Textual call/load shape: a deref-load spells `"!("`, and a call is a
/// `(` following an identifier, `)`, or `]` (a cast or grouping `(` does
/// not follow one of those).
fn expr_text_contains_call_or_load(s: &str) -> bool {
    if s.contains("*(") {
        return true;
    }
    let chars: Vec<char> = s.chars().collect();
    for i in 0..chars.len() {
        if chars[i] != '(' {
            continue;
        }
        let mut j = i;
        while j > 0 && chars[j - 1].is_whitespace() {
            j -= 1;
        }
        if j > 0 {
            let prev = chars[j - 1];
            if prev.is_ascii_alphanumeric() || matches!(prev, '_' | ')' | ']' | '$') {
                return true;
            }
        }
    }
    false
}

/// Count operators at parenthesis/bracket depth zero in `s`, after
/// stripping outer parentheses that wrap the whole string. `<<`, `>>`,
/// `<=`, `>=`, `==`, `!=`, `&&`, and `||` each count once; a `%` that
/// prefixes a register name is not a modulo operator.
fn count_top_level_ops(s: &str) -> usize {
    let t = strip_outer_parens(s.trim());
    let chars: Vec<char> = t.chars().collect();
    let mut depth: i32 = 0;
    let mut count = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '(' | '[' => {
                depth += 1;
                i += 1;
            }
            ')' | ']' => {
                depth -= 1;
                i += 1;
            }
            '<' | '>' if depth == 0 => {
                count += 1;
                i += 1;
                if i < chars.len() && (chars[i] == c || chars[i] == '=') {
                    i += 1;
                }
            }
            '=' if depth == 0 && chars.get(i + 1) == Some(&'=') => {
                count += 1;
                i += 2;
            }
            '!' if depth == 0 && chars.get(i + 1) == Some(&'=') => {
                count += 1;
                i += 2;
            }
            '+' | '-' | '*' | '/' | '&' | '|' | '^' if depth == 0 => {
                count += 1;
                i += 1;
                if matches!(c, '&' | '|') && chars.get(i) == Some(&c) {
                    i += 1;
                }
            }
            '%' if depth == 0 => {
                // Modulo only when an operand precedes it; otherwise
                // the `%` is part of a register token such as `%rsp`.
                let mut j = i;
                while j > 0 && chars[j - 1].is_whitespace() {
                    j -= 1;
                }
                if j > 0
                    && (chars[j - 1].is_ascii_alphanumeric()
                        || matches!(chars[j - 1], '_' | '.' | '$' | ')' | ']'))
                {
                    count += 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    count
}

fn normalized_reg_name(name: &str) -> String {
    name.trim_start_matches('%').to_string()
}

fn is_expr_caller_saved(reg: &str) -> bool {
    matches!(
        reg.trim_start_matches('%'),
        "rax" | "rcx" | "rdx" | "rsi" | "rdi" | "r8" | "r9" | "r10" | "r11"
    )
}

fn tracked_mentions_caller_saved(def: &TrackedExpr) -> bool {
    identifier_tokens(&def.text)
        .iter()
        .any(|token| is_expr_caller_saved(token))
}

fn tracked_def_mentions(def: &TrackedExpr, normalized_reg: &str) -> bool {
    identifier_tokens(&def.text)
        .iter()
        .any(|token| normalized_reg_name(token) == normalized_reg)
}

/// Normalized names defined by a value (its register, or every
/// identifier token it mentions for a non-register destination).
fn def_names_of(v: &IrValue) -> HashSet<String> {
    let mut names: HashSet<String> = HashSet::new();
    collect_value_uses(v, &mut names);
    names
        .into_iter()
        .map(|name| normalized_reg_name(&name))
        .collect()
}

/// Drop tracked expressions whose register is being redefined, and
/// expressions naming a register being redefined.
fn invalidate_tracked_for_defs(
    tracked: &mut HashMap<String, TrackedExpr>,
    def_names: &HashSet<String>,
) {
    if def_names.is_empty() {
        return;
    }
    tracked.retain(|key, def| {
        if def_names.contains(key) {
            return false;
        }
        !identifier_tokens(&def.text)
            .iter()
            .any(|token| def_names.contains(&normalized_reg_name(token)))
    });
}

fn expr_substitute_value(v: &IrValue, tracked: &HashMap<String, TrackedExpr>) -> IrValue {
    match v {
        IrValue::Reg(reg) => {
            let key = normalized_reg_name(reg);
            match tracked.get(&key) {
                Some(def) => IrValue::Expr(def.text.clone()),
                None => v.clone(),
            }
        }
        IrValue::Expr(s) => IrValue::Expr(substitute_tracked_tokens(s, tracked)),
        IrValue::Typed { ty, inner } => IrValue::Typed {
            ty: *ty,
            inner: Box::new(expr_substitute_value(inner, tracked)),
        },
        IrValue::Mem { base, offset, size } => IrValue::Mem {
            base: base
                .as_ref()
                .map(|base| Box::new(expr_substitute_value(base, tracked))),
            offset: *offset,
            size: *size,
        },
        IrValue::Tree(e) => IrValue::Tree(Box::new(expr_substitute_tree(e, tracked))),
        _ => v.clone(),
    }
}

fn expr_substitute_tree(expr: &IrExpr, tracked: &HashMap<String, TrackedExpr>) -> IrExpr {
    match expr {
        IrExpr::Val(v) => expr_substitute_value(v, tracked).into_expr(),
        IrExpr::BinOp { op, lhs, rhs } => IrExpr::BinOp {
            op: *op,
            lhs: Box::new(expr_substitute_tree(lhs, tracked)),
            rhs: Box::new(expr_substitute_tree(rhs, tracked)),
        },
        IrExpr::UnOp { op, expr } => IrExpr::UnOp {
            op: *op,
            expr: Box::new(expr_substitute_tree(expr, tracked)),
        },
        IrExpr::Cast { ty, expr } => IrExpr::Cast {
            ty: *ty,
            expr: Box::new(expr_substitute_tree(expr, tracked)),
        },
        IrExpr::Select { cond, then, els } => IrExpr::Select {
            cond: Box::new(expr_substitute_tree(cond, tracked)),
            then: Box::new(expr_substitute_tree(then, tracked)),
            els: Box::new(expr_substitute_tree(els, tracked)),
        },
        IrExpr::Load { addr, ty } => IrExpr::Load {
            addr: Box::new(expr_substitute_tree(addr, tracked)),
            ty: *ty,
        },
        IrExpr::Call { func, args } => IrExpr::Call {
            func: Box::new(expr_substitute_tree(func, tracked)),
            args: args
                .iter()
                .map(|arg| expr_substitute_tree(arg, tracked))
                .collect(),
        },
    }
}

/// Replace whole identifier tokens naming a tracked register with its
/// expression text. Numeric tokens are copied atomically, as in
/// `substitute_tokens`. A self-referential definition (`rsp -> rsp - 4`)
/// whose text already appears verbatim in the string is left alone:
/// that text is an earlier substitution, and expanding it again would
/// grow the string on every fixpoint iteration.
fn substitute_tracked_tokens(s: &str, tracked: &HashMap<String, TrackedExpr>) -> String {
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
                let key = normalized_reg_name(&token);
                let already_expanded = tracked.get(&key).is_some_and(|def| {
                    tracked_def_mentions(def, &key) && s.contains(def.text.trim())
                });
                match tracked.get(&key) {
                    Some(def) if !already_expanded => out.push_str(&def.text),
                    _ => out.push_str(&token),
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

fn count_token_uses(token: &str, counts: &mut HashMap<String, usize>) {
    *counts.entry(normalized_reg_name(token)).or_insert(0) += 1;
}

fn count_value_uses(v: &IrValue, counts: &mut HashMap<String, usize>) {
    match v {
        IrValue::Reg(reg) => count_token_uses(reg, counts),
        IrValue::Imm(_) | IrValue::Sym(_) => {}
        IrValue::Mem { base, .. } => {
            if let Some(base) = base {
                count_value_uses(base, counts);
            }
        }
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            for token in identifier_tokens(s) {
                count_token_uses(&token, counts);
            }
        }
        IrValue::Typed { inner, .. } => count_value_uses(inner, counts),
        IrValue::Tree(e) => count_expr_uses(e, counts),
    }
}

fn count_expr_uses(expr: &IrExpr, counts: &mut HashMap<String, usize>) {
    match expr {
        IrExpr::Val(v) => count_value_uses(v, counts),
        IrExpr::BinOp { lhs, rhs, .. } => {
            count_expr_uses(lhs, counts);
            count_expr_uses(rhs, counts);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => count_expr_uses(expr, counts),
        IrExpr::Select { cond, then, els } => {
            count_expr_uses(cond, counts);
            count_expr_uses(then, counts);
            count_expr_uses(els, counts);
        }
        IrExpr::Load { addr, .. } => count_expr_uses(addr, counts),
        IrExpr::Call { func, args } => {
            count_expr_uses(func, counts);
            for arg in args {
                count_expr_uses(arg, counts);
            }
        }
    }
}

/// Count a statement's uses the way `collect_stmt_uses` collects them
/// (a plain `Reg` destination is a definition, not a use), but per
/// occurrence rather than as a set.
fn count_stmt_uses(stmt: &IrStmt, counts: &mut HashMap<String, usize>) {
    match stmt {
        IrStmt::Assign { dst, src } => {
            if !matches!(dst, IrValue::Reg(_)) {
                count_value_uses(dst, counts);
            }
            count_value_uses(src, counts);
        }
        IrStmt::Store { dst, src } => {
            count_value_uses(dst, counts);
            count_value_uses(src, counts);
        }
        IrStmt::Call { target, args, ret } => {
            count_value_uses(target, counts);
            for arg in args {
                count_value_uses(arg, counts);
            }
            if let Some(ret_val) = ret {
                if !matches!(ret_val, IrValue::Reg(_)) {
                    count_value_uses(ret_val, counts);
                }
            }
        }
        IrStmt::Phi { dst, args } => {
            if !matches!(dst, IrValue::Reg(_)) {
                count_value_uses(dst, counts);
            }
            for arg in args {
                count_value_uses(arg, counts);
            }
        }
        IrStmt::Branch { cond, .. } => {
            if let Some(cond) = cond {
                for token in identifier_tokens(cond) {
                    count_token_uses(&token, counts);
                }
            }
        }
        IrStmt::Switch { scrutinee, .. } => {
            for token in identifier_tokens(scrutinee) {
                count_token_uses(&token, counts);
            }
        }
        IrStmt::Return(Some(v)) => count_value_uses(v, counts),
        IrStmt::Return(None) | IrStmt::Label(_) | IrStmt::Nop => {}
        IrStmt::Raw(s) => {
            for token in identifier_tokens(s) {
                count_token_uses(&token, counts);
            }
        }
    }
}
