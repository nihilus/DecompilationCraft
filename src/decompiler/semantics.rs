//! RetDec/Snowman-style idiom recognition over the shared IR.
//!
//! `recognize_idioms` rewrites statement sequences inside each block:
//! x86 string idioms (`rep movs`/`rep stos`) become `memcpy`/`memset`
//! calls, a simple byte-scan loop on raw instruction text becomes a
//! `strlen` call, and a textual division by a power of two becomes a
//! shift. Everything is block-local and textual where the IR is textual:
//! no fact crosses a block boundary, and typed `Tree` expressions are
//! never rewritten by the division rule.
//!
//! Register this module with `pub mod semantics;` in `decompilers/mod.rs`
//! and call `semantics::recognize_idioms(&mut ir);` after lifting (e.g.
//! alongside `passes::run_default_passes` in `decompile_ir`).
//!
//! Limits, deliberately conservative:
//!
//! - String idioms fire only on `rep`-prefixed text (`rep movs*` /
//!   `rep stos*`, `repe`/`repz` spellings included) in an `IrStmt::Raw`
//!   or an assign whose source is an `Expr`/`Unknown`. A bare
//!   `movsb`/`stosb` (a hand-written loop) is left alone. The direction
//!   flag is not modelled: the lifter drops `cld`/`std` lines, so a
//!   backward copy would also read as `memcpy`.
//! - Arguments are the most recent assignments to the setup registers in
//!   the same block (`rdi`/`rsi`/`rdx`/`rcx`, sub-register spellings
//!   folded, plus plain `reg = rhs;` raw lines), cleared by any call.
//!   Untracked arguments fall back to the register names themselves.
//! - The `strlen` shape is a single-block, raw-text heuristic only: one
//!   label, one back-edge to it, a `cmp` of a byte against 0 and an
//!   `inc` (or `+ 1`) between them, at most 32 statements, and no store,
//!   call, return, phi or nested label inside. Multi-block loops and
//!   loops the lifter already dissolved into expressions (no `cmp`/`inc`
//!   text left) are not recognised.
//! - Division strength reduction is textual inside `IrValue::Expr`
//!   only. Unsigned-looking expressions only: any `-` anywhere vetoes
//!   the rewrite, because signed `/ 2^k` is not a shift. The divisor
//!   must be a power of two greater than 1, and the rewrite fires only
//!   where the following token (`)`, `,`, `;` or end) cannot change
//!   meaning under shift precedence -- `x / 8 + y` stays put. Parens or
//!   slashes inside string literals are not understood.
//!
//! [`recognize_idioms_with_compiler`] additionally runs the
//! compiler-gated exchangers (GCC/Clang only), following RetDec
//! `idioms_{common,gcc,llvm,magicdivmod}` (docs/RETDEC_SNOWMAN.md §2.7,
//! §10 rank #4): magic multiply-high + shift division and modulo,
//! `xor -1` -> `~x`, `sub 0, x` -> `-x`, and unambiguous arithmetic
//! sign-extension. Every rewrite works on a parsed IR expression tree,
//! and a magic (multiplier, shift) pair is accepted only when the
//! exact Granlund-Montgomery equation yields a divisor and i64/u64
//! evaluation confirms the identity. Nothing is ever guessed from a
//! raw text pattern.

use crate::ir::{BinOp, IrExpr, IrFunction, IrStmt, IrType, IrValue, UnOp};
use std::collections::HashMap;

/// Recognise the idioms described in the module docs, block by block.
pub fn recognize_idioms(ir: &mut IrFunction) {
    for block in &mut ir.blocks {
        collapse_strlen_loops(&mut block.stmts);
        rewrite_rep_idioms(&mut block.stmts);
        rewrite_div_consts(&mut block.stmts);
    }
}

/// `db.compiler` strings produced by `formats::elf`/`coff` include
/// `"GCC 13.2.0"` and `"clang version 17.0.6"`. Magic strength
/// reduction is gated on a detected GCC/Clang toolchain.
pub fn is_gcc_or_clang(compiler: Option<&str>) -> bool {
    let Some(c) = compiler else {
        return false;
    };
    let c = c.to_ascii_lowercase();
    c.contains("gcc") || c.contains("clang")
}

/// Run the always-safe idioms, then the GCC/Clang-gated exchangers.
pub fn recognize_idioms_with_compiler(ir: &mut IrFunction, compiler: Option<&str>) {
    recognize_idioms(ir);
    if !is_gcc_or_clang(compiler) {
        return;
    }
    let uses = global_reg_uses(ir);
    rewrite_magic_sequences(ir, &uses);
    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            rewrite_expr_idioms_in_stmt(stmt);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RepKind {
    Memcpy,
    Memset,
}

/// Fold a register spelling to the tracked 64-bit name, or `None` when it
/// is not one of the string-op setup registers. `%`-prefixes and stray
/// parens are stripped; 32/16-bit spellings share the tracked slot.
fn canon_tracked(name: &str) -> Option<&'static str> {
    let stripped = name
        .trim()
        .trim_start_matches('%')
        .trim_matches(|c| c == '(' || c == ')')
        .trim()
        .to_ascii_lowercase();
    match stripped.as_str() {
        "rdi" | "edi" | "di" => Some("rdi"),
        "rsi" | "esi" | "si" => Some("rsi"),
        "rdx" | "edx" | "dx" => Some("rdx"),
        "rcx" | "ecx" | "cx" => Some("rcx"),
        "rax" | "eax" | "ax" | "al" => Some("rax"),
        _ => None,
    }
}

fn assign_reg_name(dst: &IrValue) -> Option<String> {
    match dst {
        IrValue::Reg(r) | IrValue::Expr(r) | IrValue::Unknown(r) => Some(r.clone()),
        IrValue::Typed { inner, .. } => assign_reg_name(inner),
        _ => None,
    }
}

/// The text a rep idiom can hide in: a raw statement, or the `Expr`
/// source of an assign. Anything else is not a rep line.
fn rep_text(stmt: &IrStmt) -> Option<String> {
    match stmt {
        IrStmt::Raw(s) => Some(s.clone()),
        IrStmt::Assign {
            src: IrValue::Expr(s) | IrValue::Unknown(s),
            ..
        } => Some(s.clone()),
        _ => None,
    }
}

fn rep_kind(text: &str) -> Option<RepKind> {
    let normalized = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if normalized.contains("rep movs")
        || normalized.contains("repe movs")
        || normalized.contains("repz movs")
    {
        Some(RepKind::Memcpy)
    } else if normalized.contains("rep stos")
        || normalized.contains("repe stos")
        || normalized.contains("repz stos")
    {
        Some(RepKind::Memset)
    } else {
        None
    }
}

/// Track a plain raw `reg = rhs;` line (the text lifter emits assignments
/// to symbolic variables as raw text). Compound ops and comparisons do
/// not count.
fn simple_raw_assign(text: &str) -> Option<(&'static str, IrValue)> {
    let t = text.trim().trim_end_matches(';').trim();
    let eq = t.find('=')?;
    let after = t[eq + 1..].trim_start();
    if after.starts_with('=') {
        return None;
    }
    let lhs = t[..eq].trim();
    let lhs_last = lhs.chars().last();
    if lhs.is_empty()
        || matches!(
            lhs_last,
            Some('<' | '>' | '!' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^')
        )
        || lhs.split_whitespace().count() != 1
    {
        return None;
    }
    let canon = canon_tracked(lhs)?;
    let rhs = after.trim();
    if rhs.is_empty() {
        return None;
    }
    Some((canon, IrValue::Expr(rhs.to_string())))
}

fn tracked_arg(
    recent: &HashMap<&'static str, IrValue>,
    keys: &[&'static str],
    fallback: &str,
) -> IrValue {
    keys.iter()
        .find_map(|k| recent.get(k).cloned())
        .unwrap_or_else(|| IrValue::Expr(fallback.to_string()))
}

/// Replace each rep line in place with a `memcpy`/`memset` call. The
/// preceding setup assignments stay; a later dead-assignment pass can
/// sweep any the call made dead.
fn rewrite_rep_idioms(stmts: &mut Vec<IrStmt>) {
    let mut recent: HashMap<&'static str, IrValue> = HashMap::new();
    for stmt in stmts.iter_mut() {
        let kind = rep_text(stmt).and_then(|t| rep_kind(&t));
        if let Some(kind) = kind {
            let call = match kind {
                RepKind::Memcpy => IrStmt::call(
                    IrValue::Sym("memcpy".to_string()),
                    vec![
                        tracked_arg(&recent, &["rdi"], "rdi"),
                        tracked_arg(&recent, &["rsi"], "rsi"),
                        tracked_arg(&recent, &["rcx", "rdx"], "rcx"),
                    ],
                ),
                RepKind::Memset => IrStmt::call(
                    IrValue::Sym("memset".to_string()),
                    vec![
                        tracked_arg(&recent, &["rdi"], "rdi"),
                        tracked_arg(&recent, &["rax"], "al"),
                        tracked_arg(&recent, &["rcx", "rdx"], "rcx"),
                    ],
                ),
            };
            *stmt = call;
            // The inserted call clobbers the setup registers.
            recent.clear();
            continue;
        }
        match stmt {
            IrStmt::Assign { dst, src } => {
                if let Some(name) = assign_reg_name(dst).and_then(|n| canon_tracked(&n)) {
                    recent.insert(name, src.clone());
                }
            }
            IrStmt::Call { .. } => recent.clear(),
            IrStmt::Phi { dst, .. } => {
                if let Some(name) = assign_reg_name(dst).and_then(|n| canon_tracked(&n)) {
                    recent.remove(name);
                }
            }
            IrStmt::Raw(s) => {
                if let Some((name, value)) = simple_raw_assign(s) {
                    recent.insert(name, value);
                }
            }
            _ => {}
        }
    }
}

/// Lowercase text of a statement for the raw-text loop shapes: raw lines
/// and assign `Expr`/`Unknown` sources.
fn stmt_lower_text(stmt: &IrStmt) -> Option<String> {
    match stmt {
        IrStmt::Raw(s) => Some(s.to_ascii_lowercase()),
        IrStmt::Assign {
            src: IrValue::Expr(s) | IrValue::Unknown(s),
            ..
        } => Some(s.to_ascii_lowercase()),
        _ => None,
    }
}

fn label_name(stmt: &IrStmt) -> Option<String> {
    match stmt {
        IrStmt::Label(name) => Some(name.clone()),
        IrStmt::Raw(s) => {
            let name = s.trim().strip_suffix(':')?;
            let first = name.chars().next()?;
            if name.is_empty()
                || !(first.is_ascii_alphabetic() || matches!(first, '_' | '.' | '$'))
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '-'))
            {
                return None;
            }
            Some(name.to_string())
        }
        _ => None,
    }
}

/// Target of a raw/typed goto-like statement, if any.
fn goto_target(stmt: &IrStmt) -> Option<String> {
    match stmt {
        IrStmt::Branch { target, .. } => Some(target.clone()),
        IrStmt::Raw(s) => {
            let toks: Vec<&str> = s.split_whitespace().collect();
            for (i, tok) in toks.iter().enumerate() {
                if *tok == "goto" {
                    return toks.get(i + 1).map(|t| t.trim_end_matches(';').to_string());
                }
            }
            None
        }
        _ => None,
    }
}

fn has_word(lower: &str, words: &[&str]) -> bool {
    lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| words.contains(&tok))
}

fn is_byte_cmp_zero(lower: &str) -> bool {
    (has_word(lower, &["cmp", "cmpb"]) || lower.contains("cmpb"))
        && (lower.contains("byte")
            || lower.contains("char")
            || lower.contains("__int8")
            || has_word(lower, &["cmpb"]))
        && (has_word(lower, &["0", "0x0"]) || lower.contains(", 0") || lower.contains(",0"))
}

fn is_inc(lower: &str) -> bool {
    has_word(lower, &["inc", "incb", "incw", "incq"])
        || lower.contains("+= 1")
        || lower.contains("++")
        || lower.contains("+ 1")
}

const MAX_STRLEN_SEGMENT: usize = 32;

/// Most recent `rdi` value before `label_idx`, stopping at a call.
fn tracked_rdi_before(stmts: &[IrStmt], label_idx: usize) -> IrValue {
    for stmt in stmts[..label_idx].iter().rev() {
        match stmt {
            IrStmt::Call { .. } => break,
            IrStmt::Assign { dst, src }
                if assign_reg_name(dst).and_then(|n| canon_tracked(&n)) == Some("rdi") =>
            {
                return src.clone();
            }
            IrStmt::Raw(s) => {
                if let Some((canon, value)) = simple_raw_assign(s) {
                    if canon == "rdi" {
                        return value;
                    }
                }
            }
            _ => {}
        }
    }
    IrValue::Expr("rdi".to_string())
}

/// First `(label, back-edge)` pair at or after `from` that looks like a
/// byte-scan loop: byte compared against 0, a pointer increment, and
/// exactly the back-edge closing it.
fn find_strlen_segment(stmts: &[IrStmt], from: usize) -> Option<(usize, usize)> {
    for label_idx in from..stmts.len() {
        let Some(label) = label_name(&stmts[label_idx]) else {
            continue;
        };
        let Some(back_idx) = (label_idx + 1..stmts.len())
            .find(|&i| goto_target(&stmts[i]).as_deref() == Some(label.as_str()))
        else {
            continue;
        };
        if back_idx == label_idx + 1 || back_idx - label_idx + 1 > MAX_STRLEN_SEGMENT {
            continue;
        }
        let mut valid = true;
        let mut cmp = false;
        let mut inc = false;
        for stmt in &stmts[label_idx + 1..=back_idx] {
            if let Some(text) = stmt_lower_text(stmt) {
                cmp |= is_byte_cmp_zero(&text);
                inc |= is_inc(&text);
            }
        }
        for stmt in &stmts[label_idx + 1..back_idx] {
            if label_name(stmt).is_some()
                || matches!(
                    stmt,
                    IrStmt::Store { .. }
                        | IrStmt::Call { .. }
                        | IrStmt::Return(_)
                        | IrStmt::Phi { .. }
                )
            {
                valid = false;
                break;
            }
        }
        if valid && cmp && inc {
            return Some((label_idx, back_idx));
        }
    }
    None
}

/// Replace each byte-scan segment (label through back-edge inclusive)
/// with `rax = strlen(rdi)`, using the tracked `rdi` when there is one.
fn collapse_strlen_loops(stmts: &mut Vec<IrStmt>) {
    let mut search_from = 0;
    while let Some((label_idx, back_idx)) = find_strlen_segment(stmts, search_from) {
        let arg = tracked_rdi_before(stmts, label_idx);
        let call = IrStmt::call_ret(
            IrValue::Sym("strlen".to_string()),
            vec![arg],
            IrValue::Reg("rax".to_string()),
        );
        stmts.drain(label_idx..=back_idx);
        stmts.insert(label_idx, call);
        search_from = label_idx + 1;
    }
}

fn rewrite_div_consts(stmts: &mut Vec<IrStmt>) {
    for stmt in stmts.iter_mut() {
        match stmt {
            IrStmt::Assign { dst, src } => {
                rewrite_div_in_value(dst);
                rewrite_div_in_value(src);
            }
            IrStmt::Store { dst, src } => {
                rewrite_div_in_value(dst);
                rewrite_div_in_value(src);
            }
            IrStmt::Phi { dst, args } => {
                rewrite_div_in_value(dst);
                for arg in args.iter_mut() {
                    rewrite_div_in_value(arg);
                }
            }
            IrStmt::Call { args, ret, .. } => {
                for arg in args.iter_mut() {
                    rewrite_div_in_value(arg);
                }
                if let Some(ret) = ret {
                    rewrite_div_in_value(ret);
                }
            }
            IrStmt::Return(Some(v)) => rewrite_div_in_value(v),
            _ => {}
        }
    }
}

fn rewrite_div_in_value(v: &mut IrValue) {
    match v {
        IrValue::Expr(s) => *s = rewrite_div_by_pow2(s),
        IrValue::Typed { inner, .. } => rewrite_div_in_value(inner),
        IrValue::Mem {
            base: Some(base), ..
        } => rewrite_div_in_value(base),
        _ => {}
    }
}

/// `x / 8` -> `x >> 3` inside one expression string. Any `-` vetoes the
/// whole string (signed caveat); the divisor must be a power of two
/// greater than 1 and be followed by end, `)`, `,` or `;`, so shift
/// precedence cannot capture a following operator.
fn rewrite_div_by_pow2(s: &str) -> String {
    if s.contains('-') || !s.contains('/') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut depth: i32 = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                depth += 1;
                out.push('(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                out.push(')');
                i += 1;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                out.push_str("//");
                i += 2;
            }
            b'/' => {
                match parse_pow2_divisor(s, i)
                    .filter(|&(_, end)| following_ok(s, end, depth) && lhs_ok(&out))
                {
                    Some((shift, end)) => {
                        while out.ends_with(' ') || out.ends_with('\t') {
                            out.pop();
                        }
                        out.push_str(&format!(" >> {shift}"));
                        i = end;
                    }
                    None => {
                        out.push('/');
                        i += 1;
                    }
                }
            }
            _ => {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

/// At `s[slash] == '/'`: parse `<spaces> <dec|0x const> <u/l suffix>` and
/// return `(log2(const), end_index)` for a power of two greater than 1.
fn parse_pow2_divisor(s: &str, slash: usize) -> Option<(u32, usize)> {
    let bytes = s.as_bytes();
    let mut j = slash + 1;
    while matches!(bytes.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    let radix = if s[j..].starts_with("0x") || s[j..].starts_with("0X") {
        j += 2;
        16
    } else {
        10
    };
    let digit_start = j;
    while let Some(&c) = bytes.get(j) {
        let ok = if radix == 16 {
            c.is_ascii_hexdigit()
        } else {
            c.is_ascii_digit()
        };
        if !ok {
            break;
        }
        j += 1;
    }
    if j == digit_start {
        return None;
    }
    let digits_end = j;
    while matches!(bytes.get(j), Some(b'u' | b'U' | b'l' | b'L')) {
        j += 1;
    }
    // A longer token (`8f`, `8.0`, `8abc`) is not this integer constant.
    if let Some(&c) = bytes.get(j) {
        if c.is_ascii_alphanumeric() || c == b'_' || c == b'.' {
            return None;
        }
    }
    let value = u64::from_str_radix(&s[digit_start..digits_end], radix).ok()?;
    if value <= 1 || !value.is_power_of_two() {
        return None;
    }
    Some((value.trailing_zeros(), j))
}

/// The token after the divisor must end the division's operand cleanly:
/// end of string at depth 0, or a closing paren at depth >= 1, or an
/// argument/statement separator.
fn following_ok(s: &str, end: usize, depth: i32) -> bool {
    let bytes = s.as_bytes();
    let mut j = end;
    while matches!(bytes.get(j), Some(b' ' | b'\t')) {
        j += 1;
    }
    match bytes.get(j) {
        None => depth == 0,
        Some(b')') => depth >= 1,
        Some(b',') | Some(b';') => true,
        _ => false,
    }
}

fn lhs_ok(out: &str) -> bool {
    let trimmed = out.trim_end();
    !trimmed.is_empty()
        && !matches!(
            trimmed.chars().last(),
            Some(
                '+' | '*'
                    | '%'
                    | '/'
                    | '('
                    | ','
                    | '='
                    | '<'
                    | '>'
                    | '&'
                    | '|'
                    | '^'
                    | '!'
                    | '~'
                    | '-'
            )
        )
}

// ---------------------------------------------------------------------------
// Compiler-gated idiom exchangers (RetDec idioms_common / magicdivmod).
//
// The magic equations are the Granlund-Montgomery / Hacker's Delight
// theorems for division of a w-bit integer by a constant. We never take
// a divisor on faith from a text match: given the multiplier and shift
// actually present in the IR, we solve for the unique divisor that
// satisfies the theorem, then confirm the identity with i64/u64
// arithmetic on the boundary inputs before rewriting.
// ---------------------------------------------------------------------------

const MULHI_U32: &str = "__mulhi_u32";
const MULHI_S32: &str = "__mulhi_s32";
const MULHI_U64: &str = "__mulhi_u64";
const MULHI_S64: &str = "__mulhi_s64";

fn expr_binop(op: BinOp, lhs: IrExpr, rhs: IrExpr) -> IrExpr {
    IrExpr::BinOp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn const_i64_value(v: &IrValue) -> Option<i64> {
    match v {
        IrValue::Imm(n) => Some(*n),
        IrValue::Typed { inner, .. } => const_i64_value(inner),
        _ => None,
    }
}

fn const_i64(expr: &IrExpr) -> Option<i64> {
    match expr {
        IrExpr::Val(v) => const_i64_value(v),
        _ => None,
    }
}

fn const_shift(expr: &IrExpr) -> Option<u32> {
    let n = const_i64(expr)?;
    u32::try_from(n).ok().filter(|&s| s < 64)
}

fn is_zero(expr: &IrExpr) -> bool {
    const_i64(expr) == Some(0)
}

fn is_all_ones(expr: &IrExpr) -> bool {
    matches!(const_i64(expr), Some(-1))
}

fn width_mask(w: u32) -> u128 {
    (1u128 << w) - 1
}

fn wrap_signed(v: i128, w: u32) -> i128 {
    let u = (v as u128) & width_mask(w);
    if (u & (1u128 << (w - 1))) != 0 {
        u as i128 - (1i128 << w)
    } else {
        u as i128
    }
}

/// `floor(mulhi_u_w(x, m) >> s) == x / d` for every w-bit unsigned `x`
/// iff `m = ceil(2^(w+s)/d)` and `floor((2^w-1)/d) * (m*d - 2^(w+s)) < m`.
/// The latter is Hacker's Delight 10-9's exact tightness condition:
/// at `x = k*d - 1` the estimate must stay below `k`, and `k` is
/// largest at `floor((2^w-1)/d)`. GCC uses w=32 magic for 32-bit
/// C integers even on x86-64, so both w=32 and w=64 are handled.
fn unsigned_magic_valid(d: u64, m: u64, s: u32, w: u32) -> bool {
    let max = width_mask(w);
    if !(32..=64).contains(&w)
        || d < 2
        || d as u128 > max
        || (d as u128).is_power_of_two()
        || m as u128 >= 1u128 << w
        || w + s >= 128
    {
        return false;
    }
    let n = 1u128 << (w + s);
    let md = (m as u128) * (d as u128);
    if md < n {
        return false;
    }
    let e = md - n;
    let k_max = max / d as u128;
    let Some(lhs) = k_max.checked_mul(e) else {
        return false;
    };
    lhs < m as u128 && verify_unsigned_identity(d, m, s, w)
}

/// Solve the unsigned magic equation for `(m, s, w)`: `m*d >= 2^(w+s)`
/// forces `d = ceil(2^(w+s)/m)` (any larger `d` gives
/// `m*d - 2^(w+s) >= m`, violating `k_max*e < m`).
fn unsigned_divisor_for_magic(m: u64, s: u32, w: u32) -> Option<u64> {
    if m == 0 || !(32..=64).contains(&w) || w + s >= 128 {
        return None;
    }
    let n = 1u128 << (w + s);
    let d = ((n + m as u128 - 1) / m as u128) as u64;
    unsigned_magic_valid(d, m, s, w).then_some(d)
}

fn eval_unsigned_magic(x: u64, m: u64, s: u32, w: u32) -> u64 {
    (((x as u128 & width_mask(w)) * (m as u128)) >> w >> s) as u64
}

fn verify_unsigned_identity(d: u64, m: u64, s: u32, w: u32) -> bool {
    let max = width_mask(w) as u64;
    let mut samples = vec![0, 1, d - 1, d, d.saturating_add(1), max, max - 1];
    for k in [2u64, 3, 7, 100, 1_000_003, max / d / 2, max / d] {
        let base = k.saturating_mul(d);
        samples.extend([base.saturating_sub(1), base, base.saturating_add(1)]);
    }
    samples
        .into_iter()
        .map(|x| x & max)
        .all(|x| eval_unsigned_magic(x, m, s, w) == x / d)
}

/// Granlund-Montgomery "add" form (Hacker's Delight 10-9, form B),
/// used when `ceil(2^(w+s)/d)` does not fit in w bits: with
/// `M = 2^w + m`, `t = mulhi_u_w(x, m)`,
/// `q = ((x - t) >> 1) + t`, then `q >> (s-1)` equals `x / d`.
/// The same exact tightness condition applies with `M` in place of `m`.
fn unsigned_add_magic_valid(d: u64, m: u64, s: u32, w: u32) -> bool {
    if !(32..=64).contains(&w)
        || d < 2
        || d as u128 > width_mask(w)
        || (d as u128).is_power_of_two()
        || s < 2
        || w + s >= 128
    {
        return false;
    }
    let big_m = (1u128 << w) + m as u128;
    let n = 1u128 << (w + s);
    let md = big_m * d as u128;
    if md < n {
        return false;
    }
    let e = md - n;
    let k_max = width_mask(w) / d as u128;
    let Some(lhs) = k_max.checked_mul(e) else {
        return false;
    };
    lhs < big_m && verify_unsigned_add_identity(d, m, s, w)
}

fn eval_unsigned_add_magic(x: u64, m: u64, s: u32, w: u32) -> u64 {
    let x = (x as u128) & width_mask(w);
    let t = (x * m as u128) >> w;
    (((x - t) >> 1) + t >> (s - 1)) as u64
}

fn verify_unsigned_add_identity(d: u64, m: u64, s: u32, w: u32) -> bool {
    let max = width_mask(w) as u64;
    let mut samples = vec![0, 1, d - 1, d, d.saturating_add(1), max, max - 1];
    for k in [2u64, 3, 7, 100, 1_000_003, max / d / 2, max / d] {
        let base = k.saturating_mul(d);
        samples.extend([base.saturating_sub(1), base, base.saturating_add(1)]);
    }
    samples
        .into_iter()
        .map(|x| x & max)
        .all(|x| eval_unsigned_add_magic(x, m, s, w) == x / d)
}

fn unsigned_add_divisor_for_magic(m: u64, s: u32, w: u32) -> Option<u64> {
    if !(32..=64).contains(&w) || s < 2 || w + s >= 128 {
        return None;
    }
    let big_m = (1u128 << w) + m as u128;
    let n = 1u128 << (w + s);
    let d = ((n + big_m - 1) / big_m) as u64;
    for cand in [d.saturating_sub(1), d, d.saturating_add(1)] {
        if unsigned_add_magic_valid(cand, m, s, w) {
            return Some(cand);
        }
    }
    None
}

/// Hacker's Delight 10-4 `magic` for signed w-bit division by
/// `d >= 2` (not a power of two): returns `(M_bits, s, add)`.
/// With `q = mulhi_s_w(x, M); [if add { q + x }]; q >>= s`,
/// both `q + (q >>u (w-1))` (post-shift sign fix) and
/// `q - (x >>a (w-1))` (GCC's pre-shift sign correction) equal
/// `x / d` (truncated toward zero) for every w-bit signed `x`.
fn signed_magic(d: i64, w: u32) -> Option<(u64, u32, bool)> {
    let max = width_mask(w);
    let limit = (max >> 1) as i64;
    if !(32..=64).contains(&w) || d < 2 || d >= limit || (d as u64).is_power_of_two() {
        return None;
    }
    let ad = d as i128;
    let two = 1i128 << (w - 1);
    let anc = two - 1 - (two % ad);
    let mut p = w as i32 - 1;
    let mut q1 = two / anc;
    let mut r1 = two - q1 * anc;
    let mut q2 = two / ad;
    let mut r2 = two - q2 * ad;
    loop {
        p += 1;
        if p > 2 * w as i32 + 2 {
            return None;
        }
        q1 *= 2;
        r1 *= 2;
        if r1 >= anc {
            q1 += 1;
            r1 -= anc;
        }
        q2 *= 2;
        r2 *= 2;
        if r2 >= ad {
            q2 += 1;
            r2 -= ad;
        }
        let delta = ad - r2;
        if !(q1 < delta || (q1 == delta && r1 == 0)) {
            break;
        }
    }
    let m_bits = ((q2 + 1) as u128 & max) as u64;
    let s = p - w as i32;
    if !(0..=63).contains(&s) {
        return None;
    }
    Some((m_bits, s as u32, (m_bits & (1u64 << (w - 1))) != 0))
}

fn eval_signed_magic(x: i64, m_bits: u64, s: u32, add: bool, w: u32) -> i64 {
    let x = wrap_signed(x as i128, w);
    let m = wrap_signed(m_bits as i128, w);
    let mut q = wrap_signed((x * m) >> w, w);
    if add {
        q = wrap_signed(q + x, w);
    }
    q >>= s;
    wrap_signed(q + i128::from(q < 0), w) as i64
}

fn verify_signed_identity(d: i64, m_bits: u64, s: u32, add: bool, w: u32) -> bool {
    let min = -(1i128 << (w - 1)) as i64;
    let max = ((1i128 << (w - 1)) - 1) as i64;
    let mut samples = vec![0, 1, -1, d - 1, d, -d, -d - 1, min, min + 1, max, max - 1];
    for k in [2i64, 3, 7, 100, 1_000_003, min / d, max / d] {
        let base = k.saturating_mul(d);
        samples.extend([
            base.saturating_sub(1),
            base,
            base.saturating_add(1),
            base.wrapping_neg().saturating_sub(1),
            base.wrapping_neg(),
            base.wrapping_neg().saturating_add(1),
        ]);
    }
    samples
        .into_iter()
        .all(|x| eval_signed_magic(x, m_bits, s, add, w) == wrap_signed(x as i128, w) as i64 / d)
}

/// Invert the signed magic pair by checking the generator's output
/// around `floor(2^(w+s)/M)` and confirming the identity; no divisor
/// is accepted unless the exact generator reproduces `(M, s, add)`.
fn signed_divisor_for_magic(m_bits: u64, s: u32, add: bool, w: u32) -> Option<i64> {
    if !(32..=64).contains(&w) || s >= 64 || m_bits == 0 {
        return None;
    }
    let add_bit = (m_bits & (1u64 << (w - 1))) != 0;
    if add_bit != add {
        return None;
    }
    let est = ((1u128 << (w + s)) / m_bits as u128) as i64;
    for d in est.saturating_sub(3)..=est.saturating_add(3) {
        if signed_magic(d, w) == Some((m_bits, s, add))
            && verify_signed_identity(d, m_bits, s, add, w)
        {
            return Some(d);
        }
    }
    None
}

#[derive(Clone, Copy)]
enum MulHi {
    Unsigned(u64, u32),
    Signed(u64, u32),
}

/// Recognise `__mulhi_{u,s}{32,64}(x, M)` in a structured expression tree.
fn mulhi_operand(expr: &IrExpr) -> Option<(IrExpr, MulHi)> {
    let IrExpr::Call { func, args } = expr else {
        return None;
    };
    if args.len() != 2 {
        return None;
    }
    let name = match func.as_ref() {
        IrExpr::Val(IrValue::Sym(s)) => s.as_str(),
        _ => return None,
    };
    let m = ((const_i64(&args[1])? as u64 as u128)
        & width_mask(match name {
            MULHI_U32 | MULHI_S32 => 32,
            _ => 64,
        })) as u64;
    match name {
        MULHI_U32 => Some((args[0].clone(), MulHi::Unsigned(m, 32))),
        MULHI_S32 => Some((args[0].clone(), MulHi::Signed(m, 32))),
        MULHI_U64 => Some((args[0].clone(), MulHi::Unsigned(m, 64))),
        MULHI_S64 => Some((args[0].clone(), MulHi::Signed(m, 64))),
        _ => None,
    }
}

/// Shared shape of GCC/Clang's signed-magic quotient before sign
/// correction: `__mulhi_s_w(x, M)` plus `x` when the add flag is set,
/// arithmetically shifted right by `s`. Returns `(x, M, s, add, w)`.
fn signed_shifted_product(expr: &IrExpr) -> Option<(IrExpr, u64, u32, bool, u32)> {
    let IrExpr::BinOp {
        op: BinOp::AShr,
        lhs: product,
        rhs: shift,
    } = expr
    else {
        return None;
    };
    let s = const_shift(shift)?;
    let (x, m, add, w) = match product.as_ref() {
        IrExpr::BinOp {
            op: BinOp::Add,
            lhs,
            rhs,
        } => {
            let (x, MulHi::Signed(m, w)) = mulhi_operand(lhs)? else {
                return None;
            };
            if rhs.as_ref() != &x {
                return None;
            }
            (x, m, true, w)
        }
        other => {
            let (x, MulHi::Signed(m, w)) = mulhi_operand(other)? else {
                return None;
            };
            (x, m, false, w)
        }
    };
    Some((x, m, s, add, w))
}

/// Recognise Granlund-Montgomery form B:
/// `((x - mulhi_u_w(x, m)) >> 1) + mulhi_u_w(x, m)` shifted right
/// by `s - 1`. Returns `(x, m, s, w)`.
fn unsigned_add_shifted(expr: &IrExpr) -> Option<(IrExpr, u64, u32, u32)> {
    let IrExpr::BinOp {
        op: BinOp::Shr,
        lhs,
        rhs,
    } = expr
    else {
        return None;
    };
    let s = const_shift(rhs)?.checked_add(1)?;
    let IrExpr::BinOp {
        op: BinOp::Add,
        lhs: a,
        rhs: b,
    } = lhs.as_ref()
    else {
        return None;
    };
    let half_diff = if matches!(a.as_ref(), IrExpr::BinOp { op: BinOp::Shr, .. }) {
        (a.as_ref(), b.as_ref())
    } else {
        (b.as_ref(), a.as_ref())
    };
    let IrExpr::BinOp {
        op: BinOp::Shr,
        lhs: diff,
        rhs: one,
    } = half_diff.0
    else {
        return None;
    };
    if const_i64(one) != Some(1) {
        return None;
    }
    let IrExpr::BinOp {
        op: BinOp::Sub,
        lhs: x,
        rhs: t2,
    } = diff.as_ref()
    else {
        return None;
    };
    let (mx, MulHi::Unsigned(m, w)) = mulhi_operand(half_diff.1)? else {
        return None;
    };
    if &mx != x.as_ref() || t2.as_ref() != half_diff.1 {
        return None;
    }
    Some((x.as_ref().clone(), m, s, w))
}

/// Validate a complete magic-division expression and return `(x, d)`.
/// Accepted forms: unsigned `mulhi_u_w(x, M) >> s`; signed
/// `q + (q >>u (w-1))` (post-shift sign fix) or
/// `q - (x >>a (w-1))` (GCC's pre-shift sign fix), where `q` is
/// `mulhi_s_w(x, M) [+ x] >>a s`.
fn derive_divisor(expr: &IrExpr) -> Option<(IrExpr, i64)> {
    if let IrExpr::BinOp {
        op: BinOp::Shr,
        lhs,
        rhs,
    } = expr
    {
        let s = const_shift(rhs)?;
        let (x, MulHi::Unsigned(m, w)) = mulhi_operand(lhs)? else {
            return None;
        };
        let d = unsigned_divisor_for_magic(m, s, w)?;
        return Some((x, d as i64));
    }
    if let Some((x, m, s, w)) = unsigned_add_shifted(expr) {
        let d = unsigned_add_divisor_for_magic(m, s, w)?;
        return Some((x, d as i64));
    }
    match expr {
        IrExpr::BinOp {
            op: BinOp::Add,
            lhs: q,
            rhs: fix,
        } => {
            let (x, m, s, add, w) = signed_shifted_product(q)?;
            let IrExpr::BinOp {
                op: BinOp::Shr,
                lhs: sign_q,
                rhs: sign_shift,
            } = fix.as_ref()
            else {
                return None;
            };
            if const_i64(sign_shift) != Some(w as i64 - 1) || sign_q.as_ref() != q.as_ref() {
                return None;
            }
            let d = signed_divisor_for_magic(m, s, add, w)?;
            Some((x, d))
        }
        IrExpr::BinOp {
            op: BinOp::Sub,
            lhs: q,
            rhs: fix,
        } => {
            let (x, m, s, add, w) = signed_shifted_product(q)?;
            let IrExpr::BinOp {
                op: BinOp::AShr,
                lhs: sign_x,
                rhs: sign_shift,
            } = fix.as_ref()
            else {
                return None;
            };
            if const_i64(sign_shift) != Some(w as i64 - 1) || sign_x.as_ref() != &x {
                return None;
            }
            let d = signed_divisor_for_magic(m, s, add, w)?;
            Some((x, d))
        }
        _ => None,
    }
}

fn rewrite_expr_idioms(expr: &mut IrExpr) {
    match expr {
        IrExpr::Val(_) => {}
        IrExpr::BinOp { op, lhs, rhs } => {
            rewrite_expr_idioms(lhs);
            rewrite_expr_idioms(rhs);
            let snapshot = IrExpr::BinOp {
                op: *op,
                lhs: lhs.clone(),
                rhs: rhs.clone(),
            };
            if let Some((x, d)) = derive_divisor(&snapshot) {
                *expr = expr_binop(BinOp::Div, x, IrExpr::Val(IrValue::Imm(d)));
                return;
            }
            match op {
                BinOp::Xor if is_all_ones(rhs) => {
                    *expr = IrExpr::UnOp {
                        op: UnOp::BNot,
                        expr: lhs.clone(),
                    };
                }
                BinOp::Sub if is_zero(lhs) => {
                    *expr = IrExpr::UnOp {
                        op: UnOp::Neg,
                        expr: rhs.clone(),
                    };
                }
                // `x - d * (x / d)` -> `x % d` for any nonzero d.
                BinOp::Sub => {
                    if let IrExpr::BinOp {
                        op: BinOp::Mul,
                        lhs: a,
                        rhs: b,
                    } = rhs.as_ref()
                    {
                        let d = const_i64(a).or_else(|| const_i64(b)).filter(|&d| d != 0);
                        let div = if const_i64(a).is_some() { b } else { a };
                        if let (
                            Some(d),
                            IrExpr::BinOp {
                                op: BinOp::Div,
                                lhs: dx,
                                rhs: dd,
                            },
                        ) = (d, div.as_ref())
                        {
                            if const_i64(dd) == Some(d) && dx.as_ref() == lhs.as_ref() {
                                *expr = expr_binop(
                                    BinOp::Rem,
                                    lhs.as_ref().clone(),
                                    IrExpr::Val(IrValue::Imm(d)),
                                );
                            }
                        }
                    }
                }
                // Arithmetic `(x << k) >>s k` is sign-extension of the
                // low k bits only when the outer shift is explicitly
                // signed (`AShr`) and k is a standard integer width.
                BinOp::AShr => {
                    if let IrExpr::BinOp {
                        op: BinOp::Shl,
                        lhs: x,
                        rhs: shl,
                    } = lhs.as_ref()
                    {
                        if let Some(k) = const_shift(shl) {
                            if const_shift(rhs) == Some(k) {
                                let ty = match k {
                                    8 => Some(IrType::I8),
                                    16 => Some(IrType::I16),
                                    32 => Some(IrType::I32),
                                    _ => None,
                                };
                                if let Some(ty) = ty {
                                    *expr = IrExpr::Cast {
                                        ty,
                                        expr: x.clone(),
                                    };
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        IrExpr::UnOp { expr: inner, .. }
        | IrExpr::Cast { expr: inner, .. }
        | IrExpr::Load { addr: inner, .. } => rewrite_expr_idioms(inner),
        IrExpr::Select { cond, then, els } => {
            rewrite_expr_idioms(cond);
            rewrite_expr_idioms(then);
            rewrite_expr_idioms(els);
        }
        IrExpr::Call { func, args } => {
            rewrite_expr_idioms(func);
            for arg in args {
                rewrite_expr_idioms(arg);
            }
        }
    }
}

fn as_ir_expr(v: &IrValue) -> Option<IrExpr> {
    match v {
        IrValue::Tree(e) => Some((**e).clone()),
        IrValue::Expr(s) | IrValue::Unknown(s) => parse_expr_ast(s),
        _ => None,
    }
}

fn rewrite_value_expr_idioms(v: &mut IrValue) {
    let Some(mut expr) = as_ir_expr(v) else {
        return;
    };
    let before = expr.clone();
    rewrite_expr_idioms(&mut expr);
    if expr != before {
        *v = IrValue::Tree(Box::new(expr));
    }
}

fn rewrite_expr_idioms_in_stmt(stmt: &mut IrStmt) {
    match stmt {
        IrStmt::Assign { dst, src } => {
            rewrite_value_expr_idioms(dst);
            rewrite_value_expr_idioms(src);
        }
        IrStmt::Store { dst, src } => {
            rewrite_value_expr_idioms(dst);
            rewrite_value_expr_idioms(src);
        }
        IrStmt::Phi { dst, args } => {
            rewrite_value_expr_idioms(dst);
            for arg in args {
                rewrite_value_expr_idioms(arg);
            }
        }
        IrStmt::Call { target, args, ret } => {
            rewrite_value_expr_idioms(target);
            for arg in args {
                rewrite_value_expr_idioms(arg);
            }
            if let Some(ret) = ret {
                rewrite_value_expr_idioms(ret);
            }
        }
        IrStmt::Return(Some(v)) => rewrite_value_expr_idioms(v),
        _ => {}
    }
}

fn global_reg_uses(ir: &IrFunction) -> HashMap<String, usize> {
    let mut uses: HashMap<String, usize> = HashMap::new();
    for block in &ir.blocks {
        for stmt in &block.stmts {
            let mut set = std::collections::HashSet::new();
            crate::decompiler::passes::collect_stmt_uses_pub(stmt, &mut set);
            for name in set {
                *uses.entry(name).or_insert(0) += 1;
            }
        }
    }
    uses
}

fn assign_parts(stmt: &IrStmt) -> Option<(&str, IrExpr)> {
    match stmt {
        IrStmt::Assign {
            dst: IrValue::Reg(r),
            src,
        } => Some((r.as_str(), as_ir_expr(src)?)),
        _ => None,
    }
}

fn reg_expr(name: &str) -> IrExpr {
    IrExpr::Val(IrValue::Reg(name.to_string()))
}

/// Fold GCC/Clang's multi-statement magic division chain:
///
/// ```text
/// t1 = __mulhi_s{32,64}(x, M);
/// [t2 = t1 + x;]
/// t3 = t2 >>a s;
/// q  = t3 + (t3 >>u (w-1));     // or GCC's `t3 - (x >>a (w-1))`
/// [r  = x - d * q;]
/// ```
///
/// The unsigned form is the shorter
/// `t1 = __mulhi_u{32,64}(x, M); q = t1 >> s;`, which the
/// single-expression rewriter already covers. Temporaries must have
/// no uses outside the consumed range; the divisor is derived and
/// validated by [`derive_divisor`].
fn rewrite_magic_sequences(ir: &mut IrFunction, uses: &HashMap<String, usize>) {
    for block in &mut ir.blocks {
        let mut i = 0;
        while i < block.stmts.len() {
            let Some((len, result)) = match_magic_sequence(&block.stmts[i..], uses) else {
                i += 1;
                continue;
            };
            let replacement = result.stmt;
            block.stmts.drain(i..i + len);
            block.stmts.insert(i, replacement);
            if let Some(rem) = result.remainder {
                block.stmts.insert(i + 1, rem);
            }
            i += 1;
        }
    }
}

struct MagicResult {
    stmt: IrStmt,
    remainder: Option<IrStmt>,
}

fn match_magic_sequence(
    stmts: &[IrStmt],
    uses: &HashMap<String, usize>,
) -> Option<(usize, MagicResult)> {
    let (t1, expr1) = assign_parts(stmts.get(0)?)?;
    let (x, MulHi::Signed(_, w)) = mulhi_operand(&expr1)? else {
        return None;
    };
    let x_text = x.display();
    let mut idx = 1;
    let mut add_expr = expr1.clone();
    let mut external_uses = 1usize; // t1 is used by the next statement
    let (t_shift_src, _add) = match stmts.get(idx).and_then(assign_parts) {
        Some((
            t2,
            IrExpr::BinOp {
                op: BinOp::Add,
                lhs,
                rhs,
            },
        )) if lhs.as_ref() == &reg_expr(t1)
            && rhs.display() == x_text
            && uses.get(t1).copied().unwrap_or(0) == external_uses =>
        {
            add_expr = expr_binop(BinOp::Add, reg_expr(t1), x.clone());
            external_uses = 1;
            idx += 1;
            (t2, true)
        }
        _ => (t1, false),
    };
    let (t3, shift_expr) = assign_parts(stmts.get(idx)?)?;
    let IrExpr::BinOp {
        op: BinOp::AShr,
        lhs,
        rhs: shift,
    } = &shift_expr
    else {
        return None;
    };
    if lhs.as_ref() != &reg_expr(t_shift_src) || const_shift(shift).is_none() {
        return None;
    }
    if uses.get(t_shift_src).copied().unwrap_or(0) != external_uses {
        return None;
    }
    let signed_expr = expr_binop(
        BinOp::AShr,
        add_expr,
        IrExpr::Val(IrValue::Imm(const_shift(shift)? as i64)),
    );
    idx += 1;
    // Sign-bit correction: `q = t3 + (t3 >>u (w-1))` or GCC's
    // `q = t3 - (x >>a (w-1))`.
    let sign_shift = i64::from(w - 1);
    let (q_reg, div_expr) = match stmts.get(idx).and_then(assign_parts) {
        Some((
            q,
            IrExpr::BinOp {
                op: BinOp::Add,
                lhs,
                rhs,
            },
        )) if lhs.as_ref() == &reg_expr(t3)
            && matches!(
                rhs.as_ref(),
                IrExpr::BinOp {
                    op: BinOp::Shr,
                    lhs: inner,
                    rhs: fix_shift,
                } if inner.as_ref() == &reg_expr(t3) && const_i64(fix_shift) == Some(sign_shift)
            )
            && uses.get(t3).copied().unwrap_or(0) == 2 =>
        {
            let full = expr_binop(
                BinOp::Add,
                signed_expr.clone(),
                expr_binop(
                    BinOp::Shr,
                    signed_expr.clone(),
                    IrExpr::Val(IrValue::Imm(sign_shift)),
                ),
            );
            idx += 1;
            (q, full)
        }
        Some((
            q,
            IrExpr::BinOp {
                op: BinOp::Sub,
                lhs,
                rhs,
            },
        )) if lhs.as_ref() == &reg_expr(t3)
            && matches!(
                rhs.as_ref(),
                IrExpr::BinOp {
                    op: BinOp::AShr,
                    lhs: inner,
                    rhs: fix_shift,
                } if inner.display() == x_text && const_i64(fix_shift) == Some(sign_shift)
            )
            && uses.get(t3).copied().unwrap_or(0) == 1 =>
        {
            let full = expr_binop(
                BinOp::Sub,
                signed_expr.clone(),
                expr_binop(
                    BinOp::AShr,
                    x.clone(),
                    IrExpr::Val(IrValue::Imm(sign_shift)),
                ),
            );
            idx += 1;
            (q, full)
        }
        _ => return None,
    };
    let (x, d) = derive_divisor(&div_expr)?;
    let division = IrStmt::Assign {
        dst: IrValue::Reg(q_reg.to_string()),
        src: IrValue::Tree(Box::new(expr_binop(
            BinOp::Div,
            x.clone(),
            IrExpr::Val(IrValue::Imm(d)),
        ))),
    };
    // Optional modulo: `r = x - d * q` / `r = x - q * d`.
    let remainder = match stmts.get(idx).and_then(assign_parts) {
        Some((
            r_reg,
            IrExpr::BinOp {
                op: BinOp::Sub,
                lhs: sub_lhs,
                rhs: sub_rhs,
            },
        )) if sub_lhs.as_ref() == &x => {
            let factor = match sub_rhs.as_ref() {
                IrExpr::BinOp {
                    op: BinOp::Mul,
                    lhs: a,
                    rhs: b,
                } => {
                    if const_i64(a) == Some(d) && b.as_ref() == &reg_expr(q_reg) {
                        Some(d)
                    } else if const_i64(b) == Some(d) && a.as_ref() == &reg_expr(q_reg) {
                        Some(d)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            factor.map(|d| IrStmt::Assign {
                dst: IrValue::Reg(r_reg.to_string()),
                src: IrValue::Tree(Box::new(expr_binop(
                    BinOp::Rem,
                    x.clone(),
                    IrExpr::Val(IrValue::Imm(d)),
                ))),
            })
        }
        _ => None,
    };
    if remainder.is_some() {
        idx += 1;
    }
    Some((
        idx,
        MagicResult {
            stmt: division,
            remainder,
        },
    ))
}

// ---------------------------------------------------------------------------
// Minimal expression parser: turns lifter `Expr` text into an IR expression
// tree so the idiom exchangers match AST shape, not raw text substrings.
// Unrecognised syntax (calls other than the mulhi intrinsics, arrays,
// string literals, casts, commas) makes the parser bail out untouched.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Num(i64),
    Op(&'static str),
    LParen,
    RParen,
    Comma,
}

fn tokenize_expr(s: &str) -> Option<Vec<Tok>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$' | b'.'))
            {
                i += 1;
            }
            out.push(Tok::Ident(s[start..i].to_string()));
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            let radix = if s[i..].starts_with("0x") || s[i..].starts_with("0X") {
                i += 2;
                16
            } else {
                10
            };
            let digits = i;
            while i < bytes.len()
                && (if radix == 16 {
                    bytes[i].is_ascii_hexdigit()
                } else {
                    bytes[i].is_ascii_digit()
                })
            {
                i += 1;
            }
            if i == digits {
                return None;
            }
            while i < bytes.len() && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
                i += 1;
            }
            if bytes
                .get(i)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return None;
            }
            let mut end = i;
            while end > digits && matches!(bytes[end - 1], b'u' | b'U' | b'l' | b'L') {
                end -= 1;
            }
            let num = u64::from_str_radix(&s[digits..end], radix).ok()?;
            let _ = start;
            out.push(Tok::Num(num as i64));
            continue;
        }
        let op = if s[i..].starts_with("<<") {
            i += 2;
            "<<"
        } else if s[i..].starts_with(">>") {
            i += 2;
            ">>"
        } else if s[i..].starts_with("==") {
            i += 2;
            "=="
        } else if s[i..].starts_with("!=") {
            i += 2;
            "!="
        } else if s[i..].starts_with("<=") {
            i += 2;
            "<="
        } else if s[i..].starts_with(">=") {
            i += 2;
            ">="
        } else {
            i += 1;
            match c {
                b'+' => "+",
                b'-' => "-",
                b'*' => "*",
                b'/' => "/",
                b'%' => "%",
                b'&' => "&",
                b'|' => "|",
                b'^' => "^",
                b'<' => "<",
                b'>' => ">",
                b'~' => "~",
                b'!' => "!",
                b'(' => {
                    out.push(Tok::LParen);
                    continue;
                }
                b')' => {
                    out.push(Tok::RParen);
                    continue;
                }
                b',' => {
                    out.push(Tok::Comma);
                    continue;
                }
                _ => return None,
            }
        };
        out.push(Tok::Op(op));
    }
    Some(out)
}

struct ExprParser {
    toks: Vec<Tok>,
    pos: usize,
}

impl ExprParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn parse(&mut self) -> Option<IrExpr> {
        let e = self.parse_bin(0)?;
        (self.pos == self.toks.len()).then_some(e)
    }

    fn parse_bin(&mut self, min_prec: u8) -> Option<IrExpr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let Some(Tok::Op(op)) = self.peek() else {
                break;
            };
            let Some((prec, binop)) = binop_precedence(op) else {
                break;
            };
            if prec < min_prec {
                break;
            }
            self.pos += 1;
            let rhs = self.parse_bin(prec + 1)?;
            lhs = expr_binop(binop, lhs, rhs);
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<IrExpr> {
        match self.peek() {
            Some(Tok::Op("-")) => {
                self.pos += 1;
                Some(IrExpr::UnOp {
                    op: UnOp::Neg,
                    expr: Box::new(self.parse_unary()?),
                })
            }
            Some(Tok::Op("~")) => {
                self.pos += 1;
                Some(IrExpr::UnOp {
                    op: UnOp::BNot,
                    expr: Box::new(self.parse_unary()?),
                })
            }
            Some(Tok::Op("!")) => {
                self.pos += 1;
                Some(IrExpr::UnOp {
                    op: UnOp::Not,
                    expr: Box::new(self.parse_unary()?),
                })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Option<IrExpr> {
        match self.peek()?.clone() {
            Tok::Num(n) => {
                self.pos += 1;
                Some(IrExpr::Val(IrValue::Imm(n)))
            }
            Tok::Ident(name) => {
                self.pos += 1;
                if self.peek() == Some(&Tok::LParen) {
                    if !matches!(name.as_str(), MULHI_U32 | MULHI_S32 | MULHI_U64 | MULHI_S64) {
                        return None;
                    }
                    self.pos += 1;
                    let a = self.parse_bin(0)?;
                    if self.peek() != Some(&Tok::Comma) {
                        return None;
                    }
                    self.pos += 1;
                    let b = self.parse_bin(0)?;
                    if self.peek() != Some(&Tok::RParen) {
                        return None;
                    }
                    self.pos += 1;
                    Some(IrExpr::Call {
                        func: Box::new(IrExpr::Val(IrValue::Sym(name))),
                        args: vec![a, b],
                    })
                } else {
                    Some(IrExpr::Val(IrValue::Expr(name)))
                }
            }
            Tok::LParen => {
                self.pos += 1;
                let e = self.parse_bin(0)?;
                if self.peek() != Some(&Tok::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(e)
            }
            _ => None,
        }
    }
}

fn binop_precedence(op: &str) -> Option<(u8, BinOp)> {
    Some(match op {
        "|" => (1, BinOp::Or),
        "^" => (2, BinOp::Xor),
        "&" => (3, BinOp::And),
        "==" => (4, BinOp::Eq),
        "!=" => (4, BinOp::Ne),
        "<" => (5, BinOp::Lt),
        "<=" => (5, BinOp::Le),
        ">" => (5, BinOp::Gt),
        ">=" => (5, BinOp::Ge),
        "<<" => (6, BinOp::Shl),
        ">>" => (6, BinOp::Shr),
        "+" => (7, BinOp::Add),
        "-" => (7, BinOp::Sub),
        "*" => (8, BinOp::Mul),
        "/" => (8, BinOp::Div),
        "%" => (8, BinOp::Rem),
        _ => return None,
    })
}

fn parse_expr_ast(s: &str) -> Option<IrExpr> {
    ExprParser {
        toks: tokenize_expr(s)?,
        pos: 0,
    }
    .parse()
}

// ---------------------------------------------------------------------------
// Semantic parameter/result naming (RetDec `semantics/libc_semantics` and
// `win_api_semantics` convention; docs/RETDEC_SNOWMAN.md §2.7, §10 rank #8).
// The table below is authored from public libc/POSIX function signatures;
// no upstream code or data is copied. It is applied only to generic
// lifter-generated `aN`/`vN` names, never to DWARF/PDB or user names.
// ---------------------------------------------------------------------------

use crate::model::PseudoLine;
use crate::pseudocode::{TokKind, tokenize};
use std::collections::HashSet;

pub struct SemanticFunc {
    pub name: &'static str,
    pub params: &'static [&'static str],
    pub result: Option<&'static str>,
}

pub const LIBC_SEMANTICS: &[SemanticFunc] = &[
    SemanticFunc {
        name: "strlen",
        params: &["str"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "strcmp",
        params: &["s1", "s2"],
        result: Some("cmp"),
    },
    SemanticFunc {
        name: "strncmp",
        params: &["s1", "s2", "n"],
        result: Some("cmp"),
    },
    SemanticFunc {
        name: "strcpy",
        params: &["dest", "src"],
        result: Some("dest"),
    },
    SemanticFunc {
        name: "strncpy",
        params: &["dest", "src", "n"],
        result: Some("dest"),
    },
    SemanticFunc {
        name: "strcat",
        params: &["dest", "src"],
        result: Some("dest"),
    },
    SemanticFunc {
        name: "memcpy",
        params: &["dest", "src", "n"],
        result: Some("dest"),
    },
    SemanticFunc {
        name: "memmove",
        params: &["dest", "src", "n"],
        result: Some("dest"),
    },
    SemanticFunc {
        name: "memset",
        params: &["dest", "val", "n"],
        result: Some("dest"),
    },
    SemanticFunc {
        name: "memcmp",
        params: &["s1", "s2", "n"],
        result: Some("cmp"),
    },
    SemanticFunc {
        name: "malloc",
        params: &["size"],
        result: Some("ptr"),
    },
    SemanticFunc {
        name: "calloc",
        params: &["nmemb", "size"],
        result: Some("ptr"),
    },
    SemanticFunc {
        name: "realloc",
        params: &["ptr", "size"],
        result: Some("new_ptr"),
    },
    SemanticFunc {
        name: "free",
        params: &["ptr"],
        result: None,
    },
    SemanticFunc {
        name: "printf",
        params: &["format"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "fprintf",
        params: &["stream", "format"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "sprintf",
        params: &["buf", "format"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "puts",
        params: &["s"],
        result: Some("rc"),
    },
    SemanticFunc {
        name: "open",
        params: &["path", "flags", "mode"],
        result: Some("fd"),
    },
    SemanticFunc {
        name: "open64",
        params: &["path", "flags", "mode"],
        result: Some("fd"),
    },
    SemanticFunc {
        name: "read",
        params: &["fd", "buf", "n"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "write",
        params: &["fd", "buf", "n"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "close",
        params: &["fd"],
        result: Some("rc"),
    },
    SemanticFunc {
        name: "exit",
        params: &["status"],
        result: None,
    },
    SemanticFunc {
        name: "__printf_chk",
        params: &["flag", "format"],
        result: Some("len"),
    },
    SemanticFunc {
        name: "__cxa_finalize",
        params: &["d"],
        result: None,
    },
];

fn semantic_func(name: &str) -> Option<&'static SemanticFunc> {
    LIBC_SEMANTICS.iter().find(|f| f.name == name)
}

/// Generic names are exactly the lifter's `aN` arguments and `vN`
/// locals. DWARF/PDB names are never of this form, and are additionally
/// listed in `Function.debug_locals` as a protected set.
pub fn is_generic_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() < 2 || !matches!(bytes[0], b'a' | b'v') {
        return false;
    }
    bytes[1..].iter().all(u8::is_ascii_digit)
}

fn build_rename_map(
    candidates: &[(String, String)],
    protected: &HashSet<String>,
    existing: &HashSet<String>,
) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (old, new) in candidates {
        if !is_generic_name(old)
            || protected.contains(old)
            || existing.contains(new)
            || !new.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        match map.get(old) {
            None => {
                map.insert(old.clone(), new.clone());
            }
            Some(prev) if prev == new => {}
            Some(_) => {
                // Conflicting semantics for one generic variable:
                // drop it rather than pick a meaning by call order.
                map.remove(old);
            }
        }
    }
    map
}

fn collect_ir_identifiers(ir: &IrFunction, out: &mut HashSet<String>) {
    for block in &ir.blocks {
        for stmt in &block.stmts {
            let mut s = HashSet::new();
            crate::decompiler::passes::collect_stmt_uses_pub(stmt, &mut s);
            out.extend(s);
            match stmt {
                IrStmt::Branch { cond: Some(c), .. } | IrStmt::Switch { scrutinee: c, .. } => {
                    out.extend(identifier_tokens(c));
                }
                IrStmt::Raw(s) => out.extend(identifier_tokens(s)),
                _ => {}
            }
        }
    }
}

fn rename_ir_value(v: &mut IrValue, renames: &HashMap<String, String>) {
    match v {
        IrValue::Reg(r) | IrValue::Sym(r) | IrValue::Expr(r) | IrValue::Unknown(r) => {
            if let Some(new) = renames.get(r.as_str()) {
                *r = new.clone();
            }
        }
        IrValue::Mem { base, .. } => {
            if let Some(base) = base {
                rename_ir_value(base, renames);
            }
        }
        IrValue::Typed { inner, .. } => rename_ir_value(inner, renames),
        IrValue::Tree(e) => rename_ir_expr(e, renames),
        IrValue::Imm(_) => {}
    }
}

fn rename_ir_expr(e: &mut IrExpr, renames: &HashMap<String, String>) {
    match e {
        IrExpr::Val(v) => rename_ir_value(v, renames),
        IrExpr::BinOp { lhs, rhs, .. } => {
            rename_ir_expr(lhs, renames);
            rename_ir_expr(rhs, renames);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } | IrExpr::Load { addr: expr, .. } => {
            rename_ir_expr(expr, renames)
        }
        IrExpr::Select { cond, then, els } => {
            rename_ir_expr(cond, renames);
            rename_ir_expr(then, renames);
            rename_ir_expr(els, renames);
        }
        IrExpr::Call { func, args } => {
            rename_ir_expr(func, renames);
            for arg in args {
                rename_ir_expr(arg, renames);
            }
        }
    }
}

fn rename_text_tokens(text: &mut String, renames: &HashMap<String, String>) {
    let toks = tokenize(text);
    if !toks.iter().any(|t| {
        matches!(t.kind, TokKind::Ident | TokKind::Call) && renames.contains_key(t.text.as_str())
    }) {
        return;
    }
    *text = toks
        .into_iter()
        .map(|t| {
            if matches!(t.kind, TokKind::Ident | TokKind::Call) {
                renames.get(t.text.as_str()).cloned().unwrap_or(t.text)
            } else {
                t.text
            }
        })
        .collect();
}

fn single_generic_ident(v: &IrValue) -> Option<String> {
    let name = match v {
        IrValue::Reg(r) | IrValue::Expr(r) | IrValue::Unknown(r) => r.as_str(),
        IrValue::Typed { inner, .. } => return single_generic_ident(inner),
        _ => return None,
    };
    is_generic_name(name).then(|| name.to_string())
}

/// Apply the semantic rename map to the generic IR. `func.debug_locals`
/// carries DWARF/PDB names and protects them from any rewrite.
pub fn apply_semantic_names(ir: &mut IrFunction, func_name: &str, protected: &[String]) {
    let mut existing = HashSet::new();
    collect_ir_identifiers(ir, &mut existing);
    let protected: HashSet<String> = protected.iter().cloned().collect();
    let mut candidates: Vec<(String, String)> = Vec::new();

    if let Some(sem) = semantic_func(func_name) {
        for (i, param) in sem.params.iter().enumerate() {
            candidates.push((format!("a{}", i + 1), (*param).to_string()));
        }
    }
    for block in &ir.blocks {
        for stmt in &block.stmts {
            if let IrStmt::Call { target, args, ret } = stmt {
                let name = match target {
                    IrValue::Sym(s) => s.as_str(),
                    IrValue::Expr(s) | IrValue::Unknown(s) => s.as_str(),
                    _ => "",
                };
                if let Some(sem) = semantic_func(name) {
                    for (i, arg) in args.iter().enumerate().take(sem.params.len()) {
                        if let Some(old) = single_generic_ident(arg) {
                            candidates.push((old, sem.params[i].to_string()));
                        }
                    }
                    if let (Some(new), Some(ret_val)) = (sem.result, ret) {
                        if let Some(old) = single_generic_ident(ret_val) {
                            candidates.push((old, new.to_string()));
                        }
                    }
                }
            }
        }
    }
    let renames = build_rename_map(&candidates, &protected, &existing);
    if renames.is_empty() {
        return;
    }
    for block in &mut ir.blocks {
        for stmt in &mut block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    rename_ir_value(dst, &renames);
                    rename_ir_value(src, &renames);
                }
                IrStmt::Phi { dst, args } => {
                    rename_ir_value(dst, &renames);
                    for arg in args {
                        rename_ir_value(arg, &renames);
                    }
                }
                IrStmt::Call { target, args, ret } => {
                    rename_ir_value(target, &renames);
                    for arg in args {
                        rename_ir_value(arg, &renames);
                    }
                    if let Some(ret) = ret {
                        rename_ir_value(ret, &renames);
                    }
                }
                IrStmt::Return(Some(v)) => rename_ir_value(v, &renames),
                IrStmt::Branch { cond: Some(c), .. } | IrStmt::Switch { scrutinee: c, .. } => {
                    rename_text_tokens(c, &renames);
                }
                IrStmt::Raw(s) => rename_text_tokens(s, &renames),
                _ => {}
            }
        }
    }
}

/// The same semantic rename map applied to canonical pseudocode lines
/// (the x86 text-lifter path), so both IR consumers and rendered output
/// get the names. String literals, comments and debug/user names are
/// never touched.
pub fn semantic_rename_lines(lines: &mut [PseudoLine], func_name: &str, protected: &[String]) {
    if lines.is_empty() {
        return;
    }
    let mut existing: HashSet<String> = HashSet::new();
    for line in lines.iter() {
        for tok in tokenize(&line.text) {
            if matches!(tok.kind, TokKind::Ident | TokKind::Call) {
                existing.insert(tok.text);
            }
        }
    }
    let protected: HashSet<String> = protected.iter().cloned().collect();
    let mut candidates: Vec<(String, String)> = Vec::new();
    if let Some(sem) = semantic_func(func_name) {
        let toks = tokenize(&lines[0].text);
        let params: Vec<&str> = toks
            .iter()
            .skip_while(|t| t.text != "(")
            .skip(1)
            .take_while(|t| t.text != ")")
            .filter(|t| t.kind == TokKind::Ident)
            .map(|t| t.text.as_str())
            .collect();
        for (i, name) in params.iter().enumerate().take(sem.params.len()) {
            candidates.push(((*name).to_string(), sem.params[i].to_string()));
        }
    }
    for line in lines.iter() {
        let toks = tokenize(&line.text);
        for (i, tok) in toks.iter().enumerate() {
            if tok.kind != TokKind::Call {
                continue;
            }
            let Some(sem) = semantic_func(&tok.text) else {
                continue;
            };
            // Argument tokens of this call, up to the matching ')'.
            let mut depth = 1usize;
            let mut args: Vec<Vec<&str>> = Vec::new();
            let mut cur: Vec<&str> = Vec::new();
            for t in &toks[i + 1..] {
                if t.text == "(" {
                    depth += 1;
                } else if t.text == ")" {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if t.text == "," && depth == 1 {
                    args.push(std::mem::take(&mut cur));
                    continue;
                }
                if t.kind != TokKind::Space {
                    cur.push(t.text.as_str());
                }
            }
            if cur.is_empty() && !args.is_empty() {
                args.pop();
            } else if !cur.is_empty() {
                args.push(cur);
            }
            for (j, arg) in args.iter().enumerate().take(sem.params.len()) {
                if let [name] = arg.as_slice() {
                    candidates.push(((*name).to_string(), sem.params[j].to_string()));
                }
            }
            if let Some(new) = sem.result {
                // `vN = call(...)` on the same line.
                let lhs: Vec<&str> = toks[..i]
                    .iter()
                    .take_while(|t| t.text != "=")
                    .filter(|t| t.kind != TokKind::Space)
                    .map(|t| t.text.as_str())
                    .collect();
                if let [name] = lhs.as_slice() {
                    candidates.push(((*name).to_string(), new.to_string()));
                }
            }
        }
    }
    let renames = build_rename_map(&candidates, &protected, &existing);
    if renames.is_empty() {
        return;
    }
    for line in lines.iter_mut() {
        let toks = tokenize(&line.text);
        if !toks.iter().any(|t| {
            matches!(t.kind, TokKind::Ident | TokKind::Call)
                && renames.contains_key(t.text.as_str())
        }) {
            continue;
        }
        line.text = toks
            .into_iter()
            .map(|t| {
                if matches!(t.kind, TokKind::Ident | TokKind::Call) {
                    renames.get(t.text.as_str()).cloned().unwrap_or(t.text)
                } else {
                    t.text
                }
            })
            .collect();
    }
}

fn identifier_tokens(s: &str) -> HashSet<String> {
    tokenize(s)
        .into_iter()
        .filter(|t| matches!(t.kind, TokKind::Ident))
        .map(|t| t.text)
        .collect()
}

#[cfg(test)]
mod magic_tests {
    use super::*;

    #[test]
    fn magic_equations_roundtrip_and_reject_near_misses() {
        for w in [32u32, 64u32] {
            for d in 2u64..=2000 {
                if (d as u128).is_power_of_two() {
                    continue;
                }
                if let Some((m, s, add)) = signed_magic(d as i64, w) {
                    assert_eq!(signed_divisor_for_magic(m, s, add, w), Some(d as i64));
                    assert!(verify_signed_identity(d as i64, m, s, add, w));
                    assert_ne!(
                        signed_divisor_for_magic(m.wrapping_add(1), s, add, w),
                        Some(d as i64)
                    );
                }
                let mut found = false;
                for s in 0u32..=63 {
                    if w + s >= 128 {
                        break;
                    }
                    let n = 1u128 << (w + s);
                    let m = (n + d as u128 - 1) / d as u128;
                    if m < (1u128 << w) {
                        if unsigned_divisor_for_magic(m as u64, s, w) == Some(d) {
                            found = true;
                            assert!(verify_unsigned_identity(d, m as u64, s, w));
                            assert_ne!(
                                unsigned_divisor_for_magic((m as u64).wrapping_add(1), s, w),
                                Some(d)
                            );
                            break;
                        }
                    } else if m < (1u128 << (w + 1)) && s >= 2 {
                        let low = (m - (1u128 << w)) as u64;
                        if unsigned_add_divisor_for_magic(low, s, w) == Some(d) {
                            found = true;
                            assert!(verify_unsigned_add_identity(d, low, s, w));
                            assert_ne!(
                                unsigned_add_divisor_for_magic(low.wrapping_add(1), s, w),
                                Some(d)
                            );
                            break;
                        }
                    }
                }
                assert!(found, "unsigned magic missing for d={d}, w={w}");
            }
        }
    }
}
