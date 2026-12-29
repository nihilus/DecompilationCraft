use crate::ir::{BinOp, IrExpr, IrStmt, IrType, IrValue};
use crate::isa::x86_64::canonical_reg;
use crate::model::Instruction;

use super::Mem;

/// A typed `Assign` for a simple binary-arithmetic instruction
/// (add/sub/and/or/xor/mul family, 2 or 3 operands) or a load, when
/// every operand parses; `None` leaves the caller on its fallback.
pub(super) fn structured_assign_for(ins: &Instruction) -> Option<IrStmt> {
    if let Some(stmt) = structured_binop_assign(ins) {
        return Some(stmt);
    }
    structured_load_assign(ins)
}

/// Canonical disassembler spelling: AT&T size suffixes the converter
/// appends (`addl`, `movzbl`, `movslq`) fold to the plain mnemonic the
/// lifter matches on; string ops (`movsb`) and unrelated words keep
/// their spelling because their stems are not in the table.
pub(super) fn normalize_mnemonic(m: &str) -> String {
    let m = m.trim().to_ascii_lowercase();
    if let Some(rest) = m.strip_prefix("movz") {
        if !rest.is_empty()
            && rest.len() <= 2
            && rest.chars().all(|c| matches!(c, 'b' | 'w' | 'l' | 'q'))
        {
            return "movzx".to_string();
        }
    }
    if let Some(rest) = m.strip_prefix("movs") {
        if rest.len() == 2 && rest.chars().all(|c| matches!(c, 'b' | 'w' | 'l' | 'q')) {
            return if rest == "lq" {
                "movsxd".to_string()
            } else {
                "movsx".to_string()
            };
        }
    }
    const STEMS: [&str; 27] = [
        "add", "sub", "and", "or", "xor", "adc", "sbb", "imul", "mul", "div", "idiv", "shl", "shr",
        "sal", "sar", "rol", "ror", "neg", "not", "inc", "dec", "lea", "cmp", "test", "mov",
        "push", "pop",
    ];
    if let Some(stem) = m.strip_suffix(|c| matches!(c, 'b' | 'w' | 'l' | 'q')) {
        if STEMS.contains(&stem) {
            return stem.to_string();
        }
    }
    m
}

pub(super) fn is_assign_lhs_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
}

pub(super) fn parse_assign_line(line: &str) -> Option<(&str, &str)> {
    let t = line.trim().trim_end_matches(';').trim();
    if t.starts_with("/*") || t.starts_with("if") || t.starts_with("return") {
        return None;
    }
    let eq = t.find(" = ")?;
    let lhs = t[..eq].trim();
    let rhs = t[eq + 3..].trim();
    if lhs.is_empty() || rhs.is_empty() || rhs.starts_with('=') {
        return None;
    }
    Some((lhs, rhs))
}

pub(super) fn strip_leading_cast(rhs: &str) -> &str {
    let t = rhs.trim();
    if let Some(rest) = t.strip_prefix('(') {
        if let Some(close) = rest.find(')') {
            let inner = &rest[..close];
            if !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '*'))
            {
                let tail = rest[close + 1..].trim();
                if !tail.is_empty() {
                    return tail;
                }
            }
        }
    }
    t
}

fn structured_binop_assign(ins: &Instruction) -> Option<IrStmt> {
    let ops = split_operands(&ins.operands);
    if ops.len() != 2 && ops.len() != 3 {
        return None;
    }
    let m = normalize_mnemonic(&ins.mnemonic);
    let base = m.split('.').next().unwrap_or(m.as_str());
    let op = match base {
        "add" | "addi" | "addiu" | "addu" | "addw" | "addiw" | "adds" => BinOp::Add,
        "sub" | "subi" | "subu" | "subw" | "subs" => BinOp::Sub,
        "and" | "andi" | "ands" => BinOp::And,
        "or" | "ori" | "orr" => BinOp::Or,
        "xor" | "xori" | "eor" => BinOp::Xor,
        "mul" | "mulu" | "mulw" | "mull" | "imul" => BinOp::Mul,
        _ => return None,
    };
    let dst_raw = ops[0].trim();
    let dst = ir_operand_value(dst_raw)?;
    let (lhs_tok, rhs_tok) = if ops.len() == 3 {
        (ops[1].trim(), ops[2].trim())
    } else {
        (dst_raw, ops[1].trim())
    };
    let lhs = ir_operand_value(lhs_tok)?;
    let rhs = ir_operand_value(rhs_tok)?;
    Some(IrStmt::Assign {
        dst,
        src: IrValue::binop(op, lhs, rhs),
    })
}

fn structured_load_assign(ins: &Instruction) -> Option<IrStmt> {
    let ops = split_operands(&ins.operands);
    if ops.len() != 2 {
        return None;
    }
    let m = normalize_mnemonic(&ins.mnemonic);
    let base = m.split('.').next().unwrap_or(m.as_str());
    match base {
        "mov" | "movzx" | "movsx" | "movsxd" | "ldr" | "ld" | "lw" | "lh" | "lb" | "lbu"
        | "lhu" | "lwu" | "ldur" | "ldurb" | "ldurh" | "ldursw" | "ldrsb" | "ldrsh" | "ldrsw"
        | "ldrb" | "ldrh" => {}
        _ => return None,
    }
    let dst = ir_operand_value(ops[0].trim())?;
    if !matches!(dst, IrValue::Reg(_)) {
        return None;
    }
    let addr = ir_mem_addr_expr(ops[1].trim())?;
    let ty = ir_load_type(base, ins, ops[1].trim());
    Some(IrStmt::Assign {
        dst,
        src: IrValue::load(expr_to_ir_value(addr), ty),
    })
}

fn expr_to_ir_value(expr: IrExpr) -> IrValue {
    match expr {
        IrExpr::Val(v) => v,
        other => IrValue::Tree(Box::new(other)),
    }
}

/// Type for a load: the mnemonic's own size/signedness first, then
/// the size hints the existing helpers can see (a `ptr` size word,
/// otherwise the other operand's register width); `Unknown` when
/// no hint is available.
fn ir_load_type(base: &str, ins: &Instruction, src: &str) -> IrType {
    match base {
        "lb" | "ldrsb" => return IrType::I8,
        "lbu" | "ldrb" | "ldurb" => return IrType::U8,
        "lh" | "ldrsh" | "ldurh" => return IrType::I16,
        "lhu" | "ldrh" => return IrType::U16,
        "lw" | "ldrsw" | "ldursw" => return IrType::I32,
        "lwu" => return IrType::U32,
        _ => {}
    }
    if base == "movzx" {
        return match mem_width(src) {
            1 => IrType::U8,
            2 => IrType::U16,
            _ => match operand_width_hint(ins, src) {
                1 => IrType::U8,
                2 => IrType::U16,
                _ => IrType::Unknown,
            },
        };
    }
    if base == "movsx" || base == "movsxd" {
        return match mem_width(src) {
            1 => IrType::I8,
            2 => IrType::I16,
            _ => match operand_width_hint(ins, src) {
                1 => IrType::I8,
                2 => IrType::I16,
                _ => IrType::Unknown,
            },
        };
    }
    let w = mem_width(src);
    if w > 0 {
        return IrType::from_size(w as u8, true);
    }
    let w = operand_width_hint(ins, src);
    if w > 0 {
        return IrType::from_size(w as u8, true);
    }
    IrType::Unknown
}

/// Parse an immediate token (`0x10`, `-8`, `#16`, `$0x10`); `None`
/// for anything else. Checked before the register test, whose
/// canonicalisation would otherwise swallow bare numbers.
pub(super) fn parse_imm_token(tok: &str) -> Option<i64> {
    let t = tok.trim();
    let t = t
        .strip_prefix('#')
        .or_else(|| t.strip_prefix('$'))
        .unwrap_or(t)
        .trim();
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

/// One operand as an `IrValue`, using the file's existing parsers:
/// a register, an immediate, or a simple `[base+disp]` memory
/// operand (indexed forms and RIP-relative operands need the
/// lifter's resolver state, so they fall back).
fn ir_operand_value(token: &str) -> Option<IrValue> {
    let t = strip_size_word(token.trim());
    if let Some(mem) = parse_mem(t) {
        if mem.index.is_some() {
            return None;
        }
        let base_str = mem.base.as_deref()?;
        if base_str == "rip"
            || base_str.is_empty()
            || !base_str
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '%')
            || !is_reg_token(base_str)
        {
            return None;
        }
        return Some(IrValue::Mem {
            base: Some(Box::new(IrValue::Reg(base_str.to_string()))),
            offset: mem.disp,
            size: mem_width(token) as u8,
        });
    }
    if let Some(n) = parse_imm_token(t) {
        return Some(IrValue::Imm(n));
    }
    if is_reg_token(t)
        && t.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '%')
    {
        return Some(IrValue::Reg(t.trim_start_matches('%').to_string()));
    }
    None
}

fn disp_expr(base: IrExpr, disp: i64) -> Option<IrExpr> {
    if disp == 0 {
        Some(base)
    } else if disp > 0 {
        Some(IrExpr::BinOp {
            op: BinOp::Add,
            lhs: Box::new(base),
            rhs: Box::new(IrExpr::Val(IrValue::Imm(disp))),
        })
    } else {
        let p = disp.checked_neg()?;
        Some(IrExpr::BinOp {
            op: BinOp::Sub,
            lhs: Box::new(base),
            rhs: Box::new(IrExpr::Val(IrValue::Imm(p))),
        })
    }
}

/// Address expression for a simple memory operand: `[base+disp]`,
/// `[base, index]`, `[base, index, lsl #n]`, `disp(base)`. At
/// least one register term is required; absolute and RIP-relative
/// forms fall back to the caller's text handling.
fn ir_mem_addr_expr(token: &str) -> Option<IrExpr> {
    let t = strip_size_word(token.trim());
    // `disp(base)` form (MIPS/PPC): `8(sp)`, `-4(r1)`.
    if let Some(open) = t.find('(') {
        if t.ends_with(')') && open + 1 <= t.len() - 1 {
            let disp_str = t[..open].trim();
            let base_str = t[open + 1..t.len() - 1].trim();
            let base_val = ir_operand_value(base_str)?;
            if !matches!(base_val, IrValue::Reg(_)) {
                return None;
            }
            if disp_str.is_empty() {
                return Some(IrExpr::Val(base_val));
            }
            let disp = parse_imm_token(disp_str)?;
            return disp_expr(IrExpr::Val(base_val), disp);
        }
        return None;
    }
    let inner = t.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return None;
    }
    let mut terms: Vec<(i64, String)> = Vec::new();
    if inner.contains(',') {
        for part in inner.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some(rest) = p.strip_prefix("lsl") {
                let n = parse_imm_token(rest.trim())?;
                if !(0..=31).contains(&n) {
                    return None;
                }
                let scale = 1i64 << n;
                match terms.last_mut() {
                    Some(prev) => {
                        let old = prev.1.clone();
                        prev.1 = format!("{old}*{scale}");
                    }
                    None => return None,
                }
                continue;
            }
            let (sign, rest) = match p.strip_prefix('-') {
                Some(r) => (-1, r),
                None => match p.strip_prefix('+') {
                    Some(r) => (1, r),
                    None => (1, p),
                },
            };
            terms.push((sign, rest.trim().to_string()));
        }
    } else {
        let mut cur = String::new();
        let mut sign: i64 = 1;
        for c in inner.chars() {
            if (c == '+' || c == '-') && !cur.is_empty() {
                terms.push((sign, cur.clone()));
                cur.clear();
                sign = if c == '-' { -1 } else { 1 };
            } else if (c == '+' || c == '-') && cur.is_empty() && terms.is_empty() {
                sign = if c == '-' { -1 } else { 1 };
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            terms.push((sign, cur));
        }
    }
    if terms.is_empty() {
        return None;
    }
    let mut expr: Option<IrExpr> = None;
    let mut has_reg = false;
    for (sign, term) in terms {
        let term = term.trim().to_string();
        let term_expr: IrExpr = if let Some((reg, scale_str)) = term.split_once('*') {
            let scale = parse_imm_token(scale_str.trim())?;
            if scale == 0 {
                return None;
            }
            let rv = ir_operand_value(reg.trim())?;
            if !matches!(rv, IrValue::Reg(_)) {
                return None;
            }
            has_reg = true;
            if scale == 1 {
                IrExpr::Val(rv)
            } else {
                IrExpr::BinOp {
                    op: BinOp::Mul,
                    lhs: Box::new(IrExpr::Val(rv)),
                    rhs: Box::new(IrExpr::Val(IrValue::Imm(scale))),
                }
            }
        } else if let Some(n) = parse_imm_token(&term) {
            IrExpr::Val(IrValue::Imm(n))
        } else {
            let reg_token = term.split_whitespace().next().unwrap_or(term.as_str());
            let rv = ir_operand_value(reg_token)?;
            if !matches!(rv, IrValue::Reg(_)) {
                return None;
            }
            has_reg = true;
            if term == reg_token {
                IrExpr::Val(rv)
            } else {
                let rest = term[reg_token.len()..].trim();
                match rest.strip_prefix("lsl") {
                    Some(s) => {
                        let n = parse_imm_token(s.trim())?;
                        if !(0..=31).contains(&n) {
                            return None;
                        }
                        if n == 0 {
                            IrExpr::Val(rv)
                        } else {
                            let scale = 1i64 << n;
                            IrExpr::BinOp {
                                op: BinOp::Mul,
                                lhs: Box::new(IrExpr::Val(rv)),
                                rhs: Box::new(IrExpr::Val(IrValue::Imm(scale))),
                            }
                        }
                    }
                    None => return None,
                }
            }
        };
        expr = Some(match expr {
            None => {
                if sign < 0 {
                    match term_expr {
                        IrExpr::Val(IrValue::Imm(n)) => match n.checked_neg() {
                            Some(v) => IrExpr::Val(IrValue::Imm(v)),
                            None => return None,
                        },
                        _ => return None,
                    }
                } else {
                    term_expr
                }
            }
            Some(acc) => {
                if sign < 0 {
                    IrExpr::BinOp {
                        op: BinOp::Sub,
                        lhs: Box::new(acc),
                        rhs: Box::new(term_expr),
                    }
                } else {
                    match term_expr {
                        IrExpr::Val(IrValue::Imm(n)) if n < 0 => match n.checked_neg() {
                            Some(p) => IrExpr::BinOp {
                                op: BinOp::Sub,
                                lhs: Box::new(acc),
                                rhs: Box::new(IrExpr::Val(IrValue::Imm(p))),
                            },
                            None => IrExpr::BinOp {
                                op: BinOp::Add,
                                lhs: Box::new(acc),
                                rhs: Box::new(IrExpr::Val(IrValue::Imm(n))),
                            },
                        },
                        other => IrExpr::BinOp {
                            op: BinOp::Add,
                            lhs: Box::new(acc),
                            rhs: Box::new(other),
                        },
                    }
                }
            }
        });
    }
    if !has_reg {
        return None;
    }
    expr
}

pub(super) fn slot_type(width: usize) -> &'static str {
    match width {
        1 => "unsigned __int8",
        2 => "unsigned __int16",
        4 => "unsigned int",
        8 => "_QWORD",
        _ => "int",
    }
}

pub(super) fn expr_contains_value(expr: &str) -> bool {
    expr != "rax" && !expr.is_empty()
}

/// Source width (bytes) for a movzx/movsx/movsxd: the AT&T suffix letter
/// (`movzbl` -> `b`), then any `byte ptr` size word, then the source
/// register's width.
pub(super) fn movsxz_src_width(ins: &Instruction, src: &str) -> usize {
    let m = ins.mnemonic.trim().to_ascii_lowercase();
    let rest = m.strip_prefix("movz").or_else(|| m.strip_prefix("movs"));
    if let Some(rest) = rest {
        if let Some(w) = rest.chars().next().and_then(|c| match c {
            'b' => Some(1),
            'w' => Some(2),
            'l' => Some(4),
            _ => None,
        }) {
            return w;
        }
    }
    let w = mem_width(src);
    if w > 0 {
        return w;
    }
    reg_width(src)
}

pub(super) fn is_simple_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `a1`/`v12` (one optional paren layer): the lifter's argument/local
/// names eligible for `->field_N` rendering.
pub(super) fn arg_var_ident(s: &str) -> Option<&str> {
    let t = s.trim();
    let t = t
        .strip_prefix('(')
        .and_then(|x| x.strip_suffix(')'))
        .unwrap_or(t);
    let digits = t.strip_prefix('a').or_else(|| t.strip_prefix('v'))?;
    if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()) {
        Some(t)
    } else {
        None
    }
}

pub(super) fn reg_width(token: &str) -> usize {
    let t = token.trim();
    match t {
        "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" | "sil" | "dil" | "bpl" | "spl" => 1,
        _ if t.starts_with('r')
            && t.len() > 1
            && t.chars().nth(1).is_some_and(|c| c.is_ascii_digit()) =>
        {
            match t.chars().last() {
                Some('b') => 1,
                Some('w') => 2,
                Some('d') => 4,
                _ => 8,
            }
        }
        _ if t.starts_with('e') && t.len() == 4 => 4,
        _ if matches!(t, "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp") => 2,
        _ if matches!(
            t,
            "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp"
        ) =>
        {
            8
        }
        _ => 0,
    }
}

fn mem_width(token: &str) -> usize {
    let t = token.trim();
    if t.starts_with("byte ptr") {
        1
    } else if t.starts_with("word ptr") {
        2
    } else if t.starts_with("dword ptr") {
        4
    } else if t.starts_with("qword ptr") {
        8
    } else {
        0
    }
}

pub(super) fn operand_width_hint(ins: &Instruction, op: &str) -> usize {
    let w = mem_width(op);
    if w > 0 {
        return w;
    }
    let ops = split_operands(&ins.operands);
    if ops.len() == 2 {
        let other = if ops[0].trim() == op.trim() {
            &ops[1]
        } else {
            &ops[0]
        };
        if ins.mnemonic == "movzx" || ins.mnemonic == "movsx" {
            return reg_width(other);
        }
        return reg_width(other);
    }
    0
}

/// Key like `rbp-72` for `[rbp-0x48]` (no index), else None.
pub(super) fn slot_key(op: &str) -> Option<String> {
    let mem = parse_mem(op)?;
    if mem.index.is_some() {
        return None;
    }
    let base = mem.base.as_deref()?;
    let canon = canonical_reg(base);
    if canon == "rbp" || canon == "rsp" {
        Some(format!("{canon}{:+}", mem.disp))
    } else {
        None
    }
}

pub(super) fn slot_frame(op: &str) -> Option<(String, i64)> {
    let mem = parse_mem(op)?;
    let base = mem.base.as_deref()?;
    let canon = canonical_reg(base);
    if canon == "rbp" || canon == "rsp" {
        Some((canon, mem.disp))
    } else {
        None
    }
}

pub(super) fn strip_size_word(op: &str) -> &str {
    let mut s = op;
    for w in ["byte ptr ", "word ptr ", "dword ptr ", "qword ptr "] {
        if let Some(rest) = s.strip_prefix(w) {
            s = rest;
            break;
        }
    }
    s
}

pub fn split_operands(operands: &str) -> Vec<String> {
    if operands.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in operands.chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c);
            }
            ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

pub(super) fn is_reg_token(op: &str) -> bool {
    let t = op.trim();
    if t.is_empty() || t.contains('[') || t.contains(' ') {
        return false;
    }
    // Immediates (`1`, `-8`, `0x48`) canonicalise to themselves, so the
    // equality test below would call them registers; no register name
    // starts with a digit or a signed digit.
    let first = t.chars().next().unwrap();
    if first.is_ascii_digit()
        || ((first == '-' || first == '+')
            && t[1..].chars().next().is_some_and(|c| c.is_ascii_digit()))
    {
        return false;
    }
    if t.starts_with("xmm") {
        return true;
    }
    // Register spellings canonicalise to something different, or are the
    // 64-bit names themselves / r8-r15 forms.
    let canon = canonical_reg(t);
    t == canon
        || matches!(
            t,
            "al" | "ah"
                | "ax"
                | "eax"
                | "bl"
                | "bh"
                | "bx"
                | "ebx"
                | "cl"
                | "ch"
                | "cx"
                | "ecx"
                | "dl"
                | "dh"
                | "dx"
                | "edx"
                | "sil"
                | "si"
                | "esi"
                | "dil"
                | "di"
                | "edi"
                | "bpl"
                | "bp"
                | "ebp"
                | "spl"
                | "sp"
                | "esp"
        )
        || (t.starts_with('r')
            && t[1..].chars().next().is_some_and(|c| c.is_ascii_digit())
            && t.chars().all(|c| c.is_ascii_alphanumeric()))
}

pub(super) fn parse_int_token(tok: &str) -> Option<i64> {
    let t = tok.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

pub(super) fn parse_mem(op: &str) -> Option<Mem> {
    let op = strip_size_word(op.trim());
    let inner = op.strip_prefix('[')?.strip_suffix(']')?;
    // Split into signed terms: rbp-0x48, rax+rcx*4, rip+0x1234.
    let mut terms: Vec<(i64, String)> = Vec::new();
    let mut cur = String::new();
    let mut sign: i64 = 1;
    for c in inner.chars() {
        if (c == '+' || c == '-') && !cur.is_empty() {
            terms.push((sign, cur.clone()));
            cur = String::new();
            sign = if c == '-' { -1 } else { 1 };
        } else if (c == '+' || c == '-') && cur.is_empty() && terms.is_empty() {
            sign = if c == '-' { -1 } else { 1 };
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        terms.push((sign, cur));
    }
    let mut mem = Mem {
        base: None,
        index: None,
        scale: 1,
        disp: 0,
    };
    for (sign, term) in terms {
        let term = term.trim().to_string();
        if term.is_empty() {
            continue;
        }
        if let Some(num) = parse_int_token(&term) {
            mem.disp += sign * num;
            continue;
        }
        if let Some((reg, scale)) = term.split_once('*') {
            mem.index = Some(reg.trim().to_string());
            mem.scale = parse_int_token(scale.trim()).unwrap_or(1);
            continue;
        }
        if term == "rip" {
            mem.base = Some("rip".to_string());
            continue;
        }
        if is_reg_token(&term) {
            // A negative register term is not a thing the decoder emits.
            // A second plain register is the unscaled index ([rbx+rcx]).
            if mem.base.is_none() {
                mem.base = Some(term);
            } else if mem.index.is_none() && sign > 0 {
                mem.index = Some(term);
            }
            continue;
        }
        // Absolute address written as a bare number-ish term.
        if let Some(num) = parse_int_token(&term) {
            mem.disp += sign * num;
        } else {
            mem.base = Some(term);
        }
    }
    Some(mem)
}

pub(super) fn quote_c(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}
