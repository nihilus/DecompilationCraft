//! Shared jump-table reconstruction primitives.
//!
//! Extracted/generalised from the jump-table recognition that was
//! split between `pattern.rs` (the text lifter's indirect-`jmp`
//! handling, which drops the instruction) and `decompiler/ir.rs`
//! (`jump_table_index`/`plan_jump_table`, which recognise the scaled
//! operand shape `table + idx*8` in a `Branch` statement and render
//! `switch (idx) { /* jump table */ }`). This module works on the
//! decoded instruction stream plus the loaded [`Database`] instead:
//! it finds the bounds-check idiom guarding an indirect jump, reads
//! the table entries out of the image, validates every target, and
//! only then reports a switch. Returning `None` on any doubt keeps
//! vtables and call tables (whose entries point outside the current
//! function) from being misread as switches.
//!
//! Dependencies are deliberately limited to `crate::model`
//! (`Database`, `Instruction`) so the logic is harnessable from
//! synthetic instructions and segments in tests.

use crate::model::{Database, Instruction};
use std::collections::HashMap;

/// How one jump-table entry is encoded in the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableEntryKind {
    /// Absolute 64-bit code address per entry (scale 8).
    Abs64,
    /// Signed 32-bit offset from the table base (GCC/Clang ELF).
    Rel32ToTable,
    /// Unsigned 32-bit RVA from the image base (MSVC PE).
    Rva32ImageBase,
    /// Unsigned byte offset from the `tbb` instruction (ARM).
    TbbU8,
    /// Unsigned halfword offset, shifted left by one, from the
    /// `tbh` instruction (ARM).
    TbhU16,
}

impl TableEntryKind {
    pub fn entry_size(&self) -> usize {
        match self {
            TableEntryKind::Abs64 => 8,
            TableEntryKind::Rel32ToTable | TableEntryKind::Rva32ImageBase => 4,
            TableEntryKind::TbbU8 => 1,
            TableEntryKind::TbhU16 => 2,
        }
    }

    /// Entry kind for a scaled index of `scale` bytes.
    fn from_scale(scale: i64) -> Option<Self> {
        match scale {
            8 => Some(TableEntryKind::Abs64),
            4 => Some(TableEntryKind::Rel32ToTable),
            1 => Some(TableEntryKind::TbbU8),
            2 => Some(TableEntryKind::TbhU16),
            _ => None,
        }
    }
}

/// Which compiler's switch idiom this looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchCompiler {
    Gcc,
    Clang,
    Msvc,
    Unknown,
}

/// A validated jump table: every entry landed inside an executable
/// segment and inside the owning function's range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JumpTableInfo {
    pub table_ea: u64,
    pub kind: TableEntryKind,
    pub compiler: SwitchCompiler,
    pub min_case: i64,
    /// `(case value, target address)` in table order.
    pub entries: Vec<(i64, u64)>,
    pub default_target: Option<u64>,
}

/// The bounds-check idiom guarding an indirect jump: valid index is
/// `min .. min + count - 1`; anything else takes the default branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundsIdiom {
    pub min: i64,
    pub count: u64,
    pub default_target: Option<u64>,
    /// `true` for the signed two-sided `jl`/`jg` form, `false` for
    /// the unsigned `cmp`/`ja` form (including the `(idx - min)`
    /// unsigned trick, where `min` is the subtracted constant).
    pub signed: bool,
}

/// Maximum entries accepted as a switch table; larger tables are
/// almost certainly data, not a switch.
const MAX_TABLE_ENTRIES: u64 = 4096;
/// How far back from the indirect jump the idiom may reach.
const SEARCH_WINDOW: usize = 32;

// ---------------------------------------------------------------------
// Small operand helpers (mirroring `pattern.rs` spellings, kept
// local so this module needs only `crate::model`).

fn mnemonic(ins: &Instruction) -> String {
    let m = ins.mnemonic.trim().to_ascii_lowercase();
    // Thumb-2 wide forms (`cmp.w`, `bhi.w`, `subs.w`) are the same
    // operation as their narrow spellings for bounds/table purposes.
    m.strip_suffix(".w").unwrap_or(&m).to_string()
}

fn split_ops(operands: &str) -> Vec<String> {
    if operands.trim().is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in operands.chars() {
        match c {
            '[' | '(' => {
                depth += 1;
                cur.push(c);
            }
            ']' | ')' => {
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

/// Parse `0x10`, `-8`, `$0x10`, `#16`, with `u`/`l` suffixes.
fn parse_imm(tok: &str) -> Option<i64> {
    let t = tok.trim();
    let t = t
        .strip_prefix('#')
        .or_else(|| t.strip_prefix('$'))
        .unwrap_or(t)
        .trim();
    let (neg, mut rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    while rest.len() > 1 && matches!(rest.chars().last(), Some('u' | 'U' | 'l' | 'L')) {
        rest = &rest[..rest.len() - 1];
    }
    let mag: u64 = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()?
    } else {
        if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        rest.parse().ok()?
    };
    if neg {
        if mag == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else if mag <= i64::MAX as u64 {
            Some(-(mag as i64))
        } else {
            None
        }
    } else if mag <= i64::MAX as u64 {
        Some(mag as i64)
    } else {
        None
    }
}

fn parse_uimm(tok: &str) -> Option<u64> {
    parse_imm(tok).and_then(|v| u64::try_from(v).ok())
}

/// Canonical 64-bit register name (`eax`/`ax`/`al` -> `rax`,
/// `r8d` -> `r8`); anything else is lowered and `%`-stripped.
fn canon_reg(tok: &str) -> String {
    let t = tok.trim().trim_start_matches('%').to_ascii_lowercase();
    match t.as_str() {
        "al" | "ah" | "ax" | "eax" | "rax" => return "rax".into(),
        "bl" | "bh" | "bx" | "ebx" | "rbx" => return "rbx".into(),
        "cl" | "ch" | "cx" | "ecx" | "rcx" => return "rcx".into(),
        "dl" | "dh" | "dx" | "edx" | "rdx" => return "rdx".into(),
        "sil" | "si" | "esi" | "rsi" => return "rsi".into(),
        "dil" | "di" | "edi" | "rdi" => return "rdi".into(),
        "bpl" | "bp" | "ebp" | "rbp" => return "rbp".into(),
        "spl" | "sp" | "esp" | "rsp" => return "rsp".into(),
        _ => {}
    }
    if let Some(num) = t.strip_prefix('r') {
        let num = num
            .trim_end_matches(['d', 'w', 'b'])
            .trim_end_matches(['d', 'w', 'b']);
        if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) {
            return format!("r{num}");
        }
    }
    t
}

fn is_reg_like(tok: &str) -> bool {
    let t = tok.trim().trim_start_matches('%');
    if t.is_empty() || t.contains('[') || t.contains(' ') || parse_imm(t).is_some() {
        return false;
    }
    t.chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
}

/// One memory operand decomposed: base register, index register with
/// scale, displacement, and whether the base is `rip`.
#[derive(Debug, Default)]
struct MemOp {
    base: Option<String>,
    index: Option<String>,
    scale: i64,
    disp: i64,
    rip: bool,
}

fn strip_size_word(op: &str) -> &str {
    let t = op.trim();
    for w in [
        "qword ptr ",
        "dword ptr ",
        "word ptr ",
        "byte ptr ",
        "qword ",
        "dword ",
        "word ",
        "byte ",
    ] {
        if let Some(r) = t.to_ascii_lowercase().strip_prefix(w) {
            // `r` borrows from the temporary lowercase; recompute on `t`.
            let _ = r;
            return t[w.len()..].trim();
        }
    }
    t
}

fn parse_mem(op_in: &str) -> Option<MemOp> {
    let mut op = strip_size_word(op_in.trim());
    op = op.strip_prefix('*').unwrap_or(op).trim();
    let inner = op.strip_prefix('[')?.strip_suffix(']')?.trim();
    parse_mem_inner(inner)
}

fn parse_mem_inner(inner: &str) -> Option<MemOp> {
    // Split into signed terms: rax+rcx*4, rbp-0x48, rip+0x1234, x1, lsl #1.
    let mut terms: Vec<(i64, String)> = Vec::new();
    let mut cur = String::new();
    let mut sign: i64 = 1;
    for c in inner.chars() {
        if (c == '+' || c == '-') && !cur.trim().is_empty() {
            terms.push((sign, cur.trim().to_string()));
            cur = String::new();
            sign = if c == '-' { -1 } else { 1 };
        } else if (c == '+' || c == '-') && cur.trim().is_empty() && terms.is_empty() {
            sign = if c == '-' { -1 } else { 1 };
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        terms.push((sign, cur.trim().to_string()));
    }
    let mut mem = MemOp {
        scale: 1,
        ..Default::default()
    };
    for (sign, term) in terms {
        let term = term.trim();
        if let Some(num) = parse_imm(term) {
            mem.disp += sign * num;
            continue;
        }
        if let Some((reg, tail)) = term.split_once('*') {
            mem.index = Some(canon_reg(reg));
            mem.scale = parse_imm(tail.trim()).unwrap_or(1);
            continue;
        }
        if let Some((reg, tail)) = term.split_once(',') {
            // ARM `[x0, x1, lsl #1]`: index reg, then shift amount.
            mem.index = Some(canon_reg(reg));
            let shift = tail.split('#').nth(1).and_then(parse_imm).unwrap_or(0);
            mem.scale = 1i64 << shift.clamp(0, 8);
            continue;
        }
        if term == "rip" || term == "pc" {
            mem.rip = true;
            mem.base = Some("rip".into());
            continue;
        }
        if is_reg_like(term) {
            let r = canon_reg(term);
            if mem.base.is_none() && sign > 0 {
                mem.base = Some(r);
            } else if mem.index.is_none() && sign > 0 {
                mem.index = Some(r);
            }
            continue;
        }
        // Unknown bare term: treat a number-like term as displacement,
        // anything else as the base spelling as written.
        if let Some(num) = parse_imm(term) {
            mem.disp += sign * num;
        } else {
            mem.base = Some(term.to_string());
        }
    }
    Some(mem)
}

fn is_indirect_jump(ins: &Instruction) -> bool {
    let m = mnemonic(ins);
    if m == "tbb" || m == "tbh" {
        return true;
    }
    if m != "jmp" {
        return false;
    }
    // A direct `jmp target` carries `target`; an indirect one loads
    // through a register/memory operand instead.
    ins.target.is_none()
}

// ---------------------------------------------------------------------
// Bounds-check idiom

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpperKind {
    /// `ja`: default when effective index > imm.
    Above,
    /// `jae`: default when effective index >= imm.
    AboveEq,
    /// `jg`: default when effective index > imm (signed).
    Greater,
    /// `jge`: default when effective index >= imm (signed).
    GreaterEq,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LowerKind {
    /// `jb`: default when effective index < imm.
    Below,
    /// `jbe`: default when effective index <= imm.
    BelowEq,
    /// `jl`: default when effective index < imm (signed).
    Less,
    /// `jle`: default when effective index <= imm (signed).
    LessEq,
}

/// Unconditional terminators that end a straight-line run for
/// shift tracking (case bodies end in these; the two halves of a
/// signed two-sided bounds check are joined by conditional jumps).
fn is_block_terminator(m: &str) -> bool {
    matches!(m, "jmp" | "ret" | "retn" | "retf")
}

fn upper_kind(m: &str) -> Option<(UpperKind, bool)> {
    match m {
        "ja" | "jnbe" | "bhi" | "b.hi" => Some((UpperKind::Above, false)),
        "jae" | "jnb" | "jnc" | "bcs" | "bhs" | "b.cs" | "b.hs" => {
            Some((UpperKind::AboveEq, false))
        }
        "jg" | "jnle" | "bgt" | "b.gt" => Some((UpperKind::Greater, true)),
        "jge" | "jnl" | "bge" | "b.ge" => Some((UpperKind::GreaterEq, true)),
        _ => None,
    }
}

fn lower_kind(m: &str) -> Option<(LowerKind, bool)> {
    match m {
        "jb" | "jc" | "jnae" | "bcc" | "blo" | "b.cc" | "b.lo" => Some((LowerKind::Below, false)),
        "jbe" | "jna" | "bls" | "b.ls" => Some((LowerKind::BelowEq, false)),
        "jl" | "jnge" | "blt" | "b.lt" => Some((LowerKind::Less, true)),
        "jle" | "jng" | "ble" | "b.le" => Some((LowerKind::LessEq, true)),
        _ => None,
    }
}

/// Bounds idiom plus the canonical scrutinee register it tests.
fn bounds_and_reg(insns: &[Instruction], jmp_idx: usize) -> Option<(BoundsIdiom, String)> {
    let jmp = insns.get(jmp_idx)?;
    if !is_indirect_jump(jmp) {
        return None;
    }
    let start = jmp_idx.saturating_sub(SEARCH_WINDOW);
    // Forward scan: `shift[reg]` is the constant already added to the
    // raw scrutinee (`sub r, K` -> -K, `add r, K` -> +K,
    // `lea r, [s +/- K]` -> shift[s] +/- K). A `cmp` records the
    // shift in force where it sits.
    let mut shift: HashMap<String, i64> = HashMap::new();
    let mut found: Option<(BoundsIdiom, String)> = None;
    let mut i = start;
    while i < jmp_idx {
        let ins = &insns[i];
        let m = mnemonic(ins);
        let ops = split_ops(&ins.operands);
        // An unconditional jump/return ends the straight-line run:
        // an `add`/`sub` of the same register in an earlier case body
        // (before its `ret`/`jmp`) must not shift the scrutinee of a
        // later switch in the same function. Conditional jumps are
        // not barriers: the second half of a signed two-sided check
        // legitimately follows the first half's jump.
        if is_block_terminator(&m) {
            shift.clear();
        }
        match m.as_str() {
            "sub" | "add" if ops.len() == 2 => {
                let dst = canon_reg(&ops[0]);
                if let Some(k) = parse_imm(&ops[1]) {
                    let cur = shift.get(&dst).copied().unwrap_or(0);
                    // Clang -O0 tests the range with the flags of the
                    // subtraction itself (`sub r,hi; jae/ja default`):
                    // the fall-through is `(r_before - hi)` unsigned
                    // <= 0, i.e. `cmp r_before,hi; ja` semantics.
                    if m == "sub" {
                        if let Some(jcc) = insns.get(i + 1) {
                            if jcc.addr != ins.addr {
                                if let Some((kind, signed)) = upper_kind(&mnemonic(jcc)) {
                                    if !signed {
                                        let hi = match kind {
                                            UpperKind::Above => Some(k),
                                            UpperKind::AboveEq => k.checked_sub(1),
                                            _ => None,
                                        };
                                        if let Some(hi) = hi {
                                            if let Some(count) = u64::try_from(hi)
                                                .ok()
                                                .and_then(|h| h.checked_add(1))
                                            {
                                                if count > 0 {
                                                    let lo_eff = unsigned_lower_before(
                                                        insns, start, i, &dst, cur, jcc.target,
                                                    );
                                                    if let Some(min) = lo_eff.checked_sub(cur) {
                                                        found = Some((
                                                            BoundsIdiom {
                                                                min,
                                                                count,
                                                                default_target: jcc.target,
                                                                signed: false,
                                                            },
                                                            dst.clone(),
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    shift.insert(dst, if m == "sub" { cur - k } else { cur + k });
                } else if is_reg_like(&ops[1]) {
                    shift.remove(&canon_reg(&ops[0]));
                }
            }
            "subs" | "adds" if ops.len() == 2 => {
                // ARM two-operand flag-setting adjust of the index.
                let dst = canon_reg(&ops[0]);
                if let Some(k) = parse_imm(&ops[1]) {
                    let cur = shift.get(&dst).copied().unwrap_or(0);
                    shift.insert(dst, if m == "subs" { cur - k } else { cur + k });
                } else if is_reg_like(&ops[1]) {
                    shift.remove(&dst);
                }
            }
            "add" | "sub" | "adds" | "subs" | "addw" | "subw" if ops.len() == 3 => {
                // ARM three-operand adjust (`subs r0, r0, #min`,
                // `subw r0, r0, #min`): the destination inherits the
                // source register's shift plus the immediate.
                let dst = canon_reg(&ops[0]);
                let src = canon_reg(&ops[1]);
                if let Some(k) = parse_imm(&ops[2]) {
                    let cur = shift.get(&src).copied().unwrap_or(0);
                    let delta = if matches!(m.as_str(), "sub" | "subs" | "subw") {
                        -k
                    } else {
                        k
                    };
                    shift.insert(dst, cur + delta);
                } else {
                    shift.remove(&dst);
                }
            }
            "lea" if ops.len() == 2 => {
                let dst = canon_reg(&ops[0]);
                if let Some(mem) = parse_mem(&ops[1]) {
                    if mem.index.is_none() && !mem.rip {
                        if let Some(base) = &mem.base {
                            let b = canon_reg(base);
                            let s = shift.get(&b).copied().unwrap_or(0) + mem.disp;
                            shift.insert(dst, s);
                        }
                    }
                }
            }
            "mov" | "movzx" | "movsx" | "movsxd" | "movslq" | "movzbl" | "movzwl" | "movsbl"
            | "movswl"
                if ops.len() == 2 =>
            {
                let dst = canon_reg(&ops[0]);
                if is_reg_like(&ops[1]) {
                    let s = shift.get(&canon_reg(&ops[1])).copied().unwrap_or(0);
                    shift.insert(dst, s);
                } else {
                    shift.insert(dst, 0);
                }
            }
            "xor" if ops.len() == 2 && canon_reg(&ops[0]) == canon_reg(&ops[1]) => {
                shift.insert(canon_reg(&ops[0]), 0);
            }
            "cmp" if ops.len() == 2 => {
                // Pair with an immediately following conditional jump.
                let Some(jcc) = insns.get(i + 1) else {
                    i += 1;
                    continue;
                };
                if jcc.addr == ins.addr {
                    i += 1;
                    continue;
                }
                let jm = mnemonic(jcc);
                let default = jcc.target;
                // `cmp reg, imm`, or GCC -O0's `cmp [stack], imm`
                // against the unadjusted scrutinee in memory.
                let mem_cmp = !is_reg_like(&ops[0]) && parse_mem(&ops[0]).is_some();
                if !is_reg_like(&ops[0]) && !mem_cmp {
                    i += 1;
                    continue;
                }
                let Some(imm) = parse_imm(&ops[1]) else {
                    i += 1;
                    continue;
                };
                if mem_cmp {
                    if let Some((kind, signed)) = upper_kind(&jm) {
                        if !signed {
                            let hi = match kind {
                                UpperKind::Above => Some(imm),
                                UpperKind::AboveEq => imm.checked_sub(1),
                                _ => None,
                            };
                            if let Some(hi) = hi {
                                if let Some(count) =
                                    u64::try_from(hi).ok().and_then(|h| h.checked_add(1))
                                {
                                    if count > 0 {
                                        found = Some((
                                            BoundsIdiom {
                                                min: 0,
                                                count,
                                                default_target: default,
                                                signed: false,
                                            },
                                            ops[0].clone(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    i += 1;
                    continue;
                }
                let reg = canon_reg(&ops[0]);
                let sh = shift.get(&reg).copied().unwrap_or(0);
                if let Some((kind, signed)) = upper_kind(&jm) {
                    if signed {
                        // Lower half may sit earlier in the same check;
                        // `found` only ever holds a completed idiom, so
                        // remember this half by probing backwards below.
                        if let Some(b) =
                            signed_pair_before(insns, start, i, &reg, sh, kind, imm, default)
                                .or_else(|| {
                                    signed_pair_after_upper(
                                        insns, i, jmp_idx, &reg, sh, kind, imm, default,
                                    )
                                })
                        {
                            found = Some((b, reg.clone()));
                        }
                    } else {
                        let hi: i64 = match kind {
                            UpperKind::Above => imm,
                            UpperKind::AboveEq => imm.checked_sub(1)?,
                            _ => {
                                i += 1;
                                continue;
                            }
                        };
                        let count = u64::try_from(hi).ok()?.checked_add(1)?;
                        if count == 0 {
                            i += 1;
                            continue;
                        }
                        // A `jb`/`jbe` lower check on the same register
                        // before this one raises the minimum.
                        let lo_eff = unsigned_lower_before(insns, start, i, &reg, sh, default);
                        let min = lo_eff.checked_sub(sh)?;
                        found = Some((
                            BoundsIdiom {
                                min,
                                count,
                                default_target: default,
                                signed: false,
                            },
                            reg.clone(),
                        ));
                    }
                } else if let Some((kind, signed)) = lower_kind(&jm) {
                    if signed {
                        if let Some(b) =
                            signed_pair_after(insns, i, jmp_idx, &reg, sh, kind, imm, default)
                                .or_else(|| {
                                    signed_pair_before_lower(
                                        insns, start, i, &reg, sh, kind, imm, default,
                                    )
                                })
                        {
                            found = Some((b, reg.clone()));
                        }
                    } else if upper_kind(&mnemonic(insns.get(i + 2).unwrap_or(jcc))).is_none() {
                        // Standalone unsigned lower check gives no count.
                        let _ = kind;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

/// Effective lower bound from an earlier unsigned `jb`/`jbe` on the
/// same register (same shift, same default), else 0.
fn unsigned_lower_before(
    insns: &[Instruction],
    start: usize,
    cmp_idx: usize,
    reg: &str,
    shift_at_cmp: i64,
    default: Option<u64>,
) -> i64 {
    let mut lo = 0i64;
    // Shifts can change between the two compares only via the
    // subtraction trick applied once; both compares then share the
    // shift in force at the later one in the emitted sequences we
    // accept, so reuse it.
    let _ = shift_at_cmp;
    for k in start..cmp_idx {
        let ins = &insns[k];
        if mnemonic(ins) != "cmp" {
            continue;
        }
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || canon_reg(&ops[0]) != reg {
            continue;
        }
        let Some(imm) = parse_imm(&ops[1]) else {
            continue;
        };
        let Some(jcc) = insns.get(k + 1) else {
            continue;
        };
        if jcc.target != default {
            continue;
        }
        match lower_kind(&mnemonic(jcc)) {
            Some((LowerKind::Below, false)) => lo = lo.max(imm),
            Some((LowerKind::BelowEq, false)) => {
                if let Some(v) = imm.checked_add(1) {
                    lo = lo.max(v);
                }
            }
            _ => {}
        }
    }
    lo
}

fn signed_lo(kind: LowerKind, imm: i64) -> Option<i64> {
    match kind {
        LowerKind::Less => Some(imm),
        LowerKind::LessEq => imm.checked_add(1),
        _ => None,
    }
}

fn signed_hi(kind: UpperKind, imm: i64) -> Option<i64> {
    match kind {
        UpperKind::Greater => Some(imm),
        UpperKind::GreaterEq => imm.checked_sub(1),
        _ => None,
    }
}

/// The earlier `jl`/`jle` half of a signed two-sided check whose
/// upper half is the `cmp` at `cmp_idx`.
fn signed_pair_before(
    insns: &[Instruction],
    start: usize,
    cmp_idx: usize,
    reg: &str,
    shift_at_cmp: i64,
    up: UpperKind,
    up_imm: i64,
    default: Option<u64>,
) -> Option<BoundsIdiom> {
    let hi_eff = signed_hi(up, up_imm)?;
    for k in (start..cmp_idx).rev() {
        let ins = &insns[k];
        if mnemonic(ins) != "cmp" {
            continue;
        }
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || canon_reg(&ops[0]) != reg {
            continue;
        }
        let imm = parse_imm(&ops[1])?;
        let jcc = insns.get(k + 1)?;
        if jcc.target != default {
            continue;
        }
        let (kind, signed) = lower_kind(&mnemonic(jcc))?;
        if !signed {
            continue;
        }
        let lo_eff = signed_lo(kind, imm)?;
        let min = lo_eff.checked_sub(shift_at_cmp)?;
        let span = hi_eff.checked_sub(lo_eff)?.checked_add(1)?;
        if span <= 0 {
            return None;
        }
        return Some(BoundsIdiom {
            min,
            count: u64::try_from(span).ok()?,
            default_target: default,
            signed: true,
        });
    }
    None
}

/// The later `jg`/`jge` half of a signed two-sided check whose lower
/// half is the `cmp` at `cmp_idx`.
fn signed_pair_after(
    insns: &[Instruction],
    cmp_idx: usize,
    jmp_idx: usize,
    reg: &str,
    shift_at_cmp: i64,
    low: LowerKind,
    low_imm: i64,
    default: Option<u64>,
) -> Option<BoundsIdiom> {
    let lo_eff = signed_lo(low, low_imm)?;
    for k in cmp_idx + 1..jmp_idx {
        let ins = &insns[k];
        if mnemonic(ins) != "cmp" {
            continue;
        }
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || canon_reg(&ops[0]) != reg {
            continue;
        }
        let imm = parse_imm(&ops[1])?;
        let jcc = insns.get(k + 1)?;
        if jcc.target != default {
            continue;
        }
        let (kind, signed) = upper_kind(&mnemonic(jcc))?;
        if !signed {
            continue;
        }
        let hi_eff = signed_hi(kind, imm)?;
        let min = lo_eff.checked_sub(shift_at_cmp)?;
        let span = hi_eff.checked_sub(lo_eff)?.checked_add(1)?;
        if span <= 0 {
            return None;
        }
        return Some(BoundsIdiom {
            min,
            count: u64::try_from(span).ok()?,
            default_target: default,
            signed: true,
        });
    }
    None
}

/// The later `jl`/`jle` half of a signed check whose upper half is
/// the `cmp` at `cmp_idx` (upper test emitted first).
fn signed_pair_after_upper(
    insns: &[Instruction],
    cmp_idx: usize,
    jmp_idx: usize,
    reg: &str,
    shift_at_cmp: i64,
    up: UpperKind,
    up_imm: i64,
    default: Option<u64>,
) -> Option<BoundsIdiom> {
    let hi_eff = signed_hi(up, up_imm)?;
    for k in cmp_idx + 1..jmp_idx {
        let ins = &insns[k];
        if mnemonic(ins) != "cmp" {
            continue;
        }
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || canon_reg(&ops[0]) != reg {
            continue;
        }
        let Some(imm) = parse_imm(&ops[1]) else {
            continue;
        };
        let Some(jcc) = insns.get(k + 1) else {
            continue;
        };
        if jcc.target != default {
            continue;
        }
        let (kind, signed) = lower_kind(&mnemonic(jcc))?;
        if !signed {
            continue;
        }
        let lo_eff = signed_lo(kind, imm)?;
        let min = lo_eff.checked_sub(shift_at_cmp)?;
        let span = hi_eff.checked_sub(lo_eff)?.checked_add(1)?;
        if span <= 0 {
            return None;
        }
        return Some(BoundsIdiom {
            min,
            count: u64::try_from(span).ok()?,
            default_target: default,
            signed: true,
        });
    }
    None
}

/// The earlier `jg`/`jge` half of a signed check whose lower half is
/// the `cmp` at `cmp_idx` (upper test emitted first).
fn signed_pair_before_lower(
    insns: &[Instruction],
    start: usize,
    cmp_idx: usize,
    reg: &str,
    shift_at_cmp: i64,
    low: LowerKind,
    low_imm: i64,
    default: Option<u64>,
) -> Option<BoundsIdiom> {
    let lo_eff = signed_lo(low, low_imm)?;
    for k in (start..cmp_idx).rev() {
        let ins = &insns[k];
        if mnemonic(ins) != "cmp" {
            continue;
        }
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || canon_reg(&ops[0]) != reg {
            continue;
        }
        let Some(imm) = parse_imm(&ops[1]) else {
            continue;
        };
        let Some(jcc) = insns.get(k + 1) else {
            continue;
        };
        if jcc.target != default {
            continue;
        }
        let (kind, signed) = upper_kind(&mnemonic(jcc))?;
        if !signed {
            continue;
        }
        let hi_eff = signed_hi(kind, imm)?;
        let min = lo_eff.checked_sub(shift_at_cmp)?;
        let span = hi_eff.checked_sub(lo_eff)?.checked_add(1)?;
        if span <= 0 {
            return None;
        }
        return Some(BoundsIdiom {
            min,
            count: u64::try_from(span).ok()?,
            default_target: default,
            signed: true,
        });
    }
    None
}

/// Find the bounds-check idiom guarding the indirect jump at
/// `jmp_idx`: backwards from the jump, a `cmp idx, N` plus a
/// conditional jump to the default (`ja`/`jae` unsigned, `jb`/`jbe`
/// as the lower half, `jl`/`jg` signed two-sided), honouring a
/// preceding `(idx - min)` adjustment (`sub`/`add`/`lea`) so the
/// unsigned trick reports the true `min`.
pub fn find_bounds_check(insns: &[Instruction], jmp_idx: usize) -> Option<BoundsIdiom> {
    bounds_and_reg(insns, jmp_idx).map(|(b, _)| b)
}

// ---------------------------------------------------------------------
// Table reading

fn big_endian(db: &Database) -> bool {
    let s = format!("{} {}", db.arch, db.isa).to_ascii_lowercase();
    s.contains("ppc")
        || s.contains("powerpc")
        || s.contains("mips")
        || s.contains("s390")
        || s.contains("big-endian")
        || s.contains("big_endian")
        || s.contains("-be")
        || s.ends_with(" be")
}

/// Read `count` decoded targets from the table at `table_ea`.
///
/// * `Abs64`: big/little-endian `u64` per the database target.
/// * `Rel32ToTable`: `i32` offset plus `table_ea`.
/// * `Rva32ImageBase`: `u32` RVA plus `image_base`.
/// * `TbbU8`: `u8` offset plus `pc`.
/// * `TbhU16`: `(u16 << 1)` plus `pc`.
///
/// `None` when the bytes are truncated (short read from
/// [`Database::bytes_at`]) or the size overflows.
pub fn read_table_entries(
    db: &Database,
    table_ea: u64,
    kind: TableEntryKind,
    count: u64,
    image_base: u64,
    pc: u64,
) -> Option<Vec<u64>> {
    let size = kind.entry_size() as u64;
    let total = usize::try_from(count.checked_mul(size)?).ok()?;
    let bytes = db.bytes_at(table_ea, total);
    if bytes.len() != total {
        return None;
    }
    let be = big_endian(db);
    let rd16 = |b: &[u8]| -> u16 {
        if be {
            u16::from_be_bytes([b[0], b[1]])
        } else {
            u16::from_le_bytes([b[0], b[1]])
        }
    };
    let rd32 = |b: &[u8]| -> u32 {
        if be {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let rd64 = |b: &[u8]| -> u64 {
        if be {
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        } else {
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    };
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let b = &bytes[i * kind.entry_size()..(i + 1) * kind.entry_size()];
        let v = match kind {
            TableEntryKind::Abs64 => rd64(b),
            TableEntryKind::Rel32ToTable => table_ea.wrapping_add(i64::from(rd32(b) as i32) as u64),
            TableEntryKind::Rva32ImageBase => image_base.wrapping_add(u64::from(rd32(b))),
            TableEntryKind::TbbU8 => pc.wrapping_add(u64::from(b[0])),
            TableEntryKind::TbhU16 => pc.wrapping_add(u64::from(rd16(b)) << 1),
        };
        out.push(v);
    }
    Some(out)
}

/// Pair each case value `min, min+1, ...` with its table target.
pub fn switch_case_values(b: &BoundsIdiom, entries: &[u64]) -> Vec<(i64, u64)> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(i, &t)| b.min.checked_add(i as i64).map(|case| (case, t)))
        .collect()
}

// ---------------------------------------------------------------------
// Compiler identification

fn compiler_from_name(db: &Database) -> SwitchCompiler {
    let Some(c) = db.compiler.as_deref() else {
        return SwitchCompiler::Unknown;
    };
    let c = c.to_ascii_lowercase();
    if c.contains("clang") {
        SwitchCompiler::Clang
    } else if c.contains("msvc") || c.contains("microsoft") {
        SwitchCompiler::Msvc
    } else if c.contains("gcc") || c.contains("gnu") {
        SwitchCompiler::Gcc
    } else {
        SwitchCompiler::Unknown
    }
}

/// Identify the switch compiler from the bounds idiom and entry kind.
///
/// Precedence (strongest shape first; the database compiler string is
/// consulted only when the shape is weak):
///
/// 1. `Rva32ImageBase` entries are the MSVC/PE shape -> `Msvc`.
/// 2. A non-zero `min` under an unsigned check means the compiler
///    emitted the `(idx - min)` subtraction trick -> `Clang`
///    (GCC folds signed ranges into `movslq` + the same unsigned
///    check, so a bare non-zero min alone is not GCC evidence).
/// 3. A signed two-sided check is weak evidence (both GCC and Clang
///    emit it); the database compiler decides, defaulting to `Gcc`
///    (the `movslq` idiom) when it says nothing.
/// 4. Unsigned `min == 0` over `Abs64`/`Rel32` and ARM `Tbb`/`Tbh`
///    tables carry no distinguishing shape here -> database compiler,
///    else `Unknown`.
///
/// [`resolve_jump_table`] refines this with the actual instructions
/// (a `movslq` in the window is strong GCC evidence).
pub fn identify_switch_compiler(
    b: &BoundsIdiom,
    kind: TableEntryKind,
    db: &Database,
) -> SwitchCompiler {
    if kind == TableEntryKind::Rva32ImageBase {
        return SwitchCompiler::Msvc;
    }
    if b.min != 0 && !b.signed {
        return SwitchCompiler::Clang;
    }
    let bias = compiler_from_name(db);
    if b.signed {
        return if bias == SwitchCompiler::Unknown {
            SwitchCompiler::Gcc
        } else {
            bias
        };
    }
    bias
}

/// Instruction-aware refinement used by [`resolve_jump_table`]:
/// `movslq`/`movsxd` sign-extension of the index is GCC evidence,
/// a zero-extending `movzx` feeding an RVA table is MSVC evidence,
/// and a visible `(idx - min)` adjustment is Clang evidence. Falls
/// back to [`identify_switch_compiler`].
fn compiler_from_insns(
    insns: &[Instruction],
    jmp_idx: usize,
    b: &BoundsIdiom,
    kind: TableEntryKind,
    db: &Database,
) -> SwitchCompiler {
    let start = jmp_idx.saturating_sub(SEARCH_WINDOW);
    let mut sign_ext = false;
    let mut zero_ext = false;
    let mut clang_adjusted = false;
    let mut sub_min = false;
    for ins in &insns[start..jmp_idx] {
        let ops = split_ops(&ins.operands);
        match mnemonic(ins).as_str() {
            // Only a register-source sign-extension of the index
            // (`movslq r64, r32`, or GCC -O0's `cltq` after the table
            // load) is GCC evidence. A `movslq r64, [tbl+idx*4]`
            // table load is emitted by GCC and Clang alike (both
            // -O2 x86-64 shapes), so a memory source does not count.
            "movslq" | "movsxd" => {
                if ops.len() == 2 && is_reg_like(&ops[1]) && !ops[1].contains('[') {
                    sign_ext = true;
                }
            }
            "cltq" | "cdqe" => sign_ext = true,
            "movzx" | "movzbl" | "movzwl" | "movzbq" | "movzwq" => zero_ext = true,
            "add" if ops.len() == 2 => {
                // Clang folds a non-zero minimum into `add r,-min`;
                // GCC uses `sub r,min` for the same range.
                if let Some(k) = parse_imm(&ops[1]) {
                    if k < 0 {
                        clang_adjusted = true;
                    }
                }
            }
            "sub" if ops.len() == 2 => {
                if let Some(k) = parse_imm(&ops[1]) {
                    if k > 0 {
                        sub_min = true;
                    }
                }
            }
            _ => {}
        }
    }
    if kind == TableEntryKind::Rva32ImageBase {
        return SwitchCompiler::Msvc;
    }
    if sign_ext {
        return SwitchCompiler::Gcc;
    }
    if clang_adjusted && b.min != 0 && !b.signed {
        return SwitchCompiler::Clang;
    }
    if zero_ext && kind == TableEntryKind::Rva32ImageBase {
        return SwitchCompiler::Msvc;
    }
    // Both compilers emit `sub r,min` for a ranged switch, so that
    // shape alone does not identify either; the database compiler
    // decides when it knows, and the sub-min shape is Clang only
    // as the unknown-database fallback (identify_switch_compiler).
    let bias = compiler_from_name(db);
    if bias != SwitchCompiler::Unknown {
        return bias;
    }
    if sub_min && b.min != 0 && !b.signed {
        return SwitchCompiler::Clang;
    }
    identify_switch_compiler(b, kind, db)
}

// ---------------------------------------------------------------------
// Whole-table resolution

fn slot_key(op: &str) -> String {
    strip_size_word(op.trim())
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// Constant values of registers in the window before `jmp_idx`:
/// `lea r, [rip+disp]` (via the decoder's `rip_target`, else
/// `addr + len + disp`), absolute `lea`, `mov r, imm`, `mov r, r2`
/// copies, `add/sub r, imm` on a known constant, a
/// `__x86.get_pc_thunk.*` call (return address in the thunk register,
/// followed in the caller by `add r, imm` for the GOT base) or an
/// inlined thunk `call …; pop r` (the popped return address),
/// constants spilled to / reloaded from a stack slot, and the ARM
/// table-base forms `adr r, target`, `movw`/`movt r, #imm16` pairs
/// and three-operand `add/sub r, pc-or-known, #imm` (Thumb PC is
/// `addr + 4`, the TBB/TBH context these constants feed).
fn reg_constants(insns: &[Instruction], upto: usize) -> HashMap<String, u64> {
    let mut map: HashMap<String, u64> = HashMap::new();
    let mut slots: HashMap<String, u64> = HashMap::new();
    for idx in 0..upto {
        let ins = &insns[idx];
        let m = mnemonic(ins);
        let ops = split_ops(&ins.operands);
        if ops.len() == 1 {
            match m.as_str() {
                "call" => {
                    if ops[0].contains("get_pc_thunk") {
                        let reg = match ops[0].rsplit('.').next().unwrap_or("") {
                            "bx" => "rbx",
                            "cx" => "rcx",
                            "dx" => "rdx",
                            _ => "rax",
                        };
                        map.insert(
                            reg.to_string(),
                            ins.addr.wrapping_add(ins.bytes.len() as u64),
                        );
                    }
                }
                "pop" => {
                    // Inlined get_pc_thunk: `call` pushes the address
                    // of the following `pop` onto the stack.
                    if idx > 0 && mnemonic(&insns[idx - 1]) == "call" {
                        map.insert(canon_reg(&ops[0]), ins.addr);
                    }
                }
                _ => {}
            }
            continue;
        }
        if ops.len() == 3
            && matches!(
                m.as_str(),
                "add" | "sub" | "adds" | "subs" | "addw" | "subw"
            )
        {
            // ARM three-operand adjust off a known constant or
            // `pc` (Thumb value `addr + 4`).
            let dst = canon_reg(&ops[0]);
            let base = if matches!(ops[1].trim(), "pc" | "r15") {
                Some(ins.addr.wrapping_add(4))
            } else {
                map.get(&canon_reg(&ops[1])).copied()
            };
            if let (Some(bv), Some(k)) = (base, parse_imm(&ops[2])) {
                let next = if matches!(m.as_str(), "sub" | "subs" | "subw") {
                    bv.wrapping_sub(k as u64)
                } else {
                    bv.wrapping_add(k as u64)
                };
                map.insert(dst, next);
            } else {
                map.remove(&dst);
            }
            continue;
        }
        if ops.len() != 2 {
            continue;
        }
        let dst = canon_reg(&ops[0]);
        match m.as_str() {
            "adr" => {
                // Thumb narrow `adr` carries the absolute target in
                // both `target` and the operand; prefer `target`.
                if let Some(t) = ins.target {
                    map.insert(dst, t);
                } else if let Some(v) = parse_uimm(&ops[1]) {
                    map.insert(dst, v);
                } else {
                    map.remove(&dst);
                }
            }
            "movw" => {
                if let Some(v) = parse_uimm(&ops[1]) {
                    map.insert(dst, v & 0xffff);
                } else {
                    map.remove(&dst);
                }
            }
            "movt" => {
                if let Some(v) = parse_uimm(&ops[1]) {
                    let lo = map.get(&dst).copied().unwrap_or(0) & 0xffff;
                    map.insert(dst, lo | ((v & 0xffff) << 16));
                } else {
                    map.remove(&dst);
                }
            }
            "lea" => {
                if let Some(mem) = parse_mem(&ops[1]) {
                    if mem.rip {
                        let target = ins.rip_target.unwrap_or_else(|| {
                            ins.addr
                                .wrapping_add(ins.bytes.len() as u64)
                                .wrapping_add(mem.disp as u64)
                        });
                        map.insert(dst, target);
                    } else if mem.base.is_none() && mem.index.is_none() {
                        map.insert(dst, mem.disp as u64);
                    } else if mem.index.is_none() {
                        if let Some(base) = &mem.base {
                            if let Some(&bv) = map.get(&canon_reg(base)) {
                                map.insert(dst, bv.wrapping_add(mem.disp as u64));
                            } else {
                                map.remove(&dst);
                            }
                        } else {
                            map.remove(&dst);
                        }
                    } else {
                        map.remove(&dst);
                    }
                }
            }
            "mov" | "movabs" => {
                if parse_mem(&ops[0]).is_some() {
                    // Spill of a known constant to a stack slot.
                    if let Some(&v) = map.get(&canon_reg(&ops[1])) {
                        slots.insert(slot_key(&ops[0]), v);
                    } else if let Some(v) = parse_uimm(&ops[1]) {
                        slots.insert(slot_key(&ops[0]), v);
                    }
                } else if let Some(mem) = parse_mem(&ops[1]) {
                    let _ = mem;
                    if let Some(&v) = slots.get(&slot_key(&ops[1])) {
                        map.insert(dst, v);
                    } else {
                        map.remove(&dst);
                    }
                } else if let Some(v) = parse_uimm(&ops[1]) {
                    map.insert(dst, v);
                } else if is_reg_like(&ops[1]) {
                    if let Some(&v) = map.get(&canon_reg(&ops[1])) {
                        map.insert(dst, v);
                    } else {
                        map.remove(&dst);
                    }
                } else {
                    map.remove(&dst);
                }
            }
            "add" | "sub" => {
                if let Some(k) = parse_imm(&ops[1]) {
                    if let Some(&cur) = map.get(&dst) {
                        let next = if m == "add" {
                            cur.wrapping_add(k as u64)
                        } else {
                            cur.wrapping_sub(k as u64)
                        };
                        map.insert(dst, next);
                    }
                } else if is_reg_like(&ops[0]) {
                    map.remove(&dst);
                }
            }
            _ => {
                if is_reg_like(&ops[0]) && parse_mem(&ops[0]).is_none() {
                    map.remove(&dst);
                }
            }
        }
    }
    map
}

/// Per-register index scale factors in the window: `lea r,[s*4]`
/// (GCC -O0 multiplies the index by the entry size into a register)
/// and `shl r,2` (32-bit -O0) both leave `r = index * factor`.
fn reg_scale_factors(insns: &[Instruction], upto: usize) -> HashMap<String, i64> {
    let mut map: HashMap<String, i64> = HashMap::new();
    for ins in &insns[..upto] {
        let m = mnemonic(ins);
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || !is_reg_like(&ops[0]) {
            continue;
        }
        let dst = canon_reg(&ops[0]);
        match m.as_str() {
            "lea" => {
                let scaled = parse_mem(&ops[1]).and_then(|mem| {
                    if mem.base.is_none() && mem.disp == 0 && mem.scale > 1 {
                        Some(mem.scale)
                    } else {
                        None
                    }
                });
                if let Some(s) = scaled {
                    map.insert(dst, s);
                } else {
                    map.remove(&dst);
                }
            }
            "shl" => {
                if let Some(k) = parse_imm(&ops[1]) {
                    if (0..31).contains(&k) {
                        map.insert(dst, 1i64 << k);
                    } else {
                        map.remove(&dst);
                    }
                } else {
                    map.remove(&dst);
                }
            }
            _ => {
                map.remove(&dst);
            }
        }
    }
    map
}

struct TableRef {
    table_ea: u64,
    /// Address the Rel32 entries are relative to. Usually the table
    /// base itself (x86-64 `lea tbl; movsxd r,[tbl+idx*4]; add r,tbl`),
    /// but 32-bit PIC adds the GOT base register instead
    /// (`mov r,[idx*4+got-disp]; add r,got`), so entries are
    /// GOT-relative while the bytes live at `got+disp`.
    rel_base: u64,
    scale: i64,
    sign_extended_load: bool,
}

/// Locate the table base and entry scale for the indirect jump at
/// `jmp_idx`, from its own memory operand or from the load feeding
/// a register jump (`movsxd rax, [tbl+idx*4]; add rax, tbl; jmp rax`).
fn find_table_ref(insns: &[Instruction], jmp_idx: usize) -> Option<TableRef> {
    let jmp = insns.get(jmp_idx)?;
    let jm = mnemonic(jmp);
    let start = jmp_idx.saturating_sub(SEARCH_WINDOW);
    let consts = reg_constants(&insns[start..jmp_idx], jmp_idx - start);

    // ARM table branch first: `tbb [pc, rm]` / `tbh [pc, rm, lsl #1]`
    // (the `src/isa/arm32.rs` Thumb spellings) and the register-base
    // forms `[rn, rm]`. The generic memory parsing below would read
    // the bracketed operand as a table at displacement 0, so this
    // must run before it. A `pc`/`r15` base is the inline table at
    // `addr + 4` (the Thumb PC value for TBB/TBH); any other base
    // must be a register constant from the whole preceding stream
    // (`adr`/`movw`+`movt`/`addw …, pc, …`), not just the window.
    if jm == "tbb" || jm == "tbh" {
        let inner = jmp
            .operands
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::trim)
            .unwrap_or(jmp.operands.trim());
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        let base = parts.first().copied().filter(|p| !p.is_empty())?;
        if parts.len() < 2 {
            return None;
        }
        let table_ea = if matches!(base, "pc" | "r15") {
            jmp.addr.wrapping_add(4)
        } else {
            let consts = reg_constants(insns, jmp_idx);
            consts.get(&canon_reg(base)).copied()?
        };
        return Some(TableRef {
            table_ea,
            rel_base: table_ea,
            scale: if jm == "tbh" { 2 } else { 1 },
            sign_extended_load: false,
        });
    }

    // Direct memory jump: `jmp [base + idx*scale + disp]`.
    let jops = split_ops(&jmp.operands);
    if let Some(op) = jops.first() {
        if let Some(mem) = parse_mem(op) {
            let table_ea = if mem.rip {
                jmp.rip_target.unwrap_or_else(|| {
                    jmp.addr
                        .wrapping_add(jmp.bytes.len() as u64)
                        .wrapping_add(mem.disp as u64)
                })
            } else if let Some(base) = &mem.base {
                consts
                    .get(&canon_reg(base))
                    .copied()?
                    .wrapping_add(mem.disp as u64)
            } else {
                mem.disp as u64
            };
            return Some(TableRef {
                table_ea,
                rel_base: table_ea,
                scale: mem.scale,
                sign_extended_load: false,
            });
        }
    }

    // Register jump fed by a load: scan backwards for the last load
    // into the jump register whose operand is a scaled memory read.
    let target_reg = jops.first().map(|o| canon_reg(o))?;
    for k in (start..jmp_idx).rev() {
        let ins = &insns[k];
        let m = mnemonic(ins);
        if !matches!(m.as_str(), "mov" | "movsxd" | "movslq" | "movzx" | "movsx") {
            continue;
        }
        let ops = split_ops(&ins.operands);
        if ops.len() != 2 || canon_reg(&ops[0]) != target_reg {
            continue;
        }
        let Some(mem) = parse_mem(&ops[1]) else {
            continue;
        };
        // Constants and scale factors in force at the load itself:
        // GCC -O0 overwrites the table-base register with the load
        // result, so the whole-window map no longer holds it. Scan
        // from the function start, not the bounds window: a nested
        // switch's dispatch can sit more than SEARCH_WINDOW
        // instructions past the PIC-base setup at function entry.
        let at_load = reg_constants(&insns[..k], k);
        let factors = reg_scale_factors(&insns[..k], k);
        let mut scale = mem.scale;
        let table_ea = if mem.rip {
            ins.rip_target.unwrap_or_else(|| {
                ins.addr
                    .wrapping_add(ins.bytes.len() as u64)
                    .wrapping_add(mem.disp as u64)
            })
        } else if let Some(base) = &mem.base {
            let base_c = canon_reg(base);
            let idx_c = mem.index.as_deref().map(canon_reg);
            // `mov eax,[tbl+idx*4]`-in-a-register forms (GCC -O0):
            // the entry size is the factor already multiplied into
            // one of the address registers, the other holds the
            // table base constant.
            let mut found: Option<u64> = None;
            if scale == 1 {
                if let Some(idx) = &idx_c {
                    if let Some(&f) = factors.get(idx) {
                        if f > 1 {
                            if let Some(&bv) = at_load.get(&base_c) {
                                scale = f;
                                found = Some(bv.wrapping_add(mem.disp as u64));
                            }
                        }
                    }
                }
                if found.is_none() {
                    if let Some(&f) = factors.get(&base_c) {
                        if f > 1 {
                            if let Some(idx) = &idx_c {
                                if let Some(&bv) = at_load.get(idx) {
                                    scale = f;
                                    found = Some(bv.wrapping_add(mem.disp as u64));
                                }
                            }
                        }
                    }
                }
            }
            match found {
                Some(v) => v,
                None => at_load.get(&base_c).copied()?.wrapping_add(mem.disp as u64),
            }
        } else {
            mem.disp as u64
        };
        // The loaded entry is made absolute by an `add r,base` before
        // the jump; that base is the Rel32 origin (the PIC/GOT base
        // on 32-bit, the table base itself on 64-bit).
        let mut rel_base = table_ea;
        for a in (k + 1)..jmp_idx {
            let ains = &insns[a];
            if mnemonic(ains) != "add" {
                continue;
            }
            let aops = split_ops(&ains.operands);
            if aops.len() == 2 && canon_reg(&aops[0]) == target_reg && is_reg_like(&aops[1]) {
                let at_add = reg_constants(&insns[..a], a);
                if let Some(&v) = at_add.get(&canon_reg(&aops[1])) {
                    rel_base = v;
                }
                break;
            }
        }
        return Some(TableRef {
            table_ea,
            rel_base,
            scale,
            sign_extended_load: matches!(m.as_str(), "movsxd" | "movslq" | "movsx"),
        });
    }
    None
}

fn image_base(db: &Database) -> u64 {
    db.segments.iter().map(|s| s.addr).min().unwrap_or(0)
}

/// Resolve the jump table behind the indirect jump at `jmp_idx`.
///
/// Combines [`find_bounds_check`] with the table base recovered from
/// the preceding `lea`/`mov` sequence, reads `count` entries, and
/// validates: `count <= 4096`, the table bytes are fully present,
/// and every entry (plus the default target, when the bounds check
/// names one) lies in an executable segment inside `func_range`.
/// Any doubt yields `None` — in particular vtable/call tables, whose
/// entries leave the function, never resolve.
pub fn resolve_jump_table(
    db: &Database,
    insns: &[Instruction],
    jmp_idx: usize,
    func_range: (u64, u64),
) -> Option<JumpTableInfo> {
    let (bounds, _scrutinee) = bounds_and_reg(insns, jmp_idx)?;
    if bounds.count == 0 || bounds.count > MAX_TABLE_ENTRIES {
        return None;
    }
    let tref = find_table_ref(insns, jmp_idx)?;
    let mut kind = TableEntryKind::from_scale(tref.scale)?;
    // Scale 4 is ambiguous between GCC/Clang relative offsets and
    // MSVC image-base RVAs: a sign-extended load, or a non-PE image,
    // is the relative form; a PE image (or an MSVC-identified
    // database) uses RVAs.
    if kind == TableEntryKind::Rel32ToTable
        && !tref.sign_extended_load
        && (db.format == "pe" || compiler_from_name(db) == SwitchCompiler::Msvc)
    {
        kind = TableEntryKind::Rva32ImageBase;
    }
    if kind == TableEntryKind::Rva32ImageBase && tref.sign_extended_load {
        kind = TableEntryKind::Rel32ToTable;
    }
    // TBB/TBH entries are relative to the Thumb PC value,
    // `addr + 4`, not the instruction address (see
    // `read_table_entries`' `pc` contract); other table kinds do
    // not use `pc` at all.
    let pc = if matches!(mnemonic(&insns[jmp_idx]).as_str(), "tbb" | "tbh") {
        insns[jmp_idx].addr.wrapping_add(4)
    } else {
        insns[jmp_idx].addr
    };
    let mut raw = read_table_entries(db, tref.table_ea, kind, bounds.count, image_base(db), pc)?;
    // Entries were decoded relative to the table base; rebase them
    // onto the addend the code actually adds (see TableRef::rel_base).
    if kind == TableEntryKind::Rel32ToTable && tref.rel_base != tref.table_ea {
        let adj = tref.rel_base.wrapping_sub(tref.table_ea);
        for v in &mut raw {
            *v = v.wrapping_add(adj);
        }
    }
    let in_func = |t: u64| {
        t >= func_range.0
            && t < func_range.1
            && db.segments.iter().any(|s| s.executable && s.contains(t))
    };
    if let Some(d) = bounds.default_target {
        if !in_func(d) {
            return None;
        }
    }
    if !raw.iter().all(|&t| in_func(t)) {
        return None;
    }
    let entries = switch_case_values(&bounds, &raw);
    if entries.len() != bounds.count as usize {
        return None;
    }
    Some(JumpTableInfo {
        table_ea: tref.table_ea,
        kind,
        compiler: compiler_from_insns(insns, jmp_idx, &bounds, kind, db),
        min_case: bounds.min,
        entries,
        default_target: bounds.default_target,
    })
}
