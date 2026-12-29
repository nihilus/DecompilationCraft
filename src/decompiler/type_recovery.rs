//! Dataflow-driven type evidence over the shared IR: signedness voting,
//! value-range type shrinking, struct/array/union-offset recovery, bounded
//! enum suggestions and pointer-to-aggregate propagation.
//!
//! These are type-recovery techniques ranked #3, #10 and #11 in
//! `docs/RETDEC_SNOWMAN.md` (§2.5 for the missing signedness axis, §8):
//! - RetDec `llvmir2hll/analysis/expr_types_analysis` votes
//!   signed/unsigned from `SExt`/`ZExt`, FP-conversion tags and signed
//!   comparisons; `bin2llvmir/simple_types` uses equivalence sets with
//!   `PRIORITY_LTI < PRIORITY_DEBUG`.
//! - revng `TypeShrinking` (`SCCPValueRanges`) narrows integers proven to
//!   stay inside a small value range.
//! - Snowman `TypeAnalyzer` (`offsets_`, `makeStructuralType`) records
//!   `(pointee, byte-offset) -> field type` and materialises struct types.
//!
//! Evidence is collected over both the structured `IrExpr` tree and the
//! `IrStmt::Raw` fallback that the x86 pattern lifter emits for most
//! instructions. Debug/LTI priors always win; conflicting votes resolve
//! to `Polarity::Unknown` rather than guessing.
//!
//! Extensions beyond plain offset grouping stay deliberately conservative:
//! - **Arrays** need uniform element type/stride and either a dynamic
//!   indexed access (`p->f[i]`) or at least three adjacent constant-index
//!   accesses; the count is the observed extent (or a bounded index range),
//!   never a guessed allocation size.
//! - **Unions** are reported only when two incompatible field types share
//!   an offset in mutually exclusive branches of the CFG. Same-width
//!   signedness disagreements are not union evidence.
//! - **Enums** are bounded suggestions returned by
//!   [`recover_enum_candidates`] (equality comparisons / switches against
//!   2..=16 small constants); they are not written into the database
//!   automatically because recovered values carry no symbolic names.
//! - **Pointer propagation** follows plain pointer copies so a local
//!   assigned a recovered aggregate address shares its member type.

use crate::decompilers::cfg::{build_cfg, dominators, find_loops};
use crate::ir::{BinOp, IrExpr, IrFunction, IrStmt, IrType, IrValue};
use crate::model::{Database, Function, InstrKind, LocalType, PseudoLine};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Evidence priority, mirroring RetDec `PRIORITY_LTI < PRIORITY_DEBUG`.
pub const PRIORITY_HEURISTIC: u8 = 0;
/// Signedness votes and value-range shrinking share the dataflow tier.
pub const PRIORITY_VOTE: u8 = 2;
pub const PRIORITY_DEBUG: u8 = 3;

/// Signedness polarity of an integer type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Polarity {
    Unknown,
    Signed,
    Unsigned,
}

impl Polarity {
    pub fn merge(self, other: Polarity) -> Polarity {
        if self == other {
            self
        } else if self == Polarity::Unknown {
            other
        } else if other == Polarity::Unknown {
            self
        } else {
            Polarity::Unknown
        }
    }

    pub fn from_type_text(text: &str) -> Polarity {
        let lower = text.to_ascii_lowercase();
        let unsigned = lower.contains("unsigned")
            || lower.contains("uint")
            || lower.contains("u8")
            || lower.contains("u16")
            || lower.contains("u32")
            || lower.contains("u64");
        let signed = lower.contains("signed")
            || lower.contains("int8")
            || lower.contains("int16")
            || lower.contains("int32")
            || lower.contains("int64");
        match (unsigned, signed) {
            (true, false) => Polarity::Unsigned,
            (false, true) => Polarity::Signed,
            _ => Polarity::Unknown,
        }
    }
}

/// Votes accumulated for one SSA value / variable name from semantic IR
/// evidence. A conflict leaves [`resolve`] at [`Polarity::Unknown`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignednessVotes {
    pub signed: u32,
    pub unsigned: u32,
}

impl SignednessVotes {
    pub fn vote_signed(&mut self) {
        self.signed += 1;
    }

    pub fn vote_unsigned(&mut self) {
        self.unsigned += 1;
    }

    pub fn resolve(&self) -> Polarity {
        match self.signed.cmp(&self.unsigned) {
            std::cmp::Ordering::Greater => Polarity::Signed,
            std::cmp::Ordering::Less => Polarity::Unsigned,
            std::cmp::Ordering::Equal => Polarity::Unknown,
        }
    }
}

/// Inclusive value range proven for one SSA value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueRange {
    pub min: i128,
    pub max: i128,
}

impl ValueRange {
    fn intersect(self, other: ValueRange) -> Option<ValueRange> {
        let min = self.min.max(other.min);
        let max = self.max.min(other.max);
        (min <= max).then_some(ValueRange { min, max })
    }

    fn union(self, other: ValueRange) -> ValueRange {
        ValueRange {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
        }
    }
}

/// One array member recovered from repeated strided accesses below a base.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrayMember {
    /// Byte offset of the first element from the base pointer.
    pub offset: usize,
    /// Byte stride between adjacent elements (the element width).
    pub stride: usize,
    /// Number of observed/bounded elements.
    pub count: usize,
    /// C element type (`int`, `long`, `unsigned char`, ...).
    pub elem_type: String,
}

/// One bounded enum suggestion: a variable compared or switched against a
/// small set of integer constants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumCandidate {
    /// Variable whose tested values were collected.
    pub var: String,
    /// Suggested enum type name (`e_<var>`).
    pub name: String,
    /// Distinct compared/switch values, ascending.
    pub values: Vec<i64>,
}

/// A materialised struct/union declaration recovered from offset accesses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructCandidate {
    /// Base variable / parameter name whose pointer accesses were grouped.
    pub base: String,
    /// Candidate type name (`s_<base>`, `u_<base>`, or the debug base type's name).
    pub name: String,
    /// Struct/union size in bytes (highest observed offset + field width).
    pub size: usize,
    /// `(type, field name, byte offset)` sorted by offset. Union variants
    /// share one offset with distinct names; array members carry a C array
    /// type (`int[4]`).
    pub fields: Vec<(String, String, usize)>,
    /// Number of distinct accessed offsets (or typed accesses + debug base).
    pub confidence: u32,
    /// True when overlapping offset accesses in mutually exclusive branches
    /// showed incompatible field types (variant union evidence).
    pub is_union: bool,
    /// Array members coalesced from strided/indexed evidence.
    pub arrays: Vec<ArrayMember>,
}

/// Collect signedness votes from semantic IR evidence.
///
/// - sign-extension: `Cast` to a signed `IrType`, `movsx`/`movsxd`/
///   `movs{b,w,l}{b,w,l,q}`/`cdqe`/`cwde`, `(__intN)` casts, `sar`, `idiv`,
///   explicit signed comparisons (`Lt`/`Le`/`Gt`/`Ge`, `jl`/`jle`/`jg`/
///   `jge`, `< 0`/`>= 0`), `cvtsi2sd` (signed FP conversion).
/// - zero-extension: `Cast` to an unsigned `IrType`, `movzx`/`movz*`,
///   `shr`, unsigned `div`, unsigned comparisons (`Ult`..`Uge`, `<u`..
///   `>=u`, `jb`/`jbe`/`ja`/`jae`, `cvtsi2ss`, `fild`), and `& mask`
///   bit-masking to a low-bit width.
pub fn collect_signedness_votes(ir: &IrFunction) -> BTreeMap<String, SignednessVotes> {
    let mut votes: BTreeMap<String, SignednessVotes> = BTreeMap::new();
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    vote_expr(&mut votes, &dst.as_expr());
                    vote_expr(&mut votes, &src.as_expr());
                    vote_text(&mut votes, &dst.text());
                    vote_text(&mut votes, &src.text());
                    if let Some(lhs) = plain_var(dst) {
                        vote_assignment_text(&mut votes, &lhs, &src.text());
                    }
                }
                IrStmt::Phi { dst, args } => {
                    for value in std::iter::once(dst).chain(args.iter()) {
                        vote_expr(&mut votes, &value.as_expr());
                        vote_text(&mut votes, &value.text());
                    }
                }
                IrStmt::Call { target, args, ret } => {
                    for value in std::iter::once(target).chain(args.iter()).chain(ret.iter()) {
                        vote_expr(&mut votes, &value.as_expr());
                        vote_text(&mut votes, &value.text());
                    }
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => vote_condition(&mut votes, cond),
                IrStmt::Switch { scrutinee, .. } => vote_text(&mut votes, scrutinee),
                IrStmt::Return(Some(value)) => {
                    vote_expr(&mut votes, &value.as_expr());
                    vote_text(&mut votes, &value.text());
                }
                IrStmt::Raw(text) => vote_raw(&mut votes, text),
                _ => {}
            }
        }
    }
    votes.retain(|_, v| v.signed > 0 || v.unsigned > 0);
    votes
}

fn vote_expr(votes: &mut BTreeMap<String, SignednessVotes>, expr: &IrExpr) {
    match expr {
        IrExpr::Val(v) => vote_text(votes, &v.text()),
        IrExpr::BinOp { op, lhs, rhs } => {
            match op {
                BinOp::AShr => vote_all_vars(votes, &expr_vars(lhs), Polarity::Signed),
                BinOp::Shr => vote_all_vars(votes, &expr_vars(lhs), Polarity::Unsigned),
                BinOp::Div | BinOp::Rem => {
                    let mut vars = expr_vars(lhs);
                    vars.extend(expr_vars(rhs));
                    vote_all_vars(votes, &vars, Polarity::Signed);
                }
                BinOp::Ult | BinOp::Ule | BinOp::Ugt | BinOp::Uge => {
                    let mut vars = expr_vars(lhs);
                    vars.extend(expr_vars(rhs));
                    vote_all_vars(votes, &vars, Polarity::Unsigned);
                }
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    let mut vars = expr_vars(lhs);
                    vars.extend(expr_vars(rhs));
                    vote_all_vars(votes, &vars, Polarity::Signed);
                }
                _ => {}
            }
            vote_expr(votes, lhs);
            vote_expr(votes, rhs);
        }
        IrExpr::UnOp { expr, .. } => vote_expr(votes, expr),
        IrExpr::Cast { ty, expr } => {
            let polarity = match ty {
                IrType::I8 | IrType::I16 | IrType::I32 | IrType::I64 => Polarity::Signed,
                IrType::U8 | IrType::U16 | IrType::U32 | IrType::U64 => Polarity::Unsigned,
                _ => Polarity::Unknown,
            };
            if polarity != Polarity::Unknown {
                vote_all_vars(votes, &expr_vars(expr), polarity);
            }
            vote_expr(votes, expr);
        }
        IrExpr::Select { cond, then, els } => {
            vote_expr(votes, cond);
            vote_expr(votes, then);
            vote_expr(votes, els);
        }
        IrExpr::Load { addr, .. } => vote_expr(votes, addr),
        IrExpr::Call { func, args } => {
            vote_expr(votes, func);
            for arg in args {
                vote_expr(votes, arg);
            }
        }
    }
}

/// Identifiers in an expression tree (casts and transparent ops included).
fn expr_vars(expr: &IrExpr) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    collect_expr_vars(expr, &mut out);
    out
}

fn collect_expr_vars(expr: &IrExpr, out: &mut BTreeSet<String>) {
    match expr {
        IrExpr::Val(v) => {
            for t in code_idents(&v.text()) {
                out.insert(t);
            }
        }
        IrExpr::BinOp { lhs, rhs, .. } => {
            collect_expr_vars(lhs, out);
            collect_expr_vars(rhs, out);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } | IrExpr::Load { addr: expr, .. } => {
            collect_expr_vars(expr, out);
        }
        IrExpr::Select { cond, then, els } => {
            collect_expr_vars(cond, out);
            collect_expr_vars(then, out);
            collect_expr_vars(els, out);
        }
        IrExpr::Call { func, args } => {
            collect_expr_vars(func, out);
            for arg in args {
                collect_expr_vars(arg, out);
            }
        }
    }
}

fn vote_all_vars(
    votes: &mut BTreeMap<String, SignednessVotes>,
    vars: &BTreeSet<String>,
    polarity: Polarity,
) {
    for var in vars {
        vote_var(votes, var, polarity);
    }
}

fn vote_var(votes: &mut BTreeMap<String, SignednessVotes>, var: &str, polarity: Polarity) {
    if var.is_empty() || !is_ident(var) || is_type_or_mnemonic(var) {
        return;
    }
    let entry = votes.entry(var.to_string()).or_default();
    match polarity {
        Polarity::Signed => entry.vote_signed(),
        Polarity::Unsigned => entry.vote_unsigned(),
        Polarity::Unknown => {}
    }
}

/// Vote on the operands of a condition, using the comparison's signedness
/// tag rather than every word in the line.
fn vote_condition(votes: &mut BTreeMap<String, SignednessVotes>, cond: &str) {
    let line = code_only(cond);
    let polarity = condition_polarity(&line);
    if polarity == Polarity::Unknown {
        vote_text(votes, &line);
        return;
    }
    for var in code_idents(&line) {
        vote_var(votes, &var, polarity);
    }
}

fn vote_raw(votes: &mut BTreeMap<String, SignednessVotes>, text: &str) {
    let line = code_only(text);
    if let Some((lhs, rhs)) = simple_assign(&line) {
        vote_assignment_text(votes, &lhs, &rhs);
        return;
    }
    if line.contains("if")
        || line.contains("goto")
        || line.contains("while")
        || line.contains("cmp ")
    {
        vote_condition(votes, &line);
        return;
    }
    vote_text(votes, &line);
}

fn vote_assignment_text(votes: &mut BTreeMap<String, SignednessVotes>, lhs: &str, rhs: &str) {
    let lower = rhs.to_ascii_lowercase();
    let mut ext = Polarity::Unknown;
    let toks: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    for tok in &toks {
        match *tok {
            "movsx" | "movsxd" | "movsbq" | "movswq" | "movslq" | "movsbl" | "movsbw"
            | "movswl" | "cdqe" | "cwde" | "cbw" | "cqo" | "cdq" | "sar" | "idiv" | "cvtsi2sd"
            | "fild" => {
                ext = ext.merge(Polarity::Signed);
            }
            "movzx" | "movzbq" | "movzwq" | "movzbl" | "movzbw" | "movzwl" | "shr" | "div"
            | "cvtsi2ss" => {
                ext = ext.merge(Polarity::Unsigned);
            }
            _ => {}
        }
    }
    // A cast in the RHS types both the source operand and the assigned value.
    let cast = cast_polarity(&lower);
    if cast != Polarity::Unknown {
        ext = ext.merge(cast);
    }
    if let Some(mask) = mask_literal(rhs) {
        if mask <= 0xFFFF_FFFF {
            ext = ext.merge(Polarity::Unsigned);
        }
    }
    if ext != Polarity::Unknown {
        vote_var(votes, lhs, ext);
        for var in code_idents(rhs) {
            if var != lhs {
                vote_var(votes, &var, ext);
            }
        }
    }
}

fn cast_polarity(text: &str) -> Polarity {
    let lower = text.to_ascii_lowercase();
    let toks: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    let unsigned_cast = toks
        .iter()
        .any(|t| matches!(*t, "unsigned" | "uint8" | "uint16" | "uint32" | "uint64"));
    let signed_cast = toks.iter().enumerate().any(|(i, t)| {
        let is_unsigned_int =
            *t == "__int8" || *t == "__int16" || *t == "__int32" || *t == "__int64";
        if is_unsigned_int && i > 0 && toks[i - 1] == "unsigned" {
            return false;
        }
        matches!(
            *t,
            "__int8"
                | "__int16"
                | "__int32"
                | "__int64"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
        )
    });
    match (unsigned_cast, signed_cast) {
        (true, false) => Polarity::Unsigned,
        (false, true) => Polarity::Signed,
        _ => Polarity::Unknown,
    }
}

fn condition_polarity(line: &str) -> Polarity {
    let lower = line.to_ascii_lowercase();
    let mut polarity = Polarity::Unknown;
    for tag in ["<u", "<=u", ">u", ">=u"] {
        if lower.contains(tag) {
            polarity = polarity.merge(Polarity::Unsigned);
        }
    }
    for tag in [
        "jl", "jle", "jg", "jge", "blt", "ble", "bgt", "bge", "bltz", "bgez",
    ] {
        if contains_token(&lower, tag) {
            polarity = polarity.merge(Polarity::Signed);
        }
    }
    for tag in [
        "jb", "jbe", "ja", "jae", "blo", "bls", "bhi", "bhs", "bltu", "bgeu",
    ] {
        if contains_token(&lower, tag) {
            polarity = polarity.merge(Polarity::Unsigned);
        }
    }
    // A sign test against zero is inherently signed.
    if lower.contains("< 0") || lower.contains(">= 0") || lower.contains("<= -1") {
        polarity = polarity.merge(Polarity::Signed);
    }
    polarity
}

fn vote_text(votes: &mut BTreeMap<String, SignednessVotes>, text: &str) {
    let lower = text.to_ascii_lowercase();
    let polarity = condition_polarity(&lower);
    let mut p = polarity;
    if cast_polarity(&lower) != Polarity::Unknown {
        p = p.merge(cast_polarity(&lower));
    }
    if p != Polarity::Unknown {
        for var in code_idents(&lower) {
            vote_var(votes, &var, p);
        }
    }
}

fn contains_token(text: &str, token: &str) -> bool {
    let bytes = text.as_bytes();
    let tbytes = token.as_bytes();
    let mut from = 0;
    while let Some(rel) = text[from..].find(token) {
        let at = from + rel;
        let before_ok = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        let after = at + tbytes.len();
        let after_ok = after >= bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        from = at + tbytes.len();
    }
    false
}

/// Propagate constant and branch-guard ranges over SSA assignments/phis.
///
/// Sources:
/// - an `Imm` assigned to a variable: `[n, n]`;
/// - a low-bit mask (`& 0xFF`, `& 0xFFFF`, `& 0xFFFFFFFF`) applied to a
///   value: `[0, mask]`;
/// - unsigned/signed branch guards: `x <=u 0x7F` (or `x >u 0x7F` on the
///   non-taken path) bounds `x` to `[0, 0x7F]`; `x <u N` bounds `[0, N-1]`;
///   `x >= 0` bounds the lower end to 0.
///
/// Ranges propagate through plain copies and are widened across phi args
/// (the union of incoming ranges), so a narrowed type is safe for all uses.
pub fn collect_value_ranges(ir: &IrFunction) -> BTreeMap<String, ValueRange> {
    let mut ranges: BTreeMap<String, ValueRange> = BTreeMap::new();
    let mut copies: Vec<(String, String)> = Vec::new();
    let mut phis: Vec<(String, Vec<String>)> = Vec::new();

    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    if let Some(d) = plain_var(dst) {
                        if let IrValue::Imm(n) = src {
                            record_range(
                                &mut ranges,
                                &d,
                                ValueRange {
                                    min: *n as i128,
                                    max: *n as i128,
                                },
                            );
                        }
                        if let Some(r) = expr_mask_range(&src.as_expr()) {
                            record_range(&mut ranges, &d, r);
                        }
                        if let Some(s) = plain_var(src) {
                            copies.push((d, s));
                        }
                    }
                    if let Some(r) = expr_mask_range(&src.as_expr()) {
                        for var in expr_vars(&src.as_expr()) {
                            record_range(&mut ranges, &var, r);
                        }
                    }
                }
                IrStmt::Store { src, .. } => {
                    if let Some(r) = expr_mask_range(&src.as_expr()) {
                        for var in expr_vars(&src.as_expr()) {
                            record_range(&mut ranges, &var, r);
                        }
                    }
                }
                IrStmt::Phi { dst, args } => {
                    let sources: Vec<String> = args.iter().filter_map(plain_var).collect();
                    if let Some(d) = plain_var(dst) {
                        phis.push((d, sources));
                    }
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => {
                    let line = code_only(cond);
                    if let Some((var, range)) = guard_range(&line) {
                        record_range(&mut ranges, &var, range);
                    }
                }
                IrStmt::Raw(line) => {
                    let line = code_only(line);
                    if let Some((lhs, rhs)) = simple_assign(&line) {
                        if let Some(n) = int_literal(rhs.trim()) {
                            record_range(
                                &mut ranges,
                                &lhs,
                                ValueRange {
                                    min: n as i128,
                                    max: n as i128,
                                },
                            );
                        }
                        if let Some(r) = text_mask_range(&rhs) {
                            record_range(&mut ranges, &lhs, r);
                            for var in code_idents(&rhs) {
                                record_range(&mut ranges, &var, r);
                            }
                        }
                        if let Some(src) = bare_ident(rhs.trim()) {
                            copies.push((lhs, src));
                        }
                    } else if line.contains("if") || line.contains("goto") {
                        if let Some((var, range)) = guard_range(&line) {
                            record_range(&mut ranges, &var, range);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for _ in 0..16 {
        let mut changed = false;
        for (dst, src) in &copies {
            if let Some(r) = ranges.get(src).copied() {
                changed |= record_range(&mut ranges, dst, r);
            }
            if let Some(r) = ranges.get(dst).copied() {
                changed |= record_range(&mut ranges, src, r);
            }
        }
        for (dst, args) in &phis {
            let all: Option<Vec<ValueRange>> =
                args.iter().map(|a| ranges.get(a).copied()).collect();
            if let Some(all) = all
                && let Some(first) = all.first().copied()
            {
                let union = all.into_iter().fold(first, ValueRange::union);
                changed |= record_range(&mut ranges, dst, union);
            }
        }
        if !changed {
            break;
        }
    }
    ranges
}

fn record_range(ranges: &mut BTreeMap<String, ValueRange>, var: &str, range: ValueRange) -> bool {
    if !is_ident(var) || is_type_or_mnemonic(var) {
        return false;
    }
    match ranges.get(var).copied() {
        Some(prev) => match prev.intersect(range) {
            Some(next) if next != prev => {
                ranges.insert(var.to_string(), next);
                true
            }
            Some(_) => false,
            None => false, // contradictory evidence: keep the earlier bound
        },
        None => {
            ranges.insert(var.to_string(), range);
            true
        }
    }
}

fn expr_mask_range(expr: &IrExpr) -> Option<ValueRange> {
    if let IrExpr::BinOp {
        op: BinOp::And,
        lhs,
        rhs,
    } = expr
    {
        let mask = expr_const_int(rhs).or_else(|| expr_const_int(lhs))?;
        return low_bit_mask(mask).map(|m| ValueRange { min: 0, max: m });
    }
    None
}

fn text_mask_range(text: &str) -> Option<ValueRange> {
    let lower = text.to_ascii_lowercase();
    let pos = lower.find('&')?;
    low_bit_mask(int_literal(lower[pos + 1..].trim())?).map(|m| ValueRange { min: 0, max: m })
}

fn mask_literal(text: &str) -> Option<i128> {
    let lower = text.to_ascii_lowercase();
    let pos = lower.find('&')?;
    int_literal(lower[pos + 1..].trim())
}

fn low_bit_mask(mask: i128) -> Option<i128> {
    if mask <= 0 {
        return None;
    }
    (mask & (mask + 1) == 0).then_some(mask)
}

/// A branch guard proving an upper or lower bound on a variable.
fn guard_range(line: &str) -> Option<(String, ValueRange)> {
    let lower = line.to_ascii_lowercase();
    // Comparison operator and its surrounding operands, e.g.
    // `v1 <=u 0x7F`, `0x7F >=u v1`, `v1 >u 0x7F`, `v1 >= 0`.
    let ops: &[(&str, bool)] = &[
        ("<=u", false),
        ("<u", false),
        (">=u", false),
        (">u", false),
        ("<=", false),
        ("<", false),
        (">=", false),
        (">", false),
        ("==", false),
    ];
    for (op, _) in ops {
        let Some(pos) = lower.find(op) else { continue };
        let left = lower[..pos].trim();
        let right = lower[pos + op.len()..].trim_start();
        let right = right
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == 'x'))
            .next()
            .unwrap_or("")
            .trim();
        let (var, bound, is_left_var) = if let Some(v) = bare_ident(left) {
            match int_literal(right) {
                Some(n) => (v, n, true),
                None => continue,
            }
        } else if let Some(v) = bare_ident(right) {
            match parse_tail_int(left) {
                Some(n) => (v, n, false),
                None => continue,
            }
        } else {
            continue;
        };
        let range = match (*op, is_left_var) {
            ("<=u", true) => ValueRange { min: 0, max: bound },
            ("<u", true) => ValueRange {
                min: 0,
                max: bound.saturating_sub(1),
            },
            (">u", true) => ValueRange { min: 0, max: bound }, // non-taken path
            (">=u", true) => ValueRange {
                min: 0,
                max: i128::MAX,
            },
            ("==", true) => ValueRange {
                min: bound,
                max: bound,
            },
            (">=u", false) => ValueRange { min: 0, max: bound },
            (">u", false) => ValueRange {
                min: 0,
                max: bound.saturating_sub(1),
            },
            ("<u", false) => ValueRange {
                min: bound + 1,
                max: i128::MAX,
            },
            ("<=", true) if bound >= 0 && unsigned_or_nonneg(&lower) => {
                ValueRange { min: 0, max: bound }
            }
            ("<", true) if bound > 0 => ValueRange {
                min: i128::MIN,
                max: bound - 1,
            },
            (">=", true) if bound == 0 => ValueRange {
                min: 0,
                max: i128::MAX,
            },
            _ => continue,
        };
        return Some((var, range));
    }
    None
}

fn unsigned_or_nonneg(line: &str) -> bool {
    line.contains("<u") || line.contains("<=u") || line.contains(">= 0")
}

/// Choose the smallest standard C integer type that safely fits `range`
/// and is strictly narrower than `ty`. Returns `None` for pointers,
/// debug-typed variables, or ranges that cannot justify narrowing.
pub fn shrink_type(ty: &str, range: Option<ValueRange>, polarity: Polarity) -> Option<String> {
    let range = range?;
    if ty.contains('*') || range.min == i128::MIN || range.max == i128::MAX {
        return None;
    }
    let current_rank = int_rank(ty)?;
    let candidate = if range.min >= 0 {
        match range.max {
            0..=0xFF => "unsigned char",
            0x100..=0xFFFF => "unsigned short",
            0x10000..=0xFFFF_FFFF => "unsigned int",
            _ => return None,
        }
    } else if polarity == Polarity::Signed {
        match (range.min, range.max) {
            (-128..=0, -128..=127) => "signed char",
            (-32768..=0, -32768..=32767) => "short",
            (-2147483648..=0, -2147483648..=2147483647) => "int",
            _ => return None,
        }
    } else {
        return None;
    };
    (int_rank(candidate)? < current_rank).then(|| candidate.to_string())
}

fn int_rank(ty: &str) -> Option<u8> {
    match ty.trim() {
        "signed char" | "unsigned char" | "char" | "__int8" | "unsigned __int8" => Some(1),
        "short" | "unsigned short" | "__int16" | "unsigned __int16" => Some(2),
        "int" | "unsigned int" | "__int32" | "unsigned __int32" => Some(3),
        "long" | "unsigned long" | "long long" | "unsigned long long" | "__int64"
        | "unsigned __int64" => Some(4),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct AccessSite {
    block: String,
    ty: String,
}

#[derive(Clone, Debug, Default)]
struct OffsetInfo {
    types: BTreeSet<String>,
    sites: Vec<AccessSite>,
}

#[derive(Clone, Debug)]
struct IndexedAccess {
    offset: i64,
    stride: usize,
    elem_type: Option<String>,
    const_index: Option<i64>,
    index_var: Option<String>,
}

#[derive(Default)]
struct AccessFacts {
    offsets: BTreeMap<String, BTreeMap<i64, OffsetInfo>>,
    typed_hits: BTreeMap<String, usize>,
    indexed: BTreeMap<String, Vec<IndexedAccess>>,
    copies: Vec<(String, String)>,
}

impl AccessFacts {
    fn record(&mut self, base: &str, off: i64, ty: Option<String>, typed: bool, block: &str) {
        let info = self
            .offsets
            .entry(base.to_string())
            .or_default()
            .entry(off)
            .or_default();
        if let Some(ty) = ty {
            info.types.insert(ty.clone());
            info.sites.push(AccessSite {
                block: block.to_string(),
                ty,
            });
        }
        if typed {
            *self.typed_hits.entry(base.to_string()).or_insert(0) += 1;
        }
    }

    fn record_indexed(&mut self, base: &str, hit: IndexedAccess) {
        self.indexed.entry(base.to_string()).or_default().push(hit);
    }

    fn remap_aliases(&mut self) {
        let aliases = resolve_copy_aliases(&self.copies);
        if aliases.is_empty() {
            return;
        }
        let map_base = |b: &str| aliases.get(b).cloned().unwrap_or_else(|| b.to_string());
        let old_offsets = std::mem::take(&mut self.offsets);
        for (base, by_off) in old_offsets {
            let root = map_base(&base);
            let dst = self.offsets.entry(root).or_default();
            for (off, info) in by_off {
                let slot = dst.entry(off).or_default();
                slot.types.extend(info.types);
                slot.sites.extend(info.sites);
            }
        }
        let old_typed = std::mem::take(&mut self.typed_hits);
        for (base, count) in old_typed {
            *self.typed_hits.entry(map_base(&base)).or_insert(0) += count;
        }
        let old_indexed = std::mem::take(&mut self.indexed);
        for (base, hits) in old_indexed {
            self.indexed
                .entry(map_base(&base))
                .or_default()
                .extend(hits);
        }
    }
}

fn resolve_copy_aliases(copies: &[(String, String)]) -> HashMap<String, String> {
    let mut edges: HashMap<String, Option<String>> = HashMap::new();
    for (dst, src) in copies {
        if dst == src || !is_ident(dst) || !is_ident(src) {
            continue;
        }
        match edges.get(dst) {
            Some(Some(prev)) if prev != src => {
                edges.insert(dst.clone(), None);
            }
            Some(None) => {}
            _ => {
                edges.insert(dst.clone(), Some(src.clone()));
            }
        }
    }
    let mut out = HashMap::new();
    for dst in edges.keys().cloned().collect::<Vec<_>>() {
        let mut cur = dst.clone();
        let mut seen = BTreeSet::new();
        while seen.insert(cur.clone()) {
            match edges.get(&cur) {
                Some(Some(next)) => cur = next.clone(),
                _ => break,
            }
        }
        if cur != dst {
            out.insert(dst, cur);
        }
    }
    out
}

fn alias_followers(copies: &[(String, String)]) -> HashMap<String, Vec<String>> {
    let aliases = resolve_copy_aliases(copies);
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for (dst, root) in aliases {
        out.entry(root).or_default().push(dst);
    }
    for names in out.values_mut() {
        names.sort();
        names.dedup();
    }
    out
}

struct Exclusivity {
    cfg: crate::decompilers::cfg::Cfg,
    idom: Vec<Option<usize>>,
    block_of: HashMap<String, usize>,
}

impl Exclusivity {
    fn new(ir: &IrFunction) -> Self {
        let cfg = build_cfg(ir);
        let idom = dominators(&cfg);
        let mut block_of = HashMap::new();
        for (idx, block) in cfg.blocks.iter().enumerate() {
            if !block.label.is_empty() {
                block_of.entry(block.label.clone()).or_insert(idx);
            }
        }
        Self {
            cfg,
            idom,
            block_of,
        }
    }

    fn dominated_by(&self, node: usize, anc: usize) -> bool {
        let mut cur = node;
        let limit = self.cfg.blocks.len().saturating_add(1);
        for _ in 0..limit {
            if cur == anc {
                return true;
            }
            match self.idom.get(cur).copied().flatten() {
                Some(parent) if parent != cur => cur = parent,
                _ => return false,
            }
        }
        false
    }

    fn exclusive(&self, a: &str, b: &str) -> bool {
        let (Some(&ia), Some(&ib)) = (self.block_of.get(a), self.block_of.get(b)) else {
            return false;
        };
        if ia == ib {
            return false;
        }
        for succs in &self.cfg.succs {
            if succs.len() < 2 {
                continue;
            }
            for (i, &s1) in succs.iter().enumerate() {
                for (j, &s2) in succs.iter().enumerate() {
                    if i == j || s1 == s2 {
                        continue;
                    }
                    if self.dominated_by(ia, s1) && self.dominated_by(ib, s2) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn types_incompatible(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    let pa = a.contains('*') || a.ends_with('&');
    let pb = b.contains('*') || b.ends_with('&');
    if pa != pb {
        return true;
    }
    if pa && pb {
        return false;
    }
    field_width_bytes(a) != field_width_bytes(b)
}

fn union_variants(info: &OffsetInfo, excl: &Exclusivity) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for i in 0..info.sites.len() {
        for j in (i + 1)..info.sites.len() {
            let a = &info.sites[i];
            let b = &info.sites[j];
            if a.ty == b.ty || !types_incompatible(&a.ty, &b.ty) {
                continue;
            }
            if excl.exclusive(&a.block, &b.block) {
                out.insert(a.ty.clone());
                out.insert(b.ty.clone());
            }
        }
    }
    out
}

fn is_frame_or_global(base: &str) -> bool {
    matches!(
        base.to_ascii_lowercase().as_str(),
        "rbp" | "rsp" | "ebp" | "esp" | "rip" | "eip" | "bp" | "sp"
    ) || base.starts_with("unk_")
}

pub(crate) fn field_width_bytes(ty: &str) -> usize {
    let t = ty.trim();
    if let Some((elem, count)) = parse_array_type(t) {
        return field_width_bytes(elem).saturating_mul(count);
    }
    if t.contains('*') || t.ends_with('&') {
        return 8;
    }
    match int_rank(t) {
        Some(1) => 1,
        Some(2) => 2,
        Some(3) => 4,
        Some(4) => 8,
        _ => 4,
    }
}

pub(crate) fn parse_array_type(ty: &str) -> Option<(&str, usize)> {
    let t = ty.trim();
    let open = t.rfind('[')?;
    let rest = t.get(open + 1..)?.trim_end();
    let count = rest.strip_suffix(']')?.trim().parse::<usize>().ok()?;
    if count == 0 {
        return None;
    }
    let elem = t[..open].trim();
    if elem.is_empty() {
        return None;
    }
    Some((elem, count))
}

fn size_type_for_width(width: usize) -> Option<String> {
    match width {
        1 => Some("unsigned char".to_string()),
        2 => Some("unsigned short".to_string()),
        4 => Some("int".to_string()),
        8 => Some("long".to_string()),
        _ => None,
    }
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.len() >= 2 && t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps = true;
            for (i, ch) in t.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 && i != t.len() - 1 {
                            wraps = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if wraps && depth == 0 {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

#[derive(Default)]
struct AddrTerms {
    offset: i64,
    unscaled: Vec<String>,
    scaled: Vec<(String, usize)>,
}

fn parse_addr_terms(text: &str) -> Option<AddrTerms> {
    let s = strip_outer_parens(text);
    if s.is_empty() {
        return None;
    }
    let mut terms: Vec<(i64, String)> = Vec::new();
    let mut cur = String::new();
    let mut sign = 1i64;
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' | '[' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(ch);
            }
            '+' | '-' if depth == 0 => {
                if !cur.trim().is_empty() {
                    terms.push((sign, cur.trim().to_string()));
                    cur.clear();
                    sign = if ch == '-' { -1 } else { 1 };
                } else if ch == '-' && terms.is_empty() {
                    sign = -1;
                } else {
                    cur.push(ch);
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        terms.push((sign, cur.trim().to_string()));
    }
    if terms.is_empty() {
        return None;
    }
    let mut out = AddrTerms::default();
    for (sign, term) in terms {
        let t = strip_outer_parens(term.trim());
        if t.is_empty() {
            continue;
        }
        if let Some(n) = int_literal(t) {
            out.offset += sign * n as i64;
            continue;
        }
        if let Some((left, right)) = t.split_once('*') {
            let l = strip_outer_parens(left.trim());
            let r = strip_outer_parens(right.trim());
            let (name, scale) = if let Some(n) = int_literal(r) {
                (bare_ident(l)?, n)
            } else if let Some(n) = int_literal(l) {
                (bare_ident(r)?, n)
            } else {
                return None;
            };
            if !(1..=64).contains(&scale) || sign < 0 {
                return None;
            }
            out.scaled.push((name, scale as usize));
            continue;
        }
        let name = bare_ident(t)?;
        if sign < 0 {
            return None;
        }
        out.unscaled.push(name);
    }
    Some(out)
}

struct AddrHit {
    base: String,
    offset: i64,
    stride: Option<usize>,
    index_var: Option<String>,
}

fn resolve_addr_terms(terms: AddrTerms, size_hint: Option<u8>) -> Option<AddrHit> {
    let mut unscaled = terms.unscaled.into_iter();
    let base = unscaled.next()?;
    let extra_unscaled: Vec<String> = unscaled.collect();
    if extra_unscaled.len() > 1 {
        return None;
    }
    let mut scaled = terms.scaled.into_iter();
    let scaled_first = scaled.next();
    if scaled.next().is_some() {
        return None;
    }
    let (stride, index_var) = if let Some((name, scale)) = scaled_first {
        if !extra_unscaled.is_empty() {
            return None;
        }
        (Some(scale), Some(name))
    } else if let Some(name) = extra_unscaled.into_iter().next() {
        let stride = size_hint
            .filter(|s| *s > 0)
            .map(|s| s as usize)
            .unwrap_or(1);
        (Some(stride), Some(name))
    } else {
        (None, None)
    };
    Some(AddrHit {
        base,
        offset: terms.offset,
        stride,
        index_var,
    })
}

fn resolve_index_terms(
    terms: AddrTerms,
    size_hint: Option<u8>,
) -> Option<(i64, usize, Option<String>)> {
    let mut scaled = terms.scaled.into_iter();
    let mut unscaled = terms.unscaled.into_iter();
    let s = scaled.next();
    let u = unscaled.next();
    if scaled.next().is_some() || unscaled.next().is_some() {
        return None;
    }
    match (s, u) {
        (Some((name, scale)), None) => Some((terms.offset, scale, Some(name))),
        (None, Some(name)) => {
            let stride = size_hint
                .filter(|s| *s > 0)
                .map(|s| s as usize)
                .unwrap_or(1);
            Some((terms.offset, stride, Some(name)))
        }
        _ => None,
    }
}

fn merge_addr_terms(dst: &mut AddrTerms, src: AddrTerms, sign: i64) -> bool {
    if sign < 0 && (!src.unscaled.is_empty() || !src.scaled.is_empty()) {
        return false;
    }
    dst.offset += sign * src.offset;
    dst.unscaled.extend(src.unscaled);
    dst.scaled.extend(src.scaled);
    true
}

fn expr_simple_var(expr: &IrExpr) -> Option<String> {
    match expr {
        IrExpr::Val(v) => expr_simple_value_var(v),
        IrExpr::Cast { expr, .. } => expr_simple_var(expr),
        _ => None,
    }
}

fn expr_simple_value_var(value: &IrValue) -> Option<String> {
    match value {
        IrValue::Reg(r) => Some(r.clone()),
        IrValue::Expr(s) | IrValue::Unknown(s) => bare_ident(strip_outer_parens(s.trim())),
        IrValue::Typed { inner, .. } => expr_simple_value_var(inner),
        IrValue::Tree(e) => expr_simple_var(e),
        _ => None,
    }
}

fn collect_struct_addr_terms(expr: &IrExpr, sign: i64, out: &mut AddrTerms) -> bool {
    match expr {
        IrExpr::Val(v) => match v {
            IrValue::Imm(n) => {
                out.offset += sign * *n as i64;
                true
            }
            IrValue::Reg(r) => {
                if sign < 0 {
                    return false;
                }
                out.unscaled.push(r.clone());
                true
            }
            IrValue::Typed { inner, .. } => collect_struct_value_terms(inner, sign, out),
            IrValue::Tree(e) => collect_struct_addr_terms(e, sign, out),
            IrValue::Expr(s) | IrValue::Unknown(s) => {
                let text = code_only(s);
                if let Some(n) = int_literal(text.trim()) {
                    out.offset += sign * n as i64;
                    true
                } else if let Some(terms) = parse_addr_terms(&text) {
                    merge_addr_terms(out, terms, sign)
                } else {
                    false
                }
            }
            _ => false,
        },
        IrExpr::Cast { expr, .. } => collect_struct_addr_terms(expr, sign, out),
        IrExpr::BinOp { op, lhs, rhs } => match op {
            BinOp::Add => {
                collect_struct_addr_terms(lhs, sign, out)
                    && collect_struct_addr_terms(rhs, sign, out)
            }
            BinOp::Sub => {
                collect_struct_addr_terms(lhs, sign, out)
                    && collect_struct_addr_terms(rhs, -sign, out)
            }
            BinOp::Mul => {
                let (n, other) = if let Some(n) = expr_const_int(lhs) {
                    (n, rhs.as_ref())
                } else if let Some(n) = expr_const_int(rhs) {
                    (n, lhs.as_ref())
                } else {
                    return false;
                };
                if !(1..=64).contains(&n) || sign < 0 {
                    return false;
                }
                let Some(name) = expr_simple_var(other) else {
                    return false;
                };
                out.scaled.push((name, n as usize));
                true
            }
            _ => false,
        },
        _ => false,
    }
}

fn collect_struct_value_terms(value: &IrValue, sign: i64, out: &mut AddrTerms) -> bool {
    match value {
        IrValue::Typed { inner, .. } => collect_struct_value_terms(inner, sign, out),
        IrValue::Tree(e) => collect_struct_addr_terms(e, sign, out),
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            if let Some(terms) = parse_addr_terms(&code_only(s)) {
                merge_addr_terms(out, terms, sign)
            } else {
                false
            }
        }
        _ => false,
    }
}

fn size_hint_of_text(text: &str) -> Option<u8> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("byte ptr")
        || lower.contains("__int8")
        || lower.contains("uint8")
        || lower.contains("int8")
        || lower.contains("char *")
        || lower.contains("char*")
    {
        Some(1)
    } else if lower.contains("word ptr")
        || lower.contains("__int16")
        || lower.contains("uint16")
        || lower.contains("int16")
        || lower.contains("short *")
        || lower.contains("short*")
    {
        Some(2)
    } else if lower.contains("dword ptr")
        || lower.contains("__int32")
        || lower.contains("uint32")
        || lower.contains("int32")
        || lower.contains("int *")
        || lower.contains("int*")
        || lower.contains("float *")
        || lower.contains("float*")
    {
        Some(4)
    } else if lower.contains("qword ptr")
        || lower.contains("__int64")
        || lower.contains("uint64")
        || lower.contains("int64")
        || lower.contains("long *")
        || lower.contains("long*")
        || lower.contains("double *")
        || lower.contains("double*")
    {
        Some(8)
    } else {
        None
    }
}

fn matching_close(text: &str, open: usize, open_ch: char, close_ch: char) -> Option<usize> {
    let mut depth = 0i32;
    for (rel, ch) in text[open..].char_indices() {
        if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(open + rel);
            }
        }
    }
    None
}

fn trailing_ident(text: &str) -> Option<String> {
    let t = text.trim_end();
    let mut start = t.len();
    for (idx, ch) in t.char_indices().rev() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            start = idx;
        } else {
            break;
        }
    }
    if start >= t.len() {
        return None;
    }
    bare_ident(&t[start..])
}

struct TextAddr {
    base: String,
    offset: i64,
    stride: Option<usize>,
    index_var: Option<String>,
    size: Option<u8>,
}

fn parse_text_access_full(text: &str) -> Option<TextAddr> {
    let raw = code_only(text);
    let lower = raw.to_ascii_lowercase();
    let size = size_hint_of_text(&lower);
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (open, _) in lower.match_indices('(') {
        if let Some(close) = matching_close(&lower, open, '(', ')') {
            groups.push((open, close));
        }
    }
    for &(open, close) in groups.iter().rev() {
        let inner = lower[open + 1..close].trim();
        if inner.is_empty() {
            continue;
        }
        if let Some(terms) = parse_addr_terms(inner) {
            if let Some(hit) = resolve_addr_terms(terms, size) {
                return Some(TextAddr {
                    base: hit.base,
                    offset: hit.offset,
                    stride: hit.stride,
                    index_var: hit.index_var,
                    size,
                });
            }
        }
    }
    if let Some(open) = lower.find('[') {
        if let Some(close) = matching_close(&lower, open, '[', ']') {
            let prefix = lower[..open].trim_end();
            if !prefix.ends_with("->") && !prefix.contains('.') {
                if let Some(base) = trailing_ident(prefix) {
                    let before = &prefix[..prefix.len().saturating_sub(base.len())];
                    let before = before.trim_end();
                    if !before.ends_with("->") && !before.ends_with('.') {
                        let inner = lower[open + 1..close].trim();
                        if let Some(n) = int_literal(inner) {
                            return Some(TextAddr {
                                base,
                                offset: n as i64,
                                stride: None,
                                index_var: None,
                                size,
                            });
                        }
                        if let Some(terms) = parse_addr_terms(inner) {
                            if let Some((offset, stride, index_var)) =
                                resolve_index_terms(terms, size)
                            {
                                return Some(TextAddr {
                                    base,
                                    offset,
                                    stride: Some(stride),
                                    index_var,
                                    size,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    let trimmed = lower.trim();
    if let Some(clean) = trimmed.strip_prefix('*') {
        let clean = strip_outer_parens(clean.trim());
        if let Some(base) = bare_ident(clean) {
            return Some(TextAddr {
                base,
                offset: 0,
                stride: None,
                index_var: None,
                size,
            });
        }
    }
    None
}

fn looks_like_cast(inner: &str) -> bool {
    let t = inner.trim();
    if t.is_empty()
        || t.contains('+')
        || t.contains('-')
        || t.contains("->")
        || t.contains('[')
        || t.contains(']')
    {
        return false;
    }
    if t.ends_with('*') {
        return true;
    }
    t.split_whitespace().all(|w| {
        matches!(
            w.to_ascii_lowercase().as_str(),
            "unsigned"
                | "signed"
                | "char"
                | "short"
                | "int"
                | "long"
                | "void"
                | "float"
                | "double"
                | "bool"
                | "__int8"
                | "__int16"
                | "__int32"
                | "__int64"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
        )
    })
}

fn record_text_access(facts: &mut AccessFacts, access: &TextAddr, block: &str) {
    let stride_ty = access.stride.and_then(size_type_for_width);
    let ty = access.size.and_then(size_field_type).or(stride_ty.clone());
    facts.record(
        &access.base,
        access.offset,
        ty.clone(),
        access.size.is_some(),
        block,
    );
    if let Some(stride) = access.stride {
        let elem_ty = ty
            .filter(|t| field_width_bytes(t) == stride)
            .or_else(|| size_type_for_width(stride))
            .unwrap_or_else(|| "int".to_string());
        facts.record_indexed(
            &access.base,
            IndexedAccess {
                offset: access.offset,
                stride,
                elem_type: Some(elem_ty),
                const_index: None,
                index_var: access.index_var.clone(),
            },
        );
    }
}

fn scan_field_placeholders(facts: &mut AccessFacts, line: &str, block: &str) {
    const MARK: &str = "->field_";
    let mut from = 0usize;
    while let Some(rel) = line[from..].find(MARK) {
        let at = from + rel;
        let mut start = at;
        for (idx, ch) in line[..at].char_indices().rev() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                start = idx;
            } else {
                break;
            }
        }
        let base_text = &line[start..at];
        let rest = &line[at + MARK.len()..];
        let digits_len = rest
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .map(char::len_utf8)
            .sum::<usize>();
        if digits_len > 0 {
            if let (Some(base), Ok(off)) =
                (bare_ident(base_text), rest[..digits_len].parse::<i64>())
            {
                facts.record(&base, off, size_type_for_width(4), true, block);
                let after = &rest[digits_len..];
                if let Some(bracket_rel) = after.find('[') {
                    if after[..bracket_rel].trim().is_empty() {
                        let bracket = &after[bracket_rel..];
                        if let Some(close) = matching_close(bracket, 0, '[', ']') {
                            let inner = bracket[1..close].trim();
                            if let Some(k) = int_literal(inner) {
                                facts.record_indexed(
                                    &base,
                                    IndexedAccess {
                                        offset: off,
                                        stride: 4,
                                        elem_type: size_type_for_width(4),
                                        const_index: Some(k as i64),
                                        index_var: None,
                                    },
                                );
                            } else if let Some(terms) = parse_addr_terms(inner) {
                                if let Some((extra, stride, var)) =
                                    resolve_index_terms(terms, Some(4))
                                {
                                    facts.record_indexed(
                                        &base,
                                        IndexedAccess {
                                            offset: off + extra,
                                            stride,
                                            elem_type: size_type_for_width(4),
                                            const_index: None,
                                            index_var: var,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            from = at + MARK.len() + digits_len;
        } else {
            from = at + MARK.len();
        }
    }
}

fn scan_text_memory_groups(facts: &mut AccessFacts, line: &str, block: &str) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'*' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                if let Some(close1) = matching_close(line, j, '(', ')') {
                    let inner1 = &line[j + 1..close1];
                    let parsed = if looks_like_cast(inner1) {
                        let mut k = close1 + 1;
                        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < bytes.len() && bytes[k] == b'(' {
                            matching_close(line, k, '(', ')')
                                .and_then(|close2| Some((inner1, &line[k + 1..close2])))
                        } else {
                            None
                        }
                    } else {
                        Some(("", inner1))
                    };
                    if let Some((cast_text, addr_text)) = parsed {
                        let size = size_hint_of_text(&cast_text.to_ascii_lowercase());
                        let addr_lower = addr_text.to_ascii_lowercase();
                        if let Some(terms) = parse_addr_terms(&addr_lower) {
                            if let Some(hit) = resolve_addr_terms(terms, size) {
                                let bucket = size.and_then(size_field_type);
                                let access = TextAddr {
                                    base: hit.base,
                                    offset: hit.offset,
                                    stride: hit.stride,
                                    index_var: hit.index_var,
                                    size,
                                };
                                if bucket.is_some() || access.stride.is_some() {
                                    record_text_access(facts, &access, block);
                                }
                            }
                        }
                    }
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
                && (i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && !matches!(bytes[i - 1], b')' | b']')))
            {
                // Bare deref `*base` (offset 0); skip `a*b` multiplication.
                let rest = &line[i + 1..];
                let len = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .map(char::len_utf8)
                    .sum::<usize>();
                if let Some(base) = bare_ident(&rest[..len]) {
                    let size = size_hint_of_text(&line[..i].to_ascii_lowercase())
                        .or_else(|| size_hint_of_text(&line.to_ascii_lowercase()));
                    let ty = size
                        .and_then(size_field_type)
                        .or_else(|| Some("int".to_string()));
                    facts.record(&base, 0, ty, size.is_some(), block);
                }
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            let prefix = line[..i].trim_end();
            if let Some(base) = trailing_ident(prefix) {
                let before = &prefix[..prefix.len().saturating_sub(base.len())];
                let before = before.trim_end();
                if !before.ends_with("->") && !before.ends_with('.') {
                    if let Some(close) = matching_close(line, i, '[', ']') {
                        let inner = line[i + 1..close].trim().to_ascii_lowercase();
                        let size = size_hint_of_text(&line[..i].to_ascii_lowercase());
                        if let Some(n) = int_literal(&inner) {
                            facts.record(
                                &base,
                                n as i64,
                                size.and_then(size_field_type),
                                size.is_some(),
                                block,
                            );
                        } else if let Some(terms) = parse_addr_terms(&inner) {
                            if let Some((offset, stride, index_var)) =
                                resolve_index_terms(terms, size)
                            {
                                let access = TextAddr {
                                    base,
                                    offset,
                                    stride: Some(stride),
                                    index_var,
                                    size,
                                };
                                record_text_access(facts, &access, block);
                            }
                        }
                    }
                }
            }
            i += 1;
            continue;
        }
        i += 1;
    }
}

fn collect_text_expression(facts: &mut AccessFacts, text: &str, block: &str) {
    let text = code_only(text);
    if let Some(access) = parse_text_access_full(&text) {
        record_text_access(facts, &access, block);
    }
    scan_text_memory_groups(facts, &text, block);
}

/// Collect `(base pointer, byte offset) -> accessed field types` and
/// materialise struct/union/array candidates.
///
/// A candidate needs at least two distinct offset accesses (or one typed
/// access plus a known debug base type, or solid union/array evidence).
/// Bases incremented by a constant stride inside a loop remain excluded as
/// array walks rather than struct offsets. Plain pointer copies are folded
/// into the source base, and overlapping incompatible accesses in mutually
/// exclusive CFG branches are reported as union variants.
pub fn recover_struct_candidates(
    ir: &IrFunction,
    inferred_types: &HashMap<String, String>,
    debug_base_types: &HashMap<String, String>,
    local_types: &[LocalType],
) -> Vec<StructCandidate> {
    let strides = loop_stride_bases(ir);
    let mut facts = collect_access_facts(ir);
    facts.remap_aliases();
    let ranges = collect_value_ranges(ir);
    let excl = Exclusivity::new(ir);
    let AccessFacts {
        offsets,
        typed_hits,
        indexed,
        ..
    } = facts;

    let mut out = Vec::new();
    for (base, by_off) in offsets {
        if strides.contains(&base) {
            continue;
        }
        let is_pointer = inferred_types.get(&base).is_some_and(|t| t.contains('*'))
            || debug_base_types.get(&base).is_some_and(|t| t.contains('*'))
            || (!debug_base_types.contains_key(&base) && !is_frame_or_global(&base));
        if !is_pointer {
            continue;
        }
        let debug_name = debug_base_types
            .get(&base)
            .and_then(|t| debug_local_type_name(local_types, t));
        let typed = typed_hits.get(&base).copied().unwrap_or(0);
        let confidence = by_off.len() as u32;

        let mut variants_by_off: BTreeMap<i64, BTreeSet<String>> = BTreeMap::new();
        for (off, info) in &by_off {
            let variants = union_variants(info, &excl);
            if !variants.is_empty() {
                variants_by_off.insert(*off, variants);
            }
        }
        let union_offsets: BTreeSet<i64> = variants_by_off.keys().copied().collect();
        let is_union = !variants_by_off.is_empty();
        let indexed_hits = indexed.get(&base).map(Vec::as_slice).unwrap_or(&[]);
        let (arrays, consumed) = detect_arrays(&by_off, indexed_hits, &union_offsets, &ranges);
        if confidence < 2 && arrays.is_empty() && !is_union && !(typed > 0 && debug_name.is_some())
        {
            continue;
        }
        let name = debug_name.clone().unwrap_or_else(|| {
            if is_union {
                format!("u_{base}")
            } else {
                format!("s_{base}")
            }
        });
        let mut fields = Vec::new();
        let mut size = 0usize;
        for (off, info) in &by_off {
            if *off < 0 || *off > 0x100 || consumed.contains(off) {
                continue;
            }
            if let Some(variants) = variants_by_off.get(off) {
                let mut sorted: Vec<&String> = variants.iter().collect();
                sorted.sort_by_key(|t| (int_rank(t).unwrap_or(0), (*t).clone()));
                for (vi, ty) in sorted.iter().enumerate() {
                    let field_name = if vi == 0 {
                        format!("field_{off}")
                    } else {
                        format!("field_{off}_alt{vi}")
                    };
                    size = size.max(*off as usize + field_width_bytes(ty));
                    fields.push(((*ty).clone(), field_name, *off as usize));
                }
            } else {
                let Some(ty) = pick_field_type(&info.types) else {
                    continue;
                };
                size = size.max(*off as usize + field_width_bytes(&ty));
                fields.push((ty, format!("field_{off}"), *off as usize));
            }
        }
        for arr in &arrays {
            let ty = format!("{}[{}]", arr.elem_type, arr.count);
            size = size.max(arr.offset + arr.stride * arr.count);
            fields.push((ty, format!("field_{}", arr.offset), arr.offset));
        }
        fields.sort_by_key(|f| (f.2, f.1.clone()));
        if fields.len() < 2 && debug_name.is_none() && arrays.is_empty() {
            continue;
        }
        out.push(StructCandidate {
            base,
            name,
            size,
            fields,
            confidence,
            is_union,
            arrays,
        });
    }
    out
}

fn detect_arrays(
    by_off: &BTreeMap<i64, OffsetInfo>,
    indexed: &[IndexedAccess],
    union_offsets: &BTreeSet<i64>,
    ranges: &BTreeMap<String, ValueRange>,
) -> (Vec<ArrayMember>, BTreeSet<i64>) {
    let mut out: Vec<ArrayMember> = Vec::new();
    let mut consumed: BTreeSet<i64> = BTreeSet::new();
    let field_ty = |off: &i64| -> Option<String> {
        if *off < 0 || *off > 0x100 || union_offsets.contains(off) {
            return None;
        }
        pick_field_type(&by_off.get(off)?.types)
    };

    let mut by_start: BTreeMap<i64, Vec<&IndexedAccess>> = BTreeMap::new();
    for hit in indexed {
        if hit.offset < 0 || hit.offset > 0x100 {
            continue;
        }
        by_start.entry(hit.offset).or_default().push(hit);
    }
    for (start, hits) in &by_start {
        if union_offsets.contains(start) {
            continue;
        }
        let Some(&first) = hits.first() else {
            continue;
        };
        let stride = first.stride;
        if stride == 0 || hits.iter().any(|h| h.stride != stride) {
            continue;
        }
        let elem_type = hits
            .iter()
            .find_map(|h| {
                h.elem_type
                    .clone()
                    .filter(|t| field_width_bytes(t) == stride)
            })
            .or_else(|| field_ty(start).filter(|t| field_width_bytes(t) == stride))
            .or_else(|| size_type_for_width(stride));
        let Some(elem_type) = elem_type else {
            continue;
        };
        let mut count = 1usize;
        let mut run_offsets = vec![*start];
        let mut next = *start + stride as i64;
        while next >= 0 && next <= 0x100 {
            match field_ty(&next) {
                Some(t) if t == elem_type => {
                    count += 1;
                    run_offsets.push(next);
                    next += stride as i64;
                }
                _ => break,
            }
        }
        let mut max_const_idx: Option<i64> = None;
        for h in hits {
            if let Some(k) = h.const_index {
                if k >= 0 {
                    max_const_idx = Some(max_const_idx.map_or(k, |m| m.max(k)));
                }
            }
        }
        let mut range_count: Option<usize> = None;
        if let Some(var) = hits.iter().find_map(|h| h.index_var.clone()) {
            if let Some(r) = ranges.get(&var) {
                if r.min >= 0 && r.max >= 1 && r.max <= 0x1000 {
                    range_count = Some((r.max as usize) + 1);
                }
            }
        }
        if let Some(k) = max_const_idx {
            let n = (k as usize).saturating_add(1);
            if n >= count {
                count = n;
            }
        } else if let Some(n) = range_count {
            if n > count {
                count = n;
            }
        }
        if count < 2 || run_offsets.iter().any(|o| consumed.contains(o)) {
            continue;
        }
        out.push(ArrayMember {
            offset: *start as usize,
            stride,
            count,
            elem_type,
        });
        for o in run_offsets {
            consumed.insert(o);
        }
    }

    let sorted: Vec<i64> = by_off
        .keys()
        .copied()
        .filter(|o| *o >= 0 && *o <= 0x100 && !union_offsets.contains(o))
        .collect();
    let mut i = 0usize;
    while i < sorted.len() {
        let off = sorted[i];
        if consumed.contains(&off) {
            i += 1;
            continue;
        }
        let Some(ty) = field_ty(&off) else {
            i += 1;
            continue;
        };
        let stride = field_width_bytes(&ty);
        if stride == 0 {
            i += 1;
            continue;
        }
        let covered = out
            .iter()
            .any(|a| off as usize >= a.offset && (off as usize) < a.offset + a.stride * a.count);
        if covered {
            i += 1;
            continue;
        }
        let mut run = vec![off];
        let mut next = off + stride as i64;
        while let Some(pos) = sorted.iter().position(|o| *o == next) {
            let n_off = sorted[pos];
            if consumed.contains(&n_off) {
                break;
            }
            if field_ty(&n_off).as_deref() != Some(ty.as_str()) {
                break;
            }
            run.push(n_off);
            next += stride as i64;
        }
        if run.len() >= 3 {
            out.push(ArrayMember {
                offset: off as usize,
                stride,
                count: run.len(),
                elem_type: ty,
            });
            for o in run {
                consumed.insert(o);
            }
        }
        i += 1;
    }
    out.sort_by_key(|a| a.offset);
    (out, consumed)
}

fn debug_local_type_name(local_types: &[LocalType], type_text: &str) -> Option<String> {
    let mut s = type_text
        .trim()
        .trim_end_matches(|c| c == '*' || c == '&')
        .trim();
    for kw in [
        "const", "volatile", "restrict", "struct", "class", "union", "enum",
    ] {
        s = s.strip_prefix(kw).unwrap_or(s).trim_start();
    }
    if s.is_empty() {
        return None;
    }
    local_types
        .iter()
        .find(|t| t.name == s || t.name.rsplit("::").next() == Some(s))
        .map(|t| t.name.clone())
}

fn pick_field_type(tys: &BTreeSet<String>) -> Option<String> {
    tys.iter()
        .max_by_key(|t| (int_rank(t).unwrap_or(0), t.len()))
        .cloned()
}

fn collect_copy_pairs(ir: &IrFunction) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    if let (Some(d), Some(s)) = (plain_var(dst), plain_var(src)) {
                        if d != s {
                            out.push((d, s));
                        }
                    }
                }
                IrStmt::Raw(line) => {
                    let line = code_only(line);
                    if let Some((lhs, rhs)) = simple_assign(&line) {
                        if let Some(src) = bare_ident(strip_outer_parens(rhs.trim())) {
                            if lhs != src {
                                out.push((lhs, src));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn collect_access_facts(ir: &IrFunction) -> AccessFacts {
    let mut facts = AccessFacts {
        copies: collect_copy_pairs(ir),
        ..AccessFacts::default()
    };
    for (block_idx, block) in ir.blocks.iter().enumerate() {
        let block_name = if block.name.is_empty() {
            format!("bb{block_idx}")
        } else {
            block.name.clone()
        };
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    collect_expr_access(
                        &mut facts,
                        &src.as_expr(),
                        Some(&dst.as_expr()),
                        &block_name,
                    );
                    collect_expr_access(&mut facts, &dst.as_expr(), None, &block_name);
                }
                IrStmt::Store { dst, src } => {
                    collect_expr_access(
                        &mut facts,
                        &dst.as_expr(),
                        Some(&src.as_expr()),
                        &block_name,
                    );
                }
                IrStmt::Raw(line) => {
                    let line = code_only(line);
                    collect_text_access(&mut facts, &line, &block_name);
                }
                _ => {}
            }
        }
    }
    facts
}

fn collect_expr_access(
    facts: &mut AccessFacts,
    expr: &IrExpr,
    value_hint: Option<&IrExpr>,
    block: &str,
) {
    match expr {
        IrExpr::Load { addr, ty } => {
            let size = (*ty != IrType::Unknown).then(|| ty.bytes());
            let ty_text = (*ty != IrType::Unknown).then(|| ty_field_type(*ty));
            if let Some((base, off)) = addr_base_offset(addr) {
                let field_ty = ty_text.clone().unwrap_or_else(|| "int".to_string());
                facts.record(&base, off, Some(field_ty), *ty != IrType::Unknown, block);
            }
            let mut terms = AddrTerms::default();
            if collect_struct_addr_terms(addr, 1, &mut terms) {
                if let Some(hit) = resolve_addr_terms(terms, size) {
                    if let Some(stride) = hit.stride {
                        let elem_ty = ty_text
                            .clone()
                            .filter(|t| field_width_bytes(t) == stride)
                            .or_else(|| size_type_for_width(stride))
                            .unwrap_or_else(|| "int".to_string());
                        facts.record(
                            &hit.base,
                            hit.offset,
                            Some(elem_ty.clone()),
                            *ty != IrType::Unknown,
                            block,
                        );
                        facts.record_indexed(
                            &hit.base,
                            IndexedAccess {
                                offset: hit.offset,
                                stride,
                                elem_type: Some(elem_ty),
                                const_index: None,
                                index_var: hit.index_var,
                            },
                        );
                    } else if addr_base_offset(addr).is_none() {
                        facts.record(
                            &hit.base,
                            hit.offset,
                            ty_text.clone(),
                            *ty != IrType::Unknown,
                            block,
                        );
                    }
                }
            }
            collect_expr_access(facts, addr, None, block);
        }
        IrExpr::Val(v) => collect_value_access(facts, v, value_hint, block),
        IrExpr::Cast { expr, .. } | IrExpr::UnOp { expr, .. } => {
            collect_expr_access(facts, expr, value_hint, block);
        }
        IrExpr::BinOp { lhs, rhs, .. } => {
            collect_expr_access(facts, lhs, None, block);
            collect_expr_access(facts, rhs, None, block);
        }
        IrExpr::Select { cond, then, els } => {
            collect_expr_access(facts, cond, None, block);
            collect_expr_access(facts, then, None, block);
            collect_expr_access(facts, els, None, block);
        }
        IrExpr::Call { func, args } => {
            collect_expr_access(facts, func, None, block);
            for arg in args {
                collect_expr_access(facts, arg, None, block);
            }
        }
    }
}

fn collect_value_access(
    facts: &mut AccessFacts,
    value: &IrValue,
    value_hint: Option<&IrExpr>,
    block: &str,
) {
    let hint_ty = value_hint.and_then(|e| match e {
        IrExpr::Val(IrValue::Typed { ty, .. }) => Some(*ty),
        IrExpr::Cast { ty, .. } => Some(*ty),
        _ => None,
    });
    match value {
        IrValue::Mem {
            base: Some(base),
            offset,
            size,
        } => {
            if let Some(b) = plain_var(base) {
                let ty = hint_ty
                    .filter(|t| t.bytes() == *size)
                    .map(ty_field_type)
                    .or_else(|| size_field_type(*size));
                facts.record(&b, *offset, ty, true, block);
            }
            collect_value_access(facts, base, None, block);
        }
        IrValue::Tree(e) => collect_expr_access(facts, e, value_hint, block),
        IrValue::Typed { ty, inner } => {
            let v = IrValue::Tree(Box::new(IrExpr::Cast {
                ty: *ty,
                expr: Box::new(inner.as_expr()),
            }));
            collect_value_access(facts, &v, value_hint, block);
        }
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            let text = code_only(s);
            if let Some(access) = parse_text_access_full(&text) {
                let ty = hint_ty
                    .filter(|t| access.size.is_none_or(|sz| t.bytes() == sz))
                    .map(ty_field_type)
                    .or_else(|| access.size.and_then(size_field_type))
                    .or_else(|| access.stride.and_then(size_type_for_width));
                facts.record(
                    &access.base,
                    access.offset,
                    ty.clone(),
                    access.size.is_some(),
                    block,
                );
                if let Some(stride) = access.stride {
                    let elem_ty = ty
                        .clone()
                        .filter(|t| field_width_bytes(t) == stride)
                        .or_else(|| size_type_for_width(stride))
                        .unwrap_or_else(|| "int".to_string());
                    facts.record_indexed(
                        &access.base,
                        IndexedAccess {
                            offset: access.offset,
                            stride,
                            elem_type: Some(elem_ty),
                            const_index: None,
                            index_var: access.index_var,
                        },
                    );
                }
            } else if let Some((base, off, ty)) = parse_field_placeholder(&text) {
                facts.record(&base, off, Some(ty), true, block);
            }
        }
        _ => {}
    }
}

fn collect_text_access(facts: &mut AccessFacts, line: &str, block: &str) {
    let trimmed = line.trim();
    if trimmed.ends_with(';')
        && !trimmed.contains('=')
        && !trimmed.contains("return")
        && trimmed
            .split_whitespace()
            .next()
            .is_some_and(is_decl_keyword)
    {
        return;
    }
    scan_field_placeholders(facts, line, block);
    if let Some((_lhs, rhs)) = simple_assign(line) {
        collect_text_expression(facts, &rhs, block);
    } else {
        collect_text_expression(facts, line, block);
    }
}

fn is_decl_keyword(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "char"
            | "short"
            | "int"
            | "long"
            | "unsigned"
            | "signed"
            | "void"
            | "float"
            | "double"
            | "bool"
            | "struct"
            | "union"
            | "enum"
            | "__int8"
            | "__int16"
            | "__int32"
            | "__int64"
    )
}

fn addr_base_offset(expr: &IrExpr) -> Option<(String, i64)> {
    match expr {
        IrExpr::Val(v) => val_base_offset(v),
        IrExpr::Cast { expr, .. } => addr_base_offset(expr),
        IrExpr::BinOp {
            op: BinOp::Add,
            lhs,
            rhs,
        } => {
            if let Some(n) = expr_const_int(rhs) {
                let (base, off) = addr_base_offset(lhs)?;
                return Some((base, off.saturating_add(n as i64)));
            }
            if let Some(n) = expr_const_int(lhs) {
                let (base, off) = addr_base_offset(rhs)?;
                return Some((base, off.saturating_add(n as i64)));
            }
            None
        }
        IrExpr::BinOp {
            op: BinOp::Sub,
            lhs,
            rhs,
        } => {
            let n = expr_const_int(rhs)?;
            let (base, off) = addr_base_offset(lhs)?;
            Some((base, off.saturating_sub(n as i64)))
        }
        _ => None,
    }
}

fn val_base_offset(value: &IrValue) -> Option<(String, i64)> {
    match value {
        IrValue::Reg(r) => Some((r.clone(), 0)),
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            parse_text_access(&code_only(s)).map(|(base, off, _)| (base, off))
        }
        IrValue::Typed { inner, .. } => val_base_offset(inner),
        IrValue::Tree(e) => addr_base_offset(e),
        _ => None,
    }
}

/// Parse `a1->field_8` / `p->field_0` lifter placeholders.
fn parse_field_placeholder(text: &str) -> Option<(String, i64, String)> {
    let mut parts = text.split("->");
    let base = bare_ident(parts.next()?.trim())?;
    let field = parts
        .next()?
        .trim()
        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    let off = field.strip_prefix("field_")?.parse::<i64>().ok()?;
    let ty = size_field_type(4).unwrap_or_else(|| "int".to_string());
    Some((base, off, ty))
}

/// Parse a base+constant-offset access from text, also recognising
/// `*base`, `*(base + 8)`, `base[8]`, `*(int *)(base + 4)`, and
/// `dword ptr [base+8]`.
fn parse_text_access(text: &str) -> Option<(String, i64, Option<u8>)> {
    let lower = text.to_ascii_lowercase();
    let size = if lower.contains("byte ptr") || lower.contains("__int8") {
        Some(1)
    } else if lower.contains("word ptr") || lower.contains("__int16") {
        Some(2)
    } else if lower.contains("dword ptr") || lower.contains("__int32") {
        Some(4)
    } else if lower.contains("qword ptr") || lower.contains("__int64") {
        Some(8)
    } else {
        None
    };
    if let Some((base, off, ty)) = parse_field_placeholder(&lower) {
        return Some((base, off, int_rank(&ty).map(|r| r as u8)));
    }
    let bracket = lower
        .find('[')
        .and_then(|l| lower[l + 1..].find(']').map(|r| (l + 1, l + 1 + r)));
    if let Some((start, end)) = bracket {
        let inner = lower[start..end].trim();
        let (offset, base_expr) = split_offset_expr(inner)?;
        if let Some(base) = bare_ident(base_expr) {
            return Some((base, offset, size));
        }
    }
    let paren = lower
        .rfind('(')
        .and_then(|l| lower[l + 1..].find(')').map(|r| (l + 1, l + 1 + r)));
    if let Some((start, end)) = paren {
        let inner = lower[start..end].trim();
        if inner.contains('+') || inner.contains('-') {
            let (offset, base_expr) = split_offset_expr(inner)?;
            if let Some(base) = bare_ident(base_expr) {
                return Some((base, offset, size));
            }
        }
    }
    let clean = lower.trim().trim_start_matches('*').trim();
    if let Some(base) = bare_ident(clean) {
        return Some((base, 0, size));
    }
    // `base[8]` array-subscript form.
    if let Some(at) = lower.find('[') {
        if let Some(base) = bare_ident(lower[..at].trim()) {
            let num = lower[at + 1..].trim().trim_end_matches(']');
            if let Some(n) = int_literal(num) {
                return Some((base, n as i64, size));
            }
        }
    }
    None
}

fn split_offset_expr(inner: &str) -> Option<(i64, &str)> {
    if let Some(pos) = inner.rfind(" + ") {
        let base = inner[..pos].trim();
        let num = inner[pos + 3..].trim();
        if let Some(n) = int_literal(num) {
            return Some((n as i64, base));
        }
    }
    if let Some(pos) = inner.rfind(" - ") {
        let base = inner[..pos].trim();
        let num = inner[pos + 3..].trim();
        if let Some(n) = int_literal(num) {
            return Some((-(n as i64), base));
        }
    }
    if let Some(n) = int_literal(inner.trim()) {
        return Some((n as i64, ""));
    }
    Some((0, inner.trim()))
}

fn size_field_type(size: u8) -> Option<String> {
    match size {
        1 => Some("unsigned char".to_string()),
        2 => Some("unsigned short".to_string()),
        4 => Some("int".to_string()),
        8 => Some("long".to_string()),
        _ => None,
    }
}

fn ty_field_type(ty: IrType) -> String {
    match ty {
        IrType::I8 => "signed char".to_string(),
        IrType::U8 | IrType::Bool => "unsigned char".to_string(),
        IrType::I16 => "short".to_string(),
        IrType::U16 => "unsigned short".to_string(),
        IrType::I32 => "int".to_string(),
        IrType::U32 => "unsigned int".to_string(),
        IrType::I64 => "long".to_string(),
        IrType::U64 => "unsigned long".to_string(),
        IrType::Ptr => "void*".to_string(),
        _ => "int".to_string(),
    }
}

fn expr_const_int(expr: &IrExpr) -> Option<i128> {
    match expr {
        IrExpr::Val(IrValue::Imm(n)) => Some(*n as i128),
        IrExpr::Val(IrValue::Expr(s) | IrValue::Unknown(s) | IrValue::Sym(s)) => {
            int_literal(s.trim())
        }
        IrExpr::Cast { expr, .. } => expr_const_int(expr),
        _ => None,
    }
}

/// Bases incremented by a constant stride inside a CFG loop: those offsets
/// index an array rather than name struct fields.
fn loop_stride_bases(ir: &IrFunction) -> BTreeSet<String> {
    let cfg = build_cfg(ir);
    let idom = dominators(&cfg);
    let loops = find_loops(&cfg, &idom);
    let mut out = BTreeSet::new();
    for lp in &loops {
        for &idx in &lp.body {
            if let Some(block) = cfg.blocks.get(idx) {
                for stmt in &block.stmts {
                    if let IrStmt::Assign { dst, src } = stmt {
                        if let (Some(d), Some(s)) = (plain_var(dst), plain_var(src)) {
                            if d != s {
                                continue;
                            }
                            let text = src.text().to_ascii_lowercase();
                            if let Some(pos) = text.find(" + ") {
                                if int_literal(text[pos + 3..].trim()).is_some() {
                                    out.insert(d);
                                }
                            } else if let Some(pos) = text.find(" - ") {
                                if int_literal(text[pos + 3..].trim()).is_some() {
                                    out.insert(d);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Suggest bounded enum type names from equality/inequality comparisons and
/// switch tables on a variable. Kept as a recommendation: recovered values
/// have no symbolic enumerator names, so nothing is written to the database.
pub fn recover_enum_candidates(ir: &IrFunction) -> Vec<EnumCandidate> {
    const MAX_VARIANTS: usize = 16;
    const MIN_VALUE: i64 = -0x8000;
    const MAX_VALUE: i64 = 0xFFFF;
    let mut sets: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Switch {
                    scrutinee, cases, ..
                } => {
                    let text = code_only(scrutinee);
                    if let Some(var) = bare_ident(strip_outer_parens(text.trim())) {
                        let entry = sets.entry(var).or_default();
                        for (value, _) in cases {
                            entry.insert(*value);
                        }
                    }
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => collect_enum_comparisons(&code_only(cond), &mut sets),
                IrStmt::Raw(line) => {
                    collect_enum_comparisons(&code_only(line), &mut sets);
                }
                IrStmt::Assign { src, .. } => {
                    collect_enum_expr(&src.as_expr(), &mut sets);
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for (var, vals) in sets {
        let values: Vec<i64> = vals.into_iter().collect();
        if values.len() < 2 || values.len() > MAX_VARIANTS {
            continue;
        }
        if values.iter().any(|v| *v < MIN_VALUE || *v > MAX_VALUE) {
            continue;
        }
        let min = values.first().copied().unwrap_or(0);
        let max = values.last().copied().unwrap_or(0);
        if max.saturating_sub(min) > 0xFFFF {
            continue;
        }
        out.push(EnumCandidate {
            var: var.clone(),
            name: format!("e_{var}"),
            values,
        });
    }
    out
}

fn collect_enum_comparisons(line: &str, sets: &mut BTreeMap<String, BTreeSet<i64>>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if (bytes[i] == b'=' && bytes[i + 1] == b'=') || (bytes[i] == b'!' && bytes[i + 1] == b'=')
        {
            let left = comparison_operand_before(line, i);
            let right = comparison_operand_after(line, i + 2);
            let lvar = bare_ident(strip_outer_parens(left.trim()));
            let rvar = bare_ident(strip_outer_parens(right.trim()));
            let lnum = int_literal(strip_outer_parens(left.trim()));
            let rnum = int_literal(strip_outer_parens(right.trim()));
            match (lvar, rnum, rvar, lnum) {
                (Some(var), Some(n), _, _) | (_, _, Some(var), Some(n)) => {
                    sets.entry(var).or_default().insert(n as i64);
                }
                _ => {}
            }
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn comparison_operand_before(line: &str, pos: usize) -> String {
    let head = &line[..pos];
    let mut start = 0usize;
    for (idx, ch) in head.char_indices() {
        if matches!(
            ch,
            '|' | '&' | ',' | ';' | '(' | ')' | '{' | '}' | '?' | ':'
        ) {
            start = idx + ch.len_utf8();
        }
    }
    head[start..].trim().to_string()
}

fn comparison_operand_after(line: &str, start: usize) -> String {
    let tail = &line[start..];
    let mut end = tail.len();
    for (idx, ch) in tail.char_indices() {
        if matches!(
            ch,
            '|' | '&' | ',' | ';' | '(' | ')' | '{' | '}' | '?' | ':' | '=' | '!' | '<' | '>'
        ) {
            end = idx;
            break;
        }
    }
    tail[..end].trim().to_string()
}

fn collect_enum_expr(expr: &IrExpr, sets: &mut BTreeMap<String, BTreeSet<i64>>) {
    match expr {
        IrExpr::BinOp { op, lhs, rhs } => {
            if matches!(op, BinOp::Eq | BinOp::Ne) {
                let lvar = expr_simple_var(lhs);
                let rvar = expr_simple_var(rhs);
                record_enum_value(&lvar, expr_const_int(rhs), sets);
                record_enum_value(&rvar, expr_const_int(lhs), sets);
            }
            collect_enum_expr(lhs, sets);
            collect_enum_expr(rhs, sets);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } | IrExpr::Load { addr: expr, .. } => {
            collect_enum_expr(expr, sets);
        }
        IrExpr::Select { cond, then, els } => {
            collect_enum_expr(cond, sets);
            collect_enum_expr(then, sets);
            collect_enum_expr(els, sets);
        }
        IrExpr::Call { func, args } => {
            collect_enum_expr(func, sets);
            for arg in args {
                collect_enum_expr(arg, sets);
            }
        }
        IrExpr::Val(v) => match v {
            IrValue::Typed { inner, .. } => collect_enum_value_expr(inner, sets),
            IrValue::Tree(e) => collect_enum_expr(e, sets),
            _ => {}
        },
    }
}

fn collect_enum_value_expr(value: &IrValue, sets: &mut BTreeMap<String, BTreeSet<i64>>) {
    match value {
        IrValue::Typed { inner, .. } => collect_enum_value_expr(inner, sets),
        IrValue::Tree(e) => collect_enum_expr(e, sets),
        _ => {}
    }
}

fn record_enum_value(
    var: &Option<String>,
    value: Option<i128>,
    sets: &mut BTreeMap<String, BTreeSet<i64>>,
) {
    if let (Some(var), Some(n)) = (var, value) {
        if is_ident(var) && !is_type_or_mnemonic(var) {
            sets.entry(var.clone()).or_default().insert(n as i64);
        }
    }
}

/// C pointer type for a recovered aggregate candidate (`struct s_x *` or
/// `union u_x *`).
pub fn pointer_type_text(candidate: &StructCandidate) -> String {
    let keyword = if candidate.is_union {
        "union"
    } else {
        "struct"
    };
    format!("{keyword} {} *", candidate.name)
}

fn is_generic_inferred_pointer(ty: &str) -> bool {
    let compact: String = ty.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        compact.as_str(),
        "void*"
            | "char*"
            | "int*"
            | "signedchar*"
            | "unsignedchar*"
            | "short*"
            | "unsignedshort*"
            | "unsignedint*"
            | "long*"
            | "unsignedlong*"
            | "longlong*"
            | "unsignedlonglong*"
            | "float*"
            | "double*"
    )
}

fn should_keep_existing_type(existing: &str, candidate: &StructCandidate) -> bool {
    if !existing.contains('*') {
        return false;
    }
    if existing.contains(&candidate.name) {
        return true;
    }
    !is_generic_inferred_pointer(existing)
}

/// Propagate recovered aggregate pointer types to candidate bases and to
/// locals assigned from them (plain pointer copies, transitively). Existing
/// debug/debug-named pointer types are preserved; the caller filters debug
/// priors it must never override.
pub fn recover_struct_pointer_types(
    ir: &IrFunction,
    types: &HashMap<String, String>,
    candidates: &[StructCandidate],
) -> HashMap<String, String> {
    let mut out = types.clone();
    let followers = alias_followers(&collect_copy_pairs(ir));
    for cand in candidates {
        let ty = pointer_type_text(cand);
        let mut names = vec![cand.base.clone()];
        if let Some(extra) = followers.get(&cand.base) {
            names.extend(extra.iter().cloned());
        }
        for name in names {
            let existing = types.get(&name).map(String::as_str).unwrap_or("");
            if should_keep_existing_type(existing, cand) {
                continue;
            }
            out.insert(name, ty.clone());
        }
    }
    out
}

/// Merge confident struct/union/array candidates into `db.local_types` by
/// name/size, never overwriting fields of an existing (debug/header) type.
/// Returns true when the database changed.
pub fn merge_struct_candidates(
    db: &mut Database,
    func: &Function,
    ir: &IrFunction,
    debug_base_types: &HashMap<String, String>,
) -> bool {
    let inferred = crate::decompilers::types::infer_types_with_priors(ir, debug_base_types);
    let candidates = recover_struct_candidates(ir, &inferred, debug_base_types, &db.local_types);
    let mut changed = false;
    for cand in candidates {
        let existing = db.local_types.iter().position(|t| t.name == cand.name);
        if let Some(idx) = existing {
            let cur = &mut db.local_types[idx];
            let mut added = false;
            for (ty, name, off) in &cand.fields {
                if !cur.fields.iter().any(|f| f.2 == *off) {
                    cur.fields.push((ty.clone(), name.clone(), *off));
                    added = true;
                }
            }
            cur.fields.sort_by_key(|f| (f.2, f.1.clone()));
            if cand.size > cur.size {
                cur.size = cand.size;
                added = true;
            }
            changed |= added;
        } else {
            db.local_types.push(LocalType {
                name: cand.name,
                size: cand.size,
                fields: cand.fields,
            });
            changed = true;
        }
    }
    if changed {
        let _ = func;
    }
    changed
}

/// Base variable -> `(LocalType index, is_pointer)` bindings for member
/// name rendering, covering recovered candidates, pointer copies (locals
/// assigned a recovered aggregate address) and debug base types.
pub fn recovered_base_bindings(
    db: &Database,
    ir: &IrFunction,
    debug_base_types: &HashMap<String, String>,
) -> HashMap<String, (usize, bool)> {
    let inferred = crate::decompilers::types::infer_types_with_priors(ir, debug_base_types);
    let candidates = recover_struct_candidates(ir, &inferred, debug_base_types, &db.local_types);
    let followers = alias_followers(&collect_copy_pairs(ir));
    let mut out = HashMap::new();
    for cand in candidates {
        if let Some(idx) = db.local_types.iter().position(|t| t.name == cand.name) {
            let is_ptr = debug_base_types
                .get(&cand.base)
                .map_or(true, |t| t.contains('*'))
                || inferred.get(&cand.base).is_some_and(|t| t.contains('*'));
            out.insert(cand.base.clone(), (idx, is_ptr));
            if let Some(names) = followers.get(&cand.base) {
                for name in names {
                    out.insert(name.clone(), (idx, is_ptr));
                }
            }
        }
    }
    out
}

/// Class `LocalType` proven for `func` by an RTTI virtual-method
/// marker (`vtable:`, `vftable:`, `delphi-method:`, `fpc-method:`).
pub(crate) fn rtti_method_class_name(db: &Database, func: &Function) -> Option<String> {
    for local in &func.debug_locals {
        for prefix in ["vtable:", "vftable:", "delphi-method:", "fpc-method:"] {
            let Some(rest) = local.strip_prefix(prefix) else {
                continue;
            };
            let raw = rest.split("+0x").next().unwrap_or(rest);
            if let Some(t) = db.local_types.iter().find(|t| t.name == raw) {
                return Some(t.name.clone());
            }
            let mut best: Option<&str> = None;
            for t in &db.local_types {
                if let Some(after) = raw.strip_prefix(&t.name)
                    && after.starts_with('.')
                    && best.is_none_or(|b| t.name.len() > b.len())
                {
                    best = Some(t.name.as_str());
                }
            }
            if let Some(b) = best {
                return Some(b.to_string());
            }
        }
    }
    None
}

/// Pointer-to-class types for call arguments proven to be a recovered
/// method's `this`: direct calls to a vtable-slot target, and indirect
/// calls whose slot maps to a unique recovered class (narrowed by the
/// enclosing function's RTTI class context when it has one). Unknown or
/// ambiguous receivers are left alone.
pub fn rtti_call_arg_types(
    db: &Database,
    _func: &Function,
    ir: &IrFunction,
) -> HashMap<String, String> {
    let (by_name, by_addr) = rtti_method_targets(db);
    let mut out: HashMap<String, String> = HashMap::new();
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Call { target, args, .. } => {
                    let class = ir_call_target_class(target, &by_name, &by_addr);
                    if let Some(class) = class
                        && let Some(arg) = args.first().and_then(ir_value_ident)
                    {
                        out.entry(arg).or_insert_with(|| format!("{class} *"));
                    }
                    for arg in args {
                        scan_ir_value(arg, &by_name, &by_addr, &mut out);
                    }
                }
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    scan_ir_value(dst, &by_name, &by_addr, &mut out);
                    scan_ir_value(src, &by_name, &by_addr, &mut out);
                }
                IrStmt::Raw(text) => scan_raw_method_call(text, &by_name, &mut out),
                _ => {}
            }
        }
    }
    out
}

/// Same proof from the rendered canonical lines and call instructions,
/// covering indirect virtual calls whose slot resolves to one class.
pub fn rtti_call_arg_types_from_lines(
    db: &Database,
    func: &Function,
    lines: &[PseudoLine],
) -> HashMap<String, String> {
    let (_, by_addr) = rtti_method_targets(db);
    let sites = crate::disassembly::rtti::dispatch::collect_dispatch(db);
    let context = rtti_method_class_name(db, func);
    let mut out: HashMap<String, String> = HashMap::new();
    for line in lines.iter().skip(1) {
        let Some(addr) = line.addr else {
            continue;
        };
        let Some(ins) = func
            .instructions
            .iter()
            .find(|i| i.addr == addr && i.kind == InstrKind::Call)
        else {
            continue;
        };
        let class = if let Some(target) = ins.target {
            by_addr.get(&target).cloned()
        } else {
            let Some(slot) = instruction_slot_displacement(&ins.operands) else {
                continue;
            };
            let mut classes: Vec<&str> = sites
                .iter()
                .filter(|s| {
                    matches!(
                        s.kind,
                        crate::disassembly::rtti::dispatch::DispatchKind::ItaniumVtable
                            | crate::disassembly::rtti::dispatch::DispatchKind::MsvcVftable
                    ) && s.slot_offset == slot
                })
                .filter(|s| context.as_deref().is_none_or(|c| c == s.class_name))
                .map(|s| s.class_name.as_str())
                .collect();
            classes.sort_unstable();
            classes.dedup();
            if classes.len() == 1 {
                Some(classes[0].to_string())
            } else {
                None
            }
        };
        let Some(class) = class else {
            continue;
        };
        if !db.local_types.iter().any(|t| t.name == class) {
            continue;
        }
        let Some(inner) = call_arg_list(&line.text) else {
            continue;
        };
        if let Some(arg) = first_call_arg_ident(&inner) {
            out.entry(arg).or_insert_with(|| format!("{class} *"));
        }
    }
    out
}

fn rtti_method_targets(db: &Database) -> (HashMap<String, String>, HashMap<u64, String>) {
    let mut by_name: HashMap<String, String> = HashMap::new();
    let mut by_addr: HashMap<u64, String> = HashMap::new();
    for f in &db.functions {
        let Some(class) = rtti_method_class_name(db, f) else {
            continue;
        };
        by_name
            .entry(f.name.clone())
            .or_insert_with(|| class.clone());
        let dem = crate::symbols::demangle::demangle(&f.name);
        if dem != f.name {
            by_name.entry(dem).or_insert_with(|| class.clone());
        }
        by_addr.entry(f.addr).or_insert(class);
    }
    for site in crate::disassembly::rtti::dispatch::collect_dispatch(db) {
        if !matches!(
            site.kind,
            crate::disassembly::rtti::dispatch::DispatchKind::ItaniumVtable
                | crate::disassembly::rtti::dispatch::DispatchKind::MsvcVftable
        ) || site.class_name.is_empty()
            || !db.local_types.iter().any(|t| t.name == site.class_name)
        {
            continue;
        }
        by_addr
            .entry(site.ea)
            .or_insert_with(|| site.class_name.clone());
        if !site.method_name.is_empty() {
            by_name
                .entry(site.method_name.clone())
                .or_insert_with(|| site.class_name.clone());
        }
    }
    (by_name, by_addr)
}

fn ir_value_ident(value: &IrValue) -> Option<String> {
    match value {
        IrValue::Reg(s) | IrValue::Sym(s) | IrValue::Expr(s) | IrValue::Unknown(s) => bare_ident(s),
        IrValue::Typed { inner, .. } => ir_value_ident(inner),
        IrValue::Tree(expr) => match expr.as_ref() {
            IrExpr::Val(v) => ir_value_ident(v),
            _ => None,
        },
        _ => None,
    }
}

fn ir_value_text(value: &IrValue) -> Option<String> {
    match value {
        IrValue::Reg(s) | IrValue::Sym(s) | IrValue::Expr(s) | IrValue::Unknown(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        IrValue::Typed { inner, .. } => ir_value_text(inner),
        IrValue::Tree(expr) => match expr.as_ref() {
            IrExpr::Val(v) => ir_value_text(v),
            _ => None,
        },
        _ => None,
    }
}

fn ir_call_target_class(
    target: &IrValue,
    by_name: &HashMap<String, String>,
    by_addr: &HashMap<u64, String>,
) -> Option<String> {
    if let Some(name) = ir_value_text(target)
        && let Some(class) = by_name.get(&name)
    {
        return Some(class.clone());
    }
    if let IrValue::Imm(addr) = target
        && *addr >= 0
        && let Some(class) = by_addr.get(&(*addr as u64))
    {
        return Some(class.clone());
    }
    None
}

fn scan_ir_value(
    value: &IrValue,
    by_name: &HashMap<String, String>,
    by_addr: &HashMap<u64, String>,
    out: &mut HashMap<String, String>,
) {
    let IrValue::Tree(expr) = value else {
        return;
    };
    scan_ir_expr(expr, by_name, by_addr, out);
}

fn scan_ir_expr(
    expr: &IrExpr,
    by_name: &HashMap<String, String>,
    by_addr: &HashMap<u64, String>,
    out: &mut HashMap<String, String>,
) {
    match expr {
        IrExpr::Call { func, args } => {
            let func_val = match func.as_ref() {
                IrExpr::Val(v) => ir_call_target_class(v, by_name, by_addr),
                other => by_name.get(&other.display()).cloned(),
            };
            if let Some(class) = func_val
                && let Some(arg) = args.first().and_then(|a| match a {
                    IrExpr::Val(v) => ir_value_ident(v),
                    _ => None,
                })
            {
                out.entry(arg).or_insert_with(|| format!("{class} *"));
            }
            for arg in args {
                scan_ir_expr(arg, by_name, by_addr, out);
            }
            scan_ir_expr(func, by_name, by_addr, out);
        }
        IrExpr::Val(v) => scan_ir_value(v, by_name, by_addr, out),
        IrExpr::BinOp { lhs, rhs, .. } => {
            scan_ir_expr(lhs, by_name, by_addr, out);
            scan_ir_expr(rhs, by_name, by_addr, out);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => {
            scan_ir_expr(expr, by_name, by_addr, out);
        }
        IrExpr::Select { cond, then, els } => {
            scan_ir_expr(cond, by_name, by_addr, out);
            scan_ir_expr(then, by_name, by_addr, out);
            scan_ir_expr(els, by_name, by_addr, out);
        }
        IrExpr::Load { addr, .. } => scan_ir_expr(addr, by_name, by_addr, out),
    }
}

fn scan_raw_method_call(
    text: &str,
    by_name: &HashMap<String, String>,
    out: &mut HashMap<String, String>,
) {
    let code = code_only(text);
    for (open, _) in code.match_indices('(') {
        let Some(token) = call_token_before(&code[..open]) else {
            continue;
        };
        let Some(class) = by_name.get(&token) else {
            continue;
        };
        let Some(close) = matching_paren_text(&code, open) else {
            continue;
        };
        if let Some(arg) = first_call_arg_ident(&code[open + 1..close]) {
            out.entry(arg).or_insert_with(|| format!("{class} *"));
        }
    }
}

fn call_token_before(before: &str) -> Option<String> {
    let s = before.trim_end();
    let start = s
        .char_indices()
        .rev()
        .take_while(|(_, c)| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '~' | '$' | '@' | '?')
        })
        .last()
        .map(|(i, _)| i)?;
    let token = &s[start..];
    (!token.is_empty()).then(|| token.to_string())
}

fn matching_paren_text(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in text.char_indices().skip_while(|(i, _)| *i < open) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Argument list of a standalone call line (`callee(args);`,
/// `(fn)(args);`). Reject headers and nested-only groups.
fn call_arg_list(line: &str) -> Option<String> {
    let code = code_only(line);
    let code = code.trim_end_matches(';').trim_end();
    for open in code.match_indices('(').map(|(i, _)| i) {
        let close = matching_paren_text(&code, open)?;
        let suffix = code[close + 1..].trim();
        if suffix.is_empty() || suffix.starts_with(';') {
            return Some(code[open + 1..close].to_string());
        }
    }
    None
}

fn first_call_arg_ident(inner: &str) -> Option<String> {
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut depth = 0i32;
    let mut end = trimmed.len();
    for (i, c) in trimmed.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    bare_ident(&trimmed[..end])
}

fn instruction_slot_displacement(operands: &str) -> Option<u64> {
    let text = operands.trim();
    let open = text.rfind('[')?;
    let close = text[open..].find(']')? + open;
    let inner = &text[open + 1..close];
    let plus = inner.rfind('+')?;
    let raw = inner[plus + 1..].trim();
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        raw.parse::<u64>().ok()
    }
}

// --- shared small text helpers -------------------------------------------

pub(crate) fn code_only(text: &str) -> String {
    let no_comment = text.split("//").next().unwrap_or(text);
    let no_block = no_comment.split("/*").next().unwrap_or(no_comment);
    no_block.trim().to_string()
}

pub(crate) fn simple_assign(line: &str) -> Option<(String, String)> {
    let clean = line.trim().trim_end_matches(';').trim();
    let pos = clean.find('=')?;
    if clean[pos + 1..].starts_with('=')
        || clean[..pos].ends_with(['!', '<', '>', '+', '-', '*', '/', '&', '|'])
    {
        return None;
    }
    let lhs = clean[..pos].trim();
    let rhs = clean[pos + 1..].trim();
    if rhs.is_empty() {
        return None;
    }
    Some((bare_ident(lhs)?, rhs.to_string()))
}

pub(crate) fn bare_ident(text: &str) -> Option<String> {
    let s = text.trim();
    if !is_ident(s) || is_type_or_mnemonic(s) {
        return None;
    }
    Some(s.to_string())
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_type_or_mnemonic(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "if" | "else"
            | "while"
            | "for"
            | "do"
            | "return"
            | "goto"
            | "switch"
            | "case"
            | "default"
            | "break"
            | "continue"
            | "int"
            | "char"
            | "short"
            | "long"
            | "unsigned"
            | "signed"
            | "void"
            | "float"
            | "double"
            | "const"
            | "struct"
            | "class"
            | "union"
            | "enum"
            | "true"
            | "false"
            | "unsigned char"
            | "unsigned short"
            | "unsigned int"
            | "unsigned long"
            | "__int8"
            | "__int16"
            | "__int32"
            | "__int64"
    )
}

fn code_idents(text: &str) -> BTreeSet<String> {
    let stripped = text.replace('"', " ");
    let mut out = BTreeSet::new();
    let mut i = 0;
    let chars: Vec<char> = stripped.chars().collect();
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            continue;
        }
        if chars[i].is_ascii_alphabetic() || chars[i] == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            let lower = tok.to_ascii_lowercase();
            if !is_type_or_mnemonic(&lower)
                && !matches!(
                    lower.as_str(),
                    "byte"
                        | "word"
                        | "dword"
                        | "qword"
                        | "ptr"
                        | "sizeof"
                        | "lea"
                        | "movsx"
                        | "movzx"
                        | "movsxd"
                        | "cdqe"
                        | "cwde"
                        | "cbw"
                        | "cqo"
                        | "cdq"
                        | "idiv"
                        | "div"
                        | "sar"
                        | "shr"
                        | "jl"
                        | "jle"
                        | "jg"
                        | "jge"
                        | "jb"
                        | "jbe"
                        | "ja"
                        | "jae"
                        | "cvtsi2sd"
                        | "cvtsi2ss"
                        | "fild"
                        | "goto"
                        | "label"
                )
            {
                out.insert(tok);
            }
            continue;
        }
        i += 1;
    }
    out
}

fn int_literal(text: &str) -> Option<i128> {
    let s = text
        .trim()
        .trim_end_matches(|c| matches!(c, 'u' | 'U' | 'l' | 'L'))
        .replace('_', "");
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).ok()
    } else if let Some(bin) = s.strip_prefix("0b") {
        i128::from_str_radix(bin, 2).ok()
    } else {
        s.parse::<i128>().ok()
    }
}

fn parse_tail_int(text: &str) -> Option<i128> {
    let chars: Vec<char> = text.chars().collect();
    let mut end = chars.len();
    while end > 0 {
        let c = chars[end - 1];
        if c.is_ascii_alphanumeric() || c == '_' {
            end -= 1;
        } else {
            break;
        }
    }
    int_literal(chars[end..].iter().collect::<String>().trim())
}

fn plain_var(value: &IrValue) -> Option<String> {
    match value {
        IrValue::Reg(r) => Some(r.clone()),
        IrValue::Expr(s) | IrValue::Unknown(s) => bare_ident(&code_only(s)),
        IrValue::Typed { inner, .. } => plain_var(inner),
        IrValue::Tree(e) => match e.as_ref() {
            IrExpr::Val(v) => plain_var(v),
            _ => None,
        },
        _ => None,
    }
}
