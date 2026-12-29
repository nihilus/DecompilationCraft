//! Snowman-style usage-based type recovery over the shared IR.
//!
//! Types are inferred from how a name is used, not from a declaration:
//! a variable that is dereferenced is a pointer, one touched only by a
//! byte operation is a byte, and so on. Evidence is ranked
//! `Pointer > F64 > F32 > Int64 > Int32 > Int16 > Int8`; merging keeps the
//! higher rank, so a pointer that is also compared stays a pointer. Copies
//! (`a = b`) propagate evidence in both directions to a fixpoint
//! (capped at 20 iterations; merging is monotone, so it converges).
//!
//! Evidence collected from `Assign` / `Store` values, `Call` args and
//! result, `Return` values and `Branch` conditions (call targets and
//! branch targets are names, not variables, and are not collected):
//!
//! - dereferenced: a `Mem` base/index, a `[...]` operand in an
//!   expression, or a `*p` / `*(...)` pattern => pointer. The pointer
//!   kind follows the access size (`byte` => `char*`, `dword` =>
//!   `int*`, otherwise `void*`); a double-quoted string literal on the
//!   right of an assignment => `char*`.
//! - a large immediate (`> 0xFFFF`, as an `Imm` or a literal in an
//!   expression) or a 64-bit register name (`rax`, `rbx`, ..., `x0`,
//!   `a0`) => `long` (`unsigned long` when the text says `u64` /
//!   `unsigned long`); a word-sized hint => `short`; a byte hint
//!   (`byte`, `u8`, a byte register such as `al`) => `unsigned char`.
//! - a load/store value takes the access size (1/2/4/8 bytes =>
//!   `unsigned char` / `short` / `int` / `long`).
//! - floating-point evidence: a `Typed` value or `Cast`/`Load` carrying
//!   `IrType::F32`/`F64`, and x86 SSE scalar (movss/movsd/addss/addsd/
//!   cvt*ss/cvt*sd/ucomis*), AArch64 scalar FP (`s`/`d` registers with
//!   f* mnemonics) or RISC-V F/D instructions (flw/fld/fadd.s/fadd.d/
//!   fsw/fsd, fcvt*, ...) in `Raw` text mark their destination/operand
//!   variables `float`/`double` rather than leaving them at the default
//!   `int`. Conversion sources stay integer (cvtsi2ss/cvtsi2sd, scvtf/
//!   ucvtf, fcvt.s.w, fmv.w.x) and destinations of FP-to-int
//!   conversions stay integer. A pointer still outranks a float.
//! - anything else (compared, branched on, returned, passed) defaults
//!   to `int` (Int32).
//!
//! This is deliberately name-based, like Snowman's first pass, not
//! flow-sensitive: one name reused for two unrelated values gets the
//! strongest evidence found for either. Register names are matched
//! as written (`eax` is 32-bit, `rax` 64-bit, `al` 8-bit); they are
//! not canonicalised, which would erase the size. `Sym` operands are
//! symbols, not variables, so their text contributes hints (a quoted
//! string) but no variable names. Identifiers inside string literals
//! in expressions are ignored, as are callee names before `(`.
//! Internal maps are `BTreeMap`s filled in IR order, so the result is
//! deterministic for a given function.
//!
//! Call-site prototypes are recovered caller-side by
//! [`infer_call_sites`]: the SysV argument registers assigned before
//! a `Call` (`rdi`..`r9`, `xmm0`..`xmm7`) fix its arity, so a value
//! the callee reads twice cannot duplicate an argument.
//! `printf`/`scanf`-family callees are variadic: their arguments
//! keep the caller's types without size coercion or gap filling.
//! [`infer_signature`] flags an `sret` hidden return pointer (the
//! callee writes through `a1`, never reads it as a value, and
//! returns it unchanged) and excludes it from the visible args;
//! FP register arguments (`xmm0`..`xmm7`, which the lifter does not
//! rename to `aN`) are reported under their register names.
//!
//! Register this module with `pub mod types;` in `decompilers/mod.rs`.

use crate::ir::{BinOp, IrExpr, IrFunction, IrStmt, IrType, IrValue};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub use super::type_recovery::{
    PRIORITY_DEBUG, PRIORITY_HEURISTIC, PRIORITY_VOTE, Polarity, SignednessVotes, StructCandidate,
    ValueRange, collect_signedness_votes, collect_value_ranges, recover_struct_candidates,
};

/// Inferred C type for every variable/register name used in `ir`.
///
/// See the module docs for the evidence rules and their priority.
pub fn infer_types(ir: &IrFunction) -> std::collections::HashMap<String, String> {
    infer_types_with_priors(ir, &HashMap::new())
}

/// Infer types with optional debug/LTI priors (`name -> C type`), which
/// outrank all dataflow evidence and are never overridden.
///
/// The usage-based lattice runs first, then signedness votes
/// (`collect_signedness_votes`) and value-range shrinking
/// (`collect_value_ranges`) refine integer types at `PRIORITY_VOTE`.
/// Conflicting votes keep `Polarity::Unknown`; pointers and debug-prior
/// variables are never shrunk.
pub fn infer_types_with_priors(
    ir: &IrFunction,
    debug_types: &HashMap<String, String>,
) -> HashMap<String, String> {
    let state = infer_base_types(ir);
    let votes = collect_signedness_votes(ir);
    let ranges = collect_value_ranges(ir);
    let mut names: BTreeSet<String> = state.keys().cloned().collect();
    names.extend(votes.keys().cloned());
    names.extend(ranges.keys().cloned());

    let mut out = HashMap::with_capacity(names.len());
    for var in names {
        if let Some(debug_ty) = debug_types.get(&var) {
            out.insert(var, debug_ty.clone());
            continue;
        }
        let base = state.get(&var).copied().unwrap_or(Ty::Unknown);
        let polarity = votes
            .get(&var)
            .map(SignednessVotes::resolve)
            .unwrap_or(Polarity::Unknown);
        let ty = if polarity != Polarity::Unknown {
            base.with_polarity(polarity)
        } else {
            base
        };
        let text = ty.as_str();
        let final_ty =
            super::type_recovery::shrink_type(&text, ranges.get(&var).copied(), polarity)
                .unwrap_or_else(|| text.to_string());
        out.insert(var, final_ty);
    }
    out
}

fn infer_base_types(ir: &IrFunction) -> BTreeMap<String, Ty> {
    let mut state: BTreeMap<String, Ty> = BTreeMap::new();
    let mut copies: Vec<(String, String)> = Vec::new();

    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    process_values(&mut state, &[dst, src]);
                    let string_dst = if value_is_string_literal(src) {
                        plain_var(dst)
                    } else {
                        None
                    };
                    if let Some(dst_var) = string_dst {
                        apply(&mut state, &dst_var, Ty::CharPtr);
                    }
                    let address_dst = if value_is_address_of(src) {
                        plain_var(dst)
                    } else {
                        None
                    };
                    if let Some(dst_var) = address_dst {
                        apply(&mut state, &dst_var, Ty::VoidPtr);
                    }
                    if let (Some(dst_var), Some(src_var)) = (plain_var(dst), plain_var(src)) {
                        if dst_var != src_var {
                            copies.push((dst_var, src_var));
                        }
                    }
                }
                IrStmt::Store { dst, src } => {
                    process_values(&mut state, &[dst, src]);
                }
                IrStmt::Phi { dst, args } => {
                    let mut values: Vec<&IrValue> = vec![dst];
                    values.extend(args.iter());
                    process_values(&mut state, &values);
                }
                IrStmt::Call { target, args, ret } => {
                    match plain_var(target) {
                        Some(var) => apply(&mut state, &var, Ty::VoidPtr),
                        None => {
                            let mut derefs = BTreeMap::new();
                            deref_vars(target, &mut derefs);
                            for (var, ty) in derefs {
                                apply(&mut state, &var, ty);
                            }
                        }
                    }
                    for arg in args {
                        process_values(&mut state, &[arg]);
                    }
                    if let Some(ret) = ret {
                        process_values(&mut state, &[ret]);
                    }
                }
                IrStmt::Return(Some(value)) => {
                    process_values(&mut state, &[value]);
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => {
                    let cond_value = IrValue::Expr(cond.clone());
                    process_values(&mut state, &[&cond_value]);
                }
                IrStmt::Switch { scrutinee, .. } => {
                    let scrutinee_value = IrValue::Expr(scrutinee.clone());
                    process_values(&mut state, &[&scrutinee_value]);
                }
                IrStmt::Label(_)
                | IrStmt::Branch { cond: None, .. }
                | IrStmt::Return(None)
                | IrStmt::Nop
                | IrStmt::Raw(_) => {}
            }
        }
    }

    collect_fp_evidence(ir, &mut state);

    // Copy propagation to a fixpoint (bounded; merging is monotone).
    for _ in 0..20 {
        let mut changed = false;
        for (dst, src) in &copies {
            let merged = merge(
                state.get(dst).copied().unwrap_or(Ty::Unknown),
                state.get(src).copied().unwrap_or(Ty::Unknown),
            );
            for var in [dst, src] {
                let current = state.get(var).copied().unwrap_or(Ty::Unknown);
                if current != merged {
                    state.insert(var.clone(), merged);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    state
}

/// A reconstructed function signature: `(name, type)` per argument, in
/// argument order, plus the return type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureInfo {
    pub args: Vec<(String, String)>,
    pub ret: String,
    /// True when `a1` is a SysV `sret` hidden return pointer: the
    /// callee writes through it, never reads it as a value, and
    /// returns it unchanged. The hidden pointer is excluded from
    /// `args` (remaining names keep their ABI numbering); `ret` is
    /// still the pointee pointer type found for the return.
    pub sret: bool,
}

/// Reconstruct a signature from `ir` and the `infer_types` map.
///
/// Register arguments are the `a1`..`aN` names present anywhere in
/// the body (`Assign`/`Store`/`Phi`/`Call` arguments and result,
/// `Return` values, `Branch` conditions, `Raw` text), in numeric
/// order with missing numbers below the highest register argument
/// filled in as `int`, so positions never shift; each is typed
/// from `types`, falling back to `long` on a 64-bit width hint in the
/// expressions using it (a dereference there is a pointer when `types`
/// has no entry), else `int`. FP register arguments `xmm0`..`xmm7`
/// follow the GP arguments under their register names, typed
/// `float` on an `F32` use and `double` otherwise. An `sret` hidden
/// return pointer (see [`SignatureInfo::sret`]) is excluded. Stack arguments are the `[rbp+disp]` /
/// `[rsp+disp]` slots (structured `Mem` bases, `Load` addresses and
/// bracketed/parenthesised text) with a positive displacement of at
/// least 16, in offset order as `a7`, `a8`, ..., typed by access size.
/// The return type is the type of a `Return` value in `types`, or
/// `int` when none can be found.
pub fn infer_signature(ir: &IrFunction, types: &HashMap<String, String>) -> SignatureInfo {
    let mut fallbacks: BTreeMap<usize, SigArgFallback> = BTreeMap::new();
    // FP register arguments by index; the bool records an `F32` use.
    let mut fp_args: BTreeMap<usize, bool> = BTreeMap::new();
    let mut stack: BTreeMap<i64, u8> = BTreeMap::new();
    let mut has_return = false;

    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    sig_collect_regular(&[dst, src], &mut fallbacks);
                    sig_collect_fp(&[dst, src], &mut fp_args);
                }
                IrStmt::Phi { dst, args } => {
                    let mut values: Vec<&IrValue> = vec![dst];
                    values.extend(args.iter());
                    sig_collect_regular(&values, &mut fallbacks);
                    sig_collect_fp(&values, &mut fp_args);
                }
                IrStmt::Call { args, ret, .. } => {
                    let mut values: Vec<&IrValue> = args.iter().collect();
                    if let Some(ret) = ret {
                        values.push(ret);
                    }
                    sig_collect_regular(&values, &mut fallbacks);
                    sig_collect_fp(&values, &mut fp_args);
                }
                IrStmt::Return(Some(value)) => {
                    sig_collect_regular(&[value], &mut fallbacks);
                    sig_collect_fp(&[value], &mut fp_args);
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => {
                    let cond_value = IrValue::Expr(cond.clone());
                    sig_collect_regular(&[&cond_value], &mut fallbacks);
                    sig_collect_fp(&[&cond_value], &mut fp_args);
                }
                IrStmt::Raw(s) => {
                    let raw = IrValue::Expr(s.clone());
                    sig_collect_regular(&[&raw], &mut fallbacks);
                    sig_collect_fp(&[&raw], &mut fp_args);
                }
                _ => {}
            }
            match stmt {
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    sig_collect_stack_value(dst, &mut stack);
                    sig_collect_stack_value(src, &mut stack);
                }
                IrStmt::Phi { dst, args } => {
                    sig_collect_stack_value(dst, &mut stack);
                    for arg in args {
                        sig_collect_stack_value(arg, &mut stack);
                    }
                }
                IrStmt::Call { target, args, ret } => {
                    sig_collect_stack_value(target, &mut stack);
                    for arg in args {
                        sig_collect_stack_value(arg, &mut stack);
                    }
                    if let Some(ret) = ret {
                        sig_collect_stack_value(ret, &mut stack);
                    }
                }
                IrStmt::Return(Some(value)) => {
                    sig_collect_stack_value(value, &mut stack);
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => sig_collect_stack_text(cond, &mut stack),
                IrStmt::Raw(s) => sig_collect_stack_text(s, &mut stack),
                _ => {}
            }
            if matches!(stmt, IrStmt::Return(_)) {
                has_return = true;
            }
        }
    }

    let mut candidates: Vec<String> = Vec::new();
    if has_return {
        for block in &ir.blocks {
            for stmt in &block.stmts {
                if let IrStmt::Return(Some(value)) = stmt {
                    candidates.push(sig_return_type(value, types));
                }
            }
        }
    } else {
        // `Raw`-only functions (e.g. from pseudo-C lines) spell the
        // return as a `return <expr>;` line rather than a statement.
        for block in &ir.blocks {
            for stmt in &block.stmts {
                if let IrStmt::Raw(s) = stmt {
                    let text = s.trim().trim_end_matches(';').trim();
                    if let Some(rest) = text.strip_prefix("return") {
                        let bounded = rest.is_empty()
                            || rest.chars().next().is_some_and(|c| c.is_whitespace());
                        if bounded {
                            let expr = rest.trim();
                            candidates.push(if expr.is_empty() {
                                "int".to_string()
                            } else {
                                sig_return_type(&IrValue::Expr(expr.to_string()), types)
                            });
                        }
                    }
                }
            }
        }
    }
    let ret = candidates
        .into_iter()
        .find(|cand| cand != "int")
        .unwrap_or_else(|| "int".to_string());

    let sret = sig_detect_sret(ir);
    let mut args: Vec<(String, String)> = Vec::new();
    // Register arguments a1..a6: fill numbers with no observed use so
    // a higher argument keeps its position (and stack-slot numbering
    // below stays aligned); an sret hidden pointer is not visible.
    let max_reg = fallbacks
        .keys()
        .copied()
        .filter(|n| *n <= 6)
        .max()
        .unwrap_or(0);
    for n in 1..=max_reg {
        if sret && n == 1 {
            continue;
        }
        args.push((
            format!("a{n}"),
            sig_resolved_arg_type(types, n, fallbacks.get(&n)),
        ));
    }
    for (n, fallback) in fallbacks.iter().filter(|(n, _)| **n > 6) {
        args.push((
            format!("a{n}"),
            sig_resolved_arg_type(types, *n, Some(fallback)),
        ));
    }
    // FP register arguments keep their register names: the lifter
    // renames GP argument registers to a1..a6 but leaves xmm0..xmm7.
    for (idx, is_f32) in &fp_args {
        let name = format!("xmm{idx}");
        let ty = if *is_f32 {
            "float".to_string()
        } else {
            match types.get(&name).map(String::as_str) {
                Some(t @ ("float" | "double")) => t.to_string(),
                _ => "double".to_string(),
            }
        };
        args.push((name, ty));
    }
    // SysV register arguments are a1..a6, so stack slots start at a7
    // even when fewer register arguments were observed; never reuse a
    // number a register argument already took.
    let stack_start = match fallbacks.keys().max() {
        Some(m) if *m >= 7 => *m + 1,
        _ => 7,
    };
    for (idx, (_, size)) in stack.iter().enumerate() {
        args.push((format!("a{}", stack_start + idx), sig_size_ty(*size)));
    }

    SignatureInfo { args, ret, sret }
}

fn sig_resolved_arg_type(
    types: &HashMap<String, String>,
    n: usize,
    fallback: Option<&SigArgFallback>,
) -> String {
    let name = format!("a{n}");
    if let Some(ty) = sig_lookup_arg_type(types, n, &name) {
        return ty;
    }
    match fallback {
        Some(fb) => {
            if let Some(ptr) = fb.ptr {
                ptr.as_str().to_string()
            } else if fb.hints.qword || fb.hints.large_imm {
                "long".to_string()
            } else {
                "int".to_string()
            }
        }
        None => "int".to_string(),
    }
}

/// One recovered call site: callee name, resolved arguments as
/// `(register, type)` in assignment order, and whether the callee
/// is a variadic `printf`/`scanf`-family function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallSiteInfo {
    pub target: String,
    pub args: Vec<(String, String)>,
    pub variadic: bool,
}

/// Recover each `Call` site's prototype from the caller side.
///
/// Arity is the highest SysV argument register assigned since the
/// previous call (`rdi`..`r9` for GP classes, `xmm0`..`xmm7` for FP;
/// sub-register writes such as `edi`/`sil` count for their register,
/// and a reassignment replaces the value without duplicating the
/// argument). Missing GP/FP registers below the highest assigned
/// one are filled in, so the count is the maximum assigned index.
/// Types come from `types` for the assigned value, else the written
/// register's size (`xmm` assignments are `double`, or `float` under
/// an `F32` typing). When no register assignment was seen, the
/// statement's own `args` are used as-is with `types` types.
///
/// `printf`/`scanf`-family callees (the name contains `printf` or
/// `scanf`, covering `__printf_chk`, `fprintf`, `__isoc99_sscanf`,
/// ...) are variadic: arguments keep the caller's `types` entries
/// with no register-size coercion and no gap filling — a variadic
/// tail argument is never promoted to `long` for being in `rdx`.
///
/// Flow-insensitive within the block sequence: assignments carry
/// across blocks in statement order and are consumed (cleared) by
/// each `Call`; no dominance analysis is attempted.
pub fn infer_call_sites(ir: &IrFunction, types: &HashMap<String, String>) -> Vec<CallSiteInfo> {
    let mut sites: Vec<CallSiteInfo> = Vec::new();
    let mut assigned: Vec<ArgAssign> = Vec::new();
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } => {
                    if let Some(written) = plain_var(dst) {
                        record_arg_assign(&mut assigned, &written, src);
                    }
                }
                IrStmt::Phi { dst, .. } => {
                    if let Some(written) = plain_var(dst) {
                        record_arg_value(&mut assigned, &written, None, false);
                    }
                }
                IrStmt::Raw(s) => record_raw_arg_assign(&mut assigned, s),
                IrStmt::Call { target, args, .. } => {
                    let name =
                        plain_var(target).unwrap_or_else(|| target.text().trim().to_string());
                    let variadic = is_variadic_family(&name);
                    let resolved = if assigned.is_empty() {
                        args.iter()
                            .map(|arg| {
                                let value_name =
                                    plain_var(arg).unwrap_or_else(|| arg.text().trim().to_string());
                                let ty = arg_call_fallback_ty(arg, types);
                                (value_name, ty)
                            })
                            .collect()
                    } else if variadic {
                        assigned
                            .iter()
                            .map(|a| (a.canon.clone(), call_arg_variadic_ty(a, types)))
                            .collect()
                    } else {
                        call_arg_fixed_args(&assigned, types)
                    };
                    sites.push(CallSiteInfo {
                        target: name,
                        args: resolved,
                        variadic,
                    });
                    assigned.clear();
                }
                _ => {}
            }
        }
    }
    sites
}

/// One SysV argument-register assignment awaiting its call.
#[derive(Clone)]
struct ArgAssign {
    /// Canonical register (`rdi`, `xmm0`).
    canon: String,
    fp: bool,
    /// GP index 1..=6, FP index 0..=7.
    idx: usize,
    /// Register as written (sub-register spelling kept for sizing).
    written: String,
    /// Single variable assigned, when the source is one.
    src_var: Option<String>,
    fp32: bool,
}

/// Canonical SysV argument register for a written name:
/// `(canonical, is_fp, index)`. GP indices are 1..=6 (`rdi`..`r9`),
/// FP indices 0..=7 (`xmm0`..`xmm7`). `%` prefixes ignored.
fn sysv_arg_reg(name: &str) -> Option<(String, bool, usize)> {
    let s = name.trim().trim_start_matches('%').to_ascii_lowercase();
    let gp: &[(&str, usize)] = &[
        ("rdi", 1),
        ("edi", 1),
        ("di", 1),
        ("dil", 1),
        ("rsi", 2),
        ("esi", 2),
        ("si", 2),
        ("sil", 2),
        ("rdx", 3),
        ("edx", 3),
        ("dx", 3),
        ("dl", 3),
        ("rcx", 4),
        ("ecx", 4),
        ("cx", 4),
        ("cl", 4),
        ("r8", 5),
        ("r8d", 5),
        ("r8w", 5),
        ("r8b", 5),
        ("r9", 6),
        ("r9d", 6),
        ("r9w", 6),
        ("r9b", 6),
    ];
    for (alias, idx) in gp {
        if s == *alias {
            return Some((canon_arg_reg(false, *idx), false, *idx));
        }
    }
    if let Some(idx) = sig_fp_number(&s) {
        return Some((canon_arg_reg(true, idx), true, idx));
    }
    None
}

fn canon_arg_reg(fp: bool, idx: usize) -> String {
    if fp {
        format!("xmm{idx}")
    } else {
        ["", "rdi", "rsi", "rdx", "rcx", "r8", "r9"][idx].to_string()
    }
}

fn record_arg_assign(assigned: &mut Vec<ArgAssign>, written: &str, src: &IrValue) {
    let src_var = plain_var(src);
    let mut inner = src;
    let mut fp32 = false;
    while let IrValue::Typed { ty, inner: next } = inner {
        fp32 |= matches!(ty, IrType::F32);
        inner = next;
    }
    record_arg_value(assigned, written, src_var, fp32);
}

fn record_arg_value(
    assigned: &mut Vec<ArgAssign>,
    written: &str,
    src_var: Option<String>,
    fp32: bool,
) {
    let Some((canon, fp, idx)) = sysv_arg_reg(written) else {
        return;
    };
    if let Some(existing) = assigned.iter_mut().find(|a| a.canon == canon) {
        existing.written = written.to_string();
        existing.src_var = src_var;
        existing.fp32 = fp32;
        return;
    }
    assigned.push(ArgAssign {
        canon,
        fp,
        idx,
        written: written.to_string(),
        src_var,
        fp32,
    });
}

/// `rdi = x;` in `Raw` text: register on the left of the first
/// single `=`; the right side counts as the value only when it is
/// one name.
fn record_raw_arg_assign(assigned: &mut Vec<ArgAssign>, text: &str) {
    let Some(eq) = text.find('=') else { return };
    if text[eq..].starts_with("==") {
        return;
    }
    let lhs: Vec<&str> = text[..eq].split_whitespace().collect();
    let Some(dst) = lhs.last() else { return };
    let rhs = text[eq + 1..].trim().trim_end_matches(';').trim();
    let rhs_value = IrValue::Expr(rhs.to_string());
    let src_var = if rhs.split_whitespace().count() == 1 {
        plain_var(&rhs_value)
    } else {
        None
    };
    record_arg_value(assigned, dst, src_var, false);
}

fn is_variadic_family(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    lower.contains("printf") || lower.contains("scanf")
}

fn call_arg_fixed_ty(assign: &ArgAssign, types: &HashMap<String, String>) -> String {
    if let Some(var) = &assign.src_var {
        if let Some(ty) = types.get(var) {
            return ty.clone();
        }
    }
    if let Some(ty) = types.get(&assign.written) {
        return ty.clone();
    }
    if assign.fp {
        return if assign.fp32 {
            "float".to_string()
        } else {
            "double".to_string()
        };
    }
    match reg_size(&assign.written) {
        Some(ty) => ty.as_str().to_string(),
        None => "int".to_string(),
    }
}

fn call_arg_variadic_ty(assign: &ArgAssign, types: &HashMap<String, String>) -> String {
    if let Some(var) = &assign.src_var {
        if let Some(ty) = types.get(var) {
            return ty.clone();
        }
    }
    if let Some(ty) = types.get(&assign.canon) {
        return ty.clone();
    }
    if assign.fp {
        "double".to_string()
    } else {
        "int".to_string()
    }
}

fn call_arg_fixed_args(
    assigned: &[ArgAssign],
    types: &HashMap<String, String>,
) -> Vec<(String, String)> {
    let present: BTreeSet<&str> = assigned.iter().map(|a| a.canon.as_str()).collect();
    let mut emitted: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for assign in assigned {
        let lo = if assign.fp { 0 } else { 1 };
        for idx in lo..assign.idx {
            let placeholder = canon_arg_reg(assign.fp, idx);
            if !present.contains(placeholder.as_str()) && emitted.insert(placeholder.clone()) {
                let ty = if assign.fp { "double" } else { "long" };
                out.push((placeholder, ty.to_string()));
            }
        }
        emitted.insert(assign.canon.clone());
        out.push((assign.canon.clone(), call_arg_fixed_ty(assign, types)));
    }
    out
}

fn arg_call_fallback_ty(arg: &IrValue, types: &HashMap<String, String>) -> String {
    if let Some(var) = plain_var(arg) {
        if let Some(ty) = types.get(&var) {
            return ty.clone();
        }
        if sig_fp_number(&var).is_some() {
            return "double".to_string();
        }
    }
    "int".to_string()
}

/// Fallback evidence for one register argument that `types` does not
/// cover: the size hints and dereference (pointer) kinds of the
/// statements it appears in.
#[derive(Default)]
struct SigArgFallback {
    hints: Hints,
    ptr: Option<Ty>,
}

fn sig_collect_regular(values: &[&IrValue], fallbacks: &mut BTreeMap<usize, SigArgFallback>) {
    let mut nums = BTreeSet::new();
    for value in values {
        sig_arg_numbers_in_value(value, &mut nums);
    }
    let mut hints = Hints::default();
    for value in values {
        hints.merge(hints_of_value(value));
    }
    let mut ptrs: BTreeMap<String, Ty> = BTreeMap::new();
    for value in values {
        deref_vars(value, &mut ptrs);
    }
    for n in nums {
        let entry = fallbacks.entry(n).or_default();
        entry.hints.merge(hints);
        for (token, ty) in &ptrs {
            if sig_arg_number(token) == Some(n) {
                entry.ptr = Some(match entry.ptr {
                    Some(current) => merge(current, *ty),
                    None => *ty,
                });
            }
        }
    }
}

/// SysV FP argument index of a token (`xmm0`..`xmm7`), `%` ignored.
fn sig_fp_number(token: &str) -> Option<usize> {
    let t = token.trim().trim_start_matches('%').to_ascii_lowercase();
    let rest = t.strip_prefix("xmm")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse::<usize>().ok().filter(|n| *n <= 7)
}

fn sig_collect_fp(values: &[&IrValue], fp_args: &mut BTreeMap<usize, bool>) {
    let mut nums = BTreeSet::new();
    for value in values {
        sig_fp_numbers_in_value(value, &mut nums);
    }
    for n in nums {
        let entry = fp_args.entry(n).or_insert(false);
        if values.iter().any(|v| sig_value_is_f32_use(v, n)) {
            *entry = true;
        }
    }
}

fn sig_fp_numbers_in_value(value: &IrValue, out: &mut BTreeSet<usize>) {
    match value {
        IrValue::Reg(reg) => {
            if let Some(n) = sig_fp_number(reg) {
                out.insert(n);
            }
        }
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            for token in tokens_of_text(s) {
                if let Some(n) = sig_fp_number(&token) {
                    out.insert(n);
                }
            }
        }
        IrValue::Mem {
            base: Some(base), ..
        } => sig_fp_numbers_in_value(base, out),
        IrValue::Mem { base: None, .. } => {}
        IrValue::Typed { inner, .. } => sig_fp_numbers_in_value(inner, out),
        IrValue::Tree(e) => sig_fp_numbers_in_expr(e, out),
        _ => {}
    }
}

fn sig_fp_numbers_in_expr(expr: &IrExpr, out: &mut BTreeSet<usize>) {
    match expr {
        IrExpr::Val(v) => sig_fp_numbers_in_value(v, out),
        IrExpr::BinOp { lhs, rhs, .. } => {
            sig_fp_numbers_in_expr(lhs, out);
            sig_fp_numbers_in_expr(rhs, out);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => {
            sig_fp_numbers_in_expr(expr, out);
        }
        IrExpr::Select { cond, then, els } => {
            sig_fp_numbers_in_expr(cond, out);
            sig_fp_numbers_in_expr(then, out);
            sig_fp_numbers_in_expr(els, out);
        }
        IrExpr::Load { addr, .. } => sig_fp_numbers_in_expr(addr, out),
        IrExpr::Call { func, args } => {
            sig_fp_numbers_in_expr(func, out);
            for arg in args {
                sig_fp_numbers_in_expr(arg, out);
            }
        }
    }
}

/// Whether `xmmN` occurs under an `F32` typing in `value`.
fn sig_value_is_f32_use(value: &IrValue, n: usize) -> bool {
    match value {
        IrValue::Typed { ty, inner } => {
            if matches!(ty, IrType::F32) {
                let mut vars = BTreeSet::new();
                vars_of_value(inner, &mut vars);
                if vars.iter().any(|v| sig_fp_number(v) == Some(n)) {
                    return true;
                }
            }
            sig_value_is_f32_use(inner, n)
        }
        IrValue::Mem {
            base: Some(base), ..
        } => sig_value_is_f32_use(base, n),
        IrValue::Tree(e) => sig_expr_is_f32_use(e, n),
        _ => false,
    }
}

fn sig_expr_is_f32_use(expr: &IrExpr, n: usize) -> bool {
    match expr {
        IrExpr::Val(v) => sig_value_is_f32_use(v, n),
        IrExpr::BinOp { lhs, rhs, .. } => {
            sig_expr_is_f32_use(lhs, n) || sig_expr_is_f32_use(rhs, n)
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => sig_expr_is_f32_use(expr, n),
        IrExpr::Select { cond, then, els } => {
            sig_expr_is_f32_use(cond, n)
                || sig_expr_is_f32_use(then, n)
                || sig_expr_is_f32_use(els, n)
        }
        IrExpr::Load { addr, .. } => sig_expr_is_f32_use(addr, n),
        IrExpr::Call { func, args } => {
            sig_expr_is_f32_use(func, n) || args.iter().any(|a| sig_expr_is_f32_use(a, n))
        }
    }
}

/// The SysV `sret` pattern, provable from the body alone: `a1` is
/// written through (dereferenced) at least once, never used as a
/// value (a memory base or the final `return a1` do not count), and
/// returned unchanged (the ABI returns the hidden pointer in
/// `rax`). A plain out-pointer argument fails the return test, and
/// a returned pointer that is also read as data fails the read
/// test. Limitation: an expression using `a1` both dereferenced and
/// bare (`a1 + *a1`) reads as dereference-only here.
fn sig_detect_sret(ir: &IrFunction) -> bool {
    let mut returns_a1 = false;
    let mut writes_through = false;
    let mut reads_as_value = false;
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    writes_through |= sig_derefs_a1(dst) || sig_derefs_a1(src);
                    reads_as_value |= sig_value_reads_a1(src);
                }
                IrStmt::Phi { dst, args } => {
                    writes_through |= sig_derefs_a1(dst);
                    reads_as_value |= args.iter().any(sig_value_reads_a1);
                }
                IrStmt::Call { args, ret, .. } => {
                    reads_as_value |= args.iter().any(sig_value_reads_a1);
                    reads_as_value |= ret.as_ref().is_some_and(sig_value_reads_a1);
                }
                IrStmt::Return(Some(v)) => {
                    if plain_var(v).is_some_and(|t| sig_arg_number(&t) == Some(1)) {
                        returns_a1 = true;
                    } else {
                        reads_as_value |= sig_value_reads_a1(v);
                    }
                }
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => reads_as_value |= sig_text_reads_a1(cond),
                IrStmt::Raw(s) => {
                    let text = s.trim().trim_end_matches(';').trim();
                    if let Some(rest) = text.strip_prefix("return") {
                        let expr = rest.trim();
                        let mut toks = tokens_of_text(expr);
                        if toks.len() == 1 && sig_arg_number(&toks[0]) == Some(1) {
                            returns_a1 = true;
                            toks.clear();
                        }
                        reads_as_value |= toks.iter().any(|t| sig_arg_number(t) == Some(1));
                    } else {
                        writes_through |= sig_text_derefs_a1(s);
                        reads_as_value |= sig_text_reads_a1(s);
                    }
                }
                _ => {}
            }
        }
    }
    returns_a1 && writes_through && !reads_as_value
}

fn sig_derefs_a1(value: &IrValue) -> bool {
    let mut derefs = BTreeMap::new();
    deref_vars(value, &mut derefs);
    derefs.keys().any(|t| sig_arg_number(t) == Some(1))
}

fn sig_text_derefs_a1(text: &str) -> bool {
    let mut derefs = BTreeMap::new();
    deref_vars_text(text, &mut derefs);
    derefs.keys().any(|t| sig_arg_number(t) == Some(1))
}

/// `a1` used as a value, not merely as a memory base. Memory bases
/// (structured `Mem`, `Load` addresses, `[...]`/`*p` text) are
/// address uses, which an `sret` callee necessarily makes.
fn sig_value_reads_a1(value: &IrValue) -> bool {
    match value {
        IrValue::Reg(reg) => sig_arg_number(reg) == Some(1),
        IrValue::Imm(_) | IrValue::Sym(_) | IrValue::Mem { .. } => false,
        IrValue::Typed { inner, .. } => sig_value_reads_a1(inner),
        IrValue::Tree(e) => sig_expr_reads_a1(e),
        IrValue::Expr(s) | IrValue::Unknown(s) => sig_text_reads_a1(s),
    }
}

fn sig_expr_reads_a1(expr: &IrExpr) -> bool {
    match expr {
        IrExpr::Val(v) => sig_value_reads_a1(v),
        IrExpr::BinOp { lhs, rhs, .. } => sig_expr_reads_a1(lhs) || sig_expr_reads_a1(rhs),
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => sig_expr_reads_a1(expr),
        IrExpr::Select { cond, then, els } => {
            sig_expr_reads_a1(cond) || sig_expr_reads_a1(then) || sig_expr_reads_a1(els)
        }
        IrExpr::Load { .. } => false,
        IrExpr::Call { func, args } => {
            sig_expr_reads_a1(func) || args.iter().any(sig_expr_reads_a1)
        }
    }
}

fn sig_text_reads_a1(text: &str) -> bool {
    if !sig_text_derefs_a1(text) {
        return tokens_of_text(text)
            .iter()
            .any(|t| sig_arg_number(t) == Some(1));
    }
    let mut derefs = BTreeMap::new();
    deref_vars_text(text, &mut derefs);
    tokens_of_text(text)
        .iter()
        .any(|t| sig_arg_number(t) == Some(1) && !derefs.contains_key(t))
}

fn sig_arg_numbers_in_value(value: &IrValue, out: &mut BTreeSet<usize>) {
    match value {
        IrValue::Reg(reg) => {
            if let Some(n) = sig_arg_number(reg) {
                out.insert(n);
            }
        }
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            for token in tokens_of_text(s) {
                if let Some(n) = sig_arg_number(&token) {
                    out.insert(n);
                }
            }
        }
        IrValue::Mem {
            base: Some(base), ..
        } => sig_arg_numbers_in_value(base, out),
        IrValue::Mem { base: None, .. } => {}
        IrValue::Typed { inner, .. } => sig_arg_numbers_in_value(inner, out),
        IrValue::Tree(e) => sig_arg_numbers_in_expr(e, out),
        _ => {}
    }
}

fn sig_arg_numbers_in_expr(expr: &IrExpr, out: &mut BTreeSet<usize>) {
    match expr {
        IrExpr::Val(v) => sig_arg_numbers_in_value(v, out),
        IrExpr::BinOp { lhs, rhs, .. } => {
            sig_arg_numbers_in_expr(lhs, out);
            sig_arg_numbers_in_expr(rhs, out);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => {
            sig_arg_numbers_in_expr(expr, out);
        }
        IrExpr::Select { cond, then, els } => {
            sig_arg_numbers_in_expr(cond, out);
            sig_arg_numbers_in_expr(then, out);
            sig_arg_numbers_in_expr(els, out);
        }
        IrExpr::Load { addr, .. } => sig_arg_numbers_in_expr(addr, out),
        IrExpr::Call { func, args } => {
            sig_arg_numbers_in_expr(func, out);
            for arg in args {
                sig_arg_numbers_in_expr(arg, out);
            }
        }
    }
}

/// `a1`..`aN` argument number of a token, ignoring a `%`/`$` prefix.
fn sig_arg_number(token: &str) -> Option<usize> {
    let t = token.trim().trim_start_matches('%').trim_start_matches('$');
    let bytes = t.as_bytes();
    if bytes.len() < 2 || !matches!(bytes[0], b'a' | b'A') {
        return None;
    }
    let rest = &t[1..];
    if !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse::<usize>().ok().filter(|n| *n >= 1)
}

fn sig_lookup_arg_type(types: &HashMap<String, String>, n: usize, name: &str) -> Option<String> {
    if let Some(ty) = types.get(name) {
        return Some(ty.clone());
    }
    let mut keys: Vec<&String> = types
        .keys()
        .filter(|key| sig_arg_number(key) == Some(n))
        .collect();
    keys.sort();
    keys.first().and_then(|key| types.get(*key)).cloned()
}

fn sig_lookup_var(types: &HashMap<String, String>, var: &str) -> Option<String> {
    if let Some(ty) = types.get(var) {
        return Some(ty.clone());
    }
    match sig_arg_number(var) {
        Some(n) => sig_lookup_arg_type(types, n, &format!("a{n}")),
        None => None,
    }
}

fn sig_record_stack(stack: &mut BTreeMap<i64, u8>, offset: i64, size: u8) {
    if offset >= 16 {
        let entry = stack.entry(offset).or_insert(0);
        *entry = (*entry).max(size);
    }
}

fn sig_is_frame_reg(name: &str) -> bool {
    let s = name
        .trim()
        .trim_start_matches('%')
        .trim_start_matches('$')
        .to_ascii_lowercase();
    matches!(s.as_str(), "rbp" | "rsp" | "ebp" | "esp")
}

fn sig_collect_stack_value(value: &IrValue, stack: &mut BTreeMap<i64, u8>) {
    match value {
        IrValue::Expr(s) | IrValue::Unknown(s) => sig_collect_stack_text(s, stack),
        IrValue::Mem { base, offset, size } => {
            if let Some(base) = base {
                if let Some(disp) = sig_frame_disp_value(base) {
                    sig_record_stack(stack, disp + *offset, *size);
                }
                sig_collect_stack_value(base, stack);
            }
        }
        IrValue::Typed { inner, .. } => sig_collect_stack_value(inner, stack),
        IrValue::Tree(e) => sig_collect_stack_expr(e, stack),
        _ => {}
    }
}

fn sig_collect_stack_expr(expr: &IrExpr, stack: &mut BTreeMap<i64, u8>) {
    match expr {
        IrExpr::Val(v) => sig_collect_stack_value(v, stack),
        IrExpr::BinOp { lhs, rhs, .. } => {
            if let Some(disp) = sig_frame_disp_expr(expr) {
                sig_record_stack(stack, disp, 0);
            }
            sig_collect_stack_expr(lhs, stack);
            sig_collect_stack_expr(rhs, stack);
        }
        IrExpr::UnOp { expr, .. } | IrExpr::Cast { expr, .. } => {
            sig_collect_stack_expr(expr, stack);
        }
        IrExpr::Select { cond, then, els } => {
            sig_collect_stack_expr(cond, stack);
            sig_collect_stack_expr(then, stack);
            sig_collect_stack_expr(els, stack);
        }
        IrExpr::Load { addr, ty } => {
            if let Some(disp) = sig_frame_disp_expr(addr) {
                sig_record_stack(stack, disp, ty.bytes());
            }
            sig_collect_stack_expr(addr, stack);
        }
        IrExpr::Call { func, args } => {
            sig_collect_stack_expr(func, stack);
            for arg in args {
                sig_collect_stack_expr(arg, stack);
            }
        }
    }
}

/// Displacement of a pure frame-pointer expression (`rbp`, `rbp+16`,
/// `16+rbp`, `(long)(rbp-8)`); a lone immediate is its own
/// displacement, for use as a `BinOp` term.
fn sig_frame_disp_value(value: &IrValue) -> Option<i64> {
    match value {
        IrValue::Reg(reg) if sig_is_frame_reg(reg) => Some(0),
        IrValue::Imm(n) => Some(*n),
        IrValue::Typed { inner, .. } => sig_frame_disp_value(inner),
        IrValue::Tree(e) => sig_frame_disp_expr(e),
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            if let Some(disp) = sig_parse_frame_disp_text(s) {
                return Some(disp);
            }
            let tokens = tokens_of_text(s);
            if tokens.len() == 1 && sig_is_frame_reg(&tokens[0]) {
                Some(0)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn sig_frame_disp_expr(expr: &IrExpr) -> Option<i64> {
    match expr {
        IrExpr::Val(v) => sig_frame_disp_value(v),
        IrExpr::BinOp { op, lhs, rhs } => {
            let lhs = sig_frame_disp_expr(lhs)?;
            let rhs = sig_frame_disp_expr(rhs)?;
            match op {
                BinOp::Add => Some(lhs + rhs),
                BinOp::Sub => Some(lhs - rhs),
                _ => None,
            }
        }
        IrExpr::Cast { expr, .. } => sig_frame_disp_expr(expr),
        _ => None,
    }
}

fn sig_collect_stack_text(text: &str, stack: &mut BTreeMap<i64, u8>) {
    let stripped = strip_quoted(text);
    let mut start = 0;
    while let Some(rel) = stripped[start..].find('[') {
        let open = start + rel;
        let Some(close_rel) = stripped[open..].find(']') else {
            break;
        };
        let close = open + close_rel;
        if let Some(disp) = sig_parse_frame_disp_text(&stripped[open + 1..close]) {
            sig_record_stack(stack, disp, sig_size_before(&stripped, open));
        }
        start = close + 1;
    }
    // Parenthesised dereferences, as emitted for expression trees:
    // `*(rbp + 16)`, `*(int*)(rbp + 16)`. A group right after a name
    // is a call argument list, not a memory operand.
    for (open, _) in stripped.match_indices('(') {
        let mut depth = 0i32;
        let mut end = None;
        for (off, ch) in stripped[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + off);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = end else { continue };
        let before = stripped[..open].trim_end();
        if !matches!(before.chars().last(), Some('*' | ')')) {
            continue;
        }
        if let Some(disp) = sig_parse_frame_disp_text(&stripped[open + 1..close]) {
            sig_record_stack(stack, disp, sig_size_before(&stripped, open));
        }
    }
}

/// Displacement of bracket/parenthesis text that is only a frame
/// register and signed immediates (`rbp+16`, `rsp - 0x8`); any other
/// register or a scaled term is not a plain stack slot.
fn sig_parse_frame_disp_text(inner: &str) -> Option<i64> {
    let mut terms: Vec<(i64, String)> = Vec::new();
    let mut cur = String::new();
    let mut sign: i64 = 1;
    for ch in inner.chars() {
        if ch == '+' || ch == '-' {
            if !cur.trim().is_empty() {
                terms.push((sign, cur.trim().to_string()));
                cur = String::new();
                sign = if ch == '-' { -1 } else { 1 };
            } else if terms.is_empty() {
                sign = if ch == '-' { -1 } else { 1 };
            } else {
                cur.push(ch);
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        terms.push((sign, cur.trim().to_string()));
    }
    let mut disp: i64 = 0;
    let mut seen_base = false;
    for (sign, term) in &terms {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        if let Some(num) = sig_parse_int_token(term) {
            disp += sign * num;
            continue;
        }
        if term.contains('*')
            || term.contains('[')
            || term.contains(']')
            || term.contains('(')
            || term.contains(')')
        {
            return None;
        }
        if sig_is_frame_reg(term) && *sign > 0 && !seen_base {
            seen_base = true;
        } else {
            return None;
        }
    }
    if seen_base { Some(disp) } else { None }
}

fn sig_parse_int_token(token: &str) -> Option<i64> {
    let clean = token
        .trim()
        .trim_end_matches(|c| matches!(c, 'u' | 'U' | 'l' | 'L'));
    if clean.is_empty() {
        return None;
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16).ok()
    } else {
        clean.parse::<i64>().ok()
    }
}

/// Access size hinted by the tokens just before byte offset `pos`
/// (`byte ptr [..]`, `*(int*)(..)`); 0 when there is none.
fn sig_size_before(text: &str, pos: usize) -> u8 {
    let prefix = &text[..pos];
    let after_semi = prefix.rsplit(';').next().unwrap_or(prefix);
    let tokens = scan_tokens(after_semi, true);
    for token in tokens.iter().rev() {
        let t = token.to_ascii_lowercase();
        match t.as_str() {
            "byte" | "u8" | "i8" | "uint8" | "uint8_t" | "int8" | "int8_t" | "char" => {
                return 1;
            }
            "word" | "u16" | "i16" | "uint16" | "uint16_t" | "int16" | "int16_t" | "short" => {
                return 2;
            }
            "dword" | "u32" | "i32" | "uint32" | "uint32_t" | "int32" | "int32_t" | "int"
            | "float" => {
                return 4;
            }
            "qword" | "i64" | "int64" | "int64_t" | "u64" | "uint64" | "uint64_t" | "long"
            | "double" => {
                return 8;
            }
            _ => match reg_size(&t) {
                Some(Ty::U8) => return 1,
                Some(Ty::I16) => return 2,
                Some(Ty::I32) => return 4,
                Some(Ty::I64 | Ty::U64) => return 8,
                _ => continue,
            },
        }
    }
    0
}

fn sig_size_ty(size: u8) -> String {
    match size {
        1 => "unsigned char".to_string(),
        2 => "short".to_string(),
        8 => "long".to_string(),
        _ => "int".to_string(),
    }
}

fn sig_typed_ty(ty: IrType) -> String {
    match ty {
        IrType::Void | IrType::Unknown | IrType::I32 | IrType::U32 => "int".to_string(),
        IrType::Bool | IrType::I8 | IrType::U8 => "unsigned char".to_string(),
        IrType::I16 | IrType::U16 => "short".to_string(),
        IrType::I64 => "long".to_string(),
        IrType::U64 => "unsigned long".to_string(),
        IrType::F32 => "float".to_string(),
        IrType::F64 => "double".to_string(),
        IrType::Ptr => "void*".to_string(),
    }
}

fn sig_return_type_from_tokens(text: &str, types: &HashMap<String, String>) -> String {
    for token in tokens_of_text(text) {
        if let Some(ty) = sig_lookup_var(types, &token) {
            return ty;
        }
    }
    let hints = hints_of_text(text);
    if hints.qword || hints.large_imm {
        "long".to_string()
    } else {
        "int".to_string()
    }
}

fn sig_return_type(value: &IrValue, types: &HashMap<String, String>) -> String {
    if let Some(var) = plain_var(value) {
        if let Some(ty) = sig_lookup_var(types, &var) {
            return ty;
        }
    }
    match value {
        IrValue::Typed { ty, inner } => {
            if matches!(ty, IrType::Unknown) {
                sig_return_type(inner, types)
            } else {
                sig_typed_ty(*ty)
            }
        }
        IrValue::Mem { size, .. } => sig_size_ty(*size),
        IrValue::Tree(e) => match e.as_ref() {
            IrExpr::Load { ty, .. } => {
                if matches!(ty, IrType::Unknown) {
                    "int".to_string()
                } else {
                    sig_typed_ty(*ty)
                }
            }
            IrExpr::Cast { ty, expr } => {
                if matches!(ty, IrType::Unknown) {
                    sig_return_type(&IrValue::Tree(Box::new((**expr).clone())), types)
                } else {
                    sig_typed_ty(*ty)
                }
            }
            _ => sig_return_type_from_tokens(&value.text(), types),
        },
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            let stripped = strip_quoted(s);
            let trimmed = stripped.trim();
            if trimmed.starts_with('*') || trimmed.contains('[') {
                // A dereferenced return value has the pointee's type,
                // not the pointer's type in `types`.
                sig_size_ty(sig_size_before(s, s.len()))
            } else {
                sig_return_type_from_tokens(s, types)
            }
        }
        _ => sig_return_type_from_tokens(&value.text(), types),
    }
}

/// Width/pointer kind of an inferred type; `Unknown` is the floor and
/// renders as `int`. Signedness lives on [`Ty::polarity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TyKind {
    Unknown,
    U8,
    I16,
    I32,
    I64,
    U64,
    F32,
    F64,
    VoidPtr,
    IntPtr,
    CharPtr,
}

/// One inferred type: a width/pointer kind plus a signedness axis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ty {
    kind: TyKind,
    polarity: Polarity,
}

impl Ty {
    const Unknown: Ty = Ty {
        kind: TyKind::Unknown,
        polarity: Polarity::Unknown,
    };
    const U8: Ty = Ty {
        kind: TyKind::U8,
        polarity: Polarity::Unknown,
    };
    const I16: Ty = Ty {
        kind: TyKind::I16,
        polarity: Polarity::Unknown,
    };
    const I32: Ty = Ty {
        kind: TyKind::I32,
        polarity: Polarity::Unknown,
    };
    const I64: Ty = Ty {
        kind: TyKind::I64,
        polarity: Polarity::Unknown,
    };
    const U64: Ty = Ty {
        kind: TyKind::U64,
        polarity: Polarity::Unknown,
    };
    const F32: Ty = Ty {
        kind: TyKind::F32,
        polarity: Polarity::Unknown,
    };
    const F64: Ty = Ty {
        kind: TyKind::F64,
        polarity: Polarity::Unknown,
    };
    const VoidPtr: Ty = Ty {
        kind: TyKind::VoidPtr,
        polarity: Polarity::Unknown,
    };
    const IntPtr: Ty = Ty {
        kind: TyKind::IntPtr,
        polarity: Polarity::Unknown,
    };
    const CharPtr: Ty = Ty {
        kind: TyKind::CharPtr,
        polarity: Polarity::Unknown,
    };

    fn rank(self) -> u8 {
        match self.kind {
            TyKind::Unknown => 0,
            TyKind::U8 => 1,
            TyKind::I16 => 2,
            TyKind::I32 => 3,
            TyKind::I64 | TyKind::U64 => 4,
            TyKind::F32 => 5,
            TyKind::F64 => 6,
            TyKind::VoidPtr | TyKind::IntPtr | TyKind::CharPtr => 7,
        }
    }

    fn with_polarity(self, polarity: Polarity) -> Ty {
        if matches!(
            self.kind,
            TyKind::Unknown
                | TyKind::F32
                | TyKind::F64
                | TyKind::VoidPtr
                | TyKind::IntPtr
                | TyKind::CharPtr
        ) {
            self
        } else {
            Ty { polarity, ..self }
        }
    }

    fn as_str(&self) -> &'static str {
        match (self.kind, self.polarity) {
            (TyKind::Unknown, _) | (TyKind::I32, Polarity::Unknown | Polarity::Signed) => "int",
            (TyKind::U8, Polarity::Signed) => "signed char",
            (TyKind::U8, _) => "unsigned char",
            (TyKind::I16, Polarity::Unsigned) => "unsigned short",
            (TyKind::I16, _) => "short",
            (TyKind::I32, Polarity::Unsigned) => "unsigned int",
            (TyKind::I64, Polarity::Unknown | Polarity::Signed)
            | (TyKind::U64, Polarity::Signed) => "long",
            (TyKind::I64, Polarity::Unsigned) | (TyKind::U64, _) => "unsigned long",
            (TyKind::F32, _) => "float",
            (TyKind::F64, _) => "double",
            (TyKind::VoidPtr, _) => "void*",
            (TyKind::IntPtr, _) => "int*",
            (TyKind::CharPtr, _) => "char*",
        }
    }
}

/// Keep the higher-ranked type; within one rank keep the more specific
/// spelling (`unsigned long` over `long`, `char*` over `int*` over
/// `void*`) and merge polarity (conflict -> `Unknown`).
fn merge(a: Ty, b: Ty) -> Ty {
    if a.kind == TyKind::Unknown {
        return b;
    }
    if b.kind == TyKind::Unknown {
        return a;
    }
    if a.rank() != b.rank() {
        return if a.rank() > b.rank() { a } else { b };
    }
    let polarity = match (a.kind, b.kind) {
        (TyKind::I64, TyKind::U64) | (TyKind::U64, TyKind::I64) => Polarity::Unsigned,
        _ => a.polarity.merge(b.polarity),
    };
    let kind = match (a.kind, b.kind) {
        (TyKind::I64, TyKind::U64) | (TyKind::U64, TyKind::I64) => TyKind::U64,
        (TyKind::VoidPtr, TyKind::IntPtr) | (TyKind::IntPtr, TyKind::VoidPtr) => TyKind::IntPtr,
        (TyKind::VoidPtr, TyKind::CharPtr) | (TyKind::CharPtr, TyKind::VoidPtr) => TyKind::CharPtr,
        (TyKind::IntPtr, TyKind::CharPtr) | (TyKind::CharPtr, TyKind::IntPtr) => TyKind::CharPtr,
        _ => a.kind,
    };
    Ty { kind, polarity }
}

fn apply(state: &mut BTreeMap<String, Ty>, var: &str, ty: Ty) {
    let entry = state.entry(var.to_string()).or_insert(Ty::Unknown);
    *entry = merge(*entry, ty);
}

/// Size evidence from a register name alone (`al` => byte, `eax` =>
/// dword, `rax`/`x0`/`a0` => qword). Case-insensitive, `%` prefixes
/// (AT&T syntax) ignored.
fn reg_size(name: &str) -> Option<Ty> {
    let s = name.trim().trim_start_matches('%').to_ascii_lowercase();
    match s.as_str() {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl" => {
            return Some(Ty::U8);
        }
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => return Some(Ty::I16),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => return Some(Ty::I32),
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "rip" | "a0" => {
            return Some(Ty::I64);
        }
        _ => {}
    }
    if let Some(rest) = s.strip_prefix('r') {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = digits.parse::<u32>() {
            if (8..=15).contains(&n) {
                return Some(match &rest[digits.len()..] {
                    "b" => Ty::U8,
                    "w" => Ty::I16,
                    "d" => Ty::I32,
                    "" => Ty::I64,
                    _ => return None,
                });
            }
        }
        return None;
    }
    for (prefix, ty) in [('x', Ty::I64), ('w', Ty::I32)] {
        if let Some(rest) = s.strip_prefix(prefix) {
            if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
                if rest.parse::<u32>().is_ok_and(|n| n <= 30) {
                    return Some(ty);
                }
            }
            return None;
        }
    }
    None
}

#[derive(Default, Clone, Copy)]
struct Hints {
    byte: bool,
    word: bool,
    dword: bool,
    qword: bool,
    large_imm: bool,
    unsigned64: bool,
}

impl Hints {
    fn merge(&mut self, other: Hints) {
        self.byte |= other.byte;
        self.word |= other.word;
        self.dword |= other.dword;
        self.qword |= other.qword;
        self.large_imm |= other.large_imm;
        self.unsigned64 |= other.unsigned64;
    }
}

/// Register every variable in `values`, then apply the combined size
/// hints and dereference (pointer) evidence of the whole group: in
/// `x = *(byte p)` the `byte` sizes `x` and the dereference sizes
/// `p`, and pointer rank keeps `p` a pointer regardless of order.
fn process_values(state: &mut BTreeMap<String, Ty>, values: &[&IrValue]) {
    let mut vars = BTreeSet::new();
    for value in values {
        vars_of_value(value, &mut vars);
    }
    for var in &vars {
        apply(state, var, Ty::Unknown);
        if let Some(ty) = reg_size(var) {
            apply(state, var, ty);
        }
    }

    let mut hints = Hints::default();
    for value in values {
        hints.merge(hints_of_value(value));
    }
    if hints.byte {
        for var in &vars {
            apply(state, var, Ty::U8);
        }
    }
    if hints.word {
        for var in &vars {
            apply(state, var, Ty::I16);
        }
    }
    if hints.dword {
        for var in &vars {
            apply(state, var, Ty::I32);
        }
    }
    if hints.qword || hints.large_imm {
        let ty = if hints.unsigned64 { Ty::U64 } else { Ty::I64 };
        for var in &vars {
            apply(state, var, ty);
        }
    }

    let mut derefs: BTreeMap<String, Ty> = BTreeMap::new();
    for value in values {
        deref_vars(value, &mut derefs);
    }
    for (var, ty) in derefs {
        apply(state, &var, ty);
    }
}

fn hints_of_value(value: &IrValue) -> Hints {
    let mut hints = Hints::default();
    match value {
        IrValue::Reg(reg) => match reg_size(reg) {
            Some(Ty::U8) => hints.byte = true,
            Some(Ty::I16) => hints.word = true,
            Some(Ty::I32) => hints.dword = true,
            Some(Ty::I64 | Ty::U64) => hints.qword = true,
            _ => {}
        },
        IrValue::Imm(n) => {
            if (*n as i128).abs() > 0xFFFF {
                hints.large_imm = true;
            }
        }
        IrValue::Sym(s) | IrValue::Expr(s) | IrValue::Unknown(s) => {
            hints = hints_of_text(s);
        }
        IrValue::Mem { base, size, .. } => {
            if let Some(base) = base {
                hints = hints_of_value(base);
            }
            match size {
                1 => hints.byte = true,
                2 => hints.word = true,
                4 => hints.dword = true,
                8 => hints.qword = true,
                _ => {}
            }
        }
        IrValue::Typed { ty, inner } => {
            hints = hints_of_value(inner);
            match ty {
                IrType::Bool | IrType::I8 | IrType::U8 => hints.byte = true,
                IrType::I16 | IrType::U16 => hints.word = true,
                IrType::I32 | IrType::U32 | IrType::F32 => hints.dword = true,
                IrType::I64 | IrType::F64 | IrType::Ptr => hints.qword = true,
                IrType::U64 => {
                    hints.qword = true;
                    hints.unsigned64 = true;
                }
                IrType::Void | IrType::Unknown => {}
            }
        }
        IrValue::Tree(e) => {
            hints = hints_of_text(&e.display());
        }
    }
    hints
}

fn hints_of_text(text: &str) -> Hints {
    let mut hints = Hints::default();
    let stripped = strip_quoted(text);
    if text_has_large_imm(&stripped) {
        hints.large_imm = true;
    }
    let raw: Vec<String> = scan_tokens(&stripped, true)
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    for pair in raw.windows(2) {
        if pair[0] == "unsigned" {
            match pair[1].as_str() {
                "char" => hints.byte = true,
                "short" => hints.word = true,
                "int" => hints.dword = true,
                "long" => {
                    hints.qword = true;
                    hints.unsigned64 = true;
                }
                _ => {}
            }
        }
    }
    for token in &raw {
        match token.as_str() {
            "byte" | "u8" | "i8" | "uint8" | "uint8_t" | "int8" | "int8_t" => hints.byte = true,
            "word" | "short" | "u16" | "i16" | "uint16" | "uint16_t" | "int16" | "int16_t" => {
                hints.word = true
            }
            "dword" | "u32" | "i32" | "uint32" | "uint32_t" | "int32" | "int32_t" => {
                hints.dword = true
            }
            "qword" | "i64" | "int64" | "int64_t" => hints.qword = true,
            "u64" | "uint64" | "uint64_t" => {
                hints.qword = true;
                hints.unsigned64 = true;
            }
            "long" => hints.qword = true,
            _ => match reg_size(token) {
                Some(Ty::U8) => hints.byte = true,
                Some(Ty::I16) => hints.word = true,
                Some(Ty::I32) => hints.dword = true,
                Some(Ty::I64 | Ty::U64) => hints.qword = true,
                _ => {}
            },
        }
    }
    hints
}

fn vars_of_value(value: &IrValue, out: &mut BTreeSet<String>) {
    match value {
        IrValue::Reg(reg) => {
            out.insert(reg.clone());
        }
        IrValue::Imm(_) | IrValue::Sym(_) => {}
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            for token in tokens_of_text(s) {
                out.insert(token);
            }
        }
        IrValue::Mem {
            base: Some(base), ..
        } => vars_of_value(base, out),
        IrValue::Mem { base: None, .. } => {}
        IrValue::Typed { inner, .. } => vars_of_value(inner, out),
        IrValue::Tree(e) => {
            for token in tokens_of_text(&e.display()) {
                out.insert(token);
            }
        }
    }
}

/// Variables used as a pointer: `Mem` bases and the base/index inside
/// `[...]` or `*p` / `*(...)` in expression text. `a * b` is a
/// multiplication, not a dereference: a `*` whose left neighbour is
/// an operand (name, number, `)`, `]`) does not count.
fn deref_vars(value: &IrValue, out: &mut BTreeMap<String, Ty>) {
    match value {
        IrValue::Reg(_) | IrValue::Imm(_) | IrValue::Sym(_) => {}
        IrValue::Expr(s) | IrValue::Unknown(s) => deref_vars_text(s, out),
        IrValue::Mem {
            base: Some(base),
            size,
            ..
        } => {
            let kind = mem_ptr_ty(*size);
            let mut vars = BTreeSet::new();
            vars_of_value(base, &mut vars);
            for var in vars {
                let entry = out.entry(var).or_insert(Ty::Unknown);
                *entry = merge(*entry, kind);
            }
            deref_vars(base, out);
        }
        IrValue::Mem { base: None, .. } => {}
        IrValue::Typed { inner, .. } => deref_vars(inner, out),
        IrValue::Tree(e) => match e.as_ref() {
            IrExpr::Load { addr, ty } => {
                let kind = mem_ptr_ty(ty.bytes());
                for token in tokens_of_text(&addr.display()) {
                    let entry = out.entry(token).or_insert(Ty::Unknown);
                    *entry = merge(*entry, kind);
                }
            }
            IrExpr::Cast { expr, .. } => {
                let v = IrValue::Tree(Box::new((**expr).clone()));
                deref_vars(&v, out);
            }
            _ => deref_vars_text(&e.display(), out),
        },
    }
}

fn mem_ptr_ty(size: u8) -> Ty {
    match size {
        1 => Ty::CharPtr,
        4 => Ty::IntPtr,
        _ => Ty::VoidPtr,
    }
}

fn fp_ty_of_ir(ty: IrType) -> Option<Ty> {
    match ty {
        IrType::F32 => Some(Ty::F32),
        IrType::F64 => Some(Ty::F64),
        _ => None,
    }
}

fn combine_fp(a: Option<Ty>, b: Option<Ty>) -> Option<Ty> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if a.rank() >= b.rank() { a } else { b }),
        (Some(t), None) | (None, Some(t)) => Some(t),
        (None, None) => None,
    }
}

fn value_fp_result(value: &IrValue) -> Option<Ty> {
    match value {
        IrValue::Typed { ty, inner } => match ty {
            IrType::F32 | IrType::F64 => fp_ty_of_ir(*ty),
            IrType::Unknown | IrType::Void => value_fp_result(inner),
            _ => None,
        },
        IrValue::Tree(e) => expr_fp_result(e),
        _ => None,
    }
}

fn expr_fp_result(expr: &IrExpr) -> Option<Ty> {
    match expr {
        IrExpr::Val(v) => value_fp_result(v),
        IrExpr::BinOp { op, lhs, rhs } => {
            if op.is_comparison() {
                None
            } else {
                combine_fp(expr_fp_result(lhs), expr_fp_result(rhs))
            }
        }
        IrExpr::UnOp { op, expr } => {
            if matches!(op, crate::ir::UnOp::Neg) {
                expr_fp_result(expr)
            } else {
                None
            }
        }
        IrExpr::Cast { ty, .. } => fp_ty_of_ir(*ty),
        IrExpr::Select { then, els, .. } => combine_fp(expr_fp_result(then), expr_fp_result(els)),
        IrExpr::Load { ty, .. } => fp_ty_of_ir(*ty),
        IrExpr::Call { .. } => None,
    }
}

/// Identifiers of expression text that can carry a floating-point type:
/// string-literal contents, member names and member bases (`a->f` / `a.f`),
/// array bases (`a[i]`), keywords and callee names are skipped.
fn fp_text_vars(text: &str) -> Vec<String> {
    let stripped = strip_quoted(text);
    let chars: Vec<char> = stripped.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '$'))
            {
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            let mut p = start;
            while p > 0 && chars[p - 1].is_whitespace() {
                p -= 1;
            }
            let prev = if p > 0 { Some(chars[p - 1]) } else { None };
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            let next = if j < chars.len() {
                Some(chars[j])
            } else {
                None
            };
            let next2 = if j + 1 < chars.len() {
                Some(chars[j + 1])
            } else {
                None
            };
            let after_member =
                prev == Some('.') || (prev == Some('>') && p >= 2 && chars[p - 2] == '-');
            let before_member = next == Some('.') || (next == Some('-') && next2 == Some('>'));
            let before_index = next == Some('[');
            if !token.is_empty()
                && !is_keyword(&token)
                && !after_member
                && !before_member
                && !before_index
            {
                out.push(token);
            }
            continue;
        }
        i += 1;
    }
    out
}

fn mark_value_fp(state: &mut BTreeMap<String, Ty>, value: &IrValue, outer: Option<Ty>) {
    match value {
        IrValue::Reg(reg) => {
            if let Some(ty) = outer {
                apply(state, reg, ty);
            }
        }
        IrValue::Imm(_) | IrValue::Sym(_) => {}
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            if let Some(ty) = outer {
                for var in fp_text_vars(s) {
                    apply(state, &var, ty);
                }
            }
        }
        IrValue::Mem { base, .. } => {
            if let Some(base) = base {
                mark_value_fp(state, base, None);
            }
        }
        IrValue::Typed { ty, inner } => {
            if let Some(t) = fp_ty_of_ir(*ty) {
                mark_value_fp(state, inner, Some(t));
            } else {
                mark_value_fp(state, inner, None);
            }
        }
        IrValue::Tree(e) => mark_expr_fp(state, e, outer),
    }
}

fn mark_expr_fp(state: &mut BTreeMap<String, Ty>, expr: &IrExpr, outer: Option<Ty>) {
    match expr {
        IrExpr::Val(v) => mark_value_fp(state, v, outer),
        IrExpr::BinOp { op, lhs, rhs } => {
            let own = combine_fp(expr_fp_result(lhs), expr_fp_result(rhs));
            let ty = own.or(outer);
            if op.is_comparison() {
                if let Some(ty) = ty {
                    mark_expr_fp(state, lhs, Some(ty));
                    mark_expr_fp(state, rhs, Some(ty));
                } else {
                    mark_expr_fp(state, lhs, None);
                    mark_expr_fp(state, rhs, None);
                }
            } else if let Some(ty) = ty {
                mark_expr_fp(state, lhs, Some(ty));
                mark_expr_fp(state, rhs, Some(ty));
            } else {
                mark_expr_fp(state, lhs, None);
                mark_expr_fp(state, rhs, None);
            }
        }
        IrExpr::UnOp { op, expr } => {
            let pass = if matches!(op, crate::ir::UnOp::Neg) {
                outer
            } else {
                None
            };
            mark_expr_fp(state, expr, pass);
        }
        IrExpr::Cast { expr, .. } => {
            // A cast's result type does not type its operand: the integer
            // source of `(double)x` stays integer, and vice versa.
            mark_expr_fp(state, expr, None);
        }
        IrExpr::Select { cond, then, els } => {
            mark_expr_fp(state, cond, None);
            mark_expr_fp(state, then, outer);
            mark_expr_fp(state, els, outer);
        }
        IrExpr::Load { addr, .. } => mark_expr_fp(state, addr, None),
        IrExpr::Call { func, args } => {
            mark_expr_fp(state, func, None);
            for arg in args {
                mark_expr_fp(state, arg, None);
            }
        }
    }
}

fn collect_fp_evidence(ir: &IrFunction, state: &mut BTreeMap<String, Ty>) {
    for block in &ir.blocks {
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Assign { dst, src } | IrStmt::Store { dst, src } => {
                    mark_value_fp(state, dst, None);
                    mark_value_fp(state, src, None);
                    for (value, other) in [(src, dst), (dst, src)] {
                        if let (Some(ty), Some(var)) = (value_fp_result(value), plain_var(other)) {
                            apply(state, &var, ty);
                        }
                    }
                }
                IrStmt::Phi { dst, args } => {
                    mark_value_fp(state, dst, None);
                    for arg in args {
                        mark_value_fp(state, arg, None);
                    }
                    let ty = args
                        .iter()
                        .filter_map(value_fp_result)
                        .reduce(|a, b| combine_fp(Some(a), Some(b)).unwrap())
                        .or_else(|| value_fp_result(dst));
                    if let Some(ty) = ty {
                        if let Some(var) = plain_var(dst) {
                            apply(state, &var, ty);
                        }
                        for arg in args {
                            if value_fp_result(arg).is_none() {
                                if let Some(var) = plain_var(arg) {
                                    apply(state, &var, ty);
                                }
                            }
                        }
                    }
                }
                IrStmt::Call { target, args, ret } => {
                    mark_value_fp(state, target, None);
                    for arg in args {
                        mark_value_fp(state, arg, None);
                    }
                    if let Some(ret) = ret {
                        mark_value_fp(state, ret, None);
                    }
                }
                IrStmt::Return(Some(value)) => mark_value_fp(state, value, None),
                IrStmt::Branch {
                    cond: Some(cond), ..
                } => collect_fp_from_raw_text(state, cond),
                IrStmt::Switch { scrutinee, .. } => collect_fp_from_raw_text(state, scrutinee),
                IrStmt::Raw(text) => collect_fp_from_raw_text(state, text),
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RawFpClass {
    All(Ty),
    Compare(Ty),
    CompareSkipDest(Ty),
    IntToFp(Ty),
    FpToFp { dst: Ty, src: Ty },
    FpToInt(Ty),
    DestOnly(Ty),
    SourceOnly(Ty),
}

fn x86_raw_fp_class(m: &str) -> Option<RawFpClass> {
    let m = m.strip_prefix('v').unwrap_or(m);
    let f32 = RawFpClass::All(Ty::F32);
    let f64 = RawFpClass::All(Ty::F64);
    match m {
        "movss" => Some(f32),
        "movsd" => Some(f64),
        "addss" | "subss" | "mulss" | "divss" | "maxss" | "minss" | "sqrtss" | "rsqrtss"
        | "rcpss" => Some(f32),
        "addsd" | "subsd" | "mulsd" | "divsd" | "maxsd" | "minsd" | "sqrtsd" => Some(f64),
        "comiss" | "ucomiss" => Some(RawFpClass::Compare(Ty::F32)),
        "comisd" | "ucomisd" => Some(RawFpClass::Compare(Ty::F64)),
        "cvtsi2ss" | "cvtsi2ssq" => Some(RawFpClass::IntToFp(Ty::F32)),
        "cvtsi2sd" | "cvtsi2sdq" => Some(RawFpClass::IntToFp(Ty::F64)),
        "cvtss2sd" => Some(RawFpClass::FpToFp {
            dst: Ty::F64,
            src: Ty::F32,
        }),
        "cvtsd2ss" => Some(RawFpClass::FpToFp {
            dst: Ty::F32,
            src: Ty::F64,
        }),
        "cvttss2si" | "cvttss2siq" | "cvtss2si" | "cvtss2siq" => Some(RawFpClass::FpToInt(Ty::F32)),
        "cvttsd2si" | "cvttsd2siq" | "cvtsd2si" | "cvtsd2siq" => Some(RawFpClass::FpToInt(Ty::F64)),
        _ => None,
    }
}

/// Scalar FP register class of an AArch64 operand (`s0` -> F32,
/// `d3` -> F64), `None` for integer/immediate operands.
fn aarch64_fp_operand_ty(op: &str) -> Option<Ty> {
    let t = op.trim().trim_start_matches('%');
    let rest = t.strip_prefix('s').or_else(|| t.strip_prefix('d'))?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if t.starts_with('s') {
        Some(Ty::F32)
    } else {
        Some(Ty::F64)
    }
}

fn aarch64_raw_fp_mnemonic(m: &str) -> bool {
    matches!(
        m,
        "fadd"
            | "fsub"
            | "fmul"
            | "fdiv"
            | "fmax"
            | "fmin"
            | "fmaxnm"
            | "fminnm"
            | "fnmul"
            | "fabd"
            | "fabs"
            | "fneg"
            | "fsqrt"
            | "frintn"
            | "frintp"
            | "frintm"
            | "frintz"
            | "frinta"
            | "frintx"
            | "frinti"
            | "fmov"
            | "fcvt"
            | "scvtf"
            | "ucvtf"
            | "fcvtzs"
            | "fcvtzu"
            | "fcvtas"
            | "fcvtau"
            | "fcvtms"
            | "fcvtmu"
            | "fcvtns"
            | "fcvtnu"
            | "fcvtps"
            | "fcvtpu"
            | "fcmp"
            | "fcmpe"
            | "fccmp"
            | "fccmpe"
    )
}

fn riscv_suffix_ty(s: &str) -> Option<Ty> {
    match s {
        "s" => Some(Ty::F32),
        "d" => Some(Ty::F64),
        _ => None,
    }
}

fn riscv_raw_fp_class(m: &str) -> Option<(RawFpClass, bool)> {
    // The bool is true when the mnemonic's own first operand is an integer
    // destination (FP compare / fclass).
    match m {
        "flw" => return Some((RawFpClass::DestOnly(Ty::F32), false)),
        "fld" => return Some((RawFpClass::DestOnly(Ty::F64), false)),
        "fsw" => return Some((RawFpClass::SourceOnly(Ty::F32), false)),
        "fsd" => return Some((RawFpClass::SourceOnly(Ty::F64), false)),
        "fmv.x.w" => return Some((RawFpClass::FpToInt(Ty::F32), false)),
        "fmv.x.d" => return Some((RawFpClass::FpToInt(Ty::F64), false)),
        "fmv.w.x" => return Some((RawFpClass::IntToFp(Ty::F32), false)),
        "fmv.d.x" => return Some((RawFpClass::IntToFp(Ty::F64), false)),
        "fmv.s" => return Some((RawFpClass::All(Ty::F32), false)),
        "fmv.d" => return Some((RawFpClass::All(Ty::F64), false)),
        _ => {}
    }
    let (base, rest) = m.split_once('.')?;
    let ty = match base {
        "feq" | "flt" | "fle" | "fgt" | "fge" | "fclass" => {
            return riscv_suffix_ty(rest).map(|ty| (RawFpClass::CompareSkipDest(ty), true));
        }
        "fadd" | "fsub" | "fmul" | "fdiv" | "fsqrt" | "fmin" | "fmax" | "fsgnj" | "fsgnjn"
        | "fsgnjx" | "fmadd" | "fmsub" | "fnmsub" | "fnmadd" => riscv_suffix_ty(rest)?,
        "fcvt" => {
            let (dst, src) = rest.split_once('.')?;
            let dst_ty = riscv_suffix_ty(dst);
            let src_ty = riscv_suffix_ty(src);
            let class = match (dst_ty, src_ty) {
                (Some(dst), Some(src)) => RawFpClass::FpToFp { dst, src },
                (Some(dst), None) => RawFpClass::IntToFp(dst),
                (None, Some(src)) => RawFpClass::FpToInt(src),
                (None, None) => return None,
            };
            return Some((class, false));
        }
        _ => return None,
    };
    Some((RawFpClass::All(ty), false))
}

fn mark_raw_operand(state: &mut BTreeMap<String, Ty>, op: &str, ty: Ty) {
    let t = op.trim().trim_start_matches('%');
    if t.is_empty()
        || t.starts_with('#')
        || t.starts_with('$')
        || t.starts_with('*')
        || t.contains('[')
        || t.contains('(')
        || t.contains(')')
        || t.contains("->")
        || t.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return;
    }
    if t.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.'))
        && !is_keyword(t)
    {
        apply(state, t, ty);
    }
}

fn raw_operands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in text.chars() {
        match c {
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn assignment_lhs_before(text: &str, mnemonic_start: usize) -> Option<String> {
    let prefix = text[..mnemonic_start].trim_end();
    let before_eq = prefix.strip_suffix('=')?;
    if before_eq.ends_with(['=', '<', '>', '!']) {
        return None;
    }
    let lhs = before_eq.split_whitespace().last()?;
    let cleaned = lhs.trim();
    if !cleaned.is_empty()
        && cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
        && !is_keyword(cleaned)
    {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn apply_raw_fp_class(
    state: &mut BTreeMap<String, Ty>,
    class: RawFpClass,
    lhs: Option<&str>,
    ops: &[String],
    skip_first: bool,
) {
    let has_lhs = lhs.is_some();
    match class {
        RawFpClass::All(ty) => {
            if let Some(lhs) = lhs {
                apply(state, lhs, ty);
            }
            for op in ops {
                mark_raw_operand(state, op, ty);
            }
        }
        RawFpClass::Compare(ty) => {
            for op in ops {
                mark_raw_operand(state, op, ty);
            }
        }
        RawFpClass::CompareSkipDest(ty) => {
            if has_lhs {
                for op in ops {
                    mark_raw_operand(state, op, ty);
                }
            } else {
                for op in ops.iter().skip(1) {
                    mark_raw_operand(state, op, ty);
                }
            }
        }
        RawFpClass::IntToFp(ty) => {
            if let Some(lhs) = lhs {
                apply(state, lhs, ty);
            } else if let Some(first) = ops.first() {
                mark_raw_operand(state, first, ty);
            }
        }
        RawFpClass::FpToFp { dst, src } => {
            if let Some(lhs) = lhs {
                apply(state, lhs, dst);
                for op in ops {
                    mark_raw_operand(state, op, src);
                }
            } else {
                if let Some(first) = ops.first() {
                    mark_raw_operand(state, first, dst);
                }
                for op in ops.iter().skip(1) {
                    mark_raw_operand(state, op, src);
                }
            }
        }
        RawFpClass::FpToInt(src) => {
            if has_lhs {
                for op in ops {
                    mark_raw_operand(state, op, src);
                }
            } else {
                for op in ops.iter().skip(1) {
                    mark_raw_operand(state, op, src);
                }
            }
        }
        RawFpClass::DestOnly(ty) => {
            if let Some(lhs) = lhs {
                apply(state, lhs, ty);
            } else if let Some(first) = ops.first() {
                mark_raw_operand(state, first, ty);
            }
        }
        RawFpClass::SourceOnly(ty) => {
            let start = if skip_first { 1 } else { 0 };
            for op in ops.iter().skip(start) {
                mark_raw_operand(state, op, ty);
            }
        }
    }
}

fn collect_fp_from_raw_text(state: &mut BTreeMap<String, Ty>, text: &str) {
    collect_fp_from_raw_instruction(state, text);
    collect_fp_from_raw_casts(state, text);
}

fn collect_fp_from_raw_instruction(state: &mut BTreeMap<String, Ty>, text: &str) {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '.'))
            {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            let lower = word.to_ascii_lowercase();
            let start_byte: usize = chars[..start].iter().map(|c| c.len_utf8()).sum();
            let lhs = assignment_lhs_before(text, start_byte);
            // Find the operand span after this token; stop at `;`, newline
            // or the end of a `/* ... */` comment.
            let mut end = i;
            while end < chars.len() && chars[end] != ';' && chars[end] != '\n' {
                if chars[end] == '*' && end + 1 < chars.len() && chars[end + 1] == '/' {
                    break;
                }
                end += 1;
            }
            let operand_text: String = chars[i..end].iter().collect();
            let ops = raw_operands(operand_text.trim().trim_end_matches("*/").trim());

            if let Some(class) = x86_raw_fp_class(&lower) {
                apply_raw_fp_class(state, class, lhs.as_deref(), &ops, false);
                i = end;
                continue;
            }
            if let Some((class, skip_first)) = riscv_raw_fp_class(&lower) {
                apply_raw_fp_class(state, class, lhs.as_deref(), &ops, skip_first);
                i = end;
                continue;
            }
            if aarch64_raw_fp_mnemonic(&lower)
                || ((lower.starts_with("ldr")
                    || lower.starts_with("str")
                    || lower == "ldp"
                    || lower == "stp")
                    && ops.iter().any(|op| aarch64_fp_operand_ty(op).is_some()))
            {
                let mut found = None;
                for op in &ops {
                    if let Some(ty) = aarch64_fp_operand_ty(op) {
                        mark_raw_operand(state, op, ty);
                        found = Some(ty);
                    }
                }
                if let (Some(lhs), Some(ty)) = (lhs.as_deref(), found) {
                    apply(state, lhs, ty);
                }
                i = end;
                continue;
            }
        } else {
            i += 1;
        }
    }
}

fn collect_fp_from_raw_casts(state: &mut BTreeMap<String, Ty>, text: &str) {
    // Simple typed declarations and C-style assignment casts: `float x;`,
    // `v = (double)w;`. A cast types its destination, not its source.
    let raw = text.trim();
    let raw = raw.split("//").next().unwrap_or(raw).trim();
    let raw = raw
        .find("/*")
        .map_or(raw, |idx| raw[..idx].trim());
    let line = raw.trim_end_matches(';').trim();
    for (kw, ty) in [("float", Ty::F32), ("double", Ty::F64)] {
        if let Some(rest) = line.strip_prefix(kw) {
            if rest.chars().next().is_some_and(char::is_whitespace) {
                let rest = rest.trim_start();
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && !is_keyword(&name) {
                    let tail = rest[name.len()..].trim_start();
                    if tail.is_empty() || tail.starts_with('=') || tail.starts_with('[') {
                        apply(state, &name, ty);
                        return;
                    }
                }
            }
        }
    }
    let Some((lhs, rhs)) = line.split_once('=') else {
        return;
    };
    if lhs.ends_with(['=', '<', '>', '!']) || rhs.starts_with('=') {
        return;
    }
    let lhs = lhs.trim();
    if lhs.is_empty()
        || !lhs
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
    {
        return;
    }
    let rhs = rhs.trim();
    for (kw, ty) in [("float", Ty::F32), ("double", Ty::F64)] {
        let cast_double_paren = format!("({kw})");
        let cast_ptr = format!("*({kw}*)");
        let cast_ptr_sp = format!("*({kw} *)");
        if rhs.starts_with(&cast_double_paren)
            || rhs.starts_with(&cast_ptr)
            || rhs.starts_with(&cast_ptr_sp)
        {
            apply(state, lhs, ty);
            return;
        }
    }
}

fn deref_vars_text(text: &str, out: &mut BTreeMap<String, Ty>) {
    let stripped = strip_quoted(text);
    let raw: Vec<String> = scan_tokens(&stripped, true)
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let kind = if raw.iter().any(|t| t == "byte") {
        Ty::CharPtr
    } else if raw.iter().any(|t| t == "dword") {
        Ty::IntPtr
    } else {
        Ty::VoidPtr
    };
    let chars: Vec<char> = stripped.chars().collect();

    let mut add_tokens = |inner: &str, out: &mut BTreeMap<String, Ty>| {
        for token in tokens_of_text(inner) {
            let entry = out.entry(token).or_insert(Ty::Unknown);
            *entry = merge(*entry, kind);
        }
    };

    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            let start = i + 1;
            let mut j = start;
            while j < chars.len() && chars[j] != ']' {
                j += 1;
            }
            let inner: String = chars[start..j].iter().collect();
            add_tokens(&inner, out);
            i = j + 1;
            continue;
        }
        i += 1;
    }

    for i in 0..chars.len() {
        if chars[i] != '*' {
            continue;
        }
        let prev = chars[..i]
            .iter()
            .rev()
            .copied()
            .find(|c| !c.is_whitespace());
        if let Some(p) = prev {
            if p.is_ascii_alphanumeric() || matches!(p, '_' | '$' | ')' | ']' | '.') {
                continue;
            }
        }
        let mut j = i + 1;
        while j < chars.len() && chars[j].is_whitespace() {
            j += 1;
        }
        if j >= chars.len() {
            continue;
        }
        if chars[j] == '(' {
            let mut depth = 0i32;
            let mut end = chars.len();
            for k in j..chars.len() {
                match chars[k] {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let inner: String = chars[j + 1..end].iter().collect();
            add_tokens(&inner, out);
        } else if chars[j].is_ascii_alphabetic() || chars[j] == '_' || chars[j] == '$' {
            let start = j;
            while j < chars.len()
                && (chars[j].is_ascii_alphanumeric() || matches!(chars[j], '_' | '$' | '.'))
            {
                j += 1;
            }
            let mut token: String = chars[start..j].iter().collect();
            while token.ends_with('.') {
                token.pop();
            }
            if !token.is_empty() && !is_keyword(&token) {
                let entry = out.entry(token).or_insert(Ty::Unknown);
                *entry = merge(*entry, kind);
            }
        }
    }
}

/// The single variable a value just is: a register, or expression
/// text that is one name optionally parenthesised (`v1`, `(v1)`).
fn plain_var(value: &IrValue) -> Option<String> {
    match value {
        IrValue::Reg(reg) => Some(reg.clone()),
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            let tokens = tokens_of_text(s);
            if tokens.len() != 1 {
                return None;
            }
            let stripped = strip_quoted(s);
            let core = stripped
                .trim()
                .trim_start_matches('(')
                .trim_end_matches(')')
                .trim();
            if core == tokens[0] {
                Some(tokens[0].clone())
            } else {
                None
            }
        }
        IrValue::Typed { inner, .. } => plain_var(inner),
        IrValue::Tree(e) => match e.as_ref() {
            IrExpr::Val(v) => plain_var(v),
            _ => None,
        },
        _ => None,
    }
}

fn value_is_string_literal(value: &IrValue) -> bool {
    match value {
        IrValue::Sym(s) | IrValue::Expr(s) | IrValue::Unknown(s) => s.contains('"'),
        _ => false,
    }
}

fn value_is_address_of(value: &IrValue) -> bool {
    match value {
        IrValue::Expr(s) | IrValue::Unknown(s) => {
            let stripped = strip_quoted(s);
            if stripped.trim_start().starts_with('&') {
                return true;
            }
            scan_tokens(&stripped, true)
                .iter()
                .any(|t| t.eq_ignore_ascii_case("lea"))
        }
        _ => false,
    }
}

/// Identifier tokens of expression text: string-literal contents,
/// numeric literals (so the `x1A` of `0x1A` is not a name), keywords
/// and callee names (a token right before `(`) are dropped.
fn tokens_of_text(text: &str) -> Vec<String> {
    scan_tokens(&strip_quoted(text), false)
}

/// With `keep_all`, keywords and callee names are kept too (hint
/// detection needs the `byte`/`u8` tokens that the filter drops).
fn scan_tokens(text: &str, keep_all: bool) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_ascii_digit() {
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '.'))
            {
                i += 1;
            }
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' || c == '$' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '$' | '.'))
            {
                i += 1;
            }
            let mut token: String = chars[start..i].iter().collect();
            while token.ends_with('.') {
                token.pop();
            }
            if token.is_empty() {
                continue;
            }
            let mut j = i;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            let callee = j < chars.len() && chars[j] == '(';
            if keep_all || (!callee && !is_keyword(&token)) {
                out.push(token);
            }
            continue;
        }
        i += 1;
    }
    out
}

fn is_keyword(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "byte"
            | "word"
            | "dword"
            | "qword"
            | "ptr"
            | "unsigned"
            | "signed"
            | "char"
            | "short"
            | "int"
            | "long"
            | "void"
            | "float"
            | "double"
            | "const"
            | "volatile"
            | "restrict"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "sizeof"
            | "return"
            | "if"
            | "else"
            | "while"
            | "for"
            | "do"
            | "goto"
            | "true"
            | "false"
            | "null"
            | "nullptr"
            | "lea"
            | "call"
    )
}

/// Drop the contents of `'...'` and `"..."` literals (escapes honoured
/// roughly), so words inside a string never become variable names.
fn strip_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in text.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                out.push(' ');
            }
            _ => out.push(ch),
        }
    }
    out
}

fn text_has_large_imm(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            if token_is_large(&token) {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn token_is_large(token: &str) -> bool {
    let clean: String = token.chars().filter(|c| *c != '_').collect();
    let lower = clean.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(|c| c == 'u' || c == 'l');
    if let Some(hex) = trimmed.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).is_ok_and(|v| v > 0xFFFF)
    } else {
        let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u64>().is_ok_and(|v| v > 0xFFFF)
    }
}
