//! Best-effort WebAssembly-to-C stack decompiler.
//!
//! Stack-to-locals simulation over the `wasm` sweep output
//! (`isa::wasm` via `formats::wasm`), mirroring `cil.rs`/`pcode.rs`.
//!
//! Loader facts (verified in `src/isa/wasm.rs`/`src/formats/wasm.rs`):
//! mnemonics are canonical (`local.get`, `i32.add`, `call`); index
//! operands are decimal strings; memargs are `align=A offset=O`;
//! blocktypes are ``/`i32`/`$typeN`; `call_indirect` is
//! `type T, table K`; typed `select` carries types; `br_table` is
//! `N targets [d, ...; default D]`; `memory.size`/`grow` carry ``
//! (mem 0) or the memidx. `target` is always `None` (index-space
//! operands), so branch labels are computed from block nesting:
//! `L0`, `L1`, ... in opening order, emitted only when targeted
//! (at a loop header, after a block/if close).
//!
//! The loader stores `func.prototype` as
//! `func name(types) [-> types]` (bare types, unnamed) or the bare
//! name. Params are the first locals, rendered `a0`, `a1`, ... in
//! the body (header verbatim); declared locals are `V_<index>`.
//! Local types are not stored (locals decl parsed for length and
//! discarded), so declared locals default to `i32`. No global
//! names/types are stored: `global_<idx>`. Imported functions are
//! `db.imports` (`module.name`, type index discarded) so their
//! arity is unknown; defined callees (global index minus
//! `db.imports.len()`) take arity/result from their prototype.
//!
//! Choices: conversions are casts `(i32)(x)`; `clz`/`ctz`/`popcnt`
//! are calls `clz32(x)`; `rotl`/`rotr`/`copysign`/float `min`/`max`
//! are calls (`rotl_i32(a, b)`, `fmin(a, b)`); `memory_size()` /
//! `memory_grow(n)` (memidx ignored); `call_indirect_<type>(fn
//! /* ... */)` (type section not stored, only the index operand
//! popped). Unknown ops (`.inst`: SIMD/atomics/GC/exceptions/
//! `call_ref`) are `/* wasm: ... */` comments, stack effect not
//! simulated. Unknown-arity calls keep cil's `/* ... */` and pop
//! nothing. Status: RESEARCH (best-effort).

use crate::model::{Database, Function, PseudoLine};
use std::collections::{BTreeSet, HashSet};

#[derive(Clone, Debug)]
enum Val {
    Imm(String),
    Expr(String),
}
impl Val {
    fn text(&self) -> &str {
        match self {
            Val::Imm(s) | Val::Expr(s) => s,
        }
    }
}
fn push(stack: &mut Vec<Val>, v: Val) {
    if stack.len() < 256 {
        stack.push(v);
    }
}
fn pop(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or_else(|| Val::Expr("/*stack*/".into()))
}
fn binary(stack: &mut Vec<Val>, op: &str) {
    let b = pop(stack);
    let a = pop(stack);
    push(
        stack,
        Val::Expr(format!("({} {op} {})", a.text(), b.text())),
    );
}
fn pop_call_args(stack: &mut Vec<Val>, count: usize) -> String {
    let mut args = Vec::new();
    for _ in 0..count {
        args.push(pop(stack).text().to_string());
    }
    args.reverse();
    args.join(", ")
}
fn emit(out: &mut Vec<PseudoLine>, indent: u8, text: String, addr: Option<u64>) {
    out.push(PseudoLine::new(indent, text, addr));
}
fn parse_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}
fn memarg_offset(operands: &str) -> u64 {
    let Some(at) = operands.find("offset=") else {
        return 0;
    };
    let digits: String = operands[at + 7..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().unwrap_or(0)
}
fn addr_expr(base: &Val, off: u64) -> String {
    if off == 0 {
        base.text().into()
    } else {
        format!("{} + {off}", base.text())
    }
}
fn clean_call_name(name: &str) -> String {
    name.replace('.', "_")
}

/// (param count, has-result) from a prototype: the loader form
/// (`func name(types) [-> types]`) gives both, a C-style prototype
/// the count only, a bare name `(None, None)`.
fn parse_sig(prototype: &str) -> (Option<usize>, Option<bool>) {
    let Some(open) = prototype.find('(') else {
        return (None, None);
    };
    let (mut depth, mut close) = (0i32, None);
    for (i, c) in prototype[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return (None, None);
    };
    let inner = prototype[open + 1..close].trim();
    let params = if inner.is_empty() || inner == "void" {
        Some(0)
    } else {
        Some(inner.split(',').filter(|p| !p.trim().is_empty()).count())
    };
    let has_result = prototype
        .trim_start()
        .starts_with("func ")
        .then(|| prototype[close + 1..].contains("->"));
    (params, has_result)
}

/// (name, arity, has-result) for `call` operand `idx`: import name,
/// defined function name, or `func_<idx>` fallback.
fn resolve_call(db: &Database, idx: u32) -> (String, Option<usize>, Option<bool>) {
    if let Some(imp) = db.imports.get(idx as usize) {
        return (clean_call_name(&imp.name), None, None);
    }
    if let Some(def) = idx.checked_sub(db.imports.len() as u32) {
        if let Some(f) = db.functions.get(def as usize) {
            let (arity, has_result) = parse_sig(&f.prototype);
            let name = if f.name.is_empty() {
                format!("func_{idx}")
            } else {
                clean_call_name(&f.name)
            };
            return (name, arity, has_result);
        }
    }
    (format!("func_{idx}"), None, None)
}
fn binary_op(suffix: &str) -> Option<&'static str> {
    Some(match suffix {
        "add" => "+",
        "sub" => "-",
        "mul" => "*",
        "div_s" | "div_u" | "div" => "/",
        "rem_s" | "rem_u" => "%",
        "and" => "&",
        "or" => "|",
        "xor" => "^",
        "shl" => "<<",
        "shr_s" | "shr_u" => ">>",
        "eq" => "==",
        "ne" => "!=",
        "lt_s" | "lt_u" | "lt" => "<",
        "gt_s" | "gt_u" | "gt" => ">",
        "le_s" | "le_u" | "le" => "<=",
        "ge_s" | "ge_u" | "ge" => ">=",
        _ => return None,
    })
}
const CONVERSIONS: &str = "wrap_i64 trunc_f32_s trunc_f32_u trunc_f64_s trunc_f64_u \
    extend_i32_s extend_i32_u extend8_s extend16_s extend32_s convert_i32_s convert_i32_u \
    convert_i64_s convert_i64_u demote_f64 promote_f32 reinterpret_f32 reinterpret_f64 \
    reinterpret_i32 reinterpret_i64";
fn conversion_dest<'a>(prefix: &'a str, suffix: &str) -> Option<&'a str> {
    let is_conv =
        suffix.starts_with("trunc_sat_") || CONVERSIONS.split_whitespace().any(|c| c == suffix);
    (is_conv && matches!(prefix, "i32" | "i64" | "f32" | "f64")).then_some(prefix)
}
#[derive(Clone, Copy, PartialEq)]
enum Construct {
    Block,
    Loop,
    If,
}
/// Branch label depths: the `br`/`br_if` operand, or every
/// `br_table` target plus its default.
fn branch_depths(mnemonic: &str, operands: &str) -> Vec<u32> {
    if mnemonic != "br_table" {
        return parse_u32(operands).into_iter().collect();
    }
    let mut out = Vec::new();
    if let Some(open) = operands.find('[') {
        let list = operands[open + 1..].split(';').next().unwrap_or("");
        out.extend(list.split(',').filter_map(parse_u32));
    }
    if let Some(at) = operands.find("default ") {
        out.extend(parse_u32(&operands[at + 8..]));
    }
    out
}
fn label_for(stack: &[usize], depth: u32) -> String {
    let depth = depth as usize;
    if depth < stack.len() {
        format!("L{}", stack[stack.len() - 1 - depth])
    } else {
        format!("L_unknown_{depth}")
    }
}

pub fn decompile_webasm(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let mut lines: Vec<PseudoLine> = Vec::new();
    let name = if func.name.is_empty() {
        "func"
    } else {
        &func.name
    };
    let proto = if func.prototype.is_empty() {
        format!("void {name}()")
    } else {
        func.prototype.clone()
    };
    emit(&mut lines, 0, proto, Some(func.addr));
    emit(&mut lines, 0, "{".into(), Some(func.addr));
    if func.instructions.is_empty() {
        emit(&mut lines, 1, "// no wasm body".into(), Some(func.addr));
        emit(&mut lines, 0, "}".into(), Some(func.end));
        return lines;
    }
    let (param_count, func_has_result) = parse_sig(&func.prototype);
    let param_count = param_count.unwrap_or(0);
    let local_name = |idx: u32| {
        if (idx as usize) < param_count {
            format!("a{idx}")
        } else {
            format!("V_{idx}")
        }
    };
    // Declared (non-param) locals actually touched; `i32` default
    // (no local types stored, see module doc).
    let touched: BTreeSet<u32> = func
        .instructions
        .iter()
        .filter(|i| matches!(i.mnemonic.as_str(), "local.get" | "local.set" | "local.tee"))
        .filter_map(|i| parse_u32(&i.operands))
        .filter(|&n| (n as usize) >= param_count)
        .collect();
    for idx in touched {
        emit(&mut lines, 1, format!("i32 {};", local_name(idx)), None);
    }
    // Constructs some branch targets (label lines emitted for these).
    let mut targeted: HashSet<usize> = HashSet::new();
    {
        let (mut stack, mut next_id) = (Vec::new(), 0usize);
        for ins in &func.instructions {
            match ins.mnemonic.as_str() {
                "block" | "loop" | "if" => {
                    stack.push(next_id);
                    next_id += 1;
                }
                "end" => {
                    stack.pop();
                }
                "br" | "br_if" | "br_table" => {
                    for d in branch_depths(&ins.mnemonic, &ins.operands) {
                        let d = d as usize;
                        if d < stack.len() {
                            targeted.insert(stack[stack.len() - 1 - d]);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let (mut stack, mut constructs, mut next_id, mut if_depth) =
        (Vec::new(), Vec::<(usize, Construct)>::new(), 0usize, 0usize);
    let stmt = |d: usize| (1 + d).min(u8::MAX as usize) as u8;

    let total = func.instructions.len();
    for (idx, ins) in func.instructions.iter().enumerate() {
        let (m, op, addr) = (ins.mnemonic.as_str(), ins.operands.trim(), Some(ins.addr));
        let ind = stmt(if_depth);
        let (prefix, suffix) = m.split_once('.').unwrap_or(("", m));
        match m {
            "nop" => {}
            "unreachable" => {
                emit(&mut lines, ind, "unreachable;".into(), addr);
                stack.clear();
            }
            "drop" => {
                let v = pop(&mut stack);
                emit(&mut lines, ind, format!("/* drop */ {};", v.text()), addr);
            }
            "select" => {
                let (c, v2, v1) = (pop(&mut stack), pop(&mut stack), pop(&mut stack));
                push(
                    &mut stack,
                    Val::Expr(format!(
                        "({} != 0 ? {} : {})",
                        c.text(),
                        v1.text(),
                        v2.text()
                    )),
                );
            }
            "return" => {
                match func_has_result {
                    Some(true) => {
                        let v = pop(&mut stack);
                        emit(&mut lines, ind, format!("return {};", v.text()), addr);
                    }
                    Some(false) => emit(&mut lines, ind, "return;".into(), addr),
                    None => {
                        if let Some(v) = stack.pop() {
                            emit(&mut lines, ind, format!("return {};", v.text()), addr);
                        } else {
                            emit(&mut lines, ind, "return;".into(), addr);
                        }
                    }
                }
                stack.clear();
            }
            "local.get" => push(&mut stack, Val::Imm(local_name(parse_u32(op).unwrap_or(0)))),
            "local.set" => {
                let v = pop(&mut stack);
                emit(
                    &mut lines,
                    ind,
                    format!("{} = {};", local_name(parse_u32(op).unwrap_or(0)), v.text()),
                    addr,
                );
            }
            "local.tee" => {
                let nm = local_name(parse_u32(op).unwrap_or(0));
                let v = pop(&mut stack);
                emit(&mut lines, ind, format!("{nm} = {};", v.text()), addr);
                push(&mut stack, Val::Imm(nm));
            }
            "global.get" => push(
                &mut stack,
                Val::Imm(format!("global_{}", parse_u32(op).unwrap_or(0))),
            ),
            "global.set" => {
                let v = pop(&mut stack);
                emit(
                    &mut lines,
                    ind,
                    format!("global_{} = {};", parse_u32(op).unwrap_or(0), v.text()),
                    addr,
                );
            }
            "table.get" => {
                let (t, i) = (parse_u32(op).unwrap_or(0), pop(&mut stack));
                push(&mut stack, Val::Expr(format!("table_{t}[{}]", i.text())));
            }
            "table.set" => {
                let (t, val, i) = (parse_u32(op).unwrap_or(0), pop(&mut stack), pop(&mut stack));
                emit(
                    &mut lines,
                    ind,
                    format!("table_{t}[{}] = {};", i.text(), val.text()),
                    addr,
                );
            }
            "i32.const" | "i64.const" | "f32.const" | "f64.const" => push(
                &mut stack,
                Val::Imm(if op.is_empty() { "0".into() } else { op.into() }),
            ),
            "memory.size" => push(&mut stack, Val::Expr("memory_size()".into())),
            "memory.grow" => {
                let v = pop(&mut stack);
                push(&mut stack, Val::Expr(format!("memory_grow({})", v.text())));
            }
            "memory.init" | "memory.copy" | "memory.fill" | "table.init" | "table.copy"
            | "table.fill" => {
                for _ in 0..3 {
                    pop(&mut stack);
                }
                emit(&mut lines, ind, format!("/* wasm: {m} {op} */"), addr);
            }
            "table.grow" => {
                let v = pop(&mut stack);
                emit(&mut lines, ind, format!("/* wasm: {m} {op} */"), addr);
                push(&mut stack, Val::Expr(format!("table_grow({})", v.text())));
            }
            "table.size" => push(&mut stack, Val::Expr("table_size()".into())),
            "data.drop" | "elem.drop" => {
                emit(&mut lines, ind, format!("/* wasm: {m} {op} */"), addr)
            }
            "ref.null" => push(&mut stack, Val::Imm("NULL".into())),
            "ref.func" => push(
                &mut stack,
                Val::Expr(format!(
                    "&{}",
                    resolve_call(db, parse_u32(op).unwrap_or(0)).0
                )),
            ),
            "ref.is_null" => {
                let a = pop(&mut stack);
                push(&mut stack, Val::Expr(format!("({} == NULL)", a.text())));
            }
            "call" | "return_call" => {
                let (target, arity, has_result) = resolve_call(db, parse_u32(op).unwrap_or(0));
                let is_return = m == "return_call";
                match arity {
                    Some(n) => {
                        let call = format!("{target}({})", pop_call_args(&mut stack, n));
                        if is_return && has_result != Some(false) {
                            emit(&mut lines, ind, format!("return {call};"), addr);
                        } else if is_return || has_result == Some(false) {
                            emit(&mut lines, ind, format!("{call};"), addr);
                        } else {
                            push(&mut stack, Val::Expr(call));
                        }
                    }
                    None => {
                        let call = format!("{target}(/* ... */)");
                        if is_return {
                            emit(&mut lines, ind, format!("return {call};"), addr);
                        } else {
                            push(&mut stack, Val::Expr(call));
                        }
                    }
                }
            }
            "call_indirect" | "return_call_indirect" => {
                let fidx = pop(&mut stack);
                let ty = op
                    .strip_prefix("type ")
                    .and_then(|r| r.split(',').next())
                    .map(str::trim)
                    .unwrap_or("?");
                let call = format!("call_indirect_{ty}({} /* ... */)", fidx.text());
                if m == "return_call_indirect" {
                    emit(&mut lines, ind, format!("return {call};"), addr);
                } else {
                    push(&mut stack, Val::Expr(call));
                }
            }
            "block" => {
                constructs.push((next_id, Construct::Block));
                next_id += 1;
            }
            "loop" => {
                if targeted.contains(&next_id) {
                    emit(&mut lines, 0, format!("L{next_id}:"), addr);
                }
                constructs.push((next_id, Construct::Loop));
                next_id += 1;
            }
            "if" => {
                let cond = pop(&mut stack);
                emit(&mut lines, ind, format!("if ({}) {{", cond.text()), addr);
                constructs.push((next_id, Construct::If));
                next_id += 1;
                if_depth += 1;
            }
            "else" => {
                if if_depth == 0 {
                    emit(&mut lines, ind, "/* wasm: else */".into(), addr);
                } else {
                    emit(&mut lines, stmt(if_depth - 1), "} else {".into(), addr);
                }
            }
            "end" => match constructs.pop() {
                Some((id, Construct::Block)) => {
                    if targeted.contains(&id) {
                        emit(&mut lines, 0, format!("L{id}:"), addr);
                    }
                }
                Some((id, Construct::If)) => {
                    if_depth = if_depth.saturating_sub(1);
                    emit(&mut lines, stmt(if_depth), "}".into(), addr);
                    if targeted.contains(&id) {
                        emit(&mut lines, 0, format!("L{id}:"), addr);
                    }
                }
                Some((_, Construct::Loop)) => {}
                None => {
                    // The function body's own `end`: a result is
                    // commonly left on the stack with no explicit
                    // `return` opcode (e.g. examples/wasm/add.wasm).
                    if idx + 1 == total && func_has_result != Some(false) && !stack.is_empty() {
                        let v = pop(&mut stack);
                        emit(&mut lines, ind, format!("return {};", v.text()), addr);
                    }
                }
            },
            "br" => {
                let ids: Vec<usize> = constructs.iter().map(|(id, _)| *id).collect();
                emit(
                    &mut lines,
                    ind,
                    format!("goto {};", label_for(&ids, parse_u32(op).unwrap_or(0))),
                    addr,
                );
            }
            "br_if" => {
                let cond = pop(&mut stack);
                let ids: Vec<usize> = constructs.iter().map(|(id, _)| *id).collect();
                emit(
                    &mut lines,
                    ind,
                    format!(
                        "if ({} != 0) goto {};",
                        cond.text(),
                        label_for(&ids, parse_u32(op).unwrap_or(0))
                    ),
                    addr,
                );
            }
            "br_table" => {
                let idx = pop(&mut stack);
                let ids: Vec<usize> = constructs.iter().map(|(id, _)| *id).collect();
                let depths = branch_depths(m, op);
                emit(&mut lines, ind, format!("switch ({}) {{", idx.text()), addr);
                if depths.is_empty() {
                    emit(
                        &mut lines,
                        ind,
                        "/* wasm: br_table (no targets parsed) */".into(),
                        addr,
                    );
                } else {
                    let (cases, default) = depths.split_at(depths.len() - 1);
                    for (i, d) in cases.iter().enumerate() {
                        emit(
                            &mut lines,
                            ind,
                            format!("case {i}: goto {};", label_for(&ids, *d)),
                            addr,
                        );
                    }
                    emit(
                        &mut lines,
                        ind,
                        format!("default: goto {};", label_for(&ids, default[0])),
                        addr,
                    );
                }
                emit(&mut lines, ind, "}".into(), addr);
            }
            _ => {
                let off = memarg_offset(op);
                let typed = matches!(prefix, "i32" | "i64" | "f32" | "f64");
                if typed && m.contains(".load") {
                    let base = pop(&mut stack);
                    push(
                        &mut stack,
                        Val::Expr(format!("*({prefix}*)({})", addr_expr(&base, off))),
                    );
                } else if typed && m.contains(".store") {
                    let (val, base) = (pop(&mut stack), pop(&mut stack));
                    emit(
                        &mut lines,
                        ind,
                        format!("*({prefix}*)({}) = {};", addr_expr(&base, off), val.text()),
                        addr,
                    );
                } else if suffix == "eqz" && matches!(prefix, "i32" | "i64") {
                    let a = pop(&mut stack);
                    push(&mut stack, Val::Expr(format!("({} == 0)", a.text())));
                } else if matches!(suffix, "clz" | "ctz" | "popcnt")
                    && matches!(prefix, "i32" | "i64")
                {
                    let a = pop(&mut stack);
                    push(
                        &mut stack,
                        Val::Expr(format!("{suffix}{}({})", &prefix[1..], a.text())),
                    );
                } else if matches!(suffix, "min" | "max" | "copysign")
                    && matches!(prefix, "f32" | "f64")
                {
                    let (b, a) = (pop(&mut stack), pop(&mut stack));
                    let fname = match suffix {
                        "min" => "fmin",
                        "max" => "fmax",
                        _ => "copysign",
                    };
                    push(
                        &mut stack,
                        Val::Expr(format!("{fname}({}, {})", a.text(), b.text())),
                    );
                } else if matches!(suffix, "rotl" | "rotr") && matches!(prefix, "i32" | "i64") {
                    let (b, a) = (pop(&mut stack), pop(&mut stack));
                    push(
                        &mut stack,
                        Val::Expr(format!("{suffix}_{prefix}({}, {})", a.text(), b.text())),
                    );
                } else if let Some(dest) = conversion_dest(prefix, suffix) {
                    let a = pop(&mut stack);
                    push(&mut stack, Val::Expr(format!("({dest})({})", a.text())));
                } else if matches!(
                    suffix,
                    "abs" | "neg" | "ceil" | "floor" | "trunc" | "nearest" | "sqrt"
                ) && matches!(prefix, "f32" | "f64")
                {
                    let a = pop(&mut stack);
                    if suffix == "neg" {
                        push(&mut stack, Val::Expr(format!("-({})", a.text())));
                    } else {
                        let fname = match (suffix, prefix) {
                            ("abs", "f32") => "fabsf",
                            ("abs", _) => "fabs",
                            ("ceil", "f32") => "ceilf",
                            ("ceil", _) => "ceil",
                            ("floor", "f32") => "floorf",
                            ("floor", _) => "floor",
                            ("trunc", "f32") => "truncf",
                            ("trunc", _) => "trunc",
                            ("nearest", "f32") => "rintf",
                            ("nearest", _) => "rint",
                            ("sqrt", "f32") => "sqrtf",
                            _ => "sqrt",
                        };
                        push(&mut stack, Val::Expr(format!("{fname}({})", a.text())));
                    }
                } else if typed && binary_op(suffix).is_some() {
                    binary(&mut stack, binary_op(suffix).unwrap());
                } else {
                    let text = if op.is_empty() {
                        format!("/* wasm: {m} */")
                    } else {
                        format!("/* wasm: {m} {op} */")
                    };
                    emit(&mut lines, ind, text, addr);
                }
            }
        }
    }
    // Truncated body with no final `end` (the flush above handles
    // the well-formed case): a known result left on the stack at
    // top level is still an implicit return.
    let last_is_end = func
        .instructions
        .last()
        .is_some_and(|i| i.mnemonic == "end");
    if !last_is_end && func_has_result == Some(true) && constructs.is_empty() && !stack.is_empty() {
        let v = pop(&mut stack);
        emit(
            &mut lines,
            stmt(if_depth),
            format!("return {};", v.text()),
            None,
        );
    }
    while if_depth > 0 {
        if_depth -= 1;
        emit(&mut lines, stmt(if_depth), "}".into(), None);
    }
    emit(&mut lines, 0, "}".into(), Some(func.end));
    lines
}
