use crate::decompiler::jumptables::{JumpTableInfo, TableEntryKind};
use crate::ir::IrType;
use crate::model::{Database, InstrKind, Instruction, PseudoLine};
use std::collections::{HashMap, HashSet};

use super::fp::{aarch64_fp_reg_ty, generic_fp_reg_name, riscv_fmt_ir};
use super::parse::split_operands;
use super::{owner_function, resolve_jump_tables};

fn generic_arg_regs(isa: &str) -> &'static [&'static str] {
    match isa {
        "aarch64" | "aarch64be" => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        "rv64" | "riscv64" | "rv32" | "riscv32" => {
            &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
        }
        "mips" | "mipsel" | "mipsbe" | "mips64" => &["a0", "a1", "a2", "a3"],
        "ppc" | "ppc32" | "ppc64" | "ppc32le" | "ppc64le" => {
            &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
        }
        "sh4" | "superh" | "superh4" | "sh" => &["r4", "r5", "r6", "r7"],
        "avr8" | "atmel" | "avr" => &["r24", "r22", "r20", "r18"],
        "mc68k" | "68000" | "m68k" | "coldfire" => &["d0", "d1", "a0", "a1"],
        "pdp11" => &["r0", "r1", "r2", "r3"],
        _ => &["r0", "r1", "r2", "r3"],
    }
}

fn generic_ret_reg(isa: &str) -> &'static str {
    match isa {
        "aarch64" | "aarch64be" => "x0",
        "rv64" | "riscv64" | "rv32" | "riscv32" => "a0",
        "mips" | "mipsel" | "mipsbe" | "mips64" => "v0",
        "ppc" | "ppc32" | "ppc64" | "ppc32le" | "ppc64le" => "r3",
        "sh4" | "superh" | "superh4" | "sh" => "r0",
        "avr8" | "atmel" | "avr" => "r24",
        "mc68k" | "68000" | "m68k" | "coldfire" => "d0",
        "pdp11" => "r0",
        _ => "r0",
    }
}

fn generic_cond(
    mnemonic: &str,
    ops: &[String],
    last_cmp: &Option<(String, String, bool)>,
) -> String {
    let m = mnemonic.to_ascii_lowercase();
    if let Some(cc) = m.strip_prefix("b.") {
        if let Some((left, right, is_test)) = last_cmp {
            let rel = if *is_test {
                match cc {
                    "eq" => format!("({left} & {right}) == 0"),
                    "ne" => format!("({left} & {right}) != 0"),
                    _ => format!("cc_{cc}({left}, {right})"),
                }
            } else {
                match cc {
                    "eq" => format!("{left} == {right}"),
                    "ne" => format!("{left} != {right}"),
                    "lt" => format!("{left} < {right}"),
                    "le" => format!("{left} <= {right}"),
                    "gt" => format!("{left} > {right}"),
                    "ge" => format!("{left} >= {right}"),
                    "hs" | "cs" => format!("{left} >=u {right}"),
                    "lo" | "cc" => format!("{left} <u {right}"),
                    "hi" => format!("{left} >u {right}"),
                    "ls" => format!("{left} <=u {right}"),
                    "mi" => format!("({left} - {right}) < 0"),
                    "pl" => format!("({left} - {right}) >= 0"),
                    "vs" => "overflow".to_string(),
                    "vc" => "!overflow".to_string(),
                    "al" => "true".to_string(),
                    "nv" => "false".to_string(),
                    _ => format!("cc_{cc}({left}, {right})"),
                }
            };
            return rel;
        }
        return format!("cc_{}", cc);
    }
    if m == "cbz" {
        return format!("{} == 0", ops.first().map(|s| s.trim()).unwrap_or("reg"));
    }
    if m == "cbnz" {
        return format!("{} != 0", ops.first().map(|s| s.trim()).unwrap_or("reg"));
    }
    if m == "tbz" {
        let r = ops.first().map(|s| s.trim()).unwrap_or("reg");
        let bit = ops.get(1).map(|s| s.trim()).unwrap_or("bit");
        return format!("({r} & (1u << {bit})) == 0");
    }
    if m == "tbnz" {
        let r = ops.first().map(|s| s.trim()).unwrap_or("reg");
        let bit = ops.get(1).map(|s| s.trim()).unwrap_or("bit");
        return format!("({r} & (1u << {bit})) != 0");
    }
    match m.as_str() {
        "beqz" => return format!("{} == 0", ops.first().map(|s| s.trim()).unwrap_or("reg")),
        "bnez" => return format!("{} != 0", ops.first().map(|s| s.trim()).unwrap_or("reg")),
        "bltz" => return format!("{} < 0", ops.first().map(|s| s.trim()).unwrap_or("reg")),
        "bgez" => return format!("{} >= 0", ops.first().map(|s| s.trim()).unwrap_or("reg")),
        "bgtz" => return format!("{} > 0", ops.first().map(|s| s.trim()).unwrap_or("reg")),
        "blez" => return format!("{} <= 0", ops.first().map(|s| s.trim()).unwrap_or("reg")),
        _ => {}
    }
    let op = match m.as_str() {
        "beq" => "==",
        "bne" | "bnz" => "!=",
        "blt" | "blo" => "<",
        "bge" | "bhs" => ">=",
        "bgt" | "bhi" => ">",
        "ble" | "bls" => "<=",
        "bltu" => "<u",
        "bgeu" => ">=u",
        _ => "",
    };
    if !op.is_empty() {
        if ops.len() >= 3 {
            return format!("{} {op} {}", ops[0].trim(), ops[1].trim());
        }
        if ops.len() == 2 {
            return format!("{} {op} 0", ops[0].trim());
        }
    }
    if ops.is_empty() {
        m
    } else {
        format!(
            "{m}({})",
            ops.iter()
                .take(2)
                .map(|s| s.trim())
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Selector register of an ARM table branch, as the generic lifter
/// renders registers (literally): the index register of
/// `[base, rm]` / `[base, rm, lsl #1]`, or of the unbracketed
/// `base, rm` spelling. `None` when no register-shaped index is
/// present, which keeps the indirect-goto fallback.
fn arm_table_scrutinee(ins: &Instruction) -> Option<String> {
    let selector = if let Some(inner) = ins
        .operands
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        inner.split(',').nth(1)?.trim().to_string()
    } else {
        split_operands(&ins.operands).get(1)?.trim().to_string()
    };
    let first = selector.chars().next()?;
    if selector.is_empty()
        || !(first.is_ascii_alphabetic() || first == '_')
        || selector.starts_with('#')
    {
        return None;
    }
    Some(selector)
}

/// Registers read before any write in the function's entry block,
/// stopping at the first call (which clobbers caller-saved argument
/// registers). Stored normalized (no `$`, lowercase).
fn entry_visible_regs(ins: &[Instruction]) -> HashSet<String> {
    let mut written: HashSet<String> = HashSet::new();
    let mut visible: HashSet<String> = HashSet::new();
    for i in ins {
        if i.kind == InstrKind::Call {
            break;
        }
        let m = i.mnemonic.trim().to_ascii_lowercase();
        let ops = split_operands(&i.operands);
        let all_reads = matches!(
            m.split('.').next().unwrap_or(""),
            "str"
                | "st"
                | "stp"
                | "stur"
                | "sw"
                | "sh"
                | "sb"
                | "sd"
                | "cmp"
                | "cmn"
                | "tst"
                | "test"
                | "b"
                | "bl"
                | "b.eq"
                | "b.ne"
        ) || matches!(i.kind, InstrKind::Jump | InstrKind::CondJump);
        for op in &ops {
            let mut toks: Vec<String> = Vec::new();
            operand_reg_tokens(op, &mut toks);
            for tok in toks {
                let reg = tok.trim_start_matches('$').to_ascii_lowercase();
                if !reg.is_empty() && !written.contains(&reg) {
                    visible.insert(reg);
                }
            }
        }
        if !all_reads {
            if let Some(dst) = ops.first() {
                let mut toks: Vec<String> = Vec::new();
                operand_reg_tokens(dst, &mut toks);
                for tok in toks {
                    written.insert(tok.trim_start_matches('$').to_ascii_lowercase());
                }
            }
        }
    }
    visible
}

fn operand_reg_tokens(op: &str, out: &mut Vec<String>) {
    let mut cur = String::new();
    for ch in op.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() || ch == '$' || ch == '_' {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
}

fn flush_reg_token(cur: &mut String, aliases: &HashMap<String, String>, out: &mut String) {
    if cur.is_empty() {
        return;
    }
    let norm = cur.trim_start_matches('$').to_ascii_lowercase();
    match aliases.get(&norm) {
        Some(name) => out.push_str(name),
        None => out.push_str(cur),
    }
    cur.clear();
}

/// Replace ABI argument register tokens with `a1..aN` outside comments
/// and string literals.
fn rewrite_reg_tokens(text: &str, aliases: &HashMap<String, String>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut cur = String::new();
    let mut in_comment = false;
    let mut in_string = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if in_comment {
            out.push(ch);
            if ch == '*' && chars.get(i + 1) == Some(&'/') {
                out.push('/');
                i += 2;
                in_comment = false;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
            } else {
                if ch == '"' {
                    in_string = false;
                }
                i += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(i + 1) == Some(&'*') {
            flush_reg_token(&mut cur, aliases, &mut out);
            out.push_str("/*");
            i += 2;
            in_comment = true;
        } else if ch == '"' {
            flush_reg_token(&mut cur, aliases, &mut out);
            out.push('"');
            in_string = true;
            i += 1;
        } else if ch.is_ascii_alphanumeric() || ch == '$' || ch == '_' {
            cur.push(ch);
            i += 1;
        } else {
            flush_reg_token(&mut cur, aliases, &mut out);
            out.push(ch);
            i += 1;
        }
    }
    flush_reg_token(&mut cur, aliases, &mut out);
    out
}

/// ABI-derived `a1..aN` names for entry-visible argument registers,
/// or an empty map when debug info is present or the ABI is uncertain.
fn generic_abi_arg_aliases(
    db: Option<&Database>,
    name: &str,
    ins: &[Instruction],
) -> HashMap<String, String> {
    let Some(db) = db else {
        return HashMap::new();
    };
    let Some(rules) = crate::decompiler::abi::rules_for(db) else {
        return HashMap::new();
    };
    if !crate::decompiler::abi::is_confident(rules) {
        return HashMap::new();
    }
    // Debug info takes strict precedence: any DWARF formal parameter
    // name suppresses synthetic ABI argument naming for this function.
    if owner_function(db, name, ins)
        .and_then(|f| db.dwarf_frame.get(&f.addr))
        .is_some_and(|frame| !frame.params.is_empty())
    {
        return HashMap::new();
    }
    let visible = entry_visible_regs(ins);
    let mut slots: Vec<(usize, String)> = Vec::new();
    let max_slot = rules.int_arg_regs.len().max(rules.fp_arg_regs.len());
    for reg in visible {
        for index in 0..max_slot {
            if crate::decompiler::abi::argument_name_at_entry(rules, &reg, index).is_some() {
                slots.push((index, reg));
                break;
            }
        }
    }
    // Contiguous `a1..aN` in ABI slot order, so an observed subset of
    // registers never produces gaps between the prototype and the body.
    slots.sort_by_key(|(index, _)| *index);
    slots
        .into_iter()
        .enumerate()
        .map(|(n, (_, reg))| (reg, format!("a{}", n + 1)))
        .collect()
}

pub(super) fn generic_lift(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    _resolve_string: &dyn Fn(u64) -> Option<String>,
    db: Option<&Database>,
) -> Vec<PseudoLine> {
    let mut addr_to_idx: HashMap<u64, usize> = HashMap::new();
    for (i, ins) in ins.iter().enumerate() {
        addr_to_idx.insert(ins.addr, i);
    }
    // ARM TBB/TBH tables, gated stricter than `resolve_jump_table`
    // alone: kind and mnemonic must be the table-branch shape, and
    // every entry (and the default, when named) must land exactly
    // on an instruction boundary in `ins`. `resolve_jump_table`
    // already required the targets inside the owning function in
    // an executable segment; the boundary check keeps a table
    // whose bytes merely point into the function (or a non-table
    // TBB over data) from becoming a switch. Segment-blind lifts
    // (`db == None`) keep the indirect-goto shape.
    let jump_tables: HashMap<usize, JumpTableInfo> = db
        .map(|db| {
            resolve_jump_tables(db, name, ins)
                .into_iter()
                .filter(|(idx, info)| {
                    matches!(info.kind, TableEntryKind::TbbU8 | TableEntryKind::TbhU16)
                        && ins.get(*idx).is_some_and(|i| {
                            matches!(
                                i.mnemonic.trim().to_ascii_lowercase().as_str(),
                                "tbb" | "tbh"
                            )
                        })
                        && info
                            .entries
                            .iter()
                            .all(|&(_, t)| addr_to_idx.contains_key(&t))
                        && info
                            .default_target
                            .is_none_or(|d| addr_to_idx.contains_key(&d))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut targets: Vec<u64> = ins
        .iter()
        .filter_map(|i| i.target)
        .filter(|t| addr_to_idx.contains_key(t))
        .collect();
    for info in jump_tables.values() {
        for &(_, t) in &info.entries {
            if addr_to_idx.contains_key(&t) {
                targets.push(t);
            }
        }
        if let Some(d) = info.default_target {
            if addr_to_idx.contains_key(&d) {
                targets.push(d);
            }
        }
    }
    targets.sort_unstable();
    targets.dedup();
    let mut labels: HashMap<u64, String> = HashMap::new();
    for (n, t) in targets.iter().enumerate() {
        labels.insert(*t, format!("LABEL_{}", n + 1));
    }

    let abi_aliases = generic_abi_arg_aliases(db, name, ins);
    let first_call_addr = ins
        .iter()
        .find(|i| i.kind == InstrKind::Call)
        .map(|i| i.addr);
    let arg_regs = generic_arg_regs(isa);
    let ret_reg = generic_ret_reg(isa);
    let mut reg_val: HashMap<String, String> = HashMap::new();
    let mut arg_set: HashSet<String> = HashSet::new();
    let mut last_cmp: Option<(String, String, bool)> = None;
    let mut last_fp_reg: Option<String> = None;

    let mut out: Vec<PseudoLine> = Vec::new();
    let proto_args: Vec<String> = (1..=abi_aliases.len()).map(|n| format!("a{n}")).collect();
    out.push(PseudoLine::new(
        0,
        format!("int {}({})", name, proto_args.join(", ")),
        None,
    ));
    out.push(PseudoLine::new(0, "{", None));

    // After a validated table switch nothing is reachable by
    // fall-through until the next labelled target: inline table
    // bytes swept as instructions are skipped the same way.
    let opts = crate::decompiler::options::current();
    let mut dead = false;
    for (idx, ins) in ins.iter().enumerate() {
        if opts.max_instructions_per_function > 0 && idx >= opts.max_instructions_per_function {
            break;
        }
        if dead && opts.eliminate_unreachable_code && !labels.contains_key(&ins.addr) {
            continue;
        }
        dead = false;
        if let Some(label) = labels.get(&ins.addr) {
            out.push(PseudoLine::new(0, format!("{label}:"), Some(ins.addr)));
        }
        let ops = split_operands(&ins.operands);
        let m = ins.mnemonic.trim().to_ascii_lowercase();
        match ins.kind {
            InstrKind::Nop => {}
            InstrKind::Ret => {
                let rv = reg_val
                    .get(ret_reg)
                    .cloned()
                    .or_else(|| last_fp_reg.as_ref().and_then(|r| reg_val.get(r).cloned()))
                    .unwrap_or_else(|| ret_reg.to_string());
                out.push(PseudoLine::new(1, format!("return {rv};"), Some(ins.addr)));
                last_cmp = None;
            }
            InstrKind::Call => {
                let callee = match ins.target {
                    Some(t) => {
                        resolve_name(t).unwrap_or_else(|| crate::model::Database::sub_name(t))
                    }
                    None => ops
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "indirect_call".to_string()),
                };
                let mut args: Vec<String> = Vec::new();
                for r in arg_regs {
                    if arg_set.contains(*r) {
                        if let Some(v) = reg_val.get(*r) {
                            args.push(v.clone());
                        }
                    } else {
                        break;
                    }
                }
                let call = format!("{callee}({})", args.join(", "));
                out.push(PseudoLine::new(1, format!("{call};"), Some(ins.addr)));
                for r in arg_regs {
                    reg_val.remove(*r);
                    arg_set.remove(*r);
                }
                reg_val.insert(ret_reg.to_string(), call);
                last_cmp = None;
            }
            InstrKind::Jump => {
                // Validated ARM table: the same `switch (` line
                // shape the x86 lifter emits, so `lift_ir_db`
                // threads it into `IrStmt::Switch` unchanged.
                let table_switch = jump_tables.get(&idx).cloned().zip(arm_table_scrutinee(ins));
                if let Some((info, scrutinee)) = table_switch {
                    out.push(PseudoLine::new(
                        1,
                        format!("switch ({scrutinee}) {{"),
                        Some(ins.addr),
                    ));
                    for (value, target) in &info.entries {
                        if let Some(label) = labels.get(target) {
                            out.push(PseudoLine::new(
                                2,
                                format!("case {value}: goto {label};"),
                                Some(ins.addr),
                            ));
                        }
                    }
                    if let Some(d) = info.default_target {
                        if let Some(label) = labels.get(&d) {
                            out.push(PseudoLine::new(
                                2,
                                format!("default: goto {label};"),
                                Some(ins.addr),
                            ));
                        }
                    }
                    out.push(PseudoLine::new(1, "}".to_string(), Some(ins.addr)));
                    dead = true;
                } else if let Some(t) = ins.target {
                    let label = labels
                        .get(&t)
                        .cloned()
                        .unwrap_or_else(|| format!("LABEL_{t:X}"));
                    out.push(PseudoLine::new(1, format!("goto {label};"), Some(ins.addr)));
                } else {
                    let target = ops
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "unknown".to_string());
                    out.push(PseudoLine::new(
                        1,
                        format!("goto {target}; /* indirect */"),
                        Some(ins.addr),
                    ));
                }
                last_cmp = None;
            }
            InstrKind::CondJump => {
                let cond = generic_cond(&m, &ops, &last_cmp);
                let label = if let Some(t) = ins.target {
                    labels
                        .get(&t)
                        .cloned()
                        .unwrap_or_else(|| format!("LABEL_{t:X}"))
                } else {
                    ops.last().cloned().unwrap_or_else(|| "unknown".to_string())
                };
                out.push(PseudoLine::new(
                    1,
                    format!("if ({cond}) goto {label};"),
                    Some(ins.addr),
                ));
                last_cmp = None;
            }
            InstrKind::Normal => {
                let before = out.len();
                emit_generic_normal(
                    ins,
                    &m,
                    &ops,
                    &mut reg_val,
                    &mut arg_set,
                    arg_regs,
                    &mut last_cmp,
                    isa,
                    &mut out,
                );
                if out.len() > before {
                    if let Some((lhs, _)) = out
                        .last()
                        .and_then(|line| line.text.trim().split_once(" = "))
                    {
                        let lhs = lhs.trim();
                        if generic_fp_reg_name(isa, lhs) {
                            last_fp_reg = Some(lhs.to_string());
                        }
                    }
                }
            }
        }
    }

    if !abi_aliases.is_empty() {
        for line in &mut out[2..] {
            if let Some(addr) = line.addr
                && first_call_addr.is_none_or(|call| addr < call)
            {
                line.text = rewrite_reg_tokens(&line.text, &abi_aliases);
            }
        }
    }
    out.push(PseudoLine::new(0, "}", None));
    out
}

/// A copy out of a tracked argument register is a staging transfer
/// (`mov rsi, rdx` right after writing rdx): the source register no
/// longer holds an argument of its own at the call.
fn clear_staged_arg(arg_set: &mut HashSet<String>, arg_regs: &[&str], dst: &str, src: &str) {
    let src = src.trim();
    if src != dst && arg_regs.contains(&src) {
        arg_set.remove(src);
    }
}

fn set_reg(
    reg_val: &mut HashMap<String, String>,
    arg_set: &mut HashSet<String>,
    arg_regs: &[&str],
    dst: &str,
    value: String,
) {
    reg_val.insert(dst.to_string(), value);
    if arg_regs.contains(&dst) {
        arg_set.insert(dst.to_string());
    }
}

fn src_first_operands(isa: &str) -> bool {
    matches!(
        isa,
        "sh4" | "superh" | "superh4" | "sh" | "pdp11" | "mc68k" | "68000" | "m68k" | "coldfire"
    )
}

fn rv_mem_addr_text(op: &str) -> String {
    let t = op.trim();
    if let Some(inner) = t.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let inner = inner.trim();
        if let Some((base, rest)) = inner.split_once(',') {
            let base = base.trim();
            let disp = rest.trim().trim_start_matches('#').trim();
            if disp.is_empty() || disp == "0" || disp == "0x0" {
                return base.to_string();
            }
            if let Some(neg) = disp.strip_prefix('-') {
                return format!("({base} - {neg})");
            }
            return format!("({base} + {disp})");
        }
        return inner.to_string();
    }
    if let Some(open) = t.find('(') {
        if t.ends_with(')') {
            let disp = t[..open].trim();
            let base = t[open + 1..t.len() - 1].trim();
            if disp.is_empty() || disp == "0" || disp == "0x0" {
                return base.to_string();
            }
            if let Some(neg) = disp.strip_prefix('-') {
                return format!("({base} - {neg})");
            }
            return format!("({base} + {disp})");
        }
    }
    t.to_string()
}

#[allow(clippy::too_many_arguments)]
fn emit_generic_fp(
    ins: &Instruction,
    m: &str,
    ops: &[String],
    isa: &str,
    reg_val: &mut HashMap<String, String>,
    arg_set: &mut HashSet<String>,
    arg_regs: &[&str],
    out: &mut Vec<PseudoLine>,
) -> bool {
    let aarch64 = matches!(isa, "aarch64" | "aarch64be");
    let riscv = isa.starts_with("rv")
        || isa.contains("riscv")
        || matches!(m, "flw" | "fld" | "fsw" | "fsd")
        || (m.contains('.')
            && matches!(
                m.split('.').next(),
                Some(
                    "f" | "fadd"
                        | "fsub"
                        | "fmul"
                        | "fdiv"
                        | "fcvt"
                        | "feq"
                        | "flt"
                        | "fle"
                        | "fmv"
                        | "fsqrt"
                        | "fmadd"
                        | "fmsub"
                        | "fnmsub"
                        | "fnmadd"
                        | "fmin"
                        | "fmax"
                        | "fsgnj"
                        | "fsgnjn"
                        | "fsgnjx"
                        | "fclass"
                )
            ));
    if aarch64 {
        if !matches!(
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
        ) {
            return false;
        }
        if !ops.iter().any(|o| aarch64_fp_reg_ty(o).is_some()) {
            return false;
        }
        if ops.len() >= 3 && matches!(m, "fadd" | "fsub" | "fmul" | "fdiv" | "fnmul" | "fabd") {
            let d = ops[0].trim();
            let sym = match m {
                "fadd" => "+",
                "fsub" | "fabd" => "-",
                "fmul" | "fnmul" => "*",
                "fdiv" => "/",
                _ => "+",
            };
            let rhs = format!("({} {} {})", ops[1].trim(), sym, ops[2].trim());
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        if ops.len() >= 3 && matches!(m, "fmax" | "fmin" | "fmaxnm" | "fminnm") {
            let d = ops[0].trim();
            let rhs = format!("{m}({}, {})", ops[1].trim(), ops[2].trim());
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        if ops.len() >= 2
            && matches!(
                m,
                "fabs"
                    | "fneg"
                    | "fsqrt"
                    | "frintn"
                    | "frintp"
                    | "frintm"
                    | "frintz"
                    | "frinta"
                    | "frintx"
                    | "frinti"
            )
        {
            let d = ops[0].trim();
            let a = ops[1].trim();
            let rhs = match m {
                "fneg" => format!("(-{a})"),
                "fabs" => format!("fabs({a})"),
                "fsqrt" => format!("sqrt({a})"),
                _ => format!("{m}({a})"),
            };
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        if ops.len() >= 2 && matches!(m, "fmov" | "fcvt" | "scvtf" | "ucvtf") {
            let d = ops[0].trim();
            let s = ops[1].trim();
            let rhs = if aarch64_fp_reg_ty(d).is_some() {
                format!("({}){s}", aarch64_fp_reg_ty(d).unwrap().c_name())
            } else if aarch64_fp_reg_ty(s).is_some() {
                format!("(int){s}")
            } else {
                s.to_string()
            };
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        if ops.len() >= 2
            && matches!(
                m,
                "fcvtzs"
                    | "fcvtzu"
                    | "fcvtas"
                    | "fcvtau"
                    | "fcvtms"
                    | "fcvtmu"
                    | "fcvtns"
                    | "fcvtnu"
                    | "fcvtps"
                    | "fcvtpu"
            )
        {
            let d = ops[0].trim();
            let s = ops[1].trim();
            let rhs = format!("(int){s}");
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        return false;
    }
    if !riscv {
        return false;
    }
    match m {
        "flw" | "fld" => {
            if ops.len() < 2 {
                return false;
            }
            let d = ops[0].trim();
            let addr = rv_mem_addr_text(&ops[1]);
            let rhs = format!("*({addr})");
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        "fsw" | "fsd" => {
            if ops.len() < 2 {
                return false;
            }
            let s = ops[0].trim();
            let addr = rv_mem_addr_text(&ops[1]);
            out.push(PseudoLine::new(
                1,
                format!("*({addr}) = {s};"),
                Some(ins.addr),
            ));
            return true;
        }
        "fmv.x.w" | "fmv.x.d" => {
            if ops.len() < 2 {
                return false;
            }
            let d = ops[0].trim();
            let s = ops[1].trim();
            let rhs = format!("(int){s}");
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        "fmv.w.x" | "fmv.d.x" => {
            if ops.len() < 2 {
                return false;
            }
            let d = ops[0].trim();
            let s = ops[1].trim();
            let ty = if m == "fmv.w.x" {
                IrType::F32
            } else {
                IrType::F64
            };
            let rhs = format!("({}){s}", ty.c_name());
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        "fmv.s" | "fmv.d" => {
            if ops.len() < 2 {
                return false;
            }
            let d = ops[0].trim();
            let rhs = ops[1].trim().to_string();
            set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
            out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
            return true;
        }
        _ => {}
    }
    let Some((base, rest)) = m.split_once('.') else {
        return false;
    };
    if !matches!(
        base,
        "fadd"
            | "fsub"
            | "fmul"
            | "fdiv"
            | "fsqrt"
            | "fmin"
            | "fmax"
            | "fsgnj"
            | "fsgnjn"
            | "fsgnjx"
            | "fmadd"
            | "fmsub"
            | "fnmsub"
            | "fnmadd"
            | "feq"
            | "flt"
            | "fle"
            | "fgt"
            | "fge"
            | "fclass"
            | "fcvt"
    ) {
        return false;
    }
    if base == "fcvt" {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.len() < 2 || ops.len() < 2 {
            return false;
        }
        let d = ops[0].trim();
        let s = ops[1].trim();
        let dst_ty = riscv_fmt_ir(parts[0]);
        let src_ty = riscv_fmt_ir(parts[1]);
        let rhs = match (dst_ty, src_ty) {
            (Some(dt), _) => format!("({}){s}", dt.c_name()),
            (None, Some(_)) => format!("(int){s}"),
            (None, None) => return false,
        };
        set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
        out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
        return true;
    }
    if matches!(base, "feq" | "flt" | "fle" | "fgt" | "fge") {
        if ops.len() < 3 {
            return false;
        }
        let d = ops[0].trim();
        let sym = match base {
            "feq" => "==",
            "flt" => "<",
            "fle" => "<=",
            "fgt" => ">",
            _ => ">=",
        };
        let rhs = format!("({} {sym} {})", ops[1].trim(), ops[2].trim());
        set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
        out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
        return true;
    }
    if base == "fclass" {
        if ops.len() < 2 {
            return false;
        }
        let d = ops[0].trim();
        let rhs = format!("fclass({})", ops[1].trim());
        set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
        out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
        return true;
    }
    if ops.len() < 2 {
        return false;
    }
    let d = ops[0].trim();
    let rhs = match base {
        "fsqrt" => format!("sqrt({})", ops[1].trim()),
        "fmin" | "fmax" | "fsgnj" | "fsgnjn" | "fsgnjx" => {
            if ops.len() < 3 {
                return false;
            }
            format!("{base}({}, {})", ops[1].trim(), ops[2].trim())
        }
        "fmadd" | "fmsub" | "fnmsub" | "fnmadd" => {
            if ops.len() < 4 {
                return false;
            }
            let (a, b, c) = (ops[1].trim(), ops[2].trim(), ops[3].trim());
            match base {
                "fmadd" => format!("({a} * {b} + {c})"),
                "fmsub" => format!("({a} * {b} - {c})"),
                "fnmsub" => format!("(-({a} * {b}) + {c})"),
                _ => format!("(-({a} * {b}) - {c})"),
            }
        }
        "fadd" | "fsub" | "fmul" | "fdiv" => {
            if ops.len() < 3 {
                return false;
            }
            let sym = match base {
                "fadd" => "+",
                "fsub" => "-",
                "fmul" => "*",
                _ => "/",
            };
            format!("({} {sym} {})", ops[1].trim(), ops[2].trim())
        }
        _ => return false,
    };
    set_reg(reg_val, arg_set, arg_regs, d, rhs.clone());
    out.push(PseudoLine::new(1, format!("{d} = {rhs};"), Some(ins.addr)));
    true
}

fn emit_generic_normal(
    ins: &Instruction,
    m: &str,
    ops: &[String],
    reg_val: &mut HashMap<String, String>,
    arg_set: &mut HashSet<String>,
    arg_regs: &[&str],
    last_cmp: &mut Option<(String, String, bool)>,
    isa: &str,
    out: &mut Vec<PseudoLine>,
) {
    let dst = ops.first().map(|s| s.trim().to_string());
    let src = ops.get(1).map(|s| s.trim().to_string());
    let src2 = ops.get(2).map(|s| s.trim().to_string());
    if emit_generic_fp(ins, m, ops, isa, reg_val, arg_set, arg_regs, out) {
        return;
    }
    match m {
        // Undecoded byte directive: no C statement exists for it.
        "db" => {}
        "ldp" => {
            // ldp rt, rt2, [mem]
            if ops.len() >= 3 {
                let r1 = ops[0].trim();
                let r2 = ops[1].trim();
                let mem = ops[2].trim();
                set_reg(reg_val, arg_set, arg_regs, r1, mem.to_string());
                set_reg(reg_val, arg_set, arg_regs, r2, format!("{mem} /*+next*/"));
                out.push(PseudoLine::new(1, format!("{r1} = {mem};"), Some(ins.addr)));
                out.push(PseudoLine::new(
                    1,
                    format!("{r2} = {mem}; /* pair */"),
                    Some(ins.addr),
                ));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        "mov" | "mv" | "move" | "li" | "ldi" | "ldr" | "ld" | "lw" | "lh" | "lb" | "lbu"
        | "lhu" | "lwu" | "ldu" | "ldd" | "movz" | "movn" | "movk" | "lea" | "adr" | "adrp"
        | "lui" | "auipc" | "la" => {
            if let (Some(d), Some(s)) = (&dst, &src) {
                let val = if m == "lea" || m == "adr" || m == "la" {
                    format!("&{s}")
                } else if m == "adrp" {
                    format!("page({s})")
                } else {
                    s.clone()
                };
                if m != "lea" && m != "adr" && m != "la" && m != "adrp" {
                    clear_staged_arg(arg_set, arg_regs, d, s);
                }
                set_reg(reg_val, arg_set, arg_regs, d, val.clone());
                out.push(PseudoLine::new(1, format!("{d} = {val};"), Some(ins.addr)));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        "str" | "st" | "sw" | "sh" | "sb" | "sd" | "stur" => {
            if let (Some(a), Some(b)) = (&dst, &src) {
                let a_is_mem = a.contains('[') || a.contains('(');
                let b_is_mem = b.contains('[') || b.contains('(');
                if !a_is_mem && b_is_mem {
                    out.push(PseudoLine::new(1, format!("{b} = {a};"), Some(ins.addr)));
                } else if a_is_mem && !b_is_mem {
                    out.push(PseudoLine::new(1, format!("{a} = {b};"), Some(ins.addr)));
                } else {
                    out.push(PseudoLine::new(
                        1,
                        format!("/* {} {} */;", ins.mnemonic, ins.operands),
                        Some(ins.addr),
                    ));
                }
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        "stp" => {
            // stp rt, rt2, [mem]
            if ops.len() >= 3 {
                let r1 = ops[0].trim();
                let r2 = ops[1].trim();
                let mem = ops[2].trim();
                out.push(PseudoLine::new(
                    1,
                    format!("{mem} = {r1}; /* pair {r2} */"),
                    Some(ins.addr),
                ));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        "add" | "addi" | "addiu" | "addu" | "addw" | "addiw" | "adds" => {
            emit_binop(ins, ops, "+", reg_val, arg_set, arg_regs, out);
        }
        "sub" | "subi" | "subu" | "subw" | "subs" | "subc" => {
            emit_binop(ins, ops, "-", reg_val, arg_set, arg_regs, out);
        }
        "and" | "andi" | "ands" => {
            emit_binop(ins, ops, "&", reg_val, arg_set, arg_regs, out);
        }
        "or" | "ori" | "orr" => {
            emit_binop(ins, ops, "|", reg_val, arg_set, arg_regs, out);
        }
        "xor" | "xori" | "eor" => {
            emit_binop(ins, ops, "^", reg_val, arg_set, arg_regs, out);
        }
        "mul" | "mulu" | "mulw" | "mull" => {
            emit_binop(ins, ops, "*", reg_val, arg_set, arg_regs, out);
        }
        "div" | "divu" | "divw" => {
            emit_binop(ins, ops, "/", reg_val, arg_set, arg_regs, out);
        }
        "sll" | "slli" | "sllw" | "slliw" | "shl" | "lsl" => {
            emit_binop(ins, ops, "<<", reg_val, arg_set, arg_regs, out);
        }
        "srl" | "srli" | "srlw" | "srliw" | "shr" | "lsr" => {
            emit_binop(ins, ops, ">>", reg_val, arg_set, arg_regs, out);
        }
        "sra" | "srai" | "sraw" | "sraiw" | "asr" | "sar" => {
            emit_binop(ins, ops, ">>", reg_val, arg_set, arg_regs, out);
        }
        "neg" => {
            if let Some(d) = &dst {
                let val = format!("(-{d})");
                set_reg(reg_val, arg_set, arg_regs, d, val.clone());
                out.push(PseudoLine::new(1, format!("{d} = {val};"), Some(ins.addr)));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        "not" | "mvn" => {
            if let Some(d) = &dst {
                let val = format!("(~{d})");
                set_reg(reg_val, arg_set, arg_regs, d, val.clone());
                out.push(PseudoLine::new(1, format!("{d} = {val};"), Some(ins.addr)));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        "cmp" | "cmn" | "tst" | "test" => {
            let left = dst.clone().unwrap_or_default();
            let right = src.clone().unwrap_or_else(|| "0".to_string());
            let is_test = m == "tst" || m == "test";
            *last_cmp = Some((left, right, is_test));
            out.push(PseudoLine::new(
                1,
                format!("/* {} {} */;", ins.mnemonic, ins.operands),
                Some(ins.addr),
            ));
        }
        "slt" | "sltu" | "slti" | "sltiu" => {
            if let (Some(d), Some(a)) = (&dst, &src) {
                let b = src2.clone().unwrap_or_else(|| "0".to_string());
                let expr = format!("({a} < {b})");
                set_reg(reg_val, arg_set, arg_regs, d, expr.clone());
                out.push(PseudoLine::new(1, format!("{d} = {expr};"), Some(ins.addr)));
            } else {
                out.push(PseudoLine::new(
                    1,
                    format!("/* {} {} */;", ins.mnemonic, ins.operands),
                    Some(ins.addr),
                ));
            }
        }
        _ => {
            let base = m.split('.').next().unwrap_or(m);
            match base {
                "mov" | "move" | "ld" | "ldr" | "lda" => {
                    if let (Some(a), Some(b)) = (&dst, &src) {
                        let a_is_mem = a.contains('[') || a.contains('(') || a.starts_with('@');
                        let b_is_mem = b.contains('[') || b.contains('(') || b.starts_with('@');
                        if src_first_operands(isa) {
                            if a_is_mem && !b_is_mem {
                                set_reg(reg_val, arg_set, arg_regs, b, a.clone());
                                out.push(PseudoLine::new(1, format!("{b} = {a};"), Some(ins.addr)));
                            } else if !a_is_mem && b_is_mem {
                                out.push(PseudoLine::new(1, format!("{b} = {a};"), Some(ins.addr)));
                            } else {
                                set_reg(reg_val, arg_set, arg_regs, b, a.clone());
                                out.push(PseudoLine::new(1, format!("{b} = {a};"), Some(ins.addr)));
                            }
                        } else if a_is_mem && !b_is_mem {
                            out.push(PseudoLine::new(1, format!("{a} = {b};"), Some(ins.addr)));
                        } else {
                            clear_staged_arg(arg_set, arg_regs, a, b);
                            set_reg(reg_val, arg_set, arg_regs, a, b.clone());
                            out.push(PseudoLine::new(1, format!("{a} = {b};"), Some(ins.addr)));
                        }
                    } else {
                        out.push(PseudoLine::new(
                            1,
                            format!("/* {} {} */;", ins.mnemonic, ins.operands),
                            Some(ins.addr),
                        ));
                    }
                }
                "st" | "str" | "store" => {
                    if let (Some(a), Some(b)) = (&dst, &src) {
                        let a_is_mem = a.contains('[') || a.contains('(') || a.starts_with('@');
                        let b_is_mem = b.contains('[') || b.contains('(') || b.starts_with('@');
                        if !a_is_mem && b_is_mem {
                            out.push(PseudoLine::new(1, format!("{b} = {a};"), Some(ins.addr)));
                        } else if a_is_mem && !b_is_mem {
                            out.push(PseudoLine::new(1, format!("{a} = {b};"), Some(ins.addr)));
                        } else {
                            out.push(PseudoLine::new(
                                1,
                                format!("/* {} {} */;", ins.mnemonic, ins.operands),
                                Some(ins.addr),
                            ));
                        }
                    } else {
                        out.push(PseudoLine::new(
                            1,
                            format!("/* {} {} */;", ins.mnemonic, ins.operands),
                            Some(ins.addr),
                        ));
                    }
                }
                "add" | "sub" | "and" | "or" | "xor" | "mul" | "div" => {
                    let sym = match base {
                        "add" => "+",
                        "sub" => "-",
                        "and" => "&",
                        "or" => "|",
                        "xor" => "^",
                        "mul" => "*",
                        "div" => "/",
                        _ => "+",
                    };
                    emit_binop(ins, ops, sym, reg_val, arg_set, arg_regs, out);
                }
                _ => {
                    if ops.is_empty() {
                        out.push(PseudoLine::new(
                            1,
                            format!("/* {} */;", ins.mnemonic),
                            Some(ins.addr),
                        ));
                    } else {
                        out.push(PseudoLine::new(
                            1,
                            format!("/* {} {} */;", ins.mnemonic, ins.operands),
                            Some(ins.addr),
                        ));
                    }
                }
            }
        }
    }
    // update last_cmp for subs/adds/ands which set flags in AArch64
    if matches!(m, "subs" | "adds" | "ands") {
        if let (Some(a), Some(b)) = (&dst, &src) {
            // for 3-op form: subs rd, rn, rm => compare rn, rm
            if let Some(c) = &src2 {
                *last_cmp = Some((b.clone(), c.clone(), m == "ands"));
            } else {
                *last_cmp = Some((a.clone(), b.clone(), m == "ands"));
            }
        }
    } else if !matches!(m, "cmp" | "cmn" | "tst" | "test") {
        // don't clear on every normal instruction; flags may persist. But safer to leave as-is.
    }
}

fn emit_binop(
    ins: &Instruction,
    ops: &[String],
    op: &str,
    reg_val: &mut HashMap<String, String>,
    arg_set: &mut HashSet<String>,
    arg_regs: &[&str],
    out: &mut Vec<PseudoLine>,
) {
    if ops.len() >= 3 {
        let d = ops[0].trim();
        let a = ops[1].trim();
        let b = ops[2].trim();
        let expr = format!("({a} {op} {b})");
        set_reg(reg_val, arg_set, arg_regs, d, expr.clone());
        out.push(PseudoLine::new(1, format!("{d} = {expr};"), Some(ins.addr)));
    } else if ops.len() == 2 {
        let d = ops[0].trim();
        let b = ops[1].trim();
        let expr = format!("({d} {op} {b})");
        set_reg(reg_val, arg_set, arg_regs, d, expr.clone());
        out.push(PseudoLine::new(1, format!("{d} = {expr};"), Some(ins.addr)));
    } else {
        out.push(PseudoLine::new(
            1,
            format!("/* {} {} */;", ins.mnemonic, ins.operands),
            Some(ins.addr),
        ));
    }
}
