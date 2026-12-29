//! Java frontend: own Java-style rendering over the shared IR path.
use super::join_tokens;
use crate::model::{Database, Function, Instruction, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    let lines = java_style(lines);
    let lines = reconstruct_patterns(lines, db, func);
    let lines = expand_switches(lines, func);
    let lines = reconstruct_try_catch(lines, func);
    apply_generic_signature(lines, db, func)
}

/// Restore the rendered JVM `Signature`-attribute method header after
/// `java_style` has retokenized the line, keeping generic punctuation
/// (`List<? extends T>`) intact.
fn apply_generic_signature(
    mut lines: Vec<PseudoLine>,
    db: &Database,
    func: &Function,
) -> Vec<PseudoLine> {
    let Some(sig) = db.java_method_signatures.get(&func.addr) else {
        return lines;
    };
    if let Some(first) = lines.first_mut()
        && first.text.contains('(')
        && !first.text.trim_start().starts_with("//")
    {
        first.text = sig.clone();
    }
    lines
}

/// The format lifter emits a one-line `switch (key) { /* ... */ }`
/// placeholder for tableswitch/lookupswitch. Expand it into case
/// clauses from the decoded instruction at the same address. Runs
/// after `java_style`, which would comment out the emitted `goto`
/// lines as whole-line statements.
fn expand_switches(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let mut out = Vec::new();
    for line in lines {
        match switch_expansion(&line, func) {
            Some(mut block) => out.append(&mut block),
            None => out.push(line),
        }
    }
    out
}

fn switch_expansion(line: &PseudoLine, func: &Function) -> Option<Vec<PseudoLine>> {
    let key = switch_key(line.text.trim())?;
    let addr = line.addr?;
    let ins = func.instructions.iter().find(|i| {
        i.addr == addr && matches!(i.mnemonic.as_str(), "tableswitch" | "lookupswitch")
    })?;
    let (mut cases, mut default) = parse_switch_operands(&ins.operands);
    if cases.is_empty() && default.is_none() {
        // Through the loader the switch operands degrade to a bare
        // target label; the placeholder comment still carries the
        // full table (`low=.. default=0xT, V:0xT, ...`).
        (cases, default) = placeholder_cases(&line.text);
    }
    if cases.is_empty() && default.is_none() {
        return None;
    }
    let indent = line.indent;
    let mut out = vec![PseudoLine::new(
        indent,
        format!("switch ({key}) {{"),
        Some(addr),
    )];
    for (value, target) in &cases {
        out.push(PseudoLine::new(
            indent.saturating_add(1),
            format!("case {value}:"),
            Some(addr),
        ));
        out.push(PseudoLine::new(
            indent.saturating_add(2),
            format!("goto label_{target:x};"),
            Some(addr),
        ));
    }
    if let Some(target) = default {
        out.push(PseudoLine::new(
            indent.saturating_add(1),
            "default:".to_string(),
            Some(addr),
        ));
        out.push(PseudoLine::new(
            indent.saturating_add(2),
            format!("goto label_{target:x};"),
            Some(addr),
        ));
    }
    out.push(PseudoLine::new(indent, "}".to_string(), Some(addr)));
    Some(out)
}

/// The `key` text of a `switch (key) ...` line, parentheses balanced.
fn switch_key(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("switch")?.trim_start();
    let rest = rest.strip_prefix('(')?;
    let mut depth = 1usize;
    let mut end = None;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let key = rest[..end?].trim();
    if key.is_empty() {
        None
    } else {
        Some(key.to_string())
    }
}

/// Case table from a lifter placeholder comment:
/// `switch (k) { /* low=.. default=0xT, V:0xT, ... */ }`.
fn placeholder_cases(text: &str) -> (Vec<(i64, u64)>, Option<u64>) {
    match (text.find("/*"), text.rfind("*/")) {
        (Some(s), Some(e)) if e > s + 2 => parse_switch_operands(&text[s + 2..e]),
        _ => (Vec::new(), None),
    }
}

/// Decoder switch operands: `low=.. high=.. count=.. default=0xT,
/// V:0xT, ...` (lookupswitch: `npairs=.. default=0xT, M:0xT, ...`).
fn parse_switch_operands(operands: &str) -> (Vec<(i64, u64)>, Option<u64>) {
    let mut cases = Vec::new();
    let mut default = None;
    for part in operands.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((v, t)) = part.split_once(':')
            && let (Ok(value), Some(target)) = (v.trim().parse::<i64>(), parse_target(t.trim()))
        {
            cases.push((value, target));
            continue;
        }
        for tok in part.split_whitespace() {
            if let Some(v) = tok.strip_prefix("default=") {
                default = parse_target(v);
            }
        }
    }
    (cases, default)
}

fn parse_target(s: &str) -> Option<u64> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) if !hex.is_empty() => u64::from_str_radix(hex, 16).ok(),
        _ => s.parse::<u64>().ok(),
    }
}

/// Java 21 pattern-matching reconstruction over the lifter's flat lines,
/// verified against the decoded instructions (the same channel
/// `expand_switches` uses for tableswitch).
///
/// Shapes recognised, each only in the exact form below; anything else
/// keeps the lifter's `instanceof`/`checkcast`/`astore` rendering:
///
/// 1. Type-pattern instanceof: `aload s; instanceof T; ifeq L; aload s;
///    checkcast T; astore v` with the checkcast type equal to the
///    instanceof type, a distinct binding slot, the cast on the same
///    scrutinee text in the `if` line, and no store to `v` anywhere in
///    the method other than other pattern bindings' stores (javac
///    reuses one slot for every case variable of a type switch). The
///    `if` becomes
///    `if (!(s instanceof T v)) goto L;` and the `astore` line is dropped.
/// 2. Type switch: a chain of >= 2 such tests on the same scrutinee
///    where each `ifeq` targets the next test's `aload`, every case body
///    ends with `goto end` immediately before the next test (or the
///    default block), and the default block ends with `goto end` or
///    falls through into `end`. Rendered as `switch (s) { case T v -> ...
///    default -> ... }`. The hashCode tableswitch/lookupswitch dispatch
///    javac emits for String switches is *not* folded into this form:
///    case identities there cannot be proved from the hash values
///    alone, so those keep the `expand_switches` rendering.
/// 3. Guarded pattern: a conditional jump to the same next-case target
///    within 8 instructions after the binding store (record stores
///    excluded). Rendered `case T v when (guard) ->` inside a type
///    switch; a lone guarded instanceof keeps its guard lines.
/// 4. Record pattern: the binding store is immediately followed, per
///    component of the record type (from `Database::local_types`,
///    populated from the class's Record attribute during load), by
///    `aload v; invokevirtual T.<component>()<desc>; <store>` in component
///    order with matching return types and distinct component slots.
///    Rendered `case T(<ctype> <cvar>, ...) ->` (or the analogous
///    instanceof form standing alone); any deviation falls back to (1).
fn reconstruct_patterns(lines: Vec<PseudoLine>, db: &Database, func: &Function) -> Vec<PseudoLine> {
    let bindings = find_bindings(&lines, db, func);
    if bindings.is_empty() {
        return lines;
    }
    let switches = build_switches(&lines, func, &bindings);
    let in_switch: std::collections::HashSet<usize> = switches
        .iter()
        .flat_map(|s| s.cases.iter().map(|c| c.binding))
        .collect();
    let mut suppress: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut replacement: std::collections::HashMap<usize, String> =
        std::collections::HashMap::new();
    for (bi, b) in bindings.iter().enumerate() {
        suppress.insert(b.astore_line);
        if let Some(r) = &b.record {
            suppress.extend(r.invoke_lines.iter().copied());
            suppress.extend(r.store_lines.iter().copied());
        }
        if !in_switch.contains(&bi) {
            replacement.insert(b.if_line, standalone_if(b));
        }
    }
    let switch_by_first: std::collections::HashMap<usize, &SwitchPlan> = switches
        .iter()
        .map(|s| (bindings[s.cases[0].binding].if_line, s))
        .collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if let Some(plan) = switch_by_first.get(&i) {
            render_switch(&mut out, &lines, func, &bindings, plan, &suppress);
            i = plan.resume_line;
            continue;
        }
        if suppress.contains(&i) {
            i += 1;
            continue;
        }
        if let Some(text) = replacement.get(&i) {
            out.push(PseudoLine::new(
                lines[i].indent,
                text.clone(),
                lines[i].addr,
            ));
        } else {
            out.push(lines[i].clone());
        }
        i += 1;
    }
    out
}

#[derive(Clone)]
struct RecordPattern {
    end_idx: usize,
    components: Vec<(String, String)>,
    invoke_lines: Vec<usize>,
    store_lines: Vec<usize>,
}

#[derive(Clone)]
struct PatternBinding {
    load_idx: usize,
    if_idx: usize,
    astore_idx: usize,
    guard_if_idx: Option<usize>,
    record: Option<RecordPattern>,
    type_name: String,
    scrutinee: String,
    var_name: String,
    branch_target: u64,
    if_line: usize,
    astore_line: usize,
    goto_label: String,
}

struct CasePlan {
    binding: usize,
    goto_line: usize,
}

struct SwitchPlan {
    cases: Vec<CasePlan>,
    default_label_line: usize,
    default_body_end: usize,
    resume_line: usize,
}

fn standalone_if(b: &PatternBinding) -> String {
    match &b.record {
        Some(r) => {
            let comps: Vec<String> = r
                .components
                .iter()
                .map(|(t, v)| format!("{t} {v}"))
                .collect();
            format!(
                "if (!({} instanceof {}({}))) goto {};",
                b.scrutinee,
                b.type_name,
                comps.join(", "),
                b.goto_label
            )
        }
        None => format!(
            "if (!({} instanceof {} {})) goto {};",
            b.scrutinee, b.type_name, b.var_name, b.goto_label
        ),
    }
}

fn case_pattern(b: &PatternBinding) -> String {
    match &b.record {
        Some(r) => {
            let comps: Vec<String> = r
                .components
                .iter()
                .map(|(t, v)| format!("{t} {v}"))
                .collect();
            format!("{}({})", b.type_name, comps.join(", "))
        }
        None => format!("{} {}", b.type_name, b.var_name),
    }
}

fn render_switch(
    out: &mut Vec<PseudoLine>,
    lines: &[PseudoLine],
    func: &Function,
    bindings: &[PatternBinding],
    plan: &SwitchPlan,
    suppress: &std::collections::HashSet<usize>,
) {
    let first = &bindings[plan.cases[0].binding];
    let indent = lines[first.if_line].indent;
    let inner = indent.saturating_add(1);
    out.push(PseudoLine::new(
        indent,
        format!("switch ({}) {{", first.scrutinee),
        lines[first.if_line].addr,
    ));
    for case in &plan.cases {
        let b = &bindings[case.binding];
        let mut header = format!("case {} ->", case_pattern(b));
        let mut extra_suppress: Vec<usize> = Vec::new();
        if let Some(g) = b.guard_if_idx
            && let Some((cond, mut supp)) = guard_condition(lines, func, b, g)
        {
            header = format!("case {} when ({cond}) ->", case_pattern(b));
            extra_suppress.append(&mut supp);
        }
        out.push(PseudoLine::new(inner, header, lines[b.if_line].addr));
        for li in (b.astore_line + 1)..case.goto_line {
            if suppress.contains(&li) || extra_suppress.contains(&li) {
                continue;
            }
            let l = &lines[li];
            out.push(PseudoLine::new(
                l.indent.saturating_add(1),
                l.text.clone(),
                l.addr,
            ));
        }
    }
    out.push(PseudoLine::new(
        inner,
        "default ->".to_string(),
        lines[plan.default_label_line].addr,
    ));
    for li in (plan.default_label_line + 1)..plan.default_body_end {
        if suppress.contains(&li) {
            continue;
        }
        let l = &lines[li];
        out.push(PseudoLine::new(
            l.indent.saturating_add(1),
            l.text.clone(),
            l.addr,
        ));
    }
    out.push(PseudoLine::new(
        indent,
        "}".to_string(),
        lines[plan.default_label_line].addr,
    ));
}

/// Guard text for `case ... when (<cond>)`: the guard jump's condition
/// with a trailing `== 0`/`!= 0` removed, and a lone temp holding the
/// guard value replaced by the expression that produced it (that
/// assignment line is then suppressed). Returns (condition, lines to
/// drop: the guard `if` line, plus the temp assignment when inlined).
fn guard_condition(
    lines: &[PseudoLine],
    func: &Function,
    b: &PatternBinding,
    guard_idx: usize,
) -> Option<(String, Vec<usize>)> {
    let guard_line = line_at(lines, func.instructions[guard_idx].addr)?;
    let c = compact(&lines[guard_line].text);
    let cond = c.strip_prefix("if(")?.rsplit_once(")goto")?.0;
    let cond = if func.instructions[guard_idx].mnemonic == "ifne" {
        cond.strip_suffix("!=0").unwrap_or(cond)
    } else {
        cond.strip_suffix("==0").unwrap_or(cond)
    };
    let mut supp = vec![guard_line];
    if !cond.is_empty()
        && cond
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        for li in (b.astore_line + 1)..guard_line {
            let t = lines[li].text.trim().trim_end_matches(';');
            if let Some((lhs, rhs)) = t.split_once('=')
                && lhs.split_whitespace().last() == Some(cond)
                && lhs.contains(char::is_whitespace)
            {
                supp.push(li);
                return Some((rhs.trim().to_string(), supp));
            }
        }
    }
    Some((cond.to_string(), supp))
}

fn build_switches(
    lines: &[PseudoLine],
    func: &Function,
    bindings: &[PatternBinding],
) -> Vec<SwitchPlan> {
    let insns = &func.instructions;
    let mut plans = Vec::new();
    let mut i = 0usize;
    while i < bindings.len() {
        // Maximal chain: each ifeq targets the next test's aload, same scrutinee.
        let mut chain = vec![i];
        while chain.len() + i < bindings.len() {
            let prev = &bindings[*chain.last().unwrap()];
            let next = &bindings[i + chain.len()];
            if next.scrutinee == prev.scrutinee
                && next.load_idx < insns.len()
                && prev.branch_target == insns[next.load_idx].addr
            {
                chain.push(i + chain.len());
            } else {
                break;
            }
        }
        if chain.len() < 2 {
            i += 1;
            continue;
        }
        match validate_chain(lines, func, bindings, &chain) {
            Some(plan) => {
                i = *chain.last().unwrap() + 1;
                plans.push(plan);
            }
            None => i += 1,
        }
    }
    plans
}

fn validate_chain(
    lines: &[PseudoLine],
    func: &Function,
    bindings: &[PatternBinding],
    chain: &[usize],
) -> Option<SwitchPlan> {
    let insns = &func.instructions;
    let mut end_addr: Option<u64> = None;
    let mut cases = Vec::new();
    for (pos, bi) in chain.iter().enumerate() {
        let b = &bindings[*bi];
        let limit_idx = if pos + 1 < chain.len() {
            bindings[chain[pos + 1]].load_idx
        } else {
            insns.iter().position(|x| x.addr == b.branch_target)?
        };
        // The instruction right before the next test / default must be
        // the case's `goto end`, to one common end for every case.
        let goto_idx = limit_idx.checked_sub(1)?;
        let gi = &insns[goto_idx];
        if !matches!(gi.mnemonic.as_str(), "goto" | "goto_w") {
            return None;
        }
        let e = gi.target?;
        match end_addr {
            None => end_addr = Some(e),
            Some(prev) if prev == e => {}
            Some(_) => return None,
        }
        let goto_line = line_at(lines, gi.addr)?;
        cases.push(CasePlan {
            binding: *bi,
            goto_line,
        });
    }
    let end_addr = end_addr?;
    let last = &bindings[*chain.last().unwrap()];
    let default_start_idx = insns.iter().position(|x| x.addr == last.branch_target)?;
    let end_idx = insns.iter().position(|x| x.addr == end_addr)?;
    if end_idx <= default_start_idx {
        return None;
    }
    // Default ends with `goto end` or falls through into `end`.
    let (default_goto_line, default_body_end) =
        if insns[end_idx - 1].mnemonic == "goto" && insns[end_idx - 1].target == Some(end_addr) {
            let gl = line_at(lines, insns[end_idx - 1].addr)?;
            (Some(gl), gl)
        } else if insns[default_start_idx..end_idx]
            .iter()
            .any(|x| x.mnemonic == "goto" && x.target == Some(end_addr))
        {
            return None;
        } else {
            (None, line_at(lines, end_addr)?)
        };
    let default_label_line = line_at(lines, insns[default_start_idx].addr)?;
    if !is_label_line(
        &lines[default_label_line].text,
        insns[default_start_idx].addr,
    ) {
        return None;
    }
    // Gaps between a case's goto and the next test/default may hold
    // only the label line (and stack notes); anything else is a body
    // this shape does not account for.
    for (pos, case) in cases.iter().enumerate() {
        let (gap_end, target_addr) = if pos + 1 < cases.len() {
            let nb = &bindings[cases[pos + 1].binding];
            (nb.if_line, insns[nb.load_idx].addr)
        } else {
            (default_label_line, insns[default_start_idx].addr)
        };
        for li in (case.goto_line + 1)..gap_end {
            let t = lines[li].text.trim();
            if is_label_line(t, target_addr) || t.starts_with("// stack") {
                continue;
            }
            return None;
        }
    }
    let resume_line = default_goto_line.map_or(default_body_end, |g| g + 1);
    Some(SwitchPlan {
        cases,
        default_label_line,
        default_body_end,
        resume_line,
    })
}

fn find_bindings(lines: &[PseudoLine], db: &Database, func: &Function) -> Vec<PatternBinding> {
    let insns = &func.instructions;
    let mut out = Vec::new();
    for inst_idx in 1..insns.len() {
        if inst_idx + 4 >= insns.len() {
            break;
        }
        if insns[inst_idx].mnemonic != "instanceof" {
            continue;
        }
        let Some(scrut_slot) = slot_of(&insns[inst_idx - 1], "aload") else {
            continue;
        };
        if insns[inst_idx + 1].mnemonic != "ifeq"
            || slot_of(&insns[inst_idx + 2], "aload") != Some(scrut_slot)
            || insns[inst_idx + 3].mnemonic != "checkcast"
        {
            continue;
        }
        let (Some(ty1), Some(ty2)) = (
            resolved_type(&insns[inst_idx]),
            resolved_type(&insns[inst_idx + 3]),
        ) else {
            continue;
        };
        if ty1 != ty2 {
            continue;
        }
        let Some(var_slot) = slot_of(&insns[inst_idx + 4], "astore") else {
            continue;
        };
        if var_slot == scrut_slot {
            continue;
        }
        let Some(branch_target) = insns[inst_idx + 1].target else {
            continue;
        };
        let Some(if_line) = line_at(lines, insns[inst_idx + 1].addr) else {
            continue;
        };
        let Some((scrutinee, line_ty, goto_label, eq0)) = parse_if_instanceof(&lines[if_line].text)
        else {
            continue;
        };
        if !eq0 || line_ty != ty1 || scrutinee.is_empty() || scrutinee == "?" {
            continue;
        }
        let Some(astore_line) = line_at(lines, insns[inst_idx + 4].addr) else {
            continue;
        };
        let Some(var_name) = store_lhs(&lines[astore_line].text) else {
            continue;
        };
        // The cast line must be exactly `v = ((T)s;` on this scrutinee.
        let expect = format!("{var_name}=(({ty1}){scrutinee});");
        if compact(&lines[astore_line].text) != expect {
            continue;
        }
        let record = detect_record(lines, db, func, &ty1, var_slot, scrut_slot, inst_idx + 4);
        let body_start = record.as_ref().map_or(inst_idx + 5, |r| r.end_idx);
        let guard_if_idx = detect_guard(insns, body_start, branch_target);
        out.push(PatternBinding {
            load_idx: inst_idx - 1,
            if_idx: inst_idx + 1,
            astore_idx: inst_idx + 4,
            guard_if_idx,
            record,
            type_name: ty1,
            scrutinee,
            var_name,
            branch_target,
            if_line,
            astore_line,
            goto_label,
        });
    }
    // Conservative: a pattern variable may be stored only by pattern
    // bindings themselves (javac reuses one slot for every case
    // variable); any other store disqualifies it, to a fixpoint.
    loop {
        let allowed: std::collections::HashSet<usize> = out.iter().map(|b| b.astore_line).collect();
        let before = out.len();
        out.retain(|b| {
            lines.iter().enumerate().all(|(li, l)| {
                store_lhs(&l.text).as_deref() != Some(b.var_name.as_str()) || allowed.contains(&li)
            })
        });
        if out.len() == before {
            break;
        }
    }
    out
}

fn detect_record(
    lines: &[PseudoLine],
    db: &Database,
    func: &Function,
    type_name: &str,
    var_slot: i64,
    scrut_slot: i64,
    astore_idx: usize,
) -> Option<RecordPattern> {
    let lt = db.local_types.iter().find(|t| t.name == type_name)?;
    if lt.fields.is_empty() || lt.fields.len() > 32 {
        return None;
    }
    let insns = &func.instructions;
    let mut pos = astore_idx + 1;
    let mut components = Vec::new();
    let mut invoke_lines = Vec::new();
    let mut store_lines = Vec::new();
    let mut used_slots: Vec<i64> = Vec::new();
    for (ftype, fname, _) in &lt.fields {
        if pos + 2 >= insns.len() || slot_of(&insns[pos], "aload") != Some(var_slot) {
            return None;
        }
        let inv = &insns[pos + 1];
        if !matches!(inv.mnemonic.as_str(), "invokevirtual" | "invokeinterface") {
            return None;
        }
        let (cls, name, desc) = member_ref_of(inv)?;
        if cls != type_name || name != *fname || !desc.starts_with("()") {
            return None;
        }
        if desc_first_type(&desc[2..]) != *ftype {
            return None;
        }
        let cs = any_store_slot(&insns[pos + 2])?;
        if cs == var_slot || cs == scrut_slot || used_slots.contains(&cs) {
            return None;
        }
        used_slots.push(cs);
        let il = line_at(lines, inv.addr)?;
        if !compact(&lines[il].text).contains(&format!(".{fname}(")) {
            return None;
        }
        let sl = line_at(lines, insns[pos + 2].addr)?;
        let cvar = store_lhs(&lines[sl].text)?;
        invoke_lines.push(il);
        store_lines.push(sl);
        components.push((ftype.clone(), cvar));
        pos += 3;
    }
    Some(RecordPattern {
        end_idx: pos,
        components,
        invoke_lines,
        store_lines,
    })
}

/// A conditional jump to `target` within the next 8 instructions after
/// `from`, with no intervening store/goto/return: the `when` guard.
fn detect_guard(insns: &[Instruction], from: usize, target: u64) -> Option<usize> {
    if from == 0 || from >= insns.len() {
        return None;
    }
    for k in from..(from + 8).min(insns.len()) {
        let ins = &insns[k];
        if is_cond_jump(&ins.mnemonic) {
            return if k > from && ins.target == Some(target) {
                Some(k)
            } else {
                None
            };
        }
        if any_store_slot(ins).is_some()
            || matches!(
                ins.mnemonic.as_str(),
                "goto"
                    | "goto_w"
                    | "return"
                    | "ireturn"
                    | "lreturn"
                    | "freturn"
                    | "dreturn"
                    | "areturn"
                    | "athrow"
            )
        {
            return None;
        }
    }
    None
}

fn is_cond_jump(m: &str) -> bool {
    matches!(
        m,
        "ifeq"
            | "ifne"
            | "iflt"
            | "ifge"
            | "ifgt"
            | "ifle"
            | "if_icmpeq"
            | "if_icmpne"
            | "if_icmplt"
            | "if_icmpge"
            | "if_icmpgt"
            | "if_icmple"
            | "if_acmpeq"
            | "if_acmpne"
            | "ifnull"
            | "ifnonnull"
    )
}

/// `(scrutinee, type, goto label, was == 0)` from an `if` line, tolerant
/// of `java_style`'s space-free token rejoining.
fn parse_if_instanceof(text: &str) -> Option<(String, String, String, bool)> {
    let c = compact(text);
    let after_if = c.strip_prefix("if(")?.trim_start_matches('(');
    let (scrut, rest) = after_if.split_once("instanceof")?;
    let (ty, tail) = rest.split_once(')')?;
    let eq0 = tail.starts_with("==0");
    let label = tail.split_once("goto")?.1.trim_end_matches(';');
    if ty.is_empty() || label.is_empty() {
        return None;
    }
    Some((
        scrut.trim_start_matches('(').to_string(),
        ty.to_string(),
        label.to_string(),
        eq0,
    ))
}

/// LHS variable of a plain `v = ...;` line, if any.
fn store_lhs(text: &str) -> Option<String> {
    let c = compact(text);
    let lhs = c.split_once('=')?.0;
    if lhs.is_empty()
        || !lhs
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
    {
        return None;
    }
    Some(lhs.to_string())
}

fn is_label_line(text: &str, addr: u64) -> bool {
    let t = text.trim();
    t == format!("label_{addr:x}:") || t == format!("// label_{addr:x}:")
}

fn line_at(lines: &[PseudoLine], addr: u64) -> Option<usize> {
    lines.iter().position(|l| l.addr == Some(addr))
}

fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn slot_of(ins: &Instruction, prefix: &str) -> Option<i64> {
    if ins.mnemonic == prefix {
        ins.operands
            .trim()
            .split(|c: char| c == ',' || c.is_whitespace())
            .next()?
            .parse()
            .ok()
    } else {
        ins.mnemonic
            .strip_prefix(&format!("{prefix}_"))?
            .parse()
            .ok()
    }
}

fn any_store_slot(ins: &Instruction) -> Option<i64> {
    ["astore", "istore", "fstore", "dstore", "lstore"]
        .iter()
        .find_map(|p| slot_of(ins, p))
}

/// Resolved constant-pool display string: the lifter's comment channel
/// (`; <type>` / `; <Class>.<name>:<desc>`) truncated at the first
/// appended `; ...` note, else the parenthesised operand text.
fn resolved_str(ins: &Instruction) -> Option<String> {
    if let Some(c) = &ins.comment {
        let first = c.trim().trim_start_matches(';').split(';').next()?.trim();
        if !first.is_empty() {
            return Some(first.to_string());
        }
    }
    let open = ins.operands.rfind('(')?;
    let close = ins.operands.rfind(')')?;
    if close > open {
        Some(ins.operands[open + 1..close].to_string())
    } else {
        None
    }
}

fn resolved_type(ins: &Instruction) -> Option<String> {
    resolved_str(ins).filter(|s| !s.contains(' ') && !s.contains(':'))
}

fn member_ref_of(ins: &Instruction) -> Option<(String, String, String)> {
    let s = resolved_str(ins)?;
    let (before, desc) = s.rsplit_once(':')?;
    let (cls, name) = before.rsplit_once('.')?;
    Some((cls.to_string(), name.to_string(), desc.to_string()))
}

fn desc_first_type(desc: &str) -> String {
    let mut chars = desc.chars().peekable();
    read_desc_type(&mut chars)
}

fn read_desc_type<I: Iterator<Item = char>>(chars: &mut std::iter::Peekable<I>) -> String {
    match chars.next() {
        Some('B') => "byte".into(),
        Some('C') => "char".into(),
        Some('D') => "double".into(),
        Some('F') => "float".into(),
        Some('I') => "int".into(),
        Some('J') => "long".into(),
        Some('S') => "short".into(),
        Some('Z') => "boolean".into(),
        Some('V') => "void".into(),
        Some('L') => {
            let mut name = String::new();
            for c in chars.by_ref() {
                if c == ';' {
                    break;
                }
                name.push(if c == '/' { '.' } else { c });
            }
            name
        }
        Some('[') => format!("{}[]", read_desc_type(chars)),
        Some(c) => c.to_string(),
        None => "void".into(),
    }
}

fn java_type(word: &str) -> Option<&'static str> {
    Some(match word {
        "__int64" | "_QWORD" => "long",
        "__int32" | "_DWORD" | "int" => "int",
        "__int16" | "_WORD" => "short",
        "__int8" | "_BYTE" => "byte",
        "char" => "byte",
        "void" => "void",
        "bool" | "_Bool" => "boolean",
        "float" => "float",
        "double" => "double",
        "long" => "long",
        "short" => "short",
        _ => return None,
    })
}

#[derive(Clone)]
struct TryPlan {
    try_start: usize,
    handler_idx: usize,
    catch_end: usize,
    var_line: Option<usize>,
    is_goto_end: bool,
    is_finally: bool,
    types: Vec<String>,
    catch_var: Option<String>,
    comment_lines: Vec<usize>,
}

/// Reconstruct `try`/`catch`/`finally` regions from the exception-table
/// comments the JVM lifter emits at the end of the method listing.
/// One contiguous `[start, end)` range with a single handler pc is grouped
/// into a region: several entries on that handler become a multi-catch,
/// and `catch(finally)` becomes `finally`. Overlapping ranges, nested
/// handlers, or a handler reached by a branch from outside keep the
/// lifter's comment listing unchanged.
fn reconstruct_try_catch(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let Some(base) = func.instructions.first().map(|i| i.addr) else {
        return lines;
    };
    let mut groups: Vec<(u64, u64, Vec<(u64, String, usize)>)> = Vec::new();
    for (li, line) in lines.iter().enumerate() {
        let Some((s, e, catch, h)) = parse_exception_comment(line.text.trim()) else {
            continue;
        };
        let (start, end, handler) = (base + s, base + e, base + h);
        if let Some(g) = groups.iter_mut().find(|g| g.0 == start && g.1 == end) {
            g.2.push((handler, catch, li));
        } else {
            groups.push((start, end, vec![(handler, catch, li)]));
        }
    }
    let mut plans: Vec<TryPlan> = Vec::new();
    for (start, end, entries) in &groups {
        if groups
            .iter()
            .any(|(s, e, _)| (s, e) != (start, end) && *s < *end && *start < *e)
        {
            continue;
        }
        if let Some(plan) = build_try_plan(&lines, func, *start, *end, entries) {
            plans.push(plan);
        }
    }
    plans.sort_by_key(|p| p.try_start);
    for w in plans.windows(2) {
        if w[0].catch_end >= w[1].try_start {
            return lines;
        }
    }
    if plans.is_empty() {
        return lines;
    }
    let mut suppress: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let mut starts: std::collections::HashMap<usize, &TryPlan> = std::collections::HashMap::new();
    for plan in &plans {
        suppress.extend(plan.try_start..=plan.catch_end);
        suppress.extend(plan.comment_lines.iter().copied());
        starts.insert(plan.try_start, plan);
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if let Some(plan) = starts.get(&i) {
            render_try(&mut out, &lines, plan);
            i = plan.catch_end + 1;
            continue;
        }
        if !suppress.contains(&i) {
            out.push(lines[i].clone());
        }
        i += 1;
    }
    out
}

/// `// try [0xS..0xE) catch(T) -> 0xH` from `lift_pseudocode`.
fn parse_exception_comment(text: &str) -> Option<(u64, u64, String, u64)> {
    let text = text
        .strip_prefix("//")
        .or_else(|| text.strip_prefix("/*"))?
        .trim_end_matches("*/")
        .trim();
    let body = text.strip_prefix("try [")?;
    let (s, rest) = body.split_once("..")?;
    let (e, rest) = rest.split_once(") catch(")?;
    let (catch, h) = rest.split_once(") -> ")?;
    Some((
        parse_target(s)?,
        parse_target(e)?,
        catch.to_string(),
        parse_target(h)?,
    ))
}

fn build_try_plan(
    lines: &[PseudoLine],
    func: &Function,
    start: u64,
    end: u64,
    entries: &[(u64, String, usize)],
) -> Option<TryPlan> {
    let insns = &func.instructions;
    let handler = entries[0].0;
    if start >= end || entries.iter().any(|(h, _, _)| *h != handler) || handler < end {
        return None;
    }
    let is_finally = entries.iter().any(|(_, c, _)| c == "finally");
    if is_finally && entries.len() != 1 {
        return None;
    }
    // javac's protected range ends before the try body's final
    // return/goto, so a try body with no stores may render only at end_pc.
    let try_start = (0..lines.len()).find(|&li| {
        lines[li]
            .addr
            .is_some_and(|a| (start..handler).contains(&a))
    })?;
    let handler_idx = line_at(lines, handler)?;
    if handler_idx <= try_start {
        return None;
    }
    // javac often ends the protected range right before the try body's
    // final return/goto; those gap instructions still belong to the try
    // source block, so the rendered body runs up to the handler.
    for li in try_start..handler_idx {
        if let Some(a) = lines[li].addr
            && !(start..handler).contains(&a)
        {
            return None;
        }
    }
    for ins in insns {
        if let Some(t) = ins.target
            && (start..handler).contains(&t)
            && t != start
            && !(start..handler).contains(&ins.addr)
        {
            return None;
        }
    }
    let (catch_end, is_goto_end) = catch_body_end(lines, func, handler_idx, start, end)?;
    let handler_end_addr = lines[catch_end].addr.unwrap_or(handler);
    for ins in insns {
        if let Some(t) = ins.target
            && t > handler
            && t <= handler_end_addr
            && !(handler..=handler_end_addr).contains(&ins.addr)
        {
            return None;
        }
    }
    let (catch_var, var_line) = if is_finally {
        (None, None)
    } else {
        let var_line = if is_label_line(
            lines[handler_idx].text.trim(),
            lines[handler_idx].addr.unwrap_or(0),
        ) {
            handler_idx + 1
        } else {
            handler_idx
        };
        let first = insns.iter().find(|i| i.addr == handler)?;
        if !first.mnemonic.starts_with("astore") {
            return None;
        }
        (store_lhs(&lines[var_line].text), Some(var_line))
    };
    Some(TryPlan {
        try_start,
        handler_idx,
        catch_end,
        var_line,
        is_goto_end,
        is_finally,
        types: entries.iter().map(|(_, c, _)| c.clone()).collect(),
        catch_var,
        comment_lines: entries.iter().map(|(_, _, li)| *li).collect(),
    })
}

/// End of a handler body: first `goto`/`return`/`athrow` after the handler
/// label, with no intervening label or branch from outside the handler.
fn catch_body_end(
    lines: &[PseudoLine],
    func: &Function,
    handler_idx: usize,
    start: u64,
    end: u64,
) -> Option<(usize, bool)> {
    let mut i = handler_idx + 1;
    while i < lines.len() {
        let t = lines[i].text.trim();
        if t == "}" || (i > handler_idx + 1 && is_label_line(t, lines[i].addr.unwrap_or(0))) {
            return None;
        }
        if let Some(a) = lines[i].addr
            && let Some(ins) = func.instructions.iter().find(|x| x.addr == a)
        {
            if matches!(
                ins.mnemonic.as_str(),
                "goto"
                    | "goto_w"
                    | "return"
                    | "ireturn"
                    | "lreturn"
                    | "freturn"
                    | "dreturn"
                    | "areturn"
                    | "athrow"
            ) {
                if !matches!(ins.mnemonic.as_str(), "goto" | "goto_w") {
                    return Some((i, false));
                }
                let target = ins.target?;
                if (start..end).contains(&target) || target <= a {
                    return None;
                }
                if !lines
                    .iter()
                    .skip(i + 1)
                    .any(|l| is_label_line(l.text.trim(), target))
                {
                    return None;
                }
                return Some((i, true));
            }
        }
        i += 1;
    }
    None
}

fn render_try(out: &mut Vec<PseudoLine>, lines: &[PseudoLine], plan: &TryPlan) {
    let base = lines[plan.try_start].indent.max(1);
    let indent_line = |li: usize| {
        let l = &lines[li];
        let indent = if is_label_line(l.text.trim(), l.addr.unwrap_or(0)) {
            base
        } else {
            l.indent.saturating_add(1)
        };
        PseudoLine::new(indent, l.text.trim().to_string(), l.addr)
    };
    out.push(PseudoLine::new(
        base,
        "try {".to_string(),
        lines[plan.try_start].addr,
    ));
    for li in plan.try_start..plan.handler_idx {
        out.push(indent_line(li));
    }
    let header = if plan.is_finally {
        "} finally {".to_string()
    } else {
        let var = plan
            .catch_var
            .as_ref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        format!("}} catch ({}{var}) {{", plan.types.join(" | "))
    };
    out.push(PseudoLine::new(base, header, lines[plan.handler_idx].addr));
    let body_start = if is_label_line(
        lines[plan.handler_idx].text.trim(),
        lines[plan.handler_idx].addr.unwrap_or(0),
    ) {
        plan.handler_idx + 1
    } else {
        plan.handler_idx
    };
    for li in body_start..=plan.catch_end {
        if (plan.is_goto_end && li == plan.catch_end) || Some(li) == plan.var_line {
            continue;
        }
        out.push(indent_line(li));
    }
    out.push(PseudoLine::new(
        base,
        "}".to_string(),
        lines[plan.catch_end].addr,
    ));
}

fn java_style(lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    lines
        .into_iter()
        .map(|line| {
            let trimmed = line.text.trim();
            if trimmed.starts_with("goto ")
                || (trimmed.ends_with(':') && trimmed.starts_with("LABEL_"))
            {
                return PseudoLine::new(line.indent, format!("// {trimmed}"), line.addr);
            }
            let toks = tokenize(&line.text);
            let mut parts: Vec<(String, TokKind)> = Vec::new();
            let mut i = 0;
            while i < toks.len() {
                let tok = &toks[i];
                match tok.kind {
                    TokKind::Space => i += 1,
                    TokKind::Type => {
                        if tok.text == "unsigned" {
                            // unsigned <T> -> java_type(T), consume both.
                            let mut j = i + 1;
                            while j < toks.len() && toks[j].kind == TokKind::Space {
                                j += 1;
                            }
                            if j < toks.len() {
                                if let Some(m) = java_type(&toks[j].text) {
                                    parts.push((m.to_string(), TokKind::Type));
                                    i = j + 1;
                                    continue;
                                }
                            }
                            parts.push(("int".to_string(), TokKind::Type));
                        } else if matches!(
                            tok.text.as_str(),
                            "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall"
                        ) {
                            // dropped
                        } else if tok.text == "char" {
                            // char *x -> byte[]
                            let mut j = i + 1;
                            while j < toks.len() && toks[j].kind == TokKind::Space {
                                j += 1;
                            }
                            if j < toks.len() && toks[j].text == "*" {
                                parts.push(("byte[]".to_string(), TokKind::Type));
                                i = j + 1;
                                continue;
                            }
                            parts.push(("byte".to_string(), TokKind::Type));
                        } else if let Some(m) = java_type(&tok.text) {
                            parts.push((m.to_string(), TokKind::Type));
                        } else {
                            parts.push((tok.text.clone(), TokKind::Type));
                        }
                        i += 1;
                    }
                    TokKind::Keyword if tok.text == "const" => i += 1,
                    TokKind::Ident | TokKind::Call | TokKind::Label => {
                        parts.push((rename_java(&tok.text), tok.kind));
                        i += 1;
                    }
                    TokKind::Punct if tok.text == "*" || tok.text == "&" => {
                        // Drop unary deref/address-of: previous part decides.
                        let prev = parts.last().map(|p| p.0.as_str());
                        let unary = matches!(
                            prev,
                            None | Some("(") | Some(",") | Some("=") | Some("return") | Some("[")
                        );
                        if !unary {
                            parts.push((tok.text.clone(), tok.kind));
                        }
                        i += 1;
                    }
                    _ => {
                        parts.push((tok.text.clone(), tok.kind));
                        i += 1;
                    }
                }
            }
            PseudoLine::new(line.indent, join_tokens(&parts), line.addr)
        })
        .collect()
}

fn rename_java(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('a') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("param{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix('v') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("var{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix("sub_") {
        return format!("method_{rest}");
    }
    name.to_string()
}
