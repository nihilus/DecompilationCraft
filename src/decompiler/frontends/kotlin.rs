//! Kotlin frontend: Kotlin/JVM-style output over `canonical_lines`.
//!
//! Bytecode fidelity is identical to `frontends::java` (shared `formats::java`
//! loader); this file owns the Kotlin parser/renderer: `fun` headers with
//! Kotlin types, `val`/`var`, `when`/`else`, provable counted `for` ranges,
//! `println`, `//` comments and no C semicolons. No Kotlin metadata
//! (`kotlin.Metadata`, `.kotlin_module`) is parsed; `db.load_messages` is
//! checked for a loader note, and `?` is never fabricated.

use crate::decompilers::canonical_lines;
use crate::model::{Database, Function, PseudoLine};
use std::collections::{HashMap, HashSet};

struct Header {
    name: String,
    vis: &'static str,
    params: Vec<(String, String)>,
    ret: Option<String>,
}

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = canonical_lines(db, func);
    let header = lines.first().map_or_else(
        || Header::fallback(&func.name),
        |l| parse_header(&l.text, &func.name),
    );
    let mut out = Vec::new();
    if let Some(note) = db
        .load_messages
        .iter()
        .find(|m| m.to_ascii_lowercase().contains("kotlin"))
    {
        out.push(PseudoLine::new(
            0,
            format!("// Kotlin loader note: {note}"),
            None,
        ));
    }
    out.push(PseudoLine::new(
        0,
        header.render(),
        lines.first().and_then(|l| l.addr),
    ));
    let mut body: &[PseudoLine] = lines.get(1..).unwrap_or(&[]);
    if body.first().is_some_and(|l| l.text.trim() == "{") {
        body = &body[1..];
    }
    let counts = count_assignments(body);
    let mut declared: HashSet<String> = header.params.iter().map(|(n, _)| n.clone()).collect();
    let mut i = 0;
    while i < body.len() {
        if let Some((end, start, limit, var, first)) = counted_loop(body, i) {
            out.push(PseudoLine::new(
                1,
                format!("for ({var} in {start}..{limit}) {{"),
                body[i].addr,
            ));
            for l in &body[first..end] {
                let c = code_of(&l.text);
                if !c.is_empty() && !is_label(c) && !c.starts_with("goto ") {
                    out.push(PseudoLine::new(
                        2,
                        statement(c, &counts, &mut declared),
                        l.addr,
                    ));
                }
            }
            out.push(PseudoLine::new(1, "}", None));
            i = end + 1;
            continue;
        }
        if let Some((end, mut block)) = switch_block(body, i, func, &counts, &mut declared) {
            out.append(&mut block);
            i = end;
            continue;
        }
        out.push(render_line(&body[i], &counts, &mut declared));
        i += 1;
    }
    if !out.iter().any(|l| l.text.trim() == "}") {
        out.push(PseudoLine::new(0, "}", Some(func.end)));
    }
    out
}

impl Header {
    fn fallback(name: &str) -> Self {
        let base = name
            .split('(')
            .next()
            .unwrap_or(name)
            .rsplit(['/', '.'])
            .next()
            .unwrap_or(name);
        let ident: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Self {
            name: if ident.is_empty() || ident.as_bytes()[0].is_ascii_digit() {
                format!("_{ident}")
            } else {
                ident
            },
            vis: "",
            params: Vec::new(),
            ret: None,
        }
    }
    fn render(&self) -> String {
        let vis = if self.vis.is_empty() {
            String::new()
        } else {
            format!("{} ", self.vis)
        };
        let params: Vec<String> = self
            .params
            .iter()
            .map(|(n, t)| format!("{n}: {t}"))
            .collect();
        let ret = self
            .ret
            .as_ref()
            .map_or(String::new(), |t| format!(": {t}"));
        format!("{vis}fun {}({}){ret} {{", self.name, params.join(", "))
    }
}

/// Canonical C-like prototype -> `fun name(p: T, ...): R {`.
fn parse_header(text: &str, func_name: &str) -> Header {
    let code = strip_semi(
        split_comment(text)
            .0
            .trim_end()
            .trim_end_matches('{')
            .trim(),
    );
    let (Some(open), Some(close)) = (code.find('('), code.rfind(')')) else {
        return Header::fallback(func_name);
    };
    if close <= open {
        return Header::fallback(func_name);
    }
    let words: Vec<&str> = code[..open].split_whitespace().collect();
    let mut h = Header::fallback(words.last().copied().unwrap_or(func_name));
    let mut ret_words = Vec::new();
    for w in &words[..words.len().saturating_sub(1)] {
        match *w {
            "private" => h.vis = "private",
            "protected" => h.vis = "protected",
            "internal" => h.vis = "internal",
            "public" | "static" | "final" | "abstract" | "synchronized" | "native" => {}
            _ => ret_words.push(*w),
        }
    }
    if !ret_words.is_empty() {
        h.ret = Some(map_type(&ret_words.join(" ")));
    }
    for (idx, part) in code[open + 1..close].split(',').enumerate() {
        let toks: Vec<&str> = part.split_whitespace().collect();
        if toks.is_empty() || toks.join(" ") == "void" {
            continue;
        }
        let raw = *toks.last().unwrap();
        let name = if is_ident(raw) {
            raw.to_string()
        } else {
            format!("param{idx}")
        };
        h.params
            .push((name, map_type(&toks[..toks.len() - 1].join(" "))));
    }
    h
}

fn map_type(text: &str) -> String {
    let mut s = text.trim().to_string();
    let mut array = 0;
    while let Some(rest) = s.strip_suffix("[]") {
        array += 1;
        s = rest.trim().to_string();
    }
    let base = match s.as_str() {
        "int" | "__int32" | "_DWORD" | "Integer" | "java.lang.Integer" => "Int",
        "long" | "__int64" | "_QWORD" | "Long" | "java.lang.Long" => "Long",
        "short" | "__int16" | "_WORD" | "Short" | "java.lang.Short" => "Short",
        "byte" | "__int8" | "_BYTE" | "Byte" | "java.lang.Byte" => "Byte",
        "boolean" | "bool" | "_Bool" | "Boolean" | "java.lang.Boolean" => "Boolean",
        "char" | "Character" | "java.lang.Character" => "Char",
        "float" | "Float" | "java.lang.Float" => "Float",
        "double" | "Double" | "java.lang.Double" => "Double",
        "void" => "Unit",
        "String" | "java.lang.String" => "String",
        "Object" | "java.lang.Object" => "Any",
        _ if s.ends_with('*') && s.starts_with("char") => "String",
        _ => s.as_str(),
    };
    if array == 0 {
        base.into()
    } else {
        format!(
            "{}Array<{base}{}>",
            "Array<".repeat(array - 1),
            ">".repeat(array)
        )
    }
}

fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|x| x.is_ascii_alphabetic() || x == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

fn split_comment(text: &str) -> (&str, &str) {
    let (b, mut quote, mut i) = (text.as_bytes(), 0u8, 0);
    while i < b.len() {
        if quote != 0 {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == quote {
                quote = 0;
            }
        } else if matches!(b[i], b'"' | b'\'') {
            quote = b[i];
        } else if b[i] == b'/' && i + 1 < b.len() && matches!(b[i + 1], b'/' | b'*') {
            return text.split_at(i);
        }
        i += 1;
    }
    (text, "")
}

fn strip_semi(s: &str) -> &str {
    s.trim_end()
        .strip_suffix(';')
        .unwrap_or(s.trim_end())
        .trim_end()
}

fn code_of(text: &str) -> &str {
    strip_semi(split_comment(text.trim()).0)
}

fn cpp_comment(tail: &str) -> String {
    tail.trim().strip_prefix("/*").map_or_else(
        || tail.trim().to_string(),
        |r| format!("//{}", r.trim_end_matches("*/").trim_end()),
    )
}

fn is_label(s: &str) -> bool {
    s.strip_suffix(':').is_some_and(|p| p.starts_with("label_"))
}

fn lhs_of(code: &str) -> Option<&str> {
    let (lhs, rhs) = code.split_once('=')?;
    (!rhs.starts_with('=') && is_ident(lhs.trim())).then(|| lhs.trim())
}

fn count_assignments(lines: &[PseudoLine]) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for line in lines {
        let c = code_of(&line.text);
        let name = lhs_of(c).map(str::to_string).or_else(|| {
            c.strip_suffix("++")
                .or_else(|| c.strip_suffix("--"))
                .map(|s| s.trim().to_string())
        });
        if let Some(n) = name {
            *counts.entry(n).or_insert(0) += 1;
        }
    }
    counts
}

/// `<type> <name> [= expr]` with an explicit canonical type.
fn parse_decl(code: &str) -> Option<(String, String, Option<String>)> {
    let toks: Vec<&str> = code.split_whitespace().collect();
    if code.contains('(') || toks.len() < 2 || !is_ident(toks[toks.len() - 1]) {
        return None;
    }
    let name = toks[toks.len() - 1].to_string();
    let ty = map_type(&toks[..toks.len() - 1].join(" "));
    let init = code
        .find('=')
        .filter(|&e| !code[e..].starts_with("=="))
        .map(|e| code[e + 1..].trim().to_string());
    Some((name, ty, init))
}

fn render_code(code: &str) -> String {
    if let Some(at) = code
        .find(".println(")
        .filter(|_| code.contains("System.out"))
    {
        format!("println{}", &code[at + ".println".len()..])
    } else {
        code.to_string()
    }
}

fn statement(
    code: &str,
    counts: &HashMap<String, usize>,
    declared: &mut HashSet<String>,
) -> String {
    if let Some((name, ty, init)) = parse_decl(code) {
        declared.insert(name.clone());
        let kw = if init.is_some() && counts.get(&name).copied().unwrap_or(0) <= 1 {
            "val"
        } else {
            "var"
        };
        return match init {
            Some(expr) => format!("{kw} {name}: {ty} = {}", render_code(&expr)),
            None => format!("{kw} {name}: {ty}"),
        };
    }
    if let Some(name) = lhs_of(code)
        && declared.insert(name.to_string())
    {
        let kw = if counts.get(name).copied().unwrap_or(0) <= 1 {
            "val"
        } else {
            "var"
        };
        return format!(
            "{kw} {name} = {}",
            render_code(code.split_once('=').unwrap().1.trim())
        );
    }
    render_code(code)
}

fn render_line(
    line: &PseudoLine,
    counts: &HashMap<String, usize>,
    declared: &mut HashSet<String>,
) -> PseudoLine {
    let trimmed = line.text.trim();
    if trimmed.is_empty() {
        return PseudoLine::new(line.indent, String::new(), line.addr);
    }
    let (code, tail) = split_comment(trimmed);
    let (code, tail) = (strip_semi(code), cpp_comment(tail));
    let join = |s: String| match (s.is_empty(), tail.is_empty()) {
        (true, _) => tail.clone(),
        (_, true) => s,
        _ => format!("{s} {tail}"),
    };
    if code.is_empty() {
        return PseudoLine::new(line.indent, tail, line.addr);
    }
    if code.starts_with("goto ") || is_label(code) {
        return PseudoLine::new(line.indent, join(format!("// {code}")), line.addr);
    }
    PseudoLine::new(
        line.indent,
        join(statement(code, counts, declared)),
        line.addr,
    )
}

/// `A; label_L: if (v >= B) goto label_E; ... v = v + 1; goto label_L;
/// label_E:` with no other write to `v` in the body.
fn counted_loop(lines: &[PseudoLine], at: usize) -> Option<(usize, String, String, String, usize)> {
    if at == 0 || at + 3 >= lines.len() || !is_label(code_of(&lines[at].text)) {
        return None;
    }
    let rest = code_of(&lines[at + 1].text)
        .strip_prefix("if")?
        .trim_start();
    let close = rest.find(')')?;
    let exit = format!(
        "label_{:x}:",
        parse_target(rest[close + 1..].trim().strip_prefix("goto")?)?
    );
    let inner = rest[1..close].trim();
    let (var, bound, inclusive) = if let Some((v, b)) = inner.split_once(">=") {
        (v.trim().to_string(), b.trim().to_string(), false)
    } else if let Some((v, b)) = inner.split_once('>') {
        (v.trim().to_string(), b.trim().to_string(), true)
    } else {
        return None;
    };
    if !is_ident(&var) {
        return None;
    }
    let exit_idx = lines.iter().position(|l| l.text.trim() == exit)?;
    let goto_idx = exit_idx.checked_sub(1)?;
    if code_of(&lines[goto_idx].text)
        != format!("goto label_{:x};", parse_target(code_of(&lines[at].text))?)
    {
        return None;
    }
    let (init_var, start) = code_of(&lines[at - 1].text).split_once('=')?;
    if init_var.trim() != var {
        return None;
    }
    let mut inc = 0;
    for l in &lines[at + 2..goto_idx] {
        let c = code_of(&l.text);
        if let Some(lhs) = lhs_of(c) {
            let rhs: String = c
                .split_once('=')
                .unwrap()
                .1
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if lhs != var || (rhs != format!("{var}+1") && rhs != format!("{var}++")) {
                return None;
            }
            inc += 1;
        } else if c.starts_with("return") || c.contains("goto ") || is_label(c) {
            return None;
        }
    }
    if inc != 1 {
        return None;
    }
    let limit = if inclusive {
        bound
    } else {
        (bound.trim().parse::<i64>().ok()? - 1).to_string()
    };
    Some((exit_idx, start.trim().to_string(), limit, var, at + 1))
}

fn parse_target(s: &str) -> Option<u64> {
    u64::from_str_radix(
        s.trim()
            .trim_end_matches(';')
            .trim_end_matches(':')
            .trim_start_matches("label_"),
        16,
    )
    .ok()
}

fn switch_key(text: &str) -> Option<String> {
    let rest = text
        .trim()
        .strip_prefix("switch")?
        .trim_start()
        .strip_prefix('(')?;
    let mut depth = 1;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(rest[..i].trim().to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// Case table from `tableswitch`/`lookupswitch` operands, or the lifter's
/// placeholder comment `/* low=.. default=0xT, V:0xT, ... */`.
fn switch_cases(line: &PseudoLine, func: &Function) -> Option<(Vec<(i64, u64)>, Option<u64>)> {
    let operands = func
        .instructions
        .iter()
        .find(|i| {
            Some(i.addr) == line.addr
                && matches!(i.mnemonic.as_str(), "tableswitch" | "lookupswitch")
        })
        .map_or("", |i| i.operands.as_str());
    let (cases, default) = parse_switch_operands(operands);
    if !cases.is_empty() || default.is_some() {
        return Some((cases, default));
    }
    match (line.text.find("/*"), line.text.rfind("*/")) {
        (Some(a), Some(b)) if b > a + 2 => Some(parse_switch_operands(&line.text[a + 2..b])),
        _ => None,
    }
}

fn parse_switch_operands(operands: &str) -> (Vec<(i64, u64)>, Option<u64>) {
    let (mut cases, mut default) = (Vec::new(), None);
    for part in operands.split(',') {
        let part = part.trim();
        if let Some((v, t)) = part.split_once(':')
            && let (Ok(value), Some(target)) = (v.trim().parse::<i64>(), parse_target(t))
        {
            cases.push((value, target));
        } else if let Some(t) = part.strip_prefix("default=") {
            default = parse_target(t);
        }
    }
    (cases, default)
}

/// `when`/`else` when at least two case labels resolve cleanly, otherwise
/// `if`/`else if` over `key == value`.
fn switch_block(
    lines: &[PseudoLine],
    at: usize,
    func: &Function,
    counts: &HashMap<String, usize>,
    declared: &mut HashSet<String>,
) -> Option<(usize, Vec<PseudoLine>)> {
    let key = switch_key(&lines[at].text)?;
    let (cases, default) = switch_cases(&lines[at], func)?;
    let starts: Vec<Option<usize>> = cases
        .iter()
        .map(|(_, t)| lines.iter().position(|l| l.addr == Some(*t)))
        .collect();
    let def_start = default.and_then(|t| lines.iter().position(|l| l.addr == Some(t)));
    let bounds: Vec<Option<(usize, usize)>> = starts
        .iter()
        .enumerate()
        .map(|(ci, s)| {
            s.map(|start| {
                let end = starts
                    .iter()
                    .skip(ci + 1)
                    .flatten()
                    .copied()
                    .chain(def_start)
                    .min()
                    .unwrap_or(lines.len());
                (start, if end > start + 12 { usize::MAX } else { end })
            })
        })
        .collect();
    let clean = cases.len() >= 2
        && bounds
            .iter()
            .all(|b| b.is_some_and(|(_, e)| e != usize::MAX))
        && (default.is_none() || def_start.is_some());
    let stop = lines[at + 1..]
        .iter()
        .position(|l| l.text.trim() == "}")
        .map_or(lines.len(), |p| at + 1 + p);
    let mut entries = |label: String, start: usize, end: usize| -> Vec<String> {
        let stmts: Vec<String> = lines[start + 1..end.min(lines.len())]
            .iter()
            .map(|l| code_of(&l.text))
            .filter(|c| !c.is_empty() && !is_label(c) && !c.starts_with("goto "))
            .map(|c| statement(c, counts, declared))
            .collect();
        if stmts.is_empty() {
            return vec![format!("{label}// empty")];
        }
        if stmts.len() == 1 {
            vec![format!("{label}{}", stmts[0])]
        } else {
            let mut out = vec![format!("{label}{{")];
            out.extend(stmts.into_iter().map(|s| format!("  {s}")));
            out.push("}".into());
            out
        }
    };
    let mut out = Vec::new();
    let indent = lines[at].indent;
    let mut push = |s: String| out.push(PseudoLine::new(indent, s, lines[at].addr));
    let next_after = |after: usize| {
        bounds
            .iter()
            .flatten()
            .map(|(s, _)| *s)
            .filter(|&s| s > after)
            .min()
            .unwrap_or(stop)
    };
    if clean {
        push(format!("when ({key}) {{"));
        for ((value, _), b) in cases.iter().zip(&bounds) {
            let (s, e) = b.unwrap();
            for l in entries(format!("{value} -> "), s, e) {
                push(format!("  {l}"));
            }
        }
        if let Some(s) = def_start {
            for l in entries("else -> ".into(), s, next_after(s)) {
                push(format!("  {l}"));
            }
        }
        push("}".into());
    } else {
        for (ci, ((value, _), b)) in cases.iter().zip(&bounds).enumerate() {
            let Some((s, e)) = b else { continue };
            push(format!(
                "{} ({key} == {value}) {{",
                if ci == 0 { "if" } else { "else if" }
            ));
            for l in entries(String::new(), *s, *e) {
                push(format!("  {l}"));
            }
            push("}".into());
        }
        if let Some(s) = def_start {
            push("else {".into());
            for l in entries(String::new(), s, next_after(s)) {
                push(format!("  {l}"));
            }
            push("}".into());
        }
    }
    let resume = if def_start.is_some() {
        stop
    } else {
        bounds
            .iter()
            .flatten()
            .map(|(_, e)| *e)
            .max()
            .unwrap_or(at + 1)
    };
    Some((resume, out))
}
