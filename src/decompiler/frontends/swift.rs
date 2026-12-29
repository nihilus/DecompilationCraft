//! Swift frontend: Swift-style output over the shared IR path.
//!
//! This restyles `canonical_lines` (the same Hex-Rays-like rendering the other
//! language frontends use). It is output flavour, not Swift SIL/AST or
//! protocol-witness recovery: C types map to approximate Swift types, `let`
//! versus `var` comes from a reassignment scan, and control flow stays
//! C-like unless a Swift-only rewrite is provable (`if (!c) return;` ->
//! `guard c else { return }`; unrecoverable `goto`/labels become `//` comments).
//! `symbols::demangle` only handles a minimal `$s`/`_$s` ASCII identifier
//! path subset (module/type/function names), so unknown manglings, generic
//! signatures and old `_T`/`__T` forms stay intact; `swift_*` runtime calls
//! stay positional calls with no invented argument labels. Swift metadata
//! recovered by `formats/macho.rs` (`local_types`/`data_symbols`) is not
//! consumed here beyond the shared type tables.

use crate::decompilers::canonical_lines;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, Token, tokenize};

const TYPE_WORDS: &str = "void char short int long float double bool _Bool signed unsigned \
    __int8 __int16 __int32 __int64 __int128 __int64_t size_t ssize_t _BYTE _WORD _DWORD _QWORD _OWORD";
const QUAL_WORDS: &str = "const volatile restrict static extern register inline __fastcall \
    __cdecl __stdcall __thiscall __noreturn struct union enum";
const RESERVED: &str = "self Self init deinit func let var if else guard for while repeat switch \
    case default return break continue in class struct enum protocol extension Type nil true false \
    void Int String";

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    swift_style(canonical_lines(db, func), func)
}

fn has_word(set: &str, w: &str) -> bool {
    set.split(' ').any(|x| x == w)
}
fn skip_spaces(toks: &[Token], mut i: usize) -> usize {
    while i < toks.len() && toks[i].kind == TokKind::Space {
        i += 1;
    }
    i
}
fn is_ident(w: &str) -> bool {
    let mut c = w.chars();
    c.next()
        .is_some_and(|x| x.is_ascii_alphabetic() || x == '_' || x == '$')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '$')
}

fn sanitize_ident(name: &str) -> String {
    let mut out: String = name
        .replace("::", "_")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        return "_".into();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    if has_word(RESERVED, &out) {
        out.push('_');
    }
    out
}

fn display_name(func: &Function) -> String {
    let dem = crate::symbols::demangle::demangle(&func.name);
    let base = if dem != func.name {
        dem.split('(').next().unwrap_or(&dem).trim()
    } else {
        &func.name
    };
    let swift_mangled = func.name.starts_with("$s") || func.name.starts_with("_T");
    let is_init = base == "init"
        || base.ends_with(".init")
        || (swift_mangled
            && (func.name.ends_with("cfC") || func.name.ends_with("cfc") || dem.contains("init(")));
    if is_init {
        "init".into()
    } else {
        sanitize_ident(base)
    }
}

/// C type words + pointer depth -> Swift type approximation.
fn swift_type(words: &[String], ptrs: usize, is_const: bool) -> String {
    let joined = words.join(" ");
    if joined == "void" {
        return if ptrs == 0 {
            "Void".into()
        } else {
            "UnsafeMutableRawPointer".into()
        };
    }
    if joined == "char" && ptrs > 0 {
        return "String".into();
    }
    let base = match joined.as_str() {
        "bool" | "_Bool" => "Bool",
        "float" => "Float",
        "double" => "Double",
        "__int32" => "Int32",
        "__int16" | "short" => "Int16",
        "__int8" | "char" | "signed char" => "Int8",
        "__int64" | "int" | "long" | "long long" | "__int64_t" | "size_t" | "ssize_t"
        | "signed" | "signed int" => "Int",
        "_BYTE" | "_WORD" | "_DWORD" | "_QWORD" | "_OWORD" => "UInt",
        _ if joined.starts_with("unsigned") => "UInt",
        _ => joined.as_str(),
    };
    if ptrs == 0 || has_word("Bool Float Double Int Int8 Int16 Int32 UInt Void", base) {
        base.into()
    } else {
        let pointer = if is_const {
            "UnsafePointer"
        } else {
            "UnsafeMutablePointer"
        };
        format!("{pointer}<{base}>")
    }
}

/// Parse `[qualifiers] <type words> [*]*` at token `i`.
fn type_at(toks: &[Token], mut i: usize) -> Option<(Vec<String>, usize, bool, usize)> {
    let (mut words, mut ptrs, mut is_const) = (Vec::new(), 0usize, false);
    loop {
        i = skip_spaces(toks, i);
        let Some(t) = toks.get(i) else { break };
        let w = t.text.as_str();
        if has_word(QUAL_WORDS, w) {
            is_const |= w == "const";
        } else if has_word(TYPE_WORDS, w) {
            words.push(w.to_string());
        } else if w == "*" && !words.is_empty() {
            ptrs += 1;
        } else {
            break;
        }
        i += 1;
    }
    (!words.is_empty()).then_some((words, ptrs, is_const, i))
}

fn split_comment(text: &str) -> (&str, &str) {
    let b = text.as_bytes();
    let mut quote = 0u8;
    let mut i = 0usize;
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
fn swift_comment(tail: &str) -> String {
    match tail.trim().strip_prefix("/*") {
        Some(rest) => format!("//{}", rest.trim_end_matches("*/").trim_end()),
        None => tail.trim().to_string(),
    }
}
fn strip_semi(code: &str) -> &str {
    code.trim_end()
        .strip_suffix(';')
        .unwrap_or(code.trim_end())
        .trim_end()
}

fn split_top_commas(text: &str) -> Vec<String> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0i32, 0usize);
    for (i, c) in text.char_indices() {
        if matches!(c, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(c, ')' | ']' | '}') {
            depth -= 1;
        } else if c == ',' && depth == 0 {
            out.push(text[start..i].to_string());
            start = i + 1;
        }
    }
    out.push(text[start..].to_string());
    out
}
fn matching_close(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in text.char_indices().skip(open) {
        if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn param_name(name: &str, idx: usize) -> String {
    if let Some(digits) = name.strip_prefix('a') {
        if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
            return format!("param{digits}");
        }
    }
    if name == format!("param{idx}") || name == "..." {
        name.to_string()
    } else {
        sanitize_ident(name)
    }
}

fn parse_param(part: &str, idx: usize, arg_map: &mut Vec<(String, String)>) -> String {
    let p = part.trim();
    if p == "..." || p.is_empty() {
        return p.to_string();
    }
    let toks = tokenize(p);
    let Some((words, ptrs, is_const, next)) = type_at(&toks, 0) else {
        return format!("param{idx}: Any");
    };
    let mut ty = swift_type(&words, ptrs, is_const);
    let j = skip_spaces(&toks, next);
    let name = if j < toks.len() && is_ident(&toks[j].text) {
        let k = skip_spaces(&toks, j + 1);
        if k < toks.len() && toks[k].text == "[" {
            ty = format!("[{ty}]");
        }
        toks[j].text.clone()
    } else {
        format!("param{idx}")
    };
    let swift = param_name(&name, idx);
    if swift != name {
        arg_map.push((name, swift.clone()));
    }
    format!("{swift}: {ty}")
}

/// Returns `(header, parameter renames, consumed_first_line)`.
fn swift_header(text: &str, display: &str) -> (String, Vec<(String, String)>, bool) {
    let mut arg_map = Vec::new();
    let code = strip_semi(split_comment(text).0.trim_end_matches('{').trim());
    let Some(close) = code.rfind(')') else {
        return (format!("func {display}() {{"), arg_map, false);
    };
    let Some(open) = code[..close]
        .match_indices('(')
        .map(|(i, _)| i)
        .rev()
        .find(|&i| matching_close(code, i) == Some(close))
    else {
        return (format!("func {display}() {{"), arg_map, false);
    };
    let mut prefix = code[..open].trim();
    if prefix.ends_with(')')
        && let Some(doopen) = prefix.rfind('(')
    {
        let before = prefix[..doopen].trim_end();
        if before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && !prefix[doopen + 1..prefix.len() - 1].contains('(')
        {
            prefix = before;
        }
    }
    let words: Vec<&str> = prefix.split_whitespace().collect();
    let ret_toks = tokenize(&words[..words.len().saturating_sub(1)].join(" "));
    let ret = type_at(&ret_toks, 0)
        .map(|(w, p, c, _)| swift_type(&w, p, c))
        .unwrap_or_default();
    let name_word = words.last().copied().unwrap_or("");
    let looks_like_header = !ret.is_empty()
        || (words.len() == 1
            && (name_word == display
                || name_word.starts_with("$s")
                || name_word.starts_with("__T")));
    if !looks_like_header {
        return (format!("func {display}() {{"), arg_map, false);
    }
    let mut params = Vec::new();
    for (i, part) in split_top_commas(code[open + 1..close].trim())
        .iter()
        .enumerate()
    {
        if i != 0 || part.trim() != "void" {
            params.push(parse_param(part, i + 1, &mut arg_map));
        }
    }
    let ret_part = if ret.is_empty() || ret == "Void" || display == "init" {
        String::new()
    } else {
        format!(" -> {ret}")
    };
    (
        format!("func {display}({}){ret_part} {{", params.join(", ")),
        arg_map,
        true,
    )
}

fn swift_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let display = display_name(func);
    if lines.is_empty() {
        return vec![
            PseudoLine::new(0, format!("func {display}() {{"), Some(func.addr)),
            PseudoLine::new(0, "}", Some(func.addr)),
        ];
    }
    let (header, arg_map, consumed) = swift_header(&lines[0].text, &display);
    let mut out = vec![PseudoLine::new(lines[0].indent, header, lines[0].addr)];
    let body = if consumed { &lines[1..] } else { &lines[..] };
    let mut skip_open = consumed;
    for (idx, line) in body.iter().enumerate() {
        if skip_open && !line.text.trim().is_empty() {
            skip_open = false;
            if line.text.trim() == "{" {
                continue;
            }
        }
        out.push(restyle_line(
            line.clone(),
            body,
            idx,
            func,
            &display,
            &arg_map,
        ));
    }
    if !out.iter().any(|l| l.text.trim() == "}") {
        out.push(PseudoLine::new(0, "}", Some(func.end)));
    }
    out
}

fn parse_declaration(code: &str) -> Option<(String, String, Option<String>)> {
    if code.contains('(') {
        return None;
    }
    let toks = tokenize(code);
    let (words, ptrs, is_const, next) = type_at(&toks, 0)?;
    let j = skip_spaces(&toks, next);
    if j >= toks.len() || !is_ident(&toks[j].text) || has_word(TYPE_WORDS, &toks[j].text) {
        return None;
    }
    let name = toks[j].text.clone();
    let k = skip_spaces(&toks, j + 1);
    let mut ty = swift_type(&words, ptrs, is_const);
    if k < toks.len() && toks[k].text == "[" {
        ty = format!("[{ty}]");
    }
    let init = match code.find('=') {
        Some(eq) if !code[eq..].starts_with("==") => Some(code[eq + 1..].trim().to_string()),
        _ => None,
    };
    Some((name, ty, init))
}

fn count_assignments_after(lines: &[PseudoLine], from: usize, name: &str) -> usize {
    let mut count = 0;
    for line in &lines[from + 1..] {
        let toks = tokenize(strip_semi(split_comment(line.text.trim()).0));
        for i in 0..toks.len() {
            if toks[i].text != name || !toks[i].is_ident_like() {
                continue;
            }
            if i > 0 && matches!(toks[i - 1].text.as_str(), "." | "->" | "::") {
                continue;
            }
            let j = skip_spaces(&toks, i + 1);
            let before = toks[..i]
                .iter()
                .rev()
                .find(|t| t.kind != TokKind::Space)
                .map(|t| t.text.as_str());
            let next_op = toks.get(j).map(|t| t.text.as_str()).unwrap_or("");
            let assign = matches!(
                next_op,
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "++" | "--"
            ) && (next_op != "="
                || toks.get(j + 1).map(|t| t.text.as_str()) != Some("="));
            if assign || matches!(before, Some("++" | "--")) {
                count += 1;
                break;
            }
        }
    }
    count
}

fn guard_condition(code: &str) -> Option<String> {
    let rest = code.strip_prefix("if")?.trim_start();
    let end = matching_close(rest, 0)?;
    if !matches!(rest[end + 1..].trim(), "return;" | "return") {
        return None;
    }
    let cond = rest[1..end].trim().strip_prefix('!')?.trim();
    let cond = cond
        .strip_prefix('(')
        .and_then(|c| c.strip_suffix(')'))
        .unwrap_or(cond)
        .trim();
    (!cond.is_empty()).then(|| cond.to_string())
}

fn restyle_tokens(
    code: &str,
    func: &Function,
    display: &str,
    arg_map: &[(String, String)],
) -> String {
    let toks = tokenize(code);
    let (mut out, mut prev, mut i) = (String::with_capacity(code.len()), String::new(), 0);
    while i < toks.len() {
        let t = &toks[i];
        if (has_word(TYPE_WORDS, &t.text) || has_word(QUAL_WORDS, &t.text))
            && let Some((words, ptrs, is_const, next)) = type_at(&toks, i)
        {
            out.push_str(&swift_type(&words, ptrs, is_const));
            prev.clear();
            i = next;
            continue;
        }
        if matches!(t.kind, TokKind::Ident | TokKind::Call)
            && !matches!(prev.as_str(), "." | "->" | "::")
        {
            let repl = match t.text.as_str() {
                "NULL" | "nullptr" => "nil".into(),
                x if x == func.name => display.to_string(),
                x => arg_map
                    .iter()
                    .find(|(a, _)| a == x)
                    .map(|(_, s)| s.clone())
                    .unwrap_or_else(|| x.into()),
            };
            out.push_str(&repl);
            prev = repl;
        } else {
            out.push_str(&t.text);
            if t.kind != TokKind::Space {
                prev = t.text.clone();
            }
        }
        i += 1;
    }
    out
}

fn restyle_line(
    line: PseudoLine,
    body: &[PseudoLine],
    idx: usize,
    func: &Function,
    display: &str,
    arg_map: &[(String, String)],
) -> PseudoLine {
    let trimmed = line.text.trim();
    if trimmed.is_empty() {
        return PseudoLine::new(line.indent, String::new(), line.addr);
    }
    let (code, tail) = split_comment(trimmed);
    let (code, tail) = (strip_semi(code), swift_comment(tail));
    let with_tail = |s: String| {
        if s.is_empty() {
            tail.clone()
        } else if tail.is_empty() {
            s
        } else {
            format!("{s} {tail}")
        }
    };
    if code.is_empty() {
        return PseudoLine::new(line.indent, tail, line.addr);
    }
    if let Some(label) = code
        .strip_prefix("goto ")
        .or_else(|| code.strip_prefix("goto\t"))
    {
        return PseudoLine::new(
            line.indent,
            with_tail(format!("// jump to {}", label.trim())),
            line.addr,
        );
    }
    if code.ends_with(':') && !code.starts_with("case ") && !code.starts_with("default") {
        return PseudoLine::new(line.indent, with_tail(format!("// {code}")), line.addr);
    }
    let text = if let Some(cond) = guard_condition(code) {
        with_tail(format!(
            "guard {} else {{ return }}",
            restyle_tokens(&cond, func, display, arg_map)
        ))
    } else if let Some((name, ty, init)) = parse_declaration(code) {
        // `let` when initialized once and never reassigned; `var` when
        // subsequent assignments mutate it or initialization is deferred.
        let kw = if init.is_some() && count_assignments_after(body, idx, &name) == 0 {
            "let"
        } else {
            "var"
        };
        let decl = match init {
            Some(expr) => format!(
                "{kw} {}: {ty} = {}",
                sanitize_ident(&name),
                restyle_tokens(&expr, func, display, arg_map)
            ),
            None => format!("{kw} {}: {ty}", sanitize_ident(&name)),
        };
        with_tail(decl)
    } else {
        with_tail(restyle_tokens(code, func, display, arg_map))
    };
    PseudoLine::new(line.indent, text, line.addr)
}
