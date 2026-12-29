//! Dart frontend: Dart-flavoured pseudocode over the shared IR path.
//!
//! This restyles `canonical_lines` (the same Hex-Rays-like rendering the other
//! language frontends use). It is output flavour, not a Dart Kernel/AST or
//! snapshot bytecode reconstruction: there is no isolate/method extraction and
//! no Dart VM bytecode parser here. C types map to approximate Dart types,
//! `final` versus `var` comes from a write-count scan, statements drop their
//! C terminators, and unrecoverable `goto`/labels become `//` comments.
//! `dart_*` runtime calls and `$s`/`_Z` mangled symbols stay positional calls
//! (with `_Z` demangled when the shared demangler knows it); string literals
//! keep their existing quote style.

use crate::decompilers::canonical_lines;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, Token, tokenize};

const TYPE_WORDS: &[&str] = &[
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "bool",
    "_Bool",
    "signed",
    "unsigned",
    "__int8",
    "__int16",
    "__int32",
    "__int64",
    "__int128",
    "__int64_t",
    "size_t",
    "ssize_t",
    "_BYTE",
    "_WORD",
    "_DWORD",
    "_QWORD",
    "_OWORD",
];
const QUAL_WORDS: &[&str] = &[
    "const",
    "volatile",
    "restrict",
    "static",
    "extern",
    "register",
    "inline",
    "__fastcall",
    "__cdecl",
    "__stdcall",
    "__thiscall",
    "__noreturn",
    "struct",
    "union",
    "enum",
];
const DART_RESERVED: &[&str] = &[
    "abstract",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "default",
    "deferred",
    "do",
    "dynamic",
    "else",
    "enum",
    "export",
    "extends",
    "extension",
    "external",
    "factory",
    "false",
    "final",
    "finally",
    "for",
    "Function",
    "get",
    "hide",
    "if",
    "implements",
    "import",
    "in",
    "is",
    "late",
    "library",
    "mixin",
    "new",
    "null",
    "on",
    "operator",
    "part",
    "required",
    "rethrow",
    "return",
    "set",
    "show",
    "static",
    "super",
    "switch",
    "sync",
    "this",
    "throw",
    "true",
    "try",
    "typedef",
    "var",
    "void",
    "while",
    "with",
    "yield",
    "int",
    "double",
    "bool",
    "String",
    "List",
    "Object",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DartHeader {
    pub return_type: String,
    pub name: String,
    pub params: Vec<String>,
}

impl DartHeader {
    pub fn render(&self) -> String {
        render_dart_header(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DartDecl {
    pub name: String,
    pub ty: String,
    pub init: Option<String>,
}

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    dart_style(canonical_lines(db, func), func)
}

/// Render a synthetic or canonical line set in Dart style. Public for tests.
pub fn dart_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let display = display_name(func);
    if lines.is_empty() {
        return vec![
            PseudoLine::new(0, format!("void {display}() {{"), Some(func.addr)),
            PseudoLine::new(0, "}".to_string(), Some(func.end)),
        ];
    }
    let header_src = if !lines[0].text.contains('(') && !func.prototype.trim().is_empty() {
        func.prototype.as_str()
    } else {
        lines[0].text.as_str()
    };
    let header = render_dart_header(&parse_dart_header(header_src, func));
    let mut out = Vec::with_capacity(lines.len() + 1);
    out.push(PseudoLine::new(lines[0].indent, header, lines[0].addr));

    let body = &lines[1..];
    let mut skip_open = true;
    let mut body_lines: Vec<PseudoLine> = Vec::with_capacity(body.len());
    for line in body {
        if skip_open && !line.text.trim().is_empty() {
            skip_open = false;
            if line.text.trim() == "{" {
                continue;
            }
        }
        body_lines.push(line.clone());
    }
    let rendered = render_dart_body(&mut body_lines);
    out.extend(rendered);
    if !out.iter().any(|l| l.text.trim() == "}") {
        out.push(PseudoLine::new(0, "}".to_string(), Some(func.end)));
    }
    out
}

fn is_type_word(w: &str) -> bool {
    TYPE_WORDS.contains(&w)
}
fn is_qual(w: &str) -> bool {
    QUAL_WORDS.contains(&w)
}
fn is_ident(w: &str) -> bool {
    let mut chars = w.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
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
    if DART_RESERVED.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

fn display_name(func: &Function) -> String {
    let demangled = crate::symbols::demangle::demangle(&func.name);
    let base = if demangled != func.name {
        demangled.split('(').next().unwrap_or(&demangled).trim()
    } else {
        func.name.as_str()
    };
    let base = base.split_whitespace().last().unwrap_or(base);
    sanitize_ident(base)
}

/// C type words + pointer depth + optional C array suffix -> Dart type.
fn dart_type(words: &[String], ptrs: usize, array: Option<&str>) -> String {
    let joined = words.join(" ");
    let unsigned = joined.starts_with("unsigned");
    let is_char = matches!(joined.as_str(), "char" | "signed char" | "unsigned char");
    if ptrs > 0 {
        if joined == "void" {
            return "dynamic".into();
        }
        if is_char {
            return "String".into();
        }
        if unsigned {
            return "int".into();
        }
        return "dynamic".into();
    }
    let base = match joined.as_str() {
        "void" => "void",
        "bool" | "_Bool" => "bool",
        "float" | "double" => "double",
        "__int8" | "__int16" | "__int32" | "__int64" | "__int128" | "__int64_t" | "int"
        | "short" | "long" | "long long" | "signed" | "signed int" | "size_t" | "ssize_t"
        | "_BYTE" | "_WORD" | "_DWORD" | "_QWORD" | "_OWORD" => "int",
        _ if unsigned => "int",
        _ => "",
    };
    if array.is_some() {
        if is_char {
            return "List<int>".into();
        }
        if !base.is_empty() {
            return format!("List<{base}>");
        }
        return "List<dynamic>".into();
    }
    if base.is_empty() {
        if words.is_empty() {
            return "dynamic".into();
        }
        sanitize_ident(&joined)
    } else {
        base.into()
    }
}

/// Parse `[qualifiers] <type words> [*]*` at token `i`.
fn type_at(toks: &[Token], mut i: usize) -> Option<(Vec<String>, usize, bool, usize)> {
    let mut is_const = false;
    loop {
        while i < toks.len() && toks[i].kind == TokKind::Space {
            i += 1;
        }
        if i < toks.len() && is_qual(&toks[i].text) {
            is_const |= toks[i].text == "const";
            i += 1;
            continue;
        }
        break;
    }
    let mut words = Vec::new();
    loop {
        while i < toks.len() && toks[i].kind == TokKind::Space {
            i += 1;
        }
        if i < toks.len() && is_type_word(&toks[i].text) {
            words.push(toks[i].text.clone());
            i += 1;
            continue;
        }
        break;
    }
    if words.is_empty() {
        return None;
    }
    let mut ptrs = 0usize;
    loop {
        while i < toks.len() && toks[i].kind == TokKind::Space {
            i += 1;
        }
        if i < toks.len() && toks[i].text == "*" {
            ptrs += 1;
            i += 1;
            continue;
        }
        if i < toks.len() && is_qual(&toks[i].text) {
            is_const |= toks[i].text == "const";
            i += 1;
            continue;
        }
        break;
    }
    Some((words, ptrs, is_const, i))
}

fn skip_spaces(toks: &[Token], mut i: usize) -> usize {
    while i < toks.len() && toks[i].kind == TokKind::Space {
        i += 1;
    }
    i
}

fn split_top_commas(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut angle = 0i32;
    let mut start = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '<' => angle += 1,
            '>' => angle = (angle - 1).max(0),
            ',' if depth == 0 && angle == 0 => {
                out.push(text[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(text[start..].to_string());
    out
}

fn matching_close(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, c) in text.as_bytes().iter().enumerate().skip(open) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if *c == b'\\' {
                escaped = true;
            } else if *c == q {
                quote = None;
            }
            continue;
        }
        match *c {
            b'"' | b'\'' => quote = Some(*c),
            b'(' => depth += 1,
            b')' => {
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

/// Split trailing `//`, `/* ... */` or `; comment` from a line, quote- and
/// paren-aware. `;` inside `for (...)` or at line end is not a comment.
fn split_trailing_comment(text: &str) -> (&str, &str) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut parens = 0i32;
    while i < bytes.len() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'"' | b'\'' => {
                quote = Some(bytes[i]);
                i += 1;
            }
            b'(' => {
                parens += 1;
                i += 1;
            }
            b')' => {
                parens = (parens - 1).max(0);
                i += 1;
            }
            b'/' if i + 1 < bytes.len() && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*') => {
                return text.split_at(i);
            }
            b';' if parens == 0 && i > 0 && bytes[i - 1] == b' ' && i + 1 < bytes.len() => {
                let rest = text[i + 1..].trim_start();
                if !rest.is_empty() && !rest.starts_with(';') {
                    return text.split_at(i);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    (text, "")
}

fn dart_comment(tail: &str) -> String {
    let t = tail.trim();
    if let Some(rest) = t.strip_prefix("/*") {
        format!("//{}", rest.trim_end_matches("*/").trim_end())
    } else if let Some(rest) = t.strip_prefix(';') {
        format!("//{}", rest.trim_end())
    } else {
        t.to_string()
    }
}

fn strip_semi(code: &str) -> &str {
    let t = code.trim_end();
    t.strip_suffix(';').unwrap_or(t).trim_end()
}

/// Parse a C-like prototype into a Dart header.
pub fn parse_dart_header(text: &str, func: &Function) -> DartHeader {
    let code = strip_semi(
        split_trailing_comment(text)
            .0
            .trim()
            .trim_end_matches('{')
            .trim(),
    );
    let Some(close) = code.rfind(')') else {
        return DartHeader {
            return_type: "void".into(),
            name: display_name(func),
            params: Vec::new(),
        };
    };
    let Some(open) = code[..close]
        .match_indices('(')
        .map(|(i, _)| i)
        .rev()
        .find(|&i| matching_close(code, i) == Some(close))
    else {
        return DartHeader {
            return_type: "void".into(),
            name: display_name(func),
            params: Vec::new(),
        };
    };
    let mut prefix = code[..open].trim();
    if prefix.ends_with(')') {
        if let Some(doopen) = prefix.rfind('(') {
            let before = prefix[..doopen].trim_end();
            if before.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$')
                && !prefix[doopen + 1..prefix.len() - 1].contains('(')
            {
                prefix = before;
            }
        }
    }
    let words: Vec<&str> = prefix.split_whitespace().collect();
    let name = words
        .iter()
        .rev()
        .find(|w| is_ident(w) && !is_type_word(w) && !is_qual(w))
        .map(|w| render_call_name(w))
        .unwrap_or_else(|| display_name(func));
    let ret_words: Vec<String> = words[..words.len().saturating_sub(1)]
        .iter()
        .filter(|w| !is_qual(w))
        .map(|w| w.to_string())
        .collect();
    let ret_toks = tokenize(&ret_words.join(" "));
    let return_type = type_at(&ret_toks, 0)
        .map(|(w, p, _, _)| dart_type(&w, p, None))
        .filter(|t| !t.is_empty() && t != "void")
        .unwrap_or_else(|| "void".into());

    let inner = code[open + 1..close].trim();
    let mut params = Vec::new();
    for (i, part) in split_top_commas(inner).iter().enumerate() {
        let p = part.trim();
        if p.is_empty() || (i == 0 && p == "void") {
            continue;
        }
        params.push(parse_dart_param(p, i + 1, func));
    }
    DartHeader {
        return_type,
        name,
        params,
    }
}

fn parse_dart_param(part: &str, idx: usize, func: &Function) -> String {
    let toks = tokenize(part);
    let (words, ptrs, _, mut next) = type_at(&toks, 0)
        .map(|(w, p, c, n)| (w, p, c, n))
        .unwrap_or_default();
    next = skip_spaces(&toks, next);
    let mut array = None;
    let name = if next < toks.len() && is_ident(&toks[next].text) && !is_type_word(&toks[next].text)
    {
        let n = toks[next].text.clone();
        next = skip_spaces(&toks, next + 1);
        if next < toks.len() && toks[next].text == "[" {
            if let Some(end) = toks[next..].iter().position(|t| t.text == "]") {
                array = Some(
                    toks[next + 1..next + end]
                        .iter()
                        .map(|t| t.text.as_str())
                        .collect::<String>(),
                );
            }
        }
        sanitize_ident(&n)
    } else {
        func.debug_locals
            .get(idx - 1)
            .map(|n| sanitize_ident(n))
            .unwrap_or_else(|| format!("param{idx}"))
    };
    let ty = if words.is_empty() && ptrs == 0 {
        "dynamic".to_string()
    } else {
        dart_type(&words, ptrs, array.as_deref())
    };
    format!("{ty} {name}")
}

pub fn render_dart_header(header: &DartHeader) -> String {
    format!(
        "{} {}({}) {{",
        header.return_type,
        header.name,
        header.params.join(", ")
    )
}

/// Parse a C-like local declaration: `<type> name[ [N] ][= expr]`.
pub fn parse_dart_declaration(code: &str) -> Option<DartDecl> {
    if code.contains('(') {
        return None;
    }
    let toks = tokenize(code);
    let (words, ptrs, _, next) = type_at(&toks, 0)?;
    let mut j = skip_spaces(&toks, next);
    if j >= toks.len() || !is_ident(&toks[j].text) || is_type_word(&toks[j].text) {
        return None;
    }
    let name = toks[j].text.clone();
    j = skip_spaces(&toks, j + 1);
    let mut array = None;
    if j < toks.len() && toks[j].text == "[" {
        if let Some(end) = toks[j..].iter().position(|t| t.text == "]") {
            array = Some(
                toks[j + 1..j + end]
                    .iter()
                    .map(|t| t.text.as_str())
                    .collect::<String>(),
            );
        }
        j = skip_spaces(&toks, j + 1);
    }
    let init = if j < toks.len() && toks[j].text == "=" {
        let eq = code.find('=')?;
        let expr = code[eq + 1..].trim();
        if expr.is_empty() {
            None
        } else {
            Some(expr.to_string())
        }
    } else {
        None
    };
    Some(DartDecl {
        name,
        ty: dart_type(&words, ptrs, array.as_deref()),
        init,
    })
}

/// Render a Dart local declaration. `final` keeps the mapped static type;
/// `var` relies on Dart's type inference.
pub fn render_dart_decl(decl: &DartDecl, is_final: bool) -> String {
    let name = sanitize_ident(&decl.name);
    let init = match &decl.init {
        Some(expr) => format!(" = {}", restyle_expr(expr)),
        None => String::new(),
    };
    if is_final {
        let ty = if decl.ty.is_empty() || decl.ty == "void" {
            "dynamic"
        } else {
            &decl.ty
        };
        format!("final {ty} {name}{init}")
    } else {
        format!("var {name}{init}")
    }
}

fn render_dart_body(body: &mut [PseudoLine]) -> Vec<PseudoLine> {
    let writes = collect_writes(body);
    let mut skip: Vec<bool> = vec![false; body.len()];
    for i in 0..body.len() {
        if skip[i] {
            continue;
        }
        let trimmed = body[i].text.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let (code, _) = split_trailing_comment(&trimmed);
        let code = strip_semi(code);
        let Some(decl) = parse_dart_declaration(code) else {
            continue;
        };
        if decl.init.is_some() || writes.get(&decl.name).copied().unwrap_or(0) != 1 {
            continue;
        }
        // Declare at first use when the single assignment is in the same
        // block with no intervening reads or control flow.
        let Some(w) = find_clean_single_write(body, i, &decl.name) else {
            continue;
        };
        let (wcode, wtail) = split_trailing_comment(body[w].text.trim());
        let wcode = strip_semi(wcode);
        let Some((lhs, rhs)) = split_simple_assign(wcode) else {
            continue;
        };
        if lhs != decl.name {
            continue;
        }
        let (_, dtail) = split_trailing_comment(&trimmed);
        let tail = if wtail.is_empty() {
            dart_comment(dtail)
        } else {
            dart_comment(wtail)
        };
        let mut redecl = decl.clone();
        redecl.init = Some(rhs.trim().to_string());
        let mut text = render_dart_decl(&redecl, true);
        if !tail.is_empty() {
            text.push(' ');
            text.push_str(&tail);
        }
        body[w].text = text;
        skip[i] = true;
    }
    let mut out = Vec::with_capacity(body.len());
    for (i, line) in body.iter().enumerate() {
        if skip[i] {
            continue;
        }
        out.push(restyle_line(line, &writes));
    }
    out
}

fn is_control_or_block(code: &str) -> bool {
    matches!(code, "{" | "}" | "else" | "do")
        || code.starts_with("if (")
        || code.starts_with("else if")
        || code.starts_with("while (")
        || code.starts_with("for (")
        || code.starts_with("switch (")
        || code.starts_with("case ")
        || code.starts_with("default")
        || code.starts_with("goto ")
        || code.ends_with(':')
}

fn find_clean_single_write(body: &[PseudoLine], from: usize, name: &str) -> Option<usize> {
    let decl_indent = body[from].indent;
    let mut found = None;
    for j in (from + 1)..body.len() {
        let (code, _) = split_trailing_comment(body[j].text.trim());
        let code = strip_semi(code);
        if code.is_empty() {
            continue;
        }
        if is_control_or_block(code) || body[j].indent != decl_indent {
            return None;
        }
        let toks = tokenize(code);
        let ops = write_ops(&toks);
        if !ops.is_empty() {
            if ops.len() != 1 || ops[0] != name || uses_ident(&toks, name) {
                return None;
            }
            if found.is_some() {
                return None;
            }
            found = Some(j);
            continue;
        }
        if uses_ident(&toks, name) {
            return None;
        }
    }
    found
}

fn split_simple_assign(code: &str) -> Option<(String, String)> {
    let toks = tokenize(code);
    let mut eq = None;
    for (i, t) in toks.iter().enumerate() {
        if t.text == "=" && matches!(t.kind, TokKind::Punct) {
            eq = Some(i);
            break;
        }
    }
    let eq = eq?;
    let lhs_end = toks[..eq].iter().rposition(|t| t.kind != TokKind::Space)?;
    let rhs_start = toks[eq + 1..]
        .iter()
        .position(|t| t.kind != TokKind::Space)?;
    let lhs: String = toks[..=lhs_end].iter().map(|t| t.text.as_str()).collect();
    let rhs: String = toks[eq + 1 + rhs_start..]
        .iter()
        .map(|t| t.text.as_str())
        .collect();
    let lhs = lhs.trim();
    let rhs = rhs.trim();
    if !is_ident(lhs) || rhs.is_empty() {
        return None;
    }
    Some((lhs.to_string(), rhs.to_string()))
}

fn prev_non_space(toks: &[Token], mut i: isize) -> Option<usize> {
    while i >= 0 {
        if toks[i as usize].kind != TokKind::Space {
            return Some(i as usize);
        }
        i -= 1;
    }
    None
}

fn next_non_space(toks: &[Token], mut i: usize) -> Option<usize> {
    while i < toks.len() {
        if toks[i].kind != TokKind::Space {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn member_or_qualified(toks: &[Token], i: usize) -> bool {
    matches!(prev_non_space(toks, i as isize - 1), Some(p) if matches!(toks[p].text.as_str(), "." | "->" | "::"))
}

/// Names assigned on one code line (plain or compound assignments, `++`/`--`).
fn write_ops(toks: &[Token]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..toks.len() {
        let t = &toks[i];
        if t.kind != TokKind::Punct {
            continue;
        }
        let target = if matches!(
            t.text.as_str(),
            "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>="
        ) && (t.text != "="
            || next_non_space(toks, i + 1).map(|j| toks[j].text.as_str()) != Some("="))
        {
            prev_non_space(toks, i as isize - 1)
        } else if matches!(t.text.as_str(), "++" | "--") {
            let prev = prev_non_space(toks, i as isize - 1)
                .filter(|&p| toks[p].is_ident_like() && !member_or_qualified(toks, p));
            prev.or_else(|| {
                next_non_space(toks, i + 1)
                    .filter(|&n| toks[n].is_ident_like() && !member_or_qualified(toks, n))
            })
        } else {
            None
        };
        if let Some(p) = target
            && toks[p].is_ident_like()
            && !member_or_qualified(toks, p)
            && !out.iter().any(|s| s == &toks[p].text)
        {
            out.push(toks[p].text.clone());
        }
    }
    out
}

fn uses_ident(toks: &[Token], name: &str) -> bool {
    let written = write_ops(toks);
    toks.iter().enumerate().any(|(i, t)| {
        t.text == name
            && t.is_ident_like()
            && !member_or_qualified(toks, i)
            && !written.iter().any(|w| w == name)
    })
}

fn collect_writes(body: &[PseudoLine]) -> std::collections::HashMap<String, usize> {
    let mut writes: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for line in body {
        let (code, _) = split_trailing_comment(line.text.trim());
        let code = strip_semi(code);
        for name in write_ops(&tokenize(code)) {
            *writes.entry(name).or_insert(0) += 1;
        }
    }
    writes
}

fn restyle_line(
    line: &PseudoLine,
    writes: &std::collections::HashMap<String, usize>,
) -> PseudoLine {
    let trimmed = line.text.trim();
    if trimmed.is_empty() {
        return PseudoLine::new(line.indent, String::new(), line.addr);
    }
    if trimmed.starts_with(';') && trimmed.len() > 1 {
        return PseudoLine::new(line.indent, dart_comment(trimmed), line.addr);
    }
    let (code, tail) = split_trailing_comment(trimmed);
    let code = strip_semi(code);
    let tail = dart_comment(tail);
    let with_tail = |body: String| {
        if body.is_empty() {
            tail.clone()
        } else if tail.is_empty() {
            body
        } else {
            format!("{body} {tail}")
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
    let text = if let Some(decl) = parse_dart_declaration(code) {
        let count = writes.get(&decl.name).copied().unwrap_or(0);
        with_tail(render_dart_decl(&decl, count == 1))
    } else {
        with_tail(restyle_expr(code))
    };
    PseudoLine::new(line.indent, text, line.addr)
}

fn render_call_name(name: &str) -> String {
    if name.starts_with("_Z") {
        let demangled = crate::symbols::demangle::demangle(name);
        if demangled != name {
            let base = demangled.split('(').next().unwrap_or(&demangled).trim();
            return sanitize_ident(base.split_whitespace().last().unwrap_or(base));
        }
    }
    name.to_string()
}

fn is_unary_prefix(prev: Option<&str>) -> bool {
    matches!(
        prev,
        None | Some("(")
            | Some(",")
            | Some("=")
            | Some("return")
            | Some("[")
            | Some("!")
            | Some("&&")
            | Some("||")
            | Some("+")
            | Some("-")
            | Some("?")
            | Some(":")
    )
}

/// Restyle one expression or statement, preserving spacing, string quotes and
/// unknown identifiers.
fn restyle_expr(code: &str) -> String {
    let code = drop_c_casts(code);
    let toks = tokenize(&code);
    let mut out = String::with_capacity(code.len());
    let mut prev = String::new();
    for t in &toks {
        let text = match t.kind {
            TokKind::StringLit | TokKind::CharLit => t.text.clone(),
            TokKind::Ident | TokKind::Call => {
                if matches!(prev.as_str(), "." | "->" | "::") {
                    t.text.clone()
                } else {
                    match t.text.as_str() {
                        "NULL" | "nullptr" => "null".into(),
                        x if x.starts_with("dart_")
                            || x.starts_with("$s")
                            || x.starts_with("_Z") =>
                        {
                            render_call_name(x)
                        }
                        _ => t.text.clone(),
                    }
                }
            }
            TokKind::Punct => match t.text.as_str() {
                "->" => ".".into(),
                "&" if is_unary_prefix(Some(&prev)) => String::new(),
                _ => t.text.clone(),
            },
            _ => t.text.clone(),
        };
        out.push_str(&text);
        if !text.is_empty() && t.kind != TokKind::Space {
            prev = text;
        }
    }
    out
}

/// Drop a C cast `(<type>[ *]*)` in front of an expression.
fn drop_c_casts(code: &str) -> String {
    let mut out = code.to_string();
    for _ in 0..8 {
        let Some(start) = out.find('(') else { break };
        let Some(close) = matching_close(&out, start) else {
            break;
        };
        let inner = out[start + 1..close].trim();
        let words: Vec<&str> = inner.split_whitespace().collect();
        if words.is_empty()
            || !words
                .iter()
                .all(|w| is_type_word(w) || is_qual(w) || w.chars().all(|c| c == '*'))
            || !words.iter().any(|w| is_type_word(w) || w.contains('*'))
        {
            break;
        }
        let value_end = {
            let rest = out[close + 1..].trim_start();
            if rest.is_empty() || rest.starts_with('=') {
                None
            } else if rest.starts_with('(') {
                matching_close(rest, 0).map(|e| e + 1)
            } else {
                let n = rest
                    .bytes()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
                    .count();
                if n == 0 { None } else { Some(n) }
            }
        };
        let leading_ws = out[close + 1..].len() - out[close + 1..].trim_start().len();
        let Some(end) = value_end.map(|e| close + 1 + leading_ws + e) else {
            break;
        };
        let replacement = out[close + 1..end].to_string();
        out.replace_range(start..end, &replacement);
    }
    out
}
