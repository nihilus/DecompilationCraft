//! C++ frontend: demangled names, `this`/`__thiscall` for methods.
//!
//! The shared demangler covers only simple names, so the shapes it
//! misses - const methods (`_ZNK...`), constructors/destructors
//! (`C1`/`D2` codes) and _Z callees in other functions' bodies - get a
//! small local fallback here. It extracts the qualified base name
//! only; anything it cannot parse structurally is left mangled rather
//! than guessed. Template arguments render when every argument type
//! parses without a substitution; otherwise the `<...>` is dropped
//! (a substitution rendered wrong would be a fabricated type).

use crate::disassembly::rtti::dispatch::{DispatchIndex, append_annotation, collect_dispatch};
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

struct DisplayName {
    base: String,
    is_method: bool,
    is_const: bool,
}

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    let mut display = display_name(func);
    demote_static_without_this(
        db,
        func,
        lines.first().map(|l| l.text.as_str()),
        &mut display,
    );
    // Names the lifter already rendered with an empty parameter list
    // (`Dog::birthday()`) get the canonical argument list appended
    // after it, giving `Dog::birthday()(args)`. Collapse that exact
    // db-name shape back to one parameter list.
    let paren_entries = paren_name_entries(db, func);
    let sites = collect_dispatch(db);
    let dispatch = DispatchIndex::new(&sites);
    lines
        .into_iter()
        .enumerate()
        .map(|(idx, line)| {
            let text = collapse_double_parens(&line.text, &paren_entries);
            let toks = tokenize(&text);
            let mut out = String::new();
            let mut prev: Option<(String, TokKind)> = None;
            for tok in &toks {
                if tok.kind == TokKind::Type && is_calling_conv(&tok.text) {
                    if display.is_method {
                        out.push_str("__thiscall");
                    }
                    // Non-methods drop the convention token only; the
                    // surrounding spaces stay, matching the canonical
                    // `int  main(...)` rendering.
                } else if matches!(tok.kind, TokKind::Ident | TokKind::Call) {
                    out.push_str(&replacement(tok, &prev, func, &display));
                } else {
                    out.push_str(&tok.text);
                }
                if tok.kind != TokKind::Space {
                    prev = Some((tok.text.clone(), tok.kind));
                }
            }
            if idx == 0 && display.is_const {
                out = append_const_after_args(&out);
            }
            // Line 0 is the definition header: it keeps the
            // `Vec::operator+(...)` declaration form.
            let out = if idx == 0 {
                out
            } else {
                rewrite_operator_calls(&out)
            };
            let out = match dispatch.annotation(func, line.addr, false) {
                Some(note) => append_annotation(&out, &note),
                None => out,
            };
            PseudoLine::new(line.indent, out, line.addr)
        })
        .collect()
}

fn is_calling_conv(text: &str) -> bool {
    matches!(text, "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall")
}

/// Static members and namespace free functions share the nested
/// `Class::name` shape with methods, and Itanium mangling does not
/// distinguish them. DWARF formal parameters do: a non-static
/// method lists an artificial `this`, which the loader copies into
/// `debug_locals` as a plain identifier. When plain DWARF names are
/// present without `this`, the candidate is not a method. A static
/// with no parameters has no locals at all; there the DWARF line
/// program plus an empty lifter argument list (no argument register
/// is touched, where a method's spilled `this` shows up as `a1`)
/// is the remaining evidence.
fn demote_static_without_this(
    db: &Database,
    func: &Function,
    first_line: Option<&str>,
    display: &mut DisplayName,
) {
    if !display.is_method || func.name.starts_with('?') {
        return;
    }
    let plain: Vec<&str> = func
        .debug_locals
        .iter()
        .map(|s| s.as_str())
        .filter(|s| is_plain_ident(s))
        .collect();
    if !plain.is_empty() {
        if !plain.iter().any(|s| *s == "this") {
            display.is_method = false;
        }
        return;
    }
    let dwarf_here = db.line_info.contains_key(&func.addr)
        || db.debug_sections.iter().any(|(n, _)| n == "debug_info");
    if dwarf_here {
        if let Some(line) = first_line {
            if canonical_args_empty(line) {
                display.is_method = false;
            }
        }
    }
}

fn is_plain_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn canonical_args_empty(line: &str) -> bool {
    let code = line.split("//").next().unwrap_or(line);
    let Some(open) = code.find('(') else {
        return false;
    };
    let mut depth = 0i32;
    for (i, c) in code.char_indices().skip_while(|(i, _)| *i < open) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return code[open + 1..i].trim().is_empty();
                }
            }
            _ => {}
        }
    }
    false
}

/// Replacement text for an identifier token, or the token itself.
/// Member names after `.`/`->`/`:` are never rewritten.
fn replacement(
    tok: &crate::pseudocode::Token,
    prev: &Option<(String, TokKind)>,
    func: &Function,
    display: &DisplayName,
) -> String {
    let after_member = prev
        .as_ref()
        .is_some_and(|(t, _)| t == "." || t == "->" || t == ":");
    if after_member {
        return tok.text.clone();
    }
    if display.is_method && tok.text == "a1" {
        return "this".to_string();
    }
    if tok.text == func.name {
        return display.base.clone();
    }
    if let Some(base) = callee_base(&tok.text) {
        return base;
    }
    tok.text.clone()
}

fn callee_base(text: &str) -> Option<String> {
    if !text.starts_with("_Z") {
        return None;
    }
    demangled_display(text)
        .map(|d| d.base)
        .filter(|b| b != text && !b.starts_with("_Z"))
}

fn append_const_after_args(text: &str) -> String {
    let code_end = text.find("//").unwrap_or(text.len());
    let code = &text[..code_end];
    let Some(open) = code.find('(') else {
        return text.to_string();
    };
    let mut depth = 0i32;
    let mut in_str: Option<char> = None;
    let mut escaped = false;
    for (i, c) in code.char_indices().skip_while(|(i, _)| *i < open) {
        if let Some(q) = in_str {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                in_str = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => in_str = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    let after = code[i + c.len_utf8()..].trim_start();
                    if after == "const"
                        || after.strip_prefix("const").is_some_and(|r| {
                            !r.starts_with(|ch: char| ch.is_alphanumeric() || ch == '_')
                        })
                    {
                        return text.to_string();
                    }
                    let mut out = String::with_capacity(text.len() + 6);
                    out.push_str(&text[..=i]);
                    out.push_str(" const");
                    out.push_str(&text[i + 1..]);
                    return out;
                }
            }
            _ => {}
        }
    }
    text.to_string()
}

/// Conservative infix rendering of operator-overload calls left in
/// demangled form (`a.operator+(b)`, `Vec::operator+(a, b)`,
/// `operator==(a, b)`). Only a known operator symbol directly after
/// `operator` qualifies, so conversion operators (`operator int`),
/// `operator()`, `operator[]` and `operator=` are never rewritten.
/// Receiver and operands must be simple expressions (identifier,
/// member chain, leading dereferences, no calls), and the call must
/// stand alone: next to a binary operator it stays a call rather
/// than risk a precedence change. Pointer-arithmetic lines have no
/// operator-call shape and stay untouched, as do vtable calls
/// (`*(*v9 + 0x18)(v9)`), which are lifter/RTTI territory. ++/-- take
/// no context guessing: prefix forms have no argument, postfix
/// forms carry the dummy integer argument of their signature.
fn rewrite_operator_calls(text: &str) -> String {
    let (code, tail) = text.split_at(comment_start(text));
    let mut cur = code.to_string();
    for _ in 0..16 {
        let next = rewrite_operator_calls_pass(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    format!("{cur}{tail}")
}

struct OpMatch {
    start: usize,
    end: usize,
    replacement: String,
}

fn rewrite_operator_calls_pass(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');
        if ch == '"' || ch == '\'' {
            i = skip_literal(text, i);
            continue;
        }
        if text[i..].starts_with("operator") {
            if let Some(m) = parse_operator_call(text, i) {
                if !operator_context_unsafe(text, m.start, m.end) {
                    out.push_str(&text[cursor..m.start]);
                    out.push_str(&m.replacement);
                    cursor = m.end;
                    i = m.end;
                    continue;
                }
            }
            i += "operator".len();
            continue;
        }
        i += ch.len_utf8();
    }
    out.push_str(&text[cursor..]);
    out
}

fn parse_operator_call(text: &str, pos: usize) -> Option<OpMatch> {
    if pos > 0 {
        let prev = text[..pos].chars().last()?;
        if prev.is_ascii_alphanumeric() || prev == '_' || prev == '$' {
            return None;
        }
    }
    let op = operator_symbol(&text[pos + "operator".len()..])?;
    let mut j = skip_spaces(text, pos + "operator".len() + op.len());
    if text[j..].starts_with('<') {
        j = skip_spaces(text, template_end(text, j)?);
    }
    if !text[j..].starts_with('(') {
        return None;
    }
    let close = matching_paren(text, j)?;
    let args = split_call_args(&text[j + 1..close]);
    let before = text[..pos].trim_end();
    let (start, replacement) =
        if before.ends_with("->") || (before.ends_with('.') && !before.ends_with("..")) {
            let sep_len = if before.ends_with("->") { 2 } else { 1 };
            let recv_end = before.len() - sep_len;
            let recv_start = simple_expr_start(text, recv_end)?;
            let recv = text[recv_start..recv_end].trim();
            (recv_start, method_operator_replacement(op, recv, &args)?)
        } else if before.ends_with("::") {
            (
                qualifier_start(text, before.len() - 2)?,
                free_operator_replacement(op, &args)?,
            )
        } else {
            (pos, free_operator_replacement(op, &args)?)
        };
    Some(OpMatch {
        start,
        end: close + 1,
        replacement,
    })
}

fn operator_symbol(rest: &str) -> Option<&'static str> {
    for op in [
        "<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "+=", "-=", "*=", "/=", "%=",
        "&=", "|=", "^=", "++", "--",
    ] {
        if rest.starts_with(op) {
            return Some(op);
        }
    }
    for op in ["+", "-", "*", "/", "%", "<", ">", "&", "|", "^", "~", "!"] {
        if rest.starts_with(op) {
            return Some(op);
        }
    }
    None
}

fn is_binary_operator(op: &str) -> bool {
    matches!(
        op,
        "+" | "-"
            | "*"
            | "/"
            | "%"
            | "=="
            | "!="
            | "<"
            | ">"
            | "<="
            | ">="
            | "&&"
            | "||"
            | "&"
            | "|"
            | "^"
            | "<<"
            | ">>"
            | "+="
            | "-="
            | "*="
            | "/="
            | "%="
            | "&="
            | "|="
            | "^="
            | "<<="
            | ">>="
    )
}

fn method_operator_replacement(op: &str, recv: &str, args: &[String]) -> Option<String> {
    if args.len() == 1 && is_binary_operator(op) && is_simple_expr(recv) && is_simple_expr(&args[0])
    {
        return Some(format!("{recv} {op} {}", args[0]));
    }
    if args.is_empty() && matches!(op, "-" | "!" | "~" | "++" | "--") && is_simple_expr(recv) {
        return Some(format!("{op}{recv}"));
    }
    if args.len() == 1
        && matches!(op, "++" | "--")
        && is_int_literal(&args[0])
        && is_simple_expr(recv)
    {
        return Some(format!("{recv}{op}"));
    }
    None
}

fn free_operator_replacement(op: &str, args: &[String]) -> Option<String> {
    if args.len() == 2
        && is_binary_operator(op)
        && is_simple_expr(&args[0])
        && is_simple_expr(&args[1])
    {
        return Some(format!("{} {op} {}", args[0], args[1]));
    }
    if args.len() == 1 && matches!(op, "-" | "!" | "~" | "++" | "--") && is_simple_expr(&args[0]) {
        return Some(format!("{op}{}", args[0]));
    }
    if args.len() == 2
        && matches!(op, "++" | "--")
        && is_int_literal(&args[1])
        && is_simple_expr(&args[0])
    {
        return Some(format!("{}{op}", args[0]));
    }
    None
}

/// Identifier/member chain with optional leading dereferences.
fn is_simple_expr(s: &str) -> bool {
    let s = s.trim().trim_start_matches('*').trim_start();
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    loop {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len()
            || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' || bytes[i] == b'$')
        {
            return false;
        }
        i += 1;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
        {
            i += 1;
        }
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            return true;
        }
        if s[i..].starts_with("->") {
            i += 2;
        } else if bytes[i] == b'.' {
            i += 1;
        } else {
            return false;
        }
    }
}

fn is_int_literal(s: &str) -> bool {
    let s = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if s.is_empty() {
        return false;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit() || c == '_');
    }
    s.chars().all(|c| c.is_ascii_digit() || c == '_')
}

/// Start of the simple expression ending at `end` (before `.`/`->`),
/// scanning a member chain and leading dereferences backwards.
fn simple_expr_start(text: &str, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = end;
    loop {
        while i > 0 && bytes[i - 1] == b' ' {
            i -= 1;
        }
        let seg_end = i;
        while i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'$')
        {
            i -= 1;
        }
        if i == seg_end {
            return None;
        }
        let first = text[i..seg_end].chars().next()?;
        if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
            return None;
        }
        let mut j = i;
        while j > 0 && bytes[j - 1] == b' ' {
            j -= 1;
        }
        if j >= 2 && &text[j - 2..j] == "->" {
            i = j - 2;
            continue;
        }
        if j >= 1 && bytes[j - 1] == b'.' {
            if j >= 2 && bytes[j - 2] == b'.' {
                break;
            }
            i = j - 1;
            continue;
        }
        i = j;
        break;
    }
    while i > 0 && bytes[i - 1] == b'*' {
        i -= 1;
    }
    Some(i)
}

/// Start of the qualified name ending at the `::` at `end`.
fn qualifier_start(text: &str, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = end;
    loop {
        while i > 0 && bytes[i - 1] == b' ' {
            i -= 1;
        }
        if i > 0 && bytes[i - 1] == b'>' {
            let mut depth = 0i32;
            let mut k = i;
            let mut open = None;
            while k > 0 {
                k -= 1;
                match bytes[k] {
                    b'>' => depth += 1,
                    b'<' => {
                        depth -= 1;
                        if depth == 0 {
                            open = Some(k);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            i = open?;
        }
        let seg_end = i;
        while i > 0
            && (bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'$')
        {
            i -= 1;
        }
        if i == seg_end {
            break;
        }
        let mut j = i;
        while j > 0 && bytes[j - 1] == b' ' {
            j -= 1;
        }
        if j >= 2 && &text[j - 2..j] == "::" {
            i = j - 2;
            continue;
        }
        i = j;
        break;
    }
    Some(i)
}

/// A call rewritten inside a larger binary expression could change
/// precedence (`(a + b) * c`), so only standalone positions rewrite:
/// after a keyword, assignment, opening punctuation or separator,
/// and before a terminator.
fn operator_context_unsafe(text: &str, start: usize, end: usize) -> bool {
    let prev = text[..start].trim_end();
    if !prev.is_empty() {
        let last = prev.chars().last().unwrap_or('\0');
        let unsafe_prev = match last {
            '(' | '[' | '{' | ';' | ',' | ':' | '?' => false,
            '=' => {
                !(prev.ends_with("<<=") || prev.ends_with(">>="))
                    && (prev.ends_with("==")
                        || prev.ends_with("!=")
                        || prev.ends_with("<=")
                        || prev.ends_with(">="))
            }
            _ if last.is_ascii_alphanumeric() || last == '_' || last == '$' => {
                let bytes = prev.as_bytes();
                let mut k = bytes.len();
                while k > 0
                    && (bytes[k - 1].is_ascii_alphanumeric()
                        || bytes[k - 1] == b'_'
                        || bytes[k - 1] == b'$')
                {
                    k -= 1;
                }
                !matches!(
                    &prev[k..],
                    "return" | "if" | "while" | "for" | "switch" | "case" | "throw"
                )
            }
            _ => true,
        };
        if unsafe_prev {
            return true;
        }
    }
    let next = text[end..].trim_start();
    if !next.is_empty() {
        let first = next.chars().next().unwrap_or('\0');
        if !matches!(first, ';' | ',' | ')' | ']' | '}' | ':' | '?') {
            return true;
        }
    }
    false
}

fn skip_spaces(text: &str, mut i: usize) -> usize {
    while i < text.len() && text.as_bytes()[i] == b' ' {
        i += 1;
    }
    i
}

fn template_end(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    while i < text.len() {
        match text.as_bytes()[i] {
            b'<' => depth += 1,
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    while i < text.len() {
        let ch = text[i..].chars().next()?;
        if ch == '"' || ch == '\'' {
            i = skip_literal(text, i);
            continue;
        }
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    None
}

fn split_call_args(inner: &str) -> Vec<String> {
    if inner.trim().is_empty() {
        return Vec::new();
    }
    let mut args = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < inner.len() {
        let ch = inner[i..].chars().next().unwrap_or('\0');
        if ch == '"' || ch == '\'' {
            i = skip_literal(inner, i);
            continue;
        }
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                args.push(inner[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    args.push(inner[start..].trim().to_string());
    args
}

fn comment_start(text: &str) -> usize {
    let mut i = 0usize;
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');
        if ch == '"' || ch == '\'' {
            i = skip_literal(text, i);
            continue;
        }
        if text[i..].starts_with("//") {
            return i;
        }
        i += ch.len_utf8();
    }
    text.len()
}

fn skip_literal(text: &str, start: usize) -> usize {
    let quote = text[start..].chars().next().unwrap_or('\0');
    let mut i = start + quote.len_utf8();
    while i < text.len() {
        let ch = text[i..].chars().next().unwrap_or('\0');
        if ch == '\\' {
            i += 1;
            if i < text.len() {
                i += text[i..].chars().next().unwrap_or('\0').len_utf8();
            }
            continue;
        }
        i += ch.len_utf8();
        if ch == quote {
            break;
        }
    }
    i
}

/// `(pattern, replacement)` pairs for db function names carrying a
/// trailing `()` (or `(...)`): occurrences of `pattern + "("` in a
/// canonical line collapse to `replacement + "("`.
fn paren_name_entries(db: &Database, func: &Function) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for name in db
        .functions
        .iter()
        .map(|f| &f.name)
        .chain(std::iter::once(&func.name))
    {
        let (core, _) = strip_trailing_params(name);
        if core != name.trim() {
            entries.push((name.clone(), core));
        }
    }
    entries.sort_by_key(|e| std::cmp::Reverse(e.0.len()));
    entries.dedup_by(|a, b| a.0 == b.0);
    entries
}

fn collapse_double_parens(text: &str, entries: &[(String, String)]) -> String {
    if entries.is_empty() {
        return text.to_string();
    }
    // Only the code before a trailing comment is rewritten.
    let code_end = text.find("//").unwrap_or(text.len());
    let (code, tail) = text.split_at(code_end);
    let mut code = code.to_string();
    for (pat, repl) in entries {
        let from = format!("{pat}(");
        if code.contains(&from) {
            code = code.replace(&from, &format!("{repl}("));
        }
    }
    format!("{code}{tail}")
}

/// Strip a trailing parameter list and/or `const` from an already
/// demangled name: `Dog::speak() const` -> (`Dog::speak`, true).
/// `operator()` keeps its parentheses - they are the name.
fn strip_trailing_params(name: &str) -> (String, bool) {
    let mut s = name.trim().to_string();
    let mut is_const = false;
    loop {
        if let Some(x) = s.strip_suffix(" const") {
            is_const = true;
            s = x.trim_end().to_string();
            continue;
        }
        if s.ends_with(')') && !s.ends_with("operator()") {
            if let Some(open) = matching_open(&s) {
                if open > 0 {
                    s.truncate(open);
                    s = s.trim_end().to_string();
                    continue;
                }
            }
        }
        break;
    }
    (s, is_const)
}

fn matching_open(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in s.char_indices().rev() {
        match c {
            ')' => depth += 1,
            '(' => {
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

/// A qualified name is a method unless it is a free function in a
/// namespace: `std::move` (one `::`, std head, no template class)
/// stays a free function, `std::vector<...>::size` is a method.
fn method_from_plain(base: &str) -> bool {
    if !base.contains("::") {
        return false;
    }
    if base.starts_with("std::") && base.matches("::").count() == 1 && !base.contains('<') {
        return false;
    }
    true
}

fn display_name(func: &Function) -> DisplayName {
    let name = &func.name;
    if name.starts_with("_Z") {
        if let Some(d) = demangled_display(name) {
            return d;
        }
        return DisplayName {
            base: name.clone(),
            is_method: false,
            is_const: false,
        };
    }
    if name.starts_with('?') {
        // MSVC: keep the shared demangler's rendering, return type
        // included, exactly as before.
        let d = crate::symbols::demangle::demangle(name);
        let base = d.split('(').next().unwrap_or(name).trim().to_string();
        return DisplayName {
            is_method: base.contains("::"),
            is_const: d.trim_end().ends_with(" const"),
            base,
        };
    }
    let (base, is_const) = strip_trailing_params(name);
    let is_method = method_from_plain(&base);
    DisplayName {
        base,
        is_method,
        is_const,
    }
}

/// Best-effort display name for an Itanium-mangled symbol, or None
/// when nothing parses. Only the qualified base name is produced;
/// the canonical prototype keeps the real argument list.
fn demangled_display(name: &str) -> Option<DisplayName> {
    if let Some(d) = nested_display(name) {
        return Some(d);
    }
    for (prefix, base) in [
        ("_Zdl", "operator delete"),
        ("_Zda", "operator delete[]"),
        ("_Znw", "operator new"),
        ("_Zna", "operator new[]"),
    ] {
        if name.starts_with(prefix) {
            return Some(DisplayName {
                base: base.to_string(),
                is_method: false,
                is_const: false,
            });
        }
    }
    let d = crate::symbols::demangle::demangle(name);
    if d != name {
        let is_const = d.trim_end().ends_with(" const");
        let mut base = d.split('(').next().unwrap_or(&d).trim().to_string();
        // Template functions encode a return type and the demangler
        // prints it (`int add_tmpl<int>(...)`); the canonical line
        // already carries the return type, so drop the prefix here.
        if let Some(fname) = template_fname(name) {
            if let Some(p) = base.rfind(&format!(" {fname}")) {
                base = base[p + 1..].to_string();
            }
        }
        let is_method = !name.starts_with("_ZSt") && method_from_plain(&base);
        return Some(DisplayName {
            base,
            is_method,
            is_const,
        });
    }
    // Free-function templates (`_Z8add_tmplIiE...`) the shared
    // demangler cannot finish.
    if let Some(rest) = name.strip_prefix("_Z") {
        if let Some((fname, tail)) = take_name(rest) {
            if tail.starts_with('I') {
                if let Some((rendered, _)) = parse_template_args(tail) {
                    return Some(DisplayName {
                        base: format!("{fname}{}", rendered.as_deref().unwrap_or("")),
                        is_method: false,
                        is_const: false,
                    });
                }
            }
        }
    }
    // std:: free functions the shared demangler cannot finish
    // (template arguments with substitutions): `std::move`.
    let rest = name.strip_prefix("_ZSt")?;
    let (fname, tail) = take_name(rest)?;
    let mut base = format!("std::{fname}");
    if tail.starts_with('I') {
        if let Some((rendered, _)) = parse_template_args(tail) {
            base.push_str(rendered.as_deref().unwrap_or(""));
        }
    }
    Some(DisplayName {
        base,
        is_method: false,
        is_const: false,
    })
}

/// Base name of a flat template function (`_Z8add_tmplIiE...`,
/// `_ZSt4moveI...`), used to locate the name inside demangled text
/// that also carries the encoded return type.
fn template_fname(name: &str) -> Option<String> {
    if let Some(rest) = name.strip_prefix("_ZSt") {
        let (fname, tail) = take_name(rest)?;
        if tail.starts_with('I') {
            return Some(format!("std::{fname}"));
        }
        return None;
    }
    let rest = name.strip_prefix("_Z")?;
    let (fname, tail) = take_name(rest)?;
    if tail.starts_with('I') {
        Some(fname)
    } else {
        None
    }
}

fn nested_display(mangled: &str) -> Option<DisplayName> {
    let s = mangled.strip_prefix("_Z")?.strip_prefix('N')?;
    let (is_const, s) = match s.strip_prefix('K') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let comp = parse_components(s)?;
    if comp.parts.is_empty() {
        return None;
    }
    Some(DisplayName {
        base: comp.parts.join("::"),
        is_method: comp.parts.len() >= 2 && !comp.last_free_template_op,
        is_const,
    })
}

struct Components {
    parts: Vec<String>,
    rest: String,
    /// Last component is an operator carrying its own template
    /// arguments (`__gnu_cxx::operator!=<...>`): a free function
    /// template, not a member.
    last_free_template_op: bool,
}

/// Parse nested-name components up to and including the closing `E`.
fn parse_components(start: &str) -> Option<Components> {
    let mut s = start;
    let mut parts: Vec<String> = Vec::new();
    let mut last_free_template_op = false;
    loop {
        if let Some(r) = s.strip_prefix('E') {
            return Some(Components {
                parts,
                rest: r.to_string(),
                last_free_template_op,
            });
        }
        if s.is_empty() {
            return None;
        }
        last_free_template_op = false;
        if let Some(r) = s.strip_prefix("St") {
            parts.push("std".to_string());
            s = r;
            continue;
        }
        // ABI tag (`B5cxx11`) between name and closing `E`.
        if s.starts_with('B') && s[1..].starts_with(|c: char| c.is_ascii_digit()) {
            let (_, r) = take_name(&s[1..])?;
            s = r;
            continue;
        }
        let bytes = s.as_bytes();
        // Constructor/destructor codes: repeat the class name,
        // destructors with a `~` and no template arguments.
        if (bytes[0] == b'C' && matches!(bytes.get(1), Some(b'1'..=b'5')))
            || (bytes[0] == b'D' && matches!(bytes.get(1), Some(b'0'..=b'5')))
        {
            let last = parts.last()?.clone();
            let plain = last.split('<').next().unwrap_or(&last).to_string();
            let mut part = if bytes[0] == b'D' {
                format!("~{plain}")
            } else {
                plain
            };
            s = &s[2..];
            if s.starts_with('I') {
                let (rendered, r) = parse_template_args(s)?;
                part.push_str(rendered.as_deref().unwrap_or(""));
                s = r;
            }
            parts.push(part);
            continue;
        }
        if bytes[0].is_ascii_digit() {
            let (name, r) = take_name(s)?;
            s = r;
            let mut part = name;
            if s.starts_with('I') {
                let (rendered, r2) = parse_template_args(s)?;
                part.push_str(rendered.as_deref().unwrap_or(""));
                s = r2;
            }
            parts.push(part);
            continue;
        }
        // Operator codes carry no length prefix and are followed by
        // `E`, an ABI tag or their own template arguments.
        if s.len() >= 2 && s.is_ascii() {
            if let Some(op) = operator_code(&s[..2]) {
                let after = &s[2..];
                if after.is_empty() || after.starts_with(['E', 'B', 'I']) {
                    let mut part = op.to_string();
                    s = after;
                    if s.starts_with('I') {
                        let (rendered, r) = parse_template_args(s)?;
                        part.push_str(rendered.as_deref().unwrap_or(""));
                        s = r;
                        last_free_template_op = true;
                    }
                    parts.push(part);
                    continue;
                }
            }
        }
        return None;
    }
}

fn operator_code(code: &str) -> Option<&'static str> {
    Some(match code {
        "pl" => "operator+",
        "mi" => "operator-",
        "ml" => "operator*",
        "dv" => "operator/",
        "rm" => "operator%",
        "an" => "operator&",
        "or" => "operator|",
        "eo" => "operator^",
        "aS" => "operator=",
        "pL" => "operator+=",
        "mI" => "operator-=",
        "mL" => "operator*=",
        "dV" => "operator/=",
        "rM" => "operator%=",
        "aN" => "operator&=",
        "oR" => "operator|=",
        "eO" => "operator^=",
        "ls" => "operator<<",
        "rs" => "operator>>",
        "lS" => "operator<<=",
        "rS" => "operator>>=",
        "eq" => "operator==",
        "ne" => "operator!=",
        "lt" => "operator<",
        "gt" => "operator>",
        "le" => "operator<=",
        "ge" => "operator>=",
        "nt" => "operator!",
        "aa" => "operator&&",
        "oo" => "operator||",
        "pp" => "operator++",
        "mm" => "operator--",
        "cl" => "operator()",
        "ix" => "operator[]",
        "pt" => "operator->",
        "pm" => "operator->*",
        _ => return None,
    })
}

fn take_name(s: &str) -> Option<(String, &str)> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    let n: usize = digits.parse().ok()?;
    let rest = &s[digits.len()..];
    let name: String = rest.chars().take(n).collect();
    if name.chars().count() != n {
        return None;
    }
    Some((name.clone(), &rest[name.len()..]))
}

const BASIC_STRING: &str = "std::basic_string<char, std::char_traits<char>, std::allocator<char>>";

/// Parse `I<types>E`. The rendered form is None when any argument
/// type is unrenderable (a substitution or template parameter);
/// the input is still consumed structurally.
fn parse_template_args(s: &str) -> Option<(Option<String>, &str)> {
    let mut cur = s.strip_prefix('I')?;
    let mut args: Vec<String> = Vec::new();
    let mut renderable = true;
    loop {
        if let Some(r) = cur.strip_prefix('E') {
            if !renderable || args.is_empty() {
                return Some((None, r));
            }
            return Some((Some(format!("<{}>", args.join(", "))), r));
        }
        if cur.is_empty() {
            return None;
        }
        let (rendered, r) = parse_type(cur)?;
        match rendered {
            Some(t) => args.push(t),
            None => renderable = false,
        }
        cur = r;
    }
}

/// Parse one mangled type, returning its rendering when knowable.
fn parse_type(s: &str) -> Option<(Option<String>, &str)> {
    let first = s.chars().next()?;
    let rest = &s[first.len_utf8()..];
    let builtin = match first {
        'v' => Some("void"),
        'w' => Some("wchar_t"),
        'b' => Some("bool"),
        'c' => Some("char"),
        'a' => Some("signed char"),
        'h' => Some("unsigned char"),
        's' => Some("short"),
        't' => Some("unsigned short"),
        'i' => Some("int"),
        'j' => Some("unsigned int"),
        'l' => Some("long"),
        'm' => Some("unsigned long"),
        'x' => Some("long long"),
        'y' => Some("unsigned long long"),
        'f' => Some("float"),
        'd' => Some("double"),
        _ => None,
    };
    if let Some(b) = builtin {
        return Some((Some(b.to_string()), rest));
    }
    match first {
        'P' | 'R' | 'O' => {
            let (inner, r) = parse_type(rest)?;
            let rendered = inner.map(|t| match first {
                'P' => format!("{t} *"),
                'R' => format!("{t} &"),
                _ => format!("{t} &&"),
            });
            Some((rendered, r))
        }
        'K' => {
            let (inner, r) = parse_type(rest)?;
            Some((inner.map(|t| format!("const {t}")), r))
        }
        'u' => {
            let (name, r) = take_name(rest)?;
            Some((Some(name), r))
        }
        'N' => {
            let comp = parse_components(rest)?;
            if comp.parts.is_empty() {
                return None;
            }
            Some((Some(comp.parts.join("::")), &s[s.len() - comp.rest.len()..]))
        }
        'S' => parse_substitution(s),
        'T' => {
            // Template parameter (`T_`, `T0_`): structurally consumed,
            // not renderable without the enclosing declaration.
            if let Some(r) = rest.strip_prefix('_') {
                return Some((None, r));
            }
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Some(r) = rest[digits.len()..].strip_prefix('_') {
                return Some((None, r));
            }
            Some((None, rest))
        }
        c if c.is_ascii_digit() => {
            let (name, r) = take_name(s)?;
            if r.starts_with('I') {
                let (rendered, r2) = parse_template_args(r)?;
                let rendered = rendered.map(|t| format!("{name}{t}"));
                return Some((rendered, r2));
            }
            Some((Some(name), r))
        }
        _ => None,
    }
}

fn parse_substitution(s: &str) -> Option<(Option<String>, &str)> {
    if let Some(r) = s.strip_prefix("St") {
        let (name, r) = take_name(r)?;
        if r.starts_with('I') {
            let (rendered, r2) = parse_template_args(r)?;
            let rendered = rendered.map(|t| format!("std::{name}{t}"));
            return Some((rendered, r2));
        }
        return Some((Some(format!("std::{name}")), r));
    }
    if let Some(r) = s.strip_prefix("Sa") {
        if r.starts_with('I') {
            let (rendered, r2) = parse_template_args(r)?;
            let rendered = rendered.map(|t| format!("std::allocator{t}"));
            return Some((rendered, r2));
        }
        return Some((None, r));
    }
    if let Some(r) = s.strip_prefix("Sb") {
        if r.starts_with('I') {
            let (rendered, r2) = parse_template_args(r)?;
            let rendered = rendered.map(|t| format!("std::basic_string{t}"));
            return Some((rendered, r2));
        }
        return Some((Some(BASIC_STRING.to_string()), r));
    }
    if let Some(r) = s.strip_prefix("Ss") {
        return Some((Some(BASIC_STRING.to_string()), r));
    }
    if s.starts_with("Si") || s.starts_with("So") || s.starts_with("Sd") {
        return Some((None, &s[2..]));
    }
    // `S_` / `S<base36>_`: a back-reference we do not resolve.
    let body = &s[1..];
    let end = body.find('_')?;
    Some((None, &body[end + 1..]))
}
