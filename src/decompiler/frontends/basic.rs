//! BASIC frontend: own BASIC-style rendering over the shared IR path.
//!
//! Transform over the canonical Hex-Rays-style `PseudoLine` stream (the
//! same input `vb6`/`pascal` consume): every emitted line keeps the
//! source line's `addr`, so UI cursor sync works unchanged. The frontend
//! is ISA-agnostic - it renders whatever canonical lines the lifter
//! produced, including PIC16 code lifted through `isa::pic`, where
//! memory-mapped IO symbols (`PORTB`, `TRISB`, ...) are plain identifiers
//! and pass through untouched.
//!
//! Mapping rules (PIC-flavoured BASIC; 8-bit types are the default):
//!
//! * Types: `__int8`/`unsigned __int8`/`char`/`_BYTE` -> `Byte`,
//!   `__int16`/`short`/`_WORD` -> `Integer`, `__int32`/`int`/`long`/
//!   `_DWORD` -> `Long`, `__int64`/`unsigned __int64`/`_QWORD` ->
//!   `LongLong`, `float` -> `Single`, `double` -> `Double`,
//!   `_Bool`/`bool` -> `Boolean`. Untyped/unknown locals -> `Byte`.
//!   BASIC has no pointers: `T *name` renders as `name As Long`
//!   (address-as-integer) with a `' ptr` comment, on `Dim` lines and in
//!   the header's trailing comment for parameters.
//! * Header: `Function name(arg As Type, ...) As RetType` /
//!   `Sub name(...)` for `void`; closers `End Function` / `End Sub`.
//!   A `void` prototype that returns a value becomes a `Function`
//!   returning `Long`.
//! * `return expr;` -> `name = expr` then `Exit Function` (or
//!   `Exit Sub`); bare `return;` -> `Exit Function`/`Exit Sub`.
//! * `if (c)` -> `If c Then` ... `Else`/`ElseIf c Then` ... `End If`;
//!   `while (c)` -> `While c` ... `Wend`; `do { ... } while (c);` ->
//!   `Do` ... `Loop While c`; counting `for` -> `For i = a To b` with
//!   bound adjusted for strict comparisons and `[Step s]` when the
//!   step is not `+1`; unparseable `for` falls back to `While` with
//!   the step emitted before `Wend`. `switch` -> `Select Case`,
//!   `case` -> `Case`, `default:` -> `Case Else`, `End Select`.
//! * Operators: `&&` -> `And`, `||` -> `Or`, `|` -> `Or`, `&` (binary)
//!   -> `And`, `^` -> `Xor`, unary `!`/`~` -> `Not`, `==` -> `=`,
//!   `!=` -> `<>`, `%` -> `Mod`, `<<`/`>>` -> `Shl`/`Shr` (compound
//!   forms likewise), `->` -> `.`; unary `*p` -> `Peek(p)`; unary `&p`
//!   (address-of) -> `p`. Compound assignments `x op= e` expand to
//!   `x = x op e`; `x++`/`++x` expand to `x = x + 1` (in-expression
//!   `++`/`--` become `(x + 1)` with no side effect - canonical lines
//!   carry them as statements). Casts/`sizeof` pass through with type
//!   words renamed to their BASIC names.
//! * `goto LABEL_n;` -> `Goto LABEL_n`; `LABEL_n:` unchanged.
//! * Comments: `/* ... */` and `// ...` -> `' ...`.
//! * String literals unchanged; char literals become their byte value
//!   (`'A'` -> `65`), since `'` would start a BASIC comment.

use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, Token, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    basic_style(lines, func)
}

#[derive(Clone, Copy, PartialEq)]
enum BlockKind {
    Function,
    If,
    While,
    DoWhile,
    ForNext,
    ForWhile,
    Select,
}

struct BlockEntry {
    kind: BlockKind,
    indent: u8,
    /// `true` once this block's `{` has been seen (explicit block);
    /// `false` for brace-less canonical bodies, which are closed when
    /// the indent drops back to the header's level (`End If` etc.).
    braced: bool,
    /// Fallback-`for` step statement, emitted before `Wend`.
    step: Option<String>,
}

fn is_calling_conv(s: &str) -> bool {
    matches!(
        s,
        "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "__noreturn"
    )
}

fn basic_type(words: &[String], unsigned: bool, is_ptr: bool) -> String {
    if is_ptr {
        return "Long".to_string();
    }
    let mut last: Option<&str> = None;
    for w in words {
        let w = w.as_str();
        if is_calling_conv(w) || matches!(w, "const" | "volatile" | "struct" | "union" | "enum") {
            continue;
        }
        last = Some(w);
    }
    if words.iter().filter(|w| w.as_str() == "long").count() >= 2 {
        return "LongLong".to_string();
    }
    match last {
        Some("__int8" | "__int8_t" | "_BYTE" | "char") => "Byte".to_string(),
        Some("__int16" | "short" | "_WORD" | "wchar_t") => "Integer".to_string(),
        Some("__int32" | "int" | "_DWORD" | "long") => "Long".to_string(),
        Some("__int64" | "__int64_t" | "_QWORD" | "__int128" | "_OWORD") => "LongLong".to_string(),
        Some("float") => "Single".to_string(),
        Some("double") => "Double".to_string(),
        Some("bool" | "_Bool") => "Boolean".to_string(),
        Some("unsigned" | "signed") => {
            let _ = unsigned;
            "Long".to_string()
        }
        Some("size_t" | "ssize_t") => "Long".to_string(),
        // Unknown type word or no type at all: 8-bit default.
        _ => "Byte".to_string(),
    }
}

/// Split a canonical line into code and comment body, honouring string
/// and char literals. Handles both `//` and `/* ... */` comments.
fn split_comment(text: &str) -> (String, Option<String>) {
    let chars: Vec<char> = text.chars().collect();
    let mut code = String::new();
    let mut comments: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            code.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            code.push(c);
            i += 1;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            comments.push(chars[i + 2..].iter().collect());
            break;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            let start = i + 2;
            let mut end = chars.len();
            let mut j = start;
            while j + 1 < chars.len() {
                if chars[j] == '*' && chars[j + 1] == '/' {
                    end = j;
                    break;
                }
                j += 1;
            }
            comments.push(chars[start..end].iter().collect());
            code.push(' ');
            i = if end < chars.len() {
                end + 2
            } else {
                chars.len()
            };
            continue;
        }
        code.push(c);
        i += 1;
    }
    let body: Vec<String> = comments
        .iter()
        .map(|c| c.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|c| !c.is_empty())
        .collect();
    let comment = if body.is_empty() {
        None
    } else {
        Some(body.join(" "))
    };
    (code.trim_end().to_string(), comment)
}

fn comment_suffix(comment: &Option<String>) -> String {
    match comment {
        Some(body) if !body.is_empty() => format!(" ' {body}"),
        _ => String::new(),
    }
}

fn merge_ptr_suffix(suffix: &str, is_ptr: bool) -> String {
    if !is_ptr {
        return suffix.to_string();
    }
    if suffix.is_empty() {
        " ' ptr".to_string()
    } else {
        format!("{suffix}; ptr")
    }
}

fn return_value(code: &str) -> Option<String> {
    let s = code.trim();
    let rest = s.strip_prefix("return")?;
    match rest.chars().next() {
        Some(c) if c.is_whitespace() || c == ';' => {}
        None => {}
        _ => return None,
    }
    Some(rest.trim().trim_end_matches(';').trim().to_string())
}

fn is_simple_var(v: &str) -> bool {
    !v.is_empty() && !v.chars().any(|c| c.is_whitespace()) && !v.contains('(')
}

fn is_label(code: &str) -> bool {
    let Some(body) = code.strip_suffix(':') else {
        return false;
    };
    !body.is_empty()
        && body
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn parse_number(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn matching_paren(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices().skip_while(|(i, _)| *i < open) {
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

fn parse_paren_after(code: &str, prefix: &str) -> Option<(String, String)> {
    let rest = code.strip_prefix(prefix)?;
    match rest.chars().next() {
        Some(c) if c == ' ' || c == '\t' || c == '(' => {}
        _ => return None,
    }
    let open_rel = rest.find('(')?;
    if !rest[..open_rel].trim().is_empty() {
        return None;
    }
    let open = code.len() - rest.len() + open_rel;
    let close = matching_paren(code, open)?;
    Some((
        code[open + 1..close].trim().to_string(),
        code[close + 1..].trim().to_string(),
    ))
}

#[derive(Clone, Copy, PartialEq)]
enum ControlKind {
    If,
    ElseIf,
    While,
}

struct Control {
    kind: ControlKind,
    cond: String,
    rest: String,
}

fn parse_control(code: &str) -> Option<Control> {
    for (prefix, kind) in [
        ("else if", ControlKind::ElseIf),
        ("if", ControlKind::If),
        ("while", ControlKind::While),
    ] {
        if let Some((cond, rest)) = parse_paren_after(code, prefix) {
            return Some(Control { kind, cond, rest });
        }
    }
    None
}

fn is_while_header(code: &str) -> bool {
    parse_paren_after(code, "while").is_some()
}

/// Condition of a `} while (cond);` line.
fn parse_close_while(code: &str) -> Option<String> {
    let rest = code.trim().strip_prefix("} while")?;
    let rest = rest.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let close = matching_paren(rest, 0)?;
    let tail = rest[close + 1..].trim();
    if tail.is_empty() || tail == ";" {
        Some(rest[1..close].trim().to_string())
    } else {
        None
    }
}

fn find_top_op(s: &str, ops: &[&str]) -> Option<(usize, String)> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in &chars {
        let (i, c) = (*i, *c);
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
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            for op in ops {
                if s[i..].starts_with(op) {
                    return Some((i, op.to_string()));
                }
            }
        }
    }
    None
}

fn find_assign(s: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, (i, c)) in chars.iter().enumerate() {
        let (i, c) = (*i, *c);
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
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '=' if depth == 0 => {
                let prev = if idx > 0 {
                    Some(chars[idx - 1].1)
                } else {
                    None
                };
                let next = chars.get(idx + 1).map(|(_, c)| *c);
                let prev_bad = matches!(
                    prev,
                    Some('<' | '>' | '!' | '=' | '+' | '-' | '*' | '/' | '%' | '&' | '|' | '^')
                );
                if !prev_bad && next != Some('=') {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// First top-level comparison in a `for` condition: (byte at, op, op len).
fn find_cond_op(s: &str) -> Option<(usize, &'static str)> {
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in &chars {
        let (i, c) = (*i, *c);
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
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            for op in ["<=", ">=", "==", "!="] {
                if s[i..].starts_with(op) {
                    return Some((i, op));
                }
            }
            if c == '<' || c == '>' {
                return Some((i, if c == '<' { "<" } else { ">" }));
            }
        }
    }
    None
}

fn raw_join(toks: &[Token]) -> String {
    toks.iter()
        .map(|t| t.text.clone())
        .collect::<Vec<_>>()
        .join(" ")
}

fn join_parts(parts: &[(String, TokKind)]) -> String {
    let mut out = String::new();
    let mut prev: Option<&(String, TokKind)> = None;
    for part in parts {
        if let Some(p) = prev {
            let operand_end = matches!(
                p.1,
                TokKind::Ident | TokKind::Call | TokKind::Number | TokKind::StringLit
            ) || matches!(p.0.as_str(), ")" | "]");
            let need_space = if matches!(part.0.as_str(), ")" | "]" | "," | "." | ";") {
                false
            } else if part.0 == "(" && operand_end {
                false
            } else if part.0 == "[" && operand_end {
                false
            } else if matches!(p.0.as_str(), "(" | "[" | ".") {
                false
            } else {
                true
            };
            if need_space && !out.is_empty() && !out.ends_with(' ') {
                out.push(' ');
            }
        }
        out.push_str(&part.0);
        prev = Some(part);
    }
    out
}

fn char_lit_value(text: &str) -> u32 {
    let body = text
        .strip_prefix('\'')
        .and_then(|b| b.strip_suffix('\''))
        .unwrap_or(text);
    let mut chars = body.chars();
    match chars.next() {
        Some('\\') => match chars.next() {
            Some('n') => 10,
            Some('t') => 9,
            Some('r') => 13,
            Some('0') => 0,
            Some('\\') => 92,
            Some('\'') => 39,
            Some('"') => 34,
            Some('x' | 'X') => {
                let hex: String = chars
                    .take_while(|c| c.is_ascii_hexdigit())
                    .take(2)
                    .collect();
                u32::from_str_radix(&hex, 16).unwrap_or(0)
            }
            Some(other) => other as u32,
            None => 0,
        },
        Some(c) => c as u32,
        None => 0,
    }
}

/// Capture the primary expression starting at `start` in the token
/// stream: a parenthesised group, a nested dereference, or an
/// identifier/number/literal with any attached `.field`, `[index]`
/// and `(args)` chains. Returns the raw (space-joined) source text
/// and the number of tokens consumed.
fn capture_primary(toks: &[Token], start: usize) -> (String, usize) {
    if start >= toks.len() {
        return (String::new(), 0);
    }
    let first = &toks[start];
    if first.text == "(" {
        let mut depth = 0i32;
        let mut i = start;
        while i < toks.len() {
            match toks[i].text.as_str() {
                "(" => depth += 1,
                ")" => {
                    depth -= 1;
                    if depth == 0 {
                        return (raw_join(&toks[start..=i]), i - start + 1);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        return (raw_join(&toks[start..]), toks.len() - start);
    }
    if first.text == "*" {
        let (_, n) = capture_primary(toks, start + 1);
        if n == 0 {
            return (String::new(), 0);
        }
        return (raw_join(&toks[start..start + 1 + n]), 1 + n);
    }
    if matches!(
        first.kind,
        TokKind::Ident | TokKind::Call | TokKind::Number | TokKind::StringLit | TokKind::CharLit
    ) {
        let mut i = start + 1;
        loop {
            if i < toks.len()
                && toks[i].text == "."
                && i + 1 < toks.len()
                && matches!(toks[i + 1].kind, TokKind::Ident | TokKind::Call)
            {
                i += 2;
                continue;
            }
            if i < toks.len() && (toks[i].text == "[" || toks[i].text == "(") {
                let open = toks[i].text.clone();
                let close = if open == "[" { "]" } else { ")" };
                let mut depth = 0i32;
                let mut j = i;
                let mut found = false;
                while j < toks.len() {
                    if toks[j].text == open {
                        depth += 1;
                    } else if toks[j].text == close {
                        depth -= 1;
                        if depth == 0 {
                            found = true;
                            j += 1;
                            break;
                        }
                    }
                    j += 1;
                }
                if found {
                    i = j;
                    continue;
                }
            }
            break;
        }
        (raw_join(&toks[start..i]), i - start)
    } else {
        (String::new(), 0)
    }
}

fn is_operand_end(parts: &[(String, TokKind)]) -> bool {
    match parts.last() {
        None => false,
        Some((t, k)) => {
            matches!(
                k,
                TokKind::Ident | TokKind::Call | TokKind::Number | TokKind::StringLit
            ) || t == ")"
                || t == "]"
        }
    }
}

/// Pop the trailing primary expression from already-emitted parts
/// (for postfix `++`/`--` and in-expression compound assignments).
fn pop_primary(parts: &mut Vec<(String, TokKind)>) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    let (last_text, last_kind) = parts.last().unwrap().clone();
    let mut start;
    if last_text == ")" || last_text == "]" {
        let (open, close) = if last_text == ")" {
            ("(", ")")
        } else {
            ("[", "]")
        };
        let mut depth = 0i32;
        let mut found = None;
        for i in (0..parts.len()).rev() {
            if parts[i].0 == close {
                depth += 1;
            } else if parts[i].0 == open {
                depth -= 1;
                if depth == 0 {
                    found = Some(i);
                    break;
                }
            }
        }
        start = found?;
        if start > 0 && matches!(parts[start - 1].1, TokKind::Ident | TokKind::Call) {
            start -= 1;
        }
    } else if matches!(
        last_kind,
        TokKind::Ident | TokKind::Call | TokKind::Number | TokKind::StringLit
    ) {
        start = parts.len() - 1;
    } else {
        return None;
    }
    let mut seg: Vec<(String, TokKind)> = parts.drain(start..).collect();
    // Extend left over `.field` chains: `a.b`, `f(x).g`, `a[0].b`.
    while parts.last().is_some_and(|p| p.0 == ".") {
        parts.pop();
        match pop_primary(parts) {
            Some(head) => {
                let mut combined = vec![(head, TokKind::Ident), (".".to_string(), TokKind::Punct)];
                combined.append(&mut seg);
                seg = combined;
            }
            None => {
                parts.push((".".to_string(), TokKind::Punct));
                break;
            }
        }
    }
    Some(join_parts(&seg))
}

fn compound_op_word(op: &str) -> &'static str {
    match op {
        "+=" => "+",
        "-=" => "-",
        "*=" => "*",
        "/=" => "/",
        "%=" => "Mod",
        "&=" => "And",
        "|=" => "Or",
        "^=" => "Xor",
        "<<=" => "Shl",
        ">>=" => "Shr",
        _ => "=",
    }
}

/// Rewrite one C expression fragment as BASIC. Comments must already
/// be stripped (`split_comment`); string contents are never touched.
fn basic_expr(code: &str) -> String {
    let toks: Vec<Token> = tokenize(code)
        .into_iter()
        .filter(|t| t.kind != TokKind::Space && t.kind != TokKind::Comment)
        .collect();
    let mut parts: Vec<(String, TokKind)> = Vec::new();
    let mut i = 0usize;
    while i < toks.len() {
        let tok = &toks[i];
        match tok.kind {
            TokKind::CharLit => {
                parts.push((char_lit_value(&tok.text).to_string(), TokKind::Number));
                i += 1;
            }
            TokKind::StringLit => {
                parts.push((tok.text.clone(), tok.kind));
                i += 1;
            }
            TokKind::Type => {
                if is_calling_conv(&tok.text) || matches!(tok.text.as_str(), "unsigned" | "signed")
                {
                    i += 1;
                    continue;
                }
                let ty = basic_type(&[tok.text.clone()], false, false);
                parts.push((ty, TokKind::Type));
                i += 1;
            }
            TokKind::Keyword => {
                if matches!(
                    tok.text.as_str(),
                    "const" | "volatile" | "static" | "restrict" | "inline" | "extern"
                ) {
                    i += 1;
                    continue;
                }
                parts.push((tok.text.clone(), tok.kind));
                i += 1;
            }
            TokKind::Punct => {
                let unary = !is_operand_end(&parts);
                match tok.text.as_str() {
                    "&&" => parts.push(("And".to_string(), TokKind::Ident)),
                    "||" | "|" => parts.push(("Or".to_string(), TokKind::Ident)),
                    "==" => parts.push(("=".to_string(), TokKind::Punct)),
                    "!=" => parts.push(("<>".to_string(), TokKind::Punct)),
                    "<<" => parts.push(("Shl".to_string(), TokKind::Ident)),
                    ">>" => parts.push(("Shr".to_string(), TokKind::Ident)),
                    "%" => parts.push(("Mod".to_string(), TokKind::Ident)),
                    "&" => {
                        if !unary {
                            parts.push(("And".to_string(), TokKind::Ident));
                        }
                        // Unary `&p` (address-of): the name itself is
                        // the address-as-integer value; drop the `&`.
                    }
                    "^" => parts.push(("Xor".to_string(), TokKind::Ident)),
                    "~" | "!" => parts.push(("Not".to_string(), TokKind::Ident)),
                    "->" => parts.push((".".to_string(), TokKind::Punct)),
                    "*" if unary => {
                        let (primary, n) = capture_primary(&toks, i + 1);
                        if n > 0 {
                            parts.push((format!("Peek({})", basic_expr(&primary)), TokKind::Call));
                            i += 1 + n;
                            continue;
                        }
                        parts.push((tok.text.clone(), tok.kind));
                    }
                    "++" | "--" => {
                        let op = if tok.text == "++" { "+" } else { "-" };
                        if unary {
                            let (primary, n) = capture_primary(&toks, i + 1);
                            if n > 0 {
                                parts.push((
                                    format!("({} {op} 1)", basic_expr(&primary)),
                                    TokKind::Ident,
                                ));
                                i += 1 + n;
                                continue;
                            }
                        } else if let Some(p) = pop_primary(&mut parts) {
                            parts.push((format!("({p} {op} 1)"), TokKind::Ident));
                        }
                    }
                    "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=" => {
                        if let Some(lhs) = pop_primary(&mut parts) {
                            let op = compound_op_word(&tok.text);
                            parts.push((lhs.clone(), TokKind::Ident));
                            parts.push(("=".to_string(), TokKind::Punct));
                            parts.push((lhs, TokKind::Ident));
                            parts.push((op.to_string(), TokKind::Ident));
                        } else {
                            parts.push(("=".to_string(), TokKind::Punct));
                        }
                    }
                    _ => parts.push((tok.text.clone(), tok.kind)),
                }
                i += 1;
            }
            _ => {
                parts.push((tok.text.clone(), tok.kind));
                i += 1;
            }
        }
    }
    join_parts(&parts)
}

fn basic_statement(code: &str, func_name: &str, is_function: bool) -> String {
    let s = code.trim().trim_end_matches(';').trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(expr) = return_value(s) {
        if is_function && !expr.is_empty() {
            return format!("{func_name} = {}", basic_expr(&expr));
        }
        return if is_function {
            "Exit Function".to_string()
        } else {
            "Exit Sub".to_string()
        };
    }
    if let Some(rest) = s.strip_prefix("goto ") {
        return format!("Goto {}", basic_expr(rest.trim()));
    }
    for (pre, op) in [("++", "+"), ("--", "-")] {
        if let Some(rest) = s.strip_prefix(pre) {
            let v = rest.trim();
            if is_simple_var(v) {
                return format!("{v} = {v} {op} 1");
            }
        }
    }
    for (post, op) in [("++", "+"), ("--", "-")] {
        if let Some(v) = s.strip_suffix(post) {
            let v = v.trim();
            if is_simple_var(v) {
                return format!("{v} = {v} {op} 1");
            }
        }
    }
    for op in ["<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="] {
        if let Some((at, found)) = find_top_op(s, &[op]) {
            let lhs = s[..at].trim();
            let rhs = s[at + found.len()..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                let l = basic_expr(lhs);
                return format!("{l} = {l} {} {}", compound_op_word(&found), basic_expr(rhs));
            }
        }
    }
    if let Some(at) = find_assign(s) {
        let lhs = s[..at].trim();
        let rhs = s[at + 1..].trim();
        if !lhs.is_empty() && !rhs.is_empty() {
            return format!("{} = {}", basic_expr(lhs), basic_expr(rhs));
        }
    }
    // Whole-statement call -> `Call name(args)`.
    let toks = tokenize(s);
    let core: Vec<&Token> = toks.iter().filter(|t| t.kind != TokKind::Space).collect();
    if core.len() >= 3 && core[0].kind == TokKind::Call && core[1].text == "(" {
        let mut depth = 0i32;
        let mut close_idx = None;
        for (idx, t) in core.iter().enumerate().skip(1) {
            match t.text.as_str() {
                "(" => depth += 1,
                ")" => {
                    depth -= 1;
                    if depth == 0 {
                        close_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        if close_idx == Some(core.len() - 1) {
            return format!("Call {}", basic_expr(s));
        }
    }
    basic_expr(s)
}

struct Decl {
    text: String,
    init_expr: Option<String>,
    name: String,
    is_ptr: bool,
}

fn bound_text(dim: &str) -> String {
    match parse_number(dim) {
        Some(n) if n > 0 => (n - 1).to_string(),
        _ => basic_expr(dim),
    }
}

fn basic_declarations(code: &str) -> Option<Vec<Decl>> {
    let all = tokenize(code);
    let toks: Vec<&Token> = all.iter().filter(|t| t.kind != TokKind::Space).collect();
    let first = toks.iter().position(|t| t.kind == TokKind::Ident)?;
    if first == 0 {
        return None;
    }
    if toks[..first].iter().any(|t| {
        !(matches!(t.kind, TokKind::Type)
            || (t.kind == TokKind::Punct && t.text == "*")
            || (t.kind == TokKind::Keyword
                && matches!(
                    t.text.as_str(),
                    "const" | "volatile" | "static" | "register" | "extern"
                )))
    }) {
        return None;
    }
    let mut words: Vec<String> = Vec::new();
    let mut unsigned = false;
    let mut base_ptr = false;
    for t in &toks[..first] {
        if t.kind == TokKind::Type {
            if t.text == "unsigned" {
                unsigned = true;
            }
            words.push(t.text.clone());
        }
        if t.text == "*" {
            base_ptr = true;
        }
    }
    let mut decls: Vec<Decl> = Vec::new();
    let mut idx = first;
    let mut cur_ptr = base_ptr;
    loop {
        if idx >= toks.len() || toks[idx].kind != TokKind::Ident {
            return if decls.is_empty() { None } else { Some(decls) };
        }
        let name = toks[idx].text.clone();
        idx += 1;
        let mut dims: Vec<String> = Vec::new();
        while idx < toks.len() && toks[idx].text == "[" {
            let start = idx;
            let mut depth = 0i32;
            while idx < toks.len() {
                if toks[idx].text == "[" {
                    depth += 1;
                } else if toks[idx].text == "]" {
                    depth -= 1;
                    if depth == 0 {
                        idx += 1;
                        break;
                    }
                }
                idx += 1;
            }
            if depth != 0 {
                return None;
            }
            let inner: Vec<Token> = toks[start + 1..idx - 1]
                .iter()
                .map(|t| (*t).clone())
                .collect();
            dims.push(raw_join(&inner));
        }
        let mut init_expr = None;
        if idx < toks.len() && toks[idx].text == "=" {
            idx += 1;
            let start = idx;
            let mut depth = 0i32;
            while idx < toks.len() {
                let tx = toks[idx].text.as_str();
                if depth == 0 && (tx == "," || tx == ";") {
                    break;
                }
                match tx {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth -= 1,
                    _ => {}
                }
                idx += 1;
            }
            let expr_toks: Vec<Token> = toks[start..idx].iter().map(|t| (*t).clone()).collect();
            let expr = raw_join(&expr_toks);
            if !expr.starts_with('{') {
                init_expr = Some(expr);
            }
        }
        let is_ptr = cur_ptr;
        let ty = basic_type(&words, unsigned, is_ptr);
        let text = if dims.is_empty() {
            format!("Dim {name} As {ty}")
        } else {
            let bounds: Vec<String> = dims.iter().map(|d| bound_text(d)).collect();
            format!("Dim {name}({}) As {ty}", bounds.join(", "))
        };
        decls.push(Decl {
            text,
            init_expr,
            name,
            is_ptr,
        });
        if idx < toks.len() && toks[idx].text == "," {
            idx += 1;
            cur_ptr = false;
            while idx < toks.len() && toks[idx].text == "*" {
                cur_ptr = true;
                idx += 1;
            }
            continue;
        }
        break;
    }
    if idx < toks.len() && toks[idx].text != ";" {
        return None;
    }
    if decls.is_empty() { None } else { Some(decls) }
}

struct ProtoInfo {
    is_function: bool,
    ret_type: String,
    name: String,
    ret_ptr: bool,
}

fn prototype_info(text: &str, func: &Function, has_valued_return: bool) -> ProtoInfo {
    let toks = tokenize(text);
    let mut name_idx = toks
        .iter()
        .position(|t| t.text == func.name && matches!(t.kind, TokKind::Call | TokKind::Ident));
    let mut name = func.name.clone();
    if name_idx.is_none() {
        if let Some(paren) = toks.iter().position(|t| t.text == "(") {
            let mut j = paren;
            while j > 0 {
                j -= 1;
                if toks[j].kind != TokKind::Space {
                    name = toks[j].text.clone();
                    name_idx = Some(j);
                    break;
                }
            }
        }
    }
    let end = name_idx.unwrap_or(0);
    let mut words: Vec<String> = Vec::new();
    let mut unsigned = false;
    let mut ptr = false;
    for tok in &toks[..end] {
        match tok.kind {
            TokKind::Type => {
                if tok.text == "unsigned" {
                    unsigned = true;
                }
                if !is_calling_conv(&tok.text) {
                    words.push(tok.text.clone());
                }
            }
            TokKind::Punct if tok.text == "*" => ptr = true,
            _ => {}
        }
    }
    let proto_function = ptr || words.iter().any(|w| w != "void");
    let ret_type = if proto_function {
        basic_type(&words, unsigned, ptr)
    } else if has_valued_return {
        "Long".to_string()
    } else {
        String::new()
    };
    ProtoInfo {
        is_function: proto_function || has_valued_return,
        ret_type,
        name,
        ret_ptr: ptr,
    }
}

struct Param {
    name: String,
    ty: String,
    is_ptr: bool,
}

fn parse_params(text: &str) -> Vec<Param> {
    let toks = tokenize(text);
    let mut segments: Vec<Vec<Token>> = vec![Vec::new()];
    let mut depth = 0i32;
    let mut started = false;
    for tok in &toks {
        match tok.text.as_str() {
            "(" => {
                depth += 1;
                started = true;
                continue;
            }
            ")" => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                continue;
            }
            "," if depth == 1 => {
                segments.push(Vec::new());
                continue;
            }
            _ => {}
        }
        if started && depth >= 1 {
            segments.last_mut().unwrap().push(tok.clone());
        }
    }
    let mut params: Vec<Param> = Vec::new();
    for (idx, seg) in segments.iter().enumerate() {
        let meaningful: Vec<&Token> = seg.iter().filter(|t| t.kind != TokKind::Space).collect();
        if meaningful.is_empty() {
            continue;
        }
        if meaningful.len() == 1 && meaningful[0].text == "void" {
            continue;
        }
        if meaningful.iter().all(|t| t.text == ".") {
            continue;
        }
        let (name, name_end) = match seg
            .iter()
            .rposition(|t| matches!(t.kind, TokKind::Ident | TokKind::Call))
        {
            Some(i) => (seg[i].text.clone(), i),
            None => (format!("a{}", idx + 1), seg.len()),
        };
        let mut words: Vec<String> = Vec::new();
        let mut unsigned = false;
        let mut ptr = false;
        for tok in &seg[..name_end] {
            match tok.kind {
                TokKind::Type => {
                    if tok.text == "unsigned" {
                        unsigned = true;
                    }
                    words.push(tok.text.clone());
                }
                TokKind::Punct if tok.text == "*" => ptr = true,
                _ => {}
            }
        }
        // `name_end == seg.len()` when the segment has no identifier
        // token at all; slicing from `name_end + 1` would panic.
        let after = if name_end < seg.len() {
            &seg[name_end + 1..]
        } else {
            &seg[..]
        };
        let array = after.iter().any(|t| t.text == "[");
        let is_ptr = ptr || array;
        let ty = if is_ptr {
            "Long".to_string()
        } else if words.iter().any(|w| !is_calling_conv(w)) {
            basic_type(&words, unsigned, false)
        } else {
            "Byte".to_string()
        };
        params.push(Param { name, ty, is_ptr });
    }
    params
}

fn basic_prototype(text: &str, info: &ProtoInfo) -> String {
    let params = parse_params(text);
    let args: Vec<String> = params
        .iter()
        .map(|p| format!("{} As {}", p.name, p.ty))
        .collect();
    let mut header = if info.is_function {
        format!(
            "Function {}({}) As {}",
            info.name,
            args.join(", "),
            info.ret_type
        )
    } else {
        format!("Sub {}({})", info.name, args.join(", "))
    };
    let ptr_names: Vec<&str> = params
        .iter()
        .filter(|p| p.is_ptr)
        .map(|p| p.name.as_str())
        .collect();
    if !ptr_names.is_empty() || info.ret_ptr {
        let list = if ptr_names.is_empty() {
            "return".to_string()
        } else {
            ptr_names.join(", ")
        };
        header.push_str(&format!(" ' ptr: {list}"));
    }
    header
}

enum ForPlan {
    Counting(String),
    Fallback {
        init: Option<String>,
        cond: String,
        step: Option<String>,
    },
}

fn negexpr(e: &str) -> String {
    let e = e.trim();
    if !e.is_empty()
        && e.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        format!("-{e}")
    } else {
        format!("-({e})")
    }
}

/// Parse a C `for (init; cond; step)` header. Returns a BASIC `For`
/// header when the loop is a plain counting loop over one variable
/// with a `<`/`<=`/`>`/`>=` test, else the pieces for a `While`
/// fallback (init before the loop, step before `Wend`).
fn parse_for(inner: &str) -> ForPlan {
    let parts: Vec<&str> = inner.split(';').map(|s| s.trim()).collect();
    let fallback = |init: Option<String>, cond: String, step: Option<String>| ForPlan::Fallback {
        init,
        cond,
        step,
    };
    if parts.len() != 3 {
        let init = parts
            .first()
            .filter(|p| !p.is_empty())
            .map(|p| p.to_string());
        let cond = parts
            .get(1)
            .filter(|p| !p.is_empty())
            .unwrap_or(&"True")
            .to_string();
        let step = parts
            .get(2)
            .filter(|p| !p.is_empty())
            .map(|p| p.to_string());
        return fallback(init, cond, step);
    }
    let (init_raw, cond_raw, step_raw) = (parts[0], parts[1], parts[2]);
    let fb = || {
        fallback(
            if init_raw.is_empty() {
                None
            } else {
                Some(init_raw.to_string())
            },
            if cond_raw.is_empty() {
                "True".to_string()
            } else {
                cond_raw.to_string()
            },
            if step_raw.is_empty() {
                None
            } else {
                Some(step_raw.to_string())
            },
        )
    };
    let Some(at) = find_assign(init_raw) else {
        return fb();
    };
    let var = init_raw[..at].trim();
    let start = init_raw[at + 1..].trim();
    if var.is_empty()
        || !var
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        || start.is_empty()
    {
        return fb();
    }
    // Step: (direction, signed step expression to print after `Step`).
    let step_t = step_raw.trim();
    let step_plan: Option<(i32, Option<String>)> =
        if step_t == format!("++{var}") || step_t == format!("{var}++") {
            Some((1, None))
        } else if step_t == format!("--{var}") || step_t == format!("{var}--") {
            Some((-1, Some("-1".to_string())))
        } else if let Some((pos, op)) = find_top_op(step_t, &["+=", "-="]) {
            if step_t[..pos].trim() != var {
                None
            } else {
                let rhs = step_t[pos + op.len()..].trim();
                let dir = if op == "+=" { 1 } else { -1 };
                let expr = if rhs == "1" {
                    None
                } else if dir > 0 {
                    Some(rhs.to_string())
                } else {
                    Some(negexpr(rhs))
                };
                Some((dir, expr))
            }
        } else if let Some(pos) = find_assign(step_t) {
            if step_t[..pos].trim() != var {
                None
            } else {
                let rhs = step_t[pos + 1..].trim();
                let rest = rhs.strip_prefix(var).map(|r| r.trim());
                match rest {
                    Some(r) if r.starts_with('+') => {
                        let operand = r[1..].trim();
                        Some((
                            1,
                            if operand == "1" {
                                None
                            } else {
                                Some(operand.to_string())
                            },
                        ))
                    }
                    Some(r) if r.starts_with('-') => {
                        let operand = r[1..].trim();
                        Some((
                            -1,
                            if operand == "1" {
                                None
                            } else {
                                Some(negexpr(operand))
                            },
                        ))
                    }
                    _ => None,
                }
            }
        } else {
            None
        };
    let Some((dir, step_expr)) = step_plan else {
        return fb();
    };
    let Some((cat, op)) = find_cond_op(cond_raw) else {
        return fb();
    };
    let mut lhs = cond_raw[..cat].trim().to_string();
    let mut bound = cond_raw[cat + op.len()..].trim().to_string();
    let mut op = op.to_string();
    if lhs != var {
        if bound == var {
            op = match op.as_str() {
                "<" => ">".to_string(),
                "<=" => ">=".to_string(),
                ">" => "<".to_string(),
                ">=" => "<=".to_string(),
                other => other.to_string(),
            };
            std::mem::swap(&mut lhs, &mut bound);
        } else {
            return fb();
        }
    }
    if bound.is_empty() {
        return fb();
    }
    let bound_e = basic_expr(&bound);
    let to = match (dir, op.as_str()) {
        (1, "<") => format!("{bound_e} - 1"),
        (1, "<=") => bound_e,
        (-1, ">") => format!("{bound_e} + 1"),
        (-1, ">=") => bound_e,
        _ => return fb(),
    };
    let step_part = match &step_expr {
        Some(s) => format!(" Step {}", basic_expr(s)),
        None => String::new(),
    };
    ForPlan::Counting(format!(
        "For {var} = {} To {to}{step_part}",
        basic_expr(start)
    ))
}

enum Rest {
    Brace,
    BraceOneLine(String),
    Stmt(String),
    Empty,
}

fn classify_rest(rest: &str) -> Rest {
    let r = rest.trim();
    if r == "{" {
        Rest::Brace
    } else if r.starts_with('{') && r.ends_with('}') && r.len() >= 2 {
        let inner = r[1..r.len() - 1].trim();
        if inner.is_empty() {
            Rest::Brace
        } else {
            Rest::BraceOneLine(inner.to_string())
        }
    } else if r.is_empty() || r == ";" {
        Rest::Empty
    } else {
        Rest::Stmt(r.trim_end_matches(';').trim().to_string())
    }
}

fn emit_close(out: &mut Vec<PseudoLine>, entry: BlockEntry, addr: Option<u64>, is_function: bool) {
    let text = match entry.kind {
        BlockKind::Function => {
            if is_function {
                "End Function"
            } else {
                "End Sub"
            }
        }
        BlockKind::If => "End If",
        BlockKind::While => "Wend",
        BlockKind::DoWhile => "Loop",
        BlockKind::ForNext => "Next",
        BlockKind::ForWhile => "Wend",
        BlockKind::Select => "End Select",
    };
    if entry.kind == BlockKind::ForWhile {
        if let Some(step) = &entry.step {
            out.push(PseudoLine::new(
                entry.indent.saturating_add(1),
                step.clone(),
                addr,
            ));
        }
    }
    out.push(PseudoLine::new(entry.indent, text, addr));
}

/// Close brace-less blocks whose body indent has been left. With
/// `stop_at_if`, an `If` block is kept open for a following `Else`.
fn auto_close(
    out: &mut Vec<PseudoLine>,
    stack: &mut Vec<BlockEntry>,
    line_indent: u8,
    stop_at_if: bool,
    addr: Option<u64>,
    is_function: bool,
) {
    while let Some(top) = stack.last() {
        if top.braced || line_indent > top.indent {
            break;
        }
        if stop_at_if && top.kind == BlockKind::If {
            break;
        }
        let entry = stack.pop().unwrap();
        emit_close(out, entry, addr, is_function);
    }
}

fn emit_statement_lines(
    out: &mut Vec<PseudoLine>,
    code: &str,
    indent: u8,
    addr: Option<u64>,
    suffix: &str,
    func_name: &str,
    is_function: bool,
) {
    if let Some(expr) = return_value(code) {
        if is_function && !expr.is_empty() {
            out.push(PseudoLine::new(
                indent,
                format!("{func_name} = {}{suffix}", basic_expr(&expr)),
                addr,
            ));
            out.push(PseudoLine::new(indent, "Exit Function", addr));
        } else if is_function {
            out.push(PseudoLine::new(
                indent,
                format!("Exit Function{suffix}"),
                addr,
            ));
        } else {
            out.push(PseudoLine::new(indent, format!("Exit Sub{suffix}"), addr));
        }
        return;
    }
    out.push(PseudoLine::new(
        indent,
        format!("{}{suffix}", basic_statement(code, func_name, is_function)),
        addr,
    ));
}

pub fn basic_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let has_valued_return = lines.iter().any(|l| {
        let (code, _) = split_comment(&l.text);
        return_value(code.trim()).is_some_and(|e| !e.is_empty())
    });

    let mut out: Vec<PseudoLine> = Vec::new();
    let mut stack: Vec<BlockEntry> = Vec::new();
    let mut info: Option<ProtoInfo> = None;
    let mut is_function = false;
    let mut saw_proto = false;
    let mut saw_function_open = false;
    let mut function_closed = false;
    let mut pending_do: Option<u8> = None;

    for line in lines {
        let (code_owned, comment) = split_comment(&line.text);
        let code = code_owned.trim().to_string();
        let suffix = comment_suffix(&comment);
        if code.is_empty() {
            if !suffix.is_empty() {
                out.push(PseudoLine::new(
                    line.indent,
                    suffix.trim().to_string(),
                    line.addr,
                ));
            }
            continue;
        }
        if !saw_proto {
            saw_proto = true;
            let proto = prototype_info(&code, func, has_valued_return);
            is_function = proto.is_function;
            out.push(PseudoLine::new(
                line.indent,
                format!("{}{suffix}", basic_prototype(&code, &proto)),
                line.addr,
            ));
            info = Some(proto);
            continue;
        }
        let func_name = info
            .as_ref()
            .map(|i| i.name.clone())
            .unwrap_or_else(|| func.name.clone());
        // `} while (cond);` latch for a braced `do` whose `}` already
        // closed the block, and the brace-less `do` + statement +
        // `while` shape, both end the `Do` here.
        if pending_do.is_some() && is_while_header(&code) {
            let (cond, _) = parse_paren_after(&code, "while").unwrap();
            let ind = pending_do.take().unwrap();
            out.push(PseudoLine::new(
                ind,
                format!("Loop While {}{suffix}", basic_expr(&cond)),
                line.addr,
            ));
            continue;
        }
        if let Some(ind) = pending_do.take() {
            out.push(PseudoLine::new(ind, "Loop", line.addr));
        }
        if matches!(stack.last(), Some(e) if e.kind == BlockKind::DoWhile && !e.braced)
            && is_while_header(&code)
        {
            let (cond, _) = parse_paren_after(&code, "while").unwrap();
            let entry = stack.pop().unwrap();
            out.push(PseudoLine::new(
                entry.indent,
                format!("Loop While {}{suffix}", basic_expr(&cond)),
                line.addr,
            ));
            continue;
        }

        if code == "{" {
            if let Some(top) = stack.last_mut() {
                if !top.braced {
                    top.braced = true;
                    continue;
                }
            }
            if stack.is_empty() {
                stack.push(BlockEntry {
                    kind: BlockKind::Function,
                    indent: line.indent,
                    braced: true,
                    step: None,
                });
                saw_function_open = true;
            } else {
                stack.push(BlockEntry {
                    kind: BlockKind::If,
                    indent: line.indent,
                    braced: true,
                    step: None,
                });
            }
            continue;
        }

        // `} else ...` / `} else if (...) ...`: the `}` ends the
        // then-branch without an `End If`; the `Else` continues the
        // same BASIC `If` block.
        if let Some(after) = code.strip_prefix("} else") {
            let after = after.trim();
            auto_close(
                &mut out,
                &mut stack,
                line.indent,
                true,
                line.addr,
                is_function,
            );
            let popped = stack.last().is_some_and(|e| e.kind == BlockKind::If);
            if popped {
                stack.pop();
            }
            if let Some(ctrl) = parse_control(after) {
                if ctrl.kind == ControlKind::ElseIf {
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("ElseIf {}{suffix}", basic_expr(&ctrl.cond)),
                        line.addr,
                    ));
                    match classify_rest(&ctrl.rest) {
                        Rest::Brace => stack.push(BlockEntry {
                            kind: BlockKind::If,
                            indent: line.indent,
                            braced: true,
                            step: None,
                        }),
                        Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                            emit_statement_lines(
                                &mut out,
                                &s,
                                line.indent.saturating_add(1),
                                line.addr,
                                "",
                                &func_name,
                                is_function,
                            );
                            out.push(PseudoLine::new(line.indent, "End If", line.addr));
                        }
                        Rest::Empty => stack.push(BlockEntry {
                            kind: BlockKind::If,
                            indent: line.indent,
                            braced: false,
                            step: None,
                        }),
                    }
                    continue;
                }
            }
            out.push(PseudoLine::new(
                line.indent,
                format!("Else{suffix}"),
                line.addr,
            ));
            match classify_rest(after) {
                Rest::Brace => stack.push(BlockEntry {
                    kind: BlockKind::If,
                    indent: line.indent,
                    braced: true,
                    step: None,
                }),
                Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                    stack.push(BlockEntry {
                        kind: BlockKind::If,
                        indent: line.indent,
                        braced: false,
                        step: None,
                    });
                    emit_statement_lines(
                        &mut out,
                        &s,
                        line.indent.saturating_add(1),
                        line.addr,
                        "",
                        &func_name,
                        is_function,
                    );
                }
                Rest::Empty => stack.push(BlockEntry {
                    kind: BlockKind::If,
                    indent: line.indent,
                    braced: false,
                    step: None,
                }),
            }
            continue;
        }

        if let Some(cond) = parse_close_while(&code) {
            auto_close(
                &mut out,
                &mut stack,
                line.indent,
                false,
                line.addr,
                is_function,
            );
            if matches!(stack.last(), Some(e) if e.kind == BlockKind::DoWhile) {
                stack.pop();
            }
            out.push(PseudoLine::new(
                line.indent,
                format!("Loop While {}{suffix}", basic_expr(&cond)),
                line.addr,
            ));
            continue;
        }

        if code == "}" {
            auto_close(
                &mut out,
                &mut stack,
                line.indent,
                false,
                line.addr,
                is_function,
            );
            match stack.pop() {
                Some(entry) => {
                    let was_do = entry.kind == BlockKind::DoWhile;
                    let indent = entry.indent;
                    if entry.kind == BlockKind::Function {
                        function_closed = true;
                    }
                    if was_do {
                        pending_do = Some(indent);
                    } else {
                        emit_close(&mut out, entry, line.addr, is_function);
                    }
                }
                None => {
                    if saw_proto && !function_closed {
                        out.push(PseudoLine::new(
                            line.indent,
                            if is_function {
                                "End Function"
                            } else {
                                "End Sub"
                            },
                            line.addr,
                        ));
                        function_closed = true;
                    }
                }
            }
            continue;
        }

        let is_else_line =
            code == "else" || code.starts_with("else ") || code.starts_with("else\t");
        auto_close(
            &mut out,
            &mut stack,
            line.indent,
            is_else_line,
            line.addr,
            is_function,
        );

        // Labels and switch cases pass before declarations/statements.
        if is_label(&code) {
            out.push(PseudoLine::new(
                line.indent,
                format!("{code}{suffix}"),
                line.addr,
            ));
            continue;
        }
        if let Some(body) = code.strip_prefix("case ") {
            let (expr, rest) = match body.find(':') {
                Some(at) => (body[..at].trim(), body[at + 1..].trim()),
                None => (body.trim(), ""),
            };
            out.push(PseudoLine::new(
                line.indent,
                format!("Case {}{suffix}", basic_expr(expr)),
                line.addr,
            ));
            if !rest.is_empty() && rest != ";" {
                emit_statement_lines(
                    &mut out,
                    rest.trim_end_matches(';'),
                    line.indent.saturating_add(1),
                    line.addr,
                    "",
                    &func_name,
                    is_function,
                );
            }
            continue;
        }
        if code == "default:" || code.starts_with("default:") {
            let rest = code.strip_prefix("default:").unwrap_or("").trim();
            out.push(PseudoLine::new(
                line.indent,
                format!("Case Else{suffix}"),
                line.addr,
            ));
            if !rest.is_empty() && rest != ";" {
                emit_statement_lines(
                    &mut out,
                    rest.trim_end_matches(';'),
                    line.indent.saturating_add(1),
                    line.addr,
                    "",
                    &func_name,
                    is_function,
                );
            }
            continue;
        }

        if let Some(decls) = basic_declarations(&code) {
            for d in decls {
                let ds = merge_ptr_suffix(&suffix, d.is_ptr);
                out.push(PseudoLine::new(
                    line.indent,
                    format!("{}{ds}", d.text),
                    line.addr,
                ));
                if let Some(init) = &d.init_expr {
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("{} = {}", d.name, basic_expr(init)),
                        line.addr,
                    ));
                }
            }
            continue;
        }

        if return_value(&code).is_some() {
            emit_statement_lines(
                &mut out,
                &code,
                line.indent,
                line.addr,
                &suffix,
                &func_name,
                is_function,
            );
            continue;
        }

        if let Some(ctrl) = parse_control(&code) {
            let (header, kind) = match ctrl.kind {
                ControlKind::If => (format!("If {} Then", basic_expr(&ctrl.cond)), BlockKind::If),
                ControlKind::ElseIf => (
                    format!("ElseIf {} Then", basic_expr(&ctrl.cond)),
                    BlockKind::If,
                ),
                ControlKind::While => (
                    format!("While {}", basic_expr(&ctrl.cond)),
                    BlockKind::While,
                ),
            };
            out.push(PseudoLine::new(
                line.indent,
                format!("{header}{suffix}"),
                line.addr,
            ));
            match classify_rest(&ctrl.rest) {
                Rest::Brace => stack.push(BlockEntry {
                    kind,
                    indent: line.indent,
                    braced: true,
                    step: None,
                }),
                Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                    emit_statement_lines(
                        &mut out,
                        &s,
                        line.indent.saturating_add(1),
                        line.addr,
                        "",
                        &func_name,
                        is_function,
                    );
                    let closer = if kind == BlockKind::If {
                        "End If"
                    } else {
                        "Wend"
                    };
                    out.push(PseudoLine::new(line.indent, closer, line.addr));
                }
                Rest::Empty => stack.push(BlockEntry {
                    kind,
                    indent: line.indent,
                    braced: false,
                    step: None,
                }),
            }
            continue;
        }

        if let Some((inner, rest)) = parse_paren_after(&code, "for") {
            match parse_for(&inner) {
                ForPlan::Counting(header) => {
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("{header}{suffix}"),
                        line.addr,
                    ));
                    match classify_rest(&rest) {
                        Rest::Brace => stack.push(BlockEntry {
                            kind: BlockKind::ForNext,
                            indent: line.indent,
                            braced: true,
                            step: None,
                        }),
                        Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                            emit_statement_lines(
                                &mut out,
                                &s,
                                line.indent.saturating_add(1),
                                line.addr,
                                "",
                                &func_name,
                                is_function,
                            );
                            out.push(PseudoLine::new(line.indent, "Next", line.addr));
                        }
                        Rest::Empty => stack.push(BlockEntry {
                            kind: BlockKind::ForNext,
                            indent: line.indent,
                            braced: false,
                            step: None,
                        }),
                    }
                }
                ForPlan::Fallback { init, cond, step } => {
                    if let Some(init) = &init {
                        let init_code = format!("{};", init.trim_end_matches(';'));
                        if let Some(decls) = basic_declarations(&init_code) {
                            for d in decls {
                                out.push(PseudoLine::new(line.indent, d.text, line.addr));
                                if let Some(e) = &d.init_expr {
                                    out.push(PseudoLine::new(
                                        line.indent,
                                        format!("{} = {}", d.name, basic_expr(e)),
                                        line.addr,
                                    ));
                                }
                            }
                        } else {
                            out.push(PseudoLine::new(
                                line.indent,
                                basic_statement(init, &func_name, is_function),
                                line.addr,
                            ));
                        }
                    }
                    let step_stmt = step
                        .as_deref()
                        .map(|s| basic_statement(s, &func_name, is_function))
                        .filter(|s| !s.is_empty());
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("While {}{suffix}", basic_expr(&cond)),
                        line.addr,
                    ));
                    match classify_rest(&rest) {
                        Rest::Brace => stack.push(BlockEntry {
                            kind: BlockKind::ForWhile,
                            indent: line.indent,
                            braced: true,
                            step: step_stmt,
                        }),
                        Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                            emit_statement_lines(
                                &mut out,
                                &s,
                                line.indent.saturating_add(1),
                                line.addr,
                                "",
                                &func_name,
                                is_function,
                            );
                            if let Some(st) = &step_stmt {
                                out.push(PseudoLine::new(
                                    line.indent.saturating_add(1),
                                    st.clone(),
                                    line.addr,
                                ));
                            }
                            out.push(PseudoLine::new(line.indent, "Wend", line.addr));
                        }
                        Rest::Empty => stack.push(BlockEntry {
                            kind: BlockKind::ForWhile,
                            indent: line.indent,
                            braced: false,
                            step: step_stmt,
                        }),
                    }
                }
            }
            continue;
        }

        if let Some((expr, rest)) = parse_paren_after(&code, "switch") {
            out.push(PseudoLine::new(
                line.indent,
                format!("Select Case {}{suffix}", basic_expr(&expr)),
                line.addr,
            ));
            match classify_rest(&rest) {
                Rest::Brace => stack.push(BlockEntry {
                    kind: BlockKind::Select,
                    indent: line.indent,
                    braced: true,
                    step: None,
                }),
                Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                    emit_statement_lines(
                        &mut out,
                        &s,
                        line.indent.saturating_add(1),
                        line.addr,
                        "",
                        &func_name,
                        is_function,
                    );
                    out.push(PseudoLine::new(line.indent, "End Select", line.addr));
                }
                Rest::Empty => stack.push(BlockEntry {
                    kind: BlockKind::Select,
                    indent: line.indent,
                    braced: false,
                    step: None,
                }),
            }
            continue;
        }

        if code == "do"
            || code.starts_with("do ")
            || code.starts_with("do\t")
            || code.starts_with("do{")
        {
            let rest = code[2..].trim().to_string();
            out.push(PseudoLine::new(
                line.indent,
                format!("Do{suffix}"),
                line.addr,
            ));
            match classify_rest(&rest) {
                Rest::Brace => stack.push(BlockEntry {
                    kind: BlockKind::DoWhile,
                    indent: line.indent,
                    braced: true,
                    step: None,
                }),
                Rest::Empty => stack.push(BlockEntry {
                    kind: BlockKind::DoWhile,
                    indent: line.indent,
                    braced: false,
                    step: None,
                }),
                Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                    emit_statement_lines(
                        &mut out,
                        &s,
                        line.indent.saturating_add(1),
                        line.addr,
                        "",
                        &func_name,
                        is_function,
                    );
                    pending_do = Some(line.indent);
                }
            }
            continue;
        }

        if is_else_line {
            if !matches!(stack.last(), Some(e) if e.kind == BlockKind::If) {
                stack.push(BlockEntry {
                    kind: BlockKind::If,
                    indent: line.indent,
                    braced: false,
                    step: None,
                });
            }
            out.push(PseudoLine::new(
                line.indent,
                format!("Else{suffix}"),
                line.addr,
            ));
            let rest = code.strip_prefix("else").unwrap_or("").trim().to_string();
            match classify_rest(&rest) {
                Rest::Brace => {
                    if let Some(top) = stack.last_mut() {
                        top.braced = true;
                    }
                }
                Rest::BraceOneLine(s) | Rest::Stmt(s) => {
                    emit_statement_lines(
                        &mut out,
                        &s,
                        line.indent.saturating_add(1),
                        line.addr,
                        "",
                        &func_name,
                        is_function,
                    );
                }
                Rest::Empty => {}
            }
            continue;
        }

        // One-line `{ stmt; }` block at statement level.
        if code.starts_with('{') && code.ends_with('}') && code.len() >= 2 {
            let inner = code[1..code.len() - 1].trim();
            if !inner.is_empty() {
                emit_statement_lines(
                    &mut out,
                    inner,
                    line.indent,
                    line.addr,
                    &suffix,
                    &func_name,
                    is_function,
                );
            }
            continue;
        }

        let bare = code.trim_end_matches(';').trim();
        if bare == "break" {
            let exit = stack
                .iter()
                .rev()
                .find_map(|e| match e.kind {
                    BlockKind::While | BlockKind::ForWhile => Some("Exit While"),
                    BlockKind::DoWhile => Some("Exit Do"),
                    BlockKind::ForNext => Some("Exit For"),
                    BlockKind::Select => Some("Exit Select"),
                    _ => None,
                })
                .unwrap_or(exit_word_for(is_function));
            out.push(PseudoLine::new(
                line.indent,
                format!("{exit}{suffix}"),
                line.addr,
            ));
            continue;
        }
        if bare == "continue" {
            let step = stack.iter().rev().find_map(|e| match e.kind {
                BlockKind::ForWhile => e.step.clone(),
                _ => None,
            });
            match step {
                Some(s) => out.push(PseudoLine::new(
                    line.indent,
                    format!("{s}{suffix}"),
                    line.addr,
                )),
                None => out.push(PseudoLine::new(
                    line.indent,
                    format!("' continue{suffix}"),
                    line.addr,
                )),
            }
            continue;
        }

        emit_statement_lines(
            &mut out,
            &code,
            line.indent,
            line.addr,
            &suffix,
            &func_name,
            is_function,
        );
    }

    if let Some(ind) = pending_do.take() {
        out.push(PseudoLine::new(ind, "Loop", None));
    }
    while let Some(entry) = stack.pop() {
        emit_close(&mut out, entry, None, is_function);
    }
    if saw_proto && !saw_function_open && !function_closed {
        out.push(PseudoLine::new(
            0,
            if is_function {
                "End Function"
            } else {
                "End Sub"
            },
            None,
        ));
    }
    out
}

fn exit_word_for(is_function: bool) -> &'static str {
    if is_function {
        "Exit Function"
    } else {
        "Exit Sub"
    }
}
