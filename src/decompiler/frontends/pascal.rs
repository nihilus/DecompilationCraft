//! Pascal/Delphi frontend: own Pascal-style rendering over the shared IR path.
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, code_and_comment, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    pascal_style(lines, func)
}

#[derive(Clone, Copy, PartialEq)]
enum Block {
    Normal,
    Repeat,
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

struct ProtoInfo {
    is_function: bool,
    ret_type: String,
    name: String,
}

fn is_calling_conv(s: &str) -> bool {
    matches!(
        s,
        "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "__noreturn"
    )
}

fn pascal_type(words: &[String], unsigned: bool, is_ptr: bool) -> String {
    let mut last: Option<&str> = None;
    for w in words {
        let w = w.as_str();
        if is_calling_conv(w) || matches!(w, "const" | "volatile" | "struct" | "union" | "enum") {
            continue;
        }
        last = Some(w);
    }
    if is_ptr {
        return match last {
            Some("char") => "PChar".to_string(),
            Some("wchar_t") => "PWideChar".to_string(),
            _ => "Pointer".to_string(),
        };
    }
    if words.iter().filter(|w| w.as_str() == "long").count() >= 2 {
        return if unsigned { "UInt64" } else { "Int64" }.to_string();
    }
    match last {
        Some("__int64" | "__int64_t") => {
            if unsigned {
                "UInt64".to_string()
            } else {
                "Int64".to_string()
            }
        }
        Some("_QWORD") => "UInt64".to_string(),
        Some("__int32" | "int") => {
            if unsigned {
                "Cardinal".to_string()
            } else {
                "Integer".to_string()
            }
        }
        Some("_DWORD") => "Cardinal".to_string(),
        Some("__int16" | "short") => {
            if unsigned {
                "Word".to_string()
            } else {
                "SmallInt".to_string()
            }
        }
        Some("_WORD") => "Word".to_string(),
        Some("__int8") => {
            if unsigned {
                "Byte".to_string()
            } else {
                "ShortInt".to_string()
            }
        }
        Some("_BYTE") => "Byte".to_string(),
        Some("char") => {
            if unsigned {
                "Byte".to_string()
            } else {
                "Char".to_string()
            }
        }
        Some("void") => "Pointer".to_string(),
        Some("bool" | "_Bool") => "Boolean".to_string(),
        Some("float") => "Single".to_string(),
        Some("double") => "Double".to_string(),
        Some("long") => {
            if unsigned {
                "Cardinal".to_string()
            } else {
                "Integer".to_string()
            }
        }
        Some("size_t") => "NativeUInt".to_string(),
        Some("ssize_t") => "NativeInt".to_string(),
        Some("wchar_t") => "WideChar".to_string(),
        Some("unsigned") => "Cardinal".to_string(),
        Some("signed") => "Integer".to_string(),
        Some(other) => other.to_string(),
        None => "Integer".to_string(),
    }
}

fn comment_suffix(comment: &Option<String>) -> String {
    let Some(c) = comment else {
        return String::new();
    };
    let body = c.trim();
    let body = if let Some(b) = body.strip_prefix("//") {
        b
    } else if let Some(b) = body.strip_prefix("/*") {
        b.strip_suffix("*/").unwrap_or(b)
    } else {
        body
    };
    let body = body.trim().replace('}', ")");
    if body.is_empty() {
        String::new()
    } else {
        format!(" {{ {body} }}")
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

fn return_text(expr: &str, is_function: bool, suffix: &str) -> String {
    if is_function && !expr.is_empty() {
        format!("Result := {expr};{suffix}")
    } else {
        format!("Exit;{suffix}")
    }
}

fn rest_statement(rest: &str, is_function: bool) -> String {
    let (code, comment) = code_and_comment(rest);
    let suffix = comment_suffix(&comment);
    if let Some(expr) = return_value(&code) {
        return return_text(&expr, is_function, &suffix);
    }
    pascal_statement(rest)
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
        pascal_type(&words, unsigned, ptr)
    } else if has_valued_return {
        "Integer".to_string()
    } else {
        String::new()
    };
    ProtoInfo {
        is_function: proto_function || has_valued_return,
        ret_type,
        name,
    }
}

fn parse_params(text: &str) -> Vec<String> {
    let toks = tokenize(text);
    let mut segments: Vec<Vec<crate::pseudocode::Token>> = vec![Vec::new()];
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
    let mut params: Vec<String> = Vec::new();
    for (idx, seg) in segments.iter().enumerate() {
        let meaningful: Vec<&crate::pseudocode::Token> =
            seg.iter().filter(|t| t.kind != TokKind::Space).collect();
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
        let ty = if ptr || words.iter().any(|w| !is_calling_conv(w)) {
            pascal_type(&words, unsigned, ptr)
        } else {
            "Integer".to_string()
        };
        params.push(format!("{name}: {ty}"));
    }
    params
}

fn pascal_prototype(text: &str, info: &ProtoInfo) -> String {
    let params = parse_params(text);
    let args = if params.is_empty() {
        String::new()
    } else {
        format!("({})", params.join(", "))
    };
    if info.is_function {
        format!("function {}{}: {};", info.name, args, info.ret_type)
    } else {
        format!("procedure {}{};", info.name, args)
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

/// Condition of a `} while (cond);` latch line.
fn parse_close_while(code: &str) -> Option<String> {
    let rest = code
        .trim()
        .strip_prefix('}')?
        .trim_start()
        .strip_prefix("while")?
        .trim_start();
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

fn find_top_level(s: &str, needle: &str) -> Option<usize> {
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
        if depth == 0 && s[i..].starts_with(needle) {
            return Some(i);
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

fn pascal_for(inner: &str) -> Option<String> {
    let parts: Vec<&str> = inner.split(';').map(|s| s.trim()).collect();
    if parts.len() != 3 {
        return None;
    }
    let at = find_assign(parts[0])?;
    let var = parts[0][..at].trim();
    let start = parts[0][at + 1..].trim().trim_end_matches(';').trim();
    if var.is_empty()
        || !var
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        || start.is_empty()
    {
        return None;
    }
    let cond = parts[1];
    let mut op = "";
    let mut lhs = "";
    let mut bound = "";
    for cand in ["<=", ">=", "==", "!=", "<", ">"] {
        if let Some(at) = cond.find(cand) {
            op = cand;
            lhs = cond[..at].trim();
            bound = cond[at + cand.len()..].trim();
            break;
        }
    }
    if op.is_empty() || bound.is_empty() {
        return None;
    }
    if lhs != var {
        if bound == var {
            op = match op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                other => other,
            };
            bound = lhs;
        } else {
            return None;
        }
    }
    let step = parts[2].trim().trim_end_matches(';').trim();
    if step.is_empty() {
        return None;
    }
    let dir: i32 = if step.contains('-') { -1 } else { 1 };
    let (kw, expr) = match (dir, op) {
        (1, "<") | (1, "!=") => ("to", format!("{bound} - 1")),
        (1, "<=") | (1, "==") => ("to", bound.to_string()),
        (-1, ">") | (-1, "!=") => ("downto", format!("{bound} + 1")),
        (-1, ">=") | (-1, "==") => ("downto", bound.to_string()),
        _ => return None,
    };
    Some(format!("for {var} := {start} {kw} {expr} do"))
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

fn pascal_declaration(text: &str) -> Option<String> {
    let (code, comment) = code_and_comment(text);
    let toks = tokenize(code.trim());
    let first_ident = toks.iter().position(|t| t.kind == TokKind::Ident)?;
    if first_ident == 0 {
        return None;
    }
    if toks[..first_ident].iter().any(|t| {
        !(matches!(t.kind, TokKind::Type | TokKind::Space)
            || (t.kind == TokKind::Punct && t.text == "*")
            || (t.kind == TokKind::Keyword && t.text == "const"))
    }) {
        return None;
    }
    let name = toks[first_ident].text.clone();
    let after = &toks[first_ident + 1..];
    let next = after
        .iter()
        .find(|t| t.kind != TokKind::Space)
        .map(|t| t.text.as_str());
    if !matches!(next, Some(";") | Some("[") | Some("=")) {
        return None;
    }
    let mut words: Vec<String> = Vec::new();
    let mut unsigned = false;
    let mut ptr = false;
    for tok in &toks[..first_ident] {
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
    let suffix = comment_suffix(&comment);
    if next == Some("[") {
        let size = after
            .iter()
            .find(|t| t.kind == TokKind::Number)
            .and_then(|t| parse_number(&t.text))
            .unwrap_or(0);
        let hi = size.saturating_sub(1);
        let base = pascal_type(&words, unsigned, false);
        Some(format!("{name}: array[0..{hi}] of {base};{suffix}"))
    } else {
        let ty = pascal_type(&words, unsigned, ptr);
        Some(format!("{name}: {ty};{suffix}"))
    }
}

fn parse_number(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn pascal_statement(t: &str) -> String {
    let (code, comment) = code_and_comment(t);
    let suffix = comment_suffix(&comment);
    let s = code.trim().to_string();
    if s.is_empty() {
        return suffix.trim().to_string();
    }
    match s.trim_end_matches(';') {
        "break" => return format!("Break;{suffix}"),
        "continue" => return format!("Continue;{suffix}"),
        _ => {}
    }
    for (pre, op) in [("++", "+"), ("--", "-")] {
        if let Some(rest) = s.strip_prefix(pre) {
            let v = rest.trim().trim_end_matches(';').trim();
            if is_simple_var(v) {
                return format!("{v} := {v} {op} 1;{suffix}");
            }
        }
    }
    for (post, op) in [("++;", "+"), ("--;", "-")] {
        if let Some(v) = s.strip_suffix(post) {
            let v = v.trim();
            if is_simple_var(v) {
                return format!("{v} := {v} {op} 1;{suffix}");
            }
        }
    }
    for post in ["++", "--"] {
        if let Some(v) = s.strip_suffix(post) {
            let v = v.trim();
            let op = if post == "++" { "+" } else { "-" };
            if is_simple_var(v) {
                return format!("{v} := {v} {op} 1;{suffix}");
            }
        }
    }
    for (cop, op) in [
        ("<<=", "shl"),
        (">>=", "shr"),
        ("+=", "+"),
        ("-=", "-"),
        ("*=", "*"),
        ("/=", "/"),
        ("%=", "mod"),
        ("&=", "and"),
        ("|=", "or"),
        ("^=", "xor"),
    ] {
        if let Some(at) = find_top_level(&s, cop) {
            let lhs = s[..at].trim();
            let rhs = s[at + cop.len()..].trim().trim_end_matches(';').trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return format!("{lhs} := {lhs} {op} {rhs};{suffix}");
            }
        }
    }
    if let Some(at) = find_assign(&s) {
        let lhs = s[..at].trim();
        let rhs = s[at + 1..].trim().trim_end_matches(';').trim();
        if !lhs.is_empty() && !rhs.is_empty() {
            return format!("{lhs} := {rhs};{suffix}");
        }
    }
    if s.ends_with(';') {
        format!("{s}{suffix}")
    } else {
        format!("{s};{suffix}")
    }
}

pub fn pascal_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let first_text = lines
        .iter()
        .find(|l| !l.text.trim().is_empty())
        .map(|l| l.text.clone())
        .unwrap_or_default();
    let has_valued_return = lines
        .iter()
        .any(|l| return_value(&code_and_comment(&l.text).0).is_some_and(|e| !e.is_empty()));
    let info = prototype_info(&first_text, func, has_valued_return);
    let is_function = info.is_function;

    let mut out: Vec<PseudoLine> = Vec::new();
    let mut stack: Vec<Block> = Vec::new();
    let mut begun = false;
    let mut pending_open: Option<PseudoLine> = None;
    let mut pending_decls: Vec<PseudoLine> = Vec::new();
    let mut saw_proto = false;
    let mut saw_any_open = false;
    let mut expect_repeat_open = false;
    let mut just_closed_repeat = false;

    macro_rules! flush_pending {
        () => {{
            if !begun {
                if !pending_decls.is_empty() {
                    let addr = pending_open
                        .as_ref()
                        .map(|l| l.addr)
                        .unwrap_or(Some(func.addr));
                    out.push(PseudoLine::new(0, "var", addr));
                    for d in pending_decls.drain(..) {
                        out.push(d);
                    }
                }
                let (ind, addr) = pending_open
                    .as_ref()
                    .map(|l| (l.indent, l.addr))
                    .unwrap_or((0, Some(func.addr)));
                out.push(PseudoLine::new(ind, "begin", addr));
                pending_open = None;
                begun = true;
            }
        }};
    }

    macro_rules! rest_block {
        ($rest:expr, $line:expr) => {{
            let rest = $rest;
            if rest == "{" {
                stack.push(Block::Normal);
                saw_any_open = true;
                out.push(PseudoLine::new($line.indent, "begin", $line.addr));
            } else if rest.starts_with('{') && rest.ends_with('}') && rest.len() >= 2 {
                stack.push(Block::Normal);
                saw_any_open = true;
                out.push(PseudoLine::new($line.indent, "begin", $line.addr));
                let inner = rest[1..rest.len() - 1].trim();
                if !inner.is_empty() {
                    out.push(PseudoLine::new(
                        $line.indent.saturating_add(1),
                        rest_statement(inner, is_function),
                        $line.addr,
                    ));
                }
                stack.pop();
                out.push(PseudoLine::new($line.indent, "end;", $line.addr));
            } else if !rest.is_empty() && rest != ";" {
                out.push(PseudoLine::new(
                    $line.indent.saturating_add(1),
                    rest_statement(&rest, is_function),
                    $line.addr,
                ));
            }
        }};
    }

    for line in lines {
        let t = line.text.trim().to_string();
        if t.is_empty() {
            continue;
        }
        if !saw_proto {
            saw_proto = true;
            out.push(PseudoLine::new(
                line.indent,
                pascal_prototype(&t, &info),
                line.addr,
            ));
            continue;
        }
        let repeat_open = expect_repeat_open;
        expect_repeat_open = false;
        let closed_repeat = just_closed_repeat;
        just_closed_repeat = false;

        if t == "{" {
            saw_any_open = true;
            if repeat_open {
                stack.push(Block::Repeat);
            } else if !begun && pending_open.is_none() && stack.is_empty() {
                pending_open = Some(PseudoLine::new(line.indent, "begin", line.addr));
                stack.push(Block::Normal);
            } else {
                flush_pending!();
                stack.push(Block::Normal);
                out.push(PseudoLine::new(line.indent, "begin", line.addr));
            }
            continue;
        }
        if t == "}" {
            flush_pending!();
            match stack.pop() {
                Some(Block::Repeat) => {
                    just_closed_repeat = true;
                }
                Some(Block::Normal) | None => {
                    out.push(PseudoLine::new(line.indent, "end;", line.addr));
                }
            }
            continue;
        }

        let (code_owned, comment_owned) = code_and_comment(&line.text);
        let code = code_owned.trim().to_string();
        let suffix = comment_suffix(&comment_owned);

        // `do { ... } while (cond);` folds to `repeat ... until not (cond);`:
        // the canonical latch is one `} while (...)` line, not a lone `}`
        // followed by a separate `while` line.
        if let Some(cond) = parse_close_while(&code) {
            flush_pending!();
            if matches!(stack.last(), Some(Block::Repeat)) {
                stack.pop();
            }
            out.push(PseudoLine::new(
                line.indent,
                format!("until not ({cond});{suffix}"),
                line.addr,
            ));
            continue;
        }

        if let Some(decl) = pascal_declaration(&line.text) {
            if !begun {
                pending_decls.push(PseudoLine::new(line.indent.max(1), decl, line.addr));
            } else {
                out.push(PseudoLine::new(line.indent, decl, line.addr));
            }
            continue;
        }

        if let Some(expr) = return_value(&code) {
            flush_pending!();
            out.push(PseudoLine::new(
                line.indent,
                return_text(&expr, is_function, &suffix),
                line.addr,
            ));
            continue;
        }

        if let Some(ctrl) = parse_control(&code) {
            match ctrl.kind {
                ControlKind::While if closed_repeat => {
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("until not ({});{suffix}", ctrl.cond),
                        line.addr,
                    ));
                }
                ControlKind::If => {
                    flush_pending!();
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("if {} then{suffix}", ctrl.cond),
                        line.addr,
                    ));
                    rest_block!(ctrl.rest, line);
                }
                ControlKind::ElseIf => {
                    flush_pending!();
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("else if {} then{suffix}", ctrl.cond),
                        line.addr,
                    ));
                    rest_block!(ctrl.rest, line);
                }
                ControlKind::While => {
                    flush_pending!();
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("while {} do{suffix}", ctrl.cond),
                        line.addr,
                    ));
                    rest_block!(ctrl.rest, line);
                }
            }
            continue;
        }

        if let Some((inner, rest)) = parse_paren_after(&code, "for") {
            flush_pending!();
            match pascal_for(&inner) {
                Some(text) => out.push(PseudoLine::new(
                    line.indent,
                    format!("{text}{suffix}"),
                    line.addr,
                )),
                None => out.push(PseudoLine::new(
                    line.indent,
                    pascal_statement(&line.text),
                    line.addr,
                )),
            }
            rest_block!(rest, line);
            continue;
        }

        if code == "do" || code.starts_with("do ") || code.starts_with("do\t") {
            let rest = code[2..].trim().to_string();
            flush_pending!();
            out.push(PseudoLine::new(
                line.indent,
                format!("repeat{suffix}"),
                line.addr,
            ));
            if rest == "{" {
                saw_any_open = true;
                stack.push(Block::Repeat);
            } else if rest.is_empty() {
                expect_repeat_open = true;
            } else {
                out.push(PseudoLine::new(
                    line.indent.saturating_add(1),
                    rest_statement(&rest, is_function),
                    line.addr,
                ));
                just_closed_repeat = true;
            }
            continue;
        }

        if code == "else" {
            flush_pending!();
            out.push(PseudoLine::new(
                line.indent,
                format!("else{suffix}"),
                line.addr,
            ));
            continue;
        }
        if let Some(rest) = code.strip_prefix("else ") {
            let rest = rest.trim().to_string();
            flush_pending!();
            out.push(PseudoLine::new(
                line.indent,
                format!("else{suffix}"),
                line.addr,
            ));
            if rest == "{" {
                saw_any_open = true;
                stack.push(Block::Normal);
                out.push(PseudoLine::new(line.indent, "begin", line.addr));
            } else if !rest.is_empty() && rest != ";" {
                out.push(PseudoLine::new(
                    line.indent.saturating_add(1),
                    rest_statement(&rest, is_function),
                    line.addr,
                ));
            }
            continue;
        }

        if is_label(&code) {
            flush_pending!();
            out.push(PseudoLine::new(
                line.indent,
                format!("{code}{suffix}"),
                line.addr,
            ));
            continue;
        }

        flush_pending!();
        out.push(PseudoLine::new(
            line.indent,
            pascal_statement(&line.text),
            line.addr,
        ));
    }

    if saw_proto {
        if !begun && (pending_open.is_some() || !pending_decls.is_empty()) {
            flush_pending!();
        }
        for _ in stack.iter().filter(|b| **b == Block::Normal) {
            out.push(PseudoLine::new(0, "end;", None));
        }
        if begun && !saw_any_open {
            out.push(PseudoLine::new(0, "end;", None));
        }
    }
    out
}
