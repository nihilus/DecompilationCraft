//! VB6 frontend: own VB p-code-style rendering over the shared IR path.
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    vb_style(lines, func)
}

#[derive(Clone, Copy, PartialEq)]
enum VbBlock {
    Function,
    If,
    While,
    DoWhile,
    ForStep,
}

fn vb_type(word: &str) -> &'static str {
    match word {
        "__int64" | "_QWORD" => "Long",
        "__int32" | "_DWORD" | "int" => "Integer",
        "__int16" | "_WORD" | "short" => "Integer",
        "__int8" | "_BYTE" | "unsigned" => "Byte",
        "char" => "String",
        "bool" | "_Bool" => "Boolean",
        "void" => "Variant",
        _ => "Variant",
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

pub(crate) fn vb_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let mut out: Vec<PseudoLine> = Vec::new();
    let mut stack: Vec<VbBlock> = Vec::new();
    let mut pending: Option<VbBlock> = None;
    let mut pending_do: Option<u8> = None;
    let mut first = true;
    for line in lines {
        let t = line.text.trim().to_string();
        if t.is_empty() {
            continue;
        }
        if t == "{" {
            stack.push(pending.take().unwrap_or(if stack.is_empty() {
                VbBlock::Function
            } else {
                VbBlock::If
            }));
            continue;
        }
        if t == "}" {
            match stack.pop() {
                Some(VbBlock::If) => out.push(PseudoLine::new(line.indent, "End If", line.addr)),
                Some(VbBlock::While) => out.push(PseudoLine::new(line.indent, "Wend", line.addr)),
                Some(VbBlock::ForStep) => {
                    out.push(PseudoLine::new(line.indent, "Wend", line.addr));
                }
                Some(VbBlock::DoWhile) => {
                    pending_do = Some(line.indent);
                }
                Some(VbBlock::Function) | None => {
                    out.push(PseudoLine::new(line.indent, "End Function", line.addr));
                }
            }
            continue;
        }
        if first {
            first = false;
            pending = Some(VbBlock::Function);
            out.push(PseudoLine::new(
                line.indent,
                vb_prototype(&line.text, func),
                line.addr,
            ));
            continue;
        }
        // `}` already closed a `Do`, or a braceless `do <stmt>` ran: the
        // following `while (cond)` latch completes it as `Loop While`.
        if pending_do.is_some() {
            if let Some((cond, _)) = parse_paren_after(&t, "while") {
                let ind = pending_do.take().unwrap();
                out.push(PseudoLine::new(
                    ind,
                    format!("Loop While {cond}"),
                    line.addr,
                ));
                continue;
            }
            let ind = pending_do.take().unwrap();
            out.push(PseudoLine::new(ind, "Loop", line.addr));
        }
        if let Some(cond) = parse_close_while(&t) {
            if matches!(stack.last(), Some(VbBlock::DoWhile)) {
                stack.pop();
            }
            out.push(PseudoLine::new(
                line.indent,
                format!("Loop While {cond}"),
                line.addr,
            ));
            continue;
        }
        if t == "do" || t == "do{" {
            out.push(PseudoLine::new(line.indent, "Do", line.addr));
            if t == "do" {
                pending = Some(VbBlock::DoWhile);
            } else {
                pending.take();
                stack.push(VbBlock::DoWhile);
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("do ") {
            let rest = rest.trim();
            out.push(PseudoLine::new(line.indent, "Do", line.addr));
            if rest == "{" {
                pending.take();
                stack.push(VbBlock::DoWhile);
            } else if rest.is_empty() {
                pending = Some(VbBlock::DoWhile);
            } else {
                out.push(PseudoLine::new(
                    line.indent.saturating_add(1),
                    vb_statement(rest),
                    line.addr,
                ));
                pending_do = Some(line.indent);
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("if (") {
            if let Some(cond) = rest.strip_suffix(')') {
                pending = Some(VbBlock::If);
                out.push(PseudoLine::new(
                    line.indent,
                    format!("If {cond} Then"),
                    line.addr,
                ));
                continue;
            }
        }
        if t == "else" {
            pending = Some(VbBlock::If);
            out.push(PseudoLine::new(line.indent, "Else", line.addr));
            continue;
        }
        if let Some((cond, rest)) = parse_paren_after(&t, "while") {
            out.push(PseudoLine::new(
                line.indent,
                format!("While {cond}"),
                line.addr,
            ));
            if rest == "{" {
                pending.take();
                stack.push(VbBlock::While);
            } else if rest.is_empty() || rest == ";" {
                pending = Some(VbBlock::While);
            } else {
                out.push(PseudoLine::new(
                    line.indent.saturating_add(1),
                    vb_statement(&rest),
                    line.addr,
                ));
                out.push(PseudoLine::new(line.indent, "Wend", line.addr));
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("for (") {
            if let Some(inner) = rest.strip_suffix(')') {
                let parts: Vec<&str> = inner.split(';').map(|s| s.trim()).collect();
                if parts.len() == 3 {
                    if !parts[0].is_empty() {
                        out.push(PseudoLine::new(
                            line.indent,
                            format!("{};", parts[0].trim_end_matches(';')),
                            line.addr,
                        ));
                    }
                    pending = Some(VbBlock::ForStep);
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("While {}", parts[1]),
                        line.addr,
                    ));
                    continue;
                }
            }
        }
        if let Some(rest) = t.strip_prefix("return") {
            let expr = rest.trim().trim_end_matches(';');
            if expr.is_empty() {
                out.push(PseudoLine::new(line.indent, "Exit Function", line.addr));
            } else {
                out.push(PseudoLine::new(
                    line.indent,
                    format!("{} = {}", func.name, expr),
                    line.addr,
                ));
            }
            continue;
        }
        if let Some(decl) = vb_declaration(&line.text) {
            out.push(PseudoLine::new(line.indent, decl, line.addr));
            continue;
        }
        out.push(PseudoLine::new(line.indent, vb_statement(&t), line.addr));
    }
    out
}

pub(crate) fn vb_prototype(text: &str, func: &Function) -> String {
    let toks = tokenize(text);
    // Return type = type tokens before the function name token.
    let name_idx = toks
        .iter()
        .position(|t| (t.kind == TokKind::Call || t.kind == TokKind::Ident) && t.text == func.name)
        .unwrap_or(0);
    let mut ret = "Variant";
    for tok in &toks[..name_idx] {
        if tok.kind == TokKind::Type
            && !matches!(
                tok.text.as_str(),
                "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "unsigned"
            )
        {
            ret = vb_type(&tok.text);
        }
    }
    // Parameters: tokens between first '(' and its match.
    let mut params: Vec<String> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut started = false;
    for tok in &toks {
        if tok.text == "(" {
            depth += 1;
            started = true;
            continue;
        }
        if !started {
            continue;
        }
        if tok.text == ")" {
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
        if tok.text == "," && depth == 1 {
            params.push(cur.join(" "));
            cur.clear();
            continue;
        }
        match tok.kind {
            TokKind::Space => {}
            TokKind::Punct if tok.text == "*" => {}
            TokKind::Type => {
                if !matches!(
                    tok.text.as_str(),
                    "__fastcall" | "__cdecl" | "unsigned" | "const"
                ) {
                    cur.push(vb_type(&tok.text).to_string());
                }
            }
            TokKind::Keyword if tok.text == "const" => {}
            _ => cur.push(tok.text.clone()),
        }
    }
    if !cur.is_empty() {
        params.push(cur.join(" "));
    }
    format!("{} Function {}({})", ret, func.name, params.join(", "))
}

fn vb_declaration(text: &str) -> Option<String> {
    let (code, comment) = crate::pseudocode::code_and_comment(text);
    let toks = tokenize(code.trim());
    let first_ident = toks.iter().position(|t| t.kind == TokKind::Ident)?;
    if first_ident == 0 {
        return None;
    }
    // Declarations: only type/space tokens before the name, name followed by ; or [.
    if toks[..first_ident]
        .iter()
        .any(|t| !matches!(t.kind, TokKind::Type | TokKind::Space))
    {
        return None;
    }
    let name = toks[first_ident].text.clone();
    let after = &toks[first_ident + 1..];
    let is_array = after.iter().any(|t| t.text == "[");
    if !matches!(
        after.first().map(|t| t.text.as_str()),
        Some(";") | Some("[")
    ) {
        return None;
    }
    let mut vtype = "Variant";
    for tok in &toks[..first_ident] {
        if tok.kind == TokKind::Type
            && !matches!(tok.text.as_str(), "__fastcall" | "__cdecl" | "unsigned")
        {
            vtype = vb_type(&tok.text);
        }
    }
    let suffix = match &comment {
        Some(c) => {
            let body = c.trim_start_matches('/').trim_start_matches('/');
            format!(" '{body}")
        }
        None => String::new(),
    };
    if is_array {
        let size = after
            .iter()
            .find(|t| t.kind == TokKind::Number)
            .map(|t| t.text.clone())
            .unwrap_or_else(|| "0".to_string());
        Some(format!("Dim {name}({size}) As {vtype}{suffix}"))
    } else {
        Some(format!("Dim {name} As {vtype}{suffix}"))
    }
}

fn vb_statement(t: &str) -> String {
    let (code, comment) = crate::pseudocode::code_and_comment(t);
    let mut s = code.trim().to_string();
    let suffix = match &comment {
        Some(c) => format!(
            " '{}'",
            c.trim_start_matches('/').trim_start_matches('/').trim()
        ),
        None => String::new(),
    };
    if let Some(rest) = s.strip_prefix("++") {
        let v = rest.trim_end_matches(';').trim();
        return format!("{v} = {v} + 1{suffix}");
    }
    if let Some(rest) = s.strip_prefix("--") {
        let v = rest.trim_end_matches(';').trim();
        return format!("{v} = {v} - 1{suffix}");
    }
    if s.ends_with("++;") {
        let v = s.trim_end_matches("++;").trim();
        return format!("{v} = {v} + 1{suffix}");
    }
    if s.ends_with("--;") {
        let v = s.trim_end_matches("--;").trim();
        return format!("{v} = {v} - 1{suffix}");
    }
    for (op, vbop) in [
        ("+=", "+"),
        ("-=", "-"),
        ("*=", "*"),
        ("/=", "/"),
        ("&=", "And"),
        ("|=", "Or"),
        ("^=", "Xor"),
    ] {
        if let Some(at) = s.find(op) {
            let lhs = s[..at].trim();
            let rhs = s[at + op.len()..].trim().trim_end_matches(';').trim();
            return format!("{lhs} = {lhs} {vbop} {rhs}{suffix}");
        }
    }
    if let Some(rest) = s.strip_prefix("goto ") {
        let label = rest.trim().trim_end_matches(';');
        return format!("GoTo {label}{suffix}");
    }
    // Plain call statement -> Call name(args)
    let toks = tokenize(&s);
    let core: Vec<&crate::pseudocode::Token> =
        toks.iter().filter(|t| t.kind != TokKind::Space).collect();
    if core.len() >= 3
        && core[0].kind == TokKind::Call
        && core[1].text == "("
        && core.last().is_some_and(|t| t.text == ";")
    {
        let call = s.trim_end_matches(';').trim().to_string();
        return format!("Call {call}{suffix}");
    }
    // Trailing semicolon is not VB.
    if s.ends_with(';') {
        s.pop();
    }
    format!("{}{}", s.trim(), suffix)
}
