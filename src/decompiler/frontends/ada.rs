//! Ada (GNAT) frontend: Ada-shaped rendering over the shared
//! Hex-Rays-style lines.
//!
//! Approximation: the `procedure`/`function` header, local
//! declarations, `begin`/`end <Name>;`, `if ... then` /
//! `while ... loop` framing and C-to-Ada type names are converted;
//! statements inside keep their C shape (`=` assignments, calls,
//! `return` - Ada uses `return` too) apart from type and callee
//! renames, so this reads as Ada-flavoured pseudocode, not Ada.

use super::join_tokens;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, Token, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    ada_style(lines, func)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    Function,
    If,
    Loop,
    Begin,
}

fn is_conv(text: &str) -> bool {
    matches!(
        text,
        "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "__noreturn"
    )
}

fn ada_type(word: &str) -> Option<&'static str> {
    Some(match word {
        "__int64" | "long" => "Long_Integer",
        "__int128" => "Long_Long_Integer",
        "_QWORD" => "Unsigned_64",
        "__int32" | "int" => "Integer",
        "_DWORD" => "Unsigned_32",
        "__int16" | "short" => "Short_Integer",
        "_WORD" => "Unsigned_16",
        "__int8" => "Short_Short_Integer",
        "_BYTE" => "Unsigned_8",
        "char" => "Character",
        "bool" | "_Bool" => "Boolean",
        "float" => "Float",
        "double" => "Long_Float",
        "size_t" => "Natural",
        _ => return None,
    })
}

/// Ada type for the type token at `i`, consuming an `unsigned <T>` pair.
fn ada_type_at(toks: &[Token], i: usize) -> Option<(String, usize)> {
    let tok = toks.get(i)?;
    if tok.kind != TokKind::Type {
        return None;
    }
    if tok.text == "unsigned" {
        let mut j = i + 1;
        while j < toks.len() && toks[j].kind == TokKind::Space {
            j += 1;
        }
        if j < toks.len() && toks[j].kind == TokKind::Type {
            let mapped = match toks[j].text.as_str() {
                "__int64" | "long" => "Unsigned_64",
                "__int16" | "short" => "Unsigned_16",
                "__int8" | "char" => "Unsigned_8",
                _ => "Unsigned_32",
            };
            return Some((mapped.to_string(), j + 1));
        }
        return Some(("Unsigned_32".to_string(), i + 1));
    }
    if tok.text == "signed" {
        return Some(("Integer".to_string(), i + 1));
    }
    match ada_type(&tok.text) {
        Some(m) => Some((m.to_string(), i + 1)),
        None => Some((tok.text.clone(), i + 1)),
    }
}

fn rename_ident(name: &str) -> String {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let rest = chars.as_str();
    if (first == 'a' || first == 'v')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return format!("{}{}", first.to_ascii_uppercase(), rest);
    }
    if first.is_ascii_alphabetic() {
        format!("{}{}", first.to_ascii_uppercase(), rest)
    } else {
        name.to_string()
    }
}

/// Last segment of the demangled name, sanitized to an Ada identifier.
fn ada_display_name(func_name: &str) -> String {
    let demangled = crate::symbols::demangle::demangle(func_name);
    let base = demangled.split('(').next().unwrap_or(&demangled).trim();
    let after_colons = base.rsplit("::").next().unwrap_or(base);
    let last = after_colons.rsplit('.').next().unwrap_or(after_colons);
    let sanitized: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let sanitized = sanitized.trim_start_matches(|c| c == '_' || c == '$');
    let sanitized = if sanitized.is_empty() {
        "Sub".to_string()
    } else if sanitized.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("Sub_{sanitized}")
    } else {
        sanitized.to_string()
    };
    let named = rename_ident(&sanitized);
    let lower = named.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "begin"
            | "end"
            | "procedure"
            | "function"
            | "return"
            | "if"
            | "then"
            | "else"
            | "while"
            | "loop"
            | "is"
    ) {
        format!("{named}_")
    } else {
        named
    }
}

fn ada_line_text(text: &str, func: &Function, ada_name: &str) -> String {
    let toks = tokenize(text);
    let mut parts: Vec<(String, TokKind)> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let tok = &toks[i];
        match tok.kind {
            TokKind::Space => i += 1,
            TokKind::Comment => {
                let body = tok.text.strip_prefix("//").unwrap_or(&tok.text);
                parts.push((format!("--{body}"), tok.kind));
                i += 1;
            }
            TokKind::Type => {
                if is_conv(&tok.text) {
                    i += 1;
                    continue;
                }
                if let Some((mapped, next)) = ada_type_at(&toks, i) {
                    let mut mapped = mapped;
                    let mut next_i = next;
                    let mut j = next;
                    while j < toks.len() && toks[j].kind == TokKind::Space {
                        j += 1;
                    }
                    if j < toks.len() && toks[j].text == "*" {
                        next_i = j + 1;
                        if mapped == "Character" {
                            mapped = "String".to_string();
                        }
                    }
                    i = next_i;
                    parts.push((mapped, TokKind::Type));
                } else {
                    i += 1;
                }
            }
            TokKind::Keyword if tok.text == "const" => i += 1,
            TokKind::Ident | TokKind::Call => {
                if let Some(d) = crate::symbols::demangle::ada(&tok.text) {
                    parts.push((d, tok.kind));
                } else if tok.text == func.name {
                    parts.push((ada_name.to_string(), tok.kind));
                } else {
                    parts.push((rename_ident(&tok.text), tok.kind));
                }
                i += 1;
            }
            TokKind::Punct if tok.text == "->" => {
                parts.push((".".to_string(), tok.kind));
                i += 1;
            }
            TokKind::Punct if tok.text == "*" || tok.text == "&" => {
                let prev = parts.last().map(|p| p.0.as_str());
                let unary = matches!(
                    prev,
                    None | Some("(")
                        | Some(",")
                        | Some("=")
                        | Some("return")
                        | Some("[")
                        | Some("then")
                        | Some("loop")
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
    join_tokens(&parts)
}

fn ada_params(toks: &[Token], name_idx: usize) -> Vec<String> {
    let Some(open) = toks
        .iter()
        .enumerate()
        .skip(name_idx + 1)
        .find(|(_, t)| t.text == "(")
        .map(|(i, _)| i)
    else {
        return Vec::new();
    };
    let mut chunks: Vec<Vec<Token>> = Vec::new();
    let mut cur: Vec<Token> = Vec::new();
    let mut depth = 0i32;
    for tok in &toks[open + 1..] {
        if tok.text == "(" {
            depth += 1;
            cur.push(tok.clone());
            continue;
        }
        if tok.text == ")" {
            if depth == 0 {
                break;
            }
            depth -= 1;
            cur.push(tok.clone());
            continue;
        }
        if tok.text == "," && depth == 0 {
            chunks.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(tok.clone());
    }
    chunks.push(cur);

    let mut params: Vec<String> = Vec::new();
    for chunk in &chunks {
        if chunk.iter().all(|t| t.kind == TokKind::Space) {
            continue;
        }
        let mut ty: Option<String> = None;
        let mut ptr = false;
        let mut name: Option<String> = None;
        let mut i = 0;
        while i < chunk.len() {
            let tok = &chunk[i];
            match tok.kind {
                TokKind::Space => i += 1,
                TokKind::Type => {
                    if is_conv(&tok.text) {
                        i += 1;
                        continue;
                    }
                    if tok.text == "void" {
                        let mut j = i + 1;
                        while j < chunk.len() && chunk[j].kind == TokKind::Space {
                            j += 1;
                        }
                        if j < chunk.len() && chunk[j].text == "*" {
                            ty = Some("System.Address".to_string());
                            ptr = true;
                            i = j + 1;
                        } else {
                            ty = Some(String::new());
                            i += 1;
                        }
                        continue;
                    }
                    if let Some((mapped, next)) = ada_type_at(chunk, i) {
                        ty = Some(mapped);
                        i = next;
                    } else {
                        i += 1;
                    }
                }
                TokKind::Keyword if tok.text == "const" => i += 1,
                TokKind::Punct if tok.text == "*" || tok.text == "&" => {
                    ptr = true;
                    i += 1;
                }
                TokKind::Ident | TokKind::Call => {
                    name = Some(tok.text.clone());
                    i += 1;
                }
                _ => i += 1,
            }
        }
        let base = match ty {
            Some(t) if !t.is_empty() => t,
            _ => {
                if name.is_none() {
                    continue;
                }
                "Integer".to_string()
            }
        };
        let param_name = match name {
            Some(n) => rename_ident(&n),
            None => format!("Arg{}", params.len() + 1),
        };
        let ty_final = if ptr && base == "Character" {
            "String".to_string()
        } else {
            base
        };
        params.push(format!("{param_name} : {ty_final}"));
    }
    params
}

fn ada_prototype(text: &str, func: &Function, ada_name: &str) -> Option<String> {
    let toks = tokenize(text);
    let name_idx = toks
        .iter()
        .position(|t| matches!(t.kind, TokKind::Call | TokKind::Ident) && t.text == func.name)
        .or_else(|| {
            toks.iter()
                .position(|t| t.kind == TokKind::Call && t.text == ada_name)
        })
        .or_else(|| toks.iter().position(|t| t.kind == TokKind::Call))?;
    let mut ret_ty: Option<String> = None;
    let mut saw_void = false;
    let mut ret_ptr = false;
    let mut i = 0;
    while i < name_idx {
        let tok = &toks[i];
        if tok.kind == TokKind::Type {
            if is_conv(&tok.text) {
                i += 1;
                continue;
            }
            if tok.text == "void" {
                saw_void = true;
                i += 1;
                continue;
            }
            if let Some((mapped, next)) = ada_type_at(&toks, i) {
                ret_ty = Some(mapped);
                i = next;
                continue;
            }
        }
        if tok.kind == TokKind::Punct && tok.text == "*" {
            ret_ptr = true;
        }
        i += 1;
    }
    let params = ada_params(&toks, name_idx);
    let param_part = if params.is_empty() {
        String::new()
    } else {
        format!(" ({})", params.join("; "))
    };
    let is_function = ret_ptr || (ret_ty.is_some() && !saw_void);
    if is_function {
        let base = ret_ty.unwrap_or_else(|| "Integer".to_string());
        let ret = if ret_ptr {
            if base == "Character" {
                "String".to_string()
            } else if saw_void {
                "System.Address".to_string()
            } else {
                base
            }
        } else {
            base
        };
        Some(format!("function {ada_name}{param_part} return {ret} is"))
    } else {
        Some(format!("procedure {ada_name}{param_part} is"))
    }
}

fn ada_declaration(text: &str) -> Option<String> {
    let (code, comment) = crate::pseudocode::code_and_comment(text);
    let toks = tokenize(code.trim());
    let mut ty: Option<String> = None;
    let mut ptr = false;
    let mut name: Option<String> = None;
    let mut name_idx = 0usize;
    let mut i = 0;
    while i < toks.len() {
        let tok = &toks[i];
        match tok.kind {
            TokKind::Space => i += 1,
            TokKind::Type => {
                if is_conv(&tok.text) {
                    i += 1;
                    continue;
                }
                if tok.text == "void" {
                    ty = Some(String::new());
                    i += 1;
                    continue;
                }
                if let Some((mapped, next)) = ada_type_at(&toks, i) {
                    ty = Some(mapped);
                    i = next;
                } else {
                    i += 1;
                }
            }
            TokKind::Keyword if tok.text == "const" => i += 1,
            TokKind::Punct if tok.text == "*" || tok.text == "&" => {
                ptr = true;
                i += 1;
            }
            TokKind::Ident | TokKind::Call => {
                if tok.kind == TokKind::Call {
                    return None;
                }
                name = Some(tok.text.clone());
                name_idx = i;
                break;
            }
            _ => return None,
        }
    }
    let name = name?;
    let base = ty?;
    if base.is_empty() {
        return None;
    }
    let rest: Vec<&Token> = toks[name_idx + 1..]
        .iter()
        .filter(|t| t.kind != TokKind::Space)
        .collect();
    let suffix = match &comment {
        Some(c) => format!(" --{}", c.trim_start_matches('/')),
        None => String::new(),
    };
    let var = rename_ident(&name);
    if rest.first().map(|t| t.text.as_str()) == Some("[") {
        let size = rest
            .iter()
            .find(|t| t.kind == TokKind::Number)
            .map(|t| t.text.clone())
            .unwrap_or_else(|| "1".to_string());
        if base == "Character" {
            Some(format!("{var} : String (1 .. {size});{suffix}"))
        } else {
            let n: usize = size.parse().unwrap_or(0);
            let hi = n.saturating_sub(1);
            Some(format!("{var} : array (0 .. {hi}) of {base};{suffix}"))
        }
    } else if rest.len() == 1 && rest[0].text == ";" {
        let ty_final = if ptr && base == "Character" {
            "String".to_string()
        } else {
            base
        };
        Some(format!("{var} : {ty_final};{suffix}"))
    } else {
        None
    }
}

fn ada_control_lines(t: &str, func: &Function, ada_name: &str) -> Option<(Block, Vec<String>)> {
    if let Some(rest) = t.strip_prefix("if (") {
        if t.ends_with(')') && !t.contains("goto") {
            let cond = rest.strip_suffix(')')?.trim();
            if !cond.is_empty() {
                return Some((
                    Block::If,
                    vec![format!("if {} then", ada_line_text(cond, func, ada_name))],
                ));
            }
        }
    }
    if let Some(rest) = t.strip_prefix("while (") {
        if t.ends_with(')') {
            let cond = rest.strip_suffix(')')?.trim();
            if !cond.is_empty() {
                return Some((
                    Block::Loop,
                    vec![format!(
                        "while {} loop",
                        ada_line_text(cond, func, ada_name)
                    )],
                ));
            }
        }
    }
    if let Some(rest) = t.strip_prefix("for (") {
        if let Some(inner) = rest.strip_suffix(')') {
            let parts: Vec<&str> = inner.split(';').map(|s| s.trim()).collect();
            if parts.len() == 3 && !parts[1].is_empty() {
                let mut lines = Vec::new();
                if !parts[0].is_empty() {
                    lines.push(ada_line_text(parts[0], func, ada_name));
                }
                lines.push(format!(
                    "while {} loop",
                    ada_line_text(parts[1], func, ada_name)
                ));
                return Some((Block::Loop, lines));
            }
        }
    }
    None
}

fn ada_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let ada_name = ada_display_name(&func.name);
    let mut out: Vec<PseudoLine> = Vec::new();
    let mut stack: Vec<Block> = Vec::new();
    let mut pending: Option<Block> = None;
    let mut seen_proto = false;
    let mut begin_emitted = false;
    let mut closed = false;

    for line in lines {
        let t = line.text.trim().to_string();
        if t.is_empty() {
            if begin_emitted {
                out.push(PseudoLine::new(line.indent, String::new(), line.addr));
            }
            continue;
        }
        if !seen_proto {
            seen_proto = true;
            let proto = ada_prototype(&line.text, func, &ada_name)
                .unwrap_or_else(|| format!("procedure {ada_name} is"));
            out.push(PseudoLine::new(line.indent, proto, line.addr));
            if t.ends_with('{') {
                stack.push(Block::Function);
            }
            continue;
        }
        if stack.is_empty() && !closed && t != "{" && t != "}" {
            stack.push(Block::Function);
        }
        if t == "{" {
            match pending.take() {
                Some(Block::If) => stack.push(Block::If),
                Some(Block::Loop) => stack.push(Block::Loop),
                Some(Block::Function) => {
                    if stack.is_empty() {
                        stack.push(Block::Function);
                    } else {
                        stack.push(Block::Begin);
                        out.push(PseudoLine::new(line.indent, "begin".to_string(), line.addr));
                    }
                }
                Some(Block::Begin) | None => {
                    if stack.is_empty() {
                        stack.push(Block::Function);
                    } else {
                        if !begin_emitted {
                            out.push(PseudoLine::new(0, "begin".to_string(), line.addr));
                            begin_emitted = true;
                        }
                        stack.push(Block::Begin);
                        out.push(PseudoLine::new(line.indent, "begin".to_string(), line.addr));
                    }
                }
            }
            continue;
        }
        if t == "}" {
            match stack.pop() {
                Some(Block::If) => out.push(PseudoLine::new(
                    line.indent,
                    "end if;".to_string(),
                    line.addr,
                )),
                Some(Block::Loop) => out.push(PseudoLine::new(
                    line.indent,
                    "end loop;".to_string(),
                    line.addr,
                )),
                Some(Block::Function) => {
                    if !begin_emitted {
                        out.push(PseudoLine::new(0, "begin".to_string(), line.addr));
                        begin_emitted = true;
                    }
                    out.push(PseudoLine::new(
                        line.indent,
                        format!("end {ada_name};"),
                        line.addr,
                    ));
                    closed = true;
                }
                Some(Block::Begin) | None => {
                    if stack.is_empty() && !closed {
                        if !begin_emitted {
                            out.push(PseudoLine::new(0, "begin".to_string(), line.addr));
                            begin_emitted = true;
                        }
                        out.push(PseudoLine::new(
                            line.indent,
                            format!("end {ada_name};"),
                            line.addr,
                        ));
                        closed = true;
                    } else {
                        out.push(PseudoLine::new(line.indent, "end;".to_string(), line.addr));
                    }
                }
            }
            continue;
        }
        if stack.len() == 1 && stack[0] == Block::Function && !begin_emitted {
            if let Some(decl) = ada_declaration(&line.text) {
                out.push(PseudoLine::new(line.indent, decl, line.addr));
                continue;
            }
            out.push(PseudoLine::new(0, "begin".to_string(), line.addr));
            begin_emitted = true;
        }
        if t == "else" {
            pending = Some(Block::If);
            out.push(PseudoLine::new(line.indent, "else".to_string(), line.addr));
            continue;
        }
        if let Some((kind, texts)) = ada_control_lines(&t, func, &ada_name) {
            pending = Some(kind);
            for text in texts {
                out.push(PseudoLine::new(line.indent, text, line.addr));
            }
            continue;
        }
        out.push(PseudoLine::new(
            line.indent,
            ada_line_text(&line.text, func, &ada_name),
            line.addr,
        ));
    }

    if !seen_proto {
        out.push(PseudoLine::new(0, format!("procedure {ada_name} is"), None));
    }
    if !closed {
        if !begin_emitted {
            out.push(PseudoLine::new(0, "begin".to_string(), None));
        }
        out.push(PseudoLine::new(0, format!("end {ada_name};"), None));
    }
    out
}
