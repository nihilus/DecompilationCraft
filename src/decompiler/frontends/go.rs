//! Go frontend: own Go-style rendering over the shared IR path.
use super::join_tokens;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    go_style(lines, func)
}

fn go_type(word: &str) -> Option<&'static str> {
    Some(match word {
        "__int64" => "int64",
        "_QWORD" => "uint64",
        "__int32" | "int" => "int32",
        "_DWORD" => "uint32",
        "__int16" | "short" => "int16",
        "_WORD" => "uint16",
        "__int8" => "int8",
        "_BYTE" | "char" => "byte",
        "void" => "",
        "bool" | "_Bool" => "bool",
        "float" => "float32",
        "double" => "float64",
        "long" => "int64",
        _ => return None,
    })
}

fn go_rename(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('a') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("arg{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix('v') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("v{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix("sub_") {
        return format!("func_{rest}");
    }
    name.to_string()
}

fn go_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let demangled = crate::symbols::demangle::demangle(&func.name);
    let base = demangled
        .split('(')
        .next()
        .unwrap_or(&func.name)
        .trim()
        .to_string();
    let mut out = Vec::new();
    out.push(PseudoLine::new(0, "package main".to_string(), None));
    out.push(PseudoLine::new(0, String::new(), None));
    let mut first = true;
    // The synthesized prototype already ends in `{`; the canonical
    // lone `{` line after it must not be emitted a second time.
    let mut skip_fn_open = false;
    for line in lines {
        let trimmed = line.text.trim();
        if first {
            first = false;
            if let Some(proto) = go_prototype(trimmed, &func.name, &base) {
                out.push(PseudoLine::new(line.indent, proto, line.addr));
                skip_fn_open = true;
                continue;
            }
        }
        if skip_fn_open && !trimmed.is_empty() {
            skip_fn_open = false;
            if trimmed == "{" {
                continue;
            }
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
                        let mut j = i + 1;
                        while j < toks.len() && toks[j].kind == TokKind::Space {
                            j += 1;
                        }
                        let mapped = if j < toks.len() {
                            match toks[j].text.as_str() {
                                "__int64" => Some("uint64"),
                                "__int32" | "int" => Some("uint32"),
                                "__int16" | "short" => Some("uint16"),
                                "__int8" | "char" => Some("byte"),
                                "long" => Some("uint64"),
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let Some(m) = mapped {
                            let mut k = j + 1;
                            while k < toks.len() && toks[k].kind == TokKind::Space {
                                k += 1;
                            }
                            if k < toks.len() && toks[k].text == "*" {
                                parts.push((format!("*{m}"), TokKind::Type));
                                i = k + 1;
                                continue;
                            }
                            parts.push((m.to_string(), TokKind::Type));
                            i = j + 1;
                            continue;
                        }
                        if j < toks.len() && toks[j].kind == TokKind::Type {
                            parts.push(("uint32".to_string(), TokKind::Type));
                            i = j + 1;
                            continue;
                        }
                        parts.push(("uint32".to_string(), TokKind::Type));
                        i += 1;
                    } else if matches!(
                        tok.text.as_str(),
                        "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall"
                    ) {
                        i += 1;
                    } else if tok.text == "char" {
                        let mut j = i + 1;
                        while j < toks.len() && toks[j].kind == TokKind::Space {
                            j += 1;
                        }
                        if j < toks.len() && toks[j].text == "*" {
                            parts.push(("string".to_string(), TokKind::Type));
                            i = j + 1;
                            continue;
                        }
                        parts.push(("byte".to_string(), TokKind::Type));
                        i += 1;
                    } else {
                        let mut j = i + 1;
                        while j < toks.len() && toks[j].kind == TokKind::Space {
                            j += 1;
                        }
                        if j < toks.len() && toks[j].text == "*" {
                            let m = go_type(&tok.text).unwrap_or("uintptr");
                            let m = if m.is_empty() { "uintptr" } else { m };
                            parts.push((format!("*{m}"), TokKind::Type));
                            i = j + 1;
                            continue;
                        }
                        if let Some(m) = go_type(&tok.text) {
                            if !m.is_empty() {
                                parts.push((m.to_string(), TokKind::Type));
                            }
                        } else {
                            parts.push((tok.text.clone(), TokKind::Type));
                        }
                        i += 1;
                    }
                }
                TokKind::Keyword if tok.text == "const" => i += 1,
                TokKind::Ident | TokKind::Call | TokKind::Label => {
                    if tok.text == func.name && base != tok.text {
                        parts.push((base.clone(), tok.kind));
                    } else {
                        parts.push((go_rename(&tok.text), tok.kind));
                    }
                    i += 1;
                }
                TokKind::Punct if tok.text == "*" || tok.text == "&" => {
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
        out.push(PseudoLine::new(line.indent, join_tokens(&parts), line.addr));
    }
    out
}

fn go_prototype(text: &str, orig_name: &str, display_name: &str) -> Option<String> {
    let toks = tokenize(text);
    let name_idx = toks.iter().position(|t| {
        (t.kind == TokKind::Call || t.kind == TokKind::Ident) && t.text == orig_name
    })?;
    let mut ret = String::new();
    let mut saw_type = false;
    let mut i = 0;
    while i < name_idx {
        let tok = &toks[i];
        if tok.kind == TokKind::Type {
            if tok.text == "unsigned" {
                let mut j = i + 1;
                while j < name_idx && toks[j].kind == TokKind::Space {
                    j += 1;
                }
                if j < name_idx && toks[j].kind == TokKind::Type {
                    ret = match toks[j].text.as_str() {
                        "__int64" => "uint64".to_string(),
                        "__int32" | "int" => "uint32".to_string(),
                        "__int16" | "short" => "uint16".to_string(),
                        "__int8" | "char" => "byte".to_string(),
                        "long" => "uint64".to_string(),
                        _ => "uint32".to_string(),
                    };
                    saw_type = true;
                    i = j + 1;
                    continue;
                }
                ret = "uint32".to_string();
                saw_type = true;
            } else if !matches!(
                tok.text.as_str(),
                "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "const"
            ) {
                ret = go_type(&tok.text).unwrap_or("").to_string();
                saw_type = true;
            }
        }
        i += 1;
    }
    if !saw_type {
        ret.clear();
    }
    // params
    let mut params: Vec<String> = Vec::new();
    let mut cur_type: Option<String> = None;
    let mut cur_name: Option<String> = None;
    let mut depth = 0i32;
    let mut started = false;
    let mut saw_unsigned = false;
    let mut ptr = false;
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
                if let Some(n) = cur_name.take() {
                    let t = cur_type.take().unwrap_or_else(|| "int32".to_string());
                    let t = if ptr { format!("*{t}") } else { t };
                    params.push(format!("{} {}", go_rename(&n), t));
                }
                break;
            }
        }
        if tok.text == "," && depth == 1 {
            if let Some(n) = cur_name.take() {
                let t = cur_type.take().unwrap_or_else(|| "int32".to_string());
                let t = if ptr { format!("*{t}") } else { t };
                params.push(format!("{} {}", go_rename(&n), t));
            }
            cur_type = None;
            cur_name = None;
            saw_unsigned = false;
            ptr = false;
            continue;
        }
        match tok.kind {
            TokKind::Space => {}
            TokKind::Punct if tok.text == "*" => {
                ptr = true;
            }
            TokKind::Type => {
                if tok.text == "unsigned" {
                    saw_unsigned = true;
                    continue;
                }
                if matches!(
                    tok.text.as_str(),
                    "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "const"
                ) {
                    continue;
                }
                let t = if saw_unsigned {
                    saw_unsigned = false;
                    match tok.text.as_str() {
                        "__int64" => "uint64",
                        "__int32" | "int" => "uint32",
                        "__int16" | "short" => "uint16",
                        "__int8" | "char" => "byte",
                        "long" => "uint64",
                        _ => "uint32",
                    }
                    .to_string()
                } else if tok.text == "char" && ptr {
                    ptr = false;
                    cur_type = Some("string".to_string());
                    continue;
                } else {
                    go_type(&tok.text).unwrap_or("int32").to_string()
                };
                cur_type = Some(if t.is_empty() {
                    "uintptr".to_string()
                } else {
                    t
                });
            }
            TokKind::Keyword if tok.text == "const" => {}
            TokKind::Ident | TokKind::Call => {
                cur_name = Some(tok.text.clone());
            }
            _ => {}
        }
    }
    let ret_part = if ret.is_empty() || ret == "()" {
        String::new()
    } else {
        format!(" {ret}")
    };
    Some(format!(
        "func {}({}){} {{",
        display_name,
        params.join(", "),
        ret_part
    ))
}
