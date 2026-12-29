//! Objective-C frontend: structured parsers/renderers for method names and
//! message sends over the shared canonical IR lines.
//!
//! C constructs stay valid Objective-C; `@interface`/`@protocol` comments
//! come only from exact Mach-O metadata names, and C string literals are
//! never blanket-promoted to `@"..."`.

use super::join_tokens;
use crate::disassembly::rtti::dispatch::{DispatchIndex, append_annotation, collect_dispatch};
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjCMethodSpec {
    pub is_class: bool,
    pub class: String,
    pub selector: String,
    /// Selector keywords with their trailing `:`, one per parameter.
    pub keywords: Vec<String>,
    pub msg_send_stub: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorForm {
    StringLit,
    AtSelector,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjCMsgSend {
    pub start: usize,
    pub end: usize,
    pub super_send: bool,
    pub receiver: String,
    pub selector: String,
    pub selector_form: SelectorForm,
    pub args: Vec<String>,
}

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    if lines.is_empty() {
        return vec![PseudoLine::new(0, format!("// {}", func.name), None)];
    }
    let spec = parse_objc_method_name(&func.name);
    let sites = collect_dispatch(db);
    let dispatch = DispatchIndex::new(&sites);
    let mut out: Vec<PseudoLine> = Vec::with_capacity(lines.len() + 4);
    for (idx, line) in lines.iter().enumerate() {
        let toks = tokenize(&line.text);
        let parts: Vec<(String, TokKind)> = toks.iter().map(|t| (t.text.clone(), t.kind)).collect();
        let joined = join_tokens(&parts);
        let text = if joined == line.text {
            joined
        } else {
            line.text.clone()
        };
        let rendered = if idx == 0 {
            let proto = if return_type(&func.prototype, &func.name).is_some() {
                func.prototype.as_str()
            } else {
                text.as_str()
            };
            if let Some(spec) = &spec {
                out.extend(
                    leading_annotations(db, func, spec)
                        .into_iter()
                        .map(|s| PseudoLine::new(0, s, line.addr)),
                );
            }
            render_objc_header(spec.as_ref(), proto, &func.name)
        } else {
            rewrite_msg_sends(&text)
        };
        let rendered = match dispatch.annotation(func, line.addr, true) {
            Some(note) => append_annotation(&rendered, &note),
            None => rendered,
        };
        out.push(PseudoLine::new(line.indent, rendered, line.addr));
    }
    out
}

/// Parse `-[Class selector:]` / `+[Class selector]` and direct
/// `objc_msgSend$selector` stubs; malformed names return `None`.
pub fn parse_objc_method_name(name: &str) -> Option<ObjCMethodSpec> {
    let name = name.trim();
    if let Some(rest) = name.strip_prefix('+').or_else(|| name.strip_prefix('-')) {
        let inner = rest.trim_start().strip_prefix('[')?.strip_suffix(']')?;
        let (class, selector) = inner.split_once(char::is_whitespace)?;
        if !is_ident(class) {
            return None;
        }
        let keywords = split_selector(selector)?;
        return Some(ObjCMethodSpec {
            is_class: name.starts_with('+'),
            class: class.to_string(),
            selector: selector.to_string(),
            keywords,
            msg_send_stub: false,
        });
    }
    let bare = name.strip_prefix('_').unwrap_or(name);
    let (head, selector) = bare.split_once('$')?;
    if !is_msg_send_name(head) {
        return None;
    }
    let keywords = split_selector(selector)?;
    Some(ObjCMethodSpec {
        is_class: false,
        class: String::new(),
        selector: selector.to_string(),
        keywords,
        msg_send_stub: true,
    })
}

/// Render an Objective-C method header, or keep a plain C prototype intact.
/// Return and parameter types come from `prototype` when concrete, defaulting
/// to `id`; parameter names are `arg1..argN`.
pub fn render_objc_header(
    spec: Option<&ObjCMethodSpec>,
    prototype: &str,
    func_name: &str,
) -> String {
    let Some(spec) = spec else {
        return prototype.to_string();
    };
    let proto = prototype.trim();
    let span = arg_list_span(proto);
    let tail = span.map(|(_, close)| &proto[close + 1..]).unwrap_or("");
    let prefix = span.map(|(open, _)| &proto[..open]).unwrap_or(proto);
    let ret = return_type(prefix, func_name).unwrap_or_else(|| "id".to_string());
    let arg_types: Vec<String> = span
        .map(|(open, close)| {
            split_top_commas(&proto[open + 1..close])
                .iter()
                .map(|p| split_param(p).0)
                .collect()
        })
        .unwrap_or_default();
    // Full IMP prototypes carry implicit `self`/`_cmd` first; a DWARF
    // prototype may list only the selector's parameters.
    let offset = usize::from(arg_types.len() >= spec.keywords.len() + 2);
    let params: Vec<String> = spec
        .keywords
        .iter()
        .enumerate()
        .map(|(i, kw)| {
            let ty = arg_types
                .get(offset * 2 + i)
                .filter(|t| !t.is_empty())
                .cloned()
                .unwrap_or_else(|| "id".to_string());
            format!("{kw}({ty})arg{}", i + 1)
        })
        .collect();
    let sign = if spec.is_class { '+' } else { '-' };
    let selector = if params.is_empty() {
        spec.selector.clone()
    } else {
        params.join(" ")
    };
    format!("{sign} ({ret}){selector}{tail}")
}

/// Find the first msgSend-family call in `line`, outside literals/comments.
pub fn parse_msg_send(line: &str) -> Option<ObjCMsgSend> {
    parse_msg_send_from(line, 0)
}

/// Render a parsed message send, or `None` when the selector keywords and
/// argument count disagree (the C call is then left untouched).
pub fn render_msg_send(msg: &ObjCMsgSend) -> Option<String> {
    let keywords = split_selector(&msg.selector)?;
    if keywords.len() != msg.args.len() || msg.receiver.is_empty() {
        return None;
    }
    let receiver = if msg.super_send {
        "super"
    } else {
        msg.receiver.as_str()
    };
    let label = if keywords.is_empty() {
        msg.selector.clone()
    } else {
        keywords
            .iter()
            .zip(&msg.args)
            .map(|(k, a)| format!("{k}{a}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    Some(format!("[{receiver} {label}]"))
}

fn parse_msg_send_from(line: &str, from: usize) -> Option<ObjCMsgSend> {
    let bytes = line.as_bytes();
    let mut i = from.min(bytes.len());
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = skip_literal(line, i);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return None;
        }
        if is_ident_start(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            let bare = line[start..i].strip_prefix('_').unwrap_or(&line[start..i]);
            if is_msg_send_name(bare) {
                let mut j = i;
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'(') {
                    let close = matching_paren(line, j)?;
                    let args = split_top_commas(&line[j + 1..close]);
                    if args.len() < 2 || args[0].trim().is_empty() {
                        return None;
                    }
                    let (selector, selector_form) = parse_selector_arg(args[1].trim())?;
                    if split_selector(&selector).is_none() {
                        return None;
                    }
                    let msg_args: Vec<String> =
                        args[2..].iter().map(|a| a.trim().to_string()).collect();
                    if msg_args.iter().any(String::is_empty) {
                        return None;
                    }
                    return Some(ObjCMsgSend {
                        start,
                        end: close + 1,
                        super_send: bare.starts_with("objc_msgSendSuper"),
                        receiver: args[0].trim().to_string(),
                        selector,
                        selector_form,
                        args: msg_args,
                    });
                }
            }
            continue;
        }
        i += 1;
    }
    None
}

fn rewrite_msg_sends(text: &str) -> String {
    let (code, tail) = text.split_at(code_comment_start(text));
    let mut cur = code.to_string();
    for _ in 0..16 {
        let mut from = 0usize;
        let mut changed = false;
        while let Some(msg) = parse_msg_send_from(&cur, from) {
            if let Some(repl) = render_msg_send(&msg) {
                cur.replace_range(msg.start..msg.end, &repl);
                changed = true;
                break;
            }
            from = msg.end;
        }
        if !changed {
            break;
        }
    }
    format!("{cur}{tail}")
}

fn parse_selector_arg(arg: &str) -> Option<(String, SelectorForm)> {
    if let Some(inner) = arg.strip_prefix("@selector(") {
        let inner = inner.strip_suffix(')')?.trim();
        if split_selector(inner).is_none() {
            return None;
        }
        return Some((inner.to_string(), SelectorForm::AtSelector));
    }
    if arg.starts_with('"') && arg.ends_with('"') && arg.len() >= 2 {
        let inner = &arg[1..arg.len() - 1];
        if !inner.is_empty() && !inner.contains(['\\', '(', ')']) && split_selector(inner).is_some()
        {
            return Some((inner.to_string(), SelectorForm::StringLit));
        }
    }
    None
}

fn split_selector(sel: &str) -> Option<Vec<String>> {
    if sel.is_empty() {
        return None;
    }
    if !sel.contains(':') {
        return is_ident(sel).then(Vec::new);
    }
    if !sel.ends_with(':') {
        return None;
    }
    let mut out = Vec::new();
    for part in sel.split_terminator(':') {
        if !is_ident(part) {
            return None;
        }
        out.push(format!("{part}:"));
    }
    Some(out)
}

fn is_msg_send_name(name: &str) -> bool {
    matches!(
        name,
        "objc_msgSend"
            | "objc_msgSendSuper"
            | "objc_msgSendSuper2"
            | "objc_msgSend_stret"
            | "objc_msgSendSuper_stret"
            | "objc_msgSendSuper2_stret"
            | "objc_msgSend_fpret"
            | "objc_msgSend_fp2ret"
    )
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn is_type_word(s: &str) -> bool {
    matches!(
        s,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "bool"
            | "_Bool"
            | "signed"
            | "unsigned"
            | "id"
            | "Class"
            | "SEL"
            | "BOOL"
            | "size_t"
    ) || (s.starts_with("__int") && s[5..].chars().all(|c| c.is_ascii_digit()))
        || matches!(s, "_BYTE" | "_WORD" | "_DWORD" | "_QWORD" | "_OWORD")
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = open;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = skip_literal(text, i);
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_literal(text: &str, start: usize) -> usize {
    let quote = text.as_bytes()[start];
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        i += 1;
        if bytes[i - 1] == quote {
            break;
        }
    }
    i.min(bytes.len())
}

fn split_top_commas(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    let bytes = inner.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = skip_literal(inner, i);
            continue;
        }
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                out.push(inner[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(inner[start..].trim().to_string());
    out
}

fn code_comment_start(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            i = skip_literal(text, i);
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return i;
        }
        i += 1;
    }
    text.len()
}

fn arg_list_span(text: &str) -> Option<(usize, usize)> {
    let mut opens: Vec<usize> = text.match_indices('(').map(|(i, _)| i).collect();
    while let Some(open) = opens.pop() {
        let close = matching_paren(text, open)?;
        let suffix = text[close + 1..].split("//").next().unwrap_or("").trim();
        if suffix.is_empty() || suffix.starts_with('{') {
            return Some((open, close));
        }
    }
    None
}

fn return_type(prefix: &str, func_name: &str) -> Option<String> {
    let had_bracket = prefix.contains("-[") || prefix.contains("+[");
    // `-[Class sel]` carries a space and would split into two words.
    let clean = if let Some(open) = prefix.find('[')
        && open > 0
        && matches!(prefix.as_bytes()[open - 1], b'-' | b'+')
        && let Some(close) = prefix.rfind(']')
        && close > open
    {
        format!("{}{}", &prefix[..open - 1], &prefix[close + 1..])
    } else {
        prefix.trim().to_string()
    };
    let mut words: Vec<&str> = clean.split_whitespace().collect();
    while let Some(last) = words.last() {
        if matches!(
            *last,
            "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "__noreturn" | "static"
        ) || *last == func_name
            || last.contains('[')
            || last.contains(']')
        {
            words.pop();
        } else {
            break;
        }
    }
    if !had_bracket && words.len() >= 2 {
        words.pop(); // plain C function name
    }
    (!words.is_empty()).then(|| normalize_type(&words.join(" ")))
}

fn split_param(part: &str) -> (String, String) {
    let part = part.trim();
    let mut words: Vec<&str> = part.split_whitespace().collect();
    if words.len() < 2 || part == "..." {
        return (normalize_type(part), String::new());
    }
    let last = words.pop().unwrap_or("");
    let stars = last.len() - last.trim_start_matches('*').len();
    let name = &last[stars..];
    if !is_ident(name) || is_type_word(name) {
        return (normalize_type(part), String::new());
    }
    let mut ty = words.join(" ");
    if stars > 0 {
        if !ty.ends_with('*') {
            ty.push(' ');
        }
        ty.push_str(&last[..stars]);
    }
    (normalize_type(&ty), name.to_string())
}

fn normalize_type(text: &str) -> String {
    match text.trim() {
        "__int64" | "unsigned __int64" | "__int64_t" | "_QWORD" | "undefined8" | "__int128"
        | "_OWORD" => "id".to_string(),
        "__int32" | "unsigned __int32" | "_DWORD" | "undefined4" => "int".to_string(),
        "__int16" | "unsigned __int16" | "_WORD" => "short".to_string(),
        "__int8" | "unsigned __int8" | "_BYTE" => "char".to_string(),
        "" => "id".to_string(),
        other => other.to_string(),
    }
}

/// Leading `@interface`/`@protocol` comments from exact Mach-O metadata
/// names only; no superclass is guessed (the loader does not record it).
fn leading_annotations(db: &Database, func: &Function, spec: &ObjCMethodSpec) -> Vec<String> {
    if spec.class.is_empty() {
        return Vec::new();
    }
    let known_in_methods = db
        .functions
        .iter()
        .any(|f| parse_objc_method_name(&f.name).is_some_and(|m| m.class == spec.class));
    let has_objc = db.load_messages.iter().any(|m| m.starts_with("[ObjC]"));
    let known = db.local_types.iter().any(|lt| {
        lt.name == spec.class
            && (known_in_methods
                || (has_objc && db.data_symbols.iter().any(|(_, n)| n == &lt.name)))
    });
    if !known {
        return Vec::new();
    }
    let protocols = objc_protocols(db);
    let mut out = if protocols.is_empty() {
        vec![format!("// @interface {}", spec.class)]
    } else {
        vec![format!(
            "// @interface {} <{}>",
            spec.class,
            protocols.join(", ")
        )]
    };
    if let Some(lt) = db.local_types.iter().find(|lt| lt.name == spec.class)
        && !lt.fields.is_empty()
    {
        let fields: Vec<String> = lt
            .fields
            .iter()
            .map(|(ty, name, off)| format!("{ty} {name}; // +{off:#X}"))
            .collect();
        out.push(format!("// {{ {} }}", fields.join(" ")));
    }
    for p in &protocols {
        if word_in_name(&func.name, p) {
            out.push(format!("// @protocol {p}"));
        }
    }
    out
}

fn objc_protocols(db: &Database) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for msg in &db.load_messages {
        if let Some(rest) = msg.strip_prefix("[ObjC] ")
            && let Some((_, list)) = rest.split_once("protocol(s) referenced: ")
        {
            for p in list.split(", ") {
                if is_ident(p) && !out.iter().any(|x| x == p) {
                    out.push(p.to_string());
                }
            }
        }
    }
    out
}

fn word_in_name(name: &str, word: &str) -> bool {
    let bytes = name.as_bytes();
    let wb = word.as_bytes();
    (0..=bytes.len().saturating_sub(wb.len())).any(|start| {
        &bytes[start..start + wb.len()] == wb
            && (start == 0 || !is_ident_char(bytes[start - 1]))
            && (start + wb.len() == bytes.len() || !is_ident_char(bytes[start + wb.len()]))
    })
}
