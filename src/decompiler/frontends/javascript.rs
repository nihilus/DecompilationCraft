//! JavaScript frontend for WebAssembly, with a JS flavour over canonical lines.
//!
//! Real wasm bodies (`db.isa` `wasm`/`webassembly`, `db.format` `wasm`, or
//! non-empty instructions using wasm mnemonics) decompile through the
//! stack simulation in `crate::decompilers::webasm` and are then restyled
//! into JavaScript. Synthetic/native functions have no wasm operands, so
//! they take the shared `canonical_lines` path (like `java`/`csharp`/`basic`);
//! this keeps the backend non-empty on every database.
//!
//! Mapping rules over the C-like lines:
//!
//! * Header `func name(i32, i32) -> i32` / `int name(int a0, ...)` ->
//!   `function name(a0, a1) {`; `void` return types disappear. Params come
//!   from the prototype (typed loader params become `a0`, `a1`, ... matching
//!   the wasm body); unnamed C params fall back to `aN` or `debug_locals`.
//! * Typed C declarations (`i32 V_2;`, `unsigned int i;`, `char buf[16];`)
//!   -> `let v2;`, `let i;`, `let buf = new Array(16);`, with `const` kept
//!   when initialised. `V_<n>` locals are renamed to `v<n>` consistently.
//! * C pointer loads/stores `*(i32*)(a0 + 16)` / `*(i32*)(a0 + 4) = a1;`
//!   -> `load_i32(a0 + 16)` / `store_i32(a0 + 4, a1);` helper calls over
//!   linear memory (`load_ptr`/`store_ptr` for non-numeric pointer types).
//!   The helpers, and `ctz32`/`popcnt32`/`clz64`/`rotl_i32`/`fmin`-style
//!   runtime shims, are not emitted by this frontend; they model wasm
//!   semantics that JS does not express directly.
//! * `clz32(x)`, `fabsf(x)`, `ceil(x)`, `floor(x)`, `trunc(x)`, `rint(x)`,
//!   `sqrt(x)`, `fmin(a, b)`, `fmax(a, b)` -> `Math.clz32`, `Math.abs`,
//!   `Math.ceil`, `Math.floor`, `Math.trunc`, `Math.round`, `Math.sqrt`,
//!   `Math.min`, `Math.max`. 64-bit bit-count and rotate helpers stay calls.
//! * `==`/`!=` -> `===`/`!==`, `NULL` -> `null`, C casts are dropped, `&x`
//!   (address-of) becomes `x`, `p->f` becomes `p.f`. `/* ... */` and
//!   `// ...` comments, `if`/`for`/`while`/`do`/`switch` and `return` are
//!   preserved; statement terminators are added where missing.
//! * `goto L0;` -> `// jump to L0`, `if (c) goto L0;` -> `// jump to L0 if (c)`,
//!   and `L0:` / `LABEL_n:` labels -> `// L0:`. Wasm branches target block
//!   ends and loop headers that the C-like emission does not reconstruct as
//!   labelled JS statements, so they stay honest comments rather than a
//!   fabricated labelled `break`. C-only lines (preprocessor, `sizeof`,
//!   `typedef`, struct/union/enum, unhandled pointer deref) are passed
//!   through as `// C-only: ...` comments.

use crate::decompilers::canonical_lines;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = if has_wasm_instructions(db, func) {
        crate::decompilers::webasm::decompile_webasm(db, func)
    } else {
        canonical_lines(db, func)
    };
    javascript_style(lines, func)
}

/// True for real wasm bodies; also accepts hand-built instruction vectors
/// whose mnemonics are wasm sweep output, even when `db.isa` was not set.
fn has_wasm_instructions(db: &Database, func: &Function) -> bool {
    if matches!(db.isa.as_str(), "wasm" | "webassembly") || db.format == "wasm" {
        return true;
    }
    func.instructions
        .iter()
        .any(|i| is_wasm_mnemonic(&i.mnemonic))
}

fn is_wasm_mnemonic(m: &str) -> bool {
    if let Some((prefix, _)) = m.split_once('.')
        && matches!(
            prefix,
            "i32"
                | "i64"
                | "f32"
                | "f64"
                | "local"
                | "global"
                | "memory"
                | "table"
                | "ref"
                | "data"
                | "elem"
        )
    {
        return true;
    }
    matches!(
        m,
        "unreachable"
            | "nop"
            | "block"
            | "loop"
            | "else"
            | "br"
            | "br_if"
            | "br_table"
            | "return_call"
            | "call_indirect"
            | "return_call_indirect"
            | "select"
            | "drop"
    )
}

fn javascript_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let (first, rest) = match lines.split_first() {
        Some(pair) => pair,
        None => {
            return vec![
                PseudoLine::new(
                    0,
                    format!("function {}() {{", js_ident(&func.name)),
                    Some(func.addr),
                ),
                PseudoLine::new(0, "}", Some(func.end)),
            ];
        }
    };
    let header = js_header(first, func);
    let func_name = function_name(&header.text);
    let mut out = Vec::with_capacity(rest.len() + 2);
    out.push(header);
    let mut skip_open = true;
    for line in rest {
        if skip_open && !line.text.trim().is_empty() {
            skip_open = false;
            if line.text.trim() == "{" {
                continue;
            }
        }
        out.push(restyle_line(line, &func_name));
    }
    if out.len() == 1 || !out.iter().any(|l| l.text.trim() == "}") {
        out.push(PseudoLine::new(0, "}".to_string(), Some(func.end)));
    }
    out
}

/// Replace the first (prototype) line with a JS function header.
fn js_header(first: &PseudoLine, func: &Function) -> PseudoLine {
    let text = first.text.trim();
    if let Some(body) = text.strip_prefix("function ")
        && body.contains('(')
    {
        return PseudoLine::new(first.indent, text.to_string(), first.addr);
    }
    let (name, params) = if let Some(loader) = parse_wasm_header(text) {
        loader
    } else {
        parse_c_header(text, func)
    };
    PseudoLine::new(
        first.indent,
        format!("function {name}({}) {{", params.join(", ")),
        first.addr,
    )
}

/// Loader prototype: `func name(t1, t2) -> r` / `func name()`.
fn parse_wasm_header(text: &str) -> Option<(String, Vec<String>)> {
    let rest = text.strip_prefix("func ")?.trim_start();
    let open = rest.find('(')?;
    let close = rest[open + 1..].find(')')? + open + 1;
    let name = rest[..open].trim();
    if name.is_empty() {
        return None;
    }
    let count = rest[open + 1..close]
        .split(',')
        .filter(|p| !p.trim().is_empty())
        .count();
    let params = (0..count).map(|i| format!("a{i}")).collect();
    Some((js_ident(name), params))
}

/// C-like prototype: `[ret] [conv] name(type name, ...)`, or a bare name.
fn parse_c_header(text: &str, func: &Function) -> (String, Vec<String>) {
    let (open, close) = match (text.find('('), text.rfind(')')) {
        (Some(o), Some(c)) if c > o => (o, c),
        _ => return (js_ident(&func.name), Vec::new()),
    };
    let name = text[..open]
        .split_whitespace()
        .rev()
        .find(|w| is_ident_word(w))
        .unwrap_or(&func.name);
    let inner = text[open + 1..close].trim();
    let parts = split_top_level_commas(inner);
    let mut params = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let p = part.trim();
        if p.is_empty() || (i == 0 && p == "void") {
            continue;
        }
        let named = p
            .split_whitespace()
            .last()
            .map(|w| w.trim_matches('*').trim_matches('['))
            .filter(|w| is_ident_word(w))
            .map(js_ident);
        let param = named.unwrap_or_else(|| {
            func.debug_locals
                .get(i)
                .map(|n| js_ident(n))
                .unwrap_or_else(|| format!("a{i}"))
        });
        params.push(unique_param(param, i, &params));
    }
    (js_ident(name), params)
}

fn split_top_level_commas(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(text[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(text[start..].to_string());
    out
}

fn unique_param(name: String, idx: usize, used: &[String]) -> String {
    if !used.contains(&name) {
        return name;
    }
    format!("{name}_{idx}")
}

fn is_ident_word(word: &str) -> bool {
    let mut chars = word.chars();
    let first = chars.next().unwrap_or('\0');
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn js_ident(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '$' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        return "func".into();
    }
    if cleaned.as_bytes()[0].is_ascii_digit() {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

fn function_name(header: &str) -> String {
    match (header.find('('), header.strip_prefix("function ")) {
        (Some(open), Some(rest)) if open >= header.len() - rest.len() => rest
            [..open - (header.len() - rest.len())]
            .trim()
            .to_string(),
        _ => String::new(),
    }
}

fn restyle_line(line: &PseudoLine, func_name: &str) -> PseudoLine {
    let text = line.text.trim();
    if text.is_empty() {
        return PseudoLine::new(line.indent, String::new(), line.addr);
    }
    if is_whole_comment(text) {
        return PseudoLine::new(line.indent, text.to_string(), line.addr);
    }
    let (code, tail) = split_tail(text);
    let with_tail = |body: String| {
        if tail.is_empty() {
            body
        } else {
            format!("{body} {tail}")
        }
    };
    if let Some(out) = restyle_case_or_label(&code) {
        return PseudoLine::new(line.indent, with_tail(out), line.addr);
    }
    if let Some(out) = restyle_goto(&code) {
        return PseudoLine::new(line.indent, with_tail(out), line.addr);
    }
    if is_block_line(&code) {
        return PseudoLine::new(line.indent, text.to_string(), line.addr);
    }
    if let Some(decl) = parse_array_declaration(&code).or_else(|| parse_declaration(&code)) {
        return PseudoLine::new(line.indent, with_tail(decl), line.addr);
    }
    let assign_prefix = if func_name.is_empty() {
        String::new()
    } else {
        format!("{func_name} =")
    };
    if let Some(rhs) = code.strip_prefix(&assign_prefix) {
        let rhs = rhs.trim().trim_end_matches(';').trim();
        if !rhs.is_empty() {
            return PseudoLine::new(
                line.indent,
                with_tail(format!("return {};", restyle_with_comments(rhs))),
                line.addr,
            );
        }
    }
    let plain = restyle_expr_plain(&code);
    if code.starts_with('#') || is_c_only(&plain) {
        return PseudoLine::new(line.indent, format!("// C-only: {text}"), line.addr);
    }
    let body = restyle_with_comments(&plain);
    let body = if needs_semicolon(&body) {
        format!("{body};")
    } else {
        body
    };
    PseudoLine::new(line.indent, with_tail(body), line.addr)
}

fn is_block_line(code: &str) -> bool {
    if matches!(code, "{" | "}" | "} else {" | "do" | "else") {
        return true;
    }
    if code.starts_with("} else ") || code.starts_with("} while ") {
        return true;
    }
    code.starts_with("if (")
        || code.starts_with("while (")
        || code.starts_with("for (")
        || code.starts_with("switch (")
}

fn restyle_case_or_label(code: &str) -> Option<String> {
    if let Some(rest) = code.strip_prefix("case ")
        && let Some((head, tail)) = rest.split_once(':')
    {
        let head = format!("case {}:", restyle_expr(head));
        return Some(match restyle_goto(tail.trim()) {
            Some(jump) => format!("{head} {jump}"),
            None => head,
        });
    }
    if code == "default:" {
        return Some("default:".into());
    }
    if let Some(prefix) = code.strip_prefix("default:") {
        return Some(match restyle_goto(prefix.trim()) {
            Some(jump) => format!("default: {jump}"),
            None => "default:".into(),
        });
    }
    if code.ends_with(':')
        && !code.contains(char::is_whitespace)
        && !code.contains('(')
        && !code.contains(')')
        && code.len() > 1
    {
        return Some(format!("// {code}"));
    }
    None
}

fn restyle_goto(code: &str) -> Option<String> {
    let trimmed = code.trim();
    if let Some(rest) = trimmed.strip_prefix("goto ") {
        let label = rest.trim().trim_end_matches(';').trim();
        if !label.is_empty() {
            return Some(format!("// jump to {label}"));
        }
    }
    // `if (...) goto L0;` from wasm `br_if`: no structured JS mapping.
    if trimmed.starts_with("if (")
        && let Some(close) = balanced_paren_end(trimmed, 3)
        && let Some(rest) = trimmed[close + 1..].trim_start().strip_prefix("goto ")
    {
        let label = rest.trim().trim_end_matches(';').trim();
        let cond = restyle_expr(&trimmed[4..close]);
        if !label.is_empty() {
            return Some(format!("// jump to {label} if ({cond})"));
        }
    }
    None
}

/// Byte index just after the `)` closing the `(` at `open`.
fn balanced_paren_end(text: &str, open: usize) -> Option<usize> {
    if text.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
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

/// Position and end of the first `//` or `/*` outside string/char literals.
fn first_comment(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == b'"' || c == b'\'' {
            quote = Some(c);
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return Some((i, bytes.len()));
        } else if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let end = text[i + 2..]
                .find("*/")
                .map(|p| i + 2 + p + 2)
                .unwrap_or(bytes.len());
            return Some((i, end));
        }
        i += 1;
    }
    None
}

fn split_tail(text: &str) -> (&str, &str) {
    match first_comment(text) {
        Some((start, _)) => (text[..start].trim_end(), text[start..].trim_start()),
        None => (text.trim_end(), ""),
    }
}

fn is_whole_comment(text: &str) -> bool {
    let (code, tail) = split_tail(text);
    if !code.is_empty() {
        return false;
    }
    if tail.starts_with("//") {
        return true;
    }
    if let Some((_, end)) = first_comment(tail) {
        return tail[end..].trim().is_empty();
    }
    false
}

/// Restyle code, preserving inline `/* ... */` and `// ...` verbatim.
fn restyle_with_comments(code: &str) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < code.len() {
        match first_comment(&code[pos..]) {
            Some((start, end)) => {
                let chunk = &code[pos..pos + start];
                if !chunk.trim().is_empty() {
                    out.push_str(&restyle_expr(chunk));
                }
                out.push_str(&code[pos + start..pos + end]);
                pos += end;
            }
            None => {
                if !code[pos..].trim().is_empty() {
                    out.push_str(&restyle_expr(&code[pos..]));
                }
                break;
            }
        }
    }
    out.trim().to_string()
}

const C_TYPES: &[&str] = &[
    "i32",
    "i64",
    "f32",
    "f64",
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
    "__int8_t",
    "__int64_t",
    "_BYTE",
    "_WORD",
    "_DWORD",
    "_QWORD",
    "_OWORD",
    "size_t",
    "ssize_t",
    "wchar_t",
    "const",
    "static",
    "volatile",
    "restrict",
    "extern",
    "inline",
    "struct",
    "union",
    "enum",
    "typedef",
    "__fastcall",
    "__cdecl",
    "__stdcall",
    "__thiscall",
    "__noreturn",
];

fn is_type_word(word: &str) -> bool {
    C_TYPES.contains(&word)
}

/// `<type words> <name>[ [N] | = expr ];` -> `let`/`const` declaration.
fn parse_declaration(code: &str) -> Option<String> {
    let body = code.trim().strip_suffix(';')?.trim();
    if body.is_empty() || body.contains('(') {
        return None;
    }
    let (lhs, init) = match body.split_once('=') {
        Some((l, r)) => (l.trim(), Some(r.trim())),
        None => (body, None),
    };
    let tokens: Vec<&str> = lhs.split_whitespace().collect();
    let name_pos = tokens
        .iter()
        .position(|t| !is_type_word(t) && !t.starts_with('*'))?;
    if name_pos == 0 || tokens[name_pos..].len() != 1 {
        return None;
    }
    let name = tokens[name_pos].trim_matches('*');
    if !is_ident_word(name) {
        return None;
    }
    let is_const = tokens[..name_pos].contains(&"const") && init.is_some();
    let keyword = if is_const { "const" } else { "let" };
    let name = js_ident(&rename_var(name));
    match init {
        Some(expr) if expr.is_empty() => None,
        Some(expr) => Some(format!(
            "{keyword} {name} = {};",
            restyle_with_comments(expr)
        )),
        None => Some(format!("{keyword} {name};")),
    }
}

/// Fixed-size C arrays (`char buf[16];`) -> `let buf = new Array(16);`.
fn parse_array_declaration(code: &str) -> Option<String> {
    let body = code.trim().strip_suffix(';')?.trim();
    let (head, size) = body.rsplit_once('[')?;
    let size = size.strip_suffix(']')?.trim();
    if size.is_empty()
        || !size
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_hexdigit())
    {
        return None;
    }
    let tokens: Vec<&str> = head.split_whitespace().collect();
    let name = *tokens.last()?;
    let name = name.trim_matches('*');
    if tokens.len() < 2
        || !tokens[..tokens.len() - 1]
            .iter()
            .all(|t| is_type_word(t) || t.starts_with('*'))
    {
        return None;
    }
    if !is_ident_word(name) {
        return None;
    }
    Some(format!(
        "let {} = new Array({size});",
        js_ident(&rename_var(name))
    ))
}

fn is_c_only(code: &str) -> bool {
    let trimmed = code.trim();
    if trimmed.starts_with('#') {
        return true;
    }
    let tokens = tokenize(trimmed);
    let words: Vec<&str> = tokens
        .iter()
        .filter(|t| t.is_ident_like())
        .map(|t| t.text.as_str())
        .collect();
    if words.iter().any(|w| {
        matches!(
            *w,
            "sizeof"
                | "typedef"
                | "struct"
                | "union"
                | "enum"
                | "extern"
                | "volatile"
                | "restrict"
                | "inline"
                | "__asm"
                | "_asm"
                | "__declspec"
        )
    }) {
        return true;
    }
    // An unhandled unary `*` is a C pointer dereference.
    let toks = tokenize(trimmed);
    let mut prev: Option<&str> = None;
    for tok in &toks {
        if tok.kind == TokKind::Space {
            continue;
        }
        if tok.kind == TokKind::Punct && tok.text == "*" {
            if matches!(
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
            ) {
                return true;
            }
        }
        prev = Some(tok.text.as_str());
    }
    false
}

fn needs_semicolon(code: &str) -> bool {
    let t = code.trim();
    if t.is_empty()
        || t.ends_with(';')
        || t.ends_with('{')
        || t.ends_with('}')
        || t.ends_with(':')
        || t.starts_with("if (")
        || t.starts_with("while (")
        || t.starts_with("for (")
        || t.starts_with("switch (")
        || t == "else"
        || t == "do"
    {
        return false;
    }
    true
}

/// Restyle a single expression / statement fragment.
fn restyle_expr(code: &str) -> String {
    restyle_tokens(&restyle_expr_plain(code))
}

fn restyle_expr_plain(code: &str) -> String {
    let code = replace_pointer_store(code);
    let code = replace_pointer_loads(&code);
    replace_casts(&code)
}

fn restyle_tokens(code: &str) -> String {
    let toks = tokenize(code);
    let mut out = String::with_capacity(code.len());
    let mut prev_code: Option<String> = None;
    let mut after_goto = false;
    let mut pending_space = false;
    for tok in &toks {
        if tok.kind == TokKind::Space {
            pending_space = true;
            continue;
        }
        let styled = match tok.kind {
            TokKind::Type => None,
            TokKind::Keyword => match tok.text.as_str() {
                "const" | "return" | "if" | "else" | "while" | "for" | "do" | "switch" | "case"
                | "default" | "break" | "continue" | "goto" => Some((tok.text.clone(), tok.kind)),
                _ => None,
            },
            TokKind::Ident | TokKind::Call => {
                let is_call = tok.kind == TokKind::Call;
                Some((js_builtin(&rename_var(&tok.text), is_call), tok.kind))
            }
            TokKind::Punct => {
                let text = match tok.text.as_str() {
                    "==" => "===".into(),
                    "!=" => "!==".into(),
                    "->" => ".".into(),
                    "&" if is_unary_prefix(prev_code.as_deref(), after_goto) => String::new(),
                    _ => tok.text.clone(),
                };
                if text.is_empty() {
                    None
                } else {
                    Some((text, tok.kind))
                }
            }
            _ => Some((tok.text.clone(), tok.kind)),
        };
        let Some((text, kind)) = styled else {
            pending_space = false;
            continue;
        };
        if pending_space && !out.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
        pending_space = false;
        after_goto = kind == TokKind::Keyword && text == "goto";
        prev_code = Some(text.clone());
        out.push_str(&text);
    }
    out
}

fn is_unary_prefix(prev: Option<&str>, after_goto: bool) -> bool {
    after_goto
        || matches!(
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

fn rename_var(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('V') {
        let rest = rest.strip_prefix('_').unwrap_or(rest);
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("v{rest}");
        }
    }
    if name == "NULL" {
        return "null".into();
    }
    name.to_string()
}

fn js_builtin(name: &str, is_call: bool) -> String {
    if !is_call {
        return name.to_string();
    }
    match name {
        "clz32" => "Math.clz32".into(),
        "fabsf" | "fabs" => "Math.abs".into(),
        "ceilf" | "ceil" => "Math.ceil".into(),
        "floorf" | "floor" => "Math.floor".into(),
        "truncf" | "trunc" => "Math.trunc".into(),
        "rintf" | "rint" => "Math.round".into(),
        "sqrtf" | "sqrt" => "Math.sqrt".into(),
        "fmin" => "Math.min".into(),
        "fmax" => "Math.max".into(),
        _ => name.to_string(),
    }
}

/// `*(<type>*)(<addr>)` -> `load_<type>(<addr>)`.
fn replace_pointer_loads(code: &str) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < code.len() {
        match find_pointer_deref(&code[pos..]) {
            Some((ty, deref_start, arg_start, arg_end)) => {
                out.push_str(&code[pos..pos + deref_start]);
                let arg = unwrap_parens(&code[pos + arg_start..pos + arg_end]);
                out.push_str(&format!("load_{ty}({arg})"));
                pos += arg_end;
            }
            None => {
                out.push_str(&code[pos..]);
                break;
            }
        }
    }
    out
}

fn unwrap_parens(text: &str) -> &str {
    text.strip_prefix('(')
        .and_then(|t| t.strip_suffix(')'))
        .unwrap_or(text)
}

/// Locate `*(<type>*)<arg>`; return `(type, deref_start, arg_start, arg_end)`
/// as byte offsets into the slice.
fn find_pointer_deref(s: &str) -> Option<(String, usize, usize, usize)> {
    let bytes = s.as_bytes();
    let star = bytes.iter().position(|&c| c == b'*')?;
    if star > 0 && (bytes[star - 1].is_ascii_alphanumeric() || bytes[star - 1] == b'_') {
        return None;
    }
    let mut i = star + 1;
    while bytes.get(i) == Some(&b' ') {
        i += 1;
    }
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let close = balanced_paren_end(s, i)?;
    let ty_text = s[i + 1..close].trim();
    let words: Vec<&str> = ty_text.split_whitespace().collect();
    if words.is_empty() || !words.iter().any(|w| w.contains('*')) {
        return None;
    }
    let base = words
        .iter()
        .rev()
        .map(|w| w.trim_matches('*'))
        .find(|w| !w.is_empty() && is_type_word(w))?;
    let ty = if matches!(base, "i32" | "i64" | "f32" | "f64") {
        base.to_string()
    } else {
        "ptr".into()
    };
    let mut j = close + 1;
    while bytes.get(j) == Some(&b' ') {
        j += 1;
    }
    let arg_end = if bytes.get(j) == Some(&b'(') {
        balanced_paren_end(s, j)? + 1
    } else if bytes
        .get(j)
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_' || *c == b'$')
    {
        let mut k = j;
        while bytes
            .get(k)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
        {
            k += 1;
        }
        k
    } else {
        return None;
    };
    Some((ty, star, j, arg_end))
}

/// `*(<type>*)(<addr>) = <value>` -> `store_<type>(<addr>, <value>)`.
fn replace_pointer_store(code: &str) -> String {
    let Some((ty, _, addr_start, addr_end)) = find_pointer_deref(code) else {
        return code.to_string();
    };
    let rest = code[addr_end..].trim_start();
    let Some(rhs) = rest.strip_prefix('=') else {
        return code.to_string();
    };
    let addr = unwrap_parens(&code[addr_start..addr_end]);
    let value = replace_pointer_loads(rhs.trim().trim_end_matches(';').trim());
    format!("store_{ty}({addr}, {value})")
}

/// Drop a leading C cast (`(i32)(x)`, `(char *)p`) when its parenthesised
/// contents are just a type (plus `*` qualifiers).
fn replace_casts(code: &str) -> String {
    let mut out = code.to_string();
    for _ in 0..8 {
        let Some((start, end)) = find_cast(&out) else {
            break;
        };
        let Some(close) = balanced_paren_end(&out, start) else {
            break;
        };
        let expr = out[close + 1..].trim_start();
        let replacement = if expr.starts_with('(') {
            match balanced_paren_end(expr, 0) {
                Some(expr_end) => expr[..expr_end].to_string(),
                None => break,
            }
        } else {
            let ident_len = expr
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
                .count();
            if ident_len == 0 {
                break;
            }
            expr[..ident_len].to_string()
        };
        out.replace_range(start..end, &replacement);
    }
    out
}

/// Find `(<type>[ *]*)`, returning the cast span and the end of the value.
fn find_cast(code: &str) -> Option<(usize, usize)> {
    for (start, c) in code.char_indices() {
        if c != '(' {
            continue;
        }
        let close = balanced_paren_end(code, start)?;
        let inner = code[start + 1..close].trim();
        let words: Vec<&str> = inner.split_whitespace().collect();
        if words.is_empty()
            || !words
                .iter()
                .all(|w| is_type_word(w) || w.chars().all(|c| c == '*'))
        {
            continue;
        }
        let rest = code[close + 1..].trim_start();
        let value_start = code.len() - rest.len();
        let end = if rest.starts_with('(') {
            match balanced_paren_end(rest, 0) {
                Some(e) => value_start + e,
                None => continue,
            }
        } else {
            let n = rest
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
                .count();
            if n == 0 {
                continue;
            }
            value_start + n
        };
        return Some((start, end));
    }
    None
}
