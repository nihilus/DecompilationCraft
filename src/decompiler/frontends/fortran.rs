//! Fortran 90/95 frontend: Fortran-shaped rendering over the shared
//! Hex-Rays-style lines (`crate::decompilers::canonical_lines`).
//!
//! Output styler, not a Fortran object-format or IL loader: x86-64/i386
//! bodies come from the pattern lifter and other ISAs from the generic
//! IR, then canonical C-like lines are restyled.
//!
//! Mapping rules (Fortran 90/95 flavour):
//!
//! * Header: `<type> function name(a1, a2)` for non-void prototypes,
//!   `subroutine name(a1, a2)` for void; closed by `end function name` /
//!   `end subroutine name`. Dummy-argument and local declarations use
//!   `integer :: v1`, `real :: v2`, `double precision :: v3`,
//!   `logical :: v4`, `character :: v5` (arrays as `name(dim)`).
//! * C `==`/`!=`/`<`/`<=`/`>`/`>=` map to Fortran dotted relational
//!   operators `.eq.`/`.ne.`/`.lt.`/`.le.`/`.gt.`/`.ge.`, and
//!   `&&`/`||`/`!` (plus binary `&`/`|`) to `.and.`/`.or.`/`.not.`.
//!   `true`/`false` become `.true.`/`.false.`. Assignment stays `=`.
//! * Control: `if (c) then` / `else if (c) then` / `else` / `end if`;
//!   `do while (c)` / `do i = start, end` / `end do`. A bottom-tested
//!   `do { ... } while (c);` becomes `do` ... `if (.not. (c)) exit` /
//!   `end do`, keeping its post-test semantics. `break`/`continue` ->
//!   `exit`/`cycle`, `goto` -> `go to`.
//! * `return expr;` in a function assigns to the function name and then
//!   emits `return`; bare `return` stays `return`. Whole-statement calls
//!   become `call sub(args)`. `a->field`/`a.field` become `a%field`.
//! * `//` and `/* */` comments become `! ...`. No C semicolons or braces;
//!   unrecognised lines pass through with their tokens intact.

use super::join_tokens;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, Token, code_and_comment, tokenize};

macro_rules! emit {
    ($o:expr, $l:expr, $t:expr) => {
        $o.push(PseudoLine::new($l.indent, $t, $l.addr))
    };
}

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    fortran_style(crate::decompilers::canonical_lines(db, func), func)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    Function,
    If,
    Do,
    Other,
}

#[derive(Clone)]
struct Frame {
    kind: Block,
    indent: u8,
    braced: bool,
    step: Option<String>,
}

struct Proto {
    name: String,
    ret_type: String,
    is_function: bool,
    params: Vec<(String, String, bool)>,
}

struct Ctx<'a> {
    fname: &'a str,
    name: &'a str,
}

fn is_conv(s: &str) -> bool {
    matches!(
        s,
        "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" | "__noreturn"
    )
}

fn fortran_type(words: &[String], ptr: bool) -> String {
    let mut last: Option<&str> = None;
    for w in words {
        let w = w.as_str();
        if !is_conv(w)
            && !matches!(
                w,
                "const" | "volatile" | "restrict" | "static" | "struct" | "union" | "enum"
            )
        {
            last = Some(w);
        }
    }
    if words.iter().any(|w| w == "complex" || w == "_Complex") {
        return "complex".into();
    }
    if words.iter().any(|w| w == "double") {
        return "double precision".into();
    }
    if words.iter().any(|w| w == "float") {
        return "real".into();
    }
    if words.iter().any(|w| w == "bool" || w == "_Bool") {
        return "logical".into();
    }
    if ptr && last == Some("void") {
        return "integer".into();
    }
    match last {
        Some("char" | "wchar_t") => "character".into(),
        Some("void") => String::new(),
        Some(
            "__int8" | "__int16" | "__int32" | "__int64" | "__int128" | "_BYTE" | "_WORD"
            | "_DWORD" | "_QWORD" | "_OWORD" | "short" | "int" | "long" | "size_t" | "ssize_t"
            | "unsigned" | "signed",
        )
        | None
            if ptr =>
        {
            "integer".into()
        }
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

/// Consume a C type at `i`, returning its Fortran name and next index.
fn read_type(toks: &[Token], i: usize) -> Option<(String, usize)> {
    let mut words: Vec<String> = Vec::new();
    let mut ptr = false;
    let mut j = i;
    while let Some(tok) = toks.get(j) {
        match tok.kind {
            TokKind::Type => words.push(tok.text.clone()),
            TokKind::Punct if tok.text == "*" || tok.text == "&" => ptr = true,
            _ => break,
        }
        j += 1;
    }
    if words.is_empty() && !ptr {
        return None;
    }
    Some((fortran_type(&words, ptr), j))
}

fn fortran_name(func_name: &str) -> String {
    let demangled = crate::symbols::demangle::demangle(func_name);
    let base = demangled.split('(').next().unwrap_or(&demangled).trim();
    let last = base
        .rsplit("::")
        .next()
        .unwrap_or(base)
        .rsplit('.')
        .next()
        .unwrap_or(base);
    let mut s: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    s = s.trim_start_matches('_').to_string();
    if s.is_empty() {
        s = "sub".into();
    } else if s.starts_with(|c: char| c.is_ascii_digit()) {
        s = format!("sub_{s}");
    }
    if matches!(
        s.as_str(),
        "if" | "else"
            | "elseif"
            | "endif"
            | "do"
            | "enddo"
            | "while"
            | "return"
            | "subroutine"
            | "function"
            | "integer"
            | "real"
            | "logical"
            | "character"
            | "complex"
            | "call"
            | "then"
            | "end"
            | "goto"
            | "continue"
            | "exit"
            | "cycle"
    ) {
        s.push('_');
    }
    s
}

fn split_comment(text: &str) -> (String, Option<String>) {
    let (code, comment) = code_and_comment(text);
    let body = comment.map(|c| {
        let b = c.trim().strip_prefix("//").unwrap_or(c.trim());
        let b = b.strip_prefix("/*").unwrap_or(b);
        b.strip_suffix("*/").unwrap_or(b).trim().to_string()
    });
    (code, body.filter(|b| !b.is_empty()))
}

fn comment_suffix(body: &Option<String>) -> String {
    match body {
        Some(b) if !b.is_empty() => format!(" ! {b}"),
        _ => String::new(),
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
    if !matches!(rest.chars().next(), Some(' ' | '\t' | '(')) {
        return None;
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

fn parse_close_while(code: &str) -> Option<String> {
    let rest = code
        .strip_prefix('}')?
        .trim_start()
        .strip_prefix("while")?
        .trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let close = matching_paren(rest, 0)?;
    if matches!(rest[close + 1..].trim(), "" | ";") {
        Some(rest[1..close].trim().to_string())
    } else {
        None
    }
}

/// Index of `op` at depth zero, skipping string/char literals and
/// comparison operators when `op == "="`.
fn find_top_op(s: &str, op: &str) -> Option<usize> {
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
            _ => {}
        }
        if depth == 0 && s[i..].starts_with(op) {
            let prev = if idx > 0 {
                Some(chars[idx - 1].1)
            } else {
                None
            };
            let next = chars.get(idx + op.chars().count()).map(|x| x.1);
            let bad = op == "="
                && (next == Some('=')
                    || matches!(
                        prev,
                        Some('<' | '>' | '!' | '=' | '+' | '-' | '*' | '/' | '%' | '&' | '|')
                    ));
            if !bad {
                return Some(i);
            }
        }
    }
    None
}

fn return_value(code: &str) -> Option<String> {
    let s = code.trim();
    let rest = s.strip_prefix("return")?;
    if !matches!(rest.chars().next(), Some(c) if c.is_whitespace() || c == ';' || c == ')')
        && !rest.is_empty()
    {
        return None;
    }
    Some(rest.trim().trim_end_matches(';').trim().to_string())
}

fn is_simple_var(v: &str) -> bool {
    !v.is_empty() && !v.chars().any(|c| c.is_whitespace()) && !v.contains(['(', ')', '[', ']'])
}

fn parse_params(text: &str) -> Vec<(String, String, bool)> {
    let toks = tokenize(text);
    let Some(open) = toks.iter().position(|t| t.text == "(") else {
        return Vec::new();
    };
    let mut chunks: Vec<Vec<Token>> = vec![Vec::new()];
    let mut depth = 0i32;
    for tok in &toks[open..] {
        match tok.text.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            "," if depth == 1 => {
                chunks.push(Vec::new());
                continue;
            }
            _ => {}
        }
        if depth >= 1 {
            chunks.last_mut().unwrap().push(tok.clone());
        }
    }
    let mut params = Vec::new();
    for (idx, chunk) in chunks.iter().enumerate() {
        let core: Vec<&Token> = chunk.iter().filter(|t| t.kind != TokKind::Space).collect();
        if core.is_empty()
            || (core.len() == 1 && core[0].text == "void")
            || core.iter().all(|t| t.text == ".")
        {
            continue;
        }
        let at = core
            .iter()
            .rposition(|t| matches!(t.kind, TokKind::Ident | TokKind::Call))
            .unwrap_or(core.len());
        let name = core
            .get(at)
            .map(|t| t.text.clone())
            .unwrap_or_else(|| format!("a{}", idx + 1));
        let start = usize::from(chunk.first().is_some_and(|t| t.text == "("));
        let (ty, _) = read_type(chunk, start).unwrap_or(("integer".into(), start));
        let ptr = chunk.iter().any(|t| t.text == "*" || t.text == "&");
        params.push((name, if ty.is_empty() { "integer".into() } else { ty }, ptr));
    }
    params
}

fn prototype_info(text: &str, func: &Function, has_valued_return: bool) -> Proto {
    let toks = tokenize(text);
    let mut name_idx = toks
        .iter()
        .position(|t| t.text == func.name && matches!(t.kind, TokKind::Call | TokKind::Ident));
    let mut raw_name = func.name.clone();
    if name_idx.is_none() {
        if let Some(paren) = toks.iter().position(|t| t.text == "(") {
            let mut j = paren;
            while j > 0 {
                j -= 1;
                if toks[j].kind != TokKind::Space {
                    raw_name = toks[j].text.clone();
                    name_idx = Some(j);
                    break;
                }
            }
        }
    }
    let end = name_idx.unwrap_or(0);
    let ret_ptr = toks[..end]
        .iter()
        .any(|t| t.kind == TokKind::Punct && (t.text == "*" || t.text == "&"));
    let ret_ty = read_type(&toks, 0)
        .filter(|(_, next)| *next <= end)
        .map(|(t, _)| t)
        .unwrap_or_default();
    let known = !ret_ty.is_empty() || toks[..end].iter().any(|t| t.kind == TokKind::Type);
    let is_function = if known {
        ret_ptr || (ret_ty != "void" && !ret_ty.is_empty())
    } else {
        has_valued_return
    };
    let ret_type = if is_function && (ret_ty.is_empty() || ret_ty == "void") {
        "integer".into()
    } else {
        ret_ty
    };
    Proto {
        name: fortran_name(&raw_name),
        ret_type,
        is_function,
        params: parse_params(text),
    }
}

fn fortran_prototype(info: &Proto) -> String {
    let args = if info.params.is_empty() {
        String::new()
    } else {
        format!(
            "({})",
            info.params
                .iter()
                .map(|(n, _, _)| n.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    if info.is_function {
        format!("{} function {}{}", info.ret_type, info.name, args)
    } else {
        format!("subroutine {}{}", info.name, args)
    }
}

fn end_text(kind: Block, name: &str, is_function: bool) -> Option<String> {
    Some(match kind {
        Block::Function if name.is_empty() => "end".into(),
        Block::Function if is_function => format!("end function {name}"),
        Block::Function => format!("end subroutine {name}"),
        Block::If => "end if".into(),
        Block::Do => "end do".into(),
        Block::Other => return None,
    })
}

impl Ctx<'_> {
    fn expr(&self, code: &str) -> String {
        let toks: Vec<Token> = tokenize(code)
            .into_iter()
            .filter(|t| !matches!(t.kind, TokKind::Space | TokKind::Comment))
            .collect();
        let mut parts: Vec<(String, TokKind)> = Vec::new();
        let mut i = 0usize;
        while i < toks.len() {
            let tok = &toks[i];
            let prev = parts.last().map(|p| p.0.as_str());
            let word = prev.is_some_and(|p| {
                p.chars()
                    .last()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            });
            let next = toks.get(i + 1).map(|t| t.text.as_str());
            match tok.kind {
                TokKind::Type => {
                    if let Some((mapped, n)) = read_type(&toks, i) {
                        if !mapped.is_empty() {
                            parts.push((mapped, TokKind::Type));
                        }
                        i = n;
                        continue;
                    }
                    i += 1;
                }
                TokKind::Keyword => {
                    if !matches!(
                        tok.text.as_str(),
                        "const" | "volatile" | "static" | "restrict" | "extern" | "inline"
                    ) {
                        parts.push((tok.text.clone(), tok.kind));
                    }
                    i += 1;
                }
                TokKind::Ident | TokKind::Call | TokKind::Label => {
                    let text = match tok.text.as_str() {
                        "true" => ".true.".into(),
                        "false" => ".false.".into(),
                        _ if tok.text == self.fname => self.name.to_string(),
                        _ => tok.text.clone(),
                    };
                    parts.push((text, tok.kind));
                    i += 1;
                }
                TokKind::Punct => {
                    // Scalar casts have no Fortran equivalent: `(int)x` -> `x`.
                    if tok.text == "("
                        && matches!(toks.get(i + 1).map(|t| t.kind), Some(TokKind::Type))
                    {
                        let mut depth = 0i32;
                        let mut close = None;
                        for (j, t) in toks.iter().enumerate().skip(i) {
                            match t.text.as_str() {
                                "(" => depth += 1,
                                ")" => {
                                    depth -= 1;
                                    if depth == 0 {
                                        close = Some(j);
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }
                        if let Some(c) = close
                            && toks[i + 1..c].iter().all(|t| {
                                matches!(t.kind, TokKind::Type)
                                    || matches!(t.text.as_str(), "*" | "&" | "const" | "struct")
                            })
                            && matches!(
                                toks.get(c + 1).map(|t| t.kind),
                                Some(
                                    TokKind::Ident
                                        | TokKind::Call
                                        | TokKind::Number
                                        | TokKind::StringLit
                                        | TokKind::CharLit
                                )
                            )
                        {
                            i = c + 1;
                            continue;
                        }
                    }
                    let unary = !word && !matches!(prev, Some(")" | "]"));
                    let mapped = match tok.text.as_str() {
                        "==" => Some(".eq."),
                        "!=" => Some(".ne."),
                        "<" => Some(".lt."),
                        "<=" => Some(".le."),
                        ">" => Some(".gt."),
                        ">=" => Some(".ge."),
                        "&&" => Some(".and."),
                        "||" => Some(".or."),
                        "!" => Some(".not."),
                        "&" | "|" if !unary => Some(if tok.text == "&" { ".and." } else { ".or." }),
                        "&" | "*" if unary => None,
                        "->" => Some("%"),
                        "." if (word || prev == Some(")"))
                            && next.is_some_and(|n| {
                                n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                            }) =>
                        {
                            Some("%")
                        }
                        _ => Some(tok.text.as_str()),
                    };
                    if let Some(m) = mapped {
                        let kind = if m.len() > 1 && m.starts_with('.') && m.ends_with('.') {
                            TokKind::Ident
                        } else if m == "%" {
                            TokKind::Punct
                        } else {
                            tok.kind
                        };
                        parts.push((m.into(), kind));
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

    fn stmt(&self, code: &str) -> String {
        let s = code.trim().trim_end_matches(';').trim();
        if s.is_empty() {
            return String::new();
        }
        if let Some(rest) = s.strip_prefix("goto ") {
            return format!("go to {}", self.expr(rest.trim()));
        }
        match s {
            "break" => return "exit".into(),
            "continue" => return "cycle".into(),
            _ => {}
        }
        for (pre, op) in [("++", "+"), ("--", "-")] {
            if let Some(v) = s
                .strip_prefix(pre)
                .map(str::trim)
                .filter(|v| is_simple_var(v))
            {
                return format!("{v} = {v} {op} 1");
            }
            if let Some(v) = s
                .strip_suffix(pre)
                .map(str::trim)
                .filter(|v| is_simple_var(v))
            {
                return format!("{v} = {v} {op} 1");
            }
        }
        for op in ["<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="] {
            if let Some(at) = find_top_op(s, op) {
                let lhs = self.expr(s[..at].trim());
                let rhs = self.expr(s[at + op.len()..].trim());
                if !lhs.is_empty() && !rhs.is_empty() {
                    let word = match op {
                        "&=" => ".and.",
                        "|=" => ".or.",
                        _ => op.trim_end_matches('='),
                    };
                    return format!("{lhs} = {lhs} {word} {rhs}");
                }
            }
        }
        if let Some(at) = find_top_op(s, "=") {
            let lhs = self.expr(s[..at].trim());
            let rhs = self.expr(s[at + 1..].trim());
            if !lhs.is_empty() && !rhs.is_empty() {
                return format!("{lhs} = {rhs}");
            }
        }
        let toks = tokenize(s);
        let core: Vec<&Token> = toks.iter().filter(|t| t.kind != TokKind::Space).collect();
        if core.len() >= 3 && core[0].kind == TokKind::Call && core[1].text == "(" {
            let mut depth = 0i32;
            let mut last = 0usize;
            for (idx, t) in core.iter().enumerate().skip(1) {
                match t.text.as_str() {
                    "(" => depth += 1,
                    ")" => {
                        depth -= 1;
                        if depth == 0 {
                            last = idx;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if depth == 0 && last == core.len() - 1 {
                return format!("call {}", self.expr(s));
            }
        }
        self.expr(s)
    }
}

fn declaration(code: &str, ctx: &Ctx<'_>) -> Option<Vec<String>> {
    let core: Vec<Token> = tokenize(code.trim())
        .into_iter()
        .filter(|t| !matches!(t.kind, TokKind::Space | TokKind::Comment))
        .collect();
    let (ty, mut i) = read_type(&core, 0)?;
    if ty.is_empty() || core.get(i)?.kind != TokKind::Ident {
        return None;
    }
    let name = core[i].text.clone();
    i += 1;
    let mut dims = Vec::new();
    while core.get(i).is_some_and(|t| t.text == "[") {
        let start = i;
        let mut depth = 0i32;
        while i < core.len() {
            match core[i].text.as_str() {
                "[" => depth += 1,
                "]" => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if depth != 0 {
            return None;
        }
        dims.push(
            core[start + 1..i - 1]
                .iter()
                .map(|t| t.text.as_str())
                .collect::<String>()
                .trim()
                .to_string(),
        );
    }
    let dims = if dims.is_empty() {
        String::new()
    } else {
        format!("({})", dims.join(", "))
    };
    let mut out = vec![format!("{ty} :: {name}{dims}")];
    if core.get(i).is_some_and(|t| t.text == "=") {
        let init: String = core[i + 1..]
            .iter()
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let init = init.trim_end_matches(';').trim();
        if !init.is_empty() {
            out.push(ctx.stmt(&format!("{name} = {init}")));
        }
    }
    if core.get(i).is_some_and(|t| t.text == ";") && i + 1 == core.len() {
        Some(out)
    } else {
        None
    }
}

fn parse_stride(s: &str) -> i32 {
    let t = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    let n = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i32>().ok()
    };
    n.unwrap_or(1).abs().max(1)
}

fn fortran_for(inner: &str) -> Option<String> {
    let parts: Vec<&str> = inner.split(';').map(str::trim).collect();
    if parts.len() != 3 {
        return None;
    }
    let at = find_top_op(parts[0], "=")?;
    let (var, start) = (parts[0][..at].trim(), parts[0][at + 1..].trim());
    if !is_simple_var(var) || start.is_empty() {
        return None;
    }
    let (op, lhs, bound) = ["<=", ">=", "==", "!=", "<", ">"].iter().find_map(|c| {
        parts[1]
            .find(c)
            .map(|at| (*c, parts[1][..at].trim(), parts[1][at + c.len()..].trim()))
    })?;
    let (var, bound, op) = if lhs == var {
        (lhs, bound, op)
    } else if bound == var {
        (
            bound,
            lhs,
            match op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                other => other,
            },
        )
    } else {
        return None;
    };
    let step = parts[2];
    let (dir, stride) = if step.starts_with("--") || step.ends_with("--") {
        (-1, 1)
    } else if let Some(at) = find_top_op(step, "+=") {
        (1, parse_stride(&step[at + 2..]))
    } else if let Some(at) = find_top_op(step, "-=") {
        (-1, parse_stride(&step[at + 2..]))
    } else {
        (1, 1)
    };
    let (limit, stride) = match (dir, op) {
        (1, "<" | "!=") => (format!("{bound} - 1"), stride),
        (1, "<=" | "==") => (bound.to_string(), stride),
        (-1, ">" | "!=") => (format!("{bound} + 1"), -stride),
        (-1, ">=" | "==") => (bound.to_string(), -stride),
        _ => return None,
    };
    Some(if stride == 1 {
        format!("do {var} = {start}, {limit}")
    } else {
        format!("do {var} = {start}, {limit}, {stride}")
    })
}

fn close_brace_less(
    stack: &mut Vec<Frame>,
    indent: u8,
    out: &mut Vec<PseudoLine>,
    addr: Option<u64>,
    info: &Proto,
    name: &str,
) {
    while stack
        .last()
        .is_some_and(|f| !f.braced && f.kind != Block::Function && f.indent >= indent)
    {
        let frame = stack.pop().unwrap();
        if let Some(step) = frame.step {
            out.push(PseudoLine::new(frame.indent, step, addr));
        }
        if let Some(end) = end_text(frame.kind, name, info.is_function) {
            out.push(PseudoLine::new(frame.indent, end, addr));
        }
    }
}

/// Emit a control header line, returning its body frame.
fn emit_ctrl(
    out: &mut Vec<PseudoLine>,
    line: &PseudoLine,
    indent: u8,
    head: String,
    suffix: &str,
    kind: Block,
    step: Option<String>,
    inline: Option<&str>,
    ctx: &Ctx<'_>,
    pending: &mut Option<(Block, Option<String>, u8)>,
    stack: &mut Vec<Frame>,
) {
    out.push(PseudoLine::new(
        indent,
        format!("{head}{suffix}"),
        line.addr,
    ));
    if let Some(body) = inline {
        stack.push(Frame {
            kind,
            indent,
            braced: false,
            step: step.clone(),
        });
        out.push(PseudoLine::new(
            indent.saturating_add(1),
            format!("{}{suffix}", ctx.stmt(body)),
            line.addr,
        ));
        *pending = None;
    } else {
        *pending = Some((kind, step, indent));
    }
}

pub fn fortran_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let first = lines
        .iter()
        .find(|l| !l.text.trim().is_empty())
        .map(|l| l.text.clone())
        .unwrap_or_default();
    let valued = lines
        .iter()
        .any(|l| return_value(&code_and_comment(&l.text).0).is_some_and(|e| !e.is_empty()));
    let info = prototype_info(&first, func, valued);
    let ctx = Ctx {
        fname: &func.name,
        name: &info.name,
    };
    let mut out: Vec<PseudoLine> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut pending: Option<(Block, Option<String>, u8)> = None;
    let (mut seen_proto, mut closed, mut decls_done) = (false, false, false);

    for line in lines {
        let (code_raw, comment) = split_comment(&line.text);
        let raw = code_raw.trim();
        let has_open = raw.ends_with('{');
        let code = raw.trim_end_matches('{').trim_end().to_string();
        let suffix = comment_suffix(&comment);
        if code.is_empty() && suffix.is_empty() {
            continue;
        }
        if !seen_proto {
            seen_proto = true;
            emit!(out, line, format!("{}{}", fortran_prototype(&info), suffix));
            stack.push(Frame {
                kind: Block::Function,
                indent: line.indent,
                braced: has_open,
                step: None,
            });
            continue;
        }
        if !decls_done {
            decls_done = true;
            for (name, ty, ptr) in &info.params {
                let ty = if *ptr && ty == "character" {
                    "character(len=*)".into()
                } else {
                    ty.clone()
                };
                emit!(out, line, format!("{ty} :: {name}"));
            }
        }
        if code == "{" {
            let (kind, step, _) = pending.take().unwrap_or((Block::Other, None, line.indent));
            stack.push(Frame {
                kind,
                indent: line.indent,
                braced: true,
                step,
            });
            continue;
        }
        if let Some((kind, step, pindent)) = pending.take() {
            stack.push(Frame {
                kind,
                indent: pindent,
                braced: false,
                step,
            });
        }
        close_brace_less(
            &mut stack,
            line.indent,
            &mut out,
            line.addr,
            &info,
            &ctx.name,
        );
        if let Some(cond) = parse_close_while(&code) {
            if stack.last().is_some_and(|f| f.kind == Block::Do) {
                stack.pop();
            }
            emit!(
                out,
                line,
                format!("if (.not. ({})) exit{suffix}", ctx.expr(&cond))
            );
            out.push(PseudoLine::new(line.indent, "end do", line.addr));
            continue;
        }
        if code == "}" {
            match stack.pop() {
                Some(frame) => {
                    if let Some(step) = frame.step {
                        emit!(out, line, step);
                    }
                    if let Some(end) = end_text(frame.kind, &ctx.name, info.is_function) {
                        emit!(out, line, end);
                    }
                    if frame.kind == Block::Function {
                        closed = true;
                    }
                }
                None if !closed => {
                    emit!(out, line, format!("end {}", info.name));
                    closed = true;
                }
                None => {}
            }
            continue;
        }
        if let Some(decls) = declaration(&code, &ctx) {
            for decl in decls {
                emit!(out, line, format!("{decl}{suffix}"));
            }
            continue;
        }
        if let Some(expr) = return_value(&code) {
            if info.is_function && !expr.is_empty() {
                emit!(
                    out,
                    line,
                    format!("{} = {}{}", ctx.name, ctx.expr(&expr), suffix)
                );
                emit!(out, line, "return");
            } else {
                let tail = if expr.is_empty() {
                    suffix
                } else {
                    format!(" ! return {}", ctx.expr(&expr))
                };
                emit!(out, line, format!("return{tail}"));
            }
            continue;
        }
        let ctrl = [
            ("else if", "else if", Block::If),
            ("else", "else", Block::If),
            ("if", "if", Block::If),
            ("while", "do while", Block::Do),
        ]
        .into_iter()
        .filter(|(prefix, _, _)| *prefix != "else" || code == "else" || code.starts_with("else "))
        .find_map(|(prefix, kw, kind)| {
            parse_paren_after(&code, prefix)
                .map(|(cond, rest)| (kw, kind, Some(cond), rest.to_string()))
        })
        .or_else(|| (code == "else").then(|| ("else", Block::If, None, String::new())));
        if let Some((kw, kind, cond, rest)) = ctrl {
            let head = match cond {
                Some(c) if kw == "do while" => format!("do while ({})", ctx.expr(&c)),
                Some(c) if kw == "else if" => format!("else if ({}) then", ctx.expr(&c)),
                Some(c) => format!("if ({}) then", ctx.expr(&c)),
                None => "else".into(),
            };
            let body = rest.trim_end_matches('{').trim();
            let inline = if body.is_empty() || body == ";" {
                None
            } else {
                Some(body)
            };
            emit_ctrl(
                &mut out,
                &line,
                line.indent,
                head,
                &suffix,
                kind,
                None,
                inline,
                &ctx,
                &mut pending,
                &mut stack,
            );
            continue;
        }
        if let Some((inner, rest)) = parse_paren_after(&code, "for") {
            let step = match fortran_for(&inner) {
                Some(header) => {
                    emit!(out, line, format!("{header}{suffix}"));
                    None
                }
                None => {
                    let parts: Vec<&str> = inner.split(';').collect();
                    if let Some(init) = parts.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
                        emit!(out, line, ctx.stmt(init));
                    }
                    let cond = parts.get(1).map(|s| s.trim()).unwrap_or("1");
                    emit!(out, line, format!("do while ({}){suffix}", ctx.expr(cond)));
                    parts
                        .get(2)
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .map(|s| ctx.stmt(s))
                }
            };
            let body = rest.trim_end_matches('{').trim();
            let inline = if body.is_empty() || body == ";" {
                None
            } else {
                Some(body)
            };
            if let Some(body) = inline {
                stack.push(Frame {
                    kind: Block::Do,
                    indent: line.indent,
                    braced: false,
                    step: step.clone(),
                });
                emit!(
                    out,
                    PseudoLine::new(line.indent.saturating_add(1), "", line.addr),
                    format!("{}{suffix}", ctx.stmt(body))
                );
                pending = None;
            } else {
                pending = Some((Block::Do, step, line.indent));
            }
            continue;
        }
        if code == "do" || code.starts_with("do ") {
            let rest = code[2..].trim();
            let body = rest.trim_end_matches('{').trim();
            let inline = if body.is_empty() || body == ";" || body == "{" {
                None
            } else {
                Some(body)
            };
            emit_ctrl(
                &mut out,
                &line,
                line.indent,
                "do".into(),
                &suffix,
                Block::Do,
                None,
                inline,
                &ctx,
                &mut pending,
                &mut stack,
            );
            continue;
        }
        emit!(out, line, format!("{}{suffix}", ctx.stmt(&code)));
    }

    if !seen_proto {
        out.push(PseudoLine::new(0, fortran_prototype(&info), None));
        stack.push(Frame {
            kind: Block::Function,
            indent: 0,
            braced: false,
            step: None,
        });
    }
    if !closed {
        while let Some(frame) = stack.pop() {
            if let Some(end) = end_text(frame.kind, &ctx.name, info.is_function) {
                out.push(PseudoLine::new(0, end, None));
            }
            if frame.kind == Block::Function {
                break;
            }
        }
        if !stack.iter().any(|f| f.kind == Block::Function) {
            let end = if info.is_function {
                format!("end function {}", info.name)
            } else {
                format!("end subroutine {}", info.name)
            };
            out.push(PseudoLine::new(0, end, None));
        }
    }
    out
}
