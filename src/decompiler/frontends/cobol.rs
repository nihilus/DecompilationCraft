//! COBOL (IBM/ISO COBOL 85-shaped) frontend: fixed-flavour rendering over
//! the shared canonical pseudocode lines, column-agnostic (no fabricated
//! sequence numbers or column 7 indicators).
//!
//! Convention: one function becomes one COBOL subprogram with
//! `IDENTIFICATION DIVISION.`/`PROGRAM-ID. <NAME>.`, `DATA DIVISION.`/
//! `WORKING-STORAGE SECTION.` `01` items, `PROCEDURE DIVISION.`, and
//! `END PROGRAM <NAME>.`. Canonical parameter/local names are preserved
//! (COBOL is case-insensitive) as `01` items: int/long/pointer ->
//! `PIC S9(9) COMP.`, short -> `PIC S9(4) COMP.`, char/bool/8-bit ->
//! `PIC 9(1).`, float/double -> `PIC S9(9) COMP-1.`/`COMP-2.`; unsigned
//! drops `S`. PIC clauses are display hints, not arithmetic semantics.
//!
//! Conditions use COBOL relational phrases (`EQUAL TO`, `NOT EQUAL TO`,
//! `LESS THAN`, `LESS THAN OR EQUAL TO`, `GREATER THAN`,
//! `GREATER THAN OR EQUAL TO`) with `AND`/`OR`/`NOT`; `->` becomes `.`.
//! `if (c)` -> `IF c THEN`/`ELSE`/`END-IF.`, `while (c)` ->
//! `PERFORM UNTIL <negated c>`/`END-PERFORM.`, counting `for` ->
//! `PERFORM VARYING i FROM a BY b UNTIL <negated c>`, unstructured
//! `goto L;` -> `GO TO L.` with `L.` paragraphs. Assignments become
//! `MOVE` (simple literal/var), `CALL 'name' USING ... RETURNING var`
//! (bare call RHS) or `COMPUTE var = expr`; statement calls become
//! `CALL 'name' USING ...`; `return expr;` sets `RETURN-CODE` then
//! `GOBACK.`, `return;` emits `EXIT PROGRAM.`. `//`, `/* */`, `;` and
//! unrecognized lines become `* ...` comments; statements end in `.`
//! with no braces or semicolons, and source `addr` survives for UI sync.
//! No COBOL object format, loader, COPYBOOK, EBCDIC or PIC arithmetic.

use super::join_tokens;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, Token, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    cobol_style(crate::decompilers::canonical_lines(db, func), func)
}

#[derive(Clone, Copy, PartialEq)]
enum BlockKind {
    Function,
    If,
    Loop,
}

struct BlockEntry {
    kind: BlockKind,
    indent: u8,
    braced: bool,
}

fn nonspace(code: &str) -> Vec<Token> {
    tokenize(code)
        .into_iter()
        .filter(|t| t.kind != TokKind::Space && t.kind != TokKind::Comment)
        .collect()
}

fn join(toks: &[Token]) -> String {
    join_tokens(
        &toks
            .iter()
            .map(|t| (t.text.clone(), t.kind))
            .collect::<Vec<_>>(),
    )
}

fn is_qualifier(s: &str) -> bool {
    matches!(
        s,
        "__fastcall"
            | "__cdecl"
            | "__stdcall"
            | "__thiscall"
            | "__noreturn"
            | "const"
            | "volatile"
            | "static"
            | "extern"
            | "inline"
            | "restrict"
            | "register"
            | "struct"
            | "union"
            | "enum"
            | "signed"
    )
}

fn cobol_name(func_name: &str) -> String {
    let demangled = crate::symbols::demangle::demangle(func_name);
    let base = demangled.split('(').next().unwrap_or(&demangled).trim();
    let tail = base.rsplit("::").next().unwrap_or(base);
    let last = tail.rsplit('.').next().unwrap_or(tail);
    let mut name: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    while name.starts_with('-') {
        name.remove(0);
    }
    name = name.replace('_', "-");
    if name.is_empty() {
        name = "PROG".into();
    } else if name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        name.insert_str(0, "P-");
    }
    if matches!(
        name.as_str(),
        "IF" | "ELSE"
            | "MOVE"
            | "ADD"
            | "CALL"
            | "COMPUTE"
            | "PERFORM"
            | "GOBACK"
            | "EXIT"
            | "DATA"
            | "PROCEDURE"
            | "IDENTIFICATION"
            | "PROGRAM-ID"
            | "WORKING-STORAGE"
            | "END"
    ) {
        name.push_str("-FUNC");
    }
    name.truncate(30);
    name.trim_end_matches('-').to_string()
}

fn pic_of(toks: &[Token], end: usize) -> String {
    let mut words = Vec::new();
    let mut ptr = false;
    let mut unsigned = false;
    for tok in &toks[..end] {
        if tok.kind == TokKind::Type {
            unsigned |= tok.text == "unsigned";
            words.push(tok.text.as_str());
        } else if tok.kind == TokKind::Punct && (tok.text == "*" || tok.text == "&") {
            ptr = true;
        }
    }
    if ptr {
        return "PIC S9(9) COMP".into();
    }
    let last = words
        .iter()
        .copied()
        .rev()
        .find(|w| !is_qualifier(w))
        .unwrap_or("int");
    let sign = if unsigned { "" } else { "S" };
    match last {
        "__int8" | "__int8_t" | "_BYTE" | "char" | "bool" | "_Bool" => "PIC 9(1)".into(),
        "__int16" | "_WORD" | "short" | "wchar_t" => format!("PIC {sign}9(4) COMP"),
        "float" => "PIC S9(9) COMP-1".into(),
        "double" => "PIC S9(9) COMP-2".into(),
        _ => format!("PIC {sign}9(9) COMP"),
    }
}

/// `(name, pic)` from a canonical local declaration line.
fn local_decl(code: &str) -> Option<(String, String)> {
    let toks = nonspace(code);
    let pos = toks.iter().position(|t| t.kind == TokKind::Ident)?;
    if pos == 0
        || toks[..pos].iter().any(|t| {
            !(t.kind == TokKind::Type
                || (t.kind == TokKind::Keyword && is_qualifier(&t.text))
                || (t.kind == TokKind::Punct && (t.text == "*" || t.text == "&")))
        })
        || toks.get(pos + 1).is_none_or(|t| t.text != ";")
    {
        return None;
    }
    Some((toks[pos].text.clone(), pic_of(&toks, pos)))
}

fn collect_items(lines: &[PseudoLine]) -> Vec<(String, String)> {
    let mut items: Vec<(String, String)> = Vec::new();
    if let Some(first) = lines.first() {
        let toks = nonspace(&split_comment(&first.text).0);
        let opens: Vec<usize> = toks
            .iter()
            .enumerate()
            .filter(|(_, t)| t.text == "(")
            .map(|(i, _)| i)
            .collect();
        let mut open = None;
        for cand in opens.into_iter().rev() {
            let mut depth = 0i32;
            for (i, t) in toks[cand..].iter().enumerate() {
                match t.text.as_str() {
                    "(" => depth += 1,
                    ")" => {
                        depth -= 1;
                        if depth == 0 {
                            let rest = join(&toks[cand + i + 1..]);
                            if rest.is_empty() || rest.starts_with('{') || rest.starts_with("const")
                            {
                                open = Some(cand);
                            }
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if open.is_some() {
                break;
            }
        }
        if let Some(open) = open {
            let mut chunks: Vec<Vec<Token>> = vec![Vec::new()];
            let mut depth = 0i32;
            for t in &toks[open + 1..] {
                match t.text.as_str() {
                    "(" => depth += 1,
                    ")" => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    "," if depth == 0 => chunks.push(Vec::new()),
                    _ => {}
                }
                chunks.last_mut().unwrap().push(t.clone());
            }
            for (i, chunk) in chunks.iter().enumerate() {
                let c = nonspace(&join(chunk));
                if c.len() == 1 && c[0].text == "void" {
                    continue;
                }
                let pos = c
                    .iter()
                    .rposition(|t| t.kind == TokKind::Ident || t.kind == TokKind::Call)
                    .unwrap_or(c.len());
                let name = c
                    .get(pos)
                    .map(|t| t.text.clone())
                    .unwrap_or_else(|| format!("A{}", i + 1));
                items.push((name, pic_of(&c, pos)));
            }
        }
    }
    for line in lines.iter().skip(1) {
        if let Some((name, pic)) = local_decl(&split_comment(&line.text).0) {
            if !items.iter().any(|it| it.0 == name) {
                items.push((name, pic));
            }
        }
    }
    items
}

/// Split a canonical line into code and comment body, honouring literals.
fn split_comment(text: &str) -> (String, Option<String>) {
    let trimmed = text.trim();
    if let Some(body) = trimmed.strip_prefix(';') {
        return (String::new(), Some(body.trim().to_string()));
    }
    let chars: Vec<char> = text.chars().collect();
    let mut code = String::new();
    let mut comment = String::new();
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
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            comment = chars[i + 2..].iter().collect();
            break;
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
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
            comment = chars[start..end].iter().collect();
            i = if end < chars.len() {
                end + 2
            } else {
                chars.len()
            };
            continue;
        } else {
            code.push(c);
        }
        i += 1;
    }
    let code = code.trim_end();
    let code = if let Some(at) = code.find("; ;") {
        comment = format!(" {} {}", comment, code[at + 2..].trim());
        &code[..at]
    } else {
        code
    };
    let code = code.trim_end_matches(';').trim_end();
    let body = comment.split_whitespace().collect::<Vec<_>>().join(" ");
    (code.to_string(), (!body.is_empty()).then_some(body))
}

fn operand_end(parts: &[(String, TokKind)]) -> bool {
    match parts.last() {
        None => false,
        Some((t, k)) => {
            matches!(
                k,
                TokKind::Ident
                    | TokKind::Call
                    | TokKind::Number
                    | TokKind::StringLit
                    | TokKind::CharLit
            ) || t == ")"
                || t == "]"
        }
    }
}

fn cobol_expr(code: &str) -> String {
    let mut parts: Vec<(String, TokKind)> = Vec::new();
    for tok in nonspace(code) {
        match tok.kind {
            TokKind::Type => {}
            TokKind::Keyword if is_qualifier(&tok.text) => {}
            TokKind::Punct => {
                let unary = !operand_end(&parts);
                let word = match tok.text.as_str() {
                    "==" => Some("EQUAL TO"),
                    "!=" => Some("NOT EQUAL TO"),
                    "<" => Some("LESS THAN"),
                    "<=" => Some("LESS THAN OR EQUAL TO"),
                    ">" => Some("GREATER THAN"),
                    ">=" => Some("GREATER THAN OR EQUAL TO"),
                    "&&" => Some("AND"),
                    "||" | "|" => Some("OR"),
                    "&" if !unary => Some("AND"),
                    "&" => None,
                    "!" | "~" => Some("NOT"),
                    "%" => Some("MOD"),
                    "^" => Some("XOR"),
                    "++" => Some("+ 1"),
                    "--" => Some("- 1"),
                    _ => None,
                };
                if let Some(w) = word {
                    parts.push((w.into(), TokKind::Ident));
                } else if tok.text == "->" {
                    parts.push((".".into(), TokKind::Punct));
                } else if tok.text != "&" {
                    parts.push((tok.text, tok.kind));
                }
            }
            _ => parts.push((tok.text, tok.kind)),
        }
    }
    join_tokens(&parts)
}

/// Negate a COBOL condition for `PERFORM UNTIL` (C `while` semantics).
fn negate_cond(expr: &str) -> String {
    let words: Vec<&str> = expr.split_whitespace().collect();
    if words.iter().any(|w| matches!(*w, "AND" | "OR")) {
        return format!("NOT ({expr})");
    }
    let mut out: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < words.len() {
        let repl: Option<(&str, usize)> = match words[i] {
            "EQUAL" if words.get(i + 1) == Some(&"TO") => Some(("NOT EQUAL TO", 2)),
            "NOT" if words.get(i + 1..i + 3) == Some(&["EQUAL", "TO"][..]) => Some(("EQUAL TO", 3)),
            "LESS" if words.get(i + 1) == Some(&"THAN") => {
                if words.get(i + 2..i + 5) == Some(&["OR", "EQUAL", "TO"][..]) {
                    Some(("GREATER THAN", 5))
                } else {
                    Some(("GREATER THAN OR EQUAL TO", 2))
                }
            }
            "GREATER" if words.get(i + 1) == Some(&"THAN") => {
                if words.get(i + 2..i + 5) == Some(&["OR", "EQUAL", "TO"][..]) {
                    Some(("LESS THAN", 5))
                } else {
                    Some(("LESS THAN OR EQUAL TO", 2))
                }
            }
            _ => None,
        };
        match repl {
            Some((phrase, n)) => {
                out.push(phrase);
                i += n;
            }
            None => {
                out.push(words[i]);
                i += 1;
            }
        }
    }
    let negated = out.join(" ");
    if negated == expr {
        format!("NOT ({expr})")
    } else {
        negated
    }
}

fn split_top(s: &str, op: &str) -> Option<(String, String)> {
    let toks = nonspace(s);
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate() {
        match t.text.as_str() {
            "(" | "[" => depth += 1,
            ")" | "]" => depth -= 1,
            _ => {}
        }
        if depth == 0 && t.text == op {
            return Some((join(&toks[..i]), join(&toks[i + 1..])));
        }
    }
    None
}

fn is_ident(s: &str) -> bool {
    let toks = nonspace(s);
    !toks.is_empty() && toks.iter().all(|t| t.kind == TokKind::Ident)
}

fn is_simple_rhs(s: &str) -> bool {
    let toks = nonspace(s);
    let start = if toks
        .first()
        .is_some_and(|t| matches!(t.text.as_str(), "+" | "-" | "&" | "*"))
    {
        1
    } else {
        0
    };
    start < toks.len()
        && toks[start..].iter().all(|t| {
            matches!(
                t.kind,
                TokKind::Ident | TokKind::Number | TokKind::StringLit | TokKind::CharLit
            ) || matches!(t.text.as_str(), "." | "->" | "[" | "]")
        })
}

fn statement_call(code: &str) -> Option<(String, String)> {
    let toks = nonspace(code);
    if toks.len() < 2
        || !matches!(toks[0].kind, TokKind::Call | TokKind::Ident)
        || toks[1].text != "("
    {
        return None;
    }
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate().skip(1) {
        match t.text.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return (i == toks.len() - 1)
                        .then(|| (toks[0].text.clone(), join(&toks[2..i])));
                }
            }
            _ => {}
        }
    }
    None
}

fn call_stmt(name: &str, args: &str, returning: Option<&str>) -> String {
    let using = if args.is_empty() {
        String::new()
    } else {
        format!(" USING {}", cobol_expr(args))
    };
    let ret = returning
        .map(|v| format!(" RETURNING {}", cobol_expr(v)))
        .unwrap_or_default();
    format!("CALL '{name}'{using}{ret}.")
}

fn compound_word(op: &str) -> &'static str {
    match op {
        "+=" => "+",
        "-=" => "-",
        "*=" => "*",
        "/=" => "/",
        "%=" => "MOD",
        "<<=" => "<<",
        ">>=" => ">>",
        "&=" => "AND",
        "|=" => "OR",
        "^=" => "XOR",
        _ => "+",
    }
}

fn cobol_statement(code: &str) -> Vec<String> {
    let s = code.trim().trim_end_matches(';').trim();
    if s.is_empty() {
        return Vec::new();
    }
    let toks = nonspace(s);
    if toks[0].kind == TokKind::Keyword && toks[0].text == "return" {
        let rest = join(&toks[1..]);
        return if rest.is_empty() {
            vec!["EXIT PROGRAM.".into()]
        } else {
            vec![
                format!("MOVE {} TO RETURN-CODE.", cobol_expr(&rest)),
                "GOBACK.".into(),
            ]
        };
    }
    if toks[0].kind == TokKind::Keyword && toks[0].text == "goto" {
        return vec![format!("GO TO {}.", join(&toks[1..]))];
    }
    for (pre, op) in [("++", "+"), ("--", "-")] {
        if let Some(v) = s.strip_prefix(pre).filter(|v| is_ident(v)) {
            return vec![format!("COMPUTE {v} = {v} {op} 1.")];
        }
        if let Some(v) = s.strip_suffix(pre).filter(|v| is_ident(v)) {
            return vec![format!("COMPUTE {v} = {v} {op} 1.")];
        }
    }
    for op in ["<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="] {
        if let Some((lhs, rhs)) = split_top(s, op) {
            if !lhs.is_empty() && !rhs.is_empty() {
                let l = cobol_expr(&lhs);
                return vec![format!(
                    "COMPUTE {l} = {l} {} {}.",
                    compound_word(op),
                    cobol_expr(&rhs)
                )];
            }
        }
    }
    if let Some((lhs, rhs)) = split_top(s, "=") {
        if !lhs.is_empty() && !rhs.is_empty() {
            let l = cobol_expr(&lhs);
            if is_simple_rhs(&rhs) {
                return vec![format!("MOVE {} TO {l}.", cobol_expr(&rhs))];
            }
            if let Some((name, args)) = statement_call(&rhs) {
                return vec![call_stmt(&name, &args, Some(&l))];
            }
            return vec![format!("COMPUTE {l} = {}.", cobol_expr(&rhs))];
        }
    }
    if let Some((name, args)) = statement_call(s) {
        return vec![call_stmt(&name, &args, None)];
    }
    vec![format!("* {s}")]
}

fn parse_paren_after(code: &str, prefix: &str) -> Option<(String, String)> {
    let rest = code.strip_prefix(prefix)?;
    if !rest.starts_with(|c: char| c == ' ' || c == '\t' || c == '(') {
        return None;
    }
    let open_rel = rest.find('(')?;
    if !rest[..open_rel].trim().is_empty() {
        return None;
    }
    let open = code.len() - rest.len() + open_rel;
    let mut depth = 0i32;
    for (i, c) in code.char_indices().skip_while(|(i, _)| *i < open) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some((
                        code[open + 1..i].trim().to_string(),
                        code[i + 1..].trim().to_string(),
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

fn classify_rest(rest: &str) -> (bool, Option<String>) {
    let r = rest.trim().trim_end_matches(';').trim();
    if r == "{" {
        return (true, None);
    }
    if r.starts_with('{') && r.ends_with('}') && r.len() >= 2 {
        let inner = r[1..r.len() - 1].trim();
        return (
            inner.is_empty(),
            (!inner.is_empty()).then(|| inner.to_string()),
        );
    }
    (false, (!r.is_empty()).then(|| r.to_string()))
}

/// Counting `for` -> `PERFORM VARYING ...`, otherwise `PERFORM UNTIL ...`
/// with the initialiser before the loop.
enum ForPlan {
    Varying(String),
    Until(Option<String>, String),
}

fn parse_for(inner: &str) -> ForPlan {
    let parts: Vec<&str> = inner.split(';').map(|s| s.trim()).collect();
    let init = parts.first().copied().unwrap_or("");
    let cond = parts.get(1).copied().unwrap_or("1");
    let step = parts.get(2).copied().unwrap_or("");
    let fb = || {
        ForPlan::Until(
            (!init.is_empty()).then(|| init.to_string()),
            cond.to_string(),
        )
    };
    let Some((var, start)) = split_top(init, "=") else {
        return fb();
    };
    if !is_ident(&var) || start.is_empty() {
        return fb();
    }
    let (step, dir) = if step == format!("++{var}") || step == format!("{var}++") {
        ("1".to_string(), 1i32)
    } else if step == format!("--{var}") || step == format!("{var}--") {
        ("-1".to_string(), -1i32)
    } else if let Some((l, r)) = split_top(step, "+=") {
        if l.trim() != var {
            return fb();
        }
        (r, 1)
    } else if let Some((l, r)) = split_top(step, "-=") {
        if l.trim() != var {
            return fb();
        }
        (format!("-{r}"), -1)
    } else if let Some((l, r)) = split_top(step, "=") {
        if l.trim() != var {
            return fb();
        }
        match r.strip_prefix(&var).map(|x| x.trim()) {
            Some(x) if x.starts_with('+') => (x[1..].trim().to_string(), 1),
            Some(x) if x.starts_with('-') => (format!("-{}", x[1..].trim()), -1),
            _ => return fb(),
        }
    } else {
        return fb();
    };
    let op = ["<=", ">=", "==", "!=", "<", ">"]
        .into_iter()
        .find_map(|op| split_top(cond, op).map(|(l, r)| (op, l, r)));
    let Some((op, lhs, rhs)) = op else {
        return fb();
    };
    let ok = (dir > 0
        && ((lhs.trim() == var && matches!(op, "<" | "<="))
            || (rhs.trim() == var && matches!(op, ">" | ">="))))
        || (dir < 0
            && ((lhs.trim() == var && matches!(op, ">" | ">="))
                || (rhs.trim() == var && matches!(op, "<" | "<="))));
    if !ok {
        return fb();
    }
    let cond = cobol_expr(cond);
    ForPlan::Varying(format!(
        "PERFORM VARYING {} FROM {} BY {} UNTIL {}",
        cobol_expr(&var),
        cobol_expr(&start),
        cobol_expr(&step),
        negate_cond(&cond)
    ))
}

fn closer(kind: BlockKind) -> Option<&'static str> {
    match kind {
        BlockKind::Function => None,
        BlockKind::If => Some("END-IF."),
        BlockKind::Loop => Some("END-PERFORM."),
    }
}

fn emit_close(out: &mut Vec<PseudoLine>, entry: BlockEntry, addr: Option<u64>) {
    if let Some(text) = closer(entry.kind) {
        out.push(PseudoLine::new(entry.indent, text, addr));
    }
}

fn emit_stmts(out: &mut Vec<PseudoLine>, code: &str, indent: u8, addr: Option<u64>) {
    for stmt in cobol_statement(code) {
        out.push(PseudoLine::new(indent, stmt, addr));
    }
}

fn emit_comment(
    out: &mut Vec<PseudoLine>,
    indent: u8,
    addr: Option<u64>,
    comment: &Option<String>,
) {
    if let Some(body) = comment {
        out.push(PseudoLine::new(
            indent,
            format!("* {}", body.trim_start_matches('*').trim()),
            addr,
        ));
    }
}

fn push_block(
    out: &mut Vec<PseudoLine>,
    stack: &mut Vec<BlockEntry>,
    kind: BlockKind,
    header: String,
    rest: &str,
    indent: u8,
    addr: Option<u64>,
) {
    out.push(PseudoLine::new(indent, header, addr));
    let (braced, inline) = classify_rest(rest);
    if braced {
        stack.push(BlockEntry {
            kind,
            indent,
            braced: true,
        });
    } else if let Some(s) = inline {
        emit_stmts(out, &s, indent.saturating_add(1), addr);
        if let Some(c) = closer(kind) {
            out.push(PseudoLine::new(indent, c, addr));
        }
    } else {
        stack.push(BlockEntry {
            kind,
            indent,
            braced: false,
        });
    }
}

fn auto_close(
    out: &mut Vec<PseudoLine>,
    stack: &mut Vec<BlockEntry>,
    indent: u8,
    stop_at_if: bool,
    addr: Option<u64>,
) {
    while let Some(top) = stack.last() {
        if top.braced || indent > top.indent || (stop_at_if && top.kind == BlockKind::If) {
            break;
        }
        emit_close(out, stack.pop().unwrap(), addr);
    }
}

pub fn cobol_style(lines: Vec<PseudoLine>, func: &Function) -> Vec<PseudoLine> {
    let name = cobol_name(&func.name);
    let mut out: Vec<PseudoLine> = vec![
        PseudoLine::new(0, "IDENTIFICATION DIVISION.", None),
        PseudoLine::new(0, format!("PROGRAM-ID. {name}."), None),
        PseudoLine::new(0, "DATA DIVISION.", None),
        PseudoLine::new(0, "WORKING-STORAGE SECTION.", None),
    ];
    for (var, pic) in collect_items(&lines) {
        out.push(PseudoLine::new(1, format!("01  {var} {pic}."), None));
    }
    out.push(PseudoLine::new(0, "PROCEDURE DIVISION.", None));
    let mut stack: Vec<BlockEntry> = vec![BlockEntry {
        kind: BlockKind::Function,
        indent: 0,
        braced: false,
    }];
    let mut first = true;

    for line in lines {
        let (code_owned, comment) = split_comment(&line.text);
        let code = code_owned.trim().to_string();
        if code.is_empty() {
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if first {
            first = false;
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if code == "{" {
            if let Some(top) = stack.last_mut() {
                if !top.braced {
                    top.braced = true;
                    continue;
                }
            }
            stack.push(BlockEntry {
                kind: BlockKind::If,
                indent: line.indent,
                braced: true,
            });
            continue;
        }
        if let Some(after) = code.strip_prefix("} else") {
            auto_close(&mut out, &mut stack, line.indent, true, line.addr);
            if matches!(stack.last(), Some(e) if e.kind == BlockKind::If) {
                stack.pop();
            }
            let after = after.trim();
            if let Some((cond, rest)) = parse_paren_after(after, "if") {
                push_block(
                    &mut out,
                    &mut stack,
                    BlockKind::If,
                    format!("ELSE IF {} THEN", cobol_expr(&cond)),
                    &rest,
                    line.indent,
                    line.addr,
                );
            } else {
                out.push(PseudoLine::new(line.indent, "ELSE", line.addr));
                let (braced, inline) = classify_rest(after);
                if braced {
                    stack.push(BlockEntry {
                        kind: BlockKind::If,
                        indent: line.indent,
                        braced: true,
                    });
                } else if let Some(s) = inline {
                    emit_stmts(&mut out, &s, line.indent.saturating_add(1), line.addr);
                } else {
                    stack.push(BlockEntry {
                        kind: BlockKind::If,
                        indent: line.indent,
                        braced: false,
                    });
                }
            }
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if code == "}" {
            auto_close(&mut out, &mut stack, line.indent, false, line.addr);
            if let Some(entry) = stack.pop() {
                emit_close(&mut out, entry, line.addr);
            }
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        let is_else = code == "else" || code.starts_with("else ") || code.starts_with("else\t");
        auto_close(&mut out, &mut stack, line.indent, is_else, line.addr);

        if code.ends_with(':')
            && code
                .trim_end_matches(':')
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        {
            out.push(PseudoLine::new(
                line.indent,
                format!("{}.", code.trim_end_matches(':')),
                line.addr,
            ));
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if local_decl(&code).is_some() {
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if let Some((cond, rest)) = parse_paren_after(&code, "if") {
            push_block(
                &mut out,
                &mut stack,
                BlockKind::If,
                format!("IF {} THEN", cobol_expr(&cond)),
                &rest,
                line.indent,
                line.addr,
            );
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if let Some((cond, rest)) = parse_paren_after(&code, "while") {
            push_block(
                &mut out,
                &mut stack,
                BlockKind::Loop,
                format!("PERFORM UNTIL {}", negate_cond(&cobol_expr(&cond))),
                &rest,
                line.indent,
                line.addr,
            );
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if let Some((inner, rest)) = parse_paren_after(&code, "for") {
            match parse_for(&inner) {
                ForPlan::Varying(header) => push_block(
                    &mut out,
                    &mut stack,
                    BlockKind::Loop,
                    header,
                    &rest,
                    line.indent,
                    line.addr,
                ),
                ForPlan::Until(init, cond) => {
                    if let Some(init) = init {
                        emit_stmts(&mut out, &init, line.indent, line.addr);
                    }
                    let header = if cond.is_empty() || cond == "1" {
                        "PERFORM UNTIL 1 EQUAL TO 0".to_string()
                    } else {
                        format!("PERFORM UNTIL {}", negate_cond(&cobol_expr(&cond)))
                    };
                    push_block(
                        &mut out,
                        &mut stack,
                        BlockKind::Loop,
                        header,
                        &rest,
                        line.indent,
                        line.addr,
                    );
                }
            }
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if is_else {
            if let Some((cond, rest)) = parse_paren_after(&code, "else if") {
                push_block(
                    &mut out,
                    &mut stack,
                    BlockKind::If,
                    format!("ELSE IF {} THEN", cobol_expr(&cond)),
                    &rest,
                    line.indent,
                    line.addr,
                );
                emit_comment(&mut out, line.indent, line.addr, &comment);
                continue;
            }
            if !matches!(stack.last(), Some(e) if e.kind == BlockKind::If) {
                stack.push(BlockEntry {
                    kind: BlockKind::If,
                    indent: line.indent,
                    braced: false,
                });
            }
            out.push(PseudoLine::new(line.indent, "ELSE", line.addr));
            let rest = code.strip_prefix("else").unwrap_or("");
            let (braced, inline) = classify_rest(rest);
            if braced {
                if let Some(top) = stack.last_mut() {
                    top.braced = true;
                }
            } else if let Some(s) = inline {
                emit_stmts(&mut out, &s, line.indent.saturating_add(1), line.addr);
            }
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        let bare = code.trim_end_matches(';').trim();
        if bare == "break" {
            out.push(PseudoLine::new(line.indent, "EXIT PERFORM.", line.addr));
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        if bare == "continue" {
            out.push(PseudoLine::new(line.indent, "* continue", line.addr));
            emit_comment(&mut out, line.indent, line.addr, &comment);
            continue;
        }
        emit_stmts(&mut out, &code, line.indent, line.addr);
        emit_comment(&mut out, line.indent, line.addr, &comment);
    }

    while let Some(entry) = stack.pop() {
        emit_close(&mut out, entry, None);
    }
    if !out
        .iter()
        .any(|l| l.text == "GOBACK." || l.text == "EXIT PROGRAM.")
    {
        out.push(PseudoLine::new(0, "GOBACK.", None));
    }
    out.push(PseudoLine::new(0, format!("END PROGRAM {name}."), None));
    out
}
