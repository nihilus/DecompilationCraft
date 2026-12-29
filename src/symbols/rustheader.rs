//! Rust source-header parser (`.rs`): tolerant subset covering
//! `struct` (named fields, tuple structs as `f0`, `f1`, ..., unit
//! structs), `enum` variants (payload types joined with `, `,
//! discriminants captured in the field name as `Variant=expr` —
//! the STABS enum convention), `union`, type aliases, `trait`
//! declarations (method signatures as fields), `impl` blocks
//! (methods matched as `Type::method`), free functions, and
//! `const`/`static` items. `use`/`mod` declarations are skipped;
//! `macro_rules!` bodies and any macro invocation and `#[...]`
//! attribute lines are skipped.
//!
//! Propagation mirrors `symbols::csheader`: parsed types go to
//! `Database::local_types` deduped by name (generics/lifetimes
//! are kept verbatim-ish as a `<...>` name suffix — the
//! simplification this parser makes), prototypes onto same-named
//! functions whose prototype is still empty/default (an impl
//! method is stored as `Type::method(args) -> ret` and matched
//! against `Type::method`, `.method` and bare `method`), and
//! constants/statics to `load_messages` as
//! `[RUST] const NAME: Type = expr` / `[RUST] static ...` lines.
//! Type aliases are typedef-style `LocalType`s (size 0) with one
//! note field whose type is `= Underlying`. Field offsets are
//! declaration ordinals, not byte offsets (no layout assumed).
//! `where` clauses are skipped, in particular trait/impl/fn
//! headers are scanned only up to their bound list.

use crate::model::{Database, LocalType};
use std::path::Path;

const TAG: &str = "RUST";

/// Parse a Rust source file and merge it into `db`.
/// The file is parsed fully first; on error (unreadable file) `db`
/// is untouched. Returns the log lines (also pushed, deduped, to
/// `db.load_messages`).
pub fn apply_rust_header(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let src = std::fs::read_to_string(path)
        .map_err(|e| format!("rustheader: {}: {e}", path.display()))?;
    let parsed = parse(&src);
    Ok(merge(db, &parsed, path))
}

#[derive(Default)]
struct Parsed {
    types: Vec<PType>,
    protos: Vec<PProto>,
    consts: Vec<(String, String)>,
    vars: Vec<String>,
}

struct PType {
    name: String,
    fields: Vec<(String, String, usize)>,
    kind: String,
}

struct PProto {
    qualified: String,
    text: String,
}

fn merge(db: &mut Database, parsed: &Parsed, path: &Path) -> Vec<String> {
    let mut types_added = 0usize;
    for t in &parsed.types {
        if !db.local_types.iter().any(|x| x.name == t.name) {
            db.local_types.push(LocalType {
                name: t.name.clone(),
                size: 0,
                fields: t.fields.clone(),
            });
            types_added += 1;
        }
    }
    let mut matched = 0usize;
    for p in &parsed.protos {
        let bare = p
            .qualified
            .rsplit("::")
            .next()
            .unwrap_or(&p.qualified)
            .rsplit('.')
            .next()
            .unwrap_or(&p.qualified)
            .to_string();
        for f in db.functions.iter_mut() {
            let hit = f.name == p.qualified
                || f.name == bare
                || f.name.ends_with(&format!(".{bare}"))
                || f.name.ends_with(&format!("::{bare}"));
            if hit && (f.prototype.is_empty() || f.prototype == f.name) {
                f.prototype = p.text.clone();
                matched += 1;
                break;
            }
        }
    }
    let mut msgs = vec![format!(
        "[{TAG}] header {}: {} type(s) ({} added), {} prototype(s) ({} matched), {} constant(s), {} var(s)",
        path.display(),
        parsed.types.len(),
        types_added,
        parsed.protos.len(),
        matched,
        parsed.consts.len(),
        parsed.vars.len()
    )];
    for t in &parsed.types {
        if t.kind == "alias" {
            let under = t.fields.first().map(|f| f.0.as_str()).unwrap_or("");
            msgs.push(format!("[{TAG}] type {} ({under})", t.name));
        } else {
            msgs.push(format!("[{TAG}] type {} ({})", t.name, t.kind));
        }
    }
    for (name, sig) in &parsed.consts {
        msgs.push(format!("[{TAG}] const {name}: {sig}"));
    }
    for v in &parsed.vars {
        msgs.push(format!("[{TAG}] {v}"));
    }
    for m in &msgs {
        if !db.load_messages.contains(m) {
            db.load_messages.push(m.clone());
        }
    }
    msgs
}

// --- tokenizer -------------------------------------------------------------
//
// `#[...]` attributes are dropped here (balanced brackets, quoted
// spans honored). `>>` is deliberately not merged so angle-bracket
// counting stays simple.

fn tokenize(src: &str) -> Vec<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Comments (block comments nest in Rust).
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            let mut depth = 1i32;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Attribute #[...]: skip balanced brackets.
        if c == '#' && chars.get(i + 1) == Some(&'[') {
            i += 2;
            let mut depth = 1i32;
            while i < chars.len() && depth > 0 {
                match chars[i] {
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    '"' => {
                        i += 1;
                        while i < chars.len() && chars[i] != '"' {
                            if chars[i] == '\\' {
                                i += 1;
                            }
                            i += 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            continue;
        }
        // Raw string r"..." / r#"..."# / byte string b"..." / b'...'.
        if (c == 'r' || c == 'b')
            && (chars
                .get(i + 1)
                .is_some_and(|d| *d == '"' || *d == '\'' || *d == '#'))
        {
            let start = i;
            i += 1;
            let mut hashes = 0usize;
            while chars.get(i) == Some(&'#') {
                hashes += 1;
                i += 1;
            }
            if matches!(chars.get(i), Some('"') | Some('\'')) {
                let quote = chars[i];
                i += 1;
                if quote == '"' {
                    while i < chars.len() {
                        if chars[i] == '"' {
                            let mut j = i + 1;
                            let mut seen = 0usize;
                            while seen < hashes && chars.get(j) == Some(&'#') {
                                seen += 1;
                                j += 1;
                            }
                            if seen == hashes {
                                i = j;
                                break;
                            }
                        }
                        i += 1;
                    }
                } else {
                    while i < chars.len() && chars[i] != '\'' {
                        if chars[i] == '\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                    i = (i + 1).min(chars.len());
                }
                toks.push(chars[start..i].iter().collect());
                continue;
            }
            i = start; // fall through to identifier handling
        }
        // String literal.
        if c == '"' {
            let mut s = String::new();
            s.push(c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                s.push(d);
                i += 1;
                if d == '\\' && i < chars.len() {
                    s.push(chars[i]);
                    i += 1;
                } else if d == '"' {
                    break;
                }
            }
            toks.push(s);
            continue;
        }
        // Char literal vs lifetime.
        if c == '\'' {
            let n1 = chars.get(i + 1).copied();
            let n2 = chars.get(i + 2).copied();
            if n2 == Some('\'') && n1.is_some_and(|d| d != '\'') {
                toks.push(chars[i..i + 3].iter().collect());
                i += 3;
                continue;
            }
            if n1 == Some('\\') {
                let mut j = i + 2;
                while j < chars.len() && chars[j] != '\'' {
                    j += 1;
                }
                let end = (j + 1).min(chars.len());
                toks.push(chars[i..end].iter().collect());
                i = end;
                continue;
            }
            let mut s = String::new();
            s.push('\'');
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                s.push(chars[i]);
                i += 1;
            }
            toks.push(s);
            continue;
        }
        // Identifier (incl. raw identifiers r#name).
        if c.is_ascii_alphabetic() || c == '_' {
            let mut s = String::new();
            s.push(c);
            i += 1;
            if c == 'r' && chars.get(i) == Some(&'#') {
                let after = chars.get(i + 1).copied();
                if after.is_some_and(|d| d.is_ascii_alphabetic() || d == '_') {
                    s.push('#');
                    i += 1;
                }
            }
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                s.push(chars[i]);
                i += 1;
            }
            toks.push(s);
            continue;
        }
        // Number literal (a `.` belongs to it only before a digit,
        // so `1..2` stays a range).
        if c.is_ascii_digit() {
            let mut s = String::new();
            while i < chars.len() {
                let d = chars[i];
                if d.is_ascii_alphanumeric() || d == '_' {
                    s.push(d);
                    i += 1;
                } else if d == '.' && chars.get(i + 1).is_some_and(|e| e.is_ascii_digit()) {
                    s.push(d);
                    i += 1;
                } else {
                    break;
                }
            }
            toks.push(s);
            continue;
        }
        // Multi-char symbols (none containing `>` except `->`/`=>`).
        let rest3: String = chars[i..].iter().take(3).collect();
        let mut matched: Option<&str> = None;
        for cand in [
            "...", "..=", "::", "->", "=>", "..", "&&", "||", "==", "!=", "<=", "+=", "-=", "*=",
            "/=", "|=", "<<",
        ] {
            if rest3.starts_with(cand) {
                matched = Some(match cand {
                    "..." => "...",
                    "..=" => "..=",
                    "::" => "::",
                    "->" => "->",
                    "=>" => "=>",
                    ".." => "..",
                    "&&" => "&&",
                    "||" => "||",
                    "==" => "==",
                    "!=" => "!=",
                    "<=" => "<=",
                    "+=" => "+=",
                    "-=" => "-=",
                    "*=" => "*=",
                    "/=" => "/=",
                    "|=" => "|=",
                    _ => "<<",
                });
                break;
            }
        }
        if let Some(m) = matched {
            toks.push(m.to_string());
            i += m.len();
            continue;
        }
        toks.push(c.to_string());
        i += 1;
    }
    toks
}

fn is_ident(tok: &str) -> bool {
    let t = tok.strip_prefix("r#").unwrap_or(tok);
    !t.is_empty()
        && t.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_string_lit(tok: &str) -> bool {
    tok.starts_with('"') || tok.starts_with("r\"") || tok.starts_with("r#") && tok.contains('"')
}

/// Canonical token join: no space before `,`/`;`/`)`/`]`/`::`/`.`
/// or `<`/`>` (generics) or `:` (field/param types), none after
/// `(`/`[`/`::`/`.`/`&`/`*`/`<`.
fn join(toks: &[String]) -> String {
    let mut s = String::new();
    let mut prev = "";
    for t in toks {
        if s.is_empty() {
            s.push_str(t);
        } else if matches!(
            t.as_str(),
            "," | ";" | ")" | "]" | "::" | "." | "<" | ">" | ":"
        ) || matches!(prev, "(" | "[" | "::" | "." | "&" | "*" | "<")
        {
            s.push_str(t);
        } else {
            s.push(' ');
            s.push_str(t);
        }
        prev = t;
    }
    s.trim().to_string()
}

#[derive(Default, Clone, Copy)]
struct Depth {
    par: i32,
    brk: i32,
    brc: i32,
    ang: i32,
}

impl Depth {
    fn all_zero(&self) -> bool {
        self.par == 0 && self.brk == 0 && self.brc == 0 && self.ang == 0
    }
    fn feed(&mut self, t: &str) {
        match t {
            "(" => self.par += 1,
            ")" => self.par -= 1,
            "[" => self.brk += 1,
            "]" => self.brk -= 1,
            "{" => self.brc += 1,
            "}" => self.brc -= 1,
            "<" if self.par == 0 && self.brk == 0 && self.brc == 0 => self.ang += 1,
            ">" if self.ang > 0 => self.ang -= 1,
            _ => {}
        }
    }
}

/// Split on `sep` at full bracket/angle depth 0.
fn split_top(toks: &[String], sep: &str) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut d = Depth::default();
    for t in toks {
        if t == sep && d.all_zero() {
            out.push(cur);
            cur = Vec::new();
            continue;
        }
        d.feed(t);
        cur.push(t.clone());
    }
    out.push(cur);
    out
}

/// Index of the first depth-0 occurrence of `needle`.
fn find_top(toks: &[String], needle: &str) -> Option<usize> {
    let mut d = Depth::default();
    for (i, t) in toks.iter().enumerate() {
        if t == needle && d.all_zero() {
            return Some(i);
        }
        d.feed(t);
    }
    None
}

/// Extract the balanced group starting at/opener `toks[start]`
/// (an opener): returns (inner tokens, index past the closer).
fn extract_balanced(toks: &[String], start: usize) -> (Vec<String>, usize) {
    let open = toks.get(start).cloned().unwrap_or_default();
    let close = match open.as_str() {
        "(" => ")",
        "[" => "]",
        "{" => "}",
        _ => return (Vec::new(), start),
    };
    let mut depth = 0i32;
    let mut inner = Vec::new();
    let mut i = start;
    while i < toks.len() {
        let t = &toks[i];
        i += 1;
        if t == &open {
            depth += 1;
            if depth > 1 {
                inner.push(t.clone());
            }
        } else if t == close {
            depth -= 1;
            if depth == 0 {
                break;
            }
            inner.push(t.clone());
        } else {
            inner.push(t.clone());
        }
    }
    (inner, i)
}

// --- cursor ----------------------------------------------------------------

struct Cur {
    toks: Vec<String>,
    pos: usize,
}

impl Cur {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(|s| s.as_str())
    }
    fn peek2(&self) -> Option<&str> {
        self.toks.get(self.pos + 1).map(|s| s.as_str())
    }
    fn bump(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn eat(&mut self, t: &str) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn at_kw(&self, kw: &str) -> bool {
        self.peek() == Some(kw)
    }
    fn eof(&self) -> bool {
        self.pos >= self.toks.len()
    }
    fn bump_if_ident(&mut self) -> Option<String> {
        match self.peek() {
            Some(t) if is_ident(t) => {
                let t = t.to_string();
                self.pos += 1;
                Some(t)
            }
            _ => None,
        }
    }
    fn collect_balanced(&mut self) -> Vec<String> {
        let (inner, next) = extract_balanced(&self.toks, self.pos);
        self.pos = next;
        inner
    }
    /// Inner tokens of the `<...>` starting at the current token.
    fn collect_angle(&mut self) -> Vec<String> {
        let mut inner = Vec::new();
        if !self.eat("<") {
            return inner;
        }
        let mut depth = 1i32;
        while !self.eof() {
            let t = self.bump().unwrap();
            if t == "<" {
                depth += 1;
                inner.push(t);
            } else if t == ">" {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                inner.push(t);
            } else {
                inner.push(t);
            }
        }
        inner
    }
    fn generics_suffix(&mut self) -> String {
        if self.peek() == Some("<") {
            let inner = self.collect_angle();
            format!("<{}>", join(&inner))
        } else {
            String::new()
        }
    }
    /// Tokens until a depth-0 stopper (peeked, not consumed).
    fn collect_until(&mut self, stops: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        let mut d = Depth::default();
        while !self.eof() {
            let t = self.peek().unwrap().to_string();
            if d.all_zero() && stops.contains(&t.as_str()) {
                break;
            }
            d.feed(&t);
            out.push(t);
            self.pos += 1;
        }
        out
    }
    fn skip_where_clause(&mut self, stops: &[&str]) {
        if self.at_kw("where") {
            self.bump();
            self.collect_until(stops);
        }
    }
    /// Item qualifiers: `pub`, `unsafe`, `async`, `default`,
    /// `const`/`extern` only when they lead to a `fn`. Returns
    /// whether anything was consumed.
    fn skip_qualifiers(&mut self) -> bool {
        let mut any = false;
        loop {
            match self.peek() {
                Some("pub") => {
                    self.pos += 1;
                    any = true;
                    if self.peek() == Some("(") {
                        self.collect_balanced();
                    }
                }
                Some("unsafe") | Some("async") | Some("default") => {
                    self.pos += 1;
                    any = true;
                }
                Some("const")
                    if matches!(
                        self.toks.get(self.pos + 1).map(|s| s.as_str()),
                        Some("fn") | Some("unsafe") | Some("async")
                    ) =>
                {
                    self.pos += 1;
                    any = true;
                }
                Some("extern")
                    if matches!(self.toks.get(self.pos + 1).map(|s| s.as_str()), Some("fn"))
                        || self
                            .toks
                            .get(self.pos + 1)
                            .is_some_and(|s| is_string_lit(s)) =>
                {
                    self.pos += 1;
                    any = true;
                }
                _ => break,
            }
        }
        any
    }
    /// Skip a macro-invocation tail: `!` then one balanced group.
    fn skip_macro_tail(&mut self) {
        if self.eat("!") {
            match self.peek() {
                Some("(") | Some("[") | Some("{") => {
                    self.collect_balanced();
                }
                _ => {}
            }
            self.eat(";");
        }
    }
    /// Consume a fn body `{...}` or a trailing `;`.
    fn skip_fn_body(&mut self) {
        if self.peek() == Some("{") {
            self.collect_balanced();
        }
        self.eat(";");
    }
}

// --- fn header -------------------------------------------------------------

struct FnHead {
    name: String,
    generics: String,
    params: String,
    ret: String,
}

/// Parse `fn name<...>(params) -> ret` with the cursor on `fn`;
/// leaves the cursor on the body `{`, `;`, or a skipped `where`
/// clause's terminator.
fn parse_fn_header(cur: &mut Cur) -> Option<FnHead> {
    if !cur.eat("fn") {
        return None;
    }
    let name = cur.bump_if_ident()?;
    let generics = cur.generics_suffix();
    let params = if cur.peek() == Some("(") {
        join(&cur.collect_balanced())
    } else {
        String::new()
    };
    let mut ret = String::new();
    if cur.eat("->") {
        ret = join(&cur.collect_until(&["{", ";", "where"]));
    }
    cur.skip_where_clause(&["{", ";"]);
    Some(FnHead {
        name,
        generics,
        params,
        ret,
    })
}

impl FnHead {
    fn ret_suffix(&self) -> String {
        if self.ret.is_empty() {
            String::new()
        } else {
            format!(" -> {}", self.ret)
        }
    }
    /// `fn name<...>(params) -> ret`
    fn sig(&self) -> String {
        format!(
            "fn {}{}({}){}",
            self.name,
            self.generics,
            self.params,
            self.ret_suffix()
        )
    }
}

// --- parser ----------------------------------------------------------------

fn parse(src: &str) -> Parsed {
    let mut p = Parsed::default();
    let mut cur = Cur {
        toks: tokenize(src),
        pos: 0,
    };
    while !cur.eof() {
        if cur.eat(";") {
            continue;
        }
        // macro_rules! definition: skip its body wholesale.
        if cur.at_kw("macro_rules") && cur.peek2() == Some("!") {
            cur.bump();
            cur.skip_macro_tail();
            continue;
        }
        cur.skip_qualifiers();
        match cur.peek().unwrap_or("") {
            "struct" | "union" => parse_struct(&mut cur, &mut p),
            "enum" => parse_enum(&mut cur, &mut p),
            "type" => parse_alias(&mut cur, &mut p),
            "trait" => parse_trait(&mut cur, &mut p),
            "impl" => parse_impl(&mut cur, &mut p),
            "fn" => {
                if let Some(h) = parse_fn_header(&mut cur) {
                    let text = h.sig();
                    p.protos.push(PProto {
                        qualified: h.name.clone(),
                        text,
                    });
                }
                cur.skip_fn_body();
            }
            "const" => parse_const_item(&mut cur, &mut p),
            "static" => parse_static_item(&mut cur, &mut p),
            "mod" => {
                cur.bump();
                cur.bump_if_ident();
                if cur.peek() == Some("{") {
                    cur.collect_balanced();
                }
                cur.eat(";");
            }
            "use" | "extern" => {
                cur.collect_until(&[";"]);
                cur.eat(";");
            }
            _ => {
                // Macro invocation item `name!(...)` / `name!{...}`.
                let is_macro = cur.peek().is_some_and(is_ident) && cur.peek2() == Some("!");
                if is_macro {
                    cur.bump();
                    cur.skip_macro_tail();
                } else {
                    cur.bump();
                }
            }
        }
    }
    p
}

fn parse_struct(cur: &mut Cur, p: &mut Parsed) {
    let kind = cur.bump().unwrap_or_default();
    let Some(name) = cur.bump_if_ident() else {
        return;
    };
    let generics = cur.generics_suffix();
    cur.skip_where_clause(&["{", "(", ";"]);
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    match cur.peek() {
        Some("(") => {
            let inner = cur.collect_balanced();
            for seg in split_top(&inner, ",") {
                if seg.is_empty() {
                    continue;
                }
                let mut seg = strip_pub(&seg);
                let _ = &mut seg;
                let idx = fields.len();
                fields.push((join(&seg), format!("f{idx}"), idx));
            }
            cur.eat(";");
        }
        Some("{") => {
            let inner = cur.collect_balanced();
            for seg in split_top(&inner, ",") {
                if seg.is_empty() {
                    continue;
                }
                let seg = strip_pub(&seg);
                match find_top(&seg, ":") {
                    Some(c) => {
                        let nm = join(&seg[..c]);
                        let ty = join(&seg[c + 1..]);
                        let off = fields.len();
                        fields.push((ty, nm, off));
                    }
                    None => {
                        let off = fields.len();
                        fields.push((join(&seg), String::new(), off));
                    }
                }
            }
            cur.eat(";");
        }
        _ => {
            cur.eat(";");
        }
    }
    p.types.push(PType {
        name: format!("{name}{generics}"),
        fields,
        kind,
    });
}

/// Drop a leading `pub` (and `pub(...)`) from a field segment.
fn strip_pub(seg: &[String]) -> Vec<String> {
    if seg.first().map(|s| s.as_str()) == Some("pub") {
        if seg.get(1).map(|s| s.as_str()) == Some("(") {
            let (_, next) = extract_balanced(seg, 1);
            return seg[next..].to_vec();
        }
        return seg[1..].to_vec();
    }
    seg.to_vec()
}

fn parse_enum(cur: &mut Cur, p: &mut Parsed) {
    cur.bump(); // enum
    let Some(name) = cur.bump_if_ident() else {
        return;
    };
    let generics = cur.generics_suffix();
    cur.skip_where_clause(&["{"]);
    if cur.peek() != Some("{") {
        return;
    }
    let inner = cur.collect_balanced();
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    for seg in split_top(&inner, ",") {
        if seg.is_empty() {
            continue;
        }
        let (head, disc) = match find_top(&seg, "=") {
            Some(e) => (&seg[..e], join(&seg[e + 1..])),
            None => (&seg[..], String::new()),
        };
        let Some(vname) = head.iter().find(|t| is_ident(t)).cloned() else {
            continue;
        };
        let mut payload = String::new();
        if let Some(open_at) = head.iter().position(|t| t == "(" || t == "{") {
            let (body, _) = extract_balanced(head, open_at);
            if head[open_at] == "(" {
                payload = split_top(&body, ",")
                    .iter()
                    .filter(|s| !s.is_empty())
                    .map(|s| join(s))
                    .collect::<Vec<_>>()
                    .join(", ");
            } else {
                payload = split_top(&body, ",")
                    .iter()
                    .filter(|s| !s.is_empty())
                    .map(|s| join(s))
                    .collect::<Vec<_>>()
                    .join(", ");
            }
        }
        let field_name = if disc.is_empty() {
            vname
        } else {
            format!("{vname}={disc}")
        };
        let off = fields.len();
        fields.push((payload, field_name, off));
    }
    p.types.push(PType {
        name: format!("{name}{generics}"),
        fields,
        kind: "enum".to_string(),
    });
}

fn parse_alias(cur: &mut Cur, p: &mut Parsed) {
    cur.bump(); // type
    let Some(name) = cur.bump_if_ident() else {
        return;
    };
    let generics = cur.generics_suffix();
    cur.skip_where_clause(&["="]);
    cur.eat("=");
    let under = join(&cur.collect_until(&[";"]));
    cur.eat(";");
    p.types.push(PType {
        name: format!("{name}{generics}"),
        fields: vec![(format!("= {under}"), String::new(), 0)],
        kind: "alias".to_string(),
    });
}

/// Items inside a trait block: fn signatures (recorded as fields)
/// and assoc `type`/`const` items (recorded by name). Bodies are
/// skipped.
fn trait_fields(inner: &[String]) -> Vec<(String, String, usize)> {
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    let mut cur = Cur {
        toks: inner.to_vec(),
        pos: 0,
    };
    while !cur.eof() {
        if cur.eat(";") {
            continue;
        }
        cur.skip_qualifiers();
        match cur.peek().unwrap_or("") {
            "fn" => {
                if let Some(h) = parse_fn_header(&mut cur) {
                    let sig = h.sig();
                    let nm = h.name.clone();
                    let off = fields.len();
                    fields.push((sig, nm, off));
                }
                cur.skip_fn_body();
            }
            "type" | "const" => {
                let head = cur.collect_until(&[";", "{"]);
                if let Some(nm) = head.iter().skip(1).find(|t| is_ident(t)).cloned() {
                    let off = fields.len();
                    fields.push((join(&head), nm, off));
                }
                if cur.peek() == Some("{") {
                    cur.collect_balanced();
                }
                cur.eat(";");
            }
            _ => {
                let is_macro = cur.peek().is_some_and(is_ident) && cur.peek2() == Some("!");
                if is_macro {
                    cur.bump();
                    cur.skip_macro_tail();
                } else {
                    cur.bump();
                }
            }
        }
    }
    fields
}

fn parse_trait(cur: &mut Cur, p: &mut Parsed) {
    cur.bump(); // trait
    let Some(name) = cur.bump_if_ident() else {
        return;
    };
    let generics = cur.generics_suffix();
    if cur.eat(":") {
        cur.collect_until(&["{"]);
    }
    cur.skip_where_clause(&["{"]);
    if cur.peek() != Some("{") {
        return;
    }
    let inner = cur.collect_balanced();
    let fields = trait_fields(&inner);
    p.types.push(PType {
        name: format!("{name}{generics}"),
        fields,
        kind: "trait".to_string(),
    });
}

/// Methods inside an impl block: each `fn` becomes a prototype
/// `{Self}::name(...)` matched on `{Base}::name`.
fn impl_protos(inner: &[String], self_full: &str, p: &mut Parsed) {
    let base = self_full
        .split('<')
        .next()
        .unwrap_or(self_full)
        .trim()
        .to_string();
    let mut cur = Cur {
        toks: inner.to_vec(),
        pos: 0,
    };
    while !cur.eof() {
        if cur.eat(";") {
            continue;
        }
        cur.skip_qualifiers();
        match cur.peek().unwrap_or("") {
            "fn" => {
                if let Some(h) = parse_fn_header(&mut cur) {
                    let text = format!(
                        "{self_full}::{}{}({}){}",
                        h.name,
                        h.generics,
                        h.params,
                        h.ret_suffix()
                    );
                    p.protos.push(PProto {
                        qualified: format!("{base}::{}", h.name),
                        text,
                    });
                }
                cur.skip_fn_body();
            }
            "type" | "const" => {
                cur.collect_until(&[";"]);
                cur.eat(";");
            }
            _ => {
                let is_macro = cur.peek().is_some_and(is_ident) && cur.peek2() == Some("!");
                if is_macro {
                    cur.bump();
                    cur.skip_macro_tail();
                } else {
                    cur.bump();
                }
            }
        }
    }
}

fn parse_impl(cur: &mut Cur, p: &mut Parsed) {
    cur.bump(); // impl
    cur.generics_suffix();
    let header = cur.collect_until(&["{"]);
    // `impl<T> Trait<T> for Type<T>`: the self type follows `for`.
    let self_toks: &[String] = match find_top(&header, "for") {
        Some(f) => &header[f + 1..],
        None => &header[..],
    };
    let self_toks: &[String] = match find_top(self_toks, "where") {
        Some(w) => &self_toks[..w],
        None => self_toks,
    };
    let self_full = join(self_toks);
    if cur.peek() != Some("{") {
        return;
    }
    let inner = cur.collect_balanced();
    impl_protos(&inner, &self_full, p);
}

fn const_static_sig(cur: &mut Cur) -> Option<(String, String)> {
    // Cursor is just past `const`/`static` (+ optional `mut`).
    let name = cur.bump_if_ident()?;
    cur.generics_suffix();
    let mut ty = String::new();
    if cur.eat(":") {
        ty = join(&cur.collect_until(&["=", ";"]));
    }
    let mut expr = String::new();
    if cur.eat("=") {
        expr = join(&cur.collect_until(&[";"]));
    }
    cur.eat(";");
    let sig = if ty.is_empty() {
        expr
    } else if expr.is_empty() {
        ty
    } else {
        format!("{ty} = {expr}")
    };
    Some((name, sig))
}

fn parse_const_item(cur: &mut Cur, p: &mut Parsed) {
    cur.bump(); // const
    if let Some((name, sig)) = const_static_sig(cur) {
        p.consts.push((name, sig));
    }
}

fn parse_static_item(cur: &mut Cur, p: &mut Parsed) {
    cur.bump(); // static
    let mutable = cur.eat("mut");
    if let Some((name, sig)) = const_static_sig(cur) {
        let kw = if mutable { "static mut" } else { "static" };
        p.vars.push(format!("{kw} {name}: {sig}"));
    }
}
