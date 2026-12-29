//! Go source-header parser (`.go`): tolerant subset covering the
//! `package` clause, `type` declarations (struct fields incl.
//! embedded fields and grouped `a, b T` names, interface method
//! sets, aliases `type X = Y`, named types `type X int64`, grouped
//! `type ( ... )`), `const` blocks (incl. `iota` expression
//! inheritance for bare entries), `var` declarations and `func`
//! signatures (plain and methods, generics recorded verbatim-ish
//! in a `[...]` name suffix).
//!
//! Propagation mirrors `symbols::csheader`: parsed types go to
//! `Database::local_types` deduped by qualified name (`pkg.Type` —
//! the package clause prefixes every type name when present),
//! prototypes onto same-named functions whose prototype is still
//! empty/default (a method `func (p *Point) Draw()` is stored as
//! `func (Point).Draw(...)` and matched against `pkg.Point.Draw`,
//! `pkg.(*Point).Draw` and bare `Draw` via the shared
//! exact/qualified/`.\{bare}` match), and constants/vars to
//! `load_messages` as `[GO] const pkg.Name=value` /
//! `[GO] var pkg.Name ...` lines — the channel for unaddressed
//! source info; `data_symbols` is not used (entries need an
//! address, a source constant has none). Named/alias types are
//! typedef-style `LocalType`s (size 0) with one note field whose
//! type is the underlying type (`= Y` for aliases). Interface
//! methods are recorded as fields: name = method name, type =
//! the full normalized signature. Field offsets are declaration
//! ordinals, not byte offsets (no layout is assumed). Tags,
//! imports and function bodies are skipped.

use crate::model::{Database, LocalType};
use std::path::Path;

const TAG: &str = "GO";

/// Parse a Go source file and merge it into `db`.
/// The file is parsed fully first; on error (unreadable file) `db`
/// is untouched. Returns the log lines (also pushed, deduped, to
/// `db.load_messages`).
pub fn apply_go_header(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let src =
        std::fs::read_to_string(path).map_err(|e| format!("goheader: {}: {e}", path.display()))?;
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
            .rsplit('.')
            .next()
            .unwrap_or(&p.qualified)
            .to_string();
        for f in db.functions.iter_mut() {
            if (f.name == bare || f.name == p.qualified || f.name.ends_with(&format!(".{bare}")))
                && (f.prototype.is_empty() || f.prototype == f.name)
            {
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
        if t.kind == "alias" || t.kind == "type" {
            let under = t.fields.first().map(|f| f.0.as_str()).unwrap_or("");
            msgs.push(format!("[{TAG}] type {} ({under})", t.name));
        } else {
            msgs.push(format!("[{TAG}] type {} ({})", t.name, t.kind));
        }
    }
    for (name, value) in &parsed.consts {
        msgs.push(format!("[{TAG}] const {name}={value}"));
    }
    for v in &parsed.vars {
        msgs.push(format!("[{TAG}] var {v}"));
    }
    for m in &msgs {
        if !db.load_messages.contains(m) {
            db.load_messages.push(m.clone());
        }
    }
    msgs
}

// --- tokenizer -------------------------------------------------------------

fn tokenize(src: &str) -> Vec<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            toks.push("\n".to_string());
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Comments.
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            toks.push("\n".to_string());
            continue;
        }
        // String / raw string / rune literal: one token, verbatim.
        if c == '"' || c == '\'' || c == '`' {
            let quote = c;
            let mut s = String::new();
            s.push(c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                s.push(d);
                i += 1;
                if quote != '`' && d == '\\' && i < chars.len() {
                    s.push(chars[i]);
                    i += 1;
                    continue;
                }
                if d == quote {
                    break;
                }
            }
            toks.push(s);
            continue;
        }
        // Identifier or keyword.
        if c.is_ascii_alphabetic() || c == '_' {
            let mut s = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                s.push(chars[i]);
                i += 1;
            }
            toks.push(s);
            continue;
        }
        // Number literal.
        if c.is_ascii_digit() {
            let mut s = String::new();
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '_' || chars[i] == '.')
            {
                s.push(chars[i]);
                i += 1;
            }
            toks.push(s);
            continue;
        }
        // Multi-char symbols.
        let rest: String = chars[i..].iter().take(3).collect();
        let mut matched: Option<&str> = None;
        for cand in [
            "...", ":=", "<<", ">>", "<-", "==", "!=", "<=", ">=", "&&", "||",
        ] {
            if rest.starts_with(cand) {
                matched = Some(match cand {
                    "..." => "...",
                    ":=" => ":=",
                    "<<" => "<<",
                    ">>" => ">>",
                    "<-" => "<-",
                    "==" => "==",
                    "!=" => "!=",
                    "<=" => "<=",
                    ">=" => ">=",
                    "&&" => "&&",
                    _ => "||",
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
    !tok.is_empty()
        && tok
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Canonical token join: no space before `,`/`)`/`]`/`.`, before a
/// non-empty `[...]` after a name (generics/indexing), or before
/// `(` after `func` (func types); none after `(`/`[`/`.`/`*`/`]`
/// (so `[]T`, `[3]int`, `*T` stay joined).
fn join(toks: &[String]) -> String {
    let mut s = String::new();
    let mut prev = "";
    for (i, t) in toks.iter().enumerate() {
        let next = toks.get(i + 1).map(|x| x.as_str());
        let no_space = s.is_empty()
            || matches!(t.as_str(), "," | ")" | "]" | "." | ";")
            || (t == "[" && (is_ident(prev) || prev == "]" || prev == ")") && next != Some("]"))
            || (t == "(" && prev == "func")
            || matches!(prev, "(" | "[" | "." | "*" | "]");
        if no_space {
            s.push_str(t);
        } else {
            s.push(' ');
            s.push_str(t);
        }
        prev = t;
    }
    s.trim().to_string()
}

/// Split on a separator at bracket depth 0 (all bracket kinds).
fn split_top(toks: &[String], sep: &str) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let (mut par, mut brk, mut brc) = (0i32, 0i32, 0i32);
    for t in toks {
        match t.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            "{" => brc += 1,
            "}" => brc -= 1,
            _ => {}
        }
        if t == sep && par == 0 && brk == 0 && brc == 0 {
            out.push(cur);
            cur = Vec::new();
        } else {
            cur.push(t.clone());
        }
    }
    out.push(cur);
    out
}

const OPEN: [&str; 3] = ["(", "[", "{"];

fn close_for(open: &str) -> &'static str {
    match open {
        "(" => ")",
        "[" => "]",
        _ => "}",
    }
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
    fn eof(&self) -> bool {
        self.pos >= self.toks.len()
    }
    fn skip_separators(&mut self) {
        while matches!(self.peek(), Some("\n") | Some(";")) {
            self.pos += 1;
        }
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
    /// Consume the balanced group starting at the current token
    /// (an opener); returns the inner tokens.
    fn collect_balanced(&mut self) -> Vec<String> {
        let open = match self.peek() {
            Some(o) if OPEN.contains(&o) => o.to_string(),
            _ => return Vec::new(),
        };
        let close = close_for(&open).to_string();
        self.pos += 1;
        let mut depth = 1i32;
        let mut inner = Vec::new();
        while !self.eof() {
            let t = self.bump().unwrap();
            if t == open {
                depth += 1;
                inner.push(t);
            } else if t == close {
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
    /// Tokens until a depth-0 newline or the group's closing token
    /// (peeked, not consumed — used inside `type ( ... )` etc.).
    fn collect_line(&mut self, stop_at_close: Option<&str>) -> Vec<String> {
        let mut out = Vec::new();
        let (mut par, mut brk, mut brc) = (0i32, 0i32, 0i32);
        while !self.eof() {
            let t = self.peek().unwrap().to_string();
            if par == 0 && brk == 0 && brc == 0 {
                if t == "\n" || t == ";" {
                    break;
                }
                if Some(t.as_str()) == stop_at_close {
                    break;
                }
            }
            match t.as_str() {
                "(" => par += 1,
                ")" => par -= 1,
                "[" => brk += 1,
                "]" => brk -= 1,
                "{" => brc += 1,
                "}" => brc -= 1,
                _ => {}
            }
            out.push(t);
            self.pos += 1;
        }
        out
    }
    fn skip_line(&mut self) {
        self.collect_line(None);
    }
}

// --- parser ----------------------------------------------------------------

struct Parser {
    cur: Cur,
    pkg: String,
    parsed: Parsed,
    prev_const_expr: String,
}

fn parse(src: &str) -> Parsed {
    let mut p = Parser {
        cur: Cur {
            toks: tokenize(src),
            pos: 0,
        },
        pkg: String::new(),
        parsed: Parsed::default(),
        prev_const_expr: String::new(),
    };
    p.run();
    p.parsed
}

impl Parser {
    fn qual(&self, name: &str) -> String {
        if self.pkg.is_empty() {
            name.to_string()
        } else {
            format!("{}.{}", self.pkg, name)
        }
    }

    fn run(&mut self) {
        loop {
            self.cur.skip_separators();
            if self.cur.eof() {
                return;
            }
            match self.cur.peek().unwrap_or("") {
                "package" => {
                    self.cur.bump();
                    if let Some(name) = self.cur.bump_if_ident() {
                        self.pkg = name;
                    }
                    self.cur.skip_line();
                }
                "import" => {
                    self.cur.bump();
                    if self.cur.peek() == Some("(") {
                        self.cur.collect_balanced();
                    } else {
                        self.cur.skip_line();
                    }
                }
                "type" => {
                    self.cur.bump();
                    if self.cur.peek() == Some("(") {
                        self.cur.bump();
                        loop {
                            self.cur.skip_separators();
                            if self.cur.eat(")") || self.cur.eof() {
                                break;
                            }
                            self.parse_type_spec();
                        }
                    } else if !(self.cur.eat("\n") || self.cur.eof()) {
                        self.parse_type_spec();
                    }
                }
                "const" | "var" => {
                    let kind = self.cur.bump().unwrap();
                    self.parse_const_var(&kind);
                }
                "func" => self.parse_func(),
                "{" => {
                    self.cur.collect_balanced();
                }
                _ => {
                    self.cur.bump();
                }
            }
        }
    }

    fn type_params(&mut self) -> String {
        if self.cur.peek() == Some("[") {
            let inner = self.cur.collect_balanced();
            format!("[{}]", join(&inner))
        } else {
            String::new()
        }
    }

    fn parse_type_spec(&mut self) {
        let Some(name) = self.cur.bump_if_ident() else {
            self.cur.skip_line();
            return;
        };
        let tp = self.type_params();
        let qname = format!("{}{}", self.qual(&name), tp);
        let alias = self.cur.eat("=");
        match self.cur.peek() {
            Some("struct") if self.cur.peek2() == Some("{") => {
                self.cur.bump();
                let inner = self.cur.collect_balanced();
                let fields = struct_fields(&inner);
                self.parsed.types.push(PType {
                    name: qname,
                    fields,
                    kind: "struct".to_string(),
                });
            }
            Some("interface") if self.cur.peek2() == Some("{") => {
                self.cur.bump();
                let inner = self.cur.collect_balanced();
                let fields = interface_fields(&inner);
                self.parsed.types.push(PType {
                    name: qname,
                    fields,
                    kind: "interface".to_string(),
                });
            }
            _ => {
                let under_toks = self.cur.collect_line(None);
                let under = join(&under_toks);
                let (note, kind) = if alias {
                    (format!("= {under}"), "alias")
                } else {
                    (under, "type")
                };
                self.parsed.types.push(PType {
                    name: qname,
                    fields: vec![(note, String::new(), 0)],
                    kind: kind.to_string(),
                });
            }
        }
    }

    fn parse_const_var(&mut self, kind: &str) {
        if self.cur.peek() == Some("(") {
            self.cur.bump();
            loop {
                self.cur.skip_separators();
                if self.cur.eat(")") || self.cur.eof() {
                    return;
                }
                let line = self.cur.collect_line(Some(")"));
                self.const_var_entry(kind, &line);
            }
        } else {
            let line = self.cur.collect_line(None);
            self.const_var_entry(kind, &line);
        }
    }

    fn const_var_entry(&mut self, kind: &str, line: &[String]) {
        if line.is_empty() {
            return;
        }
        // Split LHS / RHS at the first depth-0 `=`.
        let (mut par, mut brk, mut brc) = (0i32, 0i32, 0i32);
        let mut eq: Option<usize> = None;
        for (i, t) in line.iter().enumerate() {
            match t.as_str() {
                "(" => par += 1,
                ")" => par -= 1,
                "[" => brk += 1,
                "]" => brk -= 1,
                "{" => brc += 1,
                "}" => brc -= 1,
                "=" if par == 0 && brk == 0 && brc == 0 => {
                    eq = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let (lhs, rhs): (&[String], Option<&[String]>) = match eq {
            Some(i) => (&line[..i], Some(&line[i + 1..])),
            None => (line, None),
        };
        // Names from LHS segments; a trailing multi-token segment
        // carries the type (`A, B int` / `Name Type`).
        let segs = split_top(lhs, ",");
        let last = segs.len().saturating_sub(1);
        let mut names: Vec<String> = Vec::new();
        let mut ty = String::new();
        for (i, seg) in segs.iter().enumerate() {
            if seg.is_empty() {
                continue;
            }
            if seg.len() == 1 {
                names.push(seg[0].clone());
            } else {
                names.push(seg[0].clone());
                if i == last {
                    ty = join(&seg[1..]);
                }
            }
        }
        let exprs: Vec<String> = match rhs {
            Some(r) => split_top(r, ",").iter().map(|s| join(s)).collect(),
            None => Vec::new(),
        };
        let whole_rhs = exprs.join(", ");
        if kind == "const" && !whole_rhs.is_empty() {
            self.prev_const_expr = whole_rhs.clone();
        }
        for (i, name) in names.iter().enumerate() {
            let expr = if rhs.is_some() {
                exprs.get(i).cloned().unwrap_or_else(|| whole_rhs.clone())
            } else if kind == "const" {
                // Bare entry (the `iota` continuation form):
                // inherit the previous const entry's expression.
                self.prev_const_expr.clone()
            } else {
                String::new()
            };
            let qname = self.qual(name);
            if kind == "const" {
                self.parsed.consts.push((qname, expr));
            } else {
                let sig = if ty.is_empty() && expr.is_empty() {
                    qname.clone()
                } else if ty.is_empty() {
                    format!("{qname} = {expr}")
                } else if expr.is_empty() {
                    format!("{qname} {ty}")
                } else {
                    format!("{qname} {ty} = {expr}")
                };
                self.parsed.vars.push(sig);
            }
        }
    }

    fn parse_func(&mut self) {
        self.cur.bump(); // func
        let mut recv: Option<String> = None;
        if self.cur.peek() == Some("(") {
            let inner = self.cur.collect_balanced();
            recv = Some(receiver_base(&inner));
        }
        let Some(name) = self.cur.bump_if_ident() else {
            return;
        };
        let tp = self.type_params();
        let params = if self.cur.peek() == Some("(") {
            join(&self.cur.collect_balanced())
        } else {
            String::new()
        };
        // Results: until a body `{` or a depth-0 newline.
        let mut ret_toks: Vec<String> = Vec::new();
        let (mut par, mut brk) = (0i32, 0i32);
        while !self.cur.eof() {
            let t = self.cur.peek().unwrap().to_string();
            if par == 0 && brk == 0 && t == "{" {
                self.cur.collect_balanced();
                break;
            }
            if par == 0 && brk == 0 && (t == "\n" || t == ";") {
                break;
            }
            match t.as_str() {
                "(" => par += 1,
                ")" => par -= 1,
                "[" => brk += 1,
                "]" => brk -= 1,
                _ => {}
            }
            ret_toks.push(t);
            self.cur.bump();
        }
        let ret = join(&ret_toks);
        let ret_suffix = if ret.is_empty() {
            String::new()
        } else {
            format!(" {ret}")
        };
        let (qualified, text) = match &recv {
            Some(base) if !base.is_empty() => {
                let qualified = if self.pkg.is_empty() {
                    format!("{base}.{name}")
                } else {
                    format!("{}.{base}.{name}", self.pkg)
                };
                (
                    qualified,
                    format!("func ({base}).{name}{tp}({params}){ret_suffix}"),
                )
            }
            _ => (
                self.qual(&name),
                format!("func {name}{tp}({params}){ret_suffix}"),
            ),
        };
        self.parsed.protos.push(PProto { qualified, text });
    }
}

/// Base type of a receiver clause: `(p *Point)`, `(*Point)`,
/// `(p Point)`, `(l *List[T])` all yield `Point`/`List`.
fn receiver_base(inner: &[String]) -> String {
    let mut toks = inner;
    if toks.len() >= 2 && toks[1] == "*" {
        toks = &toks[1..];
    } else if toks.len() >= 2 && toks[1] != "." && toks[0] != "*" {
        toks = &toks[1..];
    }
    if toks.first().map(|s| s.as_str()) == Some("*") {
        toks = &toks[1..];
    }
    // Strip a trailing type-parameter clause.
    if let Some(open) = toks.iter().rposition(|t| t == "[") {
        toks = &toks[..open];
    }
    let joined = join(toks);
    joined
        .rsplit('.')
        .next()
        .unwrap_or(&joined)
        .trim()
        .to_string()
}

/// Base name of an embedded type text: `*pkg.T` -> `T`, `[]byte` -> `[]byte`.
fn base_name(ty: &str) -> String {
    let t = ty.trim().trim_start_matches('*');
    match t.rsplit_once('.') {
        Some((_, last)) => last.trim().to_string(),
        None => t.to_string(),
    }
}

/// Split a struct/interface block's tokens into lines at depth-0
/// newlines.
fn block_lines(inner: &[String]) -> Vec<Vec<String>> {
    let mut lines: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let (mut par, mut brk, mut brc) = (0i32, 0i32, 0i32);
    for t in inner {
        match t.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            "{" => brc += 1,
            "}" => brc -= 1,
            "\n" if par == 0 && brk == 0 && brc == 0 => {
                lines.push(cur);
                cur = Vec::new();
                continue;
            }
            _ => {}
        }
        cur.push(t.clone());
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn struct_fields(inner: &[String]) -> Vec<(String, String, usize)> {
    let mut fields = Vec::new();
    for mut line in block_lines(inner) {
        // Drop a trailing struct tag (backtick literal).
        while line
            .last()
            .is_some_and(|t| t.starts_with('`') && t.ends_with('`') && t.len() >= 2)
        {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        let embedded = line.len() == 1
            || line[0] == "*"
            || (line.len() >= 2 && line[1] == ".")
            || (line.len() >= 2 && line[1] == "[");
        if embedded {
            let ty = join(&line);
            let name = base_name(&ty);
            let off = fields.len();
            fields.push((ty, name, off));
            continue;
        }
        // Named: leading `ident (, ident)*` names, rest is the type.
        let mut idx = 0usize;
        let mut names: Vec<String> = Vec::new();
        while idx < line.len() {
            if is_ident(&line[idx]) {
                names.push(line[idx].clone());
                idx += 1;
                if idx < line.len() && line[idx] == "," {
                    idx += 1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if names.is_empty() || idx >= line.len() {
            let ty = join(&line);
            let name = base_name(&ty);
            let off = fields.len();
            fields.push((ty, name, off));
            continue;
        }
        let ty = join(&line[idx..]);
        for nm in names {
            let off = fields.len();
            fields.push((ty.clone(), nm, off));
        }
    }
    fields
}

fn interface_fields(inner: &[String]) -> Vec<(String, String, usize)> {
    let mut fields = Vec::new();
    for line in block_lines(inner) {
        if line.is_empty() {
            continue;
        }
        let has_params = line.iter().any(|t| t == "(");
        if !has_params || !is_ident(&line[0]) {
            // Embedded interface or type element.
            let ty = join(&line);
            let name = base_name(&ty);
            let off = fields.len();
            fields.push((ty, name, off));
            continue;
        }
        let name = line[0].clone();
        let mut i = 1usize;
        let mut tp = String::new();
        if i < line.len() && line[i] == "[" {
            // Type-parameter clause within the line.
            let close = close_for("[");
            let mut depth = 0i32;
            let start = i;
            while i < line.len() {
                if line[i] == "[" {
                    depth += 1;
                } else if line[i] == close {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            tp = format!("[{}]", join(&line[start + 1..i - 1]));
        }
        let params = if i < line.len() && line[i] == "(" {
            let close = ")";
            let mut depth = 0i32;
            let start = i;
            while i < line.len() {
                if line[i] == "(" {
                    depth += 1;
                } else if line[i] == close {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            join(&line[start + 1..i - 1])
        } else {
            String::new()
        };
        let ret = join(&line[i..]);
        let sig = if ret.is_empty() {
            format!("{name}{tp}({params})")
        } else {
            format!("{name}{tp}({params}) {ret}")
        };
        let off = fields.len();
        fields.push((sig, name, off));
    }
    fields
}
