//! C# source-header parser (`.cs`): tolerant subset covering
//! `using` removal, block/file-scoped namespaces, class/struct/
//! interface/enum/record declarations, fields, methods, auto
//! properties, enum members and `const` declarations.
//!
//! Parsed types go to `Database::local_types` (deduped by qualified
//! name, `namespace.Type`), prototypes onto same-named functions
//! whose prototype is still empty/default, and constants/enum
//! values to `load_messages` as `[CS] const Name=value` lines — the
//! DWARF macro convention (`[DWARF] macro name=value` in
//! `symbols::dwarf::macro_load_messages`). `data_symbols` is not
//! used: entries need an address and a source constant has none.
//! Base-type lists are recorded in the `[CS] type` message lines
//! (a `LocalType` has no base field). Sizes/offsets are 0: no
//! layout is assumed. Skipped: method bodies, expression-bodied
//! bodies beyond the header, events, delegates, indexers,
//! attributes, primary-constructor parameter capture.

use crate::model::{Database, LocalType};
use std::path::Path;

const TAG: &str = "CS";

/// Parse a C# header file and merge it into `db`.
/// The file is parsed fully first; on error (unreadable file) `db`
/// is untouched. Returns the log lines (also pushed, deduped, to
/// `db.load_messages`).
pub fn apply_cs_header(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let src =
        std::fs::read_to_string(path).map_err(|e| format!("csheader: {}: {e}", path.display()))?;
    let parsed = parse(&src);
    Ok(merge(db, &parsed, path))
}

#[derive(Default)]
struct Parsed {
    types: Vec<PType>,
    protos: Vec<PProto>,
    consts: Vec<(String, String)>,
}

struct PType {
    name: String,
    fields: Vec<(String, String, usize)>,
    bases: Vec<String>,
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
        "[{TAG}] header {}: {} type(s) ({} added), {} prototype(s) ({} matched), {} constant(s)",
        path.display(),
        parsed.types.len(),
        types_added,
        parsed.protos.len(),
        matched,
        parsed.consts.len()
    )];
    for t in &parsed.types {
        if t.bases.is_empty() {
            msgs.push(format!("[{TAG}] type {} ({})", t.name, t.kind));
        } else {
            msgs.push(format!(
                "[{TAG}] type {} ({}) : {}",
                t.name,
                t.kind,
                t.bases.join(", ")
            ));
        }
    }
    for (name, value) in &parsed.consts {
        msgs.push(format!("[{TAG}] const {name}={value}"));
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
            continue;
        }
        // Raw string """...""" (subset: to the next triple quote).
        if c == '"' && chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'"') {
            let start = i;
            i += 3;
            while i + 2 < chars.len()
                && !(chars[i] == '"' && chars[i + 1] == '"' && chars[i + 2] == '"')
            {
                i += 1;
            }
            i = (i + 3).min(chars.len());
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        // Verbatim string @"..." ("" escapes a quote).
        if c == '@' && chars.get(i + 1) == Some(&'"') {
            let start = i;
            i += 2;
            while i < chars.len() {
                if chars[i] == '"' {
                    if chars.get(i + 1) == Some(&'"') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        // Regular string / char literal.
        if c == '"' || c == '\'' {
            let quote = c;
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i = (i + 2).min(chars.len());
                    continue;
                }
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                if chars[i] == '\n' {
                    break;
                }
                i += 1;
            }
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        // Identifier (a leading @ is the verbatim-ident marker).
        if c.is_alphabetic()
            || c == '_'
            || (c == '@'
                && i + 1 < chars.len()
                && (chars[i + 1].is_alphabetic() || chars[i + 1] == '_'))
        {
            let start = if c == '@' { i + 1 } else { i };
            let mut j = start;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            toks.push(chars[start..j].iter().collect());
            i = j;
            continue;
        }
        // Number (hex, suffixes, separators).
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '.' || chars[i] == '_')
            {
                // Stop a trailing '.' swallowing a member access.
                if chars[i] == '.' && !chars.get(i + 1).map_or(false, char::is_ascii_digit) {
                    break;
                }
                i += 1;
            }
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        // Multi-char punctuation.
        let two: String = chars[i..].iter().take(2).collect();
        if matches!(
            two.as_str(),
            "=>" | "::" | "?." | "??" | "==" | "!=" | "<=" | ">=" | "&&" | "||"
        ) {
            toks.push(two);
            i += 2;
            continue;
        }
        toks.push(c.to_string());
        i += 1;
    }
    toks
}

fn is_ident(t: &str) -> bool {
    !t.is_empty()
        && (t
            .chars()
            .next()
            .map_or(false, |c| c.is_alphabetic() || c == '_'))
        && t.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Join tokens with readable spacing (`List<int>`, `int?`, `a, b`).
fn join_tokens(toks: &[String]) -> String {
    let mut out = String::new();
    let mut prev: Option<&str> = None;
    for t in toks {
        let t = t.as_str();
        let space = match (prev.unwrap_or(""), t) {
            ("", _) => false,
            (_, ")" | "]" | ">" | "," | ";" | "." | "::" | "?." | "?" | "*" | "++" | "--") => false,
            ("(" | "[" | "<" | "." | "::" | "?." | "!", _) => false,
            (_, "<") => false,
            _ => true,
        };
        if space {
            out.push(' ');
        }
        out.push_str(t);
        prev = Some(t);
    }
    out
}

fn split_top(toks: &[String], sep: &str) -> Vec<Vec<String>> {
    let mut parts: Vec<Vec<String>> = vec![Vec::new()];
    let (mut par, mut brk, mut brc, mut ang) = (0i32, 0i32, 0i32, 0i32);
    for t in toks {
        match t.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            "{" => brc += 1,
            "}" => brc -= 1,
            "<" if par == 0 && brk == 0 && brc == 0 => ang += 1,
            ">" if par == 0 && brk == 0 && brc == 0 => ang -= 1,
            _ if t == sep && par <= 0 && brk <= 0 && brc <= 0 && ang <= 0 => {
                parts.push(Vec::new());
                continue;
            }
            _ => {}
        }
        parts.last_mut().expect("split part").push(t.clone());
    }
    parts
}

// --- cursor ----------------------------------------------------------------

struct Cur {
    toks: Vec<String>,
    pos: usize,
}

impl Cur {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }
    fn peek_at(&self, n: usize) -> Option<&str> {
        self.toks.get(self.pos + n).map(String::as_str)
    }
    fn bump(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn eat(&mut self, s: &str) -> bool {
        if self.peek() == Some(s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn at_kw(&self, s: &str) -> bool {
        self.peek() == Some(s)
    }
    fn eof(&self) -> bool {
        self.pos >= self.toks.len()
    }
    /// Skip a balanced `open ... close` group starting at the cursor.
    fn skip_balanced(&mut self, open: &str, close: &str) {
        if !self.eat(open) {
            return;
        }
        let mut depth = 1i32;
        while !self.eof() && depth > 0 {
            match self.bump().as_deref() {
                Some(t) if t == open => depth += 1,
                Some(t) if t == close => depth -= 1,
                _ => {}
            }
        }
    }
    /// Collect tokens until `stop` at zero nesting (stop not consumed).
    fn collect_until(&mut self, stops: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        let (mut par, mut brk, mut brc, mut ang) = (0i32, 0i32, 0i32, 0i32);
        while !self.eof() {
            let t = self.peek().unwrap().to_string();
            if par <= 0 && brk <= 0 && brc <= 0 && ang <= 0 && stops.contains(&t.as_str()) {
                break;
            }
            match t.as_str() {
                "(" => par += 1,
                ")" => par -= 1,
                "[" => brk += 1,
                "]" => brk -= 1,
                "{" => brc += 1,
                "}" => brc -= 1,
                "<" if par == 0 && brk == 0 && brc == 0 => ang += 1,
                ">" if par == 0 && brk == 0 && brc == 0 => ang -= 1,
                _ => {}
            }
            out.push(t);
            self.pos += 1;
        }
        out
    }
    fn skip_to_semi(&mut self) {
        let _ = self.collect_until(&[";"]);
        self.eat(";");
    }
}

const MODIFIERS: &[&str] = &[
    "public",
    "private",
    "protected",
    "internal",
    "static",
    "readonly",
    "virtual",
    "abstract",
    "override",
    "sealed",
    "async",
    "extern",
    "partial",
    "new",
    "unsafe",
    "const",
    "volatile",
    "ref",
    "required",
    "file",
];
const TYPE_KWS: &[&str] = &["class", "struct", "interface", "enum", "record"];

fn is_type_start(cur: &Cur) -> bool {
    let mut n = 0usize;
    while let Some(t) = cur.peek_at(n) {
        if MODIFIERS.contains(&t) {
            n += 1;
        } else {
            return TYPE_KWS.contains(&t);
        }
    }
    false
}

fn qualified(ns: &[String], name: &str) -> String {
    if ns.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", ns.join("."), name)
    }
}

fn parse(src: &str) -> Parsed {
    let mut cur = Cur {
        toks: tokenize(src),
        pos: 0,
    };
    let mut parsed = Parsed::default();
    let mut ns: Vec<String> = Vec::new();
    parse_scope(&mut cur, &mut ns, &mut parsed);
    parsed
}

fn parse_scope(cur: &mut Cur, ns: &mut Vec<String>, parsed: &mut Parsed) {
    while !cur.eof() {
        match cur.peek() {
            Some("}") => return,
            Some("namespace") => {
                cur.bump();
                let mut parts = Vec::new();
                if let Some(id) = cur.bump_if_ident() {
                    parts.push(id);
                    while cur.eat(".") {
                        if let Some(id) = cur.bump_if_ident() {
                            parts.push(id);
                        } else {
                            break;
                        }
                    }
                }
                if cur.eat("{") {
                    let mut inner = ns.clone();
                    inner.extend(parts);
                    parse_scope(cur, &mut inner, parsed);
                    cur.eat("}");
                } else if cur.eat(";") {
                    *ns = parts; // file-scoped namespace
                }
            }
            Some("using") => cur.skip_to_semi(),
            Some("[") => cur.skip_balanced("[", "]"),
            _ if is_type_start(cur) => parse_type(cur, ns, parsed),
            _ => {
                // Top-level statement or stray text: skip a statement
                // or a balanced block, whichever stops the scan.
                if cur.peek() == Some("{") {
                    cur.skip_balanced("{", "}");
                } else {
                    cur.skip_to_semi_or_block();
                }
            }
        }
    }
}

impl Cur {
    fn bump_if_ident(&mut self) -> Option<String> {
        match self.peek() {
            Some(t) if is_ident(t) => self.bump(),
            _ => None,
        }
    }
    fn skip_to_semi_or_block(&mut self) {
        let toks = self.collect_until(&[";", "{", "}"]);
        let _ = toks;
        if self.eat("{") {
            self.pos -= 1;
            self.skip_balanced("{", "}");
        } else {
            self.eat(";");
        }
    }
    fn skip_angle(&mut self) {
        if !self.eat("<") {
            return;
        }
        let mut depth = 1i32;
        while !self.eof() && depth > 0 {
            match self.bump().as_deref() {
                Some("<") => depth += 1,
                Some(">") => depth -= 1,
                _ => {}
            }
        }
    }
}

fn parse_type(cur: &mut Cur, ns: &[String], parsed: &mut Parsed) {
    while matches!(cur.peek(), Some(t) if MODIFIERS.contains(&t)) {
        cur.bump();
    }
    let mut kind = cur.bump().unwrap_or_default();
    if kind == "record" && matches!(cur.peek(), Some("class") | Some("struct")) {
        kind = format!("record {}", cur.bump().unwrap_or_default());
    }
    let Some(name) = cur.bump_if_ident() else {
        skip_past_type_head(cur);
        return;
    };
    let qname = qualified(ns, &name);
    cur.skip_angle();
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    // Record positional parameters become fields.
    if kind.starts_with("record") && cur.peek() == Some("(") {
        cur.bump();
        let inner = cur.collect_until(&[")"]);
        cur.eat(")");
        for part in split_top(&inner, ",") {
            if let Some((ty, nm)) = split_type_name(&part) {
                let off = fields.len();
                fields.push((ty, nm, off));
            }
        }
    }
    // Primary constructor (C# 12) on class/struct: skip its params.
    if matches!(kind.as_str(), "class" | "struct") && cur.peek() == Some("(") {
        cur.bump();
        cur.collect_until(&[")"]);
        cur.eat(")");
    }
    let mut bases = Vec::new();
    if cur.eat(":") {
        let head = cur.collect_until(&["{", ";", "where"]);
        for part in split_top(&head, ",") {
            let b = join_tokens(&part);
            if !b.is_empty() {
                bases.push(b);
            }
        }
    }
    if cur.at_kw("where") {
        cur.collect_until(&["{", ";"]);
    }
    if cur.eat(";") {
        parsed.types.push(PType {
            name: qname,
            fields,
            bases,
            kind,
        });
        return;
    }
    if !cur.eat("{") {
        skip_past_type_head(cur);
        return;
    }
    if kind == "enum" {
        let mut members: Vec<(String, String)> = Vec::new();
        let mut ordinal: i64 = 0;
        while !cur.eof() && cur.peek() != Some("}") {
            if cur.eat("[") {
                cur.pos -= 1;
                cur.skip_balanced("[", "]");
                continue;
            }
            if cur.eat(",") {
                continue;
            }
            let Some(member) = cur.bump_if_ident() else {
                cur.bump();
                continue;
            };
            let mut value = ordinal.to_string();
            if cur.eat("=") {
                let expr = cur.collect_until(&[",", "}"]);
                value = join_tokens(&expr);
                if let Ok(v) = value.parse::<i64>() {
                    ordinal = v;
                }
            }
            let off = fields.len();
            fields.push((String::new(), member.clone(), off));
            members.push((format!("{qname}.{member}"), value));
            ordinal += 1;
            cur.eat(",");
        }
        cur.eat("}");
        parsed.consts.extend(members);
    } else {
        parse_members(cur, &qname, parsed, &mut fields);
    }
    parsed.types.push(PType {
        name: qname,
        fields,
        bases,
        kind,
    });
}

fn skip_past_type_head(cur: &mut Cur) {
    cur.collect_until(&["{", ";"]);
    if cur.eat("{") {
        cur.pos -= 1;
        cur.skip_balanced("{", "}");
    } else {
        cur.eat(";");
    }
}

/// Split `Type Name [= default]` tokens into (type, name).
fn split_type_name(toks: &[String]) -> Option<(String, String)> {
    let mut t: Vec<String> = toks.to_vec();
    // Drop parameter modifiers and any `= default` tail.
    while matches!(
        t.first().map(String::as_str),
        Some("ref") | Some("out") | Some("params") | Some("in") | Some("readonly") | Some("this")
    ) {
        t.remove(0);
    }
    let mut cut = t.len();
    let (mut par, mut brk) = (0i32, 0i32);
    for (i, tok) in t.iter().enumerate() {
        match tok.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            "=" if par <= 0 && brk <= 0 => {
                cut = i;
                break;
            }
            _ => {}
        }
    }
    t.truncate(cut);
    // Name is the last identifier (skipping a trailing [] or ?).
    let mut name_idx: Option<usize> = None;
    for (i, tok) in t.iter().enumerate().rev() {
        if is_ident(tok) {
            name_idx = Some(i);
            break;
        }
        if matches!(tok.as_str(), "]" | "[" | "?" | ">") {
            continue;
        }
        break;
    }
    let ni = name_idx?;
    let name = t[ni].clone();
    let mut ty_toks: Vec<String> = t[..ni].to_vec();
    ty_toks.extend(t[ni + 1..].iter().cloned());
    let ty = join_tokens(&ty_toks);
    if ty.is_empty() {
        return None;
    }
    Some((ty, name))
}

fn parse_members(
    cur: &mut Cur,
    owner: &str,
    parsed: &mut Parsed,
    fields: &mut Vec<(String, String, usize)>,
) {
    // Cursor is just past '{'.
    while !cur.eof() && cur.peek() != Some("}") {
        if cur.peek() == Some("[") {
            cur.skip_balanced("[", "]");
            continue;
        }
        if matches!(cur.peek(), Some("event") | Some("delegate")) {
            cur.skip_to_semi();
            continue;
        }
        if is_type_start(cur) {
            // Nested type: its qualifier is the owner itself.
            let mut ns: Vec<String> = owner.split('.').map(str::to_string).collect();
            if owner.is_empty() {
                ns.clear();
            }
            parse_type(cur, &ns, parsed);
            continue;
        }
        let mut saw_const = false;
        while matches!(cur.peek(), Some(t) if MODIFIERS.contains(&t)) {
            if cur.peek() == Some("const") {
                saw_const = true;
            }
            cur.bump();
        }
        if cur.eof() || cur.peek() == Some("}") {
            break;
        }
        if cur.peek() == Some("[") {
            cur.skip_balanced("[", "]");
            continue;
        }
        parse_member(cur, owner, parsed, saw_const, fields);
    }
    cur.eat("}");
}

fn parse_member(
    cur: &mut Cur,
    owner: &str,
    parsed: &mut Parsed,
    saw_const: bool,
    fields: &mut Vec<(String, String, usize)>,
) {
    // Collect header tokens until a member delimiter at zero nesting.
    let mut header: Vec<String> = Vec::new();
    let mut brk = 0i32;
    enum Delim {
        Paren,
        Brace,
        Semi,
        Arrow,
        Eof,
    }
    let delim = loop {
        match cur.peek() {
            None => break Delim::Eof,
            Some("(") if brk <= 0 => break Delim::Paren,
            Some("{") if brk <= 0 && !header.iter().any(|t| t == "=") => break Delim::Brace,
            Some(";") if brk <= 0 => break Delim::Semi,
            Some("}") if brk <= 0 => break Delim::Eof,
            Some("=>") if brk <= 0 => break Delim::Arrow,
            Some(t) => {
                match t {
                    "[" => brk += 1,
                    "]" => brk -= 1,
                    _ => {}
                }
                header.push(t.to_string());
                cur.bump();
            }
        }
    };
    match delim {
        Delim::Paren => {
            // Method or constructor. The name is the last identifier
            // before '(', excluding a trailing generic <...>.
            let mut name: Option<String> = None;
            let mut name_idx = 0usize;
            let mut i = 0usize;
            while i < header.len() {
                if header[i] == "<" {
                    let mut d = 1i32;
                    i += 1;
                    while i < header.len() && d > 0 {
                        match header[i].as_str() {
                            "<" => d += 1,
                            ">" => d -= 1,
                            _ => {}
                        }
                        i += 1;
                    }
                    continue;
                }
                if is_ident(&header[i]) {
                    name = Some(header[i].clone());
                    name_idx = i;
                }
                i += 1;
            }
            let Some(name) = name else {
                cur.bump();
                cur.collect_until(&[")"]);
                cur.eat(")");
                skip_member_tail(cur);
                return;
            };
            let ret = join_tokens(&header[..name_idx]);
            cur.bump(); // '('
            let inner = cur.collect_until(&[")"]);
            cur.eat(")");
            let params: Vec<String> = if inner.is_empty() {
                Vec::new()
            } else {
                split_top(&inner, ",")
                    .iter()
                    .map(|p| join_tokens(p))
                    .filter(|p| !p.is_empty())
                    .collect()
            };
            let text = if ret.is_empty() {
                format!("{name}({})", params.join(", "))
            } else {
                format!("{ret} {name}({})", params.join(", "))
            };
            parsed.protos.push(PProto {
                qualified: format!("{owner}.{name}"),
                text,
            });
            skip_member_tail(cur);
        }
        Delim::Brace => {
            // Property (or indexer).
            if header.last().map(String::as_str) != Some("]") {
                if let Some((ty, nm)) = split_type_name(&header) {
                    push_field(parsed, owner, fields, ty, nm, None, saw_const);
                }
            }
            cur.skip_balanced("{", "}");
            if cur.peek() == Some("=") {
                cur.skip_to_semi();
            }
        }
        Delim::Semi => {
            cur.bump(); // ';'
            add_field_declarators(parsed, owner, &header, saw_const, fields);
        }
        Delim::Arrow => {
            cur.bump();
            if !saw_const {
                if let Some((ty, nm)) = split_type_name(&header) {
                    push_field(parsed, owner, fields, ty, nm, None, false);
                }
            }
            cur.skip_to_semi();
        }
        Delim::Eof => {}
    }
}

fn skip_member_tail(cur: &mut Cur) {
    loop {
        match cur.peek() {
            None | Some("}") => break,
            Some("{") => {
                cur.skip_balanced("{", "}");
                break;
            }
            Some(";") => {
                cur.bump();
                break;
            }
            Some("=>") => {
                cur.bump();
                cur.skip_to_semi();
                break;
            }
            Some(_) => {
                cur.bump();
            }
        }
    }
}

fn push_field(
    parsed: &mut Parsed,
    owner: &str,
    fields: &mut Vec<(String, String, usize)>,
    ty: String,
    name: String,
    init: Option<String>,
    is_const: bool,
) {
    let off = fields.len();
    fields.push((ty, name.clone(), off));
    if is_const {
        parsed
            .consts
            .push((format!("{owner}.{name}"), init.unwrap_or_default()));
    }
}

fn add_field_declarators(
    parsed: &mut Parsed,
    owner: &str,
    header: &[String],
    is_const: bool,
    fields: &mut Vec<(String, String, usize)>,
) {
    let parts = split_top(header, ",");
    let mut ty0: Option<String> = None;
    for (idx, part) in parts.iter().enumerate() {
        // Split initializer at the first top-level '='.
        let mut eq: Option<usize> = None;
        let (mut par, mut brk, mut brc, mut ang) = (0i32, 0i32, 0i32, 0i32);
        for (i, t) in part.iter().enumerate() {
            match t.as_str() {
                "(" => par += 1,
                ")" => par -= 1,
                "[" => brk += 1,
                "]" => brk -= 1,
                "{" => brc += 1,
                "}" => brc -= 1,
                "<" if par == 0 && brk == 0 && brc == 0 => ang += 1,
                ">" if par == 0 && brk == 0 && brc == 0 => ang -= 1,
                "=" if par <= 0 && brk <= 0 && brc <= 0 && ang <= 0 => {
                    eq = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let (left, init) = match eq {
            Some(i) => (&part[..i], Some(join_tokens(&part[i + 1..]))),
            None => (&part[..], None),
        };
        if idx == 0 {
            if let Some((ty, nm)) = split_type_name(left) {
                ty0 = Some(ty.clone());
                push_field(parsed, owner, fields, ty, nm, init, is_const);
            }
        } else if let Some(ty) = &ty0 {
            // Subsequent declarators: left is just the name.
            let nm = left
                .iter()
                .rev()
                .find(|t| is_ident(t))
                .cloned()
                .unwrap_or_default();
            if !nm.is_empty() {
                push_field(parsed, owner, fields, ty.clone(), nm, init, is_const);
            }
        }
    }
}
