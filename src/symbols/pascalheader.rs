//! Pascal source-header parser (`.pas`/`.inc`/`.pp`): tolerant
//! subset covering `unit`/`interface` sections, `type` sections
//! (record/class/object/interface bodies, enums, subranges and
//! other forms simplified to a type string), `procedure`/`function`
//! declarations (in the interface and inside classes), and the
//! `const` section. The `implementation` section is not parsed.
//!
//! Parsed types go to `Database::local_types` (deduped by name;
//! Pascal names are kept unqualified), prototypes onto same-named
//! functions (case-insensitive matching, so a `Unit.Name` stub
//! matches too) whose prototype is still empty/default,
//! and constants/enum values to `load_messages` as
//! `[PAS] const Name=value` lines — the DWARF macro convention
//! (`[DWARF] macro name=value` in `symbols::dwarf::macro_load_messages`).
//! `data_symbols` is not used: entries need an address and a source
//! constant has none. Simplified type equations (`Name = 1..10`,
//! `Name = array[...] of T`, class inheritance) are recorded in the
//! `[PAS] type` message lines. Sizes/offsets are 0: no layout is
//! assumed. Skipped: routine bodies, `var` sections, directives
//! after declarations, `uses`, generics, operator overloads.

use crate::model::{Database, LocalType};
use std::path::Path;

const TAG: &str = "PAS";

/// Parse a Pascal header file and merge it into `db`.
/// The file is parsed fully first; on error (unreadable file) `db`
/// is untouched. Returns the log lines (also pushed, deduped, to
/// `db.load_messages`).
pub fn apply_pascal_header(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let src = std::fs::read_to_string(path)
        .map_err(|e| format!("pascalheader: {}: {e}", path.display()))?;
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
    def: String,
}

struct PProto {
    name: String,
    text: String,
}

fn merge(db: &mut Database, parsed: &Parsed, path: &Path) -> Vec<String> {
    let mut types_added = 0usize;
    for t in &parsed.types {
        if !db
            .local_types
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case(&t.name))
        {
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
        for f in db.functions.iter_mut() {
            let hit = f.name.eq_ignore_ascii_case(&p.name)
                || f.name
                    .rsplit('.')
                    .next()
                    .map_or(false, |s| s.eq_ignore_ascii_case(&p.name));
            if hit && (f.prototype.is_empty() || f.prototype == f.name) {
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
        msgs.push(format!("[{TAG}] type {} = {}", t.name, t.def));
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
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '{' {
            // { ... } comment (also {$...} directives).
            i += 1;
            while i < chars.len() && chars[i] != '}' {
                i += 1;
            }
            i = (i + 1).min(chars.len());
            continue;
        }
        if c == '(' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == ')') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if c == '\'' {
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        i += 2;
                        continue;
                    }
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
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        if c.is_ascii_digit() || c == '$' && chars.get(i + 1).map_or(false, char::is_ascii_hexdigit)
        {
            let start = i;
            if chars[i] == '$' {
                i += 1;
            }
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '.') {
                if chars[i] == '.'
                    && chars.get(i + 1) != Some(&'.')
                    && !chars.get(i + 1).map_or(false, |n| n.is_ascii_digit())
                {
                    break;
                }
                i += 1;
            }
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        let two: String = chars[i..].iter().take(2).collect();
        if matches!(two.as_str(), ":=" | ".." | "<>" | "<=" | ">=") {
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
        && t.chars()
            .next()
            .map_or(false, |c| c.is_alphabetic() || c == '_')
        && t.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// Join tokens with readable spacing (`1..10`, `S: string`,
/// `^Byte`, `array[1..3] of Integer`).
fn join_tokens(toks: &[String]) -> String {
    let mut out = String::new();
    let mut prev: Option<&str> = None;
    for t in toks {
        let t = t.as_str();
        let space = match (prev.unwrap_or(""), t) {
            ("", _) => false,
            (_, ";" | "," | ")" | "]" | ".." | "." | ":") => false,
            ("(" | "[" | ".." | "." | "^" | "@", _) => false,
            (_, "^") => false,
            (_, "(") => false,
            (_, "[") => false,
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
    let (mut par, mut brk) = (0i32, 0i32);
    for t in toks {
        match t.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            _ if t == sep && par <= 0 && brk <= 0 => {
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
    fn kw(&self, s: &str) -> bool {
        self.peek().map_or(false, |t| t.eq_ignore_ascii_case(s))
    }
    fn eof(&self) -> bool {
        self.pos >= self.toks.len()
    }
    fn bump_ident(&mut self) -> Option<String> {
        match self.peek() {
            Some(t) if is_ident(t) => self.bump(),
            _ => None,
        }
    }
    /// Collect tokens until `stop` at zero paren/bracket depth.
    fn collect_until(&mut self, stops: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        let (mut par, mut brk) = (0i32, 0i32);
        while !self.eof() {
            let t = self.peek().unwrap().to_string();
            if par <= 0 && brk <= 0 && stops.contains(&t.as_str()) {
                break;
            }
            match t.as_str() {
                "(" => par += 1,
                ")" => par -= 1,
                "[" => brk += 1,
                "]" => brk -= 1,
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

const SECTION_KWS: &[&str] = &[
    "type",
    "const",
    "var",
    "procedure",
    "function",
    "constructor",
    "destructor",
    "interface",
    "implementation",
    "resourcestring",
    "threadvar",
    "uses",
    "unit",
    "program",
    "library",
];

fn parse(src: &str) -> Parsed {
    let mut cur = Cur {
        toks: tokenize(src),
        pos: 0,
    };
    let mut parsed = Parsed::default();
    parse_decls(&mut cur, &mut parsed);
    parsed
}

/// Top-level declaration loop (unit interface or loose fragment).
/// Stops at `implementation` (bodies are out of subset) or a final
/// `end.`.
fn parse_decls(cur: &mut Cur, parsed: &mut Parsed) {
    while !cur.eof() {
        match cur.peek().map(|t| t.to_ascii_lowercase()) {
            None => break,
            Some(k) if k == "implementation" => return,
            Some(k) if k == "end" => return,
            Some(k) if k == "unit" || k == "program" || k == "library" => {
                cur.bump();
                cur.bump_ident();
                cur.skip_to_semi();
            }
            Some(k) if k == "interface" => {
                cur.bump();
            }
            Some(k) if k == "uses" => cur.skip_to_semi(),
            Some(k) if k == "type" => {
                cur.bump();
                parse_type_section(cur, parsed);
            }
            Some(k) if k == "const" => {
                cur.bump();
                parse_const_section(cur, parsed);
            }
            Some(k) if k == "var" || k == "threadvar" || k == "resourcestring" => {
                cur.bump();
                skip_var_section(cur);
            }
            Some(k)
                if k == "procedure"
                    || k == "function"
                    || k == "constructor"
                    || k == "destructor" =>
            {
                parse_routine(cur, parsed);
            }
            Some(_) => {
                cur.bump();
            }
        }
    }
}

fn skip_var_section(cur: &mut Cur) {
    while !cur.eof() {
        if let Some(t) = cur.peek() {
            if SECTION_KWS.contains(&t.to_ascii_lowercase().as_str()) {
                return;
            }
            if t.eq_ignore_ascii_case("end") {
                return;
            }
        }
        cur.skip_to_semi();
    }
}

fn parse_const_section(cur: &mut Cur, parsed: &mut Parsed) {
    while !cur.eof() {
        // Stop at the next section keyword.
        match cur.peek() {
            Some(t) if is_ident(t) && SECTION_KWS.contains(&t.to_ascii_lowercase().as_str()) => {
                return;
            }
            Some(t) if t.eq_ignore_ascii_case("end") => return,
            _ => {}
        }
        let Some(name) = cur.bump_ident() else {
            cur.bump();
            continue;
        };
        // Optional typed form: Name : Type = expr
        if cur.eat(":") {
            cur.collect_until(&["=", ";"]);
        }
        if cur.eat("=") {
            let expr = cur.collect_until(&[";"]);
            parsed.consts.push((name, join_tokens(&expr)));
        }
        cur.eat(";");
    }
}

fn parse_type_section(cur: &mut Cur, parsed: &mut Parsed) {
    while !cur.eof() {
        match cur.peek() {
            Some(t) if is_ident(t) && SECTION_KWS.contains(&t.to_ascii_lowercase().as_str()) => {
                return;
            }
            Some(t) if t.eq_ignore_ascii_case("end") => return,
            _ => {}
        }
        // Declaration shape: Ident '=' ...
        if !(cur.peek().map_or(false, is_ident) && cur.peek_at(1) == Some("=")) {
            // Not a type declaration; skip one statement-ish chunk.
            if cur.peek().map_or(false, is_ident) {
                cur.skip_to_semi();
            } else {
                cur.bump();
            }
            continue;
        }
        let name = cur.bump().unwrap_or_default();
        cur.bump(); // '='
        let (fields, def, members) = parse_typedef(cur, parsed);
        parsed.types.push(PType {
            name: name.clone(),
            fields,
            def,
        });
        for (lit, val) in members {
            parsed.consts.push((format!("{name}.{lit}"), val));
        }
        cur.eat(";");
    }
}

/// Parse one type definition (cursor after `Name =`). Returns
/// (fields, definition-string, enum members). A terminating `;`
/// after the definition is left for the caller, except inside
/// record/class bodies which end with `end`.
fn parse_typedef(
    cur: &mut Cur,
    parsed: &mut Parsed,
) -> (Vec<(String, String, usize)>, String, Vec<(String, String)>) {
    if cur.kw("record") {
        cur.bump();
        let fields = parse_record_fields(cur, parsed);
        return (fields, "record".to_string(), Vec::new());
    }
    if cur.kw("class") || cur.kw("object") {
        let kind = cur.bump().unwrap_or_default().to_ascii_lowercase();
        let mut bases = String::new();
        if cur.eat("(") {
            let inner = cur.collect_until(&[")"]);
            cur.eat(")");
            bases = join_tokens(&inner);
        }
        let fields = parse_record_fields(cur, parsed);
        let def = if bases.is_empty() {
            kind
        } else {
            format!("{kind}({bases})")
        };
        return (fields, def, Vec::new());
    }
    if cur.kw("interface") {
        cur.bump();
        // Optional GUID literal.
        if cur.peek().map_or(false, |t| t.starts_with('\'')) {
            cur.bump();
        }
        let fields = parse_record_fields(cur, parsed);
        return (fields, "interface".to_string(), Vec::new());
    }
    if cur.peek() == Some("(") {
        // Enumeration.
        cur.bump();
        let inner = cur.collect_until(&[")"]);
        cur.eat(")");
        let mut fields = Vec::new();
        let mut members = Vec::new();
        let mut ordinal: i64 = 0;
        for part in split_top(&inner, ",") {
            if part.is_empty() {
                continue;
            }
            let name = part[0].clone();
            if !is_ident(&name) {
                continue;
            }
            let mut value = ordinal.to_string();
            if part.len() > 1 && part[1] == "=" {
                value = join_tokens(&part[2..]);
                if let Ok(v) = value.replace('$', "").parse::<i64>() {
                    ordinal = v;
                }
            }
            let off = fields.len();
            fields.push((String::new(), name.clone(), off));
            members.push((name, value));
            ordinal += 1;
        }
        return (fields, "enum".to_string(), members);
    }
    // Anything else (subrange, set/array, pointer, alias,
    // procedural type): simplify to its written form.
    let toks = cur.collect_until(&[";"]);
    (Vec::new(), join_tokens(&toks), Vec::new())
}

/// Record/class/object/interface body: field and method
/// declarations until the matching `end` (consumed).
fn parse_record_fields(cur: &mut Cur, parsed: &mut Parsed) -> Vec<(String, String, usize)> {
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    while !cur.eof() {
        match cur.peek() {
            Some(t) if t.eq_ignore_ascii_case("end") => {
                cur.bump();
                break;
            }
            Some(";") => {
                cur.bump();
                continue;
            }
            _ => {}
        }
        let low = cur
            .peek()
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_default();
        let low = low.as_str();
        match low {
            "private" | "protected" | "public" | "published" | "strict" | "unsafe" | "sealed"
            | "helper" | "class" | "static" | "var" | "const" | "threadvar" => {
                cur.bump();
                continue;
            }
            "procedure" | "function" | "constructor" | "destructor" => {
                parse_routine(cur, parsed);
                continue;
            }
            "property" => {
                cur.bump();
                let Some(name) = cur.bump_ident() else {
                    cur.skip_to_semi();
                    continue;
                };
                if cur.eat(":") {
                    let ty = collect_property_type(cur);
                    let off = fields.len();
                    fields.push((ty, name, off));
                }
                cur.skip_to_semi();
                continue;
            }
            _ => {}
        }
        if !cur.peek().map_or(false, is_ident) {
            cur.bump();
            continue;
        }
        // Stray directive: `virtual;` or `message 123;`.
        if cur.peek_at(1) == Some(";") {
            cur.bump();
            cur.bump();
            continue;
        }
        if (cur.peek_at(1).map_or(false, |t| {
            t.starts_with('\'') || t.chars().next().map_or(false, |c| c.is_ascii_digit())
        })) && cur.peek_at(2) == Some(";")
        {
            cur.bump();
            cur.bump();
            cur.bump();
            continue;
        }
        // Field: Name [, Name]* : Type ;
        let mut names: Vec<String> = Vec::new();
        loop {
            match cur.bump_ident() {
                Some(n) => names.push(n),
                None => break,
            }
            if !cur.eat(",") {
                break;
            }
        }
        if cur.eat(":") {
            let ty_toks = cur.collect_until(&[";"]);
            let ty = join_tokens(&ty_toks);
            for n in names {
                let off = fields.len();
                fields.push((ty.clone(), n, off));
            }
            cur.eat(";");
        } else if names.is_empty() {
            cur.bump();
        }
    }
    fields
}

/// Property type tokens up to a property clause keyword or `;`.
fn collect_property_type(cur: &mut Cur) -> String {
    let mut out = Vec::new();
    let (mut par, mut brk) = (0i32, 0i32);
    while !cur.eof() {
        let t = cur.peek().unwrap().to_string();
        if par <= 0
            && brk <= 0
            && (t == ";"
                || [
                    "read",
                    "write",
                    "index",
                    "stored",
                    "default",
                    "nodefault",
                    "implements",
                ]
                .iter()
                .any(|k| t.eq_ignore_ascii_case(k)))
        {
            break;
        }
        match t.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            _ => {}
        }
        out.push(t);
        cur.bump();
    }
    join_tokens(&out)
}

/// `procedure`/`function`/`constructor`/`destructor` declaration
/// ending at its first `;` (directives after it are stray tokens
/// the caller's loop tolerates).
fn parse_routine(cur: &mut Cur, parsed: &mut Parsed) {
    while cur.kw("class") || cur.kw("static") {
        cur.bump();
    }
    let kind = cur.bump().unwrap_or_default().to_ascii_lowercase();
    // Operator overloads are outside the subset.
    if cur.kw("operator") {
        cur.skip_to_semi();
        return;
    }
    let Some(name) = cur.bump_ident() else {
        cur.skip_to_semi();
        return;
    };
    let mut params: Vec<String> = Vec::new();
    if cur.eat("(") {
        let inner = cur.collect_until(&[")"]);
        cur.eat(")");
        if !inner.is_empty() {
            for spec in split_top(&inner, ";") {
                let s = join_tokens(&spec);
                if !s.is_empty() {
                    params.push(s);
                }
            }
        }
    }
    let mut ret = String::new();
    if kind == "function" && cur.eat(":") {
        let toks = cur.collect_until(&[";"]);
        ret = join_tokens(&toks);
    } else {
        cur.collect_until(&[";"]);
    }
    cur.eat(";");
    let text = match kind.as_str() {
        "function" => {
            if ret.is_empty() {
                format!("function {name}({})", params.join("; "))
            } else {
                format!("function {name}({}): {ret}", params.join("; "))
            }
        }
        other => format!("{other} {name}({})", params.join("; ")),
    };
    parsed.protos.push(PProto { name, text });
}
