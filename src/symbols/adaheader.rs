//! Ada source-header parser (`.ads`/`.ada` specs): tolerant subset
//! covering (nested) package specifications, `type` declarations
//! (record components, enumerations, private/incomplete types and
//! other definitions simplified to their written form), `subtype`
//! declarations, `procedure`/`function` specifications, and
//! constants (`Name : Type := expr`). Subprogram and package bodies
//! are skipped past their declarations.
//!
//! Parsed types go to `Database::local_types` (deduped by qualified
//! name, `Pkg.Type`), prototypes onto same-named functions
//! (case-insensitive, also matching `pkg__name` GNAT stubs) whose
//! prototype is still empty/default, and constants/enumeration
//! literals to `load_messages` as `[ADA] const Name=value` lines —
//! the DWARF macro convention (`[DWARF] macro name=value` in
//! `symbols::dwarf::macro_load_messages`). `data_symbols` is not
//! used: entries need an address and a source constant has none.
//! Simplified definitions (subtype bases, `new` derivations) are
//! recorded in the `[ADA] type` message lines. Sizes/offsets are 0:
//! no layout is assumed. Skipped: generics formals, tasks, protected
//! types, bodies, pragmas, `use` clauses, dispatching aspects.

use crate::model::{Database, LocalType};
use std::path::Path;

const TAG: &str = "ADA";

/// Parse an Ada spec file and merge it into `db`.
/// The file is parsed fully first; on error (unreadable file) `db`
/// is untouched. Returns the log lines (also pushed, deduped, to
/// `db.load_messages`).
pub fn apply_ada_header(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let src =
        std::fs::read_to_string(path).map_err(|e| format!("adaheader: {}: {e}", path.display()))?;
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
    qualified: String,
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
        let bare = p
            .qualified
            .rsplit('.')
            .next()
            .unwrap_or(&p.qualified)
            .to_string();
        for f in db.functions.iter_mut() {
            let hit = f.name.eq_ignore_ascii_case(&bare)
                || f.name.eq_ignore_ascii_case(&p.qualified)
                || f.name
                    .rsplit('.')
                    .next()
                    .map_or(false, |s| s.eq_ignore_ascii_case(&bare))
                || f.name
                    .rsplit("__")
                    .next()
                    .map_or(false, |s| s.eq_ignore_ascii_case(&bare));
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
        if c == '-' && chars.get(i + 1) == Some(&'-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '"' {
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '"' {
                    if chars.get(i + 1) == Some(&'"') {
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
        if c == '\'' {
            // Character literal when isolated (`'x'`), else the
            // attribute tick in `T'Class`.
            if chars.get(i + 2) == Some(&'\'')
                && chars.get(i + 1).map_or(false, |n| !n.is_whitespace())
            {
                toks.push(chars[i..=i + 2].iter().collect());
                i += 3;
            } else {
                toks.push("'".to_string());
                i += 1;
            }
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
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '.')
            {
                if chars[i] == '.' && chars.get(i + 1) == Some(&'.') {
                    break; // range `..`
                }
                if chars[i] == '.' && !chars.get(i + 1).map_or(false, |n| n.is_ascii_digit()) {
                    break;
                }
                i += 1;
            }
            toks.push(chars[start..i].iter().collect());
            continue;
        }
        let two: String = chars[i..].iter().take(2).collect();
        if matches!(two.as_str(), ":=" | ".." | "=>" | "<=" | ">=" | "<>" | "**") {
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

/// Join tokens with readable spacing (`Pkg.Type`, `1 .. 10` kept
/// tight as `1..10`, `X : in out T` colon spaced in prototypes by
/// the caller-rendered param text itself).
fn join_tokens(toks: &[String]) -> String {
    let mut out = String::new();
    let mut prev: Option<&str> = None;
    for t in toks {
        let t = t.as_str();
        let space = match (prev.unwrap_or(""), t) {
            ("", _) => false,
            (_, ";" | "," | ")" | "]" | ".." | "." | "'") => false,
            ("(" | "[" | ".." | "." | "'", _) => false,
            (_, "(") => false,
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

/// Index of the first top-level `needle` token, if any.
fn find_top(toks: &[String], needle: &str) -> Option<usize> {
    let (mut par, mut brk) = (0i32, 0i32);
    for (i, t) in toks.iter().enumerate() {
        match t.as_str() {
            "(" => par += 1,
            ")" => par -= 1,
            "[" => brk += 1,
            "]" => brk -= 1,
            _ if t == needle && par <= 0 && brk <= 0 => return Some(i),
            _ => {}
        }
    }
    None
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
    fn skip_balanced_parens(&mut self) {
        if !self.eat("(") {
            return;
        }
        let mut depth = 1i32;
        while !self.eof() && depth > 0 {
            match self.bump().as_deref() {
                Some("(") => depth += 1,
                Some(")") => depth -= 1,
                _ => {}
            }
        }
    }
}

fn parse(src: &str) -> Parsed {
    let mut cur = Cur {
        toks: tokenize(src),
        pos: 0,
    };
    let mut parsed = Parsed::default();
    parse_scope(&mut cur, &[], &mut parsed);
    parsed
}

fn qualified(prefix: &[String], name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{}.{}", prefix.join("."), name)
    }
}

/// One package (spec or body) scope. Consumes the closing
/// `end [Name] ;` when present; returns at EOF or that `end`.
fn parse_scope(cur: &mut Cur, prefix: &[String], parsed: &mut Parsed) {
    while !cur.eof() {
        let low = cur
            .peek()
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_default();
        match low.as_str() {
            "end" => {
                cur.bump();
                cur.bump_ident();
                if cur.kw("record") || cur.kw("if") || cur.kw("loop") || cur.kw("case") {
                    cur.bump();
                }
                cur.eat(";");
                return;
            }
            "package" => {
                cur.bump();
                if cur.kw("body") {
                    cur.bump();
                }
                let Some(name) = cur.bump_ident() else {
                    cur.skip_to_semi();
                    continue;
                };
                if cur.kw("renames") {
                    cur.skip_to_semi();
                    continue;
                }
                if cur.kw("is") {
                    cur.bump();
                }
                let mut inner: Vec<String> = prefix.to_vec();
                inner.push(name);
                parse_scope(cur, &inner, parsed);
            }
            "generic" => {
                cur.bump();
                // Skip formal part until the declaration it prefaces.
                while !cur.eof() {
                    if matches!(
                        cur.peek().map(|t| t.to_ascii_lowercase()).as_deref(),
                        Some("package" | "type" | "procedure" | "function" | "subtype")
                    ) {
                        break;
                    }
                    cur.bump();
                }
            }
            "private" => {
                cur.bump();
                if cur.kw("with") {
                    // `private with ...;` context clause.
                    cur.skip_to_semi();
                }
                // Otherwise a bare `private` section label: the
                // declarations after it are parsed as usual.
            }
            "with" | "use" | "limited" | "pragma" => {
                cur.skip_to_semi();
            }
            "type" => parse_type_decl(cur, prefix, parsed),
            "subtype" => {
                cur.bump();
                let Some(name) = cur.bump_ident() else {
                    cur.skip_to_semi();
                    continue;
                };
                if cur.peek() == Some("(") {
                    cur.skip_balanced_parens();
                }
                if cur.kw("is") {
                    cur.bump();
                }
                let toks = cur.collect_until(&[";"]);
                cur.eat(";");
                parsed.types.push(PType {
                    name: qualified(prefix, &name),
                    fields: Vec::new(),
                    def: join_tokens(&toks),
                });
            }
            "procedure" | "function" => parse_subprogram(cur, prefix, parsed),
            "task" | "protected" => {
                cur.bump();
                skip_block(cur);
            }
            ";" => {
                cur.bump();
            }
            _ => {
                if cur.peek().map_or(false, is_ident) {
                    parse_object_decl(cur, prefix, parsed);
                } else {
                    cur.bump();
                }
            }
        }
    }
}

/// Skip a task/protected declaration up to its `end [Name] ;`.
fn skip_block(cur: &mut Cur) {
    while !cur.eof() {
        if cur.kw("end") {
            cur.bump();
            cur.bump_ident();
            cur.eat(";");
            return;
        }
        cur.bump();
    }
}

/// `Name [, Name] [: [constant] [aliased] Type] [:= expr] ;`
/// Only initialised declarations are constants worth recording;
/// other object declarations are skipped.
fn parse_object_decl(cur: &mut Cur, prefix: &[String], parsed: &mut Parsed) {
    let toks = cur.collect_until(&[";"]);
    cur.eat(";");
    let Some(eq) = find_top(&toks, ":=") else {
        return;
    };
    let head = &toks[..eq];
    let value = join_tokens(&toks[eq + 1..]);
    // Names precede the first top-level ':' (or the ':=' itself).
    let colon = find_top(head, ":").unwrap_or(head.len());
    let names: Vec<String> = head[..colon]
        .iter()
        .filter(|t| is_ident(t))
        .cloned()
        .collect();
    if names.is_empty() || names.len() > 8 {
        return;
    }
    // Guard against subprogram-shaped leftovers: a head containing
    // '(' before ':' is not an object declaration.
    if head[..colon].iter().any(|t| t == "(") {
        return;
    }
    for n in names {
        parsed.consts.push((qualified(prefix, &n), value.clone()));
    }
}

fn parse_type_decl(cur: &mut Cur, prefix: &[String], parsed: &mut Parsed) {
    cur.bump(); // 'type'
    let Some(name) = cur.bump_ident() else {
        cur.skip_to_semi();
        return;
    };
    let qname = qualified(prefix, &name);
    if cur.peek() == Some("(") {
        cur.skip_balanced_parens(); // discriminants
    }
    if cur.eat(";") {
        parsed.types.push(PType {
            name: qname,
            fields: Vec::new(),
            def: "incomplete".to_string(),
        });
        return;
    }
    if cur.kw("is") {
        cur.bump();
    }
    if cur.kw("record") {
        cur.bump();
        let fields = parse_components(cur);
        parsed.types.push(PType {
            name: qname,
            fields,
            def: "record".to_string(),
        });
        cur.eat(";");
        return;
    }
    if cur.peek() == Some("(") {
        // Enumeration literal list.
        cur.bump();
        let inner = cur.collect_until(&[")"]);
        cur.eat(")");
        let mut fields = Vec::new();
        for (idx, part) in split_top(&inner, ",").into_iter().enumerate() {
            let lit = join_tokens(&part);
            if lit.is_empty() {
                continue;
            }
            fields.push((String::new(), lit.clone(), idx));
            parsed
                .consts
                .push((format!("{qname}.{lit}"), idx.to_string()));
        }
        parsed.types.push(PType {
            name: qname,
            fields,
            def: "enumeration".to_string(),
        });
        cur.eat(";");
        return;
    }
    // Private, derived (`new ...`), range, array, access, ...:
    // keep the written definition up to the terminating ';'.
    let toks = cur.collect_until(&[";"]);
    cur.eat(";");
    parsed.types.push(PType {
        name: qname,
        fields: Vec::new(),
        def: join_tokens(&toks),
    });
}

/// Record components until `end` (consumed, with its `record` /
/// name / `;` tail when present).
fn parse_components(cur: &mut Cur) -> Vec<(String, String, usize)> {
    let mut fields: Vec<(String, String, usize)> = Vec::new();
    while !cur.eof() {
        if cur.kw("end") {
            cur.bump();
            if cur.kw("record") {
                cur.bump();
            }
            cur.bump_ident();
            break;
        }
        if cur.kw("pragma") {
            cur.skip_to_semi();
            continue;
        }
        if cur.peek() == Some(";") {
            cur.bump();
            continue;
        }
        // Component: names : [aliased] Type [:= default] ;
        if !cur.peek().map_or(false, is_ident) {
            cur.bump();
            continue;
        }
        let toks = cur.collect_until(&[";"]);
        cur.eat(";");
        let Some(colon) = find_top(&toks, ":") else {
            continue;
        };
        let eq = find_top(&toks, ":=").unwrap_or(toks.len());
        if eq < colon {
            continue;
        }
        let mut ty_toks: Vec<String> = toks[colon + 1..eq].to_vec();
        if ty_toks
            .first()
            .map_or(false, |t| t.eq_ignore_ascii_case("aliased"))
        {
            ty_toks.remove(0);
        }
        let ty = join_tokens(&ty_toks);
        for n in toks[..colon].iter().filter(|t| is_ident(t)) {
            let off = fields.len();
            fields.push((ty.clone(), n.clone(), off));
        }
    }
    fields
}

/// `procedure Name [(params)] ;` / `function Name [(params)]
/// return Type ;` — or the same header with `is` opening a body,
/// which is skipped.
fn parse_subprogram(cur: &mut Cur, prefix: &[String], parsed: &mut Parsed) {
    let kind = cur.bump().unwrap_or_default().to_ascii_lowercase();
    // Name: identifier or an operator string.
    let name = match cur.peek() {
        Some(t) if is_ident(t) => cur.bump().unwrap_or_default(),
        Some(t) if t.starts_with('"') => cur.bump().unwrap_or_default(),
        _ => {
            cur.skip_to_semi();
            return;
        }
    };
    let mut params: Vec<String> = Vec::new();
    if cur.eat("(") {
        let inner = cur.collect_until(&[")"]);
        cur.eat(")");
        for spec in split_top(&inner, ";") {
            if let Some(p) = render_param(&spec) {
                params.push(p);
            }
        }
    }
    let mut ret = String::new();
    if kind == "function" && cur.kw("return") {
        cur.bump();
        let toks = cur.collect_until(&[";", "is"]);
        ret = join_tokens(&toks);
    } else {
        let _ = cur.collect_until(&[";", "is"]);
    }
    let has_body = cur.kw("is");
    if has_body {
        skip_body(cur);
    } else {
        cur.eat(";");
    }
    let bare = name.trim_matches('"').to_string();
    let text = if kind == "function" {
        if ret.is_empty() {
            format!("function {name}({})", params.join("; "))
        } else {
            format!("function {name}({}) return {ret}", params.join("; "))
        }
    } else {
        format!("procedure {name}({})", params.join("; "))
    };
    parsed.protos.push(PProto {
        qualified: qualified(prefix, &bare),
        text,
    });
}

/// One parameter spec: `names : [in | out | in out] Type [:= dflt]`.
fn render_param(spec: &[String]) -> Option<String> {
    let colon = find_top(spec, ":")?;
    let names: Vec<String> = spec[..colon]
        .iter()
        .filter(|t| is_ident(t))
        .cloned()
        .collect();
    if names.is_empty() {
        return None;
    }
    let eq = find_top(spec, ":=").unwrap_or(spec.len());
    let mut rest: Vec<String> = spec[colon + 1..eq].to_vec();
    let mut mode = String::new();
    let first = rest.first().map(|t| t.to_ascii_lowercase());
    if first.as_deref() == Some("in") {
        rest.remove(0);
        if rest
            .first()
            .map_or(false, |t| t.eq_ignore_ascii_case("out"))
        {
            rest.remove(0);
            mode = "in out".to_string();
        }
    } else if first.as_deref() == Some("out") {
        rest.remove(0);
        mode = "out".to_string();
    }
    let ty = join_tokens(&rest);
    let mut out = names.join(", ");
    out.push_str(": ");
    if !mode.is_empty() {
        out.push_str(&mode);
        out.push(' ');
    }
    out.push_str(&ty);
    if eq < spec.len() {
        out.push_str(" := ");
        out.push_str(&join_tokens(&spec[eq + 1..]));
    }
    Some(out)
}

/// Skip a subprogram body: declarations up to `begin`, then
/// begin/end-balanced statements through `end [Name] ;`.
fn skip_body(cur: &mut Cur) {
    while !cur.eof() && !cur.kw("begin") {
        cur.bump();
    }
    if cur.eof() {
        return;
    }
    let mut depth = 0i32;
    while !cur.eof() {
        if cur.kw("begin") {
            depth += 1;
            cur.bump();
            continue;
        }
        if cur.kw("end") {
            depth -= 1;
            cur.bump();
            if depth <= 0 {
                cur.bump_ident();
                cur.eat(";");
                return;
            }
            continue;
        }
        cur.bump();
    }
}
