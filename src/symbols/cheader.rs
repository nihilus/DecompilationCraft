//! Tolerant C/C++ header loading with info propagation into a
//! [`Database`](crate::model::Database): struct/union/class/enum and
//! typedef declarations become `local_types`, `#define` and enumerator
//! constants and `extern` variable declarations are surfaced as
//! `[CHEADER]` load messages, and function prototypes are matched onto
//! database functions whose prototype is still empty.
//!
//! This is deliberately **not** a C++ frontend. It is a forgiving
//! token-level parser for the declaration subset headers actually use
//! to describe layouts and signatures. Anything it cannot classify is
//! skipped with recovery at the next `;` or balanced body; parsing
//! never panics on malformed input. What is covered:
//!
//! - comments (line/block, string- and raw-string-aware) stripped.
//!   Conditional directives are evaluated against the set of names
//!   `#define`d so far (`#ifdef`/`#ifndef`, `#if`/`#elif` expressions
//!   over `defined(X)`, integer literals, `!`/`&&`/`||`/`==`/`!=` and
//!   object-like macro values; anything unparseable is false), with
//!   `#else`/`#endif` frame tracking per file; inactive branch text,
//!   defines and includes are dropped, so include guards work as
//!   written. Object-like macros are additionally *expanded* in the
//!   token stream (depth cap 8 rounds; empty values delete the
//!   identifier; identifiers after `.`/`->` are left alone), which
//!   covers WINAPI-style spellings (`#define WINAPI __stdcall`,
//!   `#define LIBAPI`); `#define NAME value` keeps its value verbatim
//!   as a reported constant. Function-like macros are *not* expanded
//!   (their invocations stay as tokens and usually parse as noise to
//!   skip), though their names still count as defined. `#include
//!   "local.h"` is followed recursively relative to the including
//!   file (depth cap 8, canonical-path cycle guard); `<...>` system
//!   includes and macro-form includes are skipped.
//! - `__attribute__((...))` / `__declspec(...)` groups are dropped
//!   (balanced parens) wherever they appear. Calling-convention
//!   keywords (`__cdecl`, `__stdcall`, `__fastcall`, `__thiscall`,
//!   `__vectorcall`, and the single-underscore MSVC spellings) are
//!   recorded and prefixed onto the prototype text.
//! - `typedef` (plain, aggregate-tag, function-pointer and
//!   function-type), `struct`/`union`/`enum`/`class` definitions
//!   (named, anonymous, nested; fields with bitfield widths and array
//!   bounds; enumerators with explicit or auto-incremented values),
//!   `namespace` blocks (incl. `A::B` and `extern "C"`), `using`
//!   aliases, class bases, access labels, method prototypes and
//!   `extern` variable declarations.
//!
//! Skipped / approximated, honestly: template *parameter lists* are
//! skipped balanced and the templated declaration parsed under its
//! plain name (template arguments in types are kept as text);
//! function-like macro expansions are not performed (see above);
//! constructor initializer lists
//! are dropped; default arguments are dropped from prototypes;
//! `sizeof`/expression array bounds stay textual (layout size then
//! unknown); bitfield packing approximates container allocation;
//! access is recorded only where it differs from the aggregate-kind
//! default (public for struct/union, private for class), prefixed
//! onto the field type string; class bases become leading pseudo
//! fields named `base:<Name>` and force the computed size to 0, as
//! does a virtual function (vptr layout unknown). Field offsets are
//! computed with natural alignment (LP64 primitive sizes) while every
//! field type is sized; once one is not, offsets are best-effort and
//! the type size is 0. `LocalType` has no slots for bitfield widths,
//! array bounds or constants, so widths append to the field name
//! (`flags:3`), bounds append too (`buf[16]`), and constants go to
//! `load_messages` — the channel DWARF `.debug_macro` definitions
//! already use (`symbols::dwarf::apply_debug_macro`). They are *not*
//! put in `data_symbols`: that table is consulted by address
//! (`name_for_addr`), and a header declaration has no address, so an
//! invented `0` would poison lookups. For the same reason `extern`
//! variables are listed as `[CHEADER] extern ...` messages rather
//! than address-less `data_symbols` candidates.
//!
//! Only `std` and `crate::model` are used, so the module can be
//! exercised standalone (rustc harness) without the rest of the crate.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::model::{Database, LocalType};

/// What [`parse_cheader`] extracted from a header tree, before any
/// database mutation. [`apply_cheader`] is parse-then-apply: a parse
/// error leaves the database untouched.
#[derive(Clone, Debug, Default)]
pub struct ParsedHeader {
    /// Aggregate/enum types and typedef aliases, in encounter order.
    pub types: Vec<LocalType>,
    /// `(name, value)` `#define` object-like constants and enumerators
    /// (enumerator values explicit, or auto-incremented after a
    /// numeric predecessor; otherwise empty).
    pub constants: Vec<(String, String)>,
    /// `(qualified name, normalized prototype text)` pairs.
    pub prototypes: Vec<(String, String)>,
    /// Namespace-scope variable declarations (`extern` or not — a
    /// header carries no address, so these are message-only), as
    /// normalized declaration text including the trailing `;`.
    pub extern_vars: Vec<String>,
}

/// Parse the header at `path` plus its local `#include` tree.
/// Errors only when the top file cannot be read or contains no
/// identifier tokens at all (binary garbage); everything else is
/// recovered from tolerantly.
pub fn parse_cheader(path: &Path) -> Result<ParsedHeader, String> {
    let mut constants: Vec<(String, String)> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut macros: HashMap<String, Vec<Tok>> = HashMap::new();
    let mut defined: HashSet<String> = HashSet::new();
    let toks = expand_file(
        path,
        0,
        &mut visited,
        &mut constants,
        &mut macros,
        &mut defined,
        true,
    )?;
    if !toks.iter().any(|t| matches!(t, Tok::Id(_)))
        && toks.iter().any(|t| !matches!(t, Tok::P(p) if p == ";"))
    {
        // Non-empty content, zero identifiers: not a header.
        return Err(format!(
            "{}: no declarations found (unrecognized header content)",
            path.display()
        ));
    }
    let toks = filter_attr_groups(toks);
    let mut parser = Parser::new(toks, constants);
    parser.run();
    Ok(parser.into_parsed())
}

/// Parse `path` (and local includes) fully, then propagate into `db`:
/// new types appended to `local_types` (deduped by name), constants
/// and extern declarations appended to `load_messages` as
/// `[CHEADER] constant NAME=value` / `[CHEADER] extern <decl>` lines
/// (each capped, deduped against existing lines), and prototypes
/// assigned to matching functions with an empty prototype. Matching
/// is by qualified name, by last `::` component either way, and by
/// length-prefixed containment for mangled (`_Z...`/`?...`) names.
/// Returns the summary line plus every line pushed to
/// `load_messages`, mirroring `dwarf::apply_debug_macro`'s
/// push-and-return convention. On error `db` is not mutated.
pub fn apply_cheader(db: &mut Database, path: &Path) -> Result<Vec<String>, String> {
    let parsed = parse_cheader(path)?;

    let parsed_types = parsed.types.len();
    let mut types_added = 0usize;
    for t in &parsed.types {
        if !db.local_types.iter().any(|x| x.name == t.name) {
            types_added += 1;
        }
    }
    // Constants surface on the load-message channel (see module doc).
    const MAX_LISTED: usize = 512;
    let mut constant_lines: Vec<String> = Vec::new();
    for (name, value) in parsed.constants.iter().take(MAX_LISTED) {
        constant_lines.push(format!("[CHEADER] constant {name}={value}"));
    }
    let mut extern_lines: Vec<String> = Vec::new();
    for decl in parsed.extern_vars.iter().take(MAX_LISTED) {
        extern_lines.push(format!("[CHEADER] extern {decl}"));
    }

    let mut matched = 0usize; // prototypes that matched >= 1 function
    let mut assignments: Vec<(usize, String)> = Vec::new();
    for (pname, ptext) in &parsed.prototypes {
        let mut hit = false;
        for (i, f) in db.functions.iter().enumerate() {
            // Loaders pre-fill `prototype` with the lifter-generated
            // `aN` signature at finalize, so an empty-only rule would
            // never match post-load. Generated placeholders may be
            // replaced; DWARF/stabs/PDB prototypes (real names) stay.
            if (f.prototype.is_empty()
                || generated_prototype(&f.prototype)
                || db.recovered_prototypes.contains_key(&f.addr))
                && proto_matches(pname, &f.name)
            {
                assignments.push((i, ptext.clone()));
                hit = true;
            }
        }
        if hit {
            matched += 1;
        }
    }

    // Parse fully succeeded; mutate now.
    for t in parsed.types {
        if !db.local_types.iter().any(|x| x.name == t.name) {
            db.local_types.push(t);
        }
    }
    for (i, text) in assignments {
        db.functions[i].prototype = text;
        db.recovered_prototypes.remove(&db.functions[i].addr);
    }
    let mut pushed: Vec<String> = Vec::new();
    for line in &constant_lines {
        if !db.load_messages.contains(line) {
            db.load_messages.push(line.clone());
            pushed.push(line.clone());
        }
    }
    for line in &extern_lines {
        if !db.load_messages.contains(line) {
            db.load_messages.push(line.clone());
            pushed.push(line.clone());
        }
    }
    let mut msgs = vec![format!(
        "[CHEADER] {}: {} type(s) parsed ({} added), {} prototype(s) matched, {} constant(s), {} extern var(s)",
        path.display(),
        parsed_types,
        types_added,
        matched,
        parsed.constants.len(),
        parsed.extern_vars.len()
    )];
    msgs.extend(pushed);
    Ok(msgs)
}

/// True when `proto` is a lifter-generated signature whose every
/// parameter is an `aN` placeholder (`__int64 __fastcall f(__int64
/// a1, __int64 a2)`), as stored by the finalize decompile. The
/// argument list is the rightmost paren group followed only by an
/// optional `const` (demangled names embed their own `(...)`).
/// Anything with a real parameter name, a function-pointer
/// parameter, or no parseable list is not generated.
fn generated_prototype(proto: &str) -> bool {
    let mut span: Option<(usize, usize)> = None;
    for (open, _) in proto.match_indices('(') {
        // Matching close, token-simple (no string literals here).
        let mut depth = 0i32;
        let mut close = None;
        for (i, c) in proto[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = close else { continue };
        let suffix = proto[close + 1..].trim();
        if suffix.is_empty() || suffix.starts_with("const") {
            span = Some((open, close));
        }
    }
    let Some((open, close)) = span else {
        return false;
    };
    let inner = proto[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return true;
    }
    if inner.contains('(') {
        return false;
    }
    inner.split(',').all(|part| {
        let last = part
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches(['*', '&']);
        last.len() > 1 && last.starts_with('a') && last[1..].chars().all(|c| c.is_ascii_digit())
    })
}

fn proto_matches(proto_name: &str, func_name: &str) -> bool {
    if func_name == proto_name {
        return true;
    }
    let last = proto_name.rsplit("::").next().unwrap_or(proto_name);
    // Demangled names carry a trailing parameter list
    // (`sum_point(Point*)`, `Point::get_y(int) const`): match on the
    // stem before the first `(`, by full stem, last word and last
    // `::` component.
    let stem = func_name.split('(').next().unwrap_or(func_name).trim();
    let stem_word = stem.split_whitespace().last().unwrap_or(stem);
    let stem_last = stem_word.rsplit("::").next().unwrap_or(stem_word);
    if stem == proto_name || stem_word == proto_name || stem_last == last {
        return true;
    }
    if stem.ends_with(&format!("::{last}")) {
        return true;
    }
    if func_name == last {
        return true;
    }
    if func_name.ends_with(&format!("::{last}")) {
        return true;
    }
    if !func_name.contains("::") && proto_name.ends_with(&format!("::{func_name}")) {
        return true;
    }
    // Mangled names embed `<len><component>` (Itanium) or reverse
    // `component@...` (MSVC); enough for a containment heuristic.
    if func_name.starts_with("_Z") && func_name.contains(&format!("{}{last}", last.len())) {
        return true;
    }
    if func_name.starts_with('?') && func_name.contains(&format!("{last}@")) {
        return true;
    }
    false
}

// ---------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Id(String),
    Num(String),
    Str(String),
    P(String),
}

impl Tok {
    fn id(&self) -> Option<&str> {
        match self {
            Tok::Id(s) => Some(s),
            _ => None,
        }
    }
    fn is_id(&self, s: &str) -> bool {
        self.id() == Some(s)
    }
    fn is_p(&self, s: &str) -> bool {
        matches!(self, Tok::P(p) if p == s)
    }
    fn is_word(&self) -> bool {
        matches!(self, Tok::Id(_) | Tok::Num(_) | Tok::Str(_))
    }
}

/// Join tokens into normalized declaration text: single spaces
/// between words, none around `::`/`<`/`>`/`[`/`]`/`(`/`)`/`->`/`.` ,
/// space after `,`, space before a pointer/reference star that
/// follows a word.
fn fmt_tokens(toks: &[Tok]) -> String {
    let mut out = String::new();
    for (i, t) in toks.iter().enumerate() {
        if i > 0 && space_between(&toks[i - 1], t) {
            out.push(' ');
        }
        match t {
            Tok::Id(s) | Tok::Num(s) | Tok::Str(s) | Tok::P(s) => out.push_str(s),
        }
    }
    out
}

fn space_between(a: &Tok, b: &Tok) -> bool {
    match b {
        Tok::P(p)
            if matches!(
                p.as_str(),
                "::" | "<" | ">" | ">>" | "[" | "]" | "(" | ")" | "," | ";" | "." | "->" | "->*"
            ) =>
        {
            return false;
        }
        _ => {}
    }
    match a {
        Tok::P(p)
            if matches!(
                p.as_str(),
                "::" | "<" | "[" | "(" | "." | "->" | "->*" | "~"
            ) =>
        {
            return false;
        }
        Tok::P(p) if p == "," => return true,
        _ => {}
    }
    if matches!(b, Tok::P(p) if p == "*" || p == "&" || p == "&&") {
        return a.is_word() || matches!(a, Tok::P(p) if p == ")" || p == "]" || p == ">>");
    }
    if matches!(a, Tok::P(p) if p == "*" || p == "&" || p == "&&") {
        return b.is_word();
    }
    a.is_word() && b.is_word()
}

fn tokenize(text: &str) -> Vec<Tok> {
    let chars: Vec<char> = text.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c.is_alphabetic() || c == '_' || c == '$' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$')
            {
                i += 1;
            }
            toks.push(Tok::Id(chars[start..i].iter().collect()));
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit()))
        {
            let start = i;
            while i < chars.len()
                && (chars[i].is_alphanumeric()
                    || chars[i] == '_'
                    || chars[i] == '.'
                    || chars[i] == '\'')
            {
                i += 1;
            }
            toks.push(Tok::Num(chars[start..i].iter().collect()));
            continue;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            let start = i;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' {
                    i += 2;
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
            let end = i.min(chars.len());
            toks.push(Tok::Str(chars[start..end].iter().collect()));
            continue;
        }
        let rest3: String = chars[i..(i + 3).min(chars.len())].iter().collect();
        let rest2: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        if ["->*", "..."].contains(&rest3.as_str()) {
            toks.push(Tok::P(rest3));
            i += 3;
        } else if [
            "::", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=",
            "*=", "/=", "%=", "&=", "|=", "^=", "##",
        ]
        .contains(&rest2.as_str())
        {
            toks.push(Tok::P(rest2));
            i += 2;
        } else {
            toks.push(Tok::P(c.to_string()));
            i += 1;
        }
    }
    toks
}

/// Replace comments with spaces (newlines kept), respecting string,
/// char and C++ raw-string literals.
fn strip_comments(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        // Raw string: [prefix]R"delim( ... )delim"
        if c == '"' && out.last() == Some(&'R') {
            let mut j = i + 1;
            let mut delim = String::new();
            while j < chars.len() && chars[j] != '(' && delim.len() <= 16 {
                if chars[j] == '\\' || chars[j] == ' ' || chars[j] == ')' {
                    break;
                }
                delim.push(chars[j]);
                j += 1;
            }
            if j < chars.len() && chars[j] == '(' {
                let needle: Vec<char> = format!("){delim}\"").chars().collect();
                let start = i;
                i = j + 1;
                let mut found = false;
                while i + needle.len() <= chars.len() {
                    if chars[i..i + needle.len()] == needle[..] {
                        found = true;
                        break;
                    }
                    i += 1;
                }
                if found {
                    out.extend_from_slice(&chars[start..i + needle.len()]);
                    i += needle.len();
                    continue;
                }
            }
        }
        if c == '"' || c == '\'' {
            let quote = c;
            out.push(c);
            i += 1;
            while i < chars.len() {
                let d = chars[i];
                out.push(d);
                i += 1;
                if d == '\\' && i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                } else if d == quote || d == '\n' {
                    break;
                }
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            out.extend([' ', ' ']);
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                out.push(if chars[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
            if i < chars.len() {
                out.extend([' ', ' ']);
                i += 2;
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.into_iter().collect()
}

/// Drop `__attribute__((...))` / `__declspec(...)` groups (balanced
/// parens) and stray `__extension__` everywhere.
fn filter_attr_groups(toks: Vec<Tok>) -> Vec<Tok> {
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0usize;
    while i < toks.len() {
        let t = &toks[i];
        if t.is_id("__extension__") {
            i += 1;
            continue;
        }
        if (t.is_id("__attribute__") || t.is_id("__attribute") || t.is_id("__declspec"))
            && toks.get(i + 1).is_some_and(|n| n.is_p("("))
        {
            let mut depth = 0i32;
            i += 1;
            while i < toks.len() {
                if toks[i].is_p("(") {
                    depth += 1;
                } else if toks[i].is_p(")") {
                    depth -= 1;
                    if depth <= 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            continue;
        }
        out.push(t.clone());
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------
// Preprocessor + include expansion
// ---------------------------------------------------------------------

const MAX_INCLUDE_DEPTH: usize = 8;

fn upsert_const(constants: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(slot) = constants.iter_mut().find(|(n, _)| n == name) {
        slot.1 = value.to_string();
    } else {
        constants.push((name.to_string(), value.to_string()));
    }
}

/// Rounds of object-like macro substitution (expansion depth cap).
const MAX_MACRO_ROUNDS: usize = 8;

struct CondFrame {
    parent_active: bool,
    active: bool,
    taken: bool,
    seen_else: bool,
}

/// Expand object-like macros in a token slice: each identifier token
/// naming a macro is replaced by the macro's token list (an empty
/// value deletes the identifier), iterated to a fixed point within
/// [`MAX_MACRO_ROUNDS`] rounds. Identifiers directly after `.`/`->`
/// (member names) and bare self-references (`#define X X`) are left
/// alone. Function-like macros are not expanded.
fn expand_macros(toks: Vec<Tok>, macros: &HashMap<String, Vec<Tok>>) -> Vec<Tok> {
    if macros.is_empty() {
        return toks;
    }
    let mut cur = toks;
    for _ in 0..MAX_MACRO_ROUNDS {
        let mut out: Vec<Tok> = Vec::with_capacity(cur.len());
        let mut changed = false;
        for (i, t) in cur.iter().enumerate() {
            if let Tok::Id(w) = t {
                let after_member = i > 0 && (cur[i - 1].is_p(".") || cur[i - 1].is_p("->"));
                if !after_member {
                    if let Some(val) = macros.get(w) {
                        let self_ref = val.len() == 1 && val[0].is_id(w.as_str());
                        if !self_ref {
                            out.extend(val.iter().cloned());
                            changed = true;
                            continue;
                        }
                    }
                }
            }
            out.push(t.clone());
        }
        cur = out;
        if !changed {
            break;
        }
    }
    cur
}

struct PpExpr<'a> {
    toks: Vec<Tok>,
    pos: usize,
    macros: &'a HashMap<String, Vec<Tok>>,
    defined: &'a HashSet<String>,
    depth: usize,
}

impl<'a> PpExpr<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn parse_or(&mut self) -> i64 {
        let mut v = self.parse_and();
        while self.peek().is_some_and(|t| t.is_p("||")) {
            self.pos += 1;
            let r = self.parse_and();
            v = i64::from(v != 0 || r != 0);
        }
        v
    }
    fn parse_and(&mut self) -> i64 {
        let mut v = self.parse_eq();
        while self.peek().is_some_and(|t| t.is_p("&&")) {
            self.pos += 1;
            let r = self.parse_eq();
            v = i64::from(v != 0 && r != 0);
        }
        v
    }
    fn parse_eq(&mut self) -> i64 {
        let mut v = self.parse_unary();
        loop {
            if self.peek().is_some_and(|t| t.is_p("==")) {
                self.pos += 1;
                v = i64::from(v == self.parse_unary());
            } else if self.peek().is_some_and(|t| t.is_p("!=")) {
                self.pos += 1;
                v = i64::from(v != self.parse_unary());
            } else {
                return v;
            }
        }
    }
    fn parse_unary(&mut self) -> i64 {
        if self.peek().is_some_and(|t| t.is_p("!")) {
            self.pos += 1;
            return i64::from(self.parse_unary() == 0);
        }
        if self.peek().is_some_and(|t| t.is_p("-")) {
            self.pos += 1;
            return -self.parse_unary();
        }
        self.parse_primary()
    }
    fn parse_primary(&mut self) -> i64 {
        match self.peek().cloned() {
            Some(t) if t.is_p("(") => {
                if self.depth >= 64 {
                    return 0;
                }
                self.pos += 1;
                self.depth += 1;
                let v = self.parse_or();
                self.depth -= 1;
                if self.peek().is_some_and(|x| x.is_p(")")) {
                    self.pos += 1;
                }
                v
            }
            Some(Tok::Num(s)) => {
                self.pos += 1;
                parse_int_literal(&s).unwrap_or(0)
            }
            Some(Tok::Id(w)) if w == "defined" => {
                self.pos += 1;
                let name = if self.peek().is_some_and(|t| t.is_p("(")) {
                    self.pos += 1;
                    let n = match self.peek().cloned() {
                        Some(Tok::Id(n)) => {
                            self.pos += 1;
                            n
                        }
                        _ => String::new(),
                    };
                    if self.peek().is_some_and(|t| t.is_p(")")) {
                        self.pos += 1;
                    }
                    n
                } else {
                    match self.peek().cloned() {
                        Some(Tok::Id(n)) => {
                            self.pos += 1;
                            n
                        }
                        _ => String::new(),
                    }
                };
                i64::from(self.defined.contains(&name))
            }
            Some(Tok::Id(w)) => {
                self.pos += 1;
                match w.as_str() {
                    "true" => 1,
                    _ => match self.macros.get(&w) {
                        Some(val) => {
                            parse_int_literal(&fmt_tokens(val).replace(' ', "")).unwrap_or(0)
                        }
                        None => 0,
                    },
                }
            }
            Some(_) => {
                self.pos += 1;
                0
            }
            None => 0,
        }
    }
}

/// Evaluate a `#if`/`#elif` expression; unparseable input is false.
fn eval_pp_expr(expr: &str, macros: &HashMap<String, Vec<Tok>>, defined: &HashSet<String>) -> bool {
    if expr.trim().is_empty() {
        return false;
    }
    let mut p = PpExpr {
        toks: tokenize(expr),
        pos: 0,
        macros,
        defined,
        depth: 0,
    };
    p.parse_or() != 0
}

fn first_ident(s: &str) -> String {
    s.trim_start()
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn expand_file(
    path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    constants: &mut Vec<(String, String)>,
    macros: &mut HashMap<String, Vec<Tok>>,
    defined: &mut HashSet<String>,
    is_root: bool,
) -> Result<Vec<Tok>, String> {
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => {
            if is_root {
                return Err(format!("{}: {e}", path.display()));
            }
            return Ok(Vec::new());
        }
    };
    if !is_root {
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !visited.insert(key) {
            return Ok(Vec::new());
        }
    } else {
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        visited.insert(key);
    }
    let no_comments = strip_comments(&text);
    let spliced = no_comments.replace("\\\r\n", " ").replace("\\\n", " ");
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut toks: Vec<Tok> = Vec::new();
    let mut buf = String::new();
    // Conditional-inclusion frames are per file; the defined-set and
    // macro table are shared across the include tree, in order.
    let mut conds: Vec<CondFrame> = Vec::new();
    let is_active = |conds: &Vec<CondFrame>| conds.last().map(|f| f.active).unwrap_or(true);
    for line in spliced.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') {
            if is_active(&conds) {
                buf.push_str(line);
                buf.push('\n');
            }
            continue;
        }
        let rest = trimmed[1..].trim_start();
        let kw_end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let (kw, arg) = rest.split_at(kw_end);
        match kw {
            "if" => {
                let parent = is_active(&conds);
                let v = parent && eval_pp_expr(arg, macros, defined);
                conds.push(CondFrame {
                    parent_active: parent,
                    active: v,
                    taken: v,
                    seen_else: false,
                });
            }
            "ifdef" | "ifndef" => {
                let parent = is_active(&conds);
                let mut v = defined.contains(&first_ident(arg));
                if kw == "ifndef" {
                    v = !v;
                }
                let v = parent && v;
                conds.push(CondFrame {
                    parent_active: parent,
                    active: v,
                    taken: v,
                    seen_else: false,
                });
            }
            "elif" => {
                if let Some(top) = conds.last_mut() {
                    if top.seen_else {
                        top.active = false;
                    } else if top.parent_active && !top.taken {
                        let v = eval_pp_expr(arg, macros, defined);
                        top.active = v;
                        top.taken = v;
                    } else {
                        top.active = false;
                    }
                }
            }
            "else" => {
                if let Some(top) = conds.last_mut() {
                    top.active = top.parent_active && !top.taken;
                    top.taken = true;
                    top.seen_else = true;
                }
            }
            "endif" => {
                conds.pop();
            }
            "define" => {
                if is_active(&conds) {
                    let arg = arg.trim_start();
                    let name_end = arg
                        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .unwrap_or(arg.len());
                    let name = &arg[..name_end];
                    let after = &arg[name_end..];
                    if !name.is_empty() {
                        defined.insert(name.to_string());
                        // Function-like macros (no space before '(')
                        // count as defined but are neither constants
                        // nor expanded.
                        if !after.starts_with('(') {
                            upsert_const(constants, name, after.trim());
                            macros.insert(name.to_string(), tokenize(after));
                        }
                    }
                }
            }
            "undef" => {
                if is_active(&conds) {
                    let name = first_ident(arg);
                    constants.retain(|(n, _)| n != &name);
                    macros.remove(&name);
                    defined.remove(&name);
                }
            }
            "include" => {
                if is_active(&conds) {
                    let arg = arg.trim_start();
                    if let Some(inner) = arg.strip_prefix('"') {
                        if let Some(end) = inner.find('"') {
                            let target = &inner[..end];
                            if depth < MAX_INCLUDE_DEPTH {
                                let cand = if Path::new(target).is_absolute() {
                                    PathBuf::from(target)
                                } else {
                                    dir.join(target)
                                };
                                let key =
                                    std::fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone());
                                if !visited.contains(&key) && cand.exists() {
                                    toks.extend(expand_macros(tokenize(&buf), macros));
                                    buf.clear();
                                    let child = expand_file(
                                        &cand,
                                        depth + 1,
                                        visited,
                                        constants,
                                        macros,
                                        defined,
                                        false,
                                    )?;
                                    toks.extend(child);
                                }
                            }
                        }
                    }
                }
                // <...> system includes and macro includes are skipped.
            }
            // #pragma/#error/#line and anything else: ignored.
            _ => {}
        }
    }
    toks.extend(expand_macros(tokenize(&buf), macros));
    Ok(toks)
}

// ---------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------

const CALLING_CONV: &[&str] = &[
    "__cdecl",
    "__stdcall",
    "__fastcall",
    "__thiscall",
    "__vectorcall",
    "_cdecl",
    "_stdcall",
    "_fastcall",
    "_thiscall",
    "_vectorcall",
];

/// Words that may continue a type but never name a declarator.
const TYPE_KEYWORDS: &[&str] = &[
    "const",
    "volatile",
    "restrict",
    "signed",
    "unsigned",
    "short",
    "long",
    "int",
    "char",
    "float",
    "double",
    "void",
    "bool",
    "_Bool",
    "wchar_t",
    "char16_t",
    "char32_t",
    "char8_t",
    "auto",
    "struct",
    "union",
    "class",
    "enum",
    "typename",
    "__int8",
    "__int16",
    "__int32",
    "__int64",
    "__int128",
    "__float128",
    "_Complex",
    "_Atomic",
    "__restrict__",
    "__const__",
    "__volatile__",
];

#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Spec {
    typedef_: bool,
    extern_: bool,
    static_: bool,
    virtual_: bool,
    friend_: bool,
    callconv: Option<&'static str>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AggKind {
    Struct,
    Union,
    Class,
}

impl AggKind {
    fn default_access(self) -> Access {
        match self {
            AggKind::Class => Access::Private,
            _ => Access::Public,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Public,
    Protected,
    Private,
}

impl Access {
    fn word(self) -> &'static str {
        match self {
            Access::Public => "public",
            Access::Protected => "protected",
            Access::Private => "private",
        }
    }
    fn from_word(w: &str) -> Option<Access> {
        match w {
            "public" => Some(Access::Public),
            "protected" => Some(Access::Protected),
            "private" => Some(Access::Private),
            _ => None,
        }
    }
}

struct FieldInfo {
    ty: String,
    name: String,
    offset: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Term {
    Semi,
    Body,
    Eof,
    CloseBrace,
}

struct MemberState {
    kind: AggKind,
    access: Access,
    fields: Vec<FieldInfo>,
    /// (field index, size opt) is not kept: converted fields suffice.
    sizes: Vec<Option<usize>>,
    offset: usize,
    known: bool,
    pending_bitfield: Option<usize>,
    has_virtual: bool,
}

impl MemberState {
    fn new(kind: AggKind, offset: usize, known: bool) -> Self {
        Self {
            kind,
            access: kind.default_access(),
            fields: Vec::new(),
            sizes: Vec::new(),
            offset,
            known,
            pending_bitfield: None,
            has_virtual: false,
        }
    }

    fn flush_bitfield(&mut self) {
        if let Some(c) = self.pending_bitfield.take() {
            self.offset = self.offset.saturating_add(c);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_field(
        &mut self,
        ty: String,
        name: String,
        size: Option<usize>,
        align: usize,
        bitfield_container: Option<usize>,
    ) {
        match self.kind {
            AggKind::Union => {
                self.fields.push(FieldInfo {
                    ty,
                    name,
                    offset: 0,
                });
                self.sizes.push(size);
                if size.is_none() {
                    self.known = false;
                }
            }
            _ => {
                if let Some(container) = bitfield_container {
                    if self.pending_bitfield.is_none() {
                        let a = align.max(1);
                        self.offset = align_up(self.offset, a);
                        // Container size is charged on flush, so
                        // sibling bitfields share this start offset.
                        self.pending_bitfield = Some(container);
                    }
                    let start = self.offset;
                    self.fields.push(FieldInfo {
                        ty,
                        name,
                        offset: start,
                    });
                    self.sizes.push(Some(0));
                } else {
                    self.flush_bitfield();
                    let a = align.max(1);
                    self.offset = align_up(self.offset, a);
                    self.fields.push(FieldInfo {
                        ty,
                        name,
                        offset: self.offset,
                    });
                    match size {
                        Some(s) => self.offset = self.offset.saturating_add(s),
                        None => self.known = false,
                    }
                    self.sizes.push(size);
                }
            }
        }
    }

    /// Splice an anonymous nested aggregate's fields into this state
    /// (its offsets were computed from this state's start offset).
    fn absorb(&mut self, other: MemberState) {
        if other.kind == AggKind::Union && self.kind != AggKind::Union {
            // Union fields were recorded at 0; shift them to the
            // current offset and charge the union's total size.
            let union_total = if other.sizes.iter().all(|s| s.is_some()) {
                other.sizes.iter().filter_map(|s| *s).max().or(Some(0))
            } else {
                None
            };
            self.flush_bitfield();
            match union_total {
                Some(u) => {
                    self.offset = align_up(self.offset, u.clamp(1, 8));
                }
                None => self.known = false,
            }
            let base = self.offset;
            let mut fields = other.fields;
            for f in &mut fields {
                f.offset = f.offset.saturating_add(base);
            }
            self.fields.extend(fields);
            self.sizes.extend(other.sizes);
            match union_total {
                Some(u) => self.offset = self.offset.saturating_add(u),
                None => {}
            }
            self.known = self.known && other.known;
            self.has_virtual |= other.has_virtual;
            return;
        }
        self.fields.extend(other.fields);
        self.sizes.extend(other.sizes);
        if self.kind != AggKind::Union {
            self.offset = other.offset;
            self.pending_bitfield = other.pending_bitfield;
        }
        self.known = self.known && other.known;
        self.has_virtual |= other.has_virtual;
    }

    fn total_size(&mut self) -> Option<usize> {
        if !self.known {
            return None;
        }
        self.flush_bitfield();
        match self.kind {
            AggKind::Union => {
                if self.sizes.iter().all(|s| s.is_some()) {
                    self.sizes.iter().filter_map(|s| *s).max().or(Some(0))
                } else {
                    None
                }
            }
            // offset started at some base for spliced aggregates; the
            // caller only uses total_size for a fresh state (base 0).
            _ => Some(self.offset),
        }
    }

    fn into_fields(self) -> Vec<(String, String, usize)> {
        self.fields
            .into_iter()
            .map(|f| (f.ty, f.name, f.offset))
            .collect()
    }
}

fn align_up(v: usize, a: usize) -> usize {
    if a <= 1 {
        return v;
    }
    v.div_ceil(a).saturating_mul(a)
}

struct Accum {
    types: Vec<LocalType>,
    /// qualified and short name -> size when known.
    sizes: HashMap<String, Option<usize>>,
    /// typedef alias (qualified and short) -> underlying type text.
    typedefs: HashMap<String, String>,
    prototypes: Vec<(String, String)>,
    proto_seen: HashSet<String>,
    extern_vars: Vec<String>,
}

impl Accum {
    fn new() -> Self {
        Self {
            types: Vec::new(),
            sizes: HashMap::new(),
            typedefs: HashMap::new(),
            prototypes: Vec::new(),
            proto_seen: HashSet::new(),
            extern_vars: Vec::new(),
        }
    }

    fn register_type(&mut self, lt: LocalType, size: Option<usize>) {
        let short = lt.name.rsplit("::").next().unwrap_or(&lt.name).to_string();
        self.sizes.entry(lt.name.clone()).or_insert(size);
        self.sizes.entry(short).or_insert(size);
        if let Some(existing) = self.types.iter_mut().find(|t| t.name == lt.name) {
            // Upgrade a forward-declaration stub to a later definition.
            if existing.fields.is_empty() && existing.size == 0 && !lt.fields.is_empty() {
                *existing = lt;
            }
            return;
        }
        self.types.push(lt);
    }

    fn register_typedef(
        &mut self,
        qualified: &str,
        underlying: &str,
        lt: LocalType,
        size: Option<usize>,
    ) {
        let short = qualified
            .rsplit("::")
            .next()
            .unwrap_or(qualified)
            .to_string();
        self.typedefs
            .insert(qualified.to_string(), underlying.to_string());
        self.typedefs
            .entry(short)
            .or_insert_with(|| underlying.to_string());
        self.register_type(lt, size);
    }

    fn size_of_text(&self, text: &str) -> Option<usize> {
        size_of_text(text, &self.typedefs, &self.sizes, &mut HashSet::new())
    }
}

fn strip_angle_groups(text: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    for c in text.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = (depth - 1).max(0),
            _ => {
                if depth == 0 {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn idents_of(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() || c == '_' {
            cur.push(c);
        } else if !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn size_of_text(
    text: &str,
    typedefs: &HashMap<String, String>,
    sizes: &HashMap<String, Option<usize>>,
    seen: &mut HashSet<String>,
) -> Option<usize> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let flat = strip_angle_groups(trimmed);
    if flat.contains("(*") || flat.contains('*') || flat.trim_end().ends_with('&') {
        return Some(8);
    }
    let words = idents_of(&flat);
    if let Some(pos) = words
        .iter()
        .position(|w| matches!(w.as_str(), "struct" | "union" | "class" | "enum"))
    {
        let tag = words[pos + 1..].join("::");
        let short = words.last().cloned().unwrap_or_default();
        if let Some(s) = sizes.get(&tag).copied().flatten() {
            return Some(s);
        }
        if let Some(s) = sizes.get(&short).copied().flatten() {
            return Some(s);
        }
        if words[pos] == "enum" {
            return Some(4);
        }
        return None;
    }
    let core: Vec<&str> = words
        .iter()
        .map(String::as_str)
        .filter(|w| {
            !matches!(
                *w,
                "const" | "volatile" | "restrict" | "signed" | "unsigned" | "typename"
            )
        })
        .collect();
    match core.as_slice() {
        [] => {
            if words.iter().any(|w| w == "unsigned" || w == "signed") {
                Some(4)
            } else {
                None
            }
        }
        ["void"] => None,
        ["bool"] | ["_Bool"] | ["char"] | ["char8_t"] => Some(1),
        ["short"] | ["short", "int"] => Some(2),
        ["int"] => Some(4),
        ["long"] | ["long", "int"] | ["long", "long"] | ["long", "long", "int"] => Some(8),
        ["float"] => Some(4),
        ["double"] => Some(8),
        ["long", "double"] => Some(16),
        ["wchar_t"] => Some(4),
        ["char16_t"] => Some(2),
        ["char32_t"] => Some(4),
        ["__int8"] => Some(1),
        ["__int16"] => Some(2),
        ["__int32"] => Some(4),
        ["__int64"] => Some(8),
        ["__int128"] => Some(16),
        [single] => {
            if !seen.insert((*single).to_string()) {
                return None;
            }
            if let Some(under) = typedefs.get(*single) {
                let r = size_of_text(under, typedefs, sizes, seen);
                seen.remove(*single);
                return r;
            }
            if let Some(s) = sizes.get(*single).copied().flatten() {
                return Some(s);
            }
            None
        }
        _ => None,
    }
}

/// Parse an integer literal token (`0x10`, `077`, `42u`, `'a'`, with
/// an optional leading `-` already folded by the caller).
fn parse_int_literal(s: &str) -> Option<i64> {
    let mut t = s.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 3 {
        let inner = &t[1..t.len() - 1];
        let c = if let Some(rest) = inner.strip_prefix("\\x") {
            u8::from_str_radix(rest, 16).ok()?
        } else {
            inner.chars().next()? as u8
        };
        return Some(c as i64);
    }
    let (neg, rest) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    t = rest;
    let v = if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else if let Some(bin) = t.strip_prefix("0b") {
        i64::from_str_radix(bin, 2).ok()?
    } else if t.len() > 1 && t.starts_with('0') {
        i64::from_str_radix(t, 8).ok()?
    } else {
        t.parse::<i64>().ok()?
    };
    Some(if neg { -v } else { v })
}

fn join_scope(scope: &str, name: &str) -> String {
    if name.contains("::") || scope.is_empty() {
        name.trim_start_matches("::").to_string()
    } else {
        format!("{scope}::{name}")
    }
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    acc: Accum,
    constants: Vec<(String, String)>,
    depth: usize,
}

const MAX_NESTING: usize = 64;

impl Parser {
    fn new(toks: Vec<Tok>, constants: Vec<(String, String)>) -> Self {
        Self {
            toks,
            pos: 0,
            acc: Accum::new(),
            constants,
            depth: 0,
        }
    }

    fn into_parsed(self) -> ParsedHeader {
        ParsedHeader {
            types: self.acc.types,
            constants: self.constants,
            prototypes: self.acc.prototypes,
            extern_vars: self.acc.extern_vars,
        }
    }

    fn run(&mut self) {
        self.toplevel("");
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn peek_at(&self, off: usize) -> Option<&Tok> {
        self.toks.get(self.pos + off)
    }
    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn eat_p(&mut self, s: &str) -> bool {
        if self.peek().is_some_and(|t| t.is_p(s)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn eat_id(&mut self, s: &str) -> bool {
        if self.peek().is_some_and(|t| t.is_id(s)) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn skip_balanced(&mut self, open: &str, close: &str) {
        if !self.eat_p(open) {
            return;
        }
        let mut depth = 1i32;
        while depth > 0 {
            match self.bump() {
                None => break,
                Some(t) if t.is_p(open) => depth += 1,
                Some(t) if t.is_p(close) => depth -= 1,
                Some(_) => {}
            }
        }
    }

    fn skip_angle(&mut self) {
        if !self.eat_p("<") {
            return;
        }
        let mut depth = 1i32;
        while depth > 0 {
            match self.bump() {
                None => break,
                Some(t) if t.is_p("<") => depth += 1,
                Some(t) if t.is_p(">") => depth -= 1,
                Some(t) if t.is_p(">>") => depth = (depth - 2).max(0),
                Some(_) => {}
            }
        }
    }

    fn toplevel(&mut self, scope: &str) {
        loop {
            match self.peek() {
                None => return,
                Some(t) if t.is_p(";") => {
                    self.pos += 1;
                }
                Some(t) if t.is_p("}") => {
                    self.pos += 1;
                    return;
                }
                _ => self.decl(scope, None),
            }
        }
    }

    /// Parse one declaration. `member` is `Some` inside an aggregate
    /// body (then `scope` is the aggregate's qualified name).
    fn decl(&mut self, scope: &str, member: Option<&mut MemberState>) {
        // Namespace / using are handled before specifiers.
        if self.peek().is_some_and(|t| t.is_id("namespace")) {
            self.bump();
            let mut parts: Vec<String> = Vec::new();
            loop {
                match self.peek().cloned() {
                    Some(Tok::Id(w)) => {
                        parts.push(w);
                        self.pos += 1;
                    }
                    Some(t) if t.is_p("::") => {
                        self.pos += 1;
                    }
                    _ => break,
                }
            }
            if self.eat_p("=") {
                self.skip_to_semi();
                return;
            }
            if self.eat_p("{") {
                if self.depth >= MAX_NESTING {
                    self.skip_balanced_rest("{", "}");
                    return;
                }
                let chain = parts.join("::");
                let inner = join_scope(scope, &chain);
                self.depth += 1;
                self.toplevel(&inner);
                self.depth -= 1;
            } else {
                self.eat_p(";");
            }
            return;
        }
        if self.peek().is_some_and(|t| t.is_id("using")) {
            self.using_decl(scope);
            return;
        }

        let mut spec = Spec::default();
        loop {
            let word = match self.peek() {
                Some(Tok::Id(w)) => w.clone(),
                _ => break,
            };
            match word.as_str() {
                "typedef" => {
                    spec.typedef_ = true;
                    self.pos += 1;
                }
                "extern" => {
                    spec.extern_ = true;
                    self.pos += 1;
                    if matches!(self.peek(), Some(Tok::Str(_))) {
                        self.pos += 1; // linkage string, e.g. "C"
                        if self.eat_p("{") {
                            if self.depth >= MAX_NESTING {
                                self.skip_balanced_rest("{", "}");
                            } else {
                                self.depth += 1;
                                self.toplevel(scope);
                                self.depth -= 1;
                            }
                            return;
                        }
                        break;
                    }
                }
                "static" => {
                    spec.static_ = true;
                    self.pos += 1;
                }
                "virtual" => {
                    spec.virtual_ = true;
                    self.pos += 1;
                }
                "friend" => {
                    self.pos += 1;
                    self.skip_decl_raw();
                    return;
                }
                "template" => {
                    self.pos += 1;
                    if self.peek().is_some_and(|t| t.is_p("<")) {
                        self.skip_angle();
                    }
                }
                "export" | "inline" | "__inline" | "__inline__" | "__forceinline" | "constexpr"
                | "consteval" | "constinit" | "explicit" | "mutable" | "register"
                | "thread_local" | "__thread" | "_Noreturn" | "noreturn" | "__extension__" => {
                    self.pos += 1;
                }
                "static_assert" | "asm" | "__asm" | "__asm__" => {
                    self.pos += 1;
                    if self.peek().is_some_and(|t| t.is_p("(")) {
                        self.skip_balanced("(", ")");
                    }
                    self.eat_p(";");
                    return;
                }
                w if CALLING_CONV.contains(&w) => {
                    spec.callconv = CALLING_CONV.iter().find(|c| **c == w).copied();
                    self.pos += 1;
                }
                _ => break,
            }
        }

        if self.depth >= MAX_NESTING {
            self.skip_decl_raw();
            return;
        }

        if let Some(t) = self.peek().cloned() {
            if matches!(t.id(), Some("struct" | "union" | "class")) {
                self.aggregate_decl(scope, member, spec);
                return;
            }
            if t.is_id("enum") {
                self.enum_decl(scope, member, spec);
                return;
            }
        }

        let (header, _term) = self.collect_header();
        self.process_header(header, spec, scope, member, None);
    }

    fn using_decl(&mut self, scope: &str) {
        self.pos += 1; // using
        if self.eat_id("namespace") {
            self.skip_to_semi();
            return;
        }
        if self.eat_id("enum") {
            self.skip_to_semi();
            return;
        }
        // `using Name = Type;` alias, or bare `using Ns::x;` (skip).
        let save = self.pos;
        if let Some(Tok::Id(name)) = self.peek().cloned() {
            if self.peek_at(1).is_some_and(|t| t.is_p("=")) {
                self.pos += 2;
                let (toks, _term) = self.collect_header();
                let type_text = fmt_tokens(&toks);
                let qname = join_scope(scope, &name);
                let size = self.acc.size_of_text(&type_text);
                let lt = LocalType {
                    name: qname.clone(),
                    size: size.unwrap_or(0),
                    fields: Vec::new(),
                };
                self.acc.register_typedef(&qname, &type_text, lt, size);
                return;
            }
        }
        self.pos = save;
        self.skip_to_semi();
    }

    fn skip_to_semi(&mut self) {
        let mut pd = 0i32;
        let mut bd = 0i32;
        loop {
            match self.peek().cloned() {
                None => return,
                Some(t) if t.is_p(";") && pd == 0 && bd == 0 => {
                    self.pos += 1;
                    return;
                }
                Some(t) if t.is_p("}") && pd == 0 && bd == 0 => return,
                Some(t) if t.is_p("(") => {
                    pd += 1;
                    self.pos += 1;
                }
                Some(t) if t.is_p(")") => {
                    pd = (pd - 1).max(0);
                    self.pos += 1;
                }
                Some(t) if t.is_p("[") => {
                    bd += 1;
                    self.pos += 1;
                }
                Some(t) if t.is_p("]") => {
                    bd = (bd - 1).max(0);
                    self.pos += 1;
                }
                Some(t) if t.is_p("{") && pd == 0 && bd == 0 => {
                    self.skip_balanced("{", "}");
                }
                Some(_) => self.pos += 1,
            }
        }
    }

    /// Skip one raw declaration (friend, depth overflow): to `;` or
    /// past a balanced body.
    fn skip_decl_raw(&mut self) {
        let mut pd = 0i32;
        loop {
            match self.peek().cloned() {
                None => return,
                Some(t) if t.is_p(";") && pd == 0 => {
                    self.pos += 1;
                    return;
                }
                Some(t) if t.is_p("}") && pd == 0 => return,
                Some(t) if t.is_p("{") && pd == 0 => {
                    self.skip_balanced("{", "}");
                    self.eat_p(";");
                    return;
                }
                Some(t) if t.is_p("(") => {
                    pd += 1;
                    self.pos += 1;
                }
                Some(t) if t.is_p(")") => {
                    pd = (pd - 1).max(0);
                    self.pos += 1;
                }
                Some(_) => self.pos += 1,
            }
        }
    }

    fn skip_balanced_rest(&mut self, open: &str, close: &str) {
        // Opening token already consumed.
        let mut depth = 1i32;
        while depth > 0 {
            match self.bump() {
                None => break,
                Some(t) if t.is_p(open) => depth += 1,
                Some(t) if t.is_p(close) => depth -= 1,
                Some(_) => {}
            }
        }
    }

    /// Collect tokens up to (and consuming) a top-level `;`, a
    /// function body `{...}` (skipped balanced), EOF, or an
    /// unconsumed top-level `}`. Brace initializers are skipped and
    /// dropped from the token stream.
    fn collect_header(&mut self) -> (Vec<Tok>, Term) {
        let mut toks: Vec<Tok> = Vec::new();
        let mut pd = 0i32;
        let mut bd = 0i32;
        loop {
            let t = match self.peek().cloned() {
                None => return (toks, Term::Eof),
                Some(t) => t,
            };
            if t.is_p(";") && pd == 0 && bd == 0 {
                self.pos += 1;
                return (toks, Term::Semi);
            }
            if t.is_p("}") && pd == 0 && bd == 0 {
                return (toks, Term::CloseBrace);
            }
            if t.is_p("{") && pd == 0 && bd == 0 {
                // A function body follows a function declarator with
                // no constructor-init `:`; anything else is a brace
                // initializer (dropped).
                let is_func = analyze_decl(&toks, &[]).kind == DeclKind::Func;
                let has_init_colon = toks.iter().any(|x| x.is_p(":"));
                self.pos += 1;
                self.skip_balanced_rest("{", "}");
                if is_func && !has_init_colon {
                    return (toks, Term::Body);
                }
                continue;
            }
            match t {
                Tok::P(ref p) if p == "(" => pd += 1,
                Tok::P(ref p) if p == ")" => pd = (pd - 1).max(0),
                Tok::P(ref p) if p == "[" => bd += 1,
                Tok::P(ref p) if p == "]" => bd = (bd - 1).max(0),
                _ => {}
            }
            toks.push(t);
            self.pos += 1;
        }
    }

    fn parse_qualified_chain(&mut self) -> (String, Vec<Tok>) {
        let mut parts: Vec<String> = Vec::new();
        let mut toks: Vec<Tok> = Vec::new();
        loop {
            match self.peek().cloned() {
                Some(Tok::Id(w)) => {
                    parts.push(w.clone());
                    toks.push(Tok::Id(w));
                    self.pos += 1;
                }
                _ => break,
            }
            if self.peek().is_some_and(|t| t.is_p("::"))
                && matches!(self.peek_at(1), Some(Tok::Id(_)))
            {
                toks.push(Tok::P("::".to_string()));
                self.pos += 1;
                continue;
            }
            break;
        }
        (parts.join("::"), toks)
    }

    fn aggregate_decl(&mut self, scope: &str, mut member: Option<&mut MemberState>, spec: Spec) {
        let kind_word = self.bump().and_then(|t| t.id().map(str::to_string));
        let kind = match kind_word.as_deref() {
            Some("union") => AggKind::Union,
            Some("class") => AggKind::Class,
            _ => AggKind::Struct,
        };
        // Optional attribute-like leftovers are pre-filtered; a
        // calling convention cannot precede a tag.
        let (tag, tag_toks) = if matches!(self.peek(), Some(Tok::Id(_))) {
            self.parse_qualified_chain()
        } else {
            (String::new(), Vec::new())
        };
        self.eat_id("final");
        // Base list for class/struct (`: public Base, ...`), up to `{`/`;`.
        let mut base_toks: Vec<Tok> = Vec::new();
        if self.peek().is_some_and(|t| t.is_p(":")) {
            self.pos += 1;
            let mut pd = 0i32;
            let mut bd = 0i32;
            loop {
                match self.peek().cloned() {
                    None => break,
                    Some(t) if (t.is_p("{") || t.is_p(";")) && pd == 0 && bd == 0 => break,
                    Some(t) => {
                        match t {
                            Tok::P(ref p) if p == "(" => pd += 1,
                            Tok::P(ref p) if p == ")" => pd = (pd - 1).max(0),
                            Tok::P(ref p) if p == "[" => bd += 1,
                            Tok::P(ref p) if p == "]" => bd = (bd - 1).max(0),
                            _ => {}
                        }
                        base_toks.push(t);
                        self.pos += 1;
                    }
                }
            }
        }
        let qname = if tag.is_empty() {
            String::new()
        } else {
            join_scope(scope, &tag)
        };

        if self.peek().is_some_and(|t| t.is_p("{")) {
            self.pos += 1;
            let bases = parse_bases(&base_toks);
            self.depth += 1;
            let start_offset = match &member {
                Some(m) if kind != AggKind::Union && tag.is_empty() => m.offset,
                _ => 0,
            };
            let start_known = match &member {
                Some(m) if tag.is_empty() => m.known,
                _ => true,
            };
            let mut state = self.members(
                kind,
                if qname.is_empty() { scope } else { &qname },
                start_offset,
                start_known,
                &bases,
            );
            self.depth -= 1;
            self.eat_p("}");
            let has_bases = !bases.is_empty();
            let size = if has_bases || state.has_virtual {
                None
            } else {
                state.total_size()
            };
            // Anonymous aggregate inside an aggregate: splice fields
            // (a trailing declarator after it is then parsed as its
            // own declaration and dropped — spliced fields already
            // describe the layout).
            let mut template: Option<(usize, Vec<(String, String, usize)>)> = None;
            if tag.is_empty() {
                if let Some(m) = member.as_deref_mut() {
                    m.absorb(state);
                    return;
                }
                // Anonymous at namespace scope: members (protos,
                // typedefs) already recorded; nothing to register.
                if self.eat_p(";") {
                    return;
                }
                let mut type_toks = vec![Tok::Id(kind_word.unwrap_or_default())];
                type_toks.extend(tag_toks);
                self.declarator_tail(type_toks, spec, scope, None, None);
                return;
            }
            let fields = state.into_fields();
            if spec.typedef_ {
                template = Some((size.unwrap_or(0), Vec::new()));
            }
            self.acc.register_type(
                LocalType {
                    name: qname.clone(),
                    size: size.unwrap_or(0),
                    fields,
                },
                size,
            );
            if self.eat_p(";") {
                return;
            }
            let mut type_toks = vec![Tok::Id(kind_word.unwrap_or_default())];
            type_toks.extend(tag_toks);
            let tmpl = template;
            self.declarator_tail(type_toks, spec, scope, member, tmpl);
            return;
        }

        // No body: forward declaration (`struct Foo;`) or a type
        // reference feeding declarators (`struct Foo *p;`).
        if !tag.is_empty() {
            self.acc.register_type(
                LocalType {
                    name: qname.clone(),
                    size: 0,
                    fields: Vec::new(),
                },
                None,
            );
        }
        if self.eat_p(";") {
            return;
        }
        let mut type_toks = vec![Tok::Id(kind_word.unwrap_or_default())];
        type_toks.extend(tag_toks);
        self.declarator_tail(type_toks, spec, scope, member, None);
    }

    fn declarator_tail(
        &mut self,
        type_toks: Vec<Tok>,
        spec: Spec,
        scope: &str,
        member: Option<&mut MemberState>,
        agg_template: Option<(usize, Vec<(String, String, usize)>)>,
    ) {
        let (rest, _term) = self.collect_header();
        let mut header = type_toks;
        header.extend(rest);
        self.process_header(header, spec, scope, member, agg_template);
    }

    fn enum_decl(&mut self, scope: &str, member: Option<&mut MemberState>, spec: Spec) {
        self.pos += 1; // enum
        if self
            .peek()
            .is_some_and(|t| t.is_id("class") || t.is_id("struct"))
        {
            self.pos += 1;
        }
        let (tag, tag_toks) = if matches!(self.peek(), Some(Tok::Id(_))) {
            self.parse_qualified_chain()
        } else {
            (String::new(), Vec::new())
        };
        // Optional `: base-type` up to `{` / `;`.
        let mut base_toks: Vec<Tok> = Vec::new();
        if self.eat_p(":") {
            loop {
                match self.peek().cloned() {
                    None => break,
                    Some(t) if t.is_p("{") || t.is_p(";") => break,
                    Some(t) => {
                        base_toks.push(t);
                        self.pos += 1;
                    }
                }
            }
        }
        let qname = if tag.is_empty() {
            String::new()
        } else {
            join_scope(scope, &tag)
        };
        let mut enumerators: Vec<String> = Vec::new();
        if self.peek().is_some_and(|t| t.is_p("{")) {
            self.pos += 1;
            let mut next_val: Option<i64> = Some(0);
            loop {
                // Skip stray commas / attributes are pre-filtered.
                while self.eat_p(",") {}
                match self.peek().cloned() {
                    None => break,
                    Some(t) if t.is_p("}") => break,
                    Some(Tok::Id(name)) => {
                        self.pos += 1;
                        let value_str: String;
                        if self.eat_p("=") {
                            let mut expr: Vec<Tok> = Vec::new();
                            let mut pd = 0i32;
                            let mut bd = 0i32;
                            loop {
                                match self.peek().cloned() {
                                    None => break,
                                    Some(t)
                                        if (t.is_p(",") || t.is_p("}")) && pd == 0 && bd == 0 =>
                                    {
                                        break;
                                    }
                                    Some(t) => {
                                        match t {
                                            Tok::P(ref p) if p == "(" => pd += 1,
                                            Tok::P(ref p) if p == ")" => pd = (pd - 1).max(0),
                                            Tok::P(ref p) if p == "[" => bd += 1,
                                            Tok::P(ref p) if p == "]" => bd = (bd - 1).max(0),
                                            _ => {}
                                        }
                                        expr.push(t);
                                        self.pos += 1;
                                    }
                                }
                            }
                            let raw = fmt_tokens(&expr);
                            match parse_int_literal(&raw.replace(' ', "")) {
                                Some(v) => {
                                    value_str = v.to_string();
                                    next_val = Some(v.saturating_add(1));
                                }
                                None => {
                                    value_str = raw;
                                    next_val = None;
                                }
                            }
                        } else {
                            value_str = next_val.map(|v| v.to_string()).unwrap_or_default();
                            next_val = next_val.map(|v| v.saturating_add(1));
                        }
                        upsert_const(&mut self.constants, &name, &value_str);
                        enumerators.push(name);
                    }
                    Some(_) => {
                        self.pos += 1;
                    }
                }
            }
            self.eat_p("}");
        }
        let size = if base_toks.is_empty() {
            Some(4usize)
        } else {
            self.acc.size_of_text(&fmt_tokens(&base_toks))
        };
        if !tag.is_empty() {
            let field_ty = qname.clone();
            let fields = enumerators
                .iter()
                .map(|n| (field_ty.clone(), n.clone(), 0usize))
                .collect::<Vec<_>>();
            self.acc.register_type(
                LocalType {
                    name: qname.clone(),
                    size: size.unwrap_or(4),
                    fields,
                },
                size,
            );
        }
        if self.eat_p(";") {
            return;
        }
        let mut type_toks = vec![Tok::Id("enum".to_string())];
        type_toks.extend(tag_toks);
        let tmpl = if spec.typedef_ && !tag.is_empty() {
            Some((size.unwrap_or(4), Vec::new()))
        } else {
            None
        };
        self.declarator_tail(type_toks, spec, scope, member, tmpl);
    }

    fn members(
        &mut self,
        kind: AggKind,
        qname: &str,
        start_offset: usize,
        start_known: bool,
        bases: &[String],
    ) -> MemberState {
        let mut state = MemberState::new(kind, start_offset, start_known);
        for b in bases {
            state.fields.push(FieldInfo {
                ty: b.clone(),
                name: format!("base:{b}"),
                offset: 0,
            });
            state.sizes.push(None);
        }
        loop {
            match self.peek().cloned() {
                None => break,
                Some(t) if t.is_p("}") => break,
                Some(t) if t.is_p(";") => {
                    self.pos += 1;
                }
                Some(Tok::Id(w)) => {
                    if let Some(acc) = Access::from_word(&w) {
                        if self.peek_at(1).is_some_and(|x| x.is_p(":")) {
                            state.access = acc;
                            self.pos += 2;
                            continue;
                        }
                    }
                    self.decl_member(qname, &mut state);
                }
                Some(_) => {
                    self.decl_member(qname, &mut state);
                }
            }
        }
        state
    }

    fn decl_member(&mut self, qname: &str, state: &mut MemberState) {
        // Access labels are handled by the caller loop.
        let before = self.pos;
        self.decl(qname, Some(state));
        if self.pos == before {
            self.pos += 1; // guarantee progress
        }
    }

    fn process_header(
        &mut self,
        header: Vec<Tok>,
        spec_in: Spec,
        scope: &str,
        mut member: Option<&mut MemberState>,
        agg_template: Option<(usize, Vec<(String, String, usize)>)>,
    ) {
        let (mut spec, toks) = extract_specs(header);
        merge_spec(&mut spec, spec_in);
        if spec.friend_ {
            return;
        }
        let chunks = split_top_commas(&toks);
        let mut inherited_type: Vec<Tok> = Vec::new();
        for (idx, chunk) in chunks.iter().enumerate() {
            if chunk.is_empty() {
                continue;
            }
            let inherited: Vec<Tok> = if idx == 0 {
                Vec::new()
            } else {
                inherited_type.clone()
            };
            let info = analyze_decl(chunk, &inherited);
            if idx == 0 {
                inherited_type = info.type_toks.clone();
            }
            let raw = {
                let mut full: Vec<Tok> = Vec::new();
                if idx > 0 {
                    full.extend(inherited.iter().cloned());
                }
                full.extend(chunk.iter().cloned());
                format!("{};", fmt_tokens(&full))
            };
            self.apply_decl_info(
                info,
                &raw,
                spec,
                scope,
                member.as_deref_mut(),
                &agg_template,
            );
        }
    }

    fn apply_decl_info(
        &mut self,
        info: DeclInfo,
        raw: &str,
        spec: Spec,
        scope: &str,
        mut member: Option<&mut MemberState>,
        agg_template: &Option<(usize, Vec<(String, String, usize)>)>,
    ) {
        let name = match &info.name {
            Some(n) => n.clone(),
            None => {
                // Unnamed bitfield padding inside an aggregate still
                // reserves its container.
                if let (Some(m), Some(w)) = (member, &info.bitfield) {
                    let container = self
                        .acc
                        .size_of_text(&fmt_tokens(&info.type_toks))
                        .unwrap_or(1);
                    let _ = w;
                    if m.pending_bitfield.is_none() {
                        m.offset = align_up(m.offset, container.max(1));
                        m.pending_bitfield = Some(container);
                    }
                }
                return;
            }
        };
        if spec.typedef_ {
            let qname = join_scope(scope, &name);
            match info.kind {
                DeclKind::FnPtr => {
                    let type_text = fnptr_type_text(&info);
                    let lt = LocalType {
                        name: qname.clone(),
                        size: 0,
                        fields: vec![(type_text.clone(), name.clone(), 0)],
                    };
                    self.acc.register_typedef(&qname, &type_text, lt, Some(8));
                }
                DeclKind::Func => {
                    let (text, _suffix) = proto_parts(&info, spec, &name);
                    let lt = LocalType {
                        name: qname.clone(),
                        size: 0,
                        fields: vec![(text, name.clone(), 0)],
                    };
                    self.acc
                        .register_typedef(&qname, &fmt_tokens(&info.type_toks), lt, None);
                }
                DeclKind::Var => {
                    let type_text = fmt_tokens(&info.type_toks);
                    let (size, fields) = match agg_template {
                        Some((s, f)) => (*s, f.clone()),
                        None => (self.acc.size_of_text(&type_text).unwrap_or(0), Vec::new()),
                    };
                    let lt = LocalType {
                        name: qname.clone(),
                        size,
                        fields,
                    };
                    let sz = self.acc.size_of_text(&type_text);
                    self.acc.register_typedef(&qname, &type_text, lt, sz);
                }
            }
            return;
        }

        match info.kind {
            DeclKind::Func => {
                if let Some(m) = member.as_deref_mut() {
                    if spec.virtual_ {
                        m.has_virtual = true;
                    }
                }
                let qname = qualified_decl_name(scope, &name, member.is_some());
                let (text, _s) = proto_parts(&info, spec, &qname);
                if self.acc.proto_seen.insert(text.clone()) {
                    self.acc.prototypes.push((qname, text));
                }
            }
            DeclKind::FnPtr | DeclKind::Var => {
                if let Some(m) = member.as_deref_mut() {
                    if spec.static_ {
                        // No layout slot; surface with the externs.
                        self.acc.extern_vars.push(raw.to_string());
                        return;
                    }
                    let (ty, elem_size) = field_type_and_size(self, &info);
                    let ty = if m.access != m.kind.default_access() {
                        format!("{} {}", m.access.word(), ty)
                    } else {
                        ty
                    };
                    let mut display_name = name.clone();
                    for b in &info.array_bounds {
                        display_name.push_str(&format!("[{b}]"));
                    }
                    let bitfield_container = info.bitfield.as_ref().map(|_| elem_size.unwrap_or(1));
                    if let Some(w) = &info.bitfield {
                        display_name.push_str(&format!(":{w}"));
                    }
                    let size = match bitfield_container {
                        Some(_) => Some(0),
                        None => array_total_size(elem_size, &info.array_bounds),
                    };
                    let align = array_align(elem_size);
                    m.add_field(ty, display_name, size, align, bitfield_container);
                } else {
                    self.acc.extern_vars.push(raw.to_string());
                }
            }
        }
    }
}

fn merge_spec(dst: &mut Spec, src: Spec) {
    dst.typedef_ |= src.typedef_;
    dst.extern_ |= src.extern_;
    dst.static_ |= src.static_;
    dst.virtual_ |= src.virtual_;
    dst.friend_ |= src.friend_;
    if dst.callconv.is_none() {
        dst.callconv = src.callconv;
    }
}

fn parse_bases(toks: &[Tok]) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in split_top_commas(toks) {
        let kept: Vec<Tok> = chunk
            .into_iter()
            .filter(|t| !matches!(t.id(), Some("public" | "private" | "protected" | "virtual")))
            .collect();
        if !kept.is_empty() {
            out.push(fmt_tokens(&kept).trim_start_matches("::").to_string());
        }
    }
    out
}

/// Split at top-level commas. Angle-bracket depth is tracked only
/// when `<` follows an identifier/`>`/`::` (template heuristic).
fn split_top_commas(toks: &[Tok]) -> Vec<Vec<Tok>> {
    let mut chunks: Vec<Vec<Tok>> = Vec::new();
    let mut cur: Vec<Tok> = Vec::new();
    let (mut pd, mut bd, mut ad) = (0i32, 0i32, 0i32);
    for (i, t) in toks.iter().enumerate() {
        if t.is_p("(") {
            pd += 1;
        } else if t.is_p(")") {
            pd = (pd - 1).max(0);
        } else if t.is_p("[") {
            bd += 1;
        } else if t.is_p("]") {
            bd = (bd - 1).max(0);
        } else if t.is_p("<") && ad == 0 {
            let prev = if i == 0 { None } else { Some(&toks[i - 1]) };
            if matches!(prev, Some(Tok::Id(_)))
                || prev.is_some_and(|p| p.is_p(">") || p.is_p(">>") || p.is_p("::"))
            {
                ad = 1;
            }
        } else if t.is_p(">") && ad > 0 {
            ad -= 1;
        } else if t.is_p(">>") && ad > 0 {
            ad = (ad - 2).max(0);
        }
        if t.is_p(",") && pd == 0 && bd == 0 && ad == 0 {
            chunks.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(t.clone());
    }
    chunks.push(cur);
    chunks
}

/// Remove leading/interior specifier keywords at paren depth 0,
/// recording flags; map vendor qualifier spellings. Returns the
/// merged spec and the remaining tokens.
fn extract_specs(toks: Vec<Tok>) -> (Spec, Vec<Tok>) {
    let mut spec = Spec::default();
    let mut out: Vec<Tok> = Vec::with_capacity(toks.len());
    let mut pd = 0i32;
    for t in toks {
        if t.is_p("(") {
            pd += 1;
            out.push(t);
            continue;
        }
        if t.is_p(")") {
            pd = (pd - 1).max(0);
            out.push(t);
            continue;
        }
        if pd == 0 {
            if let Some(w) = t.id() {
                let w_owned = w.to_string();
                match w_owned.as_str() {
                    "typedef" => {
                        spec.typedef_ = true;
                        continue;
                    }
                    "extern" => {
                        spec.extern_ = true;
                        continue;
                    }
                    "static" => {
                        spec.static_ = true;
                        continue;
                    }
                    "virtual" => {
                        spec.virtual_ = true;
                        continue;
                    }
                    "friend" => {
                        spec.friend_ = true;
                        continue;
                    }
                    "inline" | "__inline" | "__inline__" | "__forceinline" | "constexpr"
                    | "consteval" | "constinit" | "explicit" | "mutable" | "register"
                    | "thread_local" | "__thread" | "_Noreturn" | "noreturn" | "__extension__"
                    | "__ptr32" | "__ptr64" => continue,
                    "__restrict" | "__restrict__" => {
                        out.push(Tok::Id("restrict".to_string()));
                        continue;
                    }
                    "__const" | "__const__" => {
                        out.push(Tok::Id("const".to_string()));
                        continue;
                    }
                    "__volatile__" => {
                        out.push(Tok::Id("volatile".to_string()));
                        continue;
                    }
                    w if CALLING_CONV.contains(&w) => {
                        if spec.callconv.is_none() {
                            spec.callconv = CALLING_CONV.iter().find(|c| **c == w).copied();
                        }
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out.push(t);
    }
    (spec, out)
}

// ---------------------------------------------------------------------
// Declarator analysis
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeclKind {
    Var,
    Func,
    FnPtr,
}

#[derive(Clone, Debug)]
struct FnPtrInfo {
    ret_toks: Vec<Tok>,
    inner_prefix: Vec<Tok>,
    inner_suffix: Vec<Tok>,
    params_toks: Vec<Tok>,
}

#[derive(Clone, Debug)]
struct DeclInfo {
    type_toks: Vec<Tok>,
    name: Option<String>,
    kind: DeclKind,
    fnptr: Option<FnPtrInfo>,
    array_bounds: Vec<String>,
    params_toks: Vec<Tok>,
    suffix_toks: Vec<Tok>,
    bitfield: Option<String>,
}

fn matching_paren(toks: &[Tok], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate().skip(open) {
        if t.is_p("(") {
            depth += 1;
        } else if t.is_p(")") {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

/// Effective tokens: `inherited` type prepended (for chunks after a
/// comma), truncated at a top-level `=` initializer (the `=` of an
/// `operator=` name is exempt) and at a top-level bitfield `:`.
fn analyze_decl(chunk: &[Tok], inherited: &[Tok]) -> DeclInfo {
    let mut toks: Vec<Tok> = Vec::with_capacity(inherited.len() + chunk.len());
    toks.extend(inherited.iter().cloned());
    toks.extend(chunk.iter().cloned());
    let base_len = inherited.len();

    let mut bitfield: Option<String> = None;
    // Cut at top-level '=' (initializer / =delete / =0), skipping an
    // `operator=` '='.
    let mut end = toks.len();
    {
        let mut pd = 0i32;
        let mut bd = 0i32;
        for i in 0..toks.len() {
            let t = &toks[i];
            if t.is_p("(") {
                pd += 1;
            } else if t.is_p(")") {
                pd = (pd - 1).max(0);
            } else if t.is_p("[") {
                bd += 1;
            } else if t.is_p("]") {
                bd = (bd - 1).max(0);
            } else if t.is_p("=") && pd == 0 && bd == 0 {
                if i > 0 && toks[i - 1].is_id("operator") {
                    continue;
                }
                end = i;
                break;
            }
        }
    }
    toks.truncate(end);
    // Bitfield width: top-level single ':'.
    {
        let mut pd = 0i32;
        let mut bd = 0i32;
        let mut colon: Option<usize> = None;
        for i in 0..toks.len() {
            let t = &toks[i];
            if t.is_p("(") {
                pd += 1;
            } else if t.is_p(")") {
                pd = (pd - 1).max(0);
            } else if t.is_p("[") {
                bd += 1;
            } else if t.is_p("]") {
                bd = (bd - 1).max(0);
            } else if t.is_p(":") && pd == 0 && bd == 0 {
                colon = Some(i);
                break;
            }
        }
        if let Some(c) = colon {
            // Only a bitfield if what precedes looks like a variable
            // declarator (no params group before it).
            let before = &toks[..c];
            if analyze_kind_only(before) != DeclKind::Func {
                bitfield = Some(fmt_tokens(&toks[c + 1..]));
                toks.truncate(c);
            }
        }
    }

    // Function-pointer declarator: `( *name )( params )`.
    if let Some(info) = find_fnptr(&toks, base_len) {
        let name = info.name.clone();
        return DeclInfo {
            type_toks: info.ret_toks.clone(),
            name,
            kind: DeclKind::FnPtr,
            fnptr: Some(FnPtrInfo {
                ret_toks: info.ret_toks,
                inner_prefix: info.inner_prefix,
                inner_suffix: info.inner_suffix,
                params_toks: info.params_toks.clone(),
            }),
            array_bounds: Vec::new(),
            params_toks: info.params_toks,
            suffix_toks: info.suffix_toks,
            bitfield,
        };
    }

    // Operator function name.
    if let Some((name, type_toks, params_toks, suffix_toks)) = find_operator(&toks) {
        return DeclInfo {
            type_toks,
            name: Some(name),
            kind: DeclKind::Func,
            fnptr: None,
            array_bounds: Vec::new(),
            params_toks,
            suffix_toks,
            bitfield,
        };
    }

    // Plain function declarator: `name ( params ) suffix`.
    if let Some((name, name_start, params_open)) = find_func_name(&toks) {
        if let Some(close) = matching_paren(&toks, params_open) {
            let mut type_toks = toks[..name_start].to_vec();
            // A template argument list after the name is dropped.
            let _ = &mut type_toks;
            return DeclInfo {
                type_toks,
                name: Some(name),
                kind: DeclKind::Func,
                fnptr: None,
                array_bounds: Vec::new(),
                params_toks: toks[params_open + 1..close].to_vec(),
                suffix_toks: toks[close + 1..].to_vec(),
                bitfield,
            };
        }
    }

    // Variable declarator.
    let (name, name_start) = find_var_name(&toks);
    let mut array_bounds = Vec::new();
    if let Some(start) = name_start {
        let mut i = start;
        // Skip the qualified name chain.
        while i < toks.len() {
            if matches!(toks[i], Tok::Id(_)) {
                i += 1;
            } else if toks[i].is_p("::") {
                i += 1;
            } else if toks[i].is_p("<") {
                match skip_angle_tokens(&toks, i) {
                    Some(n) => i = n,
                    None => break,
                }
            } else {
                break;
            }
        }
        while i < toks.len() && toks[i].is_p("[") {
            let mut depth = 1i32;
            let begin = i + 1;
            i += 1;
            while i < toks.len() && depth > 0 {
                if toks[i].is_p("[") {
                    depth += 1;
                } else if toks[i].is_p("]") {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            array_bounds.push(fmt_tokens(&toks[begin..i.min(toks.len())]));
            i += 1;
        }
    }
    DeclInfo {
        type_toks: match name_start {
            Some(s) => toks[..s].to_vec(),
            None => toks.clone(),
        },
        name,
        kind: DeclKind::Var,
        fnptr: None,
        array_bounds,
        params_toks: Vec::new(),
        suffix_toks: Vec::new(),
        bitfield,
    }
}

fn analyze_kind_only(toks: &[Tok]) -> DeclKind {
    if find_fnptr(toks, 0).is_some() {
        return DeclKind::FnPtr;
    }
    if find_operator(toks).is_some() || find_func_name(toks).is_some() {
        return DeclKind::Func;
    }
    DeclKind::Var
}

struct FnPtrFound {
    name: Option<String>,
    ret_toks: Vec<Tok>,
    inner_prefix: Vec<Tok>,
    inner_suffix: Vec<Tok>,
    params_toks: Vec<Tok>,
    suffix_toks: Vec<Tok>,
}

fn find_fnptr(toks: &[Tok], _base_len: usize) -> Option<FnPtrFound> {
    let mut pd = 0i32;
    let mut bd = 0i32;
    for i in 0..toks.len() {
        let t = &toks[i];
        if t.is_p("(") && pd == 0 && bd == 0 {
            // Inner declarator: [conv/cv]* [*|&|&&]* name [suffix] then ')'
            let mut j = i + 1;
            let mut inner_prefix: Vec<Tok> = Vec::new();
            while j < toks.len() {
                let u = &toks[j];
                if u.is_p("*") || u.is_p("&") || u.is_p("&&") {
                    inner_prefix.push(u.clone());
                    j += 1;
                } else if matches!(u.id(), Some("const" | "volatile" | "restrict"))
                    || u.id().is_some_and(|w| CALLING_CONV.contains(&w))
                {
                    inner_prefix.push(u.clone());
                    j += 1;
                } else {
                    break;
                }
            }
            if !inner_prefix
                .iter()
                .any(|x| x.is_p("*") || x.is_p("&") || x.is_p("&&"))
            {
                continue;
            }
            // Optional leading ~ for destructor-pointer (never) — skip.
            let (name, after_name) = parse_name_chain(toks, j);
            let close = matching_paren(toks, i)?;
            // After the name, inside this paren group, only bracket
            // suffixes may remain before the close.
            let inner_suffix: Vec<Tok> = toks[after_name..close].to_vec();
            if inner_suffix.iter().any(|x| x.is_p("(")) {
                continue;
            }
            let after_close = close + 1;
            if toks.get(after_close).is_some_and(|x| x.is_p("(")) {
                let pclose = matching_paren(toks, after_close)?;
                return Some(FnPtrFound {
                    name,
                    ret_toks: toks[..i].to_vec(),
                    inner_prefix,
                    inner_suffix,
                    params_toks: toks[after_close + 1..pclose].to_vec(),
                    suffix_toks: toks[pclose + 1..].to_vec(),
                });
            }
        }
        match t {
            Tok::P(p) if p == "(" => pd += 1,
            Tok::P(p) if p == ")" => pd = (pd - 1).max(0),
            Tok::P(p) if p == "[" => bd += 1,
            Tok::P(p) if p == "]" => bd = (bd - 1).max(0),
            _ => {}
        }
    }
    None
}

/// Parse `(::)? ident (:: ident)*` starting at `i`; returns the
/// joined name (leading `~` kept) and the index after it.
fn parse_name_chain(toks: &[Tok], mut i: usize) -> (Option<String>, usize) {
    let mut prefix = String::new();
    if toks.get(i).is_some_and(|t| t.is_p("~")) {
        prefix.push('~');
        i += 1;
    }
    if toks.get(i).is_some_and(|t| t.is_p("::")) {
        i += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    loop {
        match toks.get(i) {
            Some(Tok::Id(w)) => {
                parts.push(w.clone());
                i += 1;
            }
            _ => break,
        }
        if toks.get(i).is_some_and(|t| t.is_p("::")) && matches!(toks.get(i + 1), Some(Tok::Id(_)))
        {
            i += 1;
            continue;
        }
        break;
    }
    if parts.is_empty() {
        (None, i)
    } else {
        (Some(format!("{prefix}{}", parts.join("::"))), i)
    }
}

fn skip_angle_tokens(toks: &[Tok], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for i in open..toks.len() {
        if toks[i].is_p("<") {
            depth += 1;
        } else if toks[i].is_p(">") {
            depth -= 1;
            if depth == 0 {
                return Some(i + 1);
            }
        } else if toks[i].is_p(">>") {
            depth -= 2;
            if depth <= 0 {
                return Some(i + 1);
            }
        }
    }
    None
}

/// Find `operator...` function declarators. Returns
/// (name, type_toks, params_toks, suffix_toks).
fn find_operator(toks: &[Tok]) -> Option<(String, Vec<Tok>, Vec<Tok>, Vec<Tok>)> {
    let mut pd = 0i32;
    let mut bd = 0i32;
    for i in 0..toks.len() {
        let t = &toks[i];
        match t {
            Tok::P(p) if p == "(" => pd += 1,
            Tok::P(p) if p == ")" => pd = (pd - 1).max(0),
            Tok::P(p) if p == "[" => bd += 1,
            Tok::P(p) if p == "]" => bd = (bd - 1).max(0),
            _ => {}
        }
        if !(pd == 0 && bd == 0) || !t.is_id("operator") {
            continue;
        }
        let name_start = i;
        let mut j = i + 1;
        let mut name = "operator".to_string();
        // operator() / operator[] include the bracket pair.
        if toks.get(j).is_some_and(|x| x.is_p("(")) {
            if let Some(close) = matching_paren(toks, j) {
                if toks.get(close + 1).is_some_and(|x| x.is_p("(")) {
                    name.push_str("()");
                    j = close + 1;
                }
            }
        } else if toks.get(j).is_some_and(|x| x.is_p("[")) {
            name.push_str("[]");
            j += 1;
            if toks.get(j).is_some_and(|x| x.is_p("]")) {
                j += 1;
            }
        } else if matches!(toks.get(j), Some(Tok::Id(w)) if w == "new" || w == "delete") {
            if let Some(Tok::Id(w)) = toks.get(j) {
                name.push(' ');
                name.push_str(w);
            }
            j += 1;
            if toks.get(j).is_some_and(|x| x.is_p("[")) {
                name.push_str("[]");
                j += 1;
                if toks.get(j).is_some_and(|x| x.is_p("]")) {
                    j += 1;
                }
            }
        } else if let Some(x) = toks.get(j) {
            if matches!(x, Tok::P(_)) {
                name.push_str(&fmt_tokens(std::slice::from_ref(x)));
                j += 1;
            } else {
                continue;
            }
        } else {
            continue;
        }
        if toks.get(j).is_some_and(|x| x.is_p("(")) {
            let close = matching_paren(toks, j)?;
            return Some((
                name,
                toks[..name_start].to_vec(),
                toks[j + 1..close].to_vec(),
                toks[close + 1..].to_vec(),
            ));
        }
        return None;
    }
    None
}

/// Find a plain function name and its parameter-list opening paren.
/// Returns (qualified name as written, name start index, paren index).
fn find_func_name(toks: &[Tok]) -> Option<(String, usize, usize)> {
    let mut pd = 0i32;
    let mut bd = 0i32;
    for i in 0..toks.len() {
        let t = &toks[i];
        if t.is_p("(") && pd == 0 && bd == 0 && i > 0 {
            // Name end: identifier, or `>` closing template args.
            let mut name_end = i - 1;
            if toks[name_end].is_p(">") || toks[name_end].is_p(">>") {
                // Walk back over balanced <>.
                let mut depth = 0i32;
                let mut k = name_end as i64;
                let mut found: Option<usize> = None;
                while k >= 0 {
                    let u = &toks[k as usize];
                    if u.is_p(">") {
                        depth += 1;
                    } else if u.is_p(">>") {
                        depth += 2;
                    } else if u.is_p("<") {
                        depth -= 1;
                        if depth == 0 {
                            found = Some(k as usize);
                            break;
                        }
                    }
                    k -= 1;
                }
                match found {
                    Some(open) if open > 0 && matches!(toks[open - 1], Tok::Id(_)) => {
                        name_end = open - 1;
                    }
                    _ => continue,
                }
            }
            if !matches!(toks[name_end], Tok::Id(_)) {
                continue;
            }
            let name_word = toks[name_end].id().unwrap_or_default().to_string();
            if TYPE_KEYWORDS.contains(&name_word.as_str()) {
                continue;
            }
            // Walk back over `:: ident` pairs and a leading `~`/`::`.
            let mut start = name_end;
            loop {
                if start >= 2 && toks[start - 1].is_p("::") && matches!(toks[start - 2], Tok::Id(_))
                {
                    start -= 2;
                    continue;
                }
                break;
            }
            if start > 0 && toks[start - 1].is_p("~") {
                start -= 1;
            } else if start > 0 && toks[start - 1].is_p("::") {
                start -= 1;
            }
            // Require a non-empty type prefix, knocked out only for
            // constructors/destructors (nothing before the name).
            if start == 0 {
                // Bare `name(...)` at chunk start: a constructor /
                // destructor declarator in a class, or a function
                // type in a typedef with inherited type handled by
                // the caller through `toks` (type already prepended).
                // Distinguish by the name being a plausible declarator:
                // accept (name-start 0 is the inheritance case too).
            }
            let (qname, _) = parse_name_chain(toks, start);
            if let Some(q) = qname {
                // Recompute the token start of just the written name:
                // parse_name_chain began at a possibly `~`/`::` start.
                return Some((q, start, i));
            }
            continue;
        }
        match t {
            Tok::P(p) if p == "(" => pd += 1,
            Tok::P(p) if p == ")" => pd = (pd - 1).max(0),
            Tok::P(p) if p == "[" => bd += 1,
            Tok::P(p) if p == "]" => bd = (bd - 1).max(0),
            _ => {}
        }
    }
    None
}

/// Find a variable declarator name: the last depth-0 identifier that
/// is not a type keyword, with a type prefix (or a pointer star)
/// before its chain. Returns (name, chain start index).
fn find_var_name(toks: &[Tok]) -> (Option<String>, Option<usize>) {
    let mut pd = 0i32;
    let mut bd = 0i32;
    let mut candidate: Option<usize> = None;
    for i in 0..toks.len() {
        let t = &toks[i];
        if pd == 0 && bd == 0 {
            if let Some(w) = t.id() {
                if !TYPE_KEYWORDS.contains(&w) {
                    candidate = Some(i);
                }
            }
        }
        match t {
            Tok::P(p) if p == "(" => pd += 1,
            Tok::P(p) if p == ")" => pd = (pd - 1).max(0),
            Tok::P(p) if p == "[" => bd += 1,
            Tok::P(p) if p == "]" => bd = (bd - 1).max(0),
            _ => {}
        }
    }
    let end = match candidate {
        Some(c) => c,
        None => return (None, None),
    };
    // Chain start.
    let mut start = end;
    loop {
        if start >= 2 && toks[start - 1].is_p("::") && matches!(toks[start - 2], Tok::Id(_)) {
            start -= 2;
            continue;
        }
        break;
    }
    if start > 0 && toks[start - 1].is_p("~") {
        start -= 1;
    } else if start > 0 && toks[start - 1].is_p("::") {
        start -= 1;
    }
    if start == 0 {
        // No type prefix: a lone type name (`Foo;`), no declarator.
        return (None, None);
    }
    // Preceded directly by a tag keyword? `struct Foo` with nothing
    // after it is a type reference, not a declarator (the aggregate
    // path handles real cases; be safe here).
    if matches!(
        toks[start - 1].id(),
        Some("struct" | "union" | "class" | "enum" | "typename")
    ) && start >= 1
        && toks[..start].iter().all(|t| t.is_word() || t.is_p("::"))
        && toks[..start].len() <= 2
    {
        return (None, None);
    }
    let (name, _) = parse_name_chain(toks, start);
    (name, Some(start))
}

fn fnptr_type_text(info: &DeclInfo) -> String {
    match &info.fnptr {
        Some(f) => {
            let ret = fmt_tokens(&f.ret_toks);
            let inner = fmt_tokens(&f.inner_prefix);
            let inner_suffix = fmt_tokens(&f.inner_suffix);
            let base = if ret.is_empty() {
                format!("({inner}{inner_suffix})")
            } else {
                format!("{ret} ({inner}{inner_suffix})")
            };
            format!("{}({})", base, display_params(&f.params_toks, 0))
        }
        None => fmt_tokens(&info.type_toks),
    }
}

fn field_type_and_size(parser: &Parser, info: &DeclInfo) -> (String, Option<usize>) {
    match info.kind {
        DeclKind::FnPtr => (fnptr_type_text(info), Some(8)),
        _ => {
            let ty = fmt_tokens(&info.type_toks);
            let size = parser.acc.size_of_text(&ty);
            (ty, size)
        }
    }
}

fn array_total_size(elem: Option<usize>, bounds: &[String]) -> Option<usize> {
    let elem = elem?;
    let mut total = elem;
    for b in bounds {
        let n = parse_int_literal(b.trim())?;
        if n < 0 {
            return None;
        }
        total = total.checked_mul(n as usize)?;
    }
    Some(total)
}

fn array_align(elem: Option<usize>) -> usize {
    // Element alignment: its size, capped at 16 (long double).
    elem.unwrap_or(1).clamp(1, 16)
}

/// Normalized parameter list text (without the parens).
fn display_params(toks: &[Tok], depth: usize) -> String {
    if depth > 16 {
        return fmt_tokens(toks);
    }
    let chunks = split_top_commas(toks);
    // `void` alone, and the empty list, render as written-ish.
    let mut parts: Vec<String> = Vec::new();
    for chunk in &chunks {
        if chunk.is_empty() {
            continue;
        }
        if chunk.len() == 1 && chunk[0].is_id("void") {
            return "void".to_string();
        }
        if chunk.len() == 1 && chunk[0].is_p("...") {
            parts.push("...".to_string());
            continue;
        }
        // Drop a default argument.
        let mut cut = chunk.len();
        {
            let mut pd = 0i32;
            let mut bd = 0i32;
            for (i, t) in chunk.iter().enumerate() {
                if t.is_p("(") {
                    pd += 1;
                } else if t.is_p(")") {
                    pd = (pd - 1).max(0);
                } else if t.is_p("[") {
                    bd += 1;
                } else if t.is_p("]") {
                    bd = (bd - 1).max(0);
                } else if t.is_p("=") && pd == 0 && bd == 0 {
                    cut = i;
                    break;
                }
            }
        }
        let param = &chunk[..cut];
        if param.is_empty() {
            continue;
        }
        parts.push(display_one_param(param, depth));
    }
    parts.join(", ")
}

fn display_one_param(toks: &[Tok], depth: usize) -> String {
    let info = analyze_decl(toks, &[]);
    if info.kind == DeclKind::FnPtr {
        if let Some(f) = &info.fnptr {
            let ret = fmt_tokens(&f.ret_toks);
            let inner = fmt_tokens(&f.inner_prefix);
            let inner_suffix = fmt_tokens(&f.inner_suffix);
            let name = info.name.as_deref().unwrap_or("");
            let head = if ret.is_empty() {
                format!("({inner}{name}{inner_suffix})")
            } else {
                format!("{ret} ({inner}{name}{inner_suffix})")
            };
            return format!("{}({})", head, display_params(&f.params_toks, depth + 1));
        }
    }
    match &info.name {
        Some(name) => {
            let ty = fmt_tokens(&info.type_toks);
            let mut suffix = String::new();
            for b in &info.array_bounds {
                suffix.push_str(&format!("[{b}]"));
            }
            if ty.is_empty() {
                format!("{name}{suffix}")
            } else {
                format!("{}{name}{suffix}", join_type_name(&ty))
            }
        }
        None => fmt_tokens(toks),
    }
}

/// Filter function suffix tokens to const/volatile/noexcept(...)/
/// ref-qualifier/override/final, and extract a trailing return type
/// (`-> T`) when present. Returns (suffix_text, trailing_ret).
fn split_suffix(toks: &[Tok]) -> (String, Option<String>) {
    let mut suffix: Vec<String> = Vec::new();
    let mut ret: Option<String> = None;
    let mut i = 0usize;
    while i < toks.len() {
        let t = &toks[i];
        if t.is_p("->") {
            let after = &toks[i + 1..];
            let kept: Vec<Tok> = after
                .iter()
                .filter(|x| {
                    !matches!(x.id(), Some("const" | "noexcept" | "override" | "final"))
                        && !x.is_p("&")
                        && !x.is_p("&&")
                })
                .cloned()
                .collect();
            let text = fmt_tokens(&kept);
            if !text.is_empty() {
                ret = Some(text);
            }
            break;
        }
        match t.id() {
            Some("const") | Some("volatile") => suffix.push(t.id().unwrap().to_string()),
            Some("noexcept") => {
                let mut s = "noexcept".to_string();
                if toks.get(i + 1).is_some_and(|x| x.is_p("(")) {
                    if let Some(close) = matching_paren(toks, i + 1) {
                        s.push_str(&format!("({})", fmt_tokens(&toks[i + 2..close])));
                        i = close;
                    }
                }
                suffix.push(s);
            }
            Some("override") | Some("final") => suffix.push(t.id().unwrap().to_string()),
            _ => {
                if t.is_p("&") || t.is_p("&&") {
                    suffix.push(fmt_tokens(std::slice::from_ref(t)));
                }
            }
        }
        i += 1;
    }
    let text = if suffix.is_empty() {
        String::new()
    } else {
        format!(" {}", suffix.join(" "))
    };
    (text, ret)
}

/// Join a type string to a declarator name: no space after a
/// trailing `*`/`&` (`char *name`), one space otherwise.
fn join_type_name(ty: &str) -> String {
    if ty.ends_with('*') || ty.ends_with('&') {
        ty.to_string()
    } else {
        format!("{ty} ")
    }
}

/// Build the normalized prototype text for a function declarator,
/// using `display_name` (scope-qualified where applicable) for the
/// declarator name. The second return element is always empty.
fn proto_parts(info: &DeclInfo, spec: Spec, display_name: &str) -> (String, String) {
    let (suffix, trailing_ret) = split_suffix(&info.suffix_toks);
    let ret = match &trailing_ret {
        Some(r) => r.clone(),
        None => fmt_tokens(&info.type_toks),
    };
    let name = display_name;
    let params = display_params(&info.params_toks, 0);
    let mut pre = String::new();
    if spec.static_ {
        pre.push_str("static ");
    }
    if spec.virtual_ {
        pre.push_str("virtual ");
    }
    if let Some(cc) = spec.callconv {
        pre.push_str(cc);
        pre.push(' ');
    }
    let text = if ret.is_empty() {
        format!("{pre}{name}({params}){suffix}")
    } else {
        format!("{pre}{}{name}({params}){suffix}", join_type_name(&ret))
    };
    (text, String::new())
}

fn qualified_decl_name(scope: &str, name: &str, _in_member: bool) -> String {
    if name.contains("::") {
        name.trim_start_matches("::").to_string()
    } else {
        join_scope(scope, name)
    }
}
