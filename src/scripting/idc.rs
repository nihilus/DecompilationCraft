//! A self-contained interpreter for a substantial subset of IDC, the IDA
//! scripting language.
//!
//! Supported:
//! - `//` and `/* ... */` comments.
//! - Decimal, `0x` hex, leading-`0` octal (digits 8/9 fall back to decimal),
//!   and `0b` binary integer literals; float literals; char literals
//!   (`'a'`, escapes, and multi-character literals packed big-endian into
//!   an integer, e.g. `'ab' == 0x6162`); string literals with escapes
//!   (`\n \t \r \0..\777 \xHH \\ \" \'` and other escapes keep the escaped
//!   character).
//! - `static name(args) { ... }` and plain `name(args) { ... }` function
//!   definitions, plus `static name [= expr], ...` variable declarations.
//! - `if`/`else`, `while`, `do`/`while`, `for (init; cond; step)`,
//!   `switch`/`case`/`default` (execution starts at the matching case,
//!   or at `default` when nothing matches, and falls through the
//!   following cases until `break`, `return` or the end of the switch),
//!   `break`, `continue`, `return`, blocks, empty statements and `auto`
//!   local declarations (with optional initialisers).
//! - Scoping: parameters are local.  Inside a function, assigning to a
//!   name that already exists in a local frame writes the local; a name
//!   that exists only as a global writes the global; assigning to a new
//!   name inside a function creates a function-local (per-call-frame, so
//!   recursion is safe).  At top level new names are global.  Blocks do
//!   not create scopes (IDC variables are function-scoped).
//! - Operators with C-like precedence: assignment and compound assignment
//!   (`= += -= *= /= %= <<= >>= &= |= ^=`), ternary `?:`, `||`, `&&`, `|`,
//!   `^`, `&`, `== !=`, `< <= > >=`, `<< >>`, `+ -`, `* / %`, unary
//!   `- + ! ~`, pre/post `++ --`.
//! - Arrays via subscripts backed by hash maps (`a[1] = 10;`).  Reading an
//!   unset or out-of-range element yields `Int(0)`; writing extends the
//!   array sparsely.  An array variable can be passed to a function or
//!   assigned to another variable (copied); arrays cannot be returned as
//!   values (the result is `Invalid`).
//! - String indexing `s[i]` yields the byte value at `i` (0-based,
//!   out-of-range yields 0); `s[i] = c` rewrites/extending the string by
//!   bytes.  `+` concatenates when either operand is a string.
//! - Core builtins (no host needed): `msg`, `Message`, `Warning`, `print`, `printf`
//!   (printf-style `%d %i %u %x %X %o %e %E %f %F %g %G %c %s %%` with
//!   flags/width/precision, output captured line by line), `sprintf(fmt, ...)`
//!   (same formatter, returned as a string; extra arguments are ignored and
//!   missing ones are padded leniently, see `format_printf`), and
//!   `exit(code)` (stops the script; the run returns `Int(code)`).
//!   Every other call is delegated to the host.
//! - Core string builtins with IDA's documented semantics (all operate on
//!   bytes; arguments go through the lenient `as_str`/`as_int` views and
//!   missing arguments pad as `""`/`0`): `strlen(s)` (byte length),
//!   `substr(s, x1, x2)` (bytes `[x1, x2)`; `x2 == -1` means to the end),
//!   `strstr(hay, needle[, icase])` (byte index or -1; `stristr` is the
//!   case-insensitive spelling), `toupper`/`tolower` (whole string;
//!   `strupr`/`strlwr` accepted as aliases), `ord(s)` (first byte),
//!   `atol`, `xtol`, `ltoa(n, radix)`, `trim` (trailing zero bytes only)
//!   and `strfill(chr, len)`.  `chr(n)` is an extension (IDA has no such
//!   builtin; use `sprintf("%c", n)` there).
//! - Preprocessor (textual, before lexing; see the preprocessor section):
//!   `#include <idc.idc>`/`<idc/idc.idc>` are builtin no-ops; other
//!   `#include <path>`/`"path"` resolve relative to the including
//!   script's directory (the plain `run_script` entry points use the
//!   process working directory) and inline recursively with a depth cap
//!   and cycle detection.  `#define` supports object-like and
//!   function-like macros substituted at use sites outside literals and
//!   comments (an invocation must close on the same line); `#undef`
//!   removes one.  `#ifdef`/`#ifndef`/`#if`/`#elif`/
//!   `#else`/`#endif` drop not-taken branches (blank lines keep later
//!   line numbers aligned).  A top-level `return` ends the script.
//!   Legacy call names resolve before dispatch: an explicit alias table
//!   for names whose modern spelling differs (`GetMnem` ->
//!   `print_insn_mnem`, `ItemSize` -> `get_item_size`, `SegName` ->
//!   `get_segm_name`, `FirstSeg`/`NextSeg`, `GetString`, `GetComment`,
//!   `Quit` -> `exit`), then a case/underscore-insensitive match against
//!   the known core and host names (`NextHead` -> `next_head`,
//!   `get_function_name` -> `GetFunctionName`); unresolved names are
//!   tried verbatim against the host last.
//! - Seeded globals: `BADADDR` (as `Int(-1)`, the `u64::MAX` view),
//!   `here` (0; headless runs have no cursor), and the `FF_*`/`MS_*`/
//!   `DT_TYPE` flag constants (IDA 9 SDK `bytes.hpp` values; note
//!   `FF_CODE` is `0x600` there, not the `0x800` older docs quote).
//!   `RunScript(filename)` runs a file in the same interpreter (host,
//!   functions, globals, output and fuel shared; nested top-level
//!   variables become globals; includes resolve relative to the
//!   nested file) and returns its top-level `return` value, with
//!   nesting capped at [`MAX_RUNSCRIPT_DEPTH`].  `is_code`/`is_data`/
//!   `is_tail`/`is_unknown`/`is_head` plus the data-type predicates
//!   `is_byte`/`is_word`/`is_dword`/`is_qword`/`is_float`/`is_double`
//!   are core predicates over a flags value (`MS_CLS` and `DT_TYPE`
//!   bits); `is_func(ea)` is instead the host's ea-based
//!   function-start predicate. `GetFlags(ea)` is served by the host
//!   (see `idc_host.rs`), and `SetFlags` is unsupported there.
//!   `enum_import_names(index, callback)` is handled in the
//!   interpreter because IDC has no function values: the callback is
//!   a script-function name (bare identifier or string), called with
//!   `(module_name, ordinal, ea, name)` for each import and stopping
//!   when it returns false; module 0 is the single unnamed module
//!   over the host's import list.
//! - Core array builtins, two families.  IDA's persistent netnode arrays
//!   (`create_array(name)`, `get_array_id`, `delete_array`, `rename_array`,
//!   `set_array_long`, `set_array_string`, `get_array_element`,
//!   `del_array_element`, `get_first_index`, `get_last_index`,
//!   `get_next_index`, `get_prev_index`) are modelled in memory for the
//!   duration of one run (no persistence across runs, ids are assigned
//!   sequentially from 1; an element holds a long and a string slot, tag
//!   `'S'`/`AR_STR` selects the string, anything else the long).  The
//!   `array_*` helpers (`array_create`, `array_push_back`, `array_insert`,
//!   `array_delete`, `array_len`, `array_get`, `array_extract`,
//!   `array_find`) are this interpreter's dialect over the sparse subscript
//!   arrays above (IDA has no functions of these names): the first argument
//!   must be a bare array variable, which the builtin mutates in its own
//!   scope (unlike user-function arguments, which are copied).
//!
//! Unsupported: member access, function pointers, block scoping,
//! returning arrays, and `case`/`default` labels nested inside a block
//! or loop within a switch (Duff's device).
//!
//! Safety: execution is bounded by a fuel counter
//! ([`DEFAULT_FUEL`] steps; exceeding it is the error
//! `"script step limit exceeded"`), user-function call depth is capped
//! at [`MAX_CALL_DEPTH`], the parser caps expression nesting, integer
//! division/modulo by zero is a script error, and array/string access is
//! bounds-checked (reads yield 0).

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// Default step (fuel) budget for [`run_script`].
pub const DEFAULT_FUEL: u64 = 5_000_000;
/// Maximum nesting depth of user-defined IDC function calls.
pub const MAX_CALL_DEPTH: usize = 256;
/// Maximum nesting depth of `RunScript` calls.
pub const MAX_RUNSCRIPT_DEPTH: usize = 8;
const MAX_EXPR_DEPTH: usize = 512;

/// A value in the IDC scripting language.
#[derive(Debug, Clone, PartialEq)]
pub enum IdcValue {
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Invalid,
}

impl IdcValue {
    /// Integer view: floats truncate, strings parse as a number (decimal,
    /// `0x` hex, or float then truncated; unparsable yields 0), a
    /// single-byte `Bytes` yields that byte, anything else yields 0.
    pub fn as_int(&self) -> i64 {
        match self {
            IdcValue::Int(v) => *v,
            IdcValue::Float(v) => *v as i64,
            IdcValue::Str(s) => match parse_number(s) {
                Some(IdcValue::Int(i)) => i,
                Some(IdcValue::Float(f)) => f as i64,
                _ => 0,
            },
            IdcValue::Bytes(b) if b.len() == 1 => b[0] as i64,
            _ => 0,
        }
    }

    /// Floating-point view, following the same parsing rules as
    /// [`IdcValue::as_int`]; non-numeric values yield 0.0.
    pub fn as_float(&self) -> f64 {
        match self {
            IdcValue::Int(v) => *v as f64,
            IdcValue::Float(v) => *v,
            IdcValue::Str(s) => match parse_number(s) {
                Some(IdcValue::Int(i)) => i as f64,
                Some(IdcValue::Float(f)) => f,
                _ => 0.0,
            },
            IdcValue::Bytes(b) if b.len() == 1 => b[0] as f64,
            _ => 0.0,
        }
    }

    /// String view: strings clone, numbers/bytes format (bytes lossily),
    /// and `Invalid` yields an empty string.
    pub fn as_str(&self) -> String {
        match self {
            IdcValue::Str(s) => s.clone(),
            IdcValue::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            other => format!("{other}"),
        }
    }

    /// IDC truthiness: non-zero numbers, non-empty strings/bytes.
    pub fn truthy(&self) -> bool {
        match self {
            IdcValue::Int(v) => *v != 0,
            IdcValue::Float(v) => *v != 0.0,
            IdcValue::Str(s) => !s.is_empty(),
            IdcValue::Bytes(b) => !b.is_empty(),
            IdcValue::Invalid => false,
        }
    }

    pub fn is_invalid(&self) -> bool {
        matches!(self, IdcValue::Invalid)
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            IdcValue::Int(_) => "int",
            IdcValue::Float(_) => "float",
            IdcValue::Str(_) => "string",
            IdcValue::Bytes(_) => "bytes",
            IdcValue::Invalid => "invalid",
        }
    }
}

impl fmt::Display for IdcValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IdcValue::Int(v) => write!(f, "{v}"),
            IdcValue::Float(v) => write!(f, "{v}"),
            IdcValue::Str(s) => write!(f, "{s}"),
            IdcValue::Bytes(b) => write!(f, "{}", String::from_utf8_lossy(b)),
            IdcValue::Invalid => write!(f, "<invalid>"),
        }
    }
}

/// Parse a string as an integer (decimal or `0x` hex) or a float.
fn parse_number(s: &str) -> Option<IdcValue> {
    let t = s.trim();
    if t.is_empty() || !t.bytes().any(|b| b.is_ascii_digit()) {
        return None;
    }
    let (neg, rest) = if let Some(r) = t.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (false, r)
    } else {
        (false, t)
    };
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let v = u64::from_str_radix(hex, 16).unwrap_or(u64::MAX) as i64;
            return Some(IdcValue::Int(if neg { v.wrapping_neg() } else { v }));
        }
        return None;
    }
    if let Ok(i) = t.parse::<i64>() {
        return Some(IdcValue::Int(i));
    }
    if let Ok(fl) = t.parse::<f64>() {
        return Some(IdcValue::Float(fl));
    }
    None
}

/// Numeric view used for mixed-type arithmetic/comparison.
fn as_number(v: &IdcValue) -> Option<f64> {
    match v {
        IdcValue::Int(i) => Some(*i as f64),
        IdcValue::Float(f) => Some(*f),
        IdcValue::Str(s) => parse_number(s).map(|n| n.as_float()),
        IdcValue::Bytes(b) if b.len() == 1 => Some(b[0] as f64),
        _ => None,
    }
}

fn is_float_number(v: &IdcValue) -> bool {
    match v {
        IdcValue::Float(_) => true,
        IdcValue::Str(s) => matches!(parse_number(s), Some(IdcValue::Float(_))),
        _ => false,
    }
}

/// Host providing the non-core IDC functions (e.g. `GetFunctionName`).
/// Implementations return `Err` for functions they do not provide; the
/// interpreter propagates that as a script error including the line.
pub trait IdcHost {
    fn call(&mut self, name: &str, args: &[IdcValue]) -> Result<IdcValue, String>;

    /// Imports for `enum_import_names`: `(address, name)` in database
    /// order. The default host has none; the database host exposes
    /// `db.imports`.
    fn import_entries(&self) -> Vec<(Option<u64>, String)> {
        Vec::new()
    }
}

/// Output captured from `msg`/`print`-style builtins.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IdcOutput {
    pub lines: Vec<String>,
}

fn current_dir_or_dot() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Run a script with the default fuel budget, discarding captured output.
/// Quoted/angle `#include`s resolve relative to the process working
/// directory; use [`run_script_in_dir`] to resolve them relative to the
/// script's own directory instead.
pub fn run_script(source: &str, host: &mut dyn IdcHost) -> Result<IdcValue, String> {
    run_internal(source, host, DEFAULT_FUEL, &current_dir_or_dot()).0
}

/// Run a script with an explicit fuel budget, discarding captured output.
pub fn run_script_fuel(
    source: &str,
    host: &mut dyn IdcHost,
    fuel: u64,
) -> Result<IdcValue, String> {
    run_internal(source, host, fuel, &current_dir_or_dot()).0
}

/// Run a script and also return the lines captured from `msg`/`print`.
pub fn run_script_capturing(
    source: &str,
    host: &mut dyn IdcHost,
) -> (Result<IdcValue, String>, Vec<String>) {
    run_internal(source, host, DEFAULT_FUEL, &current_dir_or_dot())
}

/// Run a script with an explicit fuel budget, capturing output lines.
pub fn run_script_capturing_fuel(
    source: &str,
    host: &mut dyn IdcHost,
    fuel: u64,
) -> (Result<IdcValue, String>, Vec<String>) {
    run_internal(source, host, fuel, &current_dir_or_dot())
}

/// Run a script whose `#include`s resolve relative to `base_dir` (the
/// directory of the including script; nested includes resolve relative
/// to their own file), discarding captured output.
pub fn run_script_in_dir(
    source: &str,
    host: &mut dyn IdcHost,
    base_dir: &Path,
) -> Result<IdcValue, String> {
    run_internal(source, host, DEFAULT_FUEL, base_dir).0
}

/// [`run_script_in_dir`] plus the lines captured from `msg`/`print`.
pub fn run_script_capturing_in_dir(
    source: &str,
    host: &mut dyn IdcHost,
    base_dir: &Path,
) -> (Result<IdcValue, String>, Vec<String>) {
    run_internal(source, host, DEFAULT_FUEL, base_dir)
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    BitXor,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum UnaryOp {
    Neg,
    Plus,
    Not,
    BitNot,
    PreInc,
    PreDec,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum PostOp {
    Inc,
    Dec,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum AssignOp {
    Plain,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    BitXor,
}

impl AssignOp {
    fn binary(self) -> Option<BinOp> {
        Some(match self {
            AssignOp::Plain => return None,
            AssignOp::Add => BinOp::Add,
            AssignOp::Sub => BinOp::Sub,
            AssignOp::Mul => BinOp::Mul,
            AssignOp::Div => BinOp::Div,
            AssignOp::Mod => BinOp::Mod,
            AssignOp::Shl => BinOp::Shl,
            AssignOp::Shr => BinOp::Shr,
            AssignOp::BitAnd => BinOp::BitAnd,
            AssignOp::BitOr => BinOp::BitOr,
            AssignOp::BitXor => BinOp::BitXor,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Int(i64),
    Float(f64),
    Str(String),
    Var(String),
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
        line: usize,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Postfix {
        op: PostOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Ternary {
        cond: Box<Expr>,
        then: Box<Expr>,
        els: Box<Expr>,
    },
    Assign {
        op: AssignOp,
        target: Box<Expr>,
        value: Box<Expr>,
    },
}

#[derive(Debug, Clone, PartialEq)]
struct FuncDef {
    name: String,
    params: Vec<String>,
    body: Vec<Stmt>,
}

/// One `case expr:` (`value` is `Some`) or `default:` (`value` is
/// `None`) arm of a [`Stmt::Switch`].
#[derive(Debug, Clone, PartialEq)]
struct SwitchCase {
    value: Option<Expr>,
    body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
enum Stmt {
    Empty,
    Expr(Expr),
    Block(Vec<Stmt>),
    If {
        cond: Expr,
        then_branch: Box<Stmt>,
        else_branch: Option<Box<Stmt>>,
    },
    While {
        cond: Expr,
        body: Box<Stmt>,
    },
    DoWhile {
        body: Box<Stmt>,
        cond: Expr,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        step: Option<Expr>,
        body: Box<Stmt>,
    },
    Switch {
        expr: Expr,
        cases: Vec<SwitchCase>,
    },
    Break,
    Continue,
    Return(Option<Expr>),
    Auto(Vec<(String, Option<Expr>)>),
    FuncDef(FuncDef),
}

// ---------------------------------------------------------------------------
// Preprocessor
// ---------------------------------------------------------------------------
//
// Textual preprocessing before lexing, following the C rules for the
// directives real IDC scripts use.  Directives are lines whose first
// non-whitespace character is `#`, recognised only outside `/* ... */`
// comments (so `//#define` stays a comment).  `#include <idc.idc>` and
// `<idc/idc.idc>` are builtin no-ops; other includes resolve relative
// to the including file's directory and inline recursively (depth cap
// MAX_INCLUDE_DEPTH, cycles are an error; include guards work because
// the macro table is shared).  Object-like and function-like macros
// substitute at use sites outside string/char literals and comments;
// a body is rescanned after substitution with the macro itself
// disabled.  Conditional groups drop not-taken lines but emit blank
// lines so error line numbers still match.  `#pragma`/`#line` are
// ignored, `#error` and unknown directives are errors.

const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_MACRO_EXPANSION_DEPTH: usize = 32;

#[derive(Debug, Clone)]
enum MacroDef {
    Object(String),
    Func { params: Vec<String>, body: String },
}

#[derive(Debug, Clone)]
struct CondFrame {
    parent_active: bool,
    active: bool,
    taken: bool,
    seen_else: bool,
}

fn pp_is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}

fn pp_is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// Copy a quoted literal starting at `i` (the opening quote) into `out`;
/// returns the index just past it.
fn pp_copy_literal(chars: &[char], mut i: usize, out: &mut String) -> usize {
    let quote = chars[i];
    out.push(quote);
    i += 1;
    while i < chars.len() {
        let c = chars[i];
        out.push(c);
        i += 1;
        if c == '\\' {
            if i < chars.len() {
                out.push(chars[i]);
                i += 1;
            }
        } else if c == quote {
            break;
        }
    }
    i
}

/// Strip a trailing `//` comment (and any `/* ... */` on the line) from
/// a macro body, respecting literals.
fn pp_strip_line_comment(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            i = pp_copy_literal(&chars, i, &mut out);
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            break;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            out.push(' ');
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.trim_end().to_string()
}

/// Whether `text` (one line) ends inside a `/* ... */` comment, given
/// the state at its start.
fn pp_line_end_in_block_comment(text: &str, start_in_block: bool) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let mut in_block = start_in_block;
    let mut i = 0;
    let mut sink = String::new();
    while i < chars.len() {
        let c = chars[i];
        if in_block {
            if c == '*' && chars.get(i + 1) == Some(&'/') {
                in_block = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            break;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            in_block = true;
            i += 2;
            continue;
        }
        if c == '"' || c == '\'' {
            sink.clear();
            i = pp_copy_literal(&chars, i, &mut sink);
            continue;
        }
        i += 1;
    }
    in_block
}

/// Parse macro invocation arguments starting at the `(` at `open`;
/// returns the (trimmed) argument texts and the index past `)`.
fn pp_parse_macro_args(chars: &[char], open: usize) -> Option<(Vec<String>, usize)> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut i = open;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            i = pp_copy_literal(chars, i, &mut cur);
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            cur.push_str("/*");
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                cur.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                cur.push_str("*/");
                i += 2;
            }
            continue;
        }
        if c == '(' {
            depth += 1;
            if depth > 1 {
                cur.push(c);
            }
            i += 1;
            continue;
        }
        if c == ')' {
            depth -= 1;
            if depth == 0 {
                args.push(cur.trim().to_string());
                return Some((args, i + 1));
            }
            cur.push(c);
            i += 1;
            continue;
        }
        if c == ',' && depth == 1 {
            args.push(cur.trim().to_string());
            cur.clear();
            i += 1;
            continue;
        }
        cur.push(c);
        i += 1;
    }
    None
}

/// Substitute macro parameters in a function-like body, skipping
/// literals and comments.
fn pp_substitute_params(body: &str, params: &[String], args: &[String]) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            i = pp_copy_literal(&chars, i, &mut out);
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            out.extend(&chars[i..]);
            break;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            out.push_str("/*");
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                out.push(chars[i]);
                i += 1;
            }
            if i < chars.len() {
                out.push_str("*/");
                i += 2;
            }
            continue;
        }
        if pp_is_ident_start(c) {
            let start = i;
            while i < chars.len() && pp_is_ident_char(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            match params.iter().position(|p| p == &ident) {
                Some(idx) => out.push_str(args.get(idx).map(|a| a.as_str()).unwrap_or("")),
                None => out.push_str(&ident),
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Expand macros in `text` (one line or a macro body).  Returns the
/// expansion and whether it ends inside a block comment.
fn pp_expand_text(
    text: &str,
    macros: &HashMap<String, MacroDef>,
    disabled: &mut Vec<String>,
    in_block_comment: bool,
    depth: usize,
) -> (String, bool) {
    if depth >= MAX_MACRO_EXPANSION_DEPTH {
        return (
            text.to_string(),
            pp_line_end_in_block_comment(text, in_block_comment),
        );
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut in_block = in_block_comment;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_block {
            out.push(c);
            i += 1;
            if c == '*' && chars.get(i) == Some(&'/') {
                out.push('/');
                i += 1;
                in_block = false;
            }
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            out.extend(&chars[i..]);
            break;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            out.push_str("/*");
            i += 2;
            in_block = true;
            continue;
        }
        if c == '"' || c == '\'' {
            i = pp_copy_literal(&chars, i, &mut out);
            continue;
        }
        if pp_is_ident_start(c) {
            let start = i;
            while i < chars.len() && pp_is_ident_char(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            if disabled.iter().any(|d| d == &ident) {
                out.push_str(&ident);
                continue;
            }
            match macros.get(&ident).cloned() {
                Some(MacroDef::Object(body)) => {
                    disabled.push(ident);
                    let (expanded, _) = pp_expand_text(&body, macros, disabled, false, depth + 1);
                    disabled.pop();
                    out.push_str(&expanded);
                }
                Some(MacroDef::Func { params, body }) => {
                    let mut j = i;
                    while j < chars.len() && (chars[j] == ' ' || chars[j] == '\t') {
                        j += 1;
                    }
                    match (j < chars.len() && chars[j] == '(')
                        .then(|| pp_parse_macro_args(&chars, j))
                        .flatten()
                    {
                        Some((args, end)) => {
                            // Arguments are fully expanded before
                            // substitution (so a nested invocation of
                            // the same macro in an argument works);
                            // the substituted body is then rescanned
                            // with this macro disabled.
                            let args: Vec<String> = args
                                .iter()
                                .map(|a| pp_expand_text(a, macros, disabled, false, depth + 1).0)
                                .collect();
                            let substituted = pp_substitute_params(&body, &params, &args);
                            disabled.push(ident);
                            let (expanded, _) =
                                pp_expand_text(&substituted, macros, disabled, false, depth + 1);
                            disabled.pop();
                            out.push_str(&expanded);
                            i = end;
                        }
                        None => out.push_str(&ident),
                    }
                }
                None => out.push_str(&ident),
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    (out, in_block)
}

/// Replace `defined(X)` / `defined X` in a `#if` expression with 1/0.
fn pp_replace_defined(expr: &str, macros: &HashMap<String, MacroDef>) -> String {
    let chars: Vec<char> = expr.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' || c == '\'' {
            i = pp_copy_literal(&chars, i, &mut out);
            continue;
        }
        if pp_is_ident_start(c) {
            let start = i;
            while i < chars.len() && pp_is_ident_char(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            if ident == "defined" {
                let mut j = i;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                let paren = j < chars.len() && chars[j] == '(';
                if paren {
                    j += 1;
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                }
                let name_start = j;
                while j < chars.len() && pp_is_ident_char(chars[j]) {
                    j += 1;
                }
                let name: String = chars[name_start..j].iter().collect();
                if paren {
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                    if j < chars.len() && chars[j] == ')' {
                        j += 1;
                    }
                }
                if !name.is_empty() {
                    out.push(if macros.contains_key(&name) { '1' } else { '0' });
                    i = j;
                    continue;
                }
            }
            out.push_str(&ident);
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Minimal `#if` expression parser over the macro-expanded text.
struct PpExprParser {
    chars: Vec<char>,
    pos: usize,
    line: usize,
}

impl PpExprParser {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.skip_ws();
        self.chars.get(self.pos).copied()
    }

    fn eat(&mut self, s: &str) -> bool {
        self.skip_ws();
        let sc: Vec<char> = s.chars().collect();
        if self.chars.len() - self.pos.min(self.chars.len()) >= sc.len()
            && self.chars[self.pos..self.pos + sc.len()] == sc[..]
        {
            self.pos += sc.len();
            true
        } else {
            false
        }
    }

    /// Eat a single-character bitwise operator, but not the first half
    /// of its doubled logical form (`|` vs `||`, `&` vs `&&`).
    fn eat_bitop(&mut self, c: char) -> bool {
        self.skip_ws();
        if self.chars.get(self.pos) == Some(&c) && self.chars.get(self.pos + 1) != Some(&c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Result<i64, String> {
        let mut value = self.parse_and()?;
        while self.eat("||") {
            let rhs = self.parse_and()?;
            value = (value != 0 || rhs != 0) as i64;
        }
        Ok(value)
    }

    fn parse_and(&mut self) -> Result<i64, String> {
        let mut value = self.parse_bitor()?;
        while self.eat("&&") {
            let rhs = self.parse_bitor()?;
            value = (value != 0 && rhs != 0) as i64;
        }
        Ok(value)
    }

    fn parse_bitor(&mut self) -> Result<i64, String> {
        let mut value = self.parse_bitxor()?;
        while self.eat_bitop('|') {
            value |= self.parse_bitxor()?;
        }
        Ok(value)
    }

    fn parse_bitxor(&mut self) -> Result<i64, String> {
        let mut value = self.parse_bitand()?;
        while self.eat("^") {
            value ^= self.parse_bitand()?;
        }
        Ok(value)
    }

    fn parse_bitand(&mut self) -> Result<i64, String> {
        let mut value = self.parse_cmp()?;
        while self.eat_bitop('&') {
            value &= self.parse_cmp()?;
        }
        Ok(value)
    }

    fn parse_cmp(&mut self) -> Result<i64, String> {
        let mut value = self.parse_shift()?;
        loop {
            let op = if self.eat("==") {
                "=="
            } else if self.eat("!=") {
                "!="
            } else if self.eat("<=") {
                "<="
            } else if self.eat(">=") {
                ">="
            } else if self.eat("<") {
                "<"
            } else if self.eat(">") {
                ">"
            } else {
                break;
            };
            let right = self.parse_shift()?;
            value = match op {
                "==" => (value == right) as i64,
                "!=" => (value != right) as i64,
                "<=" => (value <= right) as i64,
                ">=" => (value >= right) as i64,
                "<" => (value < right) as i64,
                _ => (value > right) as i64,
            };
        }
        Ok(value)
    }

    fn parse_shift(&mut self) -> Result<i64, String> {
        let mut value = self.parse_add()?;
        loop {
            let left_shift = if self.eat("<<") {
                true
            } else if self.eat(">>") {
                false
            } else {
                break;
            };
            let rhs = self.parse_add()?;
            if !(0..64).contains(&rhs) {
                return Err(format!(
                    "line {}: shift amount out of range in #if expression",
                    self.line
                ));
            }
            value = if left_shift {
                value.wrapping_shl(rhs as u32)
            } else {
                value.wrapping_shr(rhs as u32)
            };
        }
        Ok(value)
    }

    fn parse_add(&mut self) -> Result<i64, String> {
        let mut value = self.parse_mul()?;
        loop {
            if self.eat("+") {
                value = value.wrapping_add(self.parse_mul()?);
            } else if self.eat("-") {
                value = value.wrapping_sub(self.parse_mul()?);
            } else {
                break;
            }
        }
        Ok(value)
    }

    fn parse_mul(&mut self) -> Result<i64, String> {
        let mut value = self.parse_unary()?;
        loop {
            let op = if self.eat("*") {
                "*"
            } else if self.eat("/") {
                "/"
            } else if self.eat("%") {
                "%"
            } else {
                break;
            };
            let rhs = self.parse_unary()?;
            if op != "*" && rhs == 0 {
                return Err(format!(
                    "line {}: division by zero in #if expression",
                    self.line
                ));
            }
            value = match op {
                "*" => value.wrapping_mul(rhs),
                "/" => value.wrapping_div(rhs),
                _ => value.wrapping_rem(rhs),
            };
        }
        Ok(value)
    }

    fn parse_unary(&mut self) -> Result<i64, String> {
        if self.eat("!") {
            return Ok((self.parse_unary()? == 0) as i64);
        }
        if self.eat("~") {
            return Ok(!self.parse_unary()?);
        }
        if self.eat("-") {
            return Ok(-self.parse_unary()?);
        }
        if self.eat("+") {
            return self.parse_unary();
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<i64, String> {
        let Some(c) = self.peek() else {
            return Ok(0);
        };
        if c == '(' {
            self.pos += 1;
            let value = self.parse_or()?;
            if !self.eat(")") {
                return Err(format!(
                    "line {}: expected ')' in #if expression",
                    self.line
                ));
            }
            return Ok(value);
        }
        if c == '\'' {
            self.pos += 1;
            let value = match self.chars.get(self.pos).copied() {
                Some('\\') => {
                    self.pos += 1;
                    let e = self.chars.get(self.pos).copied().unwrap_or('\0');
                    self.pos += 1;
                    match e {
                        'n' => '\n' as i64,
                        't' => '\t' as i64,
                        'r' => '\r' as i64,
                        '0' => 0,
                        other => other as i64,
                    }
                }
                Some(ch) => {
                    self.pos += 1;
                    ch as i64
                }
                None => 0,
            };
            if self.chars.get(self.pos) == Some(&'\'') {
                self.pos += 1;
            }
            return Ok(value);
        }
        if c.is_ascii_digit() {
            let start = self.pos;
            while self.pos < self.chars.len() && self.chars[self.pos].is_ascii_alphanumeric() {
                self.pos += 1;
            }
            let text: String = self.chars[start..self.pos]
                .iter()
                .collect::<String>()
                .trim_end_matches(['u', 'U', 'l', 'L'])
                .to_string();
            let value = if let Some(hex) =
                text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
            {
                i64::from_str_radix(hex, 16).unwrap_or(0)
            } else if let Some(bin) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
                i64::from_str_radix(bin, 2).unwrap_or(0)
            } else if text.len() > 1
                && text.starts_with('0')
                && text.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                i64::from_str_radix(&text, 8).unwrap_or(0)
            } else {
                text.parse::<i64>().unwrap_or(0)
            };
            return Ok(value);
        }
        if pp_is_ident_start(c) {
            while self.pos < self.chars.len() && pp_is_ident_char(self.chars[self.pos]) {
                self.pos += 1;
            }
            return Ok(0);
        }
        Err(format!("line {}: unsupported #if expression", self.line))
    }
}

fn pp_eval_expr(
    expr: &str,
    macros: &HashMap<String, MacroDef>,
    line: usize,
) -> Result<bool, String> {
    let replaced = pp_replace_defined(expr, macros);
    let (expanded, _) = pp_expand_text(&replaced, macros, &mut Vec::new(), false, 0);
    let mut parser = PpExprParser {
        chars: expanded.chars().collect(),
        pos: 0,
        line,
    };
    // An unparseable expression evaluates to false rather than failing
    // the whole script (matching the lenient defined-set semantics).
    let Ok(value) = parser.parse_or() else {
        return Ok(false);
    };
    parser.skip_ws();
    if parser.pos < parser.chars.len() {
        return Ok(false);
    }
    Ok(value != 0)
}

/// First identifier in `s` (after blanks) as (name, byte index past it).
fn pp_first_ident(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut p = 0;
    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
        p += 1;
    }
    if p >= bytes.len() || !(bytes[p].is_ascii_alphabetic() || bytes[p] == b'_' || bytes[p] == b'$')
    {
        return None;
    }
    let start = p;
    while p < bytes.len()
        && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_' || bytes[p] == b'$')
    {
        p += 1;
    }
    Some((s[start..p].to_string(), p))
}

fn pp_active(conds: &[CondFrame]) -> bool {
    conds.last().map(|f| f.active).unwrap_or(true)
}

/// Handle one directive line, appending its replacement (always ending
/// in `\n`) to `out`.
#[allow(clippy::too_many_arguments)]
fn pp_handle_directive(
    line: &str,
    lineno: usize,
    dir: &Path,
    depth: usize,
    macros: &mut HashMap<String, MacroDef>,
    include_stack: &mut Vec<PathBuf>,
    conds: &mut Vec<CondFrame>,
    out: &mut String,
) -> Result<(), String> {
    let after = line.trim_start().strip_prefix('#').unwrap_or("");
    let after = after.trim_start();
    let word_end = after
        .find(|c: char| !(c.is_ascii_alphabetic() || c == '_'))
        .unwrap_or(after.len());
    let word = &after[..word_end];
    let rest = &after[word_end..];
    let active = pp_active(conds);
    match word {
        "" | "pragma" | "line" => {}
        "ifdef" | "ifndef" => {
            let (name, _) = pp_first_ident(rest)
                .ok_or_else(|| format!("line {lineno}: expected a name after #{word}"))?;
            let defined = macros.contains_key(&name);
            let cond = if word == "ifdef" { defined } else { !defined };
            conds.push(CondFrame {
                parent_active: active,
                active: active && cond,
                taken: active && cond,
                seen_else: false,
            });
        }
        "if" => {
            let cond = active && pp_eval_expr(rest, macros, lineno)?;
            conds.push(CondFrame {
                parent_active: active,
                active: cond,
                taken: cond,
                seen_else: false,
            });
        }
        "elif" => {
            let frame = conds
                .last_mut()
                .ok_or_else(|| format!("line {lineno}: #elif without #if"))?;
            if frame.seen_else {
                return Err(format!("line {lineno}: #elif after #else"));
            }
            if frame.parent_active && !frame.taken {
                let cond = pp_eval_expr(rest, macros, lineno)?;
                frame.active = cond;
                frame.taken = cond;
            } else {
                frame.active = false;
            }
        }
        "else" => {
            let frame = conds
                .last_mut()
                .ok_or_else(|| format!("line {lineno}: #else without #if"))?;
            if frame.seen_else {
                return Err(format!("line {lineno}: duplicate #else"));
            }
            frame.seen_else = true;
            frame.active = frame.parent_active && !frame.taken;
            frame.taken = true;
        }
        "endif" => {
            if conds.pop().is_none() {
                return Err(format!("line {lineno}: #endif without #if"));
            }
        }
        "define" if active => {
            let (name, name_end) = pp_first_ident(rest)
                .ok_or_else(|| format!("line {lineno}: expected a name after #define"))?;
            let after_name = &rest[name_end..];
            let def = if after_name.starts_with('(') {
                let close = after_name.find(')').ok_or_else(|| {
                    format!("line {lineno}: unterminated parameter list in #define {name}")
                })?;
                let params: Vec<String> = after_name[1..close]
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                MacroDef::Func {
                    params,
                    body: pp_strip_line_comment(&after_name[close + 1..]),
                }
            } else {
                MacroDef::Object(pp_strip_line_comment(after_name))
            };
            macros.insert(name, def);
        }
        "undef" if active => {
            if let Some((name, _)) = pp_first_ident(rest) {
                macros.remove(&name);
            }
        }
        "include" if active => {
            let trimmed = rest.trim();
            let (path, quoted) = if let Some(inner) = trimmed.strip_prefix('"') {
                match inner.find('"') {
                    Some(end) => (&inner[..end], true),
                    None => return Err(format!("line {lineno}: malformed #include")),
                }
            } else if let Some(inner) = trimmed.strip_prefix('<') {
                match inner.find('>') {
                    Some(end) => (&inner[..end], false),
                    None => return Err(format!("line {lineno}: malformed #include")),
                }
            } else {
                return Err(format!("line {lineno}: malformed #include"));
            };
            if !quoted && (path == "idc.idc" || path == "idc/idc.idc") {
                // Builtin library header: no-op.
            } else {
                if depth + 1 > MAX_INCLUDE_DEPTH {
                    return Err(format!(
                        "line {lineno}: #include depth exceeded (max {MAX_INCLUDE_DEPTH}) at '{path}'"
                    ));
                }
                let candidate = if Path::new(path).is_absolute() {
                    PathBuf::from(path)
                } else {
                    dir.join(path)
                };
                let canonical = candidate.canonicalize().map_err(|e| {
                    format!("line {lineno}: cannot open included file '{path}': {e}")
                })?;
                if include_stack.contains(&canonical) {
                    return Err(format!("line {lineno}: #include cycle through '{path}'"));
                }
                let content = std::fs::read_to_string(&canonical).map_err(|e| {
                    format!("line {lineno}: cannot read included file '{path}': {e}")
                })?;
                let sub_dir = canonical
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| dir.to_path_buf());
                include_stack.push(canonical);
                let expanded =
                    pp_preprocess_file(&content, &sub_dir, depth + 1, macros, include_stack);
                include_stack.pop();
                let expanded = expanded?;
                if expanded.is_empty() {
                    out.push('\n');
                } else {
                    out.push_str(&expanded);
                }
                return Ok(());
            }
        }
        // Directives other than conditionals are ignored in not-taken
        // branches.
        "define" | "undef" | "include" => {}
        "error" if active => {
            return Err(format!("line {lineno}: #error {}", rest.trim()));
        }
        "error" => {}
        other => {
            return Err(format!(
                "line {lineno}: unsupported preprocessor directive '#{other}'"
            ));
        }
    }
    out.push('\n');
    Ok(())
}

fn pp_preprocess_file(
    source: &str,
    dir: &Path,
    depth: usize,
    macros: &mut HashMap<String, MacroDef>,
    include_stack: &mut Vec<PathBuf>,
) -> Result<String, String> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let lines: Vec<&str> = source.lines().collect();
    let mut out = String::new();
    let mut conds: Vec<CondFrame> = Vec::new();
    let mut in_block_comment = false;
    let mut i = 0usize;
    while i < lines.len() {
        let lineno = i + 1;
        let mut line = lines[i].to_string();
        i += 1;
        let is_directive = |l: &str, in_block: bool| !in_block && l.trim_start().starts_with('#');
        // Splice backslash-continued directive lines.
        while is_directive(&line, in_block_comment) {
            let trimmed = line.trim_end();
            if trimmed.ends_with('\\') && i < lines.len() {
                line = format!("{}{}", &trimmed[..trimmed.len() - 1], lines[i]);
                i += 1;
            } else {
                break;
            }
        }
        if is_directive(&line, in_block_comment) {
            pp_handle_directive(
                &line,
                lineno,
                dir,
                depth,
                macros,
                include_stack,
                &mut conds,
                &mut out,
            )?;
            continue;
        }
        if pp_active(&conds) {
            let (expanded, end_in_block) =
                pp_expand_text(&line, macros, &mut Vec::new(), in_block_comment, 0);
            in_block_comment = end_in_block;
            out.push_str(&expanded);
        } else {
            in_block_comment = pp_line_end_in_block_comment(&line, in_block_comment);
        }
        out.push('\n');
    }
    if !conds.is_empty() {
        return Err(format!(
            "line {}: unterminated conditional directive (missing #endif)",
            lines.len().max(1)
        ));
    }
    Ok(out)
}

fn preprocess(source: &str, base_dir: &Path) -> Result<String, String> {
    let mut macros: HashMap<String, MacroDef> = HashMap::new();
    let mut include_stack: Vec<PathBuf> = Vec::new();
    pp_preprocess_file(source, base_dir, 0, &mut macros, &mut include_stack)
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Int(i64),
    Float(f64),
    Str(String),
    Ident(String),
    Sym(String),
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    line: usize,
}

fn describe(tok: &Tok) -> String {
    match tok {
        Tok::Int(v) => format!("integer {v}"),
        Tok::Float(v) => format!("float {v}"),
        Tok::Str(_) => "string literal".to_string(),
        Tok::Ident(s) => format!("'{s}'"),
        Tok::Sym(s) => format!("'{s}'"),
        Tok::Eof => "end of input".to_string(),
    }
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
}

impl Lexer {
    fn new(source: &str) -> Self {
        Lexer {
            chars: source.chars().collect(),
            pos: 0,
            line: 1,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, n: usize) -> Option<char> {
        self.chars.get(self.pos + n).copied()
    }

    fn next_char(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn starts_with(&self, s: &str) -> bool {
        let sv: Vec<char> = s.chars().collect();
        self.chars.len() - self.pos.min(self.chars.len()) >= sv.len()
            && self.chars[self.pos..self.pos + sv.len()] == sv[..]
    }

    fn err(&self, line: usize, msg: &str) -> String {
        format!("line {line}: {msg}")
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            match self.peek() {
                Some(c) if c.is_whitespace() => {
                    self.next_char();
                }
                Some('/') if self.peek_at(1) == Some('/') => {
                    while let Some(c) = self.peek() {
                        if c == '\n' {
                            break;
                        }
                        self.next_char();
                    }
                }
                Some('/') if self.peek_at(1) == Some('*') => {
                    let start_line = self.line;
                    self.next_char();
                    self.next_char();
                    let mut closed = false;
                    while let Some(c) = self.next_char() {
                        if c == '*' && self.peek() == Some('/') {
                            self.next_char();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(self.err(start_line, "unterminated /* comment"));
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn read_escape(&mut self) -> Result<u32, String> {
        // Opening backslash already consumed.
        let line = self.line;
        let c = self
            .next_char()
            .ok_or_else(|| self.err(line, "unterminated escape"))?;
        Ok(match c {
            'n' => '\n' as u32,
            't' => '\t' as u32,
            'r' => '\r' as u32,
            'a' => 7,
            'b' => 8,
            'f' => 12,
            'v' => 11,
            '\\' => '\\' as u32,
            '"' => '"' as u32,
            '\'' => '\'' as u32,
            'x' => {
                let mut v: u32 = 0;
                let mut n = 0;
                while n < 2 {
                    match self.peek() {
                        Some(d) if d.is_ascii_hexdigit() => {
                            v = v * 16 + d.to_digit(16).unwrap();
                            self.next_char();
                            n += 1;
                        }
                        _ => break,
                    }
                }
                if n == 0 { 'x' as u32 } else { v }
            }
            '0'..='7' => {
                let mut v = c.to_digit(8).unwrap();
                let mut n = 1;
                while n < 3 {
                    match self.peek() {
                        Some(d) if ('0'..='7').contains(&d) => {
                            v = v * 8 + d.to_digit(8).unwrap();
                            self.next_char();
                            n += 1;
                        }
                        _ => break,
                    }
                }
                v
            }
            other => other as u32,
        })
    }

    fn lex_string(&mut self) -> Result<Token, String> {
        let line = self.line;
        self.next_char(); // opening quote
        let mut s = String::new();
        loop {
            match self.next_char() {
                None | Some('\n') => return Err(self.err(line, "unterminated string literal")),
                Some('"') => break,
                Some('\\') => {
                    let code = self.read_escape()?;
                    s.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                }
                Some(c) => s.push(c),
            }
        }
        Ok(Token {
            tok: Tok::Str(s),
            line,
        })
    }

    fn lex_char_literal(&mut self) -> Result<Token, String> {
        let line = self.line;
        self.next_char(); // opening '
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            match self.next_char() {
                None | Some('\n') => {
                    return Err(self.err(line, "unterminated character literal"));
                }
                Some('\'') => break,
                Some('\\') => {
                    let code = self.read_escape()?;
                    if code <= 0xff {
                        bytes.push(code as u8);
                    } else if let Some(c) = char::from_u32(code) {
                        let mut buf = [0u8; 4];
                        bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    }
                }
                Some(c) => {
                    let mut buf = [0u8; 4];
                    bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        if bytes.is_empty() {
            return Err(self.err(line, "empty character literal"));
        }
        let mut value: i64 = 0;
        for b in &bytes {
            value = value.wrapping_shl(8) | (*b as i64);
        }
        Ok(Token {
            tok: Tok::Int(value),
            line,
        })
    }

    fn lex_number(&mut self) -> Result<Token, String> {
        let line = self.line;
        // Hexadecimal and binary prefixes.
        if self.peek() == Some('0') && matches!(self.peek_at(1), Some('x' | 'X' | 'b' | 'B')) {
            let radix = if matches!(self.peek_at(1), Some('x' | 'X')) {
                16
            } else {
                2
            };
            let valid: fn(char) -> bool = if radix == 16 {
                |c| c.is_ascii_hexdigit()
            } else {
                |c| c == '0' || c == '1'
            };
            self.next_char();
            self.next_char();
            let mut digits = String::new();
            while let Some(c) = self.peek() {
                if valid(c) {
                    digits.push(c);
                    self.next_char();
                } else {
                    break;
                }
            }
            if digits.is_empty() {
                return Err(self.err(
                    line,
                    if radix == 16 {
                        "missing digits after 0x"
                    } else {
                        "missing digits after 0b"
                    },
                ));
            }
            while matches!(self.peek(), Some('u' | 'U' | 'l' | 'L')) {
                self.next_char();
            }
            let v = u64::from_str_radix(&digits, radix).unwrap_or(u64::MAX) as i64;
            return Ok(Token {
                tok: Tok::Int(v),
                line,
            });
        }
        let mut text = String::new();
        let mut is_float = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                text.push(c);
                self.next_char();
            } else {
                break;
            }
        }
        if self.peek() == Some('.') {
            is_float = true;
            text.push('.');
            self.next_char();
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    text.push(c);
                    self.next_char();
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some('e') | Some('E')) {
            // Only consume the exponent if digits actually follow.
            let save = self.pos;
            let save_line = self.line;
            let mut exp = String::new();
            exp.push(self.next_char().unwrap());
            if matches!(self.peek(), Some('+') | Some('-')) {
                exp.push(self.next_char().unwrap());
            }
            let mut any_digit = false;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    exp.push(c);
                    self.next_char();
                    any_digit = true;
                } else {
                    break;
                }
            }
            if any_digit {
                is_float = true;
                text.push_str(&exp);
            } else {
                self.pos = save;
                self.line = save_line;
            }
        }
        while matches!(self.peek(), Some('u' | 'U' | 'l' | 'L')) {
            self.next_char();
        }
        if is_float {
            match text.parse::<f64>() {
                Ok(v) => Ok(Token {
                    tok: Tok::Float(v),
                    line,
                }),
                Err(_) => Err(self.err(line, &format!("invalid float literal '{text}'"))),
            }
        } else {
            // A leading zero with 8/9 is decimal, not octal.
            if text.len() > 1
                && text.starts_with('0')
                && text.bytes().all(|b| (b'0'..=b'7').contains(&b))
            {
                let v = u64::from_str_radix(&text, 8).unwrap_or(u64::MAX) as i64;
                Ok(Token {
                    tok: Tok::Int(v),
                    line,
                })
            } else {
                match text.parse::<u64>() {
                    Ok(u) => Ok(Token {
                        tok: Tok::Int(u as i64),
                        line,
                    }),
                    Err(_) => Err(self.err(line, &format!("invalid integer literal '{text}'"))),
                }
            }
        }
    }

    fn tokenize(mut self) -> Result<Vec<Token>, String> {
        let mut out = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            let line = self.line;
            let Some(c) = self.peek() else {
                out.push(Token {
                    tok: Tok::Eof,
                    line,
                });
                return Ok(out);
            };
            let tok = if c.is_ascii_digit()
                || (c == '.' && self.peek_at(1).is_some_and(|d| d.is_ascii_digit()))
            {
                self.lex_number()?
            } else if c == '"' {
                self.lex_string()?
            } else if c == '\'' {
                self.lex_char_literal()?
            } else if c.is_alphabetic() || c == '_' || c == '$' {
                let mut name = String::new();
                while let Some(ch) = self.peek() {
                    if ch.is_alphanumeric() || ch == '_' || ch == '$' {
                        name.push(ch);
                        self.next_char();
                    } else {
                        break;
                    }
                }
                Token {
                    tok: Tok::Ident(name),
                    line,
                }
            } else if self.starts_with("<<=") || self.starts_with(">>=") {
                let s: String = (0..3).map(|_| self.next_char().unwrap()).collect();
                Token {
                    tok: Tok::Sym(s),
                    line,
                }
            } else if [
                "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "==", "!=", "<=", ">=",
                "&&", "||", "<<", ">>",
            ]
            .iter()
            .any(|op| self.starts_with(op))
            {
                let s: String = (0..2).map(|_| self.next_char().unwrap()).collect();
                Token {
                    tok: Tok::Sym(s),
                    line,
                }
            } else if "(){}[];,?:~!%^&*+-/<>|=".contains(c) || c == '.' {
                self.next_char();
                Token {
                    tok: Tok::Sym(c.to_string()),
                    line,
                }
            } else {
                return Err(self.err(line, &format!("unexpected character '{c}'")));
            };
            out.push(tok);
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    depth: usize,
}

fn bin_prec(op: &str) -> Option<(BinOp, u8)> {
    Some(match op {
        "||" => (BinOp::Or, 1),
        "&&" => (BinOp::And, 2),
        "|" => (BinOp::BitOr, 3),
        "^" => (BinOp::BitXor, 4),
        "&" => (BinOp::BitAnd, 5),
        "==" => (BinOp::Eq, 6),
        "!=" => (BinOp::Ne, 6),
        "<" => (BinOp::Lt, 7),
        "<=" => (BinOp::Le, 7),
        ">" => (BinOp::Gt, 7),
        ">=" => (BinOp::Ge, 7),
        "<<" => (BinOp::Shl, 8),
        ">>" => (BinOp::Shr, 8),
        "+" => (BinOp::Add, 9),
        "-" => (BinOp::Sub, 9),
        "*" => (BinOp::Mul, 10),
        "/" => (BinOp::Div, 10),
        "%" => (BinOp::Mod, 10),
        _ => return None,
    })
}

fn assign_op(op: &str) -> Option<AssignOp> {
    Some(match op {
        "=" => AssignOp::Plain,
        "+=" => AssignOp::Add,
        "-=" => AssignOp::Sub,
        "*=" => AssignOp::Mul,
        "/=" => AssignOp::Div,
        "%=" => AssignOp::Mod,
        "<<=" => AssignOp::Shl,
        ">>=" => AssignOp::Shr,
        "&=" => AssignOp::BitAnd,
        "|=" => AssignOp::BitOr,
        "^=" => AssignOp::BitXor,
        _ => return None,
    })
}

impl Parser {
    fn new(toks: Vec<Token>) -> Self {
        Parser {
            toks,
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)].tok
    }

    fn peek_at(&self, n: usize) -> &Tok {
        let idx = (self.pos + n).min(self.toks.len() - 1);
        &self.toks[idx].tok
    }

    fn line(&self) -> usize {
        self.toks[self.pos.min(self.toks.len() - 1)].line
    }

    fn err(&self, msg: &str) -> String {
        format!("line {}: {msg}", self.line())
    }

    fn err_at(&self, line: usize, msg: &str) -> String {
        format!("line {line}: {msg}")
    }

    fn advance(&mut self) -> Token {
        let t = self.toks[self.pos.min(self.toks.len() - 1)].clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn check_sym(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Sym(x) if x == s)
    }

    fn check_ident(&self, s: &str) -> bool {
        matches!(self.peek(), Tok::Ident(x) if x == s)
    }

    fn eat_sym(&mut self, s: &str) -> bool {
        if self.check_sym(s) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn eat_ident(&mut self, s: &str) -> bool {
        if self.check_ident(s) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_sym(&mut self, s: &str) -> Result<(), String> {
        if self.eat_sym(s) {
            Ok(())
        } else {
            Err(self.err(&format!("expected '{s}', found {}", describe(self.peek()))))
        }
    }

    fn expect_ident_any(&mut self) -> Result<(String, usize), String> {
        let t = self.advance();
        match &t.tok {
            Tok::Ident(name) => Ok((name.clone(), t.line)),
            other => Err(self.err_at(
                t.line,
                &format!("expected identifier, found {}", describe(other)),
            )),
        }
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek(), Tok::Eof)
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>, String> {
        let mut stmts = Vec::new();
        while !self.at_eof() {
            stmts.push(self.parse_stmt()?);
        }
        Ok(stmts)
    }

    fn expect_stmt_end(&mut self) -> Result<(), String> {
        if self.eat_sym(";") || self.check_sym("}") || self.at_eof() {
            Ok(())
        } else {
            Err(self.err(&format!("expected ';', found {}", describe(self.peek()))))
        }
    }

    /// `Ident '(' ... ')' '{'` ahead means a plain function definition.
    fn is_func_def_ahead(&self) -> bool {
        if !matches!(self.peek(), Tok::Ident(_)) {
            return false;
        }
        if !matches!(self.peek_at(1), Tok::Sym(s) if s == "(") {
            return false;
        }
        let mut depth = 0usize;
        let mut i = self.pos + 1;
        loop {
            match &self.toks[i.min(self.toks.len() - 1)].tok {
                Tok::Sym(s) if s == "(" => depth += 1,
                Tok::Sym(s) if s == ")" => {
                    depth -= 1;
                    if depth == 0 {
                        return matches!(self.peek_at(i - self.pos + 1), Tok::Sym(s) if s == "{");
                    }
                }
                Tok::Eof => return false,
                _ => {}
            }
            i += 1;
            if i >= self.toks.len() {
                return false;
            }
        }
    }

    fn parse_params(&mut self) -> Result<Vec<String>, String> {
        // '(' already consumed by caller via expect below; this helper
        // expects to be positioned just after '('.
        let mut params = Vec::new();
        if self.eat_sym(")") {
            return Ok(params);
        }
        loop {
            let (name, _) = self.expect_ident_any()?;
            params.push(name);
            if self.eat_sym(",") {
                continue;
            }
            self.expect_sym(")")?;
            return Ok(params);
        }
    }

    fn parse_block_body(&mut self) -> Result<Vec<Stmt>, String> {
        self.expect_sym("{")?;
        let mut stmts = Vec::new();
        while !self.check_sym("}") {
            if self.at_eof() {
                return Err(self.err("unterminated block"));
            }
            stmts.push(self.parse_stmt()?);
        }
        self.advance(); // '}'
        Ok(stmts)
    }

    fn parse_func_def(&mut self, name: String) -> Result<Stmt, String> {
        self.expect_sym("(")?;
        let params = self.parse_params()?;
        let body = self.parse_block_body()?;
        Ok(Stmt::FuncDef(FuncDef { name, params, body }))
    }

    fn parse_auto(&mut self) -> Result<Stmt, String> {
        // Current token is `auto`.
        self.advance();
        let mut decls = Vec::new();
        loop {
            let (name, _) = self.expect_ident_any()?;
            let init = if self.eat_sym("=") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            decls.push((name, init));
            if !self.eat_sym(",") {
                break;
            }
        }
        self.expect_stmt_end()?;
        Ok(Stmt::Auto(decls))
    }

    fn parse_static(&mut self) -> Result<Stmt, String> {
        // Current token is `static`.
        self.advance();
        let (name, _) = self.expect_ident_any()?;
        if self.check_sym("(") {
            return self.parse_func_def(name);
        }
        // `static x [= expr], ...;` variable declaration.
        let mut decls = Vec::new();
        let mut current = name;
        loop {
            let init = if self.eat_sym("=") {
                Some(self.parse_expr()?)
            } else {
                None
            };
            decls.push((current.clone(), init));
            if !self.eat_sym(",") {
                break;
            }
            let (next, _) = self.expect_ident_any()?;
            current = next;
        }
        self.expect_stmt_end()?;
        Ok(Stmt::Auto(decls))
    }

    fn parse_paren_expr(&mut self) -> Result<Expr, String> {
        self.expect_sym("(")?;
        let e = self.parse_expr()?;
        self.expect_sym(")")?;
        Ok(e)
    }

    fn parse_switch(&mut self) -> Result<Stmt, String> {
        // Current token is `switch`.
        self.advance();
        let expr = self.parse_paren_expr()?;
        self.expect_sym("{")?;
        let mut cases: Vec<SwitchCase> = Vec::new();
        let mut seen_default = false;
        loop {
            if self.eat_sym("}") {
                break;
            }
            if self.at_eof() {
                return Err(self.err("unterminated switch"));
            }
            let value = if self.eat_ident("case") {
                let e = self.parse_expr()?;
                self.expect_sym(":")?;
                Some(e)
            } else if self.eat_ident("default") {
                if seen_default {
                    return Err(self.err("duplicate 'default' in switch"));
                }
                seen_default = true;
                self.expect_sym(":")?;
                None
            } else {
                return Err(self.err(&format!(
                    "expected 'case' or 'default' in switch, found {}",
                    describe(self.peek())
                )));
            };
            let mut body = Vec::new();
            while !self.check_sym("}")
                && !self.check_ident("case")
                && !self.check_ident("default")
                && !self.at_eof()
            {
                body.push(self.parse_stmt()?);
            }
            cases.push(SwitchCase { value, body });
        }
        Ok(Stmt::Switch { expr, cases })
    }

    fn parse_stmt(&mut self) -> Result<Stmt, String> {
        if self.check_sym("{") {
            return Ok(Stmt::Block(self.parse_block_body()?));
        }
        if self.eat_sym(";") {
            return Ok(Stmt::Empty);
        }
        if let Tok::Ident(word) = self.peek().clone() {
            match word.as_str() {
                "if" => {
                    self.advance();
                    let cond = self.parse_paren_expr()?;
                    let then_branch = Box::new(self.parse_stmt()?);
                    let else_branch = if self.eat_ident("else") {
                        Some(Box::new(self.parse_stmt()?))
                    } else {
                        None
                    };
                    return Ok(Stmt::If {
                        cond,
                        then_branch,
                        else_branch,
                    });
                }
                "while" => {
                    self.advance();
                    let cond = self.parse_paren_expr()?;
                    let body = Box::new(self.parse_stmt()?);
                    return Ok(Stmt::While { cond, body });
                }
                "do" => {
                    self.advance();
                    let body = Box::new(self.parse_stmt()?);
                    if !self.eat_ident("while") {
                        return Err(self.err("expected 'while' after do body"));
                    }
                    let cond = self.parse_paren_expr()?;
                    self.eat_sym(";");
                    return Ok(Stmt::DoWhile { body, cond });
                }
                "for" => {
                    self.advance();
                    self.expect_sym("(")?;
                    let init: Option<Box<Stmt>> = if self.eat_sym(";") {
                        None
                    } else if self.check_ident("auto") {
                        Some(Box::new(self.parse_auto()?))
                    } else if self.check_ident("static") {
                        Some(Box::new(self.parse_static()?))
                    } else {
                        let e = self.parse_expr()?;
                        self.expect_sym(";")?;
                        Some(Box::new(Stmt::Expr(e)))
                    };
                    let cond: Option<Expr> = if self.eat_sym(";") {
                        None
                    } else {
                        let e = self.parse_expr()?;
                        self.expect_sym(";")?;
                        Some(e)
                    };
                    let step: Option<Expr> = if self.check_sym(")") {
                        None
                    } else {
                        Some(self.parse_expr()?)
                    };
                    self.expect_sym(")")?;
                    let body = Box::new(self.parse_stmt()?);
                    return Ok(Stmt::For {
                        init,
                        cond,
                        step,
                        body,
                    });
                }
                "return" => {
                    self.advance();
                    if self.eat_sym(";") || self.check_sym("}") || self.at_eof() {
                        return Ok(Stmt::Return(None));
                    }
                    let e = self.parse_expr()?;
                    self.expect_stmt_end()?;
                    return Ok(Stmt::Return(Some(e)));
                }
                "break" => {
                    self.advance();
                    self.expect_stmt_end()?;
                    return Ok(Stmt::Break);
                }
                "continue" => {
                    self.advance();
                    self.expect_stmt_end()?;
                    return Ok(Stmt::Continue);
                }
                "auto" => return self.parse_auto(),
                "static" => return self.parse_static(),
                "switch" => return self.parse_switch(),
                "case" | "default" => {
                    return Err(self.err(&format!("'{word}' outside switch")));
                }
                "else" => return Err(self.err("unexpected 'else'")),
                _ => {
                    if self.is_func_def_ahead() {
                        let (name, _) = self.expect_ident_any()?;
                        return self.parse_func_def(name);
                    }
                }
            }
        }
        let e = self.parse_expr()?;
        self.expect_stmt_end()?;
        Ok(Stmt::Expr(e))
    }

    fn parse_expr(&mut self) -> Result<Expr, String> {
        self.parse_assignment()
    }

    fn enter(&mut self) -> Result<(), String> {
        if self.depth >= MAX_EXPR_DEPTH {
            return Err(self.err("expression too deeply nested"));
        }
        self.depth += 1;
        Ok(())
    }

    fn parse_assignment(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let r = self.parse_assignment_inner();
        self.depth -= 1;
        r
    }

    fn parse_assignment_inner(&mut self) -> Result<Expr, String> {
        let target = self.parse_ternary()?;
        let op = match self.peek() {
            Tok::Sym(s) => assign_op(s),
            _ => None,
        };
        let Some(op) = op else { return Ok(target) };
        let line = self.line();
        self.advance();
        if !matches!(target, Expr::Var(_) | Expr::Index { .. }) {
            return Err(self.err_at(line, "invalid assignment target"));
        }
        let value = self.parse_assignment()?;
        Ok(Expr::Assign {
            op,
            target: Box::new(target),
            value: Box::new(value),
        })
    }

    fn parse_ternary(&mut self) -> Result<Expr, String> {
        let cond = self.parse_binary(1)?;
        if self.eat_sym("?") {
            let then = self.parse_assignment()?;
            self.expect_sym(":")?;
            let els = self.parse_ternary()?;
            return Ok(Expr::Ternary {
                cond: Box::new(cond),
                then: Box::new(then),
                els: Box::new(els),
            });
        }
        Ok(cond)
    }

    fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, String> {
        let mut left = self.parse_unary()?;
        loop {
            let (op, prec) = match self.peek() {
                Tok::Sym(s) => match bin_prec(s) {
                    Some(x) => x,
                    None => break,
                },
                _ => break,
            };
            if prec < min_prec {
                break;
            }
            self.advance();
            let right = self.parse_binary(prec + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let r = self.parse_unary_inner();
        self.depth -= 1;
        r
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, String> {
        let op = match self.peek() {
            Tok::Sym(s) if s == "++" => Some(UnaryOp::PreInc),
            Tok::Sym(s) if s == "--" => Some(UnaryOp::PreDec),
            Tok::Sym(s) if s == "-" => Some(UnaryOp::Neg),
            Tok::Sym(s) if s == "+" => Some(UnaryOp::Plus),
            Tok::Sym(s) if s == "!" => Some(UnaryOp::Not),
            Tok::Sym(s) if s == "~" => Some(UnaryOp::BitNot),
            _ => None,
        };
        if let Some(op) = op {
            self.advance();
            let e = self.parse_unary()?;
            return Ok(Expr::Unary {
                op,
                expr: Box::new(e),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.eat_sym("[") {
                let index = self.parse_expr()?;
                self.expect_sym("]")?;
                expr = Expr::Index {
                    base: Box::new(expr),
                    index: Box::new(index),
                };
            } else if self.eat_sym("++") {
                expr = Expr::Postfix {
                    op: PostOp::Inc,
                    expr: Box::new(expr),
                };
            } else if self.eat_sym("--") {
                expr = Expr::Postfix {
                    op: PostOp::Dec,
                    expr: Box::new(expr),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let tok = self.advance();
        match tok.tok {
            Tok::Int(v) => Ok(Expr::Int(v)),
            Tok::Float(v) => Ok(Expr::Float(v)),
            Tok::Str(s) => Ok(Expr::Str(s)),
            Tok::Ident(name) => {
                if self.eat_sym("(") {
                    let mut args = Vec::new();
                    if !self.eat_sym(")") {
                        loop {
                            args.push(self.parse_expr()?);
                            if self.eat_sym(",") {
                                continue;
                            }
                            self.expect_sym(")")?;
                            break;
                        }
                    }
                    Ok(Expr::Call {
                        name,
                        args,
                        line: tok.line,
                    })
                } else {
                    Ok(Expr::Var(name))
                }
            }
            Tok::Sym(s) if s == "(" => {
                let e = self.parse_expr()?;
                self.expect_sym(")")?;
                Ok(e)
            }
            other => Err(self.err_at(tok.line, &format!("unexpected {}", describe(&other)))),
        }
    }
}

// ---------------------------------------------------------------------------
// Interpreter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Scope {
    vars: HashMap<String, IdcValue>,
    arrays: HashMap<String, HashMap<i64, IdcValue>>,
}

impl Scope {
    fn contains(&self, name: &str) -> bool {
        self.vars.contains_key(name) || self.arrays.contains_key(name)
    }
}

enum Failure {
    Msg(String),
    Exit(IdcValue),
}

type IRes<T> = Result<T, Failure>;

fn fail<T>(msg: impl Into<String>) -> IRes<T> {
    Err(Failure::Msg(msg.into()))
}

#[derive(Debug)]
enum Flow {
    Normal,
    Break,
    Continue,
    Return(IdcValue),
}

/// One IDA persistent (netnode) array, modelled in memory: each index
/// holds a long slot and a string slot independently.
#[derive(Debug, Default)]
struct NetArray {
    longs: HashMap<i64, i64>,
    strs: HashMap<i64, String>,
}

struct Interp<'a> {
    host: &'a mut dyn IdcHost,
    funcs: HashMap<String, std::rc::Rc<FuncDef>>,
    scopes: Vec<Scope>,
    lines: Vec<String>,
    fuel: u64,
    net_arrays: HashMap<i64, NetArray>,
    net_names: HashMap<String, i64>,
    next_net_id: i64,
    base_dir: PathBuf,
    runscript_depth: usize,
}

/// Well-known IDC constants seeded as globals at script start.  Values
/// follow the IDA 9 SDK (`bytes.hpp` in ida-sdk-9x): state bits
/// `MS_CLS=0x600` with `FF_CODE=0x600`, `FF_DATA=0x400`, `FF_TAIL=0x200`,
/// `FF_UNK=0`; common bits from `FF_COMM=0x800`; data-type nibble
/// `DT_TYPE=0xF0000000` with `FF_BYTE=0` .. `FF_ZWORD=0xF0000000`; and
/// code bits `FF_FUNC`/`FF_IMMD`/`FF_JUMP` under `MS_CODE`.  `BADADDR`
/// is `Int(-1)`, whose unsigned view is `0xFFFFFFFFFFFFFFFF`.  `here`
/// (IDA's cursor address) is 0: headless runs have no cursor.
const IDC_SEEDED_CONSTANTS: &[(&str, i64)] = &[
    ("BADADDR", -1),
    ("here", 0),
    ("MS_VAL", 0xFF),
    ("FF_IVL", 0x100),
    ("MS_CLS", 0x600),
    ("FF_CODE", 0x600),
    ("FF_DATA", 0x400),
    ("FF_TAIL", 0x200),
    ("FF_UNK", 0),
    ("FF_COMM", 0x800),
    ("FF_REF", 0x1000),
    ("FF_LINE", 0x2000),
    ("FF_NAME", 0x4000),
    ("FF_LABL", 0x8000),
    ("FF_FLOW", 0x10000),
    ("FF_SIGN", 0x20000),
    ("FF_BNOT", 0x40000),
    ("DT_TYPE", 0xF0000000),
    ("FF_BYTE", 0),
    ("FF_WORD", 0x10000000),
    ("FF_DWORD", 0x20000000),
    ("FF_QWORD", 0x30000000),
    ("FF_TBYTE", 0x40000000),
    ("FF_STRLIT", 0x50000000),
    ("FF_STRUCT", 0x60000000),
    ("FF_OWORD", 0x70000000),
    ("FF_FLOAT", 0x80000000),
    ("FF_DOUBLE", 0x90000000),
    ("FF_PACKREAL", 0xA0000000),
    ("FF_ALIGN", 0xB0000000),
    ("FF_CUSTOM", 0xD0000000),
    ("FF_YWORD", 0xE0000000),
    ("FF_ZWORD", 0xF0000000),
    ("MS_CODE", 0xF0000000),
    ("FF_FUNC", 0x10000000),
    ("FF_IMMD", 0x40000000),
    ("FF_JUMP", 0x80000000),
];

fn seed_idc_constants(scope: &mut Scope) {
    for (name, value) in IDC_SEEDED_CONSTANTS {
        scope.vars.insert(name.to_string(), IdcValue::Int(*value));
    }
}

fn byte_from_value(v: &IdcValue) -> u8 {
    match v {
        IdcValue::Str(s) => s.as_bytes().first().copied().unwrap_or(0),
        IdcValue::Bytes(b) => b.first().copied().unwrap_or(0),
        other => (other.as_int() & 0xff) as u8,
    }
}

fn incremented(v: &IdcValue, delta: i64) -> IdcValue {
    match v {
        IdcValue::Float(f) => IdcValue::Float(f + delta as f64),
        other => IdcValue::Int(other.as_int().wrapping_add(delta)),
    }
}

fn compare_values(l: &IdcValue, r: &IdcValue) -> Ordering {
    if let (IdcValue::Str(a), IdcValue::Str(b)) = (l, r) {
        return a.cmp(b);
    }
    if let (IdcValue::Bytes(a), IdcValue::Bytes(b)) = (l, r) {
        return a.cmp(b);
    }
    if let (Some(a), Some(b)) = (as_number(l), as_number(r)) {
        return a.partial_cmp(&b).unwrap_or(Ordering::Equal);
    }
    l.as_str().cmp(&r.as_str())
}

fn values_equal(l: &IdcValue, r: &IdcValue) -> bool {
    if let (Some(a), Some(b)) = (as_number(l), as_number(r)) {
        // Two strings compare as strings, not as numbers.
        if matches!(l, IdcValue::Str(_)) && matches!(r, IdcValue::Str(_)) {
            return l.as_str() == r.as_str();
        }
        return a == b;
    }
    match (l, r) {
        (IdcValue::Bytes(a), IdcValue::Bytes(b)) => a == b,
        (IdcValue::Invalid, IdcValue::Invalid) => true,
        _ => l.as_str() == r.as_str(),
    }
}

fn eval_binary(op: &BinOp, l: &IdcValue, r: &IdcValue) -> Result<IdcValue, String> {
    match op {
        BinOp::And => return Ok(IdcValue::Int((l.truthy() && r.truthy()) as i64)),
        BinOp::Or => return Ok(IdcValue::Int((l.truthy() || r.truthy()) as i64)),
        BinOp::Eq => return Ok(IdcValue::Int(values_equal(l, r) as i64)),
        BinOp::Ne => return Ok(IdcValue::Int(!values_equal(l, r) as i64)),
        BinOp::Lt => {
            return Ok(IdcValue::Int(
                (compare_values(l, r) == Ordering::Less) as i64,
            ));
        }
        BinOp::Le => {
            return Ok(IdcValue::Int(
                (compare_values(l, r) != Ordering::Greater) as i64,
            ));
        }
        BinOp::Gt => {
            return Ok(IdcValue::Int(
                (compare_values(l, r) == Ordering::Greater) as i64,
            ));
        }
        BinOp::Ge => {
            return Ok(IdcValue::Int(
                (compare_values(l, r) != Ordering::Less) as i64,
            ));
        }
        BinOp::Add => {
            if let (IdcValue::Bytes(a), IdcValue::Bytes(b)) = (l, r) {
                let mut out = a.clone();
                out.extend_from_slice(b);
                return Ok(IdcValue::Bytes(out));
            }
            if matches!(l, IdcValue::Str(_) | IdcValue::Bytes(_))
                || matches!(r, IdcValue::Str(_) | IdcValue::Bytes(_))
            {
                return Ok(IdcValue::Str(format!("{l}{r}")));
            }
        }
        _ => {}
    }
    let divisor_zero = if is_float_number(r) {
        r.as_float() == 0.0
    } else {
        r.as_int() == 0
    };
    if matches!(op, BinOp::Div | BinOp::Mod) && divisor_zero {
        return Err(if matches!(op, BinOp::Div) {
            "division by zero".to_string()
        } else {
            "modulo by zero".to_string()
        });
    }
    if is_float_number(l) || is_float_number(r) {
        let a = l.as_float();
        let b = r.as_float();
        return Ok(IdcValue::Float(match op {
            BinOp::Add => a + b,
            BinOp::Sub => a - b,
            BinOp::Mul => a * b,
            BinOp::Div => a / b,
            BinOp::Mod => a % b,
            BinOp::Shl => (a as i64).wrapping_shl(b as u32) as f64,
            BinOp::Shr => (a as i64).wrapping_shr(b as u32) as f64,
            BinOp::BitAnd => ((a as i64) & (b as i64)) as f64,
            BinOp::BitOr => ((a as i64) | (b as i64)) as f64,
            BinOp::BitXor => ((a as i64) ^ (b as i64)) as f64,
            _ => unreachable!(),
        }));
    }
    let a = l.as_int();
    let b = r.as_int();
    Ok(IdcValue::Int(match op {
        BinOp::Add => a.wrapping_add(b),
        BinOp::Sub => a.wrapping_sub(b),
        BinOp::Mul => a.wrapping_mul(b),
        BinOp::Div => a.wrapping_div(b),
        BinOp::Mod => a.wrapping_rem(b),
        BinOp::Shl => a.wrapping_shl(b as u32),
        BinOp::Shr => a.wrapping_shr(b as u32),
        BinOp::BitAnd => a & b,
        BinOp::BitOr => a | b,
        BinOp::BitXor => a ^ b,
        _ => unreachable!(),
    }))
}

/// Format `msg`/`print`/`printf` arguments: printf-style when the first
/// argument is a string containing a conversion, otherwise plain
/// concatenation of every argument.
fn format_args(args: &[IdcValue]) -> String {
    if args.is_empty() {
        return String::new();
    }
    let Some(fmt_str) = (match &args[0] {
        IdcValue::Str(s) if s.contains('%') => Some(s.clone()),
        _ => None,
    }) else {
        return args.iter().map(|a| a.to_string()).collect();
    };
    format_printf(&fmt_str, &args[1..], true)
}

/// Format `sprintf(fmt, ...)`: the first argument is the format string
/// (a non-string value is taken through `as_str`), the rest are its
/// arguments. Extra arguments are ignored, as in C.
fn format_sprintf(args: &[IdcValue]) -> String {
    match args.first() {
        None => String::new(),
        Some(fmt) => format_printf(&fmt.as_str(), &args[1..], false),
    }
}

fn arg_str(args: &[IdcValue], i: usize) -> String {
    args.get(i).map(|v| v.as_str()).unwrap_or_default()
}

fn arg_int(args: &[IdcValue], i: usize) -> i64 {
    args.get(i).map(|v| v.as_int()).unwrap_or(0)
}

/// Byte view of a value for the core string builtins: strings and bytes
/// as-is, anything else through `as_str` (so `strlen(12345)` is 5).
fn value_bytes(v: &IdcValue) -> Vec<u8> {
    match v {
        IdcValue::Str(s) => s.as_bytes().to_vec(),
        IdcValue::Bytes(b) => b.clone(),
        other => other.as_str().into_bytes(),
    }
}

fn arg_bytes(args: &[IdcValue], i: usize) -> Vec<u8> {
    match args.get(i) {
        Some(v) => value_bytes(v),
        None => Vec::new(),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8], icase: bool) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| {
        if icase {
            w.iter().zip(needle).all(|(a, b)| a.eq_ignore_ascii_case(b))
        } else {
            w == needle
        }
    })
}

/// C `atol`: skip leading whitespace, optional sign, decimal digits;
/// no digits yields 0 and parsing stops at the first non-digit.
fn atol_str(s: &str) -> i64 {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let (neg, mut i) = match bytes.get(i) {
        Some(b'-') => (true, i + 1),
        Some(b'+') => (false, i + 1),
        _ => (false, i),
    };
    let mut value: i64 = 0;
    let mut any = false;
    while let Some(&b) = bytes.get(i) {
        if !b.is_ascii_digit() {
            break;
        }
        any = true;
        value = value.wrapping_mul(10).wrapping_add((b - b'0') as i64);
        i += 1;
    }
    if !any {
        return 0;
    }
    if neg { value.wrapping_neg() } else { value }
}

/// Hex `strtoul` as in IDA's `xtol`: skip leading whitespace, optional
/// sign and `0x` prefix, then hexadecimal digits; no digits yields 0.
fn xtol_str(s: &str) -> i64 {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let neg = match bytes.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    if matches!(bytes.get(i), Some(b'0')) && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
        i += 2;
    }
    let mut value: u64 = 0;
    let mut any = false;
    while let Some(&b) = bytes.get(i) {
        match (b as char).to_digit(16) {
            Some(d) => {
                any = true;
                value = value.wrapping_mul(16).wrapping_add(d as u64);
                i += 1;
            }
            None => break,
        }
    }
    if !any {
        return 0;
    }
    let signed = value as i64;
    if neg { signed.wrapping_neg() } else { signed }
}

/// IDA's `ltoa(n, radix)` for radix 2, 8, 10 or 16 (anything else falls
/// back to 10).  Non-decimal radices render the magnitude with a `-`
/// prefix for negative values.
fn ltoa_str(n: i64, radix: i64) -> String {
    let radix = if matches!(radix, 2 | 8 | 10 | 16) {
        radix as u32
    } else {
        10
    };
    if radix == 10 {
        return n.to_string();
    }
    let digits = b"0123456789abcdef";
    let mut magnitude = n.unsigned_abs();
    let mut rev: Vec<u8> = Vec::new();
    loop {
        rev.push(digits[(magnitude % radix as u64) as usize]);
        magnitude /= radix as u64;
        if magnitude == 0 {
            break;
        }
    }
    if n < 0 {
        rev.push(b'-');
    }
    rev.reverse();
    String::from_utf8_lossy(&rev).into_owned()
}

/// Core string builtins with IDA's documented semantics; returns `None`
/// for names that are not string builtins.  Indexing is by byte:
/// `substr` takes the half-open range `[x1, x2)` with `x2 == -1` meaning
/// to the end of the string (other negative `x2` count back from the
/// end, so `-2` drops the last byte), and indices clamp to the string.
fn eval_core_string(name: &str, values: &[IdcValue]) -> Option<IdcValue> {
    let result = match name {
        "strlen" => IdcValue::Int(arg_bytes(values, 0).len() as i64),
        "substr" => {
            let bytes = arg_bytes(values, 0);
            let len = bytes.len() as i64;
            let from = arg_int(values, 1).clamp(0, len);
            let raw_to = values.get(2).map(|v| v.as_int()).unwrap_or(-1);
            let to = if raw_to == -1 {
                len
            } else if raw_to < 0 {
                (len + raw_to + 1).clamp(0, len)
            } else {
                raw_to.clamp(0, len)
            };
            let (from, to) = if to < from { (from, from) } else { (from, to) };
            IdcValue::Str(String::from_utf8_lossy(&bytes[from as usize..to as usize]).into_owned())
        }
        "strstr" | "stristr" => {
            let haystack = arg_bytes(values, 0);
            let needle = arg_bytes(values, 1);
            let icase = name == "stristr" || values.get(2).is_some_and(|v| v.truthy());
            let found = find_subslice(&haystack, &needle, icase)
                .map(|i| i as i64)
                .unwrap_or(-1);
            IdcValue::Int(found)
        }
        "toupper" | "strupr" => {
            let mut bytes = arg_bytes(values, 0);
            bytes.make_ascii_uppercase();
            IdcValue::Str(String::from_utf8_lossy(&bytes).into_owned())
        }
        "tolower" | "strlwr" => {
            let mut bytes = arg_bytes(values, 0);
            bytes.make_ascii_lowercase();
            IdcValue::Str(String::from_utf8_lossy(&bytes).into_owned())
        }
        "ord" => IdcValue::Int(arg_bytes(values, 0).first().copied().unwrap_or(0) as i64),
        "chr" => IdcValue::Str(((arg_int(values, 0) & 0xff) as u8 as char).to_string()),
        "atol" => IdcValue::Int(atol_str(&arg_str(values, 0))),
        "xtol" => IdcValue::Int(xtol_str(&arg_str(values, 0))),
        "ltoa" => IdcValue::Str(ltoa_str(arg_int(values, 0), arg_int(values, 1))),
        "trim" => {
            let mut bytes = arg_bytes(values, 0);
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            IdcValue::Str(String::from_utf8_lossy(&bytes).into_owned())
        }
        "strfill" => {
            let code = match values.first() {
                Some(IdcValue::Str(s)) => s.as_bytes().first().copied().unwrap_or(0),
                Some(IdcValue::Bytes(b)) => b.first().copied().unwrap_or(0),
                Some(other) => (other.as_int() & 0xff) as u8,
                None => 0,
            };
            let count = arg_int(values, 1).max(0) as usize;
            IdcValue::Str((code as char).to_string().repeat(count))
        }
        _ => return None,
    };
    Some(result)
}

/// Core printf-style formatter shared by `msg`/`printf` and `sprintf`.
///
/// Spec: `%[flags][width][.precision][hlL]conv` with flags `-` (left
/// align), `0` (zero pad numerics), `+`/` ` (force sign / leading space
/// for signed conversions), `#` (`0x`/`0X` prefix for non-zero `%x`/`%X`,
/// leading `0` for `%o`); width is a minimum field width; precision is a
/// minimum digit count for integer conversions (zero-suppressed when the
/// value is 0), maximum length for `%s`, and digits after the point for
/// `%e`/`%f`/`%g` (default 6). Length modifiers are parsed and ignored
/// (IDC ints are 64-bit). `%%` is a literal percent; an unknown conversion
/// or a trailing `%` is emitted literally.
///
/// Lenient choices where IDC/C leave the behaviour undefined: missing
/// arguments render as `0` (numeric/float/`%c` as `'\0'`), `""` for `%s`;
/// a non-string `%s` argument renders through `as_str` (so an `Int` renders
/// as its decimal string); all integer conversions read the `i64` value,
/// so `%d` of a bit pattern above `i64::MAX` is negative while `%u`/`%x`/
/// `%o` read it unsigned — matching IDC's wrapping 64-bit ints.
///
/// When `append_leftover` is true (`msg`/`printf`), arguments not consumed
/// by a conversion are appended after the formatted text; when false
/// (`sprintf`) they are ignored.
fn format_printf(fmt_str: &str, args: &[IdcValue], append_leftover: bool) -> String {
    let chars: Vec<char> = fmt_str.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut argi = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c != '%' {
            out.push(c);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            out.push('%');
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut left_align = false;
        let mut zero_pad = false;
        let mut alt = false;
        let mut plus = false;
        let mut space = false;
        while i < chars.len() && "-+ 0#".contains(chars[i]) {
            match chars[i] {
                '-' => left_align = true,
                '0' => zero_pad = true,
                '#' => alt = true,
                '+' => plus = true,
                ' ' => space = true,
                _ => {}
            }
            i += 1;
        }
        let mut width = 0usize;
        while i < chars.len() && chars[i].is_ascii_digit() {
            width = width
                .saturating_mul(10)
                .saturating_add(chars[i].to_digit(10).unwrap() as usize);
            i += 1;
        }
        let mut prec: Option<usize> = None;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let mut p = 0usize;
            while i < chars.len() && chars[i].is_ascii_digit() {
                p = p
                    .saturating_mul(10)
                    .saturating_add(chars[i].to_digit(10).unwrap() as usize);
                i += 1;
            }
            prec = Some(p);
        }
        while i < chars.len() && "hlL".contains(chars[i]) {
            i += 1;
        }
        if i >= chars.len() {
            out.push('%');
            break;
        }
        let conv = chars[i];
        i += 1;
        if !"diouxXeEfFgGcs".contains(conv) {
            out.push('%');
            out.push(conv);
            continue;
        }
        let arg = args.get(argi);
        if arg.is_some() {
            argi += 1;
        }
        out.push_str(&format_one(
            conv, arg, width, prec, left_align, zero_pad, alt, plus, space,
        ));
    }
    if append_leftover {
        while argi < args.len() {
            out.push_str(&args[argi].to_string());
            argi += 1;
        }
    }
    out
}

fn pad_formatted(s: String, width: usize, left: bool, zero: bool, numeric: bool) -> String {
    let len = s.chars().count();
    if len >= width {
        return s;
    }
    let pad = width - len;
    if left {
        format!("{s}{}", " ".repeat(pad))
    } else if zero && numeric {
        // Zero padding goes after any sign or `0x`/`0X` prefix.
        let (prefix, rest) = if let Some(r) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))
        {
            (&s[..2], r)
        } else if s.starts_with('-') || s.starts_with('+') || s.starts_with(' ') {
            (&s[..1], &s[1..])
        } else {
            ("", s.as_str())
        };
        format!("{prefix}{}{rest}", "0".repeat(pad))
    } else {
        format!("{}{s}", " ".repeat(pad))
    }
}

/// Integer digits with C precision semantics: a minimum digit count,
/// zero-padded on the left; precision 0 with value 0 yields no digits.
fn int_digits(mut digits: String, prec: Option<usize>, is_zero: bool) -> String {
    if prec == Some(0) && is_zero {
        return String::new();
    }
    if let Some(p) = prec {
        if digits.len() < p {
            digits = format!("{}{digits}", "0".repeat(p - digits.len()));
        }
    }
    digits
}

/// Normalise a Rust exponent (`e5`, `e-5`) to C form (`e+05`, `e-05`).
fn exp_notation(s: String) -> String {
    match s.split_once('e') {
        Some((mant, exp)) => match exp.parse::<i32>() {
            Ok(ev) => format!("{mant}e{ev:+03}"),
            Err(_) => s,
        },
        None => s,
    }
}

/// Strip trailing zeros (and a trailing point) from a `%g` mantissa.
fn strip_float_zeros(mant: &str) -> String {
    let mut m = mant.to_string();
    if m.contains('.') {
        while m.ends_with('0') {
            m.pop();
        }
        if m.ends_with('.') {
            m.pop();
        }
    }
    m
}

/// Apply the `+`/` ` sign flags to a formatted float body.
fn float_sign(body: String, plus: bool, space: bool) -> String {
    if body.starts_with('-') || !(plus || space) {
        body
    } else if plus {
        format!("+{body}")
    } else {
        format!(" {body}")
    }
}

#[allow(clippy::too_many_arguments)]
fn format_one(
    conv: char,
    arg: Option<&IdcValue>,
    width: usize,
    prec: Option<usize>,
    left: bool,
    zero: bool,
    alt: bool,
    plus: bool,
    space: bool,
) -> String {
    let default = IdcValue::Int(0);
    let missing = arg.is_none();
    let arg = arg.unwrap_or(&default);
    let (body, numeric) = match conv {
        'd' | 'i' => {
            let v = arg.as_int();
            let digits = int_digits(v.unsigned_abs().to_string(), prec, v == 0);
            let sign = if v < 0 {
                "-"
            } else if plus {
                "+"
            } else if space {
                " "
            } else {
                ""
            };
            (format!("{sign}{digits}"), true)
        }
        'u' => {
            let v = arg.as_int() as u64;
            (int_digits(v.to_string(), prec, v == 0), true)
        }
        'x' | 'X' => {
            let v = arg.as_int() as u64;
            let digits = int_digits(
                if conv == 'x' {
                    format!("{v:x}")
                } else {
                    format!("{v:X}")
                },
                prec,
                v == 0,
            );
            let prefix = if alt && v != 0 {
                if conv == 'x' { "0x" } else { "0X" }
            } else {
                ""
            };
            (format!("{prefix}{digits}"), true)
        }
        'o' => {
            let v = arg.as_int() as u64;
            let mut digits = int_digits(format!("{v:o}"), prec, v == 0);
            if alt {
                if digits.is_empty() {
                    // `%#.0o` of 0 still prints the leading zero.
                    digits = "0".to_string();
                } else if !digits.starts_with('0') {
                    digits = format!("0{digits}");
                }
            }
            (digits, true)
        }
        'c' => {
            let ch = match arg {
                IdcValue::Str(s) => s.chars().next().unwrap_or('\0'),
                IdcValue::Bytes(b) => b.first().map(|b| *b as char).unwrap_or('\0'),
                other => char::from_u32(other.as_int() as u32).unwrap_or('\0'),
            };
            (ch.to_string(), false)
        }
        's' => {
            // Missing %s pads with "" (not "0"); a present non-string
            // argument renders through as_str (Int -> decimal string).
            let mut s = if missing { String::new() } else { arg.as_str() };
            if let Some(p) = prec {
                s = s.chars().take(p).collect();
            }
            (s, false)
        }
        'f' | 'F' => (
            float_sign(
                format!("{:.*}", prec.unwrap_or(6), arg.as_float()),
                plus,
                space,
            ),
            true,
        ),
        'e' => (
            float_sign(
                exp_notation(format!("{:.*e}", prec.unwrap_or(6), arg.as_float())),
                plus,
                space,
            ),
            true,
        ),
        'E' => (
            float_sign(
                exp_notation(format!("{:.*e}", prec.unwrap_or(6), arg.as_float())),
                plus,
                space,
            )
            .to_ascii_uppercase(),
            true,
        ),
        'g' | 'G' => {
            let v = arg.as_float();
            let p = prec.unwrap_or(6).max(1);
            let mut s = if !v.is_finite() || v == 0.0 {
                if v == 0.0 {
                    "0".to_string()
                } else {
                    format!("{v}")
                }
            } else {
                // Decimal exponent from Rust's exact {:e} rendering.
                let exp: i32 = format!("{:e}", v)
                    .split_once('e')
                    .and_then(|(_, e)| e.parse().ok())
                    .unwrap_or(0);
                if (-4..p as i32).contains(&exp) {
                    let fprec = (p as i32 - 1 - exp).max(0) as usize;
                    strip_float_zeros(&format!("{:.*}", fprec, v))
                } else {
                    let raw = format!("{:.*e}", p - 1, v);
                    let (mant, _) = raw.split_once('e').unwrap();
                    exp_notation(format!(
                        "{}e{}",
                        strip_float_zeros(mant),
                        raw.split_once('e').unwrap().1
                    ))
                }
            };
            s = float_sign(s, plus, space);
            if conv == 'G' {
                s = s.to_ascii_uppercase();
            }
            (s, true)
        }
        _ => unreachable!(),
    };
    let use_zero = zero && !(prec.is_some() && "diouxX".contains(conv));
    pad_formatted(body, width, left, use_zero, numeric)
}

/// Core builtin names, for resolving case/underscore variants of calls
/// before the host sees them.
const CORE_BUILTIN_NAMES: &[&str] = &[
    "msg",
    "Message",
    "Warning",
    "print",
    "printf",
    "sprintf",
    "exit",
    "strlen",
    "substr",
    "strstr",
    "stristr",
    "toupper",
    "tolower",
    "strupr",
    "strlwr",
    "ord",
    "chr",
    "atol",
    "xtol",
    "ltoa",
    "trim",
    "strfill",
    "create_array",
    "get_array_id",
    "delete_array",
    "rename_array",
    "set_array_long",
    "set_array_string",
    "get_array_element",
    "del_array_element",
    "get_first_index",
    "get_last_index",
    "get_next_index",
    "get_prev_index",
    "RunScript",
    "is_code",
    "is_data",
    "is_tail",
    "is_unknown",
    "is_head",
    "is_byte",
    "is_word",
    "is_dword",
    "is_qword",
    "is_float",
    "is_double",
];

/// Names the database host (`idc_host.rs`) dispatches on, mirrored here
/// so case/underscore variants (`NextHead`, `get_segm_name` written
/// `GetSegmName`, ...) resolve to the exact spelling it expects.  Exact
/// spellings are always tried verbatim, so host names added later keep
/// working even before they are listed here.
const HOST_BUILTIN_NAMES: &[&str] = &[
    "GetFunctionName",
    "LocByName",
    "get_name",
    "get_ea_name",
    "Name",
    "set_name",
    "MakeName",
    "MakeNameEx",
    "get_disasm",
    "GetDisasm",
    "GetPseudocode",
    "GetFunctionPseudocode",
    "get_pseudocode",
    "decompile",
    "AddBpt",
    "DelBpt",
    "GetBptQty",
    "GetBptEA",
    "ToggleBookmark",
    "GetBookmarkQty",
    "GetBookmarkEA",
    "print_insn_mnem",
    "get_operand_value",
    "get_item_size",
    "Byte",
    "Word",
    "Dword",
    "Qword",
    "get_bytes",
    "get_strlit_contents",
    "FindBinary",
    "FindText",
    "next_head",
    "prev_head",
    "get_first_cref_from",
    "next_cref_from",
    "get_first_cref_to",
    "next_cref_to",
    "get_first_dref_from",
    "next_dref_from",
    "get_func",
    "FirstFuncFchunk",
    "GetFlags",
    "get_flags",
    "SetFlags",
    "get_segm_name",
    "get_first_seg",
    "get_next_seg",
    "get_segm_start",
    "SegStart",
    "get_segm_end",
    "SegEnd",
    "get_cmt",
    "set_cmt",
    "MakeComm",
    "AskYN",
    "AskAddr",
    "AskStr",
    "AskFile",
    "Demangle",
    "GetLongPrm",
    "GetShortPrm",
    "SetStatus",
    "header",
    "ScreenEA",
    "FindFuncEnd",
    "get_first_func",
    "FirstFunction",
    "get_next_func",
    "get_prev_func",
    "get_next_func_ea",
    "get_prev_func_ea",
    "NextFunction",
    "PrevFunction",
    "is_func",
    "add_func",
    "AddFunc",
    "del_func",
    "DelFunc",
    "MinEA",
    "MaxEA",
    "AddEnum",
    "AddConstEx",
    "SetEnumBf",
    "GetEnum",
    "AddStrucEx",
    "GetStrucIdByName",
    "AddStrucMember",
    "get_inf_attr",
    "get_ea_name",
    "AddStruc",
    "GetStrucId",
    "DelStrucMember",
    "DelStruc",
    "SetStrucName",
    "SetStructName",
    "GetStrucSize",
    "GetStrucMemberName",
    "GetMemberName",
    "GetStrucMemberOffset",
    "GetStrucMemberSize",
    "GetStrucFirstOffset",
    "GetStrucNextOffset",
    "SetMemberName",
    "SetMemberComment",
    "MakeByte",
    "MakeWord",
    "MakeDword",
    "MakeQword",
    "MakeArray",
    "MakeStr",
    "MakeUnkn",
    "MakeCode",
    "MakeStructEx",
    "MakeData",
    "DelItems",
    "PatchByte",
    "PatchWord",
    "PatchDword",
    "PatchQword",
    "fopen",
    "fclose",
    "fgetc",
    "fputc",
    "fgets",
    "readstr",
    "fputs",
    "writestr",
    "fprintf",
    "fwrite",
    "fread",
    "fseek",
    "ftell",
    "feof",
    "filelength",
    "readlong",
    "writelong",
    "form",
    "get_enum_name",
    "get_enum_cmt",
    "set_enum_cmt",
    "get_enum_size",
    "get_enum_width",
    "set_enum_width",
    "get_enum_flag",
    "set_enum_flag",
    "get_enum_member_by_name",
    "get_enum_member_enum",
    "get_enum_member",
    "get_enum_member_name",
    "get_enum_member_cmt",
    "set_enum_member_name",
    "set_enum_member_cmt",
    "get_enum_member_value",
    "get_enum_member_bmask",
    "get_first_enum_member",
    "get_last_enum_member",
    "get_next_enum_member",
    "get_prev_enum_member",
    "get_first_bmask",
    "get_last_bmask",
    "get_next_bmask",
    "get_prev_bmask",
    "get_bmask_name",
    "get_bmask_cmt",
    "set_bmask_name",
    "set_bmask_cmt",
    "add_enum_member",
    "del_enum_member",
    "del_enum",
    "set_enum_name",
    "is_bf",
    "get_enum_qty",
    "get_enum_idx",
    "get_struc_name",
    "get_struc_cmt",
    "set_struc_cmt",
    "get_struc_qty",
    "get_struc_idx",
    "get_member_qty",
    "get_member_by_idx",
    "set_member_type",
    "is_union",
    "get_member_cmt",
    "set_member_cmt",
    "get_member_offset",
    "get_member_size",
    "add_cref",
    "del_cref",
    "add_dref",
    "del_dref",
    "get_first_dref_to",
    "next_dref_to",
    "append_cmt",
    "MakeRptCmt",
    "get_full_flags",
    "get_item_head",
    "get_item_end",
    "next_not_tail",
    "prev_not_tail",
    "GetFloat",
    "GetDouble",
    "get_import_module_qty",
    "get_import_module_name",
    "enum_import_names",
];

const ARRAY_BUILTIN_NAMES: &[&str] = &[
    "array_create",
    "array_push_back",
    "array_insert",
    "array_delete",
    "array_len",
    "array_get",
    "array_extract",
    "array_find",
];

/// Comparison key for legacy name resolution: lowercased, underscores
/// removed (`NextHead`, `NEXT_HEAD` and `next_head` all -> `nexthead`).
fn normalize_idc_name(name: &str) -> String {
    name.chars()
        .filter(|c| *c != '_')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Legacy IDC names whose modern/core/host spelling is not a
/// case/underscore variant of them.  Keys are normalized as above.
fn legacy_idc_alias(normalized: &str) -> Option<&'static str> {
    Some(match normalized {
        "getmnem" => "print_insn_mnem",
        "itemsize" => "get_item_size",
        "segname" => "get_segm_name",
        "firstseg" => "get_first_seg",
        "nextseg" => "get_next_seg",
        "getstring" => "get_strlit_contents",
        "getcomment" => "get_cmt",
        "setcomment" => "set_cmt",
        "getfuncname" => "GetFunctionName",
        "getimagebase" => "MinEA",
        "getenumflags" => "get_enum_flag",
        "quit" => "exit",
        _ => return None,
    })
}

/// Canonical spelling of a builtin/host call name: exact registry hits
/// are kept, then the legacy alias table, then a unique
/// case/underscore-insensitive registry match (preferring the
/// snake_case spelling when both forms exist, e.g. `get_disasm` over
/// `GetDisasm`).  Anything else is returned unchanged for the host.
fn resolve_call_name(name: &str) -> String {
    if CORE_BUILTIN_NAMES.contains(&name) || HOST_BUILTIN_NAMES.contains(&name) {
        return name.to_string();
    }
    let normalized = normalize_idc_name(name);
    if let Some(canonical) = legacy_idc_alias(&normalized) {
        return canonical.to_string();
    }
    let mut found: Option<&'static str> = None;
    for candidate in CORE_BUILTIN_NAMES.iter().chain(HOST_BUILTIN_NAMES.iter()) {
        if normalize_idc_name(candidate) == normalized {
            match found {
                None => found = Some(candidate),
                Some(prev) => {
                    if candidate.contains('_') && !prev.contains('_') {
                        found = Some(candidate);
                    }
                }
            }
        }
    }
    found
        .map(|s| s.to_string())
        .unwrap_or_else(|| name.to_string())
}

/// Canonical `array_*` builtin name, with the same case/underscore
/// tolerance as [`resolve_call_name`].
fn array_builtin_canonical(name: &str) -> Option<&'static str> {
    if let Some(exact) = ARRAY_BUILTIN_NAMES.iter().find(|c| **c == name).copied() {
        return Some(exact);
    }
    let normalized = normalize_idc_name(name);
    ARRAY_BUILTIN_NAMES
        .iter()
        .find(|c| normalize_idc_name(c) == normalized)
        .copied()
}

impl<'a> Interp<'a> {
    fn tick(&mut self) -> IRes<()> {
        if self.fuel == 0 {
            return fail("script step limit exceeded");
        }
        self.fuel -= 1;
        Ok(())
    }

    fn resolve_existing(&self, name: &str) -> Option<usize> {
        let cur = self.scopes.len() - 1;
        if self.scopes[cur].contains(name) {
            return Some(cur);
        }
        if cur != 0 && self.scopes[0].contains(name) {
            return Some(0);
        }
        None
    }

    fn assign_scope_idx(&self, name: &str) -> usize {
        if let Some(idx) = self.resolve_existing(name) {
            return idx;
        }
        self.scopes.len() - 1
    }

    fn get_var(&self, name: &str) -> IdcValue {
        if let Some(idx) = self.resolve_existing(name) {
            if let Some(v) = self.scopes[idx].vars.get(name) {
                return v.clone();
            }
            if self.scopes[idx].arrays.contains_key(name) {
                return IdcValue::Invalid;
            }
        }
        IdcValue::Int(0)
    }

    fn get_array_clone(&self, name: &str) -> Option<HashMap<i64, IdcValue>> {
        let idx = self.resolve_existing(name)?;
        self.scopes[idx].arrays.get(name).cloned()
    }

    fn set_var_assign(&mut self, name: &str, value: IdcValue) {
        let idx = self.assign_scope_idx(name);
        self.scopes[idx].vars.insert(name.to_string(), value);
    }

    fn set_var_current(&mut self, name: &str, value: IdcValue) {
        let cur = self.scopes.len() - 1;
        self.scopes[cur].vars.insert(name.to_string(), value);
    }

    fn get_index_var(&self, name: &str, idx: i64) -> IdcValue {
        if idx < 0 {
            return IdcValue::Int(0);
        }
        if let Some(scope_idx) = self.resolve_existing(name) {
            let scope = &self.scopes[scope_idx];
            if let Some(arr) = scope.arrays.get(name) {
                return arr.get(&idx).cloned().unwrap_or(IdcValue::Int(0));
            }
            return match scope.vars.get(name) {
                Some(IdcValue::Str(s)) => s
                    .as_bytes()
                    .get(idx as usize)
                    .map(|b| IdcValue::Int(*b as i64))
                    .unwrap_or(IdcValue::Int(0)),
                Some(IdcValue::Bytes(b)) => b
                    .get(idx as usize)
                    .map(|byte| IdcValue::Int(*byte as i64))
                    .unwrap_or(IdcValue::Int(0)),
                _ => IdcValue::Int(0),
            };
        }
        IdcValue::Int(0)
    }

    fn write_index_var(&mut self, name: &str, idx: i64, value: IdcValue) -> IRes<IdcValue> {
        if idx < 0 {
            return Ok(value);
        }
        if let Some(scope_idx) = self.resolve_existing(name) {
            if self.scopes[scope_idx].arrays.contains_key(name) {
                self.scopes[scope_idx]
                    .arrays
                    .get_mut(name)
                    .unwrap()
                    .insert(idx, value.clone());
                return Ok(value);
            }
            if let Some(IdcValue::Str(s)) = self.scopes[scope_idx].vars.get(name).cloned() {
                let mut bytes = s.into_bytes();
                let at = idx as usize;
                if at >= bytes.len() {
                    bytes.resize(at + 1, 0);
                }
                bytes[at] = byte_from_value(&value);
                let new_s = String::from_utf8_lossy(&bytes).into_owned();
                self.scopes[scope_idx]
                    .vars
                    .insert(name.to_string(), IdcValue::Str(new_s));
                return Ok(value);
            }
            if let Some(IdcValue::Bytes(b)) = self.scopes[scope_idx].vars.get(name).cloned() {
                let mut bytes = b;
                let at = idx as usize;
                if at >= bytes.len() {
                    bytes.resize(at + 1, 0);
                }
                bytes[at] = byte_from_value(&value);
                self.scopes[scope_idx]
                    .vars
                    .insert(name.to_string(), IdcValue::Bytes(bytes));
                return Ok(value);
            }
        }
        let scope_idx = self.assign_scope_idx(name);
        self.scopes[scope_idx]
            .arrays
            .entry(name.to_string())
            .or_default()
            .insert(idx, value.clone());
        Ok(value)
    }

    fn push_output(&mut self, text: &str) {
        let text = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        for line in text.split('\n') {
            self.lines
                .push(line.strip_suffix('\r').unwrap_or(line).to_string());
        }
    }

    #[inline(never)]
    fn exec_stmts(&mut self, stmts: &[Stmt]) -> IRes<Flow> {
        for stmt in stmts {
            let flow = self.exec_stmt(stmt)?;
            if !matches!(flow, Flow::Normal) {
                return Ok(flow);
            }
        }
        Ok(Flow::Normal)
    }

    /// Execute a whole script's top level: a top-level `return` yields
    /// its value, falling off the end yields `Invalid`, `break`/
    /// `continue` outside a loop are errors, and `exit` propagates.
    #[inline(never)]
    fn exec_program(&mut self, stmts: &[Stmt]) -> IRes<IdcValue> {
        for stmt in stmts {
            match self.exec_stmt(stmt)? {
                Flow::Normal => {}
                Flow::Return(value) => return Ok(value),
                Flow::Break => return fail("break outside loop"),
                Flow::Continue => return fail("continue outside loop"),
            }
        }
        Ok(IdcValue::Invalid)
    }

    /// `RunScript(filename)`: read, preprocess (includes relative to
    /// the nested file's directory) and execute the file in this same
    /// interpreter, sharing the host, function table, globals, output
    /// and fuel.  The nested script's top-level `return` value is the
    /// call's result; its top-level variables become globals.  Nesting
    /// is capped at [`MAX_RUNSCRIPT_DEPTH`]; reads, preprocessing,
    /// parse and runtime failures are IDC errors naming the file.
    /// `exit` in the nested script still stops the whole run.
    #[inline(never)]
    fn eval_runscript(&mut self, values: &[IdcValue], line: usize) -> IRes<IdcValue> {
        let path_text = arg_str(values, 0);
        if path_text.is_empty() {
            return fail(format!("line {line}: RunScript requires a filename"));
        }
        if self.runscript_depth >= MAX_RUNSCRIPT_DEPTH {
            return fail(format!(
                "line {line}: RunScript depth limit ({MAX_RUNSCRIPT_DEPTH}) exceeded at '{path_text}'"
            ));
        }
        let given = Path::new(&path_text);
        let path = if given.is_absolute() {
            given.to_path_buf()
        } else {
            self.base_dir.join(given)
        };
        let wrap = |e: String| Failure::Msg(format!("line {line}: RunScript '{path_text}': {e}"));
        let source =
            std::fs::read_to_string(&path).map_err(|e| wrap(format!("cannot read file: {e}")))?;
        let nested_base = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.base_dir.clone());
        let source = preprocess(&source, &nested_base).map_err(wrap)?;
        let toks = Lexer::new(&source).tokenize().map_err(wrap)?;
        let mut parser = Parser::new(toks);
        let stmts = parser.parse_program().map_err(wrap)?;
        let saved_base = std::mem::replace(&mut self.base_dir, nested_base);
        self.runscript_depth += 1;
        self.scopes.push(Scope::default());
        let result = self.exec_program(&stmts);
        let frame = self.scopes.pop().unwrap_or_default();
        self.runscript_depth -= 1;
        self.base_dir = saved_base;
        let global = &mut self.scopes[0];
        for (name, value) in frame.vars {
            global.vars.insert(name, value);
        }
        for (name, value) in frame.arrays {
            global.arrays.insert(name, value);
        }
        match result {
            Ok(value) => Ok(value),
            Err(Failure::Exit(value)) => Err(Failure::Exit(value)),
            Err(Failure::Msg(e)) => {
                fail(format!("line {line}: RunScript '{path_text}' failed: {e}"))
            }
        }
    }

    #[inline(never)]
    fn exec_auto(&mut self, decls: &[(String, Option<Expr>)]) -> IRes<Flow> {
        for (name, init) in decls {
            let value = match init {
                Some(e) => self.eval_expr(e)?,
                None => IdcValue::Int(0),
            };
            self.set_var_current(name, value);
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_if(
        &mut self,
        cond: &Expr,
        then_branch: &Stmt,
        else_branch: Option<&Stmt>,
    ) -> IRes<Flow> {
        if self.eval_expr(cond)?.truthy() {
            self.exec_stmt(then_branch)
        } else if let Some(els) = else_branch {
            self.exec_stmt(els)
        } else {
            Ok(Flow::Normal)
        }
    }

    #[inline(never)]
    fn exec_while(&mut self, cond: &Expr, body: &Stmt) -> IRes<Flow> {
        loop {
            self.tick()?;
            if !self.eval_expr(cond)?.truthy() {
                break;
            }
            match self.exec_stmt(body)? {
                Flow::Normal | Flow::Continue => {}
                Flow::Break => break,
                Flow::Return(v) => return Ok(Flow::Return(v)),
            }
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_do_while(&mut self, body: &Stmt, cond: &Expr) -> IRes<Flow> {
        loop {
            match self.exec_stmt(body)? {
                Flow::Normal | Flow::Continue => {}
                Flow::Break => break,
                Flow::Return(v) => return Ok(Flow::Return(v)),
            }
            self.tick()?;
            if !self.eval_expr(cond)?.truthy() {
                break;
            }
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_for(
        &mut self,
        init: Option<&Stmt>,
        cond: Option<&Expr>,
        step: Option<&Expr>,
        body: &Stmt,
    ) -> IRes<Flow> {
        if let Some(init) = init {
            match self.exec_stmt(init)? {
                Flow::Normal => {}
                other => return Ok(other),
            }
        }
        loop {
            self.tick()?;
            if let Some(cond) = cond {
                if !self.eval_expr(cond)?.truthy() {
                    break;
                }
            }
            match self.exec_stmt(body)? {
                Flow::Normal | Flow::Continue => {}
                Flow::Break => break,
                Flow::Return(v) => return Ok(Flow::Return(v)),
            }
            if let Some(step) = step {
                self.eval_expr(step)?;
            }
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_switch(&mut self, expr: &Expr, cases: &[SwitchCase]) -> IRes<Flow> {
        let disc = self.eval_expr(expr)?;
        let mut start: Option<usize> = None;
        let mut default_at: Option<usize> = None;
        for (i, case) in cases.iter().enumerate() {
            match &case.value {
                Some(value) => {
                    if start.is_none() && values_equal(&disc, &self.eval_expr(value)?) {
                        start = Some(i);
                    }
                }
                None => {
                    if default_at.is_none() {
                        default_at = Some(i);
                    }
                }
            }
        }
        let Some(start) = start.or(default_at) else {
            return Ok(Flow::Normal);
        };
        for case in &cases[start..] {
            for stmt in &case.body {
                match self.exec_stmt(stmt)? {
                    Flow::Normal => {}
                    Flow::Break => return Ok(Flow::Normal),
                    Flow::Continue => return Ok(Flow::Continue),
                    Flow::Return(v) => return Ok(Flow::Return(v)),
                }
            }
        }
        Ok(Flow::Normal)
    }

    #[inline(never)]
    fn exec_stmt(&mut self, stmt: &Stmt) -> IRes<Flow> {
        self.tick()?;
        match stmt {
            Stmt::Empty => Ok(Flow::Normal),
            Stmt::Expr(e) => {
                self.eval_expr(e)?;
                Ok(Flow::Normal)
            }
            Stmt::Block(stmts) => self.exec_stmts(stmts),
            Stmt::Auto(decls) => self.exec_auto(decls),
            Stmt::FuncDef(def) => {
                self.funcs
                    .insert(def.name.clone(), std::rc::Rc::new(def.clone()));
                Ok(Flow::Normal)
            }
            Stmt::If {
                cond,
                then_branch,
                else_branch,
            } => self.exec_if(cond, then_branch, else_branch.as_ref().map(|b| &**b)),
            Stmt::While { cond, body } => self.exec_while(cond, body),
            Stmt::DoWhile { body, cond } => self.exec_do_while(body, cond),
            Stmt::For {
                init,
                cond,
                step,
                body,
            } => self.exec_for(
                init.as_ref().map(|b| &**b),
                cond.as_ref(),
                step.as_ref(),
                body,
            ),
            Stmt::Switch { expr, cases } => self.exec_switch(expr, cases),
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Return(expr) => {
                let value = match expr {
                    Some(e) => self.eval_expr(e)?,
                    None => IdcValue::Invalid,
                };
                Ok(Flow::Return(value))
            }
        }
    }

    #[inline(never)]
    fn eval_postfix(&mut self, op: PostOp, expr: &Expr) -> IRes<IdcValue> {
        let delta = match op {
            PostOp::Inc => 1,
            PostOp::Dec => -1,
        };
        self.eval_incdec(expr, delta, false)
    }

    #[inline(never)]
    fn eval_binary_expr(&mut self, op: &BinOp, left: &Expr, right: &Expr) -> IRes<IdcValue> {
        match op {
            BinOp::And => {
                let l = self.eval_expr(left)?;
                if !l.truthy() {
                    return Ok(IdcValue::Int(0));
                }
                Ok(IdcValue::Int(self.eval_expr(right)?.truthy() as i64))
            }
            BinOp::Or => {
                let l = self.eval_expr(left)?;
                if l.truthy() {
                    return Ok(IdcValue::Int(1));
                }
                Ok(IdcValue::Int(self.eval_expr(right)?.truthy() as i64))
            }
            _ => {
                let l = self.eval_expr(left)?;
                let r = self.eval_expr(right)?;
                eval_binary(op, &l, &r).map_err(Failure::Msg)
            }
        }
    }

    #[inline(never)]
    fn eval_expr(&mut self, expr: &Expr) -> IRes<IdcValue> {
        match expr {
            Expr::Int(v) => Ok(IdcValue::Int(*v)),
            Expr::Float(v) => Ok(IdcValue::Float(*v)),
            Expr::Str(s) => Ok(IdcValue::Str(s.clone())),
            Expr::Var(name) => Ok(self.get_var(name)),
            Expr::Index { base, index } => self.eval_index(base, index),
            Expr::Call { name, args, line } => self.eval_call(name, args, *line),
            Expr::Unary { op, expr } => self.eval_unary(*op, expr),
            Expr::Postfix { op, expr } => self.eval_postfix(*op, expr),
            Expr::Binary { op, left, right } => self.eval_binary_expr(op, left, right),
            Expr::Ternary { cond, then, els } => {
                if self.eval_expr(cond)?.truthy() {
                    self.eval_expr(then)
                } else {
                    self.eval_expr(els)
                }
            }
            Expr::Assign { op, target, value } => self.eval_assign(*op, target, value),
        }
    }

    fn eval_index(&mut self, base: &Expr, index: &Expr) -> IRes<IdcValue> {
        let idx = self.eval_expr(index)?.as_int();
        if let Expr::Var(name) = base {
            return Ok(self.get_index_var(name, idx));
        }
        let base_val = self.eval_expr(base)?;
        if idx < 0 {
            return Ok(IdcValue::Int(0));
        }
        Ok(match &base_val {
            IdcValue::Str(s) => s
                .as_bytes()
                .get(idx as usize)
                .map(|b| IdcValue::Int(*b as i64))
                .unwrap_or(IdcValue::Int(0)),
            IdcValue::Bytes(b) => b
                .get(idx as usize)
                .map(|byte| IdcValue::Int(*byte as i64))
                .unwrap_or(IdcValue::Int(0)),
            _ => IdcValue::Int(0),
        })
    }

    fn eval_unary(&mut self, op: UnaryOp, expr: &Expr) -> IRes<IdcValue> {
        match op {
            UnaryOp::PreInc => return self.eval_incdec(expr, 1, true),
            UnaryOp::PreDec => return self.eval_incdec(expr, -1, true),
            _ => {}
        }
        let v = self.eval_expr(expr)?;
        Ok(match op {
            UnaryOp::Neg => {
                if is_float_number(&v) {
                    IdcValue::Float(-v.as_float())
                } else {
                    IdcValue::Int(v.as_int().wrapping_neg())
                }
            }
            UnaryOp::Plus => match &v {
                IdcValue::Float(_) => v.clone(),
                IdcValue::Str(s) => parse_number(s).unwrap_or(IdcValue::Int(0)),
                other => IdcValue::Int(other.as_int()),
            },
            UnaryOp::Not => IdcValue::Int((!v.truthy()) as i64),
            UnaryOp::BitNot => IdcValue::Int(!v.as_int()),
            UnaryOp::PreInc | UnaryOp::PreDec => unreachable!(),
        })
    }

    fn eval_incdec(&mut self, target: &Expr, delta: i64, pre: bool) -> IRes<IdcValue> {
        match target {
            Expr::Var(name) => {
                let old = self.get_var(name);
                let new = incremented(&old, delta);
                self.set_var_assign(name, new.clone());
                Ok(if pre { new } else { old })
            }
            Expr::Index { base, index } => {
                let idx = self.eval_expr(index)?.as_int();
                if let Expr::Var(name) = &**base {
                    let name = name.clone();
                    let old = self.get_index_var(&name, idx);
                    let new = incremented(&old, delta);
                    self.write_index_var(&name, idx, new.clone())?;
                    Ok(if pre { new } else { old })
                } else {
                    fail("++/-- target must be a variable")
                }
            }
            _ => fail("++/-- target must be a variable"),
        }
    }

    fn eval_assign(&mut self, op: AssignOp, target: &Expr, value: &Expr) -> IRes<IdcValue> {
        if op == AssignOp::Plain {
            return match target {
                Expr::Var(name) => {
                    // Copy arrays wholesale when the source is a bare
                    // array variable.
                    if let Expr::Var(src) = value {
                        if let Some(arr) = self.get_array_clone(src) {
                            let scalar = self.get_var(src);
                            let idx = self.assign_scope_idx(name);
                            self.scopes[idx].arrays.insert(name.clone(), arr);
                            self.scopes[idx].vars.insert(name.clone(), scalar.clone());
                            return Ok(scalar);
                        }
                    }
                    let v = self.eval_expr(value)?;
                    self.set_var_assign(name, v.clone());
                    Ok(v)
                }
                Expr::Index { base, index } => {
                    let idx = self.eval_expr(index)?.as_int();
                    let v = self.eval_expr(value)?;
                    match &**base {
                        Expr::Var(name) => {
                            let name = name.clone();
                            self.write_index_var(&name, idx, v)
                        }
                        _ => fail("indexed assignment requires a variable"),
                    }
                }
                _ => fail("invalid assignment target"),
            };
        }
        let binop = op.binary().unwrap();
        match target {
            Expr::Var(name) => {
                let old = self.get_var(name);
                let rhs = self.eval_expr(value)?;
                let new = eval_binary(&binop, &old, &rhs).map_err(Failure::Msg)?;
                self.set_var_assign(name, new.clone());
                Ok(new)
            }
            Expr::Index { base, index } => {
                let idx = self.eval_expr(index)?.as_int();
                if let Expr::Var(name) = &**base {
                    let name = name.clone();
                    let old = self.get_index_var(&name, idx);
                    let rhs = self.eval_expr(value)?;
                    let new = eval_binary(&binop, &old, &rhs).map_err(Failure::Msg)?;
                    self.write_index_var(&name, idx, new.clone())?;
                    Ok(new)
                } else {
                    fail("indexed assignment requires a variable")
                }
            }
            _ => fail("invalid assignment target"),
        }
    }

    #[inline(never)]
    fn eval_generic_args(&mut self, args: &[Expr]) -> IRes<Vec<IdcValue>> {
        let mut values = Vec::with_capacity(args.len());
        for a in args {
            values.push(self.eval_expr(a)?);
        }
        Ok(values)
    }

    #[inline(never)]
    fn call_builtin_or_host(
        &mut self,
        name: &str,
        values: Vec<IdcValue>,
        line: usize,
    ) -> IRes<IdcValue> {
        // Legacy spellings (`GetMnem`, `NEXT_HEAD`, `Print`, ...) reach
        // the core/host under their canonical name.
        let canonical = resolve_call_name(name);
        let name = canonical.as_str();
        match name {
            "msg" | "Message" | "Warning" | "print" | "printf" => {
                let text = format_args(&values);
                self.push_output(&text);
                Ok(IdcValue::Invalid)
            }
            "sprintf" => Ok(IdcValue::Str(format_sprintf(&values))),
            "exit" => {
                let code = values.first().map(|v| v.as_int()).unwrap_or(0);
                Err(Failure::Exit(IdcValue::Int(code)))
            }
            "RunScript" => self.eval_runscript(&values, line),
            // Flag predicates over a flags *value* (the SDK forms
            // `is_code(F)` etc.), using the `MS_CLS` state bits.  Pass
            // `GetFlags(ea)` for the predicates over an address.
            "is_code" => Ok(IdcValue::Int(
                ((arg_int(&values, 0) & 0x600) == 0x600) as i64,
            )),
            "is_data" => Ok(IdcValue::Int(
                ((arg_int(&values, 0) & 0x600) == 0x400) as i64,
            )),
            "is_tail" => Ok(IdcValue::Int(
                ((arg_int(&values, 0) & 0x600) == 0x200) as i64,
            )),
            "is_unknown" => Ok(IdcValue::Int(((arg_int(&values, 0) & 0x600) == 0) as i64)),
            "is_head" => Ok(IdcValue::Int(((arg_int(&values, 0) & 0x400) != 0) as i64)),
            "is_byte" | "is_word" | "is_dword" | "is_qword" | "is_float" | "is_double" => {
                let flags = arg_int(&values, 0) as u64;
                let expected = match name {
                    "is_byte" => 0x0000_0000,
                    "is_word" => 0x1000_0000,
                    "is_dword" => 0x2000_0000,
                    "is_qword" => 0x3000_0000,
                    "is_float" => 0x8000_0000,
                    _ => 0x9000_0000,
                };
                Ok(IdcValue::Int(i64::from(
                    (flags & 0x600) == 0x400 && (flags & 0xF000_0000) == expected,
                )))
            }
            _ => {
                if let Some(v) = eval_core_string(name, &values) {
                    return Ok(v);
                }
                if let Some(v) = self.eval_netnode_array(name, &values) {
                    return Ok(v);
                }
                self.host
                    .call(name, &values)
                    .map_err(|e| Failure::Msg(format!("line {line}: call to '{name}' failed: {e}")))
            }
        }
    }

    /// IDA's persistent array builtins over the in-memory netnode model.
    /// Tag `'S'` (83, `AR_STR`) selects the string slot, any other tag the
    /// long slot.  Success returns `Int(1)`, failure `Int(0)` (except
    /// `create_array`, which returns the id or -1 when the name is taken).
    fn eval_netnode_array(&mut self, name: &str, values: &[IdcValue]) -> Option<IdcValue> {
        let is_str_tag = |i: usize| values.get(i).is_some_and(|v| v.as_int() == 83);
        let result = match name {
            "create_array" => {
                let array_name = arg_str(values, 0);
                if self.net_names.contains_key(&array_name) {
                    IdcValue::Int(-1)
                } else {
                    let id = self.next_net_id;
                    self.next_net_id += 1;
                    self.net_arrays.insert(id, NetArray::default());
                    self.net_names.insert(array_name, id);
                    IdcValue::Int(id)
                }
            }
            "get_array_id" => IdcValue::Int(
                self.net_names
                    .get(&arg_str(values, 0))
                    .copied()
                    .unwrap_or(-1),
            ),
            "delete_array" => {
                let id = arg_int(values, 0);
                let removed = self.net_arrays.remove(&id).is_some();
                if removed {
                    self.net_names.retain(|_, v| *v != id);
                }
                IdcValue::Int(removed as i64)
            }
            "rename_array" => {
                let id = arg_int(values, 0);
                let new_name = arg_str(values, 1);
                let taken = self
                    .net_names
                    .get(&new_name)
                    .is_some_and(|owner| *owner != id);
                if taken || !self.net_arrays.contains_key(&id) {
                    IdcValue::Int(0)
                } else {
                    self.net_names.retain(|_, v| *v != id);
                    self.net_names.insert(new_name, id);
                    IdcValue::Int(1)
                }
            }
            "set_array_long" => {
                let id = arg_int(values, 0);
                match self.net_arrays.get_mut(&id) {
                    Some(arr) => {
                        arr.longs.insert(arg_int(values, 1), arg_int(values, 2));
                        IdcValue::Int(1)
                    }
                    None => IdcValue::Int(0),
                }
            }
            "set_array_string" => {
                let id = arg_int(values, 0);
                match self.net_arrays.get_mut(&id) {
                    Some(arr) => {
                        arr.strs.insert(arg_int(values, 1), arg_str(values, 2));
                        IdcValue::Int(1)
                    }
                    None => IdcValue::Int(0),
                }
            }
            "get_array_element" => {
                let id = arg_int(values, 1);
                let idx = arg_int(values, 2);
                let arr = self.net_arrays.get(&id);
                if is_str_tag(0) {
                    IdcValue::Str(
                        arr.and_then(|a| a.strs.get(&idx))
                            .cloned()
                            .unwrap_or_default(),
                    )
                } else {
                    IdcValue::Int(arr.and_then(|a| a.longs.get(&idx)).copied().unwrap_or(0))
                }
            }
            "del_array_element" => {
                let id = arg_int(values, 1);
                let idx = arg_int(values, 2);
                let removed = match self.net_arrays.get_mut(&id) {
                    Some(arr) => {
                        if is_str_tag(0) {
                            arr.strs.remove(&idx).is_some()
                        } else {
                            arr.longs.remove(&idx).is_some()
                        }
                    }
                    None => false,
                };
                IdcValue::Int(removed as i64)
            }
            "get_first_index" | "get_last_index" | "get_next_index" | "get_prev_index" => {
                let id = arg_int(values, 1);
                let arr = self.net_arrays.get(&id);
                let keys: Vec<i64> = match arr {
                    Some(a) => {
                        if is_str_tag(0) {
                            a.strs.keys().copied().collect()
                        } else {
                            a.longs.keys().copied().collect()
                        }
                    }
                    None => Vec::new(),
                };
                let found = match name {
                    "get_first_index" => keys.iter().min().copied(),
                    "get_last_index" => keys.iter().max().copied(),
                    "get_next_index" => {
                        let idx = values.get(2).map(|v| v.as_int()).unwrap_or(i64::MIN);
                        keys.into_iter().filter(|k| *k > idx).min()
                    }
                    _ => {
                        let idx = values.get(2).map(|v| v.as_int()).unwrap_or(i64::MAX);
                        keys.into_iter().filter(|k| *k < idx).max()
                    }
                };
                IdcValue::Int(found.unwrap_or(-1))
            }
            _ => return None,
        };
        Some(result)
    }

    /// The `array_*` helpers over a sparse subscript array variable.
    /// The first argument must be a bare variable for the mutating forms;
    /// the value arguments are evaluated before any mutation.  Length is
    /// one past the largest index (holes count), `array_delete` removes
    /// the element without shifting, and `array_insert` shifts elements
    /// at or above the index up by one.  Read forms on a variable that
    /// holds no array fall back to string/byte indexing like `a[i]`.
    fn eval_array_var_builtin(&mut self, name: &str, args: &[Expr]) -> IRes<IdcValue> {
        fn sparse_len(map: &HashMap<i64, IdcValue>) -> i64 {
            map.keys().max().map(|m| m.saturating_add(1)).unwrap_or(0)
        }
        let var = match args.first() {
            Some(Expr::Var(n)) => n.clone(),
            _ => {
                // No variable to bind to: reads still work on a directly
                // evaluated string/bytes value, writes are no-ops.
                let values = self.eval_generic_args(args)?;
                return Ok(match name {
                    "array_len" => IdcValue::Int(
                        values
                            .first()
                            .map(|v| value_bytes(v).len() as i64)
                            .unwrap_or(0),
                    ),
                    "array_get" | "array_extract" => {
                        let idx = arg_int(&values, 1);
                        match values.first() {
                            Some(IdcValue::Str(s)) => IdcValue::Int(
                                s.as_bytes()
                                    .get(usize::try_from(idx).unwrap_or(usize::MAX))
                                    .copied()
                                    .unwrap_or(0) as i64,
                            ),
                            Some(IdcValue::Bytes(b)) => IdcValue::Int(
                                b.get(usize::try_from(idx).unwrap_or(usize::MAX))
                                    .copied()
                                    .unwrap_or(0) as i64,
                            ),
                            _ => IdcValue::Int(0),
                        }
                    }
                    "array_find" => IdcValue::Int(-1),
                    _ => IdcValue::Int(0),
                });
            }
        };
        let eval_arg = |interp: &mut Self, i: usize| -> IRes<IdcValue> {
            match args.get(i) {
                Some(e) => interp.eval_expr(e),
                None => Ok(IdcValue::Int(0)),
            }
        };
        match name {
            "array_create" => {
                let idx = self.assign_scope_idx(&var);
                self.scopes[idx].arrays.insert(var, HashMap::new());
                Ok(IdcValue::Int(1))
            }
            "array_len" => {
                let value = match self.get_array_clone(&var) {
                    Some(map) => IdcValue::Int(sparse_len(&map)),
                    None => match self.get_var(&var) {
                        IdcValue::Str(s) => IdcValue::Int(s.len() as i64),
                        IdcValue::Bytes(b) => IdcValue::Int(b.len() as i64),
                        _ => IdcValue::Int(0),
                    },
                };
                Ok(value)
            }
            "array_get" | "array_extract" => {
                let idx = eval_arg(self, 1)?.as_int();
                Ok(self.get_index_var(&var, idx))
            }
            "array_push_back" => {
                let value = eval_arg(self, 1)?;
                let idx = self.assign_scope_idx(&var);
                let map = self.scopes[idx].arrays.entry(var).or_default();
                let at = sparse_len(map);
                map.insert(at, value);
                Ok(IdcValue::Int(1))
            }
            "array_insert" => {
                let at = eval_arg(self, 1)?.as_int();
                let value = eval_arg(self, 2)?;
                if at < 0 {
                    return Ok(IdcValue::Int(0));
                }
                let idx = self.assign_scope_idx(&var);
                let map = self.scopes[idx].arrays.entry(var).or_default();
                let mut moving: Vec<(i64, IdcValue)> = map
                    .iter()
                    .filter(|(k, _)| **k >= at)
                    .map(|(k, v)| (*k, v.clone()))
                    .collect();
                moving.sort_by_key(|(k, _)| *k);
                for (k, _) in &moving {
                    map.remove(k);
                }
                for (k, v) in moving {
                    map.insert(k.saturating_add(1), v);
                }
                map.insert(at, value);
                Ok(IdcValue::Int(1))
            }
            "array_delete" => {
                let at = eval_arg(self, 1)?.as_int();
                let removed = match self.resolve_existing(&var) {
                    Some(idx) => self.scopes[idx]
                        .arrays
                        .get_mut(&var)
                        .is_some_and(|m| m.remove(&at).is_some()),
                    None => false,
                };
                Ok(IdcValue::Int(removed as i64))
            }
            "array_find" => {
                let needle = eval_arg(self, 1)?;
                let found = match self.get_array_clone(&var) {
                    Some(map) => {
                        let mut keys: Vec<i64> = map.keys().copied().collect();
                        keys.sort_unstable();
                        keys.into_iter()
                            .find(|k| map.get(k).is_some_and(|v| values_equal(v, &needle)))
                            .unwrap_or(-1)
                    }
                    None => -1,
                };
                Ok(IdcValue::Int(found))
            }
            _ => fail(format!("unknown array builtin '{name}'")),
        }
    }

    #[inline(never)]
    fn eval_user_args(
        &mut self,
        args: &[Expr],
    ) -> IRes<Vec<(IdcValue, Option<HashMap<i64, IdcValue>>)>> {
        let mut evaluated: Vec<(IdcValue, Option<HashMap<i64, IdcValue>>)> =
            Vec::with_capacity(args.len());
        for a in args {
            if let Expr::Var(src) = a {
                if let Some(arr) = self.get_array_clone(src) {
                    let scalar = self.get_var(src);
                    evaluated.push((scalar, Some(arr)));
                    continue;
                }
            }
            evaluated.push((self.eval_expr(a)?, None));
        }
        Ok(evaluated)
    }

    fn make_frame(
        params: &[String],
        evaluated: &[(IdcValue, Option<HashMap<i64, IdcValue>>)],
    ) -> Scope {
        let mut frame = Scope::default();
        for (i, param) in params.iter().enumerate() {
            match evaluated.get(i) {
                Some((v, arr)) => {
                    frame.vars.insert(param.clone(), v.clone());
                    if let Some(arr) = arr {
                        frame.arrays.insert(param.clone(), arr.clone());
                    }
                }
                None => {
                    frame.vars.insert(param.clone(), IdcValue::Invalid);
                }
            }
        }
        frame
    }

    fn lookup_user_func(&self, name: &str) -> Option<std::rc::Rc<FuncDef>> {
        if let Some(def) = self.funcs.get(name) {
            return Some(def.clone());
        }
        // A case/underscore variant of a user function (`MAIN` for
        // `main`) resolves when exactly one defined name matches.
        let normalized = normalize_idc_name(name);
        let mut matching = self
            .funcs
            .iter()
            .filter(|(fname, _)| normalize_idc_name(fname) == normalized);
        match matching.next() {
            Some((_, def)) if matching.next().is_none() => Some(def.clone()),
            _ => None,
        }
    }

    fn eval_enum_import_names(&mut self, args: &[Expr]) -> IRes<IdcValue> {
        let index = match args.first() {
            Some(expr) => self.eval_expr(expr)?.as_int(),
            None => 0,
        };
        let entries = self.host.import_entries();
        if index != 0 || entries.is_empty() {
            return Ok(IdcValue::Int(0));
        }
        let callback_name = match args.get(1) {
            Some(Expr::Str(name)) => name.clone(),
            Some(Expr::Var(name)) => {
                if self.lookup_user_func(name).is_some() {
                    name.clone()
                } else {
                    self.eval_expr(&args[1])?.as_str()
                }
            }
            Some(expr) => self.eval_expr(expr)?.as_str(),
            None => return fail("enum_import_names requires a callback function name"),
        };
        let Some(def) = self.lookup_user_func(&callback_name) else {
            return fail(format!(
                "enum_import_names callback '{callback_name}' is not a defined script function"
            ));
        };
        for (position, (ea, name)) in entries.into_iter().enumerate() {
            let callback_args = vec![
                IdcValue::Str(String::new()),
                IdcValue::Int(position as i64 + 1),
                IdcValue::Int(ea.map(|addr| addr as i64).unwrap_or(-1)),
                IdcValue::Str(name),
            ];
            if !self
                .call_user_values(
                    def.clone(),
                    callback_args.into_iter().map(|v| (v, None)).collect(),
                )?
                .truthy()
            {
                break;
            }
        }
        Ok(IdcValue::Int(1))
    }

    #[inline(never)]
    fn eval_call(&mut self, name: &str, args: &[Expr], line: usize) -> IRes<IdcValue> {
        self.tick()?;
        if let Some(def) = self.lookup_user_func(name) {
            return self.call_user(def, args);
        }
        // The array_* helpers bind to a variable, so they must see the
        // argument expressions rather than evaluated values.
        if let Some(canonical) = array_builtin_canonical(name) {
            return self.eval_array_var_builtin(canonical, args);
        }
        // The callback is a script function, so this builtin sees the
        // argument expressions rather than pre-evaluated values.
        if resolve_call_name(name) == "enum_import_names" {
            return self.eval_enum_import_names(args);
        }
        let values = self.eval_generic_args(args)?;
        self.call_builtin_or_host(name, values, line)
    }

    #[inline(never)]
    fn call_user(&mut self, def: std::rc::Rc<FuncDef>, args: &[Expr]) -> IRes<IdcValue> {
        // Evaluate arguments in the caller's scope, capturing arrays
        // passed as bare variables.
        let evaluated = self.eval_user_args(args)?;
        self.call_user_values(def, evaluated)
    }

    fn call_user_values(
        &mut self,
        def: std::rc::Rc<FuncDef>,
        evaluated: Vec<(IdcValue, Option<HashMap<i64, IdcValue>>)>,
    ) -> IRes<IdcValue> {
        if self.scopes.len() - 1 >= MAX_CALL_DEPTH {
            return fail(format!(
                "call depth limit ({MAX_CALL_DEPTH}) exceeded in '{name}'",
                name = def.name
            ));
        }
        let frame = Self::make_frame(&def.params, &evaluated);
        self.scopes.push(frame);
        let result = self.exec_stmts(&def.body);
        self.scopes.pop();
        match result? {
            Flow::Normal => Ok(IdcValue::Invalid),
            Flow::Return(v) => Ok(v),
            Flow::Break => fail("break outside loop"),
            Flow::Continue => fail("continue outside loop"),
        }
    }
}

fn run_internal(
    source: &str,
    host: &mut dyn IdcHost,
    fuel: u64,
    base_dir: &Path,
) -> (Result<IdcValue, String>, Vec<String>) {
    let source = match preprocess(source, base_dir) {
        Ok(s) => s,
        Err(e) => return (Err(e), Vec::new()),
    };
    let toks = match Lexer::new(&source).tokenize() {
        Ok(t) => t,
        Err(e) => return (Err(e), Vec::new()),
    };
    let mut parser = Parser::new(toks);
    let stmts = match parser.parse_program() {
        Ok(s) => s,
        Err(e) => return (Err(e), Vec::new()),
    };
    let mut interp = Interp {
        host,
        funcs: HashMap::new(),
        scopes: vec![Scope::default()],
        lines: Vec::new(),
        fuel,
        net_arrays: HashMap::new(),
        net_names: HashMap::new(),
        next_net_id: 1,
        base_dir: base_dir.to_path_buf(),
        runscript_depth: 0,
    };
    seed_idc_constants(&mut interp.scopes[0]);
    let result = match interp.exec_program(&stmts) {
        Ok(v) => Ok(v),
        Err(Failure::Exit(v)) => Ok(v),
        Err(Failure::Msg(e)) => Err(e),
    };
    let lines = std::mem::take(&mut interp.lines);
    (result, lines)
}
