//! Minimal STABS symbol parser (.stab / .stabstr) for ELF/Mach-O style tables.

#[derive(Clone, Debug, Default)]
pub struct StabSymbol {
    pub name: String,
    pub n_type: u8,
    pub n_other: u8,
    pub n_desc: u16,
    pub n_value: u64,
}

pub fn parse(stab: &[u8], stabstr: &[u8]) -> Vec<StabSymbol> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 12 <= stab.len() {
        let n_strx = u32::from_le_bytes(stab[i..i + 4].try_into().unwrap()) as usize;
        let n_type = stab[i + 4];
        let n_other = stab[i + 5];
        let n_desc = u16::from_le_bytes(stab[i + 6..i + 8].try_into().unwrap());
        let n_value = u32::from_le_bytes(stab[i + 8..i + 12].try_into().unwrap()) as u64;
        let name = if n_strx < stabstr.len() {
            let s = &stabstr[n_strx..];
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        } else {
            String::new()
        };
        if !name.is_empty() || n_type != 0 {
            out.push(StabSymbol {
                name,
                n_type,
                n_other,
                n_desc,
                n_value,
            });
        }
        i += 12;
    }
    out
}

pub fn function_symbols(stabs: &[StabSymbol]) -> Vec<(String, u64)> {
    // N_FUN = 0x24, N_STSYM = 0x26, N_LCSYM = 0x28
    stabs
        .iter()
        .filter(|s| matches!(s.n_type, 0x24 | 0x26 | 0x28) && !s.name.is_empty())
        .map(|s| {
            let name = s.name.split(':').next().unwrap_or(&s.name).to_string();
            (name, s.n_value)
        })
        .filter(|(n, _)| !n.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Type-carrying analysis: GNU numeric type grammar (`1=*2`, `ar1;0;7;2`,
// `f1;`, `s20field:1,0,32;;`, `k`/`B` qualifiers, negative builtin numbers)
// plus the C-like textual subset (`int *`, `char [16]`, `int (*)(int)`,
// `struct Point { int x; }`, `name=type` typedefs). Type numbers resolve
// after the whole table is parsed, so forward and self references work.
// Also handled: `(file,number)` pair numbers, `&` references, `@`
// pointer-to-member, `#` methods, and `D`/`E` dynamic arrays.

const N_FUN: u8 = 0x24;
const N_FNAME: u8 = 0x22;
const N_GSYM: u8 = 0x20;
const N_STSYM: u8 = 0x26;
const N_RSYM: u8 = 0x40;
const N_SLINE: u8 = 0x44;
const N_SSYM: u8 = 0x60;
const N_SO: u8 = 0x64;
const N_LSYM: u8 = 0x80;
const N_BINCL: u8 = 0x82;
const N_SOL: u8 = 0x84;
const N_PSYM: u8 = 0xa0;
const N_EINCL: u8 = 0xa2;
const N_EXCL: u8 = 0xc2;

#[derive(Clone, Debug)]
enum TypeExpr {
    Named(String),
    Ref(i64),
    Pointer(Box<TypeExpr>),
    Array(Box<TypeExpr>, Option<ArrayBound>),
    Function {
        ret: Box<TypeExpr>,
        args: Vec<(Option<String>, TypeExpr)>,
    },
    Qualified(String, Box<TypeExpr>),
    Subrange(Box<TypeExpr>, String, String),
    Set(Box<TypeExpr>),
    /// Pointer-to-member `@<domain>,<member>` (GNU C++): domain first.
    MemberPtr(Box<TypeExpr>, Box<TypeExpr>),
}

#[derive(Clone, Debug)]
enum ArrayBound {
    Count(String),
    Index(Box<TypeExpr>),
}

#[derive(Clone, Debug)]
enum FieldTy {
    Expr(TypeExpr),
    Text(String),
}

#[derive(Clone, Debug)]
struct AggRaw {
    display: String,
    size: usize,
    fields: Vec<(FieldTy, String, usize)>,
}

#[derive(Default)]
struct TypeDb {
    by_number: std::collections::HashMap<i64, TypeExpr>,
    aggregates: Vec<AggRaw>,
    typedefs: Vec<(String, TypeExpr)>,
}

impl TypeDb {
    fn add_aggregate(&mut self, agg: AggRaw) {
        if agg.display.is_empty() {
            return;
        }
        for slot in &mut self.aggregates {
            if slot.display == agg.display {
                if slot.fields.is_empty() && !agg.fields.is_empty() {
                    *slot = agg;
                }
                return;
            }
        }
        self.aggregates.push(agg);
    }
}

/// One struct/union/enum type ready for `model::LocalType`.
#[derive(Clone, Debug)]
pub struct StabAggregate {
    pub name: String,
    pub size: usize,
    /// (type, name, byte offset)
    pub fields: Vec<(String, String, usize)>,
}

/// One N_FUN function with its parsed signature and typed locals.
#[derive(Clone, Debug, Default)]
pub struct StabFunction {
    pub name: String,
    pub addr: u64,
    /// Rendered `ret name(params)`, or empty when nothing is known.
    pub prototype: String,
    /// Rendered parameter declarations, e.g. `int *ptr`.
    pub params: Vec<String>,
    /// Rendered locals (parameters first); register locals carry `@reg<n>`.
    pub locals: Vec<String>,
    pub source_file: String,
}

/// Result of [`analyze`]: functions, aggregate types and typedefs.
#[derive(Clone, Debug, Default)]
pub struct StabAnalysis {
    pub functions: Vec<StabFunction>,
    pub aggregates: Vec<StabAggregate>,
    /// (typedef name, rendered underlying type).
    pub typedefs: Vec<(String, String)>,
    pub source_files: Vec<String>,
    pub type_count: usize,
    /// File-scope variables: (rendered declaration or bare name,
    /// n_value). Covers N_GSYM/N_STSYM (value is the address),
    /// N_SSYM struct elements (value is the member offset), and
    /// ABS/TEXT/DATA/BSS external symbols (type mask in the low
    /// bits, EXT bit ignored).
    pub globals: Vec<(String, u64)>,
    /// `address -> file:line` from N_SLINE records (desc is the
    /// line number) under the current N_SO/N_SOL/N_BINCL file.
    pub line_info: std::collections::HashMap<u64, String>,
}

fn negative_name(n: i64) -> String {
    match n {
        -1 => "int",
        -2 => "char",
        -3 => "short",
        -4 => "long",
        -5 => "unsigned char",
        -6 => "signed char",
        -7 => "unsigned short",
        -8 => "unsigned int",
        -9 => "unsigned",
        -10 => "unsigned long",
        -11 => "void",
        -12 => "float",
        -13 => "double",
        -14 => "long double",
        -15 => "integer",
        -16 => "boolean",
        -17 => "short real",
        -18 => "real",
        -19 => "stringptr",
        -20 => "character",
        -21 => "logical*1",
        -22 => "logical*2",
        -23 => "logical*4",
        -24 => "logical",
        -25 => "complex",
        -26 => "double complex",
        -27 => "integer*1",
        -28 => "integer*2",
        -29 => "integer*4",
        -30 => "wchar",
        -31 => "long long",
        -32 => "unsigned long long",
        -33 => "logical*8",
        -34 => "integer*8",
        _ if n >= (1 << 32) => {
            return format!("type({},{})", n >> 32, n & 0xffff_ffff);
        }
        _ => return format!("type{n}"),
    }
    .to_string()
}

fn resolved<'a>(
    ty: &'a TypeExpr,
    map: &'a std::collections::HashMap<i64, TypeExpr>,
) -> &'a TypeExpr {
    let mut cur = ty;
    for _ in 0..64 {
        match cur {
            TypeExpr::Ref(n) => match map.get(n) {
                Some(t) => cur = t,
                None => break,
            },
            _ => break,
        }
    }
    cur
}

fn join_decl(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        base.to_string()
    } else {
        format!("{base} {name}")
    }
}

fn decl_at(
    ty: &TypeExpr,
    name: &str,
    map: &std::collections::HashMap<i64, TypeExpr>,
    depth: usize,
) -> String {
    if depth > 48 {
        return join_decl("type?", name);
    }
    match ty {
        TypeExpr::Ref(n) => {
            if *n == 0 {
                join_decl("...", name)
            } else if let Some(t) = map.get(n) {
                decl_at(t, name, map, depth + 1)
            } else {
                join_decl(&negative_name(*n), name)
            }
        }
        TypeExpr::Named(s) => join_decl(s, name),
        TypeExpr::Pointer(inner) => {
            // `*<member-ptr>`: the `@` type already carries the `::*`.
            if matches!(resolved(inner, map), TypeExpr::MemberPtr(..)) {
                return decl_at(inner, name, map, depth + 1);
            }
            let d = if matches!(
                resolved(inner, map),
                TypeExpr::Array(..) | TypeExpr::Function { .. }
            ) {
                format!("(*{name})")
            } else {
                format!("*{name}")
            };
            decl_at(inner, &d, map, depth + 1)
        }
        TypeExpr::MemberPtr(domain, mem) => {
            let d = format!("{}::*{}", decl(domain, "", map), name);
            decl_at(mem, &d, map, depth + 1)
        }
        TypeExpr::Array(elem, bound) => {
            let count = match bound {
                Some(ArrayBound::Count(s)) => Some(s.clone()),
                Some(ArrayBound::Index(idx)) => array_bound(idx, map),
                None => None,
            };
            let d = format!("{name}[{}]", count.as_deref().unwrap_or(""));
            decl_at(elem, &d, map, depth + 1)
        }
        TypeExpr::Set(inner) => {
            let base = decl_at(inner, "", map, depth + 1);
            join_decl(&format!("set of {}", base.trim_end()), name)
        }
        TypeExpr::Function { ret, args } => {
            let args_str = args
                .iter()
                .map(|(n, t)| decl_at(t, n.as_deref().unwrap_or(""), map, depth + 1))
                .collect::<Vec<_>>()
                .join(", ");
            let d = format!("{name}({args_str})");
            decl_at(ret, &d, map, depth + 1)
        }
        TypeExpr::Qualified(q, inner) => match resolved(inner, map) {
            TypeExpr::Pointer(p) => {
                let d = format!("*{q} {name}");
                decl_at(p, d.trim_end(), map, depth + 1)
            }
            _ => format!("{q} {}", decl_at(inner, name, map, depth + 1)),
        },
        TypeExpr::Subrange(base, ..) => decl_at(base, name, map, depth + 1),
    }
}

/// Render a declaration: `decl(int_ptr, "argv")` is `int *argv`.
fn decl(ty: &TypeExpr, name: &str, map: &std::collections::HashMap<i64, TypeExpr>) -> String {
    decl_at(ty, name, map, 0).trim_end().to_string()
}

fn kind_of(ty: &TypeExpr) -> &'static str {
    match ty {
        TypeExpr::Named(_) => "named",
        TypeExpr::Ref(_) => "ref",
        TypeExpr::Pointer(_) => "pointer",
        TypeExpr::Array(..) => "array",
        TypeExpr::Function { .. } => "function",
        TypeExpr::Qualified(..) => "qualified",
        TypeExpr::Subrange(..) => "subrange",
        TypeExpr::Set(..) => "set",
        TypeExpr::MemberPtr(..) => "memberptr",
    }
}

fn parse_bound_int(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() || s == "J" {
        return None;
    }
    // Bounds are decimal (a leading zero is not octal); `0x` is hex.
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).ok();
    }
    s.parse().ok()
}

fn array_bound(idx: &TypeExpr, map: &std::collections::HashMap<i64, TypeExpr>) -> Option<String> {
    if let TypeExpr::Subrange(_, lo, hi) = resolved(idx, map) {
        let lo = parse_bound_int(lo)?;
        let hi = parse_bound_int(hi)?;
        let count = hi - lo + 1;
        if (1..=10_000_000).contains(&count) {
            return Some(count.to_string());
        }
    }
    None
}

fn array_len(bound: &Option<ArrayBound>, db: &TypeDb) -> usize {
    match bound {
        Some(ArrayBound::Count(s)) => s.parse().unwrap_or(1),
        Some(ArrayBound::Index(idx)) => array_bound(idx, &db.by_number)
            .and_then(|s| s.parse().ok())
            .unwrap_or(1),
        None => 1,
    }
}

fn size_of(ty: &TypeExpr, db: &TypeDb, depth: usize) -> usize {
    if depth > 16 {
        return 8;
    }
    match resolved(ty, &db.by_number) {
        TypeExpr::Named(s) => {
            let w = s.to_lowercase();
            match w.as_str() {
                "integer*1" | "logical*1" => return 1,
                "integer*2" | "logical*2" | "wchar" => return 2,
                "integer*4" | "logical" | "logical*4" | "short real" => return 4,
                "integer*8" | "logical*8" => return 8,
                "double complex" => return 16,
                "complex" => return 8,
                _ => {}
            }
            if let Some(agg) = db.aggregates.iter().find(|a| a.display == *s) {
                return agg.size.max(1);
            }
            if w.contains("long long") {
                8
            } else if w.contains("double") || w == "long" || w.contains("unsigned long") {
                8
            } else if w.contains("char") || w.contains("bool") {
                1
            } else if w.contains("short") {
                2
            } else if w.contains("float") {
                4
            } else if w.contains("int") || w.contains("integer") {
                4
            } else if w.contains("void") {
                0
            } else {
                8
            }
        }
        TypeExpr::Pointer(_) | TypeExpr::Function { .. } => 8,
        TypeExpr::Array(elem, bound) => {
            let n = array_len(bound, db);
            size_of(elem, db, depth + 1).saturating_mul(n).max(1)
        }
        TypeExpr::Qualified(_, inner) | TypeExpr::Subrange(inner, ..) => {
            size_of(inner, db, depth + 1)
        }
        _ => 8,
    }
}

fn align_up(v: usize, a: usize) -> usize {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

// --- GNU numeric type grammar ----------------------------------------------

struct Pending {
    name: String,
    is_tag: bool,
}

struct Cur<'a> {
    db: &'a mut TypeDb,
    s: &'a [u8],
    pos: usize,
    depth: usize,
    pending_def: Option<Pending>,
    agg_hint: Option<(String, bool)>,
    last_agg_kind: Option<&'static str>,
    top_defined: Option<i64>,
    top_body_kind: Option<&'static str>,
}

impl<'a> Cur<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn take_until(&mut self, delim: u8) -> String {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == delim {
                break;
            }
            self.pos += 1;
        }
        let txt = String::from_utf8_lossy(&self.s[start..self.pos]).into_owned();
        if self.peek() == Some(delim) {
            self.pos += 1;
        }
        txt
    }

    fn take_int_token(&mut self) -> Option<i64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            self.pos = start;
            return None;
        }
        String::from_utf8_lossy(&self.s[start..self.pos])
            .trim()
            .parse()
            .ok()
    }

    /// Encode a `(file,number)` type-number pair as one map key.
    /// `(0,n)` and plain `n` deliberately share key `n` (GDB treats
    /// a lone number as `(0,n)`).
    fn pair_key(file: i64, num: i64) -> i64 {
        (file << 32) | (num as u32 as i64)
    }

    /// Parse `(file,number)` or `(number)` at the cursor. Restores
    /// the cursor and returns None when the parenthesised text is
    /// not a numeric pair.
    fn try_pair_number(&mut self) -> Option<i64> {
        let save = self.pos;
        if self.peek() != Some(b'(') {
            return None;
        }
        self.bump();
        let Some(first) = self.take_int_token() else {
            self.pos = save;
            return None;
        };
        let key = if self.peek() == Some(b',') {
            self.bump();
            let Some(second) = self.take_int_token() else {
                self.pos = save;
                return None;
            };
            if first < 0 || second < 0 {
                self.pos = save;
                return None;
            }
            Self::pair_key(first, second)
        } else {
            first
        };
        if self.peek() != Some(b')') {
            self.pos = save;
            return None;
        }
        self.bump();
        Some(key)
    }

    /// Handle a `number=` definition versus a bare reference, for
    /// plain and `(file,number)` type numbers alike.
    fn define_or_ref(&mut self, n: i64) -> Option<TypeExpr> {
        if self.peek() == Some(b'=') {
            self.bump();
            let pending = self.pending_def.take();
            if let Some(p) = &pending {
                self.db.by_number.insert(n, TypeExpr::Named(p.name.clone()));
            }
            let body = self.parse_gnu_type()?;
            if self.top_defined.is_none() {
                self.top_defined = Some(n);
                self.top_body_kind = Some(kind_of(&body));
            }
            match pending {
                Some(p) if !p.is_tag => {
                    self.db.by_number.insert(n, TypeExpr::Named(p.name));
                }
                _ => {
                    self.db.by_number.insert(n, body.clone());
                }
            }
            Some(body)
        } else {
            Some(TypeExpr::Ref(n))
        }
    }

    fn try_param_name(&mut self) -> Option<String> {
        let save = self.pos;
        if !matches!(self.peek(), Some(b) if b.is_ascii_alphabetic() || b == b'_' || b == b'$') {
            return None;
        }
        while matches!(self.peek(), Some(b) if b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        {
            self.pos += 1;
        }
        if self.peek() == Some(b':') && self.pos > save {
            let name = String::from_utf8_lossy(&self.s[save..self.pos]).into_owned();
            self.pos += 1;
            Some(name)
        } else {
            self.pos = save;
            None
        }
    }

    fn parse_gnu_type(&mut self) -> Option<TypeExpr> {
        if self.depth > 64 {
            return None;
        }
        self.depth += 1;
        let r = self.parse_gnu_type_inner();
        self.depth -= 1;
        r
    }

    fn parse_gnu_type_inner(&mut self) -> Option<TypeExpr> {
        // Sun type attributes: `@<attr>;` precedes the type. An `@`
        // followed by a type number/`(`/`-` is a pointer-to-member
        // type (GNU C++), handled in the match below.
        while self.peek() == Some(b'@') {
            match self.s.get(self.pos + 1).copied() {
                Some(b'0'..=b'9') | Some(b'(') | Some(b'-') => break,
                _ => {
                    while let Some(c) = self.bump() {
                        if c == b';' {
                            break;
                        }
                    }
                }
            }
        }
        match self.peek()? {
            b'0'..=b'9' => {
                let n = self.take_int_token()?;
                self.define_or_ref(n)
            }
            b'-' => {
                let n = self.take_int_token()?;
                Some(TypeExpr::Ref(n))
            }
            // `&` is a C++ reference; rendered as a pointer.
            b'*' | b'&' => {
                self.bump();
                Some(TypeExpr::Pointer(Box::new(self.parse_gnu_type()?)))
            }
            b'k' => {
                self.bump();
                Some(TypeExpr::Qualified(
                    "const".to_string(),
                    Box::new(self.parse_gnu_type()?),
                ))
            }
            b'B' => {
                self.bump();
                Some(TypeExpr::Qualified(
                    "volatile".to_string(),
                    Box::new(self.parse_gnu_type()?),
                ))
            }
            b'r' => {
                self.bump();
                let base = self.parse_gnu_type()?;
                if self.peek() == Some(b';') {
                    self.bump();
                }
                let lo = self.take_until(b';');
                let hi = self.take_until(b';');
                Some(TypeExpr::Subrange(Box::new(base), lo, hi))
            }
            b'a' | b'P' => {
                self.bump();
                // `a;lower;upper;<elem>`: no index type (GDB read_array_type).
                if self.peek() == Some(b';') {
                    self.bump();
                    let lo = self.take_until(b';');
                    let hi = self.take_until(b';');
                    let bound = match (parse_bound_int(&lo), parse_bound_int(&hi)) {
                        (Some(lo), Some(hi)) if (1..=10_000_000).contains(&(hi - lo + 1)) => {
                            Some((hi - lo + 1).to_string())
                        }
                        _ => None,
                    };
                    let elem = self.parse_gnu_type()?;
                    return Some(TypeExpr::Array(
                        Box::new(elem),
                        bound.map(ArrayBound::Count),
                    ));
                }
                let idx = self.parse_gnu_type()?;
                let is_range = matches!(idx, TypeExpr::Subrange(..));
                if !is_range && self.peek() == Some(b';') {
                    self.bump();
                }
                let elem = self.parse_gnu_type()?;
                Some(TypeExpr::Array(
                    Box::new(elem),
                    Some(ArrayBound::Index(Box::new(idx))),
                ))
            }
            b'A' => {
                self.bump();
                Some(TypeExpr::Array(Box::new(self.parse_gnu_type()?), None))
            }
            b'M' => {
                self.bump();
                let inner = self.parse_gnu_type()?;
                if self.peek() == Some(b';') {
                    self.bump();
                }
                let n = self.take_int_token();
                if self.peek() == Some(b';') {
                    self.bump();
                }
                Some(TypeExpr::Array(
                    Box::new(inner),
                    n.map(|v| ArrayBound::Count(v.to_string())),
                ))
            }
            b'D' | b'E' => {
                // `D|E<dimensions>;<elem>`: dynamic / N-dimensional subarray.
                self.bump();
                let _dims = self.take_int_token();
                if self.peek() == Some(b';') {
                    self.bump();
                }
                Some(TypeExpr::Array(Box::new(self.parse_gnu_type()?), None))
            }
            b'@' => {
                // Pointer-to-member: `@<class-type>,<member-type>`.
                self.bump();
                let domain = self.parse_gnu_type()?;
                if self.peek() != Some(b',') {
                    return None;
                }
                self.bump();
                let mem = self.parse_gnu_type()?;
                Some(TypeExpr::MemberPtr(Box::new(domain), Box::new(mem)))
            }
            b'#' => self.parse_gnu_method(),
            b'f' | b'F' => self.parse_gnu_function(),
            b'R' => {
                let after = self.s.get(self.pos + 1).copied();
                let after2 = self.s.get(self.pos + 2).copied();
                if matches!(after, Some(b'1'..=b'6')) && after2 == Some(b';') {
                    self.bump();
                    let fp = self.bump()?;
                    if self.peek() == Some(b';') {
                        self.bump();
                    }
                    let _bytes = self.take_int_token();
                    if self.peek() == Some(b';') {
                        self.bump();
                    }
                    let name = match fp {
                        b'1' => "float",
                        b'2' => "double",
                        b'6' => "long double",
                        _ => "complex",
                    };
                    Some(TypeExpr::Named(name.to_string()))
                } else {
                    self.parse_gnu_function()
                }
            }
            b's' => self.parse_gnu_aggregate("struct"),
            b'u' => self.parse_gnu_aggregate("union"),
            b'e' => self.parse_gnu_enum(),
            b'x' => {
                self.bump();
                let kind = self.bump()?;
                let kw = match kind {
                    b'u' => "union",
                    b'e' => "enum",
                    _ => "struct",
                };
                self.last_agg_kind = Some(kw);
                // Tag ends at a `:` outside `<...>` (a template `::`
                // inside the angles does not end it).
                let start = self.pos;
                let mut depth: i32 = 0;
                let mut end = self.s.len();
                let mut i = start;
                while i < self.s.len() {
                    match self.s[i] {
                        b'<' => depth += 1,
                        b'>' => depth = depth.saturating_sub(1),
                        b':' if depth == 0 => {
                            end = i;
                            break;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                let tag = String::from_utf8_lossy(&self.s[start..end]).into_owned();
                self.pos = if end < self.s.len() { end + 1 } else { end };
                Some(TypeExpr::Named(format!("{kw} {tag}").trim().to_string()))
            }
            b'b' => {
                self.bump();
                // Pascal space type `b<type-info>;<bytes>`: distinguished
                // by a digit/`(`/`-` following the `b` (Sun builtin
                // integral types have `u`/`s` there instead).
                if matches!(self.peek(), Some(b'0'..=b'9' | b'(' | b'-')) {
                    let inner = self.parse_gnu_type()?;
                    if self.peek() == Some(b';') {
                        self.bump();
                    }
                    let _bytes = self.take_int_token();
                    if self.peek() == Some(b';') {
                        self.bump();
                    }
                    return Some(inner);
                }
                // Sun builtin integral: b[u|s][c|b|v]<width>;<offset>;<nbits>[;]
                let unsigned = match self.peek() {
                    Some(b'u') => {
                        self.bump();
                        true
                    }
                    Some(b's') => {
                        self.bump();
                        false
                    }
                    _ => false,
                };
                let display = match self.peek() {
                    Some(c @ (b'c' | b'b' | b'v')) => {
                        self.bump();
                        Some(c)
                    }
                    _ => None,
                };
                let is_char = display == Some(b'c');
                let _width = self.take_int_token();
                if self.peek() == Some(b';') {
                    self.bump();
                }
                let _offset = self.take_int_token();
                if self.peek() == Some(b';') {
                    self.bump();
                }
                let nbits = self.take_int_token().unwrap_or(0);
                if self.peek() == Some(b';') {
                    self.bump();
                }
                let name = if display == Some(b'b') && (1..=8).contains(&nbits) {
                    "bool"
                } else {
                    match (is_char, unsigned, nbits) {
                        (_, _, 0) => "void",
                        (true, true, _) => "unsigned char",
                        (true, false, _) => "char",
                        (_, true, 128) => "unsigned __int128",
                        (_, true, 64) => "unsigned long long",
                        (_, true, 32) => "unsigned int",
                        (_, true, 16) => "unsigned short",
                        (_, true, _) => "unsigned char",
                        (_, false, 128) => "__int128",
                        (_, false, 64) => "long long",
                        (_, false, 32) => "int",
                        (_, false, 16) => "short",
                        _ => "signed char",
                    }
                };
                Some(TypeExpr::Named(name.to_string()))
            }
            b'S' => {
                // Set type: `S<base-type>`.
                self.bump();
                let inner = self.parse_gnu_type()?;
                Some(TypeExpr::Set(Box::new(inner)))
            }
            b'd' => {
                self.bump();
                let inner = self.parse_gnu_type()?;
                let text = format!("file of {}", decl(&inner, "", &self.db.by_number));
                Some(TypeExpr::Named(text))
            }
            b'n' | b'z' => {
                self.bump();
                let inner = self.parse_gnu_type()?;
                if self.peek() == Some(b';') {
                    self.bump();
                }
                let n = self.take_int_token();
                if self.peek() == Some(b';') {
                    self.bump();
                }
                Some(TypeExpr::Array(
                    Box::new(inner),
                    n.filter(|v| *v > 0)
                        .map(|v| ArrayBound::Count(v.to_string())),
                ))
            }
            b'i' => {
                self.bump();
                let _module = self.take_until(b':');
                let name = self.take_until_in(b",;");
                if self.peek() == Some(b',') {
                    self.bump();
                    if let Some(t) = self.parse_gnu_type() {
                        return Some(t);
                    }
                }
                Some(TypeExpr::Named(name.trim().to_string()))
            }
            b'o' => {
                self.bump();
                let name = self.take_until_in(b",;");
                if self.peek() == Some(b',') {
                    self.bump();
                    if let Some(t) = self.parse_gnu_type() {
                        return Some(t);
                    }
                }
                Some(TypeExpr::Named(name.trim().to_string()))
            }
            b'(' => {
                // `(file,number)` type-number pair (or `(number)`):
                // a reference, or a definition when `=` follows.
                if let Some(n) = self.try_pair_number() {
                    self.define_or_ref(n)
                } else {
                    let mut depth = 0usize;
                    while let Some(c) = self.bump() {
                        match c {
                            b'(' => depth += 1,
                            b')' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    self.parse_gnu_type()
                }
            }
            _ => None,
        }
    }

    fn take_until_in(&mut self, delims: &[u8]) -> String {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if delims.contains(&c) {
                break;
            }
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.s[start..self.pos]).into_owned()
    }

    /// Parse `,<count>;<arg>,<byref>;...;` after a return type.
    fn parse_comma_args(&mut self) -> Vec<(Option<String>, TypeExpr)> {
        let mut args: Vec<(Option<String>, TypeExpr)> = Vec::new();
        if self.peek() != Some(b',') {
            return args;
        }
        self.bump();
        let _count = self.take_until(b';');
        loop {
            if self.peek().is_none() || self.peek() == Some(b';') {
                if self.peek() == Some(b';') {
                    self.bump();
                }
                break;
            }
            let pname = self.try_param_name();
            let Some(pty) = self.parse_gnu_type() else {
                break;
            };
            args.push((pname, pty));
            if self.peek() == Some(b',') {
                self.bump();
                let _byref = self.take_until(b';');
            }
        }
        args
    }

    fn parse_gnu_function(&mut self) -> Option<TypeExpr> {
        self.bump(); // f / F / R
        let ret = self.parse_gnu_type()?;
        let args = if self.peek() == Some(b',') {
            self.parse_comma_args()
        } else {
            if self.peek() == Some(b';') {
                self.bump();
            }
            Vec::new()
        };
        Some(TypeExpr::Function {
            ret: Box::new(ret),
            args,
        })
    }

    fn parse_gnu_method(&mut self) -> Option<TypeExpr> {
        self.bump(); // #
        if self.peek() == Some(b'#') {
            // `##<return-type>;`: class/args come from the mangled name.
            self.bump();
            let ret = self.parse_gnu_type()?;
            if self.peek() == Some(b';') {
                self.bump();
            }
            return Some(TypeExpr::Function {
                ret: Box::new(ret),
                args: Vec::new(),
            });
        }
        // `#<class-type>,<return-type>,<arg>,...;`
        let _class = self.parse_gnu_type()?;
        if self.peek() == Some(b',') {
            self.bump();
        }
        let ret = self.parse_gnu_type()?;
        let mut args: Vec<(Option<String>, TypeExpr)> = Vec::new();
        if self.peek() == Some(b',') {
            self.bump();
            loop {
                match self.peek() {
                    None => break,
                    Some(b';') => {
                        self.bump();
                        break;
                    }
                    _ => {}
                }
                match self.parse_gnu_type() {
                    Some(t) => args.push((None, t)),
                    None => break,
                }
                if self.peek() == Some(b',') {
                    self.bump();
                }
            }
        } else if self.peek() == Some(b';') {
            self.bump();
        }
        // A trailing unnamed `void` arg marks "not variadic".
        if matches!(&args.last(), Some((None, t)) if decl(t, "", &self.db.by_number) == "void") {
            args.pop();
        }
        Some(TypeExpr::Function {
            ret: Box::new(ret),
            args,
        })
    }

    fn parse_gnu_aggregate(&mut self, kw: &'static str) -> Option<TypeExpr> {
        self.bump(); // s / u
        self.last_agg_kind = Some(kw);
        let size = self.take_int_token().unwrap_or(0).max(0) as usize;
        let mut fields: Vec<(FieldTy, String, usize)> = Vec::new();
        let mut seq_offset: usize = 0;
        loop {
            match self.peek() {
                None => break,
                Some(b';') => {
                    self.bump();
                    break;
                }
                _ => {}
            }
            let fname = self.take_until(b':');
            if fname.is_empty() {
                break;
            }
            // C++ method member: `name::<type>...`.
            if self.peek() == Some(b':') {
                self.bump();
            }
            let Some(fty) = self.parse_gnu_type() else {
                break;
            };
            let mut bitpos: Option<i64> = None;
            if self.peek() == Some(b',') {
                self.bump();
                bitpos = Some(self.take_int_token().unwrap_or(0));
                if self.peek() == Some(b',') {
                    self.bump();
                    let _bits = self.take_int_token();
                }
            } else if self.peek() == Some(b':') {
                self.bump();
                let _member = self.take_until(b';');
                fields.push((FieldTy::Expr(fty), fname, 0));
                continue;
            }
            if self.peek() == Some(b';') {
                self.bump();
            }
            // No bit-offset clause: lay struct fields out sequentially.
            let field_size = size_of(&fty, self.db, 0).max(1);
            let offset = match bitpos {
                Some(bp) => bp.max(0) as usize / 8,
                None if kw == "struct" => seq_offset,
                None => 0,
            };
            seq_offset = offset.saturating_add(field_size);
            fields.push((FieldTy::Expr(fty), fname, offset));
        }
        let display = match &self.agg_hint {
            Some((name, true)) => format!("{kw} {name}"),
            Some((name, false)) => name.clone(),
            None => String::new(),
        };
        if !display.is_empty() {
            self.db.add_aggregate(AggRaw {
                display: display.clone(),
                size,
                fields,
            });
            Some(TypeExpr::Named(display))
        } else {
            let inner = fields
                .iter()
                .filter_map(|(t, n, _)| match t {
                    FieldTy::Expr(e) => Some(decl(e, n, &self.db.by_number)),
                    FieldTy::Text(_) => None,
                })
                .collect::<Vec<_>>()
                .join("; ");
            Some(TypeExpr::Named(
                format!("{kw} {{ {inner} }}").trim().to_string(),
            ))
        }
    }

    fn parse_gnu_enum(&mut self) -> Option<TypeExpr> {
        self.bump(); // e
        self.last_agg_kind = Some("enum");
        let mut fields: Vec<(FieldTy, String, usize)> = Vec::new();
        let mut value: i64 = 0;
        loop {
            match self.peek() {
                None => break,
                Some(b';') => {
                    self.bump();
                    break;
                }
                _ => {}
            }
            let name = self.take_until_in(b":,;");
            if name.is_empty() {
                break;
            }
            if self.peek() == Some(b':') {
                self.bump();
                let v = self.take_until_in(b",;");
                if let Some(parsed) = v.trim().parse::<i64>().ok() {
                    value = parsed;
                }
            }
            if self.peek() == Some(b',') {
                self.bump();
            }
            fields.push((
                FieldTy::Text("int".to_string()),
                format!("{}={value}", name.trim()),
                0,
            ));
            value += 1;
        }
        let display = match &self.agg_hint {
            Some((name, true)) => format!("enum {name}"),
            Some((name, false)) => name.clone(),
            None => String::new(),
        };
        if !display.is_empty() {
            self.db.add_aggregate(AggRaw {
                display: display.clone(),
                size: 4,
                fields,
            });
            Some(TypeExpr::Named(display))
        } else {
            let inner = fields
                .iter()
                .map(|(_, n, _)| n.clone())
                .collect::<Vec<_>>()
                .join(", ");
            Some(TypeExpr::Named(format!("enum {{ {inner} }}")))
        }
    }
}

// --- C-like textual type grammar -------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Sym(char),
}

fn tokenize(s: &str) -> Vec<Tok> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            out.push(Tok::Ident(
                String::from_utf8_lossy(&b[start..i]).into_owned(),
            ));
        } else if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Num(String::from_utf8_lossy(&b[start..i]).into_owned()));
        } else if c == b'.' && s[i..].starts_with("...") {
            out.push(Tok::Ident("...".to_string()));
            i += 3;
        } else {
            out.push(Tok::Sym(c as char));
            i += 1;
        }
    }
    out
}

#[derive(Clone, Debug)]
enum Decl {
    Name(String),
    Ptr(Box<Decl>, Vec<String>),
    Arr(Box<Decl>, Option<String>),
    Func(Box<Decl>, Vec<(Option<String>, TypeExpr)>),
}

fn fold_quals(quals: &[String], ty: TypeExpr) -> TypeExpr {
    let mut ty = ty;
    for q in quals.iter().rev() {
        ty = TypeExpr::Qualified(q.clone(), Box::new(ty));
    }
    ty
}

fn apply_decl(d: &Decl, base: TypeExpr) -> TypeExpr {
    match d {
        Decl::Name(_) => base,
        Decl::Ptr(inner, quals) => {
            apply_decl(inner, fold_quals(quals, TypeExpr::Pointer(Box::new(base))))
        }
        Decl::Arr(inner, bound) => apply_decl(
            inner,
            TypeExpr::Array(
                Box::new(base),
                bound.as_ref().map(|s| ArrayBound::Count(s.clone())),
            ),
        ),
        Decl::Func(inner, args) => apply_decl(
            inner,
            TypeExpr::Function {
                ret: Box::new(base),
                args: args.clone(),
            },
        ),
    }
}

fn decl_name(d: &Decl) -> String {
    match d {
        Decl::Name(n) => n.clone(),
        Decl::Ptr(i, _) | Decl::Arr(i, _) | Decl::Func(i, _) => decl_name(i),
    }
}

struct CParser<'a> {
    db: &'a mut TypeDb,
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
    name_hint: Option<String>,
}

impl<'a> CParser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn peek_ident(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Ident(w)) => Some(w),
            _ => None,
        }
    }

    fn bump(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn at_sym(&self, c: char) -> bool {
        matches!(self.peek(), Some(Tok::Sym(s)) if *s == c)
    }

    fn parse_declaration(&mut self) -> Option<(TypeExpr, String)> {
        if self.depth > 64 {
            return None;
        }
        self.depth += 1;
        let r = self.parse_declaration_inner();
        self.depth -= 1;
        r
    }

    fn parse_declaration_inner(&mut self) -> Option<(TypeExpr, String)> {
        let base = self.parse_specifiers()?;
        let d = self.parse_declarator();
        let name = decl_name(&d);
        Some((apply_decl(&d, base), name))
    }

    fn parse_specifiers(&mut self) -> Option<TypeExpr> {
        let mut quals: Vec<String> = Vec::new();
        let mut parts: Vec<String> = Vec::new();
        let mut base: Option<TypeExpr> = None;
        loop {
            let Some(word) = self.peek_ident().map(str::to_string) else {
                break;
            };
            match word.as_str() {
                "const" | "__const" | "__const__" => {
                    quals.push("const".to_string());
                    self.bump();
                }
                "volatile" | "__volatile__" => {
                    quals.push("volatile".to_string());
                    self.bump();
                }
                "restrict" | "__restrict" | "__restrict__" => {
                    quals.push("restrict".to_string());
                    self.bump();
                }
                "inline" | "__inline" | "static" | "extern" | "register" | "typedef"
                | "_Atomic" => {
                    self.bump();
                }
                "struct" | "union" | "enum" => {
                    let kw = match word.as_str() {
                        "union" => "union",
                        "enum" => "enum",
                        _ => "struct",
                    };
                    self.bump();
                    base = Some(self.parse_c_aggregate(kw)?);
                }
                "signed" | "unsigned" | "long" | "short" | "int" | "char" | "float" | "double"
                | "void" | "_Bool" | "bool" | "__int8" | "__int16" | "__int32" | "__int64"
                | "__int128" | "_Float16" | "_Float32" | "_Float64" => {
                    if base.is_some() {
                        break;
                    }
                    parts.push(word);
                    self.bump();
                }
                _ => {
                    if base.is_some() || !parts.is_empty() {
                        break;
                    }
                    base = Some(TypeExpr::Named(word));
                    self.bump();
                    break;
                }
            }
        }
        let ty = match base {
            Some(b) => b,
            None => {
                if parts.is_empty() {
                    return None;
                }
                TypeExpr::Named(parts.join(" "))
            }
        };
        Some(fold_quals(&quals, ty))
    }

    fn parse_c_aggregate(&mut self, kw: &'static str) -> Option<TypeExpr> {
        let tag = match self.peek().cloned() {
            Some(Tok::Ident(w)) => {
                self.bump();
                w
            }
            _ => String::new(),
        };
        if !self.at_sym('{') {
            if tag.is_empty() {
                return None;
            }
            return Some(TypeExpr::Named(format!("{kw} {tag}")));
        }
        self.bump(); // {
        let mut fields: Vec<(FieldTy, String, usize)> = Vec::new();
        let mut size = 4usize;
        if kw == "enum" {
            let mut value: i64 = 0;
            while !self.at_sym('}') && self.peek().is_some() {
                if self.at_sym(';') || self.at_sym(',') {
                    self.bump();
                    continue;
                }
                let Some(Tok::Ident(name)) = self.peek().cloned() else {
                    break;
                };
                self.bump();
                if self.at_sym('=') {
                    self.bump();
                    let mut txt = String::new();
                    while !self.at_sym(',') && !self.at_sym('}') && self.peek().is_some() {
                        match self.bump() {
                            Some(Tok::Num(n)) => txt.push_str(&n),
                            Some(Tok::Sym('-')) => txt.push('-'),
                            Some(Tok::Ident(w)) => txt.push_str(&w),
                            _ => {}
                        }
                    }
                    if let Ok(v) = txt.trim().parse::<i64>() {
                        value = v;
                    }
                }
                fields.push((
                    FieldTy::Text("int".to_string()),
                    format!("{name}={value}"),
                    0,
                ));
                value += 1;
                if self.at_sym(',') {
                    self.bump();
                }
            }
        } else {
            let mut offset = 0usize;
            let mut max_align = 1usize;
            while !self.at_sym('}') && self.peek().is_some() {
                if self.at_sym(';') {
                    self.bump();
                    continue;
                }
                let Some((fty, fname)) = self.parse_declaration() else {
                    break;
                };
                if self.at_sym(':') {
                    self.bump();
                    if matches!(self.peek(), Some(Tok::Num(_))) {
                        self.bump();
                    }
                }
                if self.at_sym(';') {
                    self.bump();
                }
                if fname.is_empty() {
                    continue;
                }
                let sz = size_of(&fty, self.db, 0).max(1);
                let al = sz.min(8);
                offset = align_up(offset, al);
                max_align = max_align.max(al);
                fields.push((FieldTy::Expr(fty), fname, offset));
                offset += sz;
            }
            size = align_up(offset.max(1), max_align);
        }
        if self.at_sym('}') {
            self.bump();
        }
        let display = if !tag.is_empty() {
            format!("{kw} {tag}")
        } else {
            self.name_hint.clone().unwrap_or_default()
        };
        if !display.is_empty() {
            self.db.add_aggregate(AggRaw {
                display: display.clone(),
                size,
                fields,
            });
            Some(TypeExpr::Named(display))
        } else if kw == "enum" {
            let inner = fields
                .iter()
                .map(|(_, n, _)| n.clone())
                .collect::<Vec<_>>()
                .join(", ");
            Some(TypeExpr::Named(format!("enum {{ {inner} }}")))
        } else {
            let inner = fields
                .iter()
                .filter_map(|(t, n, _)| match t {
                    FieldTy::Expr(e) => Some(decl(e, n, &self.db.by_number)),
                    FieldTy::Text(_) => None,
                })
                .collect::<Vec<_>>()
                .join("; ");
            Some(TypeExpr::Named(format!("{kw} {{ {inner} }}")))
        }
    }

    fn parse_declarator(&mut self) -> Decl {
        // `&` is a C++ reference declarator; rendered as a pointer.
        if self.at_sym('*') || self.at_sym('&') {
            self.bump();
            let mut quals = Vec::new();
            loop {
                match self.peek_ident() {
                    Some("const") | Some("__const") => {
                        quals.push("const".to_string());
                        self.bump();
                    }
                    Some("volatile") => {
                        quals.push("volatile".to_string());
                        self.bump();
                    }
                    Some("restrict") | Some("__restrict") | Some("__restrict__") => {
                        quals.push("restrict".to_string());
                        self.bump();
                    }
                    _ => break,
                }
            }
            let inner = self.parse_declarator();
            return Decl::Ptr(Box::new(inner), quals);
        }
        let mut node = if self.at_sym('(') {
            let paren_decl = match (self.toks.get(self.pos + 1), self.toks.get(self.pos + 2)) {
                (Some(Tok::Sym('*')), _) | (Some(Tok::Sym('(')), _) => true,
                (Some(Tok::Ident(_)), Some(Tok::Sym(')')))
                | (Some(Tok::Ident(_)), Some(Tok::Sym('[')))
                | (Some(Tok::Ident(_)), Some(Tok::Sym('('))) => true,
                _ => false,
            };
            if paren_decl {
                self.bump(); // (
                let inner = self.parse_declarator();
                if self.at_sym(')') {
                    self.bump();
                }
                inner
            } else {
                Decl::Name(String::new())
            }
        } else if let Some(Tok::Ident(w)) = self.peek().cloned() {
            self.bump();
            Decl::Name(w)
        } else {
            Decl::Name(String::new())
        };
        loop {
            if self.at_sym('[') {
                self.bump();
                let mut bound = String::new();
                let mut depth = 1usize;
                while self.peek().is_some() && depth > 0 {
                    match self.bump() {
                        Some(Tok::Sym('[')) => {
                            depth += 1;
                            bound.push('[');
                        }
                        Some(Tok::Sym(']')) => {
                            depth -= 1;
                            if depth > 0 {
                                bound.push(']');
                            }
                        }
                        Some(Tok::Num(n)) => bound.push_str(&n),
                        Some(Tok::Ident(w)) => bound.push_str(&w),
                        Some(Tok::Sym(c)) => bound.push(c),
                        None => break,
                    }
                }
                node = Decl::Arr(
                    Box::new(node),
                    if bound.trim().is_empty() {
                        None
                    } else {
                        Some(bound.trim().to_string())
                    },
                );
            } else if self.at_sym('(') {
                self.bump();
                let args = self.parse_params();
                if self.at_sym(')') {
                    self.bump();
                }
                node = Decl::Func(Box::new(node), args);
            } else {
                break;
            }
        }
        node
    }

    fn parse_params(&mut self) -> Vec<(Option<String>, TypeExpr)> {
        let mut args = Vec::new();
        if self.at_sym(')') {
            return args;
        }
        loop {
            if matches!(self.peek_ident(), Some("...")) {
                self.bump();
                args.push((None, TypeExpr::Named("...".to_string())));
            } else {
                match self.parse_declaration() {
                    Some((ty, name)) => {
                        args.push((if name.is_empty() { None } else { Some(name) }, ty));
                    }
                    None => break,
                }
            }
            if self.at_sym(',') {
                self.bump();
                continue;
            }
            break;
        }
        args
    }
}

fn parse_c_decl_text(
    text: &str,
    db: &mut TypeDb,
    name_hint: Option<String>,
) -> Option<(TypeExpr, String)> {
    let toks = tokenize(text);
    if toks.is_empty() {
        return None;
    }
    let mut p = CParser {
        db,
        toks,
        pos: 0,
        depth: 0,
        name_hint,
    };
    p.parse_declaration()
}

// --- Stab string parsing ----------------------------------------------------

#[derive(Default)]
struct ParsedStab {
    name: String,
    descriptor: Option<char>,
    n_type: u8,
    n_desc: u16,
    n_value: u64,
    ty: Option<TypeExpr>,
    ret: Option<TypeExpr>,
    fun_args: Vec<(Option<String>, TypeExpr)>,
    textual_typedef: bool,
}

/// Split at the first `:` not followed by another `:` (C++ `::` in names).
fn split_name(s: &str) -> (String, Option<&str>) {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b':' {
            if b.get(i + 1) == Some(&b':') {
                i += 2;
                continue;
            }
            return (s[..i].to_string(), Some(&s[i + 1..]));
        }
        i += 1;
    }
    (s.to_string(), None)
}

fn split_descriptor(rest: &str) -> (Option<char>, &str) {
    let b = rest.as_bytes();
    if b.is_empty() {
        return (None, rest);
    }
    let wlen = b.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    let c = b[0] as char;
    if wlen == 1
        && matches!(
            c,
            'p' | 'r'
                | 'P'
                | 'f'
                | 'F'
                | 'G'
                | 'V'
                | 'S'
                | 't'
                | 'T'
                | 'b'
                | 'd'
                | 'C'
                | 'v'
                | 'J'
                | 'I'
                | 'Q'
        )
    {
        let next_ok = match b.get(1) {
            None => true,
            Some(n) => {
                n.is_ascii_digit()
                    || matches!(
                        *n,
                        b'-' | b'*'
                            | b'k'
                            | b'B'
                            | b'a'
                            | b'A'
                            | b'P'
                            | b'f'
                            | b'F'
                            | b's'
                            | b'u'
                            | b'e'
                            | b'r'
                            | b'x'
                            | b'b'
                            | b'R'
                            | b'S'
                            | b'M'
                            | b'd'
                            | b'n'
                            | b'z'
                            | b'i'
                            | b'o'
                            | b'D'
                            | b'E'
                            | b'&'
                            | b'#'
                            | b'@'
                            | b'('
                            | b';'
                            | b','
                    )
            }
        };
        if next_ok {
            return (Some(c), &rest[1..]);
        }
    }
    (None, rest)
}

fn is_gnu_type_text(type_str: &str, had_descriptor: bool) -> bool {
    if had_descriptor {
        return true;
    }
    let b = type_str.as_bytes();
    if b.is_empty() {
        return false;
    }
    // Bare `ar<...>` arrays and `x<s|u|e><tag>:` cross-references have
    // letters after the descriptor letter, unlike the one-letter codes.
    if (type_str.starts_with("ar") && matches!(b.get(2), Some(b'0'..=b'9' | b'r')))
        || (b[0] == b'x' && matches!(b.get(1), Some(b's' | b'u' | b'e')))
    {
        return true;
    }
    let wlen = b.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    if wlen > 1 {
        return false;
    }
    matches!(
        b[0],
        b'0'..=b'9'
            | b'-'
            | b'*'
            | b'k'
            | b'B'
            | b'a'
            | b'A'
            | b'P'
            | b'f'
            | b'F'
            | b's'
            | b'u'
            | b'e'
            | b'r'
            | b'x'
            | b'b'
            | b'R'
            | b'S'
            | b'M'
            | b'd'
            | b'n'
            | b'z'
            | b'i'
            | b'o'
            | b'D'
            | b'E'
            | b'&'
            | b'#'
            | b'@'
            | b'('
    )
}

fn parse_type_text(
    type_str: &str,
    db: &mut TypeDb,
    descriptor: Option<char>,
    stab_name: &str,
) -> (Option<TypeExpr>, Option<i64>, Option<&'static str>) {
    let type_str = type_str.trim();
    if type_str.is_empty() {
        return (None, None, None);
    }
    if is_gnu_type_text(type_str, descriptor.is_some()) {
        let pending = match descriptor {
            Some('t') => Some(Pending {
                name: stab_name.to_string(),
                is_tag: false,
            }),
            Some('T') => Some(Pending {
                name: stab_name.to_string(),
                is_tag: true,
            }),
            _ => None,
        };
        let agg_hint = pending.as_ref().map(|p| (p.name.clone(), p.is_tag));
        let mut cur = Cur {
            db,
            s: type_str.as_bytes(),
            pos: 0,
            depth: 0,
            pending_def: pending,
            agg_hint,
            last_agg_kind: None,
            top_defined: None,
            top_body_kind: None,
        };
        let ty = cur.parse_gnu_type();
        (ty, cur.top_defined, cur.top_body_kind)
    } else {
        let hint = Some(stab_name.to_string());
        let ty = parse_c_decl_text(type_str, db, hint).map(|(t, _)| t);
        (ty, None, None)
    }
}

fn parse_one(db: &mut TypeDb, sym: &StabSymbol) -> ParsedStab {
    let s = sym.name.as_str();
    let mut out = ParsedStab {
        n_type: sym.n_type,
        n_desc: sym.n_desc,
        n_value: sym.n_value,
        ..Default::default()
    };
    if s.is_empty() {
        return out;
    }
    // Textual typedef: `name=type` with no colon before the `=`.
    if let Some(eq) = s.find('=') {
        let before = s[..eq].trim();
        let identish = !before.is_empty()
            && before
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && !before.contains([':', ' ', '\t', '*', '(', '[', '<']);
        if identish {
            let (ty, _, _) = parse_type_text(&s[eq + 1..], db, None, before);
            if let Some(t) = &ty {
                db.typedefs.push((before.to_string(), t.clone()));
            }
            out.name = before.to_string();
            out.descriptor = Some('t');
            out.ty = ty;
            out.textual_typedef = true;
            if sym.n_type == N_FUN {
                out.ret = out.ty.clone();
            }
            return out;
        }
    }
    let (name, rest) = split_name(s);
    out.name = name.clone();

    if sym.n_type == N_FUN {
        if let Some(rest) = rest {
            let (desc, after) = split_descriptor(rest);
            if matches!(desc, Some('f' | 'F' | 'P')) {
                let mut cur = Cur {
                    db,
                    s: after.as_bytes(),
                    pos: 0,
                    depth: 0,
                    pending_def: None,
                    agg_hint: None,
                    last_agg_kind: None,
                    top_defined: None,
                    top_body_kind: None,
                };
                out.ret = cur.parse_gnu_type();
                // `name:f<ret>,<n>;<args>;;`: a whole function type.
                if let Some(TypeExpr::Function { ret, args }) = out.ret.clone() {
                    out.ret = Some(*ret);
                    out.fun_args = args;
                }
                out.ty = out.ret.clone();
                if out.fun_args.is_empty() && cur.peek() == Some(b',') {
                    out.fun_args = cur.parse_comma_args();
                }
                while cur.peek() == Some(b';') {
                    cur.bump();
                    if cur.peek().is_none() || cur.peek() == Some(b',') {
                        break;
                    }
                    match cur.parse_gnu_type() {
                        Some(a) => out.fun_args.push((None, a)),
                        None => break,
                    }
                }
                out.descriptor = desc;
                return out;
            }
            if rest.contains('(') {
                if let Some((ty, _)) = parse_c_decl_text(rest, db, Some(name.clone())) {
                    match ty {
                        TypeExpr::Function { ret, args } => {
                            out.ret = Some(*ret);
                            out.fun_args = args;
                        }
                        other => out.ret = Some(other),
                    }
                    out.ty = out.ret.clone();
                    return out;
                }
            }
        } else if s.contains('(') {
            // Whole-string signature: `int foo(int a, char *b)`.
            if let Some((ty, nm)) = parse_c_decl_text(s, db, None) {
                if let TypeExpr::Function { ret, args } = ty {
                    if !nm.is_empty() {
                        out.name = nm;
                        out.ret = Some(*ret);
                        out.fun_args = args;
                        out.ty = out.ret.clone();
                        return out;
                    }
                }
            }
        }
    }

    let Some(rest) = rest else {
        return out;
    };
    let (desc, type_str) = split_descriptor(rest);
    out.descriptor = desc;
    // Register-parameter form `arg:P<reg>`: the type comes from the N_RSYM
    // companion, not from the register number.
    if sym.n_type == N_PSYM && desc == Some('P') {
        return out;
    }
    let (ty, top_defined, top_body_kind) = parse_type_text(type_str, db, desc, &name);
    out.ty = ty.clone();
    if sym.n_type == N_FUN {
        out.ret = ty.clone();
    }
    if desc == Some('t') && !out.textual_typedef {
        match (top_defined, top_body_kind) {
            (None, _) => {
                if let Some(t) = &ty {
                    db.typedefs.push((name.clone(), t.clone()));
                }
            }
            (Some(_), Some(kind))
                if matches!(kind, "pointer" | "array" | "function" | "qualified") =>
            {
                if let Some(t) = &ty {
                    db.typedefs.push((name.clone(), t.clone()));
                }
            }
            _ => {}
        }
    }
    out
}

// --- Analysis walk ----------------------------------------------------------

#[derive(Default)]
struct ParamRec {
    name: String,
    ty: Option<TypeExpr>,
    reg: Option<u16>,
}

#[derive(Default)]
struct LocalRec {
    name: String,
    ty: Option<TypeExpr>,
    reg: Option<u16>,
}

#[derive(Default)]
struct FuncRec {
    name: String,
    addr: u64,
    ret: Option<TypeExpr>,
    fun_args: Vec<(Option<String>, TypeExpr)>,
    params: Vec<ParamRec>,
    locals: Vec<LocalRec>,
    seen_local: bool,
    source_file: String,
}

pub fn analyze(stabs: &[StabSymbol]) -> StabAnalysis {
    let mut db = TypeDb::default();
    let mut parsed: Vec<ParsedStab> = Vec::with_capacity(stabs.len());
    for sym in stabs {
        parsed.push(parse_one(&mut db, sym));
    }

    let mut funcs: Vec<FuncRec> = Vec::new();
    let mut current: Option<usize> = None;
    let mut current_file = String::new();
    let mut source_files: Vec<String> = Vec::new();
    let mut globals: Vec<(String, u64)> = Vec::new();
    let mut line_info: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    for p in &parsed {
        match p.n_type {
            N_SO => {
                if !p.name.is_empty() {
                    current_file = p.name.clone();
                    if !source_files.contains(&current_file) {
                        source_files.push(current_file.clone());
                    }
                } else {
                    current_file = String::new();
                }
                current = None;
            }
            N_FUN | N_FNAME => {
                if p.name.is_empty() {
                    current = None;
                } else {
                    funcs.push(FuncRec {
                        name: p.name.clone(),
                        addr: p.n_value,
                        ret: p.ret.clone(),
                        fun_args: p.fun_args.clone(),
                        source_file: current_file.clone(),
                        ..Default::default()
                    });
                    current = Some(funcs.len() - 1);
                }
            }
            N_PSYM => {
                if let Some(idx) = current {
                    if !p.name.is_empty() && !funcs[idx].params.iter().any(|pr| pr.name == p.name) {
                        funcs[idx].params.push(ParamRec {
                            name: p.name.clone(),
                            ty: p.ty.clone(),
                            reg: None,
                        });
                    }
                }
            }
            N_RSYM => {
                if let Some(idx) = current {
                    if p.name.is_empty() {
                        continue;
                    }
                    let reg = if p.n_desc != 0 {
                        p.n_desc
                    } else {
                        p.n_value.min(u16::MAX as u64) as u16
                    };
                    let f = &mut funcs[idx];
                    if let Some(pr) = f.params.iter_mut().find(|pr| pr.name == p.name) {
                        if pr.reg.is_none() {
                            pr.reg = Some(reg);
                        }
                        if pr.ty.is_none() {
                            pr.ty = p.ty.clone();
                        }
                    } else if !f.seen_local {
                        f.params.push(ParamRec {
                            name: p.name.clone(),
                            ty: p.ty.clone(),
                            reg: Some(reg),
                        });
                    } else {
                        f.locals.push(LocalRec {
                            name: p.name.clone(),
                            ty: p.ty.clone(),
                            reg: Some(reg),
                        });
                    }
                }
            }
            N_LSYM => {
                if matches!(p.descriptor, Some('t' | 'T')) || p.textual_typedef {
                    continue;
                }
                if let Some(idx) = current {
                    if !p.name.is_empty() {
                        funcs[idx].seen_local = true;
                        funcs[idx].locals.push(LocalRec {
                            name: p.name.clone(),
                            ty: p.ty.clone(),
                            reg: None,
                        });
                    }
                }
            }
            // Included-file boundaries: SOL/BINCL name the file the
            // following SLINEs belong to; EINCL carries no name, so
            // the outer file cannot be restored from the stream.
            N_SOL | N_BINCL => {
                if !p.name.is_empty() {
                    current_file = p.name.clone();
                    if !source_files.contains(&current_file) {
                        source_files.push(current_file.clone());
                    }
                }
            }
            N_EINCL => {
                current_file = String::new();
            }
            N_EXCL => {
                if !p.name.is_empty() && !source_files.contains(&p.name) {
                    source_files.push(p.name.clone());
                }
            }
            N_SLINE => {
                if p.n_desc > 0 && !current_file.is_empty() {
                    line_info.insert(p.n_value, format!("{}:{}", current_file, p.n_desc));
                }
            }
            N_GSYM | N_STSYM | N_SSYM => {
                if !p.name.is_empty() && !matches!(p.descriptor, Some('t' | 'T')) {
                    let text = match &p.ty {
                        Some(t) => decl(t, &p.name, &db.by_number),
                        None => p.name.clone(),
                    };
                    globals.push((text, p.n_value));
                }
            }
            t if matches!(t & 0xfe, 0x02 | 0x04 | 0x06 | 0x08) => {
                if !p.name.is_empty() {
                    let text = match &p.ty {
                        Some(ty) => decl(ty, &p.name, &db.by_number),
                        None => p.name.clone(),
                    };
                    globals.push((text, p.n_value));
                }
            }
            _ => {}
        }
    }

    let map = &db.by_number;
    let mut functions = Vec::new();
    for f in &funcs {
        let mut param_decls: Vec<String> = Vec::new();
        let mut local_entries: Vec<String> = Vec::new();
        for pr in &f.params {
            let text = match &pr.ty {
                Some(t) => decl(t, &pr.name, map),
                None => pr.name.clone(),
            };
            param_decls.push(text.clone());
            let entry = if let Some(reg) = pr.reg {
                format!("{text}@reg{reg}")
            } else {
                text
            };
            local_entries.push(entry);
        }
        if param_decls.is_empty() {
            for (an, at) in &f.fun_args {
                param_decls.push(decl(at, an.as_deref().unwrap_or(""), map));
            }
            // Explicit FUN arguments are not locals, but keep them visible
            // through the prototype marker added by the caller.
        }
        for loc in &f.locals {
            let text = match &loc.ty {
                Some(t) => decl(t, &loc.name, map),
                None => loc.name.clone(),
            };
            let entry = if let Some(reg) = loc.reg {
                format!("{text}@reg{reg}")
            } else {
                text
            };
            if !local_entries.contains(&entry) {
                local_entries.push(entry);
            }
        }
        let prototype = if f.ret.is_some() || !param_decls.is_empty() {
            let joined = param_decls.join(", ");
            match &f.ret {
                Some(ret) => {
                    let r = decl(ret, "", map);
                    if r.is_empty() {
                        format!("{}({joined})", f.name)
                    } else {
                        format!("{r} {}({joined})", f.name)
                    }
                }
                None => format!("{}({joined})", f.name),
            }
        } else {
            String::new()
        };
        functions.push(StabFunction {
            name: f.name.clone(),
            addr: f.addr,
            prototype,
            params: param_decls,
            locals: local_entries,
            source_file: f.source_file.clone(),
        });
    }

    let aggregates = db
        .aggregates
        .iter()
        .map(|a| StabAggregate {
            name: a.display.clone(),
            size: a.size,
            fields: a
                .fields
                .iter()
                .map(|(t, n, off)| {
                    let ty = match t {
                        FieldTy::Expr(e) => decl(e, "", map),
                        FieldTy::Text(s) => s.clone(),
                    };
                    (ty, n.clone(), *off)
                })
                .collect(),
        })
        .collect();
    let typedefs = db
        .typedefs
        .iter()
        .map(|(n, t)| (n.clone(), decl(t, "", map)))
        .collect();

    StabAnalysis {
        functions,
        aggregates,
        typedefs,
        source_files,
        type_count: map.len(),
        globals,
        line_info,
    }
}
