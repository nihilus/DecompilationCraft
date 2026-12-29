//! LibMatch-style (FLIRT-compatible format) library function identification
//! and prototype recovery.
//!
//! Format (`.siglist`, one signature per line):
//!
//! ```text
//! # comment
//! pattern=55 48 89 E5 ... name=strlen module=glibc
//! pattern=FF25???????? name=_dl_runtime_resolve module=ld64
//! pattern=F30F1EFA660FEFC0660FEFC9660FEFD2 name=strlen module=glibc proto="size_t strlen(const char *s)" header=<string.h> lang=c conv=sysv64
//! ```
//!
//! Hex bytes may be space-separated; `??` is a wildcard byte, `?F` /
//! `4?` wildcard one nibble. A signature matches when its pattern
//! matches at the very start of a function's bytes (the way LibMatch
//! signatures are anchored), and only unnamed (`sub_*`) functions are
//! renamed, so a signature can never override a real symbol.
//!
//! Optional `proto=` (alias `decl=`) and `header=` carry an LTI-style
//! declaration for the matched library function (RetDec
//! `support/types/*.json`, roadmap §10 rank #1). Optional `lang=` and
//! `conv=` tag the source language and calling convention; both are
//! case-insensitive and default to `c` and `unknown` (resolved from
//! binary context). Quotes allow spaces in declarations and `#` inside
//! quotes is data; an unquoted `#` starts a trailing comment. A missing
//! `module=` defaults to `unknown`; `pattern=` syntax is unchanged.
//!
//! Binary `.sig` records carry no prototype/language/convention data,
//! so conversion from `sigbin` leaves these fields at their defaults;
//! the built-in catalogue below, `.siglist` metadata and call-site
//! evidence ([`crate::signatures::prototypes`]) supply them.

use crate::model::Database;

pub use super::prototypes::conv_for_name;
use super::prototypes::{conv_for_db, is_authoritative_prototype};

#[derive(Clone, Debug, PartialEq)]
pub enum PatByte {
    Byte(u8),
    Wild,
    HighWild(u8),
    LowWild(u8),
}

/// Language tag for a signature / recovered prototype.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignatureLang {
    #[default]
    C,
    Cpp,
    Pascal,
    Delphi,
    Rust,
    Go,
    Objc,
    Swift,
    Csharp,
    Java,
    Unknown,
}

impl SignatureLang {
    pub fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "c" => Some(Self::C),
            "cpp" | "c++" | "cxx" => Some(Self::Cpp),
            "pascal" => Some(Self::Pascal),
            "delphi" => Some(Self::Delphi),
            "rust" => Some(Self::Rust),
            "go" | "golang" => Some(Self::Go),
            "objc" | "objective-c" | "obj-c" => Some(Self::Objc),
            "swift" => Some(Self::Swift),
            "csharp" | "c#" | "cs" => Some(Self::Csharp),
            "java" => Some(Self::Java),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Pascal => "pascal",
            Self::Delphi => "delphi",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Objc => "objc",
            Self::Swift => "swift",
            Self::Csharp => "csharp",
            Self::Java => "java",
            Self::Unknown => "unknown",
        }
    }
}

/// Calling-convention tag for a signature / recovered prototype.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignatureConv {
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    Sysv,
    Sysv64,
    Ms64,
    Pascal,
    Vectorcall,
    #[default]
    Unknown,
}

impl SignatureConv {
    pub fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "cdecl" => Some(Self::Cdecl),
            "stdcall" => Some(Self::Stdcall),
            "fastcall" => Some(Self::Fastcall),
            "thiscall" => Some(Self::Thiscall),
            "sysv" => Some(Self::Sysv),
            "sysv64" | "sysv_amd64" => Some(Self::Sysv64),
            "ms64" | "win64" | "microsoft x64" => Some(Self::Ms64),
            "pascal" | "register" => Some(Self::Pascal),
            "vectorcall" => Some(Self::Vectorcall),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cdecl => "cdecl",
            Self::Stdcall => "stdcall",
            Self::Fastcall => "fastcall",
            Self::Thiscall => "thiscall",
            Self::Sysv => "sysv",
            Self::Sysv64 => "sysv64",
            Self::Ms64 => "ms64",
            Self::Pascal => "pascal",
            Self::Vectorcall => "vectorcall",
            Self::Unknown => "unknown",
        }
    }

    /// Qualifier spelling understood by the decompiler frontends (the
    /// same words `pattern.rs` and the language frontends parse).
    /// `None` for conventions with no MSVC-style qualifier
    /// (SysV/Microsoft x64/Pascal/Unknown); the decompiler rendering
    /// removes a stale lifter qualifier for those.
    pub fn prototype_qualifier(self) -> Option<&'static str> {
        match self {
            Self::Cdecl => Some("__cdecl"),
            Self::Stdcall => Some("__stdcall"),
            Self::Fastcall => Some("__fastcall"),
            Self::Thiscall => Some("__thiscall"),
            Self::Vectorcall => Some("__vectorcall"),
            Self::Sysv | Self::Sysv64 | Self::Ms64 | Self::Pascal | Self::Unknown => None,
        }
    }
}

/// Best-effort language tag from symbol spelling when a signature does
/// not spell `lang=`. Plain/library C names stay `c`; mangled names map
/// to their source language.
pub fn lang_for_name(name: &str) -> SignatureLang {
    if name.starts_with("_Z") || name.starts_with('?') || name.starts_with("std::") {
        return SignatureLang::Cpp;
    }
    if name.starts_with("_go_") || name.starts_with("runtime.") || name.starts_with("go:") {
        return SignatureLang::Go;
    }
    if name.starts_with("rust_") || name.starts_with("core::") || name.starts_with("_RN") {
        return SignatureLang::Rust;
    }
    if name.starts_with("System.") || name.contains("TForm") {
        return SignatureLang::Delphi;
    }
    if name.starts_with("-[") || name.starts_with("+[") || name.starts_with("_objc_") {
        return SignatureLang::Objc;
    }
    if name.starts_with("$s") || name.starts_with("Swift.") {
        return SignatureLang::Swift;
    }
    if name.starts_with("Java_") || name.contains("Ljava/") {
        return SignatureLang::Java;
    }
    SignatureLang::C
}

#[derive(Clone, Debug)]
pub struct LibMatchSignature {
    pub name: String,
    pub module: String,
    pub pattern: Vec<PatByte>,
    /// C-like declaration, e.g. `size_t strlen(const char *s)`.
    pub prototype: Option<String>,
    /// Header the declaration was taken from, e.g. `<string.h>`.
    pub header: Option<String>,
    pub lang: SignatureLang,
    pub calling_convention: SignatureConv,
}

/// Built-in LTI-style prototype catalogue: small, hand-checked subset
/// of the declarations for common libc/CRT functions (RetDec
/// `support/types/*.json` idea, gated by `PRIORITY_LTI < PRIORITY_DEBUG`).
///
/// Declaration sources:
/// - ISO/IEC 9899:2011 (C11) §7.24.2 (`strlen`/`strcmp`/`strcpy`/`strcat`),
///   §7.24.2.1 (`memcpy`), §7.24.2.2 (`memmove`), §7.24.6.1 (`memset`),
///   §7.22.3 (`malloc`/`calloc`/`realloc`), §7.22.4.1 (`free`),
///   §7.22.4.4 (`exit`), §7.21.6.3 (`printf`), §7.21.7.9 (`puts`).
/// - `size_t` from C11 §7.19 (`<stddef.h>`).
/// - glibc `csu/libc-start.c` / `<libc-start.h>` for
///   `__libc_start_main` (System V AMD64 ABI `rdi`..`r9` order).
///
/// Top-level `restrict` qualifiers are omitted so the declarations stay
/// within the decompiler's simple parameter grammar; doing so does not
/// change the function's type. Exotic/vararg-heavy entry points and
/// `_start` (assembler-defined, rendered specially by the lifter) are
/// deliberately absent.
const BUILTIN_PROTOTYPES: &[(&str, &str, &str)] = &[
    ("strlen", "size_t strlen(const char *s)", "<string.h>"),
    (
        "strcmp",
        "int strcmp(const char *s1, const char *s2)",
        "<string.h>",
    ),
    (
        "strcpy",
        "char *strcpy(char *s1, const char *s2)",
        "<string.h>",
    ),
    (
        "strcat",
        "char *strcat(char *s1, const char *s2)",
        "<string.h>",
    ),
    (
        "memcpy",
        "void *memcpy(void *dest, const void *src, size_t n)",
        "<string.h>",
    ),
    (
        "memmove",
        "void *memmove(void *dest, const void *src, size_t n)",
        "<string.h>",
    ),
    (
        "memset",
        "void *memset(void *s, int c, size_t n)",
        "<string.h>",
    ),
    ("malloc", "void *malloc(size_t size)", "<stdlib.h>"),
    (
        "calloc",
        "void *calloc(size_t nmemb, size_t size)",
        "<stdlib.h>",
    ),
    (
        "realloc",
        "void *realloc(void *ptr, size_t size)",
        "<stdlib.h>",
    ),
    ("free", "void free(void *ptr)", "<stdlib.h>"),
    ("exit", "void exit(int status)", "<stdlib.h>"),
    ("printf", "int printf(const char *format, ...)", "<stdio.h>"),
    ("puts", "int puts(const char *s)", "<stdio.h>"),
    (
        "__libc_start_main",
        "int __libc_start_main(int (*main)(int, char **, char **), int argc, char **argv, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end)",
        "<libc-start.h>",
    ),
];

/// LTI-style name lookup, format-gated by the caller to library /
/// imported / LibMatch-identified symbols. Returns `(prototype, header)`.
pub fn builtin_prototype(name: &str) -> Option<(&'static str, &'static str)> {
    BUILTIN_PROTOTYPES
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, proto, header)| (*proto, *header))
}

pub fn parse_pattern(text: &str) -> Result<Vec<PatByte>, String> {
    fn chunk(t: &str) -> Result<PatByte, String> {
        if t == "??" || t == "?" {
            return Ok(PatByte::Wild);
        }
        let b = t.as_bytes();
        if b.len() == 2 && b[0] == b'?' {
            let lo = u8::from_str_radix(std::str::from_utf8(&b[1..]).unwrap_or("0"), 16)
                .map_err(|_| format!("bad pattern byte {t}"))?;
            return Ok(PatByte::HighWild(lo));
        }
        if b.len() == 2 && b[1] == b'?' {
            let hi = u8::from_str_radix(std::str::from_utf8(&b[..1]).unwrap_or("0"), 16)
                .map_err(|_| format!("bad pattern byte {t}"))?;
            return Ok(PatByte::LowWild(hi << 4));
        }
        let v = u8::from_str_radix(t, 16).map_err(|_| format!("bad pattern byte {t}"))?;
        Ok(PatByte::Byte(v))
    }
    let mut out = Vec::new();
    for tok in text.split_whitespace() {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        if t.len() == 2 || t == "?" {
            out.push(chunk(t)?);
            continue;
        }
        // Contiguous hex token, e.g. "FF25????????": parse in 2-char chunks.
        if t.len() % 2 != 0 {
            return Err(format!("odd hex byte {t}"));
        }
        for i in (0..t.len()).step_by(2) {
            out.push(chunk(&t[i..i + 2])?);
        }
    }
    if out.is_empty() {
        return Err("empty pattern".to_string());
    }
    Ok(out)
}

/// Split one `.siglist` line into whitespace-separated tokens, allowing
/// double-quoted values (`proto="size_t strlen(const char *s)"`).
fn split_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut started = false;
    for ch in line.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            '#' if !quoted && !started => break,
            c if c.is_whitespace() && !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if quoted {
        return Err("unterminated quote in siglist line".to_string());
    }
    if started {
        out.push(cur);
    }
    Ok(out)
}

pub fn parse_db(text: &str) -> Result<Vec<LibMatchSignature>, String> {
    let mut out = Vec::new();
    for (lineno, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks = split_tokens(line).map_err(|e| format!("siglist line {}: {e}", lineno + 1))?;
        let mut pattern: Option<String> = None;
        let mut name: Option<String> = None;
        let mut module: Option<String> = None;
        let mut prototype: Option<String> = None;
        let mut decl: Option<String> = None;
        let mut header: Option<String> = None;
        let mut lang: Option<SignatureLang> = None;
        let mut conv: Option<SignatureConv> = None;
        let mut in_pattern = false;
        for tok in toks {
            if let Some(v) = tok.strip_prefix("pattern=") {
                pattern = Some(v.to_string());
                in_pattern = true;
            } else if let Some(v) = tok.strip_prefix("name=") {
                name = Some(v.to_string());
                in_pattern = false;
            } else if let Some(v) = tok.strip_prefix("module=") {
                module = Some(v.to_string());
                in_pattern = false;
            } else if let Some(v) = tok.strip_prefix("proto=") {
                prototype = Some(v.to_string());
                in_pattern = false;
            } else if let Some(v) = tok.strip_prefix("decl=") {
                decl = Some(v.to_string());
                in_pattern = false;
            } else if let Some(v) = tok.strip_prefix("header=") {
                header = Some(v.to_string());
                in_pattern = false;
            } else if let Some(v) = tok.strip_prefix("lang=") {
                lang = Some(SignatureLang::parse(v).ok_or_else(|| {
                    format!(
                        "siglist line {}: invalid lang={v} (expected c|cpp|pascal|delphi|rust|go|objc|swift|csharp|java|unknown)",
                        lineno + 1
                    )
                })?);
                in_pattern = false;
            } else if let Some(v) = tok.strip_prefix("conv=") {
                conv = Some(SignatureConv::parse(v).ok_or_else(|| {
                    format!(
                        "siglist line {}: invalid conv={v} (expected cdecl|stdcall|fastcall|thiscall|sysv|sysv64|ms64|pascal|vectorcall|unknown)",
                        lineno + 1
                    )
                })?);
                in_pattern = false;
            } else if in_pattern {
                if let Some(p) = pattern.as_mut() {
                    p.push(' ');
                    p.push_str(&tok);
                }
            } else {
                return Err(format!(
                    "siglist line {}: unexpected token {tok}",
                    lineno + 1
                ));
            }
        }
        let (Some(p), Some(n)) = (pattern, name) else {
            return Err(format!(
                "siglist line {}: need pattern= and name=",
                lineno + 1
            ));
        };
        out.push(LibMatchSignature {
            lang: lang.unwrap_or_else(|| lang_for_name(&n)),
            calling_convention: conv.unwrap_or(SignatureConv::Unknown),
            name: n,
            module: module.unwrap_or_else(|| "unknown".to_string()),
            pattern: parse_pattern(&p).map_err(|e| format!("siglist line {}: {e}", lineno + 1))?,
            prototype: prototype.or(decl),
            header,
        });
    }
    Ok(out)
}

pub fn builtin_signatures() -> Vec<LibMatchSignature> {
    let mut sigs = parse_db(include_str!("../../signatures/flirt.siglist")).unwrap_or_default();
    for sig in &mut sigs {
        if sig.prototype.is_none() {
            if let Some((proto, _)) = builtin_prototype(&sig.name) {
                sig.prototype = Some(proto.to_string());
            }
        }
        if sig.header.is_none() {
            if let Some((_, header)) = builtin_prototype(&sig.name) {
                sig.header = Some(header.to_string());
            }
        }
        if sig.calling_convention == SignatureConv::Unknown {
            sig.calling_convention = conv_for_name(&sig.name);
        }
    }
    sigs
}

pub fn matches_at(pattern: &[PatByte], bytes: &[u8]) -> bool {
    if pattern.len() > bytes.len() {
        return false;
    }
    pattern.iter().zip(bytes).all(|(p, b)| match p {
        PatByte::Byte(v) => v == b,
        PatByte::Wild => true,
        PatByte::HighWild(lo) => (b & 0x0f) == *lo,
        PatByte::LowWild(hi) => (b & 0xf0) == *hi,
    })
}

/// Name library functions in `db`, and fill in a recovered prototype
/// when available and no debug/header prototype wins. Returns log lines.
///
/// For a `sub_*` function, a signature whose name is already carried by
/// another function is skipped so later matching aliases (for example
/// the public aliases `.sig` conversion emits after the primary name)
/// remain reachable and duplicate function names are not created. For
/// an already named function, an exact-name match wins over an earlier
/// alias; otherwise the first matching signature tags `library` as
/// before.
pub fn apply(db: &mut Database, sigs: &[LibMatchSignature]) -> Vec<String> {
    let mut msgs = Vec::new();
    if sigs.is_empty() {
        return msgs;
    }
    for idx in 0..db.functions.len() {
        let bytes: Vec<u8> = db.functions[idx]
            .instructions
            .iter()
            .flat_map(|i| i.bytes.iter().copied())
            .collect();
        let was_sub = db.functions[idx].name.starts_with("sub_");
        let current_name = db.functions[idx].name.clone();
        let mut first_match = None;
        let mut exact_match = None;
        for sig in sigs {
            if !matches_at(&sig.pattern, &bytes) {
                continue;
            }
            if was_sub {
                if db
                    .functions
                    .iter()
                    .enumerate()
                    .any(|(j, other)| j != idx && other.name == sig.name)
                {
                    continue;
                }
                first_match = Some(sig);
                break;
            }
            if sig.name == current_name {
                exact_match = Some(sig);
                break;
            }
            if first_match.is_none() {
                first_match = Some(sig);
            }
        }
        let Some(sig) = exact_match.or(first_match) else {
            continue;
        };
        let authoritative = is_authoritative_prototype(db, &db.functions[idx]);
        let conv = resolve_conv(db, &db.functions[idx], sig.calling_convention);
        let f = &mut db.functions[idx];
        let was_sub = f.name.starts_with("sub_");
        f.library = Some((sig.name.clone(), sig.module.clone()));
        let proto = sig
            .prototype
            .as_deref()
            .or_else(|| builtin_prototype(&sig.name).map(|(p, _)| p));
        let header = sig
            .header
            .as_deref()
            .or_else(|| builtin_prototype(&sig.name).map(|(_, h)| h));
        if was_sub {
            let new_name = sig.name.clone();
            let line = match proto {
                Some(p) if !authoritative => {
                    format!("[LibMatch] {:X}: {} ({})", f.addr, new_name, p)
                }
                _ => format!("[LibMatch] {:X}: {} ({})", f.addr, new_name, sig.module),
            };
            let line = match (proto, header) {
                (Some(_), Some(h)) if !authoritative => {
                    let h = if h.starts_with('<') && h.ends_with('>') {
                        h.to_string()
                    } else {
                        format!("<{h}>")
                    };
                    format!("{line} {h}")
                }
                _ => line,
            };
            msgs.push(line);
            f.name = new_name;
        }
        if was_sub && !authoritative {
            if let Some(p) = proto {
                f.prototype = p.to_string();
                db.recovered_prototypes.insert(f.addr, p.to_string());
            }
            db.recovered_signature_meta.insert(
                f.addr,
                (sig.lang.as_str().to_string(), conv.as_str().to_string()),
            );
        }
    }
    msgs
}

/// Resolve a signature's convention against the binary's context.
pub fn resolve_conv(
    db: &Database,
    f: &crate::model::Function,
    sig_conv: SignatureConv,
) -> SignatureConv {
    if sig_conv != SignatureConv::Unknown {
        return sig_conv;
    }
    let named = conv_for_name(&f.name);
    if named != SignatureConv::Unknown {
        return named;
    }
    conv_for_db(db)
}
