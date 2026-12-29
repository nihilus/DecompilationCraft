//! Per-backend decompiler frontends. Each backend has its own file here
//! with its own rendering logic; all share the IR/SSA path in
//! `crate::decompilers` (see `hexrays::decompile`).

pub mod ada;
pub mod basic;
pub mod cobol;
pub mod cpp;
pub mod csharp;
pub mod dart;
pub mod fortran;
pub mod go;
pub mod java;
pub mod javascript;
pub mod kotlin;
pub mod objc;
pub mod pascal;
pub mod rust;
pub mod scala;
pub mod swift;
pub mod vb6;

use crate::pseudocode::TokKind;

pub(crate) fn join_tokens(parts: &[(String, TokKind)]) -> String {
    let mut out = String::new();
    let mut prev: Option<(String, TokKind)> = None;
    for (text, kind) in parts {
        let need_space = match (&prev, kind) {
            (None, _) => false,
            (Some((_, TokKind::Punct)), _) => false,
            (_, TokKind::Punct) => {
                // `a (b)` keeps a space after keywords, not after calls.
                matches!(prev.as_ref().map(|p| p.1), Some(TokKind::Keyword)) && text == "("
            }
            _ => true,
        };
        let need_space = need_space
            || matches!(
                prev.as_ref().map(|p| p.1),
                Some(TokKind::Punct) if prev.as_ref().map(|p| p.0.as_str()) == Some(",")
            );
        if need_space && !out.ends_with(' ') && !out.is_empty() {
            out.push(' ');
        }
        out.push_str(text);
        prev = Some((text.clone(), *kind));
    }
    out
}
