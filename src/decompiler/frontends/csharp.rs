//! C# frontend: own C#-style rendering over the shared IR path.
use super::join_tokens;
use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

pub fn decompile(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let lines = crate::decompilers::canonical_lines(db, func);
    csharp_style(lines)
}

fn csharp_style(lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    lines
        .into_iter()
        .map(|line| {
            let toks = tokenize(&line.text);
            let mut parts: Vec<(String, TokKind)> = Vec::new();
            let mut i = 0;
            while i < toks.len() {
                let tok = &toks[i];
                match tok.kind {
                    TokKind::Space => i += 1,
                    TokKind::Type => {
                        if tok.text == "unsigned" {
                            let mut j = i + 1;
                            while j < toks.len() && toks[j].kind == TokKind::Space {
                                j += 1;
                            }
                            let mapped = if j < toks.len() {
                                match toks[j].text.as_str() {
                                    "__int64" => Some("ulong"),
                                    "__int8" => Some("byte"),
                                    "__int16" => Some("ushort"),
                                    "int" | "__int32" => Some("uint"),
                                    "long" => Some("ulong"),
                                    "char" => Some("ushort"),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some(m) = mapped {
                                parts.push((m.to_string(), TokKind::Type));
                                i = j + 1;
                                continue;
                            }
                            parts.push(("uint".to_string(), TokKind::Type));
                        } else if matches!(
                            tok.text.as_str(),
                            "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall"
                        ) {
                            // dropped
                        } else if tok.text == "char" {
                            let mut j = i + 1;
                            while j < toks.len() && toks[j].kind == TokKind::Space {
                                j += 1;
                            }
                            if j < toks.len() && toks[j].text == "*" {
                                parts.push(("string".to_string(), TokKind::Type));
                                i = j + 1;
                                continue;
                            }
                            parts.push(("char".to_string(), TokKind::Type));
                        } else {
                            let m = match tok.text.as_str() {
                                "__int64" | "_QWORD" => "long",
                                "__int32" => "int",
                                "_DWORD" => "uint",
                                "__int16" => "short",
                                "_WORD" => "ushort",
                                "__int8" | "_BYTE" => "byte",
                                "__int128" => "decimal",
                                other => other,
                            };
                            parts.push((m.to_string(), TokKind::Type));
                        }
                        i += 1;
                    }
                    TokKind::Keyword if tok.text == "const" => i += 1,
                    TokKind::Ident | TokKind::Call | TokKind::Label => {
                        parts.push((rename_csharp(&tok.text), tok.kind));
                        i += 1;
                    }
                    TokKind::Punct if tok.text == "*" || tok.text == "&" => {
                        let prev = parts.last().map(|p| p.0.as_str());
                        let unary = matches!(
                            prev,
                            None | Some("(") | Some(",") | Some("=") | Some("return") | Some("[")
                        );
                        if !unary {
                            parts.push((tok.text.clone(), tok.kind));
                        }
                        i += 1;
                    }
                    _ => {
                        parts.push((tok.text.clone(), tok.kind));
                        i += 1;
                    }
                }
            }
            PseudoLine::new(line.indent, join_tokens(&parts), line.addr)
        })
        .collect()
}

fn rename_csharp(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('a') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("param{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix('v') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("var{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix("sub_") {
        return format!("Method{rest}");
    }
    name.to_string()
}
