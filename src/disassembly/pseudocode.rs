//! Tokenizer for pseudocode lines: enough C to colour a Hex-Rays line the
//! way IDA does (keywords and types in colour, numbers, strings, comments)
//! and to make identifiers clickable.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokKind {
    Keyword,
    Type,
    Ident,
    /// Identifier immediately followed by `(`: a call or a prototype name.
    Call,
    Number,
    StringLit,
    CharLit,
    Comment,
    Label,
    Macro,
    Punct,
    Space,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub text: String,
    pub kind: TokKind,
}

impl Token {
    pub fn is_ident_like(&self) -> bool {
        matches!(self.kind, TokKind::Ident | TokKind::Call | TokKind::Label)
    }
}

const KEYWORDS: &[&str] = &[
    "if", "else", "while", "for", "do", "switch", "case", "default", "break", "continue", "return",
    "goto", "sizeof", "static", "const", "volatile", "struct", "union", "enum", "typedef",
    "extern", "inline", "restrict", "__asm", "_asm",
];

const TYPES: &[&str] = &[
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "bool",
    "_Bool",
    "signed",
    "unsigned",
    "__int8",
    "__int16",
    "__int32",
    "__int64",
    "__int128",
    "_BYTE",
    "_WORD",
    "_DWORD",
    "_QWORD",
    "_OWORD",
    "size_t",
    "ssize_t",
    "wchar_t",
    "__fastcall",
    "__cdecl",
    "__stdcall",
    "__thiscall",
    "__noreturn",
    "__int64_t",
];

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '$'
}
fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

/// Split a pseudocode line into coloured tokens. Whitespace is kept as
/// single `Space` tokens so layout stays faithful to the source line.
pub fn tokenize(line: &str) -> Vec<Token> {
    let chars: Vec<char> = line.chars().collect();
    let mut out: Vec<Token> = Vec::new();
    let mut i = 0usize;
    let push_space = |out: &mut Vec<Token>, n: usize| {
        if n > 0 {
            out.push(Token {
                text: " ".repeat(n),
                kind: TokKind::Space,
            });
        }
    };
    while i < chars.len() {
        let c = chars[i];
        if c == ' ' || c == '\t' {
            let start = i;
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            push_space(&mut out, i - start);
            continue;
        }
        // Comment to end of line.
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            let text: String = chars[i..].iter().collect();
            out.push(Token {
                text,
                kind: TokKind::Comment,
            });
            break;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            let start = i;
            i += 1;
            while i < chars.len() {
                match chars[i] {
                    '\\' => i = (i + 2).min(chars.len()),
                    ch if ch == quote => {
                        i += 1;
                        break;
                    }
                    _ => i += 1,
                }
            }
            out.push(Token {
                text: chars[start..i].iter().collect(),
                kind: if quote == '"' {
                    TokKind::StringLit
                } else {
                    TokKind::CharLit
                },
            });
            continue;
        }
        if c == '#' && out.iter().all(|t| t.kind == TokKind::Space) {
            out.push(Token {
                text: chars[i..].iter().collect(),
                kind: TokKind::Macro,
            });
            break;
        }
        if c.is_ascii_digit() || (c == '.' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit())
        {
            let start = i;
            if c == '0' && i + 1 < chars.len() && (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
                i += 2;
                while i < chars.len() && (chars[i].is_ascii_hexdigit() || chars[i] == '_') {
                    i += 1;
                }
            } else {
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
                {
                    // Stop a member access like `a.5` shape errors: digits
                    // only, plus one float point.
                    i += 1;
                }
            }
            while i < chars.len() && matches!(chars[i], 'u' | 'U' | 'l' | 'L' | 'f' | 'F') {
                i += 1;
            }
            out.push(Token {
                text: chars[start..i].iter().collect(),
                kind: TokKind::Number,
            });
            continue;
        }
        if is_ident_start(c) {
            let start = i;
            while i < chars.len() && is_ident(chars[i]) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            // Look past a single space for `(` or `:`.
            let mut j = i;
            while j < chars.len() && chars[j] == ' ' {
                j += 1;
            }
            let next = chars.get(j).copied();
            // A `goto` target is a label reference, like a `name:` definition.
            let after_goto = out
                .iter()
                .rev()
                .find(|t| t.kind != TokKind::Space)
                .is_some_and(|t| t.kind == TokKind::Keyword && t.text == "goto");
            let kind = if KEYWORDS.contains(&word.as_str()) {
                TokKind::Keyword
            } else if TYPES.contains(&word.as_str()) {
                TokKind::Type
            } else if after_goto || next == Some(':') {
                TokKind::Label
            } else if next == Some('(') {
                TokKind::Call
            } else {
                TokKind::Ident
            };
            out.push(Token { text: word, kind });
            continue;
        }
        // Punctuation, longest first.
        const OPS: [&str; 13] = [
            "<<=", ">>=", "->", "++", "--", "+=", "-=", "*=", "/=", "%=", "==", "!=", "<=",
        ];
        let rest: String = chars[i..].iter().take(3).collect();
        let mut matched = None;
        for op in OPS {
            if rest.starts_with(op) {
                matched = Some(op);
                break;
            }
        }
        if let Some(op) = matched {
            out.push(Token {
                text: op.to_string(),
                kind: TokKind::Punct,
            });
            i += op.chars().count();
        } else if rest.starts_with(">=")
            || rest.starts_with("&&")
            || rest.starts_with("||")
            || rest.starts_with("<<")
            || rest.starts_with(">>")
            || rest.starts_with("^=")
            || rest.starts_with("&=")
            || rest.starts_with("|=")
        {
            out.push(Token {
                text: chars[i..i + 2].iter().collect(),
                kind: TokKind::Punct,
            });
            i += 2;
        } else {
            out.push(Token {
                text: c.to_string(),
                kind: TokKind::Punct,
            });
            i += 1;
        }
    }
    out
}

/// A C-quoted string literal for `s` (listing comments, Ghidra style).
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The plain text of the line without its trailing `// comment`, used to
/// align comments in a column like Hex-Rays does.
pub fn code_and_comment(line: &str) -> (String, Option<String>) {
    for tok in tokenize(line) {
        if tok.kind == TokKind::Comment {
            return (line_trim_comment(line, &tok.text), Some(tok.text));
        }
    }
    (line.to_string(), None)
}

fn line_trim_comment(line: &str, comment: &str) -> String {
    match line.rfind(comment) {
        Some(at) => line[..at].trim_end().to_string(),
        None => line.to_string(),
    }
}
