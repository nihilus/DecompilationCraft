//! Library idiom recovery on canonical pseudocode lines.
//!
//! RetDec's LLVM `loop-idiom` pass and intrinsic renaming turn contiguous
//! byte/word store loops into `memset`/`memcpy`/`memmove` before BIR emission
//! (docs/RETDEC_SNOWMAN.md §2.7, §10 ranks #4 and #7); Snowman has no such
//! idioms. Our canonical text path sees the structured loops after
//! `structure_loops`, so the exchanger runs there:
//!
//! - every statement in the loop body must be a store to the same affine
//!   address, with RHS either one constant byte (or a byte-replicated
//!   constant) or a load from a second affine address, plus the induction
//!   variable's step. No calls, branches, labels, volatiles, or other
//!   writes survive.
//! - the store width is proved from `|coeff(iv) * step(iv)|` ∈ {1,2,4,8},
//!   so the stride matches the store width;
//! - the trip count is derived from the guard and the initial value, so
//!   the emitted `count` is an exact byte count;
//! - disjoint bases emit `memcpy`; identical bases with overlapping
//!   direction emit `memmove` (forward traversal with source behind
//!   destination, or backward traversal with source ahead of destination).
//!
//! `rep stos*`/`rep movs*` lifter builtins are rewritten only when a
//! GCC/Clang compiler was detected, since the direction flag is not
//! modelled. Anything uncertain leaves the loop exactly as it was.

use crate::decompilers::semantics::is_gcc_or_clang;
use crate::model::PseudoLine;
use std::collections::HashSet;

/// Split a line into (code, trailing comment).
fn split_comment(text: &str) -> (&str, &str) {
    let bytes = text.as_bytes();
    let mut in_str = false;
    let mut in_char = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str || in_char {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if (in_str && c == b'"') || (in_char && c == b'\'') {
                in_str = false;
                in_char = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => in_str = true,
            b'\'' => in_char = true,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                return (text[..i].trim_end(), text[i..].trim());
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                if let Some(end) = text[i..].find("*/") {
                    return (text[..i].trim_end(), text[i..i + 2 + end].trim());
                }
                return (text[..i].trim_end(), text[i..].trim());
            }
            _ => {}
        }
        i += 1;
    }
    (text.trim_end(), "")
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LinExpr {
    terms: Vec<(i64, String)>,
    const_off: i64,
}

impl LinExpr {
    fn add_term(&mut self, coeff: i64, name: &str) {
        if coeff == 0 {
            return;
        }
        if let Some(entry) = self.terms.iter_mut().find(|(_, n)| n == name) {
            entry.0 += coeff;
            if entry.0 == 0 {
                self.terms.retain(|(_, n)| n != name);
            }
        } else {
            self.terms.push((coeff, name.to_string()));
        }
        self.terms.sort_by(|a, b| a.1.cmp(&b.1));
    }

    fn scale(&mut self, factor: i64) {
        self.const_off *= factor;
        for (c, _) in &mut self.terms {
            *c *= factor;
        }
    }

    fn render(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        for (coeff, name) in &self.terms {
            parts.push(match coeff {
                1 => name.clone(),
                -1 => format!("-{name}"),
                _ => format!("({coeff} * {name})"),
            });
        }
        if self.const_off != 0 || parts.is_empty() {
            parts.push(format!("{}", self.const_off));
        }
        let mut out = String::new();
        for (i, part) in parts.iter().enumerate() {
            if i == 0 {
                out.push_str(part);
            } else if let Some(rest) = part.strip_prefix('-') {
                out.push_str(&format!(" - {rest}"));
            } else {
                out.push_str(&format!(" + {part}"));
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(i64),
    Plus,
    Minus,
    Star,
    Shl,
    LParen,
    RParen,
    Other(char),
}

fn tokenize(s: &str) -> Option<Vec<Tok>> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'_' | b'$')
                    || (bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'>')))
            {
                i += 1;
            }
            out.push(Tok::Ident(s[start..i].to_string()));
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            let lit = &s[start..i];
            let val = if let Some(hex) = lit.strip_prefix("0x").or_else(|| lit.strip_prefix("0X")) {
                i64::from_str_radix(hex, 16).ok()
            } else {
                lit.parse::<i64>().ok()
            }?;
            out.push(Tok::Int(val));
            continue;
        }
        match c {
            b'+' => out.push(Tok::Plus),
            b'-' => out.push(Tok::Minus),
            b'*' => out.push(Tok::Star),
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                out.push(Tok::Shl);
                i += 1;
            }
            b'(' => out.push(Tok::LParen),
            b')' => out.push(Tok::RParen),
            _ => out.push(Tok::Other(c as char)),
        }
        i += 1;
    }
    Some(out)
}

struct ExprParser<'a> {
    toks: &'a [Tok],
    pos: usize,
}

impl ExprParser<'_> {
    fn expr(&mut self) -> Option<LinExpr> {
        let mut acc = self.term()?;
        loop {
            let sign = match self.toks.get(self.pos) {
                Some(Tok::Plus) => 1,
                Some(Tok::Minus) => -1,
                _ => return Some(acc),
            };
            self.pos += 1;
            let rhs = self.term()?;
            acc.const_off += sign * rhs.const_off;
            for (coeff, name) in rhs.terms {
                acc.add_term(sign * coeff, &name);
            }
        }
    }

    fn term(&mut self) -> Option<LinExpr> {
        let mut base = self.factor()?;
        match self.toks.get(self.pos) {
            Some(Tok::Star) => {
                self.pos += 1;
                let Tok::Int(k) = self.toks.get(self.pos)? else {
                    return None;
                };
                self.pos += 1;
                base.scale(*k);
                Some(base)
            }
            Some(Tok::Shl) => {
                self.pos += 1;
                let Tok::Int(k) = self.toks.get(self.pos)? else {
                    return None;
                };
                if !(0..=62).contains(k) {
                    return None;
                }
                self.pos += 1;
                base.scale(1i64 << k);
                Some(base)
            }
            _ => Some(base),
        }
    }

    fn factor(&mut self) -> Option<LinExpr> {
        match self.toks.get(self.pos)? {
            Tok::Int(v) => {
                let v = *v;
                self.pos += 1;
                Some(LinExpr {
                    terms: Vec::new(),
                    const_off: v,
                })
            }
            Tok::Ident(name) => {
                let name = name.clone();
                self.pos += 1;
                Some(LinExpr {
                    terms: vec![(1, name)],
                    const_off: 0,
                })
            }
            Tok::LParen => {
                self.pos += 1;
                let inner = self.expr()?;
                if self.toks.get(self.pos) != Some(&Tok::RParen) {
                    return None;
                }
                self.pos += 1;
                Some(inner)
            }
            _ => None,
        }
    }
}

fn parse_lin(s: &str) -> Option<LinExpr> {
    let toks = tokenize(s)?;
    if toks.is_empty() {
        return None;
    }
    let mut p = ExprParser {
        toks: &toks,
        pos: 0,
    };
    let out = p.expr()?;
    (p.pos == toks.len()).then_some(out)
}

/// Parse a memory operand: `*(...)`, `*p`, or `base[index]`.
fn parse_addr(s: &str) -> Option<LinExpr> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('*') {
        let rest = rest.trim();
        if let Some(inner) = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            return parse_lin(inner);
        }
        return parse_lin(rest);
    }
    if let Some(bracket) = s.find('[') {
        if s.ends_with(']') {
            let mut out = parse_lin(s[..bracket].trim())?;
            let idx = parse_lin(s[bracket + 1..s.len() - 1].trim())?;
            out.const_off += idx.const_off;
            for (coeff, name) in idx.terms {
                out.add_term(coeff, &name);
            }
            return Some(out);
        }
    }
    None
}

fn matching_paren(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, c) in s[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + i);
                }
            }
            _ => {}
        }
    }
    None
}

const CAST_WORDS: &[&str] = &[
    "unsigned", "signed", "char", "short", "int", "long", "void", "const", "__int8", "__int16",
    "__int32", "__int64", "_BYTE", "_WORD", "_DWORD", "_QWORD", "size_t", "*",
];

fn strip_casts(mut s: &str) -> &str {
    loop {
        s = s.trim();
        if !s.starts_with('(') {
            return s;
        }
        let Some(close) = matching_paren(s, 0) else {
            return s;
        };
        let inner = s[1..close].trim();
        if !inner.is_empty() && inner.split_whitespace().all(|w| CAST_WORDS.contains(&w)) {
            s = s[close + 1..].trim();
        } else {
            return s;
        }
    }
}

fn is_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$')
}

fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn split_assign(code: &str) -> Option<(&str, &str)> {
    let s = split_comment(code).0.trim().trim_end_matches(';').trim();
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = i.checked_sub(1).and_then(|j| b.get(j)).copied();
                if b.get(i + 1) != Some(&b'=')
                    && !matches!(
                        prev,
                        Some(
                            b'=' | b'!'
                                | b'<'
                                | b'>'
                                | b'+'
                                | b'-'
                                | b'*'
                                | b'/'
                                | b'%'
                                | b'&'
                                | b'|'
                                | b'^'
                        )
                    )
                {
                    let raw_lhs = s[..i].trim();
                    let lhs = if matches!(prev, Some(b'+' | b'-')) {
                        raw_lhs[..raw_lhs.len() - 1].trim()
                    } else {
                        raw_lhs
                    };
                    return Some((lhs, s[i + 1..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn scalar_assign(code: &str) -> Option<(String, String)> {
    let (lhs, rhs) = split_assign(code)?;
    is_ident(lhs).then(|| (lhs.to_string(), rhs.to_string()))
}

/// `(lhs, "+=" / "-=" with rhs)` for compound add/sub assignments.
fn split_compound_assign(code: &str) -> Option<(&str, &str)> {
    let s = split_comment(code).0.trim().trim_end_matches(';').trim();
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth == 0 && b[i - 1] != b'=' && matches!(b[i - 1], b'+' | b'-') => {
                return Some((s[..i - 1].trim(), s[i - 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_binop<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let b = s.as_bytes();
    let ob = op.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i + ob.len() <= b.len() {
        if depth == 0 && &b[i..i + ob.len()] == ob {
            let before = i.checked_sub(1).and_then(|j| b.get(j)).copied();
            let after = b.get(i + ob.len()).copied();
            let okay = match op {
                "+" | "-" => {
                    !matches!(
                        before,
                        Some(b'+' | b'-' | b'*' | b'/' | b'%' | b'<' | b'>' | b'=' | b'!')
                    ) && !matches!(after, Some(b'+' | b'-' | b'='))
                }
                _ => true,
            };
            if okay {
                return Some((s[..i].trim(), s[i + ob.len()..].trim()));
            }
        }
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

fn format_step(lhs: &str, delta: i64) -> String {
    if delta < 0 {
        format!("{lhs} -= {}", -delta)
    } else {
        format!("{lhs} += {delta}")
    }
}

/// `(var, canonical_text_without_semicolon, delta)` for a loop step/update.
pub(crate) fn parse_step_update(code: &str) -> Option<(String, String, i64)> {
    let s = split_comment(code).0.trim().trim_end_matches(';').trim();
    if let Some(rest) = s.strip_suffix("++") {
        let name = rest.trim();
        if is_ident(name) {
            return Some((name.to_string(), s.to_string(), 1));
        }
    }
    if let Some(rest) = s.strip_suffix("--") {
        let name = rest.trim();
        if is_ident(name) {
            return Some((name.to_string(), s.to_string(), -1));
        }
    }
    if let Some(rest) = s.strip_prefix("++") {
        if is_ident(rest.trim()) {
            return Some((rest.trim().to_string(), s.to_string(), 1));
        }
    }
    if let Some(rest) = s.strip_prefix("--") {
        if is_ident(rest.trim()) {
            return Some((rest.trim().to_string(), s.to_string(), -1));
        }
    }
    let (lhs, rhs) = match split_compound_assign(s) {
        Some((lhs, rhs)) => {
            if !is_ident(lhs) {
                return None;
            }
            let (sign, rest) = if let Some(rest) = rhs.strip_prefix("+=") {
                (1, rest)
            } else {
                (-1, rhs.strip_prefix("-=")?)
            };
            let delta = sign * parse_int(strip_casts(rest))?;
            return Some((lhs.to_string(), format_step(lhs, delta), delta));
        }
        None => split_assign(s)?,
    };
    if !is_ident(lhs) {
        return None;
    }
    let rhs = rhs.trim();
    if let Some((a, b)) = split_top_level_binop(rhs, "+") {
        let (var, val) = if a.trim() == lhs {
            (a.trim(), b.trim())
        } else if b.trim() == lhs {
            (b.trim(), a.trim())
        } else {
            return None;
        };
        let delta = parse_int(strip_casts(val))?;
        return Some((var.to_string(), format_step(lhs, delta), delta));
    }
    if let Some((a, b)) = split_top_level_binop(rhs, "-") {
        if a.trim() == lhs {
            let delta = -parse_int(strip_casts(b))?;
            return Some((lhs.to_string(), format_step(lhs, delta), delta));
        }
    }
    None
}

fn split_top_level_semis(s: &str) -> Option<Vec<String>> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, c) in b.iter().enumerate() {
        match c {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b';' if depth == 0 => {
                parts.push(s[start..i].trim().to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(s[start..].trim().to_string());
    (parts.len() == 3).then_some(parts)
}

fn has_keyword(text: &str, words: &[&str]) -> bool {
    tokenize(text)
        .unwrap_or_default()
        .iter()
        .any(|t| matches!(t, Tok::Ident(s) if words.contains(&s.as_str())))
}

fn has_call_like(text: &str) -> bool {
    let toks = tokenize(text).unwrap_or_default();
    toks.windows(2).any(|w| {
        matches!((&w[0], &w[1]), (Tok::Ident(name), Tok::LParen) if !CAST_WORDS.contains(&name.as_str()) && name != "if" && name != "while" && name != "for" && name != "switch" && name != "sizeof" && name != "return")
    })
}

fn is_significant(text: &str) -> bool {
    let t = text.trim();
    !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*")
}

fn is_decl(text: &str) -> bool {
    let code = split_comment(text).0.trim();
    code.ends_with(';')
        && !code.contains('=')
        && !code.contains('(')
        && !code.contains('[')
        && !code.contains('*')
        && code.split_whitespace().count() >= 2
}

fn prev_significant(lines: &[PseudoLine], idx: usize) -> Option<usize> {
    (0..idx)
        .rev()
        .find(|&k| is_significant(lines[k].text.trim()))
}

fn matching_close(lines: &[PseudoLine], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for i in open..lines.len() {
        let code = split_comment(lines[i].text.trim()).0;
        for c in code.chars() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 && i > open {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn header_between(line: &str, prefix: &str) -> Option<String> {
    let code = split_comment(line).0.trim();
    let rest = code.strip_prefix(prefix)?.trim_start().strip_prefix('(')?;
    let end = rest.find(')')?;
    Some(rest[..end].trim().to_string())
}

fn prev_init(lines: &[PseudoLine], header_idx: usize) -> Option<(usize, String, String)> {
    let idx = prev_significant(lines, header_idx)?;
    let (code, _) = split_comment(lines[idx].text.trim());
    let (var, rhs) = scalar_assign(code)?;
    if has_call_like(&rhs) || rhs.contains(&var) {
        return None;
    }
    Some((idx, var, rhs))
}

fn body_step(
    lines: &[PseudoLine],
    body_start: usize,
    body_end: usize,
) -> Option<(usize, String, String, i64)> {
    for idx in (body_start..body_end).rev() {
        if !is_significant(lines[idx].text.trim()) {
            continue;
        }
        let code = split_comment(lines[idx].text.trim()).0;
        if let Some((var, text, delta)) = parse_step_update(code) {
            if delta != 0 && !has_call_like(&text) {
                return Some((idx, var, text, delta));
            }
        }
        return None;
    }
    None
}

struct LoopSpec {
    header_idx: usize,
    close_idx: usize,
    body_start: usize,
    body_end: usize,
    init: Option<(String, String)>,
    init_line: Option<usize>,
    cond: String,
    step: Option<(String, String, i64)>,
    step_line: Option<usize>,
}

fn parse_loop_spec(lines: &[PseudoLine], header_idx: usize) -> Option<LoopSpec> {
    let header = split_comment(lines[header_idx].text.trim())
        .0
        .trim()
        .to_string();
    let body_start = header_idx + 1;
    let close_idx = matching_close(lines, header_idx)?;
    let mut is_do = false;
    let mut for_step: Option<(String, String, i64)> = None;
    let (init, init_line, cond) = if let Some(inner) = header_between(&header, "for") {
        if !header.ends_with('{') {
            return None;
        }
        let parts = split_top_level_semis(&inner)?;
        let init = if parts[0].is_empty() {
            None
        } else {
            Some(scalar_assign(&parts[0])?)
        };
        let cond = if parts[1].is_empty() {
            "1".to_string()
        } else {
            parts[1].clone()
        };
        if !parts[2].is_empty() {
            let (var, text, delta) = parse_step_update(&parts[2])?;
            if delta == 0 {
                return None;
            }
            for_step = Some((var, text, delta));
        }
        (init, None, cond)
    } else if let Some(cond) = header_between(&header, "while") {
        if !header.ends_with('{') {
            return None;
        }
        let (idx, var, rhs) = prev_init(lines, header_idx)?;
        (Some((var, rhs)), Some(idx), cond)
    } else if header == "do {" {
        is_do = true;
        let (idx, var, rhs) = prev_init(lines, header_idx)?;
        (Some((var, rhs)), Some(idx), String::new())
    } else {
        return None;
    };
    let cond = if is_do {
        let closer = split_comment(lines[close_idx].text.trim())
            .0
            .trim()
            .to_string();
        let cond = header_between(&closer, "} while")?;
        if !closer.ends_with(';') {
            return None;
        }
        cond
    } else {
        cond
    };
    let (step_line, var, text, delta) = match body_step(lines, body_start, close_idx) {
        Some(s) => s,
        None => {
            let (var, text, delta) = match for_step {
                Some(s) => s,
                None => {
                    return Some(LoopSpec {
                        header_idx,
                        close_idx,
                        body_start,
                        body_end: close_idx,
                        init,
                        init_line,
                        cond,
                        step: None,
                        step_line: None,
                    });
                }
            };
            return Some(LoopSpec {
                header_idx,
                close_idx,
                body_start,
                body_end: close_idx,
                init,
                init_line,
                cond,
                step: Some((var, text, delta)),
                step_line: None,
            });
        }
    };
    Some(LoopSpec {
        header_idx,
        close_idx,
        body_start,
        body_end: close_idx,
        init,
        init_line,
        cond,
        step: Some((var, text, delta)),
        step_line: Some(step_line),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FillValue {
    Byte(u8),
    ByteExpr(String),
}

fn replicated_byte(v: i64, width: i64) -> Option<u8> {
    let mask = if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * width)) - 1
    };
    let bits = (v as u64) & mask;
    let byte = (bits & 0xff) as u8;
    let mut replicated = 0u64;
    for k in 0..width {
        replicated |= (byte as u64) << (8 * k);
    }
    (bits == replicated).then_some(byte)
}

fn parse_fill(rhs: &str, width: i64) -> Option<FillValue> {
    let s = strip_casts(split_comment(rhs).0);
    if width == 1 {
        if is_ident(s) && !has_call_like(s) {
            return Some(FillValue::ByteExpr(s.to_string()));
        }
        let v = parse_int(s)?;
        if (-128..=255).contains(&v) {
            return Some(FillValue::Byte(v as u8));
        }
        return None;
    }
    Some(FillValue::Byte(replicated_byte(parse_int(s)?, width)?))
}

fn render_fill(fill: &FillValue) -> String {
    match fill {
        FillValue::Byte(b) => format!("0x{b:02X}"),
        FillValue::ByteExpr(s) => s.clone(),
    }
}

#[derive(Clone, Debug)]
struct AddrForm {
    base: Vec<(i64, String)>,
    const_off: i64,
    coeff: i64,
    init_addr: String,
}

fn split_addr_form(addr: &LinExpr, iv: &str, init_expr: &str) -> Option<(i64, AddrForm)> {
    let mut coeff = 0i64;
    let mut base = Vec::new();
    for (c, name) in &addr.terms {
        if name == iv {
            coeff += *c;
        } else {
            base.push((*c, name.clone()));
        }
    }
    if coeff == 0 {
        return None;
    }
    let init_lin = LinExpr {
        terms: base.clone(),
        const_off: addr.const_off,
    };
    let base_str = init_lin.render();
    let init_addr = if parse_int(init_expr) == Some(0) {
        base_str
    } else if base_str == "0" && coeff == 1 && !has_call_like(init_expr) {
        init_expr.to_string()
    } else if base_str == "0" && !has_call_like(init_expr) && !init_expr.contains(iv) {
        format!("({coeff} * {init_expr})")
    } else if coeff == 1 && !has_call_like(init_expr) {
        format!("({base_str} + {init_expr})")
    } else if !has_call_like(init_expr) && !init_expr.contains(iv) {
        format!("({base_str} + ({coeff} * {init_expr}))")
    } else {
        return None;
    };
    Some((
        coeff,
        AddrForm {
            base,
            const_off: addr.const_off,
            coeff,
            init_addr,
        },
    ))
}

fn split_cmp(cond: &str) -> Option<(&str, &str, &str)> {
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if let Some((lhs, rhs)) = split_top_level_binop(cond, op) {
            return Some((lhs.trim(), op, rhs.trim()));
        }
    }
    None
}

fn strip_parens(mut s: &str) -> &str {
    loop {
        s = s.trim();
        if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            s = inner;
        } else {
            return s;
        }
    }
}

fn sub_expr(a: &str, b: &str) -> String {
    let a = a.trim();
    let b = b.trim();
    if b == "0" {
        return a.to_string();
    }
    if a == b {
        return "0".to_string();
    }
    if a == "0" {
        return format!("(-{b})");
    }
    format!("({a} - {b})")
}

fn mul_expr(expr: &str, w: i64) -> String {
    if w == 1 {
        return expr.to_string();
    }
    let e = expr.trim();
    if e == "1" {
        return format!("{w}");
    }
    if let Some(inner) = e.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        if split_top_level_binop(inner, "+").is_some()
            || split_top_level_binop(inner, "-").is_some()
        {
            return format!("({inner} * {w})");
        }
    }
    format!("({e} * {w})")
}

/// Derive `(byte_count_expr, address_direction)` from the guard, init,
/// index step and bytes-per-index. Only exact integral trip counts pass.
fn derive_count(
    cond: &str,
    init: &str,
    iv: &str,
    delta: i64,
    coeff: i64,
    width: i64,
) -> Option<(String, i64)> {
    let bump = delta * coeff;
    if bump.abs() != width || has_call_like(cond) || !is_ident(iv) {
        return None;
    }
    let direction = bump.signum();
    let (lhs, op, rhs) = split_cmp(cond)?;
    let (bound, cmp) = if strip_parens(lhs) == iv {
        (rhs, op)
    } else if strip_parens(rhs) == iv {
        (
            lhs,
            match op {
                "<" => ">",
                "<=" => ">=",
                ">" => "<",
                ">=" => "<=",
                other => other,
            },
        )
    } else {
        return None;
    };
    if bound.contains(iv)
        || cond.contains("&&")
        || cond.contains("||")
        || cond.contains("++")
        || cond.contains("--")
        || has_call_like(bound)
    {
        return None;
    }
    let forward = direction > 0;
    let iterations = match cmp {
        "<" if forward => sub_expr(bound, init),
        "<=" if forward => {
            let plus = if let Some(k) = parse_int(bound) {
                format!("{}", k + 1)
            } else {
                format!("({bound} + 1)")
            };
            sub_expr(&plus, init)
        }
        ">" if !forward => sub_expr(init, bound),
        ">=" if !forward => {
            let plus = if let Some(k) = parse_int(init) {
                format!("{}", k + 1)
            } else {
                format!("({init} + 1)")
            };
            sub_expr(&plus, bound)
        }
        "!=" if forward => sub_expr(bound, init),
        _ => return None,
    };
    // delta == 1: index variable, byte count = iterations * width.
    // |delta| == width, |coeff| == 1: pointer bump, iterations * width
    // is exactly the pointer difference `(bound - init)`.
    let count = if delta.abs() == 1 {
        mul_expr(&iterations, width)
    } else if delta.abs() == width && coeff.abs() == 1 {
        iterations
    } else {
        return None;
    };
    Some((count, direction))
}

fn ident_tokens(text: &str) -> HashSet<String> {
    tokenize(text)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|t| match t {
            Tok::Ident(s) => Some(s),
            _ => None,
        })
        .collect()
}

/// Does `code` write any identifier in `names`?
fn writes_any(code: &str, names: &HashSet<String>) -> bool {
    let Some((lhs, _)) = split_assign(code) else {
        return false;
    };
    if names.contains(lhs.trim()) {
        return true;
    }
    for name in names {
        let nb = name.as_bytes();
        let bytes = code.as_bytes();
        for i in 0..bytes.len().saturating_sub(nb.len()) {
            if &bytes[i..i + nb.len()] == nb {
                let before = i.checked_sub(1).and_then(|j| bytes.get(j)).copied();
                let after = bytes.get(i + nb.len()).copied();
                let after2 = bytes.get(i + nb.len() + 1).copied();
                if after == Some(b'+') && after2 == Some(b'+') {
                    return true;
                }
                if after == Some(b'-') && after2 == Some(b'-') {
                    return true;
                }
                if before == Some(b'+') && after == Some(b'+') {
                    return true;
                }
                if before == Some(b'-') && after == Some(b'-') {
                    return true;
                }
                if matches!(after, Some(b'+' | b'-' | b'*' | b'/' | b'&' | b'|' | b'^'))
                    && after2 == Some(b'=')
                {
                    return true;
                }
            }
        }
    }
    false
}

enum Idiom {
    Memset {
        dest: String,
        fill: String,
        count: String,
    },
    Memcpy {
        dest: String,
        src: String,
        count: String,
        move_semantics: bool,
    },
}

fn analyze_loop(lines: &[PseudoLine], spec: &LoopSpec) -> Option<(Idiom, String)> {
    let (iv, _, delta) = spec.step.clone()?;
    let (init_var, init_expr) = spec.init.clone()?;
    if init_var != iv || delta == 0 {
        return None;
    }
    let mut forbidden = ident_tokens(&init_expr);
    forbidden.extend(ident_tokens(&spec.cond));
    forbidden.remove(&iv);
    for idx in spec.body_start..spec.body_end {
        if Some(idx) == spec.step_line {
            continue;
        }
        let code = split_comment(lines[idx].text.trim()).0;
        if !is_significant(&code) || is_decl(&code) {
            continue;
        }
        if has_call_like(&code)
            || has_keyword(
                &code,
                &[
                    "volatile", "goto", "return", "break", "continue", "if", "while", "for",
                    "switch", "asm", "__asm",
                ],
            )
            || writes_any(&code, &forbidden)
        {
            return None;
        }
    }

    let mut comment = split_comment(lines[spec.header_idx].text.trim())
        .1
        .to_string();
    let mut dst_coeff: Option<i64> = None;
    let mut dst_base: Option<AddrForm> = None;
    let mut fills: Vec<FillValue> = Vec::new();
    let mut srcs: Vec<AddrForm> = Vec::new();
    let mut width: Option<i64> = None;
    let mut body_lines = 0usize;

    for idx in spec.body_start..spec.body_end {
        if Some(idx) == spec.step_line {
            continue;
        }
        let raw = lines[idx].text.trim();
        let (code, trailing) = split_comment(raw);
        if !is_significant(code) || is_decl(code) {
            if comment.is_empty() && trailing.starts_with("//") {
                comment = trailing.to_string();
            }
            continue;
        }
        body_lines += 1;
        if comment.is_empty() && trailing.starts_with("//") {
            comment = trailing.to_string();
        }
        let (lhs, rhs) = split_assign(code)?;
        let addr = parse_addr(lhs)?;
        let (k, form) = split_addr_form(&addr, &iv, &init_expr)?;
        let w = match width {
            None => {
                let w = k * delta;
                if !matches!(w.abs(), 1 | 2 | 4 | 8) {
                    return None;
                }
                width = Some(w);
                w
            }
            Some(w) => {
                if k * delta != w {
                    return None;
                }
                w
            }
        };
        if dst_coeff.is_some_and(|prev| prev != k) {
            return None;
        }
        dst_coeff = Some(k);
        match &dst_base {
            None => dst_base = Some(form),
            Some(prev) => {
                if prev.base != form.base || prev.const_off != form.const_off {
                    return None;
                }
            }
        }
        if let Some(fill) = parse_fill(rhs, w.abs()) {
            fills.push(fill);
        } else if let Some(load) = parse_load(rhs) {
            let (sk, sform) = split_addr_form(&load, &iv, &init_expr)?;
            if sk != k {
                return None;
            }
            srcs.push(sform);
        } else {
            return None;
        }
    }
    if body_lines == 0 || (!fills.is_empty() && !srcs.is_empty()) {
        return None;
    }
    let w = width?;
    let k = dst_coeff?;
    let dst_form = dst_base?;
    let dest = dst_form.init_addr.clone();
    let (count, direction) = derive_count(&spec.cond, &init_expr, &iv, delta, k, w)?;

    if !fills.is_empty() {
        let first = &fills[0];
        if !fills.iter().all(|f| f == first) {
            return None;
        }
        return Some((
            Idiom::Memset {
                dest,
                fill: render_fill(first),
                count,
            },
            comment,
        ));
    }
    let first = srcs.first()?;
    if !srcs
        .iter()
        .all(|s| s.base == first.base && s.const_off == first.const_off)
    {
        return None;
    }
    let src = first.init_addr.clone();
    if src == dest {
        return None;
    }
    let move_semantics = first.base == dst_form.base
        && ((direction > 0 && first.const_off < dst_form.const_off)
            || (direction < 0 && first.const_off > dst_form.const_off));
    Some((
        Idiom::Memcpy {
            dest,
            src,
            count,
            move_semantics,
        },
        comment,
    ))
}

fn parse_load(rhs: &str) -> Option<LinExpr> {
    parse_addr(strip_casts(rhs))
}

fn render_idiom(idiom: &Idiom) -> String {
    match idiom {
        Idiom::Memset { dest, fill, count } => format!("memset({dest}, {fill}, {count});"),
        Idiom::Memcpy {
            dest,
            src,
            count,
            move_semantics,
        } => {
            let name = if *move_semantics { "memmove" } else { "memcpy" };
            format!("{name}({dest}, {src}, {count});")
        }
    }
}

/// Rewrite `__rep_stos{b,w,d,q}` / `__rep_movs{b,w,d,q}` lifter builtins
/// into `memset` / `memcpy`. Only GCC/Clang output: the direction flag is
/// not modelled by the lifter.
fn rewrite_rep_builtins(lines: &mut [PseudoLine]) {
    for line in lines.iter_mut() {
        let (code, comment) = split_comment(line.text.trim());
        let Some((kind, suffix_and_args)) = code
            .strip_prefix("__rep_stos")
            .map(|r| ("memset", r))
            .or_else(|| code.strip_prefix("__rep_movs").map(|r| ("memcpy", r)))
        else {
            continue;
        };
        let size = match suffix_and_args.chars().next() {
            Some('b') => 1,
            Some('w') => 2,
            Some('d') => 4,
            Some('q') => 8,
            _ => continue,
        };
        let after = &suffix_and_args[1..];
        let Some(rest) = after.strip_prefix('(') else {
            continue;
        };
        let Some(close) = rest.find(')') else {
            continue;
        };
        let args: Vec<&str> = rest[..close].split(',').map(|s| s.trim()).collect();
        if args.len() != 3 {
            continue;
        }
        let (dest, second, cnt) = (args[0], args[1], args[2]);
        let suffix = if comment.is_empty() {
            String::new()
        } else {
            format!(" {comment}")
        };
        if kind == "memset" {
            let fill = if size == 1 {
                second.to_string()
            } else {
                let Some(v) = parse_int(second) else {
                    continue;
                };
                let Some(byte) = replicated_byte(v, size) else {
                    continue;
                };
                render_fill(&FillValue::Byte(byte))
            };
            line.text = format!("memset({dest}, {fill}, {});{suffix}", mul_expr(cnt, size));
        } else {
            line.text = format!("memcpy({dest}, {second}, {});{suffix}", mul_expr(cnt, size));
        }
    }
}

fn goto_target_of(line: &str) -> Option<&str> {
    let t = line.trim();
    if let Some(rest) = t.strip_prefix("goto ") {
        return Some(rest.trim_end_matches(';').trim());
    }
    if let Some(rest) = t.strip_prefix("if ") {
        if let Some(pos) = rest.find("goto ") {
            return Some(rest[pos + 5..].trim().trim_end_matches(';').trim());
        }
    }
    None
}

fn find_first_idiom(lines: &[PseudoLine]) -> Option<(usize, usize, String)> {
    for header_idx in 0..lines.len() {
        let Some(spec) = parse_loop_spec(lines, header_idx) else {
            continue;
        };
        let Some((idiom, comment)) = analyze_loop(lines, &spec) else {
            continue;
        };
        let start = spec.init_line.unwrap_or(header_idx);
        // No label inside the removed span may be targeted from outside.
        let span_labels: HashSet<&str> = lines[start..=spec.close_idx]
            .iter()
            .filter_map(|l| l.text.trim().strip_suffix(':'))
            .collect();
        let mut safe = true;
        for (i, line) in lines.iter().enumerate() {
            if (start..=spec.close_idx).contains(&i) {
                continue;
            }
            if let Some(t) = goto_target_of(&line.text) {
                if span_labels.contains(t) {
                    safe = false;
                    break;
                }
            }
        }
        if !safe {
            continue;
        }
        let mut text = render_idiom(&idiom);
        if !comment.is_empty() {
            text.push(' ');
            text.push_str(comment.trim_start());
        }
        return Some((start, spec.close_idx, text));
    }
    None
}

/// Recover library idioms from canonical pseudocode, in place.
/// `compiler` gates the `rep` builtins; store-loop recognition is structural.
pub fn recover_memory_idioms(lines: &mut Vec<PseudoLine>, compiler: Option<&str>) {
    if is_gcc_or_clang(compiler) {
        rewrite_rep_builtins(lines);
    }
    while let Some((start, close, text)) = find_first_idiom(lines) {
        let addr = lines[start].addr;
        let indent = lines[start].indent;
        let mut out = Vec::with_capacity(lines.len());
        out.extend(lines[..start].iter().cloned());
        out.push(PseudoLine::new(indent, text, addr));
        out.extend(lines[close + 1..].iter().cloned());
        *lines = out;
    }
}
