//! Best-effort CIL-to-C# decompiler.
//! Performs a simple stack-to-locals simulation over CIL instructions.
//!
//! Status: RESEARCH (best-effort, see docs/ARCHITECTURE.md)

use crate::formats::dotnet::{
    EH_CLAUSES_SECTION, EhClause, GENERIC_TOKENS_SECTION, LOCAL_TYPES_SECTION,
    eh_clauses_for_section, generic_name_for_token, local_types_for_section,
};
use crate::model::{Database, Function, Instruction, PseudoLine};

#[derive(Clone, Debug)]
enum Val {
    Imm(String),
    Expr(String),
}

impl Val {
    fn text(&self) -> &str {
        match self {
            Val::Imm(s) | Val::Expr(s) => s,
        }
    }
    fn is_simple(&self) -> bool {
        matches!(self, Val::Imm(_))
    }
}

fn push(stack: &mut Vec<Val>, v: Val) {
    if stack.len() < 256 {
        stack.push(v);
    }
}

fn pop(stack: &mut Vec<Val>) -> Val {
    stack
        .pop()
        .unwrap_or_else(|| Val::Expr("/*stack*/".to_string()))
}

fn binary(stack: &mut Vec<Val>, op: &str) {
    let b = pop(stack);
    let a = pop(stack);
    push(
        stack,
        Val::Expr(format!("({} {op} {})", a.text(), b.text())),
    );
}

fn unary(stack: &mut Vec<Val>, op: &str) {
    let a = pop(stack);
    push(stack, Val::Expr(format!("{op}({})", a.text())));
}

fn arg_name(n: u32) -> String {
    format!("arg_{n}")
}
fn local_name(n: u32) -> String {
    format!("V_{n}")
}

fn parse_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_i32(s: &str) -> Option<i32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i32::from_str_radix(h, 16).ok().map(|v| -v)
    } else if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok().map(|v| v as i32)
    } else {
        s.parse::<i32>().ok()
    }
}
fn parse_i64(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(h, 16).ok().map(|v| -v)
    } else if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok().map(|v| v as i64)
    } else {
        s.parse::<i64>().ok()
    }
}

fn fmt_token(operands: &str) -> String {
    let s = operands.trim();
    if s.is_empty() {
        return "/*token*/".to_string();
    }
    s.to_string()
}

fn clean_name(s: &str) -> String {
    // token resolver may produce "Namespace.Type::Method" - make C#-ish
    s.replace("::", ".")
}

/// Rendered name for a raw token operand stored in the `#GEN` debug
/// section the .NET loader stored in the database (the same channel
/// as the `#US` heap above). The loader stores MethodSpec (`0x2B`)
/// and TypeSpec (`0x1B`) instantiations; TypeRef (`0x01`), TypeDef
/// (`0x02`), FieldDef (`0x04`) and MemberRef (`0x0A`) records are
/// honoured too, so `ldobj`/`ldfld`-family operands a loader left
/// as raw tokens resolve through the same channel. Tokens and
/// sections the loader did not resolve yield `None`, and the
/// operand keeps its existing rendering.
fn gen_section_name(db: &Database, op: &str) -> Option<String> {
    let tok = parse_u32(op.trim())?;
    if !matches!(tok >> 24, 0x01 | 0x02 | 0x04 | 0x0A | 0x1B | 0x2B) {
        return None;
    }
    let (_, section) = db
        .debug_sections
        .iter()
        .find(|(n, _)| n == GENERIC_TOKENS_SECTION)?;
    generic_name_for_token(section, tok).map(|name| clean_name(&name))
}

/// Operand text for a token instruction: the generic instantiation
/// when the operand is a raw token the loader resolved, otherwise the
/// operand as before (a pre-resolved name passes through `clean_name`,
/// generic `<...>` arguments included).
fn operand_name(db: &Database, op: &str) -> String {
    match gen_section_name(db, op) {
        Some(name) => name,
        None => clean_name(&fmt_token(op)),
    }
}

/// Split a resolved field operand into its owner type (when the
/// operand carries one: a loader-resolved `Owner::field` MemberRef
/// or a `#GEN` FieldDef/MemberRef record) and the bare field name.
/// Raw tokens and plain field names yield no owner, so callers
/// keep the pre-existing `obj.<operand>` rendering for them. The
/// owner/field split is the last `.` outside generic `<...>`
/// arguments.
fn field_owner_and_name(db: &Database, op: &str) -> (Option<String>, String) {
    let resolved = operand_name(db, op);
    if parse_u32(&resolved).is_some() {
        return (None, resolved);
    }
    let mut depth: i32 = 0;
    let mut split = None;
    for (i, c) in resolved.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            '.' if depth == 0 => split = Some(i),
            _ => {}
        }
    }
    match split {
        Some(i) if i + 1 < resolved.len() => (
            Some(resolved[..i].to_string()),
            resolved[i + 1..].to_string(),
        ),
        _ => (None, resolved),
    }
}

/// Instance field access expression for `ldfld`/`ldflda`/`stfld`:
/// `obj` already denotes the owner instance, so a resolved owner
/// type is shown as a cast on it (`((Owner)obj).field`, the loose
/// cast shape `box`/`unbox.any` already use) instead of the
/// previous doubled `obj.Owner.field`.
fn instance_field_access(db: &Database, op: &str, obj: &Val) -> String {
    let (owner, field) = field_owner_and_name(db, op);
    match owner {
        Some(owner) => format!("(({owner}){}).{field}", obj.text()),
        None => format!("{}.{}", obj.text(), field),
    }
}

/// Element type a `ldelem.*`/`stelem.*` suffix denotes, rendered
/// as the cast on the array access. Plain `ldelem`/`stelem` carry
/// a TypeDefOrRef/TypeSpec token instead, resolved through
/// `operand_name` like the other type operands.
fn elem_type_name(db: &Database, mnemonic: &str, op: &str) -> String {
    match mnemonic.rsplit('.').next().unwrap_or("") {
        "i1" => "sbyte".to_string(),
        "u1" => "byte".to_string(),
        "i2" => "short".to_string(),
        "u2" => "ushort".to_string(),
        "i4" => "int".to_string(),
        "u4" => "uint".to_string(),
        "i8" => "long".to_string(),
        "i" => "nint".to_string(),
        "r4" => "float".to_string(),
        "r8" => "double".to_string(),
        "ref" => "object".to_string(),
        _ => operand_name(db, op),
    }
}

fn is_ctor_name(target: &str) -> bool {
    // A generic instantiation appends `<...>` after `.ctor`.
    target.ends_with(".ctor") || target.contains(".ctor<")
}

/// ECMA-335 method signature (II.23.2.1 `MethodDefSig`) reduced to
/// what the stack simulation needs: how many values a call pops and
/// whether it pushes a result. `param_count` counts the declared
/// parameters only — `this` rides on the `HASTHIS` bit, not the
/// count, except under `EXPLICITTHIS`, where the count already
/// includes it as the first parameter. `generic_arity` is the
/// `GenParamCount` following a `GENERICINST` (`0x10`) header byte,
/// `0` when the header carries no instantiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodSig {
    pub has_this: bool,
    pub explicit_this: bool,
    pub is_vararg: bool,
    pub generic_arity: u32,
    pub param_count: u32,
    pub returns_void: bool,
}

/// Compressed unsigned integer in a signature blob (ECMA-335
/// II.23.2), the same leading-bit length scheme as a blob-heap
/// length.
fn sig_compressed(sig: &[u8], pos: &mut usize) -> Option<u32> {
    let b0 = *sig.get(*pos)?;
    if b0 & 0x80 == 0 {
        *pos += 1;
        Some((b0 & 0x7F) as u32)
    } else if b0 & 0xC0 == 0x80 {
        let b1 = *sig.get(*pos + 1)?;
        *pos += 2;
        Some((((b0 & 0x3F) as u32) << 8) | b1 as u32)
    } else if b0 & 0xE0 == 0xC0 {
        let b1 = *sig.get(*pos + 1)? as u32;
        let b2 = *sig.get(*pos + 2)? as u32;
        let b3 = *sig.get(*pos + 3)? as u32;
        *pos += 4;
        Some((((b0 & 0x1F) as u32) << 24) | (b1 << 16) | (b2 << 8) | b3)
    } else {
        None
    }
}

/// Skip the custom modifiers preceding a type, each carrying a
/// compressed coded token; `PINNED` (`0x45`) carries no operand.
/// Aligned with `formats::dotnet::parse_type_at`.
fn skip_sig_modifiers(sig: &[u8], pos: &mut usize) -> Option<()> {
    loop {
        match *sig.get(*pos)? {
            0x1F | 0x20 | 0x40 => {
                *pos += 1;
                sig_compressed(sig, pos)?;
            }
            0x45 => *pos += 1,
            _ => break,
        }
    }
    Some(())
}

/// Skip one element type (ECMA-335 II.23.2.12) at `*pos`, advancing
/// past it; only the extent matters here, not the rendered type.
/// `SZARRAY` (`0x1D`) is a one-type prefix ahead of its element
/// type, and `FNPTR` (`0x1B`) is followed by a nested method
/// signature.
fn skip_sig_type(sig: &[u8], pos: &mut usize, depth: usize) -> Option<()> {
    if depth > 64 {
        return None;
    }
    skip_sig_modifiers(sig, pos)?;
    let elem = *sig.get(*pos)?;
    *pos += 1;
    match elem {
        0x01..=0x0E | 0x16 | 0x18 | 0x19 | 0x1C => Some(()),
        0x11 | 0x12 | 0x13 | 0x1E => {
            sig_compressed(sig, pos)?;
            Some(())
        }
        0x0F | 0x10 | 0x1D => skip_sig_type(sig, pos, depth + 1),
        0x14 => {
            skip_sig_type(sig, pos, depth + 1)?;
            let rank = sig_compressed(sig, pos)?;
            if rank > 256 {
                return None;
            }
            let num_bounds = sig_compressed(sig, pos)?;
            for _ in 0..num_bounds {
                sig_compressed(sig, pos)?;
                sig_compressed(sig, pos)?;
            }
            let num_lo = sig_compressed(sig, pos)?;
            for _ in 0..num_lo {
                sig_compressed(sig, pos)?;
            }
            Some(())
        }
        0x15 => {
            let kind = *sig.get(*pos)?;
            if kind != 0x11 && kind != 0x12 {
                return None;
            }
            *pos += 1;
            sig_compressed(sig, pos)?;
            let count = sig_compressed(sig, pos)?;
            for _ in 0..count {
                skip_sig_type(sig, pos, depth + 1)?;
            }
            Some(())
        }
        0x1B => {
            let (_, end) = parse_method_sig_at(sig, *pos)?;
            *pos = end;
            Some(())
        }
        _ => None,
    }
}

/// Parse the method signature at `start`, returning it with the
/// offset just past the last parameter type (used for `FNPTR`).
fn parse_method_sig_at(sig: &[u8], start: usize) -> Option<(MethodSig, usize)> {
    let mut pos = start;
    let head = *sig.get(pos)?;
    pos += 1;
    let is_vararg = match head & 0x0F {
        0x00 => false,
        0x01 => true,
        _ => return None,
    };
    let generic_arity = if head & 0x10 != 0 {
        sig_compressed(sig, &mut pos)?
    } else {
        0
    };
    let declared = sig_compressed(sig, &mut pos)?;
    let mut ret_pos = pos;
    skip_sig_modifiers(sig, &mut ret_pos)?;
    let returns_void = sig.get(ret_pos) == Some(&0x01);
    skip_sig_type(sig, &mut pos, 0)?;
    let mut param_count = 0;
    for _ in 0..declared {
        if sig.get(pos) == Some(&0x41) {
            // SENTINEL: the remaining declared types are the vararg
            // tail; only the fixed head counts as popped arguments.
            pos += 1;
            break;
        }
        skip_sig_type(sig, &mut pos, 0)?;
        param_count += 1;
    }
    Some((
        MethodSig {
            has_this: head & 0x20 != 0,
            explicit_this: head & 0x40 != 0,
            is_vararg,
            generic_arity,
            param_count,
            returns_void,
        },
        pos,
    ))
}

/// Parse one ECMA-335 `MethodDefSig` blob (II.23.2.1): a calling
/// convention byte (`HASTHIS` `0x20`, `EXPLICITTHIS` `0x40`, the
/// `GENERICINST` bit `0x10` ahead of a compressed generic arity,
/// low nibble `0x0` default / `0x1` vararg), a compressed parameter
/// count, a return type and that many parameter types. For a
/// vararg signature the count stops at the `SENTINEL` (`0x41`).
/// Anything else — a local-sig, field-sig or MethodSpec header, a
/// truncated blob, an unsupported element type — yields `None`, and
/// callers keep their signature-less rendering.
pub fn parse_method_sig(sig: &[u8]) -> Option<MethodSig> {
    parse_method_sig_at(sig, 0).map(|(parsed, _)| parsed)
}

/// `Database::debug_sections` name under which method signature
/// blobs are stored for the CIL frontend (the same channel as the
/// `#US` heap and the `#GEN` records above). Encoding: a sequence
/// of records — token (`u32` LE), blob length (`u16` LE, `0xFFFF`
/// when absent), then that many blob bytes. MethodDef (`0x06`),
/// MemberRef (`0x0A`) and StandAloneSig (`0x11`, the `calli`
/// helper) tokens carry their `MethodDefSig` blob; a MethodSpec
/// (`0x2B`) token carries the underlying method's signature,
/// because a MethodSpec blob itself holds only generic arguments.
/// No loader stores this section yet — `formats::dotnet` keeps the
/// blobs in its private metadata (its `MethodDef`/`MemberRef` rows
/// discard the index) — so records present are honoured and absent
/// sections keep the `/* ... */` call rendering.
pub const METHOD_SIG_SECTION: &str = "#SIG";

/// Append one signature blob to a `#SIG` section image (see
/// [`METHOD_SIG_SECTION`]). Blobs too long for the `u16` length
/// field are skipped rather than truncated.
pub fn encode_method_sig_record(section: &mut Vec<u8>, token: u32, sig: &[u8]) {
    if sig.len() > 0xFFFE {
        return;
    }
    section.extend_from_slice(&token.to_le_bytes());
    section.extend_from_slice(&(sig.len() as u16).to_le_bytes());
    section.extend_from_slice(sig);
}

/// The signature blob stored for `token` in a `#SIG` section image
/// (see [`METHOD_SIG_SECTION`]); `None` when the token is absent or
/// the image is truncated before its record.
pub fn method_sig_blob_for_token(section: &[u8], token: u32) -> Option<&[u8]> {
    let mut p = 0usize;
    while p + 6 <= section.len() {
        let stored = u32::from_le_bytes(section[p..p + 4].try_into().ok()?);
        let len = u16::from_le_bytes(section[p + 4..p + 6].try_into().ok()?);
        p += 6;
        if len == 0xFFFF {
            continue;
        }
        let bytes = section.get(p..p + len as usize)?;
        p += len as usize;
        if stored == token {
            return Some(bytes);
        }
    }
    None
}

/// Signature for a call-family token from the `#SIG` debug section
/// stored in the database; `None` when no record parses.
fn method_sig_for_token(db: &Database, token: u32) -> Option<MethodSig> {
    let (_, section) = db
        .debug_sections
        .iter()
        .find(|(n, _)| n == METHOD_SIG_SECTION)?;
    parse_method_sig(method_sig_blob_for_token(section, token)?)
}

/// Token of a call-family operand: the raw `0x........` operand,
/// else the `; 0x........` comment the loader leaves on a resolved
/// name, else the token bytes of the swept instruction itself.
fn call_operand_token(ins: &Instruction, op: &str) -> Option<u32> {
    let table = |t: u32| matches!(t >> 24, 0x06 | 0x0A | 0x11 | 0x2B).then_some(t);
    if let Some(t) = parse_u32(op).and_then(table) {
        return Some(t);
    }
    if let Some(comment) = &ins.comment {
        if let Some(at) = comment.find("0x") {
            let digits: String = comment[at + 2..].chars().take(8).collect();
            if digits.len() == 8 {
                if let Ok(t) = u32::from_str_radix(&digits, 16) {
                    if let Some(t) = table(t) {
                        return Some(t);
                    }
                }
            }
        }
    }
    if ins.bytes.len() >= 5 {
        let t = u32::from_le_bytes([ins.bytes[1], ins.bytes[2], ins.bytes[3], ins.bytes[4]]);
        return table(t);
    }
    None
}

/// Pop `count` call arguments (top of stack last pushed first) and
/// join them in push order.
fn pop_call_args(stack: &mut Vec<Val>, count: u32) -> String {
    let mut args = Vec::new();
    for _ in 0..count {
        args.push(pop(stack).text().to_string());
    }
    args.reverse();
    args.join(", ")
}

/// Type name of a `newobj` target: the resolved `.ctor` method
/// name, generic instantiation included, sheds its `.ctor`
/// segment (`App.Widget..ctor<T>` becomes `App.Widget<T>`).
fn newobj_type_name(target: &str) -> String {
    if let Some(at) = target.find(".ctor<") {
        format!(
            "{}<{}",
            target[..at].trim_end_matches('.'),
            &target[at + 6..]
        )
    } else if let Some(base) = target.strip_suffix(".ctor") {
        base.trim_end_matches('.').to_string()
    } else {
        target.to_string()
    }
}

/// `ldstr` operand as a quoted literal: an already-resolved literal passes
/// through untouched (its contents are never name-cleaned), a raw
/// `0x70xxxxxx` token resolves against the `#US` heap the loader stored in
/// the database, and anything else keeps the existing token rendering.
fn ldstr_literal(db: &Database, op: &str) -> String {
    let s = op.trim();
    if s.starts_with('"') {
        return s.to_string();
    }
    if let Some(tok) = parse_u32(s) {
        if tok >> 24 == 0x70 {
            if let Some((_, heap)) = db
                .debug_sections
                .iter()
                .find(|(n, _)| n == crate::formats::dotnet::US_HEAP_SECTION)
            {
                if let Some(text) = crate::formats::dotnet::user_string(heap, tok) {
                    return crate::formats::dotnet::quote_user_string(&text);
                }
            }
        }
    }
    fmt_token(s)
}

fn is_void_like_name(name: &str) -> bool {
    // best effort: constructors / System.Void not encoded here; treat common voids
    let n = name.to_ascii_lowercase();
    n.ends_with(".set_") || false
}

/// Local types for `func` from the `#LOCALS` debug section the .NET
/// loader stored in the database (the same channel as the `#EH`
/// clauses below); empty for tiny-header methods and methods whose
/// local signature did not resolve.
fn local_types_for(db: &Database, func_addr: u64) -> Vec<String> {
    match db
        .debug_sections
        .iter()
        .find(|(n, _)| n == LOCAL_TYPES_SECTION)
    {
        Some((_, section)) => local_types_for_section(section, func_addr),
        None => Vec::new(),
    }
}

/// Declared type of local `n` from a `#LOCALS` type list, cleaned
/// like other rendered type names; `None` (the legacy `object`
/// declaration stands) when the list has no entry for `n`.
fn declared_local_type(local_types: &[String], n: u32) -> Option<String> {
    local_types
        .get(n as usize)
        .filter(|t| !t.is_empty())
        .map(|t| clean_name(t))
}

/// EH clauses for `func` from the `#EH` debug section the .NET loader
/// stored in the database (the same channel as the `#US` heap above).
fn eh_clauses_for(db: &Database, func_addr: u64) -> Vec<EhClause> {
    match db
        .debug_sections
        .iter()
        .find(|(n, _)| n == EH_CLAUSES_SECTION)
    {
        Some((_, section)) => eh_clauses_for_section(section, func_addr),
        None => Vec::new(),
    }
}

/// Clauses sharing one try range, handlers in handler-offset order.
struct EhGroup {
    start: u32,
    end: u32,
    clauses: Vec<EhClause>,
}

#[derive(Clone, Copy)]
enum EhBlock {
    Try(usize),
    Handler(usize, usize),
}

fn eh_handler_header(clause: &EhClause, func_addr: u64) -> String {
    if clause.is_filter() {
        format!(
            "catch when (/* filter IL_{:04x} */) {{",
            func_addr + clause.token_or_filter_offset as u64
        )
    } else if clause.is_catch() {
        match &clause.catch_type {
            Some(t) => format!("catch ({}) {{", clean_name(t)),
            None => "catch {".to_string(),
        }
    } else if clause.is_fault() {
        "finally /* fault */ {".to_string()
    } else {
        "finally {".to_string()
    }
}

fn eh_fallback_comment(clause: &EhClause, func_addr: u64) -> String {
    let kind = if clause.is_catch() {
        "catch"
    } else if clause.is_filter() {
        "catch/filter"
    } else if clause.is_finally() {
        "finally"
    } else {
        "fault"
    };
    let ty = match &clause.catch_type {
        Some(t) => format!(" ({})", clean_name(t)),
        None => String::new(),
    };
    format!(
        "/* EH not structured: {kind}{ty} try IL_{:04x}..IL_{:04x} handler IL_{:04x}..IL_{:04x} */",
        func_addr + clause.try_offset as u64,
        func_addr + clause.try_end() as u64,
        func_addr + clause.handler_offset as u64,
        func_addr + clause.handler_end() as u64,
    )
}

/// Emit the `try`/`catch`/`finally` headers and closers for every EH
/// boundary at or before `limit`, innermost blocks first. A handler
/// starting at the boundary where its try (or the previous handler)
/// ends replaces the plain closer, reading `} catch ... {`.
#[allow(clippy::too_many_arguments)]
fn process_eh_boundaries(
    limit: u32,
    offsets: &[u32],
    next: &mut usize,
    groups: &[EhGroup],
    func_addr: u64,
    opened: &mut std::collections::HashSet<(usize, usize)>,
    stack: &mut Vec<EhBlock>,
    out: &mut Vec<PseudoLine>,
) {
    while *next < offsets.len() && offsets[*next] <= limit {
        let boundary = offsets[*next];
        *next += 1;
        let at = func_addr + boundary as u64;
        loop {
            let top_end = match stack.last() {
                Some(EhBlock::Try(g)) => groups[*g].end,
                Some(EhBlock::Handler(g, p)) => groups[*g].clauses[*p].handler_end(),
                None => break,
            };
            if top_end > boundary {
                break;
            }
            let Some(block) = stack.pop() else { break };
            let indent = (stack.len() + 1).min(255) as u8;
            let (group, next_pos) = match block {
                EhBlock::Try(g) => (g, 0usize),
                EhBlock::Handler(g, p) => (g, p + 1),
            };
            let following = groups[group].clauses.get(next_pos);
            let opens_next = matches!(
                following,
                Some(c) if c.handler_offset == boundary && !opened.contains(&(group, next_pos))
            );
            if opens_next {
                let clause = groups[group].clauses[next_pos].clone();
                out.push(PseudoLine::new(
                    indent,
                    format!("}} {}", eh_handler_header(&clause, func_addr)),
                    Some(at),
                ));
                opened.insert((group, next_pos));
                stack.push(EhBlock::Handler(group, next_pos));
            } else {
                out.push(PseudoLine::new(indent, "}", Some(at)));
            }
        }
        // Open tries and handlers starting here, outermost (latest
        // ending) first so the stack nesting matches the ranges.
        let mut opens: Vec<(u32, u8, EhBlock)> = Vec::new();
        for (g, group) in groups.iter().enumerate() {
            if group.start == boundary {
                opens.push((group.end, 0, EhBlock::Try(g)));
            }
            for (p, clause) in group.clauses.iter().enumerate() {
                if clause.handler_offset == boundary && !opened.contains(&(g, p)) {
                    opens.push((clause.handler_end(), 1, EhBlock::Handler(g, p)));
                }
            }
        }
        opens.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, _, block) in opens {
            let indent = (stack.len() + 1).min(255) as u8;
            let text = match block {
                EhBlock::Try(_) => "try {".to_string(),
                EhBlock::Handler(g, p) => {
                    opened.insert((g, p));
                    eh_handler_header(&groups[g].clauses[p], func_addr)
                }
            };
            out.push(PseudoLine::new(indent, text, Some(at)));
            stack.push(block);
        }
    }
}

/// Post-process the linearly lifted lines: clauses whose try/handler
/// ranges align with instruction boundaries and nest properly become
/// structured `try`/`catch`/`finally` blocks (body lines gain one
/// indent level per enclosing block); every other clause is listed in
/// a comment and keeps the existing `goto` rendering.
fn lift_eh_blocks(db: &Database, func: &Function, lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    let clauses = eh_clauses_for(db, func.addr);
    if clauses.is_empty() || func.instructions.is_empty() {
        return lines;
    }
    let swept_end = func
        .instructions
        .last()
        .map(|i| (i.addr - func.addr) as u32 + i.bytes.len() as u32)
        .unwrap_or(0);
    let code_len = (func.end.saturating_sub(func.addr) as u32).max(swept_end);
    if code_len == 0 {
        return lines;
    }
    let mut boundaries: std::collections::HashSet<u32> = std::collections::HashSet::new();
    boundaries.insert(0);
    boundaries.insert(code_len);
    for ins in &func.instructions {
        let start = (ins.addr - func.addr) as u32;
        boundaries.insert(start);
        boundaries.insert(start.saturating_add(ins.bytes.len() as u32));
    }
    let mut eligible: Vec<EhClause> = Vec::new();
    let mut demoted: Vec<EhClause> = Vec::new();
    for clause in clauses {
        let aligned = boundaries.contains(&clause.try_offset)
            && boundaries.contains(&clause.try_end())
            && boundaries.contains(&clause.handler_offset)
            && boundaries.contains(&clause.handler_end());
        let ranges_ok = clause.try_length > 0
            && clause.handler_length > 0
            && clause.try_end() <= code_len
            && clause.handler_end() <= code_len
            && (clause.handler_offset >= clause.try_end()
                || clause.handler_end() <= clause.try_offset);
        if aligned && ranges_ok {
            eligible.push(clause);
        } else {
            demoted.push(clause);
        }
    }
    // Group the surviving clauses by try range, in first-seen order.
    let mut groups: Vec<EhGroup> = Vec::new();
    for clause in eligible {
        match groups
            .iter_mut()
            .find(|g| g.start == clause.try_offset && g.end == clause.try_end())
        {
            Some(g) => g.clauses.push(clause),
            None => groups.push(EhGroup {
                start: clause.try_offset,
                end: clause.try_end(),
                clauses: vec![clause],
            }),
        }
    }
    // At most one finally/fault per try range; demote the extras.
    for group in &mut groups {
        let mut seen_finally = false;
        group.clauses.retain(|c| {
            if c.is_finally() || c.is_fault() {
                if seen_finally {
                    demoted.push(c.clone());
                    return false;
                }
                seen_finally = true;
            }
            true
        });
    }
    // Try and handler ranges must nest properly (disjoint, or one
    // contains the other) and one group's handlers must be disjoint;
    // demote every clause involved in a partial overlap.
    let mut ranges: Vec<(u32, u32, usize, Option<usize>)> = Vec::new();
    for (g, group) in groups.iter().enumerate() {
        ranges.push((group.start, group.end, g, None));
        for (p, c) in group.clauses.iter().enumerate() {
            ranges.push((c.handler_offset, c.handler_end(), g, Some(p)));
        }
    }
    let mut bad_handlers: std::collections::HashSet<(usize, usize)> =
        std::collections::HashSet::new();
    let mut bad_groups: std::collections::HashSet<usize> = std::collections::HashSet::new();
    for i in 0..ranges.len() {
        for j in (i + 1)..ranges.len() {
            let a = ranges[i];
            let b = ranges[j];
            if !(a.0 < b.1 && b.0 < a.1) {
                continue;
            }
            let a_in_b = a.0 >= b.0 && a.1 <= b.1;
            let b_in_a = b.0 >= a.0 && b.1 <= a.1;
            let same_group_handlers = a.2 == b.2 && a.3.is_some() && b.3.is_some();
            if (a_in_b || b_in_a) && !same_group_handlers {
                continue;
            }
            for r in [a, b] {
                match r.3 {
                    Some(p) => {
                        bad_handlers.insert((r.2, p));
                    }
                    None => {
                        bad_groups.insert(r.2);
                    }
                }
            }
        }
    }
    if !bad_handlers.is_empty() || !bad_groups.is_empty() {
        let mut kept: Vec<EhGroup> = Vec::new();
        for (g, group) in groups.into_iter().enumerate() {
            if bad_groups.contains(&g) {
                demoted.extend(group.clauses);
                continue;
            }
            let start = group.start;
            let end = group.end;
            let mut kept_clauses: Vec<EhClause> = Vec::new();
            for (p, c) in group.clauses.into_iter().enumerate() {
                if bad_handlers.contains(&(g, p)) {
                    demoted.push(c);
                } else {
                    kept_clauses.push(c);
                }
            }
            if !kept_clauses.is_empty() {
                kept.push(EhGroup {
                    start,
                    end,
                    clauses: kept_clauses,
                });
            }
        }
        groups = kept;
    }
    for group in &mut groups {
        group.clauses.sort_by_key(|c| c.handler_offset);
    }
    let mut offsets: Vec<u32> = Vec::new();
    for group in &groups {
        offsets.push(group.start);
        offsets.push(group.end);
        for c in &group.clauses {
            offsets.push(c.handler_offset);
            offsets.push(c.handler_end());
        }
    }
    offsets.sort_unstable();
    offsets.dedup();

    let mut out: Vec<PseudoLine> =
        Vec::with_capacity(lines.len() + groups.len() * 4 + demoted.len());
    let mut stack: Vec<EhBlock> = Vec::new();
    let mut opened: std::collections::HashSet<(usize, usize)> = std::collections::HashSet::new();
    let mut next_boundary = 0usize;
    let mut fallback_emitted = false;
    let line_count = lines.len();
    for (idx, line) in lines.into_iter().enumerate() {
        if idx < 2 {
            out.push(line);
            continue;
        }
        let Some(addr) = line.addr else {
            out.push(line);
            continue;
        };
        if !fallback_emitted {
            fallback_emitted = true;
            for clause in &demoted {
                out.push(PseudoLine::new(
                    1,
                    eh_fallback_comment(clause, func.addr),
                    Some(func.addr + clause.try_offset as u64),
                ));
            }
        }
        let off = addr.saturating_sub(func.addr) as u32;
        process_eh_boundaries(
            off,
            &offsets,
            &mut next_boundary,
            &groups,
            func.addr,
            &mut opened,
            &mut stack,
            &mut out,
        );
        if idx + 1 == line_count {
            out.push(line);
            continue;
        }
        if !groups.is_empty() && (line.text == "/* endfinally */" || line.text == "/* endfault */")
        {
            continue;
        }
        let mut line = line;
        line.indent = line
            .indent
            .saturating_add(stack.len().min(u8::MAX as usize) as u8);
        out.push(line);
    }
    process_eh_boundaries(
        u32::MAX,
        &offsets,
        &mut next_boundary,
        &groups,
        func.addr,
        &mut opened,
        &mut stack,
        &mut out,
    );
    while stack.pop().is_some() {
        out.push(PseudoLine::new(1, "}", None));
    }
    out
}

pub fn decompile_cil(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let mut lines: Vec<PseudoLine> = Vec::new();
    let name = if func.name.is_empty() {
        "method".to_string()
    } else {
        func.name.clone()
    };
    let proto = if func.prototype.is_empty() {
        format!("void {name}()")
    } else {
        func.prototype.clone()
    };
    lines.push(PseudoLine::new(0, format!("{proto}"), Some(func.addr)));
    lines.push(PseudoLine::new(0, "{", Some(func.addr)));

    if func.instructions.is_empty() {
        lines.push(PseudoLine::new(
            1,
            "// no CIL body".to_string(),
            Some(func.addr),
        ));
        lines.push(PseudoLine::new(0, "}", Some(func.end)));
        return lines;
    }

    // collect locals/args seen
    let mut max_local: i32 = -1;
    let mut max_arg: i32 = -1;
    for ins in &func.instructions {
        let m = ins.mnemonic.as_str();
        if let Some(rest) = m.strip_prefix("ldloc.") {
            if let Ok(n) = rest.parse::<i32>() {
                max_local = max_local.max(n);
            }
        }
        if let Some(rest) = m.strip_prefix("stloc.") {
            if let Ok(n) = rest.parse::<i32>() {
                max_local = max_local.max(n);
            }
        }
        if m == "ldloc"
            || m == "stloc"
            || m == "ldloc.s"
            || m == "stloc.s"
            || m == "ldloca"
            || m == "ldloca.s"
        {
            if let Some(n) = parse_u32(&ins.operands) {
                max_local = max_local.max(n as i32);
            }
        }
        if let Some(rest) = m.strip_prefix("ldarg.") {
            if let Ok(n) = rest.parse::<i32>() {
                max_arg = max_arg.max(n);
            }
        }
        if m == "ldarg"
            || m == "ldarg.s"
            || m == "ldarga"
            || m == "ldarga.s"
            || m == "starg"
            || m == "starg.s"
        {
            if let Some(n) = parse_u32(&ins.operands) {
                max_arg = max_arg.max(n as i32);
            }
        }
    }
    // Declare locals: locals the signature names keep their `V_<n>`
    // names and gain their signed type; the rest keep the plain
    // `object` declaration. The signature is the declaration list,
    // so it also declares locals the swept instructions never touch.
    let local_types = local_types_for(db, func.addr);
    let sig_max = if local_types.is_empty() {
        -1
    } else {
        local_types.len() as i32 - 1
    };
    let decl_max = max_local.max(sig_max);
    if decl_max >= 0 {
        for i in 0..=decl_max {
            let text = match declared_local_type(&local_types, i as u32) {
                Some(ty) => format!("{ty} {};", local_name(i as u32)),
                None => format!("object {} = null;", local_name(i as u32)),
            };
            lines.push(PseudoLine::new(1, text, None));
        }
    }
    let _ = max_arg; // args come from signature/prototype

    let mut stack: Vec<Val> = Vec::new();
    let mut local_names: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    for i in 0..=max_local.max(0) as u32 {
        local_names.insert(i, local_name(i));
    }
    // collect branch targets for labels
    let mut targets: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for ins in &func.instructions {
        if let Some(t) = ins.target {
            targets.insert(t);
        }
    }

    for ins in &func.instructions {
        let m = ins.mnemonic.as_str();
        let op = ins.operands.trim();
        let addr = Some(ins.addr);
        if targets.contains(&ins.addr) {
            lines.push(PseudoLine::new(0, format!("IL_{:04x}:", ins.addr), addr));
        }

        match m {
            "nop" => {}
            "ldnull" => push(&mut stack, Val::Imm("null".to_string())),
            "ldc.i4.m1" => push(&mut stack, Val::Imm("-1".to_string())),
            "ldc.i4.0" => push(&mut stack, Val::Imm("0".to_string())),
            "ldc.i4.1" => push(&mut stack, Val::Imm("1".to_string())),
            "ldc.i4.2" => push(&mut stack, Val::Imm("2".to_string())),
            "ldc.i4.3" => push(&mut stack, Val::Imm("3".to_string())),
            "ldc.i4.4" => push(&mut stack, Val::Imm("4".to_string())),
            "ldc.i4.5" => push(&mut stack, Val::Imm("5".to_string())),
            "ldc.i4.6" => push(&mut stack, Val::Imm("6".to_string())),
            "ldc.i4.7" => push(&mut stack, Val::Imm("7".to_string())),
            "ldc.i4.8" => push(&mut stack, Val::Imm("8".to_string())),
            "ldc.i4.9" => push(&mut stack, Val::Imm("9".to_string())),
            "ldc.i4.s" | "ldc.i4" => {
                let v = parse_i32(op).unwrap_or(0);
                push(&mut stack, Val::Imm(v.to_string()));
            }
            "ldc.i8" => {
                push(
                    &mut stack,
                    Val::Imm(format!("{}L", parse_i64(op).unwrap_or(0))),
                );
            }
            "ldc.r4" | "ldc.r8" => {
                push(
                    &mut stack,
                    Val::Imm(if op.is_empty() {
                        "0.0".to_string()
                    } else {
                        op.to_string()
                    }),
                );
            }
            "ldstr" => {
                let s = ldstr_literal(db, op);
                push(&mut stack, Val::Imm(s));
            }
            "ldarg.0" => push(&mut stack, Val::Imm(arg_name(0))),
            "ldarg.1" => push(&mut stack, Val::Imm(arg_name(1))),
            "ldarg.2" => push(&mut stack, Val::Imm(arg_name(2))),
            "ldarg.3" => push(&mut stack, Val::Imm(arg_name(3))),
            "ldarg.s" | "ldarg" | "ldarga.s" | "ldarga" => {
                let n = parse_u32(op).unwrap_or(0);
                push(&mut stack, Val::Imm(arg_name(n)));
            }
            "starg.s" | "starg" => {
                let n = parse_u32(op).unwrap_or(0);
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {};", arg_name(n), v.text()),
                    addr,
                ));
            }
            "ldloc.0" => push(&mut stack, Val::Imm(local_name(0))),
            "ldloc.1" => push(&mut stack, Val::Imm(local_name(1))),
            "ldloc.2" => push(&mut stack, Val::Imm(local_name(2))),
            "ldloc.3" => push(&mut stack, Val::Imm(local_name(3))),
            "ldloc.s" | "ldloc" | "ldloca.s" | "ldloca" => {
                let n = parse_u32(op).unwrap_or(0);
                push(&mut stack, Val::Imm(local_name(n)));
            }
            "stloc.0" | "stloc.1" | "stloc.2" | "stloc.3" => {
                let n: u32 = m.chars().last().and_then(|c| c.to_digit(10)).unwrap_or(0);
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {};", local_name(n), v.text()),
                    addr,
                ));
            }
            "stloc.s" | "stloc" => {
                let n = parse_u32(op).unwrap_or(0);
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("{} = {};", local_name(n), v.text()),
                    addr,
                ));
            }
            "add" => binary(&mut stack, "+"),
            "sub" => binary(&mut stack, "-"),
            "mul" => binary(&mut stack, "*"),
            "div" | "div.un" => binary(&mut stack, "/"),
            "rem" | "rem.un" => binary(&mut stack, "%"),
            "and" => binary(&mut stack, "&"),
            "or" => binary(&mut stack, "|"),
            "xor" => binary(&mut stack, "^"),
            "shl" => binary(&mut stack, "<<"),
            "shr" | "shr.un" => binary(&mut stack, ">>"),
            "ceq" => binary(&mut stack, "=="),
            "cgt" | "cgt.un" => binary(&mut stack, ">"),
            "clt" | "clt.un" => binary(&mut stack, "<"),
            "neg" => unary(&mut stack, "-"),
            "not" => unary(&mut stack, "~"),
            "conv.i1" | "conv.i2" | "conv.i4" | "conv.i8" | "conv.u1" | "conv.u2" | "conv.u4"
            | "conv.u8" | "conv.r4" | "conv.r8" | "conv.i" | "conv.u" | "conv.r.un" => {
                let a = pop(&mut stack);
                push(&mut stack, Val::Expr(format!("({m}){}", a.text())));
            }
            "dup" => {
                let v = pop(&mut stack);
                // simple dup: if simple reuse, else assign to temp
                if v.is_simple() {
                    push(&mut stack, v.clone());
                    push(&mut stack, v);
                } else {
                    let tmp = format!("__dup_{:x}", ins.addr);
                    lines.push(PseudoLine::new(
                        1,
                        format!("object {tmp} = {};", v.text()),
                        addr,
                    ));
                    push(&mut stack, Val::Imm(tmp.clone()));
                    push(&mut stack, Val::Imm(tmp));
                }
            }
            "pop" => {
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(1, format!("/* pop */ {};", v.text()), addr));
            }
            "ldftn" => {
                let target = operand_name(db, op);
                push(&mut stack, Val::Expr(format!("&{target}")));
            }
            "ldvirtftn" => {
                let target = operand_name(db, op);
                let _obj = pop(&mut stack);
                push(&mut stack, Val::Expr(format!("&{target}")));
            }
            "call" | "callvirt" | "calli" => {
                let target = operand_name(db, op);
                // Argument count comes from the callee's signature
                // blob when one is stored for its token (see
                // METHOD_SIG_SECTION): the declared parameters,
                // plus `this` under HASTHIS — and always under
                // callvirt, which by definition pops an instance.
                // calli additionally pops the function pointer on
                // top of its arguments.
                let sig =
                    call_operand_token(ins, op).and_then(|token| method_sig_for_token(db, token));
                match sig {
                    Some(sig) => {
                        if m == "calli" {
                            let _ftn = pop(&mut stack);
                        }
                        let pops = sig.param_count + u32::from(sig.has_this || m == "callvirt");
                        let args = pop_call_args(&mut stack, pops);
                        let call = format!("{target}({args})");
                        if sig.returns_void {
                            lines.push(PseudoLine::new(1, format!("{call};"), addr));
                        } else {
                            push(&mut stack, Val::Expr(call));
                        }
                    }
                    None => {
                        // No signature blob stored for this token:
                        // the argument count stays unknown, the
                        // arguments remain /* ... */ and nothing
                        // is popped (the pre-signature best effort).
                        let call = format!("{target}(/* ... */)");
                        if is_ctor_name(&target) {
                            let _obj = pop(&mut stack);
                            lines.push(PseudoLine::new(1, format!("{call};"), addr));
                        } else {
                            push(&mut stack, Val::Expr(call));
                        }
                    }
                }
            }
            "newobj" => {
                let target = operand_name(db, op);
                let sig =
                    call_operand_token(ins, op).and_then(|token| method_sig_for_token(db, token));
                match sig {
                    Some(sig) => {
                        // newobj allocates `this`; only the declared
                        // parameters are on the stack.
                        let args = pop_call_args(&mut stack, sig.param_count);
                        let ty = newobj_type_name(&target);
                        push(&mut stack, Val::Expr(format!("new {ty}({args})")));
                    }
                    None => {
                        // No signature blob stored: keep the
                        // pre-signature best effort, nothing popped.
                        let expr = format!("new {target}(/* ... */)");
                        push(&mut stack, Val::Expr(expr));
                    }
                }
            }
            "newarr" => {
                let t = operand_name(db, op);
                let count = pop(&mut stack);
                push(&mut stack, Val::Expr(format!("new {t}[{}]", count.text())));
            }
            "ldlen" => {
                let arr = pop(&mut stack);
                push(&mut stack, Val::Expr(format!("{}.Length", arr.text())));
            }
            "ldobj" => {
                let ptr = pop(&mut stack);
                let t = operand_name(db, op);
                push(
                    &mut stack,
                    Val::Expr(format!("/* ldobj {t} */ *{}", ptr.text())),
                );
            }
            "stobj" => {
                let val = pop(&mut stack);
                let ptr = pop(&mut stack);
                let t = operand_name(db, op);
                lines.push(PseudoLine::new(
                    1,
                    format!("/* stobj {t} */ *{} = {};", ptr.text(), val.text()),
                    addr,
                ));
            }
            "initobj" => {
                let ptr = pop(&mut stack);
                let t = operand_name(db, op);
                lines.push(PseudoLine::new(
                    1,
                    format!("/* initobj {t} */ *{} = default({t});", ptr.text()),
                    addr,
                ));
            }
            "ldfld" | "ldflda" => {
                let obj = pop(&mut stack);
                let access = instance_field_access(db, op, &obj);
                push(&mut stack, Val::Expr(access));
            }
            "stfld" => {
                let val = pop(&mut stack);
                let obj = pop(&mut stack);
                let access = instance_field_access(db, op, &obj);
                lines.push(PseudoLine::new(
                    1,
                    format!("{access} = {};", val.text()),
                    addr,
                ));
            }
            "ldsfld" | "ldsflda" => {
                // No instance on the stack: the resolved
                // owner-qualified name (`Owner.field`) is the
                // expression, raw tokens included.
                push(&mut stack, Val::Expr(operand_name(db, op)));
            }
            "stsfld" => {
                let val = pop(&mut stack);
                let field = operand_name(db, op);
                lines.push(PseudoLine::new(
                    1,
                    format!("{field} = {};", val.text()),
                    addr,
                ));
            }
            "ldelema" => {
                let idx = pop(&mut stack);
                let arr = pop(&mut stack);
                let t = operand_name(db, op);
                push(
                    &mut stack,
                    Val::Expr(format!("/* ldelema {t} */ &{}[{}]", arr.text(), idx.text())),
                );
            }
            "ldelem" | "ldelem.i1" | "ldelem.u1" | "ldelem.i2" | "ldelem.u2" | "ldelem.i4"
            | "ldelem.u4" | "ldelem.i8" | "ldelem.i" | "ldelem.r4" | "ldelem.r8" | "ldelem.ref" => {
                let idx = pop(&mut stack);
                let arr = pop(&mut stack);
                let t = elem_type_name(db, m, op);
                push(
                    &mut stack,
                    Val::Expr(format!("({t}){}[{}]", arr.text(), idx.text())),
                );
            }
            "stelem" | "stelem.i" | "stelem.i1" | "stelem.u1" | "stelem.i2" | "stelem.u2"
            | "stelem.i4" | "stelem.u4" | "stelem.i8" | "stelem.r4" | "stelem.r8"
            | "stelem.ref" => {
                let val = pop(&mut stack);
                let idx = pop(&mut stack);
                let arr = pop(&mut stack);
                let t = elem_type_name(db, m, op);
                lines.push(PseudoLine::new(
                    1,
                    format!("{}[{}] = ({t}){};", arr.text(), idx.text(), val.text()),
                    addr,
                ));
            }
            "box" => {
                let v = pop(&mut stack);
                let t = operand_name(db, op);
                push(&mut stack, Val::Expr(format!("(object)({t}){}", v.text())));
            }
            "unbox.any" | "unbox" | "castclass" => {
                let v = pop(&mut stack);
                let t = operand_name(db, op);
                push(&mut stack, Val::Expr(format!("({t}){}", v.text())));
            }
            "isinst" => {
                let v = pop(&mut stack);
                let t = operand_name(db, op);
                push(&mut stack, Val::Expr(format!("({} as {t})", v.text())));
            }
            "ldtoken" => {
                let t = operand_name(db, op);
                push(&mut stack, Val::Expr(format!("typeof({t})")));
            }
            "ret" => {
                if stack.is_empty() {
                    lines.push(PseudoLine::new(1, "return;".to_string(), addr));
                } else {
                    let v = pop(&mut stack);
                    lines.push(PseudoLine::new(1, format!("return {};", v.text()), addr));
                }
                stack.clear();
            }
            "br" | "br.s" | "leave" | "leave.s" => {
                let target = op;
                lines.push(PseudoLine::new(1, format!("goto {target};"), addr));
            }
            "brfalse" | "brfalse.s" => {
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} == 0) goto {op};", v.text()),
                    addr,
                ));
            }
            "brtrue" | "brtrue.s" => {
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} != 0) goto {op};", v.text()),
                    addr,
                ));
            }
            "beq" | "beq.s" => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} == {}) goto {op};", a.text(), b.text()),
                    addr,
                ));
            }
            "bne.un" | "bne.un.s" => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} != {}) goto {op};", a.text(), b.text()),
                    addr,
                ));
            }
            "bge" | "bge.s" | "bge.un" | "bge.un.s" => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} >= {}) goto {op};", a.text(), b.text()),
                    addr,
                ));
            }
            "bgt" | "bgt.s" | "bgt.un" | "bgt.un.s" => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} > {}) goto {op};", a.text(), b.text()),
                    addr,
                ));
            }
            "ble" | "ble.s" | "ble.un" | "ble.un.s" => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} <= {}) goto {op};", a.text(), b.text()),
                    addr,
                ));
            }
            "blt" | "blt.s" | "blt.un" | "blt.un.s" => {
                let b = pop(&mut stack);
                let a = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("if ({} < {}) goto {op};", a.text(), b.text()),
                    addr,
                ));
            }
            "switch" => {
                let idx = pop(&mut stack);
                lines.push(PseudoLine::new(
                    1,
                    format!("switch ({}) {{ /* {op} */ }}", idx.text()),
                    addr,
                ));
            }
            "throw" => {
                let v = pop(&mut stack);
                lines.push(PseudoLine::new(1, format!("throw {};", v.text()), addr));
                stack.clear();
            }
            "rethrow" => {
                lines.push(PseudoLine::new(1, "throw;".to_string(), addr));
            }
            _ => {
                // unknown: show as comment with stack effect unknown
                if op.is_empty() {
                    lines.push(PseudoLine::new(1, format!("/* {m} */"), addr));
                } else {
                    lines.push(PseudoLine::new(1, format!("/* {m} {op} */"), addr));
                }
            }
        }
    }

    // if stack has leftover value, emit it as comment
    if let Some(v) = stack.pop() {
        lines.push(PseudoLine::new(
            1,
            format!("/* leftover: {} */", v.text()),
            None,
        ));
    }

    lines.push(PseudoLine::new(0, "}", Some(func.end)));
    lift_eh_blocks(db, func, lines)
}
