//! Decompiler backends behind one trait, the way Ghidra separates its
//! Decompiler feature from the front-end and IDA separates the Hex-Rays
//! core from the UI. A loader produces instructions; a backend turns one
//! function into pseudocode lines. Switching backends re-decompiles from
//! the same instructions (the demo database is the exception: its lines
//! are curated, and the Ghidra backend restyles them).

pub mod abi;
pub mod bytecode;
pub mod cfg;
pub use bytecode::cil;
pub use bytecode::pcode;
pub use bytecode::webasm;
pub mod frontends;
pub mod idioms;
pub mod jumptables;
pub mod microcode;
pub mod options;
pub mod passes;
pub mod pattern;
pub mod semantics;
pub mod ssa;
pub mod type_recovery;
pub mod types;

pub use microcode::decompile_microcode;
pub use ssa::ir_to_ssa;

use crate::model::{Database, Function, PseudoLine};
use crate::pseudocode::{TokKind, tokenize};

fn is_x86(isa: &str) -> bool {
    matches!(isa, "x86_64" | "x86" | "x86-64" | "ia32" | "i386")
}

/// Decompile a function into the shared IR.
///
/// Demo functions are represented as minimal IR derived from their curated
/// pseudocode. Non-demo functions are lifted from instructions via the generic
/// IR path.
pub fn decompile_ir(db: &Database, func: &Function) -> crate::ir::IrFunction {
    if db.format == "demo" {
        return crate::ir::IrFunction::from_pseudo(&func.name, func.addr, &func.pseudo);
    }
    if matches!(db.isa.as_str(), "jvm" | "cil") && !func.pseudo.is_empty() {
        return crate::ir::IrFunction::from_pseudo(&func.name, func.addr, &func.pseudo);
    }
    let mut ir = pattern::lift_ir_with_database(
        &func.name,
        &func.instructions,
        &db.isa,
        &|addr| db.name_for_addr(addr),
        &|addr| db.typed_string_at(addr).map(|s| s.text),
        db,
    );
    passes::run_default_passes(&mut ir);
    semantics::recognize_idioms_with_compiler(&mut ir, db.compiler.as_deref());
    semantics::apply_semantic_names(&mut ir, &func.name, &func.debug_locals);
    ir
}

/// Decompile one function through the shared IR and return both the IR and the
/// canonical pseudocode rendering used by backends.
///
/// Demo output is preserved. The x86 text path remains the existing pattern
/// lifter for stability; other ISAs render from the generic IR.
pub fn decompile_via_ir(
    db: &Database,
    func: &Function,
) -> (crate::ir::IrFunction, Vec<PseudoLine>) {
    if matches!(db.isa.as_str(), "jvm" | "cil") && !func.pseudo.is_empty() {
        let ir = crate::ir::IrFunction::from_pseudo(&func.name, func.addr, &func.pseudo);
        return (ir, apply_presentation(db, func.pseudo.clone()));
    }
    let ir = decompile_ir(db, func);
    let mut pseudo = if db.format == "demo" {
        func.pseudo.clone()
    } else if is_x86(&db.isa) {
        pattern::lift_with_database(
            &func.name,
            &func.instructions,
            &db.isa,
            &|addr| db.name_for_addr(addr),
            &|addr| db.typed_string_at(addr).map(|s| s.text),
            db,
        )
    } else {
        ir.render_pseudo()
    };
    let mut priors = debug_type_priors(db, func);
    let debug_prior_names: std::collections::HashSet<String> = priors.keys().cloned().collect();
    let mut call_types = type_recovery::rtti_call_arg_types(db, func, &ir);
    for (var, ty) in type_recovery::rtti_call_arg_types_from_lines(db, func, &pseudo) {
        call_types.entry(var).or_insert(ty);
    }
    for (var, ty) in &call_types {
        if !debug_prior_names.contains(var) {
            priors.insert(var.clone(), ty.clone());
        }
    }
    let mut types = types::infer_types_with_priors(&ir, &priors);
    for (var, ty) in &call_types {
        if !debug_prior_names.contains(var) {
            types.insert(var.clone(), ty.clone());
        }
    }
    pseudo = apply_recovered_types(db, func, &ir, &priors, &types, pseudo);
    (ir, apply_presentation(db, pseudo))
}

/// Debug/header type priors (`PRIORITY_DEBUG`), keyed by both the lifter's
/// `aN` names and prototype parameter names. Never overridden by votes.
/// DWARF `dwarf_frame.var_types` are priors even when no prototype exists.
pub(crate) fn debug_type_priors(
    db: &Database,
    func: &Function,
) -> std::collections::HashMap<String, String> {
    let mut priors = std::collections::HashMap::new();
    if db.format == "demo" {
        return priors;
    }
    if let Some(frame) = db.dwarf_frame.get(&func.addr) {
        for (name, ty) in &frame.var_types {
            if !ty.trim().is_empty() {
                priors.insert(name.clone(), ty.trim().to_string());
            }
        }
        for (i, (pname, _)) in frame.params.iter().enumerate() {
            if let Some((_, ty)) = frame.var_types.iter().find(|(n, _)| n == pname)
                && !ty.trim().is_empty()
            {
                priors
                    .entry(format!("a{}", i + 1))
                    .or_insert_with(|| ty.trim().to_string());
            }
        }
    }
    if !func.prototype.trim().is_empty() {
        let proto = func.prototype.trim();
        if let Some(params) = hdr_parse_prototype(db, proto) {
            let shift_n = hdr_windows_arg_shift(db, proto, &[], params.len());
            for (i, p) in params.iter().enumerate() {
                if p.ty_text.is_empty() {
                    continue;
                }
                let a = match shift_n {
                    Some(n) => format!("a{}", n - i),
                    None => format!("a{}", i + 1),
                };
                priors.insert(a, p.ty_text.clone());
                if let Some(name) = &p.name {
                    priors.insert(name.clone(), p.ty_text.clone());
                }
            }
        }
    }
    for loc in &func.debug_locals {
        let Some(rest) = loc.strip_prefix("[STABS] ") else {
            continue;
        };
        if let Some(params) = hdr_parse_prototype(db, rest) {
            for p in params {
                if let Some(name) = &p.name {
                    priors.insert(name.clone(), p.ty_text.clone());
                }
            }
        }
    }
    priors
}

/// Apply inferred signedness, value-range and aggregate types to the
/// canonical pseudocode lines so every frontend renders them.
fn apply_recovered_types(
    db: &Database,
    func: &Function,
    ir: &crate::ir::IrFunction,
    priors: &std::collections::HashMap<String, String>,
    types: &std::collections::HashMap<String, String>,
    lines: Vec<PseudoLine>,
) -> Vec<PseudoLine> {
    if db.format == "demo" || lines.is_empty() {
        return lines;
    }
    let _ = func;
    // Aggregate recovery first: recovered pointer-to-struct/union types
    // propagate into declarations and the function prototype. Debug priors
    // are never overridden.
    let candidates = type_recovery::recover_struct_candidates(ir, types, priors, &db.local_types);
    let recovered = type_recovery::recover_struct_pointer_types(ir, types, &candidates);
    let mut types_owned = types.clone();
    for (name, ty) in recovered {
        if priors.contains_key(&name) {
            continue;
        }
        types_owned.insert(name, ty);
    }
    let types = &types_owned;
    let mut lines = if types.is_empty() {
        lines
    } else {
        let mut lines: Vec<PseudoLine> = lines
            .into_iter()
            .map(|line| {
                let (code_part, comment) = match line.text.find("//") {
                    Some(idx) => (&line.text[..idx], Some(line.text[idx..].trim_end())),
                    None => (line.text.as_str(), None),
                };
                let trimmed = code_part.trim();
                if trimmed.ends_with(';') && !trimmed.contains('=') && !trimmed.contains('(') {
                    let body = trimmed.trim_end_matches(';').trim();
                    let mut parts: Vec<&str> = body.split_whitespace().collect();
                    if parts.len() >= 2
                        && !matches!(
                            parts[0],
                            "return"
                                | "goto"
                                | "break"
                                | "continue"
                                | "case"
                                | "default"
                                | "else"
                                | "do"
                                | "if"
                                | "while"
                                | "for"
                                | "switch"
                        )
                    {
                        let var = parts.pop().unwrap();
                        if let Some(ty) = types.get(var) {
                            let aggregate_ptr =
                                ty.starts_with("struct ") || ty.starts_with("union ");
                            let scalar_fp = matches!(ty.as_str(), "float" | "double");
                            if comment.is_none() || aggregate_ptr || scalar_fp {
                                let text = match comment {
                                    Some(comment) => format!("{ty} {var}; {comment}"),
                                    None => format!("{ty} {var};"),
                                };
                                return PseudoLine::new(line.indent, text, line.addr);
                            }
                        }
                    }
                }
                line
            })
            .collect();
        if let Some(first) = lines.first() {
            let text = retype_prototype_pointer_args(&first.text, types);
            if text != first.text {
                lines[0] = PseudoLine::new(first.indent, text, first.addr);
            }
        }
        lines
    };
    // Recovered struct candidates give a base pointer's LocalType, so
    // `*(p + OFF)` / `p->field_OFF` render with the recovered field name
    // (and recovered array members render with an index).
    let bindings = type_recovery::recovered_base_bindings(db, ir, priors);
    if !bindings.is_empty() {
        let var_types: std::collections::HashMap<String, HdrVar> = bindings
            .into_iter()
            .map(|(name, (lt, pointer))| {
                (
                    name,
                    HdrVar {
                        lt,
                        pointer,
                        reference: false,
                    },
                )
            })
            .collect();
        for (idx, line) in lines.iter_mut().enumerate().skip(1) {
            let text = hdr_rewrite_members(&line.text, &var_types, db);
            *line = PseudoLine::new(line.indent, text, line.addr);
        }
    }
    lines
}

/// Presentation options (integer format, comment style, brace style,
/// file:line comments), applied once to every line set leaving
/// `decompile_via_ir`. Every backend that renders through it —
/// canonical lines included — gets them; at defaults this is a no-op.
/// Indent width is not here: it is a render-time remap in
/// `PseudoLine::plain` (and the GUI gutter).
fn apply_presentation(db: &Database, lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    let opts = options::current();
    let mut lines = lines;
    if opts.integer_format != options::IntegerFormat::BestFit {
        lines = lines
            .into_iter()
            .map(|line| {
                let text = format_integer_literals(&line.text, opts.integer_format);
                PseudoLine::new(line.indent, text, line.addr)
            })
            .collect();
    }
    if opts.comment_style == options::CommentStyle::C {
        lines = lines
            .into_iter()
            .map(|line| PseudoLine::new(line.indent, convert_comment_style(&line.text), line.addr))
            .collect();
    }
    if opts.brace_style == options::BraceStyle::SameLine {
        lines = merge_brace_lines(lines);
    }
    if opts.file_line_comments {
        lines = append_file_line_comments(db, &opts, lines);
    }
    lines
}

/// Rewrite integer-literal tokens (never inside comments/strings,
/// never floats or member accesses). `Hex` keeps 0..=9 decimal,
/// matching `model::fmt_imm`'s best-fit threshold.
fn format_integer_literals(text: &str, fmt: options::IntegerFormat) -> String {
    let toks = tokenize(text);
    let mut out = String::with_capacity(text.len());
    let mut prev_significant: Option<&str> = None;
    for tok in &toks {
        let converted = if tok.kind == TokKind::Number && prev_significant != Some(".") {
            convert_int_token(&tok.text, fmt)
        } else {
            None
        };
        out.push_str(converted.as_deref().unwrap_or(&tok.text));
        if tok.kind != TokKind::Space {
            prev_significant = Some(&tok.text);
        }
    }
    out
}

fn convert_int_token(text: &str, fmt: options::IntegerFormat) -> Option<String> {
    // Integer suffixes are a trailing run of u/U/l/L after the digits.
    let split = text
        .char_indices()
        .rev()
        .take_while(|(_, c)| matches!(c, 'u' | 'U' | 'l' | 'L'))
        .last()
        .map(|(i, _)| i)
        .unwrap_or(text.len());
    let (num, suffix) = text.split_at(split);
    if num.contains('.') {
        return None;
    }
    let cleaned: String = num.chars().filter(|c| *c != '_').collect();
    let value: u64 = if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()?
    } else {
        cleaned.parse().ok()?
    };
    Some(match fmt {
        options::IntegerFormat::Decimal => format!("{value}{suffix}"),
        _ if value <= 9 => text.to_string(),
        _ => format!("0x{value:X}{suffix}"),
    })
}

/// `// foo` -> `/* foo */` on comment tokens only (the same rewrite
/// `ghidra_style` applies; already-C comments are left alone).
fn convert_comment_style(text: &str) -> String {
    let toks = tokenize(text);
    let mut out = String::with_capacity(text.len() + 4);
    for tok in &toks {
        if tok.kind == TokKind::Comment
            && let Some(body) = tok.text.strip_prefix("//")
        {
            out.push_str(&format!("/*{body} */"));
        } else {
            out.push_str(&tok.text);
        }
    }
    out
}

/// Merge a lone `{` line onto the previous line (`if (c)` + `{` ->
/// `if (c) {`). A `{` with no previous line, or after a line already
/// ending in `{`, is dropped/kept respectively without duplicating.
fn merge_brace_lines(lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    let mut out: Vec<PseudoLine> = Vec::with_capacity(lines.len());
    for line in lines {
        if line.text.trim() == "{" {
            match out.last_mut() {
                Some(prev) if !prev.text.ends_with('{') => prev.text.push_str(" {"),
                Some(_) => {}
                None => out.push(line),
            }
        } else {
            out.push(line);
        }
    }
    out
}

/// Append `// file:line` (or the C-style form) when the line's
/// address changed source location, mirroring the listing
/// annotator's dedup in `formats`.
fn append_file_line_comments(
    db: &Database,
    opts: &options::DecompilerOptions,
    lines: Vec<PseudoLine>,
) -> Vec<PseudoLine> {
    let mut prev: Option<String> = None;
    lines
        .into_iter()
        .map(|line| {
            let Some(info) = line.addr.and_then(|a| db.line_info.get(&a)) else {
                return line;
            };
            if prev.as_deref() == Some(info.as_str()) {
                return line;
            }
            prev = Some(info.clone());
            let text = match opts.comment_style {
                options::CommentStyle::C => format!("{} /* {info} */", line.text),
                options::CommentStyle::Cpp => format!("{} // {info}", line.text),
            };
            PseudoLine::new(line.indent, text, line.addr)
        })
        .collect()
}

pub trait DecompilerBackend: Send + Sync {
    /// Registry id (`hexrays`, `ghidra`).
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine>;
}

/// Canonical Hex-Rays-style lines every language frontend renders from.
pub(crate) fn canonical_lines(db: &Database, func: &Function) -> Vec<PseudoLine> {
    let (_ir, lines) = decompile_via_ir(db, func);
    // Fold simple loops (`LABEL_N:` + back-edge) into structured form.
    // The fold is textual and topology-checked only, so it applies to
    // the generic-IR lines of non-x86 ISAs too, not just x86 pattern
    // text. Demo lines are curated; leave them alone.
    if db.format != "demo" {
        // Loops first (they own their back-edge labels), then the
        // originality folds: exit trampolines, forward jumps over an
        // else block / single-exit ifs, and single-use temporaries.
        // A second loop pass catches any loop the folds exposed.
        let mut lines = structure_loops(improve_originality(structure_loops(lines)));
        idioms::recover_memory_idioms(&mut lines, db.compiler.as_deref());
        let mut lines = apply_named_constants(db, apply_header_fidelity(db, func, lines));
        semantics::semantic_rename_lines(&mut lines, &func.name, &func.debug_locals);
        lines
    } else {
        lines
    }
}

/// Replace the type of each `aN` prototype argument whose inferred type
/// is a pointer with `<base>*` (`char*` -> `char *a1`). First line only;
/// anything that is not a plain argument list is returned unchanged.
pub fn retype_prototype_pointer_args(
    text: &str,
    types: &std::collections::HashMap<String, String>,
) -> String {
    let (Some(open), Some(close)) = (text.find('('), text.rfind(')')) else {
        return text.to_string();
    };
    if close <= open {
        return text.to_string();
    }
    let inner = &text[open + 1..close];
    if inner.trim().is_empty() || inner.contains('(') || inner.contains(')') {
        return text.to_string();
    }
    let mut changed = false;
    let mut args: Vec<String> = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        let name = part
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches('*');
        let is_arg = name.len() > 1
            && name.starts_with('a')
            && name[1..].chars().all(|c| c.is_ascii_digit());
        let mut replacement = None;
        if is_arg {
            if let Some(ty) = types.get(name) {
                if ty.contains('*') {
                    let base = ty.trim_end_matches('*').trim();
                    if !base.is_empty() {
                        replacement = Some(format!("{base} *{name}"));
                    }
                }
            }
        }
        match replacement {
            Some(arg) => {
                changed = true;
                args.push(arg);
            }
            None => args.push(part.to_string()),
        }
    }
    if !changed {
        return text.to_string();
    }
    format!(
        "{}({}){}",
        &text[..open],
        args.join(", "),
        &text[close + 1..]
    )
}

/// Header fidelity: when `func.prototype` carries named/typed parameters
/// (a header parser, DWARF/stabs or a PDB set it), rename the lifter's
/// `aN` arguments to the prototype names, adopt the prototype parameter
/// text in the header line, and render deref-of-base+offset accesses
/// whose base type is a known `LocalType` as `base->field` / `obj.field`
/// when the offset matches exactly one field. DWARF `dwarf_frame.var_types`
/// seed the same type map even when no prototype line exists. Conservative:
/// unknown base type or an offset shared by several fields (unions) leaves
/// the text unchanged; demo lines are curated and untouched.
pub(crate) fn apply_header_fidelity(
    db: &Database,
    func: &Function,
    lines: Vec<PseudoLine>,
) -> Vec<PseudoLine> {
    if db.format == "demo" || lines.is_empty() {
        return lines;
    }
    let proto = func.prototype.trim().trim_end_matches(';').trim();
    let has_proto = !proto.is_empty();
    let params = if has_proto {
        let Some(params) = hdr_parse_prototype(db, proto) else {
            return lines;
        };
        params
    } else {
        Vec::new()
    };
    let frame = db.dwarf_frame.get(&func.addr);
    let has_frame_types = frame.is_some_and(|f| !f.var_types.is_empty());
    let rtti_class = type_recovery::rtti_method_class_name(db, func)
        .and_then(|name| db.local_types.iter().position(|t| t.name == name));
    if !has_proto && !has_frame_types && rtti_class.is_none() {
        return lines;
    }
    // Implicit `this`: DWARF lists it in debug_locals, the prototype
    // spells it as the first parameter, or an RTTI method marker proves
    // the function is a virtual method of a recovered class. Its class
    // comes from the prototype's qualified name (`int Point::get_y(...)`)
    // or the RTTI marker.
    let mut eff: Vec<HdrParam> = Vec::new();
    let mut rest: &[HdrParam] = &params;
    let explicit_this = params.first().and_then(|p| p.name.as_deref()) == Some("this");
    let locals_this = func.debug_locals.iter().any(|s| s.trim() == "this");
    if explicit_this || locals_this || rtti_class.is_some() {
        let class_lt = if explicit_this {
            params.first().and_then(|p| p.lt).or(rtti_class)
        } else {
            hdr_class_from_qualified(db, proto).or(rtti_class)
        };
        if let Some(lt) = class_lt {
            eff.push(HdrParam {
                text: format!("{} *this", db.local_types[lt].name),
                name: Some("this".to_string()),
                ty_text: format!("{} *", db.local_types[lt].name),
                lt: Some(lt),
                pointer: true,
                reference: false,
            });
            if explicit_this {
                rest = &params[1..];
            }
        }
    }
    eff.extend(rest.iter().cloned());
    // Windows x64 leaf functions can come through the lifter with
    // SysV numbering (rcx = a4) when no >=0x20 frame was seen: the
    // canonical header then lists a1..aN placeholders the body never
    // uses, and only the top `eff.len()` names (aN, aN-1, ...) appear
    // in the body as rcx, rdx, ... Detect exactly that shape and map
    // prototype parameter `i` to lifter name a{N-i} instead of a{i+1}.
    let shift_n = hdr_windows_arg_shift(db, &lines[0].text, &lines[1..], eff.len());
    let lifter_name = |i: usize| match shift_n {
        Some(n) => format!("a{}", n - i),
        None => format!("a{}", i + 1),
    };
    // Variable types by name and lifter name (`aN`), seeded from DWARF
    // frame facts and then from the authoritative prototype.
    let mut var_types: std::collections::HashMap<String, HdrVar> = std::collections::HashMap::new();
    if let Some(frame) = frame {
        for (name, ty) in &frame.var_types {
            if let Some(v) = hdr_var_from_type(db, ty) {
                var_types.insert(name.clone(), v);
            }
        }
        if !has_proto {
            for (i, (pname, _)) in frame.params.iter().enumerate() {
                if let Some((_, ty)) = frame.var_types.iter().find(|(n, _)| n == pname)
                    && let Some(v) = hdr_var_from_type(db, ty)
                {
                    var_types.entry(format!("a{}", i + 1)).or_insert(v);
                }
            }
        }
    }
    for (i, p) in eff.iter().enumerate() {
        let Some(lt) = p.lt else { continue };
        let v = HdrVar {
            lt,
            pointer: p.pointer,
            reference: p.reference,
        };
        var_types.insert(lifter_name(i), v);
        if let Some(n) = &p.name {
            var_types.insert(n.clone(), v);
        }
    }
    // Declarations of LocalType-typed locals (`Point v;`, `Point *v;`).
    for line in &lines[1..] {
        let code = split_line_comment(line.text.trim()).0;
        let code = code.trim();
        if !code.ends_with(';') || code.contains('=') || code.contains('(') {
            continue;
        }
        let body = code.trim_end_matches(';').trim();
        let Some(var) = body.split_whitespace().last() else {
            continue;
        };
        if !hdr_is_ident(var) {
            continue;
        }
        let ty_text = body[..body.len() - var.len()].trim();
        if let Some(lt) = hdr_match_local_type(db, ty_text) {
            var_types.insert(
                var.to_string(),
                HdrVar {
                    lt,
                    pointer: ty_text.contains('*'),
                    reference: ty_text.contains('&'),
                },
            );
        }
    }
    // Simple copies (`v2 = a1;`) propagate the base type, to a fixpoint.
    for _ in 0..=lines.len() {
        let mut changed = false;
        for line in &lines[1..] {
            let code = split_line_comment(line.text.trim()).0;
            let Some((lhs, rhs)) = parse_simple_assign(&code) else {
                continue;
            };
            let rhs = hdr_strip_outer_parens(rhs.trim());
            if var_types.contains_key(&lhs) || !hdr_is_ident(rhs) {
                continue;
            }
            if let Some(v) = var_types.get(rhs) {
                var_types.insert(lhs, *v);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // Renames aN -> prototype name, and the rebuilt header line.
    let mut rename: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (i, p) in eff.iter().enumerate() {
        if let Some(name) = &p.name {
            let a = lifter_name(i);
            if *name != a
                && hdr_is_ident(name)
                && !hdr_is_keyword(name)
                && !rename.values().any(|v| v == name)
            {
                rename.insert(a, name.clone());
            }
        }
    }
    let proto_first = if has_proto { proto } else { &lines[0].text };
    let first_new = if !eff.is_empty() {
        hdr_rebuild_first_line(proto_first, &eff, shift_n)
    } else {
        None
    };
    if !rename.is_empty() && first_new.is_none() {
        return lines; // would leave the header declaring aN the body dropped
    }
    let mut out: Vec<PseudoLine> = Vec::with_capacity(lines.len());
    for (idx, line) in lines.into_iter().enumerate() {
        if idx == 0 {
            let text = first_new.clone().unwrap_or(line.text);
            out.push(PseudoLine::new(line.indent, text, line.addr));
        } else if rename.is_empty() {
            out.push(line);
        } else {
            out.push(PseudoLine::new(
                line.indent,
                hdr_rename_idents(&line.text, &rename),
                line.addr,
            ));
        }
    }
    // Types keyed by the renamed names too, then member accesses.
    let mut renamed_types: std::collections::HashMap<String, HdrVar> =
        std::collections::HashMap::new();
    for (k, v) in &var_types {
        renamed_types.insert(k.clone(), *v);
        if let Some(n) = rename.get(k) {
            renamed_types.insert(n.clone(), *v);
        }
    }
    for (idx, line) in out.iter_mut().enumerate().skip(1) {
        let text = hdr_rewrite_members(&line.text, &renamed_types, db);
        *line = PseudoLine::new(line.indent, text, line.addr);
    }
    out
}

fn hdr_var_from_type(db: &Database, ty: &str) -> Option<HdrVar> {
    let ty = ty.trim();
    if ty.is_empty() {
        return None;
    }
    let lt = hdr_match_local_type(db, ty)?;
    let pointer = ty.contains('*') || ty.contains('[');
    Some(HdrVar {
        lt,
        pointer,
        reference: !pointer && ty.contains('&'),
    })
}

#[derive(Clone)]
struct HdrParam {
    text: String,
    name: Option<String>,
    ty_text: String,
    lt: Option<usize>,
    pointer: bool,
    reference: bool,
}

#[derive(Clone, Copy)]
struct HdrVar {
    lt: usize,
    pointer: bool,
    reference: bool,
}

fn hdr_is_keyword(s: &str) -> bool {
    matches!(
        s,
        "if" | "else"
            | "while"
            | "for"
            | "do"
            | "switch"
            | "return"
            | "sizeof"
            | "goto"
            | "void"
            | "int"
            | "char"
            | "long"
            | "short"
            | "float"
            | "double"
    )
}

fn hdr_is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn hdr_strip_outer_parens(s: &str) -> &str {
    let mut s = s.trim();
    while s.len() >= 2 && s.starts_with('(') && s.ends_with(')') && hdr_paren_wraps(s) {
        s = s[1..s.len() - 1].trim();
    }
    s
}

fn hdr_paren_wraps(s: &str) -> bool {
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i == s.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// Matching `)` for the `(` at `open` in a prototype, quote-aware enough
/// for normalized prototype text.
fn hdr_matching_paren_str(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices().skip_while(|(i, _)| *i < open) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn hdr_split_top_commas(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut angle = 0i32;
    let mut start = 0usize;
    for (i, c) in inner.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '<' => angle += 1,
            '>' => angle = (angle - 1).max(0),
            ',' if depth == 0 && angle == 0 => {
                parts.push(inner[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(inner[start..].to_string());
    parts
}

fn hdr_param_name(part: &str) -> Option<String> {
    // Function pointer: `int (*cb)(int)`.
    if let Some(pos) = part.find("(*") {
        let rest = part[pos + 2..].trim_start_matches([' ', '*']);
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if hdr_is_ident(&name) {
            return Some(name);
        }
    }
    let words: Vec<&str> = part.split_whitespace().collect();
    for (idx, w) in words.iter().enumerate().rev() {
        let led = w.starts_with('*') || w.starts_with('&');
        let core = w.trim_start_matches(['*', '&']);
        let core = core.split('[').next().unwrap_or(core);
        let core = core.trim_end_matches(['*', '&']);
        if idx == 0 && !led {
            continue;
        }
        if core.contains("::") || !hdr_is_ident(core) || hdr_is_keyword(core) {
            continue;
        }
        return Some(core.to_string());
    }
    None
}

fn hdr_remove_word(text: &str, word: &str) -> String {
    let is_id = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut found = None;
    let mut from = 0usize;
    while let Some(rel) = text[from..].find(word) {
        let at = from + rel;
        let before_ok = text[..at].chars().next_back().is_none_or(|c| !is_id(c));
        let after_ok = text[at + word.len()..]
            .chars()
            .next()
            .is_none_or(|c| !is_id(c));
        if before_ok && after_ok {
            found = Some(at);
        }
        from = at + word.len();
    }
    match found {
        Some(at) => format!("{}{}", &text[..at], &text[at + word.len()..])
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
        None => text.to_string(),
    }
}

/// Index into `db.local_types` for a loose C/C++ type text (`Point *`,
/// `const struct Point::Inner &`, `std::vector<int>`), if any.
fn hdr_match_local_type(db: &Database, type_text: &str) -> Option<usize> {
    let mut s = type_text.trim().to_string();
    loop {
        let t = s.trim_start().to_string();
        let first = t.split_whitespace().next().unwrap_or("").to_string();
        if matches!(
            first.as_str(),
            "const"
                | "volatile"
                | "restrict"
                | "static"
                | "extern"
                | "mutable"
                | "typename"
                | "struct"
                | "class"
                | "enum"
                | "union"
        ) {
            s = t[first.len()..].to_string();
        } else {
            s = t;
            break;
        }
    }
    if let Some(at) = s.find('<') {
        s.truncate(at);
    }
    if let Some(at) = s.find('[') {
        s.truncate(at);
    }
    loop {
        let t = s.trim_end().to_string();
        let t = t
            .strip_suffix("const")
            .or_else(|| t.strip_suffix("volatile"))
            .or_else(|| t.strip_suffix("restrict"))
            .map(|x| x.trim_end().to_string())
            .unwrap_or(t);
        let t2 = t.trim_end_matches(['*', '&']).trim_end().to_string();
        if t2 == s.trim_end() {
            s = t2;
            break;
        }
        s = t2;
    }
    let cand: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let cand = cand.trim_start_matches("::").to_string();
    if cand.is_empty() {
        return None;
    }
    let last = cand.rsplit("::").next().unwrap_or(&cand).to_string();
    let exact = db.local_types.iter().position(|t| t.name == cand);
    if exact.is_some() {
        return exact;
    }
    db.local_types.iter().position(|t| {
        let tl = t.name.rsplit("::").next().unwrap_or(&t.name);
        t.name == last || tl == cand || tl == last
    })
}

fn hdr_parse_prototype(db: &Database, proto: &str) -> Option<Vec<HdrParam>> {
    let open = proto.find('(')?;
    let close = hdr_matching_paren_str(proto, open)?;
    let inner = proto[open + 1..close].trim();
    if inner.is_empty() || inner == "void" {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for part in hdr_split_top_commas(inner) {
        let part = part.trim().to_string();
        if part.is_empty() {
            continue;
        }
        if part == "..." {
            out.push(HdrParam {
                text: part,
                name: None,
                ty_text: "...".to_string(),
                lt: None,
                pointer: false,
                reference: false,
            });
            continue;
        }
        let name = hdr_param_name(&part);
        let ty_text = match &name {
            Some(n) => hdr_remove_word(&part, n),
            None => part.clone(),
        };
        let pointer = ty_text.contains('*') || ty_text.contains('[');
        let lt = hdr_match_local_type(db, &ty_text);
        out.push(HdrParam {
            reference: !pointer && ty_text.contains('&'),
            pointer,
            lt,
            ty_text,
            name,
            text: part,
        });
    }
    Some(out)
}

/// Class `LocalType` from a qualified prototype name (`A::B::f` -> `A::B`).
fn hdr_class_from_qualified(db: &Database, proto: &str) -> Option<usize> {
    let pre = &proto[..proto.find('(')?];
    for word in pre.split_whitespace() {
        if word.contains("::") {
            let comps: Vec<&str> = word.split("::").collect();
            if comps.len() >= 2 {
                let class = comps[..comps.len() - 1].join("::");
                if let Some(lt) = hdr_match_local_type(db, &class) {
                    return Some(lt);
                }
            }
        }
    }
    None
}

fn hdr_join_type_name(ty: &str, name: &str) -> String {
    let ty = ty.trim();
    if ty.is_empty() {
        name.to_string()
    } else if ty.ends_with('*') || ty.ends_with('&') {
        format!("{ty}{name}")
    } else {
        format!("{ty} {name}")
    }
}

/// Span `(open, close)` of the canonical argument list in a header
/// line. Demangled names embed their own parameter list
/// (`sum_point(Point*)(__int64 a1)`): that group's suffix starts with
/// `(`, so scanning from the right for a group followed only by an
/// optional `const`, `{` or comment finds the real argument list.
fn hdr_arg_list_span(first: &str) -> Option<(usize, usize)> {
    for open in first
        .match_indices('(')
        .map(|(i, _)| i)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let Some(close) = hdr_matching_paren_str(first, open) else {
            continue;
        };
        let suffix = first[close + 1..].split("//").next().unwrap_or("").trim();
        if suffix.is_empty() || suffix.starts_with("const") || suffix.starts_with('{') {
            return Some((open, close));
        }
    }
    None
}

/// `Some(N)` when a Windows-format function was lifted with SysV
/// argument numbering: the header declares a1..aN (N > eff_len), the
/// body never uses a1, and exactly a{N-eff_len+1}..aN appear in the
/// body (rcx, rdx, ... in MSVC order). Anything else: `None`.
fn hdr_windows_arg_shift(
    db: &Database,
    first: &str,
    body: &[PseudoLine],
    eff_len: usize,
) -> Option<usize> {
    if !matches!(db.format.as_str(), "pe" | "coff" | "ecoff" | "ne") || eff_len == 0 {
        return None;
    }
    let (open, close) = hdr_arg_list_span(first)?;
    let inner = &first[open + 1..close];
    if inner.contains('(') || inner.trim().is_empty() {
        return None;
    }
    let canon: Vec<String> = inner.split(',').map(|p| p.trim().to_string()).collect();
    let n = canon.len();
    if n <= eff_len {
        return None;
    }
    for (i, c) in canon.iter().enumerate() {
        let name = c
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_start_matches(['*', '&']);
        if name != format!("a{}", i + 1) {
            return None;
        }
    }
    let mut used: Vec<usize> = Vec::new();
    for line in body {
        for tok in tokenize(&line.text) {
            if matches!(tok.kind, TokKind::Ident | TokKind::Call)
                && tok.text.len() > 1
                && tok.text.starts_with('a')
                && tok.text[1..].chars().all(|c| c.is_ascii_digit())
            {
                if let Ok(k) = tok.text[1..].parse::<usize>() {
                    if k >= 1 && k <= n && !used.contains(&k) {
                        used.push(k);
                    }
                }
            }
        }
    }
    used.sort_unstable();
    let expect: Vec<usize> = (n - eff_len + 1..=n).collect();
    if used == expect { Some(n) } else { None }
}

/// The header line with prototype parameter text in place of the
/// lifter's `aN` parameters. `None` when the canonical list is not a
/// plain argument list (a function-pointer parameter). `shift_n` is
/// the Windows numbering shift from [`hdr_windows_arg_shift`]: the
/// header then carries exactly the prototype parameters.
fn hdr_rebuild_first_line(first: &str, eff: &[HdrParam], shift_n: Option<usize>) -> Option<String> {
    let (open, close) = hdr_arg_list_span(first)?;
    // Drop a demangled parameter list glued to the name in the
    // prefix (`sum_point(Point*)` -> `sum_point`): a balanced group
    // ending the prefix, its `(` directly after a name character.
    let mut prefix = &first[..open];
    if prefix.ends_with(')') {
        if let Some(dopen) = prefix.rfind('(') {
            let before_ok = prefix[..dopen]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let inner_ok = !prefix[dopen + 1..prefix.len() - 1].contains('(');
            if before_ok && inner_ok {
                prefix = &prefix[..dopen];
            }
        }
    }
    let inner = &first[open + 1..close];
    if inner.contains('(') || inner.contains(')') {
        return None;
    }
    let canon: Vec<String> = if inner.trim().is_empty() {
        Vec::new()
    } else {
        inner.split(',').map(|p| p.trim().to_string()).collect()
    };
    let n = if shift_n.is_some() {
        eff.len()
    } else {
        canon.len().max(eff.len())
    };
    let mut params: Vec<String> = Vec::with_capacity(n);
    for i in 0..n {
        match (eff.get(i), canon.get(i)) {
            (Some(p), _) if p.text == "..." => params.push("...".to_string()),
            (Some(p), Some(c)) => {
                if let Some(name) = &p.name {
                    let spelled = p.text.trim_end().ends_with(name.as_str())
                        || p.text.contains(&format!("{name}["));
                    if spelled {
                        params.push(p.text.clone());
                    } else {
                        params.push(hdr_join_type_name(&p.ty_text, name));
                    }
                } else {
                    let cname = match shift_n {
                        Some(top) => format!("a{}", top - i),
                        None => c
                            .split_whitespace()
                            .last()
                            .unwrap_or("")
                            .trim_start_matches(['*', '&'])
                            .to_string(),
                    };
                    params.push(hdr_join_type_name(&p.ty_text, &cname));
                }
            }
            (Some(p), None) => {
                if let Some(name) = &p.name {
                    params.push(p.text.clone().replace(&format!("{name}"), name));
                    let _ = name;
                } else {
                    params.push(hdr_join_type_name(&p.ty_text, &format!("a{}", i + 1)));
                }
            }
            (None, Some(c)) => params.push(c.clone()),
            (None, None) => {}
        }
    }
    Some(format!(
        "{}({}){}",
        prefix,
        params.join(", "),
        &first[close + 1..]
    ))
}

fn hdr_rename_idents(text: &str, rename: &std::collections::HashMap<String, String>) -> String {
    let toks = tokenize(text);
    let mut out = String::with_capacity(text.len());
    let mut prev: Option<String> = None;
    for tok in &toks {
        if matches!(tok.kind, TokKind::Ident | TokKind::Call)
            && !matches!(prev.as_deref(), Some(".") | Some("->") | Some(":"))
        {
            if let Some(n) = rename.get(&tok.text) {
                out.push_str(n);
                if tok.kind != TokKind::Space {
                    prev = Some(tok.text.clone());
                }
                continue;
            }
        }
        out.push_str(&tok.text);
        if tok.kind != TokKind::Space {
            prev = Some(tok.text.clone());
        }
    }
    out
}

fn hdr_parse_offset(tok: &str) -> Option<i64> {
    let t = tok.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<i64>().ok()
    }
}

/// `base` chain + byte offset (and optional `index * scale` term) parsed
/// from a deref's parenthesised expression tokens (already stripped of
/// spaces).
fn hdr_parse_chain_expr(
    expr: &[(String, TokKind)],
) -> Option<(Vec<(String, String)>, i64, bool, Option<(String, usize)>)> {
    // Strip one outer paren pair around the whole expression.
    let mut e: &[(String, TokKind)] = expr;
    if e.len() >= 2 && e[0].0 == "(" && e[e.len() - 1].0 == ")" {
        let mut depth = 0i32;
        let mut wraps = true;
        for (idx, (t, _)) in e.iter().enumerate() {
            match t.as_str() {
                "(" => depth += 1,
                ")" => {
                    depth -= 1;
                    if depth == 0 && idx != e.len() - 1 {
                        wraps = false;
                    }
                }
                _ => {}
            }
        }
        if wraps && depth == 0 {
            e = &e[1..e.len() - 1];
        }
    }
    if e.is_empty() || e[0].1 != TokKind::Ident || !hdr_is_ident(&e[0].0) {
        return None;
    }
    let mut chain: Vec<(String, String)> = vec![(String::new(), e[0].0.clone())];
    let mut i = 1usize;
    while i + 1 < e.len() && (e[i].0 == "->" || e[i].0 == ".") && e[i + 1].1 == TokKind::Ident {
        chain.push((e[i].0.clone(), e[i + 1].0.clone()));
        i += 2;
    }
    if i == e.len() {
        return Some((chain, 0, false, None));
    }
    // Remaining additive terms: `+ 8`, `+ idx`, `+ idx * 4`, `+ 4 * idx`.
    let mut off = 0i64;
    let mut explicit_plus = false;
    let mut index: Option<(String, usize)> = None;
    let mut chunks: Vec<Vec<(String, TokKind)>> = Vec::new();
    let mut cur: Vec<(String, TokKind)> = Vec::new();
    let mut depth = 0i32;
    while i < e.len() {
        let (tok, kind) = &e[i];
        match tok.as_str() {
            "(" => {
                depth += 1;
                cur.push((tok.clone(), *kind));
            }
            ")" => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
                cur.push((tok.clone(), *kind));
            }
            "+" if depth == 0 => {
                if cur.is_empty() {
                    if chunks.is_empty() {
                        i += 1;
                        continue;
                    }
                    return None;
                }
                chunks.push(std::mem::take(&mut cur));
            }
            _ if depth == 0 && matches!(tok.as_str(), "-" | "/") => {
                return None;
            }
            _ => cur.push((tok.clone(), *kind)),
        }
        i += 1;
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    if depth != 0 {
        return None;
    }
    for mut chunk in chunks {
        while chunk.len() >= 2 && chunk[0].0 == "(" && chunk[chunk.len() - 1].0 == ")" {
            chunk = chunk[1..chunk.len() - 1].to_vec();
        }
        match chunk.as_slice() {
            [(n, TokKind::Number)] => {
                let value = hdr_parse_offset(n)?;
                if value < 0 {
                    return None;
                }
                off += value;
                explicit_plus = true;
            }
            [(name, TokKind::Ident), star, (num, TokKind::Number)]
                if star.0 == "*" && hdr_is_ident(name) =>
            {
                if index.is_some() {
                    return None;
                }
                let scale = hdr_parse_offset(num)?;
                if !(1..=64).contains(&scale) {
                    return None;
                }
                index = Some((name.clone(), scale as usize));
            }
            [(num, TokKind::Number), star, (name, TokKind::Ident)]
                if star.0 == "*" && hdr_is_ident(name) =>
            {
                if index.is_some() {
                    return None;
                }
                let scale = hdr_parse_offset(num)?;
                if !(1..=64).contains(&scale) {
                    return None;
                }
                index = Some((name.clone(), scale as usize));
            }
            [(name, TokKind::Ident)] if hdr_is_ident(name) => {
                if index.is_some() {
                    return None;
                }
                index = Some((name.clone(), 1));
            }
            _ => return None,
        }
    }
    Some((chain, off, explicit_plus, index))
}

fn hdr_matching_tok(toks: &[crate::pseudocode::Token], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, t) in toks.iter().enumerate().skip(open) {
        match t.text.as_str() {
            "(" => depth += 1,
            ")" => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn hdr_prev_non_space(toks: &[crate::pseudocode::Token], mut i: isize) -> Option<usize> {
    while i >= 0 {
        if toks[i as usize].kind != TokKind::Space {
            return Some(i as usize);
        }
        i -= 1;
    }
    None
}

fn hdr_next_non_space(toks: &[crate::pseudocode::Token], mut i: usize) -> Option<usize> {
    while i < toks.len() {
        if toks[i].kind != TokKind::Space {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// True when the `*` at `star` is the RHS of an assignment from a
/// by-value variable of the same `LocalType` (a whole-object copy,
/// where rewriting `*base` to its first field would be wrong).
fn hdr_assign_copies_object(
    toks: &[crate::pseudocode::Token],
    star: usize,
    var_types: &std::collections::HashMap<String, HdrVar>,
    lt: usize,
) -> bool {
    let mut eq: Option<usize> = None;
    let mut i = star;
    while i > 0 {
        i -= 1;
        let t = &toks[i];
        if t.text == ";" || t.text == "{" {
            break;
        }
        if t.kind == TokKind::Punct && t.text == "=" {
            eq = Some(i);
            break;
        }
    }
    let Some(eq) = eq else { return false };
    let Some(lhs) = hdr_prev_non_space(toks, eq as isize - 1) else {
        return false;
    };
    match var_types.get(&toks[lhs].text) {
        Some(v) => v.lt == lt && !v.pointer && !v.reference,
        None => false,
    }
}

/// Parse `head (sep Ident)*` at token `head`: the chain, each step's
/// (separator, name) token indices, and the last name's index.
fn hdr_parse_tok_chain(
    toks: &[crate::pseudocode::Token],
    head: usize,
) -> (Vec<(String, String)>, Vec<(usize, usize)>, usize) {
    let mut chain = vec![(String::new(), toks[head].text.clone())];
    let mut steps = Vec::new();
    let mut cur = head;
    loop {
        let Some(sep) = hdr_next_non_space(toks, cur + 1) else {
            break;
        };
        if toks[sep].text != "->" && toks[sep].text != "." {
            break;
        }
        let Some(name) = hdr_next_non_space(toks, sep + 1) else {
            break;
        };
        if toks[name].kind != TokKind::Ident {
            break;
        }
        chain.push((toks[sep].text.clone(), toks[name].text.clone()));
        steps.push((sep, name));
        cur = name;
    }
    (chain, steps, cur)
}

/// Type context (`LocalType` index, pointer/reference) after resolving
/// a whole `base(.|->)field...` chain; `None` when the base is untyped
/// or a step's field or field type is unknown.
fn hdr_chain_type(
    db: &Database,
    var_types: &std::collections::HashMap<String, HdrVar>,
    chain: &[(String, String)],
) -> Option<(usize, bool)> {
    let first = var_types.get(&chain[0].1)?;
    let mut lt = first.lt;
    let mut is_ptr = first.pointer || first.reference;
    for (_, fname) in &chain[1..] {
        let f = db.local_types[lt].fields.iter().find(|f| f.1 == *fname)?;
        let next = hdr_match_local_type(db, &f.0)?;
        is_ptr = f.0.contains('*') || f.0.contains('&');
        lt = next;
    }
    Some((lt, is_ptr))
}

/// Byte offset of a lifter placeholder field name (`field_4` -> 4).
fn hdr_field_placeholder_offset(name: &str) -> Option<i64> {
    let digits = name.strip_prefix("field_")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// An array field whose byte range covers `off`: `(field name, element
/// index, element stride)`. Ambiguous overlapping array fields return
/// `None` so a union-like share is never guessed.
fn hdr_array_at<'a>(dt: &'a crate::model::LocalType, off: i64) -> Option<(&'a str, usize, usize)> {
    if off < 0 {
        return None;
    }
    let off = off as usize;
    let mut found: Option<(&str, usize, usize)> = None;
    for field in &dt.fields {
        let Some((elem, count)) = type_recovery::parse_array_type(&field.0) else {
            continue;
        };
        let stride = type_recovery::field_width_bytes(elem);
        if stride == 0 {
            continue;
        }
        if off >= field.2 && off < field.2 + stride * count && (off - field.2) % stride == 0 {
            if found.is_some() {
                return None;
            }
            found = Some((field.1.as_str(), (off - field.2) / stride, stride));
        }
    }
    found
}

/// Rewrite `*(base + OFF)` (casts dropped), the pattern lifter's bare
/// `*base`, and its `base->field_OFF` placeholders to
/// `base->field`/`base.field` when `base`'s LocalType has exactly one
/// field at OFF. Repeated to a fixpoint so chains written by an
/// earlier pass resolve in the next.
fn hdr_rewrite_members(
    text: &str,
    var_types: &std::collections::HashMap<String, HdrVar>,
    db: &Database,
) -> String {
    let mut text = text.to_string();
    for _ in 0..64 {
        let toks = tokenize(&text);
        let mut replaced: Option<(usize, usize, String)> = None;
        'outer: for star in 0..toks.len() {
            if toks[star].kind != TokKind::Punct || toks[star].text != "*" {
                continue;
            }
            // Operand position only: a `*` after a value is multiplication.
            if let Some(p) = hdr_prev_non_space(&toks, star as isize - 1) {
                let pt = &toks[p];
                if matches!(
                    pt.kind,
                    TokKind::Ident
                        | TokKind::Call
                        | TokKind::Number
                        | TokKind::Label
                        | TokKind::StringLit
                        | TokKind::CharLit
                ) || matches!(pt.text.as_str(), ")" | "]" | "++" | "--")
                {
                    continue;
                }
            }
            let Some(mut j) = hdr_next_non_space(&toks, star + 1) else {
                continue;
            };
            // Transparent cast: `*(int *)(p + 8)`.
            if toks[j].text == "(" {
                if let Some(close) = hdr_matching_tok(&toks, j) {
                    let inner: Vec<&crate::pseudocode::Token> = toks[j + 1..close]
                        .iter()
                        .filter(|t| t.kind != TokKind::Space)
                        .collect();
                    let cast_like = !inner.is_empty()
                        && inner.iter().all(|t| {
                            matches!(t.kind, TokKind::Type | TokKind::Ident | TokKind::Keyword)
                                || matches!(t.text.as_str(), "*" | "&" | ":" | "::")
                        })
                        && inner
                            .iter()
                            .any(|t| t.kind == TokKind::Type || t.text == "*");
                    if cast_like {
                        if let Some(next) = hdr_next_non_space(&toks, close + 1) {
                            if toks[next].text == "(" {
                                j = next;
                            }
                        }
                    }
                }
            }
            let (chain, off, explicit_plus, index_expr, span_end) = if toks[j].text == "(" {
                let Some(close) = hdr_matching_tok(&toks, j) else {
                    continue;
                };
                let expr: Vec<(String, TokKind)> = toks[j + 1..close]
                    .iter()
                    .filter(|t| t.kind != TokKind::Space)
                    .map(|t| (t.text.clone(), t.kind))
                    .collect();
                let Some((chain, off, explicit_plus, index_expr)) = hdr_parse_chain_expr(&expr)
                else {
                    continue;
                };
                (chain, off, explicit_plus, index_expr, close)
            } else if toks[j].kind == TokKind::Ident {
                // Bare deref `*base` (no parens): offset 0.
                let (chain, _, span_end) = hdr_parse_tok_chain(&toks, j);
                (chain, 0, false, None, span_end)
            } else {
                continue;
            };
            // Resolve the chain's type step by step.
            let Some(first) = var_types.get(&chain[0].1) else {
                continue;
            };
            let mut lt = first.lt;
            let mut is_ptr = first.pointer || first.reference;
            let mut ok = true;
            for (_, fname) in &chain[1..] {
                let Some(f) = db.local_types[lt].fields.iter().find(|f| f.1 == *fname) else {
                    ok = false;
                    break;
                };
                let Some(next) = hdr_match_local_type(db, &f.0) else {
                    ok = false;
                    break;
                };
                is_ptr = f.0.contains('*') || f.0.contains('&');
                lt = next;
            }
            if !ok {
                continue;
            }
            let mut base_text = chain[0].1.clone();
            for (sep, name) in &chain[1..] {
                base_text.push_str(sep);
                base_text.push_str(name);
            }
            let sep = if is_ptr { "->" } else { "." };
            if let Some((index_name, scale)) = index_expr {
                let Some((fname, _, stride)) = hdr_array_at(&db.local_types[lt], off) else {
                    continue;
                };
                if stride != scale || !hdr_is_ident(fname) {
                    continue;
                }
                replaced = Some((
                    star,
                    span_end,
                    format!("{base_text}{sep}{fname}[{index_name}]"),
                ));
                break 'outer;
            }
            let fields: Vec<&(String, String, usize)> = db.local_types[lt]
                .fields
                .iter()
                .filter(|f| f.2 == off as usize)
                .collect();
            if fields.len() == 1 {
                let field = fields[0];
                if !hdr_is_ident(&field.1) {
                    continue;
                }
                if type_recovery::parse_array_type(&field.0).is_some() {
                    replaced = Some((star, span_end, format!("{base_text}{sep}{}[0]", field.1)));
                    break 'outer;
                }
                if off == 0 {
                    if hdr_match_local_type(db, &field.0).is_some() {
                        continue;
                    }
                    if !explicit_plus && hdr_assign_copies_object(&toks, star, var_types, lt) {
                        continue;
                    }
                }
                replaced = Some((star, span_end, format!("{base_text}{sep}{}", field.1)));
                break 'outer;
            }
            if fields.is_empty()
                && let Some((fname, idx, _)) = hdr_array_at(&db.local_types[lt], off)
                && hdr_is_ident(fname)
            {
                replaced = Some((star, span_end, format!("{base_text}{sep}{fname}[{idx}]")));
                break 'outer;
            }
        }
        if replaced.is_none() {
            'heads: for head in 0..toks.len() {
                if toks[head].kind != TokKind::Ident {
                    continue;
                }
                if let Some(p) = hdr_prev_non_space(&toks, head as isize - 1) {
                    if matches!(toks[p].text.as_str(), "." | "->") {
                        continue; // mid-chain
                    }
                }
                let (chain, steps, _) = hdr_parse_tok_chain(&toks, head);
                if chain.len() < 2 {
                    continue;
                }
                let last = &chain[chain.len() - 1].1;
                let Some(off) = hdr_field_placeholder_offset(last) else {
                    continue;
                };
                let Some((lt, is_ptr)) = hdr_chain_type(db, var_types, &chain[..chain.len() - 1])
                else {
                    continue;
                };
                let fields: Vec<&(String, String, usize)> = db.local_types[lt]
                    .fields
                    .iter()
                    .filter(|f| f.2 == off as usize)
                    .collect();
                let (sep_idx, name_idx) = steps[steps.len() - 1];
                let has_bracket = toks.get(name_idx + 1).is_some_and(|t| t.text == "[");
                if has_bracket {
                    continue;
                }
                if fields.len() == 1 {
                    let field = fields[0];
                    if !hdr_is_ident(&field.1) {
                        continue;
                    }
                    let sep = if is_ptr { "->" } else { "." };
                    if type_recovery::parse_array_type(&field.0).is_some() {
                        replaced = Some((sep_idx, name_idx, format!("{sep}{}[0]", field.1)));
                        break 'heads;
                    }
                    if field.1 == *last {
                        continue;
                    }
                    replaced = Some((sep_idx, name_idx, format!("{sep}{}", field.1)));
                    break 'heads;
                }
                if fields.is_empty() {
                    if let Some((fname, idx, _)) = hdr_array_at(&db.local_types[lt], off)
                        && hdr_is_ident(fname)
                    {
                        let sep = if is_ptr { "->" } else { "." };
                        replaced = Some((sep_idx, name_idx, format!("{sep}{fname}[{idx}]")));
                        break 'heads;
                    }
                    if is_ptr {
                        // Known base, no field at this offset: the guessed
                        // placeholder goes back to a plain subscript.
                        replaced = Some((sep_idx, name_idx, format!("[{off}]")));
                        break 'heads;
                    }
                }
            }
        }
        let Some((start, end, repl)) = replaced else {
            break;
        };
        let mut out = String::new();
        for (i, t) in toks.iter().enumerate() {
            if i == start {
                out.push_str(&repl);
            } else if (start..=end).contains(&i) {
                continue;
            } else {
                out.push_str(&t.text);
            }
        }
        text = out;
    }
    text
}

fn named_constant_add(
    by_name: &mut std::collections::HashMap<String, i64>,
    name: &str,
    value: &str,
) {
    let name = name.trim();
    if hdr_is_ident(name) && !hdr_is_keyword(name) {
        if let Some(v) = hdr_parse_offset(value.trim()) {
            by_name.insert(name.to_string(), v);
        }
    }
}

/// Integer-valued DWARF macro constants by value, computed once per
/// database (`Database::named_constants`): every decompile of every
/// function used to rescan all load messages and reparse
/// `.debug_macro`, which is quadratic on a large binary.
fn named_constant_names(db: &Database) -> &std::collections::HashMap<i64, String> {
    db.named_constants
        .get_or_init(|| compute_named_constant_names(db))
}

/// The computation behind [`named_constant_names`]: from the two
/// sources `Database` carries: `[DWARF] macro NAME=value` load
/// messages (`.debug_macro` definitions surfaced at load time) and
/// the `debug_macro`/`debug_str` sections themselves. Only values
/// with exactly one name qualify, and 0/1 never do: substituting
/// those would hide ordinary boolean literals. DWARF enumerators
/// (`Database::enumerators`) are not substituted here.
fn compute_named_constant_names(db: &Database) -> std::collections::HashMap<i64, String> {
    if db.format == "demo" {
        return std::collections::HashMap::new();
    }
    let mut by_name: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    for msg in &db.load_messages {
        if let Some(rest) = msg.strip_prefix("[DWARF] macro ") {
            if let Some((name, value)) = rest.split_once('=') {
                named_constant_add(&mut by_name, name, value);
            }
        }
    }
    let macro_section: &[u8] = db
        .debug_sections
        .iter()
        .find(|(n, _)| n == "debug_macro")
        .map(|(_, d)| d.as_slice())
        .unwrap_or(&[]);
    if !macro_section.is_empty() {
        let str_section: &[u8] = db
            .debug_sections
            .iter()
            .find(|(n, _)| n == "debug_str")
            .map(|(_, d)| d.as_slice())
            .unwrap_or(&[]);
        let macros = crate::symbols::dwarf::parse_debug_macro(macro_section, str_section, false);
        for m in &macros {
            named_constant_add(&mut by_name, &m.name, &m.value);
        }
    }
    let mut by_value: std::collections::HashMap<i64, Vec<String>> =
        std::collections::HashMap::new();
    for (name, v) in by_name {
        by_value.entry(v).or_default().push(name);
    }
    let mut out = std::collections::HashMap::new();
    for (v, names) in by_value {
        if v != 0 && v != 1 && names.len() == 1 {
            out.insert(v, names.into_iter().next().unwrap());
        }
    }
    out
}

/// Replace whole-assignment literals (`v = 100;`) and comparison
/// operands (`v == 42`) with their DWARF macro names; literals inside
/// larger expressions (indexed addressing, arithmetic) stay numeric.
fn named_constants_in_line(text: &str, names: &std::collections::HashMap<i64, String>) -> String {
    let toks = tokenize(text);
    let sig: Vec<usize> = toks
        .iter()
        .enumerate()
        .filter(|(_, t)| t.kind != TokKind::Space && t.kind != TokKind::Comment)
        .map(|(i, _)| i)
        .collect();
    let is_cmp = |i: Option<usize>| {
        i.map(|p| matches!(toks[p].text.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">="))
            .unwrap_or(false)
    };
    let mut replace: std::collections::HashMap<usize, String> = std::collections::HashMap::new();
    for (pos, &ti) in sig.iter().enumerate() {
        if toks[ti].kind != TokKind::Number {
            continue;
        }
        let Some(v) = hdr_parse_offset(&toks[ti].text) else {
            continue;
        };
        let Some(name) = names.get(&v) else {
            continue;
        };
        let prev = (pos > 0).then(|| sig[pos - 1]);
        let next = sig.get(pos + 1).copied();
        let assign = prev.map(|p| {
            matches!(
                toks[p].text.as_str(),
                "=" | "+=" | "-=" | "*=" | "/=" | "%="
            )
        });
        let boundary = next.map(|n| toks[n].text == ";").unwrap_or(true);
        if (assign.unwrap_or(false) && boundary) || is_cmp(prev) || is_cmp(next) {
            replace.insert(ti, name.clone());
        }
    }
    if replace.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for (i, t) in toks.iter().enumerate() {
        match replace.get(&i) {
            Some(name) => out.push_str(name),
            None => out.push_str(&t.text),
        }
    }
    out
}

/// Apply DWARF macro names (`named_constant_names`) to decompiled
/// lines below the prototype. Demo lines are curated and untouched.
fn apply_named_constants(db: &Database, lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    if !options::current().dwarf_macro_names {
        return lines;
    }
    let names = named_constant_names(db);
    if names.is_empty() {
        return lines;
    }
    lines
        .into_iter()
        .enumerate()
        .map(|(idx, line)| {
            if idx == 0 {
                return line;
            }
            let text = named_constants_in_line(&line.text, names);
            PseudoLine::new(line.indent, text, line.addr)
        })
        .collect()
}

/// Fold simple loops into structured `while` / `do ... while` forms.
///
/// Recognises the pattern lifter's shapes around one `LABEL_N:`:
///
/// - bottom-tested (only goto to the label is the closing
///   `if (cond) goto LABEL_N;`): with an immediately preceding
///   `if (!cond) goto EXIT;` guard this is `while (cond)`, otherwise
///   the body runs at least once, so it is `do { ... } while (cond);`;
/// - top-tested (exit test as the first body line, `goto LABEL_N;`
///   latch): `while (!exit_cond)`;
/// - `while (1)` latch form: exit guard(s) `if (cond) goto EXIT;`
///   inside the body become `break`, further gotos to the header
///   inside the body become `continue`.
///
/// Internal exit gotos to a single EXIT label are rewritten as `break`
/// in the first two shapes too. Safety - anything else stays `goto`:
/// the label is defined once and entered only by fallthrough (no goto
/// to the header from before it), every other goto to the header is a
/// convertible back-edge/continue inside the body, no goto from outside
/// jumps into the body and none from inside jumps back over the header
/// (laminar nesting), body braces balance (ignoring literals/comments),
/// and a rewritten exit must be fallthrough-adjacent to the latch so
/// `break` lands where `goto EXIT` landed.
pub fn structure_loops(lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    if !options::current().goto_folds {
        return lines;
    }
    let mut lines = lines;
    loop {
        if let Some(out) = fold_rotated_loop(&lines) {
            lines = out;
        } else if let Some(out) = fold_loop_shape(&lines) {
            lines = out;
        } else {
            return lines;
        }
    }
}

fn fold_loop_shape(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let shape = find_loop_shape(lines)?;
    let label_indent = lines[shape.label_idx].indent;
    let label_addr = lines[shape.label_idx].addr;
    let back_addr = lines[shape.back_idx].addr;
    let header = match shape.kind {
        LoopKind::While => format!("while ({}) {{", shape.cond),
        LoopKind::DoWhile => "do {".to_string(),
        LoopKind::While1 => "while (1) {".to_string(),
    };
    let mut out = Vec::with_capacity(lines.len() + 1);
    out.extend(lines[..shape.label_idx].iter().cloned());
    out.push(PseudoLine::new(label_indent, header, label_addr));
    for (idx, line) in lines
        .iter()
        .enumerate()
        .take(shape.back_idx)
        .skip(shape.label_idx + 1)
    {
        if shape.top_idx == Some(idx) {
            continue;
        }
        let text = shape
            .replacements
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| line.text.clone());
        out.push(PseudoLine::new(
            line.indent.saturating_add(1),
            text,
            line.addr,
        ));
    }
    let closer = match shape.kind {
        LoopKind::DoWhile => format!("}} while ({});", shape.cond),
        _ => "}".to_string(),
    };
    out.push(PseudoLine::new(label_indent, closer, back_addr));
    out.extend(lines[shape.back_idx + 1..].iter().cloned());
    Some(out)
}

/// Re-roll a rotated loop: `init; goto TEST; BODY: body; step; TEST:
/// if (cond) goto BODY;` becomes `for (init; cond; step) { body; }` or
/// `while (cond) { body; step; }`. See `find_rotated_loop_shape`.
fn fold_rotated_loop(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let shape = find_rotated_loop_shape(lines)?;
    let indent = lines[shape.body_label_idx].indent;
    let header_addr = lines[shape.body_label_idx].addr;
    let closer_addr = lines[shape.back_idx].addr;
    let for_init = shape.init.as_ref().zip(shape.step.as_ref()).map(
        |((init_line, rhs), (step_line, step_expr))| {
            (
                *init_line,
                *step_line,
                format!("for ({rhs}; {}; {step_expr}) {{", shape.cond),
            )
        },
    );
    let (drop_init, drop_step, header) = match for_init {
        Some((init_line, step_line, header)) => (Some(init_line), Some(step_line), header),
        None => (None, None, format!("while ({}) {{", shape.cond)),
    };
    let mut out = Vec::with_capacity(lines.len() + 1);
    for (idx, line) in lines.iter().enumerate() {
        if idx == shape.entry_goto_idx
            || idx == shape.test_label_idx
            || Some(idx) == drop_init
            || Some(idx) == drop_step
        {
            continue;
        }
        if idx == shape.body_label_idx {
            out.push(PseudoLine::new(indent, &header, header_addr));
            continue;
        }
        if idx == shape.back_idx {
            out.push(PseudoLine::new(indent, "}".to_string(), closer_addr));
            continue;
        }
        if idx < shape.body_label_idx || idx > shape.back_idx {
            out.push(line.clone());
            continue;
        }
        let text = shape
            .replacements
            .get(&idx)
            .cloned()
            .unwrap_or_else(|| line.text.clone());
        if idx < shape.test_label_idx {
            out.push(PseudoLine::new(
                line.indent.saturating_add(1),
                text,
                line.addr,
            ));
        } else {
            out.push(PseudoLine::new(line.indent, text, line.addr));
        }
    }
    Some(out)
}

/// Conservative originality folds on canonical text, after
/// `structure_loops`. The pattern lifter only structures forward
/// jumps over at most 48 clean instructions into an `if`, and the
/// x86 canonical text path never sees the IR passes in `passes.rs`
/// (`expr_prop`/`copy_prop` run on the IR that this path discards),
/// so the remaining shapes are folded here, one at a time, only
/// when the label/temp involved has a single source/use:
///
/// - exit trampoline: every forward `goto L;` /
///   `if (c) goto L;` whose label heads a function-exit block that
///   is just `return ...;` becomes a direct `return`;
/// - trampoline chain: a label whose whole block is one
///   unconditional `goto TARGET;` (and into which nothing falls
///   through) is collapsed by retargeting its gotos;
/// - goto over else: `if (c) goto ELSE; THEN; goto JOIN; ELSE:
///   ELSE; JOIN:` becomes `if (c) { ELSE } else { THEN }`;
/// - single-exit if: `if (c) goto JOIN; BODY; JOIN:` becomes
///   `if (!c) { BODY }`;
/// - single-use temp: `vN = EXPR;` whose only use is later, with
///   no call, label, goto, return or write to an EXPR identifier
///   in between, is inlined at the use (and its declaration, when
///   it is a plain `<type> vN;` line, dropped).
///
/// Anything wider - a label with several goto sources (other than
/// the exit-trampoline and trampoline-chain folds, which rewrite
/// every source), a goto from outside into a region or from inside
/// out of it (other than the folded edge itself), unbalanced
/// braces, an empty branch, a temp used more than once or across a
/// call - stays exactly as written.
/// Every fold removes at least one label or assignment line, so
/// the iteration terminates.
pub fn improve_originality(lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    if !options::current().goto_folds {
        return lines;
    }
    let mut lines = lines;
    loop {
        if let Some(out) = fold_goto_over_else(&lines) {
            lines = out;
        } else if let Some(out) = fold_exit_trampoline(&lines) {
            lines = out;
        } else if let Some(out) = fold_single_exit_if(&lines) {
            lines = out;
        } else if let Some(out) = fold_trampoline_chain(&lines) {
            lines = out;
        } else if let Some(out) = inline_single_use_temp(&lines) {
            lines = out;
        } else {
            return lines;
        }
    }
}

fn label_defs(lines: &[PseudoLine]) -> Vec<(String, usize)> {
    lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| label_def_name(l.text.trim()).map(|n| (n, i)))
        .collect()
}

fn goto_targets(lines: &[PseudoLine]) -> Vec<Option<String>> {
    lines
        .iter()
        .map(|l| goto_target_of(l.text.trim()))
        .collect()
}

fn goto_sources(targets: &[Option<String>], name: &str) -> Vec<usize> {
    targets
        .iter()
        .enumerate()
        .filter(|(_, t)| t.as_deref() == Some(name))
        .map(|(i, _)| i)
        .collect()
}

fn significant(trimmed: &str) -> bool {
    !trimmed.is_empty() && !is_comment_only(trimmed)
}

fn prev_significant(lines: &[PseudoLine], idx: usize) -> Option<usize> {
    let mut k = idx;
    while k > 0 {
        k -= 1;
        if significant(lines[k].text.trim()) {
            return Some(k);
        }
    }
    None
}

fn next_significant(lines: &[PseudoLine], idx: usize) -> Option<usize> {
    (idx + 1..lines.len()).find(|&k| significant(lines[k].text.trim()))
}

/// Text before a `//` comment (outside literals) and the comment
/// including its leading space, or an empty string.
fn split_line_comment(text: &str) -> (String, String) {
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
                let cut = text[..i].trim_end().len();
                return (
                    text[..cut].to_string(),
                    format!(" {}", text[i..].trim_end()),
                );
            }
            _ => {}
        }
        i += 1;
    }
    (text.to_string(), String::new())
}

fn is_terminator(trimmed: &str) -> bool {
    let (code, _) = split_line_comment(trimmed);
    let code = code.trim();
    code.starts_with("return")
        && code[6..]
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || c == ';')
        || code.starts_with("goto ")
        || matches!(code, "break;" | "continue;")
}

/// Every forward goto to a label that heads nothing but a final
/// `return ...;` (only blanks, comments and `}` closers may follow
/// it to the end of the function) becomes that return: a plain
/// `goto L;` becomes the return itself, an `if (c) goto L;` becomes
/// `if (c) return ...;`. The tail return line is dropped only when
/// nothing can fall through into the label; otherwise it stays, now
/// unlabelled, for the fall-through path. A backward source, or a
/// source line that is neither a plain nor a conditional goto to
/// the label (`case v: goto L;` in a switch), leaves the whole
/// shape unfolded.
fn fold_exit_trampoline(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let defs = label_defs(lines);
    let targets = goto_targets(lines);
    for (name, def_idx) in &defs {
        let def_idx = *def_idx;
        if def_indices(&defs, name).len() != 1 {
            continue;
        }
        let sources = goto_sources(&targets, name);
        if sources.is_empty() || sources.iter().any(|&src| src > def_idx) {
            continue;
        }
        let Some(ret_idx) = next_significant(lines, def_idx) else {
            continue;
        };
        let (ret_code, _) = split_line_comment(lines[ret_idx].text.trim());
        let ret_code = ret_code.trim();
        let Some(rest) = ret_code.strip_prefix("return") else {
            continue;
        };
        if !rest
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || c == ';')
        {
            continue;
        }
        let expr = rest.trim().trim_end_matches(';').trim();
        // Function-exit only: nothing but closers after the return.
        if lines[ret_idx + 1..].iter().any(|l| {
            let t = l.text.trim();
            significant(t) && t != "}"
        }) {
            continue;
        }
        let stmt = if expr.is_empty() {
            "return;".to_string()
        } else {
            format!("return {expr};")
        };
        let mut replacements: std::collections::HashMap<usize, String> =
            std::collections::HashMap::new();
        let mut usable = true;
        for &src in &sources {
            let comment = trailing_comment_after(lines[src].text.trim(), name);
            let replacement = match parse_if_goto(lines[src].text.trim()) {
                Some((cond, _)) => format!("if ({cond}) {stmt}{comment}"),
                None => {
                    if goto_target_of(lines[src].text.trim()).as_deref() != Some(name.as_str()) {
                        usable = false;
                        break;
                    }
                    format!("{stmt}{comment}")
                }
            };
            replacements.insert(src, replacement);
        }
        if !usable {
            continue;
        }
        let fallthrough = match prev_significant(lines, def_idx) {
            Some(p) => !is_terminator(lines[p].text.trim()),
            None => true,
        };
        let mut out = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            if i == def_idx || (!fallthrough && i == ret_idx) {
                continue;
            }
            if let Some(replacement) = replacements.get(&i) {
                out.push(PseudoLine::new(line.indent, replacement.clone(), line.addr));
            } else {
                out.push(line.clone());
            }
        }
        return Some(out);
    }
    None
}

/// A trampoline label whose whole block is one unconditional
/// `goto TARGET;` collapses: every plain/conditional goto to the
/// trampoline is retargeted to TARGET and the trampoline block is
/// dropped. Requires: the trampoline label and TARGET are each
/// defined once, nothing else sits between the label and its goto,
/// the goto is the block's only statement (the next significant
/// line is another label or the end), no source is a case-style
/// goto, and nothing can fall through into the trampoline (the
/// preceding significant line is a terminator), so deleting the
/// block cannot reroute a fall-through path.
fn fold_trampoline_chain(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let defs = label_defs(lines);
    let targets = goto_targets(lines);
    for (name, def_idx) in &defs {
        let def_idx = *def_idx;
        if def_indices(&defs, name).len() != 1 {
            continue;
        }
        let Some(goto_idx) = next_significant(lines, def_idx) else {
            continue;
        };
        let goto_text = lines[goto_idx].text.trim();
        if !goto_text.starts_with("goto") {
            continue;
        }
        let Some(target) = goto_target_of(goto_text) else {
            continue;
        };
        if target == *name || def_indices(&defs, &target).len() != 1 {
            continue;
        }
        if let Some(next) = next_significant(lines, goto_idx)
            && !defs.iter().any(|(_, idx)| *idx == next)
        {
            continue;
        }
        let Some(prev) = prev_significant(lines, def_idx) else {
            continue;
        };
        if !is_terminator(lines[prev].text.trim()) {
            continue;
        }
        let sources = goto_sources(&targets, name);
        if sources.is_empty() {
            continue;
        }
        let mut replacements: std::collections::HashMap<usize, String> =
            std::collections::HashMap::new();
        let mut usable = true;
        for &src in &sources {
            let comment = trailing_comment_after(lines[src].text.trim(), name);
            let replacement = match parse_if_goto(lines[src].text.trim()) {
                Some((cond, _)) => format!("if ({cond}) goto {target};{comment}"),
                None => {
                    if goto_target_of(lines[src].text.trim()).as_deref() != Some(name.as_str()) {
                        usable = false;
                        break;
                    }
                    format!("goto {target};{comment}")
                }
            };
            replacements.insert(src, replacement);
        }
        if !usable {
            continue;
        }
        let mut out = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            if i == def_idx || i == goto_idx {
                continue;
            }
            if let Some(replacement) = replacements.get(&i) {
                out.push(PseudoLine::new(line.indent, replacement.clone(), line.addr));
            } else {
                out.push(line.clone());
            }
        }
        return Some(out);
    }
    None
}

/// `if (c) goto ELSE; THEN; goto JOIN; ELSE: ELSE; JOIN:` ->
/// `if (c) { ELSE } else { THEN }`. Each label must be defined once
/// with exactly the one folded goto as its source, both branches
/// non-empty, braces balanced, and no other goto may cross between
/// the branches or in/out of the whole region.
fn fold_goto_over_else(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let defs = label_defs(lines);
    let targets = goto_targets(lines);
    for src in 0..lines.len() {
        let Some((cond, else_name)) = parse_if_goto(lines[src].text.trim()) else {
            continue;
        };
        if goto_sources(&targets, &else_name) != [src] {
            continue;
        }
        let else_defs = def_indices(&defs, &else_name);
        if else_defs.len() != 1 {
            continue;
        }
        let else_idx = else_defs[0];
        if else_idx <= src {
            continue;
        }
        // THEN ends at the unconditional goto right before ELSE.
        let Some(then_goto) = prev_significant(lines, else_idx) else {
            continue;
        };
        if then_goto <= src {
            continue;
        }
        let Some(join_name) = goto_target_of(lines[then_goto].text.trim()) else {
            continue;
        };
        if parse_if_goto(lines[then_goto].text.trim()).is_some() {
            continue;
        }
        if goto_sources(&targets, &join_name) != [then_goto] {
            continue;
        }
        let join_defs = def_indices(&defs, &join_name);
        if join_defs.len() != 1 {
            continue;
        }
        let join_idx = join_defs[0];
        if join_idx <= else_idx {
            continue;
        }
        let then_nonempty = (src + 1..then_goto).any(|k| significant(lines[k].text.trim()));
        let else_nonempty = (else_idx + 1..join_idx).any(|k| significant(lines[k].text.trim()));
        if !then_nonempty || !else_nonempty {
            continue;
        }
        if !braces_balanced(lines, src + 1, then_goto)
            || !braces_balanced(lines, else_idx + 1, join_idx)
        {
            continue;
        }
        if !region_laminar(
            &defs,
            &targets,
            src,
            join_idx,
            &[(src, else_idx), (then_goto, join_idx)],
        ) {
            continue;
        }
        // No goto between the THEN and ELSE sub-regions either.
        let mut cross = false;
        for (s, target) in targets.iter().enumerate() {
            if s <= src || s >= join_idx {
                continue;
            }
            let Some(target) = target else { continue };
            for d in def_indices(&defs, target) {
                if (s < then_goto && d > else_idx && d < join_idx)
                    || (s > else_idx && d > src && d < then_goto)
                {
                    cross = true;
                }
            }
        }
        if cross {
            continue;
        }
        let indent = lines[src].indent;
        let comment = trailing_comment_after(lines[src].text.trim(), &else_name);
        let mut out = Vec::with_capacity(lines.len() + 1);
        out.extend(lines[..src].iter().cloned());
        out.push(PseudoLine::new(
            indent,
            format!("if ({cond}) {{{comment}"),
            lines[src].addr,
        ));
        push_reindented(&mut out, &lines[else_idx + 1..join_idx]);
        out.push(PseudoLine::new(indent, "} else {", lines[else_idx].addr));
        push_reindented(&mut out, &lines[src + 1..then_goto]);
        out.push(PseudoLine::new(indent, "}", lines[then_goto].addr));
        out.extend(lines[join_idx + 1..].iter().cloned());
        return Some(out);
    }
    None
}

/// `if (c) goto JOIN; BODY; JOIN:` -> `if (!c) { BODY }`, under the
/// same single-source and laminar conditions, with a non-empty,
/// brace-balanced body.
fn fold_single_exit_if(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let defs = label_defs(lines);
    let targets = goto_targets(lines);
    for src in 0..lines.len() {
        let Some((cond, join_name)) = parse_if_goto(lines[src].text.trim()) else {
            continue;
        };
        if goto_sources(&targets, &join_name) != [src] {
            continue;
        }
        let join_defs = def_indices(&defs, &join_name);
        if join_defs.len() != 1 {
            continue;
        }
        let join_idx = join_defs[0];
        if join_idx <= src {
            continue;
        }
        if !(src + 1..join_idx).any(|k| significant(lines[k].text.trim())) {
            continue;
        }
        if !braces_balanced(lines, src + 1, join_idx) {
            continue;
        }
        if !region_laminar(&defs, &targets, src, join_idx, &[(src, join_idx)]) {
            continue;
        }
        let indent = lines[src].indent;
        let comment = trailing_comment_after(lines[src].text.trim(), &join_name);
        let mut out = Vec::with_capacity(lines.len() + 1);
        out.extend(lines[..src].iter().cloned());
        out.push(PseudoLine::new(
            indent,
            format!("if ({}) {{{comment}", negate_cond(&cond)),
            lines[src].addr,
        ));
        push_reindented(&mut out, &lines[src + 1..join_idx]);
        out.push(PseudoLine::new(indent, "}", lines[src].addr));
        out.extend(lines[join_idx + 1..].iter().cloned());
        return Some(out);
    }
    None
}

fn push_reindented(out: &mut Vec<PseudoLine>, region: &[PseudoLine]) {
    for line in region {
        if significant(line.text.trim()) {
            out.push(PseudoLine::new(
                line.indent.saturating_add(1),
                line.text.clone(),
                line.addr,
            ));
        } else {
            out.push(line.clone());
        }
    }
}

/// Every goto to a label defined strictly inside `(lo, hi)` must
/// come from inside the region, and every goto from inside must
/// stay inside - except the `(src, def)` edges in `allowed`.
fn region_laminar(
    defs: &[(String, usize)],
    targets: &[Option<String>],
    lo: usize,
    hi: usize,
    allowed: &[(usize, usize)],
) -> bool {
    for (s, target) in targets.iter().enumerate() {
        let Some(target) = target else { continue };
        for d in def_indices(defs, target) {
            if allowed.contains(&(s, d)) {
                continue;
            }
            let src_in = s > lo && s < hi;
            let def_in = d > lo && d < hi;
            if src_in && !def_in {
                return false;
            }
            if !src_in && s != lo && def_in {
                return false;
            }
        }
    }
    true
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// Whole-word `(start, end)` occurrences of `name` in code text,
/// ignoring string/char literals.
fn ident_occurrences(code: &str, name: &str) -> Vec<(usize, usize)> {
    let bytes = code.as_bytes();
    let mut found = Vec::new();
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
            _ if is_ident_start(c) => {
                let start = i;
                while i < bytes.len() && is_ident_char(bytes[i]) {
                    i += 1;
                }
                if &code[start..i] == name {
                    found.push((start, i));
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    found
}

/// Identifier tokens (outside literals) in code text.
fn ident_tokens(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut out = Vec::new();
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
            _ if is_ident_start(c) => {
                let start = i;
                while i < bytes.len() && is_ident_char(bytes[i]) {
                    i += 1;
                }
                out.push(code[start..i].to_string());
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// True when code text calls something: an identifier (other than
/// a control keyword) directly followed by `(`.
fn has_call_like(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            let word = &code[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if bytes.get(j) == Some(&b'(')
                && !matches!(
                    word,
                    "if" | "while" | "for" | "switch" | "sizeof" | "return"
                )
            {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

fn is_temp_name(name: &str) -> bool {
    name.len() > 1 && name.starts_with('v') && name[1..].chars().all(|c| c.is_ascii_digit())
}

/// `(lhs, rhs)` of a plain `lhs = rhs;` line (code part only).
/// Compound assigns, `==` and assignment-shaped RHS bail.
fn parse_simple_assign(code: &str) -> Option<(String, String)> {
    let code = code.trim().trim_end_matches(';').trim();
    let bytes = code.as_bytes();
    let mut depth = 0i32;
    let mut eq = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth == 0 => {
                let prev = bytes.get(i.wrapping_sub(1)).copied();
                let next = bytes.get(i + 1).copied();
                if next != Some(b'=')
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
                    eq = Some(i);
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let eq = eq?;
    let lhs = code[..eq].trim();
    if lhs.is_empty() || !is_ident_start(lhs.as_bytes()[0]) || !lhs.bytes().all(is_ident_char) {
        return None;
    }
    let rhs = code[eq + 1..].trim();
    if rhs.is_empty() {
        return None;
    }
    // No nested assignment: a bare `=` in the RHS disqualifies.
    let rb = rhs.as_bytes();
    for k in 0..rb.len() {
        if rb[k] == b'='
            && rb.get(k + 1) != Some(&b'=')
            && !matches!(rb.get(k.wrapping_sub(1)), Some(b'=' | b'!' | b'<' | b'>'))
        {
            return None;
        }
    }
    Some((lhs.to_string(), rhs.to_string()))
}

/// A plain declaration line for `name`: `<words> name;` with no
/// assignment and no call in it.
fn decl_line_for(code: &str, name: &str) -> bool {
    let code = code.trim();
    if !code.ends_with(';') || code.contains('=') || code.contains('(') {
        return false;
    }
    let mut words = code.trim_end_matches(';').split_whitespace();
    let first = words.next();
    if matches!(
        first,
        Some(
            "return"
                | "goto"
                | "if"
                | "else"
                | "break"
                | "continue"
                | "case"
                | "default"
                | "switch"
                | "while"
                | "for"
                | "do"
        )
    ) {
        return false;
    }
    let last = words.next_back();
    last == Some(name) && first.is_some()
}

/// Inline `vN = EXPR;` at its sole later use. See the safety list
/// on `improve_originality`; an inlined declaration is dropped.
fn inline_single_use_temp(lines: &[PseudoLine]) -> Option<Vec<PseudoLine>> {
    let codes: Vec<String> = lines
        .iter()
        .map(|l| split_line_comment(l.text.trim()).0)
        .collect();
    let assigns: Vec<Option<(String, String)>> =
        codes.iter().map(|c| parse_simple_assign(c)).collect();
    for (i, assign) in assigns.iter().enumerate() {
        let Some((name, rhs)) = assign else {
            continue;
        };
        if !is_temp_name(name) {
            continue;
        }
        // Defined exactly once, never self-referential.
        if assigns
            .iter()
            .flatten()
            .filter(|(lhs, _)| lhs == name)
            .count()
            != 1
        {
            continue;
        }
        let rhs_code = rhs.as_str();
        if rhs_code.contains("++")
            || rhs_code.contains("--")
            || has_call_like(rhs_code)
            || goto_target_of(rhs_code.trim()).is_some()
        {
            continue;
        }
        // Occurrences outside the definition and a plain decl.
        let mut decl_idx = None;
        let mut uses: Vec<(usize, usize, usize)> = Vec::new(); // (line, start, end)
        let mut bail = false;
        for (idx, code) in codes.iter().enumerate() {
            if idx == i {
                if !ident_occurrences(code, name).is_empty() {
                    // Only the LHS occurrence itself may appear.
                    let occ = ident_occurrences(code, name);
                    if occ.len() != 1 || occ[0].0 != code.find(name).unwrap_or(usize::MAX) {
                        bail = true;
                    }
                }
                continue;
            }
            if decl_line_for(code, name) {
                if decl_idx.is_some() {
                    bail = true;
                }
                decl_idx = Some(idx);
                continue;
            }
            for (s, e) in ident_occurrences(code, name) {
                uses.push((idx, s, e));
            }
        }
        if bail || uses.len() != 1 {
            continue;
        }
        let (use_idx, start, end) = uses[0];
        if use_idx < i {
            continue;
        }
        let use_code = &codes[use_idx];
        // Member access / label-colon positions are not plain uses.
        if use_code[start.saturating_sub(1)..start].ends_with('.')
            || use_code[end..].trim_start().starts_with(':')
        {
            continue;
        }
        let rhs_idents: Vec<String> = ident_tokens(rhs_code);
        // No intervening side effects: calls, labels, gotos,
        // returns, writes to RHS identifiers, ++/-- on them.
        let mut unsafe_between = false;
        for between in &codes[i + 1..use_idx] {
            let t = between.trim();
            if t.is_empty() {
                continue;
            }
            if label_def_name(t).is_some()
                || goto_target_of(t).is_some()
                || t.starts_with("return")
                || has_call_like(t)
            {
                unsafe_between = true;
                break;
            }
            if let Some((lhs, _)) = parse_simple_assign(t) {
                if rhs_idents.contains(&lhs) {
                    unsafe_between = true;
                    break;
                }
            }
            if (t.contains("++") || t.contains("--"))
                && rhs_idents
                    .iter()
                    .any(|id| !ident_occurrences(t, id).is_empty())
            {
                unsafe_between = true;
                break;
            }
        }
        if unsafe_between {
            continue;
        }
        // The first statement of a goto-targeted block is not inlined
        // into its trailing return: that would turn a labelled block
        // with code into a bare return tail.
        if codes[use_idx].trim().starts_with("return") {
            if let Some(prev) = prev_significant(&lines, i) {
                if let Some(label) = label_def_name(lines[prev].text.trim()) {
                    if goto_sources(&goto_targets(&lines), &label)
                        .iter()
                        .any(|&s| s < prev)
                    {
                        continue;
                    }
                }
            }
        }
        let single_token = !rhs_code.contains(|c: char| c.is_whitespace())
            && rhs_code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$'));
        let replacement = if single_token {
            rhs_code.to_string()
        } else {
            format!("({rhs_code})")
        };
        let (_, comment) = split_line_comment(lines[use_idx].text.trim());
        let new_use_code = format!("{}{}{}", &use_code[..start], replacement, &use_code[end..]);
        let mut out = Vec::with_capacity(lines.len() - 1);
        for (idx, line) in lines.iter().enumerate() {
            if idx == i || Some(idx) == decl_idx {
                continue;
            }
            if idx == use_idx {
                out.push(PseudoLine::new(
                    line.indent,
                    format!("{}{}", new_use_code.trim_end(), comment),
                    line.addr,
                ));
            } else {
                out.push(line.clone());
            }
        }
        return Some(out);
    }
    None
}

#[derive(Clone, Copy)]
enum LoopKind {
    While,
    DoWhile,
    While1,
}

struct RotatedLoopShape {
    entry_goto_idx: usize,
    body_label_idx: usize,
    test_label_idx: usize,
    back_idx: usize,
    cond: String,
    /// `(line_idx, rhs)` of the init moved into a `for` header.
    init: Option<(usize, String)>,
    /// `(line_idx, step_text_without_semicolon)` of the step moved into a `for` header.
    step: Option<(usize, String)>,
    replacements: std::collections::HashMap<usize, String>,
}

/// Detect the rotated loop GCC/Clang emit for `for`/`while`:
/// `init; goto TEST; BODY: body; step; TEST: if (cond) goto BODY;`.
/// The header is at the bottom of the linear layout, so `find_loop_shape`
/// (which requires a fallthrough header and no forward goto to it) refuses.
/// Every edge must match this single-entry/single-latch form: no jump into
/// the body or test from outside, no jump from the body back over the
/// header, and at most one exit target, fallthrough-adjacent to the latch.
fn find_rotated_loop_shape(lines: &[PseudoLine]) -> Option<RotatedLoopShape> {
    let defs: Vec<(String, usize)> = label_defs(lines);
    let targets: Vec<Option<String>> = goto_targets(lines);
    for (body_name, body_label_idx) in &defs {
        let body_label_idx = *body_label_idx;
        if def_indices(&defs, body_name).len() != 1 {
            continue;
        }
        let body_gotos: Vec<usize> = goto_sources(&targets, body_name);
        if body_gotos.len() != 1 {
            continue;
        }
        let back_idx = body_gotos[0];
        if back_idx <= body_label_idx + 1 || lines[back_idx].indent == 0 {
            continue;
        }
        let Some((cond, target)) = parse_if_goto(lines[back_idx].text.trim()) else {
            continue;
        };
        if target != *body_name || has_call_like(&cond) {
            continue;
        }
        let Some(entry_goto_idx) = prev_significant(lines, body_label_idx) else {
            continue;
        };
        if target_of_goto(lines[entry_goto_idx].text.trim()).is_none() {
            continue;
        }
        let test_name = goto_target_of(lines[entry_goto_idx].text.trim())?;
        let test_defs = def_indices(&defs, &test_name);
        if test_defs.len() != 1 {
            continue;
        }
        let test_label_idx = test_defs[0];
        if test_label_idx <= body_label_idx || test_label_idx >= back_idx {
            continue;
        }
        for line in &lines[test_label_idx + 1..back_idx] {
            let t = line.text.trim();
            if significant(t) && label_def_name(t).is_none() {
                return None;
            }
        }
        if goto_sources(&targets, &test_name) != vec![entry_goto_idx] {
            continue;
        }
        if !braces_balanced(lines, body_label_idx + 1, back_idx) {
            continue;
        }
        // Laminar edges: the only edge crossing the header is the entry
        // goto to TEST; body lines may only exit forward to one adjacent
        // label, never to a label inside or before the loop.
        let mut crossing = false;
        for (src, target) in targets.iter().enumerate() {
            let Some(target) = target else {
                continue;
            };
            for d in def_indices(&defs, target) {
                if (src < body_label_idx || src > back_idx)
                    && d > body_label_idx
                    && d <= back_idx
                    && !(src == entry_goto_idx && d == test_label_idx)
                {
                    crossing = true;
                }
                if src > body_label_idx && src < back_idx && d <= body_label_idx {
                    crossing = true;
                }
                if src > body_label_idx && src < back_idx && d > body_label_idx && d < back_idx {
                    crossing = true;
                }
            }
        }
        if crossing {
            continue;
        }
        let exits = internal_exit_gotos(&defs, &targets, body_label_idx, back_idx);
        let mut distinct: Vec<&str> = Vec::new();
        for (_, t) in &exits {
            if !distinct.contains(&t.as_str()) {
                distinct.push(t.as_str());
            }
        }
        if distinct.len() > 1 {
            continue;
        }
        let mut replacements: std::collections::HashMap<usize, String> =
            std::collections::HashMap::new();
        if let Some(exit_name) = distinct.first() {
            if exit_def_adjacent(lines, &defs, back_idx, exit_name).is_none() {
                continue;
            }
            add_exit_breaks(
                lines,
                &defs,
                &targets,
                body_label_idx,
                back_idx,
                Some(*exit_name),
                &mut replacements,
            );
        }
        // Optional `for` re-rolling: init immediately before `goto TEST;`
        // and a trailing step on the same variable named in the condition.
        let mut init: Option<(usize, String)> = None;
        let mut step: Option<(usize, String)> = None;
        if let Some(pre_idx) = prev_significant(lines, entry_goto_idx) {
            if targets[pre_idx].is_none()
                && lines[pre_idx].indent == lines[entry_goto_idx].indent
                && next_significant(lines, pre_idx) == Some(entry_goto_idx)
            {
                let (code, _) = split_line_comment(lines[pre_idx].text.trim());
                if let Some((var, rhs)) = parse_simple_assign(&code) {
                    if !has_call_like(&rhs) && !ident_tokens(&rhs).contains(&var) {
                        let cond_idents = ident_tokens(&cond);
                        let step_idx = (body_label_idx + 1..test_label_idx)
                            .rev()
                            .find(|&k| significant(lines[k].text.trim()));
                        if cond_idents.contains(&var)
                            && !cond.contains("++")
                            && !cond.contains("--")
                            && !has_bare_assign(&cond)
                        {
                            if let Some(step_idx) = step_idx {
                                let (step_code, _) =
                                    split_line_comment(lines[step_idx].text.trim());
                                if let Some((step_var, step_text, delta)) =
                                    idioms::parse_step_update(&step_code)
                                {
                                    if step_var == var && delta != 0 && !has_call_like(&step_text) {
                                        let mut written_elsewhere = false;
                                        for k in body_label_idx + 1..test_label_idx {
                                            if k == step_idx {
                                                continue;
                                            }
                                            let (c, _) = split_line_comment(lines[k].text.trim());
                                            if writes_ident(&c, &var) {
                                                written_elsewhere = true;
                                                break;
                                            }
                                        }
                                        if !written_elsewhere {
                                            init = Some((pre_idx, format!("{var} = {rhs}")));
                                            step = Some((step_idx, step_text));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return Some(RotatedLoopShape {
            entry_goto_idx,
            body_label_idx,
            test_label_idx,
            back_idx,
            cond,
            init,
            step,
            replacements,
        });
    }
    None
}

fn has_bare_assign(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'=' {
            let before = i.checked_sub(1).and_then(|j| b.get(j)).copied();
            if b.get(i + 1) != Some(&b'=') && !matches!(before, Some(b'=' | b'!' | b'<' | b'>')) {
                return true;
            }
        }
    }
    false
}

/// Is `name` written by `code` (plain or compound assignment, inc/dec)?
fn writes_ident(code: &str, name: &str) -> bool {
    if let Some((lhs, _)) = parse_simple_assign(code) {
        if lhs == name {
            return true;
        }
    }
    let b = code.as_bytes();
    let nb = name.as_bytes();
    for i in 0..b.len().saturating_sub(nb.len()) {
        if &b[i..i + nb.len()] == nb {
            let before = i.checked_sub(1).and_then(|j| b.get(j)).copied();
            let after = b.get(i + nb.len()).copied();
            let after2 = b.get(i + nb.len() + 1).copied();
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
            // `name = ...` (plain assign not caught by parse_simple_assign
            // because of a complex LHS) is conservative too.
            if after == Some(b'=') && !matches!(before, Some(b'=' | b'!' | b'<' | b'>')) {
                return true;
            }
        }
    }
    false
}

fn target_of_goto(trimmed: &str) -> Option<&str> {
    trimmed.strip_prefix("goto ")
}

struct LoopShape {
    label_idx: usize,
    back_idx: usize,
    /// Exit-test line inside the body (top-tested shape), removed with the latch.
    top_idx: Option<usize>,
    kind: LoopKind,
    cond: String,
    /// Body lines rewritten as `break;` / `continue;` (index -> text).
    replacements: std::collections::HashMap<usize, String>,
}

fn find_loop_shape(lines: &[PseudoLine]) -> Option<LoopShape> {
    let defs: Vec<(String, usize)> = lines
        .iter()
        .enumerate()
        .filter_map(|(i, l)| label_def_name(l.text.trim()).map(|n| (n, i)))
        .collect();
    let targets: Vec<Option<String>> = lines
        .iter()
        .map(|l| goto_target_of(l.text.trim()))
        .collect();
    for (name, label_idx) in &defs {
        let label_idx = *label_idx;
        if def_indices(&defs, name).len() != 1 {
            continue;
        }
        let gotos: Vec<usize> = targets
            .iter()
            .enumerate()
            .filter(|(_, t)| t.as_deref() == Some(name.as_str()))
            .map(|(i, _)| i)
            .collect();
        // Single fallthrough entry: no goto to the header from before it.
        if gotos.is_empty() || gotos.iter().any(|&g| g < label_idx) {
            continue;
        }
        let back_idx = *gotos.iter().max().unwrap();
        if back_idx <= label_idx || lines[back_idx].indent == 0 {
            continue;
        }
        if !braces_balanced(lines, label_idx + 1, back_idx) {
            continue;
        }
        // Laminar body: no goto from outside into the body, and no goto
        // from inside back over the header. Gotos between body lines to
        // labels that stay inside the body are kept as they are.
        let mut crossing = false;
        for (src, target) in targets.iter().enumerate() {
            let Some(target) = target else {
                continue;
            };
            for d in def_indices(&defs, target) {
                if (src < label_idx || src > back_idx) && d > label_idx && d < back_idx {
                    crossing = true;
                }
                if src > label_idx && src < back_idx && d < label_idx {
                    crossing = true;
                }
            }
        }
        if crossing {
            continue;
        }
        let body_lines: Vec<usize> = (label_idx + 1..back_idx)
            .filter(|&k| !lines[k].text.trim().is_empty())
            .collect();
        if body_lines.is_empty() {
            continue;
        }

        if let Some((cond, _)) = parse_if_goto(lines[back_idx].text.trim()) {
            // Bottom-tested: the back-edge is the only goto to the label.
            if gotos.len() != 1 {
                continue;
            }
            let mut replacements: std::collections::HashMap<usize, String> =
                std::collections::HashMap::new();
            add_exit_breaks(
                lines,
                &defs,
                &targets,
                label_idx,
                back_idx,
                None,
                &mut replacements,
            );
            let kind = if has_preheader_guard(lines, &defs, label_idx, back_idx, &cond) {
                LoopKind::While
            } else {
                LoopKind::DoWhile
            };
            return Some(LoopShape {
                label_idx,
                back_idx,
                top_idx: None,
                kind,
                cond,
                replacements,
            });
        }

        // Unconditional latch: the back line is `goto LABEL_N;`.
        if goto_target_of(lines[back_idx].text.trim()).as_deref() != Some(name.as_str()) {
            continue;
        }
        let mut replacements: std::collections::HashMap<usize, String> =
            std::collections::HashMap::new();
        let mut converts = true;
        for &g in &gotos {
            if g == back_idx {
                continue;
            }
            match jump_replacement(&lines[g].text, "continue") {
                Some(text) => {
                    replacements.insert(g, text);
                }
                None => converts = false,
            }
        }
        if !converts {
            continue;
        }
        // Top-tested: exit test as the first real body line.
        let first_idx = body_lines
            .iter()
            .copied()
            .find(|&k| !is_comment_only(lines[k].text.trim()));
        if let Some(top_idx) = first_idx {
            if let Some((exit_cond, exit_name)) = parse_if_goto(lines[top_idx].text.trim()) {
                if exit_def_adjacent(lines, &defs, back_idx, &exit_name).is_some() {
                    if !body_lines.iter().any(|&k| k != top_idx) {
                        continue;
                    }
                    let mut replacements = replacements;
                    add_exit_breaks(
                        lines,
                        &defs,
                        &targets,
                        label_idx,
                        back_idx,
                        Some(&exit_name),
                        &mut replacements,
                    );
                    return Some(LoopShape {
                        label_idx,
                        back_idx,
                        top_idx: Some(top_idx),
                        kind: LoopKind::While,
                        cond: negate_cond(&exit_cond),
                        replacements,
                    });
                }
            }
        }
        // `while (1)` with a single internal exit guard.
        let exits = internal_exit_gotos(&defs, &targets, label_idx, back_idx);
        let mut distinct: Vec<&str> = Vec::new();
        for (_, t) in &exits {
            if !distinct.contains(&t.as_str()) {
                distinct.push(t.as_str());
            }
        }
        if distinct.len() != 1 {
            continue;
        }
        let exit_name = distinct[0].to_string();
        if exit_def_adjacent(lines, &defs, back_idx, &exit_name).is_none() {
            continue;
        }
        add_exit_breaks(
            lines,
            &defs,
            &targets,
            label_idx,
            back_idx,
            Some(&exit_name),
            &mut replacements,
        );
        return Some(LoopShape {
            label_idx,
            back_idx,
            top_idx: None,
            kind: LoopKind::While1,
            cond: "1".to_string(),
            replacements,
        });
    }
    None
}

fn def_indices(defs: &[(String, usize)], name: &str) -> Vec<usize> {
    defs.iter()
        .filter(|(n, _)| n == name)
        .map(|&(_, i)| i)
        .collect()
}

fn is_comment_only(trimmed: &str) -> bool {
    trimmed.starts_with("//") || trimmed.starts_with("/*")
}

/// The exit label must be reachable by falling through from just after
/// the latch: only blank, comment or label lines may intervene. That is
/// what makes a `goto EXIT` (or a removed top exit test) the same edge
/// as `break` / loop exit.
fn exit_def_adjacent(
    lines: &[PseudoLine],
    defs: &[(String, usize)],
    back_idx: usize,
    exit_name: &str,
) -> Option<usize> {
    let mut found = def_indices(defs, exit_name);
    if found.len() != 1 {
        return None;
    }
    let def_idx = found.pop().unwrap();
    if def_idx <= back_idx {
        return None;
    }
    for line in &lines[back_idx + 1..def_idx] {
        let trimmed = line.text.trim();
        if trimmed.is_empty() || is_comment_only(trimmed) || label_def_name(trimmed).is_some() {
            continue;
        }
        return None;
    }
    Some(def_idx)
}

/// Internal gotos (body lines only) to a label defined exactly once,
/// after the latch. Returns `(line_idx, target)` pairs.
fn internal_exit_gotos(
    defs: &[(String, usize)],
    targets: &[Option<String>],
    label_idx: usize,
    back_idx: usize,
) -> Vec<(usize, String)> {
    (label_idx + 1..back_idx)
        .filter_map(|k| {
            let target = targets[k].as_ref()?;
            let defs_of = def_indices(defs, target);
            if defs_of.len() == 1 && defs_of[0] > back_idx {
                Some((k, target.clone()))
            } else {
                None
            }
        })
        .collect()
}

/// Rewrite internal gotos to the chosen exit as `break`, when that exit
/// is fallthrough-adjacent to the latch. No-op otherwise.
fn add_exit_breaks(
    lines: &[PseudoLine],
    defs: &[(String, usize)],
    targets: &[Option<String>],
    label_idx: usize,
    back_idx: usize,
    only: Option<&str>,
    replacements: &mut std::collections::HashMap<usize, String>,
) {
    let exits = internal_exit_gotos(defs, targets, label_idx, back_idx);
    let name: String = match only {
        Some(name) => name.to_string(),
        None => {
            let mut distinct: Vec<&str> = Vec::new();
            for (_, t) in &exits {
                if !distinct.contains(&t.as_str()) {
                    distinct.push(t.as_str());
                }
            }
            if distinct.len() != 1 {
                return;
            }
            distinct[0].to_string()
        }
    };
    if exit_def_adjacent(lines, defs, back_idx, &name).is_none() {
        return;
    }
    for (idx, target) in exits {
        if target == name {
            if let Some(text) = jump_replacement(&lines[idx].text, "break") {
                replacements.insert(idx, text);
            }
        }
    }
}

/// A preheader guard `if (!cond) goto EXIT;` (EXIT defined after the
/// back-edge) immediately before the header licenses the `while` form
/// for a bottom-tested loop; without it the body runs at least once,
/// which is the `do ... while` form.
fn has_preheader_guard(
    lines: &[PseudoLine],
    defs: &[(String, usize)],
    label_idx: usize,
    back_idx: usize,
    cond: &str,
) -> bool {
    let normalize = |s: &str| -> String { s.chars().filter(|c| !c.is_whitespace()).collect() };
    let want = normalize(&negate_cond(cond));
    let mut k = label_idx;
    while k > 0 {
        k -= 1;
        let trimmed = lines[k].text.trim();
        if trimmed.is_empty() || is_comment_only(trimmed) {
            continue;
        }
        if let Some((guard_cond, guard_target)) = parse_if_goto(trimmed) {
            if normalize(&guard_cond) == want {
                let defs_of = def_indices(defs, &guard_target);
                return defs_of.len() == 1 && defs_of[0] > back_idx;
            }
        }
        return false;
    }
    false
}

fn trailing_comment_after(text: &str, target: &str) -> String {
    let needle = format!("goto {target};");
    if let Some(pos) = text.find(&needle) {
        let rest = text[pos + needle.len()..].trim();
        if rest.starts_with("//") || rest.starts_with("/*") {
            return format!(" {rest}");
        }
    }
    String::new()
}

/// `if (cond) goto T;` -> `if (cond) <kw>;`, `goto T;` -> `<kw>;`.
fn jump_replacement(text: &str, keyword: &str) -> Option<String> {
    let trimmed = text.trim();
    let (stmt, target) = match parse_if_goto(trimmed) {
        Some((cond, target)) => (format!("if ({cond}) {keyword};"), target),
        None => {
            let target = goto_target_of(trimmed)?;
            (format!("{keyword};"), target)
        }
    };
    Some(format!(
        "{stmt}{}",
        trailing_comment_after(trimmed, &target)
    ))
}

/// Brace balance over `lines[lo..hi]`, ignoring braces inside string and
/// char literals and `//` / `/* */` comments.
fn braces_balanced(lines: &[PseudoLine], lo: usize, hi: usize) -> bool {
    let mut depth = 0i32;
    let mut in_block_comment = false;
    for line in &lines[lo..hi] {
        let bytes = line.text.as_bytes();
        let mut in_str = false;
        let mut in_char = false;
        let mut escaped = false;
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if in_block_comment {
                if c == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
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
                b'/' if bytes.get(i + 1) == Some(&b'/') => break,
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    in_block_comment = true;
                    i += 1;
                }
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth < 0 {
                        return false;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    depth == 0
}

fn is_label_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("LABEL_") else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn label_def_name(trimmed: &str) -> Option<String> {
    let colon = trimmed.find(':')?;
    let name = &trimmed[..colon];
    if !is_label_name(name) {
        return None;
    }
    let rest = trimmed[colon + 1..].trim();
    if rest.is_empty() || rest.starts_with("//") || rest.starts_with("/*") {
        Some(name.to_string())
    } else {
        None
    }
}

/// Target label of a `goto LABEL_N;` or `if (cond) goto LABEL_N;` line.
/// A trailing comment after the `;` is ignored.
fn goto_target_of(trimmed: &str) -> Option<String> {
    if let Some((_, target)) = parse_if_goto(trimmed) {
        return Some(target);
    }
    let rest = trimmed.strip_prefix("goto")?;
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let rest = rest.trim_start();
    let target = rest[..rest.find(';')?].trim();
    is_label_name(target).then(|| target.to_string())
}

/// `(cond, target)` of an `if (cond) goto LABEL_N;` line.
fn parse_if_goto(trimmed: &str) -> Option<(String, String)> {
    let rest = trimmed.strip_prefix("if")?.trim_start();
    let rest = rest.strip_prefix('(')?;
    let mut depth = 1i32;
    let mut close = None;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let cond = rest[..close].trim();
    if cond.is_empty() {
        return None;
    }
    let target = goto_target_of(rest[close + 1..].trim())?;
    Some((cond.to_string(), target))
}

fn negate_cond(cond: &str) -> String {
    let cond = cond.trim();
    if cond.contains("&&") || cond.contains("||") {
        return format!("!({cond})");
    }
    let ops = [
        ("==", "!="),
        ("!=", "=="),
        ("<=", ">"),
        (">=", "<"),
        ("<", ">="),
        (">", "<="),
    ];
    let mut depth = 0i32;
    for (i, c) in cond.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ if depth == 0 => {
                for (op, neg) in ops {
                    if let Some(rhs) = cond[i..].strip_prefix(op) {
                        let (lhs, rhs) = (cond[..i].trim(), rhs.trim());
                        if !lhs.is_empty() && !rhs.is_empty() {
                            return format!("{lhs} {neg} {rhs}");
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !cond.contains(char::is_whitespace) && !cond.contains('(') {
        format!("{cond} == 0")
    } else {
        format!("!({cond})")
    }
}

/// Hex-Rays style: `__int64 __fastcall f(__int64 a1)`, `v3`, `LABEL_1`,
/// `//` comments, `_QWORD` locals. This is the pattern lifter.
pub struct HexRaysBackend;
impl DecompilerBackend for HexRaysBackend {
    fn id(&self) -> &'static str {
        "hexrays"
    }
    fn name(&self) -> &'static str {
        "Hex-Rays style (pattern lifter)"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        // Real WebAssembly bodies (isa `wasm`, set by the wasm
        // loader) decompile through the stack simulation in
        // `bytecode::webasm`; the generic IR has no wasm operands.
        if db.isa == "wasm" && !func.instructions.is_empty() {
            return webasm::decompile_webasm(db, func);
        }
        let lines = decompile_via_ir(db, func).1;
        // Same textual folds as `canonical_lines`: loop structuring
        // and the originality folds (exit trampolines, trampoline
        // chains, goto-over-else, single-exit ifs, single-use
        // temps). Demo lines are curated; leave them alone.
        let mut lines = if db.format != "demo" {
            let mut lines = structure_loops(improve_originality(structure_loops(lines)));
            idioms::recover_memory_idioms(&mut lines, db.compiler.as_deref());
            lines
        } else {
            lines
        };
        apply_named_constants(db, apply_header_fidelity(db, func, lines))
    }
}

/// Render a LibMatch/catalogue or call-site prototype as the first
/// pseudocode line, adopting the recovered return type and convention
/// qualifier. A convention with no MSVC-style qualifier (SysV/SysV64,
/// Microsoft x64, Pascal, Unknown) removes the lifter's default
/// `__fastcall`; `Vectorcall` emits `__vectorcall`. Debug/header
/// prototypes are never in `db.recovered_prototypes`, so they keep
/// priority.
pub fn adopt_recovered_prototype(db: &Database, func: &Function, lines: &mut Vec<PseudoLine>) {
    let Some(proto) = db.recovered_prototypes.get(&func.addr) else {
        return;
    };
    if func.prototype.trim() != proto.trim() {
        return;
    }
    let Some(first) = lines.first_mut() else {
        return;
    };
    let Some(open) = proto.find('(') else {
        return;
    };
    let prefix = proto[..open].trim_end();
    let name_start = prefix
        .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    let ret_type = prefix[..name_start].trim();
    let Some(space) = first.text.find(char::is_whitespace) else {
        return;
    };
    if ret_type.is_empty() || space == 0 {
        return;
    }
    let rest = first.text[space..].trim_start();
    let conv = db
        .recovered_signature_meta
        .get(&func.addr)
        .and_then(|(_, conv)| crate::signatures::libmatch::SignatureConv::parse(conv));
    let expected = conv.and_then(|conv| conv.prototype_qualifier());
    fn conv_word(s: &str) -> Option<&str> {
        let word = s.split_whitespace().next()?;
        matches!(
            word,
            "__cdecl" | "__stdcall" | "__fastcall" | "__thiscall" | "__vectorcall"
        )
        .then_some(word)
    }
    let tail = match conv_word(rest) {
        Some(old) if expected != Some(old) && (expected.is_some() || conv.is_some()) => {
            rest[old.len()..].trim_start().to_string()
        }
        _ => rest.to_string(),
    };
    if let Some(qual) = expected
        && conv_word(&tail).is_none()
    {
        first.text = format!("{ret_type} {qual} {tail}");
    } else {
        first.text = format!("{ret_type} {tail}");
    }
}

impl HexRaysBackend {
    /// Decompile every function in place (the loader finalize step).
    pub fn decompile_all_pub(db: &mut Database) {
        let backend = HexRaysBackend;
        for i in 0..db.functions.len() {
            let func = db.functions[i].clone();
            let ir = decompile_ir(db, &func);
            let priors = debug_type_priors(db, &func);
            type_recovery::merge_struct_candidates(db, &func, &ir, &priors);
            let mut pseudo = backend.decompile(db, &func);
            adopt_recovered_prototype(db, &func, &mut pseudo);
            let keep_proto = db.recovered_prototypes.contains_key(&func.addr)
                && func.prototype.trim() == db.recovered_prototypes[&func.addr].trim();
            if let Some(first) = pseudo.first()
                && !keep_proto
            {
                db.functions[i].prototype = first.text.clone();
            }
            inject_inlined_comments(db, &func, &mut pseudo);
            db.functions[i].pseudo = pseudo;
        }
    }
}

/// Insert concise `/* inlined ... */` comments at the start address of
/// DWARF inline ranges that fall inside a real decompiled function.
pub(crate) fn inject_inlined_comments(db: &Database, func: &Function, lines: &mut Vec<PseudoLine>) {
    if db.dwarf_inlined.is_empty() || lines.is_empty() || func.instructions.is_empty() {
        return;
    }
    // A function's decoded instruction span can stop short of its DWARF
    // body (undecodable padding or synthetic fixtures), so bound inline
    // addresses by the next real function's entry as well.
    let bound = db
        .functions
        .iter()
        .map(|f| f.addr)
        .filter(|&a| a > func.addr)
        .min()
        .unwrap_or(u64::MAX);
    let mut comments: Vec<(u64, String)> = db
        .dwarf_inlined
        .iter()
        .filter(|inl| inl.addr >= func.addr && inl.addr < bound)
        .map(|inl| {
            let display = crate::symbols::inlined_display_name(inl);
            let args = if inl.arguments.is_empty() {
                String::new()
            } else {
                format!(
                    "({})",
                    inl.arguments
                        .iter()
                        .map(|(n, v)| format!("{n}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            let site = crate::symbols::inlined_call_site(inl)
                .map(|s| format!(" at {s}"))
                .unwrap_or_default();
            (inl.addr, format!("/* inlined {display}{args}{site} */"))
        })
        .collect();
    comments.sort_by_key(|(addr, _)| *addr);
    comments.dedup();
    if comments.is_empty() {
        return;
    }
    let mut out = Vec::with_capacity(lines.len() + comments.len());
    let mut ci = 0;
    for line in lines.drain(..) {
        let addr = line.addr.unwrap_or(0);
        while ci < comments.len() && comments[ci].0 <= addr {
            let (ea, text) = &comments[ci];
            if !out.iter().any(|l: &PseudoLine| l.text == *text) {
                out.push(PseudoLine::new(line.indent, text.clone(), Some(*ea)));
            }
            ci += 1;
        }
        out.push(line);
    }
    while ci < comments.len() {
        let (ea, text) = &comments[ci];
        if !out.iter().any(|l: &PseudoLine| l.text == *text) {
            out.push(PseudoLine::new(1, text.clone(), Some(*ea)));
        }
        ci += 1;
    }
    *lines = out;
}

/// Ghidra style: `undefined8 f(longlong param_1)`, `iVar1`, `FUN_401100`,
/// `LAB_1`, `/* */` comments - the shape of Ghidra's Decompile window.
pub struct GhidraBackend;
impl DecompilerBackend for GhidraBackend {
    fn id(&self) -> &'static str {
        "ghidra"
    }
    fn name(&self) -> &'static str {
        "Ghidra style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        {
            let lines = decompile_via_ir(db, func).1;
            ghidra_style(lines)
        }
    }
}

/// C++ style: Hex-Rays C with demangled names, `this`/`__thiscall` for
/// methods, references kept. (Output flavour over the shared lifter;
/// there is no MSVC/STL type recovery.)
pub struct CppBackend;
impl DecompilerBackend for CppBackend {
    fn id(&self) -> &'static str {
        "cpp"
    }
    fn name(&self) -> &'static str {
        "C++ style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::cpp::decompile(db, func)
    }
}

/// Java style (CFR/Procyon flavour): Java types and names, no pointers,
/// no `goto` (restructured flow stays visible as comments).
pub struct JavaBackend;
impl DecompilerBackend for JavaBackend {
    fn id(&self) -> &'static str {
        "java"
    }
    fn name(&self) -> &'static str {
        "Java style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::java::decompile(db, func)
    }
}

/// Kotlin (JVM) style: `fun name(p: Int): Int {`, `val`/`var`, `when`,
/// provable counted `for` ranges, `println` and `//` comments over the
/// shared IR (see `frontends::kotlin`; no Kotlin metadata is parsed).
pub struct KotlinBackend;
impl DecompilerBackend for KotlinBackend {
    fn id(&self) -> &'static str {
        "kotlin"
    }
    fn name(&self) -> &'static str {
        "Kotlin (JVM) style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::kotlin::decompile(db, func)
    }
}

/// Scala (JVM) style: `def name(p: Int): Int = {`, `val`/`var`,
/// `match`/`case`, explicit `return` and `//` comments over the shared IR
/// (see `frontends::scala`; no Scala Signature/TASTy is parsed).
pub struct ScalaBackend;
impl DecompilerBackend for ScalaBackend {
    fn id(&self) -> &'static str {
        "scala"
    }
    fn name(&self) -> &'static str {
        "Scala (JVM) style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::scala::decompile(db, func)
    }
}

/// C# / .NET style (ILSpy flavour): C# types, `string` for char*, no
/// pointers. Output flavour over the native lifter - there is no
/// ECMA-335 assembly loader in this build.
pub struct CSharpBackend;
impl DecompilerBackend for CSharpBackend {
    fn id(&self) -> &'static str {
        "csharp"
    }
    fn name(&self) -> &'static str {
        "C# / .NET style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::csharp::decompile(db, func)
    }
}

/// VB6 p-code style: `Dim`, `If ... Then`, `End Function`, `GoTo`.
/// Real VB5/VB6 p-code bodies (isa `vb_pcode`) decompile through
/// `bytecode::pcode`; native bodies keep the output flavour over
/// the native lifter (`frontends::vb6`).
pub struct VbBackend;
impl DecompilerBackend for VbBackend {
    fn id(&self) -> &'static str {
        "vb6"
    }
    fn name(&self) -> &'static str {
        "VB6 p-code style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        if matches!(db.isa.as_str(), "vb_pcode" | "vb6" | "vb5") && !func.instructions.is_empty() {
            return pcode::decompile_pcode(db, func);
        }
        frontends::vb6::decompile(db, func)
    }
}

/// Rust style: `fn name(arg1: i64) -> u64`, rust-ish types, demangled names.
pub struct RustBackend;
impl DecompilerBackend for RustBackend {
    fn id(&self) -> &'static str {
        "rust"
    }
    fn name(&self) -> &'static str {
        "Rust style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::rust::decompile(db, func)
    }
}

/// Swift style: `func name(param1: Int) -> Int`, `let`/`var` locals, Swift
/// types, `guard` for provable early returns. Output flavour over the shared
/// IR, not Swift SIL/AST recovery (see `frontends::swift`).
pub struct SwiftBackend;
impl DecompilerBackend for SwiftBackend {
    fn id(&self) -> &'static str {
        "swift"
    }
    fn name(&self) -> &'static str {
        "Swift style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::swift::decompile(db, func)
    }
}

/// Objective-C style: `-[Class selector:]` / `+[Class selector]` method
/// headers and `[receiver selector:arg]` message sends over the shared IR,
/// with `@interface`/`@protocol` comments from exact Mach-O metadata names
/// (see `frontends::objc`).
pub struct ObjCBackend;
impl DecompilerBackend for ObjCBackend {
    fn id(&self) -> &'static str {
        "objc"
    }
    fn name(&self) -> &'static str {
        "Objective-C style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::objc::decompile(db, func)
    }
}

/// Go style: `func name(arg1 int64) int64`, Go types, demangled names.
pub struct GoBackend;
impl DecompilerBackend for GoBackend {
    fn id(&self) -> &'static str {
        "go"
    }
    fn name(&self) -> &'static str {
        "Go style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::go::decompile(db, func)
    }
}

/// Pascal/Delphi style: `function Name(a1: Integer): Integer;`, `var`
/// block, `begin`/`end;`, `Result :=`, `Exit;`. Output flavour over the
/// shared lifter - no Delphi binary format is parsed.
pub struct PascalBackend;
impl DecompilerBackend for PascalBackend {
    fn id(&self) -> &'static str {
        "pascal"
    }
    fn name(&self) -> &'static str {
        "Pascal/Delphi style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::pascal::decompile(db, func)
    }
}

/// BASIC style (PIC-flavoured): `Function name(a1 As Byte) As Long`,
/// `Dim`, `If ... Then`, `End Function`. Output flavour over the
/// shared lifter - ISA-agnostic, no BASIC binary is parsed.
pub struct BasicBackend;
impl DecompilerBackend for BasicBackend {
    fn id(&self) -> &'static str {
        "basic"
    }
    fn name(&self) -> &'static str {
        "BASIC style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::basic::decompile(db, func)
    }
}

/// Ada (GNAT) style: `procedure Put (S : String) is`, `begin`,
/// `end Put;`. Output flavour over the shared lifter - no GNAT
/// object format is parsed here (see `frontends::ada`).
pub struct AdaBackend;
impl DecompilerBackend for AdaBackend {
    fn id(&self) -> &'static str {
        "ada"
    }
    fn name(&self) -> &'static str {
        "Ada (GNAT) style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::ada::decompile(db, func)
    }
}

/// JavaScript (WASM) style: `function name(a0, a1) {`, `let` locals,
/// `Math.*` builtins, `load_i32`/`store_i32` linear-memory helpers.
/// Real WebAssembly bodies (isa `wasm`) decompile through
/// `bytecode::webasm` and are restyled by `frontends::javascript`;
/// native/synthetic bodies take the shared `canonical_lines` flavour.
pub struct JavaScriptBackend;
impl DecompilerBackend for JavaScriptBackend {
    fn id(&self) -> &'static str {
        "javascript"
    }
    fn name(&self) -> &'static str {
        "JavaScript (WASM)"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::javascript::decompile(db, func)
    }
}

/// Fortran 90/95 style: `<type> function name(a1)`, `subroutine name(a1)`,
/// `integer :: v1`, `if (c) then`, `do while (c)`, `call sub(args)`, `!`
/// comments. Output flavour over the shared lifter - no Fortran object
/// format is parsed here (see `frontends::fortran`).
pub struct FortranBackend;
impl DecompilerBackend for FortranBackend {
    fn id(&self) -> &'static str {
        "fortran"
    }
    fn name(&self) -> &'static str {
        "Fortran style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::fortran::decompile(db, func)
    }
}

/// COBOL (IBM/ISO COBOL 85) style: `IDENTIFICATION DIVISION.`,
/// `PROGRAM-ID.`, `01` WORKING-STORAGE `PIC` items, `IF ... THEN` /
/// `END-IF.`, `PERFORM UNTIL` / `PERFORM VARYING`, `MOVE` / `COMPUTE`,
/// `CALL 'name' USING ...`, `* ...` comments. Output flavour over the
/// shared lifter - no COBOL object format is parsed here.
pub struct CobolBackend;
impl DecompilerBackend for CobolBackend {
    fn id(&self) -> &'static str {
        "cobol"
    }
    fn name(&self) -> &'static str {
        "COBOL style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::cobol::decompile(db, func)
    }
}

/// Dart style: `int name(String a1)`, `final`/`var` locals, `//` comments.
/// Output flavour over the shared IR, not Dart Kernel/AST or snapshot
/// bytecode reconstruction (see `frontends::dart`).
pub struct DartBackend;
impl DecompilerBackend for DartBackend {
    fn id(&self) -> &'static str {
        "dart"
    }
    fn name(&self) -> &'static str {
        "Dart style"
    }
    fn decompile(&self, db: &Database, func: &Function) -> Vec<PseudoLine> {
        frontends::dart::decompile(db, func)
    }
}

pub fn by_id(id: &str) -> Box<dyn DecompilerBackend> {
    match id {
        "pascal" | "delphi" => Box::new(PascalBackend),
        "ghidra" => Box::new(GhidraBackend),
        "cpp" => Box::new(CppBackend),
        "java" => Box::new(JavaBackend),
        "kotlin" => Box::new(KotlinBackend),
        "scala" => Box::new(ScalaBackend),
        "csharp" => Box::new(CSharpBackend),
        "vb6" => Box::new(VbBackend),
        "rust" => Box::new(RustBackend),
        "swift" => Box::new(SwiftBackend),
        "objc" => Box::new(ObjCBackend),
        "dart" => Box::new(DartBackend),
        "go" => Box::new(GoBackend),
        "ada" => Box::new(AdaBackend),
        "basic" => Box::new(BasicBackend),
        "javascript" => Box::new(JavaScriptBackend),
        "fortran" => Box::new(FortranBackend),
        "cobol" => Box::new(CobolBackend),
        _ => Box::new(HexRaysBackend),
    }
}

pub fn all() -> Vec<Box<dyn DecompilerBackend>> {
    vec![
        Box::new(HexRaysBackend),
        Box::new(GhidraBackend),
        Box::new(CppBackend),
        Box::new(JavaBackend),
        Box::new(KotlinBackend),
        Box::new(ScalaBackend),
        Box::new(CSharpBackend),
        Box::new(VbBackend),
        Box::new(RustBackend),
        Box::new(SwiftBackend),
        Box::new(ObjCBackend),
        Box::new(DartBackend),
        Box::new(GoBackend),
        Box::new(PascalBackend),
        Box::new(AdaBackend),
        Box::new(BasicBackend),
        Box::new(JavaScriptBackend),
        Box::new(FortranBackend),
        Box::new(CobolBackend),
    ]
}

/// Decompile one function to SSA (ISA-agnostic lift).
pub fn decompile_ssa(func: &crate::model::Function) -> ssa::SsaFunction {
    ssa::lift_to_ssa(func)
}

/// Formatted SSA lines for display.
pub fn decompile_ssa_lines(func: &crate::model::Function) -> Vec<String> {
    ssa::format_ssa(&decompile_ssa(func))
}

/// Decompile one function to SSA through the shared IR (ISA-agnostic).
pub fn decompile_ssa_ir(db: &Database, func: &Function) -> Vec<String> {
    ssa::ir_to_ssa_lines(&decompile_ir(db, func))
}

/// Restyle Hex-Rays lines as Ghidra decompiler output. Token-based, so
/// string contents are never rewritten.
pub fn ghidra_style(lines: Vec<PseudoLine>) -> Vec<PseudoLine> {
    lines
        .into_iter()
        .map(|line| {
            let toks = tokenize(&line.text);
            let mut out = String::new();
            let mut i = 0;
            while i < toks.len() {
                let tok = &toks[i];
                match tok.kind {
                    TokKind::Type => {
                        if tok.text == "unsigned" {
                            let mut j = i + 1;
                            while j < toks.len() && toks[j].kind == TokKind::Space {
                                j += 1;
                            }
                            let repl = if j < toks.len() && toks[j].kind == TokKind::Type {
                                match toks[j].text.as_str() {
                                    "__int8" => Some("uchar"),
                                    "__int16" => Some("ushort"),
                                    "__int64" => Some("undefined8"),
                                    "int" | "__int32" => Some("uint"),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some(r) = repl {
                                out.push_str(r);
                                i = j + 1;
                                continue;
                            }
                            out.push_str("uint");
                        } else {
                            match tok.text.as_str() {
                                "__int64" | "_QWORD" => out.push_str("undefined8"),
                                "__int32" => out.push_str("int"),
                                "__int16" => out.push_str("short"),
                                "__int8" => out.push_str("byte"),
                                "_DWORD" => out.push_str("uint"),
                                "_WORD" => out.push_str("ushort"),
                                "_BYTE" => out.push_str("byte"),
                                "__fastcall" | "__cdecl" | "__stdcall" | "__thiscall" => {
                                    if matches!(toks.get(i + 1), Some(t) if t.kind == TokKind::Space) {
                                        i += 1;
                                    }
                                }
                                other => out.push_str(other),
                            }
                        }
                    }
                    TokKind::Ident | TokKind::Call | TokKind::Label => {
                        out.push_str(&rename_ident(&tok.text));
                    }
                    TokKind::Comment => {
                        let body = tok.text.strip_prefix("//").unwrap_or(&tok.text);
                        out.push_str(&format!("/*{body} */"));
                    }
                    _ => out.push_str(&tok.text),
                }
                i += 1;
            }
            PseudoLine::new(line.indent, out, line.addr)
        })
        .collect()
}

fn rename_ident(name: &str) -> String {
    if let Some(rest) = name.strip_prefix("LABEL_") {
        return format!("LAB_{rest}");
    }
    if let Some(rest) = name.strip_prefix('a') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("param_{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix('v') {
        if !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) {
            return format!("iVar{rest}");
        }
    }
    if let Some(rest) = name.strip_prefix("sub_") {
        return format!("FUN_{rest}");
    }
    if let Some(rest) = name.strip_prefix("loc_") {
        return format!("LAB_{rest}");
    }
    name.to_string()
}
