//! Best-effort pattern lifter: x86-64 instructions in, C-like pseudocode
//! lines out, in the shape Hex-Rays prints (prototype, local declarations
//! with stack comments, `goto LABEL_n` for unstructured flow, structured
//! `if` for the common forward-jump-over-block shape gcc -O0 emits).
//!
//! This is deliberately not a full decompiler: no SSA, no microcode, loops
//! stay `goto`s unless they are the simple forward-if shape. The curated
//! demo database in `crate::sample` carries the polished examples; this
//! lifter handles real files readably.

mod dwarf_locals;
mod fp;
mod generic;
mod parse;
mod x86;

use super::jumptables::{JumpTableInfo, resolve_jump_table};
use crate::ir::{IrBlock, IrStmt};
use crate::model::{Database, Function, InstrKind, Instruction, PseudoLine};
use std::collections::HashMap;

use fp::structured_fp_assign_for;
use generic::generic_lift;
use parse::structured_assign_for;
use x86::Lifter;

pub use parse::split_operands;

#[derive(Clone, Debug)]
struct Mem {
    base: Option<String>,
    index: Option<String>,
    scale: i64,
    disp: i64,
}

#[derive(Clone, Debug)]
struct Pending {
    left: String,
    right: Option<String>,
    /// `true` when the condition is "left != 0" (test reg,reg).
    nonzero: bool,
}

pub fn is_x86(isa: &str) -> bool {
    matches!(
        isa,
        "x86_64" | "i386" | "i486" | "i586" | "pentium" | "x86" | "x86-64"
    )
}

pub fn lift_ir(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
) -> crate::ir::IrFunction {
    lift_ir_db(name, ins, isa, resolve_name, resolve_string, None)
}

/// [`lift_ir`] with the loaded database, so validated jump tables
/// (see `super::jumptables`) resolve to `switch` statements instead
/// of being dropped as indirect jumps.
pub fn lift_ir_with_database(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
    db: &Database,
) -> crate::ir::IrFunction {
    lift_ir_db(name, ins, isa, resolve_name, resolve_string, Some(db))
}

/// Owning function for DWARF locals and jump-table ranges: matched
/// by entry address, then by name.
fn owner_function<'d>(db: &'d Database, name: &str, ins: &[Instruction]) -> Option<&'d Function> {
    let first_addr = ins.first().map(|i| i.addr);
    db.functions
        .iter()
        .find(|f| Some(f.addr) == first_addr)
        .or_else(|| db.functions.iter().find(|f| f.name == name))
}

/// Validated jump tables keyed by indirect-jump index. The range is
/// the owning function's `(addr, end)` when it is known, else the
/// span of the given instructions.
fn resolve_jump_tables(
    db: &Database,
    name: &str,
    ins: &[Instruction],
) -> HashMap<usize, JumpTableInfo> {
    let opts = super::options::current();
    if !opts.jumptable_recovery {
        return HashMap::new();
    }
    let mut jump_tables: HashMap<usize, JumpTableInfo> = HashMap::new();
    let Some(first) = ins.first() else {
        return jump_tables;
    };
    let func_range = match owner_function(db, name, ins) {
        Some(func) if func.end > func.addr => (func.addr, func.end),
        _ => (
            first.addr,
            ins.iter()
                .map(|i| i.addr + i.bytes.len() as u64)
                .max()
                .unwrap_or(first.addr),
        ),
    };
    for (idx, cand) in ins.iter().enumerate() {
        if cand.kind == InstrKind::Jump && cand.target.is_none() {
            if let Some(info) = resolve_jump_table(db, ins, idx, func_range) {
                let over_cap = opts.max_jump_table_entries > 0
                    && info.entries.len() > opts.max_jump_table_entries;
                if !over_cap {
                    jump_tables.insert(idx, info);
                }
            }
        }
    }
    jump_tables
}

fn lift_ir_db(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
    db: Option<&Database>,
) -> crate::ir::IrFunction {
    let lifted = lift_db(name, ins, isa, resolve_name, resolve_string, db);
    let lines = lifted.lines;
    let mut fp_hints = lifted.fp_hints;
    fp_hints.sort_by_key(|(addr, _)| *addr);
    let mut hint_idx = 0usize;
    // Same resolution the text lifter used, keyed by jump address
    // so its `switch` lines can become IR branches below.
    let jump_tables_by_addr: HashMap<u64, JumpTableInfo> = db
        .map(|db| {
            resolve_jump_tables(db, name, ins)
                .into_iter()
                .filter_map(|(idx, info)| ins.get(idx).map(|i| (i.addr, info)))
                .collect()
        })
        .unwrap_or_default();
    let addr = ins.first().map(|i| i.addr).unwrap_or(0);
    // Target address -> label, from the lifter's own `LABEL_n:` lines,
    // so jump-table entries can name the CFG block each case lands in
    // (the numbered labels are assigned in address order by the lifter).
    let mut label_by_addr: HashMap<u64, String> = HashMap::new();
    for line in &lines {
        let t = line.text.trim();
        if let Some((a, label)) = line.addr.zip(t.strip_suffix(':')) {
            if !label.is_empty() && !label.chars().any(|c| c.is_whitespace()) {
                label_by_addr.entry(a).or_insert(label.to_string());
            }
        }
    }
    let mut by_addr: HashMap<u64, &Instruction> = HashMap::new();
    for ins in ins {
        by_addr.entry(ins.addr).or_insert(ins);
    }
    // Structured migration: the text lifters stay the controlling
    // rendering (the x86 lifter's symbolic registers, structured
    // `if`s, declarations). A line is replaced by a typed
    // `Assign` only when it is the plain `dst = ...;` line emitted
    // for a simple binary-arithmetic or load instruction whose
    // operands parse with the helpers below; every other line
    // keeps the previous `Raw` fallback from `from_pseudo`.
    let mut stmts: Vec<IrStmt> = Vec::new();
    let mut in_jump_table = false;
    for line in &lines {
        let t = line.text.trim();
        if t.is_empty() || t == "{" || t == "}" {
            continue;
        }
        if let Some(addr) = line.addr {
            while hint_idx < fp_hints.len() && fp_hints[hint_idx].0 <= addr {
                stmts.push(IrStmt::Raw(fp_hints[hint_idx].1.clone()));
                hint_idx += 1;
            }
        }
        // A validated jump table: one `IrStmt::Switch` carrying the
        // table's cases (values already folded with the bounds idiom's
        // `min` by `resolve_jump_table`) replaces the text lifter's
        // switch/case-goto lines; their label blocks stay and are the
        // blocks the cases name. Without a database `info` is absent
        // and the path below is unchanged.
        if t.starts_with("switch (") {
            if let Some(info) = line.addr.and_then(|a| jump_tables_by_addr.get(&a)) {
                let scrutinee = t
                    .strip_prefix("switch (")
                    .and_then(|r| r.strip_suffix(") {"))
                    .unwrap_or("idx")
                    .to_string();
                let target_label = |target: &u64| {
                    label_by_addr
                        .get(target)
                        .cloned()
                        .unwrap_or_else(|| format!("LABEL_{target:X}"))
                };
                stmts.push(IrStmt::Switch {
                    scrutinee,
                    cases: info
                        .entries
                        .iter()
                        .map(|(value, target)| (*value, target_label(target)))
                        .collect(),
                    default: info.default_target.as_ref().map(target_label),
                });
                in_jump_table = true;
                continue;
            }
        }
        if in_jump_table && (t.starts_with("case ") || t.starts_with("default:")) {
            continue;
        }
        in_jump_table = false;
        let migrated = line
            .addr
            .and_then(|a| by_addr.get(&a).copied())
            .and_then(|ins| structured_fp_assign_for(ins, t).or_else(|| structured_assign_for(ins)))
            .filter(|stmt| match stmt {
                IrStmt::Assign { dst, .. } => t.starts_with(&format!("{} = ", dst.text())),
                _ => false,
            });
        match migrated {
            Some(stmt) => stmts.push(stmt),
            None => stmts.push(IrStmt::Raw(t.to_string())),
        }
    }
    while hint_idx < fp_hints.len() {
        stmts.push(IrStmt::Raw(fp_hints[hint_idx].1.clone()));
        hint_idx += 1;
    }
    crate::ir::IrFunction {
        name: name.to_string(),
        addr,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(addr),
            stmts,
        }],
    }
}

pub fn lift(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
) -> Vec<PseudoLine> {
    lift_db(name, ins, isa, resolve_name, resolve_string, None).lines
}

/// [`lift`] with the loaded database, so validated jump tables
/// resolve to `switch` statements (the segment-blind [`lift`]
/// keeps the previous indirect-jump behaviour).
pub fn lift_with_database(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
    db: &Database,
) -> Vec<PseudoLine> {
    lift_db(name, ins, isa, resolve_name, resolve_string, Some(db)).lines
}

struct LiftOutput {
    lines: Vec<PseudoLine>,
    /// Raw typing-hint statements keyed by instruction address (e.g.
    /// x86 scalar FP compare operands typed through their resolved
    /// lifter variables).
    fp_hints: Vec<(u64, String)>,
}

fn lift_db(
    name: &str,
    ins: &[Instruction],
    isa: &str,
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
    db: Option<&Database>,
) -> LiftOutput {
    if is_x86(isa) {
        let mut lifter = Lifter::new(name, ins, isa, resolve_name, resolve_string, db);
        let lines = lifter.run();
        LiftOutput {
            lines,
            fp_hints: lifter.fp_hints,
        }
    } else {
        LiftOutput {
            lines: generic_lift(name, ins, isa, resolve_name, resolve_string, db),
            fp_hints: Vec::new(),
        }
    }
}
