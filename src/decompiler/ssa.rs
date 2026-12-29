//! SSA lifting over a function's instructions (or shared IR), with real
//! phi nodes. The linear lift still versions names first; then
//! `construct_ssa` rebuilds proper SSA form over a CFG:
//!
//! 1. Basic blocks. The instruction path splits at leaders (branch
//!    targets, which act as labels) and after every jump / conditional
//!    jump / return. The IR path splits at `Label` statements and after
//!    every `Branch` / `Return`. A block's successors come from its
//!    terminator: branch targets resolve by block address, a conditional
//!    branch also falls through (its fallthrough address, else the next
//!    block in layout order), and any other block falls through.
//! 2. Dominators. Cooper et al.'s iterative algorithm ("A Simple, Fast
//!    Dominance Algorithm"): reverse postorder, then repeated
//!    intersection of predecessor immediate dominators (finger walk).
//! 3. Phi insertion. Cytron-style iterated dominance frontier, pruned by
//!    name-level liveness: a phi is placed only where the variable is
//!    live-in. `Phi.args[i]` is the value arriving from `preds[i]`
//!    (reachable predecessors in layout order), filled in during rename.
//! 4. Rename. A dominator-tree walk with a per-variable version stack:
//!    uses are rewritten to the reaching version (version 0 when the
//!    variable was never defined), each definition (phi included) gets
//!    the next per-name version, and stacks are restored on exit. In a
//!    single block (or a fallthrough chain) this reproduces the old
//!    linear numbering exactly.
//! 5. Copy coalescing (`coalesce_copies`, run in
//!    `construct_ssa`, the one path both lifters share): a
//!    conservative single-use copy fold. `d = s` is folded only
//!    when `s` has exactly one use in the whole function (this
//!    copy), `s` and `d` each have exactly one definition, neither
//!    is phi-produced, `s` is defined in the function (a version-0
//!    input keeps its naming copy), `d` is used at least once, the
//!    copy and every use of `d` are in reachable blocks, and `d`
//!    does not occur in `Unknown` operand text (which cannot be
//!    rewritten). At most 50 copies per call. `live_ranges` reports
//!    per-version (display-name) layout-order global statement
//!    indices of first definition and last structured use.
//! 6. Phi coalescing (`coalesce_phis`, after `coalesce_copies` in
//!    `construct_ssa`, which then runs `coalesce_copies` once more
//!    so a copy created by phi reduction can fold): an argument
//!    whose only use is one phi slot has its sole non-phi
//!    definition renamed to the phi destination and its slot
//!    dropped; one remaining argument turns the phi into a copy,
//!    zero removes it. Cyclic (loop-header) and unreachable
//!    blocks, and phi-produced / multi-use arguments, are skipped.
//!
//! Limitations, precisely:
//! - Blocks unreachable from the entry block keep their linear version
//!   numbers untouched, take no phis, and contribute no phi arguments.
//! - Uses hidden inside `Unknown` text are re-versioned only when a
//!   token exactly matches a known definition's display name; memory
//!   operands contribute their base/index variables only. Calls still
//!   define only `rax`, as in the linear lift (no clobber modelling).
//! - A phi in the entry block (a back-edge to the entry address) gets
//!   arguments only for its actual predecessors; there is no virtual
//!   predecessor carrying the version-0 entry values.
//!
//! Status: ESTABLISHED

use crate::ir::{IrFunction, IrStmt, IrValue};
use crate::isa::x86_64::canonical_reg;
use crate::model::{Function, InstrKind, Instruction};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SsaVar {
    pub name: String,
    pub version: u32,
}

impl SsaVar {
    pub fn new(name: impl Into<String>, version: u32) -> Self {
        Self {
            name: name.into(),
            version,
        }
    }

    pub fn display(&self) -> String {
        format!("{}{}", self.name, self.version)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SsaExpr {
    Var(SsaVar),
    Imm(String),
    Mem {
        base: Option<SsaVar>,
        index: Option<SsaVar>,
        scale: i64,
        disp: i64,
        raw: String,
    },
    Op {
        op: String,
        args: Vec<SsaExpr>,
    },
    Unknown(String),
}

impl SsaExpr {
    pub fn display(&self) -> String {
        match self {
            SsaExpr::Var(v) => v.display(),
            SsaExpr::Imm(s) => s.clone(),
            SsaExpr::Mem {
                base,
                index,
                scale,
                disp,
                raw,
            } => {
                if base.is_some() || index.is_some() {
                    let mut s = String::from("[");
                    if let Some(b) = base {
                        s.push_str(&b.display());
                    }
                    if let Some(i) = index {
                        if base.is_some() {
                            s.push_str(" + ");
                        }
                        s.push_str(&i.display());
                        if *scale != 1 {
                            s.push_str(&format!("*{}", scale));
                        }
                    }
                    if *disp > 0 {
                        s.push_str(&format!("+{:#x}", *disp));
                    } else if *disp < 0 {
                        s.push_str(&format!("-{:#x}", (-*disp) as u64));
                    }
                    s.push(']');
                    s
                } else {
                    raw.clone()
                }
            }
            SsaExpr::Op { op, args } => {
                if args.len() == 1 {
                    format!("{}({})", op, args[0].display())
                } else if args.len() == 2 {
                    format!("({} {} {})", args[0].display(), op, args[1].display())
                } else {
                    let inner = args
                        .iter()
                        .map(|a| a.display())
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{}({})", op, inner)
                }
            }
            SsaExpr::Unknown(s) => s.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phi {
    pub dst: SsaVar,
    pub args: Vec<SsaVar>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SsaStmt {
    Assign {
        dst: SsaVar,
        expr: SsaExpr,
    },
    Store {
        addr: SsaExpr,
        value: SsaExpr,
    },
    Load {
        dst: SsaVar,
        addr: SsaExpr,
    },
    Call {
        dst: Option<SsaVar>,
        target: String,
        args: Vec<SsaExpr>,
    },
    Branch {
        cond: Option<SsaExpr>,
        target: Option<u64>,
        fallthrough: Option<u64>,
    },
    Return {
        value: Option<SsaExpr>,
    },
    Phi(Phi),
}

impl SsaStmt {
    pub fn display(&self) -> String {
        match self {
            SsaStmt::Assign { dst, expr } => format!("{} = {}", dst.display(), expr.display()),
            SsaStmt::Store { addr, value } => {
                format!("store({}, {})", addr.display(), value.display())
            }
            SsaStmt::Load { dst, addr } => format!("{} = load({})", dst.display(), addr.display()),
            SsaStmt::Call { dst, target, args } => {
                let args = args
                    .iter()
                    .map(|a| a.display())
                    .collect::<Vec<_>>()
                    .join(", ");
                match dst {
                    Some(d) => format!("{} = call {}({})", d.display(), target, args),
                    None => format!("call {}({})", target, args),
                }
            }
            SsaStmt::Branch {
                cond,
                target,
                fallthrough,
            } => match (cond, target, fallthrough) {
                (Some(c), Some(t), Some(f)) => {
                    format!("br {}, {:#x}, {:#x}", c.display(), t, f)
                }
                (None, Some(t), _) => format!("jmp {:#x}", t),
                (Some(c), Some(t), None) => format!("br {}, {:#x}", c.display(), t),
                _ => "br ?".to_string(),
            },
            SsaStmt::Return { value } => match value {
                Some(v) => format!("ret {}", v.display()),
                None => "ret".to_string(),
            },
            SsaStmt::Phi(phi) => {
                let args = phi
                    .args
                    .iter()
                    .map(|a| a.display())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{} = phi({})", phi.dst.display(), args)
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SsaBlock {
    pub label: String,
    pub addr: Option<u64>,
    pub stmts: Vec<SsaStmt>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SsaFunction {
    pub name: String,
    pub addr: u64,
    pub blocks: Vec<SsaBlock>,
}

pub fn lift_to_ssa(func: &Function) -> SsaFunction {
    let mut lifter = SsaLifter::new();
    lifter.lift(func)
}

pub fn lift_to_ssa_lines(func: &Function) -> Vec<String> {
    format_ssa(&lift_to_ssa(func))
}

/// Build SSA from the shared IR (ISA-agnostic).
pub fn ir_to_ssa(ir: &IrFunction) -> SsaFunction {
    let mut lifter = IrSsaLifter::new();
    lifter.lift(ir)
}

/// Render shared-IR SSA as display lines.
pub fn ir_to_ssa_lines(ir: &IrFunction) -> Vec<String> {
    format_ssa(&ir_to_ssa(ir))
}

pub fn format_ssa(ssa: &SsaFunction) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!("ssa {} @ {:#x}", ssa.name, ssa.addr));
    for block in &ssa.blocks {
        if !block.label.is_empty() {
            match block.addr {
                Some(addr) => out.push(format!("{}: ; {:#x}", block.label, addr)),
                None => out.push(format!("{}:", block.label)),
            }
        }
        for stmt in &block.stmts {
            out.push(format!("  {}", stmt.display()));
        }
    }
    if out.len() == 1 {
        out.push("  ; (no instructions)".to_string());
    }
    out
}

struct SsaLifter {
    versions: HashMap<String, u32>,
}

impl SsaLifter {
    fn new() -> Self {
        Self {
            versions: HashMap::new(),
        }
    }

    fn lift(&mut self, func: &Function) -> SsaFunction {
        // Leaders: the first instruction, every in-function branch
        // target, and the instruction after a jump/return.
        let mut addr_to_idx: HashMap<u64, usize> = HashMap::new();
        for (i, ins) in func.instructions.iter().enumerate() {
            addr_to_idx.insert(ins.addr, i);
        }
        let mut leaders: HashSet<usize> = HashSet::new();
        if !func.instructions.is_empty() {
            leaders.insert(0);
        }
        for (i, ins) in func.instructions.iter().enumerate() {
            if let Some(t) = ins.target {
                if let Some(&j) = addr_to_idx.get(&t) {
                    leaders.insert(j);
                }
            }
            if matches!(
                ins.kind,
                InstrKind::Jump | InstrKind::CondJump | InstrKind::Ret
            ) && i + 1 < func.instructions.len()
            {
                leaders.insert(i + 1);
            }
        }

        let mut blocks: Vec<SsaBlock> = Vec::new();
        let mut block: Option<SsaBlock> = None;
        for (i, ins) in func.instructions.iter().enumerate() {
            if leaders.contains(&i) {
                if let Some(prev) = block.take() {
                    blocks.push(prev);
                }
                let label = if i == 0 {
                    "entry".to_string()
                } else {
                    format!("loc_{:X}", ins.addr)
                };
                block = Some(SsaBlock {
                    label,
                    addr: Some(ins.addr),
                    stmts: Vec::new(),
                });
            }
            if let Some(cur) = block.as_mut() {
                self.lift_ins(ins, func.instructions.get(i + 1), &mut cur.stmts);
            }
        }
        if let Some(b) = block.take() {
            blocks.push(b);
        }
        if blocks.is_empty() {
            blocks.push(SsaBlock {
                label: "entry".to_string(),
                addr: Some(func.addr),
                stmts: Vec::new(),
            });
        }

        construct_ssa(SsaFunction {
            name: func.name.clone(),
            addr: func.addr,
            blocks,
        })
    }

    fn current(&self, name: &str) -> SsaVar {
        let v = self.versions.get(name).copied().unwrap_or(0);
        SsaVar::new(name, v)
    }

    fn def(&mut self, name: &str) -> SsaVar {
        let next = self.versions.get(name).copied().unwrap_or(0) + 1;
        self.versions.insert(name.to_string(), next);
        SsaVar::new(name, next)
    }

    fn use_expr(&mut self, op: &str) -> SsaExpr {
        let t = op.trim();
        if t.is_empty() {
            return SsaExpr::Unknown(String::new());
        }
        if let Some(mem) = parse_mem_expr(t) {
            return self.mem_to_expr(mem);
        }
        if is_imm(t) {
            return SsaExpr::Imm(t.to_string());
        }
        if is_identifier_like(t) {
            let name = normalize_name(t);
            return SsaExpr::Var(self.current(&name));
        }
        // Fallback: split and version identifiers inside complex operand text.
        SsaExpr::Unknown(versioned_text(t, &self.versions))
    }

    fn mem_to_expr(&mut self, mem: MemExpr) -> SsaExpr {
        let base = mem
            .base
            .as_deref()
            .map(|b| self.current(&normalize_name(b)));
        let index = mem
            .index
            .as_deref()
            .map(|b| self.current(&normalize_name(b)));
        SsaExpr::Mem {
            base,
            index,
            scale: mem.scale,
            disp: mem.disp,
            raw: mem.raw,
        }
    }

    fn lift_ins(&mut self, ins: &Instruction, next: Option<&Instruction>, out: &mut Vec<SsaStmt>) {
        let m = ins.mnemonic.as_str();
        let ops = split_operands(&ins.operands);

        match ins.kind {
            InstrKind::Ret => {
                let value = Some(SsaExpr::Var(self.current("rax")));
                out.push(SsaStmt::Return { value });
                return;
            }
            InstrKind::Jump => {
                out.push(SsaStmt::Branch {
                    cond: None,
                    target: ins.target,
                    fallthrough: None,
                });
                return;
            }
            InstrKind::CondJump => {
                let cond = self.pending_cond(m);
                let fallthrough = next.map(|n| n.addr);
                out.push(SsaStmt::Branch {
                    cond,
                    target: ins.target,
                    fallthrough,
                });
                return;
            }
            InstrKind::Nop => return,
            _ => {}
        }

        // call
        if m == "call" {
            let target = ops.get(0).cloned().unwrap_or_else(|| ins.text());
            let args = self.call_args();
            let dst = Some(self.def("rax"));
            out.push(SsaStmt::Call { dst, target, args });
            return;
        }

        // compare/test: no def, but we can materialize a condition temp for readability
        if m == "cmp" || m == "test" || m == "ucomisd" || m == "comisd" {
            let lhs = ops
                .get(0)
                .map(|o| self.use_expr(o))
                .unwrap_or(SsaExpr::Unknown("?".into()));
            let rhs = ops
                .get(1)
                .map(|o| self.use_expr(o))
                .unwrap_or(SsaExpr::Unknown("?".into()));
            let op = if m == "test" { "&" } else { "cmp" }.to_string();
            let dst = self.def("cc");
            out.push(SsaStmt::Assign {
                dst,
                expr: SsaExpr::Op {
                    op,
                    args: vec![lhs, rhs],
                },
            });
            return;
        }

        // lea is address computation
        if m == "lea" {
            if let (Some(dst_op), Some(src_op)) = (ops.get(0), ops.get(1)) {
                if is_identifier_like(dst_op.trim()) {
                    let src = self.use_expr(src_op);
                    let dst = self.def(&normalize_name(dst_op.trim()));
                    out.push(SsaStmt::Assign {
                        dst,
                        expr: SsaExpr::Op {
                            op: "lea".to_string(),
                            args: vec![src],
                        },
                    });
                }
            }
            return;
        }

        // push/pop
        if m == "push" {
            let val = ops
                .get(0)
                .map(|o| self.use_expr(o))
                .unwrap_or(SsaExpr::Unknown("?".into()));
            let sp = self.current("rsp");
            let sp_new = self.def("rsp");
            out.push(SsaStmt::Assign {
                dst: sp_new.clone(),
                expr: SsaExpr::Op {
                    op: "-".to_string(),
                    args: vec![SsaExpr::Var(sp), SsaExpr::Imm("8".into())],
                },
            });
            out.push(SsaStmt::Store {
                addr: SsaExpr::Var(sp_new),
                value: val,
            });
            return;
        }
        if m == "pop" {
            let sp = self.current("rsp");
            if let Some(dst_op) = ops.get(0) {
                if is_identifier_like(dst_op.trim()) {
                    let dst = self.def(&normalize_name(dst_op.trim()));
                    out.push(SsaStmt::Load {
                        dst,
                        addr: SsaExpr::Var(sp.clone()),
                    });
                }
            }
            let sp_new = self.def("rsp");
            out.push(SsaStmt::Assign {
                dst: sp_new,
                expr: SsaExpr::Op {
                    op: "+".to_string(),
                    args: vec![SsaExpr::Var(sp), SsaExpr::Imm("8".into())],
                },
            });
            return;
        }

        // store: mov [mem], reg/imm
        if is_mov_like(m) && ops.len() == 2 {
            let dst_is_mem = parse_mem_expr(ops[0].trim()).is_some();
            let src_is_mem = parse_mem_expr(ops[1].trim()).is_some();
            if dst_is_mem {
                let addr = self.use_expr(&ops[0]);
                let value = self.use_expr(&ops[1]);
                out.push(SsaStmt::Store { addr, value });
                return;
            }
            if src_is_mem && is_identifier_like(ops[0].trim()) {
                let addr = self.use_expr(&ops[1]);
                let dst = self.def(&normalize_name(ops[0].trim()));
                out.push(SsaStmt::Load { dst, addr });
                return;
            }
        }
        // generic assignment / arithmetic
        if ops.len() == 2
            && is_identifier_like(ops[0].trim())
            && !parse_mem_expr(ops[0].trim()).is_some()
        {
            let dst_name = normalize_name(ops[0].trim());
            let src = self.use_expr(&ops[1]);

            if is_mov_like(m) {
                let dst = self.def(&dst_name);
                out.push(SsaStmt::Assign { dst, expr: src });
                return;
            }

            if is_unary_mut(m) {
                // inc/dec/neg/not: dst = op dst
                let old = self.current(&dst_name);
                let dst = self.def(&dst_name);
                let op = m.to_string();
                out.push(SsaStmt::Assign {
                    dst: dst.clone(),
                    expr: SsaExpr::Op {
                        op,
                        args: vec![SsaExpr::Var(old)],
                    },
                });
                if sets_flags(m) {
                    let cc = self.def("cc");
                    out.push(SsaStmt::Assign {
                        dst: cc,
                        expr: SsaExpr::Op {
                            op: "flags".to_string(),
                            args: vec![SsaExpr::Var(dst)],
                        },
                    });
                }
                return;
            }

            if is_binary_mut(m) {
                let old = self.current(&dst_name);
                let dst = self.def(&dst_name);
                let op = normalize_binop(m).to_string();
                // for shifts, src can be imm/reg
                out.push(SsaStmt::Assign {
                    dst: dst.clone(),
                    expr: SsaExpr::Op {
                        op,
                        args: vec![SsaExpr::Var(old), src],
                    },
                });
                if sets_flags(m) {
                    let cc = self.def("cc");
                    out.push(SsaStmt::Assign {
                        dst: cc,
                        expr: SsaExpr::Op {
                            op: "flags".to_string(),
                            args: vec![SsaExpr::Var(dst)],
                        },
                    });
                }
                return;
            }

            if m.starts_with("cmov") {
                let old = self.current(&dst_name);
                let dst = self.def(&dst_name);
                let cond = self.current("cc");
                out.push(SsaStmt::Assign {
                    dst,
                    expr: SsaExpr::Op {
                        op: m.to_string(),
                        args: vec![SsaExpr::Var(cond), src, SsaExpr::Var(old)],
                    },
                });
                return;
            }

            if m.starts_with("set") {
                let dst = self.def(&dst_name);
                let cond = self.current("cc");
                out.push(SsaStmt::Assign {
                    dst,
                    expr: SsaExpr::Op {
                        op: m.to_string(),
                        args: vec![SsaExpr::Var(cond)],
                    },
                });
                return;
            }

            // imul reg, reg/mem (2-operand) is binary mut; handled above. 3-operand below.
        }

        // 3-operand imul: imul dst, src, imm
        if m == "imul" && ops.len() == 3 && is_identifier_like(ops[0].trim()) {
            let dst_name = normalize_name(ops[0].trim());
            let lhs = self.use_expr(&ops[1]);
            let rhs = self.use_expr(&ops[2]);
            let dst = self.def(&dst_name);
            out.push(SsaStmt::Assign {
                dst,
                expr: SsaExpr::Op {
                    op: "*".to_string(),
                    args: vec![lhs, rhs],
                },
            });
            return;
        }

        // xchg reg, reg
        if m == "xchg"
            && ops.len() == 2
            && is_identifier_like(ops[0].trim())
            && is_identifier_like(ops[1].trim())
        {
            let a_name = normalize_name(ops[0].trim());
            let b_name = normalize_name(ops[1].trim());
            let a = self.current(&a_name);
            let b = self.current(&b_name);
            let a_new = self.def(&a_name);
            let b_new = self.def(&b_name);
            out.push(SsaStmt::Assign {
                dst: a_new,
                expr: SsaExpr::Var(b),
            });
            out.push(SsaStmt::Assign {
                dst: b_new,
                expr: SsaExpr::Var(a),
            });
            return;
        }

        // leave = mov rsp, rbp; pop rbp
        if m == "leave" {
            let rbp = self.current("rbp");
            let rsp_new = self.def("rsp");
            out.push(SsaStmt::Assign {
                dst: rsp_new.clone(),
                expr: SsaExpr::Var(rbp),
            });
            let rbp_new = self.def("rbp");
            out.push(SsaStmt::Load {
                dst: rbp_new,
                addr: SsaExpr::Var(rsp_new.clone()),
            });
            let rsp_new2 = self.def("rsp");
            out.push(SsaStmt::Assign {
                dst: rsp_new2,
                expr: SsaExpr::Op {
                    op: "+".to_string(),
                    args: vec![SsaExpr::Var(rsp_new), SsaExpr::Imm("8".into())],
                },
            });
            return;
        }

        // Fallback: record as an assignment to a synthetic effect / unknown.
        // If the first operand looks like a register def, version it.
        if !ops.is_empty()
            && is_identifier_like(ops[0].trim())
            && !parse_mem_expr(ops[0].trim()).is_some()
            && writes_first_operand(m)
        {
            let dst_name = normalize_name(ops[0].trim());
            let mut args = Vec::new();
            // include old value if it may be read-modify-write (unknown)
            for op in &ops[1..] {
                args.push(self.use_expr(op));
            }
            let dst = self.def(&dst_name);
            out.push(SsaStmt::Assign {
                dst,
                expr: SsaExpr::Op {
                    op: m.to_string(),
                    args,
                },
            });
            return;
        }

        // No modeled def: emit as a call-like/expr effect only when it has operands.
        if !ops.is_empty() {
            let args = ops.iter().map(|o| self.use_expr(o)).collect::<Vec<_>>();
            out.push(SsaStmt::Assign {
                dst: self.def("_"),
                expr: SsaExpr::Op {
                    op: m.to_string(),
                    args,
                },
            });
        }
    }

    fn call_args(&mut self) -> Vec<SsaExpr> {
        // Basic x86_64 SysV arg registers.
        ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            .iter()
            .filter_map(|r| {
                let v = self.versions.get(*r).copied().unwrap_or(0);
                if v > 0 {
                    Some(SsaExpr::Var(SsaVar::new(*r, v)))
                } else {
                    None
                }
            })
            .collect()
    }

    fn pending_cond(&mut self, jump_mnemonic: &str) -> Option<SsaExpr> {
        let cc = self.current("cc");
        if self.versions.get("cc").copied().unwrap_or(0) == 0 {
            return Some(SsaExpr::Unknown(jump_mnemonic.to_string()));
        }
        Some(SsaExpr::Op {
            op: jump_mnemonic.to_string(),
            args: vec![SsaExpr::Var(cc)],
        })
    }
}

#[derive(Clone, Debug)]
struct MemExpr {
    base: Option<String>,
    index: Option<String>,
    scale: i64,
    disp: i64,
    raw: String,
}

fn parse_mem_expr(op: &str) -> Option<MemExpr> {
    let t = op.trim();
    // Accept plain "[...]" or size-prefixed forms like "dword ptr [rbp-0x10]".
    let start = t.find('[')?;
    let end = t.rfind(']')?;
    if end <= start {
        return None;
    }
    let inner = t[start + 1..end].trim();
    // Very small parser for forms like: rbp-0x10, rax+rcx*4+0x8, rip+0x2000,
    // and ARM-like [x1, #0x10] / [sp, #-16].
    let mut base: Option<String> = None;
    let mut index: Option<String> = None;
    let mut scale: i64 = 1;
    let mut disp: i64 = 0;

    // Tokenize by +, -, and comma (comma acts as + separator).
    let mut tokens: Vec<(i64, String)> = Vec::new();
    let mut sign: i64 = 1;
    let mut cur = String::new();
    for ch in inner.chars() {
        match ch {
            '+' | ',' => {
                let tok = cur.trim().trim_start_matches('#').to_string();
                if !tok.is_empty() {
                    tokens.push((sign, tok));
                }
                cur.clear();
                sign = 1;
            }
            '-' => {
                let tok = cur.trim().trim_start_matches('#').to_string();
                if !tok.is_empty() {
                    tokens.push((sign, tok));
                }
                cur.clear();
                sign = -1;
            }
            ' ' | '#' => {}
            _ => cur.push(ch),
        }
    }
    let tok = cur.trim().trim_start_matches('#').to_string();
    if !tok.is_empty() {
        tokens.push((sign, tok));
    }
    if tokens.is_empty() {
        return None;
    }

    for (sgn, tok) in tokens {
        if let Some((lhs, rhs)) = tok.split_once('*') {
            // index*scale
            let lhs = lhs.trim();
            let rhs = rhs.trim();
            if let Ok(sc) = parse_int(rhs) {
                index = Some(lhs.to_string());
                scale = sc * sgn;
                if scale < 0 {
                    scale = -scale;
                    // negative scale is odd; keep simple
                }
                continue;
            }
            if let Ok(sc) = parse_int(lhs) {
                index = Some(rhs.to_string());
                scale = sc;
                continue;
            }
        }
        if let Ok(n) = parse_int(&tok) {
            disp += sgn * n;
            continue;
        }
        // register/name
        if is_identifier_like(&tok) {
            if base.is_none() {
                base = Some(tok);
            } else if index.is_none() {
                index = Some(tok);
            } else {
                // unexpected third term; keep as disp-ish fallback by ignoring
            }
            continue;
        }
        // unknown token
        return Some(MemExpr {
            base,
            index,
            scale,
            disp,
            raw: t.to_string(),
        });
    }

    Some(MemExpr {
        base,
        index,
        scale,
        disp,
        raw: t.to_string(),
    })
}

fn parse_int(s: &str) -> Result<i64, ()> {
    let t = s.trim().trim_start_matches('#');
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).map_err(|_| ());
    }
    if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        return i64::from_str_radix(hex, 16).map(|v| -v).map_err(|_| ());
    }
    t.parse::<i64>().map_err(|_| ())
}

fn is_imm(op: &str) -> bool {
    let t = op.trim().trim_start_matches('#');
    parse_int(t).is_ok() || t.starts_with("0x") || t.starts_with("-0x") || t.parse::<i64>().is_ok()
}

fn is_identifier_like(op: &str) -> bool {
    let t = op.trim();
    if t.is_empty() {
        return false;
    }
    let mut chars = t.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '%') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
}

fn normalize_name(op: &str) -> String {
    let t = op.trim().trim_start_matches('%');
    // For x86 regs use canonical_reg; for others keep as-is (lowercased not necessary).
    let canon = canonical_reg(t);
    // canonical_reg returns original when unknown; also normalize common rip-relative names.
    if canon != t && !canon.is_empty() {
        return canon;
    }
    // If it looks like an x86-sized reg canonical_reg didn't catch (e.g. xmm/st), keep.
    t.to_string()
}

fn is_mov_like(m: &str) -> bool {
    matches!(
        m,
        "mov" | "movzx" | "movsx" | "movsxd" | "movabs" | "movaps" | "movups" | "movd" | "movq"
    )
}

fn is_binary_mut(m: &str) -> bool {
    matches!(
        m,
        "add"
            | "sub"
            | "and"
            | "or"
            | "xor"
            | "shl"
            | "shr"
            | "sal"
            | "sar"
            | "rol"
            | "ror"
            | "imul"
            | "adc"
            | "sbb"
    )
}

fn is_unary_mut(m: &str) -> bool {
    matches!(m, "inc" | "dec" | "neg" | "not")
}

fn sets_flags(m: &str) -> bool {
    matches!(
        m,
        "add"
            | "sub"
            | "and"
            | "or"
            | "xor"
            | "shl"
            | "shr"
            | "sal"
            | "sar"
            | "rol"
            | "ror"
            | "inc"
            | "dec"
            | "neg"
            | "not"
            | "adc"
            | "sbb"
            | "imul"
            | "cmp"
            | "test"
    )
}

fn writes_first_operand(m: &str) -> bool {
    is_mov_like(m)
        || is_binary_mut(m)
        || is_unary_mut(m)
        || m.starts_with("set")
        || m.starts_with("cmov")
        || matches!(m, "lea" | "pop" | "bsf" | "bsr" | "xchg")
}

fn normalize_binop(m: &str) -> &'static str {
    match m {
        "add" | "adc" => "+",
        "sub" | "sbb" => "-",
        "and" => "&",
        "or" => "|",
        "xor" => "^",
        "shl" | "sal" => "<<",
        "shr" | "sar" => ">>",
        "rol" => "rol",
        "ror" => "ror",
        "imul" => "*",
        _ => "?",
    }
}

fn versioned_text(text: &str, versions: &HashMap<String, u32>) -> String {
    // Replace identifier-like tokens with versioned names when known.
    let mut out = String::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '$' || ch == '%' {
            cur.push(ch);
        } else {
            if !cur.is_empty() {
                out.push_str(&version_token(&cur, versions));
                cur.clear();
            }
            out.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push_str(&version_token(&cur, versions));
    }
    out
}

fn version_token(tok: &str, versions: &HashMap<String, u32>) -> String {
    if !is_identifier_like(tok) {
        return tok.to_string();
    }
    let name = normalize_name(tok);
    if let Some(v) = versions.get(&name) {
        return format!("{}{}", name, v);
    }
    tok.to_string()
}

fn split_operands(operands: &str) -> Vec<String> {
    // Split on commas, but not inside brackets.
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in operands.chars() {
        match ch {
            '[' => {
                depth += 1;
                cur.push(ch);
            }
            ']' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

struct IrSsaLifter {
    versions: HashMap<String, u32>,
    /// Block name -> address, so a branch targeting a named block with
    /// an address can resolve to a CFG successor.
    block_addrs: HashMap<String, u64>,
}

impl IrSsaLifter {
    fn new() -> Self {
        Self {
            versions: HashMap::new(),
            block_addrs: HashMap::new(),
        }
    }

    fn current(&self, name: &str) -> SsaVar {
        let v = self.versions.get(name).copied().unwrap_or(0);
        SsaVar::new(name, v)
    }

    fn def(&mut self, name: &str) -> SsaVar {
        let next = self.versions.get(name).copied().unwrap_or(0) + 1;
        self.versions.insert(name.to_string(), next);
        SsaVar::new(name, next)
    }

    fn lift(&mut self, ir: &IrFunction) -> SsaFunction {
        let mut blocks: Vec<SsaBlock> = Vec::new();
        if ir.blocks.is_empty() {
            return SsaFunction {
                name: ir.name.clone(),
                addr: ir.addr,
                blocks: vec![SsaBlock {
                    label: "entry".into(),
                    addr: Some(ir.addr),
                    stmts: Vec::new(),
                }],
            };
        }
        self.block_addrs = ir
            .blocks
            .iter()
            .filter_map(|b| b.addr.map(|a| (b.name.clone(), a)))
            .collect();
        for b in &ir.blocks {
            let mut cur: Option<SsaBlock> = Some(SsaBlock {
                label: b.name.clone(),
                addr: b.addr,
                stmts: Vec::new(),
            });
            for st in &b.stmts {
                match st {
                    IrStmt::Label(name) => {
                        // Split at labels: relabel an empty current
                        // block, otherwise start a new block here.
                        let empty = cur.as_ref().map(|c| c.stmts.is_empty()).unwrap_or(true);
                        if empty {
                            if let Some(c) = cur.as_mut() {
                                c.label = name.clone();
                            }
                        } else {
                            if let Some(prev) = cur.take() {
                                blocks.push(prev);
                            }
                            cur = Some(SsaBlock {
                                label: name.clone(),
                                addr: None,
                                stmts: Vec::new(),
                            });
                        }
                    }
                    _ => {
                        let is_term = st.is_terminator();
                        if let Some(c) = cur.as_mut() {
                            self.lift_stmt(st, &mut c.stmts);
                        }
                        if is_term {
                            if let Some(prev) = cur.take() {
                                blocks.push(prev);
                            }
                            cur = Some(SsaBlock {
                                label: String::new(),
                                addr: None,
                                stmts: Vec::new(),
                            });
                        }
                    }
                }
            }
            if let Some(c) = cur.take() {
                // Drop an empty continuation left by a trailing
                // Branch/Return split; keep a wholly empty function.
                if !c.stmts.is_empty() || blocks.is_empty() {
                    blocks.push(c);
                }
            }
        }
        if blocks.is_empty() {
            blocks.push(SsaBlock {
                label: "entry".into(),
                addr: Some(ir.addr),
                stmts: Vec::new(),
            });
        }
        construct_ssa(SsaFunction {
            name: ir.name.clone(),
            addr: ir.addr,
            blocks,
        })
    }

    fn lift_stmt(&mut self, st: &IrStmt, out: &mut Vec<SsaStmt>) {
        match st {
            IrStmt::Label(_) | IrStmt::Nop => {}
            IrStmt::Phi { dst, args } => {
                // Emitted as an SSA phi placeholder: `construct_ssa`
                // drops pre-existing phis and re-derives them from
                // dominance/liveness, so the def/version here only
                // feeds the linear numbering like any other def.
                let args_v = args
                    .iter()
                    .map(|a| match a {
                        IrValue::Reg(r) => self.current(&normalize_name(r)),
                        other => SsaVar::new(
                            other
                                .text()
                                .replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_"),
                            0,
                        ),
                    })
                    .collect::<Vec<_>>();
                let dst_v = match dst {
                    IrValue::Reg(r) => self.def(&normalize_name(r)),
                    IrValue::Typed { inner, .. } => match inner.as_ref() {
                        IrValue::Reg(r) => self.def(&normalize_name(r)),
                        other => self.def(&format!(
                            "_{}",
                            other
                                .text()
                                .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
                        )),
                    },
                    other => self.def(&format!(
                        "_{}",
                        other
                            .text()
                            .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
                    )),
                };
                out.push(SsaStmt::Phi(Phi {
                    dst: dst_v,
                    args: args_v,
                }));
            }
            IrStmt::Assign { dst, src } => {
                let src_e = self.use_value(src);
                match dst {
                    IrValue::Reg(r) => {
                        let name = normalize_name(r);
                        let dst_v = self.def(&name);
                        out.push(SsaStmt::Assign {
                            dst: dst_v,
                            expr: src_e,
                        });
                    }
                    IrValue::Typed { inner, .. } if matches!(inner.as_ref(), IrValue::Reg(_)) => {
                        let name = match inner.as_ref() {
                            IrValue::Reg(r) => normalize_name(r),
                            _ => unreachable!("guarded Typed<Reg> arm"),
                        };
                        let dst_v = self.def(&name);
                        out.push(SsaStmt::Assign {
                            dst: dst_v,
                            expr: src_e,
                        });
                    }
                    IrValue::Mem { .. }
                    | IrValue::Expr(_)
                    | IrValue::Unknown(_)
                    | IrValue::Tree(_)
                    | IrValue::Typed { .. } => {
                        let addr = self.use_value(dst);
                        out.push(SsaStmt::Store { addr, value: src_e });
                    }
                    _ => {
                        let name = format!(
                            "_{}",
                            dst.text()
                                .replace(|c: char| !c.is_ascii_alphanumeric(), "_")
                        );
                        let dst_v = self.def(&name);
                        out.push(SsaStmt::Assign {
                            dst: dst_v,
                            expr: src_e,
                        });
                    }
                }
            }
            IrStmt::Store { dst, src } => {
                let addr = self.use_value(dst);
                let value = self.use_value(src);
                out.push(SsaStmt::Store { addr, value });
            }
            IrStmt::Call { target, args, ret } => {
                let args_e = args.iter().map(|a| self.use_value(a)).collect::<Vec<_>>();
                let dst = ret.as_ref().and_then(|r| match r {
                    IrValue::Reg(name) => Some(self.def(&normalize_name(name))),
                    IrValue::Typed { inner, .. } => match inner.as_ref() {
                        IrValue::Reg(name) => Some(self.def(&normalize_name(name))),
                        _ => None,
                    },
                    _ => None,
                });
                out.push(SsaStmt::Call {
                    dst,
                    target: target.text(),
                    args: args_e,
                });
            }
            IrStmt::Branch { cond, target } => {
                let cond_e = cond.as_ref().map(|c| {
                    if let Some(v) = self.versions.get("cc").copied().filter(|v| *v > 0) {
                        let _ = v;
                        SsaExpr::Op {
                            op: c.clone(),
                            args: vec![SsaExpr::Var(self.current("cc"))],
                        }
                    } else {
                        SsaExpr::Unknown(c.clone())
                    }
                });
                let tgt = parse_addr(target).or_else(|| self.block_addrs.get(target).copied());
                out.push(SsaStmt::Branch {
                    cond: cond_e,
                    target: tgt,
                    fallthrough: None,
                });
            }
            IrStmt::Switch { cases, default, .. } => {
                // SSA form here has only a single-target branch; carry
                // the first case (else the default) as its target.
                let target = cases
                    .first()
                    .map(|(_, t)| t.as_str())
                    .or(default.as_deref());
                let tgt =
                    target.and_then(|t| parse_addr(t).or_else(|| self.block_addrs.get(t).copied()));
                out.push(SsaStmt::Branch {
                    cond: None,
                    target: tgt,
                    fallthrough: None,
                });
            }
            IrStmt::Return(v) => {
                let value = v.as_ref().map(|x| self.use_value(x));
                out.push(SsaStmt::Return { value });
            }
            IrStmt::Raw(s) => {
                // Keep raw as an unknown side-effect assignment to a synthetic var.
                let dst = self.def("_raw");
                out.push(SsaStmt::Assign {
                    dst,
                    expr: SsaExpr::Unknown(s.clone()),
                });
            }
        }
    }

    fn use_value(&mut self, v: &IrValue) -> SsaExpr {
        match v {
            IrValue::Reg(r) => SsaExpr::Var(self.current(&normalize_name(r))),
            IrValue::Imm(n) => {
                if *n < 0 {
                    SsaExpr::Imm(format!("-0x{:x}", (-*n) as u64))
                } else {
                    SsaExpr::Imm(format!("0x{:x}", *n as u64))
                }
            }
            IrValue::Sym(s) => SsaExpr::Unknown(s.clone()),
            IrValue::Expr(s) => SsaExpr::Unknown(s.clone()),
            IrValue::Unknown(s) => SsaExpr::Unknown(s.clone()),
            // A type annotation carries no SSA distinction; the
            // inner value is the use.
            IrValue::Typed { inner, .. } => self.use_value(inner),
            // Tree expressions have no SSA tree yet: version the
            // registers inside by rendering to its display string
            // and taking the existing Unknown-text path (which
            // re-versions identifier tokens naming known defs).
            IrValue::Tree(e) => SsaExpr::Unknown(versioned_text(&e.display(), &self.versions)),
            IrValue::Mem { base, offset, .. } => {
                let base_v = base.as_ref().and_then(|b| match b.as_ref() {
                    IrValue::Reg(r) => Some(self.current(&normalize_name(r))),
                    IrValue::Typed { inner, .. } => match inner.as_ref() {
                        IrValue::Reg(r) => Some(self.current(&normalize_name(r))),
                        _ => None,
                    },
                    _ => None,
                });
                SsaExpr::Mem {
                    base: base_v,
                    index: None,
                    scale: 1,
                    disp: *offset,
                    raw: v.text(),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------
// Proper SSA construction over the CFG of the linearly lifted blocks:
// successors, dominators (Cooper et al.), phi placement at iterated
// dominance frontiers (pruned by liveness), and renaming by a
// dominator-tree walk. See the module doc for the exact contract.

/// Successor block indices per block, from its terminator statement.
fn cfg_successors(blocks: &[SsaBlock]) -> Vec<Vec<usize>> {
    let mut by_addr: HashMap<u64, usize> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        if let Some(addr) = b.addr {
            by_addr.entry(addr).or_insert(i);
        }
    }
    let mut succs: Vec<Vec<usize>> = Vec::with_capacity(blocks.len());
    for (i, b) in blocks.iter().enumerate() {
        let mut succ: Vec<usize> = Vec::new();
        match b.stmts.last() {
            Some(SsaStmt::Return { .. }) => {}
            Some(SsaStmt::Branch {
                cond,
                target,
                fallthrough,
            }) => {
                if let Some(t) = target {
                    if let Some(&j) = by_addr.get(t) {
                        if !succ.contains(&j) {
                            succ.push(j);
                        }
                    }
                }
                if cond.is_some() || fallthrough.is_some() {
                    let ft = match fallthrough {
                        Some(addr) => by_addr.get(addr).copied(),
                        None => None,
                    }
                    .or_else(|| {
                        if i + 1 < blocks.len() {
                            Some(i + 1)
                        } else {
                            None
                        }
                    });
                    if let Some(j) = ft {
                        if !succ.contains(&j) {
                            succ.push(j);
                        }
                    }
                }
            }
            _ => {
                if i + 1 < blocks.len() {
                    succ.push(i + 1);
                }
            }
        }
        succs.push(succ);
    }
    succs
}

pub fn reachable_blocks(succs: &[Vec<usize>]) -> Vec<bool> {
    let mut seen = vec![false; succs.len()];
    if succs.is_empty() {
        return seen;
    }
    let mut stack: Vec<usize> = vec![0];
    seen[0] = true;
    while let Some(b) = stack.pop() {
        for &s in &succs[b] {
            if !seen[s] {
                seen[s] = true;
                stack.push(s);
            }
        }
    }
    seen
}

/// Cooper et al.: reverse postorder from the entry block, then iterate
/// `idom[b] = intersect(all processed preds)` to a fixed point, where
/// intersect finger-walks both predecessors up to their common ancestor
/// (smaller reverse-postorder numbers sit closer to the entry).
/// Returns `(rpo, idom)`; unreachable blocks keep `idom == None`.
pub fn compute_dominators(
    succs: &[Vec<usize>],
    preds: &[Vec<usize>],
    reachable: &[bool],
) -> (Vec<usize>, Vec<Option<usize>>) {
    let n = succs.len();
    let mut visited = vec![false; n];
    let mut postorder: Vec<usize> = Vec::new();
    if n > 0 {
        visited[0] = true;
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        while !stack.is_empty() {
            let top = stack.len() - 1;
            let node = stack[top].0;
            let idx = stack[top].1;
            if idx < succs[node].len() {
                stack[top].1 += 1;
                let s = succs[node][idx];
                if reachable[s] && !visited[s] {
                    visited[s] = true;
                    stack.push((s, 0));
                }
            } else {
                postorder.push(node);
                stack.pop();
            }
        }
    }
    postorder.reverse();
    let rpo = postorder;
    let mut rpo_num = vec![usize::MAX; n];
    for (i, &b) in rpo.iter().enumerate() {
        rpo_num[b] = i;
    }

    let mut idom: Vec<Option<usize>> = vec![None; n];
    if n > 0 {
        idom[0] = Some(0);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &b in &rpo {
            if b == 0 {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            for &p in &preds[b] {
                if !reachable[p] || idom[p].is_none() {
                    continue;
                }
                new_idom = Some(match new_idom {
                    None => p,
                    Some(cur) => intersect_idom(cur, p, &rpo_num, &idom),
                });
            }
            if let Some(ni) = new_idom {
                if idom[b] != Some(ni) {
                    idom[b] = Some(ni);
                    changed = true;
                }
            }
        }
    }
    (rpo, idom)
}

fn intersect_idom(mut a: usize, mut b: usize, rpo_num: &[usize], idom: &[Option<usize>]) -> usize {
    while a != b {
        while rpo_num[a] > rpo_num[b] {
            a = idom[a].unwrap_or(0);
        }
        while rpo_num[b] > rpo_num[a] {
            b = idom[b].unwrap_or(0);
        }
    }
    a
}

/// `DF[x]`: blocks `y` with a predecessor `x` dominates but `x` does not
/// strictly dominate, computed by walking each predecessor of a join
/// block up to the join's immediate dominator.
fn dominance_frontiers(
    idom: &[Option<usize>],
    preds: &[Vec<usize>],
    reachable: &[bool],
) -> Vec<BTreeSet<usize>> {
    let mut df: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); preds.len()];
    for y in 0..preds.len() {
        if !reachable[y] || preds[y].len() < 2 {
            continue;
        }
        let Some(idom_y) = idom[y] else { continue };
        for &p in &preds[y] {
            if !reachable[p] {
                continue;
            }
            let mut runner = p;
            while runner != idom_y {
                df[runner].insert(y);
                runner = match idom[runner] {
                    Some(x) => x,
                    None => break,
                };
            }
        }
    }
    df
}

fn stmt_def_var(stmt: &SsaStmt) -> Option<SsaVar> {
    match stmt {
        SsaStmt::Assign { dst, .. } => Some(dst.clone()),
        SsaStmt::Load { dst, .. } => Some(dst.clone()),
        SsaStmt::Call { dst, .. } => dst.clone(),
        SsaStmt::Phi(phi) => Some(phi.dst.clone()),
        _ => None,
    }
}

fn stmt_def(stmt: &SsaStmt) -> Option<String> {
    stmt_def_var(stmt).map(|v| v.name)
}

fn expr_uses(expr: &SsaExpr, out: &mut Vec<String>) {
    match expr {
        SsaExpr::Var(v) => out.push(v.name.clone()),
        SsaExpr::Mem { base, index, .. } => {
            if let Some(b) = base {
                out.push(b.name.clone());
            }
            if let Some(ix) = index {
                out.push(ix.name.clone());
            }
        }
        SsaExpr::Op { args, .. } => {
            for a in args {
                expr_uses(a, out);
            }
        }
        SsaExpr::Imm(_) | SsaExpr::Unknown(_) => {}
    }
}

fn stmt_uses(stmt: &SsaStmt) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match stmt {
        SsaStmt::Assign { expr, .. } => expr_uses(expr, &mut out),
        SsaStmt::Store { addr, value } => {
            expr_uses(addr, &mut out);
            expr_uses(value, &mut out);
        }
        SsaStmt::Load { addr, .. } => expr_uses(addr, &mut out),
        SsaStmt::Call { args, .. } => {
            for a in args {
                expr_uses(a, &mut out);
            }
        }
        SsaStmt::Branch { cond, .. } => {
            if let Some(c) = cond {
                expr_uses(c, &mut out);
            }
        }
        SsaStmt::Return { value } => {
            if let Some(v) = value {
                expr_uses(v, &mut out);
            }
        }
        SsaStmt::Phi(phi) => {
            for a in &phi.args {
                out.push(a.name.clone());
            }
        }
    }
    out
}

/// Name-level liveness over reachable blocks: `live_in[b]` holds the
/// variable names used in `b` (or a successor) before being defined.
fn compute_live_in(
    blocks: &[SsaBlock],
    succs: &[Vec<usize>],
    reachable: &[bool],
) -> Vec<HashSet<String>> {
    let n = blocks.len();
    let mut use_b: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut def_b: Vec<HashSet<String>> = vec![HashSet::new(); n];
    for (i, b) in blocks.iter().enumerate() {
        if !reachable[i] {
            continue;
        }
        let mut defined: HashSet<String> = HashSet::new();
        for stmt in &b.stmts {
            for u in stmt_uses(stmt) {
                if !defined.contains(&u) {
                    use_b[i].insert(u);
                }
            }
            if let Some(d) = stmt_def(stmt) {
                defined.insert(d.clone());
                def_b[i].insert(d);
            }
        }
    }
    let mut live_in: Vec<HashSet<String>> = vec![HashSet::new(); n];
    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            if !reachable[i] {
                continue;
            }
            let mut new_live: HashSet<String> = use_b[i].clone();
            for &s in &succs[i] {
                if !reachable[s] {
                    continue;
                }
                for v in &live_in[s] {
                    if !def_b[i].contains(v) {
                        new_live.insert(v.clone());
                    }
                }
            }
            if new_live != live_in[i] {
                live_in[i] = new_live;
                changed = true;
            }
        }
    }
    live_in
}

/// Cytron iterated dominance frontier per variable, pruned so a phi is
/// placed only where the variable is live-in. Returns, per block, the
/// ordered list of variable names needing a phi there.
fn place_phis(
    blocks: &[SsaBlock],
    df: &[BTreeSet<usize>],
    live_in: &[HashSet<String>],
    reachable: &[bool],
) -> Vec<Vec<String>> {
    let mut phi_vars: Vec<Vec<String>> = vec![Vec::new(); blocks.len()];
    let mut var_order: Vec<String> = Vec::new();
    let mut def_blocks: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, b) in blocks.iter().enumerate() {
        if !reachable[i] {
            continue;
        }
        let mut seen_in_block: HashSet<String> = HashSet::new();
        for stmt in &b.stmts {
            if let Some(d) = stmt_def(stmt) {
                if !def_blocks.contains_key(&d) {
                    var_order.push(d.clone());
                }
                if seen_in_block.insert(d.clone()) {
                    def_blocks.entry(d).or_default().push(i);
                }
            }
        }
    }
    for var in &var_order {
        let Some(defs) = def_blocks.get(var) else {
            continue;
        };
        let mut work: VecDeque<usize> = defs.iter().copied().collect();
        let mut ever: HashSet<usize> = defs.iter().copied().collect();
        while let Some(x) = work.pop_front() {
            for &y in &df[x] {
                if phi_vars[y].contains(var) || !live_in[y].contains(var) {
                    continue;
                }
                phi_vars[y].push(var.clone());
                if ever.insert(y) {
                    work.push_back(y);
                }
            }
        }
    }
    phi_vars
}

/// Renaming state: per-variable version counters and stacks, plus the
/// map from a linearly lifted definition's display name (`rax1`) to its
/// base name, used to re-version `Unknown` operand text.
struct Renamer {
    counters: HashMap<String, u32>,
    stacks: HashMap<String, Vec<SsaVar>>,
    def_display_names: HashMap<String, String>,
}

impl Renamer {
    fn new(blocks: &[SsaBlock]) -> Self {
        let mut def_display_names: HashMap<String, String> = HashMap::new();
        for b in blocks {
            for stmt in &b.stmts {
                if let Some(d) = stmt_def_var(stmt) {
                    def_display_names
                        .entry(d.display())
                        .or_insert_with(|| d.name.clone());
                }
            }
        }
        Self {
            counters: HashMap::new(),
            stacks: HashMap::new(),
            def_display_names,
        }
    }

    fn current(&self, name: &str) -> SsaVar {
        match self.stacks.get(name).and_then(|s| s.last()) {
            Some(v) => v.clone(),
            None => SsaVar::new(name, 0),
        }
    }

    fn alloc_def(&mut self, name: &str) -> SsaVar {
        let next = self.counters.get(name).copied().unwrap_or(0) + 1;
        self.counters.insert(name.to_string(), next);
        let var = SsaVar::new(name, next);
        self.stacks
            .entry(name.to_string())
            .or_default()
            .push(var.clone());
        var
    }

    fn save_height(
        stacks: &HashMap<String, Vec<SsaVar>>,
        saved: &mut Vec<(String, usize)>,
        saved_names: &mut HashSet<String>,
        name: &str,
    ) {
        if saved_names.insert(name.to_string()) {
            let h = stacks.get(name).map(|s| s.len()).unwrap_or(0);
            saved.push((name.to_string(), h));
        }
    }

    fn restore(&mut self, saved: &[(String, usize)]) {
        for (name, h) in saved {
            if let Some(s) = self.stacks.get_mut(name) {
                s.truncate(*h);
            }
        }
    }

    fn rewrite_expr(&self, expr: &SsaExpr) -> SsaExpr {
        match expr {
            SsaExpr::Var(v) => SsaExpr::Var(self.current(&v.name)),
            SsaExpr::Imm(s) => SsaExpr::Imm(s.clone()),
            SsaExpr::Mem {
                base,
                index,
                scale,
                disp,
                raw,
            } => SsaExpr::Mem {
                base: base.as_ref().map(|b| self.current(&b.name)),
                index: index.as_ref().map(|b| self.current(&b.name)),
                scale: *scale,
                disp: *disp,
                raw: raw.clone(),
            },
            SsaExpr::Op { op, args } => SsaExpr::Op {
                op: op.clone(),
                args: args.iter().map(|a| self.rewrite_expr(a)).collect(),
            },
            SsaExpr::Unknown(s) => SsaExpr::Unknown(self.rewrite_unknown(s)),
        }
    }

    fn rewrite_unknown(&self, text: &str) -> String {
        let mut out = String::new();
        let mut cur = String::new();
        for ch in text.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '$' || ch == '%' {
                cur.push(ch);
            } else {
                out.push_str(&self.version_token(&cur));
                cur.clear();
                out.push(ch);
            }
        }
        out.push_str(&self.version_token(&cur));
        out
    }

    fn version_token(&self, tok: &str) -> String {
        if tok.is_empty() {
            return String::new();
        }
        match self.def_display_names.get(tok) {
            Some(base) => self.current(base).display(),
            None => tok.to_string(),
        }
    }

    /// Enter one dominator-tree node: define its phis, rewrite its
    /// statements, snapshot the version stack at block end (for filling
    /// successor phi arguments), and return the stack heights to
    /// restore when the subtree is left.
    #[allow(clippy::too_many_arguments)]
    fn enter_block(
        &mut self,
        b: usize,
        blocks: &mut [SsaBlock],
        phi_vars: &[Vec<String>],
        preds: &[Vec<usize>],
        rewritten: &mut Vec<Vec<SsaStmt>>,
        end_versions: &mut Vec<HashMap<String, SsaVar>>,
    ) -> Vec<(String, usize)> {
        let mut saved: Vec<(String, usize)> = Vec::new();
        let mut saved_names: HashSet<String> = HashSet::new();
        let mut out: Vec<SsaStmt> = Vec::new();
        for var in &phi_vars[b] {
            Self::save_height(&self.stacks, &mut saved, &mut saved_names, var);
            let dst = self.alloc_def(var);
            out.push(SsaStmt::Phi(Phi {
                dst,
                args: vec![SsaVar::new(var.clone(), 0); preds[b].len()],
            }));
        }
        let stmts = std::mem::take(&mut blocks[b].stmts);
        for stmt in &stmts {
            match stmt {
                SsaStmt::Assign { dst, expr } => {
                    let expr = self.rewrite_expr(expr);
                    Self::save_height(&self.stacks, &mut saved, &mut saved_names, &dst.name);
                    let dst = self.alloc_def(&dst.name);
                    out.push(SsaStmt::Assign { dst, expr });
                }
                SsaStmt::Load { dst, addr } => {
                    let addr = self.rewrite_expr(addr);
                    Self::save_height(&self.stacks, &mut saved, &mut saved_names, &dst.name);
                    let dst = self.alloc_def(&dst.name);
                    out.push(SsaStmt::Load { dst, addr });
                }
                SsaStmt::Store { addr, value } => {
                    let addr = self.rewrite_expr(addr);
                    let value = self.rewrite_expr(value);
                    out.push(SsaStmt::Store { addr, value });
                }
                SsaStmt::Call { dst, target, args } => {
                    let args: Vec<SsaExpr> = args.iter().map(|a| self.rewrite_expr(a)).collect();
                    let dst = match dst {
                        Some(d) => {
                            Self::save_height(&self.stacks, &mut saved, &mut saved_names, &d.name);
                            Some(self.alloc_def(&d.name))
                        }
                        None => None,
                    };
                    out.push(SsaStmt::Call {
                        dst,
                        target: target.clone(),
                        args,
                    });
                }
                SsaStmt::Branch {
                    cond,
                    target,
                    fallthrough,
                } => out.push(SsaStmt::Branch {
                    cond: cond.as_ref().map(|c| self.rewrite_expr(c)),
                    target: *target,
                    fallthrough: *fallthrough,
                }),
                SsaStmt::Return { value } => out.push(SsaStmt::Return {
                    value: value.as_ref().map(|v| self.rewrite_expr(v)),
                }),
                // Stripped before construction; never present here.
                SsaStmt::Phi(_) => {}
            }
        }
        let mut ends: HashMap<String, SsaVar> = HashMap::new();
        for (name, stack) in &self.stacks {
            if let Some(top) = stack.last() {
                ends.insert(name.clone(), top.clone());
            }
        }
        end_versions[b] = ends;
        rewritten[b] = out;
        saved
    }
}

/// Dominator-tree rename walk (iterative, entry first). Fills phi
/// arguments from each predecessor's end-of-block version snapshot.
fn rename_blocks(
    blocks: &mut Vec<SsaBlock>,
    dom_children: &[Vec<usize>],
    phi_vars: &[Vec<String>],
    preds: &[Vec<usize>],
    reachable: &[bool],
) {
    let n = blocks.len();
    let mut renamer = Renamer::new(blocks);
    let mut rewritten: Vec<Vec<SsaStmt>> = vec![Vec::new(); n];
    let mut end_versions: Vec<HashMap<String, SsaVar>> = vec![HashMap::new(); n];

    struct Frame {
        block: usize,
        child_idx: usize,
        saved: Vec<(String, usize)>,
    }
    let mut frames: Vec<Frame> = Vec::new();
    let mut to_enter: Option<usize> = if n > 0 && reachable[0] { Some(0) } else { None };
    while to_enter.is_some() || !frames.is_empty() {
        if let Some(b) = to_enter.take() {
            let saved = renamer.enter_block(
                b,
                blocks.as_mut_slice(),
                phi_vars,
                preds,
                &mut rewritten,
                &mut end_versions,
            );
            frames.push(Frame {
                block: b,
                child_idx: 0,
                saved,
            });
            continue;
        }
        let exhausted = {
            let frame = frames.last().expect("frame present");
            frame.child_idx >= dom_children[frame.block].len()
        };
        if exhausted {
            let frame = frames.pop().expect("frame present");
            renamer.restore(&frame.saved);
        } else {
            let frame = frames.last_mut().expect("frame present");
            let child = dom_children[frame.block][frame.child_idx];
            frame.child_idx += 1;
            to_enter = Some(child);
        }
    }

    for b in 0..n {
        if !reachable[b] || phi_vars[b].is_empty() {
            continue;
        }
        for stmt in rewritten[b].iter_mut() {
            if let SsaStmt::Phi(phi) = stmt {
                for (i, p) in preds[b].iter().enumerate() {
                    if i < phi.args.len() {
                        phi.args[i] = end_versions[*p]
                            .get(&phi.dst.name)
                            .cloned()
                            .unwrap_or_else(|| SsaVar::new(phi.dst.name.clone(), 0));
                    }
                }
            }
        }
    }
    for b in 0..n {
        if reachable[b] {
            blocks[b].stmts = std::mem::take(&mut rewritten[b]);
        }
    }
}

/// Rebuild proper SSA form over already-blocked, linearly versioned
/// blocks. Pre-existing `Phi` statements are placeholders and dropped;
/// unreachable blocks pass through unchanged.
fn construct_ssa(mut func: SsaFunction) -> SsaFunction {
    if func.blocks.is_empty() {
        return func;
    }
    for b in &mut func.blocks {
        b.stmts.retain(|s| !matches!(s, SsaStmt::Phi(_)));
    }
    let succs = cfg_successors(&func.blocks);
    let mut preds_all: Vec<Vec<usize>> = vec![Vec::new(); func.blocks.len()];
    for (i, ss) in succs.iter().enumerate() {
        for &s in ss {
            preds_all[s].push(i);
        }
    }
    let reachable = reachable_blocks(&succs);
    let (_rpo, idom) = compute_dominators(&succs, &preds_all, &reachable);
    // Reachable preds, in layout order (preds_all is built ascending).
    let preds: Vec<Vec<usize>> = preds_all
        .iter()
        .map(|ps| ps.iter().copied().filter(|p| reachable[*p]).collect())
        .collect();
    let mut dom_children: Vec<Vec<usize>> = vec![Vec::new(); func.blocks.len()];
    for b in 0..idom.len() {
        if b == 0 || !reachable[b] {
            continue;
        }
        if let Some(p) = idom[b] {
            dom_children[p].push(b);
        }
    }
    let df = dominance_frontiers(&idom, &preds, &reachable);
    let live_in = compute_live_in(&func.blocks, &succs, &reachable);
    let phi_vars = place_phis(&func.blocks, &df, &live_in, &reachable);
    rename_blocks(
        &mut func.blocks,
        &dom_children,
        &phi_vars,
        &preds,
        &reachable,
    );
    // Both lift paths converge on construct_ssa, so coalescing
    // here applies to the instruction and shared-IR lifts alike.
    coalesce_copies(&mut func);
    coalesce_phis(&mut func);
    // A one-argument phi became a plain copy above; give the
    // conservative copy fold a chance to fold it further.
    coalesce_copies(&mut func);
    func
}

fn expr_var_uses(expr: &SsaExpr, out: &mut Vec<SsaVar>) {
    match expr {
        SsaExpr::Var(v) => out.push(v.clone()),
        SsaExpr::Mem { base, index, .. } => {
            if let Some(b) = base {
                out.push(b.clone());
            }
            if let Some(i) = index {
                out.push(i.clone());
            }
        }
        SsaExpr::Op { args, .. } => {
            for a in args {
                expr_var_uses(a, out);
            }
        }
        SsaExpr::Imm(_) | SsaExpr::Unknown(_) => {}
    }
}

fn stmt_var_uses(stmt: &SsaStmt, out: &mut Vec<SsaVar>) {
    match stmt {
        SsaStmt::Assign { expr, .. } => expr_var_uses(expr, out),
        SsaStmt::Store { addr, value } => {
            expr_var_uses(addr, out);
            expr_var_uses(value, out);
        }
        SsaStmt::Load { addr, .. } => expr_var_uses(addr, out),
        SsaStmt::Call { args, .. } => {
            for a in args {
                expr_var_uses(a, out);
            }
        }
        SsaStmt::Branch { cond, .. } => {
            if let Some(c) = cond {
                expr_var_uses(c, out);
            }
        }
        SsaStmt::Return { value } => {
            if let Some(v) = value {
                expr_var_uses(v, out);
            }
        }
        SsaStmt::Phi(phi) => {
            for a in &phi.args {
                out.push(a.clone());
            }
        }
    }
}

fn replace_var_in_expr(expr: &mut SsaExpr, from: &SsaVar, to: &SsaVar) {
    match expr {
        SsaExpr::Var(v) => {
            if v == from {
                *v = to.clone();
            }
        }
        SsaExpr::Mem { base, index, .. } => {
            if base.as_ref() == Some(from) {
                *base = Some(to.clone());
            }
            if index.as_ref() == Some(from) {
                *index = Some(to.clone());
            }
        }
        SsaExpr::Op { args, .. } => {
            for a in args {
                replace_var_in_expr(a, from, to);
            }
        }
        SsaExpr::Imm(_) | SsaExpr::Unknown(_) => {}
    }
}

fn replace_var_uses(stmt: &mut SsaStmt, from: &SsaVar, to: &SsaVar) {
    match stmt {
        SsaStmt::Assign { expr, .. } => replace_var_in_expr(expr, from, to),
        SsaStmt::Store { addr, value } => {
            replace_var_in_expr(addr, from, to);
            replace_var_in_expr(value, from, to);
        }
        SsaStmt::Load { addr, .. } => replace_var_in_expr(addr, from, to),
        SsaStmt::Call { args, .. } => {
            for a in args {
                replace_var_in_expr(a, from, to);
            }
        }
        SsaStmt::Branch { cond, .. } => {
            if let Some(c) = cond {
                replace_var_in_expr(c, from, to);
            }
        }
        SsaStmt::Return { value } => {
            if let Some(v) = value {
                replace_var_in_expr(v, from, to);
            }
        }
        SsaStmt::Phi(phi) => {
            for a in &mut phi.args {
                if a == from {
                    *a = to.clone();
                }
            }
        }
    }
}

fn unknown_text_contains_token(text: &str, token: &str) -> bool {
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '$' || ch == '%' {
            cur.push(ch);
        } else {
            if cur == token {
                return true;
            }
            cur.clear();
        }
    }
    cur == token
}

fn expr_unknown_contains(expr: &SsaExpr, token: &str) -> bool {
    match expr {
        SsaExpr::Unknown(s) => unknown_text_contains_token(s, token),
        SsaExpr::Mem { raw, .. } => unknown_text_contains_token(raw, token),
        SsaExpr::Op { args, .. } => args.iter().any(|a| expr_unknown_contains(a, token)),
        SsaExpr::Var(_) | SsaExpr::Imm(_) => false,
    }
}

fn stmt_unknown_contains(stmt: &SsaStmt, token: &str) -> bool {
    match stmt {
        SsaStmt::Assign { expr, .. } => expr_unknown_contains(expr, token),
        SsaStmt::Store { addr, value } => {
            expr_unknown_contains(addr, token) || expr_unknown_contains(value, token)
        }
        SsaStmt::Load { addr, .. } => expr_unknown_contains(addr, token),
        SsaStmt::Call { args, .. } => args.iter().any(|a| expr_unknown_contains(a, token)),
        SsaStmt::Branch { cond, .. } => cond
            .as_ref()
            .is_some_and(|c| expr_unknown_contains(c, token)),
        SsaStmt::Return { value } => value
            .as_ref()
            .is_some_and(|v| expr_unknown_contains(v, token)),
        SsaStmt::Phi(_) => false,
    }
}

/// Fold single-use copies `d = s`: replace every use of `d` with
/// `s` throughout the function and remove the copy, iterating to a
/// fixpoint of at most 50 folds. Conservative on purpose (see the
/// module doc): phi-produced srcs/dsts, undefined (version-0)
/// srcs, dead dsts, unreachable-block uses, and `Unknown`-text
/// mentions are never folded, so phi version numbering and the
/// linear numbering of straight-line code stay stable.
pub fn coalesce_copies(ssa: &mut SsaFunction) {
    if ssa.blocks.is_empty() {
        return;
    }
    // Removing a non-terminator Assign never changes successors.
    let succs = cfg_successors(&ssa.blocks);
    let reachable = reachable_blocks(&succs);

    for _ in 0..50 {
        let mut use_counts: HashMap<SsaVar, usize> = HashMap::new();
        let mut def_counts: HashMap<SsaVar, usize> = HashMap::new();
        let mut phi_dsts: HashSet<SsaVar> = HashSet::new();
        for block in &ssa.blocks {
            for stmt in &block.stmts {
                if let Some(d) = stmt_def_var(stmt) {
                    *def_counts.entry(d.clone()).or_insert(0) += 1;
                    if matches!(stmt, SsaStmt::Phi(_)) {
                        phi_dsts.insert(d);
                    }
                }
                let mut uses = Vec::new();
                stmt_var_uses(stmt, &mut uses);
                for u in uses {
                    *use_counts.entry(u).or_insert(0) += 1;
                }
            }
        }

        let mut candidate: Option<(usize, usize, SsaVar, SsaVar)> = None;
        'scan: for (bi, block) in ssa.blocks.iter().enumerate() {
            if !reachable.get(bi).copied().unwrap_or(false) {
                continue;
            }
            for (si, stmt) in block.stmts.iter().enumerate() {
                let SsaStmt::Assign {
                    dst,
                    expr: SsaExpr::Var(src),
                } = stmt
                else {
                    continue;
                };
                if dst == src
                    || phi_dsts.contains(src)
                    || phi_dsts.contains(dst)
                    || def_counts.get(src).copied() != Some(1)
                    || def_counts.get(dst).copied() != Some(1)
                    || use_counts.get(src).copied() != Some(1)
                    || use_counts.get(dst).copied().unwrap_or(0) == 0
                {
                    continue;
                }
                // Unreachable blocks keep linear numbering; a use
                // of dst there must not be rewritten to src.
                let dst_in_unreachable = ssa.blocks.iter().enumerate().any(|(ub, ublock)| {
                    !reachable.get(ub).copied().unwrap_or(false)
                        && ublock.stmts.iter().any(|s| {
                            let mut us = Vec::new();
                            stmt_var_uses(s, &mut us);
                            us.contains(dst)
                        })
                });
                if dst_in_unreachable {
                    continue;
                }
                if ssa
                    .blocks
                    .iter()
                    .flat_map(|b| &b.stmts)
                    .any(|s| stmt_unknown_contains(s, &dst.display()))
                {
                    continue;
                }
                candidate = Some((bi, si, dst.clone(), src.clone()));
                break 'scan;
            }
        }
        let Some((bi, si, dst, src)) = candidate else {
            break;
        };
        for block in &mut ssa.blocks {
            for stmt in &mut block.stmts {
                replace_var_uses(stmt, &dst, &src);
            }
        }
        ssa.blocks[bi].stmts.remove(si);
    }
}

fn rename_stmt_def_var(stmt: &mut SsaStmt, new_dst: &SsaVar) {
    match stmt {
        SsaStmt::Assign { dst, .. } | SsaStmt::Load { dst, .. } => *dst = new_dst.clone(),
        SsaStmt::Call { dst, .. } => *dst = Some(new_dst.clone()),
        SsaStmt::Phi(phi) => phi.dst = new_dst.clone(),
        _ => {}
    }
}

/// Whether block `start` reaches itself through at least one CFG
/// edge (loop headers and other cyclic blocks).
fn block_reaches_itself(succs: &[Vec<usize>], start: usize) -> bool {
    let mut seen: HashSet<usize> = HashSet::new();
    let mut stack: Vec<usize> = succs.get(start).cloned().unwrap_or_default();
    while let Some(b) = stack.pop() {
        if b == start {
            return true;
        }
        if seen.insert(b) {
            if let Some(ss) = succs.get(b) {
                stack.extend(ss.iter().copied());
            }
        }
    }
    false
}

/// Sreedhar-style phi coalescing (cf. Van Emmerik's thesis,
/// ch. 4.1.2.2): fold a phi argument into the phi result when the
/// argument can take the result's name without disturbing any
/// other use. One phi per pass, at most 20 passes.
///
/// For a phi whose destination is its only definition, an
/// argument `v` qualifies when `v`'s sole structured use in the
/// whole function is this phi slot, `v` has exactly one
/// definition, that definition is not phi-produced (merging two
/// phis is a different problem and could close a cycle), it sits
/// in a reachable block other than the phi's own block, and
/// `v`'s display name occurs in no `Unknown` operand text
/// (which cannot be rewritten). Each qualifying argument's
/// definition is renamed to the phi destination (the common
/// name; the argument has no other use to rewrite), the slot
/// becomes self-referential, and self-referential slots are
/// dropped. One remaining argument replaces the phi with
/// `Assign { dst, Var(arg) }`; zero remaining arguments removes
/// the phi. Removal is sound under `construct_ssa`'s invariant
/// that phi arguments cover the reachable predecessors and each
/// argument's definition dominates its predecessor, so the
/// destination is then defined on every reaching path by the
/// renamed definitions; keeping an empty phi would instead
/// leave the destination undefined.
///
/// Guards: phis in unreachable blocks and in blocks that reach
/// themselves (loop headers, whose back-edge argument is defined
/// under the phi and would be pulled into a cycle) are skipped,
/// as is any phi whose destination already occurs in a phi
/// argument of the same block (self-referential phi group).
/// Dropping a slot loses the positional predecessor alignment
/// of the remaining arguments (`Phi` carries no predecessor
/// labels); that reduced form is the documented result here.
pub fn coalesce_phis(ssa: &mut SsaFunction) {
    if ssa.blocks.is_empty() {
        return;
    }
    // Removing or replacing a Phi never changes successors.
    let succs = cfg_successors(&ssa.blocks);
    let reachable = reachable_blocks(&succs);
    let mut cyclic: HashSet<usize> = HashSet::new();
    for (bi, block) in ssa.blocks.iter().enumerate() {
        if block.stmts.iter().any(|s| matches!(s, SsaStmt::Phi(_)))
            && block_reaches_itself(&succs, bi)
        {
            cyclic.insert(bi);
        }
    }

    for _ in 0..20 {
        let mut use_sites: HashMap<SsaVar, Vec<(usize, usize)>> = HashMap::new();
        let mut def_sites: HashMap<SsaVar, Vec<(usize, usize, bool)>> = HashMap::new();
        for (bi, block) in ssa.blocks.iter().enumerate() {
            for (si, stmt) in block.stmts.iter().enumerate() {
                if let Some(d) = stmt_def_var(stmt) {
                    def_sites
                        .entry(d)
                        .or_default()
                        .push((bi, si, matches!(stmt, SsaStmt::Phi(_))));
                }
                let mut uses = Vec::new();
                stmt_var_uses(stmt, &mut uses);
                for u in uses {
                    use_sites.entry(u).or_default().push((bi, si));
                }
            }
        }

        let mut candidate: Option<(usize, usize, SsaVar, Vec<SsaVar>)> = None;
        'scan: for (bi, block) in ssa.blocks.iter().enumerate() {
            if !reachable.get(bi).copied().unwrap_or(false) || cyclic.contains(&bi) {
                continue;
            }
            for (si, stmt) in block.stmts.iter().enumerate() {
                let SsaStmt::Phi(phi) = stmt else {
                    continue;
                };
                let dst = phi.dst.clone();
                if def_sites.get(&dst).map(|s| s.len()) != Some(1) {
                    continue;
                }
                // Cycle guard: dst already an argument of a phi
                // in this same block (itself included).
                let dst_in_same_block_phi_args = block.stmts.iter().any(|s| match s {
                    SsaStmt::Phi(p) => p.args.contains(&dst),
                    _ => false,
                });
                if dst_in_same_block_phi_args {
                    continue;
                }
                let mut qualifying: Vec<SsaVar> = Vec::new();
                for arg in &phi.args {
                    let Some(sites) = use_sites.get(arg) else {
                        continue;
                    };
                    if sites.len() != 1 || sites[0] != (bi, si) {
                        continue;
                    }
                    let Some(defs) = def_sites.get(arg) else {
                        continue;
                    };
                    if defs.len() != 1 {
                        continue;
                    }
                    let (def_bi, _, def_is_phi) = defs[0];
                    if def_is_phi
                        || def_bi == bi
                        || !reachable.get(def_bi).copied().unwrap_or(false)
                    {
                        continue;
                    }
                    if ssa
                        .blocks
                        .iter()
                        .flat_map(|b| &b.stmts)
                        .any(|s| stmt_unknown_contains(s, &arg.display()))
                    {
                        continue;
                    }
                    if !qualifying.contains(arg) {
                        qualifying.push(arg.clone());
                    }
                }
                if !qualifying.is_empty() {
                    candidate = Some((bi, si, dst, qualifying));
                    break 'scan;
                }
            }
        }
        let Some((bi, si, dst, qualifying)) = candidate else {
            break;
        };

        // Rename each qualifying argument's sole definition to
        // the common name (the phi destination). Its only use
        // is the phi slot handled just below.
        for v in &qualifying {
            for block in &mut ssa.blocks {
                for stmt in &mut block.stmts {
                    let def = stmt_def_var(stmt);
                    if def.as_ref() == Some(v) {
                        rename_stmt_def_var(stmt, &dst);
                    }
                }
            }
        }

        // Slots for renamed arguments are now self-referential;
        // drop them, then reduce the phi.
        let mut remove_phi = false;
        let mut replacement: Option<SsaStmt> = None;
        {
            let stmt = &mut ssa.blocks[bi].stmts[si];
            if let SsaStmt::Phi(phi) = stmt {
                for a in &mut phi.args {
                    if qualifying.contains(a) {
                        *a = dst.clone();
                    }
                }
                phi.args.retain(|a| a != &dst);
                match phi.args.len() {
                    0 => remove_phi = true,
                    1 => {
                        replacement = Some(SsaStmt::Assign {
                            dst: phi.dst.clone(),
                            expr: SsaExpr::Var(phi.args[0].clone()),
                        });
                    }
                    _ => {}
                }
            }
        }
        if remove_phi {
            ssa.blocks[bi].stmts.remove(si);
        } else if let Some(repl) = replacement {
            ssa.blocks[bi].stmts[si] = repl;
        }
    }
}

/// Per-version live ranges for future allocators, keyed by the
/// variable's display name (`rax1`): `(first def stmt index, last
/// use stmt index)` counting every statement of every block in
/// layout order from 0. Uses are the structured ones (`Var`s in
/// expressions and phi arguments; `Unknown` text does not count).
/// Only variables with a definition appear; a defined-but-never-
/// used variable gets `(def, def)`, and undefined version-0 inputs
/// are omitted. In layout order a loop phi argument can precede
/// the definition it refers to, so `last` may then be `< first`.
pub fn live_ranges(ssa: &SsaFunction) -> HashMap<String, (usize, usize)> {
    let mut first_def: HashMap<String, usize> = HashMap::new();
    let mut last_use: HashMap<String, usize> = HashMap::new();
    let mut idx = 0usize;
    for block in &ssa.blocks {
        for stmt in &block.stmts {
            if let Some(d) = stmt_def_var(stmt) {
                first_def.entry(d.display()).or_insert(idx);
            }
            let mut uses = Vec::new();
            stmt_var_uses(stmt, &mut uses);
            for u in uses {
                last_use.insert(u.display(), idx);
            }
            idx += 1;
        }
    }
    first_def
        .into_iter()
        .map(|(name, first)| {
            let last = last_use.get(&name).copied().unwrap_or(first);
            (name, (first, last))
        })
        .collect()
}

fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    None
}
