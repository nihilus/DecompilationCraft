//! Simple decompiler IR shared by all ISAs.
//!
//! Pipeline: ISA bytes -> Instruction -> IR (per function) -> backend pretty-print.
//! This keeps decompiler backends ISA-agnostic.
//!
//! The typed/tree layer (`IrType`, `BinOp`, `UnOp`, `IrExpr`,
//! `IrValue::Typed`, `IrValue::Tree`, `IrStmt::Phi`) is additive: every
//! pre-existing variant, helper and signature keeps its meaning, and
//! string-shaped values (`Expr`/`Unknown`/`Raw`) remain the fallback
//! wherever a lifter cannot build a typed tree with confidence.
//!
//! Status: ESTABLISHED

use crate::decompilers::cfg::{Cfg, CfgBlock, LoopInfo, build_cfg, dominators, find_loops};
use crate::model::PseudoLine;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IrType {
    Void,
    Bool,
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Ptr,
    Unknown,
}

impl IrType {
    pub fn bytes(&self) -> u8 {
        match self {
            IrType::Void | IrType::Unknown => 0,
            IrType::Bool | IrType::I8 | IrType::U8 => 1,
            IrType::I16 | IrType::U16 => 2,
            IrType::I32 | IrType::U32 | IrType::F32 => 4,
            IrType::I64 | IrType::U64 | IrType::F64 | IrType::Ptr => 8,
        }
    }

    pub fn c_name(&self) -> &'static str {
        match self {
            IrType::Void => "void",
            IrType::Bool => "bool",
            IrType::I8 => "signed char",
            IrType::U8 => "unsigned char",
            IrType::I16 => "short",
            IrType::U16 => "unsigned short",
            IrType::I32 => "int",
            IrType::U32 => "unsigned int",
            IrType::I64 => "long long",
            IrType::U64 => "unsigned long long",
            IrType::F32 => "float",
            IrType::F64 => "double",
            IrType::Ptr => "void*",
            IrType::Unknown => "unknown",
        }
    }

    /// Fixed-width integer type for a byte size, `Unknown` for any
    /// other size.
    pub fn from_size(size: u8, signed: bool) -> Self {
        match (size, signed) {
            (1, true) => IrType::I8,
            (1, false) => IrType::U8,
            (2, true) => IrType::I16,
            (2, false) => IrType::U16,
            (4, true) => IrType::I32,
            (4, false) => IrType::U32,
            (8, true) => IrType::I64,
            (8, false) => IrType::U64,
            _ => IrType::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    AShr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Ult,
    Ule,
    Ugt,
    Uge,
}

impl BinOp {
    /// C-like operator spelling. Unsigned comparisons keep the `u`
    /// suffix used by the generic lifter (`pattern::generic_cond`),
    /// and `Shr`/`AShr` share the C `>>` spelling: the variant, not
    /// the text, carries the signedness/lowness distinction.
    pub fn symbol(&self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Rem => "%",
            BinOp::And => "&",
            BinOp::Or => "|",
            BinOp::Xor => "^",
            BinOp::Shl => "<<",
            BinOp::Shr | BinOp::AShr => ">>",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::Ult => "<u",
            BinOp::Ule => "<=u",
            BinOp::Ugt => ">u",
            BinOp::Uge => ">=u",
        }
    }

    pub fn is_comparison(&self) -> bool {
        matches!(
            self,
            BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::Ult
                | BinOp::Ule
                | BinOp::Ugt
                | BinOp::Uge
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnOp {
    Neg,
    Not,
    BNot,
    Deref,
    AddrOf,
}

impl UnOp {
    pub fn symbol(&self) -> &'static str {
        match self {
            UnOp::Neg => "-",
            UnOp::Not => "!",
            UnOp::BNot => "~",
            UnOp::Deref => "*",
            UnOp::AddrOf => "&",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrExpr {
    Val(IrValue),
    BinOp {
        op: BinOp,
        lhs: Box<IrExpr>,
        rhs: Box<IrExpr>,
    },
    UnOp {
        op: UnOp,
        expr: Box<IrExpr>,
    },
    Cast {
        ty: IrType,
        expr: Box<IrExpr>,
    },
    Select {
        cond: Box<IrExpr>,
        then: Box<IrExpr>,
        els: Box<IrExpr>,
    },
    Load {
        addr: Box<IrExpr>,
        ty: IrType,
    },
    Call {
        func: Box<IrExpr>,
        args: Vec<IrExpr>,
    },
}

impl IrExpr {
    pub fn val(v: IrValue) -> Self {
        IrExpr::Val(v)
    }

    pub fn binop(op: BinOp, lhs: IrValue, rhs: IrValue) -> Self {
        IrExpr::BinOp {
            op,
            lhs: Box::new(lhs.into_expr()),
            rhs: Box::new(rhs.into_expr()),
        }
    }

    pub fn cast(ty: IrType, expr: IrValue) -> Self {
        IrExpr::Cast {
            ty,
            expr: Box::new(expr.into_expr()),
        }
    }

    pub fn load(addr: IrValue, ty: IrType) -> Self {
        IrExpr::Load {
            addr: Box::new(addr.into_expr()),
            ty,
        }
    }

    /// C-like rendering: `(a + b)`, `(void*)x`, `*(int*)p`,
    /// `cond ? a : b`. Binary operators are parenthesised (the house
    /// style of the existing lifters); a `Select` nested inside
    /// another operator is parenthesised too.
    pub fn display(&self) -> String {
        match self {
            IrExpr::Val(v) => v.text(),
            IrExpr::BinOp { op, lhs, rhs } => {
                format!(
                    "({} {} {})",
                    display_nested(lhs),
                    op.symbol(),
                    display_nested(rhs)
                )
            }
            IrExpr::UnOp { op, expr } => {
                let inner = display_nested(expr);
                let sym = op.symbol();
                // `- -x` / `& &x`: keep the second sign from merging
                // into a decrement / logical-and token.
                let need_space = matches!(op, UnOp::Neg | UnOp::AddrOf) && inner.starts_with(sym);
                if need_space {
                    format!("{sym} {inner}")
                } else {
                    format!("{sym}{inner}")
                }
            }
            IrExpr::Cast { ty, expr } => {
                let inner = display_nested(expr);
                if matches!(ty, IrType::Unknown) {
                    inner
                } else {
                    format!("({}){}", ty.c_name(), inner)
                }
            }
            IrExpr::Select { cond, then, els } => {
                format!(
                    "{} ? {} : {}",
                    display_nested(cond),
                    display_nested(then),
                    display_nested(els)
                )
            }
            IrExpr::Load { addr, ty } => {
                let inner = display_nested(addr);
                if matches!(ty, IrType::Unknown) {
                    format!("*{inner}")
                } else {
                    format!("*({}*){}", ty.c_name(), inner)
                }
            }
            IrExpr::Call { func, args } => {
                let args = args
                    .iter()
                    .map(|a| a.display())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{}({})", display_nested(func), args)
            }
        }
    }
}

fn display_nested(expr: &IrExpr) -> String {
    match expr {
        IrExpr::Select { .. } => format!("({})", expr.display()),
        _ => expr.display(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrValue {
    Reg(String),
    Imm(i64),
    Sym(String),
    Mem {
        base: Option<Box<IrValue>>,
        offset: i64,
        size: u8,
    },
    Expr(String),
    Unknown(String),
    /// A value with a known type annotation. Rendering is cast-like
    /// (`(int)...`); `Unknown` renders the inner value bare.
    Typed {
        ty: IrType,
        inner: Box<IrValue>,
    },
    /// A structured expression tree (see `IrExpr`).
    Tree(Box<IrExpr>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IrStmt {
    Label(String),
    Assign {
        dst: IrValue,
        src: IrValue,
    },
    Store {
        dst: IrValue,
        src: IrValue,
    },
    Phi {
        dst: IrValue,
        args: Vec<IrValue>,
    },
    Call {
        target: IrValue,
        args: Vec<IrValue>,
        ret: Option<IrValue>,
    },
    Branch {
        cond: Option<String>,
        target: String,
    },
    /// Validated jump-table dispatch: `switch (scrutinee)` over the
    /// table's `(case value, target)` entries. Targets are CFG label
    /// names, the same spelling `Branch.target` uses, because CFG
    /// blocks split from one IR block carry no per-target address for
    /// a raw `u64` target to group by. `default` is the table's
    /// out-of-range target label, when the bounds idiom named one.
    Switch {
        scrutinee: String,
        cases: Vec<(i64, String)>,
        default: Option<String>,
    },
    Return(Option<IrValue>),
    Nop,
    Raw(String),
}

impl IrStmt {
    pub fn is_terminator(&self) -> bool {
        matches!(
            self,
            IrStmt::Branch { .. } | IrStmt::Switch { .. } | IrStmt::Return(_)
        )
    }

    pub fn call(target: IrValue, args: Vec<IrValue>) -> Self {
        IrStmt::Call {
            target,
            args,
            ret: None,
        }
    }

    pub fn call_ret(target: IrValue, args: Vec<IrValue>, ret: IrValue) -> Self {
        IrStmt::Call {
            target,
            args,
            ret: Some(ret),
        }
    }

    pub fn phi(dst: IrValue, args: Vec<IrValue>) -> Self {
        IrStmt::Phi { dst, args }
    }
}

#[derive(Clone, Debug)]
pub struct IrBlock {
    pub name: String,
    pub addr: Option<u64>,
    pub stmts: Vec<IrStmt>,
}

#[derive(Clone, Debug)]
pub struct IrFunction {
    pub name: String,
    pub addr: u64,
    pub blocks: Vec<IrBlock>,
}

impl IrValue {
    pub fn reg(r: impl Into<String>) -> Self {
        IrValue::Reg(r.into())
    }
    pub fn imm(v: i64) -> Self {
        IrValue::Imm(v)
    }
    pub fn sym(s: impl Into<String>) -> Self {
        IrValue::Sym(s.into())
    }
    pub fn typed(ty: IrType, inner: IrValue) -> Self {
        IrValue::Typed {
            ty,
            inner: Box::new(inner),
        }
    }
    pub fn binop(op: BinOp, lhs: IrValue, rhs: IrValue) -> Self {
        IrValue::Tree(Box::new(IrExpr::binop(op, lhs, rhs)))
    }
    pub fn cast(ty: IrType, v: IrValue) -> Self {
        IrValue::Tree(Box::new(IrExpr::cast(ty, v)))
    }
    pub fn load(addr: IrValue, ty: IrType) -> Self {
        IrValue::Tree(Box::new(IrExpr::load(addr, ty)))
    }
    /// This value as an expression: a `Tree` unwraps, anything else
    /// becomes a leaf.
    pub fn into_expr(self) -> IrExpr {
        match self {
            IrValue::Tree(e) => *e,
            other => IrExpr::Val(other),
        }
    }
    pub fn as_expr(&self) -> IrExpr {
        match self {
            IrValue::Tree(e) => (**e).clone(),
            other => IrExpr::Val(other.clone()),
        }
    }
    pub fn text(&self) -> String {
        match self {
            IrValue::Reg(r) => r.clone(),
            IrValue::Imm(v) => {
                if *v >= 0 && *v <= 9 {
                    format!("{v}")
                } else if *v < 0 {
                    format!("-0x{:X}", (-*v) as u64)
                } else {
                    format!("0x{v:X}")
                }
            }
            IrValue::Sym(s) => s.clone(),
            IrValue::Mem { base, offset, size } => {
                let b = base.as_ref().map(|v| v.text()).unwrap_or_default();
                let off = if *offset == 0 {
                    String::new()
                } else if *offset > 0 {
                    format!("+0x{offset:X}")
                } else {
                    format!("-0x{:X}", (-*offset) as u64)
                };
                let sz = match size {
                    1 => "byte ",
                    2 => "word ",
                    4 => "dword ",
                    8 => "qword ",
                    _ => "",
                };
                format!("*({sz}{b}{off})")
            }
            IrValue::Expr(s) | IrValue::Unknown(s) => s.clone(),
            IrValue::Typed { ty, inner } => {
                let inner_text = inner.text();
                if matches!(ty, IrType::Unknown) {
                    inner_text
                } else {
                    format!("({}){}", ty.c_name(), inner_text)
                }
            }
            IrValue::Tree(e) => e.display(),
        }
    }
}

impl IrFunction {
    pub fn from_pseudo(name: &str, addr: u64, pseudo: &[PseudoLine]) -> Self {
        let stmts = pseudo
            .iter()
            .filter_map(|l| {
                let t = l.text.trim();
                if t.is_empty() || t == "{" || t == "}" {
                    return None;
                }
                Some(IrStmt::Raw(t.to_string()))
            })
            .collect();
        IrFunction {
            name: name.to_string(),
            addr,
            blocks: vec![IrBlock {
                name: "entry".to_string(),
                addr: Some(addr),
                stmts,
            }],
        }
    }

    pub fn render_pseudo(&self) -> Vec<PseudoLine> {
        render_function(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LoopKind {
    While,
    DoWhile,
}

#[derive(Clone, Debug)]
struct LoopPlan {
    header: usize,
    latch: usize,
    body: Vec<usize>,
    cond: String,
    kind: LoopKind,
    /// Block whose unconditional branch into the header is dropped.
    preheader_branch: Option<usize>,
    /// Exit block that loop-body edges can reach as `break;`.
    break_target: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlKind {
    Break,
    Continue,
}

pub fn render_function(f: &IrFunction) -> Vec<PseudoLine> {
    if let Some(lines) = render_function_structured(f) {
        return lines;
    }
    render_function_linear(f)
}

fn render_function_linear(f: &IrFunction) -> Vec<PseudoLine> {
    let mut out = Vec::new();
    out.push(PseudoLine::new(
        0,
        format!("int {}()", f.name),
        Some(f.addr),
    ));
    out.push(PseudoLine::new(0, "{".to_string(), Some(f.addr)));
    let mut any = false;
    for block in &f.blocks {
        if f.blocks.len() > 1 || block.name != "entry" {
            out.push(PseudoLine::new(1, format!("{}:", block.name), block.addr));
            any = true;
        }
        for stmt in &block.stmts {
            if let Some(line) = render_stmt(stmt, 1, block.addr) {
                out.push(line);
                any = true;
            }
        }
    }
    if !any {
        out.push(PseudoLine::new(1, "/* empty */".to_string(), Some(f.addr)));
    }
    out.push(PseudoLine::new(0, "}".to_string(), None));
    out
}

fn render_function_structured(f: &IrFunction) -> Option<Vec<PseudoLine>> {
    let normalized = normalized_for_cfg(f);
    let cfg = build_cfg(&normalized);
    let idom = dominators(&cfg);
    let loops = find_loops(&cfg, &idom);
    let plans = plan_loops(&cfg, &loops);
    if plans.is_empty() {
        // Switch reconstruction runs only without planned loops:
        // loop bodies keep the existing rendering, switch included.
        if let Some(plan) = plan_switch(&cfg) {
            return Some(render_cfg_switch(f, &cfg, &plan));
        }
        if let Some(plan) = plan_jump_table(&cfg) {
            return Some(render_cfg_switch(f, &cfg, &plan));
        }
        if !cfg_has_switch_or_jump(&cfg)
            && let Some(plans) = plan_if_regions(&cfg)
        {
            return Some(render_cfg_if(f, &cfg, &plans));
        }
        return None;
    }
    Some(render_cfg_loops(f, &cfg, &plans))
}

/// Loops that can be printed as `while`/`do {...} while`: single-entry
/// natural loops (one latch, one entry from outside, header first and
/// latch last in layout) whose terminators match `plan_loop`.
/// Overlapping (non-laminar) ranges keep the `goto` form.
fn plan_loops(cfg: &Cfg, loops: &[LoopInfo]) -> Vec<LoopPlan> {
    let mut grouped: HashMap<usize, Vec<&LoopInfo>> = HashMap::new();
    for lp in loops {
        grouped.entry(lp.header).or_default().push(lp);
    }
    let mut candidates: Vec<LoopPlan> = Vec::new();
    for group in grouped.values() {
        let plan = if group.len() == 1 {
            plan_loop(cfg, group[0])
        } else {
            plan_loop_group(cfg, group)
        };
        if let Some(plan) = plan {
            candidates.push(plan);
        }
    }
    candidates.sort_by(|a, b| a.header.cmp(&b.header).then_with(|| b.latch.cmp(&a.latch)));
    let mut accepted: Vec<LoopPlan> = Vec::new();
    for cand in candidates {
        let crosses = accepted
            .iter()
            .any(|a| ranges_cross(a.header, a.latch, cand.header, cand.latch));
        if !crosses {
            accepted.push(cand);
        }
    }
    accepted
}

fn ranges_cross(a0: usize, a1: usize, b0: usize, b1: usize) -> bool {
    let overlap = a0 <= b1 && b0 <= a1;
    let a_contains_b = a0 <= b0 && b1 <= a1;
    let b_contains_a = b0 <= a0 && a1 <= b1;
    overlap && !a_contains_b && !b_contains_a
}

fn plan_loop(cfg: &Cfg, lp: &LoopInfo) -> Option<LoopPlan> {
    plan_loop_with_body(cfg, lp.header, lp.latch, &lp.body, false)
}

/// Several back edges into one header belong to the same natural loop
/// when the loop of the layout-latest latch already contains every
/// other back-edge body; the extra edges render as `continue;`.
fn plan_loop_group(cfg: &Cfg, loops: &[&LoopInfo]) -> Option<LoopPlan> {
    let header = loops.first()?.header;
    if loops.iter().any(|lp| lp.header != header) {
        return None;
    }
    let mut set: HashSet<usize> = HashSet::new();
    for lp in loops {
        set.extend(lp.body.iter().copied());
    }
    let mut body: Vec<usize> = set.into_iter().collect();
    body.sort_unstable();
    let latch = *body.last()?;
    let main_loop = loops.iter().find(|lp| lp.latch == latch)?;
    if main_loop.body != body {
        return None;
    }
    plan_loop_with_body(cfg, header, latch, &body, true)
}

fn plan_loop_with_body(
    cfg: &Cfg,
    header: usize,
    latch: usize,
    body: &[usize],
    allow_extra_back_edges: bool,
) -> Option<LoopPlan> {
    let n = cfg.blocks.len();
    if header >= n || latch >= n || latch == header || body.is_empty() {
        return None;
    }
    if body.iter().min() != Some(&header) || body.iter().max() != Some(&latch) {
        return None;
    }
    let mut in_loop = vec![false; n];
    for &b in body {
        if let Some(slot) = in_loop.get_mut(b) {
            *slot = true;
        }
    }
    let in_body = |idx: usize| in_loop.get(idx).copied().unwrap_or(false);
    let preds_of =
        |idx: usize| -> &[usize] { cfg.preds.get(idx).map(|v| v.as_slice()).unwrap_or(&[]) };
    let header_preds = preds_of(header);
    let internal: Vec<usize> = header_preds
        .iter()
        .copied()
        .filter(|&p| in_body(p))
        .collect();
    let external: Vec<usize> = header_preds
        .iter()
        .copied()
        .filter(|&p| !in_body(p))
        .collect();
    if internal.is_empty() || !internal.contains(&latch) {
        return None;
    }
    if !allow_extra_back_edges {
        if internal.len() != 1 || internal[0] != latch {
            return None;
        }
    } else {
        for &pred in &internal {
            if pred == header {
                return None;
            }
            let term = cfg.blocks.get(pred).and_then(|b| b.stmts.last());
            if !matches!(term, Some(IrStmt::Branch { .. })) {
                return None;
            }
        }
    }
    let mut preheader_branch = None;
    match external.as_slice() {
        [] => {
            if header != 0 {
                return None;
            }
        }
        [pre] => {
            let pre = *pre;
            let pre_succs: &[usize] = cfg.succs.get(pre).map(|v| v.as_slice()).unwrap_or(&[]);
            let term = cfg.blocks.get(pre).and_then(|b| b.stmts.last());
            match term {
                Some(IrStmt::Branch { cond: Some(_), .. })
                    if pre_succs.first() == Some(&header) =>
                {
                    return None;
                }
                Some(IrStmt::Branch { cond: None, .. })
                    if pre_succs.len() == 1 && pre_succs[0] == header =>
                {
                    if header != pre + 1 {
                        return None;
                    }
                    preheader_branch = Some(pre);
                }
                _ => {
                    if header != pre + 1 {
                        return None;
                    }
                }
            }
        }
        _ => return None,
    }
    for &b in body {
        if b != header && preds_of(b).iter().any(|&p| !in_body(p)) {
            return None;
        }
    }
    let header_succs: &[usize] = cfg.succs.get(header).map(|v| v.as_slice()).unwrap_or(&[]);
    let latch_succs: &[usize] = cfg.succs.get(latch).map(|v| v.as_slice()).unwrap_or(&[]);
    let header_term = cfg.blocks.get(header).and_then(|b| b.stmts.last());
    let latch_term = cfg.blocks.get(latch).and_then(|b| b.stmts.last());

    // do { body } while (cond): conditional latch back to a
    // non-conditional header entering the body.
    if let Some(IrStmt::Branch {
        cond: Some(cond), ..
    }) = latch_term
    {
        if latch_succs.first() == Some(&header) {
            let latch_fallthrough_exits = match latch_succs.get(1) {
                None => true,
                Some(&s) => !in_body(s),
            };
            let header_enters_body = match header_term {
                Some(IrStmt::Branch { cond: Some(_), .. }) | Some(IrStmt::Return(_)) => false,
                _ => !header_succs.is_empty() && header_succs.iter().all(|&s| in_body(s)),
            };
            if latch_fallthrough_exits && header_enters_body {
                if allow_extra_back_edges && internal.len() != 1 {
                    return None;
                }
                let break_target =
                    compute_break_target(cfg, header, latch, body, &in_loop, LoopKind::DoWhile);
                return Some(LoopPlan {
                    header,
                    latch,
                    body: body.to_vec(),
                    cond: cond.clone(),
                    kind: LoopKind::DoWhile,
                    preheader_branch,
                    break_target,
                });
            }
        }
    }

    // while (cond) { body }: unconditional latch back to a header
    // ending in a branch with exactly one exit, or into the body.
    let latch_ok = matches!(latch_term, Some(IrStmt::Branch { cond: None, .. }))
        && latch_succs.len() == 1
        && latch_succs[0] == header;
    if !latch_ok {
        return None;
    }
    let cond = match header_term {
        Some(IrStmt::Branch { cond: Some(c), .. }) => {
            let inside = header_succs.iter().filter(|&&s| in_body(s)).count();
            if inside == 0 || header_succs.len() - inside != 1 {
                return None;
            }
            c.clone()
        }
        Some(IrStmt::Branch { cond: None, .. }) => {
            if header_succs.is_empty() || !header_succs.iter().all(|&s| in_body(s)) {
                return None;
            }
            "1".to_string()
        }
        Some(IrStmt::Return(_)) => return None,
        _ => {
            if header_succs.is_empty() || !header_succs.iter().all(|&s| in_body(s)) {
                return None;
            }
            "1".to_string()
        }
    };
    let break_target = compute_break_target(cfg, header, latch, body, &in_loop, LoopKind::While);
    Some(LoopPlan {
        header,
        latch,
        body: body.to_vec(),
        cond,
        kind: LoopKind::While,
        preheader_branch,
        break_target,
    })
}

/// The one explicit loop-body exit target that can render as `break;`:
/// all body edges to outside the loop agree on it, it matches the
/// header/latch's own implicit exit when one exists, only loop blocks
/// reach it, and it is emitted immediately after the loop closes.
fn compute_break_target(
    cfg: &Cfg,
    header: usize,
    latch: usize,
    body: &[usize],
    in_loop: &[bool],
    kind: LoopKind,
) -> Option<usize> {
    let n = cfg.blocks.len();
    let in_body = |idx: usize| in_loop.get(idx).copied().unwrap_or(false);
    let succs_of = |idx: usize| cfg.succs.get(idx).map(|v| v.as_slice()).unwrap_or(&[]);
    let header_term = cfg.blocks.get(header).and_then(|b| b.stmts.last());
    let primary_exit = match kind {
        LoopKind::DoWhile => succs_of(latch).iter().copied().find(|&s| !in_body(s)),
        LoopKind::While => {
            if matches!(header_term, Some(IrStmt::Branch { cond: Some(_), .. })) {
                succs_of(header).iter().copied().find(|&s| !in_body(s))
            } else {
                None
            }
        }
    };
    let mut explicit: Vec<usize> = Vec::new();
    for &b in body {
        for &s in succs_of(b) {
            if in_body(s) {
                continue;
            }
            if b == header
                && kind == LoopKind::While
                && matches!(header_term, Some(IrStmt::Branch { cond: Some(_), .. }))
                && Some(s) == primary_exit
            {
                continue;
            }
            if b == latch && kind == LoopKind::DoWhile && Some(s) == primary_exit {
                continue;
            }
            if !explicit.contains(&s) {
                explicit.push(s);
            }
        }
    }
    if explicit.len() != 1 {
        return None;
    }
    let exit = explicit[0];
    if let Some(primary) = primary_exit {
        if exit != primary {
            return None;
        }
    }
    let preds = cfg.preds.get(exit)?;
    if preds.iter().any(|p| !in_body(*p)) {
        return None;
    }
    let deferred_first = (header + 1..=latch).find(|&idx| !in_body(idx));
    let first_after = deferred_first.or_else(|| (latch + 1 < n).then_some(latch + 1));
    if first_after != Some(exit) {
        return None;
    }
    Some(exit)
}

#[derive(Clone, Debug)]
struct SwitchCase {
    const_text: String,
    block: usize,
}

/// A validated compare chain: `chain` blocks test `var` against each
/// case constant in order and fall through to the next test, the last
/// chain block branches to the default when there is one. Cases may
/// share a block (stacked labels); `break_after` aligns with the
/// distinct case blocks in first-appearance order, plus the genuine
/// default, when present.
#[derive(Clone, Debug)]
struct CmpSwitchPlan {
    header: usize,
    chain: Vec<usize>,
    var: String,
    cases: Vec<SwitchCase>,
    default_block: Option<usize>,
    exit_block: Option<usize>,
    consumed: HashSet<usize>,
    suppressed: HashSet<(usize, usize)>,
    break_after: Vec<bool>,
    /// Position of the default in the rendered sequence (case
    /// groups in first-appearance order, default inserted before
    /// the group it tails into, else last); `break_after` aligns
    /// with that sequence.
    default_seq_pos: Option<usize>,
}

enum SwitchPlan {
    Cmp(Box<CmpSwitchPlan>),
    /// A validated `IrStmt::Switch`, planned into the same shape the
    /// compare-chain renderer consumes (cases/default grouped by
    /// block, single exit, `break` after each body that leaves).
    JumpTable(Box<CmpSwitchPlan>),
    /// Scaled-index `Branch` with no case data: placeholder render.
    JumpTableBranch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SwitchTerm {
    Return,
    Goto(usize),
    Fallthrough(usize),
}

fn strip_outer_parens(s: &str) -> &str {
    let mut t = s.trim();
    while t.len() >= 2 && t.starts_with('(') && t.ends_with(')') {
        let mut depth = 0i32;
        let mut wraps = true;
        for (i, c) in t.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 && i != t.len() - 1 {
                        wraps = false;
                        break;
                    }
                }
                _ => {}
            }
            if depth < 0 {
                wraps = false;
                break;
            }
        }
        if !wraps || depth != 0 {
            break;
        }
        t = t[1..t.len() - 1].trim();
    }
    t
}

fn parse_int_literal(s: &str) -> Option<i128> {
    let t = strip_outer_parens(s);
    let (sign, mut rest) = if let Some(r) = t.strip_prefix('-') {
        (-1i128, r)
    } else if let Some(r) = t.strip_prefix('+') {
        (1i128, r)
    } else {
        (1i128, t)
    };
    while rest.len() > 1 && matches!(rest.chars().last(), Some('u' | 'U' | 'l' | 'L')) {
        rest = &rest[..rest.len() - 1];
    }
    let (digits, radix) =
        if let Some(d) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            (d, 16)
        } else {
            (rest, 10)
        };
    if digits.is_empty()
        || !digits.chars().all(|c| {
            if radix == 16 {
                c.is_ascii_hexdigit()
            } else {
                c.is_ascii_digit()
            }
        })
    {
        return None;
    }
    i128::from_str_radix(digits, radix).ok().map(|v| sign * v)
}

fn is_switch_var(s: &str) -> bool {
    let t = strip_outer_parens(s);
    let mut chars = t.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || matches!(c, '_' | '$') => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '[' | ']'))
        && parse_int_literal(t).is_none()
}

/// `x == 1` / `0x2 == x` -> (var, constant text as written, value).
fn parse_eq_const(cond: &str) -> Option<(String, String, i128)> {
    let t = strip_outer_parens(cond);
    let (lhs, rhs) = t.split_once("==")?;
    if rhs.contains("==") {
        return None;
    }
    let lhs = strip_outer_parens(lhs.trim());
    let rhs = strip_outer_parens(rhs.trim());
    if let Some(v) = parse_int_literal(rhs) {
        if is_switch_var(lhs) {
            return Some((lhs.to_string(), rhs.to_string(), v));
        }
    }
    if let Some(v) = parse_int_literal(lhs) {
        if is_switch_var(rhs) {
            return Some((rhs.to_string(), lhs.to_string(), v));
        }
    }
    None
}

/// `x != 1` / `0x2 != x` -> (var, constant text as written, value).
fn parse_neq_const(cond: &str) -> Option<(String, String, i128)> {
    let t = strip_outer_parens(cond);
    let (lhs, rhs) = t.split_once("!=")?;
    if rhs.contains("!=") || rhs.contains("==") {
        return None;
    }
    let lhs = strip_outer_parens(lhs.trim());
    let rhs = strip_outer_parens(rhs.trim());
    if let Some(v) = parse_int_literal(rhs) {
        if is_switch_var(lhs) {
            return Some((lhs.to_string(), rhs.to_string(), v));
        }
    }
    if let Some(v) = parse_int_literal(lhs) {
        if is_switch_var(rhs) {
            return Some((rhs.to_string(), lhs.to_string(), v));
        }
    }
    None
}

/// A structured-if header left as `Raw` by the text lifters, e.g.
/// `if ( a4 != 1 )` (the braces are dropped by `pattern::lift_ir`).
/// This is the negated form of a peeled case test: control falls
/// out of the if-body to the case body when the condition is false,
/// so the case is `var == const`. Returns (var, const text, value).
fn parse_structured_if_neq(stmt: &IrStmt) -> Option<(String, String, i128)> {
    let IrStmt::Raw(s) = stmt else {
        return None;
    };
    let t = s.trim().trim_end_matches(';').trim();
    let t = t.strip_suffix('{').map(|x| x.trim()).unwrap_or(t);
    if !t.ends_with(')') {
        return None;
    }
    let rest = t.strip_prefix("if")?.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    parse_neq_const(strip_outer_parens(rest))
}

/// The peeled case test in a chain header block, if any: a single
/// structured `if (var != const)` header immediately before the
/// block's terminating equality branch (only labels/no-ops between,
/// so nothing can reassign the scrutinee in between). Returns
/// (var, const text, value, statement index).
fn peeled_if_in_header(block: &CfgBlock) -> Option<(String, String, i128, usize)> {
    let body_len = block.stmts.len().saturating_sub(1);
    let mut found: Option<(String, String, i128, usize)> = None;
    for (idx, stmt) in block.stmts[..body_len].iter().enumerate() {
        if let Some((var, ktext, kval)) = parse_structured_if_neq(stmt) {
            if found.is_some() {
                return None;
            }
            found = Some((var, ktext, kval, idx));
        }
    }
    let idx = found.as_ref()?.3;
    if block.stmts[idx + 1..body_len]
        .iter()
        .any(|s| !matches!(s, IrStmt::Label(_) | IrStmt::Nop))
    {
        return None;
    }
    found
}

/// Scrutinee of a jump-table operand: the scaled index term of
/// `table + idx*8` is `idx`; an unscaled operand is taken as written.
fn jump_table_scrutinee(inner: &str) -> Option<String> {
    let inner = inner.trim();
    if inner.is_empty() {
        return None;
    }
    for term in inner.split('+') {
        let term = strip_outer_parens(term.trim());
        if let Some((base, scale)) = term.split_once('*') {
            let base = base.trim();
            if is_switch_var(base) && matches!(scale.trim(), "1" | "2" | "4" | "8") {
                return Some(base.to_string());
            }
        }
    }
    Some(inner.to_string())
}

fn jump_table_index(target: &str) -> Option<String> {
    if let Some(start) = target.find('[') {
        let end = target[start + 1..].find(']')? + start + 1;
        return jump_table_scrutinee(&target[start + 1..end]);
    }
    // Bracketless scaled form, e.g. `*(table + idx*8)`: only a
    // scaled term qualifies, so ordinary goto targets stay labels.
    let t = target
        .trim()
        .strip_prefix('*')
        .unwrap_or(target.trim())
        .trim();
    let t = strip_outer_parens(t);
    let idx = jump_table_scrutinee(t)?;
    if idx == t { None } else { Some(idx) }
}

fn is_jump_table_stmt(stmt: &IrStmt) -> bool {
    matches!(stmt, IrStmt::Branch { cond: None, target } if jump_table_index(target).is_some())
}

fn plan_jump_table(cfg: &Cfg) -> Option<SwitchPlan> {
    if let Some(plan) = plan_jump_table_switch(cfg) {
        return Some(SwitchPlan::JumpTable(Box::new(plan)));
    }
    cfg.blocks
        .iter()
        .any(|b| b.stmts.last().is_some_and(is_jump_table_stmt))
        .then_some(SwitchPlan::JumpTableBranch)
}

/// Plan a validated `IrStmt::Switch` into the compare-chain shape:
/// cases grouped by target block in first-appearance order, default
/// last, one shared exit reached by `break`. Bodies that return,
/// fall through to the next group, or jump over empty groups keep
/// that flow; anything else (a second exit, a jump into a non-next
/// group, a conditional terminator, an unresolvable target) rejects
/// the plan and the placeholder rendering stands.
fn plan_jump_table_switch(cfg: &Cfg) -> Option<CmpSwitchPlan> {
    let labels = cfg_label_map(cfg);
    let header = cfg
        .blocks
        .iter()
        .position(|b| matches!(b.stmts.last(), Some(IrStmt::Switch { .. })))?;
    let (scrutinee, raw_cases, raw_default) = match cfg.blocks.get(header)?.stmts.last()? {
        IrStmt::Switch {
            scrutinee,
            cases,
            default,
        } => (scrutinee.clone(), cases.clone(), default.clone()),
        _ => return None,
    };
    let mut cases: Vec<SwitchCase> = Vec::new();
    for (value, target) in &raw_cases {
        let block = *labels.get(target)?;
        if block == header {
            return None;
        }
        cases.push(SwitchCase {
            const_text: value.to_string(),
            block,
        });
    }
    if cases.is_empty() {
        return None;
    }
    let default_block = match &raw_default {
        Some(d) => {
            let block = *labels.get(d)?;
            if block == header || cases.iter().any(|c| c.block == block) {
                return None;
            }
            Some(block)
        }
        None => None,
    };
    let mut seq_blocks: Vec<usize> = Vec::new();
    for case in &cases {
        if !seq_blocks.contains(&case.block) {
            seq_blocks.push(case.block);
        }
    }
    if let Some(d) = default_block {
        seq_blocks.push(d);
    }
    let seq_set: HashSet<usize> = seq_blocks.iter().copied().collect();
    let mut seq_terms: Vec<SwitchTerm> = Vec::new();
    let mut exit_candidates: HashSet<usize> = HashSet::new();
    for &b in &seq_blocks {
        let term = switch_term(cfg, b, &labels)?;
        match term {
            SwitchTerm::Goto(g) | SwitchTerm::Fallthrough(g) if !seq_set.contains(&g) => {
                exit_candidates.insert(g);
            }
            _ => {}
        }
        seq_terms.push(term);
    }
    if exit_candidates.len() > 1 {
        return None;
    }
    let exit_block = exit_candidates.iter().next().copied();
    let jumps_over_empty = |from: usize, to: usize| -> bool {
        seq_blocks.iter().position(|&b| b == to).is_some_and(|gp| {
            gp > from
                && seq_blocks[from + 1..gp]
                    .iter()
                    .all(|&b| switch_block_is_empty(cfg, b))
        })
    };
    let mut break_after = vec![false; seq_blocks.len()];
    let mut suppressed: HashSet<(usize, usize)> = HashSet::new();
    suppressed.insert((header, cfg.blocks[header].stmts.len() - 1));
    // The bounds check guarding the table (`if (idx > N) goto default`)
    // is redundant once the cases and default are carried here; hide
    // a predecessor's conditional branch straight to the default block
    // so no dangling `goto` to the consumed default remains.
    if let Some(d) = default_block {
        if let Some(preds) = cfg.preds.get(header) {
            for &p in preds {
                if p != header {
                    if let Some(IrStmt::Branch {
                        cond: Some(_),
                        target,
                    }) = cfg.blocks.get(p).and_then(|b| b.stmts.last())
                    {
                        if labels.get(target).copied() == Some(d) {
                            suppressed.insert((p, cfg.blocks[p].stmts.len() - 1));
                        }
                    }
                }
            }
        }
    }
    for (i, &b) in seq_blocks.iter().enumerate() {
        let next = seq_blocks.get(i + 1).copied();
        match seq_terms[i] {
            SwitchTerm::Return => {}
            SwitchTerm::Goto(g) => {
                suppressed.insert((b, cfg.blocks[b].stmts.len() - 1));
                if Some(g) == next || Some(g) == exit_block || jumps_over_empty(i, g) {
                    break_after[i] = Some(g) == exit_block;
                } else {
                    return None;
                }
            }
            SwitchTerm::Fallthrough(f) => {
                if Some(f) == next || jumps_over_empty(i, f) {
                } else if Some(f) == exit_block {
                    break_after[i] = next.is_some();
                } else {
                    return None;
                }
            }
        }
    }
    let default_seq_pos = default_block.map(|d| {
        seq_blocks
            .iter()
            .position(|&b| b == d)
            .expect("default is last in seq")
    });
    Some(CmpSwitchPlan {
        header,
        chain: vec![header],
        var: scrutinee,
        cases,
        default_block,
        exit_block,
        consumed: seq_set,
        suppressed,
        break_after,
        default_seq_pos,
    })
}

fn cfg_label_map(cfg: &Cfg) -> HashMap<String, usize> {
    let mut map: HashMap<String, usize> = HashMap::new();
    for (idx, block) in cfg.blocks.iter().enumerate() {
        if !block.label.is_empty() {
            map.entry(block.label.clone()).or_insert(idx);
        }
        for stmt in &block.stmts {
            if let IrStmt::Label(name) = stmt {
                map.entry(name.clone()).or_insert(idx);
            }
        }
    }
    map
}

fn switch_term(cfg: &Cfg, idx: usize, labels: &HashMap<String, usize>) -> Option<SwitchTerm> {
    match cfg.blocks.get(idx)?.stmts.last() {
        Some(IrStmt::Return(_)) => Some(SwitchTerm::Return),
        Some(IrStmt::Branch { cond: None, target }) => {
            labels.get(target).copied().map(SwitchTerm::Goto)
        }
        Some(IrStmt::Branch { cond: Some(_), .. }) => None,
        _ => cfg
            .succs
            .get(idx)
            .and_then(|s| s.first())
            .copied()
            .map(SwitchTerm::Fallthrough),
    }
}

/// Whether a block renders no body lines in a switch: nothing but
/// labels/no-ops before an optional unconditional goto (suppressed
/// as the switch edge). Text lifters leave such empty bodies when
/// they elide assignments to a symbolically tracked register.
fn switch_block_is_empty(cfg: &Cfg, idx: usize) -> bool {
    let Some(block) = cfg.blocks.get(idx) else {
        return false;
    };
    let (body, last) = match block.stmts.split_last() {
        Some((last, body)) => (body, Some(last)),
        None => (&[][..], None),
    };
    body.iter()
        .all(|s| matches!(s, IrStmt::Label(_) | IrStmt::Nop))
        && matches!(
            last,
            None | Some(IrStmt::Label(_) | IrStmt::Nop | IrStmt::Branch { cond: None, .. })
        )
}

fn plan_switch(cfg: &Cfg) -> Option<SwitchPlan> {
    let labels = cfg_label_map(cfg);
    (0..cfg.blocks.len())
        .find_map(|header| plan_switch_at(cfg, header, &labels))
        .map(|plan| SwitchPlan::Cmp(Box::new(plan)))
}

/// Validate a compare chain starting at `header`. Any check this
/// cannot settle rejects the plan, leaving the `goto` form in place.
///
/// A block after the last test that ends in an unconditional branch
/// is ambiguous when it carries no body of its own: it is either a
/// trampoline to the default body elsewhere, or an (empty) default
/// body whose goto edges to the exit — the text lifters elide
/// assignments to a symbolically tracked register, leaving such
/// empty default blocks. Both readings are validated in full, the
/// fallthrough reading first.
fn plan_switch_at(
    cfg: &Cfg,
    header: usize,
    labels: &HashMap<String, usize>,
) -> Option<CmpSwitchPlan> {
    plan_switch_at_inner(cfg, header, labels, true)
        .or_else(|| plan_switch_at_inner(cfg, header, labels, false))
}

fn plan_switch_at_inner(
    cfg: &Cfg,
    header: usize,
    labels: &HashMap<String, usize>,
    fallthrough_default: bool,
) -> Option<CmpSwitchPlan> {
    let n = cfg.blocks.len();
    let resolve = |name: &str| labels.get(name).copied();
    // A structured `if (var != const)` header in the first test block
    // is a case test peeled off by the text lifter `pattern::lift_ir`:
    // its label reference was consumed, so no branch reaches the case
    // body. It is counted as a case below once its body block (the
    // first predecessor-free block after the default) is identified.
    let peeled_if = cfg.blocks.get(header).and_then(peeled_if_in_header);
    let mut chain: Vec<usize> = Vec::new();
    let mut cases: Vec<SwitchCase> = Vec::new();
    let mut var: Option<String> = None;
    let mut consts: HashSet<i128> = HashSet::new();
    let mut case_blocks: HashSet<usize> = HashSet::new();
    let mut cur = header;
    let default_candidate: usize;
    loop {
        if cur >= n || chain.len() > n {
            return None;
        }
        let block = cfg.blocks.get(cur)?;
        if block.stmts[..block.stmts.len().saturating_sub(1)]
            .iter()
            .any(|s| matches!(s, IrStmt::Branch { .. } | IrStmt::Return(_)))
        {
            return None;
        }
        let (cond, target) = match block.stmts.last()? {
            IrStmt::Branch {
                cond: Some(c),
                target,
            } => (c, target),
            _ => return None,
        };
        let (v, ktext, kval) = parse_eq_const(cond)?;
        match &var {
            None => var = Some(v),
            Some(cur_var) if cur_var == &v => {}
            Some(_) => return None,
        }
        if !consts.insert(kval) {
            return None;
        }
        let t = resolve(target)?;
        if t == cur || chain.contains(&t) {
            return None;
        }
        // Several cases may dispatch to one block; they render as
        // stacked labels over a single body (see `render_cfg_switch`).
        let _ = case_blocks.insert(t);
        cases.push(SwitchCase {
            const_text: ktext,
            block: t,
        });
        chain.push(cur);
        let next = cur + 1;
        let succs = cfg.succs.get(cur)?;
        if succs.len() != 2 || !succs.contains(&t) || !succs.contains(&next) {
            return None;
        }
        cur = next;
        if cur >= n {
            return None;
        }
        let following = cfg.blocks.get(cur)?;
        match following.stmts.last() {
            Some(IrStmt::Branch { cond: Some(c), .. }) if parse_eq_const(c).is_some() => {}
            Some(IrStmt::Branch {
                cond: None,
                target: d,
            }) => {
                // A block with a body of its own *is* the default,
                // reached by fallthrough after the last test; its
                // goto then edges to the exit, which the term checks
                // below pick up via `default_term`. A label-only
                // block is a trampoline to the default body, unless
                // `fallthrough_default` reads it as an empty default
                // body (see `plan_switch_at`).
                let trampoline = following.stmts[..following.stmts.len().saturating_sub(1)]
                    .iter()
                    .all(|s| matches!(s, IrStmt::Label(_)));
                if trampoline && !fallthrough_default {
                    default_candidate = resolve(d)?;
                    chain.push(cur);
                } else {
                    default_candidate = cur;
                }
                break;
            }
            _ => {
                default_candidate = cur;
                break;
            }
        }
    }
    // The two-case minimum is checked after a peeled structured-if
    // case (see below) has been counted.
    if cases.iter().any(|c| c.block <= header) || default_candidate <= header {
        return None;
    }
    if case_blocks.contains(&default_candidate) || chain.contains(&default_candidate) {
        return None;
    }
    for &cb in &chain[1..] {
        let b = &cfg.blocks[cb];
        if b.stmts[..b.stmts.len().saturating_sub(1)]
            .iter()
            .any(|s| !matches!(s, IrStmt::Label(_)))
        {
            return None;
        }
    }
    let preds_of = |i: usize| cfg.preds.get(i).map(|v| v.as_slice()).unwrap_or(&[]);
    let hp = preds_of(header);
    if hp.len() > 1 {
        return None;
    }
    if let Some(&p) = hp.first() {
        if p + 1 != header
            || matches!(
                cfg.blocks.get(p).and_then(|b| b.stmts.last()),
                Some(IrStmt::Branch { cond: Some(_), .. })
            )
        {
            return None;
        }
    }
    for w in chain.windows(2) {
        let p = preds_of(w[1]);
        if p.len() != 1 || p[0] != w[0] {
            return None;
        }
    }
    // Count a peeled structured-if case: same scrutinee, unused
    // constant. Its body is the first block after the default that
    // no branch reaches (its label was consumed by the structured
    // if) and that is not already a chain or case block; known case
    // bodies laid out before it are skipped via `case_blocks`. The
    // term checks below then validate how it leaves the switch.
    // Identified before the predecessor checks so the peeled block
    // counts as a case-block predecessor there.
    let mut peeled_suppressed: Option<(usize, usize)> = None;
    if let Some((pvar, ptext, pval, pidx)) = peeled_if {
        if var.as_deref() != Some(pvar.as_str()) || consts.contains(&pval) {
            return None;
        }
        let peeled_block = (default_candidate + 1..n).find(|&idx| {
            !chain.contains(&idx)
                && !case_blocks.contains(&idx)
                && preds_of(idx).is_empty()
                && cfg.blocks.get(idx).is_some_and(|b| !b.stmts.is_empty())
        })?;
        cases.insert(
            0,
            SwitchCase {
                const_text: ptext,
                block: peeled_block,
            },
        );
        case_blocks.insert(peeled_block);
        peeled_suppressed = Some((header, pidx));
    }
    if cases.len() < 2 {
        return None;
    }
    // A case block's test predecessors are the chain blocks testing
    // for that block (several tests, for a shared target); anything
    // else must be fallthrough from another case or the default.
    // The peeled case, when present, is `cases[0]` and has no test
    // block, so the zip starts after it.
    let test_offset = usize::from(peeled_suppressed.is_some());
    for case in &cases {
        for &p in preds_of(case.block) {
            let own_test = cases
                .iter()
                .skip(test_offset)
                .zip(chain.iter())
                .any(|(c, &test)| c.block == case.block && test == p);
            if !own_test && !case_blocks.contains(&p) && p != default_candidate {
                return None;
            }
        }
    }
    let final_chain = *chain.last()?;
    for &p in preds_of(default_candidate) {
        if p != final_chain && !case_blocks.contains(&p) {
            return None;
        }
    }
    for &b in case_blocks
        .iter()
        .chain(std::iter::once(&default_candidate))
    {
        let blk = &cfg.blocks[b];
        if blk.stmts[..blk.stmts.len().saturating_sub(1)]
            .iter()
            .any(|s| matches!(s, IrStmt::Branch { .. } | IrStmt::Return(_)))
        {
            return None;
        }
    }
    let case_terms: Vec<SwitchTerm> = cases
        .iter()
        .map(|c| switch_term(cfg, c.block, labels))
        .collect::<Option<Vec<_>>>()?;
    let default_term = switch_term(cfg, default_candidate, labels)?;

    let mut exit_candidates: HashSet<usize> = HashSet::new();
    let mut bound_to_default = false;
    for term in &case_terms {
        match *term {
            SwitchTerm::Goto(g) | SwitchTerm::Fallthrough(g) if case_blocks.contains(&g) => {}
            SwitchTerm::Goto(g) | SwitchTerm::Fallthrough(g) if g == default_candidate => {
                bound_to_default = true;
            }
            SwitchTerm::Goto(g) | SwitchTerm::Fallthrough(g) => {
                exit_candidates.insert(g);
            }
            SwitchTerm::Return => {}
        }
    }
    if exit_candidates.len() > 1 {
        return None;
    }
    // No distinct exit: cases bound to the candidate share it as their
    // tail (no genuine default); all-returning cases keep it genuine.
    // When every case and the default instead tail into a case body
    // (which then runs to its own terminator), the default stays
    // genuine and there is no separate exit block.
    let tail_bound = |t: &SwitchTerm| {
        matches!(t, SwitchTerm::Return)
            || matches!(
                t,
                SwitchTerm::Goto(g) | SwitchTerm::Fallthrough(g) if case_blocks.contains(g)
            )
    };
    let (default_block, exit_block): (Option<usize>, Option<usize>) =
        if let Some(&e) = exit_candidates.iter().next() {
            (Some(default_candidate), Some(e))
        } else if bound_to_default {
            (None, Some(default_candidate))
        } else if case_terms.iter().all(|t| tail_bound(t)) && tail_bound(&default_term) {
            (Some(default_candidate), None)
        } else {
            if !case_terms.iter().all(|t| matches!(t, SwitchTerm::Return))
                || !matches!(default_term, SwitchTerm::Return)
            {
                return None;
            }
            (Some(default_candidate), None)
        };
    let mut consumed: HashSet<usize> = chain.iter().copied().collect();
    consumed.extend(case_blocks.iter().copied());
    if let Some(d) = default_block {
        consumed.insert(d);
    }
    if let Some(e) = exit_block {
        if e <= header || chain.contains(&e) || case_blocks.contains(&e) {
            return None;
        }
        // The exit follows the switch in the output, so it must not
        // rely on fallthrough from its layout predecessor there.
        if !matches!(
            cfg.blocks.get(e).and_then(|b| b.stmts.last()),
            Some(IrStmt::Branch { .. }) | Some(IrStmt::Return(_))
        ) {
            return None;
        }
        if e > 0 {
            let p = e - 1;
            if !consumed.contains(&p)
                && p != header
                && !matches!(
                    cfg.blocks.get(p).and_then(|b| b.stmts.last()),
                    Some(IrStmt::Branch { .. }) | Some(IrStmt::Return(_))
                )
                && preds_of(e).contains(&p)
            {
                return None;
            }
        }
    }

    // Sequence the distinct case blocks in first-appearance order:
    // cases sharing a block share one body, so fallthrough and
    // `break` are decided per block, not per case.
    let mut seq_blocks: Vec<usize> = Vec::new();
    let mut seq_terms: Vec<SwitchTerm> = Vec::new();
    for (case, term) in cases.iter().zip(case_terms.iter()) {
        if !seq_blocks.contains(&case.block) {
            seq_blocks.push(case.block);
            seq_terms.push(*term);
        }
    }
    // The default goes last, except when it tails into a case body:
    // then it is sequenced immediately before that group so the
    // fallthrough into it is the rendered one.
    let mut default_seq_pos: Option<usize> = None;
    if default_block.is_some() {
        let insert_pos = match default_term {
            SwitchTerm::Goto(g) | SwitchTerm::Fallthrough(g) => seq_blocks
                .iter()
                .position(|&b| b == g)
                .unwrap_or(seq_blocks.len()),
            SwitchTerm::Return => seq_blocks.len(),
        };
        seq_blocks.insert(insert_pos, default_candidate);
        seq_terms.insert(insert_pos, default_term);
        default_seq_pos = Some(insert_pos);
    }
    let mut break_after = vec![false; seq_blocks.len()];
    let mut suppressed: HashSet<(usize, usize)> = HashSet::new();
    for &cb in &chain {
        suppressed.insert((cb, cfg.blocks[cb].stmts.len() - 1));
    }
    if let Some(stmt_pos) = peeled_suppressed {
        suppressed.insert(stmt_pos);
    }
    // A jump/fallthrough to a later group is kept when every group
    // skipped over renders empty: execution passes through their
    // labels without executing a body.
    let jumps_over_empty = |seq: &[usize], from: usize, to: usize| -> bool {
        seq.iter().position(|&b| b == to).is_some_and(|gp| {
            gp > from
                && seq[from + 1..gp]
                    .iter()
                    .all(|&b| switch_block_is_empty(cfg, b))
        })
    };
    for (i, &b) in seq_blocks.iter().enumerate() {
        let next = seq_blocks.get(i + 1).copied();
        match seq_terms[i] {
            SwitchTerm::Return => {}
            SwitchTerm::Goto(g) => {
                suppressed.insert((b, cfg.blocks[b].stmts.len() - 1));
                if Some(g) == next {
                    // Explicit jump to the next case: keep fallthrough.
                } else if Some(g) == exit_block {
                    break_after[i] = true;
                } else if jumps_over_empty(&seq_blocks, i, g) {
                    // Jump over empty groups into a later case.
                } else {
                    return None;
                }
            }
            SwitchTerm::Fallthrough(f) => {
                if Some(f) == next {
                    // Fallthrough into the next case: keep it.
                } else if Some(f) == exit_block {
                    break_after[i] = next.is_some();
                } else if jumps_over_empty(&seq_blocks, i, f) {
                    // Fall through empty groups into a later case.
                } else {
                    return None;
                }
            }
        }
    }
    Some(CmpSwitchPlan {
        header,
        chain,
        var: var?,
        cases,
        default_block,
        exit_block,
        consumed,
        suppressed,
        break_after,
        default_seq_pos,
    })
}

fn push_switch_body(
    out: &mut Vec<PseudoLine>,
    block: &CfgBlock,
    idx: usize,
    suppressed: &HashSet<(usize, usize)>,
) {
    for (si, stmt) in block.stmts.iter().enumerate() {
        if suppressed.contains(&(idx, si)) || matches!(stmt, IrStmt::Label(_)) {
            continue;
        }
        if let Some(line) = render_stmt(stmt, 3, block.addr) {
            out.push(line);
        }
    }
}

fn render_cfg_switch(f: &IrFunction, cfg: &Cfg, plan: &SwitchPlan) -> Vec<PseudoLine> {
    let cmp = match plan {
        SwitchPlan::Cmp(p) | SwitchPlan::JumpTable(p) => Some(p.as_ref()),
        SwitchPlan::JumpTableBranch => None,
    };
    let empty: HashSet<(usize, usize)> = HashSet::new();
    let suppressed = cmp.map(|p| &p.suppressed).unwrap_or(&empty);
    let no_replacements: HashMap<(usize, usize), ControlKind> = HashMap::new();
    let no_hidden_labels: HashSet<usize> = HashSet::new();
    let mut referenced: HashSet<String> = HashSet::new();
    for (idx, block) in cfg.blocks.iter().enumerate() {
        for (si, stmt) in block.stmts.iter().enumerate() {
            if suppressed.contains(&(idx, si)) || is_jump_table_stmt(stmt) {
                continue;
            }
            match stmt {
                IrStmt::Branch { target, .. } => {
                    referenced.insert(target.clone());
                }
                IrStmt::Raw(s) => {
                    if let Some(t) = raw_goto_target(s) {
                        referenced.insert(t);
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    out.push(PseudoLine::new(
        0,
        format!("int {}()", f.name),
        Some(f.addr),
    ));
    out.push(PseudoLine::new(0, "{".to_string(), Some(f.addr)));
    let mut any = false;
    for (idx, block) in cfg.blocks.iter().enumerate() {
        if let Some(p) = cmp {
            if idx == p.header {
                push_block(
                    &mut out,
                    f,
                    block,
                    idx,
                    1,
                    suppressed,
                    &referenced,
                    false,
                    &no_replacements,
                    &no_hidden_labels,
                );
                out.push(PseudoLine::new(
                    1,
                    format!("switch ({}) {{", p.var),
                    block.addr,
                ));
                any = true;
                // Group cases by block in first-appearance order:
                // cases sharing a block stack their labels over one
                // body. Render in planned sequence order: case
                // groups with the default at `default_seq_pos`
                // (usually last). `break_after` aligns with it.
                let mut groups: Vec<(usize, Vec<&SwitchCase>)> = Vec::new();
                for case in &p.cases {
                    match groups.iter_mut().find(|(b, _)| *b == case.block) {
                        Some((_, grouped)) => grouped.push(case),
                        None => groups.push((case.block, vec![case])),
                    }
                }
                let seq_len = groups.len() + usize::from(p.default_block.is_some());
                for pos in 0..seq_len {
                    if Some(pos) == p.default_seq_pos {
                        let d = p.default_block.expect("default at its seq slot");
                        let db = &cfg.blocks[d];
                        out.push(PseudoLine::new(2, "default:".to_string(), db.addr));
                        push_switch_body(&mut out, db, d, suppressed);
                        if p.break_after.get(pos).copied().unwrap_or(false) {
                            out.push(PseudoLine::new(3, "break;".to_string(), db.addr));
                        }
                        any = true;
                        continue;
                    }
                    let gi = match p.default_seq_pos {
                        Some(dp) if pos > dp => pos - 1,
                        _ => pos,
                    };
                    let Some((block_idx, grouped)) = groups.get(gi) else {
                        continue;
                    };
                    let cb = &cfg.blocks[*block_idx];
                    for case in grouped {
                        out.push(PseudoLine::new(
                            2,
                            format!("case {}:", case.const_text),
                            cb.addr,
                        ));
                    }
                    push_switch_body(&mut out, cb, *block_idx, suppressed);
                    if p.break_after.get(pos).copied().unwrap_or(false) {
                        out.push(PseudoLine::new(3, "break;".to_string(), cb.addr));
                    }
                    any = true;
                }
                out.push(PseudoLine::new(1, "}".to_string(), block.addr));
                // `break` lands here, so the exit block follows the
                // switch directly; it is skipped at its layout spot.
                if let Some(e) = p.exit_block {
                    if let Some(eb) = cfg.blocks.get(e) {
                        any |= push_block(
                            &mut out,
                            f,
                            eb,
                            e,
                            1,
                            suppressed,
                            &referenced,
                            false,
                            &no_replacements,
                            &no_hidden_labels,
                        );
                    }
                }
                continue;
            }
            if p.consumed.contains(&idx) || Some(idx) == p.exit_block {
                continue;
            }
        }
        if cmp.is_none() {
            if let Some(IrStmt::Branch { cond: None, target }) = block.stmts.last() {
                if let Some(index) = jump_table_index(target) {
                    let mut sup = suppressed.clone();
                    sup.insert((idx, block.stmts.len() - 1));
                    push_block(
                        &mut out,
                        f,
                        block,
                        idx,
                        1,
                        &sup,
                        &referenced,
                        false,
                        &no_replacements,
                        &no_hidden_labels,
                    );
                    out.push(PseudoLine::new(
                        1,
                        format!("switch ({index}) {{ /* jump table */ }}"),
                        block.addr,
                    ));
                    any = true;
                    continue;
                }
            }
        }
        any |= push_block(
            &mut out,
            f,
            block,
            idx,
            1,
            suppressed,
            &referenced,
            false,
            &no_replacements,
            &no_hidden_labels,
        );
    }
    if !any {
        out.push(PseudoLine::new(1, "/* empty */".to_string(), Some(f.addr)));
    }
    out.push(PseudoLine::new(0, "}".to_string(), None));
    out
}

fn render_cfg_loops(f: &IrFunction, cfg: &Cfg, plans: &[LoopPlan]) -> Vec<PseudoLine> {
    let by_header: HashMap<usize, &LoopPlan> = plans.iter().map(|p| (p.header, p)).collect();
    let labels = cfg_label_map(cfg);
    let mut suppressed: HashSet<(usize, usize)> = HashSet::new();
    for plan in plans {
        suppress_last_branch(cfg, plan.header, &mut suppressed);
        suppress_last_branch(cfg, plan.latch, &mut suppressed);
        if let Some(pre) = plan.preheader_branch {
            suppress_last_branch(cfg, pre, &mut suppressed);
        }
    }
    let mut replacements: HashMap<(usize, usize), ControlKind> = HashMap::new();
    for (pi, plan) in plans.iter().enumerate() {
        let nested = plans.iter().enumerate().any(|(qi, other)| {
            pi != qi && (other.body.contains(&plan.header) || plan.body.contains(&other.header))
        });
        if nested {
            continue;
        }
        for &b in &plan.body {
            if b == plan.header || b == plan.latch {
                continue;
            }
            let Some(block) = cfg.blocks.get(b) else {
                continue;
            };
            let Some(last) = block.stmts.len().checked_sub(1) else {
                continue;
            };
            let IrStmt::Branch { target, .. } = &block.stmts[last] else {
                continue;
            };
            let Some(&tidx) = labels.get(target) else {
                continue;
            };
            if plan.kind == LoopKind::While && tidx == plan.header {
                replacements.insert((b, last), ControlKind::Continue);
            } else if plan.break_target == Some(tidx) {
                replacements.insert((b, last), ControlKind::Break);
            }
        }
    }
    let mut referenced: HashSet<String> = HashSet::new();
    for (idx, block) in cfg.blocks.iter().enumerate() {
        for (si, stmt) in block.stmts.iter().enumerate() {
            if suppressed.contains(&(idx, si)) || replacements.contains_key(&(idx, si)) {
                continue;
            }
            match stmt {
                IrStmt::Branch { target, .. } => {
                    referenced.insert(target.clone());
                }
                IrStmt::Raw(s) => {
                    if let Some(t) = raw_goto_target(s) {
                        referenced.insert(t);
                    }
                }
                _ => {}
            }
        }
    }
    let mut hidden_labels: HashSet<usize> = HashSet::new();
    for plan in plans {
        if let Some(exit) = plan.break_target {
            if let Some(block) = cfg.blocks.get(exit) {
                let referenced_here = (!block.label.is_empty()
                    && referenced.contains(&block.label))
                    || block
                        .stmts
                        .iter()
                        .any(|s| matches!(s, IrStmt::Label(name) if referenced.contains(name)));
                if !referenced_here {
                    hidden_labels.insert(exit);
                }
            }
        }
    }

    let mut out = Vec::new();
    out.push(PseudoLine::new(
        0,
        format!("int {}()", f.name),
        Some(f.addr),
    ));
    out.push(PseudoLine::new(0, "{".to_string(), Some(f.addr)));
    let mut any = false;
    let mut stack: Vec<LoopPlan> = Vec::new();
    let mut deferred: Vec<usize> = Vec::new();
    for (idx, block) in cfg.blocks.iter().enumerate() {
        let opening = by_header.get(&idx).copied();
        if opening.is_none() && should_defer(idx, &stack) {
            deferred.push(idx);
            continue;
        }
        if let Some(plan) = opening {
            let text = match plan.kind {
                LoopKind::While => format!("while ({}) {{", plan.cond),
                LoopKind::DoWhile => "do {".to_string(),
            };
            out.push(PseudoLine::new(indent_at(stack.len()), text, block.addr));
            stack.push(plan.clone());
            any = true;
        }
        any |= push_block(
            &mut out,
            f,
            block,
            idx,
            indent_at(stack.len()),
            &suppressed,
            &referenced,
            opening.is_some(),
            &replacements,
            &hidden_labels,
        );
        while matches!(stack.last(), Some(p) if p.latch == idx) {
            let plan = stack.pop().unwrap();
            let text = match plan.kind {
                LoopKind::While => "}".to_string(),
                LoopKind::DoWhile => format!("}} while ({});", plan.cond),
            };
            out.push(PseudoLine::new(indent_at(stack.len()), text, block.addr));
            any = true;
            flush_deferred(
                &mut out,
                f,
                cfg,
                &mut deferred,
                indent_at(stack.len()),
                &suppressed,
                &referenced,
                &replacements,
                &hidden_labels,
            );
        }
    }
    flush_deferred(
        &mut out,
        f,
        cfg,
        &mut deferred,
        indent_at(stack.len()),
        &suppressed,
        &referenced,
        &replacements,
        &hidden_labels,
    );
    while let Some(plan) = stack.pop() {
        let text = match plan.kind {
            LoopKind::While => "}".to_string(),
            LoopKind::DoWhile => format!("}} while ({});", plan.cond),
        };
        out.push(PseudoLine::new(indent_at(stack.len()), text, None));
        any = true;
    }
    if !any {
        out.push(PseudoLine::new(1, "/* empty */".to_string(), Some(f.addr)));
    }
    out.push(PseudoLine::new(0, "}".to_string(), None));
    out
}

/// A block inside an open loop's layout range but outside its body
/// (typically the exit block) is printed after the closing brace.
fn should_defer(idx: usize, stack: &[LoopPlan]) -> bool {
    match stack.last() {
        Some(p) => p.header < idx && idx <= p.latch && !p.body.contains(&idx),
        None => false,
    }
}

fn flush_deferred(
    out: &mut Vec<PseudoLine>,
    f: &IrFunction,
    cfg: &Cfg,
    deferred: &mut Vec<usize>,
    indent: u8,
    suppressed: &HashSet<(usize, usize)>,
    referenced: &HashSet<String>,
    replacements: &HashMap<(usize, usize), ControlKind>,
    hidden_labels: &HashSet<usize>,
) {
    let pending = std::mem::take(deferred);
    for idx in pending {
        if let Some(block) = cfg.blocks.get(idx) {
            push_block(
                out,
                f,
                block,
                idx,
                indent,
                suppressed,
                referenced,
                false,
                replacements,
                hidden_labels,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_block(
    out: &mut Vec<PseudoLine>,
    f: &IrFunction,
    block: &CfgBlock,
    idx: usize,
    indent: u8,
    suppressed: &HashSet<(usize, usize)>,
    referenced: &HashSet<String>,
    suppress_labels: bool,
    replacements: &HashMap<(usize, usize), ControlKind>,
    hidden_labels: &HashSet<usize>,
) -> bool {
    let mut any = false;
    let hide_labels = suppress_labels || hidden_labels.contains(&idx);
    if !hide_labels {
        if let Some(line) = cfg_label_line(f, block, idx, indent, referenced) {
            out.push(line);
            any = true;
        }
    }
    for (si, stmt) in block.stmts.iter().enumerate() {
        if suppressed.contains(&(idx, si)) {
            continue;
        }
        if hide_labels && matches!(stmt, IrStmt::Label(_)) {
            continue;
        }
        if let Some(kind) = replacements.get(&(idx, si)) {
            if let Some(line) = render_control_replacement(stmt, *kind, indent, block.addr) {
                out.push(line);
                any = true;
            }
            continue;
        }
        if let Some(line) = render_stmt(stmt, indent, block.addr) {
            out.push(line);
            any = true;
        }
    }
    any
}

fn render_control_replacement(
    stmt: &IrStmt,
    kind: ControlKind,
    indent: u8,
    addr: Option<u64>,
) -> Option<PseudoLine> {
    let keyword = match kind {
        ControlKind::Break => "break",
        ControlKind::Continue => "continue",
    };
    match stmt {
        IrStmt::Branch { cond: Some(c), .. } => Some(PseudoLine::new(
            indent,
            format!("if ({c}) {keyword};"),
            addr,
        )),
        IrStmt::Branch { cond: None, .. } => {
            Some(PseudoLine::new(indent, format!("{keyword};"), addr))
        }
        _ => None,
    }
}

fn cfg_label_line(
    f: &IrFunction,
    block: &CfgBlock,
    idx: usize,
    indent: u8,
    referenced: &HashSet<String>,
) -> Option<PseudoLine> {
    let label = &block.label;
    if label.is_empty() {
        return None;
    }
    if block
        .stmts
        .iter()
        .any(|s| matches!(s, IrStmt::Label(name) if name == label))
    {
        return None;
    }
    let generated = label == &format!("bb{idx}");
    let is_referenced = referenced.contains(label);
    if generated && !is_referenced {
        return None;
    }
    if !is_referenced && f.blocks.len() <= 1 {
        return None;
    }
    Some(PseudoLine::new(indent, format!("{label}:"), block.addr))
}

fn suppress_last_branch(cfg: &Cfg, idx: usize, suppressed: &mut HashSet<(usize, usize)>) {
    if let Some(block) = cfg.blocks.get(idx) {
        if matches!(block.stmts.last(), Some(IrStmt::Branch { .. })) {
            suppressed.insert((idx, block.stmts.len() - 1));
        }
    }
}

fn indent_at(depth: usize) -> u8 {
    (depth + 1).min(u8::MAX as usize) as u8
}

fn raw_goto_target(s: &str) -> Option<String> {
    let mut words = s.split_whitespace();
    while let Some(w) = words.next() {
        if w == "goto" {
            if let Some(t) = words.next() {
                let t = t.trim_end_matches(';');
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn cfg_has_switch_or_jump(cfg: &Cfg) -> bool {
    cfg.blocks.iter().any(|b| {
        b.stmts
            .iter()
            .any(|s| matches!(s, IrStmt::Switch { .. }) || is_jump_table_stmt(s))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SuccExit {
    Join(usize),
    Return,
}

#[derive(Clone, Debug)]
struct SimpleArm {
    block: usize,
    exit: SuccExit,
}

#[derive(Clone, Debug)]
enum SuccPlan {
    Simple(SimpleArm),
    Nested(Box<IfNode>),
}

impl SuccPlan {
    fn exit(&self) -> SuccExit {
        match self {
            SuccPlan::Simple(arm) => arm.exit,
            SuccPlan::Nested(node) => match node.join {
                Some(join) => SuccExit::Join(join),
                None => SuccExit::Return,
            },
        }
    }

    fn consumed_into(&self, out: &mut HashSet<usize>) {
        match self {
            SuccPlan::Simple(arm) => {
                out.insert(arm.block);
            }
            SuccPlan::Nested(node) => {
                out.extend(node.consumed.iter().copied());
            }
        }
    }
}

#[derive(Clone, Debug)]
enum ElseArm {
    Body(usize),
    If(Box<IfNode>),
}

#[derive(Clone, Debug)]
struct IfNode {
    header: usize,
    cond: String,
    then_block: usize,
    else_arm: Option<ElseArm>,
    join: Option<usize>,
    consumed: HashSet<usize>,
    header_has_body: bool,
    eq_dispatch: bool,
}

#[derive(Clone, Debug)]
enum TernaryKind {
    Assign {
        dst: IrValue,
        then: IrValue,
        els: IrValue,
    },
    Return {
        then: IrValue,
        els: IrValue,
    },
}

#[derive(Clone, Debug)]
struct TernaryPlan {
    header: usize,
    then_block: usize,
    else_block: usize,
    join: Option<usize>,
    cond: String,
    kind: TernaryKind,
}

#[derive(Clone, Debug)]
enum StructPlan {
    If(IfNode),
    Ternary(TernaryPlan),
}

impl StructPlan {
    fn header(&self) -> usize {
        match self {
            StructPlan::If(node) => node.header,
            StructPlan::Ternary(plan) => plan.header,
        }
    }
}

fn plan_consumed(plan: &StructPlan) -> HashSet<usize> {
    match plan {
        StructPlan::If(node) => node.consumed.clone(),
        StructPlan::Ternary(plan) => {
            let mut set = HashSet::new();
            set.insert(plan.header);
            set.insert(plan.then_block);
            set.insert(plan.else_block);
            set
        }
    }
}

fn conditional_branch(
    cfg: &Cfg,
    labels: &HashMap<String, usize>,
    idx: usize,
) -> Option<(String, usize, usize)> {
    let block = cfg.blocks.get(idx)?;
    let IrStmt::Branch {
        cond: Some(cond),
        target,
    } = block.stmts.last()?
    else {
        return None;
    };
    let tidx = *labels.get(target)?;
    if tidx >= cfg.blocks.len() {
        return None;
    }
    let succs = cfg.succs.get(idx)?;
    if succs.len() != 2 || !succs.contains(&tidx) {
        return None;
    }
    let fidx = *succs.iter().find(|&&s| s != tidx)?;
    if tidx == fidx || tidx <= idx || fidx <= idx {
        return None;
    }
    Some((cond.clone(), tidx, fidx))
}

fn block_branch_only(cfg: &Cfg, idx: usize) -> bool {
    let Some(block) = cfg.blocks.get(idx) else {
        return false;
    };
    let Some((last, body)) = block.stmts.split_last() else {
        return false;
    };
    matches!(last, IrStmt::Branch { cond: Some(_), .. })
        && body
            .iter()
            .all(|s| matches!(s, IrStmt::Label(_) | IrStmt::Nop))
}

fn block_header_has_body(block: &CfgBlock) -> bool {
    let end = block.stmts.len().saturating_sub(1);
    block.stmts[..end]
        .iter()
        .any(|s| !matches!(s, IrStmt::Label(_) | IrStmt::Nop))
}

fn expr_is_simple(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty()
        || t.contains(';')
        || t.contains('{')
        || t.contains('}')
        || t.contains(',')
        || t.contains("++")
        || t.contains("--")
    {
        return false;
    }
    let bytes = t.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'"' || c == b'\'' {
            return false;
        }
        if c == b'=' {
            let prev = i.checked_sub(1).map(|j| bytes[j]).unwrap_or(0);
            let next = bytes.get(i + 1).copied().unwrap_or(0);
            if next != b'=' && !matches!(prev, b'=' | b'!' | b'<' | b'>') {
                return false;
            }
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
            {
                i += 1;
            }
            let word = &t[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && word != "sizeof" {
                return false;
            }
            continue;
        }
        i += 1;
    }
    true
}

fn simple_lvalue_text(text: &str) -> bool {
    let t = text.trim();
    let mut chars = t.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | '[' | ']'))
}

fn split_top_level_op(text: &str, op: &str) -> Option<Vec<String>> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        if depth == 0
            && i + op.len() <= bytes.len()
            && text.is_char_boundary(i)
            && text.is_char_boundary(i + op.len())
            && &text[i..i + op.len()] == op
        {
            parts.push(text[start..i].to_string());
            start = i + op.len();
            i = start;
            continue;
        }
        i += 1;
    }
    if parts.is_empty() {
        return None;
    }
    parts.push(text[start..].to_string());
    if parts.iter().any(|p| p.trim().is_empty()) {
        return None;
    }
    Some(parts.into_iter().map(|p| p.trim().to_string()).collect())
}

fn split_comparison(text: &str) -> Option<(String, String, String)> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        if depth != 0 {
            continue;
        }
        let rest = &bytes[i..];
        let (len, flipped) = if rest.starts_with(b"==") {
            (2usize, "!=")
        } else if rest.starts_with(b"!=") {
            (2usize, "==")
        } else if rest.starts_with(b"<=") {
            (2usize, ">")
        } else if rest.starts_with(b">=") {
            (2usize, "<")
        } else if rest.starts_with(b"&&") || rest.starts_with(b"||") {
            return None;
        } else if rest.first() == Some(&b'<') {
            (1usize, ">=")
        } else if rest.first() == Some(&b'>') {
            (1usize, "<=")
        } else {
            continue;
        };
        let lhs = text.get(..i)?.trim();
        let rhs = text.get(i + len..)?.trim();
        if lhs.is_empty() || rhs.is_empty() {
            return None;
        }
        return Some((lhs.to_string(), flipped.to_string(), rhs.to_string()));
    }
    None
}

fn atom_condition(text: &str) -> bool {
    let t = text.trim();
    !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | '[' | ']'))
}

fn negate_condition(cond: &str) -> String {
    let t = strip_outer_parens(cond.trim());
    if t.is_empty() {
        return "!".to_string();
    }
    if let Some(parts) = split_top_level_op(t, "||") {
        let negated: Vec<String> = parts.iter().map(|p| negate_condition(p)).collect();
        return negated.join(" && ");
    }
    if let Some(parts) = split_top_level_op(t, "&&") {
        let negated: Vec<String> = parts.iter().map(|p| negate_condition(p)).collect();
        return negated.join(" || ");
    }
    if let Some(rest) = t.strip_prefix('!') {
        let rest = strip_outer_parens(rest.trim());
        if !rest.is_empty() {
            return rest.to_string();
        }
    }
    if let Some((lhs, op, rhs)) = split_comparison(t) {
        return format!("{lhs} {op} {rhs}");
    }
    if atom_condition(t) {
        format!("!{t}")
    } else {
        format!("!({t})")
    }
}

fn cond_operand(text: &str) -> String {
    let t = text.trim();
    if t.contains("&&") || t.contains("||") || t.contains('?') {
        format!("({t})")
    } else {
        t.to_string()
    }
}

fn combine_cond(lhs: &str, op: &str, rhs: &str) -> String {
    format!("{} {op} {}", cond_operand(lhs), cond_operand(rhs))
}

struct EffectiveBranch {
    cond: String,
    true_succ: usize,
    false_succ: usize,
    extra: Option<usize>,
}

fn effective_conditional_branch(
    cfg: &Cfg,
    labels: &HashMap<String, usize>,
    idx: usize,
) -> Option<EffectiveBranch> {
    let (c1, t1, f1) = conditional_branch(cfg, labels, idx)?;
    if block_branch_only(cfg, idx) && expr_is_simple(&c1) {
        for (b, b_is_true) in [(t1, true), (f1, false)] {
            if b <= idx || b >= cfg.blocks.len() || !block_branch_only(cfg, b) {
                continue;
            }
            let Some(preds) = cfg.preds.get(b) else {
                continue;
            };
            if preds.len() != 1 || preds[0] != idx {
                continue;
            }
            let Some((c2, t2, f2)) = conditional_branch(cfg, labels, b) else {
                continue;
            };
            if !expr_is_simple(&c2) {
                continue;
            }
            let other = if b_is_true { f1 } else { t1 };
            let merged = if b_is_true && f2 == other && t2 != other {
                Some((combine_cond(&c1, "&&", &c2), t2, other))
            } else if b_is_true && t2 == other && f2 != other {
                Some((combine_cond(&c1, "&&", &negate_condition(&c2)), f2, other))
            } else if !b_is_true && t2 == other && f2 != other {
                Some((combine_cond(&c1, "||", &c2), other, f2))
            } else if !b_is_true && f2 == other && t2 != other {
                Some((combine_cond(&c1, "||", &negate_condition(&c2)), other, t2))
            } else {
                None
            };
            if let Some((cond, true_succ, false_succ)) = merged {
                return Some(EffectiveBranch {
                    cond,
                    true_succ,
                    false_succ,
                    extra: Some(b),
                });
            }
        }
    }
    Some(EffectiveBranch {
        cond: c1,
        true_succ: t1,
        false_succ: f1,
        extra: None,
    })
}

fn simple_arm_has_content(cfg: &Cfg, block_idx: usize) -> bool {
    let Some(block) = cfg.blocks.get(block_idx) else {
        return false;
    };
    let last = block.stmts.len().saturating_sub(1);
    block.stmts.iter().enumerate().any(|(i, stmt)| {
        if matches!(stmt, IrStmt::Label(_) | IrStmt::Nop) {
            return false;
        }
        !(i == last && matches!(stmt, IrStmt::Branch { cond: None, .. }))
    })
}

fn unsupported_raw_control(block: &CfgBlock) -> bool {
    block.stmts.iter().any(|stmt| match stmt {
        IrStmt::Switch { .. } => true,
        IrStmt::Raw(s) => {
            let t = s.trim();
            let word: String = t
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            matches!(
                word.as_str(),
                "if" | "goto"
                    | "switch"
                    | "case"
                    | "default"
                    | "while"
                    | "for"
                    | "do"
                    | "else"
                    | "break"
                    | "continue"
                    | "return"
            ) || t.ends_with(':')
        }
        _ => false,
    })
}

fn common_join(a: &SuccExit, b: &SuccExit) -> Option<Option<usize>> {
    match (a, b) {
        (SuccExit::Join(x), SuccExit::Join(y)) if x == y => Some(Some(*x)),
        (SuccExit::Join(x), SuccExit::Return) | (SuccExit::Return, SuccExit::Join(x)) => {
            Some(Some(*x))
        }
        (SuccExit::Return, SuccExit::Return) => Some(None),
        _ => None,
    }
}

fn analyze_succ(
    cfg: &Cfg,
    labels: &HashMap<String, usize>,
    block_idx: usize,
    header: usize,
    ancestors: &mut Vec<usize>,
    depth: usize,
) -> Option<SuccPlan> {
    if depth > 32 || block_idx >= cfg.blocks.len() || block_idx == header {
        return None;
    }
    let block = cfg.blocks.get(block_idx)?;
    if unsupported_raw_control(block) {
        return None;
    }
    match block.stmts.last()? {
        IrStmt::Branch { cond: Some(_), .. } => {
            let node = plan_if_header(cfg, labels, block_idx, ancestors, depth)?;
            Some(SuccPlan::Nested(Box::new(node)))
        }
        IrStmt::Branch { cond: None, target } => {
            let join = *labels.get(target)?;
            if join >= cfg.blocks.len() || join <= block_idx {
                return None;
            }
            Some(SuccPlan::Simple(SimpleArm {
                block: block_idx,
                exit: SuccExit::Join(join),
            }))
        }
        IrStmt::Return(_) => Some(SuccPlan::Simple(SimpleArm {
            block: block_idx,
            exit: SuccExit::Return,
        })),
        IrStmt::Switch { .. } => None,
        _ => {
            let next = block_idx + 1;
            if next >= cfg.blocks.len() {
                return None;
            }
            let succs = cfg.succs.get(block_idx)?;
            if succs.len() != 1 || succs[0] != next {
                return None;
            }
            Some(SuccPlan::Simple(SimpleArm {
                block: block_idx,
                exit: SuccExit::Join(next),
            }))
        }
    }
}

fn single_arm_node(
    header: usize,
    cond: String,
    arm_block: usize,
    extra: Option<usize>,
    join: usize,
    header_has_body: bool,
    eq_dispatch: bool,
) -> IfNode {
    let mut consumed = HashSet::new();
    consumed.insert(header);
    if let Some(extra) = extra {
        consumed.insert(extra);
    }
    consumed.insert(arm_block);
    IfNode {
        header,
        cond,
        then_block: arm_block,
        else_arm: None,
        join: Some(join),
        consumed,
        header_has_body,
        eq_dispatch,
    }
}

fn plan_if_header(
    cfg: &Cfg,
    labels: &HashMap<String, usize>,
    header: usize,
    ancestors: &mut Vec<usize>,
    depth: usize,
) -> Option<IfNode> {
    if depth > 32 || ancestors.contains(&header) {
        return None;
    }
    let block = cfg.blocks.get(header)?;
    if !matches!(
        block.stmts.last(),
        Some(IrStmt::Branch { cond: Some(_), .. })
    ) || unsupported_raw_control(block)
    {
        return None;
    }
    let eff = effective_conditional_branch(cfg, labels, header)?;
    if eff.true_succ >= cfg.blocks.len() || eff.false_succ >= cfg.blocks.len() {
        return None;
    }
    let eq_dispatch = parse_eq_const(&eff.cond).is_some() || parse_neq_const(&eff.cond).is_some();
    let header_has_body = block_header_has_body(block);
    ancestors.push(header);
    let t_plan = analyze_succ(cfg, labels, eff.true_succ, header, ancestors, depth + 1);
    let f_plan = analyze_succ(cfg, labels, eff.false_succ, header, ancestors, depth + 1);
    ancestors.pop();

    if let Some(SuccPlan::Simple(farm)) = &f_plan {
        if farm.exit == SuccExit::Join(eff.true_succ) && simple_arm_has_content(cfg, farm.block) {
            return Some(single_arm_node(
                header,
                negate_condition(&eff.cond),
                farm.block,
                eff.extra,
                eff.true_succ,
                header_has_body,
                eq_dispatch,
            ));
        }
    }
    if let Some(SuccPlan::Simple(tarm)) = &t_plan {
        if tarm.exit == SuccExit::Join(eff.false_succ) && simple_arm_has_content(cfg, tarm.block) {
            return Some(single_arm_node(
                header,
                eff.cond.clone(),
                tarm.block,
                eff.extra,
                eff.false_succ,
                header_has_body,
                eq_dispatch,
            ));
        }
    }
    let t_plan = t_plan?;
    let f_plan = f_plan?;
    let t_exit = t_plan.exit();
    let f_exit = f_plan.exit();
    let join = common_join(&t_exit, &f_exit)?;
    let mut consumed = HashSet::new();
    consumed.insert(header);
    if let Some(extra) = eff.extra {
        consumed.insert(extra);
    }
    t_plan.consumed_into(&mut consumed);
    f_plan.consumed_into(&mut consumed);
    match (&t_plan, &f_plan) {
        (SuccPlan::Nested(tn), SuccPlan::Simple(farm)) => {
            if !simple_arm_has_content(cfg, farm.block) || tn.header_has_body {
                return None;
            }
            if eq_dispatch && tn.eq_dispatch {
                return None;
            }
            Some(IfNode {
                header,
                cond: negate_condition(&eff.cond),
                then_block: farm.block,
                else_arm: Some(ElseArm::If(tn.clone())),
                join,
                consumed,
                header_has_body,
                eq_dispatch,
            })
        }
        (SuccPlan::Simple(tarm), SuccPlan::Nested(fn_)) => {
            if !simple_arm_has_content(cfg, tarm.block) || fn_.header_has_body {
                return None;
            }
            if eq_dispatch && fn_.eq_dispatch {
                return None;
            }
            Some(IfNode {
                header,
                cond: eff.cond.clone(),
                then_block: tarm.block,
                else_arm: Some(ElseArm::If(fn_.clone())),
                join,
                consumed,
                header_has_body,
                eq_dispatch,
            })
        }
        (SuccPlan::Simple(tarm), SuccPlan::Simple(farm)) => {
            if !simple_arm_has_content(cfg, tarm.block) || !simple_arm_has_content(cfg, farm.block)
            {
                return None;
            }
            Some(IfNode {
                header,
                cond: eff.cond.clone(),
                then_block: tarm.block,
                else_arm: Some(ElseArm::Body(farm.block)),
                join,
                consumed,
                header_has_body,
                eq_dispatch,
            })
        }
        _ => None,
    }
}

fn validate_if_node_top(cfg: &Cfg, node: &IfNode) -> bool {
    let consumed = &node.consumed;
    if consumed.is_empty() || !consumed.contains(&node.header) {
        return false;
    }
    let Some(&min) = consumed.iter().min() else {
        return false;
    };
    let Some(&max) = consumed.iter().max() else {
        return false;
    };
    if min != node.header {
        return false;
    }
    for idx in node.header..=max {
        if !consumed.contains(&idx) {
            return false;
        }
    }
    match node.join {
        Some(join) => {
            if join != max + 1 || join >= cfg.blocks.len() {
                return false;
            }
        }
        None => {
            if max + 1 != cfg.blocks.len() {
                return false;
            }
        }
    }
    for &b in consumed {
        let Some(block) = cfg.blocks.get(b) else {
            return false;
        };
        if unsupported_raw_control(block) {
            return false;
        }
        if b != node.header {
            let Some(preds) = cfg.preds.get(b) else {
                return false;
            };
            if preds.iter().any(|p| !consumed.contains(p)) {
                return false;
            }
        }
        let Some(succs) = cfg.succs.get(b) else {
            return false;
        };
        for &s in succs {
            if consumed.contains(&s) {
                continue;
            }
            if node.join == Some(s) {
                continue;
            }
            return false;
        }
    }
    true
}

fn ternary_assign_arm(
    cfg: &Cfg,
    labels: &HashMap<String, usize>,
    block_idx: usize,
) -> Option<(IrValue, IrValue, usize)> {
    let block = cfg.blocks.get(block_idx)?;
    let meaningful: Vec<&IrStmt> = block
        .stmts
        .iter()
        .filter(|s| !matches!(s, IrStmt::Label(_) | IrStmt::Nop))
        .collect();
    match meaningful.as_slice() {
        [IrStmt::Assign { dst, src }] => {
            let next = block_idx + 1;
            if next >= cfg.blocks.len() {
                return None;
            }
            let succs = cfg.succs.get(block_idx)?;
            if succs.len() != 1 || succs[0] != next {
                return None;
            }
            Some((dst.clone(), src.clone(), next))
        }
        [
            IrStmt::Assign { dst, src },
            IrStmt::Branch { cond: None, target },
        ] => {
            let join = *labels.get(target)?;
            if join >= cfg.blocks.len() || join <= block_idx {
                return None;
            }
            Some((dst.clone(), src.clone(), join))
        }
        _ => None,
    }
}

fn ternary_return_arm(cfg: &Cfg, block_idx: usize) -> Option<IrValue> {
    let block = cfg.blocks.get(block_idx)?;
    let meaningful: Vec<&IrStmt> = block
        .stmts
        .iter()
        .filter(|s| !matches!(s, IrStmt::Label(_) | IrStmt::Nop))
        .collect();
    match meaningful.as_slice() {
        [IrStmt::Return(Some(v))] => Some(v.clone()),
        _ => None,
    }
}

fn plan_ternary_at(
    cfg: &Cfg,
    labels: &HashMap<String, usize>,
    header: usize,
) -> Option<TernaryPlan> {
    let block = cfg.blocks.get(header)?;
    if !block_branch_only(cfg, header) || unsupported_raw_control(block) {
        return None;
    }
    let (cond, t, f) = conditional_branch(cfg, labels, header)?;
    if !expr_is_simple(&cond) {
        return None;
    }
    for arm in [t, f] {
        let preds = cfg.preds.get(arm)?;
        if preds.len() != 1 || preds[0] != header {
            return None;
        }
    }
    if let (Some((tdst, tsrc, tj)), Some((fdst, fsrc, fj))) = (
        ternary_assign_arm(cfg, labels, t),
        ternary_assign_arm(cfg, labels, f),
    ) {
        let dst_text = tdst.text();
        if tdst == fdst
            && tj == fj
            && simple_lvalue_text(&dst_text)
            && expr_is_simple(&tsrc.text())
            && expr_is_simple(&fsrc.text())
        {
            return Some(TernaryPlan {
                header,
                then_block: t,
                else_block: f,
                join: Some(tj),
                cond,
                kind: TernaryKind::Assign {
                    dst: tdst,
                    then: tsrc,
                    els: fsrc,
                },
            });
        }
    }
    if let (Some(tv), Some(fv)) = (ternary_return_arm(cfg, t), ternary_return_arm(cfg, f)) {
        if expr_is_simple(&tv.text()) && expr_is_simple(&fv.text()) {
            return Some(TernaryPlan {
                header,
                then_block: t,
                else_block: f,
                join: None,
                cond,
                kind: TernaryKind::Return { then: tv, els: fv },
            });
        }
    }
    None
}

fn validate_ternary(cfg: &Cfg, plan: &TernaryPlan) -> bool {
    let mut consumed = HashSet::new();
    consumed.insert(plan.header);
    consumed.insert(plan.then_block);
    consumed.insert(plan.else_block);
    if consumed.len() != 3 {
        return false;
    }
    let Some(&min) = consumed.iter().min() else {
        return false;
    };
    let Some(&max) = consumed.iter().max() else {
        return false;
    };
    if min != plan.header {
        return false;
    }
    for idx in plan.header..=max {
        if !consumed.contains(&idx) {
            return false;
        }
    }
    match plan.join {
        Some(join) => {
            if join != max + 1 || join >= cfg.blocks.len() {
                return false;
            }
        }
        None => {
            if max + 1 != cfg.blocks.len() {
                return false;
            }
        }
    }
    if !block_branch_only(cfg, plan.header) {
        return false;
    }
    for arm in [plan.then_block, plan.else_block] {
        let Some(block) = cfg.blocks.get(arm) else {
            return false;
        };
        if unsupported_raw_control(block) {
            return false;
        }
        let Some(preds) = cfg.preds.get(arm) else {
            return false;
        };
        if preds.len() != 1 || preds[0] != plan.header {
            return false;
        }
        let Some(succs) = cfg.succs.get(arm) else {
            return false;
        };
        for &s in succs {
            if plan.join != Some(s) {
                return false;
            }
        }
    }
    true
}

fn plan_if_regions(cfg: &Cfg) -> Option<Vec<StructPlan>> {
    let labels = cfg_label_map(cfg);
    let n = cfg.blocks.len();
    let mut plans = Vec::new();
    let mut covered: HashSet<usize> = HashSet::new();
    let mut i = 0usize;
    while i < n {
        if covered.contains(&i) {
            i += 1;
            continue;
        }
        let mut chosen = None;
        if let Some(plan) = plan_ternary_at(cfg, &labels, i)
            && validate_ternary(cfg, &plan)
        {
            chosen = Some(StructPlan::Ternary(plan));
        }
        if chosen.is_none() {
            let mut ancestors = Vec::new();
            if let Some(node) = plan_if_header(cfg, &labels, i, &mut ancestors, 0)
                && validate_if_node_top(cfg, &node)
            {
                chosen = Some(StructPlan::If(node));
            }
        }
        if let Some(plan) = chosen {
            let consumed = plan_consumed(&plan);
            let max = *consumed.iter().max()?;
            for b in consumed {
                covered.insert(b);
            }
            plans.push(plan);
            i = max + 1;
        } else {
            i += 1;
        }
    }
    if plans.is_empty() { None } else { Some(plans) }
}

fn push_referenced_block_labels(
    out: &mut Vec<PseudoLine>,
    cfg: &Cfg,
    idx: usize,
    referenced: &HashSet<String>,
    indent: u8,
) -> bool {
    let Some(block) = cfg.blocks.get(idx) else {
        return false;
    };
    let mut any = false;
    let mut seen: HashSet<String> = HashSet::new();
    if !block.label.is_empty()
        && referenced.contains(&block.label)
        && seen.insert(block.label.clone())
    {
        out.push(PseudoLine::new(
            indent,
            format!("{}:", block.label),
            block.addr,
        ));
        any = true;
    }
    for stmt in &block.stmts {
        if let IrStmt::Label(name) = stmt
            && referenced.contains(name)
            && seen.insert(name.clone())
        {
            out.push(PseudoLine::new(indent, format!("{name}:"), block.addr));
            any = true;
        }
    }
    any
}

fn push_structured_block(
    out: &mut Vec<PseudoLine>,
    cfg: &Cfg,
    idx: usize,
    indent: u8,
    referenced: &HashSet<String>,
) -> bool {
    let Some(block) = cfg.blocks.get(idx) else {
        return false;
    };
    let mut any = push_referenced_block_labels(out, cfg, idx, referenced, indent);
    for stmt in &block.stmts {
        if matches!(stmt, IrStmt::Label(_)) {
            continue;
        }
        if let Some(line) = render_stmt(stmt, indent, block.addr) {
            out.push(line);
            any = true;
        }
    }
    any
}

fn render_plan_header_body(out: &mut Vec<PseudoLine>, block: &CfgBlock, indent: u8) {
    let end = block.stmts.len().saturating_sub(1);
    for stmt in &block.stmts[..end] {
        if matches!(stmt, IrStmt::Label(_) | IrStmt::Nop) {
            continue;
        }
        if let Some(line) = render_stmt(stmt, indent, block.addr) {
            out.push(line);
        }
    }
}

fn render_simple_arm(out: &mut Vec<PseudoLine>, cfg: &Cfg, block_idx: usize, indent: u8) {
    let Some(block) = cfg.blocks.get(block_idx) else {
        return;
    };
    let last = block.stmts.len().saturating_sub(1);
    for (i, stmt) in block.stmts.iter().enumerate() {
        if matches!(stmt, IrStmt::Label(_) | IrStmt::Nop) {
            continue;
        }
        if i == last && matches!(stmt, IrStmt::Branch { cond: None, .. }) {
            continue;
        }
        if let Some(line) = render_stmt(stmt, indent, block.addr) {
            out.push(line);
        }
    }
}

fn render_if_node(out: &mut Vec<PseudoLine>, cfg: &Cfg, node: &IfNode, indent: u8, first: bool) {
    let addr = cfg.blocks.get(node.header).and_then(|b| b.addr);
    let keyword = if first { "if" } else { "} else if" };
    out.push(PseudoLine::new(
        indent,
        format!("{keyword} ({}) {{", node.cond),
        addr,
    ));
    render_simple_arm(out, cfg, node.then_block, indent.saturating_add(1));
    match &node.else_arm {
        None => out.push(PseudoLine::new(indent, "}", addr)),
        Some(ElseArm::Body(block_idx)) => {
            let else_addr = cfg.blocks.get(*block_idx).and_then(|b| b.addr);
            out.push(PseudoLine::new(indent, "} else {", else_addr));
            render_simple_arm(out, cfg, *block_idx, indent.saturating_add(1));
            out.push(PseudoLine::new(indent, "}", addr));
        }
        Some(ElseArm::If(inner)) => render_if_node(out, cfg, inner, indent, false),
    }
}

fn render_ternary_stmt(plan: &TernaryPlan, indent: u8, addr: Option<u64>) -> PseudoLine {
    let cond = plan.cond.trim();
    let text = match &plan.kind {
        TernaryKind::Assign { dst, then, els } => format!(
            "{} = {} ? {} : {};",
            dst.text(),
            cond,
            then.text(),
            els.text()
        ),
        TernaryKind::Return { then, els } => {
            format!("return {} ? {} : {};", cond, then.text(), els.text())
        }
    };
    PseudoLine::new(indent, text, addr)
}

fn render_cfg_if(f: &IrFunction, cfg: &Cfg, plans: &[StructPlan]) -> Vec<PseudoLine> {
    let mut consumed: HashSet<usize> = HashSet::new();
    let mut by_header: HashMap<usize, &StructPlan> = HashMap::new();
    for plan in plans {
        by_header.insert(plan.header(), plan);
        consumed.extend(plan_consumed(plan));
    }
    let mut referenced: HashSet<String> = HashSet::new();
    for (idx, block) in cfg.blocks.iter().enumerate() {
        if consumed.contains(&idx) {
            continue;
        }
        for stmt in &block.stmts {
            match stmt {
                IrStmt::Branch { target, .. } => {
                    referenced.insert(target.clone());
                }
                IrStmt::Raw(s) => {
                    if let Some(t) = raw_goto_target(s) {
                        referenced.insert(t);
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    out.push(PseudoLine::new(
        0,
        format!("int {}()", f.name),
        Some(f.addr),
    ));
    out.push(PseudoLine::new(0, "{".to_string(), Some(f.addr)));
    let mut any = false;
    for (idx, block) in cfg.blocks.iter().enumerate() {
        if let Some(plan) = by_header.get(&idx) {
            any |= push_referenced_block_labels(&mut out, cfg, idx, &referenced, 1);
            match plan {
                StructPlan::If(node) => {
                    render_plan_header_body(&mut out, block, 1);
                    render_if_node(&mut out, cfg, node, 1, true);
                }
                StructPlan::Ternary(plan) => {
                    out.push(render_ternary_stmt(plan, 1, block.addr));
                }
            }
            any = true;
            continue;
        }
        if consumed.contains(&idx) {
            continue;
        }
        any |= push_structured_block(&mut out, cfg, idx, 1, &referenced);
    }
    if !any {
        out.push(PseudoLine::new(1, "/* empty */".to_string(), Some(f.addr)));
    }
    out.push(PseudoLine::new(0, "}".to_string(), None));
    out
}

/// Exact raw control lines from the generic text lifter re-read as IR
/// statements, so CFG analysis sees the branches its text printed.
pub(crate) fn normalized_for_cfg(f: &IrFunction) -> IrFunction {
    IrFunction {
        name: f.name.clone(),
        addr: f.addr,
        blocks: f
            .blocks
            .iter()
            .map(|b| IrBlock {
                name: b.name.clone(),
                addr: b.addr,
                stmts: b.stmts.iter().map(normalize_raw_stmt).collect(),
            })
            .collect(),
    }
}

pub(crate) fn normalize_raw_stmt(stmt: &IrStmt) -> IrStmt {
    if let IrStmt::Raw(s) = stmt {
        if let Some(parsed) = parse_raw_control(s) {
            return parsed;
        }
    }
    stmt.clone()
}

fn parse_raw_control(s: &str) -> Option<IrStmt> {
    let t = s.trim();
    if t == "return;" {
        return Some(IrStmt::Return(None));
    }
    if let Some(rest) = t.strip_prefix("return ") {
        let value = rest.trim().trim_end_matches(';').trim();
        return Some(IrStmt::Return(if value.is_empty() {
            None
        } else {
            Some(IrValue::Expr(value.to_string()))
        }));
    }
    if let Some(label) = t.strip_suffix(':') {
        if !label.is_empty()
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '$' | '-'))
        {
            return Some(IrStmt::Label(label.to_string()));
        }
    }
    if let Some(rest) = t.strip_prefix("goto ") {
        let target = rest.trim().trim_end_matches(';').trim();
        if !target.is_empty() && !target.chars().any(|c| c.is_whitespace()) {
            return Some(IrStmt::Branch {
                cond: None,
                target: target.to_string(),
            });
        }
    }
    if let Some(rest) = t.strip_prefix("if (") {
        let rest = rest.trim_end_matches(';');
        if let Some(pos) = rest.rfind(") goto ") {
            let cond = &rest[..pos];
            let target = rest[pos + 7..].trim();
            if !cond.trim().is_empty()
                && !target.is_empty()
                && !target.chars().any(|c| c.is_whitespace())
            {
                return Some(IrStmt::Branch {
                    cond: Some(cond.to_string()),
                    target: target.to_string(),
                });
            }
        }
    }
    None
}

fn render_stmt(stmt: &IrStmt, indent: u8, addr: Option<u64>) -> Option<PseudoLine> {
    let text = match stmt {
        IrStmt::Label(l) => {
            return Some(PseudoLine::new(
                indent.saturating_sub(1).max(1),
                format!("{l}:"),
                addr,
            ));
        }
        IrStmt::Assign { dst, src } => format!("{} = {};", dst.text(), src.text()),
        IrStmt::Store { dst, src } => format!("{} = {};", dst.text(), src.text()),
        IrStmt::Phi { dst, args } => {
            let args = args.iter().map(|a| a.text()).collect::<Vec<_>>().join(", ");
            format!("{} = phi({});", dst.text(), args)
        }
        IrStmt::Call { target, args, ret } => {
            let args = args.iter().map(|a| a.text()).collect::<Vec<_>>().join(", ");
            let call = format!("{}({})", target.text(), args);
            match ret {
                Some(r) => format!("{} = {call};", r.text()),
                None => format!("{call};"),
            }
        }
        IrStmt::Branch {
            cond: Some(c),
            target,
        } => format!("if ({c}) goto {target};"),
        IrStmt::Branch { cond: None, target } => format!("goto {target};"),
        IrStmt::Switch { scrutinee, .. } => {
            format!("switch ({scrutinee}) {{ /* jump table */ }}")
        }
        IrStmt::Return(Some(v)) => format!("return {};", v.text()),
        IrStmt::Return(None) => "return;".to_string(),
        IrStmt::Nop => return None,
        IrStmt::Raw(s) => s.clone(),
    };
    Some(PseudoLine::new(indent, text, addr))
}
