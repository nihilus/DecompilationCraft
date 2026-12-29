//! Control-flow graph over the shared IR (`crate::ir`): basic-block
//! splitting, Cooper et al. dominators, back edges and natural loops.
//!
//! Entry is block 0. `dominators` returns `Some(0)` for the entry
//! block and `None` for blocks unreachable from it. Branch targets
//! naming no block produce no edge, and no function here panics on
//! missing labels or out-of-range indices in a hand-built `Cfg`.

use crate::ir::{IrFunction, IrStmt};
use std::collections::HashMap;

/// One basic block: straight-line IR ending at a `Branch`/`Return`
/// (or at the next label / IR block). A leading `Label` statement is
/// kept as the first statement; `label` names the block.
#[derive(Clone, Debug, Default)]
pub struct CfgBlock {
    pub label: String,
    pub addr: Option<u64>,
    pub stmts: Vec<IrStmt>,
}

#[derive(Clone, Debug, Default)]
pub struct Cfg {
    pub blocks: Vec<CfgBlock>,
    /// `succs[i]`: successors of block `i` (branch target first, then
    /// fallthrough for a conditional branch), deduplicated.
    pub succs: Vec<Vec<usize>>,
    /// `preds[i]`: predecessors of block `i`, in increasing source order.
    pub preds: Vec<Vec<usize>>,
}

/// A natural loop from one back edge `latch -> header`. `body` holds
/// the header, the latch and every block that can reach the latch
/// without passing through the header, in increasing block order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopInfo {
    pub header: usize,
    pub latch: usize,
    pub body: Vec<usize>,
}

fn finish_block(blocks: &mut Vec<CfgBlock>, cur: &mut Option<CfgBlock>) {
    if let Some(block) = cur.take() {
        blocks.push(block);
    }
}

fn ensure_block(cur: &mut Option<CfgBlock>, label: &str, addr: Option<u64>) {
    if cur.is_none() {
        *cur = Some(CfgBlock {
            label: label.to_string(),
            addr,
            stmts: Vec::new(),
        });
    }
}

fn push_unique(out: &mut Vec<usize>, v: usize) {
    if !out.contains(&v) {
        out.push(v);
    }
}

/// Split `ir` into basic blocks and wire up edges.
///
/// A new block starts at each `Label` statement, at each IR block
/// boundary, and after each `Branch`/`Return`. `Call` does not end a
/// block: execution falls through it. A block's label is its IR block
/// name, replaced by a `Label` statement that opens the block; both
/// names resolve as branch targets (on duplicates the first wins).
/// Unnamed blocks are labelled `bb<index>`. A conditional branch
/// edges to its target and to the next block; an unconditional branch
/// edges only to its target; a `Return` edges nowhere; any other
/// block falls through to the next. A target naming no block yields
/// no edge (a conditional branch still falls through).
pub fn build_cfg(ir: &IrFunction) -> Cfg {
    let normalized = crate::ir::normalized_for_cfg(ir);
    let ir = &normalized;
    let mut blocks: Vec<CfgBlock> = Vec::new();
    let mut cur: Option<CfgBlock> = None;
    // IR block name -> index of the block it opens, kept so the name
    // still resolves if a leading `Label` renames that block. The
    // block opened below is pushed next, at `blocks.len()`.
    let mut ir_name_aliases: Vec<(String, usize)> = Vec::new();

    for ir_block in &ir.blocks {
        finish_block(&mut blocks, &mut cur);
        if !ir_block.name.is_empty() {
            ir_name_aliases.push((ir_block.name.clone(), blocks.len()));
        }
        ensure_block(&mut cur, &ir_block.name, ir_block.addr);
        for stmt in &ir_block.stmts {
            match stmt {
                IrStmt::Label(name) => {
                    ensure_block(&mut cur, "", ir_block.addr);
                    // Split before a label unless nothing but labels
                    // (or nothing at all) precedes it in this block:
                    // consecutive labels alias the same block.
                    let split = match &cur {
                        Some(b) if !b.stmts.is_empty() => {
                            !b.stmts.iter().all(|s| matches!(s, IrStmt::Label(_)))
                        }
                        _ => false,
                    };
                    if split {
                        finish_block(&mut blocks, &mut cur);
                        ensure_block(&mut cur, name, ir_block.addr);
                    } else if let Some(b) = cur.as_mut() {
                        if b.stmts.is_empty() || b.label.is_empty() {
                            b.label = name.clone();
                        }
                    }
                    if let Some(b) = cur.as_mut() {
                        b.stmts.push(stmt.clone());
                    }
                }
                // `Phi` is not a terminator: it falls into the arm
                // below and stays at the head of its block.
                _ if stmt.is_terminator() => {
                    ensure_block(&mut cur, "", ir_block.addr);
                    if let Some(b) = cur.as_mut() {
                        b.stmts.push(stmt.clone());
                    }
                    finish_block(&mut blocks, &mut cur);
                }
                _ => {
                    // Call falls through: it does not end a block.
                    ensure_block(&mut cur, "", ir_block.addr);
                    if let Some(b) = cur.as_mut() {
                        b.stmts.push(stmt.clone());
                    }
                }
            }
        }
    }
    finish_block(&mut blocks, &mut cur);

    for (idx, block) in blocks.iter_mut().enumerate() {
        if block.label.is_empty() {
            block.label = format!("bb{idx}");
        }
    }

    let n = blocks.len();
    let mut label_to_idx: HashMap<String, usize> = HashMap::new();
    for (idx, block) in blocks.iter().enumerate() {
        if !block.label.is_empty() {
            label_to_idx.entry(block.label.clone()).or_insert(idx);
        }
        for stmt in &block.stmts {
            if let IrStmt::Label(name) = stmt {
                label_to_idx.entry(name.clone()).or_insert(idx);
            }
        }
    }
    for (name, idx) in &ir_name_aliases {
        if *idx < n {
            label_to_idx.entry(name.clone()).or_insert(*idx);
        }
    }

    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for idx in 0..n {
        let mut out: Vec<usize> = Vec::new();
        match blocks.get(idx).and_then(|b| b.stmts.last()) {
            Some(IrStmt::Return(_)) => {}
            Some(IrStmt::Branch { cond, target }) => {
                if let Some(&tgt) = label_to_idx.get(target) {
                    push_unique(&mut out, tgt);
                }
                if cond.is_some() && idx + 1 < n {
                    push_unique(&mut out, idx + 1);
                }
            }
            Some(IrStmt::Switch { cases, default, .. }) => {
                for (_, target) in cases {
                    if let Some(&tgt) = label_to_idx.get(target) {
                        push_unique(&mut out, tgt);
                    }
                }
                if let Some(target) = default {
                    if let Some(&tgt) = label_to_idx.get(target) {
                        push_unique(&mut out, tgt);
                    }
                }
            }
            _ => {
                if idx + 1 < n {
                    push_unique(&mut out, idx + 1);
                }
            }
        }
        if let Some(slot) = succs.get_mut(idx) {
            *slot = out;
        }
    }

    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (src, outs) in succs.iter().enumerate() {
        for &dst in outs {
            if dst < n {
                if let Some(p) = preds.get_mut(dst) {
                    push_unique(p, src);
                }
            }
        }
    }

    Cfg {
        blocks,
        succs,
        preds,
    }
}

fn successors(cfg: &Cfg, idx: usize) -> &[usize] {
    cfg.succs.get(idx).map(|v| v.as_slice()).unwrap_or(&[])
}

/// Predecessors derived from `succs` (bounds-checked), so the analyses
/// below stay correct even if a hand-built `Cfg.preds` is stale.
fn predecessors(cfg: &Cfg) -> Vec<Vec<usize>> {
    let n = cfg.blocks.len();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (src, outs) in cfg.succs.iter().enumerate() {
        if src >= n {
            break;
        }
        for &dst in outs {
            if dst < n {
                if let Some(p) = preds.get_mut(dst) {
                    push_unique(p, src);
                }
            }
        }
    }
    preds
}

fn intersect(
    mut a: usize,
    mut b: usize,
    rpo_pos: &[Option<usize>],
    idom: &[Option<usize>],
) -> Option<usize> {
    // Each finger move goes to a strictly smaller reverse-postorder
    // number, so this terminates; the bound only guards malformed input.
    for _ in 0..=rpo_pos.len().saturating_add(1) {
        if a == b {
            return Some(a);
        }
        let pa = rpo_pos.get(a).copied().flatten()?;
        let pb = rpo_pos.get(b).copied().flatten()?;
        if pa > pb {
            a = idom.get(a).copied().flatten()?;
        } else if pb > pa {
            b = idom.get(b).copied().flatten()?;
        }
    }
    None
}

/// Immediate dominators by the Cooper et al. iterative algorithm over
/// reverse postorder from block 0. Entry dominates itself (`Some(0)`);
/// unreachable blocks get `None`.
pub fn dominators(cfg: &Cfg) -> Vec<Option<usize>> {
    let n = cfg.blocks.len();
    if n == 0 {
        return Vec::new();
    }

    let mut visited = vec![false; n];
    let mut postorder: Vec<usize> = Vec::new();
    let mut stack: Vec<(usize, bool)> = vec![(0, false)];
    while let Some((node, expanded)) = stack.pop() {
        if node >= n {
            continue;
        }
        if expanded {
            postorder.push(node);
            continue;
        }
        if visited[node] {
            continue;
        }
        visited[node] = true;
        stack.push((node, true));
        for &succ in successors(cfg, node).iter().rev() {
            if succ < n && !visited[succ] {
                stack.push((succ, false));
            }
        }
    }
    postorder.reverse();

    let mut rpo_pos: Vec<Option<usize>> = vec![None; n];
    for (pos, &node) in postorder.iter().enumerate() {
        if let Some(slot) = rpo_pos.get_mut(node) {
            *slot = Some(pos);
        }
    }

    let preds = predecessors(cfg);
    let mut idom: Vec<Option<usize>> = vec![None; n];
    if let Some(slot) = idom.get_mut(0) {
        *slot = Some(0);
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &b in postorder.iter().skip(1) {
            let mut new_idom: Option<usize> = None;
            let b_preds: &[usize] = preds.get(b).map(|v| v.as_slice()).unwrap_or(&[]);
            for &p in b_preds {
                if p >= n || idom.get(p).copied().flatten().is_none() {
                    continue;
                }
                new_idom = Some(match new_idom {
                    None => p,
                    Some(cur) => intersect(cur, p, &rpo_pos, &idom).unwrap_or(cur),
                });
            }
            if let Some(new) = new_idom {
                if idom.get(b).copied().flatten() != Some(new) {
                    if let Some(slot) = idom.get_mut(b) {
                        *slot = Some(new);
                    }
                    changed = true;
                }
            }
        }
    }
    idom
}

/// Whether `dominator` lies on `node`'s idom chain (a node dominates
/// itself). The walk is bounded, so a cyclic malformed `idom` ends.
fn dominates(idom: &[Option<usize>], dominator: usize, node: usize, block_count: usize) -> bool {
    let mut cur = node;
    for _ in 0..=block_count.saturating_add(1) {
        if cur == dominator {
            return true;
        }
        cur = match idom.get(cur).copied().flatten() {
            Some(next) => next,
            None => return false,
        };
    }
    false
}

/// Back edges `(latch, header)`: every edge `u -> v` where `v`
/// dominates `u`, in source-block order.
pub fn back_edges(cfg: &Cfg, idom: &[Option<usize>]) -> Vec<(usize, usize)> {
    let n = cfg.blocks.len();
    let mut edges = Vec::new();
    for u in 0..n {
        for &v in successors(cfg, u) {
            if v < n && dominates(idom, v, u, n) {
                edges.push((u, v));
            }
        }
    }
    edges
}

/// One natural loop per back edge, found by walking predecessors back
/// from the latch until the header stops the walk.
pub fn find_loops(cfg: &Cfg, idom: &[Option<usize>]) -> Vec<LoopInfo> {
    let n = cfg.blocks.len();
    let preds = predecessors(cfg);
    let mut loops = Vec::new();
    for (latch, header) in back_edges(cfg, idom) {
        if latch >= n || header >= n {
            continue;
        }
        let mut in_body = vec![false; n];
        if let Some(slot) = in_body.get_mut(header) {
            *slot = true;
        }
        let mut stack: Vec<usize> = Vec::new();
        if latch != header {
            if let Some(slot) = in_body.get_mut(latch) {
                *slot = true;
            }
            stack.push(latch);
        }
        while let Some(m) = stack.pop() {
            let m_preds: &[usize] = preds.get(m).map(|v| v.as_slice()).unwrap_or(&[]);
            for &p in m_preds {
                if p < n && !in_body[p] {
                    in_body[p] = true;
                    stack.push(p);
                }
            }
        }
        let body: Vec<usize> = (0..n).filter(|&node| in_body[node]).collect();
        loops.push(LoopInfo {
            header,
            latch,
            body,
        });
    }
    loops
}
