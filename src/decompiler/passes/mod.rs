//! Small RetDec/Boomerang-style optimization passes over the shared IR.
//!
//! The passes are deliberately conservative and block-local. No facts are
//! propagated across basic-block boundaries, and no statement shape outside
//! the ones named below is rewritten.
//!
//! Register this module with `pub mod passes;` in `decompilers/mod.rs`.

mod algebra;
mod const_fold;
mod copy_prop;
mod dead_elim;
mod expr_prop;
mod uses;

pub use algebra::simplify_algebra;
pub use const_fold::const_fold;
pub use copy_prop::copy_prop;
pub use dead_elim::{dead_assign_elim, liveness_dce};
pub use expr_prop::expr_prop;
pub use uses::{collect_stmt_uses_pub, collect_value_uses_pub};

use crate::ir::IrFunction;

/// Fingerprint the whole function for fixpoint comparison.
///
/// `IrFunction`/`IrStmt` have no `PartialEq`, so hash the `Debug` text
/// together with the statement count and debug length.
fn ir_fingerprint(ir: &IrFunction) -> u64 {
    use std::hash::{Hash, Hasher};

    let stmt_count: usize = ir.blocks.iter().map(|block| block.stmts.len()).sum();
    let debug = format!("{:?}", ir);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    stmt_count.hash(&mut hasher);
    debug.len().hash(&mut hasher);
    debug.hash(&mut hasher);
    hasher.finish()
}

/// Run `const_fold` + `copy_prop` + `expr_prop` + `simplify_algebra` +
/// `dead_assign_elim` + `liveness_dce` until the IR stops changing.
///
/// Returns the number of iterations run, including the final confirming
/// pass that makes no change, or `max_iters` if it never stabilizes
/// (`0`, without running any pass, when `max_iters == 0`).
pub fn run_to_fixpoint(ir: &mut IrFunction, max_iters: usize) -> usize {
    if max_iters == 0 {
        return 0;
    }
    let mut prev = ir_fingerprint(ir);
    for iter in 1..=max_iters {
        const_fold(ir);
        copy_prop(ir);
        expr_prop(ir);
        simplify_algebra(ir);
        dead_assign_elim(ir);
        liveness_dce(ir);
        let cur = ir_fingerprint(ir);
        if cur == prev {
            return iter;
        }
        prev = cur;
    }
    max_iters
}

/// The default pipeline: fold constants, propagate copies, propagate
/// simple expressions, simplify algebra, then sweep newly dead
/// assignments, repeated to a fixpoint. Skipped entirely when the
/// `simplify_passes` decompiler option is off.
pub fn run_default_passes(ir: &mut IrFunction) {
    if !super::options::current().simplify_passes {
        return;
    }
    run_to_fixpoint(ir, 10);
}
