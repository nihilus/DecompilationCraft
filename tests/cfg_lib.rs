//! CFG construction over IR lifted from hand-encoded x86 bytes.
//!
//! The loop is `xor ecx,ecx; add ecx,1; cmp ecx,10; jl loop; ret`,
//! encoded by hand below. Decoding goes through the x86-64 sweep, the
//! IR through `pattern::lift_ir`, and the graph through
//! `decompilers::cfg` (`build_cfg` -> `dominators` -> `back_edges`).

use decompilation_craft::decompilers::cfg::{back_edges, build_cfg, dominators};
use decompilation_craft::decompilers::pattern;
use decompilation_craft::isa::x86_64::linear_sweep;

const BASE: u64 = 0x1000;

/// `xor ecx,ecx` / `add ecx,1` / `cmp ecx,10` / `jl loop` / `ret`.
const LOOP_BYTES: [u8; 11] = [
    0x31, 0xC9, // xor ecx, ecx
    0x83, 0xC1, 0x01, // add ecx, 1
    0x83, 0xF9, 0x0A, // cmp ecx, 10
    0x7C, 0xF8, // jl loop (target: add at BASE+2)
    0xC3, // ret
];

#[test]
fn x86_loop_lifts_to_cfg_with_back_edge() {
    let ins = linear_sweep(&LOOP_BYTES, BASE);
    assert_eq!(ins.len(), 5, "decoded instructions: {ins:?}");
    let ir = pattern::lift_ir("loop_test", &ins, "x86_64", &|_| None, &|_| None);
    let cfg = build_cfg(&ir);
    let idom = dominators(&cfg);
    let edges = back_edges(&cfg, &idom);
    assert!(
        cfg.blocks.len() >= 2,
        "expected at least 2 cfg blocks, got {}: cfg={cfg:?} ir={ir:?}",
        cfg.blocks.len()
    );
    assert!(
        !edges.is_empty(),
        "expected a back edge, got none: cfg={cfg:?} idom={idom:?} ir={ir:?}"
    );
}
