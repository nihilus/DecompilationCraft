//! Rendering a lifted x86-64 loop through `IrFunction::render_pseudo`.
//!
//! The loop is `xor ecx,ecx; add ecx,1; cmp ecx,10; jl add; ret`,
//! encoded by hand below: `jl` sits at offset 8, so the next
//! instruction is at offset 10 and `add` at offset 2 gives
//! rel8 = 2 - 10 = -8 (`0xF8`).
//!
//! Structuring in `ir.rs` only plans multi-block loops: this loop
//! lifts to one block that branches to itself (`header == latch`),
//! which `plan_loop` rejects, so rendering falls back to the
//! linear `goto` form rather than `while`/`do {...} while`.

use decompilation_craft::{
    decompilers::pattern::lift_ir, ir::IrFunction, isa::x86_64::linear_sweep,
};

const BASE: u64 = 0x1000;
const LOOP_BYTES: [u8; 11] = [
    0x31, 0xC9, // xor ecx, ecx
    0x83, 0xC1, 0x01, // add ecx, 1
    0x83, 0xF9, 0x0A, // cmp ecx, 10
    0x7C, 0xF8, // jl add (-8 from offset 10, landing at offset 2)
    0xC3, // ret
];

#[test]
fn x86_loop_renders_goto_not_structured_while() {
    let ins = linear_sweep(&LOOP_BYTES, BASE);
    assert_eq!(ins.len(), 5, "decoded instructions: {ins:?}");
    assert_eq!(ins[3].target, Some(BASE + 2), "jl target: {ins:?}");

    let ir: IrFunction = lift_ir("loop_test", &ins, "x86_64", &|_| None, &|_| None);
    let text = ir
        .render_pseudo()
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(text.contains("goto LABEL_1;"), "{text}");
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(!text.contains("while"), "{text}");
}
