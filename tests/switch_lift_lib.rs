//! Lifting a hand-encoded x86 compare chain through `lift_ir` and
//! rendering it with `IrFunction::render_pseudo`.
//!
//! Layout (offsets from `BASE`; each rel8 is measured from the end
//! of its jump instruction, next_ip = offset + 2):
//!
//! ```text
//!  0  mov eax, ecx        89 C8
//!  2  cmp eax, 1          83 F8 01
//!  5  je  case1           74 0C             ; 19 - 7  = 12
//!  7  cmp eax, 2          83 F8 02
//! 10  je  case2           74 0E             ; 26 - 12 = 14
//! 12  mov eax, 3          B8 03 00 00 00    (default)
//! 17  jmp exit            EB 0C             ; 31 - 19 = 12
//! 19  case1: mov eax, 10  B8 0A 00 00 00
//! 24  jmp exit            EB 05             ; 31 - 26 = 5
//! 26  case2: mov eax, 20  B8 14 00 00 00
//! 31  exit: ret           C3
//! ```
//!
//! `plan_switch` in `ir.rs` only sees the `Branch` statements that
//! survive `lift_ir` plus `normalized_for_cfg`. Tracing
//! `pattern::lift_range`: `mov eax, ecx` leaves rax holding `a4`
//! (rcx is the fourth argument register), and the first `je` is
//! lifted as a structured `if (a4 != 1) { ... }` because
//! instructions 3..7 jump nowhere inside that range. That consumes
//! the `LABEL_1` reference, and `lift_ir` drops the brace lines,
//! leaving a `Raw` line from which no `Branch` is recovered. Only
//! the second compare survives as `if (a4 == 2) goto LABEL_2;` --
//! a one-case chain that `plan_switch_at` rejects
//! (`cases.len() < 2`) -- so `render_pseudo` is expected to fall
//! back to the linear `goto` form. The test accepts either outcome
//! and notes which one rendered.

use decompilation_craft::{
    decompilers::pattern::lift_ir, ir::IrFunction, isa::x86_64::linear_sweep,
};

const BASE: u64 = 0x1000;
const SWITCH_BYTES: [u8; 32] = [
    0x89, 0xC8, // 0:  mov eax, ecx
    0x83, 0xF8, 0x01, // 2:  cmp eax, 1
    0x74, 0x0C, // 5:  je case1 (+12 from offset 7, landing at 19)
    0x83, 0xF8, 0x02, // 7:  cmp eax, 2
    0x74, 0x0E, // 10: je case2 (+14 from offset 12, landing at 26)
    0xB8, 0x03, 0x00, 0x00, 0x00, // 12: mov eax, 3 (default)
    0xEB, 0x0C, // 17: jmp exit (+12 from offset 19, landing at 31)
    0xB8, 0x0A, 0x00, 0x00, 0x00, // 19: case1: mov eax, 10
    0xEB, 0x05, // 24: jmp exit (+5 from offset 26, landing at 31)
    0xB8, 0x14, 0x00, 0x00, 0x00, // 26: case2: mov eax, 20
    0xC3, // 31: exit: ret
];

#[test]
fn x86_cmp_chain_lifts_to_switch_or_goto() {
    let ins = linear_sweep(&SWITCH_BYTES, BASE);
    assert_eq!(ins.len(), 11, "decoded instructions: {ins:?}");
    assert_eq!(ins[2].target, Some(BASE + 19), "je case1: {ins:?}");
    assert_eq!(ins[4].target, Some(BASE + 26), "je case2: {ins:?}");
    assert_eq!(
        ins[6].target,
        Some(BASE + 31),
        "jmp exit (default): {ins:?}"
    );
    assert_eq!(ins[8].target, Some(BASE + 31), "jmp exit (case1): {ins:?}");
    assert_eq!(ins[7].addr, BASE + 19, "case1 block: {ins:?}");
    assert_eq!(ins[9].addr, BASE + 26, "case2 block: {ins:?}");
    assert_eq!(ins[10].addr, BASE + 31, "exit block: {ins:?}");

    let ir: IrFunction = lift_ir("cmp_chain", &ins, "x86_64", &|_| None, &|_| None);
    let text = ir
        .render_pseudo()
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");

    if text.contains("switch") && text.contains("case 1") {
        eprintln!("note: lift_ir output renders as a switch:\n{text}");
        assert!(text.contains("case 1"), "{text}");
        assert!(text.contains("case 2"), "{text}");
        assert!(text.contains("default:"), "{text}");
    } else {
        eprintln!("note: lift_ir output renders as goto, not switch:\n{text}");
        assert!(text.contains("goto "), "{text}");
        assert!(text.contains("goto LABEL_"), "{text}");
    }
}
