//! Canonical-C loop structuring over pattern-lifter output.
//!
//! Each byte pattern is hand-assembled x86-64 (counter in `ebx`, which
//! the lifter materialises as `v1`; argument registers stay deferred
//! symbolic expressions and would leave empty bodies), lifted with the
//! pattern lifter - the same lines `canonical_lines` feeds to
//! `structure_loops` - then folded. Forward jumps that must stay
//! `goto LABEL_E` are padded with 50 dead `nop`s after an unconditional
//! jump (the trick used in `decompilers_unit_lib`): the lifter only
//! structures forward jumps over at most 48 instructions into `if`s.
//! Label numbers are not asserted (allocated by first target seen);
//! the folded forms are.

use decompilation_craft::decompilers::pattern::lift;
use decompilation_craft::decompilers::structure_loops;
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::PseudoLine;

fn lift_bytes(bytes: &[u8]) -> Vec<PseudoLine> {
    let ins = linear_sweep(bytes, 0x401100);
    lift("loop_test", &ins, "x86_64", &|_| None, &|_| None)
}

fn folded_text(bytes: &[u8]) -> String {
    structure_loops(lift_bytes(bytes))
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

/// `xor ebx,ebx; top: add ebx,STEP; cmp ebx,N; jcc top; ret`.
fn bottom_loop(step: u8, cmp_imm: u8, jcc: u8) -> Vec<u8> {
    vec![
        0x31, 0xDB, // xor ebx, ebx
        0x83, 0xC3, step, // top: add ebx, step
        0x83, 0xFB, cmp_imm, // cmp ebx, cmp_imm
        jcc, 0xF8, // jcc top (-8 from next insn at offset 10)
        0xC3, // ret
    ]
}

#[test]
fn loop_bottom_tested_becomes_do_while() {
    let text = folded_text(&bottom_loop(1, 10, 0x7C)); // jl
    assert!(text.contains("v1 = 0;"), "{text}");
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("v1 += 1;"), "{text}");
    assert!(text.contains("} while (v1 < 10);"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
    assert!(!text.contains("LABEL_"), "{text}");
}

#[test]
fn loop_bottom_step_two_becomes_do_while() {
    let text = folded_text(&bottom_loop(2, 10, 0x7C));
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("v1 += 2;"), "{text}");
    assert!(text.contains("} while (v1 < 10);"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_bottom_not_equal_becomes_do_while() {
    let text = folded_text(&bottom_loop(1, 10, 0x75)); // jne
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while (v1 != 10);"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_pointer_walk_to_end_becomes_do_while() {
    // mov rbx, rdi; top: add rbx, 1; cmp rbx, rsi; jne top; ret
    let bytes = [
        0x48, 0x89, 0xFB, // mov rbx, rdi
        0x48, 0x83, 0xC3, 0x01, // top: add rbx, 1
        0x48, 0x39, 0xF3, // cmp rbx, rsi
        0x75, 0xF7, // jne top (-9)
        0xC3,
    ];
    let text = folded_text(&bytes);
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("v1 += 1;"), "{text}");
    assert!(text.contains("} while (v1 != a2);"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_top_tested_becomes_while() {
    // cmp ebx,10; jge exit; top: add ebx,1; jmp top; nops; exit: ret
    let mut bytes = vec![
        0x83, 0xFB, 0x0A, // cmp ebx, 10
        0x7D, 0x37, // jge exit (+55 from offset 5 -> 60)
        0x83, 0xC3, 0x01, // top: add ebx, 1
        0xEB, 0xF6, // jmp top (-10 from offset 10)
    ];
    bytes.extend([0x90; 50]);
    bytes.push(0xC3);
    let text = folded_text(&bytes);
    assert!(text.contains("while (v1 < 10) {"), "{text}");
    assert!(text.contains("v1 += 1;"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_guarded_bottom_test_becomes_while() {
    // xor ebx,ebx; cmp ebx,10; jge exit; top: add ebx,1; cmp ebx,10;
    // jl top; nops; exit: ret   (jge is rel32 so padding stays simple)
    let mut bytes = vec![
        0x31, 0xDB, // xor ebx, ebx
        0x83, 0xFB, 0x0A, // cmp ebx, 10
        0x0F, 0x8D, 0x3A, 0x00, 0x00, 0x00, // jge exit (+58 -> 69)
        0x83, 0xC3, 0x01, // top: add ebx, 1
        0x83, 0xFB, 0x0A, // cmp ebx, 10
        0x7C, 0xF8, // jl top (-8)
    ];
    bytes.extend([0x90; 50]);
    bytes.push(0xC3);
    let text = folded_text(&bytes);
    // The preheader guard stays a goto; the loop itself is a `while`.
    assert!(text.contains("goto LABEL"), "{text}");
    assert!(text.contains("while (v1 < 10) {"), "{text}");
    assert!(text.contains("v1 += 1;"), "{text}");
    assert!(!text.contains("do {"), "{text}");
}

#[test]
fn loop_while1_exit_guard_becomes_break() {
    // top: add ebx,1; cmp ebx,10; jge exit; jmp top; nops; exit: ret
    let mut bytes = vec![
        0x83, 0xC3, 0x01, // top: add ebx, 1
        0x83, 0xFB, 0x0A, // cmp ebx, 10
        0x7D, 0x34, // jge exit (+52 from offset 8 -> 60)
        0xEB, 0xF6, // jmp top (-10 from offset 10)
    ];
    bytes.extend([0x90; 50]);
    bytes.push(0xC3);
    let text = folded_text(&bytes);
    assert!(text.contains("while (1) {"), "{text}");
    assert!(text.contains("v1 += 1;"), "{text}");
    assert!(text.contains("if (v1 >= 10) break;"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_while1_break_and_continue() {
    // top: add ebx,1; cmp ebx,10; jge exit; cmp ebx,3; jl top;
    //      jmp top; nops; exit: ret
    let mut bytes = vec![
        0x83, 0xC3, 0x01, // top: add ebx, 1
        0x83, 0xFB, 0x0A, // cmp ebx, 10
        0x7D, 0x39, // jge exit (+57 from offset 8 -> 65)
        0x83, 0xFB, 0x03, // cmp ebx, 3
        0x7C, 0xF3, // jl top (-13 from offset 13)
        0xEB, 0xF1, // jmp top (-15 from offset 15)
    ];
    bytes.extend([0x90; 50]);
    bytes.push(0xC3);
    let text = folded_text(&bytes);
    assert!(text.contains("while (1) {"), "{text}");
    assert!(text.contains("if (v1 >= 10) break;"), "{text}");
    assert!(text.contains("if (v1 < 3) continue;"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_do_while_exit_guard_becomes_break() {
    // top: add ebx,1; cmp ebx,10; jge exit; cmp ebx,100; jl top; nops; exit: ret
    let mut bytes = vec![
        0x83, 0xC3, 0x01, // top: add ebx, 1
        0x83, 0xFB, 0x0A, // cmp ebx, 10
        0x7D, 0x37, // jge exit (+55 from offset 8 -> 63)
        0x83, 0xFB, 0x64, // cmp ebx, 100
        0x7C, 0xF3, // jl top (-13 from offset 13)
    ];
    bytes.extend([0x90; 50]);
    bytes.push(0xC3);
    let text = folded_text(&bytes);
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("if (v1 >= 10) break;"), "{text}");
    assert!(text.contains("} while (v1 < 100);"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
}

#[test]
fn loop_nested_bottom_loops_become_nested_do_whiles() {
    // xor ebx,ebx; outer: xor r12,r12; inner: add r12,1; cmp r12,3;
    // jl inner; add ebx,1; cmp ebx,3; jl outer; ret
    let bytes = [
        0x31, 0xDB, // xor ebx, ebx
        0x4D, 0x31, 0xE4, // outer: xor r12, r12
        0x49, 0x83, 0xC4, 0x01, // inner: add r12, 1
        0x49, 0x83, 0xFC, 0x03, // cmp r12, 3
        0x7C, 0xF6, // jl inner (-10 from offset 15)
        0x83, 0xC3, 0x01, // add ebx, 1
        0x83, 0xFB, 0x03, // cmp ebx, 3
        0x7C, 0xEB, // jl outer (-21 from offset 23)
        0xC3,
    ];
    let text = folded_text(&bytes);
    assert_eq!(text.matches("do {").count(), 2, "{text}");
    assert!(text.contains("} while (v2 < 3);"), "{text}");
    assert!(text.contains("} while (v1 < 3);"), "{text}");
    assert!(!text.contains("goto LABEL"), "{text}");
    assert!(!text.contains("LABEL_"), "{text}");
}

#[test]
fn loop_jump_into_body_stays_goto() {
    // jmp inside; top: add ebx,1; inside: cmp ebx,10; jl top; ret
    let bytes = [
        0xEB, 0x03, // jmp inside (+3 -> offset 5)
        0x83, 0xC3, 0x01, // top: add ebx, 1
        0x83, 0xFB, 0x0A, // inside: cmp ebx, 10
        0x7C, 0xF8, // jl top (-8)
        0xC3,
    ];
    let text = folded_text(&bytes);
    assert!(text.contains("goto LABEL"), "{text}");
    assert!(text.contains("LABEL_"), "{text}");
    assert!(!text.contains("do {"), "{text}");
    assert!(!text.contains("while ("), "{text}");
}

// Synthetic canonical lines for shapes the lifter does not emit here
// (trailing comments, forward entry goto, non-adjacent exit).

fn pl(indent: u8, text: &str) -> PseudoLine {
    PseudoLine::new(indent, text, None)
}

fn synth_text(lines: Vec<PseudoLine>) -> String {
    structure_loops(lines)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn loop_trailing_comment_back_edge_folds() {
    let text = synth_text(vec![
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1; // str: \"x\""),
        pl(1, "return v1;"),
    ]);
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while (v1 < 5);"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
}

#[test]
fn loop_forward_goto_to_header_stays_goto() {
    // Entry jumps straight to the header: not a fallthrough entry.
    let text = synth_text(vec![
        pl(1, "goto LABEL_1;"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
    ]);
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(!text.contains("do {"), "{text}");
    assert!(!text.contains("while ("), "{text}");
}

#[test]
fn loop_nonadjacent_exit_stays_goto_in_while1() {
    // EXIT is not fallthrough-adjacent to the latch (a statement sits
    // between): the exit goto must not become `break`.
    let text = synth_text(vec![
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 >= 10 ) goto LABEL_2;"),
        pl(1, "goto LABEL_1;"),
        pl(1, "v2 = 1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
    ]);
    assert!(text.contains("goto LABEL_2;"), "{text}");
    assert!(!text.contains("break;"), "{text}");
}
