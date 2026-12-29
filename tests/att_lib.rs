//! Library-level AT&T conversion tests for x86-64.
//!
//! Goes through `isa::x86_64::{linear_sweep, to_att_ins}` on a hand-encoded
//! `-O0` prologue, so the Intel sweep and the AT&T converter are checked
//! together on the public API rather than via `decode`/`to_att` directly.
//! Expected AT&T forms are what `to_att` in `src/isa/x86_64.rs` actually
//! produces (operand reversal, `%reg`/`$imm` prefixes, size suffix inferred
//! from the widest register operand), not wished-for output.

use decompilation_craft::isa::x86_64::{linear_sweep, to_att_ins};

/// push rbp; mov rbp,rsp; sub rsp,0x48; mov eax,1; ret
const PROLOGUE: [u8; 14] = [
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x48, 0x83, 0xec, 0x48, // sub rsp, 0x48
    0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xc3, // ret
];

const BASE: u64 = 0x401000;

fn att() -> Vec<(String, String)> {
    linear_sweep(&PROLOGUE, BASE)
        .iter()
        .map(to_att_ins)
        .collect()
}

#[test]
fn prologue_sweeps_cleanly() {
    let ins = linear_sweep(&PROLOGUE, BASE);
    let intel: Vec<(&str, &str)> = ins
        .iter()
        .map(|i| (i.mnemonic.as_str(), i.operands.as_str()))
        .collect();
    assert_eq!(
        intel,
        [
            ("push", "rbp"),
            ("mov", "rbp, rsp"),
            ("sub", "rsp, 0x48"),
            ("mov", "eax, 1"),
            ("ret", ""),
        ],
        "prologue must sweep as five instructions (no db fallback)"
    );
}

#[test]
fn prologue_converts_to_att() {
    let att = att();
    let got: Vec<(&str, &str)> = att.iter().map(|(m, o)| (m.as_str(), o.as_str())).collect();
    assert_eq!(
        got,
        [
            // 64-bit register operand -> `q` suffix.
            ("pushq", "%rbp"),
            // AT&T reverses Intel dst/src: %rsp is the source operand.
            ("movq", "%rsp, %rbp"),
            // Immediate acquires `$`, rsp acquires `%`, order reversed.
            ("subq", "$0x48, %rsp"),
            // eax is 32-bit -> `l` suffix (not `q`).
            ("movl", "$1, %eax"),
            // `ret` is in the no-suffix list; empty operands stay empty.
            ("ret", ""),
        ]
    );

    // The specific AT&T spellings called out for this prologue.
    assert!(
        att[1].1.contains("%rsp"),
        "mov to rsp must use %rsp in AT&T, got {:?}",
        att[1]
    );
    assert!(
        att[2].1.contains("$0x48") && att[2].1.contains("%rsp"),
        "sub must use $0x48 and %rsp in AT&T, got {:?}",
        att[2]
    );
    for (mnem, _) in &att[..4] {
        assert!(
            matches!(mnem.chars().last(), Some('b' | 'w' | 'l' | 'q')),
            "data-moving mnemonics must carry a size suffix, got {mnem:?}"
        );
    }
}
