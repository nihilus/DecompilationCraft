//! MIPS32/64 Release 6 vectors for `src/isa/mips.rs`, pulled in with
//! `#[path]` (the model module beside it) so this file runs with a
//! bare `rustc --test`.
//!
//! Every word is built from its documented fields (binutils
//! `opcodes/mips-opc.c` match/mask pairs, membership I37/I69; MIPS32r6
//! manual rev 6.06) and the expected target is `PC + 4 + imm * 4` at
//! base 0x401000. Only Release 6 forms in slots reserved before
//! Release 6 are decoded; the last test pins the colliding slots
//! (ADDI/op 8, SWC2/op 58) to their pre-r6 meaning.

include!("support/standalone_model_shim.rs");

#[path = "../src/model.rs"]
pub mod model;

#[path = "../src/isa/mips.rs"]
mod mips;

use mips::sweep;
use model::{InstrKind, Instruction};

fn d(word: u32) -> Instruction {
    sweep(&word.to_le_bytes(), 0x401000, true)
        .into_iter()
        .next()
        .unwrap()
}

fn rtype(rs: u32, rt: u32, rd: u32, sa: u32, funct: u32) -> u32 {
    (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | funct
}

fn itype(op: u32, rs: u32, rt: u32, imm: u32) -> u32 {
    (op << 26) | (rs << 21) | (rt << 16) | (imm & 0xffff)
}

fn cop1(fmt: u32, ft: u32, fs: u32, fd: u32, funct: u32) -> u32 {
    (17 << 26) | (fmt << 21) | (ft << 16) | (fs << 11) | (fd << 6) | funct
}

/// One decoded instruction: mnemonic, 4-byte length.
fn check(word: u32, mnemonic: &str) -> Instruction {
    let i = d(word);
    assert_eq!(i.mnemonic, mnemonic, "{word:08X}");
    assert_eq!(i.bytes.len(), 4, "{word:08X}");
    i
}

#[test]
fn lsa_dlsa_from_fields() {
    // LSA rd, rs, rt, sa: SPECIAL funct 5, bits 10-8 = 0, the printed
    // shift is bits 7-6 plus one (1..=4).
    for (encoded, printed) in [(0u32, 1u32), (1, 2), (2, 3), (3, 4)] {
        let i = check(rtype(9, 10, 8, encoded, 0x05), "lsa");
        assert_eq!(i.operands, format!("t0, t1, t2, #{printed}"));
    }
    // DLSA is the same layout with funct 0x15.
    let i = check(rtype(9, 10, 8, 1, 0x15), "dlsa");
    assert_eq!(i.operands, "t0, t1, t2, #2");
    // Bits 10-8 != 0 were reserved before Release 6 and stay so.
    check(rtype(9, 10, 8, 4, 0x05), ".inst");
}

#[test]
fn special_r6_moves() {
    let i = check(rtype(9, 10, 8, 0, 0x35), "seleqz");
    assert_eq!(i.operands, "t0, t1, t2");
    check(rtype(9, 10, 8, 0, 0x37), "selnez");
    // CLZ/CLO: SPECIAL funct 0x10/0x11, `rt` = 0, bits 10-6 = 1.
    let i = check(rtype(9, 0, 8, 1, 0x10), "clz");
    assert_eq!(i.operands, "t0, t1");
    check(rtype(9, 0, 8, 1, 0x11), "clo");
    // The MFHI-shaped subcase (`sa` = 0) is not CLZ.
    check(rtype(9, 0, 8, 0, 0x10), ".inst");
}

#[test]
fn compact_branches_pop26_pop27() {
    // BGEC: op 22, `rs` < `rt` register numbers, both non-zero. This
    // is the slot sometimes mislabelled BEQC (010110): BEQC itself is
    // op 8, the ADDI slot, and is not decoded here (see below).
    let i = check(itype(22, 9, 10, 4), "bgec");
    assert_eq!(i.kind, InstrKind::CondJump);
    assert_eq!(i.target, Some(0x401014));
    assert!(i.operands.contains("t1"), "{}", i.operands);
    // BLEZC: op 22, `rs` = 0, compares `rt` to zero.
    let i = check(itype(22, 0, 10, u32::MAX - 1), "blezc");
    assert_eq!(i.target, Some(0x400FFC));
    // BGEZC: op 22, `rs` == `rt`.
    let i = check(itype(22, 10, 10, 1), "bgezc");
    assert_eq!(i.target, Some(0x401008));
    // BLTC: op 23, `rs` != `rt`.
    let i = check(itype(23, 9, 10, 1), "bltc");
    assert_eq!(i.target, Some(0x401008));
    // `rt` = 0 keeps the pre-r6 BLEZL/BGTZL meaning (undecoded here).
    check(itype(22, 9, 0, 4), ".inst");
    check(itype(23, 9, 0, 4), ".inst");
}

#[test]
fn compact_branches_pop06_pop07() {
    // BLEZALC: op 6, `rs` = 0, `rt` != 0; branch-and-link forms.
    let i = check(itype(6, 0, 10, 2), "blezalc");
    assert_eq!(i.kind, InstrKind::Call);
    assert_eq!(i.target, Some(0x40100C));
    // BGEZALC: op 6, `rs` == `rt` != 0.
    let i = check(itype(6, 10, 10, 0), "bgezalc");
    assert_eq!(i.kind, InstrKind::Call);
    assert_eq!(i.target, Some(0x401004));
    // BLTUC: op 7, `rs` != `rt`, both non-zero.
    let i = check(itype(7, 9, 10, 1), "bltuc");
    assert_eq!(i.kind, InstrKind::CondJump);
    assert_eq!(i.target, Some(0x401008));
    // Plain BLEZ/BGTZ (`rt` = 0) are unchanged.
    check(itype(6, 10, 0, 3), "blez");
    check(itype(7, 10, 0, 3), "bgtz");
}

#[test]
fn bc1eqz_bc1nez() {
    let i = check(itype(17, 9, 4, 4), "bc1eqz");
    assert_eq!(i.kind, InstrKind::CondJump);
    assert_eq!(i.target, Some(0x401014));
    assert!(i.operands.contains("f4"), "{}", i.operands);
    let i = check(itype(17, 13, 4, 4), "bc1nez");
    assert_eq!(i.target, Some(0x401014));
}

#[test]
fn cop1_r6_functs() {
    // LLVM vector: maddf.s $f2, $f3, $f4 = 0x46041898.
    let i = check(cop1(16, 4, 3, 2, 0x18), "maddf.s");
    assert_eq!(i.operands, "f2, f3, f4");
    let i = check(cop1(17, 4, 3, 2, 0x19), "msubf.d");
    assert_eq!(i.operands, "f2, f3, f4");
    check(cop1(16, 4, 3, 2, 0x1c), "min.s");
    check(cop1(16, 4, 3, 2, 0x1e), "max.s");
    check(cop1(16, 4, 3, 2, 0x1d), "mina.s");
    check(cop1(17, 4, 3, 2, 0x1f), "maxa.d");
    // Two-operand forms carry `ft` = 0.
    let i = check(cop1(16, 0, 3, 2, 0x1b), "class.s");
    assert_eq!(i.operands, "f2, f3");
    check(cop1(17, 0, 3, 2, 0x04), "sqrt.d");
    check(cop1(16, 0, 3, 2, 0x1a), "rint.s");
    // Other fmt values are not the S/D FP forms.
    check(cop1(20, 4, 3, 2, 0x18), ".inst");
}

#[test]
fn aui_and_special3() {
    let i = check(itype(15, 9, 10, 0x1234), "aui");
    assert!(i.operands.contains("t2"), "{}", i.operands);
    assert!(i.operands.contains("t1"), "{}", i.operands);
    // `rs` = 0 keeps the LUI idiom.
    check(itype(15, 0, 10, 0x1234), "lui");

    // ALIGN: SPECIAL3 funct 0x20, bits 10-8 = 010, bits 7-6 = 1.
    let align = (31 << 26) | (9 << 21) | (10 << 16) | (8 << 11) | (2 << 8) | (1 << 6) | 0x20;
    let i = check(align, "align");
    assert_eq!(i.operands, "t0, t1, t2, #1");
    // BITSWAP: SPECIAL3 funct 0x20, `rs` = 0, bits 10-6 = 0.
    let bitswap = (31 << 26) | (10 << 16) | (8 << 11) | 0x20;
    let i = check(bitswap, "bitswap");
    assert_eq!(i.operands, "t0, t2");
}

#[test]
fn colliding_r6_slots_keep_r2_meaning() {
    // BEQC is op 8 (the ADDI slot): `rs` < `rt` would be BEQC in
    // Release 6, but this revision-less decoder keeps ADDI.
    let i = check(itype(8, 9, 10, 0x10), "addi");
    assert!(i.operands.contains("t2"), "{}", i.operands);
    // BNEC is op 24 (the DADDI slot); no DADDI/BNEC decode.
    check(itype(24, 9, 10, 1), ".inst");
    // BALC is op 58 (the SWC2 slot); not decoded.
    check(itype(58, 0, 0, 4), ".inst");
    // BC is op 50 (the LWC2 slot); not decoded.
    check(itype(50, 0, 0, 4), ".inst");
    // BEQZC/JIC are op 54 (the LDC2 slot); not decoded.
    check(itype(54, 9, 0, 4), ".inst");
}
