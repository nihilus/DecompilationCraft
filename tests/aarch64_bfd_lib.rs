//! Library-level vectors for the pointer-authentication, hint/BTI,
//! MTE tag, scalar FP (incl. FP16), SME `zero`, SVE2-subset and
//! MRS/MSR (RNG/GICv3) groups added to `src/isa/aarch64.rs`.
//!
//! Every word below is derived by fields from the binutils opcode
//! table (`opcodes/aarch64-tbl.h`, opcode/mask pairs) and the
//! operand tables in `opcodes/aarch64-opc.c` /
//! `aarch64-sys-regs.def` (sourceware.org binutils-gdb), e.g.
//! `pacia` = 0xdac10000/`0xfffffc00`, `braa` = 0xd71f0800/`0xfffffc00`
//! with `retaa` = 0xd65f0bff exact, `ldg` = 0xd9600000/`0xffe00c00`
//! (imm9 bits 20-12 scaled by 16), FP 2-source type field bits 23-22
//! (11 = half), SVE2 `saddlb` = 0x45000000 and `sqabs` =
//! 0x4408a000/`0xff3fe000`, SME `zero` = 0xc0080000/`0xffffff00`,
//! `rndr` = CPENC(3,3,2,4,0) in `mrs` (0xd53b2400 for x0),
//! hint imm7 32/34/36/38 = bti r/c/j/jc.

use decompilation_craft::isa::aarch64::sweep;
use decompilation_craft::isa::by_id;
use decompilation_craft::model::InstrKind;

fn one(word: u32) -> decompilation_craft::model::Instruction {
    let out = sweep(&word.to_le_bytes(), 0x400000, true);
    assert_eq!(out.len(), 1, "one word must sweep to one instruction");
    assert_eq!(out[0].bytes.len(), 4, "AArch64 length stays 4");
    out.into_iter().next().unwrap()
}

fn check(word: u32, mnemonic: &str, operands: &str) {
    let ins = one(word);
    assert_eq!(ins.mnemonic, mnemonic, "word {word:#010x}");
    assert_eq!(ins.operands, operands, "word {word:#010x}");
}

#[test]
fn aarch64_registered_and_pac_dp1() {
    let _ = by_id("aarch64").expect("by_id(aarch64) must exist");
    check(0xdac1_0020, "pacia", "x0, x1");
    check(0xdac1_07fe, "pacib", "x30, sp");
    check(0xdac1_185f, "autda", "xzr, x2");
    check(0xdac1_23e3, "paciza", "x3");
    check(0xdac1_43ff, "xpaci", "xzr");
}

#[test]
fn pac_branches() {
    let ins = one(0xd71f_0a1e);
    assert_eq!(
        (ins.mnemonic.as_str(), ins.operands.as_str()),
        ("braa", "x16, x30")
    );
    assert_eq!(ins.kind, InstrKind::Jump);
    check(0xd61f_0e1f, "brabz", "x16");
    let ins = one(0xd73f_0a1f);
    assert_eq!(
        (ins.mnemonic.as_str(), ins.operands.as_str()),
        ("blraa", "x16, sp")
    );
    assert_eq!(ins.kind, InstrKind::Call);
    check(0xd63f_0e1f, "blrabz", "x16");
    for (word, name) in [
        (0xd65f_0bff, "retaa"),
        (0xd65f_0fff, "retab"),
        (0xd69f_0bff, "eretaa"),
        (0xd69f_0fff, "eretab"),
        (0xd69f_03e0, "eret"),
    ] {
        let ins = one(word);
        assert_eq!(ins.mnemonic, name);
        assert_eq!(ins.kind, InstrKind::Ret);
    }
}

#[test]
fn hint_space_and_bti() {
    check(0xd503_201f, "nop", "");
    assert_eq!(one(0xd503_201f).kind, InstrKind::Nop);
    check(0xd503_203f, "yield", "");
    check(0xd503_205f, "wfe", "");
    check(0xd503_209f, "sev", "");
    check(0xd503_20ff, "xpaclri", "");
    check(0xd503_211f, "pacia1716", "");
    check(0xd503_221f, "esb", "");
    check(0xd503_223f, "psb", "csync");
    check(0xd503_225f, "tsb", "csync");
    check(0xd503_229f, "csdb", "");
    check(0xd503_22df, "clrbhb", "");
    check(0xd503_231f, "paciaz", "");
    check(0xd503_233f, "paciasp", "");
    check(0xd503_23ff, "autibsp", "");
    check(0xd503_24ff, "pacm", "");
    check(0xd503_241f, "bti", "");
    check(0xd503_245f, "bti", "c");
    check(0xd503_249f, "bti", "j");
    check(0xd503_24df, "bti", "jc");
    check(0xd503_27ff, "hint", "#63");
}

#[test]
fn mte_tag_load_store() {
    check(0xd920_1820, "stg", "x0, [x1, #0x10]");
    check(0xd97f_f443, "stzg", "x3, [x2], #-0x10");
    check(0xd9a0_2fe4, "st2g", "x4, [sp, #0x20]!");
    check(0xd960_2020, "ldg", "x0, [x1, #0x20]");
    check(0xd9a0_0020, "stgm", "x0, [x1]");
    check(0xd9e0_0020, "ldgm", "x0, [x1]");
    check(0xd920_0020, "stzgm", "x0, [x1]");
    check(0x6900_8820, "stgp", "x0, x2, [x1, #0x10]");
    check(0x69bf_7bfd, "stgp", "x29, x30, [sp, #-0x20]!");
}

#[test]
fn scalar_fp_incl_fp16() {
    check(0x1ee2_2820, "fadd", "h0, h1, h2");
    check(0x1e22_0820, "fmul", "s0, s1, s2");
    check(0x1e62_1820, "fdiv", "d0, d1, d2");
    check(0x1ee2_8820, "fnmul", "h0, h1, h2");
    check(0x1ee0_c041, "fabs", "h1, h2");
    check(0x1e60_4041, "fmov", "d1, d2");
    check(0x1e21_c083, "fsqrt", "s3, s4");
    check(0x1ee4_4041, "frintn", "h1, h2");
    // Type field 10 is not a scalar FP type: stays .inst at length 4.
    assert_eq!(one(0x1ea2_2820).mnemonic, ".inst");
}

#[test]
fn sve2_subset_and_sme_zero() {
    check(0x4542_0020, "saddlb", "z0.h, z1.b, z2.b");
    check(0x4585_0c83, "uaddlt", "z3.s, z4.h, z5.h");
    check(0x4408_a020, "sqabs", "z0.b, p0, z1.b");
    check(0x44c9_ac82, "sqneg", "z2.d, p3, z4.d");
    check(0xc008_00ff, "zero", "{za}");
    check(0xc008_0059, "zero", "{za0.s, za3.d, za6.d}");
}

#[test]
fn mrs_msr_rng_and_gic() {
    check(0xd53b_2400, "mrs", "x0, rndr");
    check(0xd51b_2421, "msr", "rndrrs, x1");
    check(0xd538_cca0, "mrs", "x0, icc_sre_el1");
    // Unlisted sysreg falls back to the libbfd s<op0>_<op1>_c<crn>_c<crm>_<op2> form.
    check(0xd53b_4200, "mrs", "x0, s3_3_c4_c2_0");
    // op0 = 1 is the SYS space, not MSR register: untouched.
    assert_eq!(one(0xd508_0000).mnemonic, ".inst");
}

#[test]
fn sweep_stays_aligned_across_new_groups() {
    let mut bytes = Vec::new();
    for word in [0xdac1_0020u32, 0xd503_241f, 0xdead_beef, 0xd960_2020] {
        bytes.extend(word.to_le_bytes());
    }
    let out = sweep(&bytes, 0x1000, true);
    assert_eq!(out.len(), 4);
    assert!(out.iter().all(|i| i.bytes.len() == 4));
    assert_eq!(out[0].mnemonic, "pacia");
    assert_eq!(out[1].mnemonic, "bti");
    assert_eq!(out[2].mnemonic, ".inst");
    assert_eq!(out[3].mnemonic, "ldg");
}
