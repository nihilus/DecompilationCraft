//! Standalone-harness tests for the VSX, SPE, AltiVec and Book E
//! groups in `src/isa/ppc.rs`. Both modules are pulled in with
//! `#[path]` (the decoder reaches `crate::model`), so this file also
//! compiles with a bare `rustc --test`.
//!
//! Every vector is built from its fields (binutils `ppc-opc.c`
//! encodings: `X(31,xop)`/`XX1_MASK` split XT6, `XX3(60,xop)`/
//! `XX2(60,xop)`, `VX(4,xop)`/`VXA(4,xop)`, `DSO(57|61,xop)`), not
//! copied as a magic word.

include!("support/standalone_model_shim.rs");

#[path = "../src/model.rs"]
mod model;

#[path = "../src/isa/ppc.rs"]
mod ppc;

use model::Instruction;

fn d(word: u32) -> Instruction {
    let out = ppc::sweep(&word.to_be_bytes(), 0x10000, false);
    assert_eq!(out.len(), 1);
    out.into_iter().next().unwrap()
}

fn check(word: u32, mnemonic: &str, operands: &str) {
    let i = d(word);
    assert_eq!(i.mnemonic, mnemonic, "word {word:#010x}");
    assert_eq!(i.operands, operands, "word {word:#010x}");
}

/// X-form opcode 31 word from fields.
fn x31(xo: u32, rt: u32, ra: u32, rb: u32, bit0: u32) -> u32 {
    (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | bit0
}

/// VSX XX1 word: XT6 is split (low five bits, high bit at bit 0).
fn xx1(xo: u32, xt: u32, ra: u32, rb: u32) -> u32 {
    x31(xo, xt & 31, ra, rb, xt >> 5)
}

/// VX opcode 4 word from fields.
fn vx(xop: u32, vd: u32, va: u32, vb: u32) -> u32 {
    (4 << 26) | (vd << 21) | (va << 16) | (vb << 11) | xop
}

/// VXA opcode 4 word: 6-bit xop, VC at bits 6-10.
fn vxa(xop6: u32, vd: u32, va: u32, vb: u32, vc: u32) -> u32 {
    vx((vc << 6) | xop6, vd, va, vb)
}

/// VSX XX3 word (opcode 60): XA6/XB6 high bits at word bits 2/1.
fn xx3(xo: u32, xt: u32, xa: u32, xb: u32) -> u32 {
    (60 << 26)
        | ((xt & 31) << 21)
        | ((xa & 31) << 16)
        | ((xb & 31) << 11)
        | (xo << 3)
        | (xt >> 5)
        | ((xb >> 5) << 1)
        | ((xa >> 5) << 2)
}

/// VSX XX2 word (opcode 60): RA field zero, xop at bits 2-10.
fn xx2(xo: u32, xt: u32, xb: u32) -> u32 {
    (60 << 26) | ((xt & 31) << 21) | ((xb & 31) << 11) | (xo << 2) | (xt >> 5) | ((xb >> 5) << 1)
}

/// DS-form VSX word: 14-bit displacement field at bits 2-15.
fn ds(op: u32, xo: u32, vd: u32, disp14: u32, ra: u32) -> u32 {
    (op << 26) | (vd << 21) | (ra << 16) | (disp14 << 2) | xo
}

fn dform(op: u32, rt: u32, ra: u32, imm16: u32) -> u32 {
    (op << 26) | (rt << 21) | (ra << 16) | (imm16 & 0xffff)
}

/// mfspr/mtspr word for a numeric SPR (low five bits in RA, high in RB).
fn spr_word(xo: u32, rt: u32, spr: u32) -> u32 {
    x31(xo, rt, spr & 31, (spr >> 5) & 31, 0)
}

#[test]
fn vsx_indexed_loads_stores() {
    // XX1_MASK opcode 31: lxvw4x 780, lxvd2x 844, stxvw4x 908,
    // stxvd2x 972, lxsdx 588, lxsspx 524, stxsdx 716, stxsspx 652.
    check(xx1(780, 34, 4, 5), "lxvw4x", "vs34, r4, r5");
    check(xx1(844, 2, 0, 5), "lxvd2x", "vs2, 0, r5");
    check(xx1(908, 3, 4, 5), "stxvw4x", "vs3, r4, r5");
    check(xx1(972, 3, 4, 5), "stxvd2x", "vs3, r4, r5");
    check(xx1(588, 3, 4, 5), "lxsdx", "vs3, r4, r5");
    check(xx1(524, 3, 4, 5), "lxsspx", "vs3, r4, r5");
    check(xx1(716, 3, 4, 5), "stxsdx", "vs3, r4, r5");
    check(xx1(652, 3, 4, 5), "stxsspx", "vs3, r4, r5");
}

#[test]
fn vsx_gpr_moves() {
    // XX1RB_MASK opcode 31 (RB field zero): mfvsrd 51, mfvsrwz 115,
    // mtvsrd 179, mtvsrwa 211; mtvsrdd 435 is XX1_MASK.
    check(xx1(51, 5, 3, 0), "mfvsrd", "r3, vs5");
    check(xx1(115, 5, 3, 0), "mfvsrwz", "r3, vs5");
    check(xx1(179, 5, 3, 0), "mtvsrd", "vs5, r3");
    check(xx1(211, 5, 3, 0), "mtvsrwa", "vs5, r3");
    check(xx1(435, 5, 4, 5), "mtvsrdd", "vs5, r4, r5");
}

#[test]
fn vsx_xx3_arithmetic_and_logic() {
    // XX3(60,xop) XX3_MASK: xsadddp 32, xssubdp 40, xsmuldp 48,
    // xvadddp 96, xxland 130, xxlxor 154, xxlor 146.
    check(xx3(32, 1, 2, 3), "xsadddp", "vs1, vs2, vs3");
    check(xx3(40, 1, 2, 3), "xssubdp", "vs1, vs2, vs3");
    check(xx3(48, 1, 2, 3), "xsmuldp", "vs1, vs2, vs3");
    check(xx3(96, 1, 2, 3), "xvadddp", "vs1, vs2, vs3");
    check(xx3(130, 33, 2, 3), "xxland", "vs33, vs2, vs3");
    check(xx3(154, 1, 34, 3), "xxlxor", "vs1, vs34, vs3");
    check(xx3(146, 1, 2, 35), "xxlor", "vs1, vs2, vs35");
}

#[test]
fn vsx_xx2_conversions() {
    // XX2(60,xop) XX2_MASK, RA field zero: xscvspdp 329,
    // xscvdpsp 265, xsabsdp 345, xvcvspdp 457, xscvsxddp 376.
    check(xx2(329, 1, 5), "xscvspdp", "vs1, vs5");
    check(xx2(265, 1, 5), "xscvdpsp", "vs1, vs5");
    check(xx2(345, 1, 5), "xsabsdp", "vs1, vs5");
    check(xx2(457, 1, 5), "xvcvspdp", "vs1, vs5");
    check(xx2(376, 33, 5), "xscvsxddp", "vs33, vs5");
}

#[test]
fn vsx_bf_forms() {
    // XX3BF xscmpodp 43: BF is bits 23-25. XX2BF xstsqrtdp 106.
    let w = (60 << 26) | (2 << 23) | (2 << 16) | (3 << 11) | (43 << 3);
    check(w, "xscmpodp", "2, vs2, vs3");
    let w = (60 << 26) | (1 << 23) | (5 << 11) | (106 << 2);
    check(w, "xstsqrtdp", "1, vs5");
}

#[test]
fn vsx_ds_form() {
    // DSO(57,2) lxsd, DSO(57,3) lxssp, DSO(61,2) stxsd; disp14 = 1 is
    // a byte displacement of 4.
    check(ds(57, 2, 2, 1, 4), "lxsd", "v2, 4(r4)");
    check(ds(57, 3, 2, 1, 4), "lxssp", "v2, 4(r4)");
    check(ds(61, 2, 2, 1, 4), "stxsd", "v2, 4(r4)");
}

#[test]
fn spe_arithmetic() {
    // VX(4,xop) PPCSPE: evaddw 512, evsubfw 516, evor 535,
    // evabs 520 (binary), evsrwiu 546 (RB field is the count),
    // evcmpgtu 560 (CRFD at bits 23-25), evaddiw 514 and
    // evsplati 553 (5-bit RA field is the immediate).
    check(vx(512, 3, 4, 5), "evaddw", "r3, r4, r5");
    check(vx(516, 3, 4, 5), "evsubfw", "r3, r4, r5");
    check(vx(535, 3, 4, 5), "evor", "r3, r4, r5");
    check(vx(520, 3, 4, 0), "evabs", "r3, r4");
    check(vx(546, 3, 4, 9), "evsrwiu", "r3, r4, 9");
    check(vx(560, 2 << 2, 4, 5), "evcmpgtu", "cr2, r4, r5");
    check(vx(514, 3, 7, 5), "evaddiw", "r3, r5, 7");
    check(vx(553, 3, 31, 0), "evsplati", "r3, -1");
}

#[test]
fn spe_loads_stores_and_evsel() {
    // evlddx 768 (RS, RA, RB), evldd 769 / evldw 771 / evstdd 801
    // (EVUIMM_8: RB field << 3), evlwhe 785 (EVUIMM_4: field << 2).
    check(vx(768, 3, 4, 5), "evlddx", "r3, r4, r5");
    check(vx(769, 3, 4, 2), "evldd", "r3, 16(r4)");
    check(vx(771, 3, 4, 1), "evldw", "r3, 8(r4)");
    check(vx(801, 3, 4, 2), "evstdd", "r3, 16(r4)");
    check(vx(785, 3, 4, 3), "evlwhe", "r3, 12(r4)");
    // evsel: EVSEL(4,79), CRFS at bits 0-2.
    let w = (4 << 26) | (3 << 21) | (4 << 16) | (6 << 11) | (79 << 3) | 5;
    check(w, "evsel", "r3, r4, r6, cr5");
}

#[test]
fn altivec_vx_forms() {
    // VX(4,xop) PPCVEC: vmulesh 840, vmulouh 72, vmulouw 136,
    // vmuleuh 584, vand 1028; vrefp 266 is VXVA (VA zero, VD, VB).
    check(vx(840, 1, 2, 3), "vmulesh", "v1, v2, v3");
    check(vx(72, 1, 2, 3), "vmulouh", "v1, v2, v3");
    check(vx(136, 1, 2, 3), "vmulouw", "v1, v2, v3");
    check(vx(584, 1, 2, 3), "vmuleuh", "v1, v2, v3");
    check(vx(1028, 1, 2, 3), "vand", "v1, v2, v3");
    check(vx(266, 1, 0, 2), "vrefp", "v1, v2");
}

#[test]
fn altivec_vxa_forms() {
    // VXA(4,xop) VMAC/permute forms. vmaddfp operands are
    // VD, VA, VC, VB in binutils; the others are VD, VA, VB, VC.
    check(vxa(46, 1, 2, 4, 3), "vmaddfp", "v1, v2, v3, v4");
    check(vxa(41, 1, 2, 3, 4), "vmsumshs", "v1, v2, v3, v4");
    check(vxa(43, 1, 2, 3, 4), "vperm", "v1, v2, v3, v4");
}

#[test]
fn altivec_integer_loads_stores() {
    // X(31,xop) X_MASK: lvx 103, stvx 231, lvebx 7, stvewx 199.
    check(x31(103, 1, 4, 5, 0), "lvx", "v1, r4, r5");
    check(x31(231, 1, 4, 5, 0), "stvx", "v1, r4, r5");
    check(x31(103, 1, 0, 5, 0), "lvx", "v1, 0, r5");
    check(x31(7, 1, 4, 5, 0), "lvebx", "v1, r4, r5");
    check(x31(199, 1, 4, 5, 0), "stvewx", "v1, r4, r5");
}

#[test]
fn booke_and_cache_forms() {
    // mfspr X(31,339) / mtspr X(31,467) with the flipped SPR field;
    // mbar X(31,854) with MO in the RT field; sync X(31,598) with
    // LS at bits 21-22; tlbsync X(31,566); cache ops XRT_MASK;
    // dcbf X(31,86) with the L2OPT level at bits 21-22.
    check(spr_word(339, 3, 512), "mfspr", "r3, 512");
    check(spr_word(467, 3, 264), "mtspr", "264, r3");
    check(x31(854, 1, 0, 0, 0), "mbar", "1");
    check(x31(854, 0, 0, 0, 0), "mbar", "");
    check(x31(598, 0, 0, 0, 0), "sync", "");
    check(x31(598, 1, 0, 0, 0), "lwsync", "");
    check(x31(598, 2, 0, 0, 0), "ptesync", "");
    check(x31(566, 0, 0, 0, 0), "tlbsync", "");
    check(x31(470, 0, 4, 5, 0), "dcbi", "r4, r5");
    check(x31(982, 0, 0, 5, 0), "icbi", "0, r5");
    check(x31(54, 0, 4, 5, 0), "dcbst", "r4, r5");
    check(x31(786, 0, 4, 5, 0), "tlbivax", "r4, r5");
    check(x31(86, 1, 4, 5, 0), "dcbf", "r4, r5, 1");
    check(x31(86, 0, 4, 5, 0), "dcbf", "r4, r5");
}

#[test]
fn dform_fp_loads_stores() {
    // OP(48) lfs, OP(50) lfd, OP(54) stfd take FPR operands;
    // OP(45) is sthu.
    check(dform(50, 1, 3, 8), "lfd", "f1, 8(r3)");
    check(dform(48, 1, 3, 8), "lfs", "f1, 8(r3)");
    check(dform(54, 1, 3, 8), "stfd", "f1, 8(r3)");
    check(dform(45, 1, 2, 4), "sthu", "r1, 4(r2)");
}

#[test]
fn corrected_xforms() {
    // extsb/extsh are XRC(31,954,0)/XRC(31,922,0) with RB zero
    // (339/467 are mfspr/mtspr); mfmsr is X(31,83) XRARB_MASK;
    // mtmsr is X(31,146) with the L bit at bit 16.
    check(x31(954, 3, 4, 0, 0), "extsb", "r4, r3");
    check(x31(922, 3, 4, 0, 0), "extsh", "r4, r3");
    check(x31(83, 3, 0, 0, 0), "mfmsr", "r3");
    check(x31(146, 3, 1, 0, 0), "mtmsr", "r3, 1");
}

#[test]
fn unknown_encodings_stay_inst() {
    // XX3 xop 10 is the excluded xxmrghd/xxpermdi group.
    assert_eq!(d(xx3(10, 1, 2, 3)).mnemonic, ".inst");
    // An XX2 xop with a nonzero RA field matches no mask.
    let w = (60 << 26) | (1 << 21) | (1 << 16) | (5 << 11) | (329 << 2);
    assert_eq!(d(w).mnemonic, ".inst");
    // mfspr with the RC bit set matches no mask.
    assert_eq!(d(x31(339, 3, 0, 16, 1)).mnemonic, ".inst");
}
