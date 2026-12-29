//! RVV 1.0 subset decoding tests for `src/isa/riscv.rs`.
//!
//! Standalone harness: `model` and `riscv` are pulled in with
//! `#[path]` (riscv.rs refers to `crate::model`), so this file builds
//! with a bare `rustc --test` and needs no cargo build of the app.
//! Encodings are computed from the documented RVV fields: OP-V major
//! opcode 1010111 (0x57) with funct6[31:26], vm[25], vs2[24:20],
//! vs1/rs1/simm5[19:15], funct3[14:12], vd[11:7]; vector loads/stores
//! under LOAD-FP (0x07) / STORE-FP (0x27) with nf[31:29], mew[28],
//! mop[27:26], vm[25], lumop/vs2/rs2[24:20], rs1[19:15], width[14:12].

include!("support/standalone_model_shim.rs");

#[path = "../src/model.rs"]
mod model;

#[path = "../src/isa/riscv.rs"]
mod riscv;

use model::Instruction;
use riscv::sweep;

fn d(word: u32) -> Instruction {
    sweep(&word.to_le_bytes(), 0x1_0000, true)
        .into_iter()
        .next()
        .unwrap()
}

/// OP-V word from its documented fields.
fn vopv(funct6: u32, vm: u32, vs2: u32, second: u32, funct3: u32, vd: u32) -> u32 {
    (funct6 << 26) | (vm << 25) | (vs2 << 20) | (second << 15) | (funct3 << 12) | (vd << 7) | 0x57
}

/// vtypei value: vlmul[2:0], vsew[5:3], vta[6], vma[7].
fn vtype(vlmul: u32, vsew: u32, vta: u32, vma: u32) -> u32 {
    vlmul | (vsew << 3) | (vta << 6) | (vma << 7)
}

/// Vector load/store word from its documented fields.
fn vmem(
    nf: u32,
    mew: u32,
    mop: u32,
    vm: u32,
    sub: u32,
    rs1: u32,
    width: u32,
    vd: u32,
    store: bool,
) -> u32 {
    (nf << 29)
        | (mew << 28)
        | (mop << 26)
        | (vm << 25)
        | (sub << 20)
        | (rs1 << 15)
        | (width << 12)
        | (vd << 7)
        | if store { 0x27 } else { 0x07 }
}

#[test]
fn vsetvli_and_zero_forms() {
    // vsetvli t0, a0, e32, m1, ta, ma: bit31=0, zimm11 in [30:20],
    // rs1=a0(10), funct3=111, rd=t0(5).
    let z = vtype(0, 2, 1, 1); // m1, e32, ta, ma
    let w = (z << 20) | (10 << 15) | (7 << 12) | (5 << 7) | 0x57;
    let i = d(w);
    assert_eq!(i.mnemonic, "vsetvli");
    assert_eq!(i.operands, "t0, a0, e32, m1, ta, ma");

    // vsetvli zero, zero, e8, mf2, tu, mu: rd=x0, rs1=x0 (keep vl).
    let z = vtype(7, 0, 0, 0); // mf2, e8, tu, mu
    let w = (z << 20) | (7 << 12) | 0x57;
    let i = d(w);
    assert_eq!(i.mnemonic, "vsetvli");
    assert_eq!(i.operands, "zero, zero, e8, mf2, tu, mu");

    // vsetivli a0, 3, e16, m2, ta, mu: bits31:30=11, zimm10 in [29:20],
    // uimm=3 in the rs1 field, rd=a0(10).
    let z = vtype(1, 1, 1, 0); // m2, e16, ta, mu
    let w = (3u32 << 30) | (z << 20) | (3 << 15) | (7 << 12) | (10 << 7) | 0x57;
    let i = d(w);
    assert_eq!(i.mnemonic, "vsetivli");
    assert_eq!(i.operands, "a0, 3, e16, m2, ta, mu");

    // vsetvl t0, a0, a1: bits31:25=1000000, rs2=a1(11).
    let w = (0b1000000u32 << 25) | (11 << 20) | (10 << 15) | (7 << 12) | (5 << 7) | 0x57;
    let i = d(w);
    assert_eq!(i.mnemonic, "vsetvl");
    assert_eq!(i.operands, "t0, a0, a1");
}

#[test]
fn integer_vector_vector_scalar_immediate() {
    // vadd.vv v8, v9, v10: funct6=0, vm=1, vs2=9, vs1=10, funct3=000.
    let i = d(vopv(0x00, 1, 9, 10, 0, 8));
    assert_eq!(i.mnemonic, "vadd.vv");
    assert_eq!(i.operands, "v8, v9, v10");

    // Masked by v0: vm=0 prints the trailing v0.t operand.
    let i = d(vopv(0x00, 0, 9, 10, 0, 8));
    assert_eq!(i.mnemonic, "vadd.vv");
    assert_eq!(i.operands, "v8, v9, v10, v0.t");

    assert_eq!(d(vopv(0x02, 1, 9, 10, 0, 8)).mnemonic, "vsub.vv");
    assert_eq!(d(vopv(0x09, 1, 9, 10, 0, 8)).mnemonic, "vand.vv");
    assert_eq!(d(vopv(0x0a, 1, 9, 10, 0, 8)).mnemonic, "vor.vv");
    assert_eq!(d(vopv(0x0b, 1, 9, 10, 0, 8)).mnemonic, "vxor.vv");

    // vadd.vx v8, v9, a0: funct3=100, rs1=a0(10).
    let i = d(vopv(0x00, 1, 9, 10, 4, 8));
    assert_eq!(i.mnemonic, "vadd.vx");
    assert_eq!(i.operands, "v8, v9, a0");

    // vadd.vi v8, v9, -1: funct3=011, simm5=0b11111=-1.
    let i = d(vopv(0x00, 1, 9, 31, 3, 8));
    assert_eq!(i.mnemonic, "vadd.vi");
    assert_eq!(i.operands, "v8, v9, -1");

    // vmul.vv is OPMVV: funct6=0x25, funct3=010.
    let i = d(vopv(0x25, 1, 9, 10, 2, 8));
    assert_eq!(i.mnemonic, "vmul.vv");
    assert_eq!(i.operands, "v8, v9, v10");

    // vmadd.vv is ternary: operands print vd, vs1, vs2.
    let i = d(vopv(0x29, 1, 9, 10, 2, 8));
    assert_eq!(i.mnemonic, "vmadd.vv");
    assert_eq!(i.operands, "v8, v10, v9");

    // vadc.vvm takes its carry-in from v0 (funct6=0x10, vm=0);
    // vmadc.vv with vm=1 has no v0 operand.
    let i = d(vopv(0x10, 0, 9, 10, 0, 8));
    assert_eq!(i.mnemonic, "vadc.vvm");
    assert_eq!(i.operands, "v8, v9, v10, v0");
    let i = d(vopv(0x11, 1, 9, 10, 0, 8));
    assert_eq!(i.mnemonic, "vmadc.vv");
    assert_eq!(i.operands, "v8, v9, v10");

    // vssrl.vi exists as an immediate form (funct6=0x2a).
    assert_eq!(d(vopv(0x2a, 1, 9, 2, 3, 8)).mnemonic, "vssrl.vi");
}

#[test]
fn widening_and_narrowing() {
    // vwadd.wv: OPMVV funct6=0x35.
    let i = d(vopv(0x35, 1, 9, 10, 2, 8));
    assert_eq!(i.mnemonic, "vwadd.wv");
    assert_eq!(i.operands, "v8, v9, v10");

    // vwadd.vv: OPMVV funct6=0x31.
    assert_eq!(d(vopv(0x31, 1, 9, 10, 2, 8)).mnemonic, "vwadd.vv");

    // vnsrl.wi: OPIVI funct6=0x2c, simm5=2.
    let i = d(vopv(0x2c, 1, 9, 2, 3, 8));
    assert_eq!(i.mnemonic, "vnsrl.wi");
    assert_eq!(i.operands, "v8, v9, 2");

    // vnsra.wx: OPIVX funct6=0x2d, rs1=a0.
    let i = d(vopv(0x2d, 1, 9, 10, 4, 8));
    assert_eq!(i.mnemonic, "vnsra.wx");
    assert_eq!(i.operands, "v8, v9, a0");
}

#[test]
fn floating_point_forms() {
    // vfadd.vf v8, v9, f12: OPFVF funct6=0, funct3=101, rs1 field = f12.
    let i = d(vopv(0x00, 1, 9, 12, 5, 8));
    assert_eq!(i.mnemonic, "vfadd.vf");
    assert_eq!(i.operands, "v8, v9, f12");

    // vfadd.vv: OPFVV funct3=001.
    let i = d(vopv(0x00, 1, 9, 10, 1, 8));
    assert_eq!(i.mnemonic, "vfadd.vv");
    assert_eq!(i.operands, "v8, v9, v10");

    assert_eq!(d(vopv(0x24, 1, 9, 12, 5, 8)).mnemonic, "vfmul.vf");
    assert_eq!(d(vopv(0x02, 1, 9, 10, 1, 8)).mnemonic, "vfsub.vv");

    // vfmadd.vv ternary order: vd, vs1, vs2 (funct6=0x28).
    let i = d(vopv(0x28, 1, 9, 10, 1, 8));
    assert_eq!(i.mnemonic, "vfmadd.vv");
    assert_eq!(i.operands, "v8, v10, v9");
}

#[test]
fn mask_and_move_ops() {
    // vmv.v.v v8, v10: funct6=0x17, vm=1, vs2=0, vs1=10.
    let i = d(vopv(0x17, 1, 0, 10, 0, 8));
    assert_eq!(i.mnemonic, "vmv.v.v");
    assert_eq!(i.operands, "v8, v10");

    // vmv.v.i v8, 5: funct3=011, simm5=5.
    let i = d(vopv(0x17, 1, 0, 5, 3, 8));
    assert_eq!(i.mnemonic, "vmv.v.i");
    assert_eq!(i.operands, "v8, 5");

    // vmerge.vvm v8, v9, v10, v0: funct6=0x17, vm=0.
    let i = d(vopv(0x17, 0, 9, 10, 0, 8));
    assert_eq!(i.mnemonic, "vmerge.vvm");
    assert_eq!(i.operands, "v8, v9, v10, v0");

    // vcpop.m / vfirst.m: OPMVV funct6=0x10, vs1 field 16 / 17, rd is
    // a scalar register (a0=10).
    let i = d(vopv(0x10, 1, 9, 16, 2, 10));
    assert_eq!(i.mnemonic, "vcpop.m");
    assert_eq!(i.operands, "a0, v9");
    let i = d(vopv(0x10, 1, 9, 17, 2, 10));
    assert_eq!(i.mnemonic, "vfirst.m");
    assert_eq!(i.operands, "a0, v9");

    // vmv.x.s a0, v9: OPMVV funct6=0x10, vs1 field 0, vm=1.
    let i = d(vopv(0x10, 1, 9, 0, 2, 10));
    assert_eq!(i.mnemonic, "vmv.x.s");
    assert_eq!(i.operands, "a0, v9");

    // vcompress.vm v8, v9, v10: OPMVV funct6=0x17, vm=1.
    let i = d(vopv(0x17, 1, 9, 10, 2, 8));
    assert_eq!(i.mnemonic, "vcompress.vm");
    assert_eq!(i.operands, "v8, v9, v10");

    // vredsum.vs v8, v9, v10: OPMVV funct6=0.
    let i = d(vopv(0x00, 1, 9, 10, 2, 8));
    assert_eq!(i.mnemonic, "vredsum.vs");
    assert_eq!(i.operands, "v8, v9, v10");
}

#[test]
fn vector_loads_and_stores() {
    // vl1r.v v4, 0(a0): whole-register load, lumop=0x08, vm=1, nf=0,
    // width=000 (EEW8), rs1=a0(10), vd=4.
    let i = d(vmem(0, 0, 0, 1, 0x08, 10, 0, 4, false));
    assert_eq!(i.mnemonic, "vl1r.v");
    assert_eq!(i.operands, "v4, 0(a0)");
    assert_eq!(i.bytes.len(), 4);

    // vl2re32.v: nf=1 (2 registers), width=110 (EEW32).
    let i = d(vmem(1, 0, 0, 1, 0x08, 10, 6, 4, false));
    assert_eq!(i.mnemonic, "vl2re32.v");
    assert_eq!(i.operands, "v4, 0(a0)");

    // vle32.v v4, 0(a0), v0.t: unit-stride, lumop=0, vm=0.
    let i = d(vmem(0, 0, 0, 0, 0, 10, 6, 4, false));
    assert_eq!(i.mnemonic, "vle32.v");
    assert_eq!(i.operands, "v4, 0(a0), v0.t");

    // vlseg3e16.v: nf=2 (3 fields), width=101.
    let i = d(vmem(2, 0, 0, 1, 0, 10, 5, 4, false));
    assert_eq!(i.mnemonic, "vlseg3e16.v");
    assert_eq!(i.operands, "v4, 0(a0)");

    // vlse32.v v4, 0(a0), a1: mop=2 strided, rs2 field = a1(11).
    let i = d(vmem(0, 0, 2, 1, 11, 10, 6, 4, false));
    assert_eq!(i.mnemonic, "vlse32.v");
    assert_eq!(i.operands, "v4, 0(a0), a1");

    // vluxei32.v v4, 0(a0), v9: mop=1 indexed-unordered, vs2=9.
    let i = d(vmem(0, 0, 1, 1, 9, 10, 6, 4, false));
    assert_eq!(i.mnemonic, "vluxei32.v");
    assert_eq!(i.operands, "v4, 0(a0), v9");

    // vloxei64.v: mop=3 indexed-ordered, width=111.
    let i = d(vmem(0, 0, 3, 1, 9, 10, 7, 4, false));
    assert_eq!(i.mnemonic, "vloxei64.v");
    assert_eq!(i.operands, "v4, 0(a0), v9");

    // vse32.v / vsseg2e8.v / vs1r.v stores (opcode 0x27, vs3 in vd field).
    let i = d(vmem(0, 0, 0, 1, 0, 10, 6, 4, true));
    assert_eq!(i.mnemonic, "vse32.v");
    assert_eq!(i.operands, "v4, 0(a0)");

    let i = d(vmem(1, 0, 0, 1, 0, 10, 0, 4, true));
    assert_eq!(i.mnemonic, "vsseg2e8.v");
    assert_eq!(i.operands, "v4, 0(a0)");

    let i = d(vmem(0, 0, 0, 1, 0x08, 10, 0, 4, true));
    assert_eq!(i.mnemonic, "vs1r.v");
    assert_eq!(i.operands, "v4, 0(a0)");

    // vsuxei16.v v4, 0(a0), v9.
    let i = d(vmem(0, 0, 1, 1, 9, 10, 5, 4, true));
    assert_eq!(i.mnemonic, "vsuxei16.v");
    assert_eq!(i.operands, "v4, 0(a0), v9");
}

#[test]
fn unknown_rvv_is_inst() {
    // OPIVV funct6=000001 (vandn, Zvkb) is outside the subset.
    let i = d(vopv(0x01, 1, 9, 10, 0, 8));
    assert_eq!(i.mnemonic, ".inst");
    assert_eq!(i.bytes.len(), 4);

    // LOAD-FP funct3=010 is a scalar FLW, not a vector width.
    let i = d(vmem(0, 0, 0, 0, 0, 10, 2, 4, false));
    assert_eq!(i.mnemonic, "flw");
    assert_eq!(i.operands, "f4, 0(a0)");
    assert_eq!(i.bytes.len(), 4);

    // The scalar decoder is unaffected: nop and add still decode.
    assert_eq!(d(0x0000_0013).mnemonic, "nop");
    let i = d(0x00a_58533);
    assert_eq!(i.mnemonic, "add");
}
