//! RISC-V RV32/64 subset decoder: base integer ISA (RV32I/RV64I), M
//! (multiply/divide), A (LR/SC/AMO), F/D scalar floating point, the C
//! compressed extension (16-bit RVC), and a Zbb/Zbs/Zba subset
//! (clz/ctz/cpop/rev8/orc.b/sext/zext, bset/bclr/binv/bext and
//! friends, rol/ror/rori, sh1add/sh2add/sh3add), plus a RISC-V Vector
//! (RVV 1.0) subset: OP-V arithmetic/configuration (major opcode
//! 1010111), distinguished by funct3, and vector loads/stores under
//! LOAD-FP/STORE-FP. Encodings outside these subsets fall back to
//! `.inst` with the right length (16-bit compressed, 32-bit base,
//! or the reserved >=48-bit length rule).
//!
//! Encodings were cross-checked against GNU as/objdump (binutils
//! riscv64-linux-gnu-as/objdump) for rv64gc and rv32gc, plus
//! -march=rv64g_zbb_zbs_zba for the bit-manipulation forms.

use crate::model::{InstrKind, Instruction};

fn reg(n: u32) -> String {
    const ABI: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];
    ABI[(n & 31) as usize].to_string()
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn vreg(n: u32) -> String {
    format!("v{}", n & 31)
}

fn freg(n: u32) -> String {
    format!("f{}", n & 31)
}

fn vmask(vm: u32) -> &'static str {
    if vm == 0 { ", v0.t" } else { "" }
}

// vtypei: vlmul[2:0], vsew[5:3], vta[6], vma[7]; bits above 7 are
// reserved in RVV 1.0 (they would set vill), as are vlmul=4 and
// vsew>3. Reserved values render as the bare immediate, as binutils does.
fn vtype_str(zimm: u32) -> String {
    let vlmul = zimm & 7;
    let vsew = (zimm >> 3) & 7;
    if zimm >> 8 != 0 || vlmul == 4 || vsew > 3 {
        return format!("{zimm}");
    }
    const SEW: [&str; 4] = ["e8", "e16", "e32", "e64"];
    const LMUL: [&str; 8] = ["m1", "m2", "m4", "m8", "", "mf8", "mf4", "mf2"];
    format!(
        "{}, {}, {}, {}",
        SEW[vsew as usize],
        LMUL[vlmul as usize],
        if (zimm >> 6) & 1 == 1 { "ta" } else { "tu" },
        if (zimm >> 7) & 1 == 1 { "ma" } else { "mu" },
    )
}

// Vector loads (LOAD-FP, opcode 0x07) and stores (STORE-FP, 0x27).
// Fields: nf[31:29], mew[28], mop[27:26], vm[25], lumop/vs2/rs2[24:20],
// rs1[19:15], width funct3[14:12] (0/5/6/7 = EEW 8/16/32/64, x16 if mew),
// vd/vs3[11:7]. mop: 0 unit-stride, 1 indexed-unordered, 2 strided,
// 3 indexed-ordered.
fn decode_vmem(word: u32, store: bool) -> Option<(String, String)> {
    let nf = (word >> 29) & 7;
    let mew = (word >> 28) & 1;
    let mop = (word >> 26) & 3;
    let vm = (word >> 25) & 1;
    let sub = (word >> 20) & 31;
    let base = (word >> 15) & 31;
    let eew = match (word >> 12) & 7 {
        0 => 8,
        5 => 16,
        6 => 32,
        7 => 64,
        _ => return None,
    } * if mew == 1 { 16 } else { 1 };
    let vd = vreg((word >> 7) & 31);
    let seg = nf + 1;
    let name: String = if !store {
        match mop {
            0 => match sub {
                // Whole-register loads; nf encodes 1/2/4/8 registers.
                0x08 => {
                    let n = match nf {
                        0 => 1,
                        1 => 2,
                        3 => 4,
                        7 => 8,
                        _ => return None,
                    };
                    if vm != 1 || mew != 0 {
                        return None;
                    }
                    if eew == 8 {
                        format!("vl{n}r.v")
                    } else {
                        format!("vl{n}re{eew}.v")
                    }
                }
                0x0b => {
                    if vm != 1 || mew != 0 || nf != 0 || eew != 8 {
                        return None;
                    }
                    "vlm.v".to_string()
                }
                0x10 => {
                    if nf != 0 && mew != 0 {
                        return None;
                    }
                    if nf == 0 {
                        format!("vle{eew}ff.v")
                    } else {
                        format!("vlseg{seg}e{eew}ff.v")
                    }
                }
                0x00 => {
                    if nf == 0 {
                        format!("vle{eew}.v")
                    } else if mew != 0 {
                        return None;
                    } else {
                        format!("vlseg{seg}e{eew}.v")
                    }
                }
                _ => return None,
            },
            1 => {
                if nf == 0 {
                    format!("vluxei{eew}.v")
                } else if mew != 0 {
                    return None;
                } else {
                    format!("vluxseg{seg}ei{eew}.v")
                }
            }
            2 => {
                if nf == 0 {
                    format!("vlse{eew}.v")
                } else if mew != 0 {
                    return None;
                } else {
                    format!("vlsseg{seg}e{eew}.v")
                }
            }
            _ => {
                if nf == 0 {
                    format!("vloxei{eew}.v")
                } else if mew != 0 {
                    return None;
                } else {
                    format!("vloxseg{seg}ei{eew}.v")
                }
            }
        }
    } else {
        match mop {
            0 => match sub {
                0x08 => {
                    let n = match nf {
                        0 => 1,
                        1 => 2,
                        3 => 4,
                        7 => 8,
                        _ => return None,
                    };
                    if vm != 1 || mew != 0 || eew != 8 {
                        return None;
                    }
                    format!("vs{n}r.v")
                }
                0x0b => {
                    if vm != 1 || mew != 0 || nf != 0 || eew != 8 {
                        return None;
                    }
                    "vsm.v".to_string()
                }
                0x00 => {
                    if nf == 0 {
                        format!("vse{eew}.v")
                    } else if mew != 0 {
                        return None;
                    } else {
                        format!("vsseg{seg}e{eew}.v")
                    }
                }
                _ => return None,
            },
            1 => {
                if nf == 0 {
                    format!("vsuxei{eew}.v")
                } else if mew != 0 {
                    return None;
                } else {
                    format!("vsuxseg{seg}ei{eew}.v")
                }
            }
            2 => {
                if nf == 0 {
                    format!("vsse{eew}.v")
                } else if mew != 0 {
                    return None;
                } else {
                    format!("vssseg{seg}e{eew}.v")
                }
            }
            _ => {
                if nf == 0 {
                    format!("vsoxei{eew}.v")
                } else if mew != 0 {
                    return None;
                } else {
                    format!("vsoxseg{seg}ei{eew}.v")
                }
            }
        }
    };
    let mask = vmask(vm);
    let ops = match mop {
        2 => format!("{vd}, 0({}), {}{}", reg(base), reg(sub), mask),
        1 | 3 => format!("{vd}, 0({}), {}{}", reg(base), vreg(sub), mask),
        _ => format!("{vd}, 0({}){}", reg(base), mask),
    };
    Some((name, ops))
}

// OP-V (opcode 0x57): funct6[31:26], vm[25], vs2[24:20], vs1/rs1/simm5
// [19:15], funct3[14:12], vd/rd[11:7]. funct3: 000 OPIVV, 001 OPFVV,
// 010 OPMVV, 011 OPIVI, 100 OPIVX, 101 OPFVF, 110 OPMVX, 111 OPCFG.
// Binary forms print `vd, vs2, vs1|rs1|imm|freg`; ternary multiply-add
// forms print `vd, vs1|rs1|freg, vs2`.
fn decode_vopv(word: u32) -> Option<(String, String)> {
    let funct6 = (word >> 26) & 63;
    let vm = (word >> 25) & 1;
    let vs2 = (word >> 20) & 31;
    let second = (word >> 15) & 31;
    let funct3 = (word >> 12) & 7;
    let rd = (word >> 7) & 31;
    let vd = vreg(rd);
    let vs2s = vreg(vs2);
    let vs1s = vreg(second);
    let mask = vmask(vm);
    let simm = crate::model::fmt_imm(sx(second as u64, 5));

    if funct3 == 7 {
        // OPCFG: bits31:30 = 11 is vsetivli, bit31 = 0 is vsetvli,
        // bits31:25 = 1000000 is vsetvl.
        if (word >> 31) & 1 == 0 {
            let zimm = (word >> 20) & 0x7ff;
            return Some((
                "vsetvli".to_string(),
                format!("{}, {}, {}", reg(rd), reg(second), vtype_str(zimm)),
            ));
        }
        if (word >> 30) & 3 == 3 {
            let zimm = (word >> 20) & 0x3ff;
            return Some((
                "vsetivli".to_string(),
                format!("{}, {}, {}", reg(rd), second, vtype_str(zimm)),
            ));
        }
        if (word >> 25) & 0x7f == 0b1000000 {
            return Some((
                "vsetvl".to_string(),
                format!("{}, {}, {}", reg(rd), reg(second), reg(vs2)),
            ));
        }
        return None;
    }

    // Second-operand rendering for the integer vector-scalar and
    // FP vector-scalar categories.
    let second_i = match funct3 {
        0 => vs1s.clone(),
        4 => reg(second),
        3 => simm.clone(),
        _ => vs1s.clone(),
    };
    let second_f = match funct3 {
        1 => vs1s.clone(),
        _ => freg(second),
    };

    // Integer carry/borrow and merge/move groups (funct6 010000-010011
    // is carry-in via v0 when vm=0; 010111 is vmerge/vmv).
    if matches!(funct3, 0 | 3 | 4) && matches!(funct6, 0x10..=0x13 | 0x17) {
        let sfx = match funct3 {
            0 => "vv",
            4 => "vx",
            _ => "vi",
        };
        if funct6 == 0x17 {
            if vm == 0 {
                return Some((
                    format!("vmerge.{sfx}m"),
                    format!("{vd}, {vs2s}, {second_i}, v0"),
                ));
            }
            if vs2 != 0 {
                return None;
            }
            let name = match funct3 {
                0 => "vmv.v.v",
                4 => "vmv.v.x",
                _ => "vmv.v.i",
            };
            return Some((name.to_string(), format!("{vd}, {second_i}")));
        }
        let (stem, ok) = match funct6 {
            0x10 => ("vadc", vm == 0),
            0x11 => ("vmadc", true),
            0x12 => ("vsbc", vm == 0 && funct3 != 3),
            _ => ("vmsbc", funct3 != 3),
        };
        if !ok {
            return None;
        }
        let name = if vm == 0 {
            format!("{stem}.{sfx}m")
        } else {
            format!("{stem}.{sfx}")
        };
        let ops = if vm == 0 {
            format!("{vd}, {vs2s}, {second_i}, v0")
        } else {
            format!("{vd}, {vs2s}, {second_i}")
        };
        return Some((name, ops));
    }

    // Whole-register moves under OPIVI (funct6 100111, vs1 field 0/1/3/7).
    if funct3 == 3 && funct6 == 0x27 && vm == 1 {
        let name = match second {
            0 => "vmv1r.v",
            1 => "vmv2r.v",
            3 => "vmv4r.v",
            7 => "vmv8r.v",
            _ => return None,
        };
        return Some((name.to_string(), format!("{vd}, {vs2s}")));
    }

    match funct3 {
        2 | 6 => {
            // OPMVV / OPMVX.
            let vx = funct3 == 6;
            if funct6 == 0x10 {
                if vx {
                    if vm != 1 || vs2 != 0 {
                        return None;
                    }
                    return Some(("vmv.s.x".to_string(), format!("{vd}, {}", reg(second))));
                }
                let name = match second {
                    0 if vm == 1 => {
                        return Some(("vmv.x.s".to_string(), format!("{}, {vs2s}", reg(rd))));
                    }
                    0x10 => "vcpop.m",
                    0x11 => "vfirst.m",
                    _ => return None,
                };
                return Some((name.to_string(), format!("{}, {vs2s}{mask}", reg(rd))));
            }
            if funct6 == 0x12 && !vx {
                let name = match second {
                    2 => "vzext.vf8",
                    3 => "vsext.vf8",
                    4 => "vzext.vf4",
                    5 => "vsext.vf4",
                    6 => "vzext.vf2",
                    7 => "vsext.vf2",
                    _ => return None,
                };
                return Some((name.to_string(), format!("{vd}, {vs2s}{mask}")));
            }
            if funct6 == 0x14 && !vx {
                let name = match second {
                    1 => "vmsbf.m",
                    2 => "vmsof.m",
                    3 => "vmsif.m",
                    0x10 => "viota.m",
                    0x11 => {
                        if vs2 != 0 {
                            return None;
                        }
                        return Some(("vid.v".to_string(), format!("{vd}{mask}")));
                    }
                    _ => return None,
                };
                return Some((name.to_string(), format!("{vd}, {vs2s}{mask}")));
            }
            if funct6 == 0x17 && !vx {
                if vm != 1 {
                    return None;
                }
                return Some(("vcompress.vm".to_string(), format!("{vd}, {vs2s}, {vs1s}")));
            }
            let ternary = matches!(
                funct6,
                0x29 | 0x2b | 0x2d | 0x2f | 0x3c | 0x3d | 0x3e | 0x3f
            );
            let name: String = if vx {
                let stem = match funct6 {
                    0x08 => "vaaddu",
                    0x09 => "vaadd",
                    0x0a => "vasubu",
                    0x0b => "vasub",
                    0x0e => "vslide1up",
                    0x0f => "vslide1down",
                    0x20 => "vdivu",
                    0x21 => "vdiv",
                    0x22 => "vremu",
                    0x23 => "vrem",
                    0x24 => "vmulhu",
                    0x25 => "vmul",
                    0x26 => "vmulhsu",
                    0x27 => "vmulh",
                    0x29 => "vmadd",
                    0x2b => "vnmsub",
                    0x2d => "vmacc",
                    0x2f => "vnmsac",
                    0x30 => "vwaddu",
                    0x31 => "vwadd",
                    0x32 => "vwsubu",
                    0x33 => "vwsub",
                    0x38 => "vwmulu",
                    0x3a => "vwmulsu",
                    0x3b => "vwmul",
                    0x3c => "vwmaccu",
                    0x3d => "vwmacc",
                    0x3e => "vwmaccus",
                    0x3f => "vwmaccsu",
                    0x34 => "vwaddu.wx",
                    0x35 => "vwadd.wx",
                    0x36 => "vwsubu.wx",
                    0x37 => "vwsub.wx",
                    _ => return None,
                };
                if stem.ends_with(".wx") {
                    stem.to_string()
                } else {
                    format!("{stem}.vx")
                }
            } else {
                match funct6 {
                    0x00 => "vredsum.vs",
                    0x01 => "vredand.vs",
                    0x02 => "vredor.vs",
                    0x03 => "vredxor.vs",
                    0x04 => "vredminu.vs",
                    0x05 => "vredmin.vs",
                    0x06 => "vredmaxu.vs",
                    0x07 => "vredmax.vs",
                    0x18 => "vmandn.mm",
                    0x19 => "vmand.mm",
                    0x1a => "vmor.mm",
                    0x1b => "vmxor.mm",
                    0x1c => "vmorn.mm",
                    0x1d => "vmnand.mm",
                    0x1e => "vmnor.mm",
                    0x1f => "vmxnor.mm",
                    0x34 => "vwaddu.wv",
                    0x35 => "vwadd.wv",
                    0x36 => "vwsubu.wv",
                    0x37 => "vwsub.wv",
                    _ => {
                        let stem = match funct6 {
                            0x08 => "vaaddu",
                            0x09 => "vaadd",
                            0x0a => "vasubu",
                            0x0b => "vasub",
                            0x20 => "vdivu",
                            0x21 => "vdiv",
                            0x22 => "vremu",
                            0x23 => "vrem",
                            0x24 => "vmulhu",
                            0x25 => "vmul",
                            0x26 => "vmulhsu",
                            0x27 => "vmulh",
                            0x29 => "vmadd",
                            0x2b => "vnmsub",
                            0x2d => "vmacc",
                            0x2f => "vnmsac",
                            0x30 => "vwaddu",
                            0x31 => "vwadd",
                            0x32 => "vwsubu",
                            0x33 => "vwsub",
                            0x38 => "vwmulu",
                            0x3a => "vwmulsu",
                            0x3b => "vwmul",
                            0x3c => "vwmaccu",
                            0x3d => "vwmacc",
                            0x3f => "vwmaccsu",
                            _ => return None,
                        };
                        return Some((
                            format!("{stem}.vv"),
                            if ternary {
                                format!("{vd}, {vs1s}, {vs2s}{mask}")
                            } else {
                                format!("{vd}, {vs2s}, {vs1s}{mask}")
                            },
                        ));
                    }
                }
                .to_string()
            };
            let second_op = if vx { reg(second) } else { vs1s.clone() };
            let ops = if ternary {
                format!("{vd}, {second_op}, {vs2s}{mask}")
            } else {
                format!("{vd}, {vs2s}, {second_op}{mask}")
            };
            Some((name, ops))
        }
        1 | 5 => {
            // OPFVV / OPFVF.
            let vf = funct3 == 5;
            if funct6 == 0x10 {
                if vm != 1 {
                    return None;
                }
                if vf {
                    if vs2 != 0 {
                        return None;
                    }
                    return Some(("vfmv.s.f".to_string(), format!("{vd}, {}", freg(second))));
                }
                if second != 0 {
                    return None;
                }
                return Some(("vfmv.f.s".to_string(), format!("{}, {vs2s}", reg(rd))));
            }
            if funct6 == 0x17 && vf {
                if vm == 0 {
                    return Some((
                        "vfmerge.vfm".to_string(),
                        format!("{vd}, {vs2s}, {}, v0", freg(second)),
                    ));
                }
                if vs2 != 0 {
                    return None;
                }
                return Some(("vfmv.v.f".to_string(), format!("{vd}, {}", freg(second))));
            }
            if funct6 == 0x12 && !vf {
                let name = match second {
                    0x00 => "vfcvt.xu.f.v",
                    0x01 => "vfcvt.x.f.v",
                    0x02 => "vfcvt.f.xu.v",
                    0x03 => "vfcvt.f.x.v",
                    0x06 => "vfcvt.rtz.xu.f.v",
                    0x07 => "vfcvt.rtz.x.f.v",
                    0x08 => "vfwcvt.xu.f.v",
                    0x09 => "vfwcvt.x.f.v",
                    0x0a => "vfwcvt.f.xu.v",
                    0x0b => "vfwcvt.f.x.v",
                    0x0c => "vfwcvt.f.f.v",
                    0x0e => "vfwcvt.rtz.xu.f.v",
                    0x0f => "vfwcvt.rtz.x.f.v",
                    0x10 => "vfncvt.xu.f.w",
                    0x11 => "vfncvt.x.f.w",
                    0x12 => "vfncvt.f.xu.w",
                    0x13 => "vfncvt.f.x.w",
                    0x14 => "vfncvt.f.f.w",
                    0x15 => "vfncvt.rod.f.f.w",
                    0x16 => "vfncvt.rtz.xu.f.w",
                    0x17 => "vfncvt.rtz.x.f.w",
                    _ => return None,
                };
                return Some((name.to_string(), format!("{vd}, {vs2s}{mask}")));
            }
            if funct6 == 0x13 && !vf {
                let name = match second {
                    0x00 => "vfsqrt.v",
                    0x04 => "vfrsqrt7.v",
                    0x05 => "vfrec7.v",
                    0x10 => "vfclass.v",
                    _ => return None,
                };
                return Some((name.to_string(), format!("{vd}, {vs2s}{mask}")));
            }
            let ternary = matches!(funct6, 0x28..=0x2f | 0x3c..=0x3f);
            let sfx = if vf { "vf" } else { "vv" };
            let name: String = match funct6 {
                0x00 => format!("vfadd.{sfx}"),
                0x02 => format!("vfsub.{sfx}"),
                0x04 => format!("vfmin.{sfx}"),
                0x06 => format!("vfmax.{sfx}"),
                0x08 => format!("vfsgnj.{sfx}"),
                0x09 => format!("vfsgnjn.{sfx}"),
                0x0a => format!("vfsgnjx.{sfx}"),
                0x18 => format!("vmfeq.{sfx}"),
                0x19 => format!("vmfle.{sfx}"),
                0x1b => format!("vmflt.{sfx}"),
                0x1c => format!("vmfne.{sfx}"),
                0x20 => format!("vfdiv.{sfx}"),
                0x24 => format!("vfmul.{sfx}"),
                0x28 => format!("vfmadd.{sfx}"),
                0x29 => format!("vfnmadd.{sfx}"),
                0x2a => format!("vfmsub.{sfx}"),
                0x2b => format!("vfnmsub.{sfx}"),
                0x2c => format!("vfmacc.{sfx}"),
                0x2d => format!("vfnmacc.{sfx}"),
                0x2e => format!("vfmsac.{sfx}"),
                0x2f => format!("vfnmsac.{sfx}"),
                0x30 => format!("vfwadd.{sfx}"),
                0x32 => format!("vfwsub.{sfx}"),
                0x38 => format!("vfwmul.{sfx}"),
                0x3c => format!("vfwmacc.{sfx}"),
                0x3d => format!("vfwnmacc.{sfx}"),
                0x3e => format!("vfwmsac.{sfx}"),
                0x3f => format!("vfwnmsac.{sfx}"),
                0x34 => format!("vfwadd.w{}", if vf { "f" } else { "v" }),
                0x36 => format!("vfwsub.w{}", if vf { "f" } else { "v" }),
                0x0e if vf => "vfslide1up.vf".to_string(),
                0x0f if vf => "vfslide1down.vf".to_string(),
                0x1d if vf => "vmfgt.vf".to_string(),
                0x1f if vf => "vmfge.vf".to_string(),
                0x21 if vf => "vfrdiv.vf".to_string(),
                0x27 if vf => "vfrsub.vf".to_string(),
                0x01 if !vf => "vfredusum.vs".to_string(),
                0x03 if !vf => "vfredosum.vs".to_string(),
                0x05 if !vf => "vfredmin.vs".to_string(),
                0x07 if !vf => "vfredmax.vs".to_string(),
                0x31 if !vf => "vfwredusum.vs".to_string(),
                0x33 if !vf => "vfwredosum.vs".to_string(),
                _ => return None,
            };
            let ops = if ternary {
                format!("{vd}, {second_f}, {vs2s}{mask}")
            } else {
                format!("{vd}, {vs2s}, {second_f}{mask}")
            };
            Some((name, ops))
        }
        0 | 3 | 4 => {
            // OPIVV / OPIVI / OPIVX (carry and merge groups handled above).
            let sfx = match funct3 {
                0 => "vv",
                4 => "vx",
                _ => "vi",
            };
            if funct6 == 0x0e && funct3 == 0 {
                return Some((
                    "vrgatherei16.vv".to_string(),
                    format!("{vd}, {vs2s}, {vs1s}{mask}"),
                ));
            }
            if matches!(funct6, 0x2c..=0x2f) {
                let stem = match funct6 {
                    0x2c => "vnsrl",
                    0x2d => "vnsra",
                    0x2e => "vnclipu",
                    0x2f => "vnclip",
                    _ => return None,
                };
                // vnsra/vnclip narrow forms exist in all three categories.
                let second_op = match funct3 {
                    0 => vs1s.clone(),
                    4 => reg(second),
                    _ => simm.clone(),
                };
                let wsfx = match funct3 {
                    0 => "v",
                    4 => "x",
                    _ => "i",
                };
                return Some((
                    format!("{stem}.w{wsfx}"),
                    format!("{vd}, {vs2s}, {second_op}{mask}"),
                ));
            }
            let stem = match (funct3, funct6) {
                (_, 0x00) => "vadd",
                (0, 0x02) | (4, 0x02) => "vsub",
                (4, 0x03) | (3, 0x03) => "vrsub",
                (_, 0x04) if funct3 != 3 => "vminu",
                (_, 0x05) if funct3 != 3 => "vmin",
                (_, 0x06) if funct3 != 3 => "vmaxu",
                (_, 0x07) if funct3 != 3 => "vmax",
                (_, 0x09) => "vand",
                (_, 0x0a) => "vor",
                (_, 0x0b) => "vxor",
                (_, 0x0c) => "vrgather",
                (4, 0x0e) | (3, 0x0e) => "vslideup",
                (4, 0x0f) | (3, 0x0f) => "vslidedown",
                (_, 0x18) => "vmseq",
                (_, 0x19) => "vmsne",
                (0, 0x1a) | (4, 0x1a) => "vmsltu",
                (0, 0x1b) | (4, 0x1b) => "vmslt",
                (_, 0x1c) => "vmsleu",
                (_, 0x1d) => "vmsle",
                (4, 0x1e) | (3, 0x1e) => "vmsgtu",
                (4, 0x1f) | (3, 0x1f) => "vmsgt",
                (_, 0x20) => "vsaddu",
                (_, 0x21) => "vsadd",
                (0, 0x22) | (4, 0x22) => "vssubu",
                (0, 0x23) | (4, 0x23) => "vssub",
                (_, 0x25) => "vsll",
                (0, 0x27) | (4, 0x27) => "vsmul",
                (_, 0x28) => "vsrl",
                (_, 0x29) => "vsra",
                (_, 0x2a) => "vssrl",
                (_, 0x2b) => "vssra",
                (0, 0x30) => "vwredsumu.vs",
                (0, 0x31) => "vwredsum.vs",
                _ => return None,
            };
            let name = if stem.ends_with(".vs") {
                stem.to_string()
            } else {
                format!("{stem}.{sfx}")
            };
            Some((name, format!("{vd}, {vs2s}, {second_i}{mask}")))
        }
        _ => None,
    }
}

fn sext(value: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((value << shift) as i32) >> shift
}

/// RVC (compressed 16-bit) decoder. Returns None for reserved/hint
/// encodings that stay `.inst`; the sweep still advances by 2 bytes.
fn decode_compressed(h: u16, addr: u64, is64: bool) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String| {
        Some(Instruction::new(
            addr,
            h.to_le_bytes().to_vec(),
            mnemonic,
            &operands,
        ))
    };
    let rd_full = ((h >> 7) & 31) as u32;
    let rs2_full = ((h >> 2) & 31) as u32;
    let rd_p = ((h >> 2) & 7) as u32;
    let rs1_p = ((h >> 7) & 7) as u32;
    let creg = |n: u32| reg(8 + (n & 7));
    let cfreg = |n: u32| freg(8 + (n & 7));
    let funct3 = (h >> 13) & 7;
    match h & 3 {
        // Quadrant 0.
        0 => match funct3 {
            0 => {
                // C.ADDI4SPN: nzuimm[5:4|9:6|2|3] = inst[12:11|10:7|6|5].
                let imm = ((((h >> 11) & 3) as u32) << 4)
                    | ((((h >> 7) & 0xf) as u32) << 6)
                    | ((((h >> 6) & 1) as u32) << 2)
                    | ((((h >> 5) & 1) as u32) << 3);
                if imm == 0 {
                    return None;
                }
                mk(
                    "c.addi4spn",
                    format!("{}, sp, {}", creg(rd_p), crate::model::fmt_imm(imm as i64)),
                )
            }
            1 => {
                // C.FLD: uimm[5:3] = inst[12:10], uimm[7:6] = inst[6:5].
                let imm = ((((h >> 10) & 7) as u32) << 3) | ((((h >> 5) & 3) as u32) << 6);
                mk(
                    "c.fld",
                    format!(
                        "{}, {}({})",
                        cfreg(rd_p),
                        crate::model::fmt_imm(imm as i64),
                        creg(rs1_p)
                    ),
                )
            }
            2 => {
                let imm = ((((h >> 10) & 7) as u32) << 3)
                    | ((((h >> 6) & 1) as u32) << 2)
                    | ((((h >> 5) & 1) as u32) << 6);
                mk(
                    "c.lw",
                    format!(
                        "{}, {}({})",
                        creg(rd_p),
                        crate::model::fmt_imm(imm as i64),
                        creg(rs1_p)
                    ),
                )
            }
            3 => {
                if is64 {
                    let imm = ((((h >> 10) & 7) as u32) << 3) | ((((h >> 5) & 3) as u32) << 6);
                    mk(
                        "c.ld",
                        format!(
                            "{}, {}({})",
                            creg(rd_p),
                            crate::model::fmt_imm(imm as i64),
                            creg(rs1_p)
                        ),
                    )
                } else {
                    let imm = ((((h >> 10) & 7) as u32) << 3)
                        | ((((h >> 6) & 1) as u32) << 2)
                        | ((((h >> 5) & 1) as u32) << 6);
                    mk(
                        "c.flw",
                        format!(
                            "{}, {}({})",
                            cfreg(rd_p),
                            crate::model::fmt_imm(imm as i64),
                            creg(rs1_p)
                        ),
                    )
                }
            }
            5 => {
                // C.FSD.
                let imm = ((((h >> 10) & 7) as u32) << 3) | ((((h >> 5) & 3) as u32) << 6);
                mk(
                    "c.fsd",
                    format!(
                        "{}, {}({})",
                        cfreg(rd_p),
                        crate::model::fmt_imm(imm as i64),
                        creg(rs1_p)
                    ),
                )
            }
            6 | 7 => {
                // C.SW / C.SD (RV64).
                let imm = ((((h >> 10) & 7) as u32) << 3)
                    | ((((h >> 6) & 1) as u32) << 2)
                    | ((((h >> 5) & 1) as u32) << 6);
                if funct3 == 7 && !is64 {
                    // RV32 C.FSW.
                    return mk(
                        "c.fsw",
                        format!(
                            "{}, {}({})",
                            cfreg(rd_p),
                            crate::model::fmt_imm(imm as i64),
                            creg(rs1_p)
                        ),
                    );
                }
                mk(
                    if funct3 == 7 { "c.sd" } else { "c.sw" },
                    format!(
                        "{}, {}({})",
                        creg(rd_p),
                        crate::model::fmt_imm(imm as i64),
                        creg(rs1_p)
                    ),
                )
            }
            _ => None,
        },
        // Quadrant 1.
        1 => match funct3 {
            0 => {
                let imm = sext(
                    ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32),
                    6,
                );
                if h == 0x0001 {
                    return mk("c.nop", String::new());
                }
                mk(
                    "c.addi",
                    format!("{}, {}", reg(rd_full), crate::model::fmt_imm(imm as i64)),
                )
            }
            1 => {
                if is64 {
                    let imm = sext(
                        ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32),
                        6,
                    );
                    if rd_full == 0 {
                        return None;
                    }
                    mk(
                        "c.addiw",
                        format!("{}, {}", reg(rd_full), crate::model::fmt_imm(imm as i64)),
                    )
                } else {
                    let imm = cj_imm(h, addr);
                    let target = (addr as i64 + imm as i64) as u64;
                    let mut ins = Instruction::new(
                        addr,
                        h.to_le_bytes().to_vec(),
                        "c.jal",
                        &format!("0x{target:X}"),
                    );
                    ins.target = Some(target);
                    ins.kind = InstrKind::Call;
                    Some(ins)
                }
            }
            2 => {
                let imm = sext(
                    ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32),
                    6,
                );
                mk(
                    "c.li",
                    format!("{}, {}", reg(rd_full), crate::model::fmt_imm(imm as i64)),
                )
            }
            3 => {
                if rd_full == 2 {
                    let imm = ((((h >> 12) & 1) as u32) << 9)
                        | ((((h >> 6) & 1) as u32) << 4)
                        | ((((h >> 5) & 1) as u32) << 6)
                        | ((((h >> 3) & 3) as u32) << 7)
                        | ((((h >> 2) & 1) as u32) << 5);
                    let v = sext(imm, 10);
                    if v == 0 {
                        return None;
                    }
                    mk(
                        "c.addi16sp",
                        format!("sp, {}", crate::model::fmt_imm(v as i64)),
                    )
                } else {
                    let imm6 = ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32);
                    if imm6 == 0 || rd_full == 0 {
                        return None;
                    }
                    let v = sext(imm6, 6);
                    mk(
                        "c.lui",
                        format!("{}, {}", reg(rd_full), crate::model::fmt_imm(v as i64)),
                    )
                }
            }
            4 => {
                let sub = (h >> 10) & 3;
                match sub {
                    0 | 1 => {
                        let shamt = ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32);
                        if !is64 && shamt >= 32 {
                            return None;
                        }
                        mk(
                            if sub == 0 { "c.srli" } else { "c.srai" },
                            format!("{}, {}", creg(rs1_p), crate::model::fmt_imm(shamt as i64)),
                        )
                    }
                    2 => {
                        let imm = sext(
                            ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32),
                            6,
                        );
                        mk(
                            "c.andi",
                            format!("{}, {}", creg(rs1_p), crate::model::fmt_imm(imm as i64)),
                        )
                    }
                    _ => {
                        let rs2 = ((h >> 2) & 7) as u32;
                        let bit12 = (h >> 12) & 1;
                        let op = (h >> 5) & 3;
                        let name = match (bit12, op) {
                            (0, 0) => "c.sub",
                            (0, 1) => "c.xor",
                            (0, 2) => "c.or",
                            (0, 3) => "c.and",
                            (1, 0) if is64 => "c.subw",
                            (1, 1) if is64 => "c.addw",
                            _ => return None,
                        };
                        mk(name, format!("{}, {}", creg(rs1_p), creg(rs2)))
                    }
                }
            }
            5 => {
                let imm = cj_imm(h, addr);
                let target = (addr as i64 + imm as i64) as u64;
                let mut ins = Instruction::new(
                    addr,
                    h.to_le_bytes().to_vec(),
                    "c.j",
                    &format!("0x{target:X}"),
                );
                ins.target = Some(target);
                ins.kind = InstrKind::Jump;
                Some(ins)
            }
            6 | 7 => {
                let imm = ((((h >> 12) & 1) as u32) << 8)
                    | ((((h >> 10) & 3) as u32) << 3)
                    | ((((h >> 5) & 3) as u32) << 6)
                    | ((((h >> 3) & 3) as u32) << 1)
                    | ((((h >> 2) & 1) as u32) << 5);
                let off = sext(imm, 9);
                let target = (addr as i64 + off as i64) as u64;
                let mut ins = Instruction::new(
                    addr,
                    h.to_le_bytes().to_vec(),
                    if funct3 == 6 { "c.beqz" } else { "c.bnez" },
                    &format!("{}, 0x{target:X}", creg(rs1_p)),
                );
                ins.target = Some(target);
                ins.kind = InstrKind::CondJump;
                Some(ins)
            }
            _ => None,
        },
        // Quadrant 2.
        2 => match funct3 {
            0 => {
                let shamt = ((((h >> 12) & 1) as u32) << 5) | (((h >> 2) & 31) as u32);
                if !is64 && shamt >= 32 {
                    return None;
                }
                mk(
                    "c.slli",
                    format!("{}, {}", reg(rd_full), crate::model::fmt_imm(shamt as i64)),
                )
            }
            1 => {
                let off = ((((h >> 12) & 1) as u32) << 5)
                    | ((((h >> 5) & 3) as u32) << 3)
                    | ((((h >> 2) & 7) as u32) << 6);
                mk(
                    "c.fldsp",
                    format!(
                        "{}, {}(sp)",
                        freg(rd_full),
                        crate::model::fmt_imm(off as i64)
                    ),
                )
            }
            2 => {
                if rd_full == 0 {
                    return None;
                }
                let off = ((((h >> 12) & 1) as u32) << 5)
                    | ((((h >> 4) & 7) as u32) << 2)
                    | ((((h >> 2) & 3) as u32) << 6);
                mk(
                    "c.lwsp",
                    format!(
                        "{}, {}(sp)",
                        reg(rd_full),
                        crate::model::fmt_imm(off as i64)
                    ),
                )
            }
            3 => {
                if !is64 {
                    let off = ((((h >> 12) & 1) as u32) << 5)
                        | ((((h >> 4) & 7) as u32) << 2)
                        | ((((h >> 2) & 3) as u32) << 6);
                    return mk(
                        "c.flwsp",
                        format!(
                            "{}, {}(sp)",
                            freg(rd_full),
                            crate::model::fmt_imm(off as i64)
                        ),
                    );
                }
                let off = ((((h >> 12) & 1) as u32) << 5)
                    | ((((h >> 5) & 3) as u32) << 3)
                    | ((((h >> 2) & 7) as u32) << 6);
                if rd_full == 0 {
                    return None;
                }
                mk(
                    "c.ldsp",
                    format!(
                        "{}, {}(sp)",
                        reg(rd_full),
                        crate::model::fmt_imm(off as i64)
                    ),
                )
            }
            4 => {
                let bit12 = (h >> 12) & 1;
                if bit12 == 0 {
                    if rs2_full == 0 {
                        if rd_full == 0 {
                            return None;
                        }
                        let mut ins =
                            Instruction::new(addr, h.to_le_bytes().to_vec(), "c.jr", &reg(rd_full));
                        ins.kind = if rd_full == 1 {
                            InstrKind::Ret
                        } else {
                            InstrKind::Jump
                        };
                        return Some(ins);
                    }
                    mk("c.mv", format!("{}, {}", reg(rd_full), reg(rs2_full)))
                } else if rd_full == 0 && rs2_full == 0 {
                    mk("c.ebreak", String::new())
                } else if rs2_full == 0 {
                    if rd_full == 0 {
                        return None;
                    }
                    let mut ins =
                        Instruction::new(addr, h.to_le_bytes().to_vec(), "c.jalr", &reg(rd_full));
                    ins.kind = InstrKind::Call;
                    Some(ins)
                } else {
                    mk("c.add", format!("{}, {}", reg(rd_full), reg(rs2_full)))
                }
            }
            5 => {
                let off = ((((h >> 10) & 7) as u32) << 3) | ((((h >> 7) & 7) as u32) << 6);
                mk(
                    "c.fsdsp",
                    format!(
                        "{}, {}(sp)",
                        freg(rs2_full),
                        crate::model::fmt_imm(off as i64)
                    ),
                )
            }
            6 | 7 => {
                let sw_off = ((((h >> 9) & 0xf) as u32) << 2) | ((((h >> 7) & 3) as u32) << 6);
                let sd_off = ((((h >> 10) & 7) as u32) << 3) | ((((h >> 7) & 7) as u32) << 6);
                if funct3 == 7 && !is64 {
                    return mk(
                        "c.fswsp",
                        format!(
                            "{}, {}(sp)",
                            freg(rs2_full),
                            crate::model::fmt_imm(sw_off as i64)
                        ),
                    );
                }
                let off = if funct3 == 7 { sd_off } else { sw_off };
                mk(
                    if funct3 == 7 { "c.sdsp" } else { "c.swsp" },
                    format!(
                        "{}, {}(sp)",
                        reg(rs2_full),
                        crate::model::fmt_imm(off as i64)
                    ),
                )
            }
            _ => None,
        },
        _ => None,
    }
}

fn cj_imm(h: u16, _addr: u64) -> i32 {
    let raw = ((((h >> 12) & 1) as u32) << 11)
        | ((((h >> 11) & 1) as u32) << 4)
        | ((((h >> 9) & 3) as u32) << 8)
        | ((((h >> 8) & 1) as u32) << 10)
        | ((((h >> 7) & 1) as u32) << 6)
        | ((((h >> 6) & 1) as u32) << 7)
        | ((((h >> 3) & 7) as u32) << 1)
        | ((((h >> 2) & 1) as u32) << 5);
    sext(raw, 12)
}

/// Scalar F/D load/store under LOAD-FP/STORE-FP (funct3 010/011);
/// vector loads/stores (other widths) are handled by decode_vmem.
fn decode_fp_mem(word: u32, _is64: bool) -> Option<(String, String)> {
    let funct3 = (word >> 12) & 7;
    let rd = (word >> 7) & 31;
    let rs1 = (word >> 15) & 31;
    let rs2 = (word >> 20) & 31;
    let load = (word & 0x7f) == 0x07;
    let name = match funct3 {
        2 => {
            if load {
                "flw"
            } else {
                "fsw"
            }
        }
        3 => {
            if load {
                "fld"
            } else {
                "fsd"
            }
        }
        _ => return None,
    };
    if load {
        let imm = sx((word >> 20) as u64, 12);
        Some((
            name.to_string(),
            format!("{}, {}({})", freg(rd), crate::model::fmt_imm(imm), reg(rs1)),
        ))
    } else {
        let raw = (((word >> 25) & 0x7f) << 5) | ((word >> 7) & 0x1f);
        let imm = sx(raw as u64, 12);
        Some((
            name.to_string(),
            format!(
                "{}, {}({})",
                freg(rs2),
                crate::model::fmt_imm(imm),
                reg(rs1)
            ),
        ))
    }
}

/// OP-FP (0x53) scalar F/D instructions.
fn decode_fp_op(word: u32, is64: bool) -> Option<(String, String)> {
    let funct5 = (word >> 27) & 31;
    let fmt = (word >> 25) & 3;
    let sfx = match fmt {
        0 => "s",
        1 => "d",
        _ => return None,
    };
    let rd = (word >> 7) & 31;
    let rs1 = (word >> 15) & 31;
    let rs2 = (word >> 20) & 31;
    let funct3 = (word >> 12) & 7;
    let f2 = |a: u32, b: u32| format!("{}, {}", freg(a), freg(b));
    let f3 = |a: u32, b: u32, c: u32| format!("{}, {}, {}", freg(a), freg(b), freg(c));
    Some(match funct5 {
        0x00 => (format!("fadd.{sfx}"), f3(rd, rs1, rs2)),
        0x01 => (format!("fsub.{sfx}"), f3(rd, rs1, rs2)),
        0x02 => (format!("fmul.{sfx}"), f3(rd, rs1, rs2)),
        0x03 => (format!("fdiv.{sfx}"), f3(rd, rs1, rs2)),
        0x04 => {
            let name = match funct3 {
                0 => "fsgnj",
                1 => "fsgnjn",
                2 => "fsgnjx",
                _ => return None,
            };
            (format!("{name}.{sfx}"), f3(rd, rs1, rs2))
        }
        0x05 => {
            let name = match funct3 {
                0 => "fmin",
                1 => "fmax",
                _ => return None,
            };
            (format!("{name}.{sfx}"), f3(rd, rs1, rs2))
        }
        0x08 => {
            let src = match rs2 & 3 {
                0 => "s",
                1 => "d",
                2 => "h",
                _ => "q",
            };
            if src == sfx {
                return None;
            }
            (format!("fcvt.{sfx}.{src}"), f2(rd, rs1))
        }
        0x0b => {
            if rs2 != 0 {
                return None;
            }
            (format!("fsqrt.{sfx}"), f2(rd, rs1))
        }
        0x14 => {
            let name = match funct3 {
                2 => format!("feq.{sfx}"),
                1 => format!("flt.{sfx}"),
                0 => format!("fle.{sfx}"),
                _ => return None,
            };
            (name, format!("{}, {}, {}", reg(rd), freg(rs1), freg(rs2)))
        }
        0x18 => {
            let from = match rs2 {
                0 => "w",
                1 => "wu",
                2 if is64 => "l",
                3 if is64 => "lu",
                _ => return None,
            };
            (
                format!("fcvt.{from}.{sfx}"),
                format!("{}, {}", reg(rd), freg(rs1)),
            )
        }
        0x1a => {
            let to = match rs2 {
                0 => "w",
                1 => "wu",
                2 if is64 => "l",
                3 if is64 => "lu",
                _ => return None,
            };
            (
                format!("fcvt.{sfx}.{to}"),
                format!("{}, {}", freg(rd), reg(rs1)),
            )
        }
        0x1c => {
            if rs2 != 0 {
                return None;
            }
            match funct3 {
                0 => {
                    let name = if sfx == "s" { "fmv.x.w" } else { "fmv.x.d" };
                    (name.to_string(), format!("{}, {}", reg(rd), freg(rs1)))
                }
                1 => (
                    format!("fclass.{sfx}"),
                    format!("{}, {}", reg(rd), freg(rs1)),
                ),
                _ => return None,
            }
        }
        0x1e => {
            if rs2 != 0 || funct3 != 0 {
                return None;
            }
            let name = if sfx == "s" { "fmv.w.x" } else { "fmv.d.x" };
            (name.to_string(), format!("{}, {}", freg(rd), reg(rs1)))
        }
        _ => return None,
    })
}

/// A extension (0x2f): LR/SC and AMO operations.
fn decode_amo(word: u32, is64: bool) -> Option<(String, String)> {
    let funct5 = (word >> 27) & 31;
    let aq = (word >> 26) & 1;
    let rl = (word >> 25) & 1;
    let rs2 = (word >> 20) & 31;
    let rs1 = (word >> 15) & 31;
    let funct3 = (word >> 12) & 7;
    let rd = (word >> 7) & 31;
    let width = match funct3 {
        2 => "w",
        3 if is64 => "d",
        _ => return None,
    };
    let base = match funct5 {
        0x02 => "lr",
        0x03 => "sc",
        0x01 => "amoswap",
        0x00 => "amoadd",
        0x04 => "amoxor",
        0x0c => "amoand",
        0x08 => "amoor",
        0x10 => "amomin",
        0x14 => "amomax",
        0x18 => "amominu",
        0x1c => "amomaxu",
        _ => return None,
    };
    if funct5 == 0x02 && rs2 != 0 {
        return None;
    }
    let suffix = match (aq, rl) {
        (0, 0) => "",
        (1, 0) => ".aq",
        (0, 1) => ".rl",
        _ => ".aqrl",
    };
    let name = format!("{base}.{width}{suffix}");
    let ops = if funct5 == 0x02 {
        format!("{}, ({})", reg(rd), reg(rs1))
    } else {
        format!("{}, {}, ({})", reg(rd), reg(rs2), reg(rs1))
    };
    Some((name, ops))
}

fn decode(word: u32, addr: u64, is64: bool) -> Option<Instruction> {
    let opcode = word & 0x7f;
    let rd = (word >> 7) & 31;
    let funct3 = (word >> 12) & 7;
    let rs1 = (word >> 15) & 31;
    let rs2 = (word >> 20) & 31;
    let funct7 = word >> 25;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let imm_i = sx((word >> 20) as u64, 12);
    if opcode == 0x57 || opcode == 0x07 || opcode == 0x27 {
        let decoded = if opcode == 0x57 {
            decode_vopv(word)
        } else if matches!(funct3, 2 | 3) {
            decode_fp_mem(word, is64)
        } else {
            decode_vmem(word, opcode == 0x27)
        };
        return match decoded {
            Some((name, operands)) => mk(&name, operands, InstrKind::Normal, None),
            None => None,
        };
    }
    if opcode == 0x53 {
        return match decode_fp_op(word, is64) {
            Some((name, operands)) => mk(&name, operands, InstrKind::Normal, None),
            None => None,
        };
    }
    if matches!(opcode, 0x43 | 0x47 | 0x4b | 0x4f) {
        let fmt = (word >> 25) & 3;
        let sfx = match fmt {
            0 => "s",
            1 => "d",
            _ => return None,
        };
        let name = match opcode {
            0x43 => "fmadd",
            0x47 => "fmsub",
            0x4b => "fnmsub",
            _ => "fnmadd",
        };
        let rd = (word >> 7) & 31;
        let rs1 = (word >> 15) & 31;
        let rs2 = (word >> 20) & 31;
        let rs3 = (word >> 27) & 31;
        return mk(
            &format!("{name}.{sfx}"),
            format!("{}, {}, {}, {}", freg(rd), freg(rs1), freg(rs2), freg(rs3)),
            InstrKind::Normal,
            None,
        );
    }
    if opcode == 0x2f {
        return match decode_amo(word, is64) {
            Some((name, operands)) => mk(&name, operands, InstrKind::Normal, None),
            None => None,
        };
    }
    match opcode {
        0x13 | 0x1b => {
            // OP-IMM / OP-IMM-32
            if word == 0x0000_0013 {
                return mk("nop", String::new(), InstrKind::Nop, None);
            }
            if opcode == 0x13 && funct3 == 1 {
                let top12 = word >> 20;
                let name = match top12 {
                    0x600 => Some("clz"),
                    0x601 => Some("ctz"),
                    0x602 => Some("cpop"),
                    0x604 => Some("sext.b"),
                    0x605 => Some("sext.h"),
                    _ => None,
                };
                if let Some(n) = name {
                    return mk(
                        n,
                        format!("{}, {}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                let funct6 = word >> 26;
                let names = match funct6 {
                    0x0a => Some("bseti"),
                    0x12 => Some("bclri"),
                    0x1a => Some("binvi"),
                    _ => None,
                };
                if let Some(n) = names {
                    let shamt = (word >> 20) & if is64 { 63 } else { 31 };
                    if !is64 && (word >> 25) & 1 != 0 {
                        return None;
                    }
                    return mk(
                        n,
                        format!(
                            "{}, {}, {}",
                            reg(rd),
                            reg(rs1),
                            crate::model::fmt_imm(shamt as i64)
                        ),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            if opcode == 0x13 && funct3 == 5 {
                let top12 = word >> 20;
                if top12 == 0x287 {
                    return mk(
                        "orc.b",
                        format!("{}, {}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                if (is64 && top12 == 0x6b8) || (!is64 && top12 == 0x698) {
                    return mk(
                        "rev8",
                        format!("{}, {}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                let funct6 = word >> 26;
                if funct6 == 0x12 {
                    let shamt = (word >> 20) & if is64 { 63 } else { 31 };
                    if !is64 && (word >> 25) & 1 != 0 {
                        return None;
                    }
                    return mk(
                        "bexti",
                        format!(
                            "{}, {}, {}",
                            reg(rd),
                            reg(rs1),
                            crate::model::fmt_imm(shamt as i64)
                        ),
                        InstrKind::Normal,
                        None,
                    );
                }
                if funct6 == 0x18 {
                    let shamt = (word >> 20) & if is64 { 63 } else { 31 };
                    if !is64 && (word >> 25) & 1 != 0 {
                        return None;
                    }
                    return mk(
                        "rori",
                        format!(
                            "{}, {}, {}",
                            reg(rd),
                            reg(rs1),
                            crate::model::fmt_imm(shamt as i64)
                        ),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            if opcode == 0x1b {
                if funct3 == 1 {
                    let name = match word >> 20 {
                        0x600 => Some("clzw"),
                        0x601 => Some("ctzw"),
                        0x602 => Some("cpopw"),
                        _ => None,
                    };
                    if let Some(n) = name {
                        return mk(
                            n,
                            format!("{}, {}", reg(rd), reg(rs1)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                }
                if funct3 == 5 && (word >> 26) == 0x18 {
                    let shamt = (word >> 20) & 31;
                    return mk(
                        "roriw",
                        format!(
                            "{}, {}, {}",
                            reg(rd),
                            reg(rs1),
                            crate::model::fmt_imm(shamt as i64)
                        ),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            let (name, signed_imm) = match (opcode, funct3) {
                (0x13, 0) => ("addi", true),
                (0x13, 2) => ("slti", true),
                (0x13, 3) => ("sltiu", false),
                (0x13, 4) => ("xori", true),
                (0x13, 6) => ("ori", true),
                (0x13, 7) => ("andi", true),
                (0x1b, 0) => ("addiw", true),
                (0x13, 1) => {
                    let shamt = (word >> 20) & 63;
                    return mk(
                        "slli",
                        format!("{}, {}, #{shamt}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                (0x13, 5) => {
                    let shamt = (word >> 20) & 63;
                    let name = if funct7 >> 1 == 0b010000 {
                        "srai"
                    } else {
                        "srli"
                    };
                    return mk(
                        name,
                        format!("{}, {}, #{shamt}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                (0x1b, 1) => {
                    let shamt = (word >> 20) & 31;
                    return mk(
                        "slliw",
                        format!("{}, {}, #{shamt}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                (0x1b, 5) => {
                    let shamt = (word >> 20) & 31;
                    let name = if funct7 >> 1 == 0b010000 {
                        "sraiw"
                    } else {
                        "srliw"
                    };
                    return mk(
                        name,
                        format!("{}, {}, #{shamt}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
                _ => return None,
            };
            let v = if signed_imm {
                imm_i
            } else {
                (word >> 20) as i64
            };
            mk(
                name,
                format!("{}, {}, {}", reg(rd), reg(rs1), crate::model::fmt_imm(v)),
                InstrKind::Normal,
                None,
            )
        }
        0x33 | 0x3b => {
            // OP / OP-32 register-register (funct7=1 is the M extension)
            if opcode == 0x33 {
                let z = match (funct7, funct3) {
                    (0x14, 1) => Some("bset"),
                    (0x24, 1) => Some("bclr"),
                    (0x24, 5) => Some("bext"),
                    (0x34, 1) => Some("binv"),
                    (0x30, 1) => Some("rol"),
                    (0x30, 5) => Some("ror"),
                    (0x10, 2) => Some("sh1add"),
                    (0x10, 4) => Some("sh2add"),
                    (0x10, 6) => Some("sh3add"),
                    _ => None,
                };
                if let Some(n) = z {
                    return mk(
                        n,
                        format!("{}, {}, {}", reg(rd), reg(rs1), reg(rs2)),
                        InstrKind::Normal,
                        None,
                    );
                }
            } else {
                if funct7 == 0x30 && matches!(funct3, 1 | 5) {
                    return mk(
                        if funct3 == 1 { "rolw" } else { "rorw" },
                        format!("{}, {}, {}", reg(rd), reg(rs1), reg(rs2)),
                        InstrKind::Normal,
                        None,
                    );
                }
                if funct7 == 0x04 && funct3 == 4 && rs2 == 0 {
                    return mk(
                        "zext.h",
                        format!("{}, {}", reg(rd), reg(rs1)),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            let name = if funct7 == 1 {
                match funct3 {
                    0 => "mul",
                    1 => "mulh",
                    2 => "mulhsu",
                    3 => "mulhu",
                    4 => "div",
                    5 => "divu",
                    6 => "rem",
                    _ => "remu",
                }
            } else {
                let base = match funct3 {
                    0 => {
                        if funct7 == 0x20 {
                            "sub"
                        } else {
                            "add"
                        }
                    }
                    1 => "sll",
                    2 => "slt",
                    3 => "sltu",
                    4 => "xor",
                    5 => {
                        if funct7 == 0x20 {
                            "sra"
                        } else {
                            "srl"
                        }
                    }
                    6 => "or",
                    _ => "and",
                };
                if opcode == 0x3b && funct7 != 1 {
                    match base {
                        "add" => "addw",
                        "sub" => "subw",
                        "sll" => "sllw",
                        "srl" => "srlw",
                        "sra" => "sraw",
                        _ => base,
                    }
                } else if opcode == 0x3b && funct7 == 1 {
                    match funct3 {
                        0 => "mulw",
                        4 => "divw",
                        5 => "divuw",
                        6 => "remw",
                        7 => "remuw",
                        _ => "mulw",
                    }
                } else {
                    base
                }
            };
            if opcode == 0x3b && !is64 {
                return None;
            }
            mk(
                name,
                format!("{}, {}, {}", reg(rd), reg(rs1), reg(rs2)),
                InstrKind::Normal,
                None,
            )
        }
        _ => match opcode {
            0x37 => mk(
                "lui",
                format!("{}, 0x{:X}", reg(rd), (word >> 12) & 0xfffff),
                InstrKind::Normal,
                None,
            ),
            0x17 => mk(
                "auipc",
                format!("{}, 0x{:X}", reg(rd), (word >> 12) & 0xfffff),
                InstrKind::Normal,
                None,
            ),
            0x6f => {
                // JAL
                let imm = sx(
                    ((((word >> 31) & 1) << 20)
                        | (((word >> 12) & 0xff) << 12)
                        | (((word >> 20) & 1) << 11)
                        | (((word >> 21) & 0x3ff) << 1)) as u64,
                    21,
                );
                let target = (addr as i64 + imm) as u64;
                let ops = if rd == 0 {
                    format!("0x{target:X}")
                } else {
                    format!("{}, 0x{target:X}", reg(rd))
                };
                mk("jal", ops, InstrKind::Jump, Some(target))
            }
            0x67 => mk(
                "jalr",
                format!(
                    "{}, {}({})",
                    reg(rd),
                    crate::model::fmt_imm(imm_i),
                    reg(rs1)
                ),
                InstrKind::Call,
                None,
            ),
            0x63 => {
                let imm = sx(
                    ((((word >> 31) & 1) << 12)
                        | (((word >> 7) & 1) << 11)
                        | (((word >> 25) & 0x3f) << 5)
                        | (((word >> 8) & 0xf) << 1)) as u64,
                    13,
                );
                let target = (addr as i64 + imm) as u64;
                let name = match funct3 {
                    0 => "beq",
                    1 => "bne",
                    4 => "blt",
                    5 => "bge",
                    6 => "bltu",
                    _ => "bgeu",
                };
                mk(
                    name,
                    format!("{}, {}, 0x{target:X}", reg(rs1), reg(rs2)),
                    InstrKind::CondJump,
                    Some(target),
                )
            }
            0x03 => {
                let name = match funct3 {
                    0 => "lb",
                    1 => "lh",
                    2 => "lw",
                    3 => {
                        if is64 {
                            "ld"
                        } else {
                            return None;
                        }
                    }
                    4 => "lbu",
                    5 => "lhu",
                    6 => {
                        if is64 {
                            "lwu"
                        } else {
                            return None;
                        }
                    }
                    _ => return None,
                };
                mk(
                    name,
                    format!(
                        "{}, {}({})",
                        reg(rd),
                        crate::model::fmt_imm(imm_i),
                        reg(rs1)
                    ),
                    InstrKind::Normal,
                    None,
                )
            }
            0x23 => {
                let imm = sx(
                    ((((word >> 25) & 0x7f) << 5) | ((word >> 7) & 0x1f)) as u64,
                    12,
                );
                let name = match funct3 {
                    0 => "sb",
                    1 => "sh",
                    2 => "sw",
                    3 => {
                        if is64 {
                            "sd"
                        } else {
                            return None;
                        }
                    }
                    _ => return None,
                };
                mk(
                    name,
                    format!("{}, {}({})", reg(rs2), crate::model::fmt_imm(imm), reg(rs1)),
                    InstrKind::Normal,
                    None,
                )
            }
            0x73 => {
                let f12 = (word >> 20) & 0xfff;
                let name = match f12 {
                    0 => "ecall",
                    1 => "ebreak",
                    0x102 => "sret",
                    0x302 => "mret",
                    _ => "csrrw",
                };
                mk(name, String::new(), InstrKind::Normal, None)
            }
            0x0f => mk("fence", String::new(), InstrKind::Normal, None),
            _ => None,
        },
    }
}

pub fn sweep(bytes: &[u8], base: u64, is64: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        let half = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap());
        // Length from the low bits, as in binutils' riscv_insn_length:
        // a 16-bit compressed encoding steps 2 bytes (not decoded here),
        // a 32-bit one 4, and the reserved >=48-bit encodings step their
        // full length as `.inst`, so the sweep stays on boundaries.
        let len = if half & 0x3 != 0x3 {
            2
        } else if half & 0x1f != 0x1f {
            4
        } else if half & 0x3f == 0x1f {
            6
        } else if half & 0x7f == 0x3f {
            8
        } else if half & 0x7f == 0x7f && half & 0x7000 != 0x7000 {
            10 + ((half >> 11) as usize & 0xe)
        } else {
            2
        };
        if len == 4 {
            if off + 4 > bytes.len() {
                break;
            }
            let chunk = &bytes[off..off + 4];
            let word = u32::from_le_bytes(chunk.try_into().unwrap());
            match decode(word, addr, is64) {
                Some(mut ins) => {
                    ins.bytes = chunk.to_vec();
                    out.push(ins);
                }
                None => {
                    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                    out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
                }
            }
            off += 4;
        } else if len == 2 {
            if off + 2 > bytes.len() {
                break;
            }
            let chunk = &bytes[off..off + 2];
            let half = u16::from_le_bytes(chunk.try_into().unwrap());
            match decode_compressed(half, addr, is64) {
                Some(mut ins) => {
                    ins.bytes = chunk.to_vec();
                    out.push(ins);
                }
                None => {
                    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                    out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
                }
            }
            off += 2;
        } else {
            let n = len.min(bytes.len() - off);
            let chunk = &bytes[off..off + n];
            let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
            out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            off += n;
            if n < len {
                break;
            }
        }
    }
    out
}
