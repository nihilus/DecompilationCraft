//! PowerPC subset decoder (32/64-bit, either byte order): the D-form
//! loads/stores and arithmetic immediates, I-form branches, and the
//! common X-form instructions (`blr`, `sc`, `bcctr`) assemblers emit.
//! Everything else becomes a `.inst` word.
//!
//! Encodings added from GNU binutils `opcodes/ppc-opc.c`
//! (<https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=opcodes/ppc-opc.c;hb=HEAD>),
//! transcribed with their masks (an encoding whose mask bits fail
//! decodes as `.inst`): VSX (XX1 loads/stores/moves in opcode 31, XX2/XX3
//! arithmetic in opcode 60, DS-form `lxsd`/`lxssp`/`stxsd`/`stxssp`),
//! SPE (embedded `ev*` forms in opcode 4), AltiVec (VX/VXA forms in
//! opcode 4, integer load/store X-forms in opcode 31), and Book E /
//! cache forms (`mfspr`/`mtspr`, `mbar`, `tlbsync`, `tlbia`, `sync`,
//! `dcb*`/`icbi`/`tlbivax`).
//!
//! Register naming: GPRs `r0`-`r31`, FPRs `f0`-`f31`, AltiVec vector
//! registers `v0`-`v31`, VSX registers `vs0`-`vs63`. VSX register fields
//! are the split 6-bit XT6/XA6/XB6 fields of binutils (`insert_xt6` &
//! friends): low five bits in the usual RT/RA/RB field, high bit at word
//! bit 0 (XT), bit 2 (XA) or bit 1 (XB). The DS-form vector operand is
//! the plain 5-bit `VD`/`VS` field, printed `v0`-`v31` as binutils does.
//!
//! Opcode 4 is one shared VX space in binutils for SPE and AltiVec, and
//! opcode 31 xop 854/598 are shared between dialects (`mbar`/`eieio`,
//! `sync`/`msync`), so a dialect-free decoder needs a precedence. Here
//! SPE `ev*` names win over AltiVec names on identical bits, AltiVec
//! VXA (4-operand) forms win over VX (3-operand) forms, and `mbar` /
//! classic `sync`/`lwsync`/`ptesync` naming is used. Encodings outside
//! the transcribed masks (SPE2, VSX quad/MMA, `xxmrghd`/`xxpermdi`
//! group, POWER10 `dcbf` levels) stay `.inst`.

use crate::model::{InstrKind, Instruction};

fn reg(n: u32) -> String {
    format!("r{n}")
}

fn freg(n: u32) -> String {
    format!("f{n}")
}

fn vreg(n: u32) -> String {
    format!("v{n}")
}

fn vsr(n: u32) -> String {
    format!("vs{n}")
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// Split VSX register fields (binutils XT6/XA6/XB6): low five bits in
/// the RT/RA/RB field, high bit at word bit 0/2/1 respectively.
fn xt6(word: u32) -> u32 {
    ((word >> 21) & 31) | ((word & 1) << 5)
}

fn xa6(word: u32) -> u32 {
    ((word >> 16) & 31) | (((word >> 2) & 1) << 5)
}

fn xb6(word: u32) -> u32 {
    ((word >> 11) & 31) | (((word >> 1) & 1) << 5)
}

/// SPR number field (binutils `extract_spr`): the low five bits are in
/// the RA field and the high five in the RB field.
fn spr_num(word: u32) -> u32 {
    (((word >> 11) & 31) << 5) | ((word >> 16) & 31)
}

/// `RA0, RB` operand pair of X-form loads/stores and cache ops: a zero
/// RA prints as `0`, as binutils prints it.
fn ra0_rb(ra: u32, rb: u32) -> String {
    let a = if ra == 0 { "0".to_string() } else { reg(ra) };
    format!("{a}, {}", reg(rb))
}

fn decode(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 26;
    let rt = (word >> 21) & 31;
    let ra = (word >> 16) & 31;
    let rb = (word >> 11) & 31;
    let bo = (word >> 21) & 31;
    let bi = (word >> 16) & 31;
    let imm = sx((word & 0xffff) as u64, 16);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_be_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match op {
        // D-form arithmetic immediates.
        14 => {
            // addi (li when ra==0)
            if ra == 0 {
                mk(
                    "li",
                    format!("{}, {}", reg(rt), crate::model::fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "addi",
                    format!("{}, {}, {}", reg(rt), reg(ra), crate::model::fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        15 => mk(
            "addis",
            format!("{}, {}, {}", reg(rt), reg(ra), crate::model::fmt_imm(imm)),
            InstrKind::Normal,
            None,
        ),
        8 => mk(
            "subic",
            format!("{}, {}, {}", reg(rt), reg(ra), crate::model::fmt_imm(imm)),
            InstrKind::Normal,
            None,
        ),
        10 => mk(
            // cmpwi crfd, ra, signed imm (rt field is the CRFD number).
            "cmpwi",
            format!("{}, {}, {}", rt, reg(ra), crate::model::fmt_imm(imm)),
            InstrKind::Normal,
            None,
        ),
        11 => mk(
            // cmpli crfd, ra, unsigned imm (rt field is the CRFD number).
            "cmpli",
            format!(
                "{}, {}, {}",
                rt,
                reg(ra),
                crate::model::fmt_imm((word & 0xffff) as i64)
            ),
            InstrKind::Normal,
            None,
        ),
        12 => mk(
            "addic",
            format!("{}, {}, {}", reg(rt), reg(ra), crate::model::fmt_imm(imm)),
            InstrKind::Normal,
            None,
        ),
        13 => mk(
            "addic.",
            format!("{}, {}, {}", reg(rt), reg(ra), crate::model::fmt_imm(imm)),
            InstrKind::Normal,
            None,
        ),
        28 => mk(
            // andi. rA, rS, unsigned imm (ra field is rA, rt field is rS).
            "andi.",
            format!(
                "{}, {}, {}",
                reg(ra),
                reg(rt),
                crate::model::fmt_imm((word & 0xffff) as i64)
            ),
            InstrKind::Normal,
            None,
        ),
        29 => mk(
            "andis.",
            format!(
                "{}, {}, {}",
                reg(ra),
                reg(rt),
                crate::model::fmt_imm((word & 0xffff) as i64)
            ),
            InstrKind::Normal,
            None,
        ),
        // D-form loads/stores (binutils OP(32)..OP(55)): reg, disp(ra);
        // disp 0 with ra 0 prints as plain. Opcodes 48-55 are the FP
        // forms and take an FPR operand.
        32..=55 => {
            let (name, fp) = match op {
                32 => ("lwz", false),
                33 => ("lwzu", false),
                34 => ("lbz", false),
                35 => ("lbzu", false),
                36 => ("stw", false),
                37 => ("stwu", false),
                38 => ("stb", false),
                39 => ("stbu", false),
                40 => ("lhz", false),
                41 => ("lhzu", false),
                42 => ("lha", false),
                43 => ("lhau", false),
                44 => ("sth", false),
                45 => ("sthu", false),
                46 => ("lmw", false),
                47 => ("stmw", false),
                48 => ("lfs", true),
                49 => ("lfsu", true),
                50 => ("lfd", true),
                51 => ("lfdu", true),
                52 => ("stfs", true),
                53 => ("stfsu", true),
                54 => ("stfd", true),
                _ => ("stfdu", true),
            };
            let mem = if ra == 0 {
                format!("{}", crate::model::fmt_imm(imm))
            } else {
                format!("{}({})", crate::model::fmt_imm(imm), reg(ra))
            };
            let dst = if fp { freg(rt) } else { reg(rt) };
            mk(name, format!("{dst}, {mem}"), InstrKind::Normal, None)
        }
        // DS-form VSX loads/stores (binutils DSO(57,2/3), DSO(61,2/3)):
        // 5-bit VD/VS field, 14-bit displacement at bits 2-15 scaled by
        // four, RA0 base. Other DS xops (ld/std, lfdp, ...) stay .inst.
        57 | 61 => {
            let name = match (op, word & 3) {
                (57, 2) => "lxsd",
                (57, 3) => "lxssp",
                (61, 2) => "stxsd",
                (61, 3) => "stxssp",
                _ => return None,
            };
            let disp = sx((((word >> 2) & 0x3fff) << 2) as u64, 16);
            let mem = if ra == 0 {
                format!("{}", crate::model::fmt_imm(disp))
            } else {
                format!("{}({})", crate::model::fmt_imm(disp), reg(ra))
            };
            mk(
                name,
                format!("{}, {mem}", vreg(rt)),
                InstrKind::Normal,
                None,
            )
        }
        // I-form branches.
        18 => {
            // LI is the 24-bit field in bits 2-25 (AA bit 1, LK bit 0);
            // sign-extend the shifted 26-bit byte displacement.
            let li = sx((((word >> 2) & 0xff_ffff) << 2) as u64, 26);
            let aa = word & 2 != 0;
            let lk = word & 1 != 0;
            let target = if aa {
                li as u64
            } else {
                (addr as i64 + li) as u64
            };
            let (name, kind) = if lk {
                ("bl", InstrKind::Call)
            } else {
                ("b", InstrKind::Jump)
            };
            mk(name, format!("0x{target:X}"), kind, Some(target))
        }
        16 => {
            // BD is the 14-bit field in bits 2-15 (AA bit 1, LK bit 0).
            let bd = sx((((word >> 2) & 0x3fff) << 2) as u64, 16);
            let target = (addr as i64 + bd) as u64;
            mk(
                "bc",
                format!("{}, {}, 0x{target:X}", bo, bi),
                InstrKind::CondJump,
                Some(target),
            )
        }
        17 => mk("sc", String::new(), InstrKind::Normal, None),
        // X-form.
        31 => {
            let xo = (word >> 1) & 0x3ff;
            match xo {
                // XL-form (bclr/bcctr/cror) is primary opcode 19, not 31;
                // it is decoded in the op-19 arm below.
                83 => {
                    // mfmsr: XRARB_MASK (RA and RB fields zero, RC zero).
                    if ra == 0 && rb == 0 && word & 1 == 0 {
                        mk("mfmsr", format!("{}", reg(rt)), InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                146 => {
                    // mtmsr: XRLARB_MASK; bit 16 is the L operand.
                    if rb == 0 && ra & 0x1e == 0 && word & 1 == 0 {
                        let s = if ra & 1 != 0 {
                            format!("{}, 1", reg(rt))
                        } else {
                            format!("{}", reg(rt))
                        };
                        mk("mtmsr", s, InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                339 => {
                    // mfspr (not extsb: that is XRC(31,954,0) below).
                    if word & 1 == 0 {
                        mk(
                            "mfspr",
                            format!("{}, {}", reg(rt), spr_num(word)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                467 => {
                    // mtspr (not extsh: that is XRC(31,922,0) below).
                    if word & 1 == 0 {
                        mk(
                            "mtspr",
                            format!("{}, {}", spr_num(word), reg(rt)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                922 => {
                    // extsh: XRC(31,922,0) with XRB_MASK (RB zero).
                    if rb == 0 && word & 1 == 0 {
                        mk(
                            "extsh",
                            format!("{}, {}", reg(ra), reg(rt)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                954 => {
                    // extsb: XRC(31,954,0) with XRB_MASK (RB zero).
                    if rb == 0 && word & 1 == 0 {
                        mk(
                            "extsb",
                            format!("{}, {}", reg(ra), reg(rt)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                266 => mk(
                    "add",
                    format!("{}, {}, {}", reg(rt), reg(ra), reg(rb)),
                    InstrKind::Normal,
                    None,
                ),
                // Logical ops are rA, rS, rB: ra field, then rt field.
                444 => mk(
                    "or",
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                    InstrKind::Normal,
                    None,
                ),
                316 => mk(
                    "xor",
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                    InstrKind::Normal,
                    None,
                ),
                28 => mk(
                    "and",
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                    InstrKind::Normal,
                    None,
                ),
                476 => mk(
                    "nand",
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                    InstrKind::Normal,
                    None,
                ),
                124 => mk(
                    "nor",
                    format!("{}, {}, {}", reg(ra), reg(rt), reg(rb)),
                    InstrKind::Normal,
                    None,
                ),
                // VSX moves to/from GPRs (XX1RB_MASK: RB field zero).
                51 | 115 | 307 => {
                    if rb == 0 {
                        let name = match xo {
                            51 => "mfvsrd",
                            115 => "mfvsrwz",
                            _ => "mfvsrld",
                        };
                        mk(
                            name,
                            format!("{}, {}", reg(ra), vsr(xt6(word))),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                179 | 211 | 243 | 403 => {
                    if rb == 0 {
                        let name = match xo {
                            179 => "mtvsrd",
                            211 => "mtvsrwa",
                            243 => "mtvsrwz",
                            _ => "mtvsrws",
                        };
                        mk(
                            name,
                            format!("{}, {}", vsr(xt6(word)), reg(ra)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                // mtvsrdd (XX1_MASK): XT6, RA0, RB.
                435 => mk(
                    "mtvsrdd",
                    format!("{}, {}", vsr(xt6(word)), ra0_rb(ra, rb)),
                    InstrKind::Normal,
                    None,
                ),
                // VSX indexed loads/stores (XX1_MASK; bit 0 is XT6/XS6).
                332 | 524 | 588 | 780 | 844 => {
                    let name = match xo {
                        332 => "lxvdsx",
                        524 => "lxsspx",
                        588 => "lxsdx",
                        780 => "lxvw4x",
                        _ => "lxvd2x",
                    };
                    mk(
                        name,
                        format!("{}, {}", vsr(xt6(word)), ra0_rb(ra, rb)),
                        InstrKind::Normal,
                        None,
                    )
                }
                652 | 716 | 908 | 972 => {
                    let name = match xo {
                        652 => "stxsspx",
                        716 => "stxsdx",
                        908 => "stxvw4x",
                        _ => "stxvd2x",
                    };
                    mk(
                        name,
                        format!("{}, {}", vsr(xt6(word)), ra0_rb(ra, rb)),
                        InstrKind::Normal,
                        None,
                    )
                }
                // AltiVec integer indexed loads/stores (X_MASK).
                7 | 39 | 71 | 103 | 135 | 167 | 199 | 231 | 359 | 487 => {
                    if word & 1 == 0 {
                        let name = match xo {
                            7 => "lvebx",
                            39 => "lvehx",
                            71 => "lvewx",
                            103 => "lvx",
                            135 => "stvebx",
                            167 => "stvehx",
                            199 => "stvewx",
                            231 => "stvx",
                            359 => "lvxl",
                            _ => "stvxl",
                        };
                        mk(
                            name,
                            format!("{}, {}", vreg(rt), ra0_rb(ra, rb)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                // Cache and Book E TLB forms with XRT_MASK (RT zero).
                54 | 278 | 246 | 470 | 786 | 982 => {
                    if rt == 0 && word & 1 == 0 {
                        let name = match xo {
                            54 => "dcbst",
                            278 => "dcbt",
                            246 => "dcbtst",
                            470 => "dcbi",
                            786 => "tlbivax",
                            _ => "icbi",
                        };
                        mk(name, ra0_rb(ra, rb), InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                86 => {
                    // dcbf: XLRT_MASK; the L2OPT level is bits 21-22.
                    if rt >> 2 == 0 && word & 1 == 0 {
                        match rt & 3 {
                            0 => mk("dcbf", ra0_rb(ra, rb), InstrKind::Normal, None),
                            1 => mk(
                                "dcbf",
                                format!("{}, 1", ra0_rb(ra, rb)),
                                InstrKind::Normal,
                                None,
                            ),
                            _ => None,
                        }
                    } else {
                        None
                    }
                }
                370 => {
                    // tlbia: whole-word mask in binutils.
                    if rt == 0 && ra == 0 && rb == 0 && word & 1 == 0 {
                        mk("tlbia", String::new(), InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                566 => {
                    // tlbsync: whole-word mask in binutils.
                    if rt == 0 && ra == 0 && rb == 0 && word & 1 == 0 {
                        mk("tlbsync", String::new(), InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                598 => {
                    // sync: XSYNC_MASK (only LS bits 21-22 free).
                    if ra == 0 && rb == 0 && rt >> 2 == 0 && word & 1 == 0 {
                        let name = match rt & 3 {
                            0 => "sync",
                            1 => "lwsync",
                            2 => "ptesync",
                            _ => return None,
                        };
                        mk(name, String::new(), InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                854 => {
                    // mbar (Book E): X_MASK, MO operand is the RT field.
                    if word & 1 == 0 {
                        let s = if rt == 0 {
                            String::new()
                        } else {
                            format!("{rt}")
                        };
                        mk("mbar", s, InstrKind::Normal, None)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        // Opcode 4: shared VX space (SPE ev* forms, AltiVec VX/VXA).
        // SPE names take precedence on identical bits (see header).
        4 => {
            let xop11 = word & 0x7ff;
            let vc = (word >> 6) & 31;
            // evsel: EVSEL(4,79), CRFS is bits 0-2.
            if (word >> 3) & 0xff == 79 {
                return mk(
                    "evsel",
                    format!("{}, {}, {}, cr{}", reg(rt), reg(ra), reg(rb), word & 7),
                    InstrKind::Normal,
                    None,
                );
            }
            // SPE compares: CRFD is the BF field at bits 23-25.
            if (word >> 21) & 3 == 0 {
                if let Some(name) = match xop11 {
                    560 => Some("evcmpgtu"),
                    561 => Some("evcmpgts"),
                    562 => Some("evcmpltu"),
                    563 => Some("evcmplts"),
                    564 => Some("evcmpeq"),
                    652 => Some("evfscmpgt"),
                    653 => Some("evfscmplt"),
                    654 => Some("evfscmpeq"),
                    668 => Some("evfststgt"),
                    669 => Some("evfststlt"),
                    670 => Some("evfststeq"),
                    _ => None,
                } {
                    return mk(
                        name,
                        format!("cr{}, {}, {}", (word >> 23) & 7, reg(ra), reg(rb)),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            // SPE scaled-immediate load/store forms: imm(ra) with the
            // RB field scaled (EVUIMM_1/2/4/8 = RB field << 0/1/2/3).
            if let Some((name, shift)) = match xop11 {
                769 => Some(("evldd", 3)),
                771 => Some(("evldw", 3)),
                773 => Some(("evldh", 3)),
                777 => Some(("evlhhesplat", 1)),
                781 => Some(("evlhhousplat", 1)),
                783 => Some(("evlhhossplat", 1)),
                785 => Some(("evlwhe", 2)),
                789 => Some(("evlwhou", 2)),
                791 => Some(("evlwhos", 2)),
                793 => Some(("evlwwsplat", 2)),
                797 => Some(("evlwhsplat", 2)),
                801 => Some(("evstdd", 3)),
                803 => Some(("evstdw", 3)),
                805 => Some(("evstdh", 3)),
                817 => Some(("evstwhe", 2)),
                821 => Some(("evstwho", 2)),
                825 => Some(("evstwwe", 2)),
                829 => Some(("evstwwo", 2)),
                _ => None,
            } {
                let disp = rb << shift;
                return mk(
                    name,
                    format!("{}, {}({})", reg(rt), disp, reg(ra)),
                    InstrKind::Normal,
                    None,
                );
            }
            // SPE immediate forms: evaddiw/evsubiw take the 5-bit
            // unsigned field in RA; evsplati/evsplatfi a signed one.
            match xop11 {
                514 => {
                    return mk(
                        "evaddiw",
                        format!("{}, {}, {}", reg(rt), reg(rb), ra),
                        InstrKind::Normal,
                        None,
                    );
                }
                518 => {
                    return mk(
                        "evsubiw",
                        format!("{}, {}, {}", reg(rt), reg(rb), ra),
                        InstrKind::Normal,
                        None,
                    );
                }
                553 | 555 => {
                    let name = if xop11 == 553 {
                        "evsplati"
                    } else {
                        "evsplatfi"
                    };
                    let simm = sx(ra as u64, 5);
                    return mk(
                        name,
                        format!("{}, {}", reg(rt), simm),
                        InstrKind::Normal,
                        None,
                    );
                }
                _ => {}
            }
            // SPE shift-immediate forms (EVUIMM is the RB field).
            if let Some(name) = match xop11 {
                546 => Some("evsrwiu"),
                547 => Some("evsrwis"),
                550 => Some("evslwi"),
                554 => Some("evrlwi"),
                _ => None,
            } {
                return mk(
                    name,
                    format!("{}, {}, {}", reg(rt), reg(ra), rb),
                    InstrKind::Normal,
                    None,
                );
            }
            // SPE binary forms (RS, RA).
            if let Some(name) = match xop11 {
                520 => Some("evabs"),
                521 => Some("evneg"),
                522 => Some("evextsb"),
                523 => Some("evextsh"),
                524 => Some("evrndw"),
                525 => Some("evcntlzw"),
                526 => Some("evcntlsw"),
                644 => Some("evfsabs"),
                645 => Some("evfsnabs"),
                646 => Some("evfsneg"),
                _ => None,
            } {
                return mk(
                    name,
                    format!("{}, {}", reg(rt), reg(ra)),
                    InstrKind::Normal,
                    None,
                );
            }
            // SPE ternary forms (RS, RA, RB), including indexed
            // load/store forms, whose register operands print alike.
            if let Some(name) = match xop11 {
                512 => Some("evaddw"),
                516 => Some("evsubfw"),
                529 => Some("evand"),
                530 => Some("evandc"),
                534 => Some("evxor"),
                535 => Some("evor"),
                536 => Some("evnor"),
                537 => Some("eveqv"),
                539 => Some("evorc"),
                542 => Some("evnand"),
                544 => Some("evsrwu"),
                545 => Some("evsrws"),
                548 => Some("evslw"),
                552 => Some("evrlw"),
                556 => Some("evmergehi"),
                557 => Some("evmergelo"),
                558 => Some("evmergehilo"),
                559 => Some("evmergelohi"),
                640 => Some("evfsadd"),
                641 => Some("evfssub"),
                642 => Some("evfsmadd"),
                643 => Some("evfsmsub"),
                648 => Some("evfsmul"),
                649 => Some("evfsdiv"),
                650 => Some("evfsnmadd"),
                651 => Some("evfsnmsub"),
                768 => Some("evlddx"),
                770 => Some("evldwx"),
                772 => Some("evldhx"),
                776 => Some("evlhhesplatx"),
                784 => Some("evlwhex"),
                788 => Some("evlwhoux"),
                790 => Some("evlwhosx"),
                792 => Some("evlwwsplatx"),
                796 => Some("evlwhsplatx"),
                800 => Some("evstddx"),
                802 => Some("evstdwx"),
                804 => Some("evstdhx"),
                816 => Some("evstwhex"),
                820 => Some("evstwhox"),
                824 => Some("evstwwex"),
                828 => Some("evstwwox"),
                1222 => Some("evdivws"),
                1223 => Some("evdivwu"),
                _ => None,
            } {
                return mk(
                    name,
                    format!("{}, {}, {}", reg(rt), reg(ra), reg(rb)),
                    InstrKind::Normal,
                    None,
                );
            }
            // AltiVec VXA forms (6-bit xop): VD, VA, VB, VC except
            // vmaddfp/vnmsubfp, whose operands are VD, VA, VC, VB.
            match word & 0x3f {
                46 | 47 => {
                    let name = if word & 0x3f == 46 {
                        "vmaddfp"
                    } else {
                        "vnmsubfp"
                    };
                    return mk(
                        name,
                        format!("{}, {}, {}, {}", vreg(rt), vreg(ra), vreg(vc), vreg(rb)),
                        InstrKind::Normal,
                        None,
                    );
                }
                32 | 33 | 34 | 36 | 37 | 38 | 39 | 40 | 41 | 42 | 43 | 45 => {
                    let name = match word & 0x3f {
                        32 => "vmhaddshs",
                        33 => "vmhraddshs",
                        34 => "vmladduhm",
                        36 => "vmsumubm",
                        37 => "vmsummbm",
                        38 => "vmsumuhm",
                        39 => "vmsumuhs",
                        40 => "vmsumshm",
                        41 => "vmsumshs",
                        42 => "vsel",
                        43 => "vperm",
                        _ => "vpermxor",
                    };
                    return mk(
                        name,
                        format!("{}, {}, {}, {}", vreg(rt), vreg(ra), vreg(rb), vreg(vc)),
                        InstrKind::Normal,
                        None,
                    );
                }
                _ => {}
            }
            // AltiVec VX unary forms (VXVA_MASK: VA field zero).
            if ra == 0 {
                if let Some(name) = match xop11 {
                    266 => Some("vrefp"),
                    330 => Some("vrsqrtefp"),
                    394 => Some("vexptefp"),
                    458 => Some("vlogefp"),
                    586 => Some("vrfiz"),
                    590 => Some("vupkhsh"),
                    714 => Some("vrfim"),
                    718 => Some("vupklsh"),
                    846 => Some("vupkhpx"),
                    974 => Some("vupklpx"),
                    1614 => Some("vupkhsw"),
                    1742 => Some("vupklsw"),
                    1794 => Some("vclzb"),
                    1795 => Some("vpopcntb"),
                    1858 => Some("vclzh"),
                    1859 => Some("vpopcnth"),
                    1922 => Some("vclzw"),
                    1923 => Some("vpopcntw"),
                    1986 => Some("vclzd"),
                    1987 => Some("vpopcntd"),
                    _ => None,
                } {
                    return mk(
                        name,
                        format!("{}, {}", vreg(rt), vreg(rb)),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            // AltiVec VX ternary forms (VD, VA, VB).
            if let Some(name) = match xop11 {
                0 => Some("vaddubm"),
                2 => Some("vmaxub"),
                4 => Some("vrlb"),
                8 => Some("vmuloub"),
                10 => Some("vaddfp"),
                12 => Some("vmrghb"),
                14 => Some("vpkuhum"),
                64 => Some("vadduhm"),
                66 => Some("vmaxuh"),
                68 => Some("vrlh"),
                72 => Some("vmulouh"),
                74 => Some("vsubfp"),
                76 => Some("vmrghh"),
                78 => Some("vpkuwum"),
                128 => Some("vadduwm"),
                130 => Some("vmaxuw"),
                132 => Some("vrlw"),
                136 => Some("vmulouw"),
                137 => Some("vmuluwm"),
                140 => Some("vmrghw"),
                142 => Some("vpkuhus"),
                206 => Some("vpkuwus"),
                258 => Some("vmaxsb"),
                260 => Some("vslb"),
                264 => Some("vmulosb"),
                268 => Some("vmrglb"),
                270 => Some("vpkshus"),
                322 => Some("vmaxsh"),
                324 => Some("vslh"),
                328 => Some("vmulosh"),
                332 => Some("vmrglh"),
                334 => Some("vpkswus"),
                386 => Some("vmaxsw"),
                388 => Some("vslw"),
                392 => Some("vmulosw"),
                396 => Some("vmrglw"),
                398 => Some("vpkshss"),
                452 => Some("vsl"),
                462 => Some("vpkswss"),
                576 => Some("vadduhs"),
                578 => Some("vminuh"),
                580 => Some("vsrh"),
                584 => Some("vmuleuh"),
                706 => Some("vminud"),
                708 => Some("vsr"),
                782 => Some("vpkpx"),
                832 => Some("vaddshs"),
                834 => Some("vminsh"),
                836 => Some("vsrah"),
                840 => Some("vmulesh"),
                896 => Some("vaddsws"),
                898 => Some("vminsw"),
                900 => Some("vsraw"),
                904 => Some("vmulesw"),
                1024 => Some("vsububm"),
                1026 => Some("vavgub"),
                1028 => Some("vand"),
                1034 => Some("vmaxfp"),
                1088 => Some("vsubuhm"),
                1090 => Some("vavguh"),
                1092 => Some("vandc"),
                1098 => Some("vminfp"),
                1102 => Some("vpkudum"),
                1152 => Some("vsubuwm"),
                1154 => Some("vavguw"),
                1156 => Some("vor"),
                1230 => Some("vpkudus"),
                1536 => Some("vsububs"),
                1544 => Some("vsum4ubs"),
                1600 => Some("vsubuhs"),
                1608 => Some("vsum4shs"),
                1792 => Some("vsubsbs"),
                1800 => Some("vsum4sbs"),
                1856 => Some("vsubshs"),
                1920 => Some("vsubsws"),
                1928 => Some("vsumsws"),
                _ => None,
            } {
                return mk(
                    name,
                    format!("{}, {}, {}", vreg(rt), vreg(ra), vreg(rb)),
                    InstrKind::Normal,
                    None,
                );
            }
            None
        }
        // Opcode 60: VSX XX3 (8-bit xop at bits 3-10) and XX2 (9-bit
        // xop at bits 2-10 with the RA field zero) forms. In binutils
        // the two xop spaces do not collide, so XX3 is tried first.
        60 => {
            let xo3 = (word >> 3) & 0xff;
            let bf = (word >> 23) & 7;
            // XX3BF compare/test forms: BF at bits 23-25, bits 21-22
            // and bit 0 (XT6 high) are fixed zero by XX3BF_MASK.
            if word & 1 == 0 && rt & 3 == 0 {
                if let Some(name) = match xo3 {
                    35 => Some("xscmpudp"),
                    43 => Some("xscmpodp"),
                    61 => Some("xstdivdp"),
                    93 => Some("xvtdivsp"),
                    125 => Some("xvtdivdp"),
                    _ => None,
                } {
                    return mk(
                        name,
                        format!("{bf}, {}, {}", vsr(xa6(word)), vsr(xb6(word))),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            // XX3 ternary forms (XT6, XA6, XB6). Xop 10 is the
            // xxmrghd/xxpermdi/xxswapd group and stays .inst.
            if let Some(name) = match xo3 {
                0 => Some("xsaddsp"),
                1 => Some("xsmaddasp"),
                3 => Some("xscmpeqdp"),
                8 => Some("xssubsp"),
                9 => Some("xsmaddmsp"),
                11 => Some("xscmpgtdp"),
                16 => Some("xsmulsp"),
                17 => Some("xsmsubasp"),
                18 => Some("xxmrghw"),
                19 => Some("xscmpgedp"),
                24 => Some("xsdivsp"),
                25 => Some("xsmsubmsp"),
                26 => Some("xxperm"),
                32 => Some("xsadddp"),
                33 => Some("xsmaddadp"),
                40 => Some("xssubdp"),
                41 => Some("xsmaddmdp"),
                48 => Some("xsmuldp"),
                49 => Some("xsmsubadp"),
                50 => Some("xxmrglw"),
                56 => Some("xsdivdp"),
                57 => Some("xsmsubmdp"),
                58 => Some("xxpermr"),
                64 => Some("xvaddsp"),
                65 => Some("xvmaddasp"),
                72 => Some("xvsubsp"),
                73 => Some("xvmaddmsp"),
                80 => Some("xvmulsp"),
                81 => Some("xvmsubasp"),
                88 => Some("xvdivsp"),
                89 => Some("xvmsubmsp"),
                96 => Some("xvadddp"),
                97 => Some("xvmaddadp"),
                104 => Some("xvsubdp"),
                105 => Some("xvmaddmdp"),
                112 => Some("xvmuldp"),
                113 => Some("xvmsubadp"),
                114 => Some("xvmulhuw"),
                120 => Some("xvdivdp"),
                121 => Some("xvmsubmdp"),
                122 => Some("xvmulhuh"),
                128 => Some("xsmaxcdp"),
                129 => Some("xsnmaddasp"),
                130 => Some("xxland"),
                131 => Some("xvadduwm"),
                136 => Some("xsmincdp"),
                137 => Some("xsnmaddmsp"),
                138 => Some("xxlandc"),
                139 => Some("xvadduhm"),
                144 => Some("xsmaxjdp"),
                145 => Some("xsnmsubasp"),
                146 => Some("xxlor"),
                147 => Some("xvsubuwm"),
                152 => Some("xsminjdp"),
                153 => Some("xsnmsubmsp"),
                154 => Some("xxlxor"),
                155 => Some("xvsubuhm"),
                160 => Some("xsmaxdp"),
                161 => Some("xsnmaddadp"),
                162 => Some("xxlnor"),
                163 => Some("xvmuluwm"),
                168 => Some("xsmindp"),
                169 => Some("xsnmaddmdp"),
                170 => Some("xxlorc"),
                171 => Some("xvmuluhm"),
                176 => Some("xscpsgndp"),
                177 => Some("xsnmsubadp"),
                178 => Some("xxlnand"),
                179 => Some("xvmulhsw"),
                184 => Some("xvrlw"),
                185 => Some("xsnmsubmdp"),
                186 => Some("xxleqv"),
                187 => Some("xvmulhsh"),
                192 => Some("xvmaxsp"),
                193 => Some("xvnmaddasp"),
                200 => Some("xvminsp"),
                201 => Some("xvnmaddmsp"),
                208 => Some("xvcpsgnsp"),
                209 => Some("xvnmsubasp"),
                216 => Some("xviexpsp"),
                217 => Some("xvnmsubmsp"),
                224 => Some("xvmaxdp"),
                225 => Some("xvnmaddadp"),
                232 => Some("xvmindp"),
                233 => Some("xvmaddmdp"),
                240 => Some("xvcpsgndp"),
                241 => Some("xvnmsubadp"),
                248 => Some("xviexpdp"),
                249 => Some("xvnmsubmdp"),
                _ => None,
            } {
                return mk(
                    name,
                    format!("{}, {}, {}", vsr(xt6(word)), vsr(xa6(word)), vsr(xb6(word))),
                    InstrKind::Normal,
                    None,
                );
            }
            // XX2 forms require the RA field zero (XX2_MASK/XX2BF_MASK).
            if ra == 0 {
                let xo2 = (word >> 2) & 0x1ff;
                if word & 1 == 0 && rt & 3 == 0 {
                    if let Some(name) = match xo2 {
                        106 => Some("xstsqrtdp"),
                        170 => Some("xvtsqrtsp"),
                        234 => Some("xvtsqrtdp"),
                        _ => None,
                    } {
                        return mk(
                            name,
                            format!("{bf}, {}", vsr(xb6(word))),
                            InstrKind::Normal,
                            None,
                        );
                    }
                }
                if let Some(name) = match xo2 {
                    10 => Some("xsrsqrtesp"),
                    11 => Some("xssqrtsp"),
                    26 => Some("xsresp"),
                    72 => Some("xscvdpuxws"),
                    73 => Some("xsrdpi"),
                    74 => Some("xsrsqrtedp"),
                    75 => Some("xssqrtdp"),
                    88 => Some("xscvdpsxws"),
                    89 => Some("xsrdpiz"),
                    90 => Some("xsredp"),
                    105 => Some("xsrdpip"),
                    107 => Some("xsrdpic"),
                    121 => Some("xsrdpim"),
                    136 => Some("xvcvspuxws"),
                    137 => Some("xvrspi"),
                    138 => Some("xvrsqrtesp"),
                    139 => Some("xvsqrtsp"),
                    152 => Some("xvcvspsxws"),
                    153 => Some("xvrspiz"),
                    154 => Some("xvresp"),
                    168 => Some("xvcvuxwsp"),
                    169 => Some("xvrspip"),
                    171 => Some("xvrspic"),
                    184 => Some("xvcvsxwsp"),
                    185 => Some("xvrspim"),
                    200 => Some("xvcvdpuxws"),
                    201 => Some("xvrdpi"),
                    202 => Some("xvrsqrtedp"),
                    203 => Some("xvsqrtdp"),
                    216 => Some("xvcvdpsxws"),
                    217 => Some("xvrdpiz"),
                    218 => Some("xvredp"),
                    232 => Some("xvcvuxwdp"),
                    233 => Some("xvrdpip"),
                    235 => Some("xvrdpic"),
                    248 => Some("xvcvsxwdp"),
                    249 => Some("xvrdpim"),
                    265 => Some("xscvdpsp"),
                    267 => Some("xscvdpspn"),
                    281 => Some("xsrsp"),
                    296 => Some("xscvuxdsp"),
                    312 => Some("xscvsxdsp"),
                    328 => Some("xscvdpuxds"),
                    329 => Some("xscvspdp"),
                    331 => Some("xscvspdpn"),
                    344 => Some("xscvdpsxds"),
                    345 => Some("xsabsdp"),
                    360 => Some("xscvuxddp"),
                    361 => Some("xsnabsdp"),
                    376 => Some("xscvsxddp"),
                    377 => Some("xsnegdp"),
                    392 => Some("xvcvspuxds"),
                    393 => Some("xvcvdpsp"),
                    408 => Some("xvcvspsxds"),
                    409 => Some("xvabssp"),
                    424 => Some("xvcvuxdsp"),
                    425 => Some("xvnabssp"),
                    440 => Some("xvcvsxdsp"),
                    441 => Some("xvnegsp"),
                    456 => Some("xvcvdpuxds"),
                    457 => Some("xvcvspdp"),
                    472 => Some("xvcvdpsxds"),
                    473 => Some("xvabsdp"),
                    488 => Some("xvcvuxddp"),
                    489 => Some("xvnabsdp"),
                    504 => Some("xvcvsxddp"),
                    505 => Some("xvnegdp"),
                    _ => None,
                } {
                    return mk(
                        name,
                        format!("{}, {}", vsr(xt6(word)), vsr(xb6(word))),
                        InstrKind::Normal,
                        None,
                    );
                }
            }
            None
        }
        19 => {
            // XL-form: BO (rt field), BI (ra field), extended opcode in
            // bits 21-30, LK in bit 31. Verified encodings: blr =
            // 0x4E800020 (XO 16, LK 0), bcctr = 0x4E800420 (XO 528),
            // cror bt=1,ba=2,bb=3 = 0x4C221B82 (XO 449).
            let xo = (word >> 1) & 0x3ff;
            let lk = word & 1;
            match xo {
                16 => {
                    if bo == 20 && bi == 0 && lk == 0 {
                        mk("blr", String::new(), InstrKind::Ret, None)
                    } else if lk == 1 {
                        mk("bclrl", format!("{bo}, {bi}"), InstrKind::Call, None)
                    } else {
                        mk("bclr", format!("{bo}, {bi}"), InstrKind::CondJump, None)
                    }
                }
                528 => {
                    if lk == 1 {
                        mk("bctrl", format!("{bo}, {bi}"), InstrKind::Call, None)
                    } else {
                        mk("bcctr", format!("{bo}, {bi}"), InstrKind::Jump, None)
                    }
                }
                449 => mk("cror", format!("{bo}, {bi}, {rb}"), InstrKind::Normal, None),
                _ => None,
            }
        }
        3 => {
            // TWI primary 3: twi trap immediate - mnemonic only.
            mk(
                "twi",
                format!(
                    "{}, {}, {}",
                    (word >> 21) & 31,
                    reg(ra),
                    crate::model::fmt_imm(imm)
                ),
                InstrKind::Normal,
                None,
            )
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if little_endian {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base + off as u64;
        match decode(word, addr) {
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
    }
    out
}
