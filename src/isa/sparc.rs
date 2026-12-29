//! SPARC (32-bit) / SPARC64 (V9) subset decoder: fixed 32-bit
//! instructions, big-endian by default (`le` selects little-endian
//! word order).
//!
//! Layout by bits 31-30 (`op`): `00` format 2 (Bicc/FBcc branches,
//! SETHI, UNIMP), `01` CALL, `10` format 3 ALU/control, `11` loads
//! and stores. Format 2 is split by bits 24-22: `010` integer branch
//! (annul bit 29, cond bits 28-25, disp22 bits 21-0 scaled by 4),
//! `110` FP branch, `100` SETHI (rd bits 29-25, imm22 bits 21-0),
//! `000` UNIMP when the rd field is zero. CALL takes a disp30 scaled
//! by 4. Format 3 takes rd/rs1/op3, then a register operand or a
//! sign-extended imm13 selected by bit 13.
//!
//! Covered: the integer ALU op3s (add/sub/and/or/xor/andn/orn/xnor,
//! cc forms, addx/subx, mul/div, taddcc-family, mulscc), shifts
//! (sll/srl/sra plus the V9 x-forms marked by bit 12), JMPL/RET,
//! RETURN/RETT, TICC traps, FLUSH, SAVE/RESTORE, RD/WR of %y/%asr,
//! DONE/RETRY (exact V9 encodings), and the main-space integer and
//! FP loads/stores (ld/st, ldub/lduh/ldsb/ldsh, stb/sth, ldf/stf,
//! double/twin, ldstub/swap, V9 ldsw/ldx/stx/ldq/stq). Everything
//! else becomes a `.inst` word: FP arithmetic (op3 52), ASI
//! alternate-space loads/stores, coprocessor transfers, V9
//! movcc/prefetch/casa, privileged-register moves other than
//! rd/wr, CBcc/BPr branches, and sparclite umac/smac.
//!
//! Register names are systematic: %g0-%g7, %o0-%o7, %l0-%l7,
//! %i0-%i7 and %f0-%f31, with no %sp/%fp aliases; on SPARC64 the
//! integer registers are %x0-%x31. Vectors were derived by hand
//! from the field layout and checked against binutils objdump
//! (`sparc` and `sparc:v9`) and clang's SPARC assembler output.
//! Corrections to encodings guessed in the task: add %g0,1,%g1 is
//! 0x82002001, not 0x82006001 (bit 14 there makes rs1=%g1), and
//! ret (jmpl %i7+8,%g0) is 0x81C7E008, not 0x81C5C000.

use crate::model::{InstrKind, Instruction, fmt_imm};

const ICC: [&str; 16] = [
    "bn", "be", "ble", "bl", "bleu", "bcs", "bneg", "bvs", "ba", "bne", "bg", "bge", "bgu", "bcc",
    "bpos", "bvc",
];
const FCC: [&str; 16] = [
    "fbn", "fbne", "fblg", "fbul", "fbl", "fbug", "fbg", "fbu", "fb", "fbe", "fbue", "fbge",
    "fbuge", "fble", "fbule", "fbo",
];
const TICC: [&str; 16] = [
    "tn", "te", "tle", "tl", "tleu", "tcs", "tneg", "tvs", "ta", "tne", "tg", "tge", "tgu", "tcc",
    "tpos", "tvc",
];

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

pub fn reg(n: u32, is64: bool) -> String {
    let n = n & 31;
    if is64 {
        format!("%x{n}")
    } else {
        match n {
            0..=7 => format!("%g{n}"),
            8..=15 => format!("%o{}", n - 8),
            16..=23 => format!("%l{}", n - 16),
            _ => format!("%i{}", n - 24),
        }
    }
}

fn freg(n: u32) -> String {
    format!("%f{}", n & 31)
}

fn special(n: u32, is64: bool) -> String {
    match n & 31 {
        0 => "%y".to_string(),
        2 if is64 => "%ccr".to_string(),
        3 if is64 => "%asi".to_string(),
        m => format!("%asr{m}"),
    }
}

fn addr_expr(word: u32, rs1: u32, is64: bool) -> String {
    let base = reg(rs1, is64);
    if (word >> 13) & 1 == 1 {
        let imm = sx((word & 0x1fff) as u64, 13);
        if imm >= 0 {
            format!("{base} + {}", fmt_imm(imm))
        } else {
            format!("{base} - {}", fmt_imm(-imm))
        }
    } else {
        let rs2 = word & 31;
        if rs2 == 0 {
            base
        } else {
            format!("{base} + {}", reg(rs2, is64))
        }
    }
}

fn src2(word: u32, is64: bool) -> String {
    if (word >> 13) & 1 == 1 {
        fmt_imm(sx((word & 0x1fff) as u64, 13))
    } else {
        reg(word & 31, is64)
    }
}

pub fn decode_word(word: u32, addr: u64, is64: bool) -> Option<Instruction> {
    let op = word >> 30;
    let rd = (word >> 25) & 31;
    let op3 = (word >> 19) & 63;
    let rs1 = (word >> 14) & 31;
    let imm13 = sx((word & 0x1fff) as u64, 13);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_be_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match op {
        // Format 2: branches, SETHI, UNIMP.
        0 => {
            let op2 = (word >> 22) & 7;
            let cond = ((word >> 25) & 15) as usize;
            let annul = (word >> 29) & 1 == 1;
            let disp = sx((word & 0x3f_ffff) as u64, 22) * 4;
            let target = addr.wrapping_add(disp as u64);
            match op2 {
                0b010 => {
                    let name = if annul {
                        format!("{},a", ICC[cond])
                    } else {
                        ICC[cond].to_string()
                    };
                    let kind = if cond == 8 {
                        InstrKind::Jump
                    } else {
                        InstrKind::CondJump
                    };
                    mk(&name, format!("0x{target:X}"), kind, Some(target))
                }
                0b110 => {
                    let name = if annul {
                        format!("{},a", FCC[cond])
                    } else {
                        FCC[cond].to_string()
                    };
                    let kind = if cond == 8 {
                        InstrKind::Jump
                    } else {
                        InstrKind::CondJump
                    };
                    mk(&name, format!("0x{target:X}"), kind, Some(target))
                }
                0b100 => {
                    // SETHI: nop is sethi %hi(0), %g0.
                    if word == 0x0100_0000 {
                        mk("nop", String::new(), InstrKind::Nop, None)
                    } else {
                        let hi = ((word & 0x3f_ffff) << 10) as i64;
                        mk(
                            "sethi",
                            format!("%hi({}), {}", fmt_imm(hi), reg(rd, is64)),
                            InstrKind::Normal,
                            None,
                        )
                    }
                }
                0 if rd == 0 => mk(
                    "unimp",
                    fmt_imm((word & 0x3f_ffff) as i64),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        // CALL: disp30 scaled by 4, PC-relative.
        1 => {
            let disp = sx((word & 0x3fff_ffff) as u64, 30) * 4;
            let target = addr.wrapping_add(disp as u64);
            mk(
                "call",
                format!("0x{target:X}"),
                InstrKind::Call,
                Some(target),
            )
        }
        // Format 3, register/ALU side.
        2 => {
            let ibit = (word >> 13) & 1 == 1;
            let addr = addr_expr(word, rs1, is64);
            match op3 {
                // JMPL; the canonical link-less form is RET.
                56 => {
                    if rd == 0 && rs1 == 31 && ibit && imm13 == 8 {
                        mk("ret", String::new(), InstrKind::Ret, None)
                    } else {
                        mk(
                            "jmpl",
                            format!("{addr}, {}", reg(rd, is64)),
                            InstrKind::Jump,
                            None,
                        )
                    }
                }
                // RETURN (V9) / RETT (V8, rd field must be zero).
                57 => {
                    if is64 {
                        mk("return", addr, InstrKind::Ret, None)
                    } else if rd == 0 {
                        mk("rett", addr, InstrKind::Ret, None)
                    } else {
                        None
                    }
                }
                // TICC: the rd field is the (4-bit) condition.
                58 => {
                    if rd > 15 {
                        return None;
                    }
                    let operands = if rs1 == 0 && ibit {
                        fmt_imm(imm13)
                    } else {
                        addr
                    };
                    mk(TICC[rd as usize], operands, InstrKind::Normal, None)
                }
                59 => mk("flush", addr, InstrKind::Normal, None),
                60 | 61 => {
                    if !ibit && (word >> 5) & 0xff != 0 {
                        return None;
                    }
                    let name = if op3 == 60 { "save" } else { "restore" };
                    mk(
                        name,
                        format!(
                            "{}, {}, {}",
                            reg(rs1, is64),
                            src2(word, is64),
                            reg(rd, is64)
                        ),
                        InstrKind::Normal,
                        None,
                    )
                }
                62 if is64 && word == 0x81f0_0000 => {
                    mk("done", String::new(), InstrKind::Normal, None)
                }
                62 if is64 && word == 0x83f0_0000 => {
                    mk("retry", String::new(), InstrKind::Normal, None)
                }
                // RD: rs1 field selects the special register.
                40 => {
                    if ibit || word & 0x1fff != 0 {
                        return None;
                    }
                    mk(
                        "rd",
                        format!("{}, {}", special(rs1, is64), reg(rd, is64)),
                        InstrKind::Normal,
                        None,
                    )
                }
                // WR: rd field selects the special register.
                48 => {
                    if !ibit && (word >> 5) & 0xff != 0 {
                        return None;
                    }
                    mk(
                        "wr",
                        format!(
                            "{}, {}, {}",
                            reg(rs1, is64),
                            src2(word, is64),
                            special(rd, is64)
                        ),
                        InstrKind::Normal,
                        None,
                    )
                }
                // Shifts; on SPARC64 bit 12 selects the x-form,
                // whose amount is the 6-bit field in bits 5-0.
                37 | 38 | 39 => {
                    let base = match op3 {
                        37 => "sll",
                        38 => "srl",
                        _ => "sra",
                    };
                    let x_form = is64 && (word >> 12) & 1 == 1;
                    if ibit {
                        if x_form {
                            if (word >> 6) & 0x3f != 0 {
                                return None;
                            }
                            mk(
                                &format!("{base}x"),
                                format!(
                                    "{}, {}, {}",
                                    reg(rs1, is64),
                                    fmt_imm((word & 0x3f) as i64),
                                    reg(rd, is64)
                                ),
                                InstrKind::Normal,
                                None,
                            )
                        } else {
                            if (word >> 5) & 0xff != 0 {
                                return None;
                            }
                            mk(
                                base,
                                format!(
                                    "{}, {}, {}",
                                    reg(rs1, is64),
                                    fmt_imm((word & 31) as i64),
                                    reg(rd, is64)
                                ),
                                InstrKind::Normal,
                                None,
                            )
                        }
                    } else if x_form {
                        if (word >> 5) & 0x7f != 0 {
                            return None;
                        }
                        mk(
                            &format!("{base}x"),
                            format!(
                                "{}, {}, {}",
                                reg(rs1, is64),
                                src2(word, is64),
                                reg(rd, is64)
                            ),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        if (word >> 5) & 0xff != 0 {
                            return None;
                        }
                        mk(
                            base,
                            format!(
                                "{}, {}, {}",
                                reg(rs1, is64),
                                src2(word, is64),
                                reg(rd, is64)
                            ),
                            InstrKind::Normal,
                            None,
                        )
                    }
                }
                _ => {
                    let name = match op3 {
                        0 => "add",
                        1 => "and",
                        2 => "or",
                        3 => "xor",
                        4 => "sub",
                        5 => "andn",
                        6 => "orn",
                        7 => "xnor",
                        8 => {
                            if is64 {
                                "addc"
                            } else {
                                "addx"
                            }
                        }
                        9 => {
                            if is64 {
                                "mulx"
                            } else {
                                return None;
                            }
                        }
                        10 => "umul",
                        11 => "smul",
                        12 => {
                            if is64 {
                                "subc"
                            } else {
                                "subx"
                            }
                        }
                        13 => {
                            if is64 {
                                "udivx"
                            } else {
                                return None;
                            }
                        }
                        14 => "udiv",
                        15 => "sdiv",
                        16 => "addcc",
                        17 => "andcc",
                        18 => "orcc",
                        19 => "xorcc",
                        20 => "subcc",
                        21 => "andncc",
                        22 => "orncc",
                        23 => "xnorcc",
                        24 => {
                            if is64 {
                                "addccc"
                            } else {
                                "addxcc"
                            }
                        }
                        26 => "umulcc",
                        27 => "smulcc",
                        28 => {
                            if is64 {
                                "subccc"
                            } else {
                                "subxcc"
                            }
                        }
                        30 => "udivcc",
                        31 => "sdivcc",
                        32 => "taddcc",
                        33 => "tsubcc",
                        34 => "taddcctv",
                        35 => "tsubcctv",
                        36 => "mulscc",
                        45 => {
                            if is64 {
                                "sdivx"
                            } else {
                                return None;
                            }
                        }
                        _ => return None,
                    };
                    if !ibit && (word >> 5) & 0xff != 0 {
                        return None;
                    }
                    mk(
                        name,
                        format!(
                            "{}, {}, {}",
                            reg(rs1, is64),
                            src2(word, is64),
                            reg(rd, is64)
                        ),
                        InstrKind::Normal,
                        None,
                    )
                }
            }
        }
        // Loads and stores, main address space only.
        3 => {
            let ibit = (word >> 13) & 1 == 1;
            let (name, load, fp) = match op3 {
                0 => ("ld", true, false),
                1 => ("ldub", true, false),
                2 => ("lduh", true, false),
                3 => {
                    if is64 {
                        ("ldtw", true, false)
                    } else {
                        ("ldd", true, false)
                    }
                }
                4 => ("st", false, false),
                5 => ("stb", false, false),
                6 => ("sth", false, false),
                7 => {
                    if is64 {
                        ("sttw", false, false)
                    } else {
                        ("std", false, false)
                    }
                }
                8 => {
                    if is64 {
                        ("ldsw", true, false)
                    } else {
                        return None;
                    }
                }
                9 => ("ldsb", true, false),
                10 => ("ldsh", true, false),
                11 => {
                    if is64 {
                        ("ldx", true, false)
                    } else {
                        return None;
                    }
                }
                13 => ("ldstub", true, false),
                14 => {
                    if is64 {
                        ("stx", false, false)
                    } else {
                        return None;
                    }
                }
                15 => ("swap", true, false),
                32 => ("ldf", true, true),
                34 => {
                    if is64 {
                        ("ldq", true, true)
                    } else {
                        return None;
                    }
                }
                35 => ("ldd", true, true),
                36 => ("stf", false, true),
                38 => {
                    if is64 {
                        ("stq", false, true)
                    } else {
                        return None;
                    }
                }
                39 => ("std", false, true),
                _ => return None,
            };
            if !ibit && (word >> 5) & 0xff != 0 {
                return None;
            }
            let mem = format!("[{}]", addr_expr(word, rs1, is64));
            let operand_reg = if fp { freg(rd) } else { reg(rd, is64) };
            if load {
                mk(
                    name,
                    format!("{mem}, {operand_reg}"),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    name,
                    format!("{operand_reg}, {mem}"),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool, is64: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if le {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base.wrapping_add(off as u64);
        match decode_word(word, addr, is64) {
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
