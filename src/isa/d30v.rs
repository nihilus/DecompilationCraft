//! Mitsubishi D30V subset decoder: 32-bit SHORT instructions and
//! 64-bit LONG instructions (two words).
//!
//! Sources (binutils-gdb, checked before writing; there is no
//! `d30v-insn.h` in binutils - the formats live in the files below):
//! - `opcodes/d30v-opc.c`: `d30v_opcode_table` (name, op1 class
//!   BRA=0/LOGIC=1/IMEM=2/IALU1=4/IALU2=5, op2, format list),
//!   `d30v_operand_table` (Ra bits 17..12, Rb 11..6, Rc/imm6 5..0 by
//!   the `shift = 12 - position` rule, flag fields Fa/Fb/Fc at
//!   17..15/11..9/5..3, REL12/REL18/REL32 marked PC-relative with
//!   OPERAND_SHIFT scaling by 8) and `d30v_format_table`
//!   (SHORT_A/M/B1/B2/B3/U/F/AF/CMP/CMPU/A5/A1/AA/RA/AR/NONE/C1/C2,
//!   LONG/LONG_CMP/LONG_M/LONG_U/LONG_2 and modifiers).
//! - `opcodes/d30v-dis.c`: `lookup_opcode` (op1 = bits 27..25,
//!   op2 = bits 24..20, modifier = bits 19..18, ecc = bits 30..28),
//!   `extract_value` (LONG imm32 = w1[5..0]<<26 | w2[27..20]<<18 |
//!   w2[17..0]; other LONG operands read from w1 like SHORT),
//!   `print_insn_d30v` (a LONG is exactly the case where both words
//!   have bit 31 set; otherwise the pair is two SHORTs joined by
//!   `||`/`->`/`<-`), and the `.s`/`.l` suffix rule (shown when the
//!   opcode has a second format) plus `/ecc` suffix.
//! - `gas/config/tc-d30v.c` `build_insn`: the inverse imm32 packing
//!   (top 6 bits into w1[5..0], next 8 into w2[27..20], low 18 into
//!   w2[17..0]), which confirms the extraction above.
//! - `include/opcode/d30v.h`: opcode classes, ECC names
//!   (al/tx/fx/xt/xf/tt/tf/res), CMP condition names
//!   (eq/ne/gt/ge/lt/le/ps/ng), NOP = 0x00F00000.
//!
//! Verified answer to "16 or 32 bit?": D30V has no 16-bit form.
//! SHORT is one 32-bit word; LONG is a 64-bit pair, and fetch is a
//! pair of SHORTs or one LONG. This sweep mirrors the binutils
//! pairing rule on a linear stream: if the current word and the
//! next both have bit 31 set it tries one LONG (8-byte `.inst` if
//! that lookup fails); otherwise it decodes one SHORT (bit 31 is
//! then a slot marker that `lookup_opcode` ignores, and a trailing
//! lone SHORT at end of buffer still decodes).
//!
//! Excluded, hence `.inst`: the delayed-slot D2 formats
//! (dbrai/djmpi/dbsri/djsri/repeati and their LONG_D forms, which
//! carry two targets), reserved op1/op2 gaps, and IALU2 LONG forms
//! (none exist). The binutils table also has no push/pop mnemonics;
//! stack traffic uses the ld/st post-increment/pre-decrement forms.
//! PC-relative targets are based at the instruction's own address
//! (binutils bases a SHORT pair's second word at the pair address).

use crate::model::{InstrKind, Instruction, fmt_imm};

const ECC: [&str; 8] = ["al", "tx", "fx", "xt", "xf", "tt", "tf", "res"];
const CC: [&str; 8] = ["eq", "ne", "gt", "ge", "lt", "le", "ps", "ng"];
const FLAGS: [&str; 8] = ["f0", "f1", "f2", "f3", "s", "v", "va", "c"];

const IALU1_NAMES: [Option<&str>; 32] = [
    Some("add"),
    Some("add2h"),
    Some("sub"),
    Some("sub2h"),
    Some("addc"),
    Some("subb"),
    Some("adds"),
    Some("adds2h"),
    Some("abs"),
    None,
    Some("avg"),
    Some("avg2h"),
    Some("joinll"),
    Some("joinlh"),
    Some("joinhl"),
    Some("joinhh"),
    Some("addhlll"),
    Some("addhllh"),
    Some("addhlhl"),
    Some("addhlhh"),
    Some("addhhll"),
    Some("addhhlh"),
    Some("addhhhl"),
    Some("addhhhh"),
    Some("subhlll"),
    Some("subhllh"),
    Some("subhlhl"),
    Some("subhlhh"),
    Some("subhhll"),
    Some("subhhlh"),
    Some("subhhhl"),
    Some("subhhhh"),
];

fn reg(n: u32) -> String {
    // Binutils preferred names: r63 prints as sp (r62 stays r62).
    if n & 63 == 63 {
        "sp".to_string()
    } else {
        format!("r{}", n & 63)
    }
}

fn flag(n: u32) -> String {
    FLAGS[(n & 7) as usize].to_string()
}

fn acc(n: u32) -> String {
    format!("a{}", n & 1)
}

fn cr(n: u32) -> String {
    // Preferred control-register names from pre_defined_registers.
    match n & 63 {
        0 => "psw".to_string(),
        1 => "bpsw".to_string(),
        2 => "pc".to_string(),
        3 => "bpc".to_string(),
        4 => "dpsw".to_string(),
        5 => "dpc".to_string(),
        7 => "rpt_c".to_string(),
        8 => "rpt_s".to_string(),
        9 => "rpt_e".to_string(),
        10 => "mod_s".to_string(),
        11 => "mod_e".to_string(),
        14 => "iba".to_string(),
        15 => "eit_vb".to_string(),
        16 => "int_s".to_string(),
        17 => "int_m".to_string(),
        v => format!("cr{v}"),
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    ((v << shift) as i32 >> shift) as i64
}

fn mn(base: &str, is_long: bool, both: bool, ecc: u32) -> String {
    let mut s = base.to_string();
    if both {
        s.push_str(if is_long { ".l" } else { ".s" });
    }
    if ecc != 0 {
        s.push_str(&format!("/{}", ECC[(ecc & 7) as usize]));
    }
    s
}

fn mk(
    addr: u64,
    raw: &[u8],
    mnemonic: String,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
) -> Option<Instruction> {
    let mut i = Instruction::new(addr, raw.to_vec(), &mnemonic, &operands);
    i.kind = kind;
    i.target = target;
    Some(i)
}

// SHORT_A operand shapes (d30v_format_table): Ra/Rb are bits 17..12 /
// 11..6, the third field is Rc (bits 5..0) or a signed imm6 there.
fn fmt_a(w: u32, mod_: u32) -> Option<String> {
    let (ra, rb, rc) = ((w >> 12) & 63, (w >> 6) & 63, w & 63);
    match mod_ {
        0 => Some(format!("{}, {}, {}", reg(ra), reg(rb), reg(rc))),
        2 => Some(format!(
            "{}, {}, {}",
            reg(ra),
            reg(rb),
            fmt_imm(sext(rc, 6))
        )),
        _ => None,
    }
}

fn fmt_a5(w: u32, mod_: u32) -> Option<String> {
    // SHORT_A5: third field is Rc or an unsigned imm5 (bits 4..0).
    let (ra, rb, rc) = ((w >> 12) & 63, (w >> 6) & 63, w & 63);
    match mod_ {
        0 => Some(format!("{}, {}, {}", reg(ra), reg(rb), reg(rc))),
        2 => Some(format!(
            "{}, {}, {}",
            reg(ra),
            reg(rb),
            fmt_imm((rc & 31) as i64)
        )),
        _ => None,
    }
}

fn fmt_aa(w: u32, mod_: u32) -> Option<String> {
    // SHORT_AA: first operand is accumulator Aa (bit 17).
    let (rb, rc) = ((w >> 6) & 63, w & 63);
    let a = acc((w >> 17) & 1);
    match mod_ {
        0 => Some(format!("{a}, {}, {}", reg(rb), reg(rc))),
        2 => Some(format!("{a}, {}, {}", reg(rb), fmt_imm(sext(rc, 6)))),
        _ => None,
    }
}

fn fmt_a1(w: u32, mod_: u32) -> Option<String> {
    // SHORT_A1 (mac1 etc.): SHORT_A with odd modifiers 1/3.
    let (ra, rb, rc) = ((w >> 12) & 63, (w >> 6) & 63, w & 63);
    match mod_ {
        1 => Some(format!("{}, {}, {}", reg(ra), reg(rb), reg(rc))),
        3 => Some(format!(
            "{}, {}, {}",
            reg(ra),
            reg(rb),
            fmt_imm(sext(rc, 6))
        )),
        _ => None,
    }
}

fn fmt_ra(w: u32, mod_: u32) -> Option<String> {
    // SHORT_RA (mvfacc): Ra, Ab (accumulator at bit 11), Rc/imm6u.
    let (ra, rc) = ((w >> 12) & 63, w & 63);
    let ab = acc((w >> 11) & 1);
    match mod_ {
        0 => Some(format!("{}, {ab}, {}", reg(ra), reg(rc))),
        2 => Some(format!("{}, {ab}, {}", reg(ra), fmt_imm(rc as i64))),
        _ => None,
    }
}

fn fmt_ar(w: u32, mod_: u32) -> Option<String> {
    // SHORT_AR (mvtacc): Aa, Rb, Rc; modifier 0 only.
    if mod_ != 0 {
        return None;
    }
    Some(format!(
        "{}, {}, {}",
        acc((w >> 17) & 1),
        reg((w >> 6) & 63),
        reg(w & 63)
    ))
}

fn fmt_u(w: u32, mod_: u32) -> Option<String> {
    if mod_ != 0 {
        return None;
    }
    Some(format!("{}, {}", reg((w >> 12) & 63), reg((w >> 6) & 63)))
}

fn fmt_f(w: u32, mod_: u32) -> Option<String> {
    // SHORT_F: flag fields Fa/Fb/Fc at bits 17..15 / 11..9 / 5..3.
    match mod_ {
        0 => Some(format!(
            "{}, {}, {}",
            flag((w >> 15) & 7),
            flag((w >> 9) & 7),
            flag((w >> 3) & 7)
        )),
        2 => Some(format!(
            "{}, {}, {}",
            flag((w >> 15) & 7),
            flag((w >> 9) & 7),
            fmt_imm(sext(w & 63, 6))
        )),
        _ => None,
    }
}

fn fmt_af(w: u32, mod_: u32) -> Option<String> {
    // SHORT_AF (btst): Fa, Rb, Rc/imm6.
    let (rb, rc) = ((w >> 6) & 63, w & 63);
    match mod_ {
        0 => Some(format!("{}, {}, {}", flag((w >> 15) & 7), reg(rb), reg(rc))),
        2 => Some(format!(
            "{}, {}, {}",
            flag((w >> 15) & 7),
            reg(rb),
            fmt_imm(sext(rc, 6))
        )),
        _ => None,
    }
}

fn fmt_m(w: u32, mod_: u32) -> Option<String> {
    // SHORT_M/SHORT_M2: Ra, @(Rb,Rc) / @(Rb+,Rc) / @(Rb,imm6) / @(Rb-,Rc).
    let (ra, rb, rc) = ((w >> 12) & 63, (w >> 6) & 63, w & 63);
    match mod_ {
        0 => Some(format!("{}, @({}, {})", reg(ra), reg(rb), reg(rc))),
        1 => Some(format!("{}, @({}+, {})", reg(ra), reg(rb), reg(rc))),
        2 => Some(format!(
            "{}, @({}, {})",
            reg(ra),
            reg(rb),
            fmt_imm(sext(rc, 6))
        )),
        3 => Some(format!("{}, @({}-, {})", reg(ra), reg(rb), reg(rc))),
        _ => None,
    }
}

fn mem_name(op2: u32) -> Option<&'static str> {
    // IMEM op2 values from d30v_opcode_table (SHORT_M and SHORT_M2).
    Some(match op2 {
        0x00 => "ldb",
        0x01 => "ldhh",
        0x02 => "ldh",
        0x03 => "ld2h",
        0x04 => "ldw",
        0x05 => "ld4bh",
        0x06 => "ld2w",
        0x09 => "ldbu",
        0x0a => "ldhu",
        0x0d => "ld4bhu",
        0x10 => "stb",
        0x11 => "sthh",
        0x12 => "sth",
        0x13 => "st2h",
        0x14 => "stw",
        0x15 => "st4hb",
        0x16 => "st2w",
        _ => return None,
    })
}

fn sys_reg(field: u32, fake: u32) -> Option<String> {
    // mvfsys/mvtsys Fake id (bits 1..0): 0=control reg, 1=pswl,
    // 2=pswh, 3=flag register (d30v-dis.c control handling).
    match fake {
        0 => Some(cr(field)),
        1 => Some("pswl".to_string()),
        2 => Some("pswh".to_string()),
        3 => {
            if field <= 7 {
                Some(flag(field))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn decode_short(w: u32, addr: u64, raw: &[u8]) -> Option<Instruction> {
    let op1 = (w >> 25) & 7;
    let op2 = (w >> 20) & 31;
    let mod_ = (w >> 18) & 3;
    let ecc = (w >> 28) & 7;
    let (ra, rb, rc) = ((w >> 12) & 63, (w >> 6) & 63, w & 63);
    let normal = InstrKind::Normal;
    match op1 {
        4 => {
            // IALU1: add/sub/avg/join/addh*/subh* (SHORT_A + LONG),
            // abs is SHORT_U only.
            let name = IALU1_NAMES[op2 as usize]?;
            if op2 == 8 {
                let ops = fmt_u(w, mod_)?;
                mk(addr, raw, mn(name, false, false, ecc), ops, normal, None)
            } else {
                let ops = fmt_a(w, mod_)?;
                mk(addr, raw, mn(name, false, true, ecc), ops, normal, None)
            }
        }
        1 => {
            // LOGIC.
            match op2 {
                0x00 => {
                    let ops = fmt_af(w, mod_)?;
                    mk(addr, raw, mn("btst", false, false, ecc), ops, normal, None)
                }
                0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x10 | 0x11 | 0x12 | 0x13
                | 0x14 | 0x15 | 0x16 => {
                    let name = match op2 {
                        0x01 => "bnot",
                        0x02 => "bset",
                        0x03 => "bclr",
                        0x04 => "srahl",
                        0x05 => "srahh",
                        0x06 => "srlhl",
                        0x07 => "srlhh",
                        0x10 => "sra",
                        0x11 => "sra2h",
                        0x12 => "srl",
                        0x13 => "srl2h",
                        0x14 => "rot",
                        0x15 => "rot2h",
                        _ => "src",
                    };
                    let ops = fmt_a(w, mod_)?;
                    mk(addr, raw, mn(name, false, false, ecc), ops, normal, None)
                }
                0x08 | 0x0a | 0x0b => {
                    let name = match op2 {
                        0x08 => "andfg",
                        0x0a => "orfg",
                        _ => "xorfg",
                    };
                    let ops = fmt_f(w, mod_)?;
                    mk(addr, raw, mn(name, false, false, ecc), ops, normal, None)
                }
                0x09 => {
                    if mod_ != 0 {
                        return None;
                    }
                    let ops = format!("{}, {}", flag((w >> 15) & 7), flag((w >> 9) & 7));
                    mk(addr, raw, mn("notfg", false, false, ecc), ops, normal, None)
                }
                0x0c | 0x0d => {
                    // CMPcc/CMPUcc: CC is bits 17..15, the flag dest
                    // is bits 14..12 of the Ra field.
                    let base = if op2 == 0x0c { "cmp" } else { "cmpu" };
                    let name = format!("{}{}", base, CC[((w >> 15) & 7) as usize]);
                    let third = match mod_ {
                        0 => reg(rc),
                        2 => {
                            if op2 == 0x0c {
                                fmt_imm(sext(rc, 6))
                            } else {
                                fmt_imm(rc as i64) // CMPU imm6 is unsigned
                            }
                        }
                        _ => return None,
                    };
                    let ops = format!("{}, {}, {third}", flag((w >> 12) & 7), reg(rb));
                    mk(addr, raw, mn(&name, false, true, ecc), ops, normal, None)
                }
                0x18 | 0x1a | 0x1b => {
                    let name = match op2 {
                        0x18 => "and",
                        0x1a => "or",
                        _ => "xor",
                    };
                    let ops = fmt_a(w, mod_)?;
                    mk(addr, raw, mn(name, false, true, ecc), ops, normal, None)
                }
                0x19 => {
                    let ops = fmt_u(w, mod_)?;
                    mk(addr, raw, mn("not", false, false, ecc), ops, normal, None)
                }
                _ => None,
            }
        }
        2 => {
            // IMEM: ld/st forms, plus modinc/moddec (op2 7).
            if op2 == 7 {
                let name = match mod_ {
                    1 => "modinc",
                    3 => "moddec",
                    _ => return None,
                };
                let ops = format!("{}, {}", reg(rb), fmt_imm((rc & 31) as i64));
                return mk(addr, raw, mn(name, false, false, ecc), ops, normal, None);
            }
            let name = mem_name(op2)?;
            let ops = fmt_m(w, mod_)?;
            mk(addr, raw, mn(name, false, true, ecc), ops, normal, None)
        }
        5 => {
            // IALU2: multiplies, saturates, accumulator moves (all
            // SHORT-only in the binutils table).
            match op2 {
                0x00 | 0x01 | 0x04 | 0x05 | 0x06 | 0x07 | 0x10 => {
                    let name = match op2 {
                        0x00 => "mul2h",
                        0x01 => "mulx2h",
                        0x04 => "mulhxll",
                        0x05 => "mulhxlh",
                        0x06 => "mulhxhl",
                        0x07 => "mulhxhh",
                        _ => "mul",
                    };
                    let ops = fmt_a(w, mod_)?;
                    mk(addr, raw, mn(name, false, false, ecc), ops, normal, None)
                }
                0x08 | 0x09 | 0x0a | 0x0b | 0x1c | 0x1d => {
                    let name = match op2 {
                        0x08 => "sat",
                        0x09 => "sat2h",
                        0x0a => "satz",
                        0x0b => "satz2h",
                        0x1c => "sathl",
                        _ => "sathh",
                    };
                    let ops = fmt_a5(w, mod_)?;
                    mk(addr, raw, mn(name, false, false, ecc), ops, normal, None)
                }
                0x0f => {
                    let ops = fmt_ar(w, mod_)?;
                    mk(
                        addr,
                        raw,
                        mn("mvtacc", false, false, ecc),
                        ops,
                        normal,
                        None,
                    )
                }
                0x14 | 0x15 | 0x16 | 0x17 => {
                    // mac/msub family: even modifiers pick the *0
                    // (SHORT_A) entry, odd modifiers the *1 (SHORT_A1).
                    let base = match op2 {
                        0x14 => "mac",
                        0x15 => "macs",
                        0x16 => "msub",
                        _ => "msubs",
                    };
                    let (ops, suffix) = if mod_ % 2 == 0 {
                        (fmt_a(w, mod_)?, "0")
                    } else {
                        (fmt_a1(w, mod_)?, "1")
                    };
                    let name = format!("{base}{suffix}");
                    mk(addr, raw, mn(&name, false, false, ecc), ops, normal, None)
                }
                0x18 | 0x19 => {
                    let name = if op2 == 0x18 { "mulx" } else { "mulxs" };
                    let ops = fmt_aa(w, mod_)?;
                    mk(addr, raw, mn(name, false, false, ecc), ops, normal, None)
                }
                0x1f => {
                    let ops = fmt_ra(w, mod_)?;
                    mk(
                        addr,
                        raw,
                        mn("mvfacc", false, false, ecc),
                        ops,
                        normal,
                        None,
                    )
                }
                _ => None,
            }
        }
        0 => {
            // BRA class: branches, jumps, calls, system forms.
            let rel12 = addr.wrapping_add((sext(w & 0xfff, 12) << 3) as u64);
            let rel18 = addr.wrapping_add((sext(w & 0x3ffff, 18) << 3) as u64);
            let abs12 = (sext(w & 0xfff, 12) << 3) as u64;
            let abs18 = (sext(w & 0x3ffff, 18) << 3) as u64;
            match op2 {
                0x00 | 0x02 => {
                    let (name, kind) = if op2 == 0x00 {
                        ("bra", InstrKind::Jump)
                    } else {
                        ("bsr", InstrKind::Call)
                    };
                    match mod_ {
                        0 => mk(addr, raw, mn(name, false, true, ecc), reg(rc), kind, None),
                        2 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("0x{rel18:X}"),
                            kind,
                            Some(rel18),
                        ),
                        _ => None,
                    }
                }
                0x01 | 0x03 => {
                    let (name, kind) = if op2 == 0x01 {
                        ("jmp", InstrKind::Jump)
                    } else {
                        ("jsr", InstrKind::Call)
                    };
                    match mod_ {
                        0 => mk(addr, raw, mn(name, false, true, ecc), reg(rc), kind, None),
                        2 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("0x{abs18:X}"),
                            kind,
                            Some(abs18),
                        ),
                        _ => None,
                    }
                }
                0x04 | 0x06 => {
                    // bratnz/bratzr, bsrtnz/bsrtzr (SHORT_B3b/B3r).
                    let name = match (op2, mod_ % 2) {
                        (0x04, 1) => "bratnz",
                        (0x04, _) => "bratzr",
                        (_, 1) => "bsrtnz",
                        _ => "bsrtzr",
                    };
                    let kind = if op2 == 0x04 {
                        InstrKind::CondJump
                    } else {
                        InstrKind::Call
                    };
                    match mod_ {
                        0 | 1 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, {}", reg(ra), reg(rc)),
                            kind,
                            None,
                        ),
                        _ => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, 0x{rel12:X}", reg(ra)),
                            kind,
                            Some(rel12),
                        ),
                    }
                }
                0x05 | 0x07 => {
                    // jmptnz/jmptzr, jsrtnz/jsrtzr (absolute imm12).
                    let name = match (op2, mod_ % 2) {
                        (0x05, 1) => "jmptnz",
                        (0x05, _) => "jmptzr",
                        (_, 1) => "jsrtnz",
                        _ => "jsrtzr",
                    };
                    let kind = if op2 == 0x05 {
                        InstrKind::Jump
                    } else {
                        InstrKind::Call
                    };
                    match mod_ {
                        0 | 1 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, {}", reg(ra), reg(rc)),
                            kind,
                            None,
                        ),
                        _ => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, 0x{abs12:X}", reg(ra)),
                            kind,
                            Some(abs12),
                        ),
                    }
                }
                0x08 => {
                    if mod_ != 0 {
                        return None;
                    }
                    mk(
                        addr,
                        raw,
                        mn("reit", false, false, ecc),
                        String::new(),
                        InstrKind::Ret,
                        None,
                    )
                }
                0x09 => {
                    // trap: SHORT_B1 register form or SHORT_T imm5.
                    match mod_ {
                        0 => mk(
                            addr,
                            raw,
                            mn("trap", false, true, ecc),
                            reg(rc),
                            InstrKind::Call,
                            None,
                        ),
                        2 => mk(
                            addr,
                            raw,
                            mn("trap", false, true, ecc),
                            fmt_imm((rc & 31) as i64),
                            InstrKind::Call,
                            None,
                        ),
                        _ => None,
                    }
                }
                0x0a => {
                    if mod_ != 0 {
                        return None;
                    }
                    mk(
                        addr,
                        raw,
                        mn("rtd", false, false, ecc),
                        String::new(),
                        InstrKind::Ret,
                        None,
                    )
                }
                0x0b => {
                    if mod_ != 0 {
                        return None;
                    }
                    mk(
                        addr,
                        raw,
                        mn("dbt", false, false, ecc),
                        String::new(),
                        normal,
                        None,
                    )
                }
                0x0e => {
                    if mod_ != 0 {
                        return None;
                    }
                    let ops = format!("{}, {}", sys_reg(ra, w & 3)?, reg(rb));
                    mk(
                        addr,
                        raw,
                        mn("mvtsys", false, false, ecc),
                        ops,
                        normal,
                        None,
                    )
                }
                0x0f => {
                    if mod_ != 0 {
                        return None;
                    }
                    mk(
                        addr,
                        raw,
                        mn("nop", false, false, ecc),
                        String::new(),
                        InstrKind::Nop,
                        None,
                    )
                }
                0x10 | 0x12 => {
                    // dbra/dbsr (SHORT_B3r, delayed).
                    let (name, kind) = if op2 == 0x10 {
                        ("dbra", InstrKind::CondJump)
                    } else {
                        ("dbsr", InstrKind::Call)
                    };
                    match mod_ {
                        0 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, {}", reg(ra), reg(rc)),
                            kind,
                            None,
                        ),
                        2 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, 0x{rel12:X}", reg(ra)),
                            kind,
                            Some(rel12),
                        ),
                        _ => None,
                    }
                }
                0x11 | 0x13 => {
                    // djmp/djsr (SHORT_B3, delayed, absolute).
                    let (name, kind) = if op2 == 0x11 {
                        ("djmp", InstrKind::Jump)
                    } else {
                        ("djsr", InstrKind::Call)
                    };
                    match mod_ {
                        0 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, {}", reg(ra), reg(rc)),
                            kind,
                            None,
                        ),
                        2 => mk(
                            addr,
                            raw,
                            mn(name, false, true, ecc),
                            format!("{}, 0x{abs12:X}", reg(ra)),
                            kind,
                            Some(abs12),
                        ),
                        _ => None,
                    }
                }
                0x18 => {
                    // repeat (SHORT_D1r): count register, target.
                    match mod_ {
                        0 => mk(
                            addr,
                            raw,
                            mn("repeat", false, true, ecc),
                            format!("{}, {}", reg(ra), reg(rc)),
                            InstrKind::CondJump,
                            None,
                        ),
                        2 => mk(
                            addr,
                            raw,
                            mn("repeat", false, true, ecc),
                            format!("{}, 0x{rel12:X}", reg(ra)),
                            InstrKind::CondJump,
                            Some(rel12),
                        ),
                        _ => None,
                    }
                }
                0x1e => {
                    if mod_ != 0 {
                        return None;
                    }
                    let ops = format!("{}, {}", reg(ra), sys_reg(rb, w & 3)?);
                    mk(
                        addr,
                        raw,
                        mn("mvfsys", false, false, ecc),
                        ops,
                        normal,
                        None,
                    )
                }
                // 0x14..0x17 and 0x1a are the D2 delayed-slot forms
                // (dbrai/djmpi/dbsri/djsri/repeati): excluded.
                _ => None,
            }
        }
        _ => None,
    }
}

fn decode_long(w1: u32, w2: u32, addr: u64, raw: &[u8]) -> Option<Instruction> {
    let op1 = (w1 >> 25) & 7;
    let op2 = (w1 >> 20) & 31;
    let mod_ = (w1 >> 18) & 3;
    let ecc = (w1 >> 28) & 7;
    let (ra, rb) = ((w1 >> 12) & 63, (w1 >> 6) & 63);
    // imm32 packing (extract_value / build_insn, see header).
    let imm32: u32 = ((w1 & 0x3f) << 26) | (((w2 >> 20) & 0xff) << 18) | (w2 & 0x3ffff);
    let imm_hex = format!("0x{imm32:X}");
    let rel32 = addr.wrapping_add((imm32 as i32 as i64) as u64);
    let abs32 = imm32 as u64;
    let normal = InstrKind::Normal;
    match op1 {
        4 => {
            if mod_ != 2 || op2 == 8 {
                return None;
            }
            let name = IALU1_NAMES[op2 as usize]?;
            let ops = format!("{}, {}, {imm_hex}", reg(ra), reg(rb));
            mk(addr, raw, mn(name, true, true, ecc), ops, normal, None)
        }
        1 => match op2 {
            0x18 | 0x1a | 0x1b => {
                if mod_ != 2 {
                    return None;
                }
                let name = match op2 {
                    0x18 => "and",
                    0x1a => "or",
                    _ => "xor",
                };
                let ops = format!("{}, {}, {imm_hex}", reg(ra), reg(rb));
                mk(addr, raw, mn(name, true, true, ecc), ops, normal, None)
            }
            0x0c | 0x0d => {
                if mod_ != 2 {
                    return None;
                }
                let base = if op2 == 0x0c { "cmp" } else { "cmpu" };
                let name = format!("{}{}", base, CC[((w1 >> 15) & 7) as usize]);
                let ops = format!("{}, {}, {imm_hex}", flag((w1 >> 12) & 7), reg(rb));
                mk(addr, raw, mn(&name, true, true, ecc), ops, normal, None)
            }
            _ => None,
        },
        2 => {
            if mod_ != 2 {
                return None;
            }
            let name = mem_name(op2)?;
            let ops = format!("{}, @({}, {imm_hex})", reg(ra), reg(rb));
            mk(addr, raw, mn(name, true, true, ecc), ops, normal, None)
        }
        0 => {
            // LONG_U/LONG_2 branch forms, modifiers 2 (even/tzr) or
            // 3 (odd/tnz) for the conditional register+target forms.
            match op2 {
                0x00 | 0x02 => {
                    if mod_ != 2 {
                        return None;
                    }
                    let (name, kind) = if op2 == 0x00 {
                        ("bra", InstrKind::Jump)
                    } else {
                        ("bsr", InstrKind::Call)
                    };
                    mk(
                        addr,
                        raw,
                        mn(name, true, true, ecc),
                        format!("0x{rel32:X}"),
                        kind,
                        Some(rel32),
                    )
                }
                0x01 | 0x03 => {
                    if mod_ != 2 {
                        return None;
                    }
                    let (name, kind) = if op2 == 0x01 {
                        ("jmp", InstrKind::Jump)
                    } else {
                        ("jsr", InstrKind::Call)
                    };
                    mk(
                        addr,
                        raw,
                        mn(name, true, true, ecc),
                        format!("0x{abs32:X}"),
                        kind,
                        Some(abs32),
                    )
                }
                0x04 | 0x06 => {
                    let (name, kind) = match (op2, mod_) {
                        (0x04, 3) => ("bratnz", InstrKind::CondJump),
                        (0x04, 2) => ("bratzr", InstrKind::CondJump),
                        (0x06, 3) => ("bsrtnz", InstrKind::Call),
                        (0x06, 2) => ("bsrtzr", InstrKind::Call),
                        _ => return None,
                    };
                    mk(
                        addr,
                        raw,
                        mn(name, true, true, ecc),
                        format!("{}, 0x{rel32:X}", reg(ra)),
                        kind,
                        Some(rel32),
                    )
                }
                0x05 | 0x07 => {
                    let (name, kind) = match (op2, mod_) {
                        (0x05, 3) => ("jmptnz", InstrKind::Jump),
                        (0x05, 2) => ("jmptzr", InstrKind::Jump),
                        (0x07, 3) => ("jsrtnz", InstrKind::Call),
                        (0x07, 2) => ("jsrtzr", InstrKind::Call),
                        _ => return None,
                    };
                    mk(
                        addr,
                        raw,
                        mn(name, true, true, ecc),
                        format!("{}, 0x{abs32:X}", reg(ra)),
                        kind,
                        Some(abs32),
                    )
                }
                0x10 | 0x11 | 0x12 | 0x13 | 0x18 => {
                    if mod_ != 2 {
                        return None;
                    }
                    let (name, kind, is_rel) = match op2 {
                        0x10 => ("dbra", InstrKind::CondJump, true),
                        0x11 => ("djmp", InstrKind::Jump, false),
                        0x12 => ("dbsr", InstrKind::Call, true),
                        0x13 => ("djsr", InstrKind::Call, false),
                        _ => ("repeat", InstrKind::CondJump, true),
                    };
                    let (t, txt) = if is_rel {
                        (rel32, format!("0x{rel32:X}"))
                    } else {
                        (abs32, format!("0x{abs32:X}"))
                    };
                    mk(
                        addr,
                        raw,
                        mn(name, true, true, ecc),
                        format!("{}, {txt}", reg(ra)),
                        kind,
                        Some(t),
                    )
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let read = |off: usize| -> u32 {
        let c = &bytes[off..off + 4];
        if le {
            u32::from_le_bytes(c.try_into().unwrap())
        } else {
            u32::from_be_bytes(c.try_into().unwrap())
        }
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let addr = base.wrapping_add(off as u64);
        let w1 = read(off);
        // LONG candidate: both words have bit 31 set (FM01 in
        // d30v-dis.c print_insn_d30v: `in1 & in2 & FM01`).
        if w1 & 0x8000_0000 != 0 && off + 8 <= bytes.len() {
            let w2 = read(off + 4);
            if w2 & 0x8000_0000 != 0 {
                let chunk = &bytes[off..off + 8];
                match decode_long(w1, w2, addr, chunk) {
                    Some(ins) => out.push(ins),
                    None => {
                        let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                        out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
                    }
                }
                off += 8;
                continue;
            }
        }
        let chunk = &bytes[off..off + 4];
        match decode_short(w1, addr, chunk) {
            Some(ins) => out.push(ins),
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
