//! ARCv2 (EM/HS) subset decoder: 16-bit compact and 32-bit instructions.
//!
//! Sources, checked before writing: binutils-gdb `opcodes/arc-tbl.h`
//! (opcode/mask pairs and the bit-pattern comments quoted in the tests),
//! `opcodes/arc-opc.c` (operand fields, short-register mapping, condition
//! codes, ZZ size flags), `opcodes/arc-fxi.h` (SIMM12_20, SIMM9_8,
//! SIMM21/25_A16/A32_5, SIMM10_A16_7_S extracts) and `opcodes/arc-dis.c`
//! (`regnames`, `bfd_getm32`, `arc_insn_length`).
//!
//! Byte order is the part everyone gets wrong, so it is stated plainly:
//! `little_endian == true` is the order an ARC LE ELF contains, which is
//! *middle-endian*: each 16-bit half is little-endian and the two halves
//! of a 32-bit instruction are swapped (memory bytes B A D C for a logical
//! word A B C D; `bfd_getm32` in arc-dis.c, `bfd_get_32_me` in elf32-arc.c).
//! A logical word is therefore *not* stored as `u32::to_le_bytes`.
//! `little_endian == false` is plain big-endian. 16-bit instructions are
//! a plain halfword in the respective order. Length (ARCv2, `arc_insn_length`):
//! first halfword `>> 11 > 7` means 16-bit, otherwise 32-bit.
//!
//! Register names are binutils' (`gp` = r26, `fp` = r27, `sp` = r28,
//! `ilink` = r29, `blink` = r31, `lp_count` = r60, `pcl` = r63); field
//! value 62 is the long-immediate marker in a source field and the null
//! destination `0` (ZA) in a destination field.
//!
//! Corrections to the guessed encodings in the task brief: `nop` is
//! 0x264A7000 (the `mov 0,0` ZA/u6 form; `nop_s` is 0x78E0), not
//! 0x260F0000 and not `mov r0,r0`. There is no 32-bit imm11 form: ALU
//! immediates are u6 (bits 11-6), split s12 (SIMM12_20) or a following
//! 32-bit limm word. `sub` is `rsub` (subop 0x0E, operands unswapped) and
//! `xor` is `bxor` (subop 0x12). `jli` exists only as the 16-bit `jli_s`.
//! `sp` is r28, not r13 (r13 is a plain caller-saved register here).
//!
//! Coverage: b/bl (s21.cc / s25, `.d`), j/jl (reg, u6 and s12 PC-relative
//! forms, limm, `.d`, `.cc`), add/and/or/bxor/rsub (reg/u6/s12/limm, `.f`,
//! `.cc` two-operand forms), mov (reg/u6/s12/limm, `.f`, `.cc`), cmp,
//! flag, sleep/seti/brk/nop, ld/st (s9 form, ld reg-indexed form, ld
//! absolute-limm form, ZZ sizes .w/.b/.h/.d(ldd), `.di`, `.aa` writeback
//! suffixes, `.x` sign-extend), shifts (major-5 three-operand
//! asl/lsr/asr/ror and the major-4 SOP two-operand forms
//! asl/asr/lsr/ror/rrc/rlc/rol, sexb/sexh/extb/exth/abs/not: reg/u6/limm,
//! `.f`), sr/lr aux-register moves (aux as reg-field/u6/s12/limm, `.f`
//! bit is don't-care in v2; sr limm source), lp (s13 and u7 PC-relative
//! forms, `.cc` u7 form), and the compressed subset in `decode16`.
//! Everything else (FP/DSP/extension majors, major-5 DSP SOPs,
//! min/max/mul/div, double-limm forms, st.W6 pair forms) becomes
//! `.inst` at its
//! true width (4 bytes, or 2 for a 16-bit-form halfword). A limm-marked
//! form at the end of the buffer (no following word) is `.inst` width 4.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn reg(n: u32) -> String {
    match n & 0x3f {
        26 => "gp".to_string(),
        27 => "fp".to_string(),
        28 => "sp".to_string(),
        29 => "ilink".to_string(),
        31 => "blink".to_string(),
        60 => "lp_count".to_string(),
        62 => "0".to_string(),
        63 => "pcl".to_string(),
        v => format!("r{v}"),
    }
}

/// 3-bit short register field: 0-3 = r0-r3, 4-7 = r12-r15
/// (`extract_ras`/`extract_rbs`/`extract_rcs` in arc-opc.c).
fn reg_s(n: u32) -> String {
    let v = match n & 7 {
        0..=3 => n & 7,
        v => v + 8,
    };
    reg(v)
}

fn sext(v: u32, bits: u32) -> i64 {
    let s = 32 - bits;
    (((v << s) as i32) >> s) as i64
}

fn b_ra(w: u32) -> u32 {
    w & 0x3f
}
fn b_rb(w: u32) -> u32 {
    (((w >> 12) & 7) << 3) | ((w >> 24) & 7)
}
fn b_rc(w: u32) -> u32 {
    (w >> 6) & 0x3f
}
fn uimm6(w: u32) -> u32 {
    (w >> 6) & 0x3f
}
fn simm12(w: u32) -> i64 {
    sext(((w >> 6) & 0x3f) | (((w >> 0) & 0x3f) << 6), 12)
}
/// SIMM13_A16_20 (arc-fxi.h): byte offset for `lp`.
fn simm13_a16(w: u32) -> i64 {
    sext(((w >> 6) & 0x3f) << 1 | ((w >> 0) & 0x3f) << 7, 13)
}
fn simm9(w: u32) -> i64 {
    sext(((w >> 16) & 0xff) | (((w >> 15) & 1) << 8), 9)
}

/// SIMM21_A16_5 / SIMM25_A16_5 (arc-fxi.h): byte offset for `b`.
fn simm21_a16(w: u32) -> i64 {
    sext(((w >> 17) & 0x3ff) << 1 | ((w >> 6) & 0x3ff) << 11, 21)
}
fn simm25_a16(w: u32) -> i64 {
    sext(
        ((w >> 17) & 0x3ff) << 1 | ((w >> 6) & 0x3ff) << 11 | ((w >> 0) & 0xf) << 21,
        25,
    )
}
/// SIMM21_A32_5 / SIMM25_A32_5 (arc-fxi.h): byte offset for `bl`.
fn simm21_a32(w: u32) -> i64 {
    sext(((w >> 18) & 0x1ff) << 2 | ((w >> 6) & 0x3ff) << 11, 21)
}
fn simm25_a32(w: u32) -> i64 {
    sext(
        ((w >> 18) & 0x1ff) << 2 | ((w >> 6) & 0x3ff) << 11 | ((w >> 0) & 0xf) << 21,
        25,
    )
}

/// ARC condition codes (`arc_flag_operands` in arc-opc.c); 0 = al.
fn cc_name(c: u32) -> Option<&'static str> {
    Some(match c {
        0 => "al",
        1 => "eq",
        2 => "ne",
        3 => "p",
        4 => "n",
        5 => "c",
        6 => "nc",
        7 => "v",
        8 => "nv",
        9 => "gt",
        10 => "ge",
        11 => "lt",
        12 => "le",
        13 => "hi",
        14 => "ls",
        15 => "pnz",
        21 => "nj",
        23 => "nm",
        24 => "nt",
        _ => return None,
    })
}

/// ZZ size field (bits 8-7 of the s9 forms): 0 = word (implicit, no flag),
/// 1 = .b, 2 = .h, 3 = doubleword (`ldd`/`std` entries carry `110` there).
fn zz_suffix(zz: u32, sign_extend: bool) -> String {
    let mut s = match zz {
        1 => ".b".to_string(),
        2 => ".h".to_string(),
        3 => ".d".to_string(),
        _ => ".w".to_string(),
    };
    if sign_extend && (zz == 1 || zz == 2) {
        s.push_str(".x");
    }
    s
}

fn aa_suffix(aa: u32) -> &'static str {
    match aa {
        1 => ".a",
        2 => ".aw",
        3 => ".ab",
        _ => "",
    }
}

fn mem_op(base: &str, imm: i64) -> String {
    if imm == 0 {
        format!("[{base}]")
    } else {
        format!("[{base}, {}]", fmt_imm(imm))
    }
}

/// Does this 32-bit word carry a following limm word (single-limm forms
/// only; double-limm forms deliberately report false and become `.inst`)?
pub fn needs_limm(w: u32) -> bool {
    let major = w >> 27;
    let c = b_rc(w);
    let b = b_rb(w);
    match major {
        2 => {
            // ld a,limm[,s9]: top byte 0x16 and bits 14-12 = 111.
            ((w >> 24) & 0xff) == 0x16 && ((w >> 12) & 7) == 7
        }
        3 => {
            // st src,[b,s9] with src field 62; the 0x1E absolute-limm
            // family (bits 26-24 = 111) is out of subset.
            ((w >> 24) & 7) != 7 && c == 62
        }
        4 | 5 => {
            let mode = (w >> 22) & 3;
            let subop = (w >> 16) & 0x3f;
            let cc_reg = ((w >> 5) & 1) == 0;
            // sleep/seti SOP: exact masks, operand in bits 11-6.
            if (w & 0xffff_f03f) == 0x212f_003f || (w & 0xffff_f03f) == 0x262f_003f {
                return mode == 0 && c == 62;
            }
            // ld a,[b,c] reg-indexed form (bits 21-19 = 110).
            if major == 4 && ((w >> 19) & 7) == 0b110 && subop >= 0x30 {
                return (b == 62) ^ (c == 62);
            }
            match subop {
                // Major-4 ALU group, or major-5 shift group (subops 0-3).
                0x00..=0x05 | 0x0a | 0x0c | 0x0e | 0x12
                    if (major == 4 && !matches!(subop, 0x01 | 0x02 | 0x03))
                        || (major == 5 && subop <= 0x03) =>
                {
                    if mode == 0 && b == 62 && c == 62 {
                        return false; // double-limm form
                    }
                    // B=62 is a limm source for ALU/cmp, but mov's ZA dest.
                    if b == 62 && subop != 0x0a {
                        return true;
                    }
                    match mode {
                        0 => c == 62,
                        3 => cc_reg && c == 62,
                        _ => false,
                    }
                }
                0x20 | 0x21 | 0x22 | 0x23 => match mode {
                    0 => c == 62,
                    3 => cc_reg && c == 62,
                    _ => false,
                },
                0x29 => match mode {
                    0 => c == 62,
                    3 => cc_reg && c == 62,
                    _ => false,
                },
                // SOP two-operand shifts (major 4): limm shift amount.
                0x2f if major == 4 => mode == 0 && c == 62,
                // lr: limm aux register in mode 00.
                0x2a if major == 4 => mode == 0 && c == 62,
                // sr: limm source (B=62) or limm aux (C=62), not both.
                0x2b if major == 4 => match mode {
                    0 => (b == 62) ^ (c == 62),
                    1 | 2 => b == 62,
                    _ => false,
                },
                _ => false,
            }
        }
        _ => false,
    }
}

fn limm_str(limm: Option<u32>) -> String {
    match limm {
        Some(v) => fmt_imm(v as i32 as i64),
        None => "limm?".to_string(),
    }
}

pub fn decode32(w: u32, addr: u64, limm: Option<u32>) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, w.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // Exact singletons first (arc-tbl.h masks are 0xFFFFFFFF for these).
    if w == 0x264a_7000 {
        return mk("nop", String::new(), InstrKind::Nop, None);
    }
    if w == 0x256f_003f {
        return mk("brk", String::new(), InstrKind::Normal, None);
    }
    let major = w >> 27;
    match major {
        // b / bl: bit 16 set = unconditional s25, clear = cc in bits 4-0.
        0 | 1 => {
            let is_call = major == 1;
            let delay = ((w >> 5) & 1) == 1;
            // Unconditional marker: bit 16 for `b` (A16 fields), bit 17 for
            // `bl` (A32 fields are one bit narrower; tbl masks F801/F803).
            let unconditional = if is_call {
                ((w >> 17) & 1) == 1
            } else {
                ((w >> 16) & 1) == 1
            };
            let (off, cc) = if unconditional {
                (
                    if is_call {
                        simm25_a32(w)
                    } else {
                        simm25_a16(w)
                    },
                    0u32,
                )
            } else {
                let c = w & 0x1f;
                cc_name(c)?;
                (
                    if is_call {
                        simm21_a32(w)
                    } else {
                        simm21_a16(w)
                    },
                    c,
                )
            };
            let target = addr.wrapping_add(off as u64);
            let mut name = if is_call {
                "bl".to_string()
            } else {
                "b".to_string()
            };
            if cc != 0 {
                name.push_str(&format!(".{}", cc_name(cc).unwrap()));
            }
            if delay {
                name.push_str(".d");
            }
            let kind = if cc != 0 {
                InstrKind::CondJump
            } else if is_call {
                InstrKind::Call
            } else {
                InstrKind::Jump
            };
            mk(&name, format!("0x{target:X}"), kind, Some(target))
        }
        // ld: s9 form (major 2), absolute-limm form (top byte 0x16).
        2 => {
            let a = b_ra(w);
            let zz = (w >> 7) & 3;
            let x = ((w >> 6) & 1) == 1;
            let aa = (w >> 9) & 3;
            let di = if ((w >> 11) & 1) == 1 { ".di" } else { "" };
            if ((w >> 24) & 0xff) == 0x16 && ((w >> 12) & 7) == 7 {
                let name = format!("ld{di}{}", zz_suffix(zz, x));
                let imm = simm9(w);
                let mem = if imm == 0 {
                    format!("[{}]", limm_str(limm))
                } else {
                    format!("[{}, {}]", limm_str(limm), fmt_imm(imm))
                };
                return mk(&name, format!("{}, {mem}", reg(a)), InstrKind::Normal, None);
            }
            let base = reg(b_rb(w));
            let name = format!("ld{di}{}{}", aa_suffix(aa), zz_suffix(zz, x));
            mk(
                &name,
                format!("{}, {}", reg(a), mem_op(&base, simm9(w))),
                InstrKind::Normal,
                None,
            )
        }
        // st: s9 form only; bit 0 set is the v2 W6-pair form (out of subset).
        3 => {
            if ((w >> 24) & 7) == 7 || (w & 1) == 1 {
                return None;
            }
            let zz = (w >> 1) & 3;
            let aa = (w >> 3) & 3;
            let di = if ((w >> 5) & 1) == 1 { ".di" } else { "" };
            let src = if b_rc(w) == 62 {
                limm_str(limm)
            } else {
                reg(b_rc(w))
            };
            let name = format!("st{di}{}{}", aa_suffix(aa), zz_suffix(zz, false));
            let base = reg(b_rb(w));
            mk(
                &name,
                format!("{src}, {}", mem_op(&base, simm9(w))),
                InstrKind::Normal,
                None,
            )
        }
        4 | 5 => decode_major4(w, addr, limm, &mk),
        _ => None,
    }
}

fn decode_major4<F>(w: u32, addr: u64, limm: Option<u32>, mk: &F) -> Option<Instruction>
where
    F: Fn(&str, String, InstrKind, Option<u64>) -> Option<Instruction>,
{
    let major = w >> 27;
    let mode = (w >> 22) & 3;
    let subop = (w >> 16) & 0x3f;
    let f_flag = ((w >> 15) & 1) == 1;
    let a = b_ra(w);
    let b = b_rb(w);
    let c = b_rc(w);
    let limm_b = b == 62;

    // sleep/seti SOP forms: bits 5-0 = 111111, bits 15-12 = 0000.
    // The 0x212f sleep form (mode 00) takes a register operand;
    // the 0x216f form (mode 01) takes the u6 immediate.
    if (w & 0xffff_f03f) == 0x212f_003f || (w & 0xffff_f03f) == 0x216f_003f {
        let op = if c == 62 && mode == 0 {
            limm_str(limm)
        } else if mode == 0 {
            reg(c)
        } else {
            fmt_imm(uimm6(w) as i64)
        };
        return mk("sleep", op, InstrKind::Normal, None);
    }
    if (w & 0xffff_f03f) == 0x262f_003f || (w & 0xffff_f03f) == 0x266f_003f {
        let op = if c == 62 && mode == 0 {
            limm_str(limm)
        } else {
            fmt_imm(uimm6(w) as i64)
        };
        return mk("seti", op, InstrKind::Normal, None);
    }

    // ld a,[b,c] (and limm-base / limm-index variants): bits 21-19 = 110.
    if major == 4 && ((w >> 19) & 7) == 0b110 && subop >= 0x30 {
        let zz = (w >> 17) & 3;
        let x = ((w >> 16) & 1) == 1;
        let aa = mode;
        let di = if f_flag { ".di" } else { "" };
        let base = if limm_b { limm_str(limm) } else { reg(b) };
        let index = if c == 62 { limm_str(limm) } else { reg(c) };
        if limm_b && c == 62 {
            return None; // double-limm form
        }
        let name = format!("ld{di}{}{}", aa_suffix(aa), zz_suffix(zz, x));
        return mk(
            &name,
            format!("{}, [{base}, {index}]", reg(a)),
            InstrKind::Normal,
            None,
        );
    }

    // j / jl: subops 0x20 (j), 0x21 (j.d), 0x22 (jl), 0x23 (jl.d).
    if major == 4 && (0x20..=0x23).contains(&subop) {
        let is_link = subop >= 0x22;
        let delay = if subop & 1 == 1 { ".d" } else { "" };
        let (operand, target, cc) = match mode {
            0 => {
                if c == 62 {
                    let v = limm?;
                    (limm_str(limm), Some(v as u64), 0u32)
                } else {
                    (format!("[{}]", reg(c)), None, 0u32)
                }
            }
            1 => {
                let t = addr.wrapping_add(uimm6(w) as u64);
                (format!("0x{t:X}"), Some(t), 0u32)
            }
            2 => {
                let t = addr.wrapping_add(simm12(w) as u64);
                (format!("0x{t:X}"), Some(t), 0u32)
            }
            _ => {
                let ccv = w & 0x1f;
                cc_name(ccv)?;
                if ((w >> 5) & 1) == 0 {
                    if c == 62 {
                        let v = limm?;
                        (limm_str(limm), Some(v as u64), ccv)
                    } else {
                        (format!("[{}]", reg(c)), None, ccv)
                    }
                } else {
                    let t = addr.wrapping_add(uimm6(w) as u64);
                    (format!("0x{t:X}"), Some(t), ccv)
                }
            }
        };
        let mut name = if is_link {
            "jl".to_string()
        } else {
            "j".to_string()
        };
        if cc != 0 {
            name.push_str(&format!(".{}", cc_name(cc).unwrap()));
        }
        name.push_str(delay);
        let kind = if cc != 0 {
            InstrKind::CondJump
        } else if is_link {
            InstrKind::Call
        } else {
            InstrKind::Jump
        };
        return mk(&name, operand, kind, target);
    }

    // flag: subop 0x29 in every mode (reg / u6 / s12 / cc-reg).
    if major == 4 && subop == 0x29 {
        let operand = match mode {
            0 => {
                if c == 62 {
                    limm_str(limm)
                } else {
                    reg(c)
                }
            }
            1 => fmt_imm(uimm6(w) as i64),
            2 => fmt_imm(simm12(w)),
            _ => {
                if ((w >> 5) & 1) != 0 {
                    return None;
                }
                if c == 62 { limm_str(limm) } else { reg(c) }
            }
        };
        return mk("flag", operand, InstrKind::Normal, None);
    }

    // lp: subop 0x28. Mode 10 is s13, mode 01 is u7, mode 11 with bit 5
    // set is the cc u7 form (UIMM7_A16_20 / SIMM13_A16_20 in arc-fxi.h).
    if major == 4 && subop == 0x28 {
        let u7 = (((w >> 6) & 0x3f) << 1) as i64;
        let (off, cc) = match mode {
            1 => (u7, 0),
            2 => (simm13_a16(w), 0),
            3 => {
                if ((w >> 5) & 1) == 0 {
                    return None;
                }
                let ccv = w & 0x1f;
                cc_name(ccv)?;
                (u7, ccv)
            }
            _ => return None,
        };
        let target = addr.wrapping_add(off as u64);
        let mut name = "lp".to_string();
        if cc != 0 {
            name.push_str(&format!(".{}", cc_name(cc).unwrap()));
        }
        return mk(
            &name,
            format!("0x{target:X}"),
            InstrKind::Normal,
            Some(target),
        );
    }

    // lr / sr: subops 0x2a / 0x2b. The bracketed operand is the aux
    // register number in the C field (mode 00), u6 (mode 01), s12
    // (mode 10) or the limm word (mode 00 with C = 62); bit 15 is a
    // don't-care in v2. Aux names are not resolved in this subset.
    if major == 4 && (subop == 0x2a || subop == 0x2b) {
        let is_sr = subop == 0x2b;
        let aux = match mode {
            0 => {
                if c == 62 {
                    if is_sr && b == 62 {
                        return None; // double-limm form
                    }
                    limm_str(limm)
                } else {
                    fmt_imm(c as i64)
                }
            }
            1 => fmt_imm(uimm6(w) as i64),
            2 => fmt_imm(simm12(w)),
            _ => return None,
        };
        let first = if is_sr && b == 62 {
            limm_str(limm)
        } else {
            reg(b)
        };
        let name = if is_sr { "sr" } else { "lr" };
        return mk(name, format!("{first}, [{aux}]"), InstrKind::Normal, None);
    }

    // SOP two-operand group: subop 0x2f, operation in bits 5-0
    // (sleep/seti with selector 0x3f were handled above).
    if major == 4 && subop == 0x2f {
        let base = match w & 0x3f {
            0x00 => "asl",
            0x01 => "asr",
            0x02 => "lsr",
            0x03 => "ror",
            0x04 => "rrc",
            0x05 => "sexb",
            0x06 => "sexh",
            0x07 => "extb",
            0x08 => "exth",
            0x09 => "abs",
            0x0a => "not",
            0x0b => "rlc",
            0x0d => "rol",
            _ => return None,
        };
        let src = match mode {
            0 => {
                if c == 62 {
                    limm_str(limm)
                } else {
                    reg(c)
                }
            }
            1 => fmt_imm(uimm6(w) as i64),
            _ => return None,
        };
        let mut name = base.to_string();
        if f_flag {
            name.push_str(".f");
        }
        return mk(&name, format!("{}, {src}", reg(b)), InstrKind::Normal, None);
    }

    // ALU / mov / cmp group.
    let base = match (major, subop) {
        (4, 0x00) => "add",
        (4, 0x04) => "and",
        (4, 0x05) => "or",
        (4, 0x12) => "bxor",
        (4, 0x0e) => "rsub",
        (4, 0x0a) => "mov",
        (4, 0x0c) => "cmp",
        // Major-5 SHFT2 shifts share the ALU operand forms.
        (5, 0x00) => "asl",
        (5, 0x01) => "lsr",
        (5, 0x02) => "asr",
        (5, 0x03) => "ror",
        _ => return None,
    };
    if subop == 0x0c && !f_flag {
        return None; // cmp bit 15 is a fixed 1, not an `.f`
    }
    let is_mov = subop == 0x0a;
    let is_cmp = subop == 0x0c;
    if limm_b && mode == 0 && c == 62 && !is_cmp {
        return None; // double-limm forms are out of subset
    }
    if limm_b && mode == 0 && c == 62 && is_cmp {
        return None;
    }
    let src1 = if limm_b { limm_str(limm) } else { reg(b) };
    // (dest, src1, src2, cc) per mode; mov/cmp are two-operand forms.
    let (dest, s1, s2, cc): (Option<String>, Option<String>, String, u32) = match mode {
        0 => {
            let s2 = if c == 62 { limm_str(limm) } else { reg(c) };
            if is_cmp {
                (None, Some(src1), s2, 0)
            } else if is_mov {
                (
                    Some(if limm_b { "0".to_string() } else { reg(b) }),
                    None,
                    s2,
                    0,
                )
            } else {
                (Some(reg(a)), Some(src1), s2, 0)
            }
        }
        1 => {
            let s2 = fmt_imm(uimm6(w) as i64);
            if is_cmp {
                (None, Some(src1), s2, 0)
            } else if is_mov {
                (
                    Some(if limm_b { "0".to_string() } else { reg(b) }),
                    None,
                    s2,
                    0,
                )
            } else {
                (Some(reg(a)), Some(src1), s2, 0)
            }
        }
        2 => {
            let s2 = fmt_imm(simm12(w));
            if is_cmp {
                (None, Some(src1), s2, 0)
            } else if is_mov {
                (
                    Some(if limm_b { "0".to_string() } else { reg(b) }),
                    None,
                    s2,
                    0,
                )
            } else {
                (
                    Some(if limm_b { "0".to_string() } else { reg(b) }),
                    Some(src1),
                    s2,
                    0,
                )
            }
        }
        _ => {
            let ccv = w & 0x1f;
            cc_name(ccv)?;
            let s2 = if ((w >> 5) & 1) == 0 {
                if c == 62 { limm_str(limm) } else { reg(c) }
            } else {
                fmt_imm(uimm6(w) as i64)
            };
            if is_cmp {
                (None, Some(src1), s2, ccv)
            } else if is_mov {
                (
                    Some(if limm_b { "0".to_string() } else { reg(b) }),
                    None,
                    s2,
                    ccv,
                )
            } else {
                (
                    Some(if limm_b { "0".to_string() } else { reg(b) }),
                    Some(src1),
                    s2,
                    ccv,
                )
            }
        }
    };
    let mut name = base.to_string();
    if f_flag && !is_cmp {
        name.push_str(".f");
    }
    if cc != 0 {
        name.push_str(&format!(".{}", cc_name(cc).unwrap()));
    }
    let operands = match (dest, s1) {
        (Some(d), Some(s1)) => format!("{d}, {s1}, {s2}"),
        (Some(d), None) => format!("{d}, {s2}"),
        (None, Some(s1)) => format!("{s1}, {s2}"),
        (None, None) => s2,
    };
    mk(&name, operands, InstrKind::Normal, None)
}

pub fn decode16(h: u32, addr: u64) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, (h as u16).to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    if h == 0x78e0 {
        return mk("nop_s", String::new(), InstrKind::Nop, None);
    }
    if h == 0x7de0 {
        return mk("jne_s", "[blink]".to_string(), InstrKind::CondJump, None);
    }
    // j_s / jl_s register forms (01111bbb + fixed low byte).
    if (h & 0xf8ff) == 0x7800 || (h & 0xf8ff) == 0x7820 {
        let d = if (h & 0xf8ff) == 0x7820 { ".d" } else { "" };
        return mk(
            &format!("j_s{d}"),
            format!("[{}]", reg_s((h >> 8) & 7)),
            InstrKind::Jump,
            None,
        );
    }
    if (h & 0xf8ff) == 0x7840 || (h & 0xf8ff) == 0x7860 {
        let d = if (h & 0xf8ff) == 0x7860 { ".d" } else { "" };
        return mk(
            &format!("jl_s{d}"),
            format!("[{}]", reg_s((h >> 8) & 7)),
            InstrKind::Call,
            None,
        );
    }
    let top = (h >> 11) & 0x1f;
    match top {
        // 01101: add_s c,b,u3
        0b01101 if h & 0x0018 == 0 => mk(
            "add_s",
            format!(
                "{}, {}, {}",
                reg_s((h >> 5) & 7),
                reg_s((h >> 8) & 7),
                fmt_imm((h & 7) as i64)
            ),
            InstrKind::Normal,
            None,
        ),
        // 01100: ld_s / ldb_s / ldh_s / add_s register forms (bits 4-3).
        0b01100 => {
            let a = reg_s(h & 7);
            let b = reg_s((h >> 8) & 7);
            let c = reg_s((h >> 5) & 7);
            match (h >> 3) & 3 {
                0 => mk("ld_s", format!("{a}, [{b}, {c}]"), InstrKind::Normal, None),
                1 => mk("ldb_s", format!("{a}, [{b}, {c}]"), InstrKind::Normal, None),
                2 => mk("ldh_s", format!("{a}, [{b}, {c}]"), InstrKind::Normal, None),
                _ => mk("add_s", format!("{a}, {b}, {c}"), InstrKind::Normal, None),
            }
        }
        // 01001: add_s r0/r1,b,u6 (bit 7 selects the fixed destination).
        0b01001 if h & 0x8 == 0x8 => {
            let dest = if ((h >> 7) & 1) == 1 { "r1" } else { "r0" };
            let u6 = (((h >> 4) & 7) << 3) | (h & 7);
            mk(
                "add_s",
                format!("{dest}, {}, {}", reg_s((h >> 8) & 7), fmt_imm(u6 as i64)),
                InstrKind::Normal,
                None,
            )
        }
        // 01011: jli_s u10 (index into the long-jump table, no target here).
        0b01011 => mk("jli_s", fmt_imm((h & 0x3ff) as i64), InstrKind::Call, None),
        // 11000: ld_s b,[sp,u7] / add_s b,sp,u7 / add_s sp,sp,u7 (imm << 2).
        0b11000 => {
            let imm = ((h & 0x1f) as i64) << 2;
            if (h & 0xffe0) == 0xc0a0 {
                mk(
                    "add_s",
                    format!("sp, sp, {}", fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            } else if (h & 0x00e0) == 0x0080 {
                mk(
                    "add_s",
                    format!("{}, sp, {}", reg_s((h >> 8) & 7), fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            } else if (h & 0x00e0) == 0x0000 {
                mk(
                    "ld_s",
                    format!("{}, {}", reg_s((h >> 8) & 7), mem_op("sp", imm)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                None
            }
        }
        // 11011: mov_s b,u8
        0b11011 => mk(
            "mov_s",
            format!("{}, {}", reg_s((h >> 8) & 7), fmt_imm((h & 0xff) as i64)),
            InstrKind::Normal,
            None,
        ),
        // 11100: add_s b,b,u7
        0b11100 if ((h >> 7) & 1) == 0 => mk(
            "add_s",
            format!(
                "{}, {}, {}",
                reg_s((h >> 8) & 7),
                reg_s((h >> 8) & 7),
                fmt_imm((h & 0x7f) as i64)
            ),
            InstrKind::Normal,
            None,
        ),
        // 11110, bits 8-6 = 000: b_s s10 (SIMM10_A16_7_S), PC-relative.
        0b11110 if ((h >> 6) & 7) == 0 => {
            let off = sext((h & 0x1ff) << 1, 10);
            let target = addr.wrapping_add(off as u64);
            mk(
                "b_s",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            )
        }
        // 10000: ld_s c,b,u7 (imm << 2).
        0b10000 => {
            let imm = ((h & 0x1f) as i64) << 2;
            mk(
                "ld_s",
                format!(
                    "{}, {}",
                    reg_s((h >> 5) & 7),
                    mem_op(&reg_s((h >> 8) & 7), imm)
                ),
                InstrKind::Normal,
                None,
            )
        }
        _ => None,
    }
}

/// Read one logical 32-bit word at `chunk[0..4]` in the given byte order.
fn word32(chunk: &[u8], little_endian: bool) -> u32 {
    if little_endian {
        // Middle-endian: first halfword is the logical high half.
        let hi = u16::from_le_bytes(chunk[0..2].try_into().unwrap()) as u32;
        let lo = u16::from_le_bytes(chunk[2..4].try_into().unwrap()) as u32;
        (hi << 16) | lo
    } else {
        u32::from_be_bytes(chunk[0..4].try_into().unwrap())
    }
}

fn halfword(chunk: &[u8], little_endian: bool) -> u32 {
    if little_endian {
        u16::from_le_bytes(chunk[0..2].try_into().unwrap()) as u32
    } else {
        u16::from_be_bytes(chunk[0..2].try_into().unwrap()) as u32
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base.wrapping_add(off as u64);
        let first = halfword(&bytes[off..off + 2], little_endian);
        if (first >> 11) > 7 {
            match decode16(first, addr) {
                Some(mut ins) => {
                    ins.bytes = bytes[off..off + 2].to_vec();
                    out.push(ins);
                }
                None => out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    ".inst",
                    &format!("0x{first:04X}"),
                )),
            }
            off += 2;
            continue;
        }
        if off + 4 > bytes.len() {
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &format!("0x{first:04X}"),
            ));
            break;
        }
        let w = word32(&bytes[off..off + 4], little_endian);
        if needs_limm(w) && off + 8 > bytes.len() {
            // Exact forms (e.g. the nop ZA word, whose fields alias the
            // limm marker) decode without consuming a limm word.
            if let Some(mut ins) = decode32(w, addr, None) {
                if !ins.operands.contains("limm?") {
                    ins.bytes = bytes[off..off + 4].to_vec();
                    out.push(ins);
                    off += 4;
                    continue;
                }
            }
            out.push(Instruction::new(
                addr,
                bytes[off..off + 4].to_vec(),
                ".inst",
                &format!("0x{w:08X}"),
            ));
            off += 4;
            continue;
        }
        if needs_limm(w) {
            let limm = word32(&bytes[off + 4..off + 8], little_endian);
            match decode32(w, addr, Some(limm)) {
                Some(mut ins) => {
                    ins.bytes = bytes[off..off + 8].to_vec();
                    out.push(ins);
                    off += 8;
                    continue;
                }
                None => {
                    out.push(Instruction::new(
                        addr,
                        bytes[off..off + 4].to_vec(),
                        ".inst",
                        &format!("0x{w:08X}"),
                    ));
                    off += 4;
                    continue;
                }
            }
        }
        match decode32(w, addr, None) {
            Some(mut ins) => {
                ins.bytes = bytes[off..off + 4].to_vec();
                out.push(ins);
            }
            None => out.push(Instruction::new(
                addr,
                bytes[off..off + 4].to_vec(),
                ".inst",
                &format!("0x{w:08X}"),
            )),
        }
        off += 4;
    }
    out
}
