//! Subset AArch64 decoder: the instructions ordinary compiler output uses
//! for control flow, arithmetic immediates, argument setup and prologues,
//! plus pointer-authentication, hints/BTI, MTE tag, scalar FP (incl.
//! FP16), SME `zero`, a small SVE2 widening subset, an Advanced SIMD
//! (NEON) subset (vector load/store and ld1/st1 structures, movi/dup/
//! ins/umov moves, integer/FP three-same, shifts, permutations, widening
//! and narrowing forms) with AES/SHA crypto, and MRS/MSR naming for the
//! RNG/GICv3 system registers (encodings per binutils
//! `opcodes/aarch64-tbl.h`/`aarch64-opc.c` and aarch64-linux-gnu-as).
//! Anything outside the subset becomes a one-word `.inst` line so the
//! listing stays aligned (AArch64 instructions are always 4 bytes).

use crate::model::{InstrKind, Instruction};

fn reg(n: u32, size64: bool, sp_ok: bool) -> String {
    match n {
        31 => {
            if sp_ok {
                if size64 { "sp" } else { "wsp" }.to_string()
            } else if size64 {
                "xzr".to_string()
            } else {
                "wzr".to_string()
            }
        }
        _ => {
            if size64 {
                format!("x{n}")
            } else {
                format!("w{n}")
            }
        }
    }
}

fn sx(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

fn fpreg(n: u32, ftype: u32) -> String {
    // Scalar FP type field bits 23-22: 00 = s, 01 = d, 11 = h (10 rejected by callers).
    let prefix = match ftype {
        0 => "s",
        1 => "d",
        _ => "h",
    };
    format!("{prefix}{n}")
}

fn sysreg_name(word: u32) -> String {
    // System-register encoding bits 20-5: op0, op1, CRn, CRm, op2.
    let value = (word >> 5) & 0xffff;
    let fields = (
        (value >> 14) & 3,
        (value >> 11) & 7,
        (value >> 7) & 0xf,
        (value >> 3) & 0xf,
        value & 7,
    );
    // Names from binutils aarch64-sys-regs.def; unknown uses its fallback form.
    let name = match fields {
        (3, 3, 2, 4, 0) => "rndr",
        (3, 3, 2, 4, 1) => "rndrrs",
        (3, 0, 12, 12, 0) => "icc_iar1_el1",
        (3, 0, 12, 12, 2) => "icc_hppir1_el1",
        (3, 0, 12, 12, 4) => "icc_ctlr_el1",
        (3, 0, 12, 12, 5) => "icc_sre_el1",
        (3, 0, 12, 12, 6) => "icc_igrpen0_el1",
        (3, 0, 12, 12, 7) => "icc_igrpen1_el1",
        (3, 0, 4, 6, 0) => "icc_pmr_el1",
        _ => {
            return format!(
                "s{}_{}_c{}_c{}_{}",
                fields.0, fields.1, fields.2, fields.3, fields.4
            );
        }
    };
    name.to_string()
}

// SVE subset. Encodings checked against binutils opcodes/aarch64-tbl.h
// (opcode/mask pairs) and the ARM ARM SVE encoding index, and against
// aarch64-linux-gnu-as/objdump 2.42 for the operand forms below.
// SVE sits in bits 31:25 groups with bits 28:25 = 0010; unknown words in
// that range stay `.inst` (decode_sve returns None) instead of falling
// through to a base-ISA decode. Governing predicates are Pg3 (p0-p7,
// bits 12:10) except PTEST/CNTP/WHILE/MOV-predicated, which carry Pg4.
fn sve_suffix(size: u32) -> &'static str {
    match size {
        0 => "b",
        1 => "h",
        2 => "s",
        _ => "d",
    }
}

// Memory-size suffix for LD1/ST1 mnemonics (word size is `w`, not `s`).
fn sve_msz_suffix(msz: u32) -> &'static str {
    match msz {
        0 => "b",
        1 => "h",
        2 => "w",
        _ => "d",
    }
}

fn zreg(n: u32, size: u32) -> String {
    format!("z{n}.{}", sve_suffix(size))
}

fn preg(n: u32, size: u32) -> String {
    format!("p{n}.{}", sve_suffix(size))
}

// aarch64_sve_pattern_array in binutils aarch64-opc.c; null entries are
// reserved, so a word carrying one is left as `.inst`.
fn sve_pattern(p: u32) -> Option<&'static str> {
    Some(match p {
        0 => "pow2",
        1 => "vl1",
        2 => "vl2",
        3 => "vl3",
        4 => "vl4",
        5 => "vl5",
        6 => "vl6",
        7 => "vl7",
        8 => "vl8",
        9 => "vl16",
        10 => "vl32",
        11 => "vl64",
        12 => "vl128",
        13 => "vl256",
        29 => "mul4",
        30 => "mul3",
        31 => "all",
        _ => return None,
    })
}

fn sve_mem_imm(rn: u32, imm: i64) -> String {
    let base = reg(rn, true, true);
    if imm == 0 {
        format!("[{base}]")
    } else {
        format!("[{base}, #{imm}, mul vl]")
    }
}

fn sve_mem_rr(rn: u32, rm: u32, msz: u32) -> String {
    let base = reg(rn, true, true);
    let off = reg(rm, true, false);
    if msz == 0 {
        format!("[{base}, {off}]")
    } else {
        format!("[{base}, {off}, lsl #{msz}]")
    }
}

fn sve_zlist(zt: u32, size: u32, count: u32) -> String {
    if count == 1 {
        format!("{{z{zt}.{}}}", sve_suffix(size))
    } else {
        format!(
            "{{z{zt}.{}-z{}.{}}}",
            sve_suffix(size),
            zt + count - 1,
            sve_suffix(size)
        )
    }
}

fn decode_sve(word: u32, addr: u64, bytes: &[u8]) -> Option<Instruction> {
    let ins = |mnemonic: &str, operands: String| {
        let mut i = Instruction::new(addr, bytes.to_vec(), mnemonic, &operands);
        i.kind = InstrKind::Normal;
        Some(i)
    };
    let size = (word >> 22) & 3;
    match (word >> 25) & 0x7f {
        // 0000010x: SVE integer DP (bit 24 = 0) / copy-mov group (bit 24 = 1).
        0b0000010 => {
            if word >> 24 & 1 == 1 {
                // MOV (predicated, vector): 0520c000/ff20c000, Pg4 bits 13:10.
                if word & 0xff20_c000 == 0x0520_c000 {
                    let pg = (word >> 10) & 15;
                    let rn = (word >> 5) & 31;
                    let rd = word & 31;
                    return ins(
                        "mov",
                        format!("{}, p{pg}/m, {}", zreg(rd, size), zreg(rn, size)),
                    );
                }
                // CPY (general source), printed mov: 0528a000/ff3fe000, Pg3.
                if word & 0xff3f_e000 == 0x0528_a000 {
                    let pg = (word >> 10) & 7;
                    let rn = (word >> 5) & 31;
                    let rd = word & 31;
                    return ins(
                        "mov",
                        format!("{}, p{pg}/m, {}", zreg(rd, size), reg(rn, size == 3, true)),
                    );
                }
                return None;
            }
            // Extension unary (SXT/UXT): bits 15:13 = 101, Pg3, source bits 9:5.
            if (word >> 13) & 7 == 0b101 {
                const EXT: [(u32, u32, &str); 6] = [
                    (0x0410_a000, 0xff3f_e000, "sxtb"),
                    (0x0411_a000, 0xff3f_e000, "uxtb"),
                    (0x0492_a000, 0xffbf_e000, "sxth"),
                    (0x0493_a000, 0xffbf_e000, "uxth"),
                    (0x04d4_a000, 0xffff_e000, "sxtw"),
                    (0x04d5_a000, 0xffff_e000, "uxtw"),
                ];
                for (base, mask, mn) in EXT {
                    if word & mask == base {
                        if matches!(mn, "sxtb" | "uxtb") && size == 0 {
                            return None;
                        }
                        let pg = (word >> 10) & 7;
                        let rn = (word >> 5) & 31;
                        let rd = word & 31;
                        return ins(
                            mn,
                            format!("{}, p{pg}/m, {}", zreg(rd, size), zreg(rn, size)),
                        );
                    }
                }
                return None;
            }
            // Patterned CNT/INC/DEC: bits 15:13 = 111 (scalar) / 110 (vector),
            // bit 20 = inc/dec class, bit 10 = dec, imm4 bits 19:16 (mul-1),
            // pattern bits 9:5. binutils CNTB 0420e000, INCD 04f0e000/ff3f...
            let grp = (word >> 13) & 7;
            if grp == 0b110 || grp == 0b111 {
                if (word >> 11) & 3 != 0 {
                    return None;
                }
                let dec = word >> 10 & 1 == 1;
                let is_vec = grp == 0b110;
                let cnt = word >> 20 & 1 == 0;
                if cnt && (is_vec || dec) {
                    return None;
                }
                let mn = match (cnt, dec, is_vec, size) {
                    (true, _, _, 0) => "cntb",
                    (true, _, _, 1) => "cnth",
                    (true, _, _, 2) => "cntw",
                    (true, _, _, _) => "cntd",
                    (false, false, false, 0) => "incb",
                    (false, false, false, 1) => "inch",
                    (false, false, false, 2) => "incw",
                    (false, false, false, _) => "incd",
                    (false, true, false, 0) => "decb",
                    (false, true, false, 1) => "dech",
                    (false, true, false, 2) => "decw",
                    (false, true, false, _) => "decd",
                    (false, false, true, 1) => "inch",
                    (false, false, true, 2) => "incw",
                    (false, true, true, 1) => "dech",
                    (false, true, true, 2) => "decw",
                    (false, false, true, 3) => "incd",
                    (false, true, true, 3) => "decd",
                    _ => return None,
                };
                let pat = (word >> 5) & 31;
                let patname = sve_pattern(pat)?;
                let mul = ((word >> 16) & 15) + 1;
                let rd = word & 31;
                let dest = if is_vec {
                    zreg(rd, size)
                } else {
                    reg(rd, true, false)
                };
                // objdump elides `all, mul #1` entirely, and `mul #1` alone.
                let mut ops = dest;
                if !(pat == 31 && mul == 1) {
                    ops.push_str(", ");
                    ops.push_str(patname);
                }
                if mul > 1 {
                    ops.push_str(&format!(", mul #{mul}"));
                }
                return ins(mn, ops);
            }
            // Predicated binary (bit 21 = 0, bits 15:13 = 000): tied Zdn,
            // Zm at bits 9:5, Pg3. ADD 04000000, SUBR 04030000, ORR 04180000,
            // EOR 04190000, AND 041a0000, BIC 041b0000 (mask ff3fe000).
            if word >> 21 & 1 == 0 {
                if grp != 0 {
                    return None;
                }
                let mn = match word & 0xff3f_e000 {
                    0x0400_0000 => "add",
                    0x0401_0000 => "sub",
                    0x0403_0000 => "subr",
                    0x0418_0000 => "orr",
                    0x0419_0000 => "eor",
                    0x041a_0000 => "and",
                    0x041b_0000 => "bic",
                    _ => return None,
                };
                let pg = (word >> 10) & 7;
                let zm = (word >> 5) & 31;
                let zdn = word & 31;
                return ins(
                    mn,
                    format!(
                        "{}, p{pg}/m, {}, {}",
                        zreg(zdn, size),
                        zreg(zdn, size),
                        zreg(zm, size)
                    ),
                );
            }
            // Unpredicated ADD/SUB (vectors): bit 21 = 1, bits 15:13 = 000,
            // opc bits 12:10, Zm bits 20:16. ADD 04200000, SUB 04200400.
            if grp != 0 {
                return None;
            }
            let mn = match (word >> 10) & 7 {
                0 => "add",
                1 => "sub",
                _ => return None,
            };
            let rm = (word >> 16) & 31;
            let rn = (word >> 5) & 31;
            let rd = word & 31;
            ins(
                mn,
                format!("{}, {}, {}", zreg(rd, size), zreg(rn, size), zreg(rm, size)),
            )
        }
        // 0010010 + bit 24 = 1: predicate misc, WHILE, wide imm, predicate count.
        0b0010010 => {
            if word == 0x252c_9000 {
                return ins("setffr", String::new());
            }
            if word & 0xffff_fff0 == 0x2518_e400 {
                return ins("pfalse", format!("p{}.b", word & 15));
            }
            if word & 0xffff_fff0 == 0x2519_f000 {
                return ins("rdffr", format!("p{}.b", word & 15));
            }
            if word & 0xff3f_fc10 == 0x2518_e000 || word & 0xff3f_fc10 == 0x2519_e000 {
                let pat = (word >> 5) & 31;
                let patname = sve_pattern(pat)?;
                let mn = if word & 0xff3f_fc10 == 0x2519_e000 {
                    "ptrues"
                } else {
                    "ptrue"
                };
                let dest = preg(word & 15, size);
                return ins(
                    mn,
                    if pat == 31 {
                        dest
                    } else {
                        format!("{dest}, {patname}")
                    },
                );
            }
            if word & 0xffff_fe10 == 0x2518_f000 || word & 0xffff_fe10 == 0x2558_f000 {
                let mn = if word & 0xffff_fe10 == 0x2558_f000 {
                    "rdffrs"
                } else {
                    "rdffr"
                };
                let pg = (word >> 5) & 15;
                return ins(mn, format!("p{}.b, p{pg}/z", word & 15));
            }
            // PTEST 2550c000/ffffc21f: Pg4 bits 13:10, Pn bits 8:5.
            if word & 0xffff_c21f == 0x2550_c000 {
                let pg = (word >> 10) & 15;
                let pn = (word >> 5) & 15;
                return ins("ptest", format!("p{pg}, {}", preg(pn, 0)));
            }
            if word & 0xffff_fe1f == 0x2528_9000 {
                return ins("wrffr", format!("p{}.b", (word >> 5) & 15));
            }
            // ADD/SUB/SUBR immediate (unpredicated): imm8 bits 12:5, sh bit 13.
            match word & 0xff3f_c000 {
                0x2520_c000 | 0x2521_c000 | 0x2523_c000 => {
                    let sh = (word >> 13) & 1;
                    if size == 0 && sh == 1 {
                        return None;
                    }
                    let imm = (((word >> 5) & 0xff) as u64) << (8 * sh);
                    let zdn = word & 31;
                    let mn = match word & 0xff3f_c000 {
                        0x2520_c000 => "add",
                        0x2521_c000 => "sub",
                        _ => "subr",
                    };
                    return ins(
                        mn,
                        format!("{}, {}, #{imm}", zreg(zdn, size), zreg(zdn, size)),
                    );
                }
                _ => {}
            }
            // WHILE<cc>: bit 21 = 1, bits 15:13 = 000, sf bit 12,
            // (U, lt, eq) = bits 11, 10, 4 (binutils whilelt 25200400,
            // whilege (SVE2) 25200000, masks ff20fc10).
            if word >> 21 & 1 == 1 && (word >> 13) & 7 == 0 {
                let rm = (word >> 16) & 31;
                let rn = (word >> 5) & 31;
                let sf = word >> 12 & 1 == 1;
                let mn = match ((word >> 11) & 1, (word >> 10) & 1, (word >> 4) & 1) {
                    (0, 1, 0) => "whilelt",
                    (0, 1, 1) => "whilele",
                    (1, 1, 0) => "whilelo",
                    (1, 1, 1) => "whilels",
                    (0, 0, 0) => "whilege",
                    (0, 0, 1) => "whilegt",
                    (1, 0, 0) => "whilehs",
                    _ => "whilehi",
                };
                return ins(
                    mn,
                    format!(
                        "{}, {}, {}",
                        preg(word & 15, size),
                        reg(rn, sf, false),
                        reg(rm, sf, false)
                    ),
                );
            }
            // CNTP 25208000/ff3fc200: Pg4 bits 13:10, Pn bits 8:5.
            if word & 0xff3f_c200 == 0x2520_8000 {
                let pg = (word >> 10) & 15;
                let pn = (word >> 5) & 15;
                return ins(
                    "cntp",
                    format!("{}, p{pg}, {}", reg(word & 31, true, false), preg(pn, size)),
                );
            }
            // INCP/DECP scalar (bit 11 = 1) and vector: bases 252c8800 /
            // 252c8000 (decp 252d...), mask ff3ffe00, Pg bits 8:5.
            for (base, mn, is_vec) in [
                (0x252c_8800, "incp", false),
                (0x252d_8800, "decp", false),
                (0x252c_8000, "incp", true),
                (0x252d_8000, "decp", true),
            ] {
                if word & 0xff3f_fe00 == base {
                    if is_vec && size == 0 {
                        return None;
                    }
                    let pg = (word >> 5) & 15;
                    let rd = word & 31;
                    let dest = if is_vec {
                        zreg(rd, size)
                    } else {
                        reg(rd, true, false)
                    };
                    return ins(mn, format!("{dest}, {}", preg(pg, size)));
                }
            }
            None
        }
        // 1000010x: 32-bit gather loads and LD1R broadcast loads.
        0b1000010 => {
            let pg = (word >> 10) & 7;
            let rn = (word >> 5) & 31;
            let zt = word & 31;
            if word >> 15 & 1 == 1 {
                // LD1R*: opcode/mask ffc0e000 (binutils ld1rb 84408000 etc).
                let (mn, esz, mlog) = match word & 0xffc0_e000 {
                    0x8440_8000 => ("ld1rb", 0, 0),
                    0x8440_a000 => ("ld1rb", 1, 0),
                    0x8440_c000 => ("ld1rb", 2, 0),
                    0x8440_e000 => ("ld1rb", 3, 0),
                    0x84c0_a000 => ("ld1rh", 1, 1),
                    0x84c0_c000 => ("ld1rh", 2, 1),
                    0x84c0_e000 => ("ld1rh", 3, 1),
                    0x8540_c000 => ("ld1rw", 2, 2),
                    0x8540_e000 => ("ld1rw", 3, 2),
                    0x85c0_e000 => ("ld1rd", 3, 3),
                    0x85c0_c000 => ("ld1rsb", 1, 0),
                    0x85c0_a000 => ("ld1rsb", 2, 0),
                    0x85c0_8000 => ("ld1rsb", 3, 0),
                    0x8540_a000 => ("ld1rsh", 2, 1),
                    0x8540_8000 => ("ld1rsh", 3, 1),
                    0x84c0_8000 => ("ld1rsw", 3, 2),
                    _ => return None,
                };
                let imm = (((word >> 16) & 63) as i64) << mlog;
                let base = reg(rn, true, true);
                let mem = if imm == 0 {
                    format!("[{base}]")
                } else {
                    format!("[{base}, #{imm}]")
                };
                return ins(mn, format!("{{{}}}, p{pg}/z, {mem}", zreg(zt, esz)));
            }
            // LD1W gather, 32-bit vector offset scaled by 4 (85204000,
            // mask ffa0e000; extend kind is bit 22, XTW_22 in binutils).
            if word & 0xffa0_e000 != 0x8520_4000 {
                return None;
            }
            let ext = if word >> 22 & 1 == 1 { "sxtw" } else { "uxtw" };
            let zm = (word >> 16) & 31;
            let base = reg(rn, true, true);
            ins(
                "ld1w",
                format!(
                    "{{{}}}, p{pg}/z, [{base}, {}, {ext} #2]",
                    zreg(zt, 2),
                    zreg(zm, 2)
                ),
            )
        }
        // 1010010x: contiguous loads. dtype bits 24:21 = (msz, esz).
        0b1010010 => {
            let mode = (word >> 13) & 7;
            let msz = (word >> 23) & 3;
            let pg = (word >> 10) & 7;
            let rn = (word >> 5) & 31;
            let zt = word & 31;
            let sfx = sve_msz_suffix(msz);
            match mode {
                0b101 | 0b010 | 0b011 => {
                    let esz = (word >> 21) & 3;
                    if esz < msz {
                        return None;
                    }
                    let dest = format!("{{{}}}", zreg(zt, esz));
                    if mode == 0b101 {
                        let imm = sx(((word >> 16) & 15) as u64, 4);
                        ins(
                            &format!("ld1{sfx}"),
                            format!("{dest}, p{pg}/z, {}", sve_mem_imm(rn, imm)),
                        )
                    } else {
                        let mn = if mode == 0b011 {
                            format!("ldff1{sfx}")
                        } else {
                            format!("ld1{sfx}")
                        };
                        ins(
                            &mn,
                            format!(
                                "{dest}, p{pg}/z, {}",
                                sve_mem_rr(rn, (word >> 16) & 31, msz)
                            ),
                        )
                    }
                }
                0b110 | 0b111 => {
                    let (mn, count) = match (word >> 21) & 3 {
                        0 => (format!("ldnt1{sfx}"), 1),
                        1 => (format!("ld2{sfx}"), 2),
                        2 => (format!("ld3{sfx}"), 3),
                        _ => (format!("ld4{sfx}"), 4),
                    };
                    let dest = sve_zlist(zt, msz, count);
                    let mem = if mode == 0b111 {
                        let imm = sx(((word >> 16) & 15) as u64, 4) * count as i64;
                        sve_mem_imm(rn, imm)
                    } else {
                        sve_mem_rr(rn, (word >> 16) & 31, msz)
                    };
                    ins(&mn, format!("{dest}, p{pg}/z, {mem}"))
                }
                _ => None,
            }
        }
        // 1100010x: 64-bit gather loads (LD1W/LD1D, vector .d offset).
        0b1100010 => {
            let pg = (word >> 10) & 7;
            let rn = (word >> 5) & 31;
            let zt = word & 31;
            let zm = (word >> 16) & 31;
            let (mn, scale) = match word & 0xffe0_e000 {
                0xc540_c000 => ("ld1w", ""),
                0xc560_c000 => ("ld1w", ", lsl #2"),
                0xc5c0_c000 => ("ld1d", ""),
                0xc5e0_c000 => ("ld1d", ", lsl #3"),
                _ => return None,
            };
            let base = reg(rn, true, true);
            ins(
                mn,
                format!(
                    "{{{}}}, p{pg}/z, [{base}, {}{scale}]",
                    zreg(zt, 3),
                    zreg(zm, 3)
                ),
            )
        }
        // 1110010x: contiguous stores and gather stores (mode 100 uxtw /
        // 110 sxtw words are claimed by the gather masks first).
        0b1110010 => {
            let pg = (word >> 10) & 7;
            let rn = (word >> 5) & 31;
            let zt = word & 31;
            let zm = (word >> 16) & 31;
            let base = reg(rn, true, true);
            match word & 0xffe0_e000 {
                0xe500_a000 => {
                    return ins(
                        "st1w",
                        format!("{{{}}}, p{pg}, [{base}, {}]", zreg(zt, 3), zreg(zm, 3)),
                    );
                }
                0xe560_8000 => {
                    return ins(
                        "st1w",
                        format!(
                            "{{{}}}, p{pg}, [{base}, {}, uxtw #2]",
                            zreg(zt, 2),
                            zreg(zm, 2)
                        ),
                    );
                }
                0xe560_c000 => {
                    return ins(
                        "st1w",
                        format!(
                            "{{{}}}, p{pg}, [{base}, {}, sxtw #2]",
                            zreg(zt, 2),
                            zreg(zm, 2)
                        ),
                    );
                }
                0xe580_a000 => {
                    return ins(
                        "st1d",
                        format!("{{{}}}, p{pg}, [{base}, {}]", zreg(zt, 3), zreg(zm, 3)),
                    );
                }
                0xe5a0_a000 => {
                    return ins(
                        "st1d",
                        format!(
                            "{{{}}}, p{pg}, [{base}, {}, lsl #3]",
                            zreg(zt, 3),
                            zreg(zm, 3)
                        ),
                    );
                }
                _ => {}
            }
            let mode = (word >> 13) & 7;
            let msz = (word >> 23) & 3;
            let sfx = sve_msz_suffix(msz);
            match mode {
                0b111 if word >> 20 & 1 == 0 => {
                    let esz = (word >> 21) & 3;
                    if esz < msz {
                        return None;
                    }
                    let imm = sx(((word >> 16) & 15) as u64, 4);
                    ins(
                        &format!("st1{sfx}"),
                        format!("{{{}}}, p{pg}, {}", zreg(zt, esz), sve_mem_imm(rn, imm)),
                    )
                }
                // Multi/nt store: scalar+imm mode 111 (bit 20 = 1, above),
                // scalar+scalar mode 011.
                0b111 | 0b011 => {
                    let (mn, count) = match (word >> 21) & 3 {
                        0 => (format!("stnt1{sfx}"), 1),
                        1 => (format!("st2{sfx}"), 2),
                        2 => (format!("st3{sfx}"), 3),
                        _ => (format!("st4{sfx}"), 4),
                    };
                    let dest = sve_zlist(zt, msz, count);
                    let mem = if mode == 0b111 {
                        let imm = sx(((word >> 16) & 15) as u64, 4) * count as i64;
                        sve_mem_imm(rn, imm)
                    } else {
                        sve_mem_rr(rn, zm, msz)
                    };
                    ins(&mn, format!("{dest}, p{pg}, {mem}"))
                }
                0b010 => {
                    let esz = (word >> 21) & 3;
                    if esz < msz {
                        return None;
                    }
                    ins(
                        &format!("st1{sfx}"),
                        format!("{{{}}}, p{pg}, {}", zreg(zt, esz), sve_mem_rr(rn, zm, msz)),
                    )
                }
                _ => None,
            }
        }
        // 0100010x: SVE2-only subset. Unpredicated widening add
        // (saddlb 45000000/ff20fc00 family, size >= 1: dest one size
        // above the sources) and predicated sqabs/sqneg
        // (4408a000/4409a000, mask ff3fe000, Pg3 governing predicate).
        // Everything else in the group stays `.inst`, as before.
        0b0100010 => {
            if word & 0xff20_f000 == 0x4500_0000 && size >= 1 {
                let mn = ["saddlb", "saddlt", "uaddlb", "uaddlt"][((word >> 10) & 3) as usize];
                let rm = (word >> 16) & 31;
                let rn = (word >> 5) & 31;
                let rd = word & 31;
                return ins(
                    mn,
                    format!(
                        "{}, {}, {}",
                        zreg(rd, size),
                        zreg(rn, size - 1),
                        zreg(rm, size - 1)
                    ),
                );
            }
            let mn = match word & 0xff3f_e000 {
                0x4408_a000 => "sqabs",
                0x4409_a000 => "sqneg",
                _ => return None,
            };
            let pg = (word >> 10) & 7;
            let rn = (word >> 5) & 31;
            let rd = word & 31;
            ins(mn, format!("{}, p{pg}, {}", zreg(rd, size), zreg(rn, size)))
        }
        _ => None,
    }
}

fn varr_suffix(q: u32, size: u32) -> Option<&'static str> {
    Some(match (q, size) {
        (0, 0) => "8b",
        (1, 0) => "16b",
        (0, 1) => "4h",
        (1, 1) => "8h",
        (0, 2) => "2s",
        (1, 2) => "4s",
        (1, 3) => "2d",
        _ => return None,
    })
}

fn vreg_arr(n: u32, q: u32, size: u32) -> Option<String> {
    Some(format!("v{n}.{}", varr_suffix(q, size)?))
}

fn elem_suffix(size: u32) -> Option<&'static str> {
    Some(match size {
        0 => "b",
        1 => "h",
        2 => "s",
        3 => "d",
        _ => return None,
    })
}

fn vec_mem_reg(n: u32, bytes: u32) -> String {
    format!(
        "{}{n}",
        match bytes {
            1 => "b",
            2 => "h",
            4 => "s",
            8 => "d",
            _ => "q",
        }
    )
}

/// Advanced SIMD / NEON, vector load/store, crypto and related classes.
/// Encodings checked against arm-none-eabi-as? No: aarch64-linux-gnu-as
/// and aarch64-linux-gnu-objdump 2.42 (binutils).
fn decode_simd(word: u32, addr: u64, bytes: &[u8]) -> Option<Instruction> {
    let ins = |mnemonic: &str, operands: String| {
        let mut i = Instruction::new(addr, bytes.to_vec(), mnemonic, &operands);
        i.kind = InstrKind::Normal;
        Some(i)
    };
    let rn = (word >> 5) & 31;
    let rt = word & 31;
    let rm = (word >> 16) & 31;
    let q = (word >> 30) & 1;

    // SIMD&FP LDR/STR: unsigned offset, unscaled, pre/post-index,
    // register offset.
    if (word & 0x3f00_0000) == 0x3d00_0000 {
        let size = word >> 30;
        let is_q = (word >> 23) & 1 == 1;
        if is_q && size != 0 {
            return None;
        }
        let is_load = (word >> 22) & 1 == 1;
        let imm = ((word >> 10) & 0xfff) << if is_q { 4 } else { size };
        let bytes_acc = if is_q { 16 } else { 1 << size };
        let vreg = vec_mem_reg(rt, bytes_acc);
        let base = reg(rn, true, true);
        let mnemonic = if is_load { "ldr" } else { "str" };
        let ops = if imm == 0 {
            format!("{vreg}, [{base}]")
        } else {
            format!("{vreg}, [{base}, #{}]", crate::model::fmt_imm(imm as i64))
        };
        return ins(mnemonic, ops);
    }
    if (word & 0x3f00_0000) == 0x3c00_0000 {
        let size = word >> 30;
        let is_q = (word >> 23) & 1 == 1;
        if is_q && size != 0 {
            return None;
        }
        let is_load = (word >> 22) & 1 == 1;
        let bytes_acc = if is_q { 16 } else { 1 << size };
        let mode = (word >> 10) & 3;
        if mode == 2 {
            // Register offset.
            let shift = if (word >> 12) & 1 == 1 {
                if is_q { 4 } else { size }
            } else {
                0
            };
            let index = match (word >> 13) & 7 {
                0b011 => {
                    let r = reg(rm, true, false);
                    if shift == 0 {
                        r
                    } else {
                        format!("{r}, lsl #{shift}")
                    }
                }
                0b010 => format!("{}, uxtw #{}", reg(rm, false, false), shift),
                0b110 => format!("{}, sxtw #{}", reg(rm, false, false), shift),
                0b111 => format!("{}, sxtx #{}", reg(rm, true, false), shift),
                _ => return None,
            };
            let v = vec_mem_reg(rt, bytes_acc);
            return ins(
                if is_load { "ldr" } else { "str" },
                format!("{v}, [{}, {index}]", reg(rn, true, true)),
            );
        }
        let raw9 = ((word >> 12) & 0x1ff) as i64;
        let imm = (raw9 << 55) >> 55;
        let v = vec_mem_reg(rt, bytes_acc);
        let base = reg(rn, true, true);
        let imm_s = crate::model::fmt_imm(imm);
        return match mode {
            0 => ins(
                if is_load { "ldur" } else { "stur" },
                format!("{v}, [{base}, #{imm_s}]"),
            ),
            1 => ins(
                if is_load { "ldr" } else { "str" },
                format!("{v}, [{base}], #{imm_s}"),
            ),
            3 => ins(
                if is_load { "ldr" } else { "str" },
                format!("{v}, [{base}, #{imm_s}]!"),
            ),
            _ => None,
        };
    }

    // SIMD&FP LDP/STP.
    if (word & 0x3e00_0000) == 0x2c00_0000 {
        let size = word >> 30;
        if size == 3 {
            return None;
        }
        let scale = 4u32 << size;
        let is_load = (word >> 22) & 1 == 1;
        let mode = (word >> 23) & 7;
        let imm7 = (((((word >> 15) & 0x7f) as i32) << 25) >> 25) as i64 * scale as i64;
        let rt2 = (word >> 10) & 31;
        let base = reg(rn, true, true);
        let imm_s = crate::model::fmt_imm(imm7);
        let mem = match mode {
            0b011 => format!("[{base}, #{imm_s}]!"),
            0b001 => format!("[{base}], #{imm_s}"),
            _ => {
                if imm7 == 0 {
                    format!("[{base}]")
                } else {
                    format!("[{base}, #{imm_s}]")
                }
            }
        };
        let r1 = vec_mem_reg(rt, scale);
        let r2 = vec_mem_reg(rt2, scale);
        return ins(
            if is_load { "ldp" } else { "stp" },
            format!("{r1}, {r2}, {mem}"),
        );
    }

    // LD1/ST1..LD4/ST4 multiple structures and LD1R..LD4R replicated.
    if (word & 0xbe00_0000) == 0x0c00_0000 {
        let replicated = (word >> 24) & 1 == 1;
        let post = (word >> 23) & 1 == 1;
        let load = (word >> 22) & 1 == 1;
        let bit21 = (word >> 21) & 1;
        let rm = (word >> 16) & 31;
        let nib = (word >> 12) & 0xf;
        let size = (word >> 10) & 3;
        let arr = match varr_suffix(q, size) {
            Some(a) => a,
            None => return None,
        };
        let (base_mnem, count) = if replicated {
            if !load {
                return None;
            }
            match (bit21, nib) {
                (0, 0xc) => ("ld1r", 1),
                (1, 0xc) => ("ld2r", 2),
                (0, 0xe) => ("ld3r", 3),
                (1, 0xe) => ("ld4r", 4),
                _ => return None,
            }
        } else {
            match nib {
                0x7 => (if load { "ld1" } else { "st1" }, 1),
                0xa => (if load { "ld1" } else { "st1" }, 2),
                0x6 => (if load { "ld1" } else { "st1" }, 3),
                0x2 => (if load { "ld1" } else { "st1" }, 4),
                0x8 => (if load { "ld2" } else { "st2" }, 2),
                0x4 => (if load { "ld3" } else { "st3" }, 3),
                0x0 => (if load { "ld4" } else { "st4" }, 4),
                _ => return None,
            }
        };
        if count > 1 && rt + count - 1 > 31 {
            return None;
        }
        let list = if count == 1 {
            format!("{{v{rt}.{arr}}}")
        } else {
            format!("{{v{rt}.{arr}-v{}.{arr}}}", rt + count - 1)
        };
        let base = reg(rn, true, true);
        let mem = if !post {
            if rm != 0 {
                return None;
            }
            format!("[{base}]")
        } else if rm == 31 {
            let unit = if replicated {
                1u32 << size
            } else if q == 1 {
                16
            } else {
                8
            };
            let off = count * unit;
            format!("[{base}], #{}", crate::model::fmt_imm(off as i64))
        } else {
            format!("[{base}], {}", reg(rm, true, false))
        };
        return ins(base_mnem, format!("{list}, {mem}"));
    }

    // Modified immediate MOVI/MVNI.
    if (word & 0x9ff8_0c00) == 0x0f00_0400 {
        let op = (word >> 29) & 1;
        let cmode = (word >> 12) & 0xf;
        let imm8 = (((word >> 16) & 7) << 5) | ((word >> 5) & 0x1f);
        let is_d = op == 1 && cmode == 0xe;
        if is_d {
            let mut v = 0u64;
            for i in 0..8 {
                if (imm8 >> i) & 1 == 1 {
                    v |= 0xffu64 << (i * 8);
                }
            }
            let dst = if q == 1 {
                format!("v{rt}.2d")
            } else {
                format!("d{rt}")
            };
            return ins("movi", format!("{dst}, #0x{v:X}"));
        }
        if op == 1 && !matches!(cmode, 0 | 2 | 4 | 6 | 8 | 0xa) {
            return None;
        }
        let (name, shift, bits) = match cmode {
            0 | 2 | 4 | 6 => {
                let sh = cmode * 4;
                (if op == 0 { "movi" } else { "mvni" }, sh, 32)
            }
            8 | 0xa => (if op == 0 { "movi" } else { "mvni" }, (cmode - 8) * 4, 16),
            0xe if op == 0 => ("movi", 0, 8),
            _ => return None,
        };
        let elem_size = match bits {
            8 => 0,
            16 => 1,
            _ => 2,
        };
        let arr = match varr_suffix(q, elem_size) {
            Some(a) => a,
            None => return None,
        };
        let ops = if shift == 0 {
            format!("v{rt}.{arr}, #0x{imm8:X}")
        } else {
            format!("v{rt}.{arr}, #0x{imm8:X}, lsl #{shift}")
        };
        return ins(name, ops);
    }

    // Shift by immediate (plus SSHLL/USHLL and aliases SXTL/UXTL).
    if (word & 0x9f80_0400) == 0x0f00_0400 {
        let immh = (word >> 19) & 0xf;
        if immh == 0 {
            return None;
        }
        let top = if immh & 8 != 0 {
            3
        } else if immh & 4 != 0 {
            2
        } else if immh & 2 != 0 {
            1
        } else {
            0
        };
        let esize = 8u32 << top;
        let imm7 = ((word >> 16) & 0x7f) as i32;
        let opcode = (word >> 11) & 0x1f;
        let u = (word >> 29) & 1;
        if opcode == 0x14 {
            if esize == 64 {
                return None;
            }
            let shift = imm7 - esize as i32;
            if shift < 0 || shift >= esize as i32 {
                return None;
            }
            let dst_arr = match varr_suffix(1, top + 1) {
                Some(a) => a,
                None => return None,
            };
            let src_arr = match varr_suffix(q, top) {
                Some(a) => a,
                None => return None,
            };
            let dst_n = (64 / (1u32 << (top + 1)) * 2) as u32; // 128-bit dest lane count
            let _ = dst_n;
            let (name, base) = if shift == 0 {
                (if u == 1 { "uxtl" } else { "sxtl" }, true)
            } else {
                (if u == 1 { "ushll" } else { "sshll" }, false)
            };
            let suffix2 = if q == 1 { "2" } else { "" };
            let mnem = if base {
                format!("{name}{suffix2}")
            } else {
                format!("{name}{suffix2}")
            };
            let dest = format!("v{rt}.{dst_arr}");
            let src = format!("v{rn}.{src_arr}");
            let ops = if base {
                format!("{dest}, {src}")
            } else {
                format!("{dest}, {src}, #{shift}")
            };
            return ins(&mnem, ops);
        }
        let arr = match varr_suffix(q, top) {
            Some(a) => a,
            None => return None,
        };
        let (name, right) = match (u, opcode) {
            (0, 0x00) => ("sshr", true),
            (1, 0x00) => ("ushr", true),
            (0, 0x02) => ("ssra", true),
            (1, 0x02) => ("usra", true),
            (1, 0x08) => ("sri", true),
            (0, 0x0a) => ("shl", false),
            (1, 0x0a) => ("sli", false),
            _ => return None,
        };
        let shift = if right {
            2 * esize as i32 - imm7
        } else {
            imm7 - esize as i32
        };
        if shift <= 0 || shift > esize as i32 {
            return None;
        }
        if !right && shift >= esize as i32 {
            return None;
        }
        let dst = format!("v{rt}.{arr}");
        let src = format!("v{rn}.{arr}");
        return ins(name, format!("{dst}, {src}, #{shift}"));
    }

    // Copy group: DUP, INS/MOV element, UMOV/MOV general.
    if (word & 0x9fe0_8400) == 0x0e00_0400 {
        let op = (word >> 29) & 1;
        let imm5 = (word >> 16) & 0x1f;
        let imm4 = (word >> 11) & 0xf;
        let idx_low = imm5.trailing_zeros();
        if imm5 == 0 {
            return None;
        }
        let esize = 8u32 << idx_low;
        let size = match esize {
            8 => 0,
            16 => 1,
            32 => 2,
            64 => 3,
            _ => return None,
        };
        let index = imm5 >> (idx_low + 1);
        match (op, imm4) {
            (0, 0) => {
                // DUP (element).
                let arr = match varr_suffix(q, size) {
                    Some(a) => a,
                    None => return None,
                };
                let el = elem_suffix(size)?;
                if index >= (if q == 1 { 16 } else { 8 }) {
                    // imm5 index field can encode up to 16 elements.
                }
                return ins("dup", format!("v{rt}.{arr}, v{rn}.{el}[{index}]"));
            }
            (0, 1) => {
                let arr = match varr_suffix(q, size) {
                    Some(a) => a,
                    None => return None,
                };
                let src = if esize == 64 {
                    reg(rn, true, false)
                } else {
                    reg(rn, false, false)
                };
                return ins("dup", format!("v{rt}.{arr}, {src}"));
            }
            (0, 3) => {
                let el = elem_suffix(size)?;
                let src = if esize == 64 {
                    reg(rn, true, false)
                } else {
                    reg(rn, false, false)
                };
                return ins("mov", format!("v{rt}.{el}[{index}], {src}"));
            }
            (0, 7) => {
                let el = elem_suffix(size)?;
                let dst = if esize == 64 {
                    reg(rt, true, false)
                } else {
                    reg(rt, false, false)
                };
                let mnem = if esize >= 32 { "mov" } else { "umov" };
                return ins(mnem, format!("{dst}, v{rn}.{el}[{index}]"));
            }
            (1, _) => {
                // INS (element): imm4 holds source index shifted by
                // the element-size bit position.
                let el = elem_suffix(size)?;
                let shift = idx_low;
                if imm4 & ((1u32 << shift) - 1) != 0 {
                    return None;
                }
                let src_idx = imm4 >> shift;
                return ins("mov", format!("v{rt}.{el}[{index}], v{rn}.{el}[{src_idx}]"));
            }
            _ => return None,
        }
    }

    // Two-register miscellaneous (same mask as across-lanes, values
    // 0x0e200800 and 0x0e300800).
    if (word & 0x9f3e_0c00) == 0x0e20_0800 {
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        let op5 = (word >> 12) & 0x1f;
        let two_vec = |name: &str, q: u32, size: u32| -> Option<Instruction> {
            let arr = varr_suffix(q, size)?;
            ins(name, format!("v{rt}.{arr}, v{rn}.{arr}"))
        };
        match (u, op5, size) {
            (0, 0x0b, _) => return two_vec("abs", q, size),
            (1, 0x0b, _) => return two_vec("neg", q, size),
            (1, 0x05, 0) => return two_vec("mvn", q, 0),
            (0, 0x05, 0) => return two_vec("cnt", q, 0),
            (1, 0x05, 1) => return two_vec("rbit", q, 0),
            (0, 0x00, _) => {
                if size <= 2 {
                    return two_vec("rev64", q, size);
                }
            }
            (1, 0x00, 0..=1) => return two_vec("rev32", q, size),
            (0, 0x01, 0) => return two_vec("rev16", q, 0),
            (0, 0x12, 0..=2) => {
                // XTN / XTN2 narrowing.
                let el = elem_suffix(size)?;
                let src_count = 64 >> size;
                let dst_count = if q == 1 { src_count * 2 } else { src_count };
                let src_size = size + 1;
                let dst_sfx = match (size, q) {
                    (0, 0) => "8b",
                    (0, 1) => "16b",
                    (1, 0) => "4h",
                    (1, 1) => "8h",
                    (2, 0) => "2s",
                    (2, 1) => "4s",
                    _ => return None,
                };
                let src_sfx = match size {
                    0 => "8h",
                    1 => "4s",
                    _ => "2d",
                };
                let _ = (el, src_count, dst_count, src_size);
                return ins(
                    if q == 1 { "xtn2" } else { "xtn" },
                    format!("v{rt}.{dst_sfx}, v{rn}.{src_sfx}"),
                );
            }
            (0, 0x14, 0..=2) => {
                let dst_sfx = match (size, q) {
                    (0, 0) => "8b",
                    (0, 1) => "16b",
                    (1, 0) => "4h",
                    (1, 1) => "8h",
                    (2, 0) => "2s",
                    (2, 1) => "4s",
                    _ => return None,
                };
                let src_sfx = match size {
                    0 => "8h",
                    1 => "4s",
                    _ => "2d",
                };
                return ins(
                    if q == 1 { "sqxtn2" } else { "sqxtn" },
                    format!("v{rt}.{dst_sfx}, v{rn}.{src_sfx}"),
                );
            }
            (0, 0x08, _) => {
                return ins(
                    "cmgt",
                    format!("{}, {}, #0", vreg_arr(rt, q, size)?, vreg_arr(rn, q, size)?),
                );
            }
            (1, 0x08, _) => {
                return ins(
                    "cmge",
                    format!("{}, {}, #0", vreg_arr(rt, q, size)?, vreg_arr(rn, q, size)?),
                );
            }
            (0, 0x09, _) => {
                return ins(
                    "cmeq",
                    format!("{}, {}, #0", vreg_arr(rt, q, size)?, vreg_arr(rn, q, size)?),
                );
            }
            (1, 0x09, _) => {
                return ins(
                    "cmle",
                    format!("{}, {}, #0", vreg_arr(rt, q, size)?, vreg_arr(rn, q, size)?),
                );
            }
            (0, 0x0a, _) => {
                return ins(
                    "cmlt",
                    format!("{}, {}, #0", vreg_arr(rt, q, size)?, vreg_arr(rn, q, size)?),
                );
            }
            (0, 0x0f, 2..=3) => {
                let (a, b) = if size == 2 {
                    (
                        if q == 1 { "4s" } else { "2s" },
                        if q == 1 { "4s" } else { "2s" },
                    )
                } else {
                    if q != 1 {
                        return None;
                    }
                    ("2d", "2d")
                };
                return ins("fabs", format!("v{rt}.{a}, v{rn}.{b}"));
            }
            (1, 0x0f, 2..=3) => {
                let (a, b) = if size == 2 {
                    (
                        if q == 1 { "4s" } else { "2s" },
                        if q == 1 { "4s" } else { "2s" },
                    )
                } else {
                    if q != 1 {
                        return None;
                    }
                    ("2d", "2d")
                };
                return ins("fneg", format!("v{rt}.{a}, v{rn}.{b}"));
            }
            _ => {}
        }
        return None;
    }

    // Across lanes: ADDV, SMAXV/SMINV/UMAXV/UMINV, SADDLV/UADDLV.
    if (word & 0x9f3e_0c00) == 0x0e30_0800 {
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        let op5 = (word >> 12) & 0x1f;
        let arr = varr_suffix(q, size)?;
        let elem = elem_suffix(size)?;
        let src = format!("v{rn}.{arr}");
        match (u, op5) {
            (0, 0x1b) => {
                let dst = format!("{elem}{rt}");
                return ins("addv", format!("{dst}, {src}"));
            }
            (_, 0x03) if size <= 2 => {
                let dst_el = elem_suffix(size + 1)?;
                let dst = format!("{dst_el}{rt}");
                return ins(
                    if u == 1 { "uaddlv" } else { "saddlv" },
                    format!("{dst}, {src}"),
                );
            }
            (_, 0x0a) | (_, 0x1a) => {
                let name = match (u, op5) {
                    (0, 0x0a) => "smaxv",
                    (0, 0x1a) => "sminv",
                    (1, 0x0a) => "umaxv",
                    _ => "uminv",
                };
                let dst = format!("{elem}{rt}");
                return ins(name, format!("{dst}, {src}"));
            }
            _ => {}
        }
        return None;
    }

    // Cryptography: AES.
    if (word & 0xffff_0c00) == 0x4e28_0800 {
        let name = match (word >> 12) & 0xf {
            4 => "aese",
            5 => "aesd",
            6 => "aesmc",
            7 => "aesimc",
            _ => return None,
        };
        return ins(name, format!("v{rt}.16b, v{rn}.16b"));
    }
    // SHA1/SHA256 three-register and two-register forms.
    if (word & 0xffe0_0f00) == 0x5e00_0000 {
        let op = (word >> 12) & 0xf;
        let (name, kind) = match op {
            0 => ("sha1c", 0),
            1 => ("sha1p", 0),
            2 => ("sha1m", 0),
            3 => ("sha1su0", 1),
            4 => ("sha256h", 2),
            5 => ("sha256h2", 2),
            6 => ("sha256su1", 1),
            _ => return None,
        };
        let rd_v = format!("v{rt}.4s");
        let rn_v = format!("v{rn}.4s");
        let rm_v = format!("v{rm}.4s");
        let ops = match kind {
            0 => format!("q{rt}, s{rn}, {rm_v}"),
            1 => format!("{rd_v}, {rn_v}, {rm_v}"),
            _ => format!("q{rt}, q{rn}, {rm_v}"),
        };
        return ins(name, ops);
    }
    if (word & 0xffff_0c00) == 0x5e28_0800 {
        let op = (word >> 12) & 0xf;
        return match op {
            0 => ins("sha1h", format!("s{rt}, s{rn}")),
            1 => ins("sha1su1", format!("v{rt}.4s, v{rn}.4s")),
            2 => ins("sha256su0", format!("v{rt}.4s, v{rn}.4s")),
            _ => None,
        };
    }

    // Permute, EXT, TBL/TBX.
    if (word & 0x9f20_0400) == 0x0e00_0000 {
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        if u == 1 {
            // EXT: bits23:21 = 000, bit15 = 0, imm4 in bits14:11,
            // bit10 = 0.
            if (word & 0x00e0_8400) != 0 {
                return None;
            }
            let imm4 = (word >> 11) & 0xf;
            let arr = if q == 1 { "16b" } else { "8b" };
            return ins(
                "ext",
                format!(
                    "v{rt}.{arr}, v{rn}.{arr}, v{rm}.{arr}, #{}",
                    crate::model::fmt_imm(imm4 as i64)
                ),
            );
        }
        let op5 = (word >> 11) & 0x1f;
        if op5 & 1 == 0 {
            // TBL/TBX: bits15:13 = len-1, bit12 = tbx, bit11 = 0.
            let list_code = (word >> 13) & 7;
            let tbx = (word >> 12) & 1 == 1;
            if list_code > 3 {
                return None;
            }
            let len = list_code + 1;
            if rn + len - 1 > 31 {
                return None;
            }
            let arr = if q == 1 { "16b" } else { "8b" };
            let mut regs = Vec::new();
            for i in 0..len {
                regs.push(format!("v{}.16b", rn + i));
            }
            return ins(
                if tbx { "tbx" } else { "tbl" },
                format!("v{rt}.{arr}, {{{}}}, v{rm}.{arr}", regs.join(", ")),
            );
        }
        let (name, q2, size2) = match op5 {
            0x07 => ("zip1", q, size),
            0x0f => ("zip2", q, size),
            0x03 => ("uzp1", q, size),
            0x0b => ("uzp2", q, size),
            0x05 => ("trn1", q, size),
            0x0d => ("trn2", q, size),
            _ => return None,
        };
        let arr = varr_suffix(q2, size2)?;
        return ins(name, format!("v{rt}.{arr}, v{rn}.{arr}, v{rm}.{arr}"));
    }

    // Three different (widening add/sub/multiply).
    if (word & 0x9f20_0c00) == 0x0e20_0000 {
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        if size == 3 {
            return None;
        }
        let op4 = (word >> 12) & 0xf;
        let wide_code = size + 1;
        let wide_arr = varr_suffix(1, wide_code)?;
        let narrow_arr = varr_suffix(q, size)?;
        let narrow_or_wide = |is_w: bool| {
            if is_w {
                format!("v{rn}.{wide_arr}")
            } else {
                format!("v{rn}.{narrow_arr}")
            }
        };
        let _ = narrow_or_wide;
        let suf2 = if q == 1 { "2" } else { "" };
        let (name, wide_first) = match (u, op4) {
            (0, 0x0) => (format!("saddl{suf2}"), false),
            (1, 0x0) => (format!("uaddl{suf2}"), false),
            (0, 0x1) => (format!("saddw{suf2}"), true),
            (1, 0x1) => (format!("uaddw{suf2}"), true),
            (0, 0x2) => (format!("ssubl{suf2}"), false),
            (1, 0x2) => (format!("usubl{suf2}"), false),
            (0, 0x3) => (format!("ssubw{suf2}"), true),
            (1, 0x3) => (format!("usubw{suf2}"), true),
            (0, 0x8) => (format!("smlal{suf2}"), false),
            (1, 0x8) => (format!("umlal{suf2}"), false),
            (0, 0xa) => (format!("smlsl{suf2}"), false),
            (1, 0xa) => (format!("umlsl{suf2}"), false),
            (0, 0xc) => (format!("smull{suf2}"), false),
            (1, 0xc) => (format!("umull{suf2}"), false),
            _ => return None,
        };
        let dst = format!("v{rt}.{wide_arr}");
        if wide_first {
            return ins(
                &name,
                format!("{dst}, v{rn}.{wide_arr}, v{rm}.{narrow_arr}"),
            );
        }
        return ins(
            &name,
            format!("{dst}, v{rn}.{narrow_arr}, v{rm}.{narrow_arr}"),
        );
    }

    // Three same (integer/logical/compare/saturating and FP arithmetic).
    if (word & 0x9f20_0400) == 0x0e20_0400 {
        let u = (word >> 29) & 1;
        let size = (word >> 22) & 3;
        let op5 = (word >> 11) & 0x1f;
        let bit23 = (word >> 23) & 1;
        // Vector FP three-same opcodes.
        match op5 {
            0x19 | 0x1a | 0x1b | 0x1e | 0x1f => {
                let sz = (word >> 22) & 1;
                let arr = match (q, sz) {
                    (0, 0) => "2s",
                    (1, 0) => "4s",
                    (1, 1) => "2d",
                    _ => return None,
                };
                let name = match (op5, u, bit23) {
                    (0x19, 0, 0) => "fmla",
                    (0x1a, 0, 0) => "fadd",
                    (0x1b, 1, 0) => "fmul",
                    (0x1e, 0, 0) => "fmax",
                    (0x1f, 1, 0) => "fdiv",
                    (0x19, 0, 1) => "fmls",
                    (0x1a, 0, 1) => "fsub",
                    (0x1e, 0, 1) => "fmin",
                    (0x1a, 1, 0) => "faddp",
                    _ => return None,
                };
                return ins(name, format!("v{rt}.{arr}, v{rn}.{arr}, v{rm}.{arr}"));
            }
            _ => {}
        }
        let logical = op5 == 0x03;
        let arr = if logical {
            if size != 0 && false {
                return None;
            }
            if q == 1 { "16b" } else { "8b" }
        } else {
            varr_suffix(q, size)?
        };
        let name = if logical {
            match (u, size) {
                (0, 0) => "and",
                (0, 1) => "bic",
                (0, 2) => "orr",
                (0, 3) => "orn",
                (1, 0) => "eor",
                (1, 1) => "bsl",
                (1, 2) => "bit",
                _ => "bif",
            }
        } else {
            match (u, op5) {
                (0, 0x10) => "add",
                (1, 0x10) => "sub",
                (0, 0x12) => "mla",
                (1, 0x12) => "mls",
                (0, 0x13) => "mul",
                (1, 0x13) => {
                    if size != 0 {
                        return None;
                    }
                    "pmul"
                }
                (0, 0x0c) => "smax",
                (1, 0x0c) => "umax",
                (0, 0x0d) => "smin",
                (1, 0x0d) => "umin",
                (0, 0x06) => "cmgt",
                (1, 0x06) => "cmhi",
                (0, 0x07) => "cmge",
                (1, 0x07) => "cmhs",
                (0, 0x11) => "cmtst",
                (1, 0x11) => "cmeq",
                (0, 0x01) => "sqadd",
                (1, 0x01) => "uqadd",
                (0, 0x05) => "sqsub",
                (1, 0x05) => "uqsub",
                (0, 0x17) => "addp",
                (0, 0x08) => "sshl",
                (1, 0x08) => "ushl",
                _ => return None,
            }
        };
        let dst = format!("v{rt}.{arr}");
        let n = format!("v{rn}.{arr}");
        let m = format!("v{rm}.{arr}");
        if logical && name == "orr" && rn == rm {
            return ins("mov", format!("{dst}, {n}"));
        }
        return ins(name, format!("{dst}, {n}, {m}"));
    }

    None
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let bytes = word.to_le_bytes().to_vec();
    let ins = |mnemonic: &str, operands: String, kind: InstrKind| {
        let mut i = Instruction::new(addr, bytes.clone(), mnemonic, &operands);
        i.kind = kind;
        Some(i)
    };
    let rd = word & 31;
    let rn = (word >> 5) & 31;
    let rm = (word >> 16) & 31;
    let sf = word >> 31 != 0;

    // SVE range (bits 28:25 = 0010) first: SVE shares op0 ranges with the
    // base ISA, and an undecoded SVE word must become `.inst`, not a base
    // instruction that happens to match a generic mask below.
    if (word >> 25) & 0xf == 0b0010 {
        return decode_sve(word, addr, &bytes);
    }
    if let Some(ins) = decode_simd(word, addr, &bytes) {
        return Some(ins);
    }

    // Branch (register), incl. pointer-authenticated forms. The PAC
    // forms live in the same 1101011 group as br/blr (aarch64-tbl.h):
    // braa/brab/blraa/blrab take a second register (modifier, may be
    // sp), the z forms fix it to xzr, and retaa/eretaa are exact words.
    match word {
        0xd65f_0bff => return ins("retaa", String::new(), InstrKind::Ret),
        0xd65f_0fff => return ins("retab", String::new(), InstrKind::Ret),
        0xd69f_0bff => return ins("eretaa", String::new(), InstrKind::Ret),
        0xd69f_0fff => return ins("eretab", String::new(), InstrKind::Ret),
        0xd69f_03e0 => return ins("eret", String::new(), InstrKind::Ret),
        0xd6bf_03e0 => return ins("drps", String::new(), InstrKind::Normal),
        _ => {}
    }
    // Plain branch/call through a register (the jump-table
    // dispatch tail `ldr xT, [...]; br xT`): D61F/D63F, Rn in
    // bits 9-5, bits 4-0 zero (aarch64-tbl.h `br`/`blr`; verified
    // against GAS: `br x16` = D61F0200, `blr x9` = D63F0120).
    match word & 0xffff_fc1f {
        0xd61f_0000 => return ins("br", reg(rn, true, false), InstrKind::Jump),
        0xd63f_0000 => return ins("blr", reg(rn, true, false), InstrKind::Call),
        _ => {}
    }
    match word & 0xffff_fc1f {
        0xd61f_081f | 0xd61f_0c1f => {
            let name = if word & 0xffff_fc1f == 0xd61f_081f {
                "braaz"
            } else {
                "brabz"
            };
            return ins(name, reg(rn, true, false), InstrKind::Jump);
        }
        0xd63f_081f | 0xd63f_0c1f => {
            let name = if word & 0xffff_fc1f == 0xd63f_081f {
                "blraaz"
            } else {
                "blrabz"
            };
            return ins(name, reg(rn, true, false), InstrKind::Call);
        }
        _ => {}
    }
    match word & 0xffff_fc00 {
        0xd71f_0800 | 0xd71f_0c00 => {
            let name = if word & 0x400 != 0 { "brab" } else { "braa" };
            return ins(
                name,
                format!("{}, {}", reg(rn, true, false), reg(rd, true, true)),
                InstrKind::Jump,
            );
        }
        0xd73f_0800 | 0xd73f_0c00 => {
            let name = if word & 0x400 != 0 { "blrab" } else { "blraa" };
            return ins(
                name,
                format!("{}, {}", reg(rn, true, false), reg(rd, true, true)),
                InstrKind::Call,
            );
        }
        _ => {}
    }

    // ret.
    if word & 0xffff_fc1fu32 == 0xd65f_0000 {
        let r = (word >> 5) & 31;
        return ins(
            "ret",
            if r == 30 {
                String::new()
            } else {
                reg(r, true, false)
            },
            InstrKind::Ret,
        );
    }
    // Hint space (imm7 = bits 11-5): named aliases per aarch64-tbl.h,
    // with psb/tsb/gcsb taking their csync/dsync operand and the BTI
    // targets at hint 32/34/36/38 (r/c/j/jc; r is the bare default).
    if word & 0xffff_f01f == 0xd503_201f {
        let imm7 = (word >> 5) & 0x7f;
        let (name, operands, kind) = match imm7 {
            0 => ("nop", "", InstrKind::Nop),
            1 => ("yield", "", InstrKind::Normal),
            2 => ("wfe", "", InstrKind::Normal),
            3 => ("wfi", "", InstrKind::Normal),
            4 => ("sev", "", InstrKind::Normal),
            5 => ("sevl", "", InstrKind::Normal),
            6 => ("dgh", "", InstrKind::Normal),
            7 => ("xpaclri", "", InstrKind::Normal),
            8 => ("pacia1716", "", InstrKind::Normal),
            10 => ("pacib1716", "", InstrKind::Normal),
            12 => ("autia1716", "", InstrKind::Normal),
            14 => ("autib1716", "", InstrKind::Normal),
            16 => ("esb", "", InstrKind::Normal),
            17 => ("psb", "csync", InstrKind::Normal),
            18 => ("tsb", "csync", InstrKind::Normal),
            19 => ("gcsb", "dsync", InstrKind::Normal),
            20 => ("csdb", "", InstrKind::Normal),
            22 => ("clrbhb", "", InstrKind::Normal),
            24 => ("paciaz", "", InstrKind::Normal),
            25 => ("paciasp", "", InstrKind::Normal),
            26 => ("pacibz", "", InstrKind::Normal),
            27 => ("pacibsp", "", InstrKind::Normal),
            28 => ("autiaz", "", InstrKind::Normal),
            29 => ("autiasp", "", InstrKind::Normal),
            30 => ("autibz", "", InstrKind::Normal),
            31 => ("autibsp", "", InstrKind::Normal),
            32 => ("bti", "", InstrKind::Normal),
            34 => ("bti", "c", InstrKind::Normal),
            36 => ("bti", "j", InstrKind::Normal),
            38 => ("bti", "jc", InstrKind::Normal),
            39 => ("pacm", "", InstrKind::Normal),
            _ => {
                return ins("hint", format!("#{imm7}"), InstrKind::Normal);
            }
        };
        return ins(name, operands.to_string(), kind);
    }
    // MRS/MSR register (op0 >= 2; op0 0/1 is the SYS/MSR-immediate space).
    if ((word >> 19) & 3) >= 2 {
        if word & 0xffe0_0000 == 0xd520_0000 {
            return ins(
                "mrs",
                format!("{}, {}", reg(rd, true, false), sysreg_name(word)),
                InstrKind::Normal,
            );
        }
        if word & 0xffe0_0000 == 0xd500_0000 {
            return ins(
                "msr",
                format!("{}, {}", sysreg_name(word), reg(rd, true, false)),
                InstrKind::Normal,
            );
        }
    }
    if word & 0xffe0_001f == 0xd400_0001 {
        let imm = (word >> 5) & 0xffff;
        return ins("svc", format!("0x{imm:X}"), InstrKind::Normal);
    }
    if word & 0xffe0_001f == 0xd420_0000 {
        let imm = (word >> 5) & 0xffff;
        return ins("brk", format!("0x{imm:X}"), InstrKind::Normal);
    }

    // B / BL.
    if word >> 26 == 0b000101 || word >> 26 == 0b100101 {
        let imm = sx((word & 0x3ff_ffff) as u64, 26) * 4;
        let target = (addr as i64 + imm) as u64;
        let (m, kind) = if word >> 31 == 1 {
            ("bl", InstrKind::Call)
        } else {
            ("b", InstrKind::Jump)
        };
        let mut i = Instruction::new(addr, bytes, m, &format!("0x{target:X}"));
        i.kind = kind;
        i.target = Some(target);
        return Some(i);
    }
    // B.cond.
    if word & 0xff00_0010 == 0x5400_0000 {
        const CC: [&str; 16] = [
            "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
            "al", "nv",
        ];
        let imm = sx(((word >> 5) & 0x7ffff) as u64, 19) * 4;
        let target = (addr as i64 + imm) as u64;
        let mut i = Instruction::new(
            addr,
            bytes,
            &format!("b.{}", CC[(word & 15) as usize]),
            &format!("0x{target:X}"),
        );
        i.kind = InstrKind::CondJump;
        i.target = Some(target);
        return Some(i);
    }
    // CBZ / CBNZ.
    if word & 0x7f00_0000 == 0x3400_0000 {
        let imm = sx(((word >> 5) & 0x7ffff) as u64, 19) * 4;
        let target = (addr as i64 + imm) as u64;
        let name = if word & 0x0100_0000 != 0 {
            "cbnz"
        } else {
            "cbz"
        };
        let mut i = Instruction::new(
            addr,
            bytes,
            name,
            &format!("{}, 0x{target:X}", reg(rd, sf, false)),
        );
        i.kind = InstrKind::CondJump;
        i.target = Some(target);
        return Some(i);
    }
    // ADR / ADRP.
    if word & 0x1f00_0000 == 0x1000_0000 {
        let adrp = word >> 31 != 0;
        let immlo = (word >> 29) & 3;
        let immhi = (word >> 3) & 0x7ffff;
        let imm = sx(((immhi << 2) | immlo) as u64, 21);
        let target = if adrp {
            ((addr & !0xfff) as i64 + imm * 4096) as u64
        } else {
            (addr as i64 + imm) as u64
        };
        let mut i = Instruction::new(
            addr,
            bytes,
            if adrp { "adrp" } else { "adr" },
            &format!("{}, 0x{target:X}", reg(rd, true, false)),
        );
        i.rip_target = Some(target);
        return Some(i);
    }
    // ADD/SUB immediate (bits 28..24 = 10001).
    if (word >> 24) & 0x1f == 0x11 {
        let sub = word & (1 << 30) != 0;
        let s_flag = word & (1 << 29) != 0;
        let sh = (word >> 22) & 1;
        let imm = ((word >> 10) & 0xfff) << (12 * sh);
        let mnemonic = match (sub, s_flag) {
            (true, true) => "subs",
            (true, false) => "sub",
            (false, true) => "adds",
            (false, false) => "add",
        };
        if sub && s_flag && rd == 31 {
            return ins(
                "cmp",
                format!(
                    "{}, {}",
                    reg(rn, sf, true),
                    crate::model::fmt_imm(imm as i64)
                ),
                InstrKind::Normal,
            );
        }
        return ins(
            mnemonic,
            format!(
                "{}, {}, {}",
                reg(rd, sf, true),
                reg(rn, sf, true),
                crate::model::fmt_imm(imm as i64)
            ),
            InstrKind::Normal,
        );
    }
    // ADD/SUB shifted register (bits 28..24 = 01011).
    if (word >> 24) & 0x1f == 0x0b {
        let sub = word & (1 << 30) != 0;
        let s_flag = word & (1 << 29) != 0;
        let shift_type = (word >> 22) & 3;
        let imm6 = (word >> 10) & 0x3f;
        let shift = ["lsl", "lsr", "asr", "ror"][shift_type as usize];
        let operand2 = if imm6 == 0 {
            reg(rm, sf, false)
        } else {
            format!("{}, {} #{imm6}", reg(rm, sf, false), shift)
        };
        if sub && s_flag && rd == 31 {
            return ins(
                "cmp",
                format!("{}, {}", reg(rn, sf, true), operand2),
                InstrKind::Normal,
            );
        }
        let mnemonic = match (sub, s_flag) {
            (false, true) => "adds",
            (true, true) => "subs",
            (true, false) => "sub",
            (false, false) => "add",
        };
        return ins(
            mnemonic,
            format!("{}, {}, {}", reg(rd, sf, true), reg(rn, sf, true), operand2),
            InstrKind::Normal,
        );
    }
    // MOVZ/MOVN/MOVK (bits 28..23 = 100101).
    if (word >> 23) & 0x3f == 0b100101 {
        let opc = (word >> 29) & 3;
        let hw = ((word >> 21) & 3) * 16;
        let imm = (word >> 5) & 0xffff;
        let name = match opc {
            0 => "movn",
            2 => "movz",
            3 => "movk",
            _ => return None,
        };
        let ops = if hw == 0 {
            format!("{}, #0x{imm:X}", reg(rd, sf, false))
        } else {
            format!("{}, #0x{imm:X}, lsl #{hw}", reg(rd, sf, false))
        };
        return ins(name, ops, InstrKind::Normal);
    }
    // Pointer authentication, data-processing 1-source:
    // paciza/autiza/xpaci family (exact, modifier is zero) and the
    // two-register pacia..autdb (modifier Rn may be sp).
    match word & 0xffff_ffe0 {
        0xdac1_23e0 => return ins("paciza", reg(rd, true, false), InstrKind::Normal),
        0xdac1_27e0 => return ins("pacizb", reg(rd, true, false), InstrKind::Normal),
        0xdac1_2be0 => return ins("pacdza", reg(rd, true, false), InstrKind::Normal),
        0xdac1_2fe0 => return ins("pacdzb", reg(rd, true, false), InstrKind::Normal),
        0xdac1_33e0 => return ins("autiza", reg(rd, true, false), InstrKind::Normal),
        0xdac1_37e0 => return ins("autizb", reg(rd, true, false), InstrKind::Normal),
        0xdac1_3be0 => return ins("autdza", reg(rd, true, false), InstrKind::Normal),
        0xdac1_3fe0 => return ins("autdzb", reg(rd, true, false), InstrKind::Normal),
        0xdac1_43e0 => return ins("xpaci", reg(rd, true, false), InstrKind::Normal),
        0xdac1_47e0 => return ins("xpacd", reg(rd, true, false), InstrKind::Normal),
        _ => {}
    }
    match word & 0xffff_fc00 {
        0xdac1_0000 | 0xdac1_0400 | 0xdac1_0800 | 0xdac1_0c00 | 0xdac1_1000 | 0xdac1_1400
        | 0xdac1_1800 | 0xdac1_1c00 => {
            let name = match word & 0xffff_fc00 {
                0xdac1_0000 => "pacia",
                0xdac1_0400 => "pacib",
                0xdac1_0800 => "pacda",
                0xdac1_0c00 => "pacdb",
                0xdac1_1000 => "autia",
                0xdac1_1400 => "autib",
                0xdac1_1800 => "autda",
                _ => "autdb",
            };
            return ins(
                name,
                format!("{}, {}", reg(rd, true, false), reg(rn, true, true)),
                InstrKind::Normal,
            );
        }
        _ => {}
    }
    // LDR/STR unsigned immediate (bits 29..24 = 111001).
    if (word >> 24) & 0x3f == 0x39 {
        let size = word >> 30;
        let load = word & (1 << 22) != 0;
        let imm = ((word >> 10) & 0xfff) << size;
        let rt = reg(rd, size == 3, false);
        let suffix = ["b", "h", "", ""][size as usize];
        let mnemonic = format!("{}{}", if load { "ldr" } else { "str" }, suffix);
        return ins(
            &mnemonic,
            format!(
                "{rt}, [{}, #{}]",
                reg(rn, true, true),
                crate::model::fmt_imm(imm as i64)
            ),
            InstrKind::Normal,
        );
    }
    // LDR/STR register offset (bits 29..24 = 111000 with bit 21
    // set, V=0): opc bits 23-22 (00 str, 01 ldr), Rm bits 20-16,
    // option bits 15-13 (010 uxtw, 011 lsl, 110 sxtw, 111 sxtx),
    // S bit 12 shifts the index by the access size. This is the
    // jump-table load feeding the `br` above (GAS-verified:
    // `ldr x0, [x1, x2, lsl #3]` = F8627820, the `uxtw #3`
    // spelling = F8625820).
    if (word >> 24) & 0x3f == 0x38 && (word >> 21) & 1 == 1 {
        let size = word >> 30;
        let load = match (word >> 22) & 3 {
            0 => false,
            1 => true,
            _ => return None,
        };
        let shift = if (word >> 12) & 1 == 1 {
            format!(" #{size}")
        } else {
            String::new()
        };
        let index = match (word >> 13) & 7 {
            0b011 => {
                let r = reg(rm, true, false);
                if shift.is_empty() {
                    r
                } else {
                    format!("{r}, lsl{shift}")
                }
            }
            0b010 => format!("{}, uxtw{shift}", reg(rm, false, false)),
            0b110 => format!("{}, sxtw{shift}", reg(rm, false, false)),
            0b111 => format!("{}, sxtx{shift}", reg(rm, true, false)),
            _ => return None,
        };
        let rt = reg(rd, size == 3, false);
        let suffix = ["b", "h", "", ""][size as usize];
        let mnemonic = format!("{}{}", if load { "ldr" } else { "str" }, suffix);
        return ins(
            &mnemonic,
            format!("{rt}, [{}, {index}]", reg(rn, true, true)),
            InstrKind::Normal,
        );
    }
    // LDR literal (opc=00, bits 29..24 = 011000).
    if (word >> 24) & 0x3f == 0x18 {
        let imm = sx(((word >> 5) & 0x7ffff) as u64, 19) * 4;
        let target = (addr as i64 + imm) as u64;
        let mut i = Instruction::new(
            addr,
            bytes,
            "ldr",
            &format!("{}, 0x{target:X}", reg(rd, true, false)),
        );
        i.rip_target = Some(target);
        return Some(i);
    }
    // MTE allocation-tag load/store: 11011001, opc bits 23-22, imm9
    // bits 20-12 scaled by 16, mode bits 11-10 (00 = ldg/stg*gm or the
    // plain ldg offset, 10 = unscaled store, 01 post / 11 pre store).
    if word >> 24 == 0xd9 && (word >> 21) & 1 == 1 {
        let opc = (word >> 22) & 3;
        let mode = (word >> 10) & 3;
        let imm = sx(((word >> 12) & 0x1ff) as u64, 9) * 16;
        let base = reg(rn, true, true);
        if mode == 0 {
            let name = ["stzgm", "ldg", "stgm", "ldgm"][opc as usize];
            let mem = if opc == 1 {
                format!("[{base}, #{}]", crate::model::fmt_imm(imm))
            } else {
                format!("[{base}]")
            };
            return ins(
                name,
                format!("{}, {}", reg(rd, true, false), mem),
                InstrKind::Normal,
            );
        }
        let name = ["stg", "stzg", "st2g", "stz2g"][opc as usize];
        let mem = match mode {
            1 => format!("[{base}], #{}", crate::model::fmt_imm(imm)),
            3 => format!("[{base}, #{}]!", crate::model::fmt_imm(imm)),
            _ => format!("[{base}, #{}]", crate::model::fmt_imm(imm)),
        };
        return ins(
            name,
            format!("{}, {}", reg(rd, true, true), mem),
            InstrKind::Normal,
        );
    }
    // STGP (opc bits 31-30 = 01 pair-tag store, imm7 scaled by 16); must
    // precede the generic STP/LDP below, whose mask it also matches.
    if (word >> 30) == 1
        && matches!((word >> 24) & 0x3f, 0x28 | 0x29)
        && (word >> 26) & 1 == 0
        && (word >> 22) & 1 == 0
    {
        let mode = (word >> 23) & 7;
        if matches!(mode, 1 | 2 | 3) {
            let imm7 = sx(((word >> 15) & 0x7f) as u64, 7) * 16;
            let rt2 = (word >> 10) & 31;
            let base = reg(rn, true, true);
            let mem = match mode {
                0b011 => format!("[{}, #{}]!", base, crate::model::fmt_imm(imm7)),
                0b001 => format!("[{}], #{}", base, crate::model::fmt_imm(imm7)),
                _ => format!("[{}, #{}]", base, crate::model::fmt_imm(imm7)),
            };
            return ins(
                "stgp",
                format!(
                    "{}, {}, {}",
                    reg(rd, true, false),
                    reg(rt2, true, false),
                    mem
                ),
                InstrKind::Normal,
            );
        }
    }
    // STP/LDP (bits 29..24 = 101001 / 101000 in the 64-bit forms).
    if matches!((word >> 24) & 0x3f, 0x28 | 0x29) {
        let load = word & (1 << 22) != 0;
        let size64 = word >> 31 != 0;
        let imm7 = sx(((word >> 15) & 0x7f) as u64, 7) * if size64 { 8 } else { 4 };
        let rt2 = (word >> 10) & 31;
        let mode = (word >> 23) & 7;
        let base = reg(rn, true, true);
        // Bits 25-23: 011 pre-index `[rn, #imm]!`, 001 post-index
        // `[rn], #imm`, otherwise the signed-offset form. (0xA9BF7BFD,
        // the canonical `stp x29, x30, [sp, #-16]!`, has mode 011.)
        let mem = match mode {
            0b011 => format!("[{}, #{}]!", base, crate::model::fmt_imm(imm7)),
            0b001 => format!("[{}], #{}", base, crate::model::fmt_imm(imm7)),
            _ => format!("[{}, #{}]", base, crate::model::fmt_imm(imm7)),
        };
        return ins(
            if load { "ldp" } else { "stp" },
            format!(
                "{}, {}, {}",
                reg(rd, size64, false),
                reg(rt2, size64, false),
                mem
            ),
            InstrKind::Normal,
        );
    }
    // Scalar FP data-processing: type field bits 23-22 is 00 = single,
    // 01 = double, 11 = half (10 is not a scalar FP type here).
    let ftype = (word >> 22) & 3;
    if ftype != 2 && word & 0xff20_0c00 == 0x1e20_0800 {
        // 2-source: opcode bits 15-12.
        let name = match (word >> 12) & 0xf {
            0 => "fmul",
            1 => "fdiv",
            2 => "fadd",
            3 => "fsub",
            4 => "fmax",
            5 => "fmin",
            6 => "fmaxnm",
            7 => "fminnm",
            8 => "fnmul",
            _ => "",
        };
        if !name.is_empty() {
            return ins(
                name,
                format!(
                    "{}, {}, {}",
                    fpreg(rd, ftype),
                    fpreg(rn, ftype),
                    fpreg(rm, ftype)
                ),
                InstrKind::Normal,
            );
        }
    }
    if ftype != 2 && word & 0xff20_7c00 == 0x1e20_4000 {
        // 1-source: opcode bits 19-15.
        let name = match (word >> 15) & 0x1f {
            0 => "fmov",
            1 => "fabs",
            2 => "fneg",
            3 => "fsqrt",
            8 => "frintn",
            9 => "frintp",
            10 => "frintm",
            11 => "frintz",
            12 => "frinta",
            13 => "frintx",
            14 => "frinti",
            _ => "",
        };
        if !name.is_empty() {
            return ins(
                name,
                format!("{}, {}", fpreg(rd, ftype), fpreg(rn, ftype)),
                InstrKind::Normal,
            );
        }
    }
    // SME zero of ZA tiles: low byte is the tile mask (za = 0xff,
    // za0.h = 0x55, za0.s = 0x11, za0.d = 0x01, ...). Other SME
    // encodings stay `.inst` for now (length stays 4).
    if word & 0xffff_ff00 == 0xc008_0000 {
        let mut mask = word & 0xff;
        let mut tiles: Vec<&str> = Vec::new();
        for (tile_mask, tile_name) in [
            (0xff, "za"),
            (0x55, "za0.h"),
            (0xaa, "za1.h"),
            (0x11, "za0.s"),
            (0x22, "za1.s"),
            (0x44, "za2.s"),
            (0x88, "za3.s"),
            (0x01, "za0.d"),
            (0x02, "za1.d"),
            (0x04, "za2.d"),
            (0x08, "za3.d"),
            (0x10, "za4.d"),
            (0x20, "za5.d"),
            (0x40, "za6.d"),
            (0x80, "za7.d"),
        ] {
            if mask & tile_mask == tile_mask {
                tiles.push(tile_name);
                mask &= !tile_mask;
            }
            if mask == 0 {
                break;
            }
        }
        return ins(
            "zero",
            format!("{{{}}}", tiles.join(", ")),
            InstrKind::Normal,
        );
    }
    // MOV register (ORR with XZR) and ADD-immediate moves of sp are covered
    // above; fall through to .inst.
    None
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
        match decode_word(word, addr) {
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
    if off < bytes.len() {
        out.push(Instruction::new(
            base + off as u64,
            bytes[off..].to_vec(),
            "db",
            &bytes[off..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    out
}
