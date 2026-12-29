//! Lattice LM32 (Mico32) subset decoder: 32-bit fixed width,
//! big-endian by default (the flag also accepts little-endian words).
//! Fields: OP bits 31-26, R0 bits 25-21, R1 bits 20-16, R2 bits
//! 15-11, RESV0 bits 10-0 for register forms; IMM16/UIMM16 in bits
//! 15-0 for immediate forms; BRANCH is IMM16 scaled by 4 from PC;
//! CALL is a 26-bit field in bits 25-0 scaled by 4 from PC.
//! Register naming follows the binutils keyword table (r0..r31 with
//! gp/fp/sp/ra/ea/ba aliases for r26..r31). Unknown/reserved forms
//! become `.inst` words so the listing stays 4-byte aligned.
//!
//! Sources: GNU binutils `opcodes/lm32-opc.c` (CGEN opcode values and
//! operand templates; NetBSD binutils mirror of sourceware
//! binutils-gdb) and `cpu/lm32.cpu` (field positions, `(endian big)`,
//! register names, and the `b r29`/`b r30`/`b r31` ret/eret/bret
//! aliases and the `addi r0,r0,0` nop). There is no `subi` opcode
//! (only `sub` register form; subtraction by immediate is `addi`
//! with a negated value) and no zero-extend instruction (only
//! `sextb`/`sexth`), so neither is decoded.

use crate::model::{InstrKind, Instruction, fmt_imm};

// Register names in binutils' lm32.cpu keyword order.
const REGS: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "gp", "fp", "sp",
    "ra", "ea", "ba",
];

fn r(n: u32) -> &'static str {
    REGS[(n & 31) as usize]
}

fn csr(n: u32) -> String {
    let name = match n & 31 {
        0 => "IE",
        1 => "IM",
        2 => "IP",
        3 => "ICC",
        4 => "DCC",
        5 => "CC",
        6 => "CFG",
        7 => "EBA",
        8 => "DC",
        9 => "DEBA",
        10 => "CFG2",
        14 => "JTX",
        15 => "JRX",
        16 => "BP0",
        17 => "BP1",
        18 => "BP2",
        19 => "BP3",
        24 => "WP0",
        25 => "WP1",
        26 => "WP2",
        27 => "WP3",
        29 => "PSW",
        30 => "TLBVADDR",
        31 => "TLBPADDR",
        other => return format!("csr{other}"),
    };
    name.to_string()
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

pub fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 26;
    let r0 = (word >> 21) & 31;
    let r1 = (word >> 16) & 31;
    let r2 = (word >> 11) & 31;
    let resv = word & 0x7ff;
    let imm = (word & 0xffff) as i16 as i64;
    let uimm = (word & 0xffff) as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };

    // Exact alias words first: nop is addi r0, r0, 0; ret/eret/bret
    // are b r29/r30/r31 with all other fields zero (lm32.cpu).
    if word == 0x3400_0000 {
        return mk("nop", String::new(), InstrKind::Nop, None);
    }
    if word == 0xAC00_0002 {
        return mk("break", String::new(), InstrKind::Normal, None);
    }
    if word == 0xAC00_0007 {
        return mk("scall", String::new(), InstrKind::Normal, None);
    }
    if word == 0xC3A0_0000 {
        return mk("ret", String::new(), InstrKind::Ret, None);
    }
    if word == 0xC3C0_0000 {
        return mk("eret", String::new(), InstrKind::Ret, None);
    }
    if word == 0xC3E0_0000 {
        return mk("bret", String::new(), InstrKind::Ret, None);
    }

    match op {
        48 | 54 => {
            // b / call register: R1/R2/RESV fields are fixed zero.
            if r1 != 0 || r2 != 0 || resv != 0 {
                return None;
            }
            if op == 48 {
                mk("b", r(r0).to_string(), InstrKind::Jump, None)
            } else {
                mk("call", r(r0).to_string(), InstrKind::Call, None)
            }
        }
        56 | 62 => {
            // bi / calli: 26-bit PC-relative field in bits 25-0.
            let off = sx((word & 0x3ff_ffff) as u64, 26) << 2;
            let target = (addr as i64 + off) as u64;
            if op == 56 {
                mk("bi", format!("0x{target:X}"), InstrKind::Jump, Some(target))
            } else {
                mk(
                    "calli",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                )
            }
        }
        17 | 18 | 19 | 20 | 21 | 23 => {
            // be, bg, bge, bgeu, bgu, bne: target = PC + (sx16 << 2).
            let name = match op {
                17 => "be",
                18 => "bg",
                19 => "bge",
                20 => "bgeu",
                21 => "bgu",
                _ => "bne",
            };
            let target = (addr as i64 + (imm << 2)) as u64;
            mk(
                name,
                format!("{}, {}, 0x{target:X}", r(r0), r(r1)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        44 | 55 => {
            // sextb / sexth: dest R2, source R0; R1 and RESV fixed 0.
            if r1 != 0 || resv != 0 {
                return None;
            }
            let name = if op == 44 { "sextb" } else { "sexth" };
            mk(
                name,
                format!("{}, {}", r(r2), r(r0)),
                InstrKind::Normal,
                None,
            )
        }
        36 => {
            // rcsr r2, csr: CSR field in R0 position, R1/RESV zero.
            if r1 != 0 || resv != 0 {
                return None;
            }
            mk(
                "rcsr",
                format!("{}, {}", r(r2), csr(r0)),
                InstrKind::Normal,
                None,
            )
        }
        52 => {
            // wcsr csr, r1: low 16 bits fixed zero.
            if (word & 0xffff) != 0 {
                return None;
            }
            mk(
                "wcsr",
                format!("{}, {}", csr(r0), r(r1)),
                InstrKind::Normal,
                None,
            )
        }
        51 => {
            // user r2, r0, r1, user11 (bits 10-0).
            mk(
                "user",
                format!("{}, {}, {}, {}", r(r2), r(r0), r(r1), resv),
                InstrKind::Normal,
                None,
            )
        }
        45 | 40 | 57 | 58 | 59 | 60 | 61 | 63 | 35 | 49 | 34 | 33 | 46 | 47 | 37 | 32 | 50 | 38
        | 41 => {
            // Register-register forms: dest R2, sources R0 and R1.
            if resv != 0 {
                return None;
            }
            let name = match op {
                45 => "add",
                40 => "and",
                57 => "cmpe",
                58 => "cmpg",
                59 => "cmpge",
                60 => "cmpgeu",
                61 => "cmpgu",
                63 => "cmpne",
                35 => "divu",
                49 => "modu",
                34 => "mul",
                33 => "nor",
                46 => "or",
                47 => "sl",
                37 => "sr",
                32 => "sru",
                50 => "sub",
                38 => "xor",
                _ => "xnor",
            };
            mk(
                name,
                format!("{}, {}, {}", r(r2), r(r0), r(r1)),
                InstrKind::Normal,
                None,
            )
        }
        13 | 25 | 26 | 27 | 31 | 2 | 15 | 5 | 0 => {
            // Signed-immediate arithmetic/shift forms: dest R1, src R0.
            let name = match op {
                13 => "addi",
                25 => "cmpei",
                26 => "cmpgi",
                27 => "cmpgei",
                31 => "cmpnei",
                2 => "muli",
                15 => "sli",
                5 => "sri",
                _ => "srui",
            };
            mk(
                name,
                format!("{}, {}, {}", r(r1), r(r0), fmt_imm(imm)),
                InstrKind::Normal,
                None,
            )
        }
        8 | 28 | 29 | 1 | 6 | 9 => {
            // Unsigned-immediate logical/compare forms.
            let name = match op {
                8 => "andi",
                28 => "cmpgeui",
                29 => "cmpgui",
                1 => "nori",
                6 => "xori",
                _ => "xnori",
            };
            mk(
                name,
                format!("{}, {}, {}", r(r1), r(r0), fmt_imm(uimm)),
                InstrKind::Normal,
                None,
            )
        }
        24 | 14 | 30 => {
            // andhi / ori / orhi: 16-bit immediate operand.
            let name = match op {
                24 => "andhi",
                14 => "ori",
                _ => "orhi",
            };
            mk(
                name,
                format!("{}, {}, {}", r(r1), r(r0), fmt_imm(uimm)),
                InstrKind::Normal,
                None,
            )
        }
        4 | 16 | 7 | 11 | 10 => {
            // Loads: dest R1, address (R0+imm) -- binutils syntax.
            let name = match op {
                4 => "lb",
                16 => "lbu",
                7 => "lh",
                11 => "lhu",
                _ => "lw",
            };
            mk(
                name,
                format!("{}, ({}+{})", r(r1), r(r0), fmt_imm(imm)),
                InstrKind::Normal,
                None,
            )
        }
        12 | 3 | 22 => {
            // Stores: address (R0+imm), data R1 -- binutils syntax.
            let name = match op {
                12 => "sb",
                3 => "sh",
                _ => "sw",
            };
            mk(
                name,
                format!("({}+{}), {}", r(r0), fmt_imm(imm), r(r1)),
                InstrKind::Normal,
                None,
            )
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if le {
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
    out
}
