//! Subset OpenRISC 1000 (or1k) decoder: fixed 32-bit instructions,
//! big-endian canonical (the `le` flag byte-swaps each word). Encodings
//! are transcribed from binutils: `cpu/or1korbis.cpu` (the `insn-opcode`
//! enum and field definitions) and the generated `opcodes/or1k-opc.c`
//! instruction table, cross-checked against binutils' own assembler
//! vectors in `gas/testsuite/gas/or1k/allinsn.{s,d}`. One deliberate
//! deviation: `l.swa` uses the split immediate of the architecture
//! manual (bits 25-21 = imm[15:11], bits 10-0 = imm[10:0], like the
//! other stores); or1korbis.cpu's format field says plain `simm16`
//! while its own semantics use `simm16-split`, and the manual's
//! encoding diagram (opcode 0x33, I/A/B/I fields) sides with split.
//!
//! Formats: A-type reg/reg/reg (bits 25-21 = rD, 20-16 = rA, 15-11 =
//! rB) under opcode 0x38 with the ALU sub-opcode in bits 3-0 (fields
//! bits 10-4 distinguish mul/div/shift/extend forms); I-type
//! reg/reg/imm16; loads `rD, imm16(rA)`; stores `imm16(rA), rB` with
//! the split immediate; branches/jumps with a 26-bit displacement.
//! The compare group (`l.sf*`, opcodes 0x39/0x2f) sets the SR.F flag
//! bit that `l.bf`/`l.bnf` test; it has no register destination.
//!
//! Branches: the target is the address of the branch instruction plus
//! the sign-extended displacement shifted left by 2 (verified against
//! allinsn.d: `l.j -4` at 0x8 assembles to 0x03ffffff and disassembles
//! back to target 4). There is no delay-slot bit in the encoding:
//! every control-transfer instruction has an architected delay slot
//! on the delay-slot variant (or1k32bf; absent on or1knd, reported by
//! CPUCFGR.ND). This is a listing-only decoder, so the delay-slot
//! instruction is simply listed next, as written.
//!
//! Not decoded (fall back to `.inst` words): the floating-point group
//! (opcode 0x32), `l.ld`/`l.sd` (0x20/0x34, no 32-bit insn in
//! binutils), the reserved VECTOR group (0x0a) and other unallocated
//! major opcodes.

use crate::model::{InstrKind, Instruction};

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// Split signed immediate of stores/`l.mtspr`: imm[15:11] in bits
/// 25-21, imm[10:0] in bits 10-0 (the `f-simm16-split` multi-field).
fn split_simm(word: u32) -> i64 {
    sx(((((word >> 21) & 31) << 11) | (word & 0x7ff)) as u64, 16)
}

fn split_uimm(word: u32) -> u32 {
    (((word >> 21) & 31) << 11) | (word & 0x7ff)
}

/// `l.sf*` names by the bits 25-21 sub-opcode (`insn-opcode-setflag`).
fn sf_name(sub: u32) -> Option<&'static str> {
    Some(match sub {
        0x00 => "l.sfeq",
        0x01 => "l.sfne",
        0x02 => "l.sfgtu",
        0x03 => "l.sfgeu",
        0x04 => "l.sfltu",
        0x05 => "l.sfleu",
        0x0a => "l.sfgts",
        0x0b => "l.sfges",
        0x0c => "l.sflts",
        0x0d => "l.sfles",
        _ => return None,
    })
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 26;
    let rd = (word >> 21) & 31;
    let ra = (word >> 16) & 31;
    let rb = (word >> 11) & 31;
    let imm16 = word & 0xffff;
    let simm = imm16 as i16 as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match op {
        // PC-relative jumps/branches: target = addr + (disp26 << 2).
        0x00 | 0x01 | 0x03 | 0x04 => {
            let target = (addr as i64 + (sx((word & 0x3ff_ffff) as u64, 26) << 2)) as u64;
            let (name, kind) = match op {
                0x00 => ("l.j", InstrKind::Jump),
                0x01 => ("l.jal", InstrKind::Call),
                0x03 => ("l.bnf", InstrKind::CondJump),
                _ => ("l.bf", InstrKind::CondJump),
            };
            mk(name, format!("0x{target:X}"), kind, Some(target))
        }
        0x02 => {
            // l.adrp rD, page: disp21 is the signed page delta from
            // the page containing this instruction (f-disp21).
            let page = ((addr as i64 >> 13) + sx((word & 0x1f_ffff) as u64, 21)) << 13;
            mk(
                "l.adrp",
                format!("{}, 0x{page:X}", r(rd)),
                InstrKind::Normal,
                None,
            )
        }
        0x05 => {
            // l.nop: bits 25-24 = 01, bits 23-16 reserved zero.
            if (word >> 24) & 3 != 1 || (word >> 16) & 0xff != 0 {
                return None;
            }
            let ops = if imm16 == 0 {
                String::new()
            } else {
                format!("0x{imm16:X}")
            };
            mk("l.nop", ops, InstrKind::Nop, None)
        }
        0x06 => {
            // l.movhi (bit 16 = 0) / l.macrc (bit 16 = 1, low 16 zero);
            // bits 20-17 are reserved zero in both.
            if (word >> 17) & 0xf != 0 {
                return None;
            }
            if (word >> 16) & 1 == 0 {
                mk(
                    "l.movhi",
                    format!("{}, 0x{imm16:X}", r(rd)),
                    InstrKind::Normal,
                    None,
                )
            } else if imm16 == 0 {
                mk("l.macrc", r(rd), InstrKind::Normal, None)
            } else {
                None
            }
        }
        0x08 => {
            // l.sys / l.trap (sub-opcode bits 25-21, imm16 operand,
            // bits 20-16 zero) and the exact-word syncs.
            match (word >> 21) & 31 {
                0x00 if (word >> 16) & 31 == 0 => {
                    mk("l.sys", format!("0x{imm16:X}"), InstrKind::Normal, None)
                }
                0x08 if (word >> 16) & 31 == 0 => {
                    mk("l.trap", format!("0x{imm16:X}"), InstrKind::Normal, None)
                }
                0x10 if word == 0x2200_0000 => {
                    mk("l.msync", String::new(), InstrKind::Normal, None)
                }
                0x14 if word == 0x2280_0000 => {
                    mk("l.psync", String::new(), InstrKind::Normal, None)
                }
                0x18 if word == 0x2300_0000 => {
                    mk("l.csync", String::new(), InstrKind::Normal, None)
                }
                _ => None,
            }
        }
        0x09 if word == 0x2400_0000 => mk("l.rfe", String::new(), InstrKind::Normal, None),
        0x11 | 0x12 => {
            // l.jr / l.jalr rB: only the rB field (bits 15-11) is set.
            if word & 0x03ff_07ff != 0 {
                return None;
            }
            if op == 0x11 {
                mk("l.jr", r(rb), InstrKind::Jump, None)
            } else {
                mk("l.jalr", r(rb), InstrKind::Call, None)
            }
        }
        0x13 => {
            // l.maci rA, simm16: bits 25-21 reserved zero.
            if rd != 0 {
                return None;
            }
            mk(
                "l.maci",
                format!("{}, {}", r(ra), crate::model::fmt_imm(simm)),
                InstrKind::Normal,
                None,
            )
        }
        0x1b | 0x21..=0x26 => {
            let name = match op {
                0x1b => "l.lwa",
                0x21 => "l.lwz",
                0x22 => "l.lws",
                0x23 => "l.lbz",
                0x24 => "l.lbs",
                0x25 => "l.lhz",
                _ => "l.lhs",
            };
            mk(
                name,
                format!("{}, {}({})", r(rd), crate::model::fmt_imm(simm), r(ra)),
                InstrKind::Normal,
                None,
            )
        }
        0x1c..=0x1f | 0x3c..=0x3f => {
            // l.cust1-8: exact major-opcode words, no operands.
            if word & 0x03ff_ffff != 0 {
                return None;
            }
            let name = match op {
                0x1c => "l.cust1",
                0x1d => "l.cust2",
                0x1e => "l.cust3",
                0x1f => "l.cust4",
                0x3c => "l.cust5",
                0x3d => "l.cust6",
                0x3e => "l.cust7",
                _ => "l.cust8",
            };
            mk(name, String::new(), InstrKind::Normal, None)
        }
        0x27..=0x2c => {
            // I-type ALU immediate. l.andi/l.ori take a zero-extended
            // imm16; l.addi/l.addic/l.xori/l.muli sign-extend (binutils
            // prints l.xori's immediate signed, see allinsn.d).
            let (name, v) = match op {
                0x27 => ("l.addi", simm),
                0x28 => ("l.addic", simm),
                0x29 => ("l.andi", imm16 as i64),
                0x2a => ("l.ori", imm16 as i64),
                0x2b => ("l.xori", simm),
                _ => ("l.muli", simm),
            };
            mk(
                name,
                format!("{}, {}, {}", r(rd), r(ra), crate::model::fmt_imm(v)),
                InstrKind::Normal,
                None,
            )
        }
        0x2d => mk(
            "l.mfspr",
            format!("{}, {}, 0x{imm16:X}", r(rd), r(ra)),
            InstrKind::Normal,
            None,
        ),
        0x2e => {
            // Shift/rotate immediate: bits 15-8 zero, sub-op bits 7-6,
            // uimm6 bits 5-0.
            if (word >> 8) & 0xff != 0 {
                return None;
            }
            let name = match (word >> 6) & 3 {
                0 => "l.slli",
                1 => "l.srli",
                2 => "l.srai",
                _ => "l.rori",
            };
            mk(
                name,
                format!("{}, {}, #{}", r(rd), r(ra), word & 63),
                InstrKind::Normal,
                None,
            )
        }
        0x2f => {
            // l.sf*i: sets SR.F from rA vs the sign-extended imm16
            // (also for the unsigned forms, per or1korbis.cpu).
            let name = match sf_name(rd) {
                Some(n) => [n, "i"].concat(),
                None => return None,
            };
            mk(
                &name,
                format!("{}, {}", r(ra), crate::model::fmt_imm(simm)),
                InstrKind::Normal,
                None,
            )
        }
        0x30 => mk(
            "l.mtspr",
            format!("{}, {}, 0x{:X}", r(ra), r(rb), split_uimm(word)),
            InstrKind::Normal,
            None,
        ),
        0x31 => {
            // l.mac/l.msb/l.macu/l.msbu: bits 25-21 and 10-4 are zero,
            // sub-opcode in bits 3-0; operands rA, rB.
            if rd != 0 || (word >> 4) & 0x7f != 0 {
                return None;
            }
            let name = match word & 0xf {
                1 => "l.mac",
                2 => "l.msb",
                3 => "l.macu",
                4 => "l.msbu",
                _ => return None,
            };
            mk(
                name,
                format!("{}, {}", r(ra), r(rb)),
                InstrKind::Normal,
                None,
            )
        }
        0x33 => mk(
            "l.swa",
            format!(
                "{}({}), {}",
                crate::model::fmt_imm(split_simm(word)),
                r(ra),
                r(rb)
            ),
            InstrKind::Normal,
            None,
        ),
        0x35..=0x37 => {
            let name = match op {
                0x35 => "l.sw",
                0x36 => "l.sb",
                _ => "l.sh",
            };
            mk(
                name,
                format!(
                    "{}({}), {}",
                    crate::model::fmt_imm(split_simm(word)),
                    r(ra),
                    r(rb)
                ),
                InstrKind::Normal,
                None,
            )
        }
        0x38 => {
            // ALU register group. Sub-opcode in bits 3-0; bits 10-4
            // carry the extension distinguishing the mul/div family
            // (0x30), l.fl1 (0x10) and the plain ops (0).
            let low4 = word & 0xf;
            let mid = (word >> 4) & 0x7f;
            let bits15_10_zero = (word >> 10) & 0x3f == 0;
            // f-resv-5-2 is msb 5, size 2: bits 5-4 only.
            let bits5_4_zero = (word >> 4) & 3 == 0;
            match low4 {
                0x08 if (word >> 8) & 7 == 0 && bits5_4_zero => {
                    let name = match (word >> 6) & 3 {
                        0 => "l.sll",
                        1 => "l.srl",
                        2 => "l.sra",
                        _ => "l.ror",
                    };
                    mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(ra), r(rb)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x0c if bits15_10_zero && bits5_4_zero => {
                    let name = match (word >> 6) & 0xf {
                        0 => "l.exths",
                        1 => "l.extbs",
                        2 => "l.exthz",
                        3 => "l.extbz",
                        _ => return None,
                    };
                    mk(
                        name,
                        format!("{}, {}", r(rd), r(ra)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x0d => {
                    if mid == 0x30 && rd == 0 {
                        mk(
                            "l.muldu",
                            format!("{}, {}", r(ra), r(rb)),
                            InstrKind::Normal,
                            None,
                        )
                    } else if bits15_10_zero && bits5_4_zero {
                        let name = match (word >> 6) & 0xf {
                            0 => "l.extws",
                            1 => "l.extwz",
                            _ => return None,
                        };
                        mk(
                            name,
                            format!("{}, {}", r(rd), r(ra)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        None
                    }
                }
                0x0e if mid == 0 => mk(
                    "l.cmov",
                    format!("{}, {}, {}", r(rd), r(ra), r(rb)),
                    InstrKind::Normal,
                    None,
                ),
                0x0f => {
                    let name = if mid == 0 {
                        "l.ff1"
                    } else if mid == 0x10 {
                        "l.fl1"
                    } else {
                        return None;
                    };
                    mk(
                        name,
                        format!("{}, {}", r(rd), r(ra)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x00..=0x05 if mid == 0 => {
                    let name = ["l.add", "l.addc", "l.sub", "l.and", "l.or", "l.xor"]
                        [(low4 & 0xf) as usize];
                    mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(ra), r(rb)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x06 | 0x09 | 0x0a | 0x0b if mid == 0x30 => {
                    let name = match low4 {
                        0x06 => "l.mul",
                        0x09 => "l.div",
                        0x0a => "l.divu",
                        _ => "l.mulu",
                    };
                    mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(ra), r(rb)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x07 if mid == 0x30 && rd == 0 => mk(
                    "l.muld",
                    format!("{}, {}", r(ra), r(rb)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        0x39 => {
            // l.sf*: rA vs rB, bits 10-0 zero; result in SR.F.
            if word & 0x7ff != 0 {
                return None;
            }
            let name = match sf_name(rd) {
                Some(n) => n,
                None => return None,
            };
            mk(
                name,
                format!("{}, {}", r(ra), r(rb)),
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
