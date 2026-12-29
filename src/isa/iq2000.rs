//! Subset Vitesse IQ2000 decoder (binutils `cpu/iq2000.cpu` fields +
//! `iq2000_cgen_insn_table` values/masks in `opcodes/iq2000-opc.c`).
//!
//! Fixed 32-bit instructions with classic MIPS field positions
//! (opcode bits31-26, rs 25-21, rt 20-16, rd 15-11, shamt 10-6,
//! funct 5-0; imm16 bits15-0; jump index bits25-0). Registers print
//! as `r0`..`r31` (the binutils disassembly form). The iq2000.cpu
//! machines are big-endian; `le` selects a little-endian stream.
//!
//! Branch target: `addr+4+sext(imm16)*4` (f-offset handlers in
//! iq2000.cpu; beq at 0x8c with imm 0xffdc targets 0). Jump target:
//! `(addr+4 & 0xF0000000) | (index<<2)` (f-jtarg), as in classic MIPS.
//!
//! Coverage: SPECIAL functs (sll/srl/sra imm shifts with mask
//! FFE0003F so rs must be 0, sllv/srlv/srav, slmv/srmv, jr/jalr/jcr,
//! syscall/sleep by funct with code field, exact-word break/yield,
//! the ALU functs incl. Vitesse `ado16`, `mrgb`, `cnt1s`), REGIMM
//! rt=0..3,16,17 branches (bltz/bgez/bltzl/bgezl/bltzal/bgezal),
//! j/jal, beq/bne/beql/bnel, blez/bgtz (+likely, op 6/7 with rt=0),
//! addi/addiu/slti/sltiu/andi/ori/xori, lui (rs must be 0),
//! Vitesse `andoi` (op44), `orui` (op47), `andoui` (op63, hi16),
//! `bmb0..3`/`bmb` and bit-test branches `bbi`/`bbin`/`bbv`/`bbvn`
//! (+likely forms at op60-62), loads/stores incl. `ldw`/`sdw`,
//! COP0 mfc0/mtc0/cfc0/ctc0 (op16 only) and rfe. The two-register alias forms
//! (`${rd-rs}` etc.) are not printed; the 3-operand form is used.
//!
//! Not covered: COP1-3 moves beyond the generic mfc/mtc/cfc/ctc
//! patterns, the large COP2 CAM/content-addressable-memory block
//! (op19, `cam*`/`cm*`/`wb`/...), `ram`, REGIMM rt>=4 aliases
//! (blez/bgtz/bri/brv/bctx second definitions for other machines),
//! and the iq10 (q10) machine variants whose encodings alias the
//! ones above (e.g. `orui` at op15). Those sweep as `.inst` words.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

fn sext16(v: u32) -> i64 {
    i64::from(v as u16 as i16)
}

pub fn decode_word(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let op = word >> 26;
    let rs = (word >> 21) & 31;
    let rt = (word >> 16) & 31;
    let rd = (word >> 11) & 31;
    let sa = (word >> 6) & 31;
    let funct = word & 0x3F;
    let imm16 = word & 0xFFFF;
    let simm = sext16(imm16);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let branch = |off: i64| (addr as i64 + 4 + off * 4) as u64;
    match op {
        0 => {
            // Exact-word forms first (ifmt_break masks are FFFFFFFF).
            if word == 0x0000_000D {
                return mk("break", String::new(), InstrKind::Normal, None);
            }
            if word == 0x0000_000E {
                return mk("yield", String::new(), InstrKind::Normal, None);
            }
            if word == 0 {
                return mk("nop", String::new(), InstrKind::Nop, None);
            }
            match funct {
                0x00 | 0x02 | 0x03 => {
                    // imm shifts: rs field must be 0 (mask FFE0003F)
                    if rs != 0 {
                        return None;
                    }
                    let name = match funct {
                        0x00 => "sll",
                        0x02 => "srl",
                        _ => "sra",
                    };
                    mk(
                        name,
                        format!("{}, {}, {sa}", r(rd), r(rt)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x01 | 0x05 => {
                    // slmv/srmv: rd, rt, rs, shamt (mask FC00003F)
                    let name = if funct == 0x01 { "slmv" } else { "srmv" };
                    mk(
                        name,
                        format!("{}, {}, {}, {sa}", r(rd), r(rt), r(rs)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x04 | 0x06 | 0x07 => {
                    let name = match funct {
                        0x04 => "sllv",
                        0x06 => "srlv",
                        _ => "srav",
                    };
                    mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(rt), r(rs)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x08 => {
                    if rt != 0 || rd != 0 || sa != 0 {
                        return None;
                    }
                    mk("jr", r(rs).to_string(), InstrKind::Jump, None)
                }
                0x09 => {
                    if sa != 0 || rt != 0 {
                        return None;
                    }
                    mk(
                        "jalr",
                        format!("{}, {}", r(rd), r(rs)),
                        InstrKind::Call,
                        None,
                    )
                }
                0x0A => {
                    if rt != 0 || rd != 0 || sa != 0 {
                        return None;
                    }
                    mk("jcr", r(rs).to_string(), InstrKind::Jump, None)
                }
                0x0C => mk(
                    "syscall",
                    format!("0x{:X}", (word >> 6) & 0xFFFFF),
                    InstrKind::Normal,
                    None,
                ),
                0x0E => {
                    // sleep by funct (mask FC00003F); exact word is
                    // yield, handled above.
                    mk(
                        "sleep",
                        format!("0x{:X}", (word >> 6) & 0xFFFFF),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x2D => {
                    // mrgb: bit10 must be 0 (mask FC00043F), mask bits9-6
                    if sa & 0x10 != 0 {
                        return None;
                    }
                    mk(
                        "mrgb",
                        format!("{}, {}, {}, 0x{:X}", r(rd), r(rs), r(rt), (word >> 6) & 0xF),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x2E => mk(
                    "cnt1s",
                    format!("{}, {}", r(rd), r(rs)),
                    InstrKind::Normal,
                    None,
                ),
                0x20 | 0x21 | 0x22 | 0x23 | 0x24 | 0x25 | 0x26 | 0x27 | 0x29 | 0x2A | 0x2B => {
                    let name = match funct {
                        0x20 => "add",
                        0x21 => "addu",
                        0x22 => "sub",
                        0x23 => "subu",
                        0x24 => "and",
                        0x25 => "or",
                        0x26 => "xor",
                        0x27 => "nor",
                        0x29 => "ado16",
                        0x2A => "slt",
                        _ => "sltu",
                    };
                    mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(rs), r(rt)),
                        InstrKind::Normal,
                        None,
                    )
                }
                _ => None,
            }
        }
        1 => {
            // REGIMM branches: rt field selects, rs is the reg compared.
            let (name, kind) = match rt {
                0 => ("bltz", InstrKind::CondJump),
                1 => ("bgez", InstrKind::CondJump),
                2 => ("bltzl", InstrKind::CondJump),
                3 => ("bgezl", InstrKind::CondJump),
                16 => ("bltzal", InstrKind::Call),
                17 => ("bgezal", InstrKind::Call),
                _ => return None,
            };
            let t = branch(simm);
            mk(name, format!("{}, 0x{t:X}", r(rs)), kind, Some(t))
        }
        2 | 3 => {
            let target = ((addr + 4) & 0xF000_0000) | ((word & 0x03FF_FFFF) as u64) << 2;
            if op == 3 {
                mk(
                    "jal",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                )
            } else {
                mk("j", format!("0x{target:X}"), InstrKind::Jump, Some(target))
            }
        }
        4 | 5 | 20 | 21 => {
            let name = match op {
                4 => "beq",
                5 => "bne",
                20 => "beql",
                _ => "bnel",
            };
            let t = branch(simm);
            mk(
                name,
                format!("{}, {}, 0x{t:X}", r(rs), r(rt)),
                InstrKind::CondJump,
                Some(t),
            )
        }
        6 | 7 | 22 | 23 => {
            // blez/bgtz (+likely): rt field must be 0 (mask FC1F0000)
            if rt != 0 {
                return None;
            }
            let name = match op {
                6 => "blez",
                7 => "bgtz",
                22 => "blezl",
                _ => "bgtzl",
            };
            let t = branch(simm);
            mk(
                name,
                format!("{}, 0x{t:X}", r(rs)),
                InstrKind::CondJump,
                Some(t),
            )
        }
        8..=14 => {
            let (name, signed) = match op {
                8 => ("addi", true),
                9 => ("addiu", true),
                10 => ("slti", true),
                11 => ("sltiu", true),
                12 => ("andi", false),
                13 => ("ori", false),
                _ => ("xori", false),
            };
            let v = if signed { simm } else { i64::from(imm16) };
            mk(
                name,
                format!("{}, {}, {}", r(rt), r(rs), fmt_imm(v)),
                InstrKind::Normal,
                None,
            )
        }
        15 => {
            if rs != 0 {
                return None;
            }
            mk(
                "lui",
                format!("{}, {}", r(rt), fmt_imm(i64::from(imm16))),
                InstrKind::Normal,
                None,
            )
        }
        24..=27 | 45 => {
            // bmb0..3 (op24-27), bmb (op45, val B4000000)
            let name = match op {
                24 => "bmb0",
                25 => "bmb1",
                26 => "bmb2",
                27 => "bmb3",
                _ => "bmb",
            };
            let t = branch(simm);
            mk(
                name,
                format!("{}, {}, 0x{t:X}", r(rs), r(rt)),
                InstrKind::CondJump,
                Some(t),
            )
        }
        28 | 30 | 60 | 62 => {
            // bbi/bbv + likely: bbi prints rs(bitnum) with bitnum = rt field
            let t = branch(simm);
            let (name, bit_test) = match op {
                28 => ("bbi", true),
                30 => ("bbv", false),
                60 => ("bbil", true),
                _ => ("bbvl", false),
            };
            if bit_test {
                mk(
                    name,
                    format!("{}({}), 0x{t:X}", r(rs), rt),
                    InstrKind::CondJump,
                    Some(t),
                )
            } else {
                mk(
                    name,
                    format!("{}, {}, 0x{t:X}", r(rs), r(rt)),
                    InstrKind::CondJump,
                    Some(t),
                )
            }
        }
        29 | 31 | 61 | 63 => {
            // bbin/bbvn + likely; op63 is andoui (FC..) in the
            // allinsn vector set, bbvnl is the later-machine alias.
            // Prefer andoui for op63 (first table occurrence).
            if op == 63 {
                return mk(
                    "andoui",
                    format!("{}, {}, 0x{imm16:04X}", r(rt), r(rs)),
                    InstrKind::Normal,
                    None,
                );
            }
            let t = branch(simm);
            let (name, bit_test) = match op {
                29 => ("bbin", true),
                31 => ("bbvn", false),
                _ => ("bbinl", true),
            };
            if bit_test {
                mk(
                    name,
                    format!("{}({}), 0x{t:X}", r(rs), rt),
                    InstrKind::CondJump,
                    Some(t),
                )
            } else {
                mk(
                    name,
                    format!("{}, {}, 0x{t:X}", r(rs), r(rt)),
                    InstrKind::CondJump,
                    Some(t),
                )
            }
        }
        44 => mk(
            "andoi",
            format!("{}, {}, {}", r(rt), r(rs), fmt_imm(i64::from(imm16))),
            InstrKind::Normal,
            None,
        ),
        47 => mk(
            "orui",
            format!("{}, {}, 0x{imm16:04X}", r(rt), r(rs)),
            InstrKind::Normal,
            None,
        ),
        32..=37 | 40 | 41 | 43 | 48 | 56 => {
            let name = match op {
                32 => "lb",
                33 => "lh",
                35 => "lw",
                36 => "lbu",
                37 => "lhu",
                40 => "sb",
                41 => "sh",
                43 => "sw",
                48 => "ldw",
                _ => "sdw",
            };
            mk(
                name,
                format!("{}, {}({})", r(rt), fmt_imm(simm), r(rs)),
                InstrKind::Normal,
                None,
            )
        }
        16 => {
            // COP0 moves only (cfxx val patterns, mask FFE007FF:
            // bits10-6 must be 0). COP1-3 alias these patterns with
            // other meanings in the CAM block, so they are not
            // decoded here (see header).
            if word == 0x4200_0010 {
                return mk("rfe", String::new(), InstrKind::Ret, None);
            }
            if funct != 0 || sa != 0 {
                return None;
            }
            let name = match rs {
                0 => "mfc0",
                2 => "cfc0",
                4 => "mtc0",
                6 => "ctc0",
                _ => return None,
            };
            mk(
                name,
                format!("{}, {}", r(rt), r(rd)),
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
        match decode_word(word, addr, chunk) {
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
