//! LoongArch64/LoongArch32 subset decoder: 32-bit fixed-length
//! instructions in either byte order. Anything outside the subset
//! becomes a `.inst` word so the listing stays 4-byte aligned.
//!
//! Encodings and register names were verified with the GNU
//! LoongArch64 assembler/disassembler (`loongarch64-linux-gnu-as` /
//! `-objdump`): assembler-produced words for the forms below, and raw
//! `-b binary` disassembly for the reserved slots that must stay
//! `.inst`. Register names are the GNU/LLVM ABI names ($zero, $ra,
//! $tp, $sp, $a0-$a7, $t0-$t8, $r21, $fp, $s0-$s8); $rN is the same
//! numbering spelled out.
//!
//! Points where the encoding is not the obvious slice:
//! - B/BL carry a rotated `offs26`: bits [15:0] sit in [25:10] and
//!   bits [25:16] in [9:0], sharing the conditional-branch offset
//!   field position. A straight bits[25:0] read targets the wrong
//!   address for every nonzero high half (see the `b` test).
//! - Conditional branches take their offset in bits [25:10]
//!   (signed 16, scaled by 4) and the second register in bits [4:0],
//!   the slot 3-register instructions use for `rd`.
//! - Immediate shifts are asymmetric: the `.w` forms carry a fixed
//!   opcode bit 15 and a 5-bit amount in [14:10], while the `.d`
//!   forms take a 6-bit amount in [15:10] (so a `.d` amount >= 32
//!   sets bit 15 as data, not opcode).
//! - There is no ERET in LoongArch; the exception return is ERTN,
//!   with the single fixed encoding 0x06483800. The CSR group
//!   (top bits 000001) is told apart by the bits [9:5] field:
//!   0 = csrrd, 1 = csrwr, anything else = csrxchg source register,
//!   and the CSR number in [25:10] must fit in 14 bits.
//! - `nop` is folded from the all-zero andi/ori encodings and from
//!   addi.w $r0, $r0, 0; `move` is folded from or rd, rj, $r0 (the
//!   canonical form) and from addi.w rd, rj, 0. `jirl $r0, $r1, 0`
//!   is folded to `ret`.
//!
//! LA32 and LA64 share this encoding space for the subset decoded
//! here, so `.d` forms are accepted in both listings (a superset,
//! like i386 riding the x86-64 decoder); the wrapper's is64 flag
//! only selects the registered name.

use crate::model::{InstrKind, Instruction, fmt_imm};

const REGS: [&str; 32] = [
    "$zero", "$ra", "$tp", "$sp", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$a6", "$a7", "$t0",
    "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$t8", "$r21", "$fp", "$s0", "$s1", "$s2",
    "$s3", "$s4", "$s5", "$s6", "$s7", "$s8",
];

fn r(n: u32) -> &'static str {
    REGS[(n & 31) as usize]
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// 3-register instructions, keyed by bits [31:15].
const R3: &[(u32, &str)] = &[
    (0x20, "add.w"),
    (0x21, "add.d"),
    (0x22, "sub.w"),
    (0x23, "sub.d"),
    (0x24, "slt"),
    (0x25, "sltu"),
    (0x26, "maskeqz"),
    (0x27, "masknez"),
    (0x28, "nor"),
    (0x29, "and"),
    (0x2a, "or"),
    (0x2b, "xor"),
    (0x2c, "orn"),
    (0x2d, "andn"),
    (0x2e, "sll.w"),
    (0x2f, "srl.w"),
    (0x30, "sra.w"),
    (0x31, "sll.d"),
    (0x32, "srl.d"),
    (0x33, "sra.d"),
    (0x34, "rotr.b"),
    (0x35, "rotr.h"),
    (0x36, "rotr.w"),
    (0x37, "rotr.d"),
    (0x38, "mul.w"),
    (0x39, "mulh.w"),
    (0x3a, "mulh.wu"),
    (0x3b, "mul.d"),
    (0x3c, "mulh.d"),
    (0x3d, "mulh.du"),
    (0x3e, "mulw.d.w"),
    (0x3f, "mulw.d.wu"),
    (0x40, "div.w"),
    (0x41, "mod.w"),
    (0x42, "div.wu"),
    (0x43, "mod.wu"),
    (0x44, "div.d"),
    (0x45, "mod.d"),
    (0x46, "div.du"),
    (0x47, "mod.du"),
];

const LDST: [&str; 11] = [
    "ld.b", "ld.h", "ld.w", "ld.d", "st.b", "st.h", "st.w", "st.d", "ld.bu", "ld.hu", "ld.wu",
];

const CONDBR: [&str; 6] = ["beq", "bne", "blt", "bge", "bltu", "bgeu"];

pub fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let rd = word & 31;
    let rj = (word >> 5) & 31;
    let rk = (word >> 10) & 31;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let reg3 = || format!("{}, {}, {}", r(rd), r(rj), r(rk));

    // Exact-word forms first: nop (andi/ori $zero, $zero, 0) and ertn.
    if word == 0x0340_0000 || word == 0x0380_0000 {
        return mk("nop", String::new(), InstrKind::Nop, None);
    }
    if word == 0x0648_3800 {
        return mk("ertn", String::new(), InstrKind::Ret, None);
    }

    match word >> 26 {
        // CSR group: csr number in [25:10] (14 bits), selector in [9:5].
        0x01 => {
            let csr = (word >> 10) & 0xffff;
            if csr > 0x3fff {
                return None;
            }
            if rj == 0 {
                mk(
                    "csrrd",
                    format!("{}, 0x{csr:X}", r(rd)),
                    InstrKind::Normal,
                    None,
                )
            } else if rj == 1 {
                mk(
                    "csrwr",
                    format!("{}, 0x{csr:X}", r(rd)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "csrxchg",
                    format!("{}, {}, 0x{csr:X}", r(rd), r(rj)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        // lu12i.w / lu32i.d / pcaddi / pcalau12i / pcaddu12i / pcaddu18i:
        // si20 in [24:5], selected by bits [31:25].
        0x05..=0x07 => {
            let name = match word >> 25 {
                0x0a => "lu12i.w",
                0x0b => "lu32i.d",
                0x0c => "pcaddi",
                0x0d => "pcalau12i",
                0x0e => "pcaddu12i",
                0x0f => "pcaddu18i",
                _ => return None,
            };
            let si20 = sx(((word >> 5) & 0xfffff) as u64, 20);
            mk(
                name,
                format!("{}, {}", r(rd), fmt_imm(si20)),
                InstrKind::Normal,
                None,
            )
        }
        // Loads/stores: sub-opcode in [25:22], si12 in [21:10].
        // 11 is preld and 12..=15 are the FP forms; both stay .inst.
        0x0a => {
            let sub = (word >> 22) & 15;
            let name = LDST.get(sub as usize)?;
            let si12 = sx(((word >> 10) & 0xfff) as u64, 12);
            mk(
                name,
                format!("{}, {}, {}", r(rd), r(rj), fmt_imm(si12)),
                InstrKind::Normal,
                None,
            )
        }
        // dbar/ibar: hint in [14:0].
        0x0e => {
            let name = match word >> 15 {
                0x70e4 => "dbar",
                0x70e5 => "ibar",
                _ => return None,
            };
            mk(
                name,
                format!("0x{:X}", word & 0x7fff),
                InstrKind::Normal,
                None,
            )
        }
        // jirl: si16 in [25:10] scaled by 4; rd is the link register.
        0x13 => {
            let off = sx(((word >> 10) & 0xffff) as u64, 16) * 4;
            if rd == 0 && rj == 1 && off == 0 {
                return mk("ret", String::new(), InstrKind::Ret, None);
            }
            let kind = if rd == 0 {
                InstrKind::Jump
            } else {
                InstrKind::Call
            };
            mk(
                "jirl",
                format!("{}, {}, {}", r(rd), r(rj), fmt_imm(off)),
                kind,
                None,
            )
        }
        // b/bl: rotated offs26 (see header), scaled by 4.
        0x14 | 0x15 => {
            let off26 = sx(
                (((word & 0x3ff) << 16) | ((word >> 10) & 0xffff)) as u64,
                26,
            );
            let target = addr.wrapping_add((off26 * 4) as u64);
            if word >> 26 == 0x15 {
                mk("bl", format!("0x{target:X}"), InstrKind::Call, Some(target))
            } else {
                mk("b", format!("0x{target:X}"), InstrKind::Jump, Some(target))
            }
        }
        // Conditional branches: offset in [25:10], registers in
        // [9:5] (rj) and [4:0].
        0x16..=0x1b => {
            let off = sx(((word >> 10) & 0xffff) as u64, 16) * 4;
            let target = addr.wrapping_add(off as u64);
            mk(
                CONDBR[((word >> 26) - 0x16) as usize],
                format!("{}, {}, 0x{target:X}", r(rj), r(rd)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        0x00 => {
            // Immediate shifts, keyed by bits [31:16]. The .w forms
            // require the fixed opcode bit 15 and take a 5-bit
            // amount; the .d forms take a 6-bit amount in [15:10].
            let shift = match word >> 16 {
                0x40 => Some(("slli.w", false)),
                0x41 => Some(("slli.d", true)),
                0x44 => Some(("srli.w", false)),
                0x45 => Some(("srli.d", true)),
                0x48 => Some(("srai.w", false)),
                0x49 => Some(("srai.d", true)),
                _ => None,
            };
            if let Some((name, is_d)) = shift {
                let shamt = if is_d {
                    (word >> 10) & 63
                } else {
                    if word >> 15 & 1 == 0 {
                        return None;
                    }
                    (word >> 10) & 31
                };
                return mk(
                    name,
                    format!("{}, {}, #{shamt}", r(rd), r(rj)),
                    InstrKind::Normal,
                    None,
                );
            }
            // syscall/break: sub-opcode in [31:15], code in [14:0].
            match word >> 15 {
                0x54 => {
                    return mk(
                        "break",
                        format!("0x{:X}", word & 0x7fff),
                        InstrKind::Normal,
                        None,
                    );
                }
                0x56 => {
                    return mk(
                        "syscall",
                        format!("0x{:X}", word & 0x7fff),
                        InstrKind::Normal,
                        None,
                    );
                }
                _ => {}
            }
            // Immediate ALU group, keyed by bits [31:22]. andi/ori/
            // xori take a zero-extended 12-bit immediate; the rest
            // take si12 sign-extended.
            let si12 = sx(((word >> 10) & 0xfff) as u64, 12);
            let u12 = ((word >> 10) & 0xfff) as i64;
            match word >> 22 {
                8 => {
                    return mk(
                        "slti",
                        format!("{}, {}, {}", r(rd), r(rj), fmt_imm(si12)),
                        InstrKind::Normal,
                        None,
                    );
                }
                9 => {
                    return mk(
                        "sltui",
                        format!("{}, {}, {}", r(rd), r(rj), fmt_imm(si12)),
                        InstrKind::Normal,
                        None,
                    );
                }
                10 | 11 => {
                    let name = if word >> 22 == 10 { "addi.w" } else { "addi.d" };
                    if si12 == 0 && name == "addi.w" {
                        if rd == 0 && rj == 0 {
                            return mk("nop", String::new(), InstrKind::Nop, None);
                        }
                        return mk(
                            "move",
                            format!("{}, {}", r(rd), r(rj)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    return mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(rj), fmt_imm(si12)),
                        InstrKind::Normal,
                        None,
                    );
                }
                12 => {
                    return mk(
                        "lu52i.d",
                        format!("{}, {}, {}", r(rd), r(rj), fmt_imm(si12)),
                        InstrKind::Normal,
                        None,
                    );
                }
                13 | 14 | 15 => {
                    let name = match word >> 22 {
                        13 => "andi",
                        14 => "ori",
                        _ => "xori",
                    };
                    return mk(
                        name,
                        format!("{}, {}, {}", r(rd), r(rj), fmt_imm(u12)),
                        InstrKind::Normal,
                        None,
                    );
                }
                _ => {}
            }
            // 3-register group, keyed by bits [31:15].
            let sub = word >> 15;
            let name = R3.iter().find(|(s, _)| *s == sub).map(|(_, n)| *n)?;
            if name == "or" && rk == 0 {
                return mk(
                    "move",
                    format!("{}, {}", r(rd), r(rj)),
                    InstrKind::Normal,
                    None,
                );
            }
            mk(name, reg3(), InstrKind::Normal, None)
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
        let addr = base.wrapping_add(off as u64);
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
