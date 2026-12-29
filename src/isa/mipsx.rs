//! Subset decoder for the Stanford MIPS-X architecture (Paul Chow,
//! *MIPS-X Instruction Set and Programmer's Manual*, Stanford CSL
//! Technical Report 86-289, May 1986, rev. May 1988;
//! <https://www.eecg.toronto.edu/~pc/research/publications/mipsx.isetman.pdf>,
//! read via `pdftotext -layout`; esp. §4 and Appendix II §11.3 opcode map).
//! Cross-checked against the SLEIGH spec in Retout's openmipsx/ghidra-mipsx
//! (2026) `data/languages/mipsx.slaspec` and `docs/processor-es3890.md`
//! §§2-6, which number bits from the LSB and verify the branch-target and
//! `movfrs` destination-field rules below against Sipura/ESS firmware.
//!
//! MIPS-X is *not* the commercial MIPS I/II/III encoding: there is no
//! `lw`/`addiu` word format here. Every instruction is a fixed 32-bit word:
//! TY bits 31-30 (00 branch, 01 compute, 10 memory, 11 compute-immediate),
//! OP/COND bits 29-27, Src1 bits 26-22, Src2 bits 21-17 (the destination
//! field for loads, `addi`, `jspci` and `movfrs`), Dest bits 16-12, Comp
//! Func bits 11-0; memory offsets and immediates are 17-bit signed
//! (bits 16-0), branch displacements 16-bit signed words (bits 15-0),
//! SQ is bit 16. r0 reads as constant zero. Code addresses are word
//! addresses: a byte target is the word target times 4.
//!
//! Delay slots are listing-only in this sweep: branches and `jspci` have
//! *two* delay slots (manual §§3.4, 4.3, 4.5.4), unlike classic MIPS, and
//! the words in them are decoded as ordinary instructions. `jpc`/`jpcrs`
//! (§§4.5.2-3) return through the PC chain and are treated as jumps.
//!
//! Not in CSL-86-289, hence `.inst` rather than guessed: commercial-MIPS
//! mnemonics such as SEQ/SNE, TGE/TLT/TEQ traps with a code field,
//! BGEZAL/BLTZAL, MOVF/MOVT conditional moves and CACHE have no MIPS-X
//! encoding in the Appendix II map. The closest MIPS-X forms are the
//! unconditional vectored `trap` (§4.5.7) and the coprocessor moves
//! `movfrc`/`movtoc`/`aluc` (§§4.2.7-9), implemented below. The ESS ES3890
//! implementation documented by ghidra-mipsx repurposes the TY=10 opcodes
//! 001/011/100/101/110/111 as byte/halfword loads and stores and adds an
//! `andi` (TY=11, OP=001) and a variable `shlv`; those are not in the
//! Stanford manual, so the manual meanings are decoded here and the ESS
//! forms fall into `.inst` (the ES3890 `hsc` word 0xCFC00000 is manual
//! §4.5.8 and is decoded). Floating-point operations proper (manual
//! Appendix III) ride on `aluc` whose COP#/Func/CS subfields are not
//! legibly recoverable from the manual text, so `aluc` lists its raw
//! 17-bit coprocessor field instead of inventing a split.

use crate::model::{InstrKind, Instruction};

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

/// Shift amount for `sh`/`asr` (manual §§4.4.13, 4.4.16, App. II §11.2):
/// Func bits 6-4 are `bbb`, bits 3-0 a one-hot `dddd` (0001/0010/0100/1000
/// = 0/1/2/3); e = bbb*4 + index, and the assembler shift is n = 32 - e.
fn shift_amount(func: u32) -> Option<u32> {
    let idx = match func & 0xF {
        1 => 0,
        2 => 1,
        4 => 2,
        8 => 3,
        _ => return None,
    };
    let e = ((func >> 4) & 7) * 4 + idx;
    Some(32 - e)
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let ty = word >> 30;
    let op = (word >> 27) & 7;
    let src1 = (word >> 22) & 31;
    let src2 = (word >> 17) & 31;
    let dest = (word >> 12) & 31;
    let func = word & 0xFFF;
    let imm17 = (word & 0x1FFFF) as i32;
    let imm17 = ((imm17 << 15) >> 15) as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match ty {
        // Branches (manual §4.3, App. II §11.1/§11.3): COND bits 29-27,
        // SQ bit 16 (1 = squash the two delay slots if not taken, the
        // `sq` assembler suffix), Disp bits 15-0 in words. Target word
        // address = branch word + 2 + Disp (PCcurrent, the instruction
        // fetched in the branch's ALU cycle; ghidra-mipsx doc §4).
        0 => {
            let name = match op {
                1 => "beq",
                5 => "bne",
                2 => "bhs",
                6 => "blo",
                3 => "blt",
                7 => "bge",
                _ => return None,
            };
            let disp = (word & 0xFFFF) as i16 as i64;
            let target = (addr as i64 + 8 + disp * 4) as u64;
            let name = if (word >> 16) & 1 == 1 {
                format!("{name}sq")
            } else {
                name.to_string()
            };
            // beq r0,r0 is the unconditional branch (`bra`, manual Table 4-1).
            let kind = if op == 1 && src1 == 0 && src2 == 0 {
                InstrKind::Jump
            } else {
                InstrKind::CondJump
            };
            mk(
                &name,
                format!("{}, {}, 0x{target:X}", r(src1), r(src2)),
                kind,
                Some(target),
            )
        }
        // Compute (manual §4.4, App. II §11.2/§11.3): three-register form
        // Src1, Src2, Dest with a 12-bit Comp Func. `bit` (§4.4.8) is the
        // bit-clear Dest = Src2 & ~Src1, listed as `bic` (SLEIGH name);
        // the opcode map's "Src2=0" comment there is wrong per §4.4.8.
        1 => match op {
            4 => match func {
                0x019 if src1 == 0 && src2 == 0 && dest == 0 => {
                    mk("nop", String::new(), InstrKind::Nop, None)
                }
                0x019 if src2 == 0 => mk(
                    "mov",
                    format!("{}, {}", r(src1), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x00F if src2 == 0 => mk(
                    "not",
                    format!("{}, {}", r(src1), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x019 => mk(
                    "add",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x066 => mk(
                    "sub",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x026 => mk(
                    "subnc",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x023 => mk(
                    "and",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x00B => mk(
                    "bic",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x03B => mk(
                    "or",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x01B => mk(
                    "xor",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            },
            0 => match func {
                0x0E6 if src1 == 0 => mk(
                    "mstart",
                    format!("{}, {}", r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x099 => mk(
                    "mstep",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                0x166 => mk(
                    "dstep",
                    format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            },
            1 => {
                // Shifter ops (App. II §11.2): Func bits 11-7 select, the
                // amount is bits 6-0 via `shift_amount`.
                match (func >> 7) & 0x1F {
                    0x01 if func == 0x0C0 => mk(
                        "rotlb",
                        format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                        InstrKind::Normal,
                        None,
                    ),
                    0x01 if func == 0x080 => mk(
                        "rotlcb",
                        format!("{}, {}, {}", r(src1), r(src2), r(dest)),
                        InstrKind::Normal,
                        None,
                    ),
                    0x04 => {
                        let n = shift_amount(func)?;
                        mk(
                            "sh",
                            format!("{}, {}, {}, #{}", r(src1), r(src2), r(dest), n),
                            InstrKind::Normal,
                            None,
                        )
                    }
                    0x02 if src2 == 0 => {
                        let n = shift_amount(func)?;
                        mk(
                            "asr",
                            format!("{}, {}, #{}", r(src1), r(dest), n),
                            InstrKind::Normal,
                            None,
                        )
                    }
                    _ => None,
                }
            }
            _ => None,
        },
        // Memory and coprocessor (manual §§4.2.1-4.2.9, App. II §11.3):
        // address = Reg(Src1) + SignExtend(Offset17) bytes; the Src2 field
        // holds Dest for loads (starred in the map) and the data register
        // for stores. `ldt`/`stt` bypass the cache. `movfrc`/`movtoc` pass
        // the low 17 bits to the coprocessor; `aluc` is `movfrc` to r0.
        2 => {
            let off = crate::model::fmt_imm(imm17);
            match op {
                0 => mk(
                    "ld",
                    format!("{}[{}], {}", off, r(src1), r(src2)),
                    InstrKind::Normal,
                    None,
                ),
                1 => mk(
                    "ldt",
                    format!("{}[{}], {}", off, r(src1), r(src2)),
                    InstrKind::Normal,
                    None,
                ),
                2 => mk(
                    "st",
                    format!("{}[{}], {}", off, r(src1), r(src2)),
                    InstrKind::Normal,
                    None,
                ),
                3 => mk(
                    "stt",
                    format!("{}[{}], {}", off, r(src1), r(src2)),
                    InstrKind::Normal,
                    None,
                ),
                // Only 4 of the 5 field bits select an FP register (App. III §III.3).
                4 => mk(
                    "ldf",
                    format!("{}[{}], f{}", off, r(src1), src2 & 15),
                    InstrKind::Normal,
                    None,
                ),
                6 => mk(
                    "stf",
                    format!("{}[{}], f{}", off, r(src1), src2 & 15),
                    InstrKind::Normal,
                    None,
                ),
                5 if src1 == 0 && src2 == 0 => mk(
                    "aluc",
                    format!("0x{:X}", word & 0x1FFFF),
                    InstrKind::Normal,
                    None,
                ),
                5 if src1 == 0 => mk(
                    "movfrc",
                    format!("0x{:X}, {}", word & 0x1FFFF, r(src2)),
                    InstrKind::Normal,
                    None,
                ),
                7 if src1 == 0 => mk(
                    "movtoc",
                    format!("0x{:X}, {}", word & 0x1FFFF, r(src2)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        // Compute-immediate (manual §4.5, App. II §11.3): Dest is in the
        // Src2 field (bits 21-17), the 17-bit signed immediate is bits
        // 16-0, assembler order Src1, #Immed, Dest.
        3 => match op {
            4 => mk(
                "addi",
                format!(
                    "{}, #{}, {}",
                    r(src1),
                    crate::model::fmt_imm(imm17),
                    r(src2)
                ),
                InstrKind::Normal,
                None,
            ),
            // Jump indexed and store PC (§4.5.4): target word address =
            // Reg(Src1) + imm17, link Reg(Dest) = branch word + 3 (the
            // instruction after the two delay slots). Dest = r0 is a plain
            // jump; `jspci r31,#0,r0` is the return sequence (doc §6).
            0 => {
                let operands = format!(
                    "{}, #{}, {}",
                    r(src1),
                    crate::model::fmt_imm(imm17),
                    r(src2)
                );
                if src2 == 0 && src1 == 31 && imm17 == 0 {
                    mk("jspci", operands, InstrKind::Ret, None)
                } else if src2 == 0 {
                    let target = (src1 == 0).then(|| (imm17 * 4) as u32 as u64);
                    mk("jspci", operands, InstrKind::Jump, target)
                } else {
                    let target = (src1 == 0).then(|| (imm17 * 4) as u32 as u64);
                    mk("jspci", operands, InstrKind::Call, target)
                }
            }
            // Special-register moves (§§4.5.5-6): spec = Func bits 2-0,
            // 001 PSW, 010 MD, 100 PC-4 read (`pcm4`) / PC-1 write
            // (`pcm1`). Field constraints per the SLEIGH spec: `movfrs`
            // needs bits 16-12 and 11-3 zero; `movtos` bits 11-3 zero.
            3 if dest == 0 && (func >> 3) == 0 => {
                let spec = match func & 7 {
                    1 => "psw",
                    2 => "md",
                    4 => "pcm4",
                    _ => return None,
                };
                mk(
                    "movfrs",
                    format!("{spec}, {}", r(src2)),
                    InstrKind::Normal,
                    None,
                )
            }
            2 if (func >> 3) == 0 => {
                let spec = match func & 7 {
                    1 => "psw",
                    2 => "md",
                    4 => "pcm1",
                    _ => return None,
                };
                mk(
                    "movtos",
                    format!("{}, {spec}", r(src1)),
                    InstrKind::Normal,
                    None,
                )
            }
            // PC-chain jumps (§§4.5.2-3): Func = 0x003.
            5 if func == 0x003 => mk("jpc", String::new(), InstrKind::Jump, None),
            7 if func == 0x003 => mk("jpcrs", String::new(), InstrKind::Jump, None),
            // Unconditional vectored trap (§4.5.7, App. II): Src1 = 0,
            // Func = 0vvvvvvvv011 with the vector in one's-complement
            // form in bits 10-3; word target = vector << 3.
            6 if src1 == 0 && (func >> 11) == 0 && (func & 7) == 3 => {
                let vec = (!(func >> 3) & 0xFF) as u64;
                mk("trap", format!("{vec}"), InstrKind::Normal, Some(vec << 5))
            }
            // `hsc` (§4.5.8): the single fixed word 0xCFC00000. All other
            // OP=001 words are unused in the manual (ESS `andi` is ES3890
            // only), so they stay `.inst`.
            _ if word == 0xCFC0_0000 => mk("hsc", String::new(), InstrKind::Normal, None),
            _ => None,
        },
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
