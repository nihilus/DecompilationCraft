//! Ghidra "Toy" demo ISA subset decoder.
//!
//! Encoding verified against the upstream Ghidra spec
//! (`Processors/Toy/data/languages/toyInstructions.sinc`, fetched from
//! the NationalSecurityAgency/ghidra master tree): the instruction
//! token is 16 bits (`define token instr(16)`); `SIZE=4`/`8` in the
//! language variants is the register/memory word size, not the
//! instruction width, so this sweep steps 2 bytes at a time rather
//! than the old 4-byte word stub. Fields: bits15-12 `op1215`,
//! bits11-8 `rd`/sub-opcode, bits7-4 `rs`, bits3-0 `rt`/cc/imm4.
//! Registers are r0-r12, sp (13), lr (14), pc (15).
//!
//! Covered: imm/simm 10-bit loads, the 0xC arithmetic group
//! (reg and signed/unsigned imm4 forms), the 0xD logic/shift/memory
//! group, `skcc`, PC-relative `br`/`brds`, register `br`/`brds`,
//! push/pop, ret, `callds`, register and relative `call`, and the
//! 0xA `user_*` forms. Relative targets follow the sleigh formulas:
//! `Rel82`/`Rel8` are `inst_start + signed disp`, `Rel11` likewise.
//! The toy_builder reserved banks (0xD9/0xDA/0xF7 mulit-byte forms)
//! and every unlisted pattern stay `.dw`.
//!
//! Mnemonics follow the sleigh constructors (`imm`, `simm`, `brds`,
//! `callds`, `sk`, `saa`, ...); conditions are cc bits2-0:
//! 0 eq, 1 ne, 2 lt, 3 le, 4 lo, 5 mi, 6 vs, 7 always (no suffix).

use crate::model::{InstrKind, Instruction};

const REGS: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr",
    "pc",
];

const CC: [&str; 8] = ["eq", "ne", "lt", "le", "lo", "mi", "vs", ""];

fn reg(n: u16) -> &'static str {
    REGS[(n & 0xf) as usize]
}

fn sext(v: u16, bits: u32) -> i64 {
    let shift = 16 - bits;
    ((v << shift) as i16 >> shift) as i64
}

fn decode(word: u16, addr: u64, bytes: &[u8]) -> Option<Instruction> {
    let op = (word >> 12) & 0xf;
    let sub = (word >> 8) & 0xf;
    let rd = (word >> 8) & 0xf;
    let rs = (word >> 4) & 0xf;
    let rt = word & 0xf;
    let cc = (word & 0x7) as usize;
    let mk = |mnemonic: String, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, bytes.to_vec(), &mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };

    // Bits15-14 select the immediate forms; bits13-12 are imm[9:8]
    // there, so op 0x0..=0x3 (00ii) is imm and 0x4..=0x7 (01nn) simm.
    match op {
        // 00ii dddd iiii iiii: imm rd, #imm10 (unsigned).
        0x0..=0x3 => {
            let imm = (((word >> 12) & 0x3) << 8) | (word & 0xff);
            mk(
                "imm".into(),
                format!("{}, #{}", reg(rd), crate::model::fmt_imm(imm as i64)),
                InstrKind::Normal,
                None,
            )
        }
        // 01nn dddd nnnn nnnn: simm rd, #simm10.
        0x4..=0x7 => {
            let raw = (((word >> 12) & 0x3) << 8) | (word & 0xff);
            let imm = sext(raw, 10);
            mk(
                "simm".into(),
                format!("{}, #{}", reg(rd), crate::model::fmt_imm(imm)),
                InstrKind::Normal,
                None,
            )
        }
        // 1000 0000 0000 0ccc: skcc (skip next instruction if cc).
        0x8 if word & 0xfff8 == 0x8000 => {
            let target = addr + 4;
            mk(
                format!("sk{}", CC[cc]),
                String::new(),
                InstrKind::CondJump,
                Some(target),
            )
        }
        // 1010: user-defined forms (constructor sub-opcodes).
        0xa => {
            let target8 = (addr as i64 + sext(word & 0xff, 8)) as u64;
            match sub {
                0x1 if rt == 0 => mk("user_one".into(), reg(rs).into(), InstrKind::Normal, None),
                0x2 if rt == 0 => mk("user_two".into(), reg(rs).into(), InstrKind::Normal, None),
                0x3 if word & 0xff == 0 => {
                    mk("user_three".into(), String::new(), InstrKind::Normal, None)
                }
                0x4 => mk(
                    "user_four".into(),
                    format!("{}, {}", reg(rs), reg(rt)),
                    InstrKind::Normal,
                    None,
                ),
                0x5 => mk(
                    "user_five".into(),
                    format!("0x{target8:X}"),
                    InstrKind::Call,
                    Some(target8),
                ),
                0x6 if rt == 0 => mk("user_six".into(), reg(rs).into(), InstrKind::Normal, None),
                0x8 if word & 0xff == 0 => {
                    mk("unimpl".into(), String::new(), InstrKind::Normal, None)
                }
                _ => None,
            }
        }
        // 1100: arithmetic, reg form (sub 0-7) / imm4 form (sub 8-15).
        0xc => {
            let names = ["add", "sub", "rsub", "mul", "div", "mod", "cmp", "ucmp"];
            let name = names[(sub & 7) as usize];
            if sub < 8 {
                mk(
                    name.into(),
                    format!("{}, {}", reg(rs), reg(rt)),
                    InstrKind::Normal,
                    None,
                )
            } else if sub == 0xd || sub == 0xf {
                // mod/ucmp imm forms take the unsigned imm4 in sleigh.
                mk(
                    name.into(),
                    format!("{}, #{}", reg(rs), crate::model::fmt_imm(rt as i64)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                let imm = sext(rt, 4);
                mk(
                    name.into(),
                    format!("{}, #{}", reg(rs), crate::model::fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        // 1101: logic, shifts, memory.
        0xd => {
            let reg_ops = ["and", "or", "xor", "lsr", "asr", "lsl", "load", "store"];
            if sub < 8 {
                let name = reg_ops[sub as usize];
                let operands = match name {
                    "load" => format!("{}, [{}]", reg(rs), reg(rt)),
                    "store" => format!("[{}], {}", reg(rs), reg(rt)),
                    _ => format!("{}, {}", reg(rs), reg(rt)),
                };
                return mk(name.into(), operands, InstrKind::Normal, None);
            }
            match sub {
                0x8 => mk(
                    "saa".into(),
                    format!("{}, {}", reg(rs), reg(rt)),
                    InstrKind::Normal,
                    None,
                ),
                0xb => mk(
                    "lsr".into(),
                    format!("{}, #{}", reg(rs), crate::model::fmt_imm(rt as i64)),
                    InstrKind::Normal,
                    None,
                ),
                0xc => mk(
                    "asr".into(),
                    format!("{}, #{}", reg(rs), crate::model::fmt_imm(rt as i64)),
                    InstrKind::Normal,
                    None,
                ),
                0xd => mk(
                    "lsl".into(),
                    format!("{}, #{}", reg(rs), crate::model::fmt_imm(rt as i64)),
                    InstrKind::Normal,
                    None,
                ),
                0xe if rt == 0 => mk("inv".into(), reg(rs).into(), InstrKind::Normal, None),
                0xe if rt == 1 => mk("neg".into(), reg(rs).into(), InstrKind::Normal, None),
                0xf => mk(
                    "mov".into(),
                    format!("{}, {}", reg(rs), reg(rt)),
                    InstrKind::Normal,
                    None,
                ),
                // 0x9/0xa are the toy_builder reserved banks.
                _ => None,
            }
        }
        // 1110: br/brds with Rel82 (signed bits11-4), bit3 = delay slot.
        0xe => {
            let disp = sext((word >> 4) & 0xff, 8);
            let target = (addr as i64 + disp) as u64;
            let delay = word & 0x8 != 0;
            let name = format!("{}{}", if delay { "brds" } else { "br" }, CC[cc]);
            let kind = if cc == 7 {
                InstrKind::Jump
            } else {
                InstrKind::CondJump
            };
            mk(name, format!("0x{target:X}"), kind, Some(target))
        }
        0xf => {
            // call Rel11: bit11 set (sub-opcodes 8-15).
            if word & 0x800 != 0 {
                let disp = sext(word & 0x7ff, 11);
                let target = (addr as i64 + disp) as u64;
                return mk(
                    "call".into(),
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                );
            }
            match sub {
                // br/brds rs: bit3 distinguishes the delay-slot form.
                0x0 | 0x1 if word & 0x8 == 0 => {
                    let name = format!("{}{}", if sub == 0 { "br" } else { "brds" }, CC[cc]);
                    let kind = if cc == 7 {
                        InstrKind::Jump
                    } else {
                        InstrKind::CondJump
                    };
                    mk(name, reg(rs).into(), kind, None)
                }
                0x2 if word & 0xf == 0 => {
                    mk("push".into(), reg(rs).into(), InstrKind::Normal, None)
                }
                0x3 if word & 0xf == 0 => mk("pop".into(), reg(rs).into(), InstrKind::Normal, None),
                0x4 if word & 0xff == 0 => mk("ret".into(), String::new(), InstrKind::Ret, None),
                0x5 => {
                    let disp = sext(word & 0xff, 8);
                    let target = (addr as i64 + disp) as u64;
                    mk(
                        "callds".into(),
                        format!("0x{target:X}"),
                        InstrKind::Call,
                        Some(target),
                    )
                }
                0x6 if word & 0x8 == 0 && (word & 0x7) == 0 => {
                    mk("call".into(), reg(rs).into(), InstrKind::Call, None)
                }
                0x6 if word & 0x8 != 0 => mk(
                    format!("call{}", CC[cc]),
                    reg(rs).into(),
                    InstrKind::Call,
                    None,
                ),
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let chunk = &bytes[off..off + 2];
        let word = if le {
            u16::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u16::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base + off as u64;
        match decode(word, addr, chunk) {
            Some(ins) => out.push(ins),
            None => out.push(Instruction::new(
                addr,
                chunk.to_vec(),
                &format!(".dw 0x{word:04X}"),
                "",
            )),
        }
        off += 2;
    }
    out
}
