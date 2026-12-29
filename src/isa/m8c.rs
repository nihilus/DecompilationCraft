//! Cypress M8C subset decoder (the M8C of Ghidra's processor list;
//! there is no Renesas M8C - Renesas has the M16C/R8C lines, and the
//! Cypress part has no AF register or DAA instruction).
//!
//! Encoding from Ghidra's `Processors/M8C/data/languages/m8c.slaspec`
//! (fetched from the NSA/ghidra master tree), which is big-endian:
//! opcode byte first, then operand bytes; the `le` sweep flag reads
//! 16-bit operands little-endian instead. Registers: a, x, sp, f.
//!
//! Covered: the ALU group (op73 = opcode>>3: 0 add, 1 adc, 2 sub,
//! 3 sbb, 4 and, 5 or, 6 xor; op20 = opcode&7 selects
//! a,#imm8 / a,addr8 / a,[x+d] / addr8,a / [x+d],a / addr8,#imm8 /
//! [x+d],#imm8), cmp/mvi (0x39-0x3F), the 0x41-0x4A banked
//! and/or/xor/tst forms, mov (0x50-0x63), the one-byte shifts and
//! rotates (0x64-0x6F, 0x73), and/or/xor f,#imm8 (0x70-0x72),
//! inc/dec/swap (0x74-0x7B, 0x4B-0x4D), push/pop a/x, ssc, halt,
//! nop, romx, add sp,#simm8, lcall/ljmp addr16, ret/reti, and the
//! 16-bit relative forms (top nibble 8-F: jmp, call, jz, jnz, jc,
//! jnc, jacc, index) with targets inst+1+srel12 (jmp/jcc/index)
//! or inst+2+srel12 (call), per the sleigh RelAddr/CallAddr.
//! Anything else (and any truncated form) falls back to `.inst`
//! whose width follows the length class of the first byte: 2 for
//! the rel12 class, 1 otherwise. That width is a resync guess for
//! unknown bytes, not a decode.

use crate::model::{InstrKind, Instruction};

fn imm8s(v: u8) -> String {
    crate::model::fmt_imm(v as i64)
}

fn xaddr(d: i8) -> String {
    if d >= 0 {
        format!("[x+{}]", crate::model::fmt_imm(d as i64))
    } else {
        format!("[x{}]", crate::model::fmt_imm(d as i64))
    }
}

fn addr8(v: u8) -> String {
    format!("0x{v:02X}")
}

struct Ctx<'a> {
    bytes: &'a [u8],
    pos: usize,
    le: bool,
}

impl<'a> Ctx<'a> {
    fn b(&mut self) -> Option<u8> {
        let v = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }
    fn imm8(&mut self) -> Option<u8> {
        self.b()
    }
    fn addr8(&mut self) -> Option<u8> {
        self.b()
    }
    fn xaddr(&mut self) -> Option<String> {
        Some(xaddr(self.b()? as i8))
    }
    fn imm16(&mut self) -> Option<u16> {
        let hi = self.b()? as u16;
        let lo = self.b()? as u16;
        Some(if self.le {
            (lo << 8) | hi
        } else {
            (hi << 8) | lo
        })
    }
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let mut ctx = Ctx { bytes, pos: 0, le };
    let op = ctx.b()?;
    let mk =
        |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, pos: usize| {
            let mut i = Instruction::new(addr, bytes[..pos].to_vec(), mnemonic, &operands);
            i.kind = kind;
            i.target = target;
            (i, pos)
        };
    let done = |mnemonic: &str, operands: String, ctx: &Ctx| {
        mk(mnemonic, operands, InstrKind::Normal, None, ctx.pos)
    };

    // 16-bit relative forms: top nibble 8-F, srel12 in the low 12 bits
    // of the big-endian word (bytes swapped under `le`).
    if op >= 0x80 {
        if bytes.len() < 2 {
            return None;
        }
        let w = if le {
            u16::from_le_bytes(bytes[..2].try_into().unwrap())
        } else {
            u16::from_be_bytes(bytes[..2].try_into().unwrap())
        };
        let rel = ((w & 0xfff) as i16) << 4 >> 4;
        let (name, kind, base) = match op >> 4 {
            0x8 => ("jmp", InstrKind::Jump, 1i64),
            0x9 => ("call", InstrKind::Call, 2),
            0xa => ("jz", InstrKind::CondJump, 1),
            0xb => ("jnz", InstrKind::CondJump, 1),
            0xc => ("jc", InstrKind::CondJump, 1),
            0xd => ("jnc", InstrKind::CondJump, 1),
            0xe => ("jacc", InstrKind::CondJump, 1),
            _ => ("index", InstrKind::Normal, 2),
        };
        let target = (addr as i64 + base + rel as i64) as u64;
        let tgt = if kind == InstrKind::Normal {
            None
        } else {
            Some(target)
        };
        return Some(mk(name, format!("0x{target:X}"), kind, tgt, 2));
    }

    // ALU group: op73/op20.
    let op73 = op >> 3;
    let op20 = op & 7;
    if op73 <= 6 && op20 >= 1 {
        let name = ["add", "adc", "sub", "sbb", "and", "or", "xor"][op73 as usize];
        let operands = match op20 {
            1 => format!("a, #{}", imm8s(ctx.imm8()?)),
            2 => format!("a, {}", addr8(ctx.addr8()?)),
            3 => format!("a, {}", ctx.xaddr()?),
            4 => format!("{}, a", addr8(ctx.addr8()?)),
            5 => format!("{}, a", ctx.xaddr()?),
            6 => {
                let a = addr8(ctx.addr8()?);
                format!("{a}, #{}", imm8s(ctx.imm8()?))
            }
            _ => {
                let a = ctx.xaddr()?;
                format!("{a}, #{}", imm8s(ctx.imm8()?))
            }
        };
        return Some(done(name, operands, &ctx));
    }

    match op {
        0x00 => Some(done("ssc", String::new(), &ctx)),
        0x08 => Some(done("push", "a".into(), &ctx)),
        0x10 => Some(done("push", "x".into(), &ctx)),
        0x18 => Some(done("pop", "a".into(), &ctx)),
        0x20 => Some(done("pop", "x".into(), &ctx)),
        0x28 => Some(done("romx", String::new(), &ctx)),
        0x30 => Some(done("halt", String::new(), &ctx)),
        0x38 => {
            let v = ctx.b()? as i8;
            Some(done(
                "add",
                format!("sp, #{}", crate::model::fmt_imm(v as i64)),
                &ctx,
            ))
        }
        0x39 => Some(done("cmp", format!("a, #{}", imm8s(ctx.imm8()?)), &ctx)),
        0x3a => Some(done("cmp", format!("a, {}", addr8(ctx.addr8()?)), &ctx)),
        0x3b => Some(done("cmp", format!("a, {}", ctx.xaddr()?), &ctx)),
        0x3c => {
            let a = addr8(ctx.addr8()?);
            Some(done("cmp", format!("{a}, #{}", imm8s(ctx.imm8()?)), &ctx))
        }
        0x3d => {
            let a = ctx.xaddr()?;
            Some(done("cmp", format!("{a}, #{}", imm8s(ctx.imm8()?)), &ctx))
        }
        0x3e => Some(done("mvi", format!("a, {}++", addr8(ctx.addr8()?)), &ctx)),
        0x3f => Some(done("mvi", format!("{}++, a", addr8(ctx.addr8()?)), &ctx)),
        0x40 => Some(mk("nop", String::new(), InstrKind::Nop, None, ctx.pos)),
        0x41..=0x4a => {
            let name = match op {
                0x41 | 0x42 => "and",
                0x43 | 0x44 => "or",
                0x45 | 0x46 => "xor",
                _ => "tst",
            };
            let a = if op % 2 == 1 {
                addr8(ctx.addr8()?)
            } else {
                ctx.xaddr()?
            };
            Some(done(name, format!("{a}, #{}", imm8s(ctx.imm8()?)), &ctx))
        }
        0x4b => Some(done("swap", "a, x".into(), &ctx)),
        0x4c => Some(done("swap", format!("a, {}", addr8(ctx.addr8()?)), &ctx)),
        0x4d => Some(done("swap", format!("x, {}", addr8(ctx.addr8()?)), &ctx)),
        0x4e => Some(done("swap", "a, sp".into(), &ctx)),
        0x4f => Some(done("mov", "x, sp".into(), &ctx)),
        0x50..=0x63 => {
            let operands = match op {
                0x50 => format!("a, #{}", imm8s(ctx.imm8()?)),
                0x51 => format!("a, {}", addr8(ctx.addr8()?)),
                0x52 => format!("a, {}", ctx.xaddr()?),
                0x53 => format!("{}, a", addr8(ctx.addr8()?)),
                0x54 => format!("{}, a", ctx.xaddr()?),
                0x55 => {
                    let a = addr8(ctx.addr8()?);
                    format!("{a}, #{}", imm8s(ctx.imm8()?))
                }
                0x56 => {
                    let a = ctx.xaddr()?;
                    format!("{a}, #{}", imm8s(ctx.imm8()?))
                }
                0x57 => format!("x, #{}", imm8s(ctx.imm8()?)),
                0x58 => format!("x, {}", addr8(ctx.addr8()?)),
                0x59 => format!("x, {}", ctx.xaddr()?),
                0x5a => format!("{}, x", addr8(ctx.addr8()?)),
                0x5b => "a, x".into(),
                0x5c => "x, a".into(),
                0x5d => format!("a, {}", addr8(ctx.addr8()?)),
                0x5e => format!("a, {}", ctx.xaddr()?),
                0x5f => {
                    let d = addr8(ctx.addr8()?);
                    format!("{d}, {}", addr8(ctx.addr8()?))
                }
                0x60 => format!("{}, a", addr8(ctx.addr8()?)),
                0x61 => format!("{}, a", ctx.xaddr()?),
                0x62 => {
                    let d = addr8(ctx.addr8()?);
                    format!("{d}, #{}", imm8s(ctx.imm8()?))
                }
                _ => {
                    let d = ctx.xaddr()?;
                    format!("{d}, #{}", imm8s(ctx.imm8()?))
                }
            };
            Some(done("mov", operands, &ctx))
        }
        0x64..=0x6f => {
            let name = match op {
                0x64..=0x66 => "asl",
                0x67..=0x69 => "asr",
                0x6a..=0x6c => "rlc",
                _ => "rrc",
            };
            let which = (op - 0x64) % 3;
            let operands = match which {
                0 => "a".to_string(),
                1 => addr8(ctx.addr8()?),
                _ => ctx.xaddr()?,
            };
            Some(done(name, operands, &ctx))
        }
        0x70..=0x72 => {
            let name = ["and", "or", "xor"][(op - 0x70) as usize];
            Some(done(name, format!("f, #{}", imm8s(ctx.imm8()?)), &ctx))
        }
        0x73 => Some(done("cpl", "a".into(), &ctx)),
        0x74 => Some(done("inc", "a".into(), &ctx)),
        0x75 => Some(done("inc", "x".into(), &ctx)),
        0x76 => Some(done("inc", addr8(ctx.addr8()?), &ctx)),
        0x77 => Some(done("inc", ctx.xaddr()?, &ctx)),
        0x78 => Some(done("dec", "a".into(), &ctx)),
        0x79 => Some(done("dec", "x".into(), &ctx)),
        0x7a => Some(done("dec", addr8(ctx.addr8()?), &ctx)),
        0x7b => Some(done("dec", ctx.xaddr()?, &ctx)),
        0x7c => {
            let t = ctx.imm16()? as u64;
            Some(mk(
                "lcall",
                format!("0x{t:X}"),
                InstrKind::Call,
                Some(t),
                ctx.pos,
            ))
        }
        0x7d => {
            let t = ctx.imm16()? as u64;
            Some(mk(
                "ljmp",
                format!("0x{t:X}"),
                InstrKind::Jump,
                Some(t),
                ctx.pos,
            ))
        }
        0x7e => Some(mk("reti", String::new(), InstrKind::Ret, None, ctx.pos)),
        0x7f => Some(mk("ret", String::new(), InstrKind::Ret, None, ctx.pos)),
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) => {
                out.push(ins);
                off += n.max(1);
            }
            None => {
                // Length-class fallback: the rel12 class is 2 bytes,
                // everything else resyncs one byte at a time.
                let width = if bytes[off] >= 0x80 { 2 } else { 1 }.min(bytes.len() - off);
                let chunk = &bytes[off..off + width];
                let hex = chunk
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
                off += width;
            }
        }
    }
    out
}
