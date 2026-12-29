//! Renesas RL78 subset decoder: variable-length (1-5 byte) instructions,
//! byte stream little-endian (immediates low byte first).
//!
//! Encoding (binutils `opcodes/rl78-decode.opc` and the generated
//! `opcodes/rl78-decode.c`, register order in `include/opcode/rl78.h`:
//! https://github.com/redox-os/binutils-gdb/blob/master/opcodes/rl78-decode.opc):
//! - Byte registers encode 0..7 as `x,a,c,b,e,d,l,h`; word registers
//!   encode 0..3 as `ax,bc,de,hl` (plus `sp` in a few forms).
//! - Most byte ALU forms are `A op src` with the low nibble selecting
//!   `#imm8` (C), `saddr` (B), `[hl]` (D), `[hl+disp8]` (E) or
//!   `[addr16]` (F); the `61 xx` escape carries the register-register
//!   ALU forms and the indexed/branch forms listed there.
//! - `saddr` byte `x` maps to `0xFFF00+x` when `x < 0x20`, else
//!   `0xFFE00+x` (`saddr()` in the .opc source); `sfr` maps to
//!   `0xFFF00+x`.
//! - Relative branches are `pc + len + disp` exactly as the
//!   `DC(pc+IMMS(..)+len)` entries compute them.
//!
//! Covered: nop/ret/reti/retb/brk/halt/stop/mulu, byte and word
//! mov/add/sub/cmp/and/or/xor (immediate, register, `[hl]`/`[de]`/
//! `[sp]`-disp, saddr, sfr and absolute forms), inc/dec (byte and
//! word), push/pop word registers, `br`/`bc`/`bz`/`bnc`/`bnz`/`bh`/
//! `bnh` (abs16/abs24 and rel8/rel16), and `call` abs16/abs24/rel16/
//! reg. The ES prefix (0x11), bit operations (`71 xx`/`31 xx`),
//! `[hl+b]`/`[hl+c]` indexed forms, the `[b]`/`[bc]` byte-base forms,
//! `callt`, `sel`, `skc` and the G14 SFR multiply/divide remap are
//! not decoded and fall back to `.inst` at width 1.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Rl78Isa;
//! impl Isa for Rl78Isa {
//!     fn id(&self) -> &'static str { "rl78" }
//!     fn name(&self) -> &'static str { "Renesas RL78" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         rl78::sweep(bytes, base, true)
//!     }
//! }
//! // in names(): ("rl78", "Renesas RL78"), no "(stub)" suffix.
//! ```

use crate::model::{InstrKind, Instruction};

const BREGS: [&str; 8] = ["x", "a", "c", "b", "e", "d", "l", "h"];
const WREGS: [&str; 4] = ["ax", "bc", "de", "hl"];
const ALU: [&str; 8] = ["add", "addc", "sub", "subc", "cmp", "and", "or", "xor"];

fn breg(n: u8) -> &'static str {
    BREGS[(n & 7) as usize]
}

fn wreg(n: u8) -> &'static str {
    WREGS[(n & 3) as usize]
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn saddr(x: u8) -> u32 {
    if x < 0x20 {
        0xfff00 + x as u32
    } else {
        0xffe00 + x as u32
    }
}

fn sfr(x: u8) -> u32 {
    0xfff00 + x as u32
}

fn mem_abs(addr: u32) -> String {
    format!("[0x{addr:X}]")
}

fn mem_disp(reg: &str, disp: u8) -> String {
    if disp == 0 {
        format!("[{reg}]")
    } else {
        format!("[{reg}+{}]", crate::model::fmt_imm(disp as i64))
    }
}

fn imm(v: i64) -> String {
    format!("#{}", crate::model::fmt_imm(v))
}

fn branch_target(addr: u64, len: usize, disp: i64) -> u64 {
    (addr as i64 + len as i64 + disp) as u64
}

/// Handler for the `61 xx` escape byte. Returns (instruction, length).
fn decode_61(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let b2 = *bytes.get(1)?;
    let mk =
        |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, len: usize| {
            let mut i = Instruction::new(addr, bytes[..len].to_vec(), mnemonic, &operands);
            i.kind = kind;
            i.target = target;
            (i, len)
        };

    // Two-byte forms with a following displacement/immediate byte.
    match b2 {
        0xC3 | 0xD3 => {
            let disp = sx(*bytes.get(2)? as u64, 8);
            let name = if b2 == 0xC3 { "bh" } else { "bnh" };
            let t = branch_target(addr, 3, disp);
            return Some(mk(
                name,
                format!("0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
                3,
            ));
        }
        0x09 | 0x29 | 0x49 => {
            let disp = *bytes.get(2)?;
            let name = match b2 {
                0x09 => "addw",
                0x29 => "subw",
                _ => "cmpw",
            };
            return Some(mk(
                name,
                format!("ax, {}", mem_disp("hl", disp)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x59 | 0x69 | 0x79 | 0x89 => {
            let disp = *bytes.get(2)?;
            let name = match b2 {
                0x59 => "inc",
                0x69 => "dec",
                0x79 => "incw",
                _ => "decw",
            };
            return Some(mk(name, mem_disp("hl", disp), InstrKind::Normal, None, 3));
        }
        0xCE => {
            let disp = *bytes.get(2)?;
            return Some(mk(
                "movs",
                format!("{}, x", mem_disp("hl", disp)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        _ => {}
    }

    match b2 {
        0xCB => Some(mk("br", "ax".to_string(), InstrKind::Jump, None, 2)),
        0xCC => Some(mk("brk", String::new(), InstrKind::Normal, None, 2)),
        0xCD => Some(mk("pop", "psw".to_string(), InstrKind::Normal, None, 2)),
        0xDD => Some(mk("push", "psw".to_string(), InstrKind::Normal, None, 2)),
        0xEC => Some(mk("retb", String::new(), InstrKind::Ret, None, 2)),
        0xFC => Some(mk("reti", String::new(), InstrKind::Ret, None, 2)),
        0xED => Some(mk("halt", String::new(), InstrKind::Normal, None, 2)),
        0xFD => Some(mk("stop", String::new(), InstrKind::Normal, None, 2)),
        0xEB => Some(mk("rol", "a, #1".to_string(), InstrKind::Normal, None, 2)),
        0xDC => Some(mk("rolc", "a, #1".to_string(), InstrKind::Normal, None, 2)),
        0xDB => Some(mk("ror", "a, #1".to_string(), InstrKind::Normal, None, 2)),
        0xFB => Some(mk("rorc", "a, #1".to_string(), InstrKind::Normal, None, 2)),
        0xCA | 0xDA | 0xEA | 0xFA => Some(mk(
            "call",
            wreg((b2 >> 4) & 3).to_string(),
            InstrKind::Call,
            None,
            2,
        )),
        _ if b2 < 0x80 => {
            let group = (b2 >> 4) as usize;
            let from_a = b2 & 0x08 != 0;
            let reg = b2 & 7;
            // `A op A` slots are taken by the specific forms above
            // (addw/inc/dec/...) or are invalid in the generated table.
            if from_a && reg == 1 {
                return None;
            }
            let ops = if from_a {
                format!("a, {}", breg(reg))
            } else {
                format!("{}, a", breg(reg))
            };
            Some(mk(ALU[group], ops, InstrKind::Normal, None, 2))
        }
        _ => None,
    }
}

fn decode(bytes: &[u8], addr: u64, _le: bool) -> Option<(Instruction, usize)> {
    let b = *bytes.get(0)?;
    let mk =
        |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, len: usize| {
            let mut i = Instruction::new(addr, bytes[..len].to_vec(), mnemonic, &operands);
            i.kind = kind;
            i.target = target;
            (i, len)
        };
    let u16le = |at: usize| -> Option<u32> {
        Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]) as u32)
    };
    let u24le = |at: usize| -> Option<u32> {
        Some(
            *bytes.get(at)? as u32
                | (*bytes.get(at + 1)? as u32) << 8
                | (*bytes.get(at + 2)? as u32) << 16,
        )
    };

    match b {
        0x00 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 1)),
        0xD7 => return Some(mk("ret", String::new(), InstrKind::Ret, None, 1)),
        0xFF => return Some(mk("brk", String::new(), InstrKind::Normal, None, 1)),
        0xD6 => return Some(mk("mulu", "x".to_string(), InstrKind::Normal, None, 1)),
        0x08 => return Some(mk("xch", "a, x".to_string(), InstrKind::Normal, None, 1)),
        0x61 => return decode_61(bytes, addr),
        _ => {}
    }

    // Conditional branches, rel8: bc/bz/bnc/bnz.
    if matches!(b, 0xDC | 0xDD | 0xDE | 0xDF) {
        let disp = sx(*bytes.get(1)? as u64, 8);
        let name = match b {
            0xDC => "bc",
            0xDD => "bz",
            0xDE => "bnc",
            _ => "bnz",
        };
        let t = branch_target(addr, 2, disp);
        return Some(mk(
            name,
            format!("0x{t:X}"),
            InstrKind::CondJump,
            Some(t),
            2,
        ));
    }

    // br: abs24 / abs16 / rel16 / rel8.
    match b {
        0xEC => {
            let t = u24le(1)? as u64;
            return Some(mk("br", format!("0x{t:X}"), InstrKind::Jump, Some(t), 4));
        }
        0xED => {
            let t = u16le(1)? as u64;
            return Some(mk("br", format!("0x{t:X}"), InstrKind::Jump, Some(t), 3));
        }
        0xEE => {
            let disp = sx(u16le(1)? as u64, 16);
            let t = branch_target(addr, 3, disp);
            return Some(mk("br", format!("0x{t:X}"), InstrKind::Jump, Some(t), 3));
        }
        0xEF => {
            let disp = sx(*bytes.get(1)? as u64, 8);
            let t = branch_target(addr, 2, disp);
            return Some(mk("br", format!("0x{t:X}"), InstrKind::Jump, Some(t), 2));
        }
        _ => {}
    }

    // call: abs24 / abs16 / rel16.
    match b {
        0xFC => {
            let t = u24le(1)? as u64;
            return Some(mk("call", format!("0x{t:X}"), InstrKind::Call, Some(t), 4));
        }
        0xFD => {
            let t = u16le(1)? as u64;
            return Some(mk("call", format!("0x{t:X}"), InstrKind::Call, Some(t), 3));
        }
        0xFE => {
            let disp = sx(u16le(1)? as u64, 16);
            let t = branch_target(addr, 3, disp);
            return Some(mk("call", format!("0x{t:X}"), InstrKind::Call, Some(t), 3));
        }
        _ => {}
    }

    // push/pop word register: C0-C7, odd = push.
    if (0xC0..=0xC7).contains(&b) {
        let rg = wreg((b >> 1) & 3);
        let name = if b & 1 == 1 { "push" } else { "pop" };
        return Some(mk(name, rg.to_string(), InstrKind::Normal, None, 1));
    }

    // inc/dec byte register.
    if (0x80..=0x87).contains(&b) {
        return Some(mk(
            "inc",
            breg(b & 7).to_string(),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    if (0x90..=0x97).contains(&b) {
        return Some(mk(
            "dec",
            breg(b & 7).to_string(),
            InstrKind::Normal,
            None,
            1,
        ));
    }

    // mov a, reg / mov reg, #imm8 / mov reg, a (0x71 is the bit-op escape).
    if (0x60..=0x67).contains(&b) {
        return Some(mk(
            "mov",
            format!("a, {}", breg(b & 7)),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    if (0x50..=0x57).contains(&b) {
        let v = *bytes.get(1)?;
        return Some(mk(
            "mov",
            format!("{}, {}", breg(b & 7), imm(v as i64)),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if (0x70..=0x77).contains(&b) && b != 0x71 {
        return Some(mk(
            "mov",
            format!("{}, a", breg(b & 7)),
            InstrKind::Normal,
            None,
            1,
        ));
    }

    // Byte ALU on A (and the saddr,#imm destination forms), b < 0x80:
    // low nibble A=saddr,#imm  B=saddr  C=#imm8  D=[hl]  E=[hl+disp8]  F=[addr16]
    if b < 0x80 && (b & 0x0f) >= 0x0a {
        let name = ALU[(b >> 4) as usize];
        return Some(match b & 0x0f {
            0x0a => {
                let a = saddr(*bytes.get(1)?);
                let v = *bytes.get(2)?;
                mk(
                    name,
                    format!("{}, {}", mem_abs(a), imm(v as i64)),
                    InstrKind::Normal,
                    None,
                    3,
                )
            }
            0x0b => {
                let a = saddr(*bytes.get(1)?);
                mk(
                    name,
                    format!("a, {}", mem_abs(a)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            0x0c => {
                let v = *bytes.get(1)?;
                mk(
                    name,
                    format!("a, {}", imm(v as i64)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            0x0d => mk(name, "a, [hl]".to_string(), InstrKind::Normal, None, 1),
            0x0e => {
                let d = *bytes.get(1)?;
                mk(
                    name,
                    format!("a, {}", mem_disp("hl", d)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            _ => {
                let a = u16le(1)?;
                mk(
                    name,
                    format!("a, {}", mem_abs(a)),
                    InstrKind::Normal,
                    None,
                    3,
                )
            }
        });
    }

    // Word ALU on AX: addw (0x0-), subw (0x2-), cmpw (0x4-).
    match b {
        0x02 | 0x22 | 0x42 => {
            let a = u16le(1)?;
            let name = match b {
                0x02 => "addw",
                0x22 => "subw",
                _ => "cmpw",
            };
            return Some(mk(
                name,
                format!("ax, {}", mem_abs(a)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x04 | 0x24 | 0x44 => {
            let v = u16le(1)?;
            let name = match b {
                0x04 => "addw",
                0x24 => "subw",
                _ => "cmpw",
            };
            return Some(mk(
                name,
                format!("ax, {}", imm(v as i64)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x06 | 0x26 | 0x46 => {
            let a = saddr(*bytes.get(1)?);
            let name = match b {
                0x06 => "addw",
                0x26 => "subw",
                _ => "cmpw",
            };
            return Some(mk(
                name,
                format!("ax, {}", mem_abs(a)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x01 | 0x03 | 0x05 | 0x07 | 0x21 | 0x23 | 0x25 | 0x27 | 0x43 | 0x45 | 0x47 => {
            let name = match b >> 4 {
                0 => "addw",
                2 => "subw",
                _ => "cmpw",
            };
            return Some(mk(
                name,
                format!("ax, {}", wreg((b >> 1) & 3)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x10 => {
            let v = *bytes.get(1)?;
            return Some(mk(
                "addw",
                format!("sp, {}", imm(v as i64)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x20 => {
            let v = *bytes.get(1)?;
            return Some(mk(
                "subw",
                format!("sp, {}", imm(v as i64)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x41 => {
            let v = *bytes.get(1)?;
            return Some(mk(
                "mov",
                format!("es, {}", imm(v as i64)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        _ => {}
    }

    // movw reg,#imm16 (0x30,32,34,36) and reg<->ax moves.
    if matches!(b, 0x30 | 0x32 | 0x34 | 0x36) {
        let v = u16le(1)?;
        return Some(mk(
            "movw",
            format!("{}, {}", wreg((b >> 1) & 3), imm(v as i64)),
            InstrKind::Normal,
            None,
            3,
        ));
    }
    if matches!(b, 0x13 | 0x15 | 0x17) {
        return Some(mk(
            "movw",
            format!("ax, {}", wreg((b >> 1) & 3)),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    if matches!(b, 0x12 | 0x14 | 0x16) {
        return Some(mk(
            "movw",
            format!("{}, ax", wreg((b >> 1) & 3)),
            InstrKind::Normal,
            None,
            1,
        ));
    }

    // incw/decw byte-memory forms and inc/dec memory forms.
    match b {
        0xA0 | 0xB0 | 0xA2 | 0xB2 => {
            let a = u16le(1)?;
            let name = match b {
                0xA0 => "inc",
                0xB0 => "dec",
                0xA2 => "incw",
                _ => "decw",
            };
            return Some(mk(name, mem_abs(a), InstrKind::Normal, None, 3));
        }
        0xA4 | 0xB4 | 0xA6 | 0xB6 => {
            let a = saddr(*bytes.get(1)?);
            let name = match b {
                0xA4 => "inc",
                0xB4 => "dec",
                0xA6 => "incw",
                _ => "decw",
            };
            return Some(mk(name, mem_abs(a), InstrKind::Normal, None, 2));
        }
        0xA1 | 0xA3 | 0xA5 | 0xA7 => {
            return Some(mk(
                "incw",
                wreg((b >> 1) & 3).to_string(),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xB1 | 0xB3 | 0xB5 | 0xB7 => {
            return Some(mk(
                "decw",
                wreg((b >> 1) & 3).to_string(),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        _ => {}
    }

    // movw ax, mem (A8-AF) and movw mem, ax (B8-BF).
    if (0xA8..=0xBF).contains(&b) {
        let store = b >= 0xB8;
        let (operand, len) = match b & 0x0f {
            0x08 => (mem_disp("sp", *bytes.get(1)?), 2),
            0x09 => ("[de]".to_string(), 1),
            0x0a => (mem_disp("de", *bytes.get(1)?), 2),
            0x0b => ("[hl]".to_string(), 1),
            0x0c => (mem_disp("hl", *bytes.get(1)?), 2),
            0x0d => (mem_abs(saddr(*bytes.get(1)?)), 2),
            0x0e => (mem_abs(sfr(*bytes.get(1)?)), 2),
            _ => (mem_abs(u16le(1)?), 3),
        };
        let ops = if store {
            format!("{operand}, ax")
        } else {
            format!("ax, {operand}")
        };
        return Some(mk("movw", ops, InstrKind::Normal, None, len));
    }

    // movw bc/de/hl, saddr (DA/EA/FA) and [addr16] (DB/EB/FB).
    if matches!(b, 0xDA | 0xEA | 0xFA) {
        let a = saddr(*bytes.get(1)?);
        return Some(mk(
            "movw",
            format!("{}, {}", wreg((b >> 4) & 3), mem_abs(a)),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if matches!(b, 0xDB | 0xEB | 0xFB) {
        let a = u16le(1)?;
        return Some(mk(
            "movw",
            format!("{}, {}", wreg((b >> 4) & 3), mem_abs(a)),
            InstrKind::Normal,
            None,
            3,
        ));
    }
    // movw [saddr], #imm16 / movw [sfr], #imm16.
    if b == 0xC9 {
        let a = saddr(*bytes.get(1)?);
        let v = u16le(2)?;
        return Some(mk(
            "movw",
            format!("{}, {}", mem_abs(a), imm(v as i64)),
            InstrKind::Normal,
            None,
            4,
        ));
    }
    if b == 0xCB {
        let a = sfr(*bytes.get(1)?);
        let v = u16le(2)?;
        return Some(mk(
            "movw",
            format!("{}, {}", mem_abs(a), imm(v as i64)),
            InstrKind::Normal,
            None,
            4,
        ));
    }

    // mov a, mem (88-8F) and mov mem, a (98-9F).
    if (0x88..=0x8F).contains(&b) || (0x98..=0x9F).contains(&b) {
        let store = b >= 0x98;
        let (operand, len) = match b & 0x0f {
            0x08 => (mem_disp("sp", *bytes.get(1)?), 2),
            0x09 => ("[de]".to_string(), 1),
            0x0a => (mem_disp("de", *bytes.get(1)?), 2),
            0x0b => ("[hl]".to_string(), 1),
            0x0c => (mem_disp("hl", *bytes.get(1)?), 2),
            0x0d => (mem_abs(saddr(*bytes.get(1)?)), 2),
            0x0e => (mem_abs(sfr(*bytes.get(1)?)), 2),
            _ => (mem_abs(u16le(1)?), 3),
        };
        let ops = if store {
            format!("{operand}, a")
        } else {
            format!("a, {operand}")
        };
        return Some(mk("mov", ops, InstrKind::Normal, None, len));
    }

    // mov mem, #imm8: [sp+disp8] (C8), [de+disp8] (CA), [hl+disp8] (CC),
    // saddr (CD), [addr16] (CF). Operands are disp,imm in stream order.
    match b {
        0xC8 | 0xCA | 0xCC => {
            let reg = match b {
                0xC8 => "sp",
                0xCA => "de",
                _ => "hl",
            };
            let d = *bytes.get(1)?;
            let v = *bytes.get(2)?;
            return Some(mk(
                "mov",
                format!("{}, {}", mem_disp(reg, d), imm(v as i64)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xCD => {
            let a = saddr(*bytes.get(1)?);
            let v = *bytes.get(2)?;
            return Some(mk(
                "mov",
                format!("{}, {}", mem_abs(a), imm(v as i64)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xCF => {
            let a = u16le(1)?;
            let v = *bytes.get(3)?;
            return Some(mk(
                "mov",
                format!("{}, {}", mem_abs(a), imm(v as i64)),
                InstrKind::Normal,
                None,
                4,
            ));
        }
        _ => {}
    }

    // mov x/b/c, saddr (D8/E8/F8) and [addr16] (D9/E9/F9).
    if matches!(b, 0xD8 | 0xE8 | 0xF8) {
        let a = saddr(*bytes.get(1)?);
        let reg = match b {
            0xD8 => "x",
            0xE8 => "b",
            _ => "c",
        };
        return Some(mk(
            "mov",
            format!("{reg}, {}", mem_abs(a)),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if matches!(b, 0xD9 | 0xE9 | 0xF9) {
        let a = u16le(1)?;
        let reg = match b {
            0xD9 => "x",
            0xE9 => "b",
            _ => "c",
        };
        return Some(mk(
            "mov",
            format!("{reg}, {}", mem_abs(a)),
            InstrKind::Normal,
            None,
            3,
        ));
    }

    None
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
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 1].to_vec(),
                    ".inst",
                    &format!("{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
