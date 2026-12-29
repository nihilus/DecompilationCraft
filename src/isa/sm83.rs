//! Sharp SM83 (LR35902, Game Boy/Game Boy Color) subset decoder:
//! the main opcode table (the `ld r,r'` matrix, 8-bit ALU `a,r`/`a,n`,
//! `ld rr,nn`, `inc`/`dec`, `push`/`pop`, `jr`/`jp`/`call`/`ret`/`rst`,
//! and the SM83-only forms `ld (nn),sp`, `ld (hl+)`/`ld (hl-)`,
//! `ldh (n),a`/`ldh a,(n)`, `ldh (c),a`/`ldh a,(c)`, `add sp,e`,
//! `ld hl,sp+e`, `stop`, `reti`) and the CB-prefixed group
//! (`rlc`/`rrc`/`rl`/`rr`/`sla`/`sra`/`swap`/`srl`, `bit`/`res`/`set`).
//!
//! Differences from the Z80 decoder (`isa::z80`): no shadow registers
//! or `ex (sp),hl`/`ex de,hl`/`exx`, no `djnz`, no ED/DD/FD prefixes
//! (the 11 invalid bytes `D3 DB DD E3 E4 EB EC ED F4 FC FD` decode to
//! a 1-byte `.inst`), conditions are only `nz/z/nc/c`, `CB 30-37` is
//! `swap` (not the Z80's undocumented `sll`), and accumulator rotates
//! are `rlca/rrca/rla/rra` as on the Z80.
//!
//! 16-bit operands (`nn`) are little-endian, as on the chip. Any
//! unknown byte becomes a 1-byte `.inst`.

use crate::model::{InstrKind, Instruction};

const R: [&str; 8] = ["b", "c", "d", "e", "h", "l", "(hl)", "a"];
const RP: [&str; 4] = ["bc", "de", "hl", "sp"];
const RP2: [&str; 4] = ["bc", "de", "hl", "af"];
const CC: [&str; 4] = ["nz", "z", "nc", "c"];
pub const ALU: [&str; 8] = ["add", "adc", "sub", "sbc", "and", "xor", "or", "cp"];

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    let byte_at = |idx: usize| bytes.get(idx).copied();
    // Little-endian 16-bit operand at `idx`.
    let nn = |idx: usize| -> Option<u16> {
        Some(u16::from_le_bytes([*bytes.get(idx)?, *bytes.get(idx + 1)?]))
    };
    let rel_target = |n: usize, off: u8| (addr as i64 + n as i64 + off as i8 as i64) as u64;
    // Signed 8-bit stack-relative offset (`add sp,e`, `ld hl,sp+e`).
    let sp_rel = |off: u8| -> String {
        let e = off as i8;
        if e >= 0 {
            format!("sp+{e}")
        } else {
            format!("sp{e}")
        }
    };

    // CB prefix: rotates/shifts, bit, res, set on register or (hl).
    if op == 0xCB {
        let op2 = byte_at(1)?;
        let r = R[(op2 & 7) as usize];
        let x = (op2 >> 3) & 7;
        let (name, operands) = match op2 >> 6 {
            // CB 30-37 is SWAP on the SM83 (the Z80's undocumented SLL).
            0 => (
                ["rlc", "rrc", "rl", "rr", "sla", "sra", "swap", "srl"][x as usize],
                r.to_string(),
            ),
            1 => ("bit", format!("{x}, {r}")),
            2 => ("res", format!("{x}, {r}")),
            _ => ("set", format!("{x}, {r}")),
        };
        return Some(mk(name, operands, InstrKind::Normal, None, 2));
    }

    // ld r,r' matrix, excluding halt (0x76).
    if (0x40..=0x7F).contains(&op) && op != 0x76 {
        let dst = R[((op >> 3) & 7) as usize];
        let src = R[(op & 7) as usize];
        return Some(mk(
            "ld",
            format!("{dst}, {src}"),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    // ALU a,r.
    if (0x80..=0xBF).contains(&op) {
        let name = ALU[((op >> 3) & 7) as usize];
        let src = R[(op & 7) as usize];
        return Some(mk(name, format!("a, {src}"), InstrKind::Normal, None, 1));
    }

    // Single opcodes not covered by the masked groups below. This must
    // run before them: the SM83-only forms (ldh, add sp,e, ld hl,sp+e,
    // ld (nn),a) share bit patterns with the ret/jp/call cc groups.
    match op {
        // The 11 invalid SM83 opcodes.
        0xD3 | 0xDB | 0xDD | 0xE3 | 0xE4 | 0xEB | 0xEC | 0xED | 0xF4 | 0xFC | 0xFD => {
            return None;
        }
        0x00 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 1)),
        0x02 => {
            return Some(mk("ld", "(bc), a".to_string(), InstrKind::Normal, None, 1));
        }
        0x07 => return Some(mk("rlca", String::new(), InstrKind::Normal, None, 1)),
        0x08 => {
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("(0x{a:04X}), sp"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x0A => {
            return Some(mk("ld", "a, (bc)".to_string(), InstrKind::Normal, None, 1));
        }
        0x0F => return Some(mk("rrca", String::new(), InstrKind::Normal, None, 1)),
        0x10 => {
            // STOP, followed by one (ignored, usually 0x00) padding byte.
            let n = byte_at(1)?;
            return Some(mk("stop", format!("0x{n:02X}"), InstrKind::Normal, None, 2));
        }
        0x12 => {
            return Some(mk("ld", "(de), a".to_string(), InstrKind::Normal, None, 1));
        }
        0x17 => return Some(mk("rla", String::new(), InstrKind::Normal, None, 1)),
        0x18 => {
            let off = byte_at(1)?;
            let target = rel_target(2, off);
            return Some(mk(
                "jr",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
                2,
            ));
        }
        0x1A => {
            return Some(mk("ld", "a, (de)".to_string(), InstrKind::Normal, None, 1));
        }
        0x1F => return Some(mk("rra", String::new(), InstrKind::Normal, None, 1)),
        0x22 => {
            return Some(mk("ld", "(hl+), a".to_string(), InstrKind::Normal, None, 1));
        }
        0x27 => return Some(mk("daa", String::new(), InstrKind::Normal, None, 1)),
        0x2A => {
            return Some(mk("ld", "a, (hl+)".to_string(), InstrKind::Normal, None, 1));
        }
        0x2F => return Some(mk("cpl", String::new(), InstrKind::Normal, None, 1)),
        0x32 => {
            return Some(mk("ld", "(hl-), a".to_string(), InstrKind::Normal, None, 1));
        }
        0x37 => return Some(mk("scf", String::new(), InstrKind::Normal, None, 1)),
        0x3A => {
            return Some(mk("ld", "a, (hl-)".to_string(), InstrKind::Normal, None, 1));
        }
        0x3F => return Some(mk("ccf", String::new(), InstrKind::Normal, None, 1)),
        0x76 => return Some(mk("halt", String::new(), InstrKind::Normal, None, 1)),
        0xC3 => {
            let a = nn(1)?;
            return Some(mk(
                "jp",
                format!("0x{a:04X}"),
                InstrKind::Jump,
                Some(a as u64),
                3,
            ));
        }
        0xC9 => return Some(mk("ret", String::new(), InstrKind::Ret, None, 1)),
        0xCD => {
            let a = nn(1)?;
            return Some(mk(
                "call",
                format!("0x{a:04X}"),
                InstrKind::Call,
                Some(a as u64),
                3,
            ));
        }
        0xD9 => return Some(mk("reti", String::new(), InstrKind::Ret, None, 1)),
        0xE0 => {
            let n = byte_at(1)?;
            return Some(mk(
                "ldh",
                format!("(0xFF{n:02X}), a"),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xE2 => {
            return Some(mk(
                "ldh",
                "(0xFF00+c), a".to_string(),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xE8 => {
            let e = byte_at(1)?;
            return Some(mk(
                "add",
                format!("{}", sp_rel(e)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xE9 => {
            return Some(mk("jp", "(hl)".to_string(), InstrKind::Jump, None, 1));
        }
        0xEA => {
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("(0x{a:04X}), a"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xF0 => {
            let n = byte_at(1)?;
            return Some(mk(
                "ldh",
                format!("a, (0xFF{n:02X})"),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xF2 => {
            return Some(mk(
                "ldh",
                "a, (0xFF00+c)".to_string(),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xF3 => return Some(mk("di", String::new(), InstrKind::Normal, None, 1)),
        0xF8 => {
            let e = byte_at(1)?;
            return Some(mk(
                "ld",
                format!("hl, {}", sp_rel(e)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xF9 => {
            return Some(mk("ld", "sp, hl".to_string(), InstrKind::Normal, None, 1));
        }
        0xFA => {
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("a, (0x{a:04X})"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xFB => return Some(mk("ei", String::new(), InstrKind::Normal, None, 1)),
        _ => {}
    }

    // Masked groups in the remaining space.
    if op & 0xC7 == 0x06 {
        // ld r,n (including ld (hl),n, 0x36).
        let r = R[((op >> 3) & 7) as usize];
        let n = byte_at(1)?;
        return Some(mk(
            "ld",
            format!("{r}, 0x{n:02X}"),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if op & 0xC7 == 0x04 {
        let r = R[((op >> 3) & 7) as usize];
        return Some(mk("inc", r.to_string(), InstrKind::Normal, None, 1));
    }
    if op & 0xC7 == 0x05 {
        let r = R[((op >> 3) & 7) as usize];
        return Some(mk("dec", r.to_string(), InstrKind::Normal, None, 1));
    }
    if op & 0xCF == 0x01 {
        let rp = RP[((op >> 4) & 3) as usize];
        let a = nn(1)?;
        return Some(mk(
            "ld",
            format!("{rp}, 0x{a:04X}"),
            InstrKind::Normal,
            None,
            3,
        ));
    }
    if op & 0xCF == 0x03 {
        let rp = RP[((op >> 4) & 3) as usize];
        return Some(mk("inc", rp.to_string(), InstrKind::Normal, None, 1));
    }
    if op & 0xCF == 0x0B {
        let rp = RP[((op >> 4) & 3) as usize];
        return Some(mk("dec", rp.to_string(), InstrKind::Normal, None, 1));
    }
    if op & 0xCF == 0x09 {
        let rp = RP[((op >> 4) & 3) as usize];
        return Some(mk("add", format!("hl, {rp}"), InstrKind::Normal, None, 1));
    }
    if op & 0xE7 == 0x20 {
        // jr cc,e for cc = nz,z,nc,c.
        let cc = CC[((op >> 3) & 3) as usize];
        let off = byte_at(1)?;
        let target = rel_target(2, off);
        return Some(mk(
            "jr",
            format!("{cc}, 0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
            2,
        ));
    }
    if op & 0xC7 == 0xC0 {
        let cc = CC[((op >> 3) & 3) as usize];
        return Some(mk("ret", cc.to_string(), InstrKind::Ret, None, 1));
    }
    if op & 0xC7 == 0xC2 {
        let cc = CC[((op >> 3) & 3) as usize];
        let a = nn(1)?;
        return Some(mk(
            "jp",
            format!("{cc}, 0x{a:04X}"),
            InstrKind::CondJump,
            Some(a as u64),
            3,
        ));
    }
    if op & 0xC7 == 0xC4 {
        let cc = CC[((op >> 3) & 3) as usize];
        let a = nn(1)?;
        return Some(mk(
            "call",
            format!("{cc}, 0x{a:04X}"),
            InstrKind::Call,
            Some(a as u64),
            3,
        ));
    }
    if op & 0xCF == 0xC1 {
        let rp = RP2[((op >> 4) & 3) as usize];
        return Some(mk("pop", rp.to_string(), InstrKind::Normal, None, 1));
    }
    if op & 0xCF == 0xC5 {
        let rp = RP2[((op >> 4) & 3) as usize];
        return Some(mk("push", rp.to_string(), InstrKind::Normal, None, 1));
    }
    if op & 0xC7 == 0xC6 {
        let name = ALU[((op >> 3) & 7) as usize];
        let n = byte_at(1)?;
        return Some(mk(
            name,
            format!("a, 0x{n:02X}"),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if op & 0xC7 == 0xC7 {
        let vec = (op & 0x38) as u64;
        return Some(mk(
            "rst",
            format!("0x{vec:02X}"),
            InstrKind::Call,
            Some(vec),
            1,
        ));
    }
    None
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 1 => {
                out.push(ins);
                off += n;
            }
            _ => {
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
