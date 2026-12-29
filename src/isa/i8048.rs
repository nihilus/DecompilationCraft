//! Intel 8048 (MCS-48) decoder.
//!
//! Full documented 8048 opcode map (1-2 bytes; there is no MCS-48
//! subtract instruction - `ADDC` covers carry arithmetic). Sources:
//! MCS-48 user's manual opcode summary and the map cross-checked
//! against the WinUAE 8048 emulator core. Unassigned opcodes
//! (01, 0B, 38, 3B, 8B, 9B, C3, ... - no documented 8048 meaning)
//! fall back to a one-byte `.inst` line.
//!
//! Branch targets: `JMP`/`CALL` encode an 11-bit address whose page
//! bit (DBF, set by `SEL MB`) a linear sweep cannot know, so the
//! target is formed in the 2K page containing the next instruction.
//! The addr8 branches (`JZ`, `JBn`, `DJNZ`, ...) replace only PC7-0,
//! so their target is formed in the current 256-byte page.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn mk(
    bytes: &[u8],
    addr: u64,
    len: usize,
    mnemonic: &str,
    operands: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> (Instruction, usize) {
    let mut i = Instruction::new(addr, bytes[..len].to_vec(), mnemonic, operands);
    i.kind = kind;
    i.target = target;
    (i, len)
}

fn imm(bytes: &[u8]) -> Option<u8> {
    bytes.get(1).copied()
}

fn imm_op(v: u8) -> String {
    format!("#{}", fmt_imm(v as i64))
}

/// Addr8 branch target: PC7-0 replaced, high bits kept.
fn page256(addr: u64, a8: u8) -> u64 {
    ((addr + 2) & !0xFF) | a8 as u64
}

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let normal = InstrKind::Normal;

    // JMP/CALL addr11: bits 4-2 = 100 / 101, address bits 10-8 in 7-5.
    if op & 0x1F == 0x04 || op & 0x1F == 0x14 {
        let a11 = (((op >> 5) & 7) as u64) << 8 | imm(bytes)? as u64;
        let target = ((addr + 2) & !0x7FF) | a11;
        let (name, kind) = if op & 0x1F == 0x04 {
            ("jmp", InstrKind::Jump)
        } else {
            ("call", InstrKind::Call)
        };
        return Some(mk(
            bytes,
            addr,
            2,
            name,
            &format!("0x{target:X}"),
            kind,
            Some(target),
        ));
    }
    // JBb addr8: bit number in bits 7-5, 00010 in bits 4-0.
    if op & 0x1F == 0x12 {
        let a8 = imm(bytes)?;
        let target = page256(addr, a8);
        return Some(mk(
            bytes,
            addr,
            2,
            &format!("jb{}", op >> 5),
            &format!("0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
        ));
    }
    // DJNZ Rr, addr8.
    if (0xE8..=0xEF).contains(&op) {
        let a8 = imm(bytes)?;
        let target = page256(addr, a8);
        return Some(mk(
            bytes,
            addr,
            2,
            "djnz",
            &format!("r{}, 0x{target:X}", op & 7),
            InstrKind::CondJump,
            Some(target),
        ));
    }
    // 8243 expander ports (MOVD/ORLD/ANLD to P4-P7).
    if (0x0C..=0x0F).contains(&op) {
        return Some(mk(
            bytes,
            addr,
            1,
            "movd",
            &format!("a, p{}", op - 0x0C + 4),
            normal,
            None,
        ));
    }
    if (0x3C..=0x3F).contains(&op) {
        return Some(mk(
            bytes,
            addr,
            1,
            "movd",
            &format!("p{}, a", op - 0x3C + 4),
            normal,
            None,
        ));
    }
    if (0x8C..=0x8F).contains(&op) {
        return Some(mk(
            bytes,
            addr,
            1,
            "orld",
            &format!("p{}, a", op - 0x8C + 4),
            normal,
            None,
        ));
    }
    if (0x9C..=0x9F).contains(&op) {
        return Some(mk(
            bytes,
            addr,
            1,
            "anld",
            &format!("p{}, a", op - 0x9C + 4),
            normal,
            None,
        ));
    }

    // @Rr forms: opcode & 0xFE selects the operation, bit 0 is r=0/1.
    let at = format!("@r{}", op & 1);
    match op & 0xFE {
        0x10 => return Some(mk(bytes, addr, 1, "inc", &at, normal, None)),
        0x20 => return Some(mk(bytes, addr, 1, "xch", &format!("a, {at}"), normal, None)),
        0x30 => {
            return Some(mk(
                bytes,
                addr,
                1,
                "xchd",
                &format!("a, {at}"),
                normal,
                None,
            ));
        }
        0x40 => return Some(mk(bytes, addr, 1, "orl", &format!("a, {at}"), normal, None)),
        0x50 => return Some(mk(bytes, addr, 1, "anl", &format!("a, {at}"), normal, None)),
        0x60 => return Some(mk(bytes, addr, 1, "add", &format!("a, {at}"), normal, None)),
        0x70 => {
            return Some(mk(
                bytes,
                addr,
                1,
                "addc",
                &format!("a, {at}"),
                normal,
                None,
            ));
        }
        0x80 => {
            return Some(mk(
                bytes,
                addr,
                1,
                "movx",
                &format!("a, {at}"),
                normal,
                None,
            ));
        }
        0x90 => {
            return Some(mk(
                bytes,
                addr,
                1,
                "movx",
                &format!("{at}, a"),
                normal,
                None,
            ));
        }
        0xA0 => return Some(mk(bytes, addr, 1, "mov", &format!("{at}, a"), normal, None)),
        0xB0 => {
            let v = imm(bytes)?;
            return Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{at}, {}", imm_op(v)),
                normal,
                None,
            ));
        }
        0xD0 => return Some(mk(bytes, addr, 1, "xrl", &format!("a, {at}"), normal, None)),
        0xF0 => return Some(mk(bytes, addr, 1, "mov", &format!("a, {at}"), normal, None)),
        _ => {}
    }
    // Rr forms: opcode & 0xF8 selects the operation, bits 2-0 are r.
    let r = format!("r{}", op & 7);
    match op & 0xF8 {
        0x18 => return Some(mk(bytes, addr, 1, "inc", &r, normal, None)),
        0x28 => return Some(mk(bytes, addr, 1, "xch", &format!("a, {r}"), normal, None)),
        0x48 => return Some(mk(bytes, addr, 1, "orl", &format!("a, {r}"), normal, None)),
        0x58 => return Some(mk(bytes, addr, 1, "anl", &format!("a, {r}"), normal, None)),
        0x68 => return Some(mk(bytes, addr, 1, "add", &format!("a, {r}"), normal, None)),
        0x78 => return Some(mk(bytes, addr, 1, "addc", &format!("a, {r}"), normal, None)),
        0xA8 => return Some(mk(bytes, addr, 1, "mov", &format!("{r}, a"), normal, None)),
        0xB8 => {
            let v = imm(bytes)?;
            return Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{r}, {}", imm_op(v)),
                normal,
                None,
            ));
        }
        0xC8 => return Some(mk(bytes, addr, 1, "dec", &r, normal, None)),
        0xD8 => return Some(mk(bytes, addr, 1, "xrl", &format!("a, {r}"), normal, None)),
        0xF8 => return Some(mk(bytes, addr, 1, "mov", &format!("a, {r}"), normal, None)),
        _ => {}
    }
    // ALU immediate to A (2 bytes, second byte is #data).
    let alu_imm = match op {
        0x03 => Some("add"),
        0x13 => Some("addc"),
        0x23 => Some("mov"),
        0x43 => Some("orl"),
        0x53 => Some("anl"),
        0xD3 => Some("xrl"),
        _ => None,
    };
    if let Some(name) = alu_imm {
        let v = imm(bytes)?;
        return Some(mk(
            bytes,
            addr,
            2,
            name,
            &format!("a, {}", imm_op(v)),
            normal,
            None,
        ));
    }
    // Conditional addr8 branches (target in the current 256-byte page).
    let cond = match op {
        0x16 => Some("jtf"),
        0x26 => Some("jnt0"),
        0x36 => Some("jt0"),
        0x46 => Some("jnt1"),
        0x56 => Some("jt1"),
        0x76 => Some("jf1"),
        0x86 => Some("jni"),
        0x96 => Some("jnz"),
        0xB6 => Some("jf0"),
        0xC6 => Some("jz"),
        0xE6 => Some("jnc"),
        0xF6 => Some("jc"),
        _ => None,
    };
    if let Some(name) = cond {
        let a8 = imm(bytes)?;
        let target = page256(addr, a8);
        return Some(mk(
            bytes,
            addr,
            2,
            name,
            &format!("0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
        ));
    }
    // ANL/ORL port-or-bus with immediate mask (2 bytes).
    let port_imm = match op {
        0x88 => Some(("orl", "bus")),
        0x89 => Some(("orl", "p1")),
        0x8A => Some(("orl", "p2")),
        0x98 => Some(("anl", "bus")),
        0x99 => Some(("anl", "p1")),
        0x9A => Some(("anl", "p2")),
        _ => None,
    };
    if let Some((name, port)) = port_imm {
        let v = imm(bytes)?;
        return Some(mk(
            bytes,
            addr,
            2,
            name,
            &format!("{port}, {}", imm_op(v)),
            normal,
            None,
        ));
    }

    // Single-byte instructions without an operand field.
    let (name, ops, kind): (&str, &str, InstrKind) = match op {
        0x00 => ("nop", "", InstrKind::Nop),
        0x02 => ("outl", "bus, a", normal),
        0x05 => ("en", "i", normal),
        0x07 => ("dec", "a", normal),
        0x08 => ("ins", "a, bus", normal),
        0x09 => ("in", "a, p1", normal),
        0x0A => ("in", "a, p2", normal),
        0x15 => ("dis", "i", normal),
        0x17 => ("inc", "a", normal),
        0x25 => ("en", "tcnti", normal),
        0x27 => ("clr", "a", normal),
        0x35 => ("dis", "tcnti", normal),
        0x37 => ("cpl", "a", normal),
        0x39 => ("outl", "p1, a", normal),
        0x3A => ("outl", "p2, a", normal),
        0x42 => ("mov", "a, t", normal),
        0x45 => ("strt", "cnt", normal),
        0x47 => ("swap", "a", normal),
        0x55 => ("strt", "t", normal),
        0x57 => ("da", "a", normal),
        0x62 => ("mov", "t, a", normal),
        0x65 => ("stop", "tcnt", normal),
        0x67 => ("rrc", "a", normal),
        0x75 => ("ent0", "clk", normal),
        0x77 => ("rr", "a", normal),
        0x83 => ("ret", "", InstrKind::Ret),
        0x85 => ("clr", "f0", normal),
        0x93 => ("retr", "", InstrKind::Ret),
        0x95 => ("cpl", "f0", normal),
        0x97 => ("clr", "c", normal),
        0xA3 => ("movp", "a, @a", normal),
        0xA5 => ("clr", "f1", normal),
        0xA7 => ("cpl", "c", normal),
        0xB3 => ("jmpp", "@a", InstrKind::Jump),
        0xB5 => ("cpl", "f1", normal),
        0xC5 => ("sel", "rb0", normal),
        0xC7 => ("mov", "a, psw", normal),
        0xD5 => ("sel", "rb1", normal),
        0xD7 => ("mov", "psw, a", normal),
        0xE3 => ("movp3", "a, @a", normal),
        0xE5 => ("sel", "mb0", normal),
        0xE7 => ("rl", "a", normal),
        0xF5 => ("sel", "mb1", normal),
        0xF7 => ("rlc", "a", normal),
        _ => return None,
    };
    Some(mk(bytes, addr, 1, name, ops, kind, None))
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) => {
                out.push(ins);
                off += n.max(1);
            }
            None => {
                let b = bytes[off];
                out.push(Instruction::new(
                    addr,
                    vec![b],
                    ".inst",
                    &format!("{b:02X}"),
                ));
                off += 1;
            }
        }
    }
    out
}
