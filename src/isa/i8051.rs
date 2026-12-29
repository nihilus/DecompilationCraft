//! Intel 8051 (MCS-51) decoder.
//!
//! The complete documented 8051 opcode map (1-3 bytes) except 0xA5,
//! which is reserved on the classic 8051 and decodes to `.inst`.
//! Table per the MCS-51 instruction set manual (opcode list in hex
//! order). `DD`/`FD` are not 8051 prefixes (those are 8031-family
//! variants / other cores) and take no part here.
//!
//! Targets: rel8 = PC after the instruction + signed byte; addr11
//! (`AJMP`/`ACALL`) keeps the high bits of the next PC; addr16
//! (`LJMP`/`LCALL`) is absolute.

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

fn rel_target(addr: u64, len: usize, rel: u8) -> u64 {
    (addr as i64 + len as i64 + rel as i8 as i64) as u64
}

fn imm_op(v: u8) -> String {
    format!("#{}", fmt_imm(v as i64))
}

fn dir_op(v: u8) -> String {
    format!("0x{v:02X}")
}

fn have(bytes: &[u8], len: usize) -> bool {
    bytes.len() >= len
}

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let n = InstrKind::Normal;
    let rn = |i: u8| format!("r{}", i & 7);
    let b1 = |bytes: &[u8]| bytes.get(1).copied();
    let b2 = |bytes: &[u8]| bytes.get(2).copied();

    // AJMP (op & 0x1F == 0x01) / ACALL (op & 0x1F == 0x11), addr11.
    if op & 0x1F == 0x01 || op & 0x1F == 0x11 {
        let lo = b1(bytes)?;
        let a11 = (((op >> 5) & 7) as u64) << 8 | lo as u64;
        let target = ((addr + 2) & !0x7FF) | a11;
        let (name, kind) = if op & 0x1F == 0x01 {
            ("ajmp", InstrKind::Jump)
        } else {
            ("acall", InstrKind::Call)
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

    // Rn-source ALU groups ADD/ADDC/ORL/ANL/XRL/SUBB A,op:
    // low nibble 4=#imm, 5=direct, 6=@R0, 7=@R1, 8-F=Rn.
    let alu_a: Option<&str> = match op & 0xF0 {
        0x20 if op & 0x0F >= 0x04 => Some("add"),
        0x30 if op & 0x0F >= 0x04 => Some("addc"),
        0x40 if op & 0x0F >= 0x04 => Some("orl"),
        0x50 if op & 0x0F >= 0x04 => Some("anl"),
        0x60 if op & 0x0F >= 0x04 => Some("xrl"),
        0x90 if op & 0x0F >= 0x04 => Some("subb"),
        _ => None,
    };
    if let Some(name) = alu_a {
        return Some(match op & 0x0F {
            0x04 => {
                let v = b1(bytes)?;
                mk(bytes, addr, 2, name, &format!("a, {}", imm_op(v)), n, None)
            }
            0x05 => {
                let v = b1(bytes)?;
                mk(bytes, addr, 2, name, &format!("a, {}", dir_op(v)), n, None)
            }
            0x06 => mk(bytes, addr, 1, name, "a, @r0", n, None),
            0x07 => mk(bytes, addr, 1, name, "a, @r1", n, None),
            _ => mk(bytes, addr, 1, name, &format!("a, {}", rn(op)), n, None),
        });
    }

    match op {
        0x00 => Some(mk(bytes, addr, 1, "nop", "", InstrKind::Nop, None)),
        0x02 | 0x12 => {
            // LJMP/LCALL addr16 (big-endian immediate).
            let hi = b1(bytes)? as u64;
            let lo = b2(bytes)? as u64;
            let target = (hi << 8) | lo;
            let (name, kind) = if op == 0x02 {
                ("ljmp", InstrKind::Jump)
            } else {
                ("lcall", InstrKind::Call)
            };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("0x{target:X}"),
                kind,
                Some(target),
            ))
        }
        0x03 => Some(mk(bytes, addr, 1, "rr", "a", n, None)),
        0x04 => Some(mk(bytes, addr, 1, "inc", "a", n, None)),
        0x05 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "inc", &dir_op(v), n, None))
        }
        0x06 => Some(mk(bytes, addr, 1, "inc", "@r0", n, None)),
        0x07 => Some(mk(bytes, addr, 1, "inc", "@r1", n, None)),
        0x08..=0x0F => Some(mk(bytes, addr, 1, "inc", &rn(op), n, None)),
        0x10 | 0x20 | 0x30 => {
            // JBC/JB/JNB bit, rel (3 bytes).
            let bit = b1(bytes)?;
            let target = rel_target(addr, 3, b2(bytes)?);
            let name = match op {
                0x10 => "jbc",
                0x20 => "jb",
                _ => "jnb",
            };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("0x{bit:02X}, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0x13 => Some(mk(bytes, addr, 1, "rrc", "a", n, None)),
        0x14 => Some(mk(bytes, addr, 1, "dec", "a", n, None)),
        0x15 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "dec", &dir_op(v), n, None))
        }
        0x16 => Some(mk(bytes, addr, 1, "dec", "@r0", n, None)),
        0x17 => Some(mk(bytes, addr, 1, "dec", "@r1", n, None)),
        0x18..=0x1F => Some(mk(bytes, addr, 1, "dec", &rn(op), n, None)),
        0x22 => Some(mk(bytes, addr, 1, "ret", "", InstrKind::Ret, None)),
        0x23 => Some(mk(bytes, addr, 1, "rl", "a", n, None)),
        0x32 => Some(mk(bytes, addr, 1, "reti", "", InstrKind::Ret, None)),
        0x33 => Some(mk(bytes, addr, 1, "rlc", "a", n, None)),
        0x40 | 0x50 | 0x60 | 0x70 | 0x80 => {
            // JC/JNC/JZ/JNZ/SJMP rel8.
            let target = rel_target(addr, 2, b1(bytes)?);
            let name = match op {
                0x40 => "jc",
                0x50 => "jnc",
                0x60 => "jz",
                0x70 => "jnz",
                _ => "sjmp",
            };
            let kind = if op == 0x80 {
                InstrKind::Jump
            } else {
                InstrKind::CondJump
            };
            Some(mk(
                bytes,
                addr,
                2,
                name,
                &format!("0x{target:X}"),
                kind,
                Some(target),
            ))
        }
        0x42 | 0x52 | 0x62 => {
            let v = b1(bytes)?;
            let name = match op {
                0x42 => "orl",
                0x52 => "anl",
                _ => "xrl",
            };
            Some(mk(
                bytes,
                addr,
                2,
                name,
                &format!("{}, a", dir_op(v)),
                n,
                None,
            ))
        }
        0x43 | 0x53 | 0x63 => {
            let d = b1(bytes)?;
            let v = b2(bytes)?;
            let name = match op {
                0x43 => "orl",
                0x53 => "anl",
                _ => "xrl",
            };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("{}, {}", dir_op(d), imm_op(v)),
                n,
                None,
            ))
        }
        0x72 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "orl", &format!("c, 0x{v:02X}"), n, None))
        }
        0x73 => Some(mk(bytes, addr, 1, "jmp", "@a+dptr", InstrKind::Jump, None)),
        0x74 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("a, {}", imm_op(v)),
                n,
                None,
            ))
        }
        0x75 => {
            let d = b1(bytes)?;
            let v = b2(bytes)?;
            Some(mk(
                bytes,
                addr,
                3,
                "mov",
                &format!("{}, {}", dir_op(d), imm_op(v)),
                n,
                None,
            ))
        }
        0x76 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("@r0, {}", imm_op(v)),
                n,
                None,
            ))
        }
        0x77 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("@r1, {}", imm_op(v)),
                n,
                None,
            ))
        }
        0x78..=0x7F => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{}, {}", rn(op), imm_op(v)),
                n,
                None,
            ))
        }
        0x82 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "anl", &format!("c, 0x{v:02X}"), n, None))
        }
        0x83 => Some(mk(bytes, addr, 1, "movc", "a, @a+pc", n, None)),
        0x84 => Some(mk(bytes, addr, 1, "div", "ab", n, None)),
        0x85 => {
            let d = b1(bytes)?;
            let s = b2(bytes)?;
            Some(mk(
                bytes,
                addr,
                3,
                "mov",
                &format!("{}, {}", dir_op(d), dir_op(s)),
                n,
                None,
            ))
        }
        0x86 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{}, @r0", dir_op(v)),
                n,
                None,
            ))
        }
        0x87 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{}, @r1", dir_op(v)),
                n,
                None,
            ))
        }
        0x88..=0x8F => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{}, {}", dir_op(v), rn(op)),
                n,
                None,
            ))
        }
        0x90 => {
            let hi = b1(bytes)? as u16;
            let lo = b2(bytes)? as u16;
            Some(mk(
                bytes,
                addr,
                3,
                "mov",
                &format!("dptr, #0x{:04X}", (hi << 8) | lo),
                n,
                None,
            ))
        }
        0x92 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "mov", &format!("0x{v:02X}, c"), n, None))
        }
        0x93 => Some(mk(bytes, addr, 1, "movc", "a, @a+dptr", n, None)),
        0xA0 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "orl",
                &format!("c, /0x{v:02X}"),
                n,
                None,
            ))
        }
        0xA2 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "mov", &format!("c, 0x{v:02X}"), n, None))
        }
        0xA3 => Some(mk(bytes, addr, 1, "inc", "dptr", n, None)),
        0xA4 => Some(mk(bytes, addr, 1, "mul", "ab", n, None)),
        0xA6 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("@r0, {}", dir_op(v)),
                n,
                None,
            ))
        }
        0xA7 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("@r1, {}", dir_op(v)),
                n,
                None,
            ))
        }
        0xA8..=0xAF => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{}, {}", rn(op), dir_op(v)),
                n,
                None,
            ))
        }
        0xB0 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "anl",
                &format!("c, /0x{v:02X}"),
                n,
                None,
            ))
        }
        0xB2 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "cpl", &format!("0x{v:02X}"), n, None))
        }
        0xB3 => Some(mk(bytes, addr, 1, "cpl", "c", n, None)),
        0xB4 => {
            let v = b1(bytes)?;
            let target = rel_target(addr, 3, b2(bytes)?);
            Some(mk(
                bytes,
                addr,
                3,
                "cjne",
                &format!("a, {}, 0x{target:X}", imm_op(v)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xB5 => {
            let d = b1(bytes)?;
            let target = rel_target(addr, 3, b2(bytes)?);
            Some(mk(
                bytes,
                addr,
                3,
                "cjne",
                &format!("a, {}, 0x{target:X}", dir_op(d)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xB6 | 0xB7 => {
            let v = b1(bytes)?;
            let target = rel_target(addr, 3, b2(bytes)?);
            Some(mk(
                bytes,
                addr,
                3,
                "cjne",
                &format!("@r{}, {}, 0x{target:X}", op & 1, imm_op(v)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xB8..=0xBF => {
            let v = b1(bytes)?;
            let target = rel_target(addr, 3, b2(bytes)?);
            Some(mk(
                bytes,
                addr,
                3,
                "cjne",
                &format!("{}, {}, 0x{target:X}", rn(op), imm_op(v)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xC0 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "push", &dir_op(v), n, None))
        }
        0xC2 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "clr", &format!("0x{v:02X}"), n, None))
        }
        0xC3 => Some(mk(bytes, addr, 1, "clr", "c", n, None)),
        0xC4 => Some(mk(bytes, addr, 1, "swap", "a", n, None)),
        0xC5 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "xch",
                &format!("a, {}", dir_op(v)),
                n,
                None,
            ))
        }
        0xC6 => Some(mk(bytes, addr, 1, "xch", "a, @r0", n, None)),
        0xC7 => Some(mk(bytes, addr, 1, "xch", "a, @r1", n, None)),
        0xC8..=0xCF => Some(mk(
            bytes,
            addr,
            1,
            "xch",
            &format!("a, {}", rn(op)),
            n,
            None,
        )),
        0xD0 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "pop", &dir_op(v), n, None))
        }
        0xD2 => {
            let v = b1(bytes)?;
            Some(mk(bytes, addr, 2, "setb", &format!("0x{v:02X}"), n, None))
        }
        0xD3 => Some(mk(bytes, addr, 1, "setb", "c", n, None)),
        0xD4 => Some(mk(bytes, addr, 1, "da", "a", n, None)),
        0xD5 => {
            let d = b1(bytes)?;
            let target = rel_target(addr, 3, b2(bytes)?);
            Some(mk(
                bytes,
                addr,
                3,
                "djnz",
                &format!("{}, 0x{target:X}", dir_op(d)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xD6 => Some(mk(bytes, addr, 1, "xchd", "a, @r0", n, None)),
        0xD7 => Some(mk(bytes, addr, 1, "xchd", "a, @r1", n, None)),
        0xD8..=0xDF => {
            let target = rel_target(addr, 2, b1(bytes)?);
            Some(mk(
                bytes,
                addr,
                2,
                "djnz",
                &format!("{}, 0x{target:X}", rn(op)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xE0 => Some(mk(bytes, addr, 1, "movx", "a, @dptr", n, None)),
        0xE2 => Some(mk(bytes, addr, 1, "movx", "a, @r0", n, None)),
        0xE3 => Some(mk(bytes, addr, 1, "movx", "a, @r1", n, None)),
        0xE4 => Some(mk(bytes, addr, 1, "clr", "a", n, None)),
        0xE5 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("a, {}", dir_op(v)),
                n,
                None,
            ))
        }
        0xE6 => Some(mk(bytes, addr, 1, "mov", "a, @r0", n, None)),
        0xE7 => Some(mk(bytes, addr, 1, "mov", "a, @r1", n, None)),
        0xE8..=0xEF => Some(mk(
            bytes,
            addr,
            1,
            "mov",
            &format!("a, {}", rn(op)),
            n,
            None,
        )),
        0xF0 => Some(mk(bytes, addr, 1, "movx", "@dptr, a", n, None)),
        0xF2 => Some(mk(bytes, addr, 1, "movx", "@r0, a", n, None)),
        0xF3 => Some(mk(bytes, addr, 1, "movx", "@r1, a", n, None)),
        0xF4 => Some(mk(bytes, addr, 1, "cpl", "a", n, None)),
        0xF5 => {
            let v = b1(bytes)?;
            Some(mk(
                bytes,
                addr,
                2,
                "mov",
                &format!("{}, a", dir_op(v)),
                n,
                None,
            ))
        }
        0xF6 => Some(mk(bytes, addr, 1, "mov", "@r0, a", n, None)),
        0xF7 => Some(mk(bytes, addr, 1, "mov", "@r1, a", n, None)),
        0xF8..=0xFF => Some(mk(
            bytes,
            addr,
            1,
            "mov",
            &format!("{}, a", rn(op)),
            n,
            None,
        )),
        _ => None,
    }
    .filter(|(_, len)| have(bytes, *len))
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
