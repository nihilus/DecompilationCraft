//! Z80 subset decoder: the main opcode table (including the
//! `ld r,r'` matrix, ALU `a,r`/`a,n`, jumps/calls/returns, `push`/`pop`,
//! `rst`, `in`/`out`), the CB-prefixed bit/rotate/shift group, and a
//! minimal ED-prefixed subset (neg, retn/reti, im, ld i/a,r and
//! ld r,a/i subsets, block transfers, `in`/`out (c),r`, and the
//! 16-bit `ld (nn),rp` / `sbc`/`adc hl,rp` forms).
//!
//! 16-bit operands (`nn`) are little-endian, as on the chip.
//! DD/FD-prefixed opcodes are not decoded (IX/IY forms are out of
//! scope): the prefix byte alone becomes a 1-byte `.inst` and the
//! following byte is decoded afresh. Any other unknown byte likewise
//! becomes a 1-byte `.inst`.

use crate::model::{InstrKind, Instruction};

const R: [&str; 8] = ["b", "c", "d", "e", "h", "l", "(hl)", "a"];
const RP: [&str; 4] = ["bc", "de", "hl", "sp"];
const RP2: [&str; 4] = ["bc", "de", "hl", "af"];
const CC: [&str; 8] = ["nz", "z", "nc", "c", "po", "pe", "p", "m"];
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

    // CB prefix: rotates/shifts, bit, res, set on register or (hl).
    if op == 0xCB {
        let op2 = byte_at(1)?;
        let r = R[(op2 & 7) as usize];
        let x = (op2 >> 3) & 7;
        let (name, operands) = match op2 >> 6 {
            // CB 30-37 is the undocumented SLL on a real Z80 (SWAP is
            // the SM83/GB encoding of the same slots).
            0 => (
                ["rlc", "rrc", "rl", "rr", "sla", "sra", "sll", "srl"][x as usize],
                r.to_string(),
            ),
            1 => ("bit", format!("{x}, {r}")),
            2 => ("res", format!("{x}, {r}")),
            _ => ("set", format!("{x}, {r}")),
        };
        return Some(mk(name, operands, InstrKind::Normal, None, 2));
    }

    // ED prefix, minimal subset (see file header); anything else is
    // unknown and falls through to a 1-byte `.inst`.
    if op == 0xED {
        let op2 = byte_at(1)?;
        match op2 {
            0x44 | 0x4C | 0x54 | 0x5C | 0x64 | 0x6C | 0x74 | 0x7C => {
                return Some(mk("neg", String::new(), InstrKind::Normal, None, 2));
            }
            0x45 | 0x55 | 0x65 | 0x75 => {
                return Some(mk("retn", String::new(), InstrKind::Ret, None, 2));
            }
            0x4D | 0x5D | 0x6D | 0x7D => {
                return Some(mk("reti", String::new(), InstrKind::Ret, None, 2));
            }
            0x46 | 0x4E => {
                return Some(mk("im", "0".to_string(), InstrKind::Normal, None, 2));
            }
            0x56 | 0x5E | 0x66 | 0x76 => {
                return Some(mk("im", "1".to_string(), InstrKind::Normal, None, 2));
            }
            0x7E => {
                return Some(mk("im", "2".to_string(), InstrKind::Normal, None, 2));
            }
            0x47 => {
                return Some(mk("ld", "i, a".to_string(), InstrKind::Normal, None, 2));
            }
            0x4F => {
                return Some(mk("ld", "r, a".to_string(), InstrKind::Normal, None, 2));
            }
            0x57 => {
                return Some(mk("ld", "a, i".to_string(), InstrKind::Normal, None, 2));
            }
            0x5F => {
                return Some(mk("ld", "a, r".to_string(), InstrKind::Normal, None, 2));
            }
            0x67 => {
                return Some(mk("rrd", String::new(), InstrKind::Normal, None, 2));
            }
            0x6F => {
                return Some(mk("rld", String::new(), InstrKind::Normal, None, 2));
            }
            // in r,(c) / out (c),r for r = b,c,d,e,h,l,a (ED 70/71
            // (hl) forms are undocumented and deliberately omitted).
            0x40 | 0x48 | 0x50 | 0x58 | 0x60 | 0x68 | 0x78 => {
                let r = ["b", "c", "d", "e", "h", "l", "", "a"][((op2 >> 3) & 7) as usize];
                return Some(mk("in", format!("{r}, (c)"), InstrKind::Normal, None, 2));
            }
            0x41 | 0x49 | 0x51 | 0x59 | 0x61 | 0x69 | 0x79 => {
                let r = ["b", "c", "d", "e", "h", "l", "", "a"][((op2 >> 3) & 7) as usize];
                return Some(mk("out", format!("(c), {r}"), InstrKind::Normal, None, 2));
            }
            // Block transfers and I/O.
            0xA0 => return Some(mk("ldi", String::new(), InstrKind::Normal, None, 2)),
            0xA8 => return Some(mk("ldd", String::new(), InstrKind::Normal, None, 2)),
            0xB0 => return Some(mk("ldir", String::new(), InstrKind::Normal, None, 2)),
            0xB8 => return Some(mk("lddr", String::new(), InstrKind::Normal, None, 2)),
            0xA1 => return Some(mk("cpi", String::new(), InstrKind::Normal, None, 2)),
            0xA9 => return Some(mk("cpd", String::new(), InstrKind::Normal, None, 2)),
            0xB1 => return Some(mk("cpir", String::new(), InstrKind::Normal, None, 2)),
            0xB9 => return Some(mk("cpdr", String::new(), InstrKind::Normal, None, 2)),
            0xA2 => return Some(mk("ini", String::new(), InstrKind::Normal, None, 2)),
            0xAA => return Some(mk("ind", String::new(), InstrKind::Normal, None, 2)),
            0xB2 => return Some(mk("inir", String::new(), InstrKind::Normal, None, 2)),
            0xBA => return Some(mk("indr", String::new(), InstrKind::Normal, None, 2)),
            0xA3 => return Some(mk("outi", String::new(), InstrKind::Normal, None, 2)),
            0xAB => return Some(mk("outd", String::new(), InstrKind::Normal, None, 2)),
            0xB3 => return Some(mk("otir", String::new(), InstrKind::Normal, None, 2)),
            0xBB => return Some(mk("otdr", String::new(), InstrKind::Normal, None, 2)),
            // sbc/adc hl,rp.
            0x42 | 0x52 | 0x62 | 0x72 => {
                let rp = RP[((op2 >> 4) & 3) as usize];
                return Some(mk("sbc", format!("hl, {rp}"), InstrKind::Normal, None, 2));
            }
            0x4A | 0x5A | 0x6A | 0x7A => {
                let rp = RP[((op2 >> 4) & 3) as usize];
                return Some(mk("adc", format!("hl, {rp}"), InstrKind::Normal, None, 2));
            }
            // ld (nn),rp / ld rp,(nn), nn little-endian.
            0x43 | 0x53 | 0x63 | 0x73 => {
                let rp = RP[((op2 >> 4) & 3) as usize];
                let a = nn(2)?;
                return Some(mk(
                    "ld",
                    format!("(0x{a:04X}), {rp}"),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            0x4B | 0x5B | 0x6B | 0x7B => {
                let rp = RP[((op2 >> 4) & 3) as usize];
                let a = nn(2)?;
                return Some(mk(
                    "ld",
                    format!("{rp}, (0x{a:04X})"),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            _ => return None,
        }
    }

    // DD/FD prefixes (IX/IY forms) are out of scope.
    if op == 0xDD || op == 0xFD {
        return None;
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

    // Single opcodes not covered by the masked groups below.
    match op {
        0x00 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 1)),
        0x02 => {
            return Some(mk("ld", "(bc), a".to_string(), InstrKind::Normal, None, 1));
        }
        0x07 => return Some(mk("rlca", String::new(), InstrKind::Normal, None, 1)),
        0x08 => {
            return Some(mk("ex", "af, af'".to_string(), InstrKind::Normal, None, 1));
        }
        0x0A => {
            return Some(mk("ld", "a, (bc)".to_string(), InstrKind::Normal, None, 1));
        }
        0x0F => return Some(mk("rrca", String::new(), InstrKind::Normal, None, 1)),
        0x10 => {
            let off = byte_at(1)?;
            let target = rel_target(2, off);
            return Some(mk(
                "djnz",
                format!("0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
                2,
            ));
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
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("(0x{a:04X}), hl"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x27 => return Some(mk("daa", String::new(), InstrKind::Normal, None, 1)),
        0x2A => {
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("hl, (0x{a:04X})"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x2F => return Some(mk("cpl", String::new(), InstrKind::Normal, None, 1)),
        0x32 => {
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("(0x{a:04X}), a"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x37 => return Some(mk("scf", String::new(), InstrKind::Normal, None, 1)),
        0x3A => {
            let a = nn(1)?;
            return Some(mk(
                "ld",
                format!("a, (0x{a:04X})"),
                InstrKind::Normal,
                None,
                3,
            ));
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
        0xD3 => {
            let n = byte_at(1)?;
            return Some(mk(
                "out",
                format!("(0x{n:02X}), a"),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xD9 => return Some(mk("exx", String::new(), InstrKind::Normal, None, 1)),
        0xDB => {
            let n = byte_at(1)?;
            return Some(mk(
                "in",
                format!("a, (0x{n:02X})"),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xE3 => {
            return Some(mk("ex", "(sp), hl".to_string(), InstrKind::Normal, None, 1));
        }
        0xE9 => {
            return Some(mk("jp", "(hl)".to_string(), InstrKind::Jump, None, 1));
        }
        0xEB => {
            return Some(mk("ex", "de, hl".to_string(), InstrKind::Normal, None, 1));
        }
        0xF3 => return Some(mk("di", String::new(), InstrKind::Normal, None, 1)),
        0xF9 => {
            return Some(mk("ld", "sp, hl".to_string(), InstrKind::Normal, None, 1));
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
        let cc = ["nz", "z", "nc", "c"][((op >> 3) & 3) as usize];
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
        let cc = CC[((op >> 3) & 7) as usize];
        return Some(mk("ret", cc.to_string(), InstrKind::Ret, None, 1));
    }
    if op & 0xC7 == 0xC2 {
        let cc = CC[((op >> 3) & 7) as usize];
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
        let cc = CC[((op >> 3) & 7) as usize];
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
