//! Freescale HCS08 (MC9S08) subset decoder.
//!
//! The S08 core has accumulator A and the 16-bit H:X index register
//! (there is no accumulator B; B forms belong to the HCS12/HC11).
//! Immediates and extended addresses are big-endian (high byte
//! first), unlike the Z80.
//!
//! Addressing covered: imm8/imm16, direct (`$xx`), extended
//! (`$xxxx`), indexed X (`$xx,x`, `$xxxx,x`, `,x`), SP-relative via
//! the 0x9E second page (`$xx,sp`, `$xxxx,sp`), rel8 branches, and
//! the accumulator/index inherent forms. Illegal bytes become a
//! 1-byte `.inst`.
//!
//! Note on a common mix-up: in this ISA `0x86` is `PULA`, not a load
//! immediate. `LDAA #$nn` is `0xA6`. The A-row opcode layout is
//! `101 <mode> <op>`: mode bits 6-4 are 010 imm, 011 direct,
//! 100 extended, 101 idx16, 110 idx8, 111 `,x`.

use crate::model::{InstrKind, Instruction};

fn imm16be(bytes: &[u8], idx: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(idx)?, *bytes.get(idx + 1)?]))
}

/// Operand for the OP1 modes (opcode byte already consumed).
/// Returns (text, operand byte count, address for dir/ext modes).
fn op1(bytes: &[u8], op: u8) -> Option<(String, usize, Option<u64>)> {
    match (op >> 4) & 7 {
        2 => {
            let v = *bytes.get(1)?;
            Some((format!("#${v:02X}"), 1, None))
        }
        3 => {
            let v = *bytes.get(1)?;
            Some((format!("${v:02X}"), 1, Some(v as u64)))
        }
        4 => {
            let v = imm16be(bytes, 1)?;
            Some((format!("${v:04X}"), 2, Some(v as u64)))
        }
        5 => {
            let v = imm16be(bytes, 1)?;
            Some((format!("${v:04X},x"), 2, None))
        }
        6 => {
            let v = *bytes.get(1)?;
            Some((format!("${v:02X},x"), 1, None))
        }
        7 => Some((",x".to_string(), 0, None)),
        _ => None,
    }
}

/// Accumulator-A / X group names by low nibble (opcodes 0xA0-0xFF).
fn group_name(low: u8) -> Option<&'static str> {
    Some(match low {
        0x0 => "suba",
        0x1 => "cmpa",
        0x2 => "sbca",
        0x3 => "cpx",
        0x4 => "anda",
        0x5 => "bita",
        0x6 => "ldaa",
        0x7 => "staa",
        0x8 => "eora",
        0x9 => "adca",
        0xA => "oraa",
        0xB => "adda",
        0xC => "jmp",
        0xD => "jsr",
        0xE => "ldx",
        0xF => "stx",
        _ => return None,
    })
}

/// Memory read-modify-write names by low nibble (dir/idx8/`,x` forms).
fn rmw_name(low: u8) -> Option<&'static str> {
    Some(match low {
        0x0 => "neg",
        0x3 => "com",
        0x4 => "lsr",
        0x6 => "ror",
        0x7 => "asr",
        0x8 => "asl",
        0x9 => "rol",
        0xA => "dec",
        0xC => "inc",
        0xD => "tst",
        0xF => "clr",
        _ => return None,
    })
}

fn decode_page2(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op2 = *bytes.get(1)?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    // 16-bit H:X forms that live on this page.
    match op2 {
        0xAE => return Some(mk("ldhx", ",x".to_string(), InstrKind::Normal, None, 2)),
        0xBE => {
            let v = imm16be(bytes, 2)?;
            return Some(mk(
                "ldhx",
                format!("${v:04X},x"),
                InstrKind::Normal,
                None,
                4,
            ));
        }
        0xCE => {
            let v = *bytes.get(2)?;
            return Some(mk(
                "ldhx",
                format!("${v:02X},x"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xFE => {
            let v = *bytes.get(2)?;
            return Some(mk(
                "ldhx",
                format!("${v:02X},sp"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xFF => {
            let v = *bytes.get(2)?;
            return Some(mk(
                "sthx",
                format!("${v:02X},sp"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0xF3 => {
            let v = imm16be(bytes, 2)?;
            return Some(mk(
                "cphx",
                format!("${v:04X},sp"),
                InstrKind::Normal,
                None,
                4,
            ));
        }
        0x61 => {
            // dbnz n8,sp,rel
            let off = *bytes.get(3)? as i8 as i64;
            let v = *bytes.get(2)?;
            let target = (addr as i64 + 4 + off) as u64;
            return Some(mk(
                "dbnz",
                format!("${v:02X},sp, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
                4,
            ));
        }
        _ => {}
    }
    let high = op2 >> 4;
    let low = op2 & 0xF;
    if high == 0xD || high == 0xE {
        // Accumulator/X ops, SP-relative (n16,sp / n8,sp).
        let name = group_name(low)?;
        if low == 0xC || low == 0xD {
            return None;
        }
        if high == 0xD {
            let v = imm16be(bytes, 2)?;
            return Some(mk(name, format!("${v:04X},sp"), InstrKind::Normal, None, 4));
        }
        let v = *bytes.get(2)?;
        return Some(mk(name, format!("${v:02X},sp"), InstrKind::Normal, None, 3));
    }
    if high == 0x6 {
        // Memory RMW, n8,sp.
        let name = rmw_name(low)?;
        let v = *bytes.get(2)?;
        return Some(mk(name, format!("${v:02X},sp"), InstrKind::Normal, None, 3));
    }
    None
}

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    if op == 0x9E {
        return decode_page2(bytes, addr);
    }
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    let rel8 = |n: usize, off: u8| (addr as i64 + n as i64 + off as i8 as i64) as u64;

    // Short branches 0x20-0x2F.
    let branch = match op {
        0x20 => Some(("bra", InstrKind::Jump)),
        0x21 => Some(("brn", InstrKind::CondJump)),
        0x22 => Some(("bhi", InstrKind::CondJump)),
        0x23 => Some(("bls", InstrKind::CondJump)),
        0x24 => Some(("bcc", InstrKind::CondJump)),
        0x25 => Some(("bcs", InstrKind::CondJump)),
        0x26 => Some(("bne", InstrKind::CondJump)),
        0x27 => Some(("beq", InstrKind::CondJump)),
        0x28 => Some(("bhcc", InstrKind::CondJump)),
        0x29 => Some(("bhcs", InstrKind::CondJump)),
        0x2A => Some(("bpl", InstrKind::CondJump)),
        0x2B => Some(("bmi", InstrKind::CondJump)),
        0x2C => Some(("bmc", InstrKind::CondJump)),
        0x2D => Some(("bms", InstrKind::CondJump)),
        0x2E => Some(("bil", InstrKind::CondJump)),
        0x2F => Some(("bih", InstrKind::CondJump)),
        0x90 => Some(("bge", InstrKind::CondJump)),
        0x91 => Some(("blt", InstrKind::CondJump)),
        0x92 => Some(("bgt", InstrKind::CondJump)),
        0x93 => Some(("ble", InstrKind::CondJump)),
        _ => None,
    };
    if let Some((name, kind)) = branch {
        let off = *bytes.get(1)?;
        let target = rel8(2, off);
        return Some(mk(name, format!("0x{target:X}"), kind, Some(target), 2));
    }

    // BSR is the rel8 form sitting in the JSR opcode slot (0xAD).
    if op == 0xAD {
        let off = *bytes.get(1)?;
        let target = rel8(2, off);
        return Some(mk(
            "bsr",
            format!("0x{target:X}"),
            InstrKind::Call,
            Some(target),
            2,
        ));
    }

    // Inherent accumulator/X and miscellaneous single bytes.
    let inherent: Option<(&str, InstrKind)> = match op {
        0x40 => Some(("nega", InstrKind::Normal)),
        0x42 => Some(("mul", InstrKind::Normal)),
        0x43 => Some(("coma", InstrKind::Normal)),
        0x44 => Some(("lsra", InstrKind::Normal)),
        0x46 => Some(("rora", InstrKind::Normal)),
        0x47 => Some(("asra", InstrKind::Normal)),
        0x48 => Some(("asla", InstrKind::Normal)),
        0x49 => Some(("rola", InstrKind::Normal)),
        0x4A => Some(("deca", InstrKind::Normal)),
        0x4C => Some(("inca", InstrKind::Normal)),
        0x4D => Some(("tsta", InstrKind::Normal)),
        0x4F => Some(("clra", InstrKind::Normal)),
        0x50 => Some(("negx", InstrKind::Normal)),
        0x52 => Some(("div", InstrKind::Normal)),
        0x53 => Some(("comx", InstrKind::Normal)),
        0x54 => Some(("lsrx", InstrKind::Normal)),
        0x56 => Some(("rorx", InstrKind::Normal)),
        0x57 => Some(("asrx", InstrKind::Normal)),
        0x58 => Some(("aslx", InstrKind::Normal)),
        0x59 => Some(("rolx", InstrKind::Normal)),
        0x5A => Some(("decx", InstrKind::Normal)),
        0x5C => Some(("incx", InstrKind::Normal)),
        0x5D => Some(("tstx", InstrKind::Normal)),
        0x5F => Some(("clrx", InstrKind::Normal)),
        0x62 => Some(("nsa", InstrKind::Normal)),
        0x72 => Some(("daa", InstrKind::Normal)),
        0x80 => Some(("rti", InstrKind::Ret)),
        0x81 => Some(("rts", InstrKind::Ret)),
        0x82 => Some(("bgnd", InstrKind::Normal)),
        0x83 => Some(("swi", InstrKind::Normal)),
        0x84 => Some(("tap", InstrKind::Normal)),
        0x85 => Some(("tpa", InstrKind::Normal)),
        0x86 => Some(("pula", InstrKind::Normal)),
        0x87 => Some(("psha", InstrKind::Normal)),
        0x88 => Some(("pulx", InstrKind::Normal)),
        0x89 => Some(("pshx", InstrKind::Normal)),
        0x8A => Some(("pulh", InstrKind::Normal)),
        0x8B => Some(("pshh", InstrKind::Normal)),
        0x8C => Some(("clrh", InstrKind::Normal)),
        0x8E => Some(("stop", InstrKind::Normal)),
        0x8F => Some(("wait", InstrKind::Normal)),
        0x94 => Some(("txs", InstrKind::Normal)),
        0x95 => Some(("tsx", InstrKind::Normal)),
        0x97 => Some(("tax", InstrKind::Normal)),
        0x98 => Some(("clc", InstrKind::Normal)),
        0x99 => Some(("sec", InstrKind::Normal)),
        0x9A => Some(("cli", InstrKind::Normal)),
        0x9B => Some(("sei", InstrKind::Normal)),
        0x9C => Some(("rsp", InstrKind::Normal)),
        0x9D => Some(("nop", InstrKind::Nop)),
        0x9F => Some(("txa", InstrKind::Normal)),
        _ => None,
    };
    if let Some((name, kind)) = inherent {
        return Some(mk(name, String::new(), kind, None, 1));
    }

    // AIS/AIX take the imm8 slots of STA/STX.
    if op == 0xA7 || op == 0xAF {
        let v = *bytes.get(1)?;
        let name = if op == 0xA7 { "ais" } else { "aix" };
        return Some(mk(name, format!("#${v:02X}"), InstrKind::Normal, None, 2));
    }

    // Compare-and-branch / decrement-and-branch with a byte operand.
    // (opcode, length, operand prefix, totals) chosen by match below.
    let cb_op: Option<(&str, String, usize)> = match op {
        0x41 => {
            let v = *bytes.get(1)?;
            Some(("cbeqa", format!("#${v:02X}"), 3))
        }
        0x51 => {
            let v = *bytes.get(1)?;
            Some(("cbeqx", format!("#${v:02X}"), 3))
        }
        0x31 => {
            let v = *bytes.get(1)?;
            Some(("cbeq", format!("${v:02X}"), 3))
        }
        0x61 => {
            let v = *bytes.get(1)?;
            Some(("cbeq", format!("${v:02X},x"), 3))
        }
        0x71 => Some(("cbeq", ",x".to_string(), 2)),
        0x3B => {
            let v = *bytes.get(1)?;
            Some(("dbnz", format!("${v:02X}"), 3))
        }
        0x6B => {
            let v = *bytes.get(1)?;
            Some(("dbnz", format!("${v:02X},x"), 3))
        }
        0x7B => Some(("dbnz", ",x".to_string(), 2)),
        0x4B => Some(("dbnza", String::new(), 2)),
        0x5B => Some(("dbnzx", String::new(), 2)),
        _ => None,
    };
    if let Some((name, prefix, n)) = cb_op {
        let off = *bytes.get(n - 1)?;
        let target = rel8(n, off);
        let operands = if prefix.is_empty() {
            format!("0x{target:X}")
        } else {
            format!("{prefix}, 0x{target:X}")
        };
        return Some(mk(name, operands, InstrKind::CondJump, Some(target), n));
    }

    // 16-bit H:X load/store/compare forms outside the groups below.
    match op {
        0x45 => {
            let v = imm16be(bytes, 1)?;
            return Some(mk("ldhx", format!("#${v:04X}"), InstrKind::Normal, None, 3));
        }
        0x55 => {
            let v = *bytes.get(1)?;
            return Some(mk("ldhx", format!("${v:02X}"), InstrKind::Normal, None, 2));
        }
        0x32 => {
            let v = imm16be(bytes, 1)?;
            return Some(mk("ldhx", format!("${v:04X}"), InstrKind::Normal, None, 3));
        }
        0x35 => {
            let v = *bytes.get(1)?;
            return Some(mk("sthx", format!("${v:02X}"), InstrKind::Normal, None, 2));
        }
        0x96 => {
            let v = imm16be(bytes, 1)?;
            return Some(mk("sthx", format!("${v:04X}"), InstrKind::Normal, None, 3));
        }
        0x65 => {
            let v = imm16be(bytes, 1)?;
            return Some(mk("cphx", format!("#${v:04X}"), InstrKind::Normal, None, 3));
        }
        0x75 => {
            let v = *bytes.get(1)?;
            return Some(mk("cphx", format!("${v:02X}"), InstrKind::Normal, None, 2));
        }
        0x3E => {
            let v = imm16be(bytes, 1)?;
            return Some(mk("cphx", format!("${v:04X}"), InstrKind::Normal, None, 3));
        }
        // MOV forms; operands are shown in byte order (source, dest).
        0x4E => {
            let s = *bytes.get(1)?;
            let d = *bytes.get(2)?;
            return Some(mk(
                "mov",
                format!("${s:02X}, ${d:02X}"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x6E => {
            let s = *bytes.get(1)?;
            let d = *bytes.get(2)?;
            return Some(mk(
                "mov",
                format!("#${s:02X}, ${d:02X}"),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x5E => {
            let s = *bytes.get(1)?;
            return Some(mk(
                "mov",
                format!("${s:02X}, x+"),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x7E => {
            let d = *bytes.get(1)?;
            return Some(mk(
                "mov",
                format!("x+, ${d:02X}"),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        _ => {}
    }

    // Bit manipulation and test-and-branch on a direct byte
    // (opcodes 0x00-0x1F): bit3 of the range selects branch forms,
    // bit0 selects the set/clear sense.
    if op <= 0x1F {
        let n = (op >> 1) & 7;
        let dir = *bytes.get(1)?;
        if op < 0x10 {
            let name = if op & 1 == 0 { "brset" } else { "brclr" };
            let off = *bytes.get(2)?;
            let target = rel8(3, off);
            return Some(mk(
                name,
                format!("{n}, ${dir:02X}, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
                3,
            ));
        }
        let name = if op & 1 == 0 { "bset" } else { "bclr" };
        return Some(mk(
            name,
            format!("{n}, ${dir:02X}"),
            InstrKind::Normal,
            None,
            2,
        ));
    }

    // Memory read-modify-write: high nibble 3 = direct,
    // 6 = idx8, 7 = `,x`.
    if matches!(op >> 4, 0x3 | 0x6 | 0x7) {
        if let Some(name) = rmw_name(op & 0xF) {
            let (operands, n) = match op >> 4 {
                0x3 => {
                    let v = *bytes.get(1)?;
                    (format!("${v:02X}"), 2)
                }
                0x6 => {
                    let v = *bytes.get(1)?;
                    (format!("${v:02X},x"), 2)
                }
                _ => (",x".to_string(), 1),
            };
            return Some(mk(name, operands, InstrKind::Normal, None, n));
        }
    }

    // Accumulator-A / X groups (0xA0-0xFF).
    if op >= 0xA0 {
        let low = op & 0xF;
        let name = group_name(low)?;
        let mode = (op >> 4) & 7;
        // JMP/JSR and STA/STX have no immediate form (their imm
        // slots are BSR/AIS/AIX, already handled above).
        if mode == 2 && matches!(low, 0x7 | 0xC | 0xD | 0xF) {
            return None;
        }
        let (operands, extra, addr_of) = op1(bytes, op)?;
        let kind = match low {
            0xC => InstrKind::Jump,
            0xD => InstrKind::Call,
            _ => InstrKind::Normal,
        };
        let target = if matches!(low, 0xC | 0xD) {
            addr_of
        } else {
            None
        };
        return Some(mk(name, operands, kind, target, 1 + extra));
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
