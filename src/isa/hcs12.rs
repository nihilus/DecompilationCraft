//! Freescale HCS12 (CPU12) subset decoder.
//!
//! Registers: 8-bit A/B (D = A:B), 16-bit X/Y/SP/PC. Immediates,
//! extended addresses and 16-bit indexed offsets are big-endian
//! (high byte first).
//!
//! Addressing covered: imm8/imm16, direct (`$xx`), extended
//! (`$xxxx`), and the full indexed postbyte (5-bit, auto
//! pre/post inc/dec by 1-8, accumulator A/B/D offset, 9-bit and
//! 16-bit constant offsets, `[n,r]` and `[D,r]` indirect), short
//! rel8 branches, and long rel16 branches via the 0x18 page.
//! Omitted (1-byte `.inst`): the 0x04 rel9 loop-primitive group
//! (DBEQ/DBNE/TBEQ/TBNE/IBEQ/IBNE), BSET/BCLR/BRSET/BRCLR,
//! EXG/TFR/SEX postbyte page (0xB7), MOVB/MOVW page under 0x18,
//! and the GPAGE forms of HCS12X.

use crate::model::{InstrKind, Instruction};

const IDXREG: [&str; 4] = ["x", "y", "sp", "pc"];

fn imm16be(bytes: &[u8], idx: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(idx)?, *bytes.get(idx + 1)?]))
}

/// Decode an indexed postbyte at `pos`. Returns (operand text,
/// bytes consumed including the postbyte itself).
fn indexed(bytes: &[u8], pos: usize) -> Option<(String, usize)> {
    let xb = *bytes.get(pos)?;
    if xb & 0x80 == 0 {
        if xb & 0x20 == 0 {
            // rr0nnnnn: 5-bit signed constant offset.
            let v = (xb & 0x1F) as i16;
            let off = if v & 0x10 != 0 { v - 32 } else { v };
            let reg = IDXREG[((xb >> 6) & 3) as usize];
            return Some((format!("{off},{reg}"), 1));
        }
        // rr1pnnnn: auto pre/post inc/dec. p = bit4 (0 pre, 1
        // post), nnnn = 0..7 -> +1..+8, 8..15 -> -8..-1.
        let reg = IDXREG[((xb >> 6) & 3) as usize];
        let code = (xb & 0x0F) as i16;
        let delta = if code < 8 { code + 1 } else { code - 8 };
        let mag = delta.abs();
        let text = if xb & 0x10 == 0 {
            if delta > 0 {
                format!("{mag},+{reg}")
            } else {
                format!("{mag},-{reg}")
            }
        } else if delta > 0 {
            format!("{mag},{reg}+")
        } else {
            format!("{mag},{reg}-")
        };
        return Some((text, 1));
    }
    // 111rrxxxx
    let reg = IDXREG[((xb >> 3) & 3) as usize];
    if xb & 0x04 == 0 {
        // 111rr0zs: z = bit1, s = bit0 (9-bit sign).
        let z = (xb >> 1) & 1;
        let s = xb & 1;
        if z == 0 {
            let b = *bytes.get(pos + 1)? as u16;
            let v = ((s as u16) << 8) | b;
            let off = if v & 0x100 != 0 {
                v as i16 - 512
            } else {
                v as i16
            };
            return Some((format!("{off},{reg}"), 2));
        }
        let v = imm16be(bytes, pos + 1)? as i16;
        if s == 0 {
            return Some((format!("{v},{reg}"), 3));
        }
        return Some((format!("[{v},{reg}]"), 3));
    }
    // 111rr1aa: accumulator offset, no extension bytes.
    let text = match xb & 3 {
        0 => format!("a,{reg}"),
        1 => format!("b,{reg}"),
        2 => format!("d,{reg}"),
        _ => format!("[d,{reg}]"),
    };
    Some((text, 1))
}

const SHORT_BRANCH: [(u8, &str); 16] = [
    (0x20, "bra"),
    (0x21, "brn"),
    (0x22, "bhi"),
    (0x23, "bls"),
    (0x24, "bcc"),
    (0x25, "bcs"),
    (0x26, "bne"),
    (0x27, "beq"),
    (0x28, "bvc"),
    (0x29, "bvs"),
    (0x2A, "bpl"),
    (0x2B, "bmi"),
    (0x2C, "bge"),
    (0x2D, "blt"),
    (0x2E, "bgt"),
    (0x2F, "ble"),
];
const LONG_BRANCH: [(u8, &str); 16] = [
    (0x20, "lbra"),
    (0x21, "lbrn"),
    (0x22, "lbhi"),
    (0x23, "lbls"),
    (0x24, "lbcc"),
    (0x25, "lbcs"),
    (0x26, "lbne"),
    (0x27, "lbeq"),
    (0x28, "lbvc"),
    (0x29, "lbvs"),
    (0x2A, "lbpl"),
    (0x2B, "lbmi"),
    (0x2C, "lbge"),
    (0x2D, "lblt"),
    (0x2E, "lbgt"),
    (0x2F, "lble"),
];

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };

    // 0x18 page: long branches and a few inherent forms.
    if op == 0x18 {
        let op2 = *bytes.get(1)?;
        let inherent = match op2 {
            0x06 => Some("aba"),
            0x07 => Some("daa"),
            0x0E => Some("tab"),
            0x0F => Some("tba"),
            0x10 => Some("idiv"),
            0x11 => Some("fdiv"),
            0x16 => Some("sba"),
            0x17 => Some("cba"),
            0x3A => Some("rev"),
            0x3E => Some("stop"),
            _ => None,
        };
        if let Some(name) = inherent {
            return Some(mk(name, String::new(), InstrKind::Normal, None, 2));
        }
        if let Some(&(_, name)) = LONG_BRANCH.iter().find(|(o, _)| *o == op2) {
            let rel = imm16be(bytes, 2)? as i16 as i64;
            let target = (addr as i64 + 4 + rel) as u64;
            let kind = if op2 == 0x20 {
                InstrKind::Jump
            } else {
                InstrKind::CondJump
            };
            return Some(mk(name, format!("0x{target:X}"), kind, Some(target), 4));
        }
        return None;
    }

    // Two-byte pseudo-inherent flag forms (ANDCC/ORCC encodings),
    // e.g. CLC is 10 FE, SEC is 14 01.
    let flag_pair = match (op, bytes.get(1).copied()) {
        (0x10, Some(0xFE)) => Some("clc"),
        (0x10, Some(0xEF)) => Some("cli"),
        (0x10, Some(0xFD)) => Some("clv"),
        (0x14, Some(0x01)) => Some("sec"),
        (0x14, Some(0x10)) => Some("sei"),
        (0x14, Some(0x02)) => Some("sev"),
        _ => None,
    };
    if let Some(name) = flag_pair {
        return Some(mk(name, String::new(), InstrKind::Normal, None, 2));
    }

    // Inherent single bytes.
    let inherent: Option<(&str, InstrKind)> = match op {
        0x01 => Some(("mem", InstrKind::Normal)),
        0x0B => Some(("rti", InstrKind::Ret)),
        0x11 => Some(("ediv", InstrKind::Normal)),
        0x12 => Some(("mul", InstrKind::Normal)),
        0x13 => Some(("emul", InstrKind::Normal)),
        0x30 => Some(("pulx", InstrKind::Normal)),
        0x31 => Some(("puly", InstrKind::Normal)),
        0x32 => Some(("pula", InstrKind::Normal)),
        0x33 => Some(("pulb", InstrKind::Normal)),
        0x34 => Some(("pshx", InstrKind::Normal)),
        0x35 => Some(("pshy", InstrKind::Normal)),
        0x36 => Some(("psha", InstrKind::Normal)),
        0x37 => Some(("pshb", InstrKind::Normal)),
        0x3A => Some(("puld", InstrKind::Normal)),
        0x3B => Some(("pshd", InstrKind::Normal)),
        0x3D => Some(("rts", InstrKind::Ret)),
        0x3E => Some(("wai", InstrKind::Normal)),
        0x3F => Some(("swi", InstrKind::Normal)),
        0x40 => Some(("nega", InstrKind::Normal)),
        0x41 => Some(("coma", InstrKind::Normal)),
        0x42 => Some(("inca", InstrKind::Normal)),
        0x43 => Some(("deca", InstrKind::Normal)),
        0x44 => Some(("lsra", InstrKind::Normal)),
        0x45 => Some(("rola", InstrKind::Normal)),
        0x46 => Some(("rora", InstrKind::Normal)),
        0x47 => Some(("asra", InstrKind::Normal)),
        0x48 => Some(("asla", InstrKind::Normal)),
        0x49 => Some(("lsrd", InstrKind::Normal)),
        0x50 => Some(("negb", InstrKind::Normal)),
        0x51 => Some(("comb", InstrKind::Normal)),
        0x52 => Some(("incb", InstrKind::Normal)),
        0x53 => Some(("decb", InstrKind::Normal)),
        0x54 => Some(("lsrb", InstrKind::Normal)),
        0x55 => Some(("rolb", InstrKind::Normal)),
        0x56 => Some(("rorb", InstrKind::Normal)),
        0x57 => Some(("asrb", InstrKind::Normal)),
        0x58 => Some(("aslb", InstrKind::Normal)),
        0x87 => Some(("clra", InstrKind::Normal)),
        0x97 => Some(("tsta", InstrKind::Normal)),
        0xA7 => Some(("nop", InstrKind::Nop)),
        0xC7 => Some(("clrb", InstrKind::Normal)),
        0xD7 => Some(("tstb", InstrKind::Normal)),
        _ => None,
    };
    if let Some((name, kind)) = inherent {
        return Some(mk(name, String::new(), kind, None, 1));
    }

    // BSR rel8.
    if op == 0x07 {
        let off = *bytes.get(1)? as i8 as i64;
        let target = (addr as i64 + 2 + off) as u64;
        return Some(mk(
            "bsr",
            format!("0x{target:X}"),
            InstrKind::Call,
            Some(target),
            2,
        ));
    }

    // Short rel8 branches.
    if let Some(&(_, name)) = SHORT_BRANCH.iter().find(|(o, _)| *o == op) {
        let off = *bytes.get(1)? as i8 as i64;
        let target = (addr as i64 + 2 + off) as u64;
        let kind = if op == 0x20 {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return Some(mk(name, format!("0x{target:X}"), kind, Some(target), 2));
    }

    // JMP / JSR / LEA forms.
    match op {
        0x06 => {
            let a = imm16be(bytes, 1)?;
            return Some(mk(
                "jmp",
                format!("${a:04X}"),
                InstrKind::Jump,
                Some(a as u64),
                3,
            ));
        }
        0x05 => {
            let (operands, extra) = indexed(bytes, 1)?;
            return Some(mk("jmp", operands, InstrKind::Jump, None, 1 + extra));
        }
        0x16 => {
            let a = imm16be(bytes, 1)?;
            return Some(mk(
                "jsr",
                format!("${a:04X}"),
                InstrKind::Call,
                Some(a as u64),
                3,
            ));
        }
        0x17 => {
            let a = *bytes.get(1)?;
            return Some(mk(
                "jsr",
                format!("${a:02X}"),
                InstrKind::Call,
                Some(a as u64),
                2,
            ));
        }
        0x15 => {
            let (operands, extra) = indexed(bytes, 1)?;
            return Some(mk("jsr", operands, InstrKind::Call, None, 1 + extra));
        }
        0x19 | 0x1A | 0x1B => {
            let name = match op {
                0x19 => "leay",
                0x1A => "leax",
                _ => "leas",
            };
            let (operands, extra) = indexed(bytes, 1)?;
            return Some(mk(name, operands, InstrKind::Normal, None, 1 + extra));
        }
        _ => {}
    }

    // Memory read-modify-write: 0x60-69 indexed, 0x70-79 extended,
    // plus TST at 0xE7/0xF7.
    let rmw = match op & 0x0F {
        0x0 => Some("neg"),
        0x1 => Some("com"),
        0x2 => Some("inc"),
        0x3 => Some("dec"),
        0x4 => Some("lsr"),
        0x5 => Some("rol"),
        0x6 => Some("ror"),
        0x7 => Some("asr"),
        0x8 => Some("asl"),
        0x9 => Some("clr"),
        _ => None,
    };
    if let Some(name) = rmw {
        match op >> 4 {
            0x6 => {
                let (operands, extra) = indexed(bytes, 1)?;
                return Some(mk(name, operands, InstrKind::Normal, None, 1 + extra));
            }
            0x7 => {
                let a = imm16be(bytes, 1)?;
                return Some(mk(name, format!("${a:04X}"), InstrKind::Normal, None, 3));
            }
            _ => {}
        }
    }
    if op == 0xE7 {
        let (operands, extra) = indexed(bytes, 1)?;
        return Some(mk("tst", operands, InstrKind::Normal, None, 1 + extra));
    }
    if op == 0xF7 {
        let a = imm16be(bytes, 1)?;
        return Some(mk("tst", format!("${a:04X}"), InstrKind::Normal, None, 3));
    }

    // Stores: 0x5A-5F direct, 0x6A-6F indexed, 0x7A-7F extended.
    let store = match op & 0x0F {
        0xA => Some("staa"),
        0xB => Some("stab"),
        0xC => Some("std"),
        0xD => Some("sty"),
        0xE => Some("stx"),
        0xF => Some("sts"),
        _ => None,
    };
    if let Some(name) = store {
        match op >> 4 {
            0x5 => {
                let a = *bytes.get(1)?;
                return Some(mk(name, format!("${a:02X}"), InstrKind::Normal, None, 2));
            }
            0x6 => {
                let (operands, extra) = indexed(bytes, 1)?;
                return Some(mk(name, operands, InstrKind::Normal, None, 1 + extra));
            }
            0x7 => {
                let a = imm16be(bytes, 1)?;
                return Some(mk(name, format!("${a:04X}"), InstrKind::Normal, None, 3));
            }
            _ => {}
        }
    }

    // 16-bit operand groups. High nibble class (after subtracting
    // 8 for the 8-B rows, 0xC for the C-F rows) selects the mode:
    // 0 = imm16, 1 = direct8, 2 = indexed, 3 = extended16.
    let name16: Option<&str> = match op {
        0x83 | 0x93 | 0xA3 | 0xB3 => Some("subd"),
        0xC3 | 0xD3 | 0xE3 | 0xF3 => Some("addd"),
        0x8C | 0x9C | 0xAC | 0xBC => Some("cpd"),
        0x8D | 0x9D | 0xAD | 0xBD => Some("cpy"),
        0x8E | 0x9E | 0xAE | 0xBE => Some("cpx"),
        0xCC | 0xDC | 0xEC | 0xFC => Some("ldd"),
        0xCD | 0xDD | 0xED | 0xFD => Some("ldy"),
        0xCE | 0xDE | 0xEE | 0xFE => Some("ldx"),
        0xCF | 0xDF | 0xEF | 0xFF => Some("lds"),
        _ => None,
    };
    if let Some(name) = name16 {
        let hi = op >> 4;
        let class = if hi >= 0xC { hi - 0xC } else { hi - 0x8 };
        let (operands, n) = match class {
            0 => {
                let v = imm16be(bytes, 1)?;
                (format!("#${v:04X}"), 3)
            }
            1 => {
                let a = *bytes.get(1)?;
                (format!("${a:02X}"), 2)
            }
            2 => {
                let (text, extra) = indexed(bytes, 1)?;
                (text, 1 + extra)
            }
            _ => {
                let a = imm16be(bytes, 1)?;
                (format!("${a:04X}"), 3)
            }
        };
        return Some(mk(name, operands, InstrKind::Normal, None, n));
    }

    // 8-bit accumulator groups. A rows 0x80-0xBB, B rows 0xC0-0xFB;
    // imm / direct / indexed / extended by high nibble within the
    // row block. Low nibbles 3 and C-F are the 16-bit groups above,
    // 7 is the inherent slot (clra/tsta/nop/exg, clrb/tstb/tst).
    let low = op & 0xF;
    let name8: Option<&str> = match low {
        0x0 => Some(if op < 0xC0 { "suba" } else { "subb" }),
        0x1 => Some(if op < 0xC0 { "cmpa" } else { "cmpb" }),
        0x2 => Some(if op < 0xC0 { "sbca" } else { "sbcb" }),
        0x4 => Some(if op < 0xC0 { "anda" } else { "andb" }),
        0x5 => Some(if op < 0xC0 { "bita" } else { "bitb" }),
        0x6 => Some(if op < 0xC0 { "ldaa" } else { "ldab" }),
        0x8 => Some(if op < 0xC0 { "eora" } else { "eorb" }),
        0x9 => Some(if op < 0xC0 { "adca" } else { "adcb" }),
        0xA => Some(if op < 0xC0 { "oraa" } else { "orab" }),
        0xB => Some(if op < 0xC0 { "adda" } else { "addb" }),
        _ => None,
    };
    if op >= 0x80 {
        if let Some(name) = name8 {
            let hi = op >> 4;
            let class = if hi >= 0xC { hi - 0xC } else { hi - 0x8 };
            let (operands, n) = match class {
                0 => {
                    let v = *bytes.get(1)?;
                    (format!("#${v:02X}"), 2)
                }
                1 => {
                    let a = *bytes.get(1)?;
                    (format!("${a:02X}"), 2)
                }
                2 => {
                    let (text, extra) = indexed(bytes, 1)?;
                    (text, 1 + extra)
                }
                _ => {
                    let a = imm16be(bytes, 1)?;
                    (format!("${a:04X}"), 3)
                }
            };
            return Some(mk(name, operands, InstrKind::Normal, None, n));
        }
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
