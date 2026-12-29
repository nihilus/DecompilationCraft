//! National Semiconductor CompactRISC CR16A/B subset decoder.
//!
//! Encoding from the CR16A Programmer's Reference Manual, Appendix A
//! (Table A-4), fetched and read for this decoder. Layout of the
//! first word (all instructions are word aligned, 2 or 4 bytes):
//! bits15-14 are the format class (00 = short/medium immediate,
//! 01 = register-register or special, 10 = load, 11 = store),
//! bit13 is the length bit `i` (0 = byte, 1 = word), bits12-9 are a
//! second opcode nibble (or displacement bits), bits8-5 an operand
//! (dest/cond/link/proc reg), bits4-1 another operand (src/base/
//! target), bit0 a form bit. Registers: r0-r13, ra (14), sp (15).
//!
//! The medium-immediate form reuses imm5 = 0b10001 (the otherwise
//! unencodable -15) and carries a signed 16-bit immediate word.
//! Short branches are bits15-13 = 010 with a signed 9-bit even
//! displacement (bits12-9 = d8-d5, bits4-0 = d4-d0, d0 = 0); the
//! target is the branch instruction's own address plus the
//! displacement (manual chapter 5 examples: `bne *+16` at 0x9FF0
//! goes to 0xA000). Medium branches and BAL are the 4-byte forms
//! with bits15-9 = 0001010 / 0011010, d16 in bit4, bits3-1 = 111.
//!
//! This is the CR16A/B encoding; CR16C (Ghidra's enabled CR16
//! language, GNU binutils `cr16`) uses a different hi-byte opcode
//! map with up to 6-byte instructions and is not decoded here.
//! There is no plain `ret` in CR16A/B (only `retx`), no sbit/cbit,
//! and load/store mnemonics are `loadb/loadw/storb/storw`.
//! Reserved encodings from manual Table A-2 stay `.dw`.

use crate::model::{InstrKind, Instruction};

const COND: [&str; 14] = [
    "eq", "ne", "cs", "cc", "hi", "ls", "gt", "le", "fs", "fc", "lo", "hs", "lt", "ge",
];

pub fn reg(n: u16) -> String {
    match n & 0xf {
        14 => "ra".into(),
        15 => "sp".into(),
        v => format!("r{v}"),
    }
}

fn procreg(n: u16) -> String {
    match n & 0xf {
        1 => "psr".into(),
        3 => "intbase".into(),
        11 => "isp".into(),
        v => format!("pr{v}"),
    }
}

fn sext(v: u16, bits: u32) -> i64 {
    let shift = 16 - bits;
    ((v << shift) as i16 >> shift) as i64
}

/// ALU opcode nibble (bits12-9) -> base mnemonic, manual Table A-4.
fn alu_name(opc: u16) -> Option<&'static str> {
    Some(match opc {
        0x0 => "add",
        0x1 => "addu",
        0x3 => "mul",
        0x4 => "ashu",
        0x5 => "lsh",
        0x6 => "xor",
        0x7 => "cmp",
        0x8 => "and",
        0x9 => "addc",
        0xc => "mov",
        0xd => "subc",
        0xe => "or",
        0xf => "sub",
        _ => return None,
    })
}

fn word2(bytes: &[u8], le: bool) -> Option<u16> {
    let s = bytes.get(2..4)?;
    Some(if le {
        u16::from_le_bytes(s.try_into().unwrap())
    } else {
        u16::from_be_bytes(s.try_into().unwrap())
    })
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let w = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
    if !le {
        let wbe = u16::from_be_bytes(bytes.get(..2)?.try_into().ok()?);
        return decode_word(wbe, addr, bytes, le);
    }
    decode_word(w, addr, bytes, le)
}

fn mk(
    addr: u64,
    chunk: &[u8],
    mnemonic: String,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
) -> (Instruction, usize) {
    let mut i = Instruction::new(addr, chunk.to_vec(), &mnemonic, &operands);
    i.kind = kind;
    i.target = target;
    let n = chunk.len();
    (i, n)
}

fn decode_word(w: u16, addr: u64, bytes: &[u8], le: bool) -> Option<(Instruction, usize)> {
    let class = w >> 14;
    let lenbit = (w >> 13) & 1;
    let opc = (w >> 9) & 0xf;
    let dst = (w >> 5) & 0xf;
    let src = (w >> 1) & 0xf;
    let b0 = w & 1;
    let suffix = if lenbit == 1 { "w" } else { "b" };

    // Exact no-operand words (manual Table A-4, miscellaneous).
    match w {
        0x0200 => {
            return Some(mk(
                addr,
                &bytes[..2],
                "nop".into(),
                String::new(),
                InstrKind::Nop,
                None,
            ));
        }
        0x79fe => {
            return Some(mk(
                addr,
                &bytes[..2],
                "retx".into(),
                String::new(),
                InstrKind::Ret,
                None,
            ));
        }
        0x7dde => {
            return Some(mk(
                addr,
                &bytes[..2],
                "di".into(),
                String::new(),
                InstrKind::Normal,
                None,
            ));
        }
        0x7dfe => {
            return Some(mk(
                addr,
                &bytes[..2],
                "ei".into(),
                String::new(),
                InstrKind::Normal,
                None,
            ));
        }
        0x7ffe => {
            return Some(mk(
                addr,
                &bytes[..2],
                "wait".into(),
                String::new(),
                InstrKind::Normal,
                None,
            ));
        }
        _ => {}
    }

    // Load (10) / store (11): bits12-11 (+bit0) select the form.
    if class >= 2 {
        let name = format!("{}{}", if class == 2 { "load" } else { "stor" }, suffix);
        let hi2 = (w >> 11) & 0x3;
        let regop = reg(dst);
        // Short relative: bits12-9 = disp d4-d1, bit0 = d0. The
        // medium/far/absolute forms have bits12-11 = 10/11 with
        // bit0 = 1 (short displacements >= 16 are even, so d0 = 0
        // there and the forms never collide).
        if !(hi2 >= 2 && b0 == 1) {
            let short_disp = (((w >> 9) & 0xf) << 1) | (w & 1);
            let mem = format!("{short_disp}({})", reg(src));
            let operands = if class == 2 {
                format!("{mem}, {regop}")
            } else {
                format!("{regop}, {mem}")
            };
            return Some(mk(
                addr,
                &bytes[..2],
                name,
                operands,
                InstrKind::Normal,
                None,
            ));
        }
        // Medium relative (bits12-11 = 10, b0 = 1): disp18 in word2.
        // Far-relative (11, base != 1111) and absolute (11, base = 1111).
        let w2 = word2(bytes, le)?;
        let dhi = (w >> 9) & 0x3;
        let disp18 = ((dhi as u32) << 16) | w2 as u32;
        let mem = if hi2 == 3 && src == 15 {
            format!("0x{disp18:X}")
        } else if hi2 == 3 {
            let base = src & 0xf;
            format!("0x{disp18:X}({},{})", reg(base + 1), reg(base))
        } else {
            format!("0x{disp18:X}({})", reg(src))
        };
        let operands = if class == 2 {
            format!("{mem}, {regop}")
        } else {
            format!("{regop}, {mem}")
        };
        return Some(mk(
            addr,
            &bytes[..4],
            name,
            operands,
            InstrKind::Normal,
            None,
        ));
    }

    // Jump-register forms: bits15-9 = 0101010 (jcond/jump),
    // 0111010 (jal), both with bit0 = 1.
    if w >> 9 == 0b0101010 && b0 == 1 {
        if dst == 15 {
            return None;
        }
        let (name, kind) = if dst == 14 {
            ("jump".to_string(), InstrKind::Jump)
        } else {
            (format!("j{}", COND[dst as usize]), InstrKind::CondJump)
        };
        return Some(mk(
            addr,
            &bytes[..2],
            name,
            reg(src).to_string(),
            kind,
            None,
        ));
    }
    if w >> 9 == 0b0111010 && b0 == 1 {
        return Some(mk(
            addr,
            &bytes[..2],
            "jal".into(),
            format!("{}, {}", reg(dst), reg(src)),
            InstrKind::Call,
            None,
        ));
    }

    // Short branch: bits15-13 = 010, bit0 = d0 = 0.
    if w >> 13 == 0b010 && b0 == 0 {
        let raw = (((w >> 9) & 0xf) << 5) | (w & 0x1f);
        let disp = sext(raw, 9);
        let target = (addr as i64 + disp) as u64;
        let (name, kind) = if dst == 14 {
            ("br".to_string(), InstrKind::Jump)
        } else if dst == 15 {
            return None;
        } else {
            (format!("b{}", COND[dst as usize]), InstrKind::CondJump)
        };
        return Some(mk(
            addr,
            &bytes[..2],
            name,
            format!("0x{target:X}"),
            kind,
            Some(target),
        ));
    }

    // Medium branch / BAL: bits15-9 = 0001010 / 0011010, bits3-1 = 111.
    if (w >> 9 == 0b0001010 || w >> 9 == 0b0011010) && (w >> 1) & 0x7 == 7 && b0 == 0 {
        let w2 = word2(bytes, le)?;
        let raw17 = (((w >> 4) & 1) as u32) << 16 | w2 as u32;
        let disp = ((raw17 << 15) as i32 >> 15) as i64;
        let target = (addr as i64 + disp) as u64;
        if w >> 9 == 0b0011010 {
            return Some(mk(
                addr,
                &bytes[..4],
                "bal".into(),
                format!("{}, 0x{target:X}", reg(dst)),
                InstrKind::Call,
                Some(target),
            ));
        }
        let (name, kind) = if dst == 14 {
            ("br".to_string(), InstrKind::Jump)
        } else if dst == 15 {
            return None;
        } else {
            (format!("b{}", COND[dst as usize]), InstrKind::CondJump)
        };
        return Some(mk(
            addr,
            &bytes[..4],
            name,
            format!("0x{target:X}"),
            kind,
            Some(target),
        ));
    }

    // Special-operand forms: class 01, i = 1, bit0 = 0.
    if class == 1 && lenbit == 1 && b0 == 0 {
        match opc {
            0x0 => {
                return Some(mk(
                    addr,
                    &bytes[..2],
                    "lpr".into(),
                    format!("{}, {}", reg(src), procreg(dst)),
                    InstrKind::Normal,
                    None,
                ));
            }
            0x1 => {
                return Some(mk(
                    addr,
                    &bytes[..2],
                    "spr".into(),
                    format!("{}, {}", procreg(dst), reg(src)),
                    InstrKind::Normal,
                    None,
                ));
            }
            0x4 => {
                return Some(mk(
                    addr,
                    &bytes[..2],
                    "movxb".into(),
                    format!("{}, {}", reg(src), reg(dst)),
                    InstrKind::Normal,
                    None,
                ));
            }
            0x5 => {
                return Some(mk(
                    addr,
                    &bytes[..2],
                    "movzb".into(),
                    format!("{}, {}", reg(src), reg(dst)),
                    InstrKind::Normal,
                    None,
                ));
            }
            0x7 => {
                if dst > 13 {
                    return None;
                }
                return Some(mk(
                    addr,
                    &bytes[..2],
                    format!("s{}", COND[dst as usize]),
                    reg(src).to_string(),
                    InstrKind::Normal,
                    None,
                ));
            }
            0xd if dst == 15 => {
                let vecname = match src {
                    5 => "svc".to_string(),
                    6 => "dvz".to_string(),
                    7 => "flg".to_string(),
                    8 => "bpt".to_string(),
                    10 => "und".to_string(),
                    v => v.to_string(),
                };
                return Some(mk(
                    addr,
                    &bytes[..2],
                    "excp".into(),
                    vecname,
                    InstrKind::Normal,
                    None,
                ));
            }
            _ => return None,
        }
    }

    // Register-register ALU: class 01, bit0 = 1.
    if class == 1 && b0 == 1 {
        if opc == 0xb {
            // tbit register form is word-only (Table A-2).
            if lenbit != 1 {
                return None;
            }
            return Some(mk(
                addr,
                &bytes[..2],
                "tbit".into(),
                format!("{}, {}", reg(src), reg(dst)),
                InstrKind::Normal,
                None,
            ));
        }
        let name = alu_name(opc)?;
        return Some(mk(
            addr,
            &bytes[..2],
            format!("{name}{suffix}"),
            format!("{}, {}", reg(src), reg(dst)),
            InstrKind::Normal,
            None,
        ));
    }

    // Immediate forms: class 00.
    if class == 0 {
        // tbit immediate: i = 1, bit0 = 0, bit number in bits4-1.
        if opc == 0xb {
            if lenbit != 1 || b0 != 0 {
                return None;
            }
            return Some(mk(
                addr,
                &bytes[..2],
                "tbit".into(),
                format!("{}, {}", src, reg(dst)),
                InstrKind::Normal,
                None,
            ));
        }
        let name = alu_name(opc)?;
        // Medium immediate: low5 = 0b10001 reuses the -15 slot.
        if w & 0x1f == 0b10001 {
            let w2 = word2(bytes, le)?;
            let imm = w2 as i16 as i64;
            return Some(mk(
                addr,
                &bytes[..4],
                format!("{name}{suffix}"),
                format!("{}, {}", crate::model::fmt_imm(imm), reg(dst)),
                InstrKind::Normal,
                None,
            ));
        }
        let imm = sext(w & 0x1f, 5);
        return Some(mk(
            addr,
            &bytes[..2],
            format!("{name}{suffix}"),
            format!("{}, {}", crate::model::fmt_imm(imm), reg(dst)),
            InstrKind::Normal,
            None,
        ));
    }

    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) if n >= 2 => {
                out.push(ins);
                off += n;
            }
            _ => {
                let chunk = &bytes[off..off + 2];
                let w = if le {
                    u16::from_le_bytes(chunk.try_into().unwrap())
                } else {
                    u16::from_be_bytes(chunk.try_into().unwrap())
                };
                out.push(Instruction::new(
                    addr,
                    chunk.to_vec(),
                    &format!(".dw 0x{w:04X}"),
                    "",
                ));
                off += 2;
            }
        }
    }
    out
}
