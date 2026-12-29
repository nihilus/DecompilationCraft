//! Motorola MC6800 decoder: the main (197-opcode) table from the
//! MC6800 programming reference manual, Table 3-1. The 59 unassigned
//! codes have no entry and sweep as one-byte `.inst` lines.
//!
//! The table is regular, so it is decoded by its rows rather than as
//! 197 match arms (row = high nibble, from the manual):
//!
//! ```text
//! 0x: inherent controls        4x/5x: NEG..CLR accumulator A/B
//! 1x: SBA CBA TAB TBA DAA ABA  6x/7x: same, indexed / extended
//! 2x: branches (relative)      8x-Bx: accumulator-A ops + CPX/JSR/LDS/STS
//! 3x: TSX INS PUL DES TXS PSH  Cx-Fx: accumulator-B ops + LDX/STX
//!     RTS RTI WAI SWI
//! ```
//!
//! Mode lengths: inherent/accumulator 1, immediate-8/direct/indexed/
//! relative 2, immediate-16 (CPX/LDS/LDX) and extended 3. 16-bit
//! operands are big-endian (`hi, lo`). Mnemonics carry the accumulator
//! letter, the manual's assembler form: `LDAA #$12` (86), `ADDB $1234`.
//! The indexed offset is unsigned: `$12,X`. Relative targets are
//! signed 8-bit from the address after the instruction.

use crate::model::{InstrKind, Instruction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Imm8,
    Imm16,
    Dir,
    Idx,
    Ext,
}

/// Single-operand ops by low nibble (rows 4x-7x): NEG COM LSR ROR ASR
/// ASL ROL DEC INC TST CLR, with JMP at 6E/7E handled separately.
const SINGLE: [&str; 16] = [
    "neg", "", "", "com", "lsr", "", "ror", "asr", "asl", "rol", "dec", "", "inc", "tst", "", "clr",
];

/// Accumulator ops by low nibble (rows 8x-Fx, columns 0xB and below):
/// SUB CMP SBC (unused) AND BIT LDA STA EOR ADC ORA ADD.
const ACC_OPS: [&str; 16] = [
    "sub", "cmp", "sbc", "", "and", "bit", "lda", "sta", "eor", "adc", "ora", "add", "", "", "", "",
];

/// Branch mnemonics by opcode, rows 2x (0x21 is unassigned on the
/// 6800; 0x8D BSR is the odd one out, in the immediate row).
fn branch(op: u8) -> Option<(&'static str, InstrKind)> {
    Some(match op {
        0x20 => ("bra", InstrKind::Jump),
        0x22 => ("bhi", InstrKind::CondJump),
        0x23 => ("bls", InstrKind::CondJump),
        0x24 => ("bcc", InstrKind::CondJump),
        0x25 => ("bcs", InstrKind::CondJump),
        0x26 => ("bne", InstrKind::CondJump),
        0x27 => ("beq", InstrKind::CondJump),
        0x28 => ("bvc", InstrKind::CondJump),
        0x29 => ("bvs", InstrKind::CondJump),
        0x2A => ("bpl", InstrKind::CondJump),
        0x2B => ("bmi", InstrKind::CondJump),
        0x2C => ("bge", InstrKind::CondJump),
        0x2D => ("blt", InstrKind::CondJump),
        0x2E => ("bgt", InstrKind::CondJump),
        0x2F => ("ble", InstrKind::CondJump),
        0x8D => ("bsr", InstrKind::Call),
        _ => return None,
    })
}

pub fn inherent(op: u8) -> Option<(&'static str, InstrKind)> {
    Some(match op {
        0x01 => ("nop", InstrKind::Nop),
        0x06 => ("tap", InstrKind::Normal),
        0x07 => ("tpa", InstrKind::Normal),
        0x08 => ("inx", InstrKind::Normal),
        0x09 => ("dex", InstrKind::Normal),
        0x0A => ("clv", InstrKind::Normal),
        0x0B => ("sev", InstrKind::Normal),
        0x0C => ("clc", InstrKind::Normal),
        0x0D => ("sec", InstrKind::Normal),
        0x0E => ("cli", InstrKind::Normal),
        0x0F => ("sei", InstrKind::Normal),
        0x10 => ("sba", InstrKind::Normal),
        0x11 => ("cba", InstrKind::Normal),
        0x16 => ("tab", InstrKind::Normal),
        0x17 => ("tba", InstrKind::Normal),
        0x19 => ("daa", InstrKind::Normal),
        0x1B => ("aba", InstrKind::Normal),
        0x30 => ("tsx", InstrKind::Normal),
        0x31 => ("ins", InstrKind::Normal),
        0x32 => ("pula", InstrKind::Normal),
        0x33 => ("pulb", InstrKind::Normal),
        0x34 => ("des", InstrKind::Normal),
        0x35 => ("txs", InstrKind::Normal),
        0x36 => ("psha", InstrKind::Normal),
        0x37 => ("pshb", InstrKind::Normal),
        0x39 => ("rts", InstrKind::Ret),
        0x3B => ("rti", InstrKind::Ret),
        0x3E => ("wai", InstrKind::Normal),
        0x3F => ("swi", InstrKind::Normal),
        _ => return None,
    })
}

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some((i, n))
    };
    let word_be = |bytes: &[u8]| -> u16 { u16::from_be_bytes([bytes[1], bytes[2]]) };

    // Relative branches, including BSR (8D).
    if let Some((mnemonic, kind)) = branch(op) {
        let rel = *bytes.get(1)? as i8;
        let target = (addr as i64).wrapping_add(2).wrapping_add(i64::from(rel)) as u64;
        return mk(mnemonic, format!("${target:04X}"), kind, Some(target), 2);
    }

    // One-byte inherent forms.
    if let Some((mnemonic, kind)) = inherent(op) {
        return mk(mnemonic, String::new(), kind, None, 1);
    }

    // Rows 4x-7x: single-operand NEG..CLR and JMP.
    if (0x40..=0x7F).contains(&op) {
        let row = op >> 4;
        let col = (op & 0xF) as usize;
        if col == 0xE && row >= 6 {
            // JMP indexed (6E) / extended (7E); no accumulator form.
            return match row {
                6 => mk(
                    "jmp",
                    format!("${:02X},X", *bytes.get(1)?),
                    InstrKind::Jump,
                    None,
                    2,
                ),
                _ => {
                    if bytes.len() < 3 {
                        return None;
                    }
                    let a = word_be(bytes);
                    mk(
                        "jmp",
                        format!("${a:04X}"),
                        InstrKind::Jump,
                        Some(u64::from(a)),
                        3,
                    )
                }
            };
        }
        let base = SINGLE[col];
        if base.is_empty() {
            return None;
        }
        let mnemonic = match row {
            4 => format!("{base}a"),
            5 => format!("{base}b"),
            _ => base.to_string(),
        };
        return match row {
            4 | 5 => mk(&mnemonic, String::new(), InstrKind::Normal, None, 1),
            6 => mk(
                &mnemonic,
                format!("${:02X},X", *bytes.get(1)?),
                InstrKind::Normal,
                None,
                2,
            ),
            _ => {
                if bytes.len() < 3 {
                    return None;
                }
                mk(
                    &mnemonic,
                    format!("${:04X}", word_be(bytes)),
                    InstrKind::Normal,
                    None,
                    3,
                )
            }
        };
    }

    // Rows 8x-Fx: accumulator A (8x-Bx) and B (Cx-Fx) groups. The mode
    // is the row within the group: immediate, direct, indexed, extended.
    if op >= 0x80 {
        let mode = match (op >> 4) & 0x3 {
            0 => Mode::Imm8,
            1 => Mode::Dir,
            2 => Mode::Idx,
            _ => Mode::Ext,
        };
        let col = (op & 0xF) as usize;
        let a_group = op < 0xC0;
        // Columns C-F are the index/stack/control ops, and differ by
        // group: A has CPX (C), JSR (D, indexed/extended), LDS (E),
        // STS (F, no immediate); B has LDX (E), STX (F, no immediate).
        let (mnemonic, mode): (String, Mode) = match (a_group, col) {
            (true, 0xC) => (
                "cpx".to_string(),
                if matches!(mode, Mode::Imm8) {
                    Mode::Imm16
                } else {
                    mode
                },
            ),
            (true, 0xD) if matches!(mode, Mode::Idx | Mode::Ext) => ("jsr".to_string(), mode),
            (true, 0xE) => (
                "lds".to_string(),
                if matches!(mode, Mode::Imm8) {
                    Mode::Imm16
                } else {
                    mode
                },
            ),
            (true, 0xF) if mode != Mode::Imm8 => ("sts".to_string(), mode),
            (false, 0xE) => (
                "ldx".to_string(),
                if matches!(mode, Mode::Imm8) {
                    Mode::Imm16
                } else {
                    mode
                },
            ),
            (false, 0xF) if mode != Mode::Imm8 => ("stx".to_string(), mode),
            (_, 0x0..=0xB) => {
                let base = ACC_OPS[col];
                // Column 3 unassigned; STA has no immediate form.
                if base.is_empty() || (col == 7 && mode == Mode::Imm8) {
                    return None;
                }
                (format!("{base}{}", if a_group { 'a' } else { 'b' }), mode)
            }
            _ => return None,
        };
        let n = match mode {
            Mode::Imm16 | Mode::Ext => 3,
            _ => 2,
        };
        if bytes.len() < n {
            return None;
        }
        let operands = match mode {
            Mode::Imm8 => format!("#${:02X}", bytes[1]),
            Mode::Imm16 => format!("#${:04X}", word_be(bytes)),
            Mode::Dir => format!("${:02X}", bytes[1]),
            Mode::Idx => format!("${:02X},X", bytes[1]),
            Mode::Ext => format!("${:04X}", word_be(bytes)),
        };
        let (kind, target) = if mnemonic == "jsr" {
            let t = if mode == Mode::Ext {
                Some(u64::from(word_be(bytes)))
            } else {
                None
            };
            (InstrKind::Call, t)
        } else {
            (InstrKind::Normal, None)
        };
        return mk(&mnemonic, operands, kind, target, n);
    }

    None
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n > 0 => {
                out.push(ins);
                off += n;
            }
            _ => {
                // Unassigned opcode, or truncated at the buffer end.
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
