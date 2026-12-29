//! MOS 6502 decoder: the full official opcode table (151 opcodes,
//! 56 mnemonics). The 105 illegal/undocumented opcodes have no entry
//! below and sweep as one-byte `.inst` lines.
//!
//! Addressing modes and lengths: implied/accumulator 1, immediate /
//! zero-page / zero-page,X / zero-page,Y / (zp,X) / (zp),Y / relative
//! 2, absolute / absolute,X / absolute,Y / (absolute) 3. Absolute
//! operands are little-endian (`lo, hi`); relative operands are signed
//! 8-bit, taken from the address after the instruction. `BRK` lists as
//! one byte (the byte after it is its padding/signature byte).
//!
//! Operand text follows the usual 6502 manuals: `#$12`, `$12`,
//! `$1234,X`, `($12,X)`, `($12),Y`, `a` for the accumulator forms.

use crate::model::{InstrKind, Instruction};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Imp,
    Acc,
    Imm,
    Zp,
    Zpx,
    Zpy,
    Abs,
    AbsX,
    AbsY,
    Ind,
    Izx,
    Izy,
    Rel,
}

fn mode_len(mode: Mode) -> usize {
    match mode {
        Mode::Imp | Mode::Acc => 1,
        Mode::Abs | Mode::AbsX | Mode::AbsY | Mode::Ind => 3,
        _ => 2,
    }
}

/// Official opcode -> (mnemonic, mode). Absent = illegal/undocumented.
pub fn opcode(op: u8) -> Option<(&'static str, Mode)> {
    use Mode::*;
    Some(match op {
        // ADC
        0x69 => ("adc", Imm),
        0x65 => ("adc", Zp),
        0x75 => ("adc", Zpx),
        0x6D => ("adc", Abs),
        0x7D => ("adc", AbsX),
        0x79 => ("adc", AbsY),
        0x61 => ("adc", Izx),
        0x71 => ("adc", Izy),
        // AND
        0x29 => ("and", Imm),
        0x25 => ("and", Zp),
        0x35 => ("and", Zpx),
        0x2D => ("and", Abs),
        0x3D => ("and", AbsX),
        0x39 => ("and", AbsY),
        0x21 => ("and", Izx),
        0x31 => ("and", Izy),
        // ASL
        0x0A => ("asl", Acc),
        0x06 => ("asl", Zp),
        0x16 => ("asl", Zpx),
        0x0E => ("asl", Abs),
        0x1E => ("asl", AbsX),
        // branches (relative) and BIT/BRK
        0x90 => ("bcc", Rel),
        0xB0 => ("bcs", Rel),
        0xF0 => ("beq", Rel),
        0x24 => ("bit", Zp),
        0x2C => ("bit", Abs),
        0x30 => ("bmi", Rel),
        0xD0 => ("bne", Rel),
        0x10 => ("bpl", Rel),
        0x00 => ("brk", Imp),
        0x50 => ("bvc", Rel),
        0x70 => ("bvs", Rel),
        // flag clears/sets
        0x18 => ("clc", Imp),
        0xD8 => ("cld", Imp),
        0x58 => ("cli", Imp),
        0xB8 => ("clv", Imp),
        // CMP / CPX / CPY
        0xC9 => ("cmp", Imm),
        0xC5 => ("cmp", Zp),
        0xD5 => ("cmp", Zpx),
        0xCD => ("cmp", Abs),
        0xDD => ("cmp", AbsX),
        0xD9 => ("cmp", AbsY),
        0xC1 => ("cmp", Izx),
        0xD1 => ("cmp", Izy),
        0xE0 => ("cpx", Imm),
        0xE4 => ("cpx", Zp),
        0xEC => ("cpx", Abs),
        0xC0 => ("cpy", Imm),
        0xC4 => ("cpy", Zp),
        0xCC => ("cpy", Abs),
        // DEC / DEX / DEY
        0xC6 => ("dec", Zp),
        0xD6 => ("dec", Zpx),
        0xCE => ("dec", Abs),
        0xDE => ("dec", AbsX),
        0xCA => ("dex", Imp),
        0x88 => ("dey", Imp),
        // EOR
        0x49 => ("eor", Imm),
        0x45 => ("eor", Zp),
        0x55 => ("eor", Zpx),
        0x4D => ("eor", Abs),
        0x5D => ("eor", AbsX),
        0x59 => ("eor", AbsY),
        0x41 => ("eor", Izx),
        0x51 => ("eor", Izy),
        // INC / INX / INY
        0xE6 => ("inc", Zp),
        0xF6 => ("inc", Zpx),
        0xEE => ("inc", Abs),
        0xFE => ("inc", AbsX),
        0xE8 => ("inx", Imp),
        0xC8 => ("iny", Imp),
        // JMP / JSR
        0x4C => ("jmp", Abs),
        0x6C => ("jmp", Ind),
        0x20 => ("jsr", Abs),
        // LDA
        0xA9 => ("lda", Imm),
        0xA5 => ("lda", Zp),
        0xB5 => ("lda", Zpx),
        0xAD => ("lda", Abs),
        0xBD => ("lda", AbsX),
        0xB9 => ("lda", AbsY),
        0xA1 => ("lda", Izx),
        0xB1 => ("lda", Izy),
        // LDX (zero-page,Y / absolute,Y - the "other" index register)
        0xA2 => ("ldx", Imm),
        0xA6 => ("ldx", Zp),
        0xB6 => ("ldx", Zpy),
        0xAE => ("ldx", Abs),
        0xBE => ("ldx", AbsY),
        // LDY
        0xA0 => ("ldy", Imm),
        0xA4 => ("ldy", Zp),
        0xB4 => ("ldy", Zpx),
        0xAC => ("ldy", Abs),
        0xBC => ("ldy", AbsX),
        // LSR
        0x4A => ("lsr", Acc),
        0x46 => ("lsr", Zp),
        0x56 => ("lsr", Zpx),
        0x4E => ("lsr", Abs),
        0x5E => ("lsr", AbsX),
        0xEA => ("nop", Imp),
        // ORA
        0x09 => ("ora", Imm),
        0x05 => ("ora", Zp),
        0x15 => ("ora", Zpx),
        0x0D => ("ora", Abs),
        0x1D => ("ora", AbsX),
        0x19 => ("ora", AbsY),
        0x01 => ("ora", Izx),
        0x11 => ("ora", Izy),
        // stack push/pull
        0x48 => ("pha", Imp),
        0x08 => ("php", Imp),
        0x68 => ("pla", Imp),
        0x28 => ("plp", Imp),
        // ROL / ROR
        0x2A => ("rol", Acc),
        0x26 => ("rol", Zp),
        0x36 => ("rol", Zpx),
        0x2E => ("rol", Abs),
        0x3E => ("rol", AbsX),
        0x6A => ("ror", Acc),
        0x66 => ("ror", Zp),
        0x76 => ("ror", Zpx),
        0x6E => ("ror", Abs),
        0x7E => ("ror", AbsX),
        // returns
        0x40 => ("rti", Imp),
        0x60 => ("rts", Imp),
        // SBC
        0xE9 => ("sbc", Imm),
        0xE5 => ("sbc", Zp),
        0xF5 => ("sbc", Zpx),
        0xED => ("sbc", Abs),
        0xFD => ("sbc", AbsX),
        0xF9 => ("sbc", AbsY),
        0xE1 => ("sbc", Izx),
        0xF1 => ("sbc", Izy),
        // flag sets
        0x38 => ("sec", Imp),
        0xF8 => ("sed", Imp),
        0x78 => ("sei", Imp),
        // STA (no immediate form)
        0x85 => ("sta", Zp),
        0x95 => ("sta", Zpx),
        0x8D => ("sta", Abs),
        0x9D => ("sta", AbsX),
        0x99 => ("sta", AbsY),
        0x81 => ("sta", Izx),
        0x91 => ("sta", Izy),
        // STX (zero-page,Y; no absolute,Y) / STY
        0x86 => ("stx", Zp),
        0x96 => ("stx", Zpy),
        0x8E => ("stx", Abs),
        0x84 => ("sty", Zp),
        0x94 => ("sty", Zpx),
        0x8C => ("sty", Abs),
        // transfers
        0xAA => ("tax", Imp),
        0xA8 => ("tay", Imp),
        0xBA => ("tsx", Imp),
        0x8A => ("txa", Imp),
        0x9A => ("txs", Imp),
        0x98 => ("tya", Imp),
        _ => return None,
    })
}

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let (mnemonic, mode) = opcode(*bytes.first()?)?;
    let n = mode_len(mode);
    if bytes.len() < n {
        return None;
    }
    let b1 = if n > 1 { bytes[1] } else { 0 };
    let word = if n == 3 {
        u16::from_le_bytes([bytes[1], bytes[2]])
    } else {
        0
    };
    let rel_target = (addr as i64)
        .wrapping_add(2)
        .wrapping_add(i64::from(b1 as i8)) as u64;
    let (operands, kind, target) = match mode {
        Mode::Imp => (String::new(), InstrKind::Normal, None),
        Mode::Acc => ("a".to_string(), InstrKind::Normal, None),
        Mode::Imm => (format!("#${b1:02X}"), InstrKind::Normal, None),
        Mode::Zp => (format!("${b1:02X}"), InstrKind::Normal, None),
        Mode::Zpx => (format!("${b1:02X},X"), InstrKind::Normal, None),
        Mode::Zpy => (format!("${b1:02X},Y"), InstrKind::Normal, None),
        Mode::Abs => (
            format!("${word:04X}"),
            InstrKind::Normal,
            Some(u64::from(word)),
        ),
        Mode::AbsX => (format!("${word:04X},X"), InstrKind::Normal, None),
        Mode::AbsY => (format!("${word:04X},Y"), InstrKind::Normal, None),
        Mode::Ind => (format!("(${word:04X})"), InstrKind::Normal, None),
        Mode::Izx => (format!("(${b1:02X},X)"), InstrKind::Normal, None),
        Mode::Izy => (format!("(${b1:02X}),Y"), InstrKind::Normal, None),
        Mode::Rel => (
            format!("${rel_target:04X}"),
            InstrKind::CondJump,
            Some(rel_target),
        ),
    };
    // Control flow overrides the plain mode defaults above. BRK is an
    // interrupt, not a return, so it stays Normal; the indirect JMP
    // has no known target (its operand is a pointer).
    let (kind, target) = match mnemonic {
        "jmp" if mode == Mode::Abs => (InstrKind::Jump, Some(u64::from(word))),
        "jmp" => (InstrKind::Jump, None),
        "jsr" => (InstrKind::Call, Some(u64::from(word))),
        "rts" | "rti" => (InstrKind::Ret, None),
        "nop" => (InstrKind::Nop, None),
        _ => (kind, target),
    };
    // `target` for a plain absolute memory operand is not a branch
    // target; only jmp/jsr/branches carry one into the listing.
    let target = match mnemonic {
        "jmp" | "jsr" => target,
        _ if mode == Mode::Rel => target,
        _ => None,
    };
    let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
    i.kind = kind;
    i.target = target;
    Some((i, n))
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
                // Illegal opcode, or an instruction truncated by the
                // end of the buffer: one `.inst` byte, then resync.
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
