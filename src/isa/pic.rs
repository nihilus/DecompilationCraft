//! Microchip PIC16 mid-range (PIC16F87x-class, 14-bit core) decoder.
//!
//! Each instruction is one 14-bit opcode stored in the low 14 bits
//! of a 16-bit little-endian storage unit (bits15-14 are ignored
//! here; with `le = false` the storage unit is read big-endian).
//! The sweep address advances by 2 per instruction, i.e. addresses
//! in this sweep are byte offsets into the 16-bit-unit stream.
//! File-register operands print the numeric 7-bit address `f`
//! (no SFR naming: the same bits name different registers on
//! different parts, and bank selection via RP0 is a runtime state
//! this stateless sweep does not model). The `d` bit of the
//! byte-oriented group prints as `w` (d=0) or `f` (d=1); the `b`
//! field of the bit-oriented group prints as a decimal bit number.
//! `btfsc`/`btfss`/`incfsz`/`decfsz` skip the next instruction:
//! they decode as `Normal` with no target, because the skipped
//! length depends on what follows.
//!
//! Encoding (Microchip PIC16F87x Instruction Set Summary; bits13-0):
//!
//! * Byte-oriented, bits13-8 opcode, bit7 d, bits6-0 f:
//!   000010 subwf, 000011 decf, 000100 iorwf, 000101 andwf,
//!   000110 xorwf, 000111 addwf, 001000 movf, 001001 comf,
//!   001010 incf, 001011 decfsz, 001100 rrf, 001101 rlf,
//!   001110 swapf, 001111 incfsz. Opcode 000001 with d=1 is clrf
//!   (no d shown) and with d=0, f=0 is clrw.
//! * Opcode 000000 with bit7=1 is movwf; with bit7=0 the low 7 bits
//!   select miscellany: 0x00 nop, 0x08 return, 0x09 retfie,
//!   0x63 sleep, 0x64 clrwdt (other values are reserved: `.inst`).
//! * Bit-oriented, bits13-10 = 0100 bcf, 0101 bsf, 0110 btfsc,
//!   0111 btfss; bits9-7 b, bits6-0 f.
//! * Literal/control, bits13-8: movlw 110000, retlw 110100,
//!   iorlw 111000, andlw 111001, xorlw 111010, k in bits7-0.
//!   Bits9-8 of movlw/retlw and bit8 of sublw/addlw are don't-care
//!   in the datasheet tables, so those four match on fewer bits:
//!   movlw (op & 0x3C00) == 0x3000, retlw == 0x3400,
//!   sublw (op & 0x3E00) == 0x3C00, addlw == 0x3E00 (the fully
//!   specified iorlw/andlw/xorlw at 0x38/0x39/0x3A do not overlap).
//! * call bits13-11 = 100, goto = 101; bits10-0 are an 11-bit word
//!   address k (PCLATH supplies the runtime high bits). The target
//!   reported here is in this sweep's byte address space:
//!   `target = base + 2*k`, and the operand prints that value, so a
//!   goto lands on the same instruction a sweep at `base` would
//!   list at index k. Callers who map ROM by word address should
//!   pass `base` as the byte address of word 0.
//!
//! Extended/enhanced PIC16 instructions (the second-word forms and
//! the `movff`/`lfsr` class do not exist on this core) and the
//! baseline-only TRIS/OPTION forms of the oldest parts are not
//! decoded; reserved patterns are `.inst`.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct PicIsa { pub little_endian: bool }
//! impl Isa for PicIsa {
//!     fn id(&self) -> &'static str { "pic" }
//!     fn name(&self) -> &'static str { "PIC16 (mid-range)" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         pic::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "pic" => PicIsa { little_endian: true }
//! // in names(): ("pic", "PIC16 (mid-range)")   (no "(stub)" suffix)
//! ```

use crate::model::{InstrKind, Instruction};

fn read_word(bytes: &[u8], le: bool) -> u16 {
    let b = [bytes[0], bytes[1]];
    if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

fn make(
    addr: u64,
    chunk: &[u8],
    mnemonic: &str,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut ins = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
    ins.kind = kind;
    ins.target = target;
    ins
}

pub fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
    Instruction::new(addr, chunk.to_vec(), ".inst", &hex)
}

fn decode(word: u16, addr: u64, base: u64, chunk: &[u8]) -> Option<Instruction> {
    let op = word & 0x3fff;
    let f = op & 0x7f;
    let d = if op & 0x80 != 0 { "f" } else { "w" };
    let byteop = |name: &str| {
        make(
            addr,
            chunk,
            name,
            format!("0x{f:02X}, {d}"),
            InstrKind::Normal,
            None,
        )
    };
    match op >> 8 {
        // Byte-oriented group, bits13-8 opcode.
        0x00 => {
            if op & 0x80 != 0 {
                // movwf f: 000000 1 fffffff
                Some(make(
                    addr,
                    chunk,
                    "movwf",
                    format!("0x{f:02X}"),
                    InstrKind::Normal,
                    None,
                ))
            } else {
                match op & 0x7f {
                    0x00 => Some(make(
                        addr,
                        chunk,
                        "nop",
                        String::new(),
                        InstrKind::Nop,
                        None,
                    )),
                    0x08 => Some(make(
                        addr,
                        chunk,
                        "return",
                        String::new(),
                        InstrKind::Ret,
                        None,
                    )),
                    0x09 => Some(make(
                        addr,
                        chunk,
                        "retfie",
                        String::new(),
                        InstrKind::Ret,
                        None,
                    )),
                    0x63 => Some(make(
                        addr,
                        chunk,
                        "sleep",
                        String::new(),
                        InstrKind::Normal,
                        None,
                    )),
                    0x64 => Some(make(
                        addr,
                        chunk,
                        "clrwdt",
                        String::new(),
                        InstrKind::Normal,
                        None,
                    )),
                    _ => None,
                }
            }
        }
        0x01 => {
            if op & 0x80 != 0 {
                // clrf f: 000001 1 fffffff
                Some(make(
                    addr,
                    chunk,
                    "clrf",
                    format!("0x{f:02X}"),
                    InstrKind::Normal,
                    None,
                ))
            } else if f == 0 {
                // clrw: 000001 0 0000000
                Some(make(
                    addr,
                    chunk,
                    "clrw",
                    String::new(),
                    InstrKind::Normal,
                    None,
                ))
            } else {
                None
            }
        }
        0x02 => Some(byteop("subwf")),
        0x03 => Some(byteop("decf")),
        0x04 => Some(byteop("iorwf")),
        0x05 => Some(byteop("andwf")),
        0x06 => Some(byteop("xorwf")),
        0x07 => Some(byteop("addwf")),
        0x08 => Some(byteop("movf")),
        0x09 => Some(byteop("comf")),
        0x0a => Some(byteop("incf")),
        0x0b => Some(byteop("decfsz")),
        0x0c => Some(byteop("rrf")),
        0x0d => Some(byteop("rlf")),
        0x0e => Some(byteop("swapf")),
        0x0f => Some(byteop("incfsz")),
        // Bit-oriented group, bits13-10 opcode, bits9-7 b, bits6-0 f.
        0x10..=0x13 => Some(make(
            addr,
            chunk,
            "bcf",
            format!("0x{f:02X}, {}", (op >> 7) & 7),
            InstrKind::Normal,
            None,
        )),
        0x14..=0x17 => Some(make(
            addr,
            chunk,
            "bsf",
            format!("0x{f:02X}, {}", (op >> 7) & 7),
            InstrKind::Normal,
            None,
        )),
        0x18..=0x1b => Some(make(
            addr,
            chunk,
            "btfsc",
            format!("0x{f:02X}, {}", (op >> 7) & 7),
            InstrKind::Normal,
            None,
        )),
        0x1c..=0x1f => Some(make(
            addr,
            chunk,
            "btfss",
            format!("0x{f:02X}, {}", (op >> 7) & 7),
            InstrKind::Normal,
            None,
        )),
        // call = 100k..., goto = 101k... (11-bit word address)
        0x20..=0x27 => {
            let target = base + 2 * (op & 0x7ff) as u64;
            Some(make(
                addr,
                chunk,
                "call",
                format!("0x{target:X}"),
                InstrKind::Call,
                Some(target),
            ))
        }
        0x28..=0x2f => {
            let target = base + 2 * (op & 0x7ff) as u64;
            Some(make(
                addr,
                chunk,
                "goto",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            ))
        }
        // Literal group. movlw/retlw carry don't-care bits9-8 and
        // sublw/addlw a don't-care bit8 (checked after this match
        // arm for the top nibble 3), so exact top-byte arms for the
        // fully specified three come first in the 0x30 range below.
        0x38 => Some(make(
            addr,
            chunk,
            "iorlw",
            format!("0x{:02X}", op & 0xff),
            InstrKind::Normal,
            None,
        )),
        0x39 => Some(make(
            addr,
            chunk,
            "andlw",
            format!("0x{:02X}", op & 0xff),
            InstrKind::Normal,
            None,
        )),
        0x3a => Some(make(
            addr,
            chunk,
            "xorlw",
            format!("0x{:02X}", op & 0xff),
            InstrKind::Normal,
            None,
        )),
        0x30..=0x3f => {
            let k = op & 0xff;
            if op & 0x3c00 == 0x3000 {
                Some(make(
                    addr,
                    chunk,
                    "movlw",
                    format!("0x{k:02X}"),
                    InstrKind::Normal,
                    None,
                ))
            } else if op & 0x3c00 == 0x3400 {
                Some(make(
                    addr,
                    chunk,
                    "retlw",
                    format!("0x{k:02X}"),
                    InstrKind::Ret,
                    None,
                ))
            } else if op & 0x3e00 == 0x3c00 {
                Some(make(
                    addr,
                    chunk,
                    "sublw",
                    format!("0x{k:02X}"),
                    InstrKind::Normal,
                    None,
                ))
            } else if op & 0x3e00 == 0x3e00 {
                Some(make(
                    addr,
                    chunk,
                    "addlw",
                    format!("0x{k:02X}"),
                    InstrKind::Normal,
                    None,
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        if off + 2 > bytes.len() {
            out.push(inst(addr, &bytes[off..]));
            break;
        }
        let chunk = &bytes[off..off + 2];
        let word = read_word(chunk, le);
        match decode(word, addr, base, chunk) {
            Some(ins) => out.push(ins),
            None => out.push(inst(addr, chunk)),
        }
        off += 2;
    }
    out
}
