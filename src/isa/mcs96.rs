//! Intel MCS-96 (8096 family) core decoder.
//!
//! Derivation, cross-checked between the 8096 / 80C196KB instruction
//! set tables (opcode-major list) and an independent length/mode
//! decoder: 0x00 is `SKIP` (2 bytes), not NOP - NOP is 0xFD. There is
//! no `MOV reg,reg` opcode at 0xB8: 0xB8 is `SUBCB` (2-operand byte);
//! moves are `LD` (0xA0-0xA3, word) / `LDB` (0xB0-0xB3) and `ST`
//! (0xC0-0xC7). `LCALL` is 0xEF + imm16 (LE); the short call is
//! `SCALL` disp11 at 0x28-0x2F. The 0xFE prefix selects the signed
//! `MUL`/`DIV` forms of the mul/div opcodes that follow it.
//!
//! General operand (bits 1-0 of the ALU opcode): 0=direct register
//! file byte, 1=immediate (1 byte for byte-wide forms and for the
//! byte-load opcodes, else imm16 LE), 2=indirect `[reg]` (`[reg]+`
//! when the address byte is odd), 3=indexed `off[reg]` (off8 signed
//! when the base byte is even, off16 LE when odd). Operand byte
//! order is source first, then destination register, then (3-operand
//! forms) the result register; listings print `dst, src1, src2`.
//!
//! Covered: the 8096 core - unary/shift ops, SJMP/SCALL, JBC/JBS,
//! the 0x40-0xBF ALU/LD families incl. the 0xFE signed forms, ST/STB
//! (plus KB `BMOV`/`CMPL`), PUSH/POP, the D0-DF conditional branches,
//! DJNZ, BR, LJMP, LCALL and the F-page singletons. 80196/80296-only
//! forms (DJNZW, TIJMP, EJMP/ECALL/ELD..., BMOVI, extended indexed
//! EST) are emitted as `.inst` with the length the tables give them,
//! so the sweep stays aligned; XCH-indexed likewise. 0x10 and 0xEE
//! are unassigned and fall back to one-byte `.inst`.

use crate::model::{InstrKind, Instruction};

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

fn inst_op(bytes: &[u8], addr: u64, len: usize) -> Option<(Instruction, usize)> {
    if bytes.len() < len {
        return None;
    }
    let ops = bytes[..len]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    Some(mk(bytes, addr, len, ".inst", &ops, InstrKind::Normal, None))
}

/// General operand at the start of `src`. Returns (text, consumed).
pub fn operand(src: &[u8], mode: u8, byte_imm: bool) -> Option<(String, usize)> {
    match mode {
        0 => {
            let a = *src.first()?;
            Some((format!("0x{a:02X}"), 1))
        }
        1 => {
            if byte_imm {
                let v = *src.first()?;
                Some((format!("#0x{v:02X}"), 1))
            } else {
                let lo = *src.first()? as u16;
                let hi = *src.get(1)? as u16;
                Some((format!("#0x{:04X}", (hi << 8) | lo), 2))
            }
        }
        2 => {
            let a = *src.first()?;
            if a & 1 == 1 {
                Some((format!("[0x{:02X}]+", a & 0xFE), 1))
            } else {
                Some((format!("[0x{a:02X}]"), 1))
            }
        }
        _ => {
            let base = *src.first()?;
            if base & 1 == 1 {
                let lo = *src.get(1)? as u16;
                let hi = *src.get(2)? as u16;
                Some((
                    format!("0x{:04X}[0x{:02X}]", (hi << 8) | lo, base & 0xFE),
                    3,
                ))
            } else {
                let off = *src.get(1)? as i8 as i64;
                Some((format!("{off:#X}[0x{:02X}]", base & 0xFE), 2))
            }
        }
    }
}

const COND: [&str; 16] = [
    "jnst", "jnh", "jgt", "jnc", "jnvt", "jnv", "jge", "jne", "jst", "jh", "jle", "jc", "jvt",
    "jv", "jlt", "je",
];

pub fn disp11(op: u8, b: u8) -> i64 {
    let d = (((op & 7) as i64) << 8) | b as i64;
    if d & 0x400 != 0 { d - 0x800 } else { d }
}

fn alu_name(op: u8, prefixed: bool) -> Option<&'static str> {
    let high = op >> 4;
    let oper = (op >> 2) & 3;
    let name = match (high, oper) {
        (4 | 6, 0) => "and",
        (4 | 6, 1) => "add",
        (4 | 6, 2) => "sub",
        (4 | 6, 3) => "mulu",
        (5 | 7, 0) => "andb",
        (5 | 7, 1) => "addb",
        (5 | 7, 2) => "subb",
        (5 | 7, 3) => "mulub",
        (8, 0) => "or",
        (8, 1) => "xor",
        (8, 2) => "cmp",
        (8, 3) => "divu",
        (9, 0) => "orb",
        (9, 1) => "xorb",
        (9, 2) => "cmpb",
        (9, 3) => "divub",
        (0xA, 0) => "ld",
        (0xA, 1) => "addc",
        (0xA, 2) => "subc",
        (0xA, 3) => "ldbze",
        (0xB, 0) => "ldb",
        (0xB, 1) => "addcb",
        (0xB, 2) => "subcb",
        (0xB, 3) => "ldbse",
        _ => return None,
    };
    Some(match (prefixed, name) {
        (true, "mulu") => "mul",
        (true, "mulub") => "mulb",
        (true, "divu") => "div",
        (true, "divub") => "divb",
        (true, _) => return None,
        _ => name,
    })
}

fn decode_alu(
    bytes: &[u8],
    addr: u64,
    op: u8,
    start: usize,
    prefixed: bool,
) -> Option<(Instruction, usize)> {
    let name = alu_name(op, prefixed)?;
    let high = op >> 4;
    let oper = (op >> 2) & 3;
    let byte_wide = matches!(high, 5 | 7 | 9 | 0xB);
    let three = matches!(high, 4 | 5);
    let byte_source = byte_wide || (oper == 3 && high >= 9);
    let (src, used) = operand(&bytes[start..], op & 3, byte_source)?;
    let mut pos = start + used;
    let dst = *bytes.get(pos)?;
    pos += 1;
    let ops = if three {
        let res = *bytes.get(pos)?;
        pos += 1;
        format!("0x{res:02X}, 0x{dst:02X}, {src}")
    } else {
        format!("0x{dst:02X}, {src}")
    };
    let len = pos;
    Some(mk(bytes, addr, len, name, &ops, InstrKind::Normal, None))
}

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let n = InstrKind::Normal;

    // 0xFE prefix: signed MUL/DIV only; anything else is not a
    // valid prefixed form, so the FE byte stands alone as .inst.
    if op == 0xFE {
        let op2 = *bytes.get(1)?;
        if alu_name(op2, true).is_some() {
            return decode_alu(bytes, addr, op2, 2, true);
        }
        return None;
    }

    match op {
        0x00 => {
            let v = *bytes.get(1)?;
            Some(mk(bytes, addr, 2, "skip", &format!("0x{v:02X}"), n, None))
        }
        0x01 | 0x02 | 0x03 | 0x05 | 0x06 | 0x07 | 0x11 | 0x12 | 0x13 | 0x15 | 0x16 | 0x17 => {
            let name = match op {
                0x01 => "clr",
                0x02 => "not",
                0x03 => "neg",
                0x05 => "dec",
                0x06 => "ext",
                0x07 => "inc",
                0x11 => "clrb",
                0x12 => "notb",
                0x13 => "negb",
                0x15 => "decb",
                0x16 => "extb",
                _ => "incb",
            };
            let r = *bytes.get(1)?;
            Some(mk(bytes, addr, 2, name, &format!("0x{r:02X}"), n, None))
        }
        0x04 | 0x14 => {
            // XCH/XCHB reg,reg (80196+): bytes are src, dst.
            let s = *bytes.get(1)?;
            let d = *bytes.get(2)?;
            let name = if op == 0x04 { "xch" } else { "xchb" };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("0x{d:02X}, 0x{s:02X}"),
                n,
                None,
            ))
        }
        0x08 | 0x09 | 0x0A | 0x0C | 0x0D | 0x0E | 0x18 | 0x19 | 0x1A => {
            let name = match op {
                0x08 => "shr",
                0x09 => "shl",
                0x0A => "shra",
                0x0C => "shrl",
                0x0D => "shll",
                0x0E => "shral",
                0x18 => "shrb",
                0x19 => "shlb",
                _ => "shrab",
            };
            let cnt = *bytes.get(1)?;
            let r = *bytes.get(2)?;
            let cnt_text = if cnt < 0x10 {
                format!("#{cnt}")
            } else {
                format!("0x{cnt:02X}")
            };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("{cnt_text}, 0x{r:02X}"),
                n,
                None,
            ))
        }
        0x0F => {
            let cnt = *bytes.get(1)?;
            let r = *bytes.get(2)?;
            let cnt_text = if cnt < 0x10 {
                format!("#{cnt}")
            } else {
                format!("0x{cnt:02X}")
            };
            Some(mk(
                bytes,
                addr,
                3,
                "norml",
                &format!("{cnt_text}, 0x{:02X}", r & 0xFC),
                n,
                None,
            ))
        }
        0x1C | 0x1E => inst_op(bytes, addr, 3),
        0x1D | 0x1F => inst_op(bytes, addr, 6),
        0x20..=0x2F => {
            let d = disp11(op, *bytes.get(1)?);
            let target = (addr as i64 + 2 + d) as u64;
            let (name, kind) = if op < 0x28 {
                ("sjmp", InstrKind::Jump)
            } else {
                ("scall", InstrKind::Call)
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
        0x30..=0x3F => {
            let reg = *bytes.get(1)?;
            let d = disp11(op, *bytes.get(2)?);
            let target = (addr as i64 + 3 + d) as u64;
            let name = if op < 0x38 { "jbc" } else { "jbs" };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("0x{reg:02X}.{}, 0x{target:X}", op & 7),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0x40..=0xBF => decode_alu(bytes, addr, op, 1, false),
        0xC0 | 0xC4 => {
            let s = *bytes.get(1)?;
            let d = *bytes.get(2)?;
            let name = if op == 0xC0 { "st" } else { "stb" };
            Some(mk(
                bytes,
                addr,
                3,
                name,
                &format!("0x{d:02X}, 0x{s:02X}"),
                n,
                None,
            ))
        }
        0xC1 => {
            // BMOV (80196/KB): count reg, then pointer-pair reg.
            let cnt = *bytes.get(1)?;
            let ptr = *bytes.get(2)?;
            Some(mk(
                bytes,
                addr,
                3,
                "bmov",
                &format!("0x{:02X}, 0x{cnt:02X}", ptr & 0xFC),
                n,
                None,
            ))
        }
        0xC5 => {
            let a = *bytes.get(1)?;
            let b = *bytes.get(2)?;
            Some(mk(
                bytes,
                addr,
                3,
                "cmpl",
                &format!("0x{:02X}, 0x{:02X}", b & 0xFC, a & 0xFC),
                n,
                None,
            ))
        }
        0xC2 | 0xC3 | 0xC6 | 0xC7 => {
            let (dst, used) = operand(&bytes[1..], op & 3, false)?;
            let s = *bytes.get(1 + used)?;
            let name = if op < 0xC5 { "st" } else { "stb" };
            Some(mk(
                bytes,
                addr,
                2 + used,
                name,
                &format!("{dst}, 0x{s:02X}"),
                n,
                None,
            ))
        }
        0xC8 => {
            let r = *bytes.get(1)?;
            Some(mk(bytes, addr, 2, "push", &format!("0x{r:02X}"), n, None))
        }
        0xC9 => {
            let lo = *bytes.get(1)? as u16;
            let hi = *bytes.get(2)? as u16;
            Some(mk(
                bytes,
                addr,
                3,
                "push",
                &format!("#0x{:04X}", (hi << 8) | lo),
                n,
                None,
            ))
        }
        0xCA | 0xCB | 0xCE | 0xCF => {
            let (text, used) = operand(&bytes[1..], op & 3, false)?;
            let name = if op < 0xCC { "push" } else { "pop" };
            Some(mk(bytes, addr, 1 + used, name, &text, n, None))
        }
        0xCC => {
            let r = *bytes.get(1)?;
            Some(mk(bytes, addr, 2, "pop", &format!("0x{r:02X}"), n, None))
        }
        0xCD => inst_op(bytes, addr, 3),
        0xD0..=0xDF => {
            let rel = *bytes.get(1)? as i8 as i64;
            let target = (addr as i64 + 2 + rel) as u64;
            Some(mk(
                bytes,
                addr,
                2,
                COND[(op & 0xF) as usize],
                &format!("0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xE0 => {
            let reg = *bytes.get(1)?;
            let rel = *bytes.get(2)? as i8 as i64;
            let target = (addr as i64 + 3 + rel) as u64;
            Some(mk(
                bytes,
                addr,
                3,
                "djnz",
                &format!("0x{reg:02X}, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0xE3 => {
            let r = *bytes.get(1)?;
            Some(mk(
                bytes,
                addr,
                2,
                "br",
                &format!("[0x{:02X}]", r & 0xFE),
                InstrKind::Jump,
                None,
            ))
        }
        0xE7 | 0xEF => {
            let lo = *bytes.get(1)? as u64;
            let hi = *bytes.get(2)? as u64;
            let target = (hi << 8) | lo;
            let (name, kind) = if op == 0xE7 {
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
        0xF0 => Some(mk(bytes, addr, 1, "ret", "", InstrKind::Ret, None)),
        0xF2 => Some(mk(bytes, addr, 1, "pushf", "", n, None)),
        0xF3 => Some(mk(bytes, addr, 1, "popf", "", n, None)),
        0xF7 => Some(mk(bytes, addr, 1, "trap", "", n, None)),
        0xF8 => Some(mk(bytes, addr, 1, "clrc", "", n, None)),
        0xF9 => Some(mk(bytes, addr, 1, "setc", "", n, None)),
        0xFA => Some(mk(bytes, addr, 1, "di", "", n, None)),
        0xFB => Some(mk(bytes, addr, 1, "ei", "", n, None)),
        0xFC => Some(mk(bytes, addr, 1, "clrvt", "", n, None)),
        0xFD => Some(mk(bytes, addr, 1, "nop", "", InstrKind::Nop, None)),
        0xFF => Some(mk(bytes, addr, 1, "rst", "", n, None)),
        // 80196/80296-only forms: correct table length, no name.
        0xE1 | 0xE4 | 0xE8 | 0xEA => inst_op(bytes, addr, 3),
        0xE2 | 0xE6 | 0xF1 => inst_op(bytes, addr, 4),
        0xE5 | 0xEC | 0xED | 0xF4 | 0xF5 => inst_op(bytes, addr, 1),
        0xE9 | 0xEB => inst_op(bytes, addr, 6),
        0xF6 => inst_op(bytes, addr, 2),
        // XCH indexed (80196+): general operand + register byte.
        0x0B | 0x1B => {
            let (_, used) = operand(&bytes[1..], 3, false)?;
            inst_op(bytes, addr, 2 + used)
        }
        _ => None,
    }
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
