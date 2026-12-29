//! Renesas V850 subset decoder (16/32-bit formats).
//!
//! Encodings are the binutils ones (`opcodes/v850-opc.c`,
//! `include/opcode/v850.h`): the opcode field is bits 10-5 of the
//! first halfword (`OP(x) = (x & 0x3f) << 5`), R2 is bits 15-11 and
//! R1/imm5 is bits 4-0; Format VI immediates are the second
//! halfword. Format III conditional branches use `BOP` bits 10-7 =
//! 1011 with the condition in bits 3-0 and disp9 from bits 15-11
//! and 6-4 (`extract_d9`; note the table's `BOP_MASK` also masks
//! bit 11, which is disp[4] - the extractor and field layout win
//! here). `ld/st` use the D16/D16_15 split-displacement forms
//! (second halfword), `jarl` the D22 form, and `mul`/`div` and the
//! register shifts the `two(0x07e0, hi)` forms. There is no bare
//! `ret` insn in the table (return is `jmp lp`; `reti` is the
//! SYS-form return-from-interrupt included below). The imm32 long
//! forms (`mov` 0x0620, `jmp` 0x06e0), 23-bit displacement forms
//! and float/system register forms are outside this subset.
//!
//! `le` selects halfword byte order; the registry ids are the
//! little-endian forms. Unknown encodings become `.inst` at the
//! minimum instruction width of 2 bytes.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn ins(
    addr: u64,
    bytes: &[u8],
    len: usize,
    mn: &str,
    ops: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut i = Instruction::new(addr, bytes[..len].to_vec(), mn, ops);
    i.kind = kind;
    i.target = target;
    i
}

fn sx(v: u32, bits: u32) -> i64 {
    let s = 32 - bits;
    (((v << s) as i32) >> s) as i64
}

fn r16(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes(s.try_into().unwrap())
    } else {
        u16::from_be_bytes(s.try_into().unwrap())
    })
}

fn r32(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    let lo = r16(bytes, off, le)? as u32;
    let hi = r16(bytes, off + 2, le)? as u32;
    Some(lo | (hi << 16))
}

fn reg(n: u32) -> String {
    format!("r{n}")
}

/// BOP condition names, bits 3-0 (v850-opc.c Format III entries).
const BCOND: [&str; 16] = [
    "bv", "bl", "be", "bnh", "bn", "br", "blt", "ble", "bnv", "bnl", "bne", "bh", "bp", "bsa",
    "bge", "bgt",
];

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let w0 = r16(bytes, 0, le)? as u32;
    let r1 = w0 & 0x1f;
    let r2 = (w0 >> 11) & 0x1f;
    let op6 = (w0 >> 5) & 0x3f;

    // NOP: exact 0x0000 (also mov r0,r0 alias in the table).
    if w0 == 0 {
        return Some((ins(addr, bytes, 2, "nop", "", InstrKind::Nop, None), 2));
    }
    // RETI: SYS form two(0x07e0, 0x0140), exact 32-bit pattern.
    if r32(bytes, 0, le) == Some(0x0140_07e0) {
        return Some((ins(addr, bytes, 4, "reti", "", InstrKind::Ret, None), 4));
    }
    // JMP reg: one(0x0060) mask 0xffe0 (return idiom is jmp lp).
    if w0 & 0xffe0 == 0x0060 {
        return Some((
            ins(addr, bytes, 2, "jmp", &reg(r1), InstrKind::Jump, None),
            2,
        ));
    }
    // Format VI imm16 forms (32-bit): addi/movea signed, ori/xori/andi
    // unsigned. Operands: r2 = r1 OP imm16.
    if matches!(op6, 0x30 | 0x31 | 0x34 | 0x35 | 0x36) {
        let imm_raw = r16(bytes, 2, le)?;
        let (mn, imm) = match op6 {
            0x30 => ("addi", sx(imm_raw as u32, 16)),
            0x31 => ("movea", sx(imm_raw as u32, 16)),
            0x34 => ("ori", imm_raw as i64),
            0x35 => ("xori", imm_raw as i64),
            _ => ("andi", imm_raw as i64),
        };
        return Some((
            ins(
                addr,
                bytes,
                4,
                mn,
                &format!("#{}, {}, {}", fmt_imm(imm), reg(r1), reg(r2)),
                InstrKind::Normal,
                None,
            ),
            4,
        ));
    }
    // Three-register two-word forms: low word 0x07e0 pattern, high
    // word (bits 10-0 masked) selects mul/div/shifts.
    if w0 & 0x7e0 == 0x7e0 {
        if let Some(hi) = r16(bytes, 2, le) {
            let hi = hi as u32;
            let r3 = (hi >> 11) & 0x1f;
            let mn = match hi & 0x7ff {
                0x220 => Some("mul"),
                0x2c0 => Some("div"),
                0x0a2 => Some("sar"),
                0x0c2 => Some("shl"),
                0x082 => Some("shr"),
                _ => None,
            };
            if let Some(mn) = mn {
                return Some((
                    ins(
                        addr,
                        bytes,
                        4,
                        mn,
                        &format!("{}, {}, {}", reg(r1), reg(r2), reg(r3)),
                        InstrKind::Normal,
                        None,
                    ),
                    4,
                ));
            }
        }
    }
    // JARL disp22: two(0x0780, 0) mask two(0x07c0, 0x0001).
    if w0 & 0x7c0 == 0x780 {
        if let Some(w32) = r32(bytes, 0, le) {
            if w32 & 0x1_0000 == 0 {
                let disp = sx(((w32 >> 16) & 0xfffe) | ((w32 & 0x3f) << 16), 22);
                let t = (addr as i64 + disp) as u64;
                return Some((
                    ins(
                        addr,
                        bytes,
                        4,
                        "jarl",
                        &format!("0x{t:X}, {}", reg(r2)),
                        InstrKind::Call,
                        Some(t),
                    ),
                    4,
                ));
            }
        }
    }
    // LD/ST disp16 forms (32-bit).
    let ldst = match (w0 & 0x7e0, w0 & 1) {
        (0x700, _) => Some(("ld.b", true, false)),
        (0x720, 0) => Some(("ld.h", true, true)),
        (0x720, 1) => Some(("ld.w", true, true)),
        (0x740, _) => Some(("st.b", false, false)),
        (0x760, 0) => Some(("st.h", false, true)),
        (0x760, 1) => Some(("st.w", false, true)),
        _ => None,
    };
    if let Some((mn, is_load, scaled)) = ldst {
        let hi = r16(bytes, 2, le)?;
        let disp = if scaled {
            sx((hi as u32) & 0xfffe, 16)
        } else {
            sx(hi as u32, 16)
        };
        let mem = format!("{}[{}]", fmt_imm(disp), reg(r1));
        let ops = if is_load {
            format!("{mem}, {}", reg(r2))
        } else {
            format!("{}, {mem}", reg(r2))
        };
        return Some((ins(addr, bytes, 4, mn, &ops, InstrKind::Normal, None), 4));
    }
    // Format III conditional branch: bits 10-7 = 1011.
    if (w0 >> 7) & 0xf == 0xb {
        let cond = (w0 & 0xf) as usize;
        let disp = sx((((w0 >> 11) & 0x1f) << 4) | (((w0 >> 4) & 7) << 1), 9);
        let t = (addr as i64 + disp) as u64;
        let (mn, kind) = match cond {
            5 => ("br", InstrKind::Jump),
            0xd => ("bsa", InstrKind::Call),
            _ => (BCOND[cond], InstrKind::CondJump),
        };
        return Some((
            ins(addr, bytes, 2, mn, &format!("0x{t:X}"), kind, Some(t)),
            2,
        ));
    }
    // Format II imm5 forms.
    let imm5s = sx(r1, 5);
    let fmt2 = match op6 {
        0x10 => Some(("mov", fmt_imm(imm5s))),
        0x12 => Some(("add", fmt_imm(imm5s))),
        0x13 => Some(("cmp", fmt_imm(imm5s))),
        0x11 => Some(("satadd", fmt_imm(imm5s))),
        0x17 => Some(("mulh", fmt_imm(imm5s))),
        0x14 => Some(("shr", fmt_imm(r1 as i64))),
        0x15 => Some(("sar", fmt_imm(r1 as i64))),
        0x16 => Some(("shl", fmt_imm(r1 as i64))),
        _ => None,
    };
    if let Some((mn, imm)) = fmt2 {
        return Some((
            ins(
                addr,
                bytes,
                2,
                mn,
                &format!("#{imm}, {}", reg(r2)),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    // Format I register-register forms.
    let mn = match op6 {
        0x00 => "mov",
        0x01 => "not",
        0x06 => "satadd",
        0x07 => "mulh",
        0x08 => "or",
        0x09 => "xor",
        0x0a => "and",
        0x0b => "tst",
        0x0c => "subr",
        0x0d => "sub",
        0x0e => "add",
        0x0f => "cmp",
        _ => return None,
    };
    Some((
        ins(
            addr,
            bytes,
            2,
            mn,
            &format!("{}, {}", reg(r1), reg(r2)),
            InstrKind::Normal,
            None,
        ),
        2,
    ))
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) if n >= 1 => {
                out.push(ins);
                off += n;
            }
            _ => {
                // Unknown/truncated: minimum width is one halfword.
                let width = if off + 2 <= bytes.len() { 2 } else { 1 };
                let hex: String = bytes[off..off + width]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + width].to_vec(),
                    ".inst",
                    &hex,
                ));
                off += width;
            }
        }
    }
    out
}
