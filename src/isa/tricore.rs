//! Infineon TriCore subset decoder (16/32-bit formats).
//!
//! A halfword with bit0 = 0 is a 16-bit instruction; bit0 = 1 starts
//! a 32-bit instruction whose low halfword comes first. Encodings
//! are from the binutils TriCore table (`opcodes/tricore-opc.c`,
//! HighTec) - upstream binutils has no TriCore port, so that table
//! plus the QEMU field definitions
//! (`target/tricore/tricore-opcodes.h`) are the reference here.
//! Table entries match as in `tricore-dis.c`: `(insn & lose) == 0`
//! and `(insn & format_opmask) == opcode`, where the format mask
//! covers the opcode byte plus the OP2 field (RR bits 27-20, RC
//! bits 27-21, BO bits 27-22); for B/BOL/RLC that is the full low
//! byte. 16-bit formats: SRR (d = bits
//! 11-8, s2 = bits 15-12 of the halfword), SRC (signed const4 in
//! bits 15-12), SC (implicit d15, unsigned const8 in bits 15-8) and
//! SB (signed disp8, target = pc + disp8*2). 32-bit formats: RR/RC
//! (d = bits 31-28, s1 = bits 11-8, s2 = bits 15-12, const9 =
//! bits 20-12), RLC (const16 = bits 27-12), BO (off10) and BOL
//! (off16) load/store forms with a signed byte displacement (not
//! scaled by the access size), SYS forms (nop/debug/ret/...),
//! and B (disp24 = bits 31-8, target = pc + disp24*2). The
//! absolute B forms (ja/calla/jla) are not decoded.
//! $a registers print as aN, data registers as dN.
//!
//! `le` selects halfword byte order; TriCore is little-endian in
//! the registry. Unknown encodings become `.inst`: 4 bytes when
//! bit0 = 1 (32-bit space), else 2 bytes (truncated tails shrink).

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

fn dreg(n: u32) -> String {
    format!("d{n}")
}

fn areg(n: u32) -> String {
    format!("a{n}")
}

fn decode16(w: u16, bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let w = w as u32;
    let major = w & 0xff;
    let s1d = (w >> 8) & 0xf;
    let s2 = (w >> 12) & 0xf;
    // NOP and RET (exact halfwords from the table).
    if w == 0 {
        return Some((ins(addr, bytes, 2, "nop", "", InstrKind::Nop, None), 2));
    }
    if w == 0x9000 {
        return Some((ins(addr, bytes, 2, "ret", "", InstrKind::Ret, None), 2));
    }
    // SR sys forms: op1 = 0, s1d = 0, op2 (bits 15-12) selects.
    if major == 0 && s1d == 0 {
        let sys = match s2 {
            0x8 => Some(("rfe", InstrKind::Ret)),
            0xa => Some(("debug", InstrKind::Normal)),
            0x7 => Some(("fret", InstrKind::Ret)),
            _ => None,
        };
        if let Some((mn, kind)) = sys {
            return Some((ins(addr, bytes, 2, mn, "", kind, None), 2));
        }
    }
    // SB branches: signed disp8 scaled by 2.
    if major == 0x5c || major == 0x3c {
        let disp = sx((w >> 8) & 0xff, 8);
        let t = (addr as i64 + disp * 2) as u64;
        let (mn, kind) = if major == 0x5c {
            ("call", InstrKind::Call)
        } else {
            ("j", InstrKind::Jump)
        };
        return Some((
            ins(addr, bytes, 2, mn, &format!("0x{t:X}"), kind, Some(t)),
            2,
        ));
    }
    // SC forms: implicit d15, unsigned const8 (bits 15-8).
    let c8 = (w >> 8) & 0xff;
    match major {
        0xda => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "mov",
                    &format!("#{}, d15", fmt_imm(c8 as i64)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        0x16 => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "and",
                    &format!("#{}, d15", fmt_imm(c8 as i64)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        0x96 => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "or",
                    &format!("#{}, d15", fmt_imm(c8 as i64)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        _ => {}
    }
    // SLR/SSR offset-0 load/store: s2 = base A, s1d = the register.
    let ls16 = match major {
        0x14 => Some(("ld.bu", true, false)),
        0x54 => Some(("ld.w", true, false)),
        0x94 => Some(("ld.h", true, false)),
        0xd4 => Some(("ld.a", true, true)),
        0x34 => Some(("st.b", false, false)),
        0x74 => Some(("st.w", false, false)),
        0xb4 => Some(("st.h", false, false)),
        0xf4 => Some(("st.a", false, true)),
        _ => None,
    };
    if let Some((mn, is_load, is_addr)) = ls16 {
        let mem = format!("0[{}]", areg(s2));
        let reg = if is_addr { areg(s1d) } else { dreg(s1d) };
        let ops = if is_load {
            format!("{reg}, {mem}")
        } else {
            format!("{mem}, {reg}")
        };
        return Some((ins(addr, bytes, 2, mn, &ops, InstrKind::Normal, None), 2));
    }
    // SRR mov.a / mov.d / mov.aa (one side is an A register).
    let mv16 = match major {
        0x60 => Some(("mov.a", format!("{}, {}", areg(s1d), dreg(s2)))),
        0x80 => Some(("mov.d", format!("{}, {}", dreg(s1d), areg(s2)))),
        0x40 => Some(("mov.aa", format!("{}, {}", areg(s1d), areg(s2)))),
        _ => None,
    };
    if let Some((mn, ops)) = mv16 {
        return Some((ins(addr, bytes, 2, mn, &ops, InstrKind::Normal, None), 2));
    }
    // SRR register forms: d = s1d, source s2.
    let srr = match major {
        0x02 => Some("mov"),
        0x42 => Some("add"),
        0xa2 => Some("sub"),
        0x26 => Some("and"),
        0xa6 => Some("or"),
        0xc6 => Some("xor"),
        0xe2 => Some("mul"),
        _ => None,
    };
    if let Some(mn) = srr {
        return Some((
            ins(
                addr,
                bytes,
                2,
                mn,
                &format!("{}, {}", dreg(s1d), dreg(s2)),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    // SRC forms: signed const4 in bits 15-12.
    let c4 = sx(s2, 4);
    match major {
        0xc2 => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "add",
                    &format!("{}, #{}", dreg(s1d), fmt_imm(c4)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        0x82 => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "mov",
                    &format!("{}, #{}", dreg(s1d), fmt_imm(c4)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        0x06 => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "sh",
                    &format!("{}, #{}", dreg(s1d), fmt_imm(c4)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        0x86 => {
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "sha",
                    &format!("{}, #{}", dreg(s1d), fmt_imm(c4)),
                    InstrKind::Normal,
                    None,
                ),
                2,
            ));
        }
        _ => None,
    }
}

/// (lose, opcode, mnemonic) RR forms: d,s1,s2. Match: no lose bit
/// set, and opcode byte + OP2 (bits 27-20) equal to the table value.
const RR_OPS: [(u32, u32, &str); 8] = [
    (0x0fff_00f4, 0x0000_000b, "add"),
    (0x0f7f_00f4, 0x0080_000b, "sub"),
    (0x0f7f_00f0, 0x0080_000f, "and"),
    (0x0f5f_00f0, 0x00a0_000f, "or"),
    (0x0f3f_00f0, 0x00c0_000f, "xor"),
    (0x0fff_00f0, 0x0000_000f, "sh"),
    (0x0fef_00f0, 0x0010_000f, "sha"),
    (0x0f5f_008c, 0x00a0_0073, "mul"),
];

/// (lose, opcode, mnemonic, signed const9) RC forms: d,s1,#c.
/// Match: no lose bit set, opcode byte + OP2 (bits 27-21) equal.
/// The mul RC lose mask in the table contradicts its own opcode
/// (bit 6 set in both), so that entry matches on opcode bits only.
const RC_OPS: [(u32, u32, &str, bool); 7] = [
    (0x0fe0_0074, 0x0000_008b, "add", true),
    (0x0ee0_0070, 0x0100_008f, "and", false),
    (0x0ea0_0070, 0x0140_008f, "or", false),
    (0x0e60_0070, 0x0180_008f, "xor", false),
    (0x0fe0_0070, 0x0000_008f, "sh", true),
    (0x0fc0_0070, 0x0020_008f, "sha", true),
    (0x0000_0000, 0x0020_0053, "mul", true),
];

/// BOL forms: (low byte, mnemonic, is_load, is_addr_reg).
/// The off16 displacement is a signed byte offset (unscaled).
const BOL_OPS: [(u32, &str, bool, bool); 11] = [
    (0x79, "ld.b", true, false),
    (0x39, "ld.bu", true, false),
    (0xc9, "ld.h", true, false),
    (0xb9, "ld.hu", true, false),
    (0x19, "ld.w", true, false),
    (0x99, "ld.a", true, true),
    (0xd9, "lea", true, true),
    (0xe9, "st.b", false, false),
    (0xf9, "st.h", false, false),
    (0x59, "st.w", false, false),
    (0xb5, "st.a", false, true),
];

/// BO off10 forms: (lose, opcode, mnemonic, is_load, is_addr_reg,
/// scale). Match: no lose bit set, opcode byte + OP2 (bits 27-22).
const BO_OPS: [(u32, u32, &str, bool, bool, i64); 8] = [
    (0x07c0_00f6, 0x0800_0009, "ld.b", true, false, 1),
    (0x0740_00f6, 0x0880_0009, "ld.h", true, false, 2),
    (0x06c0_00f6, 0x0900_0009, "ld.w", true, false, 4),
    (0x0640_00f6, 0x0980_0009, "ld.a", true, true, 4),
    (0x07c0_0076, 0x0800_0089, "st.b", false, false, 1),
    (0x0740_0076, 0x0880_0089, "st.h", false, false, 2),
    (0x06c0_0076, 0x0900_0089, "st.w", false, false, 4),
    (0x0640_0076, 0x0980_0089, "st.a", false, true, 4),
];

fn decode32(w: u32, bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let d = (w >> 28) & 0xf;
    let s1 = (w >> 8) & 0xf;
    let s2 = (w >> 12) & 0xf;
    let low = w & 0xff;

    // SYS forms: op1 = 0x0d, op2 = bits 27-22.
    if low == 0x0d {
        let sys = match (w >> 22) & 0x3f {
            0x00 => Some(("nop", InstrKind::Nop)),
            0x04 => Some(("debug", InstrKind::Normal)),
            0x06 => Some(("ret", InstrKind::Ret)),
            0x07 => Some(("rfe", InstrKind::Ret)),
            0x08 => Some(("svlcx", InstrKind::Normal)),
            0x09 => Some(("rslcx", InstrKind::Normal)),
            0x0c => Some(("enable", InstrKind::Normal)),
            0x0d => Some(("disable", InstrKind::Normal)),
            0x12 => Some(("dsync", InstrKind::Normal)),
            0x13 => Some(("isync", InstrKind::Normal)),
            _ => None,
        };
        if let Some((mn, kind)) = sys {
            return Some((ins(addr, bytes, 4, mn, "", kind, None), 4));
        }
        return None;
    }

    // B-format branches (full low-byte opcode): disp24 = bits 31-8.
    let bform = match low {
        0x6d => Some(("call", InstrKind::Call)),
        0x5d => Some(("jl", InstrKind::Call)),
        0x1d => Some(("j", InstrKind::Jump)),
        _ => None,
    };
    if let Some((mn, kind)) = bform {
        let disp = sx(w >> 8, 24);
        let t = (addr as i64 + disp * 2) as u64;
        return Some((
            ins(addr, bytes, 4, mn, &format!("0x{t:X}"), kind, Some(t)),
            4,
        ));
    }
    // RLC imm16 forms (full low-byte opcode).
    if low == 0x3b || low == 0xbb || low == 0x1b {
        let imm = (w >> 12) & 0xffff;
        let (mn, signed, is_addi) = match low {
            0x3b => ("mov", true, false),
            0xbb => ("mov.u", false, false),
            _ => ("addi", true, true),
        };
        // mov/mov.u require the s1 field (bits 11-8) to be zero.
        if !is_addi && s1 != 0 {
            return None;
        }
        let v = if signed { sx(imm, 16) } else { imm as i64 };
        let ops = if is_addi {
            format!("{}, {}, #{}", dreg(d), dreg(s1), fmt_imm(v))
        } else {
            format!("{}, #{}", dreg(d), fmt_imm(v))
        };
        return Some((ins(addr, bytes, 4, mn, &ops, InstrKind::Normal, None), 4));
    }
    // BOL load/store, off16 scaled by access size.
    for &(lb, mn, is_load, is_addr) in &BOL_OPS {
        if low == lb {
            let raw = ((w >> 16) & 0x3f) | (((w >> 28) & 0xf) << 6) | (((w >> 22) & 0x3f) << 10);
            let off = sx(raw, 16);
            let mem = format!("{}[{}]", fmt_imm(off), areg(s2));
            let reg = if is_addr { areg(s1) } else { dreg(s1) };
            let ops = if is_load {
                format!("{reg}, {mem}")
            } else {
                format!("{mem}, {reg}")
            };
            return Some((ins(addr, bytes, 4, mn, &ops, InstrKind::Normal, None), 4));
        }
    }
    // BO load/store, off10 scaled.
    for &(lose, opc, mn, is_load, is_addr, _scale) in &BO_OPS {
        if w & lose == 0 && w & 0x0fc0_00ff == opc {
            let raw = ((w >> 16) & 0x3f) | (((w >> 28) & 0xf) << 6);
            let off = sx(raw, 10);
            let mem = format!("{}[{}]", fmt_imm(off), areg(s2));
            let reg = if is_addr { areg(s1) } else { dreg(s1) };
            let ops = if is_load {
                format!("{reg}, {mem}")
            } else {
                format!("{mem}, {reg}")
            };
            return Some((ins(addr, bytes, 4, mn, &ops, InstrKind::Normal, None), 4));
        }
    }
    // RR mov: op1 = 0x0b, op2 (bits 27-20) = 0x1f, D[d] = D[s2].
    if low == 0x0b && ((w >> 20) & 0xff) == 0x1f {
        return Some((
            ins(
                addr,
                bytes,
                4,
                "mov",
                &format!("{}, {}", dreg(d), dreg(s2)),
                InstrKind::Normal,
                None,
            ),
            4,
        ));
    }
    // RR2 mul (32-bit): op1 = 0x73, op2 (bits 27-16) = 0x00a.
    if low == 0x73 && ((w >> 16) & 0xfff) == 0x00a {
        return Some((
            ins(
                addr,
                bytes,
                4,
                "mul",
                &format!("{}, {}, {}", dreg(d), dreg(s1), dreg(s2)),
                InstrKind::Normal,
                None,
            ),
            4,
        ));
    }
    // RR register forms.
    for &(lose, opc, mn) in &RR_OPS {
        if w & lose == 0 && w & 0x0ff0_00ff == opc {
            return Some((
                ins(
                    addr,
                    bytes,
                    4,
                    mn,
                    &format!("{}, {}, {}", dreg(d), dreg(s1), dreg(s2)),
                    InstrKind::Normal,
                    None,
                ),
                4,
            ));
        }
    }
    // RC const9 forms.
    for &(lose, opc, mn, signed) in &RC_OPS {
        if w & lose == 0 && w & 0x0fe0_00ff == opc {
            let raw = (w >> 12) & 0x1ff;
            let v = if mn == "sh" || mn == "sha" {
                sx(raw & 0x3f, 6)
            } else if signed {
                sx(raw, 9)
            } else {
                raw as i64
            };
            let ops = format!("{}, {}, #{}", dreg(d), dreg(s1), fmt_imm(v));
            return Some((ins(addr, bytes, 4, mn, &ops, InstrKind::Normal, None), 4));
        }
    }
    None
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let lo = r16(bytes, 0, le)?;
    if lo & 1 == 0 {
        decode16(lo, bytes, addr)
    } else {
        let w = r32(bytes, 0, le)?;
        decode32(w, bytes, addr)
    }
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
                // Unknown/truncated: bit0=1 is 32-bit space (width 4
                // when available), otherwise one halfword.
                let rem = bytes.len() - off;
                let width = if rem >= 2 && bytes[off] & 1 == 1 && rem >= 4 {
                    4
                } else if rem >= 2 {
                    2
                } else {
                    1
                };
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
