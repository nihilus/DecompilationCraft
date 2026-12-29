//! Mitsubishi/Renesas M32R subset decoder: 16-bit and 32-bit instructions.
//!
//! Encodings derived from the binutils CGEN description `cpu/m32r.cpu`
//! (instruction patterns `(+ OP1_x ... dr sr ...)` with MSB-first fields:
//! for a 16-bit insn op1 is bits 15-12, dr f-r1 bits 11-8, op2/f-op2 bits
//! 7-4, sr f-r2 bits 3-0; a 32-bit insn prefixes the same fields at bits
//! 31-28/27-24/23-20/19-16 with the immediate/displacement in bits 15-0),
//! mirror at
//! https://github.com/espressif/binutils-gdb/blob/master/cpu/m32r.cpu
//! and `opcodes/m32r-dis.c`/`bfd/elf32-m32r.c` in the same tree.
//!
//! 32-bit instructions are selected by the MSB (op1 >= 8) of the high
//! halfword of a 32-bit fetch word (m32r.cpu: "The MSB of a 32-bit
//! instruction is always 1"; m32r-dis.c tests `buf[3] & 0x80` in
//! little-endian mode).  The target is bi-endian in binutils
//! (`elf32-m32r` big-endian, `elf32-m32rle` little-endian).  In
//! little-endian mode a 32-bit word is stored low-halfword first
//! (sourceware gdb-patches 2004-10/msg00431, Kei Sakamoto: BE `A0 A1 B0 B1`,
//! LE `B1 B0 A1 A0` because M32R always fetches 32 bits), so at a 4-byte
//! boundary the second halfword in memory is the first (high) half:
//! it selects a 32-bit instruction or is instruction A, and the first
//! halfword in memory is instruction B.  `le=false` is the plain
//! big-endian order.  A B halfword with its MSB set is a parallel
//! instruction; binutils strips the MSB before decoding it (only nop is
//! allowed there on the base machine), and so does this decoder.
//! Unknown or out-of-subset words fall back to `.inst` at the correct
//! minimum width: 2 bytes for a 16-bit slot, 4 for a 32-bit slot.
//!
//! There is no `ret` encoding in m32r.cpu; the return idiom is `jmp lr`
//! (gr 14), decoded here as `jmp` with kind Ret.  Register names are
//! `r0`-`r15` (binutils also prints r13/r14/r15 as fp/lr/sp); control
//! registers use the binutils cr-names.

use crate::model::{InstrKind, Instruction};

fn gr(n: u32) -> String {
    format!("r{}", n & 0xf)
}

fn cr(n: u32) -> String {
    match n & 0xf {
        0 => "psw".to_string(),
        1 => "cbr".to_string(),
        2 => "spi".to_string(),
        3 => "spu".to_string(),
        5 => "evb".to_string(),
        6 => "bpc".to_string(),
        8 => "bbpsw".to_string(),
        14 => "bbpc".to_string(),
        v => format!("cr{v}"),
    }
}

fn half(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = bytes.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn s8(v: u32) -> i64 {
    (v & 0xff) as u8 as i8 as i64
}

fn s16(v: u32) -> i64 {
    (v & 0xffff) as u16 as i16 as i64
}

fn s24(v: u32) -> i64 {
    (((v & 0xff_ffff) << 8) as i32 >> 8) as i64
}

fn imm(v: i64) -> String {
    format!("#{}", crate::model::fmt_imm(v))
}

fn mk(raw: &[u8], addr: u64, mnemonic: &str, operands: String, kind: InstrKind) -> Instruction {
    let mut i = Instruction::new(addr, raw.to_vec(), mnemonic, &operands);
    i.kind = kind;
    i
}

fn inst16(raw: &[u8], addr: u64, v: u16) -> Instruction {
    mk(raw, addr, ".inst", format!("{v:04X}"), InstrKind::Normal)
}

/// Decode one logical 16-bit instruction value (op1 < 8 space).
/// Returns None when the encoding is unknown / out of subset.
fn decode16(v: u16, addr: u64, raw: &[u8]) -> Option<Instruction> {
    let w = v as u32;
    let op1 = (w >> 12) & 0xf;
    let r1 = (w >> 8) & 0xf;
    let op2 = (w >> 4) & 0xf;
    let r2 = w & 0xf;
    let n = InstrKind::Normal;
    let some = |mnemonic: &str, operands: String, kind: InstrKind| {
        Some(mk(raw, addr, mnemonic, operands, kind))
    };
    match op1 {
        // Register-register ALU (bin-op macro reg/reg forms, sub, cmp...):
        // OP1_0 with op2 selecting the operation.
        0x0 => {
            let name = match op2 {
                0x0 => "subv",
                0x1 => "subx",
                0x2 => "sub",
                0x3 => "neg",
                0x4 => "cmp",
                0x5 => "cmpu",
                0x8 => "addv",
                0x9 => "addx",
                0xa => "add",
                0xb => "not",
                0xc => "and",
                0xd => "xor",
                0xe => "or",
                _ => "",
            };
            if !name.is_empty() {
                let ops = if name == "not" || name == "neg" {
                    // not/neg take (dr, sr) in the syntax strings too.
                    format!("{}, {}", gr(r1), gr(r2))
                } else {
                    format!("{}, {}", gr(r1), gr(r2))
                };
                return some(name, ops, n);
            }
            // btst (SPECIAL_M32R): OP1_0, bit11 = 0, uimm3 bits 10-8, OP2_15.
            if op2 == 0xf && (w >> 11) & 1 == 0 {
                return some("btst", format!("#{}, {}", (w >> 8) & 0x7, gr(r2)), n);
            }
            None
        }
        // OP1_1 misc: reg shifts, mul/mv/mvfc/mvtc, jumps, rte, trap.
        0x1 => match op2 {
            0x0 => some("srl", format!("{}, {}", gr(r1), gr(r2)), n),
            0x2 => some("sra", format!("{}, {}", gr(r1), gr(r2)), n),
            0x4 => some("sll", format!("{}, {}", gr(r1), gr(r2)), n),
            0x6 => some("mul", format!("{}, {}", gr(r1), gr(r2)), n),
            0x8 => some("mv", format!("{}, {}", gr(r1), gr(r2)), n),
            0x9 => some("mvfc", format!("{}, {}", gr(r1), cr(r2)), n),
            0xa => some("mvtc", format!("{}, {}", gr(r2), cr(r1)), n),
            // jmp/jl/jc/jnc: OP1_1, f-r1 = 15/14/12/13, OP2_12, sr.
            0xc => match r1 {
                0xf => {
                    let kind = if r2 == 14 {
                        InstrKind::Ret // jmp lr return idiom (no ret insn)
                    } else {
                        InstrKind::Jump
                    };
                    some("jmp", gr(r2), kind)
                }
                0xe => some("jl", gr(r2), InstrKind::Call),
                0xc => some("jc", gr(r2), InstrKind::CondJump),
                0xd => some("jnc", gr(r2), InstrKind::CondJump),
                _ => None,
            },
            // rte: OP1_1 OP2_13 (f-r1 0) (f-r2 6) -- exact word 0x10d6.
            0xd => {
                if r1 == 0 && r2 == 6 {
                    some("rte", String::new(), InstrKind::Ret)
                } else {
                    None
                }
            }
            // trap: OP1_1 OP2_15 (f-r1 0) uimm4 (bits 3-0).
            0xf => {
                if r1 == 0 {
                    some("trap", format!("#{r2}"), n)
                } else {
                    None
                }
            }
            _ => None,
        },
        // OP1_2 loads/stores (load-op/store-op macros, ld+/st+/st-, lock).
        0x2 => {
            let ld = match op2 {
                0x8 => Some("ldb"),
                0x9 => Some("ldub"),
                0xa => Some("ldh"),
                0xb => Some("lduh"),
                0xc => Some("ld"),
                _ => None,
            };
            if let Some(name) = ld {
                return some(name, format!("{}, @{}", gr(r1), gr(r2)), n);
            }
            let st = match op2 {
                0x0 => Some("stb"),
                0x2 => Some("sth"),
                0x4 => Some("st"),
                _ => None,
            };
            if let Some(name) = st {
                return some(name, format!("{}, @{}", gr(r1), gr(r2)), n);
            }
            match op2 {
                0xe => some("ld", format!("{}, @{}+", gr(r1), gr(r2)), n),
                0x6 => some("st", format!("{}, @+{}", gr(r1), gr(r2)), n),
                0x7 => some("st", format!("{}, @-{}", gr(r1), gr(r2)), n),
                0x1 => some("stb", format!("{}, @{}+", gr(r1), gr(r2)), n),
                0x3 => some("sth", format!("{}, @{}+", gr(r1), gr(r2)), n),
                0xd => some("lock", format!("{}, @{}", gr(r1), gr(r2)), n),
                0x5 => some("unlock", format!("{}, @{}", gr(r1), gr(r2)), n),
                _ => None,
            }
        }
        // OP1_3 is the accumulator MAC group (machi/maclo/mulhi/...):
        // out of this subset.
        0x3 => None,
        // addi: OP1_4 dr simm8.
        0x4 => some("addi", format!("{}, {}", gr(r1), imm(s8(w))), n),
        // OP1_5 immediate shifts (shift-op macro `i` forms): f-shift-op2
        // bits 7-5 = 0 srli, 1 srai, 2 slli; uimm5 bits 4-0.
        // Base-machine mvfac*/mvtac* forms share OP2_15/OP2_7 with the
        // low nibble as the sub-opcode.
        0x5 => match (w >> 5) & 0x7 {
            0 => some("srli", format!("{}, #{}", gr(r1), w & 0x1f), n),
            1 => some("srai", format!("{}, #{}", gr(r1), w & 0x1f), n),
            2 => some("slli", format!("{}, #{}", gr(r1), w & 0x1f), n),
            _ => match op2 {
                0xf if r2 <= 2 => {
                    let name = ["mvfachi", "mvfaclo", "mvfacmi"][r2 as usize];
                    some(name, gr(r1), n)
                }
                0x7 if r2 <= 1 => {
                    let name = ["mvtachi", "mvtaclo"][r2 as usize];
                    some(name, gr(r1), n)
                }
                _ => None,
            },
        },
        // ldi8: OP1_6 dr simm8.
        0x6 => some("ldi8", format!("{}, {}", gr(r1), imm(s8(w))), n),
        // OP1_7 short branches / nop / psw specials: cond in f-r1 field,
        // disp8 in bits 7-0.  f-disp8 decode: (pc & -4) + disp8*4.
        0x7 => {
            if w == 0x7000 {
                return some("nop", String::new(), InstrKind::Nop);
            }
            if w == 0x7401 {
                return some("sc", String::new(), n);
            }
            if w == 0x7501 {
                return some("snc", String::new(), n);
            }
            match r1 {
                0x1 => some("setpsw", format!("#{}", w & 0xff), n),
                0x2 => some("clrpsw", format!("#{}", w & 0xff), n),
                0x8 => {
                    let t = ((addr & !3) as i64) + s8(w) * 4;
                    let mut i = mk(raw, addr, "bcl.s", format!("0x{t:X}"), InstrKind::Call);
                    i.target = Some(t as u64);
                    Some(i)
                }
                0x9 => {
                    let t = ((addr & !3) as i64) + s8(w) * 4;
                    let mut i = mk(raw, addr, "bncl.s", format!("0x{t:X}"), InstrKind::Call);
                    i.target = Some(t as u64);
                    Some(i)
                }
                0xc | 0xd | 0xe | 0xf => {
                    let (name, kind) = match r1 {
                        0xc => ("bc.s", InstrKind::CondJump),
                        0xd => ("bnc.s", InstrKind::CondJump),
                        0xe => ("bl.s", InstrKind::Call),
                        _ => ("bra.s", InstrKind::Jump),
                    };
                    let t = ((addr & !3) as i64) + s8(w) * 4;
                    let mut i = mk(raw, addr, name, format!("0x{t:X}"), kind);
                    i.target = Some(t as u64);
                    Some(i)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Decode one logical 32-bit instruction value (op1 >= 8 space).
fn decode32(v: u32, addr: u64, raw: &[u8]) -> Option<Instruction> {
    let op1 = (v >> 28) & 0xf;
    let r1 = (v >> 24) & 0xf;
    let op2 = (v >> 20) & 0xf;
    let r2 = (v >> 16) & 0xf;
    let imm16 = v & 0xffff;
    let n = InstrKind::Normal;
    let some = |mnemonic: &str, operands: String, kind: InstrKind| {
        Some(mk(raw, addr, mnemonic, operands, kind))
    };
    let br = |mnemonic: &str, operands: String, kind: InstrKind, t: i64| {
        let mut i = mk(raw, addr, mnemonic, operands, kind);
        i.target = Some(t as u64);
        Some(i)
    };
    match op1 {
        // OP1_8: bin-op `3` forms (add3/and3/or3/xor3; no sub3 in m32r.cpu),
        // cmpi/cmpui (f-r1 0), saturate forms (imm16 marker, m32rx/m32r2).
        0x8 => match op2 {
            0xa => some(
                "add3",
                format!("{}, {}, {}", gr(r1), gr(r2), imm(s16(v))),
                n,
            ),
            0xc => some("and3", format!("{}, {}, #0x{imm16:X}", gr(r1), gr(r2)), n),
            0xd => some("xor3", format!("{}, {}, #0x{imm16:X}", gr(r1), gr(r2)), n),
            0xe => some("or3", format!("{}, {}, #0x{imm16:X}", gr(r1), gr(r2)), n),
            0x4 if r1 == 0 => some("cmpi", format!("{}, {}", gr(r2), imm(s16(v))), n),
            0x5 if r1 == 0 => some("cmpui", format!("{}, {}", gr(r2), imm(s16(v))), n),
            0x6 => match imm16 {
                0 => some("sat", format!("{}, {}", gr(r1), gr(r2)), n),
                0x200 => some("sath", format!("{}, {}", gr(r1), gr(r2)), n),
                0x300 => some("satb", format!("{}, {}", gr(r1), gr(r2)), n),
                _ => None,
            },
            _ => None,
        },
        // OP1_9: div/divu/rem/remu (imm16 field 0), shift `3` forms,
        // ldi16 (sr field 0, OP2_15).
        0x9 => match op2 {
            0x0 if imm16 == 0 => some("div", format!("{}, {}", gr(r1), gr(r2)), n),
            0x1 if imm16 == 0 => some("divu", format!("{}, {}", gr(r1), gr(r2)), n),
            0x2 if imm16 == 0 => some("rem", format!("{}, {}", gr(r1), gr(r2)), n),
            0x3 if imm16 == 0 => some("remu", format!("{}, {}", gr(r1), gr(r2)), n),
            0x8 => some(
                "srl3",
                format!("{}, {}, {}", gr(r1), gr(r2), imm(s16(v))),
                n,
            ),
            0xa => some(
                "sra3",
                format!("{}, {}, {}", gr(r1), gr(r2), imm(s16(v))),
                n,
            ),
            0xc => some(
                "sll3",
                format!("{}, {}, {}", gr(r1), gr(r2), imm(s16(v))),
                n,
            ),
            0xf if r2 == 0 => some("ldi16", format!("{}, {}", gr(r1), imm(s16(v))), n),
            _ => None,
        },
        // OP1_10: load/store with signed disp16 (load-op/store-op `-d` forms).
        0xa => {
            let mem = format!("@({}, {})", crate::model::fmt_imm(s16(v)), gr(r2));
            let ld = match op2 {
                0x8 => Some("ldb"),
                0x9 => Some("ldub"),
                0xa => Some("ldh"),
                0xb => Some("lduh"),
                0xc => Some("ld"),
                _ => None,
            };
            if let Some(name) = ld {
                return some(name, format!("{}, {mem}", gr(r1)), n);
            }
            let st = match op2 {
                0x0 => Some("stb"),
                0x2 => Some("sth"),
                0x4 => Some("st"),
                _ => None,
            };
            match st {
                Some(name) => some(name, format!("{}, {mem}", gr(r1)), n),
                None => None,
            }
        }
        // OP1_11: compare-and-branch disp16.  target = pc + disp16*4
        // (f-disp16 decode).  beq/bne are reg/reg; the `z` forms compare
        // one register with zero (f-r1 field must be 0).
        0xb => {
            let t = (addr as i64) + s16(v) * 4;
            match op2 {
                0x0 => br(
                    "beq",
                    format!("{}, {}, 0x{t:X}", gr(r1), gr(r2)),
                    InstrKind::CondJump,
                    t,
                ),
                0x1 => br(
                    "bne",
                    format!("{}, {}, 0x{t:X}", gr(r1), gr(r2)),
                    InstrKind::CondJump,
                    t,
                ),
                0x8..=0xd if r1 == 0 => {
                    let name = match op2 {
                        0x8 => "beqz",
                        0x9 => "bnez",
                        0xa => "bltz",
                        0xb => "bgez",
                        0xc => "blez",
                        _ => "bgtz",
                    };
                    br(name, format!("{}, 0x{t:X}", gr(r2)), InstrKind::CondJump, t)
                }
                _ => None,
            }
        }
        // seth: OP1_13 OP2_12 dr (f-r2 0) hi16.
        0xd => {
            if op2 == 0xc && r2 == 0 {
                some("seth", format!("{}, #0x{imm16:X}", gr(r1)), n)
            } else {
                None
            }
        }
        // ld24: OP1_14 dr uimm24.
        0xe => some("ld24", format!("{}, 0x{:X}", gr(r1), v & 0xff_ffff), n),
        // OP1_15 long branches: cond in f-r1 field, disp24 target =
        // pc + disp24*4 (f-disp24 decode).
        0xf => {
            let t = (addr as i64) + s24(v) * 4;
            match r1 {
                0xc => br("bc.l", format!("0x{t:X}"), InstrKind::CondJump, t),
                0xd => br("bnc.l", format!("0x{t:X}"), InstrKind::CondJump, t),
                0xe => br("bl.l", format!("0x{t:X}"), InstrKind::Call, t),
                0xf => br("bra.l", format!("0x{t:X}"), InstrKind::Jump, t),
                0x8 => br("bcl.l", format!("0x{t:X}"), InstrKind::Call, t),
                0x9 => br("bncl.l", format!("0x{t:X}"), InstrKind::Call, t),
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        // At a 4-byte boundary with a full word available, select on the
        // high halfword: le -> second halfword in memory, be -> first.
        if (addr & 3) == 0 && off + 4 <= bytes.len() {
            let hi_off = if le { off + 2 } else { off };
            let lo_off = if le { off } else { off + 2 };
            let hi = half(bytes, hi_off, le).unwrap_or(0);
            let lo = half(bytes, lo_off, le).unwrap_or(0);
            if hi & 0x8000 != 0 {
                let v = ((hi as u32) << 16) | lo as u32;
                match decode32(v, addr, &bytes[off..off + 4]) {
                    Some(i) => out.push(i),
                    None => out.push(mk(
                        &bytes[off..off + 4],
                        addr,
                        ".inst",
                        format!("{v:08X}"),
                        InstrKind::Normal,
                    )),
                }
                off += 4;
                continue;
            }
            // Two 16-bit instructions: A is the high halfword, B the low.
            let a_raw = &bytes[hi_off..hi_off + 2];
            out.push(decode16(hi, addr, a_raw).unwrap_or_else(|| inst16(a_raw, addr, hi)));
            // Parallel B: MSB set is stripped before decoding (m32r-dis.c).
            let b_val = lo & 0x7fff;
            let b_raw = &bytes[lo_off..lo_off + 2];
            out.push(
                decode16(b_val, addr + 2, b_raw).unwrap_or_else(|| inst16(b_raw, addr + 2, b_val)),
            );
            off += 4;
            continue;
        }
        // Unaligned start or a trailing halfword: decode in place.
        let v = half(bytes, off, le).unwrap_or(0);
        let raw = &bytes[off..off + 2];
        out.push(decode16(v, addr, raw).unwrap_or_else(|| inst16(raw, addr, v)));
        off += 2;
    }
    out
}
