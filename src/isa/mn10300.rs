//! Panasonic (Matsushita) MN10300 subset decoder: base MN10300
//! forms (machine 0 in the binutils table) plus a small AM33
//! register-register subset, in the binutils FMT_S0/S1/S2/S4 and
//! FMT_D0/D1/D2/D4/D6 layouts. Instruction lengths are 1-6 bytes
//! in this subset (the full table reaches 7).
//!
//! Sources, fetched and read for this decoder (GNU binutils 2.44-3):
//! - `opcodes/m10300-opc.c` (opcode + operand tables) and
//!   `include/opcode/mn10300.h` (formats, operand flags):
//!   <https://sources.debian.org/data/main/b/binutils/2.44-3/opcodes/m10300-opc.c>
//!   (also at sourceware.org/git, `opcodes/m10300-opc.c`)
//! - `opcodes/m10300-dis.c` (`print_insn_mn10300` length dispatch
//!   and the format-dependent re-reads in `disassemble`, plus the
//!   register-list and RREG/XRREG printing rules).
//!
//! Memory layout is byte-defined, not plain little-endian words:
//! byte 0 first, the prefix word big-endian, trailing 16/32-bit
//! operands little-endian in FMT_S2/FMT_D2/FMT_D4 (the logical
//! IMM32 in FMT_D4 is simply the LE32 at bytes 2..6, and the
//! FMT_S4 `jmp` displacement is the LE32 at bytes 1..5). So the
//! task guesses need correcting: the minimum instruction is
//! 1 byte (FMT_S0, e.g. `nop` = 0xCB), there is no `jsr`
//! (register calls are `calls`), no `dret`/`oneshot`, and no
//! separate ld/st mnemonics (`mov`/`movbu`/`movhu` are the
//! loads/stores). PC-relative targets here are `addr + disp`
//! with no length added (`m10300-dis.c`: `value + memaddr` for
//! `MN10300_OPERAND_PCREL`), unlike MN10200. Registers are
//! `d0`-`d3`/`a0`-`a3`/`sp`; AM33 D6 forms add the 4-bit RREG
//! file (`r0`-`r7`, `a0`-`a3`, `d0`-`d3`) and XRREG (`sp`,
//! `xr1`..) as printed by `m10300-dis.c`. Register lists
//! (movm/ret/call) use its bit names: 0x80 d2, 0x40 d3, 0x20 a2,
//! 0x10 a3, 0x08 other, 0x04 exreg0, 0x02 exreg1, 0x01 exother.
//!
//! Excluded: AM33/AM33_2 FMT_D7/D8/D9/D10 and floating point,
//! AM30 forms, the `udf*` filler encodings, FMT_D3/D5 bit
//! operations on memory, the FMT_D1 single-register asr/lsr/asl
//! forms shadowed by the imm8 forms ahead of them in the table,
//! and the 7-byte FMT_S6 `call`.
//! Reserved/unknown and truncated forms are `.inst` of the
//! 1-byte minimum width. Absolute-memory operands export no
//! `target` (they are data).
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Mn10300Isa { pub little_endian: bool }
//! impl Isa for Mn10300Isa {
//!     fn id(&self) -> &'static str { "mn10300" }
//!     fn name(&self) -> &'static str { "Panasonic MN10300" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         mn10300::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "mn10300" => Mn10300Isa { little_endian: true }
//! // in names(): ("mn10300", "Panasonic MN10300")  (no "(stub)" suffix)
//! ```
//!
//! `le` is accepted for registry symmetry; the MN10300 byte
//! layout above is fixed by the binutils reader and has no
//! big-endian variant, so it is not consulted.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn dreg(n: u32) -> String {
    format!("d{}", n & 3)
}

fn areg(n: u32) -> String {
    format!("a{}", n & 3)
}

/// AM33 RREG file, `m10300-dis.c`: 0-7 `r`, 8-11 `a`, 12-15 `d`.
fn rreg(n: u32) -> String {
    match n & 0xf {
        v @ 0..=7 => format!("r{v}"),
        v @ 8..=11 => format!("a{}", v - 8),
        v => format!("d{}", v - 12),
    }
}

/// AM33 XRREG file: 0 is `sp`, otherwise `xr<n>`.
fn xrreg(n: u32) -> String {
    if n & 0xf == 0 {
        "sp".to_string()
    } else {
        format!("xr{}", n & 0xf)
    }
}

fn reglist(bits: u8) -> String {
    let names: [(u8, &str); 8] = [
        (0x80, "d2"),
        (0x40, "d3"),
        (0x20, "a2"),
        (0x10, "a3"),
        (0x08, "other"),
        (0x04, "exreg0"),
        (0x02, "exreg1"),
        (0x01, "exother"),
    ];
    let picked: Vec<&str> = names
        .iter()
        .filter(|(bit, _)| bits & *bit != 0)
        .map(|(_, n)| *n)
        .collect();
    format!("[{}]", picked.join(", "))
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(at)?,
        *bytes.get(at + 1)?,
        *bytes.get(at + 2)?,
        *bytes.get(at + 3)?,
    ]))
}

fn inst(
    addr: u64,
    chunk: &[u8],
    mnemonic: &str,
    operands: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, operands);
    i.kind = kind;
    i.target = target;
    i
}

fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let b0 = *bytes.first()?;
    let mk = |name: &str, ops: String, kind: InstrKind, target: Option<u64>, len: usize| {
        (inst(addr, &bytes[..len], name, &ops, kind, target), len)
    };
    // MN10300 PC-relative: target = addr + disp (no length added).
    let pcrel = |disp: i64| -> (String, u64) {
        let t = (addr as i64 + disp) as u64;
        (format!("0x{t:X}"), t)
    };
    let memsp = |disp: i64| format!("{}(sp)", fmt_imm(disp));
    let abs = |a: u32| format!("(0x{a:X})");
    let r32 = |v: u32| fmt_imm(v as i32 as i64);
    let r1 = ((b0 >> 2) & 3) as u32;
    let r0 = (b0 & 3) as u32;

    // FMT_S0 one-byte forms, and the 0xD0..0xDB flag-test forms.
    match b0 {
        0xcb => return Some(mk("nop", String::new(), InstrKind::Nop, None, 1)),
        0xff => return Some(mk("break", String::new(), InstrKind::Normal, None, 1)),
        0xd0 => return Some(mk("llt", String::new(), InstrKind::Normal, None, 1)),
        0xd1 => return Some(mk("lgt", String::new(), InstrKind::Normal, None, 1)),
        0xd2 => return Some(mk("lge", String::new(), InstrKind::Normal, None, 1)),
        0xd3 => return Some(mk("lle", String::new(), InstrKind::Normal, None, 1)),
        0xd4 => return Some(mk("lcs", String::new(), InstrKind::Normal, None, 1)),
        0xd5 => return Some(mk("lhi", String::new(), InstrKind::Normal, None, 1)),
        0xd6 => return Some(mk("lcc", String::new(), InstrKind::Normal, None, 1)),
        0xd7 => return Some(mk("lls", String::new(), InstrKind::Normal, None, 1)),
        0xd8 => return Some(mk("leq", String::new(), InstrKind::Normal, None, 1)),
        0xd9 => return Some(mk("lne", String::new(), InstrKind::Normal, None, 1)),
        0xda => return Some(mk("lra", String::new(), InstrKind::Normal, None, 1)),
        0xdb => return Some(mk("setlb", String::new(), InstrKind::Normal, None, 1)),
        _ => {}
    }
    if b0 & 0xf3 == 0x00 {
        return Some(mk("clr", dreg(r1), InstrKind::Normal, None, 1));
    }
    match b0 & 0xfc {
        0x10 => return Some(mk("extb", dreg(r0), InstrKind::Normal, None, 1)),
        0x14 => return Some(mk("extbu", dreg(r0), InstrKind::Normal, None, 1)),
        0x18 => return Some(mk("exth", dreg(r0), InstrKind::Normal, None, 1)),
        0x1c => return Some(mk("exthu", dreg(r0), InstrKind::Normal, None, 1)),
        0x3c => {
            return Some(mk(
                "mov",
                format!("sp, {}", areg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x50 => return Some(mk("inc4", areg(r0), InstrKind::Normal, None, 1)),
        0x54 => return Some(mk("asl2", dreg(r0), InstrKind::Normal, None, 1)),
        _ => {}
    }
    if b0 & 0xf3 == 0x40 {
        return Some(mk("inc", dreg(r1), InstrKind::Normal, None, 1));
    }
    if b0 & 0xf3 == 0x41 {
        return Some(mk("inc", areg(r1), InstrKind::Normal, None, 1));
    }
    match b0 >> 4 {
        0x6 => {
            return Some(mk(
                "mov",
                format!("{}, (a{})", dreg(r1), r0),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x7 => {
            return Some(mk(
                "mov",
                format!("(a{}), {}", r0, dreg(r1)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xe => {
            return Some(mk(
                "add",
                format!("{}, {}", dreg(r1), dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        // 0x8/0x9/0xA/0xB register forms survive only when the two
        // fields differ; equal fields are the 2-byte imm8 forms.
        0x8 if r1 != r0 => {
            return Some(mk(
                "mov",
                format!("{}, {}", dreg(r1), dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x9 if r1 != r0 => {
            return Some(mk(
                "mov",
                format!("{}, {}", areg(r1), areg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xa if r1 != r0 => {
            return Some(mk(
                "cmp",
                format!("{}, {}", dreg(r1), dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xb if r1 != r0 => {
            return Some(mk(
                "cmp",
                format!("{}, {}", areg(r1), areg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        _ => {}
    }

    // FMT_S2 three-byte forms keyed on byte 0 (LE16 trailing word:
    // immediate, or a bare memory address):
    //   0x24 mov imm16,a; 0x2C mov simm16,d; 0x30/34/38 mov/movbu/
    //   movhu (imm16),d. Stores 0x01/02/03 (mask 0xF3) carry DM1
    //   in bits3-2.
    match b0 & 0xfc {
        0x24 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "mov",
                format!("{}, {}", fmt_imm(v as i64), areg(r0)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x2c => {
            let v = le16(bytes, 1)? as i16 as i64;
            return Some(mk(
                "mov",
                format!("{}, {}", fmt_imm(v), dreg(r0)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x30 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "mov",
                format!("{}, {}", abs(v as u32), dreg(r0)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x34 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "movbu",
                format!("{}, {}", abs(v as u32), dreg(r0)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x38 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "movhu",
                format!("{}, {}", abs(v as u32), dreg(r0)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        _ => {}
    }
    match b0 & 0xf3 {
        0x01 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "mov",
                format!("{}, {}", dreg(r1), abs(v as u32)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x02 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "movbu",
                format!("{}, {}", dreg(r1), abs(v as u32)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        0x03 => {
            let v = le16(bytes, 1)?;
            return Some(mk(
                "movhu",
                format!("{}, {}", dreg(r1), abs(v as u32)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        _ => {}
    }

    // jmp/call/ret specials keyed on the whole first byte.
    if b0 == 0xcc {
        let disp = le16(bytes, 1)? as i16 as i64;
        let (ops, t) = pcrel(disp);
        return Some(mk("jmp", ops, InstrKind::Jump, Some(t), 3));
    }
    if b0 == 0xdc {
        // FMT_S4: the SPLIT re-read makes the displacement the
        // LE32 at bytes 1..5.
        let disp = le32(bytes, 1)? as i32 as i64;
        let (ops, t) = pcrel(disp);
        return Some(mk("jmp", ops, InstrKind::Jump, Some(t), 5));
    }
    if b0 == 0xcd {
        // FMT_S4 call: LE16 disp (bytes1-2), reglist (byte3),
        // imm8 (byte4), per the size-5 re-read in m10300-dis.c.
        let disp = le16(bytes, 1)? as i16 as i64;
        let regs = *bytes.get(3)?;
        let imm = *bytes.get(4)?;
        let (target, _) = pcrel(disp);
        let t = (addr as i64 + disp) as u64;
        return Some(mk(
            "call",
            format!("{target}, {}, {}", reglist(regs), fmt_imm(imm as i64)),
            InstrKind::Call,
            Some(t),
            5,
        ));
    }
    if b0 == 0xde || b0 == 0xdf {
        let regs = *bytes.get(1)?;
        let imm = *bytes.get(2)?;
        let name = if b0 == 0xde { "retf" } else { "ret" };
        return Some(mk(
            name,
            format!("{}, {}", reglist(regs), fmt_imm(imm as i64)),
            InstrKind::Ret,
            None,
            3,
        ));
    }

    // FMT_D1 three-byte forms (0xF8 prefix): [F8, b1, b2] with
    // register fields in b1 (extra_shift 8) and the 8-bit
    // displacement/immediate in b2.
    if b0 == 0xf8 {
        let b1 = *bytes.get(1)?;
        let b2 = *bytes.get(2)?;
        let sd8 = b2 as i8 as i64;
        match b1 {
            0xe8 => {
                let (ops, t) = pcrel(sd8);
                return Some(mk("bvc", ops, InstrKind::CondJump, Some(t), 3));
            }
            0xe9 => {
                let (ops, t) = pcrel(sd8);
                return Some(mk("bvs", ops, InstrKind::CondJump, Some(t), 3));
            }
            0xea => {
                let (ops, t) = pcrel(sd8);
                return Some(mk("bnc", ops, InstrKind::CondJump, Some(t), 3));
            }
            0xeb => {
                let (ops, t) = pcrel(sd8);
                return Some(mk("bns", ops, InstrKind::CondJump, Some(t), 3));
            }
            0xfe => {
                return Some(mk(
                    "add",
                    format!("{}, sp", fmt_imm(sd8)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            _ => {}
        }
        let dn = (b1 & 3) as u32;
        match b1 & 0xfc {
            0xc0 => {
                return Some(mk(
                    "asl",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0xc4 => {
                return Some(mk(
                    "lsr",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0xc8 => {
                return Some(mk(
                    "asr",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0xe0 => {
                return Some(mk(
                    "and",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0xe4 => {
                return Some(mk(
                    "or",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0xec => {
                return Some(mk(
                    "btst",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            // (imm8,sp) loads: the (sp) entry (mask ...FF) wins
            // when the imm8 byte is zero, as in the table order.
            0xb8 => {
                let dst = if b2 == 0 {
                    "(sp)".to_string()
                } else {
                    memsp(b2 as i64)
                };
                return Some(mk(
                    "movbu",
                    format!("{dst}, {}", dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0xbc => {
                let dst = if b2 == 0 {
                    "(sp)".to_string()
                } else {
                    memsp(b2 as i64)
                };
                return Some(mk(
                    "movhu",
                    format!("{dst}, {}", dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            _ => {}
        }
        if b1 & 0xf3 == 0x92 || b1 & 0xf3 == 0x93 {
            let reg = ((b1 >> 2) & 3) as u32;
            let dst = if b2 == 0 {
                "(sp)".to_string()
            } else {
                memsp(b2 as i64)
            };
            let name = if b1 & 0xf3 == 0x92 { "movbu" } else { "movhu" };
            return Some(mk(
                name,
                format!("{}, {dst}", dreg(reg)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        let an = (b1 & 3) as u32;
        let rn1 = ((b1 >> 2) & 3) as u32;
        let m = format!("{}(a{})", fmt_imm(sd8), an);
        let hit = match b1 >> 4 {
            0x0 => Some(("mov", format!("{m}, {}", dreg(rn1)))),
            0x1 => Some(("mov", format!("{}, {m}", dreg(rn1)))),
            0x2 => Some(("mov", format!("{m}, {}", areg(rn1)))),
            0x3 => Some(("mov", format!("{}, {m}", areg(rn1)))),
            0x4 => Some(("movbu", format!("{m}, {}", dreg(rn1)))),
            0x5 => Some(("movbu", format!("{}, {m}", dreg(rn1)))),
            0x6 => Some(("movhu", format!("{m}, {}", dreg(rn1)))),
            0x7 => Some(("movhu", format!("{}, {m}", dreg(rn1)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 3));
    }

    // AM33 FMT_D6 three-byte forms (0xF9 prefix, machine AM33):
    // [F9, b1, b2], RM2/XRM2 in b2 bits7-4, RN0/RM0 in bits3-0.
    // The base-machine FMT_D1 encodings at F9 are the udf* fillers
    // (skipped), whose masks leave bits1-0 of b1 free and so do
    // not collide with the exact b1 values below.
    if b0 == 0xf9 {
        let b1 = *bytes.get(1)?;
        let b2 = *bytes.get(2)?;
        let hi = (b2 >> 4) as u32;
        let lo = (b2 & 0xf) as u32;
        let dual = |name: &str| {
            Some(mk(
                name,
                format!("{}, {}", rreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            ))
        };
        let single = |name: &str| Some(mk(name, rreg(lo), InstrKind::Normal, None, 3));
        return match b1 {
            0x08 => dual("mov"),
            0x09 => dual("and"),
            0x18 => single("ext"),
            0x19 => dual("or"),
            0x28 => dual("extb"),
            0x29 => dual("xor"),
            0x38 => dual("extbu"),
            0x39 => single("not"),
            0x48 => dual("exth"),
            0x49 => dual("asr"),
            0x58 => dual("exthu"),
            0x59 => dual("lsr"),
            0x69 => dual("asl"),
            0x68 => single("clr"),
            0x78 => dual("add"),
            0x79 => single("asl2"),
            0x88 => dual("addc"),
            0x89 => single("ror"),
            0x98 => dual("sub"),
            0x99 => single("rol"),
            0xa8 => dual("subc"),
            0xa9 => dual("mul"),
            0xb9 => dual("mulu"),
            0xc9 => dual("div"),
            0xb8 => single("inc"),
            0xc8 => single("inc4"),
            0xd8 => dual("cmp"),
            0xd9 => dual("divu"),
            0xe8 => Some(mk(
                "mov",
                format!("{}, {}", xrreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            0xf8 => Some(mk(
                "mov",
                format!("{}, {}", rreg(hi), xrreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x0a => Some(mk(
                "mov",
                format!("({}), {}", rreg(lo), rreg(hi)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x1a => Some(mk(
                "mov",
                format!("{}, ({})", rreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x6a => Some(mk(
                "mov",
                format!("({})+, {}", rreg(lo), rreg(hi)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x7a => Some(mk(
                "mov",
                format!("{}, ({})+", rreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x2a => Some(mk(
                "movbu",
                format!("({}), {}", rreg(lo), rreg(hi)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x3a => Some(mk(
                "movbu",
                format!("{}, ({})", rreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x4a => Some(mk(
                "movhu",
                format!("({}), {}", rreg(lo), rreg(hi)),
                InstrKind::Normal,
                None,
                3,
            )),
            0x5a => Some(mk(
                "movhu",
                format!("{}, ({})", rreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            0xea => Some(mk(
                "movhu",
                format!("({})+, {}", rreg(lo), rreg(hi)),
                InstrKind::Normal,
                None,
                3,
            )),
            0xfa => Some(mk(
                "movhu",
                format!("{}, ({})+", rreg(hi), rreg(lo)),
                InstrKind::Normal,
                None,
                3,
            )),
            _ => None,
        };
    }

    // FMT_D2 four-byte forms (0xFA prefix): [FA, b1, LE16...].
    if b0 == 0xfa {
        let b1 = *bytes.get(1)?;
        let trail = le16(bytes, 2)?;
        let simm = trail as i16 as i64;
        match b1 {
            0xfe => {
                return Some(mk(
                    "add",
                    format!("{}, sp", fmt_imm(simm)),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            0xff => {
                let (ops, t) = pcrel(simm);
                return Some(mk("calls", ops, InstrKind::Call, Some(t), 4));
            }
            0xfc => {
                return Some(mk(
                    "and",
                    format!("{}, psw", fmt_imm(trail as i64)),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            0xfd => {
                return Some(mk(
                    "or",
                    format!("{}, psw", fmt_imm(trail as i64)),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            _ => {}
        }
        if b1 & 0xf3 == 0x80 {
            let reg = ((b1 >> 2) & 3) as u32;
            return Some(mk(
                "mov",
                format!("{}, {}", areg(reg), abs(trail as u32)),
                InstrKind::Normal,
                None,
                4,
            ));
        }
        if matches!(b1 & 0xf3, 0x90..=0x93) {
            let reg = ((b1 >> 2) & 3) as u32;
            let hit = match b1 & 0xf3 {
                0x90 => Some(("mov", format!("{}, {}", areg(reg), memsp(trail as i64)))),
                0x91 => Some(("mov", format!("{}, {}", dreg(reg), memsp(trail as i64)))),
                0x92 => Some(("movbu", format!("{}, {}", dreg(reg), memsp(trail as i64)))),
                0x93 => Some(("movhu", format!("{}, {}", dreg(reg), memsp(trail as i64)))),
                _ => None,
            };
            if let Some((name, ops)) = hit {
                return Some(mk(name, ops, InstrKind::Normal, None, 4));
            }
        }
        let reg = (b1 & 3) as u32;
        let hit = match b1 & 0xfc {
            0xa0 => Some(("mov", format!("{}, {}", abs(trail as u32), areg(reg)))),
            0xb0 => Some(("mov", format!("{}, {}", memsp(trail as i64), areg(reg)))),
            0xb4 => Some(("mov", format!("{}, {}", memsp(trail as i64), dreg(reg)))),
            0xb8 => Some(("movbu", format!("{}, {}", memsp(trail as i64), dreg(reg)))),
            0xbc => Some(("movhu", format!("{}, {}", memsp(trail as i64), dreg(reg)))),
            0xc0 => Some(("add", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0xc8 => Some(("cmp", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0xd0 => Some(("add", format!("{}, {}", fmt_imm(simm), areg(reg)))),
            0xd8 => Some(("cmp", format!("{}, {}", fmt_imm(trail as i64), areg(reg)))),
            0xe0 => Some(("and", format!("{}, {}", fmt_imm(trail as i64), dreg(reg)))),
            0xe4 => Some(("or", format!("{}, {}", fmt_imm(trail as i64), dreg(reg)))),
            0xe8 => Some(("xor", format!("{}, {}", fmt_imm(trail as i64), dreg(reg)))),
            0xec => Some(("btst", format!("{}, {}", fmt_imm(trail as i64), dreg(reg)))),
            _ => None,
        };
        if let Some((name, ops)) = hit {
            return Some(mk(name, ops, InstrKind::Normal, None, 4));
        }
        let an = (b1 & 3) as u32;
        let rn1 = ((b1 >> 2) & 3) as u32;
        let m = format!("{}(a{})", fmt_imm(simm), an);
        let hit = match b1 >> 4 {
            0x0 => Some(("mov", format!("{m}, {}", dreg(rn1)))),
            0x1 => Some(("mov", format!("{}, {m}", dreg(rn1)))),
            0x2 => Some(("mov", format!("{m}, {}", areg(rn1)))),
            0x3 => Some(("mov", format!("{}, {m}", areg(rn1)))),
            0x4 => Some(("movbu", format!("{m}, {}", dreg(rn1)))),
            0x5 => Some(("movbu", format!("{}, {m}", dreg(rn1)))),
            0x6 => Some(("movhu", format!("{m}, {}", dreg(rn1)))),
            0x7 => Some(("movhu", format!("{}, {m}", dreg(rn1)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 4));
    }

    // FMT_D4 six-byte forms (0xFC prefix): [FC, b1, LE32...].
    if b0 == 0xfc {
        let b1 = *bytes.get(1)?;
        let imm32 = le32(bytes, 2)?;
        let simm32 = imm32 as i32 as i64;
        match b1 {
            0xfe => {
                return Some(mk(
                    "add",
                    format!("{}, sp", r32(imm32)),
                    InstrKind::Normal,
                    None,
                    6,
                ));
            }
            0xff => {
                let (ops, t) = pcrel(simm32);
                return Some(mk("calls", ops, InstrKind::Call, Some(t), 6));
            }
            _ => {}
        }
        if matches!(b1 & 0xf3, 0x80..=0x83 | 0x90..=0x93) {
            let reg = ((b1 >> 2) & 3) as u32;
            let hit = match b1 & 0xf3 {
                0x80 => Some(("mov", format!("{}, {}", areg(reg), abs(imm32)))),
                0x81 => Some(("mov", format!("{}, {}", dreg(reg), abs(imm32)))),
                0x82 => Some(("movbu", format!("{}, {}", dreg(reg), abs(imm32)))),
                0x83 => Some(("movhu", format!("{}, {}", dreg(reg), abs(imm32)))),
                0x90 => Some(("mov", format!("{}, {}", areg(reg), memsp(simm32)))),
                0x91 => Some(("mov", format!("{}, {}", dreg(reg), memsp(simm32)))),
                0x92 => Some(("movbu", format!("{}, {}", dreg(reg), memsp(simm32)))),
                0x93 => Some(("movhu", format!("{}, {}", dreg(reg), memsp(simm32)))),
                _ => None,
            };
            if let Some((name, ops)) = hit {
                return Some(mk(name, ops, InstrKind::Normal, None, 6));
            }
            return None;
        }
        let reg = (b1 & 3) as u32;
        let hit = match b1 & 0xfc {
            0xa0 => Some(("mov", format!("{}, {}", abs(imm32), areg(reg)))),
            0xa4 => Some(("mov", format!("{}, {}", abs(imm32), dreg(reg)))),
            0xa8 => Some(("movbu", format!("{}, {}", abs(imm32), dreg(reg)))),
            0xac => Some(("movhu", format!("{}, {}", abs(imm32), dreg(reg)))),
            0xb0 => Some(("mov", format!("{}, {}", memsp(simm32), areg(reg)))),
            0xb4 => Some(("mov", format!("{}, {}", memsp(simm32), dreg(reg)))),
            0xb8 => Some(("movbu", format!("{}, {}", memsp(simm32), dreg(reg)))),
            0xbc => Some(("movhu", format!("{}, {}", memsp(simm32), dreg(reg)))),
            0xc0 => Some(("add", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xc4 => Some(("sub", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xc8 => Some(("cmp", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xcc => Some(("mov", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xd0 => Some(("add", format!("{}, {}", r32(imm32), areg(reg)))),
            0xd4 => Some(("sub", format!("{}, {}", r32(imm32), areg(reg)))),
            0xd8 => Some(("cmp", format!("{}, {}", r32(imm32), areg(reg)))),
            0xdc => Some(("mov", format!("{}, {}", r32(imm32), areg(reg)))),
            0xe0 => Some(("and", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xe4 => Some(("or", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xe8 => Some(("xor", format!("{}, {}", r32(imm32), dreg(reg)))),
            0xec => Some(("btst", format!("{}, {}", r32(imm32), dreg(reg)))),
            _ => None,
        };
        if let Some((name, ops)) = hit {
            return Some(mk(name, ops, InstrKind::Normal, None, 6));
        }
        let an = (b1 & 3) as u32;
        let rn1 = ((b1 >> 2) & 3) as u32;
        let m = format!("{}(a{})", r32(imm32), an);
        let hit = match b1 >> 4 {
            0x0 => Some(("mov", format!("{m}, {}", dreg(rn1)))),
            0x1 => Some(("mov", format!("{}, {m}", dreg(rn1)))),
            0x2 => Some(("mov", format!("{m}, {}", areg(rn1)))),
            0x3 => Some(("mov", format!("{}, {m}", areg(rn1)))),
            0x4 => Some(("movbu", format!("{m}, {}", dreg(rn1)))),
            0x5 => Some(("movbu", format!("{}, {m}", dreg(rn1)))),
            0x6 => Some(("movhu", format!("{m}, {}", dreg(rn1)))),
            0x7 => Some(("movhu", format!("{}, {m}", dreg(rn1)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 6));
    }

    // Remaining two-byte forms (FMT_S1 and FMT_D0). Byte 1 selects.
    let b1 = *bytes.get(1)?;
    let sd8 = b1 as i8 as i64;

    // FMT_S1 imm8 / (imm8,sp) / branch / movm forms in 0x20..0xCF.
    match b0 & 0xfc {
        0x20 => {
            return Some(mk(
                "add",
                format!("{}, {}", fmt_imm(sd8), areg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x28 => {
            return Some(mk(
                "add",
                format!("{}, {}", fmt_imm(sd8), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x58 => {
            let dst = if b1 == 0 {
                "(sp)".to_string()
            } else {
                memsp(b1 as i64)
            };
            return Some(mk(
                "mov",
                format!("{dst}, {}", dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x5c => {
            let dst = if b1 == 0 {
                "(sp)".to_string()
            } else {
                memsp(b1 as i64)
            };
            return Some(mk(
                "mov",
                format!("{dst}, {}", areg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        _ => {}
    }
    if b0 & 0xf3 == 0x42 || b0 & 0xf3 == 0x43 {
        let dst = if b1 == 0 {
            "(sp)".to_string()
        } else {
            memsp(b1 as i64)
        };
        let src = if b0 & 0xf3 == 0x42 {
            dreg(r1)
        } else {
            areg(r1)
        };
        return Some(mk(
            "mov",
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    match b0 >> 4 {
        0x8 => {
            return Some(mk(
                "mov",
                format!("{}, {}", fmt_imm(sd8), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x9 => {
            return Some(mk(
                "mov",
                format!("{}, {}", fmt_imm(b1 as i64), areg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xa => {
            return Some(mk(
                "cmp",
                format!("{}, {}", fmt_imm(sd8), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xb => {
            return Some(mk(
                "cmp",
                format!("{}, {}", fmt_imm(b1 as i64), areg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xc => {
            let (name, kind) = match b0 {
                0xc0 => ("blt", InstrKind::CondJump),
                0xc1 => ("bgt", InstrKind::CondJump),
                0xc2 => ("bge", InstrKind::CondJump),
                0xc3 => ("ble", InstrKind::CondJump),
                0xc4 => ("bcs", InstrKind::CondJump),
                0xc5 => ("bhi", InstrKind::CondJump),
                0xc6 => ("bcc", InstrKind::CondJump),
                0xc7 => ("bls", InstrKind::CondJump),
                0xc8 => ("beq", InstrKind::CondJump),
                0xc9 => ("bne", InstrKind::CondJump),
                0xca => ("bra", InstrKind::Jump),
                0xce => {
                    return Some(mk(
                        "movm",
                        format!("(sp), {}", reglist(b1)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xcf => {
                    return Some(mk(
                        "movm",
                        format!("{}, (sp)", reglist(b1)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                _ => return None,
            };
            let (ops, t) = pcrel(sd8);
            return Some(mk(name, ops, kind, Some(t), 2));
        }
        _ => {}
    }

    // FMT_D0 prefixes 0xF0..0xF4: register fields in b1, no
    // extra_shift.
    let lo = (b1 & 3) as u32;
    let mid = ((b1 >> 2) & 3) as u32;
    match b0 {
        0xf0 => {
            match b1 {
                0xc0 => return Some(mk("syscall", String::new(), InstrKind::Normal, None, 2)),
                0xfc => return Some(mk("rets", String::new(), InstrKind::Ret, None, 2)),
                0xfd => return Some(mk("rti", String::new(), InstrKind::Ret, None, 2)),
                0xfe => return Some(mk("trap", String::new(), InstrKind::Normal, None, 2)),
                0xff => return Some(mk("rtm", String::new(), InstrKind::Ret, None, 2)),
                _ => {}
            }
            if b1 & 0xfc == 0xf4 {
                return Some(mk("jmp", format!("(a{})", lo), InstrKind::Jump, None, 2));
            }
            if b1 & 0xfc == 0xf0 {
                return Some(mk("calls", format!("(a{})", lo), InstrKind::Call, None, 2));
            }
            let hit = match b1 >> 4 {
                0x0 => Some(("mov", format!("(a{}), {}", lo, areg(mid)))),
                0x1 => Some(("mov", format!("{}, (a{})", areg(mid), lo))),
                0x4 => Some(("movbu", format!("(a{}), {}", lo, dreg(mid)))),
                0x5 => Some(("movbu", format!("{}, (a{})", dreg(mid), lo))),
                0x6 => Some(("movhu", format!("(a{}), {}", lo, dreg(mid)))),
                0x7 => Some(("movhu", format!("{}, (a{})", dreg(mid), lo))),
                0x8 => Some(("bset", format!("{}, (a{})", dreg(mid), lo))),
                0x9 => Some(("bclr", format!("{}, (a{})", dreg(mid), lo))),
                _ => None,
            };
            return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 2));
        }
        0xf1 => {
            let hit = match b1 >> 4 {
                0x0 => Some(("sub", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x1 => Some(("sub", format!("{}, {}", areg(mid), dreg(lo)))),
                0x2 => Some(("sub", format!("{}, {}", dreg(mid), areg(lo)))),
                0x3 => Some(("sub", format!("{}, {}", areg(mid), areg(lo)))),
                0x4 => Some(("addc", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x5 => Some(("add", format!("{}, {}", areg(mid), dreg(lo)))),
                0x6 => Some(("add", format!("{}, {}", dreg(mid), areg(lo)))),
                0x7 => Some(("add", format!("{}, {}", areg(mid), areg(lo)))),
                0x8 => Some(("subc", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x9 => Some(("cmp", format!("{}, {}", areg(mid), dreg(lo)))),
                0xa => Some(("cmp", format!("{}, {}", dreg(mid), areg(lo)))),
                0xd => Some(("mov", format!("{}, {}", areg(mid), dreg(lo)))),
                0xe => Some(("mov", format!("{}, {}", dreg(mid), areg(lo)))),
                _ => None,
            };
            return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 2));
        }
        0xf2 => {
            match b1 & 0xf3 {
                0xf0 => {
                    return Some(mk(
                        "mov",
                        format!("{}, sp", areg(mid)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xf2 => {
                    return Some(mk(
                        "mov",
                        format!("{}, mdr", dreg(mid)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xf3 => {
                    return Some(mk(
                        "mov",
                        format!("{}, psw", dreg(mid)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                _ => {}
            }
            match b1 & 0xfc {
                0x30 => return Some(mk("not", dreg(lo), InstrKind::Normal, None, 2)),
                0x80 => return Some(mk("rol", dreg(lo), InstrKind::Normal, None, 2)),
                0x84 => return Some(mk("ror", dreg(lo), InstrKind::Normal, None, 2)),
                0xd0 => return Some(mk("ext", dreg(lo), InstrKind::Normal, None, 2)),
                0xe0 => {
                    return Some(mk(
                        "mov",
                        format!("mdr, {}", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xe4 => {
                    return Some(mk(
                        "mov",
                        format!("psw, {}", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                _ => {}
            }
            let hit = match b1 >> 4 {
                0x0 => Some(("and", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x1 => Some(("or", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x2 => Some(("xor", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x4 => Some(("mul", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x5 => Some(("mulu", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x6 => Some(("div", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x7 => Some(("divu", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x9 => Some(("asl", format!("{}, {}", dreg(mid), dreg(lo)))),
                0xa => Some(("lsr", format!("{}, {}", dreg(mid), dreg(lo)))),
                0xb => Some(("asr", format!("{}, {}", dreg(mid), dreg(lo)))),
                _ => None,
            };
            return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 2));
        }
        0xf3 | 0xf4 => {
            // Indexed by a data register: DI in bits3-2, the base
            // address register in bits1-0, the second register in
            // bits5-4; bits7-6 pick name and direction.
            let di = ((b1 >> 2) & 3) as u32;
            let reg2 = ((b1 >> 4) & 3) as u32;
            let memx = format!("(d{di}, a{lo})");
            let memd = format!("(d{di}, a{lo})");
            let hit = if b0 == 0xf3 {
                match b1 >> 6 {
                    0 => Some(("mov", format!("{memx}, {}", dreg(reg2)))),
                    1 => Some(("mov", format!("{}, {memd}", dreg(reg2)))),
                    2 => Some(("mov", format!("{memx}, {}", areg(reg2)))),
                    _ => Some(("mov", format!("{}, {memd}", areg(reg2)))),
                }
            } else {
                match b1 >> 6 {
                    0 => Some(("movbu", format!("{memx}, {}", dreg(reg2)))),
                    1 => Some(("movbu", format!("{}, {memd}", dreg(reg2)))),
                    2 => Some(("movhu", format!("{memx}, {}", dreg(reg2)))),
                    _ => Some(("movhu", format!("{}, {memd}", dreg(reg2)))),
                }
            };
            return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 2));
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let _ = le; // fixed byte layout, see header
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 1 && off + n <= bytes.len() => {
                out.push(ins);
                off += n;
            }
            _ => {
                out.push(Instruction::new(
                    addr,
                    vec![bytes[off]],
                    ".inst",
                    &format!("{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
