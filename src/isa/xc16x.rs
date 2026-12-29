//! Infineon XC16X (C167/C166 family) subset decoder: 16-bit words,
//! little-endian by default (`le` selects the word byte order),
//! with a second word for the double-word forms.
//!
//! Encoding (binutils `cpu/xc16x.cpu` + generated
//! `opcodes/xc16x-opc.c`, cross-checked against the Siemens
//! *Instruction Set Manual for C166* v1.2 opcode table:
//! https://github.com/redox-os/binutils-gdb/blob/master/cpu/xc16x.cpu):
//! - The first (low) byte is `op1:op2` (bits 7-4 = op1, bits 3-0 =
//!   op2). Register-register forms carry the destination in
//!   bits 15-12 and the source in bits 11-8 (`nm` in the manual).
//! - ALU groups (op1 0..7) are add/addc/sub/subc/cmp/xor/and/or;
//!   op2 0/1 = register, 2/3 = `reg,mem`, 4/5 = `mem,reg`,
//!   6 = `reg,#data16`, 7 = `reg,#data8` (second word low byte,
//!   high byte zero), 8/9 = the short forms selected by bits
//!   11-10 (`:0###` = #data3, `:10ii` = `[Rwi]`, `:11ii` = `[Rwi+]`,
//!   `ii` = bits 9-8, R0-R3 only).
//! - `reg` operands are the 8-bit direct-register encoding of the
//!   second byte: 240-255 = `r0`-`r15`, plus the SFR names DPP0-DPP3,
//!   CSP, MDH, MDL, CP, SP, PSW and friends from the CGEN keyword
//!   tables; byte registers encode `rl0,rh0,...,rl7,rh7` the same way.
//! - `JMPR`/`CALLR`/`JB` displacements count words from the
//!   following instruction (`target = addr + len + rel*2`).
//!
//! Covered: nop/ret/rets/reti/retp, word and byte
//! add/sub/cmp/and/or/xor (+carry forms), mov/movb/movbs/movbz in
//! register, indirect, indirect-with-displacement, direct-memory
//! and immediate forms, neg/cpl, mul/div family, shifts/rotates,
//! cmpi1/cmpi2/cmpd1/cmpd2, push/pop, `jmpr` (all condition codes),
//! `callr`, `jb`/`jnb`/`jbc`/`jnbs`, `jmpa`/`calla` (the `c0`
//! second-byte form), `jmps`/`calls`, `jmpi`/`calli`, `pcall`,
//! `trap`, and `bclr`/`bset`. Bit-to-bit, bit-field, EXT and
//! system-control forms are not decoded and fall back to `.inst`
//! at width 2.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Xc16xIsa;
//! impl Isa for Xc16xIsa {
//!     fn id(&self) -> &'static str {
//!         if self.little_endian { "xc16x" } else { "c167" }
//!     }
//!     fn name(&self) -> &'static str { "Infineon XC16X (C167)" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         xc16x::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "xc16x" | "c167" => Xc16xIsa { little_endian: true }
//! // in names(): ("xc16x", "Infineon XC16X (C167)"), no "(stub)".
//! ```

use crate::model::{InstrKind, Instruction};

const CONDS: [&str; 16] = [
    "uc", "net", "z", "nz", "v", "nv", "n", "nn", "c", "nc", "sgt", "sle", "slt", "sge", "ugt",
    "ule",
];
const WORD_OPS: [&str; 8] = ["add", "addc", "sub", "subc", "cmp", "xor", "and", "or"];
const BYTE_OPS: [&str; 8] = [
    "addb", "addcb", "subb", "subcb", "cmpb", "xorb", "andb", "orb",
];

fn regw(n: u32) -> String {
    format!("r{}", n & 15)
}

fn regb(n: u32) -> String {
    let n = n & 15;
    format!("r{}{}", if n % 2 == 0 { 'l' } else { 'h' }, n / 2)
}

/// 8-bit direct-register name (`reg8`/`regbmem8` keyword tables), or
/// `None` for encodings the tables do not name.
fn reg8_name(v: u8, byte: bool) -> Option<String> {
    if v >= 240 {
        return Some(if byte {
            regb((v - 240) as u32)
        } else {
            regw((v - 240) as u32)
        });
    }
    Some(
        match v {
            0 => "dpp0",
            1 => "dpp1",
            2 => "dpp2",
            3 => "dpp3",
            4 => "csp",
            6 => "mdh",
            7 => "mdl",
            8 => "cp",
            9 => "sp",
            10 => "stkov",
            11 => "stkun",
            12 => "cpucon1",
            13 => "cpucon2",
            134 => "spseg",
            135 => "mdc",
            136 => "psw",
            137 => "vecseg",
            142 => "zeros",
            143 => "ones",
            214 => "tfr",
            _ => return None,
        }
        .to_string(),
    )
}

fn mem_off(r: u32, disp: i64) -> String {
    if disp == 0 {
        format!("[{}]", regw(r))
    } else if disp > 0 {
        format!("[{}+{}]", regw(r), crate::model::fmt_imm(disp))
    } else {
        format!("[{}-{}]", regw(r), crate::model::fmt_imm(-disp))
    }
}

fn sx8(v: u8) -> i64 {
    v as i8 as i64
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let word = |off: usize| -> Option<u16> {
        let pair: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(if le {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        })
    };
    let w = word(0)?;
    let w1 = || word(2);
    let op1 = ((w >> 4) & 15) as u32;
    let op2 = (w & 15) as u32;
    let hi = (w >> 8) as u8;
    let dr = ((w >> 12) & 15) as u32;
    let sr = ((w >> 8) & 15) as u32;

    let mk =
        |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, len: usize| {
            let mut i = Instruction::new(addr, bytes[..len].to_vec(), mnemonic, &operands);
            i.kind = kind;
            i.target = target;
            (i, len)
        };
    let mem = |v: u16| format!("[0x{v:04X}]");

    // Fixed low-byte forms with a zero (or fixed) second byte.
    match w {
        0x00CB => return Some(mk("ret", String::new(), InstrKind::Ret, None, 2)),
        0x00CC => return Some(mk("nop", String::new(), InstrKind::Nop, None, 2)),
        0x00DB => return Some(mk("rets", String::new(), InstrKind::Ret, None, 2)),
        0x88FB => return Some(mk("reti", String::new(), InstrKind::Ret, None, 2)),
        _ => {}
    }

    // JMPR cc, rel (op2 = D): cond in op1, rel8 in the high byte.
    if op2 == 13 {
        let t = (addr as i64 + 2 + sx8(hi) * 2) as u64;
        let kind = if op1 == 0 {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return Some(mk(
            "jmpr",
            format!("cc_{}, 0x{t:X}", CONDS[op1 as usize]),
            kind,
            Some(t),
            2,
        ));
    }

    // BCLR/BSET bitaddr.q (op2 = E/F): bit in op1, reg8 in high byte.
    if op2 == 14 || op2 == 15 {
        let name = if op2 == 14 { "bclr" } else { "bset" };
        let r = reg8_name(hi, false)?;
        return Some(mk(name, format!("{r}.{op1}"), InstrKind::Normal, None, 2));
    }

    // Double-word branch forms (op2 = A).
    if op2 == 10 {
        match op1 {
            8..=11 => {
                let name = ["jb", "jnb", "jbc", "jnbs"][(op1 - 8) as usize];
                let r = reg8_name(hi, false)?;
                let w2 = w1()?;
                if w2 & 0x0F00 != 0 {
                    return None;
                }
                let rel = sx8((w2 & 0xFF) as u8);
                let bit = (w2 >> 12) & 15;
                let t = (addr as i64 + 4 + rel * 2) as u64;
                return Some(mk(
                    name,
                    format!("{r}.{bit}, 0x{t:X}"),
                    InstrKind::CondJump,
                    Some(t),
                    4,
                ));
            }
            12 | 14 => {
                // CALLA (CA c0) / JMPA (EA c0): cc in high nibble.
                if hi & 0x0F != 0 {
                    return None;
                }
                let cc = (hi >> 4) as u32;
                let a = w1()?;
                let t = a as u64;
                let (name, kind) = if op1 == 12 {
                    ("calla", InstrKind::Call)
                } else if cc == 0 {
                    ("jmpa", InstrKind::Jump)
                } else {
                    ("jmpa", InstrKind::CondJump)
                };
                return Some(mk(
                    name,
                    format!("cc_{}, 0x{t:04X}", CONDS[cc as usize]),
                    kind,
                    Some(t),
                    4,
                ));
            }
            13 | 15 => {
                // CALLS (DA) / JMPS (FA): 2-bit seg in the high byte.
                if hi > 3 {
                    return None;
                }
                let a = w1()?;
                let t = a as u64;
                let (name, kind) = if op1 == 13 {
                    ("calls", InstrKind::Call)
                } else {
                    ("jmps", InstrKind::Jump)
                };
                return Some(mk(
                    name,
                    format!("{}, 0x{t:04X}", crate::model::fmt_imm(hi as i64)),
                    kind,
                    Some(t),
                    4,
                ));
            }
            _ => return None,
        }
    }

    // Multiply/divide, trap, indirect and relative calls (op2 = B).
    if op2 == 11 {
        return Some(match op1 {
            0 | 1 => {
                let name = if op1 == 0 { "mul" } else { "mulu" };
                mk(
                    name,
                    format!("{}, {}", regw(dr), regw(sr)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            2 => mk(
                "prior",
                format!("{}, {}", regw(dr), regw(sr)),
                InstrKind::Normal,
                None,
                2,
            ),
            4..=7 => {
                // DIV family: the register nibble is duplicated (nn).
                if hi >> 4 != hi & 15 {
                    return None;
                }
                let name = match op1 {
                    4 => "div",
                    5 => "divu",
                    6 => "divl",
                    _ => "divlu",
                };
                mk(name, regw((hi & 15) as u32), InstrKind::Normal, None, 2)
            }
            9 => {
                if w & 0x0100 != 0 {
                    return None;
                }
                let v = (w >> 9) & 0x7F;
                mk(
                    "trap",
                    format!("#{}", crate::model::fmt_imm(v as i64)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            10 => mk(
                "calli",
                format!("cc_{}, [{}]", CONDS[dr as usize], regw(sr)),
                InstrKind::Call,
                None,
                2,
            ),
            11 => {
                let t = (addr as i64 + 2 + sx8(hi) * 2) as u64;
                mk("callr", format!("0x{t:X}"), InstrKind::Call, Some(t), 2)
            }
            14 => {
                let r = reg8_name(hi, false)?;
                mk("retp", r, InstrKind::Ret, None, 2)
            }
            _ => return None,
        });
    }

    // Shifts/rotates, JMPI and PUSH/POP (op2 = C).
    if op2 == 12 {
        return Some(match op1 {
            0 | 2 | 4 | 6 | 10 => {
                let name = match op1 {
                    0 => "rol",
                    2 => "ror",
                    4 => "shl",
                    6 => "shr",
                    _ => "ashr",
                };
                mk(
                    name,
                    format!("{}, {}", regw(dr), regw(sr)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            1 | 3 | 5 | 7 | 11 => {
                let name = match op1 {
                    1 => "rol",
                    3 => "ror",
                    5 => "shl",
                    7 => "shr",
                    _ => "ashr",
                };
                mk(
                    name,
                    format!("{}, #{}", regw(sr), crate::model::fmt_imm(dr as i64)),
                    InstrKind::Normal,
                    None,
                    2,
                )
            }
            9 => mk(
                "jmpi",
                format!("cc_{}, [{}]", CONDS[dr as usize], regw(sr)),
                InstrKind::Jump,
                None,
                2,
            ),
            14 => {
                let r = reg8_name(hi, false)?;
                mk("push", r, InstrKind::Normal, None, 2)
            }
            15 => {
                let r = reg8_name(hi, false)?;
                mk("pop", r, InstrKind::Normal, None, 2)
            }
            _ => return None,
        });
    }

    // PCALL reg, caddr (E2).
    if op1 == 14 && op2 == 2 {
        let r = reg8_name(hi, false)?;
        let a = w1()?;
        return Some(mk(
            "pcall",
            format!("{r}, 0x{:04X}", a),
            InstrKind::Call,
            Some(a as u64),
            4,
        ));
    }

    // Indirect MOV/MOVB register forms for op1 >= 8 (op2 = 8/9).
    if op1 >= 8 && (op2 == 8 || op2 == 9) {
        let byte = op2 == 9;
        let (name, dst, src) = if !byte {
            ("mov", regw(dr), regw(sr))
        } else if op1 >= 12 {
            ("movb", regw(dr), regw(sr))
        } else {
            ("movb", regb(dr), regw(sr))
        };
        let dstp = format!("[{dst}]");
        let srcp = format!("[{src}]");
        let ops = match op1 {
            8 => format!("[-{src}], {dst}"),
            9 => format!("{dst}, [{src}+]"),
            10 => format!("{dst}, {srcp}"),
            11 => format!("{srcp}, {dst}"),
            12 => format!("{dstp}, {srcp}"),
            13 => format!("[{dst}+], {srcp}"),
            14 => format!("{dstp}, [{src}+]"),
            _ => return None,
        };
        return Some(mk(name, ops, InstrKind::Normal, None, 2));
    }

    // CMPI1/2, CMPD1/2 and NEG/CPL forms (op1 = 8..11).
    if (8..=11).contains(&op1) {
        let cmpname = ["cmpi1", "cmpi2", "cmpd1", "cmpd2"][(op1 - 8) as usize];
        return Some(match op2 {
            0 => mk(
                cmpname,
                format!("{}, #{}", regw(sr), crate::model::fmt_imm(dr as i64)),
                InstrKind::Normal,
                None,
                2,
            ),
            1 => {
                if sr != 0 {
                    return None;
                }
                let (name, dst) = match op1 {
                    8 => ("neg", regw(dr)),
                    9 => ("cpl", regw(dr)),
                    10 => ("negb", regb(dr)),
                    _ => ("cplb", regb(dr)),
                };
                mk(name, dst, InstrKind::Normal, None, 2)
            }
            2 => {
                let r = reg8_name(hi, false)?;
                let a = w1()?;
                mk(
                    cmpname,
                    format!("{r}, {}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            6 => {
                let r = reg8_name(hi, false)?;
                let v = w1()?;
                mk(
                    cmpname,
                    format!("{r}, #{}", crate::model::fmt_imm(v as i64)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            4 => {
                // MOV/MOVB [Rw],mem and mem,[Rw]: high nibble must be 0.
                if dr != 0 {
                    return None;
                }
                let a = w1()?;
                let (name, ops) = match op1 {
                    8 => ("mov", format!("[{}], {}", regw(sr), mem(a))),
                    9 => ("mov", format!("{}, [{}]", mem(a), regw(sr))),
                    10 => ("movb", format!("[{}], {}", regw(sr), mem(a))),
                    _ => ("movb", format!("{}, [{}]", mem(a), regw(sr))),
                };
                mk(name, ops, InstrKind::Normal, None, 4)
            }
            _ => return None,
        });
    }

    // MOV-family forms (op1 = 12..15) not handled above.
    if op1 >= 12 {
        return Some(match op2 {
            0 if op1 == 15 => mk(
                "mov",
                format!("{}, {}", regw(dr), regw(sr)),
                InstrKind::Normal,
                None,
                2,
            ),
            0 if op1 == 12 => mk(
                "movbz",
                format!("{}, {}", regw(dr), regb(sr)),
                InstrKind::Normal,
                None,
                2,
            ),
            0 if op1 == 13 => mk(
                "movbs",
                format!("{}, {}", regw(dr), regb(sr)),
                InstrKind::Normal,
                None,
                2,
            ),
            0 if op1 == 14 => mk(
                "mov",
                format!("{}, #{}", regw(sr), crate::model::fmt_imm(dr as i64)),
                InstrKind::Normal,
                None,
                2,
            ),
            1 if op1 == 15 => mk(
                "movb",
                format!("{}, {}", regb(dr), regb(sr)),
                InstrKind::Normal,
                None,
                2,
            ),
            1 if op1 == 14 => mk(
                "movb",
                format!("{}, #{}", regb(sr), crate::model::fmt_imm(dr as i64)),
                InstrKind::Normal,
                None,
                2,
            ),
            2 if op1 == 15 => {
                let r = reg8_name(hi, false)?;
                let a = w1()?;
                mk(
                    "mov",
                    format!("{r}, {}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            2 if op1 == 12 => {
                let r = reg8_name(hi, false)?;
                let a = w1()?;
                mk(
                    "movbz",
                    format!("{r}, {}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            2 if op1 == 13 => {
                let r = reg8_name(hi, false)?;
                let a = w1()?;
                mk(
                    "movbs",
                    format!("{r}, {}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            3 if op1 == 15 => {
                let r = reg8_name(hi, true)?;
                let a = w1()?;
                mk(
                    "movb",
                    format!("{r}, {}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            4 => {
                let d = w1()? as i16 as i64;
                let base = mem_off(sr, d);
                let (name, ops) = match op1 {
                    12 => ("mov", format!("{base}, {}", regw(dr))),
                    13 => ("mov", format!("{}, {base}", regw(dr))),
                    14 => ("movb", format!("{base}, {}", regb(dr))),
                    _ => ("movb", format!("{}, {base}", regb(dr))),
                };
                mk(name, ops, InstrKind::Normal, None, 4)
            }
            5 if op1 == 12 => {
                let r = reg8_name(hi, true)?;
                let a = w1()?;
                mk(
                    "movbz",
                    format!("{}, {r}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            5 if op1 == 13 => {
                let r = reg8_name(hi, true)?;
                let a = w1()?;
                mk(
                    "movbs",
                    format!("{}, {r}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            6 if op1 == 14 => {
                let r = reg8_name(hi, false)?;
                let v = w1()?;
                mk(
                    "mov",
                    format!("{r}, #{}", crate::model::fmt_imm(v as i64)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            6 if op1 == 15 => {
                let r = reg8_name(hi, false)?;
                let a = w1()?;
                mk(
                    "mov",
                    format!("{}, {r}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            7 if op1 == 14 => {
                let r = reg8_name(hi, true)?;
                let v = w1()?;
                if v >> 8 != 0 {
                    return None;
                }
                mk(
                    "movb",
                    format!("{r}, #{}", crate::model::fmt_imm((v & 0xFF) as i64)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            7 if op1 == 15 => {
                let r = reg8_name(hi, true)?;
                let a = w1()?;
                mk(
                    "movb",
                    format!("{}, {r}", mem(a)),
                    InstrKind::Normal,
                    None,
                    4,
                )
            }
            _ => return None,
        });
    }

    // Generic word/byte ALU forms (op1 < 8).
    let byte = op2 & 1 == 1 && op2 <= 9;
    let name = if byte {
        BYTE_OPS[op1 as usize]
    } else {
        WORD_OPS[op1 as usize]
    };
    let dst4 = if byte { regb(dr) } else { regw(dr) };
    let src4 = if byte { regb(sr) } else { regw(sr) };
    Some(match op2 {
        0 => mk(name, format!("{dst4}, {src4}"), InstrKind::Normal, None, 2),
        1 => mk(name, format!("{dst4}, {src4}"), InstrKind::Normal, None, 2),
        2 => {
            let r = reg8_name(hi, false)?;
            let a = w1()?;
            mk(name, format!("{r}, {}", mem(a)), InstrKind::Normal, None, 4)
        }
        3 => {
            let r = reg8_name(hi, true)?;
            let a = w1()?;
            mk(name, format!("{r}, {}", mem(a)), InstrKind::Normal, None, 4)
        }
        4 if op1 != 4 => {
            let r = reg8_name(hi, false)?;
            let a = w1()?;
            mk(name, format!("{}, {r}", mem(a)), InstrKind::Normal, None, 4)
        }
        5 if op1 != 4 => {
            let r = reg8_name(hi, true)?;
            let a = w1()?;
            mk(name, format!("{}, {r}", mem(a)), InstrKind::Normal, None, 4)
        }
        6 => {
            let r = reg8_name(hi, false)?;
            let v = w1()?;
            mk(
                name,
                format!("{r}, #{}", crate::model::fmt_imm(v as i64)),
                InstrKind::Normal,
                None,
                4,
            )
        }
        7 => {
            let r = reg8_name(hi, true)?;
            let v = w1()?;
            if v >> 8 != 0 {
                return None;
            }
            mk(
                name,
                format!("{r}, #{}", crate::model::fmt_imm((v & 0xFF) as i64)),
                InstrKind::Normal,
                None,
                4,
            )
        }
        8 | 9 => {
            let src = if w & 0x0800 == 0 {
                // :0### = #data3 (bits 10-8).
                format!("#{}", crate::model::fmt_imm(((w >> 8) & 7) as i64))
            } else if w & 0x0400 == 0 {
                format!("[{}]", regw(sr & 3))
            } else {
                format!("[{}+]", regw(sr & 3))
            };
            mk(name, format!("{dst4}, {src}"), InstrKind::Normal, None, 2)
        }
        _ => return None,
    })
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) => {
                out.push(ins);
                off += n.max(2);
            }
            None => {
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    ".inst",
                    &format!("{:02X} {:02X}", bytes[off], bytes[off + 1]),
                ));
                off += 2;
            }
        }
    }
    out
}
