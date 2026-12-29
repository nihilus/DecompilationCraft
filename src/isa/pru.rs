//! Subset TI PRU (Programmable Realtime Unit) decoder: fixed
//! 32-bit instructions, little-endian by default (`le=false` reads
//! big-endian words). No branch delay slots are modelled: GNU
//! binutils `opcodes/pru-dis.c` sets `branch_delay_insns = 0`, and
//! TI SPRUIJ2 defines `JMP`/`JAL` as an immediate
//! `IP = OP(65535)` assignment, so every word decodes independently.
//!
//! Sources, checked before writing: GNU binutils
//! `include/opcode/pru.h` (field masks/shifts, sub-opcode enums,
//! `RSEL_*` selectors, `OP_MATCH_*` templates),
//! `opcodes/pru-opc.c` (mnemonic table incl. the `nop`/`mov`/`ret`/
//! `call`/`wbc`/`wbs` macros, which the disassembler prefers over
//! the underlying real opcodes) and `opcodes/pru-dis.c` (operand
//! printing: the `IO` bit selects imm8 vs register for `b`
//! operands, `j` immediates are word addresses scaled by 4 with the
//! `address & ~0x3FFFFF` text window added, branches use the signed
//! 10-bit `BROFF` scaled by 4, burst lengths print as len+1 or an
//! `r0.bN` field). TI SPRUIJ2 (PRU Assembly Instruction User
//! Guide) agrees on spellings: shifts are `LSL`/`LSR` (there is no
//! `ASR` encoding), the link register conventions are `JAL`/`RET`.
//!
//! Layout (pru.h): format in bits 31-29 (`000` ALU, `001` control,
//! `01x` quick branches, `100` LBCO/SBCO, `110` bit branches,
//! `111` LBBO/SBBO; `101` is unassigned), sub-opcode in bits 28-25,
//! `IO` (immediate-select) in bit 24. Registers are 5-bit fields
//! with a 3-bit `RSEL` sub-register selector (0-3 = `.b0`-`.b3`,
//! 4-6 = `.w0`-`.w2`, 7 = full register); full r2/r3/r4 print as
//! `sp`/`ra`/`fp` per binutils' register table, other registers
//! are `r0`-`r31`.
//!
//! Subset: format-1 ALU (`add adc sub suc lsl lsr rsb rsc and or
//! xor not min max clr set`, plus the `mov` (OR with imm8 0) and
//! `nop` macros), format-2 `jmp`/`jal` (plus `ret`/`call` macros),
//! `ldi`, `lmbd`, `halt`, `slp`, `tsen`, `loop`/`iloop`, XFR
//! (`xin xout xchg sxin sxout sxchg`), quick branches (`qbgt qbge
//! qblt qble qbeq qbne qba`), bit branches (`qbbs`/`qbbc` plus the
//! `wbc`/`wbs` macros), and `lbbo`/`sbbo`/`lbco`/`sbco`. The
//! MVIx forms (format-2 sub-opcode 6) and `ldi32` (a 64-bit
//! two-word macro) stay `.inst` 4-byte units.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn reg(index: u32, sel: u32) -> String {
    let base = match index {
        2 => "sp".to_string(),
        3 => "ra".to_string(),
        4 => "fp".to_string(),
        n => format!("r{n}"),
    };
    let suffix = match sel {
        0 => ".b0",
        1 => ".b1",
        2 => ".b2",
        3 => ".b3",
        4 => ".w0",
        5 => ".w1",
        6 => ".w2",
        _ => "",
    };
    format!("{base}{suffix}")
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as i64
}

struct Decoded {
    mnemonic: String,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
}

impl Decoded {
    fn new(mnemonic: &str, operands: String) -> Self {
        Self {
            mnemonic: mnemonic.to_string(),
            operands,
            kind: InstrKind::Normal,
            target: None,
        }
    }
}

/// The `b` operand: imm8 (bits 16-23) when IO=1, else RS2/RS2SEL.
fn b_operand(w: u32) -> String {
    if w >> 24 & 1 == 1 {
        fmt_imm(i64::from((w >> 16) & 0xff))
    } else {
        reg((w >> 16) & 0x1f, (w >> 21) & 7)
    }
}

fn dest(w: u32) -> String {
    reg(w & 0x1f, (w >> 5) & 7)
}

fn src1(w: u32) -> String {
    reg((w >> 8) & 0x1f, (w >> 13) & 7)
}

/// The `j` operand: imm16 word address (scaled by 4, text window
/// added as in pru-dis.c) when IO=1, else RS2/RS2SEL.
fn j_operand(w: u32, addr: u64) -> (String, Option<u64>) {
    if w >> 24 & 1 == 1 {
        let target = (addr & !0x3f_ffff).wrapping_add(u64::from((w >> 8) & 0xffff) * 4);
        (format!("0x{target:X}"), Some(target))
    } else {
        (reg((w >> 16) & 0x1f, (w >> 21) & 7), None)
    }
}

/// Quick-branch target: signed 10-bit BROFF (bits 25-26 high,
/// bits 0-7 low) scaled by 4 from the instruction address.
fn branch_target(w: u32, addr: u64) -> (String, u64, u32) {
    let raw = (((w >> 25) & 3) << 8) | (w & 0xff);
    let target = addr.wrapping_add((sext(raw, 10) * 4) as u64);
    (format!("0x{target:X}"), target, raw)
}

fn burst_len(w: u32) -> String {
    let len = (((w >> 25) & 7) << 4) | (((w >> 13) & 7) << 1) | ((w >> 7) & 1);
    if len < 124 {
        format!("{}", len + 1)
    } else {
        format!("r0.b{}", len - 124)
    }
}

fn xfr_len(w: u32) -> String {
    let len = (w >> 7) & 0x7f;
    if len < 124 {
        format!("{}", len + 1)
    } else {
        format!("r0.b{}", len - 124)
    }
}

fn decode(w: u32, addr: u64) -> Option<Decoded> {
    let fmt = w >> 29;
    let subop = (w >> 25) & 0xf;
    match fmt {
        0 => {
            // Format 1: ALU. The nop macro is OR r0, r0, r0 with all
            // selectors RSEL_31_0 and IO=0 (pru-opc.c).
            if w == (9 << 25) | (7 << 21) | (7 << 13) | (7 << 5) {
                let mut d = Decoded::new("nop", String::new());
                d.kind = InstrKind::Nop;
                return Some(d);
            }
            const NAMES: [&str; 16] = [
                "add", "adc", "sub", "suc", "lsl", "lsr", "rsb", "rsc", "and", "or", "xor", "not",
                "min", "max", "clr", "set",
            ];
            let name = NAMES[subop as usize];
            if name == "not" && w >> 24 & 1 == 0 {
                return None; // NOT requires IO=1 (OP_MATCH_NOT | OP_MASK_IO)
            }
            if name == "not" {
                return Some(Decoded::new(name, format!("{}, {}", dest(w), src1(w))));
            }
            if name == "or" && w >> 24 & 1 == 1 && (w >> 16) & 0xff == 0 {
                // mov macro: or rd, rs, #0.
                return Some(Decoded::new("mov", format!("{}, {}", dest(w), src1(w))));
            }
            Some(Decoded::new(
                name,
                format!("{}, {}, {}", dest(w), src1(w), b_operand(w)),
            ))
        }
        1 => match subop {
            0 => {
                // jmp, or the ret macro (jmp ra.w2 with IO=0).
                if w >> 24 & 1 == 0 && (w >> 16) & 0x1f == 3 && (w >> 21) & 7 == 6 {
                    let mut d = Decoded::new("ret", String::new());
                    d.kind = InstrKind::Ret;
                    return Some(d);
                }
                let (op, target) = j_operand(w, addr);
                let mut d = Decoded::new("jmp", op);
                d.kind = InstrKind::Jump;
                d.target = target;
                Some(d)
            }
            1 => {
                // jal, or the call macro (link into ra.w2).
                let (op, target) = j_operand(w, addr);
                if w & 0x1f == 3 && (w >> 5) & 7 == 6 {
                    let mut d = Decoded::new("call", op);
                    d.kind = InstrKind::Call;
                    d.target = target;
                    return Some(d);
                }
                let mut d = Decoded::new("jal", format!("{}, {op}", dest(w)));
                d.kind = InstrKind::Call;
                d.target = target;
                Some(d)
            }
            2 => Some(Decoded::new(
                "ldi",
                format!("{}, {}", dest(w), fmt_imm(i64::from((w >> 8) & 0xffff))),
            )),
            3 => Some(Decoded::new(
                "lmbd",
                format!("{}, {}, {}", dest(w), src1(w), b_operand(w)),
            )),
            5 => Some(Decoded::new("halt", String::new())),
            8 => {
                let name = if w >> 15 & 1 == 1 { "iloop" } else { "loop" };
                let target = addr.wrapping_add(u64::from(w & 0xff) * 4);
                let count = if w >> 24 & 1 == 1 {
                    format!("{}", ((w >> 16) & 0xff) + 1)
                } else {
                    reg((w >> 16) & 0x1f, (w >> 21) & 7)
                };
                let mut d = Decoded::new(name, format!("0x{target:X}, {count}"));
                d.kind = InstrKind::CondJump;
                d.target = Some(target);
                Some(d)
            }
            7 => {
                let xsub = (w >> 23) & 3;
                let s = w >> 14 & 1 == 1;
                let name = match (s, xsub) {
                    (false, 1) => "xin",
                    (false, 2) => "xout",
                    (false, 3) => "xchg",
                    (true, 1) => "sxin",
                    (true, 2) => "sxout",
                    (true, 3) => "sxchg",
                    _ => return None,
                };
                Some(Decoded::new(
                    name,
                    format!(
                        "{}, {}, {}",
                        fmt_imm(i64::from((w >> 15) & 0xff)),
                        reg(w & 0x1f, (w >> 5) & 7),
                        xfr_len(w)
                    ),
                ))
            }
            9 => Some(Decoded::new("tsen", fmt_imm(i64::from(w >> 23 & 1)))),
            15 => Some(Decoded::new("slp", fmt_imm(i64::from(w >> 23 & 1)))),
            _ => None,
        },
        2 | 3 => {
            // Format 4 quick branches: GT/EQ/LT in bits 29/28/27.
            let key = (((w >> 29) & 1) << 2) | (((w >> 28) & 1) << 1) | ((w >> 27) & 1);
            let name = match key {
                0b100 => "qbgt",
                0b110 => "qbge",
                0b001 => "qblt",
                0b011 => "qble",
                0b010 => "qbeq",
                0b101 => "qbne",
                0b111 => "qba",
                _ => return None,
            };
            let (target_text, target, _) = branch_target(w, addr);
            if name == "qba" {
                let mut d = Decoded::new(name, target_text);
                d.kind = InstrKind::Jump;
                d.target = Some(target);
                return Some(d);
            }
            let mut d = Decoded::new(
                name,
                format!("{target_text}, {}, {}", src1(w), b_operand(w)),
            );
            d.kind = InstrKind::CondJump;
            d.target = Some(target);
            Some(d)
        }
        6 => {
            // Format 5 bit branches: BS bit 28, BC bit 27.
            let bs = w >> 28 & 1 == 1;
            let bc = w >> 27 & 1 == 1;
            let (text, target, raw) = branch_target(w, addr);
            if bs && !bc {
                if raw == 0 {
                    return Some(Decoded::new(
                        "wbc",
                        format!("{}, {}", src1(w), b_operand(w)),
                    ));
                }
                let mut d = Decoded::new("qbbs", format!("{text}, {}, {}", src1(w), b_operand(w)));
                d.kind = InstrKind::CondJump;
                d.target = Some(target);
                return Some(d);
            }
            if bc && !bs {
                if raw == 0 {
                    return Some(Decoded::new(
                        "wbs",
                        format!("{}, {}", src1(w), b_operand(w)),
                    ));
                }
                let mut d = Decoded::new("qbbc", format!("{text}, {}, {}", src1(w), b_operand(w)));
                d.kind = InstrKind::CondJump;
                d.target = Some(target);
                return Some(d);
            }
            None
        }
        7 | 4 => {
            // Formats 6AB (111) / 6CD (100): load/store burst.
            let load = w >> 28 & 1 == 1;
            let dreg = reg(w & 0x1f, (w >> 5) & 7);
            if fmt == 7 {
                let name = if load { "lbbo" } else { "sbbo" };
                Some(Decoded::new(
                    name,
                    format!(
                        "{dreg}, {}, {}, {}",
                        reg((w >> 8) & 0x1f, 7),
                        b_operand(w),
                        burst_len(w)
                    ),
                ))
            } else {
                let name = if load { "lbco" } else { "sbco" };
                Some(Decoded::new(
                    name,
                    format!(
                        "{dreg}, {}, {}, {}",
                        fmt_imm(i64::from((w >> 8) & 0x1f)),
                        b_operand(w),
                        burst_len(w)
                    ),
                ))
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let addr = base.wrapping_add(off as u64);
        let word = if little_endian {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        match decode(word, addr) {
            Some(d) => {
                let mut ins = Instruction::new(addr, chunk.to_vec(), &d.mnemonic, &d.operands);
                ins.kind = d.kind;
                ins.target = d.target;
                out.push(ins);
            }
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
