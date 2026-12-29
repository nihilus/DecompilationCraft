//! Subset NDS32 decoder (Andes NDS32, 16/32-bit mixed encoding), both byte
//! orders in this codebase's halfword-read convention. Length first, then
//! meaning: anything not decoded below still consumes its true length
//! (2 or 4 bytes) as `.inst`, so the sweep resynchronises at the next
//! halfword boundary.
//!
//! ## Encoding (derived from GNU binutils `include/opcode/nds32.h` /
//! ## `opcodes/nds32-asm.c` / `nds32-dis.c`, cross-checked against the
//! ## generated encoding table in scarletnx/xspe `gen/opcodes.lisp`)
//!
//! * Length: bit 15 of the first halfword. `1` selects a 16-bit compressed
//!   instruction, `0` a 32-bit one (spec section 1.5; binutils reads the
//!   word big-endian and tests `insn & 0x80000000`). The major-bearing
//!   halfword is at the lower address; a 32-bit word is `(hw1 << 16) | hw2`
//!   with each halfword read in the stream byte order, the same
//!   convention as `micromips.rs` (binutils itself is big-endian only).
//! * 32-bit fields (binutils `N32_*` macros): op6 bits 30-25 (bit 31 is the
//!   length bit, always 0), `rt` bits 24-20, `ra` bits 19-15, `rb` bits
//!   14-10, `rd`/shift bits 9-5, sub-opcode bits 4-0 (or bits 9-0 / 7-0 in
//!   the ALU2/MEM pools). Immediates are bits 14-0 (imm15) unless noted.
//! * Branch/jump offsets are PC-relative to the instruction address,
//!   shifted left by one (halfword-aligned, no delay slot): `j`/`jal`
//!   imm24, `beq`/`bne` imm14, `beqz`... imm16, `beqc`/`bnec` imm8.
//! * Registers print as `r0`..`r27` plus `fp` (r28), `gp` (r29), `lp` (r30),
//!   `sp` (r31). 3-bit fields are registers r0-r7 directly; 4-bit fields go
//!   through the r45 map `0..11 -> 0..11, 12..15 -> 16..19` (binutils
//!   `nds32_r45map`).
//!
//! ## Coverage (honest fractions)
//!
//! 32-bit: the ALU1 core (add/sub/and/xor/or/nor/slt/slts, imm and register
//! shifts, seb/seh/zeh/wsbh/bitc, sva/svs/cmovz/cmovn), ALU2 mul/max/min/
//! ave/abs/clo/clz, `movi`/`sethi`, `j`/`jal`, `jr`/`ret`/`jral`/`jrnez`/
//! `jralnez`, `beq`/`bne`, the BR2 zero branches (`beqz`..`blez`,
//! `bgezal`/`bltzal`), BR3 `beqc`/`bnec` (compare against imm11), `addi`,
//! `subri`, `andi`/`xori`/`ori`, `slti`/`sltsi`, `bitci`, immediate-offset
//! and post-increment loads/stores (`lbi`..`swi.bi`, signed `lbsi`/`lhsi`),
//! register-offset MEM loads/stores (`lb`..`sw`, `lbs`/`lhs`, `.bi` forms),
//! GP-relative forms, and `nop` (the ALU1 `srli r0,r0,0` alias, word
//! `0x40000009`). That is roughly 70 mnemonics, about a tenth of the 676
//! canonical binutils encodings but most of the integer baseline a listing
//! is read by. Missing: FPU/coprocessor (OP6 0x18-0x1B, 0x32, 0x35),
//! SIMD/audio/SAT/DSP extensions, `lmw`/`smw`, AEXT/CEXT, MISC system
//! instructions, fused `*_srli`/`*_slli`, `divsr`/`divr`, the remaining
//! ALU2 saturation/bit ops, `push25`/`pop25` fences and all `dtit*` hints.
//!
//! 16-bit: `mov55`/`movi55`, the type45 forms (add/sub/addi/subi/srai/
//! srli, slt group), type333 add/sub/addi/subi/slli and small-offset
//! loads/stores, `lwi450`/`swi450`, `lwi37`/`swi37` (fp) and `.sp`
//! variants, `addri36.sp`, `addi10.sp`, `beqz38`/`bnez38`/`beqs38`/
//! `bnes38`, `j8`, `jr5`/`jral5`/`ret5`, `beqzs8`/`bnezs8` (compare r15),
//! `break16`, `movd44`, the misc33 group (neg/not/mul/xor/and/or), the
//! bfmi333 extract group (zeb/zeh/seb/seh/xlsb/x11b) and `nop16`
//! (`0x9200`). Missing: `lwi45.fe`, `movpi45`, `push25`/`pop25`, `bmski33`/
//! `fexti33`, `add5.pc` -- all `.inst` at width 2.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Nds32Isa { pub little_endian: bool }
//! impl Isa for Nds32Isa {
//!     fn id(&self) -> &'static str {
//!         if self.little_endian { "nds32" } else { "nds32be" }
//!     }
//!     fn name(&self) -> &'static str { "Andes NDS32" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         nds32::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): replace the WordIsa stub for "nds32" with the LE form
//! //             above and add "nds32be" for the big-endian form.
//! // in names(): ("nds32", "Andes NDS32"), ("nds32be", "Andes NDS32 (big-endian)")
//! ```

use crate::model::{InstrKind, Instruction, fmt_imm};

fn reg(n: u32) -> String {
    match n & 31 {
        28 => "fp".to_string(),
        29 => "gp".to_string(),
        30 => "lp".to_string(),
        31 => "sp".to_string(),
        n => format!("r{n}"),
    }
}

/// 4-bit field -> register via binutils `nds32_r45map`.
fn reg45(field: u32) -> String {
    const MAP: [u32; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 17, 18, 19];
    reg(MAP[(field & 15) as usize])
}

pub fn sext(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as i64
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

fn branch_target(addr: u64, imm: i64) -> u64 {
    (addr as i64 + (imm << 1)) as u64
}

// ------------------------------------------------------------------ 32-bit

fn decode32(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    // Canonical nop: ALU1 srli r0, r0, 0 (binutils INSN_NOP).
    if word == 0x4000_0009 {
        return Some(make(
            addr,
            chunk,
            "nop",
            String::new(),
            InstrKind::Nop,
            None,
        ));
    }
    let op6 = (word >> 25) & 0x3F;
    let rt = (word >> 20) & 31;
    let ra = (word >> 15) & 31;
    let rb = (word >> 10) & 31;
    let imm15s = sext(word & 0x7FFF, 15);
    let imm15u = (word & 0x7FFF) as i64;
    let three = |name: &str| {
        Some(make(
            addr,
            chunk,
            name,
            format!("{}, {}, {}", reg(rt), reg(ra), reg(rb)),
            normal,
            None,
        ))
    };
    match op6 {
        // Immediate-offset loads/stores: imm15 scaled by access size.
        0x00 | 0x01 | 0x02 | 0x04 | 0x05 | 0x06 | 0x08 | 0x09 | 0x0A | 0x0C | 0x0D | 0x0E
        | 0x10 | 0x11 | 0x14 | 0x15 => {
            let (name, scale) = match op6 {
                0x00 => ("lbi", 0),
                0x01 => ("lhi", 1),
                0x02 => ("lwi", 2),
                0x04 => ("lbi.bi", 0),
                0x05 => ("lhi.bi", 1),
                0x06 => ("lwi.bi", 2),
                0x08 => ("sbi", 0),
                0x09 => ("shi", 1),
                0x0A => ("swi", 2),
                0x0C => ("sbi.bi", 0),
                0x0D => ("shi.bi", 1),
                0x0E => ("swi.bi", 2),
                0x10 => ("lbsi", 0),
                0x11 => ("lhsi", 1),
                0x14 => ("lbsi.bi", 0),
                _ => ("lhsi.bi", 1),
            };
            let off = imm15s << scale;
            let operands = if name.ends_with(".bi") {
                format!("{}, [{}], {}", reg(rt), reg(ra), fmt_imm(off))
            } else {
                format!("{}, {}({})", reg(rt), fmt_imm(off), reg(ra))
            };
            Some(make(addr, chunk, name, operands, normal, None))
        }
        // GP-relative byte forms: sub in bit 19, imm19.
        0x17 => {
            let name = if (word >> 19) & 1 == 1 {
                "lbsi.gp"
            } else {
                "lbi.gp"
            };
            let off = sext(word & 0x7FFFF, 19);
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(gp)", reg(rt), fmt_imm(off)),
                normal,
                None,
            ))
        }
        // GP-relative halfword/word forms: sub2 bits 19-18, wider imm.
        0x1E => {
            let sub2 = (word >> 18) & 3;
            if sub2 == 3 {
                // sub3 bits 19-17 == 110 (lwi.gp) / 111 (swi.gp), imm17 << 2.
                let name = match (word >> 17) & 7 {
                    6 => "lwi.gp",
                    7 => "swi.gp",
                    _ => return None,
                };
                let off = sext(word & 0x1FFFF, 17) << 2;
                return Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}(gp)", reg(rt), fmt_imm(off)),
                    normal,
                    None,
                ));
            }
            let name = match sub2 {
                0 => "lhi.gp",
                1 => "lhsi.gp",
                _ => "shi.gp",
            };
            let off = sext(word & 0x3FFFF, 18) << 1;
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(gp)", reg(rt), fmt_imm(off)),
                normal,
                None,
            ))
        }
        // GP-relative byte store / addi.gp: sub in bit 19, imm19.
        0x1F => {
            let off = sext(word & 0x7FFFF, 19);
            let name = if (word >> 19) & 1 == 1 {
                "addi.gp"
            } else {
                "sbi.gp"
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(gp)", reg(rt), fmt_imm(off)),
                normal,
                None,
            ))
        }
        // MEM: register-offset loads/stores, sub8 bits 7-0, scale sv bits 9-8.
        0x1C => {
            let sv = (word >> 8) & 3;
            let name = match word & 0xFF {
                0x00 => "lb",
                0x01 => "lh",
                0x02 => "lw",
                0x08 => "sb",
                0x09 => "sh",
                0x0A => "sw",
                0x10 => "lbs",
                0x11 => "lhs",
                0x04 => "lb.bi",
                0x05 => "lh.bi",
                0x06 => "lw.bi",
                0x0C => "sb.bi",
                0x0D => "sh.bi",
                0x0E => "sw.bi",
                0x14 => "lbs.bi",
                0x15 => "lhs.bi",
                _ => return None,
            };
            let operands = if name.ends_with(".bi") {
                let step = if sv == 0 {
                    reg(rb)
                } else {
                    format!("{}<<{sv}", reg(rb))
                };
                format!("{}, [{}], {}", reg(rt), reg(ra), step)
            } else {
                let addr_str = if sv == 0 {
                    format!("[{}+{}]", reg(ra), reg(rb))
                } else {
                    format!("[{}+{}<<{sv}]", reg(ra), reg(rb))
                };
                format!("{}, {}", reg(rt), addr_str)
            };
            Some(make(addr, chunk, name, operands, normal, None))
        }
        // ALU1: sub5 bits 4-0; the fused *_slli/*_srli forms live in rd != 0.
        0x20 => {
            if (word >> 5) & 31 != 0 {
                return None;
            }
            match word & 31 {
                0x00 => three("add"),
                0x01 => three("sub"),
                0x02 => three("and"),
                0x03 => three("xor"),
                0x04 => three("or"),
                0x05 => three("nor"),
                0x06 => three("slt"),
                0x07 => three("slts"),
                0x08 => Some(make(
                    addr,
                    chunk,
                    "slli",
                    format!("{}, {}, {}", reg(rt), reg(ra), rb),
                    normal,
                    None,
                )),
                0x09 => Some(make(
                    addr,
                    chunk,
                    "srli",
                    format!("{}, {}, {}", reg(rt), reg(ra), rb),
                    normal,
                    None,
                )),
                0x0A => Some(make(
                    addr,
                    chunk,
                    "srai",
                    format!("{}, {}, {}", reg(rt), reg(ra), rb),
                    normal,
                    None,
                )),
                0x0B => Some(make(
                    addr,
                    chunk,
                    "rotri",
                    format!("{}, {}, {}", reg(rt), reg(ra), rb),
                    normal,
                    None,
                )),
                0x0C => three("sll"),
                0x0D => three("srl"),
                0x0E => three("sra"),
                0x0F => three("rotr"),
                0x10 | 0x11 | 0x13 | 0x14 => {
                    if rb != 0 {
                        return None;
                    }
                    let name = match word & 31 {
                        0x10 => "seb",
                        0x11 => "seh",
                        0x13 => "zeh",
                        _ => "wsbh",
                    };
                    Some(make(
                        addr,
                        chunk,
                        name,
                        format!("{}, {}", reg(rt), reg(ra)),
                        normal,
                        None,
                    ))
                }
                0x12 => three("bitc"),
                0x18 => three("sva"),
                0x19 => three("svs"),
                0x1A => three("cmovz"),
                0x1B => three("cmovn"),
                _ => None,
            }
        }
        // ALU2 (bits 9-6 == 0 group only): core multiply/min/max forms.
        0x21 => {
            let two = |name: &str| {
                if rb != 0 {
                    None
                } else {
                    Some(make(
                        addr,
                        chunk,
                        name,
                        format!("{}, {}", reg(rt), reg(ra)),
                        normal,
                        None,
                    ))
                }
            };
            match word & 0x3FF {
                0x000 => three("max"),
                0x001 => three("min"),
                0x002 => three("ave"),
                0x003 => two("abs"),
                0x006 => two("clo"),
                0x007 => two("clz"),
                0x024 => three("mul"),
                _ => None,
            }
        }
        0x22 => Some(make(
            addr,
            chunk,
            "movi",
            format!("{}, {}", reg(rt), fmt_imm(sext(word & 0xFFFFF, 20))),
            normal,
            None,
        )),
        0x23 => Some(make(
            addr,
            chunk,
            "sethi",
            format!("{}, {}", reg(rt), fmt_imm(((word & 0xFFFFF) as i64) << 12)),
            normal,
            None,
        )),
        // JI: bit 24 selects jal; imm24 << 1 from PC.
        0x24 => {
            let target = branch_target(addr, sext(word & 0xFF_FFFF, 24));
            if (word >> 24) & 1 == 1 {
                Some(make(
                    addr,
                    chunk,
                    "jal",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "j",
                    format!("0x{target:X}"),
                    InstrKind::Jump,
                    Some(target),
                ))
            }
        }
        // JREG: ra field (bits 19-15) is fixed zero; rd bits 9-5 carry the
        // dtit hint (bits 9-8) and hint/ret bit (bit 5).
        0x25 => {
            if ra != 0 {
                return None;
            }
            let rd = (word >> 5) & 31;
            match (word & 31, rd) {
                (0, 0) => Some(make(addr, chunk, "jr", reg(rb), InstrKind::Jump, None)),
                (0, 1) => Some(make(addr, chunk, "ret", reg(rb), InstrKind::Ret, None)),
                (2, 0) => Some(make(addr, chunk, "jrnez", reg(rb), InstrKind::Jump, None)),
                (1, r) if r & 7 == 0 => Some(make(
                    addr,
                    chunk,
                    "jral",
                    format!("{}, {}", reg(rt), reg(rb)),
                    InstrKind::Call,
                    None,
                )),
                (3, r) if r & 7 == 0 => Some(make(
                    addr,
                    chunk,
                    "jralnez",
                    format!("{}, {}", reg(rt), reg(rb)),
                    InstrKind::Call,
                    None,
                )),
                _ => None,
            }
        }
        // BR1: bit 14 selects bne; imm14 << 1 from PC.
        0x26 => {
            let target = branch_target(addr, sext(word & 0x3FFF, 14));
            let name = if (word >> 14) & 1 == 1 { "bne" } else { "beq" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, 0x{target:X}", reg(rt), reg(ra)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        // BR2: sub4 bits 19-16, imm16 << 1 from PC.
        0x27 => {
            let target = branch_target(addr, sext(word & 0xFFFF, 16));
            let (name, kind) = match (word >> 16) & 0xF {
                2 => ("beqz", InstrKind::CondJump),
                3 => ("bnez", InstrKind::CondJump),
                4 => ("bgez", InstrKind::CondJump),
                5 => ("bltz", InstrKind::CondJump),
                6 => ("bgtz", InstrKind::CondJump),
                7 => ("blez", InstrKind::CondJump),
                12 => ("bgezal", InstrKind::Call),
                13 => ("bltzal", InstrKind::Call),
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, 0x{target:X}", reg(rt)),
                kind,
                Some(target),
            ))
        }
        0x28 => Some(make(
            addr,
            chunk,
            "addi",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15s)),
            normal,
            None,
        )),
        0x29 => Some(make(
            addr,
            chunk,
            "subri",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15s)),
            normal,
            None,
        )),
        0x2A => Some(make(
            addr,
            chunk,
            "andi",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15u)),
            normal,
            None,
        )),
        0x2B => Some(make(
            addr,
            chunk,
            "xori",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15u)),
            normal,
            None,
        )),
        0x2C => Some(make(
            addr,
            chunk,
            "ori",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15u)),
            normal,
            None,
        )),
        // BR3: bit 19 selects bnec; compare rt against imm11 (bits 18-8),
        // branch imm8 << 1 from PC.
        0x2D => {
            let target = branch_target(addr, sext(word & 0xFF, 8));
            let name = if (word >> 19) & 1 == 1 {
                "bnec"
            } else {
                "beqc"
            };
            Some(make(
                addr,
                chunk,
                name,
                format!(
                    "{}, {}, 0x{target:X}",
                    reg(rt),
                    fmt_imm(sext((word >> 8) & 0x7FF, 11))
                ),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0x2E => Some(make(
            addr,
            chunk,
            "slti",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15s)),
            normal,
            None,
        )),
        0x2F => Some(make(
            addr,
            chunk,
            "sltsi",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15s)),
            normal,
            None,
        )),
        0x33 => Some(make(
            addr,
            chunk,
            "bitci",
            format!("{}, {}, {}", reg(rt), reg(ra), fmt_imm(imm15u)),
            normal,
            None,
        )),
        _ => None,
    }
}

// ------------------------------------------------------------------ 16-bit

fn decode16(hw: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    if hw == 0x9200 {
        return Some(make(
            addr,
            chunk,
            "nop",
            String::new(),
            InstrKind::Nop,
            None,
        ));
    }
    let rt5 = (hw >> 5) & 31;
    let ra5 = hw & 31;
    let rt3 = (hw >> 6) & 7;
    let ra3 = (hw >> 3) & 7;
    let rb3 = hw & 7;
    let top11 = hw >> 5;
    let top8 = hw >> 8;
    let top7 = hw >> 9;
    let top6 = hw >> 10;
    let top5 = hw >> 11;
    // Fixed-prefix jumps/returns and break (11-bit prefixes).
    match top11 {
        0b1101_1101_000 => {
            return Some(make(addr, chunk, "jr", reg(ra5), InstrKind::Jump, None));
        }
        0b1101_1101_001 => {
            return Some(make(addr, chunk, "jral", reg(ra5), InstrKind::Call, None));
        }
        0b1101_1101_100 => {
            return Some(make(addr, chunk, "ret", reg(ra5), InstrKind::Ret, None));
        }
        0b1110_1010_000 => {
            return Some(make(
                addr,
                chunk,
                "break",
                fmt_imm((hw & 31) as i64),
                normal,
                None,
            ));
        }
        _ => {}
    }
    // movd44 before misc33: both start 1111111, movd44 fixes bit 7 = 0...1.
    if top8 == 0b1111_1101 {
        return Some(make(
            addr,
            chunk,
            "mov",
            format!("{}, {}", reg45((hw >> 4) & 15), reg45(hw & 15)),
            normal,
            None,
        ));
    }
    // misc33: bits 2-0 sub-opcode (neg/not/mul/xor/and/or), two-operand.
    if top7 == 0b111_1111 {
        let name = match rb3 {
            2 => "neg",
            3 => "not",
            4 => "mul",
            5 => "xor",
            6 => "and",
            7 => "or",
            _ => return None,
        };
        return Some(make(
            addr,
            chunk,
            name,
            format!("{}, {}", reg(rt3), reg(ra3)),
            normal,
            None,
        ));
    }
    match top6 {
        0b100000 => {
            return Some(make(
                addr,
                chunk,
                "mov",
                format!("{}, {}", reg(rt5), reg(ra5)),
                normal,
                None,
            ));
        }
        0b100001 => {
            return Some(make(
                addr,
                chunk,
                "movi",
                format!("{}, {}", reg(rt5), fmt_imm(sext(hw & 31, 5))),
                normal,
                None,
            ));
        }
        0b111011 => {
            return Some(make(
                addr,
                chunk,
                "addi",
                format!("sp, sp, {}", fmt_imm(sext(hw & 0x3FF, 10))),
                normal,
                None,
            ));
        }
        _ => {}
    }
    // Type45 (7-bit prefix, op6 at bits 14-9): rt4 bits 8-5, ra5/imm5 bits 4-0.
    let rt4 = reg45((hw >> 5) & 15);
    let imm5u = (hw & 31) as i64;
    match top7 {
        0b100_0100 => {
            return Some(make(
                addr,
                chunk,
                "add",
                format!("{rt4}, {rt4}, {}", reg(ra5)),
                normal,
                None,
            ));
        }
        0b100_0101 => {
            return Some(make(
                addr,
                chunk,
                "sub",
                format!("{rt4}, {rt4}, {}", reg(ra5)),
                normal,
                None,
            ));
        }
        0b100_0110 => {
            return Some(make(
                addr,
                chunk,
                "addi",
                format!("{rt4}, {rt4}, {}", fmt_imm(imm5u)),
                normal,
                None,
            ));
        }
        0b100_0111 => {
            return Some(make(
                addr,
                chunk,
                "subi",
                format!("{rt4}, {rt4}, {}", fmt_imm(imm5u)),
                normal,
                None,
            ));
        }
        0b100_1000 => {
            return Some(make(
                addr,
                chunk,
                "srai",
                format!("{rt4}, {rt4}, {}", fmt_imm(imm5u)),
                normal,
                None,
            ));
        }
        0b100_1001 => {
            return Some(make(
                addr,
                chunk,
                "srli",
                format!("{rt4}, {rt4}, {}", fmt_imm(imm5u)),
                normal,
                None,
            ));
        }
        0b100_1010 => {
            return Some(make(
                addr,
                chunk,
                "slli",
                format!("{}, {}, {}", reg(rt3), reg(ra3), rb3),
                normal,
                None,
            ));
        }
        0b100_1011 => {
            let name = match rb3 {
                0 => "zeb",
                1 => "zeh",
                2 => "seb",
                3 => "seh",
                4 => "xlsb",
                5 => "x11b",
                _ => return None,
            };
            return Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}", reg(rt3), reg(ra3)),
                normal,
                None,
            ));
        }
        0b100_1100 => {
            return Some(make(
                addr,
                chunk,
                "add",
                format!("{}, {}, {}", reg(rt3), reg(ra3), reg(rb3)),
                normal,
                None,
            ));
        }
        0b100_1101 => {
            return Some(make(
                addr,
                chunk,
                "sub",
                format!("{}, {}, {}", reg(rt3), reg(ra3), reg(rb3)),
                normal,
                None,
            ));
        }
        0b100_1110 => {
            return Some(make(
                addr,
                chunk,
                "addi",
                format!("{}, {}, {}", reg(rt3), reg(ra3), fmt_imm(rb3 as i64)),
                normal,
                None,
            ));
        }
        0b100_1111 => {
            return Some(make(
                addr,
                chunk,
                "subi",
                format!("{}, {}, {}", reg(rt3), reg(ra3), fmt_imm(rb3 as i64)),
                normal,
                None,
            ));
        }
        // Small-offset loads/stores on r0-r7, imm3 scaled by access size.
        0b101_0000 | 0b101_0001 | 0b101_0010 | 0b101_0011 | 0b101_0100 | 0b101_0101
        | 0b101_0110 | 0b101_0111 => {
            let (name, scale) = match top7 {
                0b101_0000 => ("lwi", 2),
                0b101_0001 => ("lwi.bi", 2),
                0b101_0010 => ("lhi", 1),
                0b101_0011 => ("lbi", 0),
                0b101_0100 => ("swi", 2),
                0b101_0101 => ("swi.bi", 2),
                0b101_0110 => ("shi", 1),
                _ => ("sbi", 0),
            };
            let off = (rb3 as i64) << scale;
            let operands = if name.ends_with(".bi") {
                format!("{}, [{}], {}", reg(rt3), reg(ra3), fmt_imm(off))
            } else {
                format!("{}, {}({})", reg(rt3), fmt_imm(off), reg(ra3))
            };
            return Some(make(addr, chunk, name, operands, normal, None));
        }
        0b101_1000 => {
            return Some(make(
                addr,
                chunk,
                "addi",
                format!("{}, sp, {}", reg(rt3), fmt_imm(((hw & 63) as i64) << 2)),
                normal,
                None,
            ));
        }
        0b101_1010 => {
            return Some(make(
                addr,
                chunk,
                "lwi",
                format!("{rt4}, 0({})", reg(ra5)),
                normal,
                None,
            ));
        }
        0b101_1011 => {
            return Some(make(
                addr,
                chunk,
                "swi",
                format!("{rt4}, 0({})", reg(ra5)),
                normal,
                None,
            ));
        }
        // slt group: result lands in r15 (implicit), printed two-operand.
        0b111_0000 => {
            return Some(make(
                addr,
                chunk,
                "slts",
                format!("{rt4}, {}", reg(ra5)),
                normal,
                None,
            ));
        }
        0b111_0001 => {
            return Some(make(
                addr,
                chunk,
                "slt",
                format!("{rt4}, {}", reg(ra5)),
                normal,
                None,
            ));
        }
        0b111_0010 => {
            return Some(make(
                addr,
                chunk,
                "sltsi",
                format!("{rt4}, {}", fmt_imm(imm5u)),
                normal,
                None,
            ));
        }
        0b111_0011 => {
            return Some(make(
                addr,
                chunk,
                "slti",
                format!("{rt4}, {}", fmt_imm(imm5u)),
                normal,
                None,
            ));
        }
        _ => {}
    }
    // j8 (top8 11010101) aliases beqs38 with rt38=5 (always taken), so it
    // must be matched before the type38 group below (binutils dis.c).
    if top8 == 0b1101_0101 {
        let target = branch_target(addr, sext(hw & 0xFF, 8));
        return Some(make(
            addr,
            chunk,
            "j",
            format!("0x{target:X}"),
            InstrKind::Jump,
            Some(target),
        ));
    }
    match top5 {
        // lwi37/swi37: rt38 bits 10-8, store bit 7, imm7 << 2, base fp.
        0b10111 => {
            let off = ((hw & 0x7F) as i64) << 2;
            let name = if (hw >> 7) & 1 == 1 { "swi" } else { "lwi" };
            return Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(fp)", reg((hw >> 8) & 7), fmt_imm(off)),
                normal,
                None,
            ));
        }
        // beqz38/bnez38 compare against zero; beqs38/bnes38 against r5.
        0b11000 | 0b11001 | 0b11010 | 0b11011 => {
            let target = branch_target(addr, sext(hw & 0xFF, 8));
            let name = match top5 {
                0b11000 => "beqz",
                0b11001 => "bnez",
                0b11010 => "beqs",
                _ => "bnes",
            };
            let rt = reg3_at(hw);
            let operands = if top5 >= 0b11010 {
                format!("{rt}, r5, 0x{target:X}")
            } else {
                format!("{rt}, 0x{target:X}")
            };
            return Some(make(
                addr,
                chunk,
                name,
                operands,
                InstrKind::CondJump,
                Some(target),
            ));
        }
        // lwi37.sp/swi37.sp: same fields, base sp.
        0b11110 => {
            let off = ((hw & 0x7F) as i64) << 2;
            let name = if (hw >> 7) & 1 == 1 { "swi" } else { "lwi" };
            return Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(sp)", reg((hw >> 8) & 7), fmt_imm(off)),
                normal,
                None,
            ));
        }
        _ => {}
    }
    match top8 {
        // 0b1101_0101 (j8) handled before the type38 group above.
        0b1110_1000 => {
            let target = branch_target(addr, sext(hw & 0xFF, 8));
            Some(make(
                addr,
                chunk,
                "beqz",
                format!("r15, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0b1110_1001 => {
            let target = branch_target(addr, sext(hw & 0xFF, 8));
            Some(make(
                addr,
                chunk,
                "bnez",
                format!("r15, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        _ => None,
    }
}

/// rt38 field (bits 10-8) of the type38 16-bit forms.
fn reg3_at(hw: u32) -> String {
    reg((hw >> 8) & 7)
}

// ------------------------------------------------------------------- sweep

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let read16 = |off: usize| -> u32 {
        let b = [bytes[off], bytes[off + 1]];
        u32::from(if little_endian {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        if off + 2 > bytes.len() {
            out.push(inst(addr, &bytes[off..]));
            break;
        }
        let hw1 = read16(off);
        if hw1 & 0x8000 != 0 {
            let chunk = &bytes[off..off + 2];
            match decode16(hw1, addr, chunk) {
                Some(ins) => out.push(ins),
                None => out.push(inst(addr, chunk)),
            }
            off += 2;
        } else if off + 4 <= bytes.len() {
            let word = (hw1 << 16) | read16(off + 2);
            let chunk = &bytes[off..off + 4];
            match decode32(word, addr, chunk) {
                Some(ins) => out.push(ins),
                None => out.push(inst(addr, chunk)),
            }
            off += 4;
        } else {
            // Truncated 32-bit form: emit its first halfword only.
            out.push(inst(addr, &bytes[off..off + 2]));
            off += 2;
        }
    }
    out
}
