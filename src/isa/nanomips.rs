//! Subset nanoMIPS32 decoder (MD01247 / LLVM `NanoMipsInstrFormats.td`,
//! cross-checked against QEMU's `nanomips_translate.c.inc`), both byte
//! orders in this codebase's halfword-read convention. Length first, then
//! meaning: anything not decoded below still consumes its true length
//! (2, 4 or 6 bytes) as `.inst`, so the sweep resynchronises at the next
//! halfword boundary.
//!
//! ## Encoding
//!
//! Instructions are one or more 16-bit parts, most significant part first
//! (manual Appendix A). The major opcode is bits 15-10 of the first
//! halfword (`hw >> 10`), exactly as QEMU extracts it:
//!
//! * bit 12 of that field (`major & 0b000100`) set -> 16-bit instruction
//!   (the `_Pool_P16` pools: the inserted constant 1 sits at bit 12);
//! * major `0b011000` (0x18, the P48I pool) -> 48-bit instruction;
//! * otherwise -> 32-bit instruction, word `(hw1 << 16) | hw2` with each
//!   halfword read in the stream byte order (same convention as
//!   `micromips.rs`).
//!
//! 32-bit pools key on `major = word >> 26` (bit 28 is the inserted 0 of
//! `_Pool_P32`): P_ADDIU 0x00, ADDIUPC 0x01, POOL32A 0x08, P_GP_W 0x10,
//! P_GP_BH 0x11, P_J 0x12, P_U12 0x20, P_LS_U12 0x21, P_BR1 0x22, P_LS_S9
//! 0x29, P_BR2 0x2A, P_BRI 0x32, P_LUI 0x38, P_BAL 0x0A. Branch targets are
//! `addr + len + offset` (no delay slot); several offset fields store the
//! sign bit in bit 0 of the word, descrambled below. The 3-bit GPR map is
//! `0..7 -> $16,$17,$18,$19,$4,$5,$6,$7`; the store-source map swaps $16
//! for $zero, and the 4-bit map is `$8..$11,$4..$7,$16..$23` (zero variant
//! swaps $11 for $zero).
//!
//! ## Coverage (honest fractions)
//!
//! 16-bit: MOVE16, the P16.RI break/syscall space is left as `.inst`, but
//! SLL16/SRL16, POOL16C not/xor/and/or, ADDIUR1SP, ADDIUR2, ADDIURS5,
//! ADDU16/SUBU16, ADDU4X4/MUL4X4, LI16, ANDI16, LB16/SB16/LBU16,
//! LH16/SH16/LHU16, LW16/SW16, LWSP16/SWSP16, LWGP16/SWGP16, LW4X4/SW4X4,
//! BC16, BALC16, BEQZC16/BNEZC16, JRC16/JALRC16 and the P16.BRI
//! beq/bne-short forms. Missing 16-bit: SAVE16/RESTORE16 (P16_SR),
//! MOVEP/MOVEPREV, LWXS16 -- `.inst` at width 2.
//!
//! 32-bit: ADDIU (imm16 unsigned), ADDIUPC, POOL32A0 register arithmetic
//! and multiply/divide, `seb`/`seh`, `movz`/`movn`, traps, POOL32Axf
//! `clz`/`clo`, P.LSX indexed loads/stores, the P.U12 immediates and
//! shifts (including `addiu` negative form, `nop`/`ehb`/`pause`/`sync`),
//! LUI/ALUIPC, GP-relative loads/stores and `addiu.gp` (P_GP_W/P_GP_BH),
//! P_LS_U12 and P_LS_S9 (S0 sub-pool) loads/stores, BC/BALC, JALRC/
//! JALRC.HB/BALRSC/BRSC, the compact branches BEQC/BNEC/BGEC/BGEUC/BLTC/
//! BLTUC with QEMU's register-number aliasing, and the BRI immediate
//! branches (BEQIC etc. plus BBEQZC/BBNEZC). That is roughly 85 mnemonics:
//! most of the integer baseline, and little else. Missing: all FPU/COP1
//! (POOL32F, LWC1/...), POOL32S DSP, SAVE/RESTORE, LWM/SWM multi-loads,
//! EVA and unaligned forms, P.INS/P.EXT/P.ROTX, LSA, MOVE_BALC, and every
//! 48-bit form (P48I: LI48/ADDIU48/LWPC48/...), which is consumed at its
//! true width 6 as `.inst`.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct NanomipsIsa { pub little_endian: bool }
//! impl Isa for NanomipsIsa {
//!     fn id(&self) -> &'static str {
//!         if self.little_endian { "nanomips" } else { "nanomipsbe" }
//!     }
//!     fn name(&self) -> &'static str { "nanoMIPS32" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         nanomips::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): replace the WordIsa stub for "nanomips" with the LE form
//! //             above and add "nanomipsbe" for the big-endian form.
//! // in names(): ("nanomips", "nanoMIPS32"), ("nanomipsbe", "nanoMIPS32 (big-endian)")
//! ```

use crate::model::{InstrKind, Instruction, fmt_imm};

const REGS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

/// 3-bit field -> physical register (GPR3 map).
pub const GPR3: [usize; 8] = [16, 17, 18, 19, 4, 5, 6, 7];
/// 3-bit store-source field -> register ($zero instead of $s0).
const GPR3S: [usize; 8] = [0, 17, 18, 19, 4, 5, 6, 7];
/// 4-bit field -> physical register (GPR4 map).
const GPR4: [usize; 16] = [8, 9, 10, 11, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 23];

fn reg5(field: u32) -> &'static str {
    REGS[(field & 31) as usize]
}

fn reg3(field: u32) -> &'static str {
    REGS[GPR3[(field & 7) as usize]]
}

fn reg3s(field: u32) -> &'static str {
    REGS[GPR3S[(field & 7) as usize]]
}

fn reg4(field: u32) -> &'static str {
    REGS[GPR4[(field & 15) as usize]]
}

fn sext(value: u32, bits: u32) -> i64 {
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

/// Branch target: addr + len + byte offset.
fn branch_target(addr: u64, len: u64, offset: i64) -> u64 {
    (addr as i64 + len as i64 + offset) as u64
}

/// Descramble an offset whose sign bit sits in bit 0 of the encoding:
/// the n-bit field is sign (bit 0), then n-2 value bits (bits n-2..1 of
/// the word), then an implicit zero low bit; the byte offset is that
/// n-bit signed field shifted left 1. Bits above n-1 in the word belong
/// to other fields and are masked out.
pub fn descrambled(word: u32, n: u32) -> i64 {
    let field = ((word & 1) << (n - 1)) | ((word >> 1) & ((1u32 << (n - 2)) - 1));
    sext(field, n) << 1
}

fn mem_ops(rt: &str, off: i64, base: &str) -> String {
    format!("{rt}, {}({base})", fmt_imm(off))
}

// ---------------------------------------------------------------- 16-bit

fn decode16(hw: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let major = hw >> 10;
    let rt3 = (hw >> 7) & 7;
    let rs3 = (hw >> 4) & 7;
    match major {
        // P16_MV: MOVE rd5, rs5. rd5 == 0 is the P16.RI pool (left .inst).
        0x04 => {
            let rd5 = (hw >> 5) & 31;
            if rd5 == 0 {
                return None;
            }
            Some(make(
                addr,
                chunk,
                "move",
                format!("{}, {}", reg5(rd5), reg5(hw & 31)),
                normal,
                None,
            ))
        }
        // P16_SHIFT: bit3 srl, shift bits2-0 (0 encodes 8).
        0x0C => {
            let enc = hw & 7;
            let sa = if enc == 0 { 8 } else { enc };
            let name = if (hw >> 3) & 1 == 1 { "srl" } else { "sll" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {sa}", reg3(rt3), reg3(rs3)),
                normal,
                None,
            ))
        }
        // P16C: bit0=0 -> POOL16C_0 (bits3-2 select not/xor/and/or;
        // bit1 fixed 0); bit0=1 -> LWXS16 (not subset-decoded).
        0x14 => {
            if hw & 1 == 1 || (hw >> 1) & 1 == 1 {
                return None;
            }
            let (name, second_is_rt) = match (hw >> 2) & 3 {
                0 => ("not", false),
                1 => ("xor", true),
                2 => ("and", true),
                _ => ("or", true),
            };
            if second_is_rt {
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}, {}", reg3(rt3), reg3(rs3), reg3(rt3)),
                    normal,
                    None,
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}", reg3(rt3), reg3(rs3)),
                    normal,
                    None,
                ))
            }
        }
        // P16_A1: bit6=1 -> ADDIUR1SP (imm6 << 2 from sp). bit6=0 reserved.
        0x1C => {
            if (hw >> 6) & 1 == 0 {
                return None;
            }
            let imm = ((hw & 0x3F) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, sp, {}", reg3(rt3), fmt_imm(imm)),
                normal,
                None,
            ))
        }
        // P16_A2: bit3=0 ADDIUR2 (imm3 << 2); bit3=1 ADDIURS5 (imm4 sext).
        0x24 => {
            if (hw >> 3) & 1 == 0 {
                let imm = ((hw & 7) as i64) << 2;
                Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, {}, {}", reg3(rt3), reg3(rs3), fmt_imm(imm)),
                    normal,
                    None,
                ))
            } else {
                let rt5 = (hw >> 5) & 31;
                let imm4 = (((hw >> 4) & 1) << 3) | (hw & 7);
                Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, {}, {}", reg5(rt5), reg5(rt5), fmt_imm(sext(imm4, 4))),
                    normal,
                    None,
                ))
            }
        }
        // P16_ADDU: bit0 subu else addu; rt3 is the second source.
        0x2C => {
            let name = if hw & 1 == 1 { "subu" } else { "addu" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {}", reg3((hw >> 1) & 7), reg3(rs3), reg3(rt3)),
                normal,
                None,
            ))
        }
        // P16_4X4: subop (bit8<<1)|bit3; dst/rs are GPR4 fields.
        0x0F => {
            let subop = (((hw >> 8) & 1) << 1) | ((hw >> 3) & 1);
            let name = match subop {
                0 => "addu",
                1 => "mul",
                _ => return None,
            };
            let dst = (((hw >> 9) & 1) << 3) | ((hw >> 5) & 7);
            let src = (((hw >> 4) & 1) << 3) | (hw & 7);
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {}", reg4(dst), reg4(src), reg4(dst)),
                normal,
                None,
            ))
        }
        // LI16: imm7, 127 encodes -1.
        0x34 => {
            let enc = hw & 0x7F;
            let imm = if enc == 127 { -1 } else { enc as i64 };
            Some(make(
                addr,
                chunk,
                "li",
                format!("{}, {}", reg3(rt3), fmt_imm(imm)),
                normal,
                None,
            ))
        }
        // ANDI16: imm4 with 12 -> 0xff, 13 -> 0xffff.
        0x3C => {
            let enc = hw & 0xF;
            let imm = match enc {
                12 => 0xFF,
                13 => 0xFFFF,
                _ => enc as i64,
            };
            Some(make(
                addr,
                chunk,
                "andi",
                format!("{}, {}, {}", reg3(rt3), reg3(rs3), fmt_imm(imm)),
                normal,
                None,
            ))
        }
        // P16_LB: bits3-2 select lb/sb/lbu, offset bits1-0.
        0x17 => {
            let off = (hw & 3) as i64;
            match (hw >> 2) & 3 {
                0 => Some(make(
                    addr,
                    chunk,
                    "lb",
                    mem_ops(reg3(rt3), off, reg3(rs3)),
                    normal,
                    None,
                )),
                1 => Some(make(
                    addr,
                    chunk,
                    "sb",
                    mem_ops(reg3s(rt3), off, reg3(rs3)),
                    normal,
                    None,
                )),
                2 => Some(make(
                    addr,
                    chunk,
                    "lbu",
                    mem_ops(reg3(rt3), off, reg3(rs3)),
                    normal,
                    None,
                )),
                _ => None,
            }
        }
        // P16_LH: subop (bit3<<1)|bit0 = lh/sh/lhu, offset bits2-1 << 1.
        0x1F => {
            let off = (((hw >> 1) & 3) as i64) << 1;
            match (((hw >> 3) & 1) << 1) | (hw & 1) {
                0 => Some(make(
                    addr,
                    chunk,
                    "lh",
                    mem_ops(reg3(rt3), off, reg3(rs3)),
                    normal,
                    None,
                )),
                1 => Some(make(
                    addr,
                    chunk,
                    "sh",
                    mem_ops(reg3s(rt3), off, reg3(rs3)),
                    normal,
                    None,
                )),
                2 => Some(make(
                    addr,
                    chunk,
                    "lhu",
                    mem_ops(reg3(rt3), off, reg3(rs3)),
                    normal,
                    None,
                )),
                _ => None,
            }
        }
        // LW16 / SW16: offset4 << 2.
        0x05 | 0x25 => {
            let off = ((hw & 0xF) as i64) << 2;
            if major == 0x05 {
                Some(make(
                    addr,
                    chunk,
                    "lw",
                    mem_ops(reg3(rt3), off, reg3(rs3)),
                    normal,
                    None,
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "sw",
                    mem_ops(reg3s(rt3), off, reg3(rs3)),
                    normal,
                    None,
                ))
            }
        }
        // LWSP16 / SWSP16: rt5 bits9-5, offset5 << 2, base sp.
        0x0D | 0x2D => {
            let off = ((hw & 0x1F) as i64) << 2;
            let rt = reg5((hw >> 5) & 31);
            let name = if major == 0x0D { "lw" } else { "sw" };
            Some(make(
                addr,
                chunk,
                name,
                mem_ops(rt, off, "sp"),
                normal,
                None,
            ))
        }
        // LWGP16 / SWGP16: offset7 << 2, base gp.
        0x15 | 0x35 => {
            let off = ((hw & 0x7F) as i64) << 2;
            if major == 0x15 {
                Some(make(
                    addr,
                    chunk,
                    "lw",
                    mem_ops(reg3(rt3), off, "gp"),
                    normal,
                    None,
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "sw",
                    mem_ops(reg3s(rt3), off, "gp"),
                    normal,
                    None,
                ))
            }
        }
        // LW4X4 / SW4X4: GPR4 fields, offset bits {3,8} as value bits 3,2.
        0x1D | 0x3D => {
            let dst = (((hw >> 9) & 1) << 3) | ((hw >> 5) & 7);
            let base = (((hw >> 4) & 1) << 3) | (hw & 7);
            let off = (((hw >> 3) & 1) << 3) | (((hw >> 8) & 1) << 2);
            if major == 0x1D {
                Some(make(
                    addr,
                    chunk,
                    "lw",
                    mem_ops(reg4(dst), off as i64, reg4(base)),
                    normal,
                    None,
                ))
            } else {
                // SW4X4 store source uses the GPR4.zero map (field 3 -> $zero).
                let src = if dst == 3 { "zero" } else { reg4(dst) };
                Some(make(
                    addr,
                    chunk,
                    "sw",
                    mem_ops(src, off as i64, reg4(base)),
                    normal,
                    None,
                ))
            }
        }
        // BC16 / BALC16: 10-bit descrambled offset.
        0x06 | 0x0E => {
            let target = branch_target(addr, 2, descrambled(hw, 11));
            if major == 0x06 {
                Some(make(
                    addr,
                    chunk,
                    "bc",
                    format!("0x{target:X}"),
                    InstrKind::Jump,
                    Some(target),
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "balc",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                ))
            }
        }
        // BEQZC16 / BNEZC16: 8-bit descrambled offset.
        0x26 | 0x2E => {
            let target = branch_target(addr, 2, descrambled(hw, 8));
            let name = if major == 0x26 { "beqzc" } else { "bnezc" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, 0x{target:X}", reg3(rt3)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        // P16_BR: low4 == 0 -> JRC16/JALRC16 (bit4); else short beq/bne
        // whose direction is picked by comparing the register fields.
        0x36 => {
            if hw & 0xF == 0 {
                let rs5 = (hw >> 5) & 31;
                if (hw >> 4) & 1 == 0 {
                    Some(make(
                        addr,
                        chunk,
                        "jrc",
                        reg5(rs5).to_string(),
                        InstrKind::Jump,
                        None,
                    ))
                } else {
                    Some(make(
                        addr,
                        chunk,
                        "jalrc",
                        format!("ra, {}", reg5(rs5)),
                        InstrKind::Call,
                        None,
                    ))
                }
            } else {
                let target = branch_target(addr, 2, ((hw & 0xF) as i64) << 1);
                let name = if rs3 < rt3 { "beq" } else { "bne" };
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}, 0x{target:X}", reg3(rs3), reg3(rt3)),
                    InstrKind::CondJump,
                    Some(target),
                ))
            }
        }
        _ => None, // P16_SR (save/restore), MOVEP/MOVEPREV, P16.RI forms
    }
}

// ---------------------------------------------------------------- 32-bit

fn decode32(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let major = word >> 26;
    let rt = (word >> 21) & 31;
    let rs = (word >> 16) & 31;
    match major {
        // P_ADDIU: rt == 0 is P.RI (break/syscall/...), left .inst.
        0x00 => {
            if rt == 0 {
                return None;
            }
            let imm = (word & 0xFFFF) as i64;
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(imm)),
                normal,
                None,
            ))
        }
        // ADDIUPC: rt = PC(after this insn) + descrambled22 offset.
        0x01 => {
            if rt == 0 {
                return None;
            }
            let target = branch_target(addr, 4, descrambled(word, 22));
            let mut ins = make(
                addr,
                chunk,
                "addiupc",
                format!("{}, 0x{target:X}", reg5(rt)),
                normal,
                None,
            );
            ins.rip_target = Some(target);
            Some(ins)
        }
        0x08 => decode_pool32a(word, addr, chunk),
        // P_GP_W: subop bits1-0; offset19 bits20-2 << 2, base gp.
        0x10 => {
            let off = (((word >> 2) & 0x7FFFF) as i64) << 2;
            match word & 3 {
                0 => Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, gp, {}", reg5(rt), fmt_imm(off)),
                    normal,
                    None,
                )),
                2 => Some(make(
                    addr,
                    chunk,
                    "lw",
                    mem_ops(reg5(rt), off, "gp"),
                    normal,
                    None,
                )),
                3 => Some(make(
                    addr,
                    chunk,
                    "sw",
                    mem_ops(reg5(rt), off, "gp"),
                    normal,
                    None,
                )),
                _ => None,
            }
        }
        // P_GP_BH: subop bits20-18, unsigned offset18, base gp.
        0x11 => {
            let u = (word & 0x3FFFF) as i64;
            match (word >> 18) & 7 {
                0 => Some(make(
                    addr,
                    chunk,
                    "lb",
                    mem_ops(reg5(rt), u, "gp"),
                    normal,
                    None,
                )),
                1 => Some(make(
                    addr,
                    chunk,
                    "sb",
                    mem_ops(reg5(rt), u, "gp"),
                    normal,
                    None,
                )),
                2 => Some(make(
                    addr,
                    chunk,
                    "lbu",
                    mem_ops(reg5(rt), u, "gp"),
                    normal,
                    None,
                )),
                3 => Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, gp, {}", reg5(rt), fmt_imm(u)),
                    normal,
                    None,
                )),
                4 => {
                    let name = if word & 1 == 1 { "lhu" } else { "lh" };
                    Some(make(
                        addr,
                        chunk,
                        name,
                        mem_ops(reg5(rt), u & !1, "gp"),
                        normal,
                        None,
                    ))
                }
                5 => {
                    if word & 1 == 1 {
                        return None;
                    }
                    Some(make(
                        addr,
                        chunk,
                        "sh",
                        mem_ops(reg5(rt), u, "gp"),
                        normal,
                        None,
                    ))
                }
                _ => None,
            }
        }
        // P_J: binds bits15-12. 0/1 jalrc(.hb) rt,rs; 8 brsc/balrsc.
        0x12 => match (word >> 12) & 0xF {
            0 | 1 => {
                let name = if (word >> 12) & 0xF == 1 {
                    "jalrc.hb"
                } else {
                    "jalrc"
                };
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}", reg5(rt), reg5(rs)),
                    InstrKind::Call,
                    None,
                ))
            }
            8 => {
                if rt == 0 {
                    Some(make(
                        addr,
                        chunk,
                        "brsc",
                        reg5(rs).to_string(),
                        InstrKind::Jump,
                        None,
                    ))
                } else {
                    Some(make(
                        addr,
                        chunk,
                        "balrsc",
                        format!("{}, {}", reg5(rt), reg5(rs)),
                        InstrKind::Call,
                        None,
                    ))
                }
            }
            _ => None,
        },
        // P_BAL: bit25 balc else bc; descrambled26 offset.
        0x0A => {
            let target = branch_target(addr, 4, descrambled(word, 26));
            if (word >> 25) & 1 == 1 {
                Some(make(
                    addr,
                    chunk,
                    "balc",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "bc",
                    format!("0x{target:X}"),
                    InstrKind::Jump,
                    Some(target),
                ))
            }
        }
        // P_U12: subop bits15-12 (immediates and shifts; P_SR left .inst).
        0x20 => {
            let imm12 = (word & 0xFFF) as i64;
            match (word >> 12) & 0xF {
                0x0 => Some(make(
                    addr,
                    chunk,
                    "ori",
                    format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(imm12)),
                    normal,
                    None,
                )),
                0x1 => Some(make(
                    addr,
                    chunk,
                    "xori",
                    format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(imm12)),
                    normal,
                    None,
                )),
                0x2 => Some(make(
                    addr,
                    chunk,
                    "andi",
                    format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(imm12)),
                    normal,
                    None,
                )),
                0x4 => Some(make(
                    addr,
                    chunk,
                    "slti",
                    format!(
                        "{}, {}, {}",
                        reg5(rt),
                        reg5(rs),
                        fmt_imm(sext(word & 0xFFF, 12))
                    ),
                    normal,
                    None,
                )),
                0x5 => Some(make(
                    addr,
                    chunk,
                    "sltiu",
                    format!(
                        "{}, {}, {}",
                        reg5(rt),
                        reg5(rs),
                        fmt_imm(sext(word & 0xFFF, 12))
                    ),
                    normal,
                    None,
                )),
                0x6 => Some(make(
                    addr,
                    chunk,
                    "seqi",
                    format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(imm12)),
                    normal,
                    None,
                )),
                0x8 => Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(-imm12)),
                    normal,
                    None,
                )),
                0xC => {
                    // P_SHIFT: subop bits8-5 (sll 0, srl 2, sra 4, rotr 6).
                    let shift = (word & 31) as i64;
                    match (word >> 5) & 0xF {
                        0 => {
                            if rt == 0 && shift == 0 {
                                Some(make(
                                    addr,
                                    chunk,
                                    "nop",
                                    String::new(),
                                    InstrKind::Nop,
                                    None,
                                ))
                            } else if rt == 0 && shift == 3 {
                                Some(make(addr, chunk, "ehb", String::new(), normal, None))
                            } else if rt == 0 && shift == 5 {
                                Some(make(addr, chunk, "pause", String::new(), normal, None))
                            } else if rt == 0 && shift == 6 {
                                Some(make(addr, chunk, "sync", format!("{rs}"), normal, None))
                            } else {
                                Some(make(
                                    addr,
                                    chunk,
                                    "sll",
                                    format!("{}, {}, {}", reg5(rt), reg5(rs), shift),
                                    normal,
                                    None,
                                ))
                            }
                        }
                        2 => Some(make(
                            addr,
                            chunk,
                            "srl",
                            format!("{}, {}, {}", reg5(rt), reg5(rs), shift),
                            normal,
                            None,
                        )),
                        4 => Some(make(
                            addr,
                            chunk,
                            "sra",
                            format!("{}, {}, {}", reg5(rt), reg5(rs), shift),
                            normal,
                            None,
                        )),
                        6 => Some(make(
                            addr,
                            chunk,
                            "rotr",
                            format!("{}, {}, {}", reg5(rt), reg5(rs), shift),
                            normal,
                            None,
                        )),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        // P_LS_U12: subop bits15-12, unsigned offset12.
        0x21 => {
            let u = (word & 0xFFF) as i64;
            let name = match (word >> 12) & 0xF {
                0 => "lb",
                1 => "sb",
                2 => "lbu",
                4 => "lh",
                5 => "sh",
                6 => "lhu",
                8 => "lw",
                9 => "sw",
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                name,
                mem_ops(reg5(rt), u, reg5(rs)),
                normal,
                None,
            ))
        }
        // P_LS_S9, S0 sub-pool only: subop bits14-11, signed offset9
        // (bit15 is the offset sign, bits7-0 the low byte).
        0x29 => {
            if (word >> 8) & 7 != 0 {
                return None;
            }
            let off = sext((((word >> 15) & 1) << 8) | (word & 0xFF), 9);
            let name = match (word >> 11) & 0xF {
                0 => "lb",
                1 => "sb",
                2 => "lbu",
                4 => "lh",
                5 => "sh",
                6 => "lhu",
                8 => "lw",
                9 => "sw",
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                name,
                mem_ops(reg5(rt), off, reg5(rs)),
                normal,
                None,
            ))
        }
        // P_BR1 (bit29=0): subop bits15-14 beqc/bgec(bc)/bgeuc(bc/beqzc).
        // P_BR2 (bit29=1): subop bnec/bltc/bltuc. Offset descrambled15.
        0x22 | 0x2A => {
            let target = branch_target(addr, 4, descrambled(word, 15));
            let subop = (word >> 14) & 3;
            let (name, kind, two_regs) = if major == 0x22 {
                match subop {
                    0 => ("beqc", InstrKind::CondJump, true),
                    2 => {
                        if rs == rt {
                            ("bc", InstrKind::Jump, false)
                        } else {
                            ("bgec", InstrKind::CondJump, true)
                        }
                    }
                    3 => {
                        if rs == rt || rt == 0 {
                            ("bc", InstrKind::Jump, false)
                        } else if rs == 0 {
                            ("beqzc", InstrKind::CondJump, false)
                        } else {
                            ("bgeuc", InstrKind::CondJump, true)
                        }
                    }
                    _ => return None,
                }
            } else {
                match subop {
                    0 => ("bnec", InstrKind::CondJump, true),
                    2 => ("bltc", InstrKind::CondJump, true),
                    3 => ("bltuc", InstrKind::CondJump, true),
                    _ => return None,
                }
            };
            let operands = if two_regs {
                format!("{}, {}, 0x{target:X}", reg5(rs), reg5(rt))
            } else if name == "beqzc" {
                format!("{}, 0x{target:X}", reg5(rt))
            } else {
                format!("0x{target:X}")
            };
            Some(make(addr, chunk, name, operands, kind, Some(target)))
        }
        // P_BRI: subop bits20-18; u bits17-11; descrambled12 offset.
        0x32 => {
            let target = branch_target(addr, 4, descrambled(word, 12));
            let u = (word >> 11) & 0x7F;
            let subop = (word >> 18) & 7;
            let name = match subop {
                0 => "beqic",
                1 => "bbeqzc",
                2 => "bgeic",
                3 => "bgeiuc",
                4 => "bneic",
                5 => "bbnezc",
                6 => "bltic",
                _ => "bltiuc",
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, 0x{target:X}", reg5(rt), u),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        // P_LUI: bit1 selects aluipc; imm20 descrambled into bits 31-12 of
        // the value (sign from encoded bit 19), value = imm20 << 12.
        0x38 => {
            let imm20 =
                (((word >> 12) & 0x1FF) | (((word >> 2) & 0x3FF) << 9) | ((word & 1) << 19)) as u32;
            let value = (sext(imm20, 20) << 12) as i64;
            if (word >> 1) & 1 == 1 {
                let target = ((addr as i64 + 4 + value) as u64) & !0xFFFu64;
                let mut ins = make(
                    addr,
                    chunk,
                    "aluipc",
                    format!("{}, 0x{target:X}", reg5(rt)),
                    normal,
                    None,
                );
                ins.rip_target = Some(target);
                Some(ins)
            } else {
                Some(make(
                    addr,
                    chunk,
                    "lui",
                    format!("{}, {}", reg5(rt), fmt_imm(value)),
                    normal,
                    None,
                ))
            }
        }
        _ => None, // POOL32F/S, MOVE_BALC, reserved majors
    }
}

fn decode_pool32a(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let rt = (word >> 21) & 31;
    let rs = (word >> 16) & 31;
    let rd = (word >> 11) & 31;
    match word & 7 {
        // POOL32A0: funct7 bits9-3, bit10 extends trap/cmovz forms.
        0 => {
            let funct7 = (word >> 3) & 0x7F;
            let three = |name: &str| {
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}, {}", reg5(rd), reg5(rs), reg5(rt)),
                    normal,
                    None,
                ))
            };
            match funct7 {
                0x00 => {
                    let name = if (word >> 10) & 1 == 1 { "tne" } else { "teq" };
                    Some(make(
                        addr,
                        chunk,
                        name,
                        format!("{}, {}, {}", reg5(rs), reg5(rt), rd),
                        normal,
                        None,
                    ))
                }
                0x01 => Some(make(
                    addr,
                    chunk,
                    "seb",
                    format!("{}, {}", reg5(rt), reg5(rs)),
                    normal,
                    None,
                )),
                0x09 => Some(make(
                    addr,
                    chunk,
                    "seh",
                    format!("{}, {}", reg5(rt), reg5(rs)),
                    normal,
                    None,
                )),
                0x02 => three("sllv"),
                0x0A => three("srlv"),
                0x12 => three("srav"),
                0x1A => three("rotrv"),
                0x03 => three("mul"),
                0x0B => three("muh"),
                0x13 => three("mulu"),
                0x1B => three("muhu"),
                0x23 => three("div"),
                0x2B => three("mod"),
                0x33 => three("divu"),
                0x3B => three("modu"),
                0x22 => three("add"),
                0x2A => three("addu"),
                0x32 => three("sub"),
                0x3A => three("subu"),
                0x4A => three("and"),
                0x52 => three("or"),
                0x5A => three("nor"),
                0x62 => three("xor"),
                0x6A => three("slt"),
                0x72 => {
                    if rd == 0 {
                        None // P_DVP/EVP (rd==0 is not sltu)
                    } else {
                        three("sltu")
                    }
                }
                0x7A => three("sov"),
                0x42 => {
                    let name = if (word >> 10) & 1 == 1 {
                        "movn"
                    } else {
                        "movz"
                    };
                    three(name)
                }
                _ => None,
            }
        }
        // POOL32A7, sub3 bits5-3 == 7: POOL32Axf group4 clz/clo
        // (bits8-6 == 100, funct bits15-9).
        7 => {
            if (word >> 3) & 7 != 7 || (word >> 6) & 7 != 4 {
                // P_LSX (sub3 == 0) is handled below; LSA/EXTW left .inst.
                if (word >> 3) & 7 == 0 {
                    return decode_p_lsx(word, addr, chunk);
                }
                return None;
            }
            let name = match (word >> 9) & 0x7F {
                0b010_1101 => "clz",
                0b010_0101 => "clo",
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}", reg5(rt), reg5(rs)),
                normal,
                None,
            ))
        }
        _ => None,
    }
}

/// P.LSX: bit6 scaled (index shifted by access size), isel bits10-7.
/// Fields: base bits25-21, index bits20-16, rt bits15-11. Printed as
/// `op rt, index(base)` (the address is base + index).
fn decode_p_lsx(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let base = (word >> 21) & 31;
    let index = (word >> 16) & 31;
    let rt = (word >> 11) & 31;
    let scaled = (word >> 6) & 1 == 1;
    let base_name = match (word >> 7) & 0xF {
        0 => "lbx",
        1 => "sbx",
        2 => "lbux",
        4 => "lhx",
        5 => "shx",
        6 => "lhux",
        8 => "lwx",
        9 => "swx",
        _ => return None,
    };
    // Scaled forms (lhxs/shxs/lhuxs/lwxs/swxs) shift the index by the
    // access size; byte forms have no scaled variant in the subset.
    let name = if scaled && (word >> 7) & 0xF >= 4 {
        format!("{base_name}s")
    } else {
        base_name.to_string()
    };
    Some(make(
        addr,
        chunk,
        &name,
        format!("{}, {}({})", reg5(rt), reg5(index), reg5(base)),
        InstrKind::Normal,
        None,
    ))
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
        let major6 = hw1 >> 10;
        if major6 & 0b000100 != 0 {
            // 16-bit form (bit 12 of the halfword is set).
            let chunk = &bytes[off..off + 2];
            match decode16(hw1, addr, chunk) {
                Some(ins) => out.push(ins),
                None => out.push(inst(addr, chunk)),
            }
            off += 2;
        } else if major6 == 0b011000 {
            // P48I: 48-bit form, consumed at true width as .inst.
            if off + 6 <= bytes.len() {
                let chunk = &bytes[off..off + 6];
                out.push(inst(addr, chunk));
                off += 6;
            } else {
                out.push(inst(addr, &bytes[off..off + 2]));
                off += 2;
            }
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
