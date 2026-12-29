//! Subset microMIPS32 decoder (Release 6, MD00582 rev. 6.04), both byte
//! orders. Length first, then meaning: anything not decoded below still
//! consumes its true length (2 or 4 bytes) as `.inst`, so the sweep
//! resynchronises at the next halfword boundary.
//!
//! ## How length is decided (the rule the guesses in the task got wrong)
//!
//! The major opcode is the 6-bit field at bits 15-10 of the *first*
//! halfword (`hw >> 10`, MD00582 Table 7.2, p.372). It is **not**
//! `bits15-13 == 111` (that is only LW32, major `111111`), not a
//! `11110` POOL32 prefix (that is MIPS16e's EXTEND, see `mips16.rs`),
//! and not `bits31-29`. Table 7.2 lays the 64 majors out with
//! bits15-13 as the column and bits12-10 as the row, and every row is
//! uniformly one length:
//!
//! * bits12-10 = `001`, `010`, `011` -> 16-bit instruction
//!   (POOL16A/B/C/D/E, MOVE16, LI16, LWGP16, the `xx16` loads/stores,
//!   BEQZC16/BNEZC16/BC16, ANDI16; majors 33/41/49/57 in the `001`
//!   row are the reserved slots), and
//! * bits12-10 = `000`, `100`, `101`, `110`, `111` -> 32-bit
//!   instruction (POOL32A/B/C/F/I, the `100`-row immediates
//!   AUI32/ADDIU32/ORI32/..., the `101`/`110`/`111` loads, stores and
//!   compact branches, BEQZC/JIC, BNEZC/JIALC, BC, BALC, PCREL).
//!
//! Worked checks from the manual's own examples: LW32 has major
//! `111111` (row `111`, 32-bit) and SUBU16's POOL16A has major
//! `000001` (row `001`, 16-bit). So in code:
//! `is32 = !matches!((hw >> 10) & 7, 1 | 2 | 3)`.
//!
//! Halfword order: the major-bearing halfword is at the lower
//! address; a 32-bit word is `(hw1 << 16) | hw2` with each halfword
//! read in the stream byte order. (This is *not* classic MIPS32
//! little-endian word storage, which would put `hw2` first.)
//!
//! ## Generation: Release 6, and what that costs
//!
//! MD00582 rev. 6.04 documents only Release 6 encodings, so this
//! decoder follows it and binutils' `micromips-opc.c` (cross-checked
//! against the radare2 mirror of binutils-gdb) plus QEMU's
//! `micromips_translate.c.inc` for the compact-branch field tricks.
//! Pre-Release-6 forms that R6 removed or recoded are **not**
//! decoded, because their encodings now mean something else:
//!
//! * `MOVZ`/`MOVN` -> R6 `SELEQZ`/`SELNEZ` (funct10 `0x140`/`0x180`);
//!   the old MOVZ/MOVN functs `0x058`/`0x018` are R6 `MUH`/`MUL`.
//! * `BEQ`/`BNE`/`BLEZ`/`BGTZ` (32-bit) -> R6 `BEQC`/`BNEC`/
//!   `BLEZC`/`BGTZC`; the old BEQ32 major `100101` is R6 `BC`.
//! * `J`/`JAL`/`JALX` (26-bit absolute) -> R6 `BC`/`BALC` (PC-relative
//!   26-bit) plus `JIC`/`JIALC` (register + imm16). The old J32/JAL32
//!   majors are R6 compact branches.
//! * `JR`/`JALR` (32-bit) -> R6 `JALRC` (low halfword slot `0x0F3C`):
//!   link register 0 prints as `jr`, 31 as `jalr`, else `jalrc`.
//! * `LUI` -> R6 idiom of `AUI` with rs=0; printed as `lui` then.
//! * Pre-R6 `DIV`/`MUL` to HI/LO and 32-bit `MFHI`/`MFLO` are not
//!   decoded (R6 `DIV`/`MOD`/`MUL` write a GPR directly); the 16-bit
//!   pre-R6 JR16/JALR16/MFHI16/MFLO16 POOL16C layout also collides
//!   with R6 NOT16/AND16 there, so only the R6 pool is decoded.
//!
//! ## Coverage (honest fractions)
//!
//! 16-bit: most of the R6 pool -- POOL16A (ADDU16/SUBU16), POOL16B
//! (SLL16/SRL16 as `sll`/`srl`), POOL16C (NOT16/AND16/XOR16/OR16,
//! LWM16/SWM16, JRC16/JALRC16/JRCADDIUSP, BREAK16/SDBBP16), POOL16D
//! (ADDIUS5/ADDIUSP), POOL16E (ADDIUR2/ADDIUR1SP), MOVE16, ANDI16,
//! LI16, LWGP16, LBU16/LHU16/LW16/LWSP16, SB16/SH16/SW16/SWSP16,
//! BEQZC16/BNEZC16/BC16 (printed `beqz`/`bnez`/`b`). Missing 16-bit:
//! MOVEP (bit2=1 pool form), the pre-R6 forms above -- roughly
//! 28 of ~32 R6 16-bit mnemonics.
//!
//! 32-bit: POOL32A register arithmetic/shifts (add/addu/sub/subu/
//! and/or/xor/nor/slt/sltu, seleqz/selnez, mul/muh/mulu/muhu,
//! div/mod/divu/modu, sll/srl/sra imm, sllv/srlv/srav), JALRC/JR/
//! JALR, the `100`-row immediates (aui/lui, addiu, ori, xori, slti,
//! sltiu, andi), LB/LBU/LH/LHU/LW and SB/SH/SW with imm16, and the
//! compact branches/jumps (beqc/bnec/blezc/bgtzc/bltzc/bgezc/bgec/
//! bltc, bovc/bnvc, beqzc/bnezc, bc, balc, jic, jialc and the
//! branch-and-link `*zalc`/`bgeuc`/`bltuc` forms). That is about
//! 56 mnemonics: roughly half of the R6 *integer* 32-bit space and
//! only ~a quarter of the full R6 encoding table. **Missing:**
//! everything FPU/COP1 (POOL32F, LWC1/SWC1/LDC1/SDC1), COP0/COP2
//! (POOL32Axf beyond JALRC), POOL32B (LWM/SWM/LWP/SWP/CACHE),
//! POOL32C (LL/SC/PREF/EVA), POOL32I (BC1EQZC/BC2EQZC/SYNCI/...),
//! PCREL (ADDIUPC/LWPC/AUIPC/ALUIPC), MOVEP, LWM32/SWM32, DSP/MSA
//! ASEs, al/isync/trap/syscall pools, all of microMIPS64 (DADDIU32,
//! POOL32S, 64-bit loads, LWU) and the pre-R6 forms listed above.
//! `MOVEP` is 16-bit (POOL16C), not 32-bit as the task guessed.
//! There is no 16-bit absolute J/JAL in microMIPS (that is MIPS16e);
//! the short jumps are JRC16/JALRC16.
//!
//! Reserved bits are mostly not validated (POOL32A bit10 and, for
//! compact branches, a zero `rt` field on the POP65/POP75/POP60/
//! POP70 forms are the exceptions), so a corrupt stream can still
//! decode plausibly. Branch bases are `addr + len` (the compact
//! branch has no delay slot; pre-R6 delay-slot forms are not
//! decoded). 3-bit register fields use the microMIPS map
//! `0..7 -> $16,$17,$2..$7` (s0,s1,v0,v1,a0..a3), except the
//! SB16/SH16/SW16 source register, whose map starts at $zero.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct MicromipsIsa { pub little_endian: bool }
//! impl Isa for MicromipsIsa {
//!     fn id(&self) -> &'static str {
//!         if self.little_endian { "micromips" } else { "micromipsbe" }
//!     }
//!     fn name(&self) -> &'static str { "microMIPS32" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         micromips::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "micromips" => MicromipsIsa { little_endian: true },
//! //              "micromipsbe" => MicromipsIsa { little_endian: false },
//! // in names(): ("micromips", "microMIPS32"),
//! //             ("micromipsbe", "microMIPS32 (big-endian)")
//! ```

use crate::model::{InstrKind, Instruction, fmt_imm};

const REGS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

/// 3-bit field -> physical register for most 16-bit forms.
const M16: [usize; 8] = [16, 17, 2, 3, 4, 5, 6, 7];
/// 3-bit field of SB16/SH16/SW16 source: $zero instead of $s0.
const QMAP: [usize; 8] = [0, 17, 2, 3, 4, 5, 6, 7];
/// ANDI16 encoded immediate (bits 3-0) -> decoded value.
const ANDI16_IMM: [i64; 16] = [
    128, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 32768, 65535,
];
/// ADDIUR2 encoded immediate (bits 3-1) -> decoded value.
const ADDIUR2_IMM: [i64; 8] = [1, 4, 8, 12, 16, 20, 24, -1];

fn reg5(field: u32) -> &'static str {
    REGS[(field & 31) as usize]
}

fn reg3(field: u32) -> &'static str {
    REGS[M16[(field & 7) as usize]]
}

fn regq(field: u32) -> &'static str {
    REGS[QMAP[(field & 7) as usize]]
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

fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
    Instruction::new(addr, chunk.to_vec(), ".inst", &hex)
}

/// Compact-branch target: signed field shifted left one, from addr+len.
fn branch_target(addr: u64, len: u64, field: i64) -> u64 {
    (addr as i64 + len as i64 + (field << 1)) as u64
}

fn mem_ops(rt: &str, off: i64, base: &str) -> String {
    format!("{rt}, {}({base})", fmt_imm(off))
}

// ---------------------------------------------------------------- 16-bit

fn decode16(hw: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let major = hw >> 10;
    match major {
        // POOL16A: ADDU16/SUBU16, rs bits9-7, rt bits6-4, rd bits3-1.
        0b000001 => {
            let name = if hw & 1 == 1 { "subu" } else { "addu" };
            Some(make(
                addr,
                chunk,
                name,
                format!(
                    "{}, {}, {}",
                    reg3((hw >> 1) & 7),
                    reg3((hw >> 7) & 7),
                    reg3((hw >> 4) & 7)
                ),
                normal,
                None,
            ))
        }
        // POOL16B: SLL16/SRL16, rd bits9-7, rt bits6-4, sa bits3-1 (0 = 8).
        0b001001 => {
            let name = if hw & 1 == 1 { "srl" } else { "sll" };
            let sa_enc = (hw >> 1) & 7;
            let sa = if sa_enc == 0 { 8 } else { sa_enc };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {sa}", reg3((hw >> 7) & 7), reg3((hw >> 4) & 7)),
                normal,
                None,
            ))
        }
        // POOL16C: see decode_pool16c.
        0b010001 => decode_pool16c(hw, addr, chunk),
        // POOL16D: ADDIUS5 (bit0=0, rd5 bits9-5, imm4 bits4-1 sext) and
        // ADDIUSP (bit0=1, imm9 bits9-1 through the table below, <<2).
        0b010011 => {
            if hw & 1 == 0 {
                let imm = sext((hw >> 1) & 0xF, 4);
                Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, {}", reg5((hw >> 5) & 31), fmt_imm(imm)),
                    normal,
                    None,
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("sp, {}", fmt_imm(addiusp_imm((hw >> 1) & 0x1FF))),
                    normal,
                    None,
                ))
            }
        }
        // POOL16E: ADDIUR2 (bit0=0) / ADDIUR1SP (bit0=1), rd bits9-7.
        0b011011 => {
            if hw & 1 == 0 {
                let imm = ADDIUR2_IMM[((hw >> 1) & 7) as usize];
                Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!(
                        "{}, {}, {}",
                        reg3((hw >> 7) & 7),
                        reg3((hw >> 4) & 7),
                        fmt_imm(imm)
                    ),
                    normal,
                    None,
                ))
            } else {
                let imm = (((hw >> 1) & 0x3F) as i64) << 2;
                Some(make(
                    addr,
                    chunk,
                    "addiu",
                    format!("{}, {}", reg3((hw >> 7) & 7), fmt_imm(imm)),
                    normal,
                    None,
                ))
            }
        }
        // MOVE16: rd bits9-5, rs bits4-0, both plain 5-bit.
        0b000011 => Some(make(
            addr,
            chunk,
            "move",
            format!("{}, {}", reg5((hw >> 5) & 31), reg5(hw & 31)),
            normal,
            None,
        )),
        // ANDI16: rd bits9-7, rs bits6-4, imm4 bits3-0 through the map.
        0b001011 => {
            let imm = ANDI16_IMM[(hw & 0xF) as usize];
            Some(make(
                addr,
                chunk,
                "andi",
                format!(
                    "{}, {}, {}",
                    reg3((hw >> 7) & 7),
                    reg3((hw >> 4) & 7),
                    fmt_imm(imm)
                ),
                normal,
                None,
            ))
        }
        // LI16: rd bits9-7, imm7 bits6-0 (127 means -1, else 0..126).
        0b111011 => {
            let enc = hw & 0x7F;
            let imm = if enc == 127 { -1 } else { enc as i64 };
            Some(make(
                addr,
                chunk,
                "li",
                format!("{}, {}", reg3((hw >> 7) & 7), fmt_imm(imm)),
                normal,
                None,
            ))
        }
        // LWGP16: rt bits9-7, imm7 bits6-0 sext, <<2, base gp.
        0b011001 => {
            let off = sext(hw & 0x7F, 7) << 2;
            Some(make(
                addr,
                chunk,
                "lw",
                mem_ops(reg3((hw >> 7) & 7), off, "gp"),
                normal,
                None,
            ))
        }
        // LBU16: rt bits9-7, base bits6-4, off4 bits3-0 (15 means -1).
        0b000010 => {
            let enc = hw & 0xF;
            let off = if enc == 15 { -1 } else { enc as i64 };
            Some(make(
                addr,
                chunk,
                "lbu",
                mem_ops(reg3((hw >> 7) & 7), off, reg3((hw >> 4) & 7)),
                normal,
                None,
            ))
        }
        // LHU16 / LW16: same fields, offset <<1 / <<2 (unsigned).
        0b001010 | 0b011010 => {
            let (name, shift) = if major == 0b001010 {
                ("lhu", 1)
            } else {
                ("lw", 2)
            };
            let off = ((hw & 0xF) as i64) << shift;
            Some(make(
                addr,
                chunk,
                name,
                mem_ops(reg3((hw >> 7) & 7), off, reg3((hw >> 4) & 7)),
                normal,
                None,
            ))
        }
        // LWSP16: rt bits9-5 (5-bit), off5 bits4-0 <<2, base sp.
        0b010010 => {
            let off = ((hw & 0x1F) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "lw",
                mem_ops(reg5((hw >> 5) & 31), off, "sp"),
                normal,
                None,
            ))
        }
        // SB16/SH16/SW16: rt bits9-7 (QMAP), base bits6-4, off4 <<0/1/2.
        0b100010 | 0b101010 | 0b111010 => {
            let (name, shift) = match major {
                0b100010 => ("sb", 0),
                0b101010 => ("sh", 1),
                _ => ("sw", 2),
            };
            let off = ((hw & 0xF) as i64) << shift;
            Some(make(
                addr,
                chunk,
                name,
                mem_ops(regq((hw >> 7) & 7), off, reg3((hw >> 4) & 7)),
                normal,
                None,
            ))
        }
        // SWSP16: rt bits9-5, off5 bits4-0 <<2, base sp.
        0b110010 => {
            let off = ((hw & 0x1F) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "sw",
                mem_ops(reg5((hw >> 5) & 31), off, "sp"),
                normal,
                None,
            ))
        }
        // BEQZC16/BNEZC16: rs bits9-7, off7 bits6-0 sext, <<1.
        0b100011 | 0b101011 => {
            let target = branch_target(addr, 2, sext(hw & 0x7F, 7));
            let name = if major == 0b100011 { "beqz" } else { "bnez" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, 0x{target:X}", reg3((hw >> 7) & 7)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        // BC16: off10 bits9-0 sext, <<1.
        0b110011 => {
            let target = branch_target(addr, 2, sext(hw & 0x3FF, 10));
            Some(make(
                addr,
                chunk,
                "b",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            ))
        }
        _ => None, // reserved 001-row majors 33/41/49/57 and anything else
    }
}

/// ADDIUSP encoded imm9 (bits 9-1) -> byte offset: decoded values are
/// enc 0,1 -> 256,257; 2..255 identity; 256..509 minus 512
/// (-256..-3); 510,511 -> -258,-257; then <<2 (MD00582 Table 5.10).
fn addiusp_imm(enc: u32) -> i64 {
    let decoded = match enc {
        0 => 256,
        1 => 257,
        510 => -258,
        511 => -257,
        e if e >= 256 => e as i64 - 512,
        e => e as i64,
    };
    decoded << 2
}

fn decode_pool16c(hw: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    // 5-bit-minor forms: register/imm in bits9-5, minor in bits4-0.
    match hw & 31 {
        0b00011 => {
            return Some(make(
                addr,
                chunk,
                "jrc",
                reg5((hw >> 5) & 31).to_string(),
                InstrKind::Jump,
                None,
            ));
        }
        0b01011 => {
            return Some(make(
                addr,
                chunk,
                "jalrc",
                reg5((hw >> 5) & 31).to_string(),
                InstrKind::Call,
                None,
            ));
        }
        0b10011 => {
            let imm = (((hw >> 5) & 31) as i64) << 2;
            return Some(make(
                addr,
                chunk,
                "jrcaddiusp",
                fmt_imm(imm),
                InstrKind::Jump,
                None,
            ));
        }
        _ => {}
    }
    // 6-bit-minor break forms: code in bits9-6.
    if hw & 63 == 0b011011 {
        return Some(make(
            addr,
            chunk,
            "break",
            format!("0x{:X}", (hw >> 6) & 0xF),
            normal,
            None,
        ));
    }
    if hw & 63 == 0b111011 {
        return Some(make(
            addr,
            chunk,
            "sdbbp",
            format!("0x{:X}", (hw >> 6) & 0xF),
            normal,
            None,
        ));
    }
    // 4-bit-minor forms: rt bits9-7, rs bits6-4, minor bits3-0. Bit2
    // is 0 in every minor here, so MOVEP (bit2=1) falls through.
    match hw & 0xF {
        0x0 | 0x1 | 0x8 | 0x9 => {
            let name = match hw & 0xF {
                0x0 => "not",
                0x1 => "and",
                0x8 => "xor",
                _ => "or",
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}", reg3((hw >> 7) & 7), reg3((hw >> 4) & 7)),
                normal,
                None,
            ))
        }
        // LWM16/SWM16: reglist bits9-8, offset bits7-4 <<2(sp).
        0x2 | 0xA => {
            let name = if hw & 0xF == 0x2 { "lwm" } else { "swm" };
            let list: &[&str] = match (hw >> 8) & 3 {
                0 => &["s0", "ra"],
                1 => &["s0", "s1", "ra"],
                2 => &["s0", "s1", "s2", "ra"],
                _ => &["s0", "s1", "s2", "s3", "ra"],
            };
            let off = (((hw >> 4) & 0xF) as i64) << 2;
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(sp)", list.join(", "), fmt_imm(off)),
                normal,
                None,
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- 32-bit

fn decode32(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let major = word >> 26;
    let rt = (word >> 21) & 31; // bits25-21: dest/load rt, branch rt field
    let rs = (word >> 16) & 31; // bits20-16: source/base, branch rs field
    let imm16 = word & 0xFFFF;
    let simm = sext(imm16, 16);
    let normal = InstrKind::Normal;
    match major {
        0 => decode_pool32a(word, addr, chunk),
        // AUI32: lui when rs=0 (R6 idiom), else aui rt, rs, imm<<16.
        4 => {
            if rs == 0 {
                Some(make(
                    addr,
                    chunk,
                    "lui",
                    format!("{}, {}", reg5(rt), fmt_imm(imm16 as i64)),
                    normal,
                    None,
                ))
            } else {
                Some(make(
                    addr,
                    chunk,
                    "aui",
                    format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(simm << 16)),
                    normal,
                    None,
                ))
            }
        }
        12 | 20 | 28 | 36 | 44 | 52 => {
            let (name, value) = match major {
                12 => ("addiu", simm),
                20 => ("ori", imm16 as i64),
                28 => ("xori", imm16 as i64),
                36 => ("slti", simm),
                44 => ("sltiu", imm16 as i64),
                _ => ("andi", imm16 as i64),
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {}", reg5(rt), reg5(rs), fmt_imm(value)),
                normal,
                None,
            ))
        }
        // LB/LBU/LH/LHU/LW and SB/SH/SW: rt bits25-21, base bits20-16.
        5 | 13 | 7 | 15 | 63 | 6 | 14 | 62 => {
            let name = match major {
                5 => "lbu",
                13 => "lhu",
                7 => "lb",
                15 => "lh",
                63 => "lw",
                6 => "sb",
                14 => "sh",
                _ => "sw",
            };
            Some(make(
                addr,
                chunk,
                name,
                mem_ops(reg5(rt), simm, reg5(rs)),
                normal,
                None,
            ))
        }
        // BEQZC/JIC (32) and BNEZC/JIALC (40): if the bits25-21 field
        // is zero the bits20-16 field is a register and imm16 is an
        // unshifted indexed-jump offset; else it is the top of a
        // 21-bit branch offset (bits20-0, <<1) from bits25-21's reg.
        32 | 40 => {
            if rt == 0 {
                let (name, kind) = if major == 32 {
                    ("jic", InstrKind::Jump)
                } else {
                    ("jialc", InstrKind::Call)
                };
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}", reg5(rs), fmt_imm(simm)),
                    kind,
                    None,
                ))
            } else {
                let target = branch_target(addr, 4, sext(word & 0x1F_FFFF, 21));
                let name = if major == 32 { "beqzc" } else { "bnezc" };
                Some(make(
                    addr,
                    chunk,
                    name,
                    format!("{}, 0x{target:X}", reg5(rt)),
                    InstrKind::CondJump,
                    Some(target),
                ))
            }
        }
        // BC (37) / BALC (45): 26-bit offset, <<1.
        37 | 45 => {
            let target = branch_target(addr, 4, sext(word & 0x3FF_FFFF, 26));
            if major == 37 {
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
        // Compact compare branches: rt field bits25-21, rs field
        // bits20-16, imm16 <<1. The register *numbers* pick the
        // mnemonic (rs<rt, rs==rt, rs==0) -- MD00582 B<cond>C page.
        29 | 31 | 48 | 53 | 56 | 61 => decode_compact_branch(word, addr, chunk, major),
        _ => None, // POOL32B/C/F/I, PCREL, COP1 loads, reserved majors
    }
}

fn decode_compact_branch(word: u32, addr: u64, chunk: &[u8], major: u32) -> Option<Instruction> {
    let rt = (word >> 21) & 31;
    let rs = (word >> 16) & 31;
    let target = branch_target(addr, 4, sext(word & 0xFFFF, 16));
    let two = |name: &str, kind: InstrKind| {
        Some(make(
            addr,
            chunk,
            name,
            format!("{}, {}, 0x{target:X}", reg5(rs), reg5(rt)),
            kind,
            Some(target),
        ))
    };
    let one = |name: &str, kind: InstrKind| {
        Some(make(
            addr,
            chunk,
            name,
            format!("{}, 0x{target:X}", reg5(rt)),
            kind,
            Some(target),
        ))
    };
    match major {
        29 => {
            if rs >= rt {
                two("bovc", InstrKind::CondJump)
            } else if rs == 0 {
                one("beqzalc", InstrKind::Call)
            } else {
                two("beqc", InstrKind::CondJump)
            }
        }
        31 => {
            if rs >= rt {
                two("bnvc", InstrKind::CondJump)
            } else if rs == 0 {
                one("bnezalc", InstrKind::Call)
            } else {
                two("bnec", InstrKind::CondJump)
            }
        }
        53 => {
            if rt == 0 {
                None
            } else if rs == 0 {
                one("bgtzc", InstrKind::CondJump)
            } else if rs == rt {
                one("bltzc", InstrKind::CondJump)
            } else {
                two("bltc", InstrKind::CondJump)
            }
        }
        61 => {
            if rt == 0 {
                None
            } else if rs == 0 {
                one("blezc", InstrKind::CondJump)
            } else if rs == rt {
                one("bgezc", InstrKind::CondJump)
            } else {
                two("bgec", InstrKind::CondJump)
            }
        }
        48 => {
            if rt == 0 {
                None
            } else if rs == 0 {
                one("blezalc", InstrKind::Call)
            } else if rs == rt {
                one("bgezalc", InstrKind::Call)
            } else {
                two("bgeuc", InstrKind::Call)
            }
        }
        _ => {
            // 56
            if rt == 0 {
                None
            } else if rs == 0 {
                one("bgtzalc", InstrKind::Call)
            } else if rs == rt {
                one("bltzalc", InstrKind::Call)
            } else {
                two("bltuc", InstrKind::Call)
            }
        }
    }
}

fn decode_pool32a(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let rt = (word >> 21) & 31;
    let rs = (word >> 16) & 31;
    // JALRC / JALRC.HB: low 16 bits are the constant 0x0F3C / 0x1F3C
    // (bits15-6 minor, bits5-0 POOL32Axf extension 111100). Link in
    // rt: 0 is JR, 31 the classic JALR default, else explicit JALRC.
    let low = word & 0xFFFF;
    if low == 0x0F3C || low == 0x1F3C {
        let hb = low == 0x1F3C;
        return Some(match rt {
            0 => make(
                addr,
                chunk,
                if hb { "jr.hb" } else { "jr" },
                reg5(rs).to_string(),
                InstrKind::Jump,
                None,
            ),
            31 => make(
                addr,
                chunk,
                if hb { "jalrc.hb" } else { "jalr" },
                reg5(rs).to_string(),
                InstrKind::Call,
                None,
            ),
            _ => make(
                addr,
                chunk,
                if hb { "jalrc.hb" } else { "jalrc" },
                format!("{}, {}", reg5(rt), reg5(rs)),
                InstrKind::Call,
                None,
            ),
        });
    }
    if (word >> 10) & 1 == 1 {
        return None; // bit10 is a constant 0 in the R-type formats below
    }
    let rd = (word >> 11) & 31;
    let funct = word & 0x3FF;
    // Immediate shifts: dest is the bits25-21 field, sa is bits15-11.
    match funct {
        0x000 | 0x040 | 0x080 => {
            if word == 0 {
                return Some(make(
                    addr,
                    chunk,
                    "nop",
                    String::new(),
                    InstrKind::Nop,
                    None,
                ));
            }
            let name = match funct {
                0x000 => "sll",
                0x040 => "srl",
                _ => "sra",
            };
            return Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {rd}", reg5(rt), reg5(rs)),
                normal,
                None,
            ));
        }
        // Variable shifts: rd, value(rt field), shift-by(rs field).
        0x010 | 0x050 | 0x090 => {
            let name = match funct {
                0x010 => "sllv",
                0x050 => "srlv",
                _ => "srav",
            };
            return Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {}", reg5(rd), reg5(rt), reg5(rs)),
                normal,
                None,
            ));
        }
        _ => {}
    }
    // Three-register forms: rd, rs (bits20-16), rt (bits25-21).
    // Funct10 values are MD00582 Table 7.4 / the instruction pages:
    // ADD 0100010000, MUL 0000011000, DIV 0100011000, MOD 0101011000,
    // SELEQZ 0101000000 (all with bit10=0 above).
    let name = match funct {
        0x110 => "add",
        0x150 => "addu",
        0x190 => "sub",
        0x1D0 => "subu",
        0x250 => "and",
        0x290 => "or",
        0x2D0 => "nor",
        0x310 => "xor",
        0x350 => "slt",
        0x390 => "sltu",
        0x140 => "seleqz",
        0x180 => "selnez",
        0x018 => "mul",
        0x058 => "muh",
        0x098 => "mulu",
        0x0D8 => "muhu",
        0x118 => "div",
        0x158 => "mod",
        0x198 => "divu",
        0x1D8 => "modu",
        _ => return None,
    };
    Some(make(
        addr,
        chunk,
        name,
        format!("{}, {}, {}", reg5(rd), reg5(rs), reg5(rt)),
        normal,
        None,
    ))
}

// ----------------------------------------------------------------- sweep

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
        // Length rule (header): bits12-10 in 001/010/011 -> 16-bit.
        let is32 = !matches!((hw1 >> 10) & 7, 1 | 2 | 3);
        if is32 {
            if off + 4 <= bytes.len() {
                let hw2 = read16(off + 2);
                let word = (hw1 << 16) | hw2;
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
        } else {
            let chunk = &bytes[off..off + 2];
            match decode16(hw1, addr, chunk) {
                Some(ins) => out.push(ins),
                None => out.push(inst(addr, chunk)),
            }
            off += 2;
        }
    }
    out
}
