//! Subset MIPS16e (the MIPS16 ASE, `MD00076` rev. 2.63, Tables 3.18-3.27
//! and the format tables of 3.14) decoder, plus a microMIPS16 detection
//! *heuristic* (below -- not a decoder).
//!
//! Length comes first: a halfword is the instruction, except for two
//! 32-bit forms the sweep must consume as one unit even when the
//! sub-encoding is not decoded here:
//!
//! * `EXTEND`, top five bits `11110`: prefix halfword, then the base
//!   instruction with its immediate widened to 16 bits (15 for the
//!   three-operand `ADDIU`, and a special packing for `SAVE`/`RESTORE`).
//!   Note the prefix is `11110`, not `0111xx` -- `0111xx` halfwords are
//!   ordinary `I8`/`LI`/`CMPI` form, and treating them as prefixes
//!   would desynchronise a stream.
//! * `JAL(X)`, top five bits `00011`: `jal`/`jalx` with a 26-bit target
//!   split across both halfwords (bit 10 of the first is the `x` bit).
//!
//! Register fields are three bits, translated by `Xlat`:
//! `0..7 -> $16,$17,$2..$7` ($s0,$s1,$v0,$v1,$a0..$a3). The implicit
//! condition register of `SLT`/`CMP` and friends is $t8 (24); like the
//! assembler syntax it is not printed as an operand. `MOVE` in its two
//! `I8` forms reaches registers outside that set: `MOV32R` takes a
//! scrambled five-bit field (bits 7-3, `reg32r` order), `MOVR32` a plain
//! five-bit field (bits 4-0).
//!
//! Worked encodings used in the tests: `jr $ra` is RR `11101`, rx=0,
//! ry-subop=001 (JR ra), funct=0, i.e. `1110_1000_0010_0000` = 0xE820.
//! `li $a0,1` is LI `01101`, rx=100 ($a0), imm8=1, i.e. 0x6C01.
//! `move $a0,$v0` has two forms: MOV32R 0x6582 (scrambled dest field
//! 10000 at bits 7-3 gives physical $a0) and MOVR32 0x6782 ($a0 in the
//! ry field, plain $v0=2 in bits 4-0).
//!
//! Approximations, deliberately: reserved bits are mostly not
//! validated (the exceptions are the SHIFT-extended zero fields, the
//! MIPS16e2 EXTEND zero fields, the LI-extended sub-opcode and the
//! RRI-A `f` bit), so a corrupt stream
//! can still decode to a plausible-looking instruction. Branch bases
//! are `addr + len`, i.e. the delay-slot address; a PC-relative form
//! sitting *in* a delay slot would use the jump's PC instead and will
//! be off by one instruction there. Un-extended `SLTI` zero-extends
//! its imm8 while extended `SLTI` sign-extends its imm16 -- an
//! asymmetry in the manual, kept as written. Extended load/store
//! offsets are signed imm16 byte offsets (unscaled), including
//! `SW ra, off(sp)` whose manual page gives no separate scaling.
//! Decoded MIPS16e2/legacy additions: extended `ORI`/`ANDI`/`XORI`
//! and the `$gp`-based extended `ADDIU` (binutils `mips16-opc.c`
//! ASE_MIPS16E2 entries; Ghidra `mips16.sinc` `ri_z` fields agree),
//! and `ENTRY`/`EXIT` (RR funct 01001 -- *not* a `11110` EXTEND form;
//! pre-MIPS16e `-mentry` trap encodings, absent from MD00076, decoded
//! per binutils `mips16-opc.c`/`mips-dis.c`/`tc-mips.c` and its
//! `mips16.d` vectors). `SEB`/`SEH` were already present (RR CNVT
//! funct 10001, ry 100/101); `SEW`/`ZEW` (ry 110/010) are
//! beta-reserved in MD00076 Table 3.27 and exist only as MIPS64
//! forms, so they stay `.inst`. No MIPS16e/e2 encoding exists in
//! MD00076, binutils `mips16-opc.c` or Ghidra `mips16.sinc` for
//! `ROTR`/`ROTRV`, `BGEZAL`/`BGEZALC` or `MOVEP` (32-bit MIPS and
//! microMIPS forms respectively; MIPS16 branch-and-link is
//! `JAL`/`JALX`/`JALR`/`JALRC`, all decoded), so none is invented:
//! SHIFT f=01 stays reserved.
//!
//! The remaining MIPS16e2 EXTEND forms are decoded (all 4 bytes):
//! the SHIFT-major `MOVZ`/`MOVN`/`MOVTZ`/`MOVTN`, `EXT`/`INS`,
//! `SYNC`/`PAUSE`/`EHB`/`RDHWR`; the `$gp`-based and 9-bit-offset
//! `$rb`-based extended loads/stores (`LL`/`SC`/`LWL`/`LWR`/`SWL`/
//! `SWR`/`CACHE`/`PREF`); and the MOVR32-major `MFC0`/`MTC0`/`DI`/
//! `EI` plus MT forms (`DMT`/`EMT`/`DVPE`/`EVPE`) -- binutils
//! `mips16-opc.c` ASE_MIPS16E2/_MT entries and MD01172 encoding
//! diagrams, cross-checked against the `mips16e2.d` vectors. An
//! EXTEND prefix on a non-extensible suffix (RR/RRR/MOVE forms, or a
//! reserved sub-opcode) is an unknown EXTEND form: `.inst`, 4 bytes.
//!
//! TODO (still `.inst`, length kept by the EXTEND sweep): the
//! interAptiv MR2 `COPYW`/`UCOPYW` and the implementation-defined
//! `ASMACRO` escape (binutils `mips16-opc.c`, ASE_IAMR2, not
//! MIPS16e2), plus MIPS64-only forms (`SEW`/`ZEW`, `D*`
//! shifts/arithmetic including extended `DSLL`, `LD`/`SD`) and the
//! beta-reserved opcodes (00111/01111/10111/11111, valid 32-bit
//! MIPS in a mixed stream); a beta halfword is consumed as two
//! bytes, so a genuinely mixed MIPS32/MIPS16e stream will misalign
//! after one -- this decoder is for pure MIPS16e streams, mode
//! selection is the loader's job.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Mips16Isa { pub little_endian: bool }
//! impl Isa for Mips16Isa {
//!     fn id(&self) -> &'static str { if self.little_endian { "mips16" } else { "mips16be" } }
//!     fn name(&self) -> &'static str { "MIPS16e" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         mips16::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "mips16" | "mips16e" => little_endian: true,
//! //              "mips16be" => little_endian: false,
//! // in names(): ("mips16", "MIPS16e"), ("mips16be", "MIPS16e (big-endian)")
//! ```
//!
//! microMIPS gets no decoder here: register it at most as a
//! `WordIsa { width: 2 }` listing stub until a real decoder exists,
//! and never let the heuristic below choose a sweep on its own --
//! ELF `e_flags`/attributes or the ISA-mode bit are authoritative.

use crate::model::{InstrKind, Instruction};

const REGS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

/// 3-bit field -> physical register (`Xlat`): 0,1 -> $16,$17, else identity.
const XLAT: [usize; 8] = [16, 17, 2, 3, 4, 5, 6, 7];

fn reg3(field: u32) -> &'static str {
    REGS[XLAT[(field & 7) as usize]]
}

fn reg_phys(phys: u32) -> &'static str {
    REGS[(phys & 31) as usize]
}

/// `MOV32R` five-bit field (bits 7-3) -> physical register: the field
/// is rotated, low two bits become the high bits.
fn reg32r(field: u32) -> &'static str {
    let f = field & 31;
    reg_phys(((f & 3) << 3) | (f >> 2))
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

/// PC-relative branch on a signed halfword count, delay slot included:
/// base is `addr + len` (MD00076 BEQZ p.68: `PC + 2 + tgt_offset`;
/// extended p.69: `PC + 4 + tgt_offset`). A PC-relative form sitting
/// in a delay slot uses the jump's PC instead -- not modelled here.
fn branch_target(addr: u64, len: u64, disp_words: i64) -> u64 {
    (addr as i64 + len as i64 + disp_words * 2) as u64
}

fn decode16(hw: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let op = hw >> 11;
    let rx = (hw >> 8) & 7;
    let ry = (hw >> 5) & 7;
    let rz = (hw >> 2) & 7;
    let normal = InstrKind::Normal;
    match op {
        0b00000 => {
            // ADDIU rx, sp, imm8<<2 (zero-extended)
            let imm = ((hw & 0xFF) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, sp, {}", reg3(rx), imm),
                normal,
                None,
            ))
        }
        0b00001 => {
            // ADDIU rx, pc, imm8<<2 (zero-extended; the LA pseudo-op)
            let imm = ((hw & 0xFF) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, pc, {}", reg3(rx), imm),
                normal,
                None,
            ))
        }
        0b00010 => {
            // B disp11<<1
            let target = branch_target(addr, 2, sext(hw & 0x7FF, 11));
            Some(make(
                addr,
                chunk,
                "b",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            ))
        }
        0b00011 | 0b11110 => None, // JAL(X) / EXTEND: handled by the sweep
        0b00100 | 0b00101 => {
            let target = branch_target(addr, 2, sext(hw & 0xFF, 8));
            let name = if op == 0b00100 { "beqz" } else { "bnez" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, 0x{target:X}", reg3(rx)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0b00110 => {
            // SHIFT: sa is 3 bits, 0 encodes 8; f=01 is reserved
            let name = match hw & 3 {
                0 => "sll",
                2 => "srl",
                3 => "sra",
                _ => return None,
            };
            let sa_raw = (hw >> 2) & 7;
            let sa = if sa_raw == 0 { 8 } else { sa_raw };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {sa}", reg3(rx), reg3(ry)),
                normal,
                None,
            ))
        }
        0b01000 => {
            // RRI-A: only ADDIU (f=0), imm4 sign-extended; dest is ry
            if (hw >> 4) & 1 == 1 {
                return None;
            }
            let imm = sext(hw & 0xF, 4);
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, {}, {}", reg3(ry), reg3(rx), imm),
                normal,
                None,
            ))
        }
        0b01001 => {
            let imm = sext(hw & 0xFF, 8);
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, {}", reg3(rx), imm),
                normal,
                None,
            ))
        }
        0b01010 => {
            // SLTI: un-extended imm8 is zero-extended (manual quirk)
            Some(make(
                addr,
                chunk,
                "slti",
                format!("{}, {}", reg3(rx), hw & 0xFF),
                normal,
                None,
            ))
        }
        0b01011 => Some(make(
            addr,
            chunk,
            "sltiu",
            format!("{}, {}", reg3(rx), hw & 0xFF),
            normal,
            None,
        )),
        0b01100 => decode_i8(hw, addr, chunk, 2),
        0b01101 => Some(make(
            addr,
            chunk,
            "li",
            format!("{}, {}", reg3(rx), hw & 0xFF),
            normal,
            None,
        )),
        0b01110 => Some(make(
            addr,
            chunk,
            "cmpi",
            format!("{}, {}", reg3(rx), hw & 0xFF),
            normal,
            None,
        )),
        0b10110 => {
            // LW rx, imm8<<2(pc)
            let off = ((hw & 0xFF) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "lw",
                format!("{}, {}(pc)", reg3(rx), off),
                normal,
                None,
            ))
        }
        0b10010 | 0b11010 => {
            // LWSP / SWSP rx, imm8<<2(sp)
            let off = ((hw & 0xFF) as i64) << 2;
            let name = if op == 0b10010 { "lw" } else { "sw" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}(sp)", reg3(rx), off),
                normal,
                None,
            ))
        }
        0b10000 | 0b10001 | 0b10011 | 0b10100 | 0b10101 | 0b11000 | 0b11001 | 0b11011 => {
            // imm5 loads/stores: lb/lh/lw/lbu/lhu/sb/sh/sw, scaling 1/2/4
            let (name, shift) = match op {
                0b10000 => ("lb", 0),
                0b10001 => ("lh", 1),
                0b10011 => ("lw", 2),
                0b10100 => ("lbu", 0),
                0b10101 => ("lhu", 1),
                0b11000 => ("sb", 0),
                0b11001 => ("sh", 1),
                _ => ("sw", 2),
            };
            let off = ((hw & 0x1F) as i64) << shift;
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}({})", reg3(ry), off, reg3(rx)),
                normal,
                None,
            ))
        }
        0b11100 => {
            // RRR: only ADDU (f=01) and SUBU (f=11)
            let name = match hw & 3 {
                1 => "addu",
                3 => "subu",
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {}", reg3(rx), reg3(ry), reg3(rz)),
                normal,
                None,
            ))
        }
        0b11101 => decode_rr(hw, addr, chunk),
        _ => None, // beta-reserved primary opcodes
    }
}

fn decode_rr(hw: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let rx = (hw >> 8) & 7;
    let ry = (hw >> 5) & 7;
    let normal = InstrKind::Normal;
    let two = |name: &str, kind: InstrKind| {
        Some(make(
            addr,
            chunk,
            name,
            format!("{}, {}", reg3(rx), reg3(ry)),
            kind,
            None,
        ))
    };
    match hw & 31 {
        0 => {
            // J(AL)R(C): the ry field is a sub-opcode, not a register
            match ry {
                0 => Some(make(
                    addr,
                    chunk,
                    "jr",
                    reg3(rx).to_string(),
                    InstrKind::Jump,
                    None,
                )),
                1 => Some(make(
                    addr,
                    chunk,
                    "jr",
                    "ra".to_string(),
                    InstrKind::Jump,
                    None,
                )),
                2 => Some(make(
                    addr,
                    chunk,
                    "jalr",
                    reg3(rx).to_string(),
                    InstrKind::Call,
                    None,
                )),
                4 => Some(make(
                    addr,
                    chunk,
                    "jrc",
                    reg3(rx).to_string(),
                    InstrKind::Jump,
                    None,
                )),
                5 => Some(make(
                    addr,
                    chunk,
                    "jrc",
                    "ra".to_string(),
                    InstrKind::Jump,
                    None,
                )),
                6 => Some(make(
                    addr,
                    chunk,
                    "jalrc",
                    reg3(rx).to_string(),
                    InstrKind::Call,
                    None,
                )),
                _ => None,
            }
        }
        1 | 5 => {
            // SDBBP / BREAK: code is the 6-bit field at bits 10-5
            let name = if hw & 31 == 1 { "sdbbp" } else { "break" };
            Some(make(
                addr,
                chunk,
                name,
                format!("0x{:X}", (hw >> 5) & 63),
                normal,
                None,
            ))
        }
        2 => two("slt", normal),
        3 => two("sltu", normal),
        // Variable shifts: ry is dest and value, rx is the shift amount
        4 => Some(make(
            addr,
            chunk,
            "sllv",
            format!("{}, {}", reg3(ry), reg3(rx)),
            normal,
            None,
        )),
        6 => Some(make(
            addr,
            chunk,
            "srlv",
            format!("{}, {}", reg3(ry), reg3(rx)),
            normal,
            None,
        )),
        7 => Some(make(
            addr,
            chunk,
            "srav",
            format!("{}, {}", reg3(ry), reg3(rx)),
            normal,
            None,
        )),
        9 => {
            // ENTRY/EXIT: RR funct 01001, the pre-MIPS16e `-mentry`
            // trap encodings (absent from MD00076; not EXTEND forms).
            // The list field is bits 10-5: bits 10-8 count a-regs for
            // entry (0..=4) or select f-regs for exit (5=$f0, 6=$f0-$f1,
            // 7=no a/f list), bits 7-6 count s-regs (3 is not producible
            // by gas; the trap handler reads it as s0-s1), bit 5 is $ra.
            // Sources: binutils mips16-opc.c (0xe809..0xef09, masks
            // ff1f/f81f), mips-dis.c OP_ENTRY_EXIT_LIST, tc-mips.c
            // match_entry_exit_operand, gas testsuite mips16.d vectors.
            let name = if rx <= 4 { "entry" } else { "exit" };
            let mut regs: Vec<&str> = Vec::new();
            if (1..=4).contains(&rx) {
                const AREGS: [&str; 4] = ["a0", "a1", "a2", "a3"];
                regs.extend_from_slice(&AREGS[..(rx as usize)]);
            }
            match (hw >> 6) & 3 {
                0 => {}
                1 => regs.push("s0"),
                _ => regs.extend_from_slice(&["s0", "s1"]),
            }
            if (hw >> 5) & 1 == 1 {
                regs.push("ra");
            }
            if rx == 5 {
                regs.push("f0");
            } else if rx == 6 {
                regs.extend_from_slice(&["f0", "f1"]);
            }
            Some(make(addr, chunk, name, regs.join(", "), normal, None))
        }
        10 => two("cmp", normal),
        11 => two("neg", normal),
        12 => two("and", normal),
        13 => two("or", normal),
        14 => two("xor", normal),
        15 => two("not", normal),
        16 => Some(make(
            addr,
            chunk,
            "mfhi",
            reg3(rx).to_string(),
            normal,
            None,
        )),
        17 => {
            let name = match ry {
                0 => "zeb",
                1 => "zeh",
                4 => "seb",
                5 => "seh",
                _ => return None,
            };
            Some(make(addr, chunk, name, reg3(rx).to_string(), normal, None))
        }
        18 => Some(make(
            addr,
            chunk,
            "mflo",
            reg3(rx).to_string(),
            normal,
            None,
        )),
        24 => two("mult", normal),
        25 => two("multu", normal),
        26 => two("div", normal),
        27 => two("divu", normal),
        _ => None,
    }
}

/// SAVE/RESTORE list rendering shared by both forms: frame bytes
/// first, then the register list (`ra`, s-regs in save order, a-regs).
fn save_operands(frame_bytes: i64, regs: &[&str]) -> String {
    if regs.is_empty() {
        frame_bytes.to_string()
    } else {
        format!("{frame_bytes}, {}", regs.join(", "))
    }
}

fn decode_i8(hw: u32, addr: u64, chunk: &[u8], len: u64) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    match (hw >> 8) & 7 {
        0 | 1 => {
            let target = branch_target(addr, len, sext(hw & 0xFF, 8));
            let name = if (hw >> 8) & 7 == 0 { "bteqz" } else { "btnez" };
            Some(make(
                addr,
                chunk,
                name,
                format!("0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        2 => {
            let off = ((hw & 0xFF) as i64) << 2;
            Some(make(
                addr,
                chunk,
                "sw",
                format!("ra, {off}(sp)"),
                normal,
                None,
            ))
        }
        3 => {
            // ADJSP: imm8 shifted left three, sign-extended as imm11
            let imm = sext(hw & 0xFF, 8) << 3;
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("sp, {imm}"),
                normal,
                None,
            ))
        }
        4 => {
            // S/RS: bit 7 selects save, bits 6-4 are ra/s0/s1, frame
            // is bits 3-0 times eight, with 0 meaning 128
            let name = if (hw >> 7) & 1 == 1 {
                "save"
            } else {
                "restore"
            };
            let mut regs = Vec::new();
            if (hw >> 6) & 1 == 1 {
                regs.push("ra");
            }
            if (hw >> 5) & 1 == 1 {
                regs.push("s0");
            }
            if (hw >> 4) & 1 == 1 {
                regs.push("s1");
            }
            let frame = hw & 0xF;
            let frame_bytes = if frame == 0 { 128 } else { (frame as i64) * 8 };
            Some(make(
                addr,
                chunk,
                name,
                save_operands(frame_bytes, &regs),
                normal,
                None,
            ))
        }
        5 => {
            // MOV32R: scrambled five-bit dest at bits 7-3, rz at 2-0.
            // A move to $zero is the assembler's nop (0x6500).
            if (hw >> 3) & 31 == 0 {
                return Some(make(
                    addr,
                    chunk,
                    "nop",
                    String::new(),
                    InstrKind::Nop,
                    None,
                ));
            }
            Some(make(
                addr,
                chunk,
                "move",
                format!("{}, {}", reg32r((hw >> 3) & 31), reg3(hw & 7)),
                normal,
                None,
            ))
        }
        7 => {
            // MOVR32: ry at bits 7-5, plain five-bit source at 4-0
            let dels = reg3((hw >> 5) & 7);
            Some(make(
                addr,
                chunk,
                "move",
                format!("{}, {}", dels, reg_phys(hw & 31)),
                normal,
                None,
            ))
        }
        _ => None,
    }
}

/// Generic EXTEND immediate: bits 15-11 and 10-5 ride in the prefix
/// halfword (its bits 4-0 and 10-5), bits 4-0 in the base halfword.
fn ext_imm16(hw1: u32, hw2: u32) -> u32 {
    ((hw1 & 0x1F) << 11) | (((hw1 >> 5) & 0x3F) << 5) | (hw2 & 0x1F)
}

/// MIPS16e2 9-bit signed load/store offset: prefix bits 8-5 are the
/// high four bits, base-halfword bits 4-0 the low five (MD01172
/// `LL`/`LWL`/`SC`/`PREF` diagrams; binutils operand `9`).
fn ext_off9(hw1: u32, hw2: u32) -> i64 {
    sext((((hw1 >> 5) & 0xF) << 5) | (hw2 & 0x1F), 9)
}

fn decode32(hw1: u32, hw2: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    if hw1 >> 11 == 0b00011 {
        // JAL(X): target25-21 in hw1 bits 4-0, target20-16 in bits 9-5
        let target26 = ((hw1 & 31) << 21) | (((hw1 >> 5) & 31) << 16) | (hw2 & 0xFFFF);
        let target = ((addr + 4) & 0xFFFF_F000_0000) | ((target26 as u64) << 2);
        let name = if (hw1 >> 10) & 1 == 1 { "jalx" } else { "jal" };
        return Some(make(
            addr,
            chunk,
            name,
            format!("0x{target:X}"),
            InstrKind::Call,
            Some(target),
        ));
    }
    decode_extended(hw1, hw2, addr, chunk)
}

/// EXTEND SHIFT major (`00110`): the base shifts plus the MIPS16e2
/// forms that reuse this major opcode (MD01172 encoding diagrams;
/// binutils `mips16-opc.c` ASE_MIPS16E2 entries, funct = hw2 bits 4-0).
/// Fields in the prefix halfword: bits 10-6 are the shift amount,
/// bit-field position or SYNC stype, bit 5 is the s5/`rb`-present
/// selector, bits 4-0 the msb, size-1, `rb` or HWR number.
fn decode_extended_shift(
    hw1: u32,
    hw2: u32,
    rx: u32,
    ry: u32,
    addr: u64,
    chunk: &[u8],
) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let pos = (hw1 >> 6) & 31;
    match hw2 & 31 {
        0 | 2 | 3 => {
            // Extended SLL/SRL/SRA: sa5 in prefix bits 10-6, the bit5
            // (s5) and bits 4-0 zero fields checked.
            if hw1 & 0x3F != 0 {
                return None;
            }
            let name = match hw2 & 3 {
                0 => "sll",
                2 => "srl",
                _ => "sra",
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {}, {pos}", reg3(rx), reg3(ry)),
                normal,
                None,
            ))
        }
        4 => {
            // INS: dest is ry, source rx (bit5 set) or $zero (bit5
            // clear, rx must be 0); size is msb-pos+1 and MD01172
            // makes lsb>msb UNPREDICTABLE.
            let msb = hw1 & 31;
            if msb < pos {
                return None;
            }
            let src = if (hw1 >> 5) & 1 == 1 {
                reg3(rx)
            } else if rx == 0 {
                "zero"
            } else {
                return None;
            };
            let size = msb - pos + 1;
            Some(make(
                addr,
                chunk,
                "ins",
                format!("{}, {src}, 0x{pos:X}, 0x{size:X}", reg3(ry)),
                normal,
                None,
            ))
        }
        8 => {
            // EXT: bit5 must be set; size field is size-1 in bits 4-0.
            if (hw1 >> 5) & 1 == 0 {
                return None;
            }
            let size = (hw1 & 31) + 1;
            if pos + size > 32 {
                return None;
            }
            Some(make(
                addr,
                chunk,
                "ext",
                format!("{}, {}, 0x{pos:X}, 0x{size:X}", reg3(ry), reg3(rx)),
                normal,
                None,
            ))
        }
        6 | 10 | 22 | 26 => {
            // MOVZ/MOVN test ry, MOVTZ/MOVTN test $t8 (ry field is 0);
            // bit5 selects the rb source in prefix bits 2-0 (bits 4-3
            // zero) over $zero (bits 4-0 zero). Bits 10-6 are zero.
            if (hw2 & 31) >= 22 && ry != 0 {
                return None;
            }
            if pos != 0 {
                return None;
            }
            let src = if (hw1 >> 5) & 1 == 1 {
                if (hw1 >> 3) & 3 != 0 {
                    return None;
                }
                reg3(hw1 & 7)
            } else if hw1 & 31 == 0 {
                "zero"
            } else {
                return None;
            };
            let name = match hw2 & 31 {
                6 => "movz",
                10 => "movn",
                22 => "movtz",
                _ => "movtn",
            };
            let operands = if (hw2 & 31) >= 22 {
                format!("{}, {src}", reg3(rx))
            } else {
                format!("{}, {src}, {}", reg3(rx), reg3(ry))
            };
            Some(make(addr, chunk, name, operands, normal, None))
        }
        12 => {
            // RDHWR ry, hwr: rx and prefix bits 10-5 are zero.
            if (hw1 >> 5) & 0x3F != 0 || rx != 0 {
                return None;
            }
            Some(make(
                addr,
                chunk,
                "rdhwr",
                format!("{}, {}", reg3(ry), hw1 & 31),
                normal,
                None,
            ))
        }
        20 => {
            // SYNC: stype in prefix bits 10-6, all other fields zero;
            // the named stypes are the binutils alias mnemonics.
            if hw1 & 0x3F != 0 || rx != 0 || ry != 0 {
                return None;
            }
            let (name, operands) = match pos {
                0 => ("sync", String::new()),
                4 => ("sync_wmb", String::new()),
                16 => ("sync_mb", String::new()),
                17 => ("sync_acquire", String::new()),
                18 => ("sync_release", String::new()),
                19 => ("sync_rmb", String::new()),
                _ => ("sync", format!("0x{pos:X}")),
            };
            Some(make(addr, chunk, name, operands, normal, None))
        }
        16 if hw1 == 0xF0C0 && hw2 == 0x3010 => {
            Some(make(addr, chunk, "ehb", String::new(), normal, None))
        }
        24 if hw1 == 0xF140 && hw2 == 0x3018 => {
            Some(make(addr, chunk, "pause", String::new(), normal, None))
        }
        _ => None,
    }
}

/// EXTEND LWSP/SWSP majors (`10010`/`11010`): hw2 bits 7-5 (`sel`)
/// select $sp with the generic imm16 (0), the MIPS16e2 $gp forms with
/// the same imm16 (loads 1..=5, stores 1..=3), or the 9-bit-offset
/// forms (loads/store `sel` 6..=7, plus PREF/CACHE at store `sel`
/// 4..=5) whose prefix bits 10-9 must be zero (binutils
/// `mips16-opc.c` masks `f800f8e0`/`fe18f8e0`/`fe00f8e0`; MD01172
/// diagrams). For `sel` 6 the prefix bits 4-3 are `00`; for `sel` 7
/// bit 3 is `00` and bit 4 selects the L/R variant.
fn decode_extended_sp_gp(
    hw1: u32,
    hw2: u32,
    load: bool,
    rx: u32,
    simm: i64,
    addr: u64,
    chunk: &[u8],
) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let sel = (hw2 >> 5) & 7;
    if sel == 0 {
        let name = if load { "lw" } else { "sw" };
        return Some(make(
            addr,
            chunk,
            name,
            format!("{}, {simm}(sp)", reg3(rx)),
            normal,
            None,
        ));
    }
    let gp_name = match (load, sel) {
        (true, 1) => Some("lw"),
        (true, 2) => Some("lh"),
        (true, 3) => Some("lb"),
        (true, 4) => Some("lhu"),
        (true, 5) => Some("lbu"),
        (false, 1) => Some("sw"),
        (false, 2) => Some("sh"),
        (false, 3) => Some("sb"),
        _ => None,
    };
    if let Some(name) = gp_name {
        return Some(make(
            addr,
            chunk,
            name,
            format!("{}, {simm}(gp)", reg3(rx)),
            normal,
            None,
        ));
    }
    let off9 = ext_off9(hw1, hw2);
    match sel {
        4 | 5 if !load => {
            if (hw1 >> 9) & 3 != 0 {
                return None;
            }
            let name = if sel == 4 { "pref" } else { "cache" };
            Some(make(
                addr,
                chunk,
                name,
                format!("0x{:X}, {off9}({})", hw1 & 31, reg3(rx)),
                normal,
                None,
            ))
        }
        6 if (hw1 >> 9) & 3 == 0 && (hw1 >> 3) & 3 == 0 => {
            let name = if load { "ll" } else { "sc" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {off9}({})", reg3(rx), reg3(hw1 & 7)),
                normal,
                None,
            ))
        }
        7 if (hw1 >> 9) & 3 == 0 && (hw1 >> 3) & 1 == 0 => {
            let name = match (load, (hw1 >> 4) & 1) {
                (true, 0) => "lwl",
                (true, _) => "lwr",
                (false, 0) => "swl",
                _ => "swr",
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {off9}({})", reg3(rx), reg3(hw1 & 7)),
                normal,
                None,
            ))
        }
        _ => None,
    }
}

fn decode_extended(hw1: u32, hw2: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let op = hw2 >> 11;
    let rx = (hw2 >> 8) & 7;
    let ry = (hw2 >> 5) & 7;
    let imm16 = ext_imm16(hw1, hw2);
    let simm = sext(imm16, 16);
    let normal = InstrKind::Normal;
    match op {
        0b00000 => {
            // Extended ADDIU rx, base, imm16: hw2 bits 7-5 (ri_z)
            // select the base: 0=$sp, 1=$gp (MIPS16e2; binutils
            // mips16-opc.c 0xf0000000/0xf0000020 mask f800f8e0;
            // Ghidra mips16.sinc addiu gp ri_z=1). Others reserved.
            let base = match (hw2 >> 5) & 7 {
                0 => "sp",
                1 => "gp",
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, {base}, {simm}", reg3(rx)),
                normal,
                None,
            ))
        }
        0b00001 => Some(make(
            addr,
            chunk,
            "addiu",
            format!("{}, pc, {simm}", reg3(rx)),
            normal,
            None,
        )),
        0b00010 => {
            let target = branch_target(addr, 4, simm);
            Some(make(
                addr,
                chunk,
                "b",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            ))
        }
        0b00100 | 0b00101 => {
            let target = branch_target(addr, 4, simm);
            let name = if op == 0b00100 { "beqz" } else { "bnez" };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, 0x{target:X}", reg3(rx)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        0b00110 => decode_extended_shift(hw1, hw2, rx, ry, addr, chunk),
        0b01000 => {
            // Extended RRI-A: imm15 packing differs from generic ext
            if (hw2 >> 4) & 1 == 1 {
                return None;
            }
            let imm15 = ((hw1 & 0xF) << 11) | (((hw1 >> 4) & 0x7F) << 4) | (hw2 & 0xF);
            let imm = sext(imm15, 15);
            Some(make(
                addr,
                chunk,
                "addiu",
                format!("{}, {}, {imm}", reg3(ry), reg3(rx)),
                normal,
                None,
            ))
        }
        0b01001 => Some(make(
            addr,
            chunk,
            "addiu",
            format!("{}, {simm}", reg3(rx)),
            normal,
            None,
        )),
        0b01010 => Some(make(
            addr,
            chunk,
            "slti",
            format!("{}, {simm}", reg3(rx)),
            normal,
            None,
        )),
        0b01011 => Some(make(
            addr,
            chunk,
            "sltiu",
            format!("{}, {imm16}", reg3(rx)),
            normal,
            None,
        )),
        0b01100 => decode_i8_ext(hw1, hw2, addr, chunk),
        0b01101 => {
            // Extended LI sub-opcode at hw2 bits 7-5 (ri_z): 0=LI,
            // 1=LUI, 2=ORI, 3=ANDI, 4=XORI (2..=4 are MIPS16e2).
            // Sources: binutils mips16-opc.c 0xf0006800/6820/6840
            // (ori)/6860 (andi)/6880 (xori), mask f800f8e0; Ghidra
            // mips16.sinc ri_z for ori/andi/xori. Immediate is the
            // zero-extended imm16; the logicals read and write rx.
            let name = match (hw2 >> 5) & 7 {
                0 => "li",
                1 => "lui",
                2 => "ori",
                3 => "andi",
                4 => "xori",
                _ => return None,
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, 0x{imm16:X}", reg3(rx)),
                normal,
                None,
            ))
        }
        0b01110 => Some(make(
            addr,
            chunk,
            "cmpi",
            format!("{}, {imm16}", reg3(rx)),
            normal,
            None,
        )),
        0b10010 | 0b11010 => decode_extended_sp_gp(hw1, hw2, op == 0b10010, rx, simm, addr, chunk),
        0b10110 => Some(make(
            addr,
            chunk,
            "lw",
            format!("{}, {simm}(pc)", reg3(rx)),
            normal,
            None,
        )),
        0b10000 | 0b10001 | 0b10011 | 0b10100 | 0b10101 | 0b11000 | 0b11001 | 0b11011 => {
            let name = match op {
                0b10000 => "lb",
                0b10001 => "lh",
                0b10011 => "lw",
                0b10100 => "lbu",
                0b10101 => "lhu",
                0b11000 => "sb",
                0b11001 => "sh",
                _ => "sw",
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("{}, {simm}({})", reg3(ry), reg3(rx)),
                normal,
                None,
            ))
        }
        _ => None, // RR/RRR/MOVE forms have no extended encoding
    }
}

fn decode_i8_ext(hw1: u32, hw2: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let simm = sext(ext_imm16(hw1, hw2), 16);
    match (hw2 >> 8) & 7 {
        0 | 1 => {
            let target = branch_target(addr, 4, simm);
            let name = if (hw2 >> 8) & 7 == 0 {
                "bteqz"
            } else {
                "btnez"
            };
            Some(make(
                addr,
                chunk,
                name,
                format!("0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        2 => Some(make(
            addr,
            chunk,
            "sw",
            format!("ra, {simm}(sp)"),
            normal,
            None,
        )),
        3 => Some(make(
            addr,
            chunk,
            "addiu",
            format!("sp, {simm}"),
            normal,
            None,
        )),
        4 => {
            // EXT-I8_SVRS packing: xsregs at prefix bits 10-8 (count
            // into $s2..$s8 = 18,19,20,21,22,23,30), framesize7-4 at
            // bits 7-4, aregs at bits 3-0; low halfword as un-extended
            let aregs = hw1 & 0xF;
            if aregs == 0xF {
                return None;
            }
            let (nargs, nastatic) = match aregs {
                14 => (4, 0),
                0 | 4 | 8 | 12 => (aregs >> 2, 0),
                1 | 5 | 9 | 13 => (aregs >> 2, 1),
                2 | 6 | 10 => (aregs >> 2, 2),
                3 | 7 => (aregs >> 2, 3),
                11 => (0, 4),
                _ => return None,
            };
            let name = if (hw2 >> 7) & 1 == 1 {
                "save"
            } else {
                "restore"
            };
            let mut list: Vec<String> = Vec::new();
            if (hw2 >> 6) & 1 == 1 {
                list.push("ra".to_string());
            }
            const XSREGS: [&str; 7] = ["s2", "s3", "s4", "s5", "s6", "s7", "s8"];
            for i in 0..(((hw1 >> 8) & 7) as usize) {
                list.push(XSREGS[i].to_string());
            }
            if (hw2 >> 5) & 1 == 1 {
                list.push("s0".to_string());
            }
            if (hw2 >> 4) & 1 == 1 {
                list.push("s1".to_string());
            }
            for i in 0..nargs {
                list.push(format!("a{}", i));
            }
            for i in 0..nastatic {
                list.push(format!("a{}", 3 - i));
            }
            let refs: Vec<&str> = list.iter().map(String::as_str).collect();
            let frame8 = (((hw1 >> 4) & 0xF) << 4) | (hw2 & 0xF);
            Some(make(
                addr,
                chunk,
                name,
                save_operands((frame8 as i64) * 8, &refs),
                normal,
                None,
            ))
        }
        7 => decode_extended_movr32(hw1, hw2, addr, chunk),
        _ => None, // MOV32R/MOVR32 base forms have no extended encoding
    }
}

/// EXTEND I8/MOVR32 major (`01100`, rx field 111): the MIPS16e2
/// coprocessor-0 and MT forms (binutils `mips16-opc.c`
/// ASE_MIPS16E2/_MT entries; templates are the full 32-bit word
/// `hw1<<16|hw2` with ry at hw2 bits 7-5). The operand-free
/// `DI`/`EI`/`DMT`/`EMT`/`DVPE`/`EVPE` encodings are exact words,
/// their register forms mask off ry, and `MFC0`/`MTC0` have prefix
/// bits 10-8 and 4-1 zero, bit 0 selecting the direction, `sel` at
/// prefix bits 7-5 and the CP0 register number at hw2 bits 4-0.
fn decode_extended_movr32(hw1: u32, hw2: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let normal = InstrKind::Normal;
    let word = (hw1 << 16) | hw2;
    let ry = (hw2 >> 5) & 7;
    let exact = match word {
        0xF006_670C => Some("di"),
        0xF007_670C => Some("ei"),
        0xF026_6701 => Some("dmt"),
        0xF027_6701 => Some("emt"),
        0xF026_6700 => Some("dvpe"),
        0xF027_6700 => Some("evpe"),
        _ => None,
    };
    if let Some(name) = exact {
        return Some(make(addr, chunk, name, String::new(), normal, None));
    }
    let with_reg = match word & 0xFFFF_FF1F {
        0xF002_670C => Some("di"),
        0xF003_670C => Some("ei"),
        0xF022_6701 => Some("dmt"),
        0xF023_6701 => Some("emt"),
        0xF022_6700 => Some("dvpe"),
        0xF023_6700 => Some("evpe"),
        _ => None,
    };
    if let Some(name) = with_reg {
        return Some(make(addr, chunk, name, reg3(ry).to_string(), normal, None));
    }
    if (hw1 >> 8) & 7 == 0 && hw1 & 0x1E == 0 {
        let name = if hw1 & 1 == 1 { "mtc0" } else { "mfc0" };
        let sel = (hw1 >> 5) & 7;
        let operands = if sel == 0 {
            format!("{}, {}", reg3(ry), hw2 & 31)
        } else {
            format!("{}, {}, {sel}", reg3(ry), hw2 & 31)
        };
        return Some(make(addr, chunk, name, operands, normal, None));
    }
    None
}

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
        let op = hw1 >> 11;
        if op == 0b00011 || op == 0b11110 {
            // JAL(X) or EXTEND: always a 4-byte unit when available
            if off + 4 <= bytes.len() {
                let hw2 = read16(off + 2);
                let chunk = &bytes[off..off + 4];
                match decode32(hw1, hw2, addr, chunk) {
                    Some(ins) => out.push(ins),
                    None => out.push(inst(addr, chunk)),
                }
                off += 4;
            } else {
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

/// Triage hint only: does this raw blob look more like microMIPS than
/// like MIPS16e or classic MIPS32? This is *not* a length decoder.
///
/// microMIPS length is decided by the 6-bit major opcode at bits
/// 15-10 of the first halfword: 32-bit forms are the POOL32 and
/// compact-branch majors (000000-000111) and the classic 32-bit
/// majors (100000-111111); 16-bit forms sit at 001000-011111
/// (POOL16*, load/store16, MOVE16, LI16, ...), with 001100-001111
/// reserved. Neither group is distinctive on its own -- a MIPS16e
/// `jr` halfword (111010) lands in the microMIPS32 range and zero
/// padding looks like POOL32A -- so this scores a whole blob
/// (little-endian halfwords; a big-endian stream will usually score
/// low, which is a known limitation of the signature) and requires
/// a mix: at least one 32-bit-major halfword, at least two 16-bit
/// forms, and at least half the halfwords classified at all. Dense
/// microMIPS code with almost no 16-bit forms fails that test, as
/// does plain MIPS16e (`jr` streams score weak=0). For anything
/// that matters, use ELF flags/attributes instead.
pub fn looks_like_micromips(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let mut strong = 0usize;
    let mut weak = 0usize;
    let mut reserved = 0usize;
    let mut n = 0usize;
    for pair in bytes.chunks_exact(2) {
        let hw = u32::from(u16::from_le_bytes([pair[0], pair[1]]));
        let top = hw >> 10;
        n += 1;
        match top {
            12..=15 => reserved += 1,
            8..=31 => weak += 1,
            _ => strong += 1, // 0..=7 pool32/compact, 32..=63 classic 32-bit majors
        }
    }
    n >= 4 && strong >= 1 && weak >= 2 && reserved * 4 < n && (strong + weak) * 2 >= n
}
