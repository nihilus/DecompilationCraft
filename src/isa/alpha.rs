//! DEC Alpha (AXP) subset decoder: 32-bit instructions, both byte orders.
//!
//! Sources, checked against the primary opcode table before writing:
//! binutils-gdb `opcodes/alpha-opc.c` (BFD opcode/operand macros
//! `OP`/`MEM`/`BRA`/`MBR`/`OPR`/`FP`, itself compiled from the
//! *Alpha Architecture Handbook* EC-QD2KB-TE v2/v3) and
//! `opcodes/alpha-dis.c` for the OSF register-name table. Spot vectors:
//! gas testsuite `elf-reloc-5.d` (`nop` = bytes `1f 04 ff 47`,
//! `ldah gp,0(t12)` = `00 00 bb 27`), GDB `alpha-tdep.c`
//! (`0x6bfa8001` = `ret $31,($26),1`, `0x2ffe0000` = `unop`).
//!
//! Corrections to the guessed encodings in the task: BSR is primary
//! opcode 0x34, not 0x31 (0x31 is FBEQ); BEQ=0x39 and BNE=0x3D are
//! right. JMP/JSR/RET/JSR_COROUTINE are not primary opcodes: they are
//! the 0x1A jump group, sub-opcode in bits 15-14 (0/1/2/3), with Ra in
//! bits 25-21, Rb in bits 20-16 and a 14-bit hint in bits 13-0. Alpha
//! has no DIVL/DIVQ: the INTM group (0x13) is MULL/MULQ (and UMULH)
//! only, integer division is emulated in software, so no div encoding
//! is invented here. CMLE (INTA func 0x6D) is included alongside the
//! requested comparisons.
//!
//! Register numbering is the Alpha hardware numbering, *not* MIPS:
//! R31=$zero, R30=$sp, R29=$gp, R28=$at, R26=$ra (R27=$t12/$pv),
//! R15=$fp, R16-$21=$a0-$a5, R9-$14=$s0-$s5, R1-$8=$t0-$t7, R0=$v0
//! (`osf_regnames` in alpha-dis.c). Hence `lda $sp,-16($sp)` encodes
//! Ra=Rb=30. Operands print R31 as `$zero` and R26 in `($ra)`, where
//! numeric listings print $31/$26. Pseudo-forms (mov/clr for BIS,
//! bare `br`/`jmp` with $zero Ra, `lda $ra,disp` with $zero base) are
//! printed in their underlying form; only `nop`, `unop` and the
//! jump-group sub-opcode names (`ret` for sub-op 2) are folded.
//! Anything outside the subset becomes a `.inst` word.

use crate::model::{InstrKind, Instruction, fmt_imm};

// OSF/1 (Tru64) integer register names, by hardware register number.
const REGS: [&str; 32] = [
    "$v0", "$t0", "$t1", "$t2", "$t3", "$t4", "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3",
    "$s4", "$s5", "$fp", "$a0", "$a1", "$a2", "$a3", "$a4", "$a5", "$t8", "$t9", "$t10", "$t11",
    "$ra", "$t12", "$at", "$gp", "$sp", "$zero",
];

fn r(n: u32) -> &'static str {
    REGS[(n & 31) as usize]
}

fn fr(n: u32) -> String {
    format!("$f{}", n & 31)
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 26;
    let ra = (word >> 21) & 31;
    let rb = (word >> 16) & 31;
    let rc = word & 31;
    let disp16 = (word & 0xffff) as u16 as i16 as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match op {
        // CALL_PAL: 26-bit PALcode function number in bits 25-0.
        // (Specific PAL routines such as halt/bpt keep this spelling.)
        0x00 => {
            let palfn = word & 0x03ff_ffff;
            mk("call_pal", fmt_imm(palfn as i64), InstrKind::Call, None)
        }
        // Memory format, integer: LDA/LDAH/LDBU/LDQ_U/LDWU/STW/STB/STQ_U
        // and LDL/LDQ/LDL_L/LDQ_L/STL/STQ/STL_C/STQ_C. Ra, disp16($rb).
        0x08..=0x0f | 0x28..=0x2f => {
            // UNOP (universal nop padding form): LDQ_U $zero,0($sp).
            if op == 0x0b && ra == 31 && rb == 30 {
                return mk("unop", String::new(), InstrKind::Nop, None);
            }
            let name = match op {
                0x08 => "lda",
                0x09 => "ldah",
                0x0a => "ldbu",
                0x0b => "ldq_u",
                0x0c => "ldwu",
                0x0d => "stw",
                0x0e => "stb",
                0x0f => "stq_u",
                0x28 => "ldl",
                0x29 => "ldq",
                0x2a => "ldl_l",
                0x2b => "ldq_l",
                0x2c => "stl",
                0x2d => "stq",
                0x2e => "stl_c",
                _ => "stq_c",
            };
            mk(
                name,
                format!("{}, {}({})", r(ra), fmt_imm(disp16), r(rb)),
                InstrKind::Normal,
                None,
            )
        }
        // Memory format, floating point: LDF/LDG/LDS/LDT/STF/STG/STS/STT.
        0x20..=0x27 => {
            let name = match op {
                0x20 => "ldf",
                0x21 => "ldg",
                0x22 => "lds",
                0x23 => "ldt",
                0x24 => "stf",
                0x25 => "stg",
                0x26 => "sts",
                _ => "stt",
            };
            mk(
                name,
                format!("{}, {}({})", fr(ra), fmt_imm(disp16), r(rb)),
                InstrKind::Normal,
                None,
            )
        }
        // Operate format: INTA (0x10), INTL (0x11), INTS (0x12),
        // INTM (0x13). Func is bits 11-5; bit 12 (`s`) selects the
        // 8-bit unsigned literal in bits 20-13 over Rb in bits 20-16.
        0x10..=0x13 => {
            let s = (word >> 12) & 1 == 1;
            let func = (word >> 5) & 0x7f;
            // NOP: BIS $zero,$zero,$zero (stylized form, handbook A.4).
            if op == 0x11 && func == 0x20 && !s && ra == 31 && rb == 31 && rc == 31 {
                return mk("nop", String::new(), InstrKind::Nop, None);
            }
            let name = match (op, func) {
                (0x10, 0x00) => "addl",
                (0x10, 0x09) => "subl",
                (0x10, 0x1d) => "cmpult",
                (0x10, 0x20) => "addq",
                (0x10, 0x29) => "subq",
                (0x10, 0x2d) => "cmpeq",
                (0x10, 0x3d) => "cmpule",
                (0x10, 0x40) => "addl/v",
                (0x10, 0x49) => "subl/v",
                (0x10, 0x4d) => "cmplt",
                (0x10, 0x60) => "addq/v",
                (0x10, 0x69) => "subq/v",
                (0x10, 0x6d) => "cmple",
                (0x11, 0x00) => "and",
                (0x11, 0x08) => "bic",
                (0x11, 0x20) => "bis",
                (0x11, 0x40) => "xor",
                (0x11, 0x48) => "eqv",
                (0x12, 0x34) => "srl",
                (0x12, 0x39) => "sll",
                (0x12, 0x3c) => "sra",
                (0x13, 0x00) => "mull",
                (0x13, 0x20) => "mulq",
                (0x13, 0x30) => "umulh",
                (0x13, 0x40) => "mull/v",
                (0x13, 0x60) => "mulq/v",
                _ => return None,
            };
            let second = if s {
                fmt_imm(((word >> 13) & 0xff) as i64)
            } else {
                r(rb).to_string()
            };
            mk(
                name,
                format!("{}, {}, {}", r(ra), second, r(rc)),
                InstrKind::Normal,
                None,
            )
        }
        // Floating-point conversions only (rest of the FP groups is
        // .inst): FP func is bits 15-5, Fa/Fb/Fc as Ra/Rb/Rc fields.
        // The ITOF* forms take an integer source; CVTLQ/CVTQL and
        // FTOIS/FTOIT require the unused register field to be $zero
        // in the binutils table entries, checked here.
        0x14 | 0x17 | 0x1c => {
            let func = (word >> 5) & 0x7ff;
            match (op, func) {
                (0x14, 0x004) if rb == 31 => mk(
                    "itofs",
                    format!("{}, {}", r(ra), fr(rc)),
                    InstrKind::Normal,
                    None,
                ),
                (0x14, 0x014) if rb == 31 => mk(
                    "itoff",
                    format!("{}, {}", r(ra), fr(rc)),
                    InstrKind::Normal,
                    None,
                ),
                (0x14, 0x024) if rb == 31 => mk(
                    "itoft",
                    format!("{}, {}", r(ra), fr(rc)),
                    InstrKind::Normal,
                    None,
                ),
                (0x17, 0x010) if ra == 31 => mk(
                    "cvtlq",
                    format!("{}, {}", fr(rb), fr(rc)),
                    InstrKind::Normal,
                    None,
                ),
                (0x17, 0x030) if ra == 31 => mk(
                    "cvtql",
                    format!("{}, {}", fr(rb), fr(rc)),
                    InstrKind::Normal,
                    None,
                ),
                (0x1c, 0x070) if rb == 31 => mk(
                    "ftoit",
                    format!("{}, {}", fr(ra), r(rc)),
                    InstrKind::Normal,
                    None,
                ),
                (0x1c, 0x078) if rb == 31 => mk(
                    "ftois",
                    format!("{}, {}", fr(ra), r(rc)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        // ECOP/MISC group (0x18), minimal: function code in bits 15-0.
        0x18 => {
            let f16 = word & 0xffff;
            match f16 {
                0x0000 => mk("trapb", String::new(), InstrKind::Normal, None),
                0x0400 => mk("excb", String::new(), InstrKind::Normal, None),
                0x4000 => mk("mb", String::new(), InstrKind::Normal, None),
                0x4400 => mk("wmb", String::new(), InstrKind::Normal, None),
                0x8000 if ra == 31 => mk("fetch", format!("({})", r(rb)), InstrKind::Normal, None),
                0xa000 if ra == 31 => {
                    mk("fetch_m", format!("({})", r(rb)), InstrKind::Normal, None)
                }
                0xc000 if rb == 31 => mk("rpcc", r(ra).to_string(), InstrKind::Normal, None),
                0xc000 => mk(
                    "rpcc",
                    format!("{}, {}", r(ra), r(rb)),
                    InstrKind::Normal,
                    None,
                ),
                0xe000 => mk("rc", r(ra).to_string(), InstrKind::Normal, None),
                0xe800 if ra == 31 => mk("ecb", format!("({})", r(rb)), InstrKind::Normal, None),
                0xf000 => mk("rs", r(ra).to_string(), InstrKind::Normal, None),
                0xf800 if ra == 31 => mk("wh64", format!("({})", r(rb)), InstrKind::Normal, None),
                0xfc00 if ra == 31 => mk("wh64en", format!("({})", r(rb)), InstrKind::Normal, None),
                _ => None,
            }
        }
        // Jump group (0x1A): sub-opcode bits 15-14. JMP/JSR hint is a
        // signed 14-bit displacement scaled by 4; RET/JSR_COROUTINE
        // hint is the raw unsigned 14-bit field. Canonical RET is
        // Ra=$zero, Rb=$ra, hint=1 (`ret $31,($26),1` in GDB).
        0x1a => {
            let sub = (word >> 14) & 3;
            let hint14 = word & 0x3fff;
            let mut operands = format!("{}, ({})", r(ra), r(rb));
            if sub <= 1 {
                let hint = ((((hint14 << 18) as i32) >> 18) as i64) * 4;
                if hint != 0 {
                    operands.push_str(&format!(", {}", fmt_imm(hint)));
                }
            } else if hint14 != 0 {
                operands.push_str(&format!(", {}", fmt_imm(hint14 as i64)));
            }
            match sub {
                0 => mk("jmp", operands, InstrKind::Jump, None),
                1 => mk("jsr", operands, InstrKind::Call, None),
                2 => mk("ret", operands, InstrKind::Ret, None),
                _ => mk("jsr_coroutine", operands, InstrKind::Call, None),
            }
        }
        // Branch format: signed 21-bit displacement in bits 20-0,
        // scaled by 4, PC-relative. FP forms test an $f register.
        0x30..=0x3f => {
            let (name, kind, is_fp) = match op {
                0x30 => ("br", InstrKind::Jump, false),
                0x31 => ("fbeq", InstrKind::CondJump, true),
                0x32 => ("fblt", InstrKind::CondJump, true),
                0x33 => ("fble", InstrKind::CondJump, true),
                0x34 => ("bsr", InstrKind::Call, false),
                0x35 => ("fbne", InstrKind::CondJump, true),
                0x36 => ("fbge", InstrKind::CondJump, true),
                0x37 => ("fbgt", InstrKind::CondJump, true),
                0x38 => ("blbc", InstrKind::CondJump, false),
                0x39 => ("beq", InstrKind::CondJump, false),
                0x3a => ("blt", InstrKind::CondJump, false),
                0x3b => ("ble", InstrKind::CondJump, false),
                0x3c => ("blbs", InstrKind::CondJump, false),
                0x3d => ("bne", InstrKind::CondJump, false),
                0x3e => ("bge", InstrKind::CondJump, false),
                _ => ("bgt", InstrKind::CondJump, false),
            };
            let disp21 = (((word & 0x1f_ffff) << 11) as i32 >> 11) as i64;
            let target = addr.wrapping_add((disp21 * 4) as u64);
            let reg = if is_fp { fr(ra) } else { r(ra).to_string() };
            mk(name, format!("{}, 0x{target:X}", reg), kind, Some(target))
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if little_endian {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base.wrapping_add(off as u64);
        match decode_word(word, addr) {
            Some(mut ins) => {
                ins.bytes = chunk.to_vec();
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
