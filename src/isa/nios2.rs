//! Altera/Intel Nios II (Revision 1) subset decoder: 32-bit fixed
//! width, little-endian by default (the flag also accepts big-endian
//! words, as binutils does). R-type (OP=0x3A, OPX sub-opcode),
//! I-type (OP in bits 5-0, A bits 31-27, B bits 26-22, IMM16 bits
//! 21-6) and J-type (call/jmpi, IMM26 bits 31-6). Anything else
//! becomes a `.inst` word so the listing stays 4-byte aligned.
//!
//! Sources: GNU binutils 2.43 (the last release carrying Nios II)
//! `include/opcode/nios2r1.h` (R1_OP_*/R1_OPX_* values and field
//! shifts), `opcodes/nios2-opc.c` (operand order and register
//! names) and `opcodes/nios2-dis.c` (the `mov`/`movi`/`movhi`/
//! `movui` pseudo forms objdump prints, and branch/call target
//! arithmetic), plus the Intel Nios II Processor Reference Guide
//! (field layouts; branch IMM16 is a signed byte offset from PC+4,
//! not shifted). Nios II R2/CDX encodings (16-bit instructions and a
//! different 32-bit layout) are out of scope and fall to `.inst`.
//! There is no `subi` opcode: the assembler pseudo `subi` is
//! `addi` with a negated immediate and disassembles as `addi`, and
//! the `cmpgt`/`bgt` pseudos are likewise the real `cmplt`/`blt`
//! encodings with swapped operands, so only real opcodes decode.

use crate::model::{InstrKind, Instruction, fmt_imm};

// Register names in binutils' nios2_builtin_regs order.
const REGS: [&str; 32] = [
    "zero", "at", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "et", "bt", "gp", "sp",
    "fp", "ea", "sstatus", "ra",
];

// Control register names in binutils' order (rdctl/wrctl operand).
const CTLS: [&str; 32] = [
    "status",
    "estatus",
    "bstatus",
    "ienable",
    "ipending",
    "cpuid",
    "ctl6",
    "exception",
    "pteaddr",
    "tlbacc",
    "tlbmisc",
    "eccinj",
    "badaddr",
    "config",
    "mpubase",
    "mpuacc",
    "ctl16",
    "ctl17",
    "ctl18",
    "ctl19",
    "ctl20",
    "ctl21",
    "ctl22",
    "ctl23",
    "ctl24",
    "ctl25",
    "ctl26",
    "ctl27",
    "ctl28",
    "ctl29",
    "ctl30",
    "ctl31",
];

fn r(n: u32) -> &'static str {
    REGS[(n & 31) as usize]
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word & 0x3f;
    let a = (word >> 27) & 31;
    let b = (word >> 22) & 31;
    let c = (word >> 17) & 31;
    let opx = (word >> 11) & 0x3f;
    let imm5 = (word >> 6) & 31;
    let imm = ((word >> 6) & 0xffff) as i16 as i64;
    let uimm = ((word >> 6) & 0xffff) as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };

    match op {
        0 | 1 => {
            // J-type call/jmpi: target keeps the top nibble of PC.
            let target = (addr & 0xf000_0000) | ((((word >> 6) & 0x3ff_ffff) as u64) << 2);
            if op == 0 {
                mk(
                    "call",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                )
            } else {
                mk(
                    "jmpi",
                    format!("0x{target:X}"),
                    InstrKind::Jump,
                    Some(target),
                )
            }
        }
        6 => {
            // br: A and B fields are fixed zero; byte offset from PC+4.
            if a != 0 || b != 0 {
                return None;
            }
            let target = (addr as i64 + 4 + imm) as u64;
            mk("br", format!("0x{target:X}"), InstrKind::Jump, Some(target))
        }
        58 => decode_rtype(word, addr, a, b, c, opx, imm5),
        4 => {
            // addi; A==0 prints as the movi pseudo.
            if a == 0 {
                mk(
                    "movi",
                    format!("{}, {}", r(b), fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "addi",
                    format!("{}, {}, {}", r(b), r(a), fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        8 | 16 | 24 | 32 | 36 => {
            // cmpgei, cmplti, cmpnei, cmpeqi, muli (signed imm).
            let name = match op {
                8 => "cmpgei",
                16 => "cmplti",
                24 => "cmpnei",
                32 => "cmpeqi",
                _ => "muli",
            };
            mk(
                name,
                format!("{}, {}, {}", r(b), r(a), fmt_imm(imm)),
                InstrKind::Normal,
                None,
            )
        }
        12 | 28 | 40 | 48 | 60 => {
            // andi, xori, cmpgeui, cmpltui, xorhi (unsigned imm);
            // ori/movui and orhi/movhi pseudo forms are separate below.
            let name = match op {
                12 => "andi",
                28 => "xori",
                40 => "cmpgeui",
                48 => "cmpltui",
                _ => "xorhi",
            };
            mk(
                name,
                format!("{}, {}, {}", r(b), r(a), fmt_imm(uimm)),
                InstrKind::Normal,
                None,
            )
        }
        20 => {
            // ori; A==0 prints as movui.
            if a == 0 {
                mk(
                    "movui",
                    format!("{}, {}", r(b), fmt_imm(uimm)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "ori",
                    format!("{}, {}, {}", r(b), r(a), fmt_imm(uimm)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        44 => mk(
            "andhi",
            format!("{}, {}, {}", r(b), r(a), fmt_imm(uimm)),
            InstrKind::Normal,
            None,
        ),
        52 => {
            // orhi; A==0 prints as the movhi pseudo.
            if a == 0 {
                mk(
                    "movhi",
                    format!("{}, {}", r(b), fmt_imm(uimm)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "orhi",
                    format!("{}, {}, {}", r(b), r(a), fmt_imm(uimm)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        14 | 22 | 30 | 38 | 46 | 54 => {
            // Conditional branches: target = PC+4 + sx16 (byte offset).
            let name = match op {
                14 => "bge",
                22 => "blt",
                30 => "bne",
                38 => "beq",
                46 => "bgeu",
                _ => "bltu",
            };
            let target = (addr as i64 + 4 + imm) as u64;
            mk(
                name,
                format!("{}, {}, 0x{target:X}", r(a), r(b)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        3 | 7 | 11 | 15 | 23 | 35 | 39 | 43 | 47 | 55 => {
            // Loads (and *io forms): dest B, offset(A).
            let name = match op {
                3 => "ldbu",
                7 => "ldb",
                11 => "ldhu",
                15 => "ldh",
                23 => "ldw",
                35 => "ldbuio",
                39 => "ldbio",
                43 => "ldhuio",
                47 => "ldhio",
                _ => "ldwio",
            };
            mk(
                name,
                format!("{}, {}({})", r(b), fmt_imm(imm), r(a)),
                InstrKind::Normal,
                None,
            )
        }
        5 | 13 | 21 | 37 | 45 | 53 => {
            // Stores (and *io forms): data reg B, offset(A).
            let name = match op {
                5 => "stb",
                13 => "sth",
                21 => "stw",
                37 => "stbio",
                45 => "sthio",
                _ => "stwio",
            };
            mk(
                name,
                format!("{}, {}({})", r(b), fmt_imm(imm), r(a)),
                InstrKind::Normal,
                None,
            )
        }
        19 | 27 | 51 | 59 => {
            // Cache ops: B field fixed zero.
            if b != 0 {
                return None;
            }
            let name = match op {
                19 => "initda",
                27 => "flushda",
                51 => "initd",
                _ => "flushd",
            };
            mk(
                name,
                format!("{}({})", fmt_imm(imm), r(a)),
                InstrKind::Normal,
                None,
            )
        }
        56 => mk(
            // rdprs rB, rA, imm16
            "rdprs",
            format!("{}, {}, {}", r(b), r(a), fmt_imm(imm)),
            InstrKind::Normal,
            None,
        ),
        _ => None,
    }
}

fn decode_rtype(
    word: u32,
    addr: u64,
    a: u32,
    b: u32,
    c: u32,
    opx: u32,
    imm5: u32,
) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // R-type operand fields: dest is C (bits 21-17), sources are
    // A (bits 31-27) and B (bits 26-22) -- see nios2-dis.c 'd'/'s'/'t'.
    match opx {
        1 if a == 29 && b == 30 && c == 0 && imm5 == 0 => {
            mk("eret", String::new(), InstrKind::Ret, None)
        }
        9 if a == 30 && b == 0 && c == 0 && imm5 == 0 => {
            mk("bret", String::new(), InstrKind::Ret, None)
        }
        5 if a == 31 && b == 0 && c == 0 && imm5 == 0 => {
            mk("ret", String::new(), InstrKind::Ret, None)
        }
        4 if a == 0 && b == 0 && c == 0 && imm5 == 0 => {
            mk("flushp", String::new(), InstrKind::Normal, None)
        }
        54 if a == 0 && b == 0 && c == 0 && imm5 == 0 => {
            mk("sync", String::new(), InstrKind::Normal, None)
        }
        52 if a == 0 && b == 0 && c == 30 => {
            mk("break", format!("{imm5}"), InstrKind::Normal, None)
        }
        45 if a == 0 && b == 0 && c == 29 => mk("trap", format!("{imm5}"), InstrKind::Normal, None),
        49 if imm5 == 0 => {
            // add; all-zero is nop and B==r0 prints as mov (binutils).
            if a == 0 && b == 0 && c == 0 {
                mk("nop", String::new(), InstrKind::Nop, None)
            } else if b == 0 {
                mk(
                    "mov",
                    format!("{}, {}", r(c), r(a)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "add",
                    format!("{}, {}, {}", r(c), r(a), r(b)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        2 | 18 | 26 | 58 if b == 0 => {
            // Shift-immediate: roli, slli, srli, srai.
            let name = match opx {
                2 => "roli",
                18 => "slli",
                26 => "srli",
                _ => "srai",
            };
            mk(
                name,
                format!("{}, {}, {imm5}", r(c), r(a)),
                InstrKind::Normal,
                None,
            )
        }
        12 | 13 | 29 | 41 if b == 0 && c == 0 && imm5 == 0 => {
            // flushi, jmp, callr, initi: single register in A.
            let (name, kind) = match opx {
                12 => ("flushi", InstrKind::Normal),
                13 => ("jmp", InstrKind::Jump),
                29 => ("callr", InstrKind::Call),
                _ => ("initi", InstrKind::Normal),
            };
            mk(name, r(a).to_string(), kind, None)
        }
        28 if a == 0 && b == 0 && imm5 == 0 => {
            mk("nextpc", r(c).to_string(), InstrKind::Normal, None)
        }
        38 if a == 0 && b == 0 => mk(
            "rdctl",
            format!("{}, {}", r(c), CTLS[imm5 as usize]),
            InstrKind::Normal,
            None,
        ),
        46 if b == 0 && c == 0 => mk(
            "wrctl",
            format!("{}, {}", CTLS[imm5 as usize], r(a)),
            InstrKind::Normal,
            None,
        ),
        20 if b == 0 && imm5 == 0 => mk(
            "wrprs",
            format!("{}, {}", r(c), r(a)),
            InstrKind::Normal,
            None,
        ),
        6 | 7 | 8 | 11 | 14 | 16 | 19 | 22 | 23 | 24 | 27 | 30 | 31 | 32 | 36 | 37 | 39 | 40
        | 48 | 57 | 59
            if imm5 == 0 =>
        {
            // Three-register forms: dest C, sources A and B.
            let name = match opx {
                6 => "nor",
                7 => "mulxuu",
                8 => "cmpge",
                11 => "ror",
                14 => "and",
                16 => "cmplt",
                19 => "sll",
                22 => "or",
                23 => "mulxsu",
                24 => "cmpne",
                27 => "srl",
                30 => "xor",
                31 => "mulxss",
                32 => "cmpeq",
                36 => "divu",
                37 => "div",
                39 => "mul",
                40 => "cmpgeu",
                48 => "cmpltu",
                57 => "sub",
                _ => "sra",
            };
            mk(
                name,
                format!("{}, {}, {}", r(c), r(a), r(b)),
                InstrKind::Normal,
                None,
            )
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if le {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base + off as u64;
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
