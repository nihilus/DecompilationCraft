//! Subset DLX decoder (the Hennessy-Patterson textbook ISA as implemented
//! by binutils `include/opcode/dlx.h` + `opcodes/dlx-dis.c`).
//!
//! Fixed 32-bit instructions. The binutils disassembler reads the word
//! big-endian (`bfd_getb32`); `sweep` follows `le` when the caller says
//! the stream is little-endian instead. Fields (dlx-dis.c):
//! opcode bits31-26, rs1 bits25-21, rs2 bits20-16, rd bits15-11,
//! func bits10-0 (R-type, opcode 0), imm16 bits15-0, imm26 bits25-0.
//!
//! Branch/jump immediates are *not* shifted: dlx-dis.c sign-extends
//! imm16/imm26 and adds `pc+4` (e.g. `beqz` bytes `10 80 00 38` at 0
//! targets `0x3c`). Registers print as `r0`..`r31`.
//!
//! Coverage: every mnemonic in the binutils table -- R-type ALU/shift/
//! compare (incl. `mult`/`div` functs 5-8 and the RTL `mvts`/`mvfs`/
//! `bswap`/`lut`), all I-type ALU and set-on-condition forms, `lhi`,
//! loads/stores (incl. the `ldstbu`/`ldsthu`/`ldstw` atomic forms),
//! `beqz`/`bnez`, `j`/`jal`, `break`/`trap`/`rfe`, `jr`/`jalr`.
//! The assembler-only macros (`mov`, `movu`, `lui`, `sethi`, `beq`,
//! `bne`, `call`, `retr`) share encodings with the canonical forms
//! above and are not printed. Unknown opcodes/functs become `.inst`.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as i64
}

pub fn decode_word(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let op = word >> 26;
    let rs1 = (word >> 21) & 31;
    let rs2 = (word >> 16) & 31;
    let rd = (word >> 11) & 31;
    let imm16 = word & 0xFFFF;
    let simm16 = sext(imm16, 16);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match op {
        0 => {
            let funct = word & 0x7FF;
            // dlx.h overlaps MULTU/DIV functs with SRL/SRA mnemonics in
            // the table, but dlx-dis.c's decoder table resolves them
            // as multu/div... see below: funct 6 is both MULTUF and
            // SRLF. dlx-dis.c searches its list in order and prints
            // the first match (multu at index 7 before srl).
            let name = match funct {
                0x00 => "nop",
                0x04 => "sll",
                0x05 => "mult",
                0x06 => "multu",
                0x07 => "div",
                0x08 => "divu",
                0x10 => "sequ",
                0x11 => "sneu",
                0x12 => "sltu",
                0x13 => "sgtu",
                0x14 => "sleu",
                0x15 => "sgeu",
                0x20 => "add",
                0x21 => "addu",
                0x22 => "sub",
                0x23 => "subu",
                0x24 => "and",
                0x25 => "or",
                0x26 => "xor",
                0x28 => "seq",
                0x29 => "sne",
                0x2a => "slt",
                0x2b => "sgt",
                0x2c => "sle",
                0x2d => "sge",
                0x30 => "mvts",
                0x31 => "mvfs",
                0x32 => "bswap",
                0x33 => "lut",
                _ => return None,
            };
            if name == "nop" {
                return mk("nop", String::new(), InstrKind::Nop, None);
            }
            if name == "mvts" || name == "mvfs" {
                return mk(
                    name,
                    format!("{}, {}", r(rd), r(rs1)),
                    InstrKind::Normal,
                    None,
                );
            }
            mk(
                name,
                format!("{}, {}, {}", r(rd), r(rs1), r(rs2)),
                InstrKind::Normal,
                None,
            )
        }
        2 | 3 => {
            let target = (addr as i64 + 4 + sext(word & 0x03FF_FFFF, 26)) as u64;
            if op == 3 {
                mk(
                    "jal",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                )
            } else {
                mk("j", format!("0x{target:X}"), InstrKind::Jump, Some(target))
            }
        }
        4 | 5 => {
            let target = (addr as i64 + 4 + simm16) as u64;
            mk(
                if op == 4 { "beqz" } else { "bnez" },
                format!("{}, 0x{target:X}", r(rs1)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        8..=14 | 24..=29 | 48..=53 => {
            // I-type ALU: rd is the bits20-16 field (rs2 in dlx terms),
            // source is bits25-21 (rs1). Sign-extended for addi/subi
            // and the signed set-on-condition forms, zero-extended
            // otherwise (dlx.h "I" vs "i" arg letters).
            let (name, signed) = match op {
                8 => ("addi", true),
                9 => ("addui", false),
                10 => ("subi", true),
                11 => ("subui", false),
                12 => ("andi", false),
                13 => ("ori", false),
                14 => ("xori", false),
                24 => ("seqi", false),
                25 => ("snei", false),
                26 => ("slti", false),
                27 => ("sgti", false),
                28 => ("slei", false),
                29 => ("sgei", false),
                48 => ("sequi", false),
                49 => ("sneui", false),
                50 => ("sltui", false),
                51 => ("sgtui", false),
                52 => ("sleui", false),
                _ => ("sgeui", false),
            };
            let v = if signed { simm16 } else { i64::from(imm16) };
            mk(
                name,
                format!("{}, {}, {}", r(rs2), r(rs1), fmt_imm(v)),
                InstrKind::Normal,
                None,
            )
        }
        15 => mk(
            "lhi",
            format!("{}, {}", r(rs2), fmt_imm16(imm16)),
            InstrKind::Normal,
            None,
        ),
        54 => mk(
            "slli",
            format!("{}, {}, {}", r(rs2), r(rs1), fmt_imm16(imm16)),
            InstrKind::Normal,
            None,
        ),
        55 => mk(
            "srli",
            format!("{}, {}, {}", r(rs2), r(rs1), fmt_imm16(imm16)),
            InstrKind::Normal,
            None,
        ),
        56 => mk(
            "srai",
            format!("{}, {}, {}", r(rs2), r(rs1), fmt_imm16(imm16)),
            InstrKind::Normal,
            None,
        ),
        16 => mk("rfe", String::new(), InstrKind::Ret, None),
        17 | 20 => {
            let name = if op == 17 { "trap" } else { "break" };
            let target = (addr as i64 + 4 + sext(word & 0x03FF_FFFF, 26)) as u64;
            mk(
                name,
                format!("0x{target:X}"),
                InstrKind::Normal,
                Some(target),
            )
        }
        18 | 19 => {
            let (name, kind) = if op == 18 {
                ("jr", InstrKind::Jump)
            } else {
                ("jalr", InstrKind::Call)
            };
            mk(name, r(rs1).to_string(), kind, None)
        }
        32..=47 => {
            let (name, load) = match op {
                32 => ("lb", true),
                33 => ("lh", true),
                35 => ("lw", true),
                36 => ("lbu", true),
                37 => ("lhu", true),
                38 => ("ldstbu", true),
                39 => ("ldsthu", true),
                40 => ("sb", false),
                41 => ("sh", false),
                43 => ("sw", false),
                44 => ("ldstw", true),
                _ => return None,
            };
            let mem = format!("0x{imm16:04X}[{}]", r(rs1));
            if load {
                mk(name, format!("{}, {mem}", r(rs2)), InstrKind::Normal, None)
            } else {
                mk(name, format!("{mem}, {}", r(rs2)), InstrKind::Normal, None)
            }
        }
        _ => None,
    }
}

fn fmt_imm16(v: u32) -> String {
    format!("0x{v:04X}")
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
        match decode_word(word, addr, chunk) {
            Some(ins) => out.push(ins),
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
