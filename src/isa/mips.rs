//! Subset MIPS decoder (classic 32-bit encoding, both byte orders):
//! R-type arithmetic/shifts/jumps, common I-types and J-types, plus the
//! Release 6 forms listed below. Anything else becomes a `.inst` word
//! so the listing stays 4-byte aligned.
//!
//! Release 6 forms are added only in encoding slots that were reserved
//! before Release 6 (binutils `opcodes/mips-opc.c` match/mask pairs,
//! membership I37/I69; MIPS32r6 manual rev 6.06), so this revision-less
//! decoder keeps every valid pre-r6 decode:
//! - SPECIAL funct 5/0x15 with bits 10-8 = 0 (LSA/DLSA), funct
//!   0x35/0x37 (SELEQZ/SELNEZ), funct 0x10/0x11 with `sa` = 1 and
//!   `rt` = 0 (CLZ/CLO, moved from SPECIAL2; MFHI/MTHI need `sa` = 0).
//! - BLEZ/BGTZ and BLEZL/BGTZL with `rt` != 0 (r6 compact branches
//!   POP06/07/26/27; the r2 masks `fc1f0000` require `rt` = 0).
//! - LUI opcode 15 with `rs` != 0 (AUI; r2 `lui` mask `ffe00000`
//!   requires `rs` = 0).
//! - COP1 `rs` = 9/13 (BC1EQZ/BC1NEZ) and COP1 fmt S/D funct
//!   0x18-0x1f (MADDF/MSUBF/RINT/CLASS/MIN/MINA/MAX/MAXA).
//! - SPECIAL3 funct 0x20/0x24 (ALIGN/DALIGN, BITSWAP/DBITSWAP).
//!
//! Not added, because each reuses a defined pre-r6 opcode in full
//! (manual "Availability and Compatibility" notes): BEQC/BEQZALC/BOVC
//! in the ADDI slot (op 8), BNEC/BNEZALC/BNVC in the DADDI slot
//! (op 24), BC/BALC in the LWC2/SWC2 slots (op 50/58), and
//! BEQZC/JIC/JRC plus BNEZC/JIALC/JALRC in the LDC2/SDC2 slots
//! (op 54/62). LDC1/SDC1 (op 53/61) are not removed in Release 6, so
//! they are not Release 6 additions.

use crate::model::{InstrKind, Instruction};

const REGS: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

fn r(n: u32) -> &'static str {
    REGS[(n & 31) as usize]
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 26;
    let rs = (word >> 21) & 31;
    let rt = (word >> 16) & 31;
    let rd = (word >> 11) & 31;
    let sa = (word >> 6) & 31;
    let funct = word & 0x3f;
    let imm = (word & 0xffff) as i16 as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match op {
        0 => {
            let name = match funct {
                0x00 => "sll",
                0x02 => "srl",
                0x03 => "sra",
                0x04 => "sllv",
                0x06 => "srlv",
                0x07 => "srav",
                0x20 => "add",
                0x21 => "addu",
                0x22 => "sub",
                0x23 => "subu",
                0x24 => "and",
                0x25 => "or",
                0x26 => "xor",
                0x27 => "nor",
                0x2a => "slt",
                0x2b => "sltu",
                0x08 => return mk("jr", r(rs).to_string(), InstrKind::Jump, None),
                0x09 => {
                    return mk(
                        "jalr",
                        format!("{}, {}", r(rd), r(rs)),
                        InstrKind::Call,
                        None,
                    );
                }
                0x0c => {
                    let code = (word >> 6) & 0xfffff;
                    return mk("syscall", format!("0x{code:X}"), InstrKind::Normal, None);
                }
                // Release 6: LSA/DLSA pack the shift amount minus one in
                // bits 7-6 and require bits 10-8 = 0 (`sa` < 4 here).
                0x05 if sa < 4 => {
                    return mk(
                        "lsa",
                        format!("{}, {}, {}, #{}", r(rd), r(rs), r(rt), (sa & 3) + 1),
                        InstrKind::Normal,
                        None,
                    );
                }
                0x15 if sa < 4 => {
                    return mk(
                        "dlsa",
                        format!("{}, {}, {}, #{}", r(rd), r(rs), r(rt), (sa & 3) + 1),
                        InstrKind::Normal,
                        None,
                    );
                }
                0x35 if sa == 0 => {
                    return mk(
                        "seleqz",
                        format!("{}, {}, {}", r(rd), r(rs), r(rt)),
                        InstrKind::Normal,
                        None,
                    );
                }
                0x37 if sa == 0 => {
                    return mk(
                        "selnez",
                        format!("{}, {}, {}", r(rd), r(rs), r(rt)),
                        InstrKind::Normal,
                        None,
                    );
                }
                0x10 if rt == 0 && sa == 1 => {
                    return mk(
                        "clz",
                        format!("{}, {}", r(rd), r(rs)),
                        InstrKind::Normal,
                        None,
                    );
                }
                0x11 if rt == 0 && sa == 1 => {
                    return mk(
                        "clo",
                        format!("{}, {}", r(rd), r(rs)),
                        InstrKind::Normal,
                        None,
                    );
                }
                _ => return None,
            };
            if (funct & 0x07) <= 0x03 || matches!(funct, 0x04 | 0x06 | 0x07) {
                if name == "sll" && word == 0 {
                    return mk("nop", String::new(), InstrKind::Nop, None);
                }
                let third = if funct <= 0x03 {
                    format!("#{sa}")
                } else {
                    r(rs).to_string()
                };
                let second = if funct <= 0x03 { r(rt) } else { r(rt) };
                return mk(
                    name,
                    format!("{}, {}, {}", r(rd), second, third),
                    InstrKind::Normal,
                    None,
                );
            }
            mk(
                name,
                format!("{}, {}, {}", r(rd), r(rs), r(rt)),
                InstrKind::Normal,
                None,
            )
        }
        2 | 3 => {
            let target = ((addr + 4) & 0xffff_f000_0000) | (((word & 0x3ff_ffff) as u64) << 2);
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
            let target = (addr as i64 + 4 + imm * 4) as u64;
            mk(
                if op == 4 { "beq" } else { "bne" },
                format!("{}, {}, 0x{target:X}", r(rs), r(rt)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        6 | 7 => {
            let target = (addr as i64 + 4 + imm * 4) as u64;
            // Release 6 POP06/POP07: `rt` != 0 was reserved for the
            // pre-r6 BLEZ/BGTZ encodings and now selects the compact
            // forms by `rs`: 0 = *ZALC on `rt`, `rs` == `rt` = *ZALC on
            // `rs`, otherwise the unsigned register-register compare.
            if rt == 0 {
                mk(
                    if op == 6 { "blez" } else { "bgtz" },
                    format!("{}, 0x{target:X}", r(rs)),
                    InstrKind::CondJump,
                    Some(target),
                )
            } else if rs == 0 {
                mk(
                    if op == 6 { "blezalc" } else { "bgtzalc" },
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                )
            } else if rs == rt {
                mk(
                    if op == 6 { "bgezalc" } else { "bltzalc" },
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                )
            } else {
                mk(
                    if op == 6 { "bgeuc" } else { "bltuc" },
                    format!("{}, {}, 0x{target:X}", r(rs), r(rt)),
                    InstrKind::CondJump,
                    Some(target),
                )
            }
        }
        22 | 23 => {
            let target = (addr as i64 + 4 + imm * 4) as u64;
            // Release 6 POP26/POP27: `rt` != 0 was reserved for the
            // pre-r6 BLEZL/BGTZL encodings. `rt` == 0 words keep the
            // old (undecoded here) likely-branch meaning.
            if rt == 0 {
                None
            } else if rs == 0 {
                mk(
                    if op == 22 { "blezc" } else { "bgtzc" },
                    format!("{}, 0x{target:X}", r(rt)),
                    InstrKind::CondJump,
                    Some(target),
                )
            } else if rs == rt {
                mk(
                    if op == 22 { "bgezc" } else { "bltzc" },
                    format!("{}, 0x{target:X}", r(rt)),
                    InstrKind::CondJump,
                    Some(target),
                )
            } else {
                mk(
                    if op == 22 { "bgec" } else { "bltc" },
                    format!("{}, {}, 0x{target:X}", r(rs), r(rt)),
                    InstrKind::CondJump,
                    Some(target),
                )
            }
        }
        8..=15 => {
            let (name, signed) = match op {
                8 => ("addi", true),
                9 => ("addiu", true),
                10 => ("slti", true),
                11 => ("sltiu", false),
                12 => ("andi", false),
                13 => ("ori", false),
                _ => ("xori", false),
            };
            if op == 15 {
                // Release 6 AUI: the pre-r6 LUI encoding requires
                // `rs` = 0; `rs` != 0 adds `imm << 16` to `rs`.
                if rs != 0 {
                    return mk(
                        "aui",
                        format!(
                            "{}, {}, {}",
                            r(rt),
                            r(rs),
                            crate::model::fmt_imm((word & 0xffff) as i64)
                        ),
                        InstrKind::Normal,
                        None,
                    );
                }
                return mk(
                    "lui",
                    format!("{}, {}", r(rt), crate::model::fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                );
            }
            let v = if signed { imm } else { (word & 0xffff) as i64 };
            mk(
                name,
                format!("{}, {}, {}", r(rt), r(rs), crate::model::fmt_imm(v)),
                InstrKind::Normal,
                None,
            )
        }
        32..=43 => {
            let (name, load) = match op {
                32 => ("lb", true),
                33 => ("lh", true),
                35 => ("lw", true),
                36 => ("lbu", true),
                37 => ("lhu", true),
                40 => ("sb", false),
                41 => ("sh", false),
                43 => ("sw", false),
                _ => return None,
            };
            let _ = load;
            mk(
                name,
                format!("{}, {}({})", r(rt), crate::model::fmt_imm(imm), r(rs)),
                InstrKind::Normal,
                None,
            )
        }
        17 => {
            // COP1: bits 25-21 (`rs` here) are 9/13 for the Release 6
            // BC1EQZ/BC1NEZ and 16/17 (S/D) for the FP forms below.
            // Register fields: ft = bits 20-16, fs = bits 15-11
            // (`rd`), fd = bits 10-6 (`sa`); funct is bits 5-0.
            if rs == 9 || rs == 13 {
                let target = (addr as i64 + 4 + imm * 4) as u64;
                mk(
                    if rs == 9 { "bc1eqz" } else { "bc1nez" },
                    format!("f{rt}, 0x{target:X}"),
                    InstrKind::CondJump,
                    Some(target),
                )
            } else if rs == 16 || rs == 17 {
                let suffix = if rs == 16 { "s" } else { "d" };
                // funct 0x18-0x1f were reserved for fmt S/D before
                // Release 6; SQRT (0x04) is unchanged from pre-r6.
                let (base, three) = match funct {
                    0x18 => ("maddf", true),
                    0x19 => ("msubf", true),
                    0x1c => ("min", true),
                    0x1d => ("mina", true),
                    0x1e => ("max", true),
                    0x1f => ("maxa", true),
                    0x04 if rt == 0 => ("sqrt", false),
                    0x1a if rt == 0 => ("rint", false),
                    0x1b if rt == 0 => ("class", false),
                    _ => return None,
                };
                let name = format!("{base}.{suffix}");
                if three {
                    mk(
                        &name,
                        format!("f{sa}, f{rd}, f{rt}"),
                        InstrKind::Normal,
                        None,
                    )
                } else {
                    mk(&name, format!("f{sa}, f{rd}"), InstrKind::Normal, None)
                }
            } else {
                None
            }
        }
        31 => {
            // Release 6 SPECIAL3 (`sa` here holds bits 10-6): funct
            // 0x20, bits 10-8 = 010 is ALIGN (bits 7-6 = position);
            // funct 0x24, bits 10-9 = 01 is DALIGN (bits 8-6 =
            // position); bits 10-6 = 0 with `rs` = 0 is
            // BITSWAP/DBITSWAP.
            match funct {
                0x20 if rs == 0 && sa == 0 => mk(
                    "bitswap",
                    format!("{}, {}", r(rd), r(rt)),
                    InstrKind::Normal,
                    None,
                ),
                0x20 if (sa >> 2) == 2 => mk(
                    "align",
                    format!("{}, {}, {}, #{}", r(rd), r(rs), r(rt), sa & 3),
                    InstrKind::Normal,
                    None,
                ),
                0x24 if rs == 0 && sa == 0 => mk(
                    "dbitswap",
                    format!("{}, {}", r(rd), r(rt)),
                    InstrKind::Normal,
                    None,
                ),
                0x24 if (sa >> 3) == 1 => mk(
                    "dalign",
                    format!("{}, {}, {}, #{}", r(rd), r(rs), r(rt), sa & 7),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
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
        let word = if little_endian {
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
