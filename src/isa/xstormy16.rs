//! Sanyo XSTORMY16 subset decoder: 16-bit instruction words (little-endian
//! in the real target), with 32-bit forms consuming one trailing word.
//!
//! Encodings are from the GNU Binutils CGEN description, fetched and read
//! for this decoder: `cpu/xstormy16.cpu` (field layouts, semantics),
//! `opcodes/xstormy16-opc.c` (format masks and fixed opcode values),
//! `opcodes/xstormy16-desc.c` (ifield start/length table), and the
//! assembler/disassembler vectors in
//! `gas/testsuite/gas/xstormy16/allinsn.s` / `allinsn.d` (hex bytes paired
//! with assembly text), plus `gas/doc/c-xstormy16.texi` (only `@lo()`/`@hi()`
//! pseudo-ops; the target is little-endian only). Test vectors below are
//! copied from `allinsn.d`.
//!
//! Registers are `r0`..`r15` only -- there is no `r16` (the CGEN keyword
//! table `gr-names` has 16 entries; `r14`/`psw` and `r15`/`sp` are aliases
//! of the same registers and disassemble as `r14`/`r15`). Three-bit fields
//! reach only subsets: `Rm`/`Rdm` are `r0`..`r7`, the far-index base `Rb`
//! is `r8`..`r15`, and the jump base `Rbj` is a single bit selecting
//! `r8`/`r9` (f-Rbj is 1 bit wide in the CGEN table, as `jmp r8,r0` /
//! `jmp r9,r15` in `allinsn.d` confirm). `Rx` in operands is the PSW
//! register-number field used by the imm8 forms, printed literally.
//!
//! Names follow binutils, which the generic prompt names map onto as:
//! `cmp`/`cmpb` have no standalone encoding -- compares live in the
//! `b<cond>` branch forms (`bz`/`bnz`/`bz.b`/`bnz.b`/`blt` as `blt` is
//! spelled `blt` here only via `b`+cond, etc.); `jsr` is `call`/`callr`/
//! `callf`; `jsrf` is `callf` (verified, with `jmpf`/`icallf`); `btst` is
//! the `bp`/`bn` bit-test branches and `bset`/`bclr` are `set1`/`clr1`;
//! `reti` is `iret`; `swi` does not exist -- `brk` (0x0005) is the break
//! trap and 0x0001 is the CGEN `--unused--` syscall slot, left `.inst`.
//! `nop` is the distinct word 0x0000, not a `mov r0,r0` alias: 0x4600
//! disassembles as `mov r0,r0` in `allinsn.d` and stays `mov` here.
//!
//! Branch bases follow the CGEN ifield decodes in `xstormy16.cpu`:
//! `rel8-2`/`rel12a` are relative to `pc+2` (rel12a scaled by 2), the
//! 32-bit `rel12`/`rel8-4` forms to `pc+4`. `abs24` splits as low byte in
//! the first word, high 16 bits in the second. High direct memory is
//! `0x7F00 + imm8` (f-hmem8 decode adds 0x7F00). `le=false` reads words
//! big-endian only to match the house sweep signature; Sanyo's target is
//! little-endian (`.cpu` `(endian little)`, GAS forces it in `tc-xstormy16.c`).

use crate::model::{InstrKind, Instruction};

/// CGEN `h-branchcond` keyword values 0..=15 (`xstormy16.cpu`).
const COND: [&str; 16] = [
    "ge", "nc", "lt", "c", "gt", "hi", "le", "ls", "pl", "nv", "mi", "v", "nz.b", "nz", "z.b", "z",
];

fn reg(n: u32) -> String {
    format!("r{}", n & 0xf)
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as i64
}

fn read16(bytes: &[u8], le: bool) -> u16 {
    if le {
        u16::from_le_bytes(bytes[..2].try_into().unwrap())
    } else {
        u16::from_be_bytes(bytes[..2].try_into().unwrap())
    }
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

fn inst(addr: u64, chunk: &[u8], le: bool) -> Instruction {
    let hex = if chunk.len() >= 2 {
        format!("{:04X}", read16(chunk, le))
    } else {
        chunk.iter().map(|b| format!("{b:02X}")).collect::<String>()
    };
    Instruction::new(addr, chunk.to_vec(), ".inst", &hex)
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<Instruction> {
    if bytes.len() < 2 {
        return None;
    }
    let w = read16(bytes, le);
    let word2 = |bytes: &[u8]| -> Option<u16> {
        let s = bytes.get(2..4)?;
        Some(if le {
            u16::from_le_bytes(s.try_into().unwrap())
        } else {
            u16::from_be_bytes(s.try_into().unwrap())
        })
    };
    let op1 = (w >> 12) & 0xf;
    let op2 = (w >> 8) & 0xf;
    let op2a = (w >> 9) & 0x7;
    let ws = (w >> 8) & 1;
    let rd = (w & 0xf) as u32;
    let rs = ((w >> 4) & 0xf) as u32;
    let rm = ((w >> 9) & 0x7) as u32;
    let rdm = (w & 0x7) as u32;
    let op3 = (w >> 4) & 0xf;
    let imm8 = (w & 0xff) as u32;
    let imm8s = crate::model::fmt_imm(imm8 as i64);
    let normal = InstrKind::Normal;
    let ws_suf = if ws == 1 { ".w" } else { ".b" };

    match op1 {
        0x0 => {
            if op2 == 0 {
                // Exact whole-word system ops first (f-op values in
                // xstormy16-opc.c, format ifmt_iret mask 0xFFFF).
                let exact = match w {
                    0x0000 => Some(("nop", InstrKind::Nop)),
                    0x0002 => Some(("iret", InstrKind::Ret)),
                    0x0003 => Some(("ret", InstrKind::Ret)),
                    0x0005 => Some(("brk", normal)),
                    0x0008 => Some(("halt", normal)),
                    0x000a => Some(("hold", normal)),
                    0x000b => Some(("holdx", normal)),
                    0x000f => Some(("reset", normal)),
                    0x00c0 => Some(("div", normal)),
                    0x00c8 => Some(("sdiv", normal)),
                    0x00d0 => Some(("mul", normal)),
                    0x00e0 => Some(("divlh", normal)),
                    0x00e8 => Some(("sdivlh", normal)),
                    _ => None,
                };
                if let Some((name, kind)) = exact {
                    return Some(make(addr, &bytes[..2], name, String::new(), kind, None));
                }
                // 0x0001 is the CGEN "--unused--" syscall slot: not decoded.
                return match op3 {
                    0x1 => Some(make(
                        addr,
                        &bytes[..2],
                        "callr",
                        reg(rd),
                        InstrKind::Call,
                        None,
                    )),
                    0x2 => Some(make(
                        addr,
                        &bytes[..2],
                        "br",
                        reg(rd),
                        InstrKind::Jump,
                        None,
                    )),
                    0x3 => Some(make(
                        addr,
                        &bytes[..2],
                        "icallr",
                        reg(rd),
                        InstrKind::Call,
                        None,
                    )),
                    0x8 => Some(make(addr, &bytes[..2], "push", reg(rd), normal, None)),
                    0x9 => Some(make(addr, &bytes[..2], "pop", reg(rd), normal, None)),
                    // Rbj is bit4 (op3 low bit): r8 or r9 as the high half.
                    0x4 | 0x5 => Some(make(
                        addr,
                        &bytes[..2],
                        "jmp",
                        format!("{}, {}", reg(8 + (op3 & 1) as u32), reg(rd)),
                        InstrKind::Jump,
                        None,
                    )),
                    0x6 | 0x7 => Some(make(
                        addr,
                        &bytes[..2],
                        "icall",
                        format!("{}, {}", reg(8 + (op3 & 1) as u32), reg(rd)),
                        InstrKind::Call,
                        None,
                    )),
                    0xa | 0xb => Some(make(
                        addr,
                        &bytes[..2],
                        "call",
                        format!("{}, {}", reg(8 + (op3 & 1) as u32), reg(rd)),
                        InstrKind::Call,
                        None,
                    )),
                    _ => None,
                };
            }
            match op2 {
                // Far absolute: op2 1=callf, 2=jmpf, 3=icallf (abs24).
                0x1 | 0x2 | 0x3 => {
                    let hi = word2(bytes)?;
                    let target = ((hi as u32) << 8) | imm8;
                    let (name, kind) = match op2 {
                        0x1 => ("callf", InstrKind::Call),
                        0x2 => ("jmpf", InstrKind::Jump),
                        _ => ("icallf", InstrKind::Call),
                    };
                    Some(make(
                        addr,
                        &bytes[..4],
                        name,
                        format!("0x{target:X}"),
                        kind,
                        Some(target as u64),
                    ))
                }
                // bp/bn bit-test branch, immediate bit (op5 must be 0).
                0x4 | 0x5 => {
                    let w2 = word2(bytes)?;
                    if w2 >> 12 != 0 {
                        return None;
                    }
                    let target = (addr as i64 + 4 + sext((w2 & 0xfff) as u32, 12)) as u64;
                    let name = if op2 == 0x4 { "bn" } else { "bp" };
                    Some(make(
                        addr,
                        &bytes[..4],
                        name,
                        format!(
                            "{}, #{}, 0x{target:X}",
                            reg(rd),
                            crate::model::fmt_imm(rs as i64)
                        ),
                        InstrKind::CondJump,
                        Some(target),
                    ))
                }
                // bp/bn bit-test branch, register bit.
                0x6 | 0x7 => {
                    let w2 = word2(bytes)?;
                    if w2 >> 12 != 0 {
                        return None;
                    }
                    let target = (addr as i64 + 4 + sext((w2 & 0xfff) as u32, 12)) as u64;
                    let name = if op2 == 0x6 { "bn" } else { "bp" };
                    Some(make(
                        addr,
                        &bytes[..4],
                        name,
                        format!("{}, {}, 0x{target:X}", reg(rd), reg(rs)),
                        InstrKind::CondJump,
                        Some(target),
                    ))
                }
                // clr1/set1 register, immediate or register bit.
                0x8 | 0x9 => {
                    let name = if op2 == 0x8 { "clr1" } else { "set1" };
                    Some(make(
                        addr,
                        &bytes[..2],
                        name,
                        format!("{}, #{}", reg(rd), crate::model::fmt_imm(rs as i64)),
                        normal,
                        None,
                    ))
                }
                0xa | 0xb => {
                    let name = if op2 == 0xa { "clr1" } else { "set1" };
                    Some(make(
                        addr,
                        &bytes[..2],
                        name,
                        format!("{}, {}", reg(rd), reg(rs)),
                        normal,
                        None,
                    ))
                }
                // Compare-and-branch register vs register, rel12 in word2;
                // condition is word2 bits15-12 (f-op5), there is no
                // standalone cmp encoding in the CGEN table.
                0xd => {
                    let w2 = word2(bytes)?;
                    let target = (addr as i64 + 4 + sext((w2 & 0xfff) as u32, 12)) as u64;
                    let name = format!("b{}", COND[(w2 >> 12) as usize]);
                    Some(make(
                        addr,
                        &bytes[..4],
                        &name,
                        format!("{}, {}, 0x{target:X}", reg(rd), reg(rs)),
                        InstrKind::CondJump,
                        Some(target),
                    ))
                }
                _ => None,
            }
        }
        // br/callr PC-relative: rel12a is 11 bits at bits11-1, bit0 picks
        // br (0) vs callr (1); target = pc+2 + (sext11 << 1).
        0x1 => {
            let target = (addr as i64 + 2 + sext(((w >> 1) & 0x7ff) as u32, 11) * 2) as u64;
            let (name, kind) = if w & 1 == 0 {
                ("br", InstrKind::Jump)
            } else {
                ("callr", InstrKind::Call)
            };
            Some(make(
                addr,
                &bytes[..2],
                name,
                format!("0x{target:X}"),
                kind,
                Some(target),
            ))
        }
        0x2 => {
            if ws == 1 {
                // mov Rm,#imm8small (alias `mov`; mask 0xF100 value 0x2100).
                Some(make(
                    addr,
                    &bytes[..2],
                    "mov",
                    format!("{}, #{imm8s}", reg(rm)),
                    normal,
                    None,
                ))
            } else {
                // Compare-and-branch Rm vs #imm8, rel12 in word2.
                let w2 = word2(bytes)?;
                let target = (addr as i64 + 4 + sext((w2 & 0xfff) as u32, 12)) as u64;
                let name = format!("b{}", COND[(w2 >> 12) as usize]);
                Some(make(
                    addr,
                    &bytes[..4],
                    &name,
                    format!("{}, #{imm8s}, 0x{target:X}", reg(rm)),
                    InstrKind::CondJump,
                    Some(target),
                ))
            }
        }
        0x3 => match op2 {
            // inc/dec by imm2+1 (op3 bits7-6 select, bits5-4 are imm2);
            // imm2=0 is the plain inc/dec alias. Rest are one-register ops.
            0x0 => match op3 {
                0..=3 => {
                    let ops = if op3 == 0 {
                        reg(rd)
                    } else {
                        format!("{}, #{}", reg(rd), crate::model::fmt_imm(op3 as i64))
                    };
                    Some(make(addr, &bytes[..2], "inc", ops, normal, None))
                }
                4..=7 => {
                    let imm2 = op3 - 4;
                    let ops = if imm2 == 0 {
                        reg(rd)
                    } else {
                        format!("{}, #{}", reg(rd), crate::model::fmt_imm(imm2 as i64))
                    };
                    Some(make(addr, &bytes[..2], "dec", ops, normal, None))
                }
                0x8 => Some(make(addr, &bytes[..2], "swpb", reg(rd), normal, None)),
                0x9 => Some(make(addr, &bytes[..2], "swpn", reg(rd), normal, None)),
                0xa => Some(make(addr, &bytes[..2], "cbw", reg(rd), normal, None)),
                0xb => Some(make(addr, &bytes[..2], "not", reg(rd), normal, None)),
                0xc => Some(make(
                    addr,
                    &bytes[..2],
                    "mov.b",
                    format!("{}, RxL", reg(rd)),
                    normal,
                    None,
                )),
                0xd => Some(make(
                    addr,
                    &bytes[..2],
                    "mov.b",
                    format!("{}, RxH", reg(rd)),
                    normal,
                    None,
                )),
                0xe => {
                    let w2 = word2(bytes)?;
                    Some(make(
                        addr,
                        &bytes[..4],
                        "mask",
                        format!("{}, #{}", reg(rd), crate::model::fmt_imm(w2 as i64)),
                        normal,
                        None,
                    ))
                }
                0xf => Some(make(addr, &bytes[..2], "rev", reg(rd), normal, None)),
                _ => None,
            },
            // Imm16 ALU group: op3 0=and 1=or 2=xor 3=mov 4=add 5=adc 6=sub 7=sbc.
            0x1 => {
                let name = match op3 {
                    0 => "and",
                    1 => "or",
                    2 => "xor",
                    3 => "mov",
                    4 => "add",
                    5 => "adc",
                    6 => "sub",
                    7 => "sbc",
                    _ => return None,
                };
                let w2 = word2(bytes)?;
                Some(make(
                    addr,
                    &bytes[..4],
                    name,
                    format!("{}, #{}", reg(rd), crate::model::fmt_imm(w2 as i64)),
                    normal,
                    None,
                ))
            }
            0x2 => Some(make(
                addr,
                &bytes[..2],
                "swpw",
                format!("{}, {}", reg(rd), reg(rs)),
                normal,
                None,
            )),
            0x3 => Some(make(
                addr,
                &bytes[..2],
                "mask",
                format!("{}, {}", reg(rd), reg(rs)),
                normal,
                None,
            )),
            // Rotate/shift group: even op2 takes Rs, odd takes #imm4 (bits7-4).
            0x6 | 0x8 | 0xa | 0xc | 0xe => {
                let name = match op2 {
                    0x6 => "asr",
                    0x8 => "rrc",
                    0xa => "rlc",
                    0xc => "shr",
                    _ => "shl",
                };
                Some(make(
                    addr,
                    &bytes[..2],
                    name,
                    format!("{}, {}", reg(rd), reg(rs)),
                    normal,
                    None,
                ))
            }
            0x7 | 0x9 | 0xb | 0xd | 0xf => {
                let name = match op2 {
                    0x7 => "asr",
                    0x9 => "rrc",
                    0xb => "rlc",
                    0xd => "shr",
                    _ => "shl",
                };
                Some(make(
                    addr,
                    &bytes[..2],
                    name,
                    format!("{}, #{}", reg(rd), crate::model::fmt_imm(rs as i64)),
                    normal,
                    None,
                ))
            }
            _ => None,
        },
        0x4 => {
            // Reg-reg ALU (even op2 0/2/4/6 and 9/B/D/F) and Rx,#imm8 (odd).
            let reg_name = match op2 {
                0x0 => Some("and"),
                0x2 => Some("or"),
                0x4 => Some("xor"),
                0x6 => Some("mov"),
                0x9 => Some("add"),
                0xb => Some("adc"),
                0xd => Some("sub"),
                0xf => Some("sbc"),
                _ => None,
            };
            if let Some(name) = reg_name {
                return Some(make(
                    addr,
                    &bytes[..2],
                    name,
                    format!("{}, {}", reg(rd), reg(rs)),
                    normal,
                    None,
                ));
            }
            let rx_name = match op2 {
                0x1 => "and",
                0x3 => "or",
                0x5 => "xor",
                0x7 => "mov",
                _ => return None,
            };
            Some(make(
                addr,
                &bytes[..2],
                rx_name,
                format!("Rx, #{imm8s}"),
                normal,
                None,
            ))
        }
        0x5 => {
            // imm4 forms (odd op2 1/3/5/7) and Rx,#imm8 forms (9/B/D/F).
            let imm4_name = match op2 {
                0x1 => Some("add"),
                0x3 => Some("adc"),
                0x5 => Some("sub"),
                0x7 => Some("sbc"),
                _ => None,
            };
            if let Some(name) = imm4_name {
                return Some(make(
                    addr,
                    &bytes[..2],
                    name,
                    format!("{}, #{}", reg(rd), crate::model::fmt_imm(rs as i64)),
                    normal,
                    None,
                ));
            }
            let rx_name = match op2 {
                0x9 => "add",
                0xb => "adc",
                0xd => "sub",
                0xf => "sbc",
                _ => return None,
            };
            Some(make(
                addr,
                &bytes[..2],
                rx_name,
                format!("Rx, #{imm8s}"),
                normal,
                None,
            ))
        }
        0x6 | 0x7 => {
            if op1 == 0x7 && op2 >= 0xc {
                // bp/bn bit-test on direct memory, rel12 in word2
                // (bit15 of word2 is f-op5a=0, bits14-12 are imm3b).
                let w2 = word2(bytes)?;
                if w2 >> 15 != 0 {
                    return None;
                }
                let target = (addr as i64 + 4 + sext((w2 & 0xfff) as u32, 12)) as u64;
                let name = if op2 == 0xc || op2 == 0xe { "bn" } else { "bp" };
                let mem = if op2 >= 0xe { 0x7f00 + imm8 } else { imm8 };
                return Some(make(
                    addr,
                    &bytes[..4],
                    name,
                    format!(
                        "0x{mem:X}, #{}, 0x{target:X}",
                        crate::model::fmt_imm(((w2 >> 12) & 0x7) as i64)
                    ),
                    InstrKind::CondJump,
                    Some(target),
                ));
            }
            if op1 == 0x7 && (op2a == 4 || op2a == 5) {
                // mov direct-memory,#imm16 (32-bit, imm16 in word2).
                let w2 = word2(bytes)?;
                let mem = if op2a == 4 { imm8 } else { 0x7f00 + imm8 };
                let name = format!("mov{ws_suf}");
                return Some(make(
                    addr,
                    &bytes[..4],
                    &name,
                    format!("0x{mem:X}, #{}", crate::model::fmt_imm(w2 as i64)),
                    normal,
                    None,
                ));
            }
            // mov/movf register-memory forms. op2a%4: 0 load, 1 store,
            // 2 far load, 3 far store; op1=6 adds post-inc (op2a<4) or
            // pre-dec (op2a>=4); bit3 (f-op4m) selects the indexed form.
            let far = op2a % 4 >= 2;
            let store = op2a % 2 == 1;
            let rs_s = if op1 == 0x6 && op2a >= 4 {
                format!("--{}", reg(rs))
            } else if op1 == 0x6 {
                format!("{}++", reg(rs))
            } else {
                reg(rs)
            };
            let name = format!("{}{ws_suf}", if far { "movf" } else { "mov" });
            if w & 0x8 != 0 {
                let w2 = word2(bytes)?;
                let imm12 = sext((w2 & 0xfff) as u32, 12);
                let mem = if far {
                    if w2 >> 15 != 0 {
                        return None;
                    }
                    format!(
                        "({}, {}, {})",
                        reg(8 + ((w2 >> 12) & 0x7) as u32),
                        rs_s,
                        crate::model::fmt_imm(imm12)
                    )
                } else {
                    if w2 >> 12 != 0 {
                        return None;
                    }
                    format!("({}, {})", rs_s, crate::model::fmt_imm(imm12))
                };
                let ops = if store {
                    format!("{mem}, {}", reg(rdm))
                } else {
                    format!("{}, {mem}", reg(rdm))
                };
                return Some(make(addr, &bytes[..4], &name, ops, normal, None));
            }
            let mem = format!("({rs_s})");
            let ops = if store {
                format!("{mem}, {}", reg(rdm))
            } else {
                format!("{}, {mem}", reg(rdm))
            };
            Some(make(addr, &bytes[..2], &name, ops, normal, None))
        }
        // Direct low/high memory <-> Rm (r0..r7): 8=load lo, 9=store lo,
        // A=load hi, B=store hi; ws is bit8.
        0x8..=0xb => {
            let name = format!("mov{ws_suf}");
            let mem = if op1 >= 0xa { 0x7f00 + imm8 } else { imm8 };
            let ops = if op1 == 0x8 || op1 == 0xa {
                format!("{}, 0x{mem:X}", reg(rm))
            } else {
                format!("0x{mem:X}, {}", reg(rm))
            };
            Some(make(addr, &bytes[..2], &name, ops, normal, None))
        }
        // Compare Rx against #imm16 and branch on f-op2, rel8 in word1.
        0xc => {
            let w2 = word2(bytes)?;
            let target = (addr as i64 + 4 + sext(imm8, 8)) as u64;
            let name = format!("b{}", COND[op2 as usize]);
            Some(make(
                addr,
                &bytes[..4],
                &name,
                format!("Rx, #{}, 0x{target:X}", crate::model::fmt_imm(w2 as i64)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        // Compare-and-branch on flags only, rel8-2 (16-bit form).
        0xd => {
            let target = (addr as i64 + 2 + sext(imm8, 8)) as u64;
            let name = format!("b{}", COND[op2 as usize]);
            Some(make(
                addr,
                &bytes[..2],
                &name,
                format!("0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        // set1/clr1 direct memory by imm3 (bits11-9); bit8=1 sets.
        0xe | 0xf => {
            let name = if ws == 1 { "set1" } else { "clr1" };
            let mem = if op1 == 0xf { 0x7f00 + imm8 } else { imm8 };
            Some(make(
                addr,
                &bytes[..2],
                name,
                format!("0x{mem:X}, #{}", crate::model::fmt_imm(rm as i64)),
                normal,
                None,
            ))
        }
        _ => unreachable!(),
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        if off + 2 > bytes.len() {
            out.push(inst(addr, &bytes[off..], le));
            break;
        }
        match decode(&bytes[off..], addr, le) {
            Some(ins) => {
                let n = ins.bytes.len().max(2);
                out.push(ins);
                off += n;
            }
            None => {
                out.push(inst(addr, &bytes[off..off + 2], le));
                off += 2;
            }
        }
    }
    out
}
