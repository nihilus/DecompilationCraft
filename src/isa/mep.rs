//! Subset Toshiba MeP core decoder (binutils `cpu/mep-core.cpu`
//! fields + `mep_cgen_insn_table` in `opcodes/mep-opc.c`, verified
//! against `gas/testsuite/gas/mep/allinsn.be.d` vectors).
//!
//! Length rule (core ISA): the first halfword's top nibble decides.
//! Nibbles 0x0-0xB are 16-bit instructions; 0xC/0xD/0xE/0xF start a
//! 32-bit instruction (second halfword follows). This is the split
//! the core rows of the CGEN table use (16-bit ifmts have values
//! < 0xC000 with the major in bits15-12; C/D/E/F majors are the
//! 32-bit core forms). Coprocessor-extension rows alias the low
//! majors and are not decoded here.
//!
//! 16-bit fields (MSB numbering): major bits15-12, rn bits11-8,
//! rm/rma bits7-4 (or imm fields), sub bits3-0 (or bits2-0).
//! Registers print `$0`..`$12`, `$tp` (13), `$gp` (14), `$sp` (15)
//! -- the mep-core.cpu h-gpr preferred names ($8 stays `$8`).
//! Branch displacements are signed fields <<1 added to the
//! instruction address (f-8s8a2: bits7-1 signed7; f-12s4a2:
//! bits11-1 signed11; no +len bias -- `bra` B002 at 0x3da targets
//! 0x3dc, `beqz` A1FE at 0x3e4 targets 0x3e2).
//!
//! Coverage: 16-bit core -- major0 two-register ALU (`mov`/`neg`/
//! `sub`/`slt3`/`sltu3`/`advck3`/`sbvck3`, with the sourced literal
//! `$0` first operand for the slt-family) and register-indirect
//! loads/stores; major1 logic/mul/div2-reg, `ssarb`, `extb/exth/
//! extub/extuh`, `jmp`/`jsr`/`jsrv`; major2 shifts, `fsft`, bit ops
//! (`bsetm`/`bclrm`/`bnotm`/`btstm`), `tas`, `sl1ad3`/`sl2ad3`;
//! major4 `add3i`-sp, `sw`/`lw` sp- and tp-relative, `lbu` tp;
//! major5 `mov` simm8; major6 `add` simm6/slt/shift immediates;
//! major7 system exact words (`di`/`ei`/`syncm`/`reti`/`dret`/
//! `synccp`/`halt`/`break`/`dbreak`/`sleep`/`ret`), `cache`,
//! `pref`, `swi`, `stcb`/`ldcb`, `stc`/`ldc` lp/hi/lo;
//! major8 tp-relative byte/half loads/stores; major9 `add3`;
//! majorA `beqz`/`bnez`; majorB `bra`/`bsr`.
//! 32-bit core -- C-major disp16 loads/stores and imm16 forms
//! (`mov` simm16 signed, `movu`, `movh` from bits23-20 with
//! bits19-16==1), D-major `jmp24`/`bsr24` (addr24 field:
//! hw2<<8 | ((hw1>>4)&0x7F)<<1 per f-24u5a2n/f-24s5a2n extract),
//! E-major immediate/reg branches (`beqi`/`bnei`/`blti`/`bgei`,
//! `beq`/`bne` with pcrel17a2 = sext16(hw2)<<1 from the insn
//! address) and `repeat`/`erepeat`.
//!
//! Not covered (sweep as `.inst` of the true length): F-major
//! coprocessor/cache forms (`stcb`/`ldcb` 32-bit, `sbcp`/`lbcp`
//! family, `cas*`, `uci`/`dsp*`), `movu24`, `sw24`/`lw24`
//! (addr24a4 field could not be verified beyond small vectors),
//! `stc`/`ldc` csrn forms (control-register multi-field),
//! major3 cache-coproc forms, and all ext_cop ISAs.

use crate::model::{InstrKind, Instruction};

fn r(n: u32) -> String {
    match n & 15 {
        13 => "$tp".to_string(),
        14 => "$gp".to_string(),
        15 => "$sp".to_string(),
        v => format!("${v}"),
    }
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((v << shift) as i32) >> shift) as i64
}

fn mk(
    addr: u64,
    chunk: &[u8],
    mnemonic: &str,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
    i.kind = kind;
    i.target = target;
    i
}

pub fn decode16(w: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let major = w >> 12;
    let rn = (w >> 8) & 15;
    let mid = (w >> 4) & 15; // rm / rma / imm4 high bits
    let sub4 = w & 15;
    let normal = InstrKind::Normal;
    let one = |name: &str, ops: String| mk(addr, chunk, name, ops, normal, None);
    match major {
        0 => {
            if w == 0 {
                return Some(mk(addr, chunk, "nop", String::new(), InstrKind::Nop, None));
            }
            match sub4 {
                0 => Some(one("mov", format!("{}, {}", r(rn), r(mid)))),
                1 => Some(one("neg", format!("{}, {}", r(rn), r(mid)))),
                2 => Some(one("slt3", format!("$0, {}, {}", r(rn), r(mid)))),
                3 => Some(one("sltu3", format!("$0, {}, {}", r(rn), r(mid)))),
                4 => Some(one("sub", format!("{}, {}", r(rn), r(mid)))),
                5 => Some(one("sbvck3", format!("$0, {}, {}", r(rn), r(mid)))),
                7 => Some(one("advck3", format!("$0, {}, {}", r(rn), r(mid)))),
                8 => Some(one("sb", format!("{}, ({})", r(rn), r(mid)))),
                9 => Some(one("sh", format!("{}, ({})", r(rn), r(mid)))),
                10 => Some(one("sw", format!("{}, ({})", r(rn), r(mid)))),
                11 => Some(one("lbu", format!("{}, ({})", r(rn), r(mid)))),
                12 => Some(one("lb", format!("{}, ({})", r(rn), r(mid)))),
                13 => Some(one("lh", format!("{}, ({})", r(rn), r(mid)))),
                14 => Some(one("lw", format!("{}, ({})", r(rn), r(mid)))),
                15 => Some(one("lhu", format!("{}, ({})", r(rn), r(mid)))),
                _ => None,
            }
        }
        1 => {
            // ext-family by exact low byte (bits7-4 fixed per form)
            if sub4 >= 12 {
                return match (w & 0xFF, rn) {
                    _ if sub4 == 12 => {
                        if rn >> 2 != 0 {
                            None
                        } else {
                            let disp = (w >> 8) & 3;
                            Some(one("ssarb", format!("{disp}({})", r(mid))))
                        }
                    }
                    _ if sub4 == 14 && rn == 0 => Some(mk(
                        addr,
                        chunk,
                        "jmp",
                        r(mid).to_string(),
                        InstrKind::Jump,
                        None,
                    )),
                    _ if sub4 == 15 && rn == 0 => Some(mk(
                        addr,
                        chunk,
                        "jsr",
                        r(mid).to_string(),
                        InstrKind::Call,
                        None,
                    )),
                    _ if sub4 == 15 && rn == 8 => Some(mk(
                        addr,
                        chunk,
                        "jsrv",
                        r(mid).to_string(),
                        InstrKind::Call,
                        None,
                    )),
                    (0x0D, _) => Some(one("extb", r(rn).to_string())),
                    (0x2D, _) => Some(one("exth", r(rn).to_string())),
                    (0x8D, _) => Some(one("extub", r(rn).to_string())),
                    (0xAD, _) => Some(one("extuh", r(rn).to_string())),
                    _ => None,
                };
            }
            match sub4 {
                0 => Some(one("or", format!("{}, {}", r(rn), r(mid)))),
                1 => Some(one("and", format!("{}, {}", r(rn), r(mid)))),
                2 => Some(one("xor", format!("{}, {}", r(rn), r(mid)))),
                3 => Some(one("nor", format!("{}, {}", r(rn), r(mid)))),
                4 => Some(one("mul", format!("{}, {}", r(rn), r(mid)))),
                5 => Some(one("mulu", format!("{}, {}", r(rn), r(mid)))),
                6 => Some(one("mulr", format!("{}, {}", r(rn), r(mid)))),
                7 => Some(one("mulru", format!("{}, {}", r(rn), r(mid)))),
                8 => Some(one("div", format!("{}, {}", r(rn), r(mid)))),
                9 => Some(one("divu", format!("{}, {}", r(rn), r(mid)))),
                _ => None,
            }
        }
        2 => {
            if sub4 < 4 && rn >> 3 == 0 {
                // bit ops: imm3 bits10-8, rm bits7-4, sub3 bits2-0
                let imm = (w >> 8) & 7;
                let name = match w & 7 {
                    0 => "bsetm",
                    1 => "bclrm",
                    2 => "bnotm",
                    _ => "btstm",
                };
                let ops = if name == "btstm" {
                    format!("$0, ({}), 0x{imm:X}", r(mid))
                } else {
                    format!("({}), 0x{imm:X}", r(mid))
                };
                return Some(one(name, ops));
            }
            match sub4 {
                4 => Some(one("tas", format!("{}, ({})", r(rn), r(mid)))),
                6 => Some(one("sl1ad3", format!("$0, {}, {}", r(rn), r(mid)))),
                7 => Some(one("sl2ad3", format!("$0, {}, {}", r(rn), r(mid)))),
                12 => Some(one("srl", format!("{}, {}", r(rn), r(mid)))),
                13 => Some(one("sra", format!("{}, {}", r(rn), r(mid)))),
                14 => Some(one("sll", format!("{}, {}", r(rn), r(mid)))),
                15 => Some(one("fsft", format!("{}, {}", r(rn), r(mid)))),
                _ => None,
            }
        }
        3 => None, // cache coprocessor forms (swcp/lwcp/...): .inst
        4 => {
            // lbu tp: mask F880 val 4880 (rn3 bits10-8, disp7 bits6-0)
            if w & 0xF880 == 0x4880 {
                let rn3 = (w >> 8) & 7;
                let disp = w & 0x7F;
                return Some(one("lbu", format!("{}, {disp}($tp)", r(rn3))));
            }
            let sub2 = w & 3;
            let disp4 = ((w >> 2) & 31) << 2;
            if rn >> 3 == 0 && (w >> 7) & 1 == 1 {
                // tp-relative word forms (bits11-9 == 0)
                return match sub2 {
                    2 => Some(one("sw", format!("{}, {disp4}($tp)", r(rn & 7)))),
                    3 => Some(one("lw", format!("{}, {disp4}($tp)", r(rn & 7)))),
                    _ => None,
                };
            }
            match sub2 {
                0 => Some(one("add3", format!("{}, $sp, 0x{disp4:X}", r(rn)))),
                2 => Some(one("sw", format!("{}, {disp4}($sp)", r(rn)))),
                3 => Some(one("lw", format!("{}, {disp4}($sp)", r(rn)))),
                _ => None,
            }
        }
        5 => {
            let simm = sext(w & 0xFF, 8);
            Some(one(
                "mov",
                format!("{}, {}", r(rn), crate::model::fmt_imm(simm)),
            ))
        }
        6 => {
            // add is sub2 (bits1-0) == 0 with simm6 in bits7-2 (bit2
            // is the simm6 sign bit); the sub3 forms below have
            // bits1-0 != 0. E.g. add $12,-1 = 6cfc has bits2-0 = 100.
            if w & 3 == 0 {
                let simm6 = sext((w >> 2) & 63, 6);
                return Some(one(
                    "add",
                    format!("{}, {}", r(rn), crate::model::fmt_imm(simm6)),
                ));
            }
            let sub3 = w & 7;
            let uimm5 = (w >> 3) & 31;
            match sub3 {
                1 => Some(one("slt3", format!("$0, {}, 0x{uimm5:X}", r(rn)))),
                2 => Some(one("srl", format!("{}, 0x{uimm5:X}", r(rn)))),
                3 => Some(one("sra", format!("{}, 0x{uimm5:X}", r(rn)))),
                5 => Some(one("sltu3", format!("$0, {}, 0x{uimm5:X}", r(rn)))),
                6 => Some(one("sll", format!("{}, 0x{uimm5:X}", r(rn)))),
                7 => Some(one("sll3", format!("$0, {}, 0x{uimm5:X}", r(rn)))),
                _ => None,
            }
        }
        7 => {
            // exact system words
            let exact = match w {
                0x7000 => Some(("di", normal)),
                0x7010 => Some(("ei", normal)),
                0x7011 => Some(("syncm", normal)),
                0x7012 => Some(("reti", InstrKind::Ret)),
                0x7013 => Some(("dret", InstrKind::Ret)),
                0x7021 => Some(("synccp", normal)),
                0x7022 => Some(("halt", normal)),
                0x7032 => Some(("break", normal)),
                0x7033 => Some(("dbreak", normal)),
                0x7062 => Some(("sleep", normal)),
                0x7002 => Some(("ret", InstrKind::Ret)),
                _ => None,
            };
            if let Some((name, kind)) = exact {
                return Some(mk(addr, chunk, name, String::new(), kind, None));
            }
            // stc/ldc lp/hi/lo by low byte
            let cs = match w & 0xFF {
                0x18 => Some(("stc", "$lp")),
                0x1A => Some(("ldc", "$lp")),
                0x78 => Some(("stc", "$hi")),
                0x7A => Some(("ldc", "$hi")),
                0x88 => Some(("stc", "$lo")),
                0x8A => Some(("ldc", "$lo")),
                _ => None,
            };
            if let Some((name, csr)) = cs {
                return Some(one(name, format!("{}, {csr}", r(rn))));
            }
            match sub4 {
                4 => Some(one("cache", format!("0x{rn:X}, ({})", r(mid)))),
                5 => Some(one("pref", format!("0x{rn:X}, ({})", r(mid)))),
                6 => {
                    if w & 0xFFCF == 0x7006 {
                        let imm = (w >> 4) & 3;
                        Some(one("swi", format!("0x{imm:X}")))
                    } else {
                        None
                    }
                }
                12 => Some(one("stcb", format!("{}, ({})", r(rn), r(mid)))),
                13 => Some(one("ldcb", format!("{}, ({})", r(rn), r(mid)))),
                _ => None,
            }
        }
        8 => {
            // tp-relative byte/halfword: rn3 bits10-8 (bit11 = load flag
            // for lb/lh/lhu), bit7 distinguishes halfword forms,
            // bit0 distinguishes lhu.
            if rn >> 3 != 0 && (rn & 8) == 0 {
                return None;
            }
            let rn3 = rn & 7;
            let is_load_half = (w >> 7) & 1;
            let base = match ((rn >> 3) & 1, is_load_half, w & 1) {
                (0, 0, _) => Some(("sb", 0)),
                (1, 0, _) => Some(("lb", 0)),
                (0, 1, 0) => Some(("sh", 1)),
                (1, 1, 0) => Some(("lh", 1)),
                (1, 1, 1) => Some(("lhu", 1)),
                _ => None,
            };
            let (name, half) = base?;
            let disp = if half == 1 {
                ((w >> 1) & 0x3F) << 1
            } else {
                w & 0x7F
            };
            Some(one(name, format!("{}, {disp}($tp)", r(rn3))))
        }
        9 => Some(one(
            "add3",
            // encoding order: rl in bits3-0, rn bits11-8, rm bits7-4
            format!("{}, {}, {}", r(sub4), r(rn), r(mid)),
        )),
        10 => {
            let disp = sext((w >> 1) & 0x7F, 7) << 1;
            let target = (addr as i64 + disp) as u64;
            let name = if w & 1 == 0 { "beqz" } else { "bnez" };
            Some(mk(
                addr,
                chunk,
                name,
                format!("{}, 0x{target:X}", r(rn)),
                InstrKind::CondJump,
                Some(target),
            ))
        }
        11 => {
            let disp = sext((w >> 1) & 0x7FF, 11) << 1;
            let target = (addr as i64 + disp) as u64;
            let (name, kind) = if w & 1 == 0 {
                ("bra", InstrKind::Jump)
            } else {
                ("bsr", InstrKind::Call)
            };
            Some(mk(
                addr,
                chunk,
                name,
                format!("0x{target:X}"),
                kind,
                Some(target),
            ))
        }
        _ => None,
    }
}

pub fn decode32(w: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    let hw1 = w >> 16;
    let hw2 = w & 0xFFFF;
    let major = hw1 >> 12;
    let rn = (hw1 >> 8) & 15;
    let mid = (hw1 >> 4) & 15;
    let sub4 = hw1 & 15;
    let normal = InstrKind::Normal;
    match major {
        12 => {
            // imm16 forms: hw1 low byte 0x01/0x11/0x21 selects
            // mov/movu/movh (bits19-16 == 1, bits23-20 = 0/1/2).
            if (hw1 & 0xFF) == 0x11 || (hw1 & 0xFF) == 0x01 || (hw1 & 0xFF) == 0x21 {
                // bits7-0 of hw1: imm-form selector nibble (bits7-4)
                // and sub=1: 0x01 mov, 0x11 movu, 0x21 movh
                let (name, signed) = match hw1 & 0xFF {
                    0x01 => ("mov", true),
                    0x11 => ("movu", false),
                    _ => ("movh", false),
                };
                let v = if signed {
                    i64::from(hw2 as u16 as i16)
                } else {
                    i64::from(hw2)
                };
                return Some(mk(
                    addr,
                    chunk,
                    name,
                    format!("{}, {}", r(rn), crate::model::fmt_imm(v)),
                    normal,
                    None,
                ));
            }
            // disp16 loads/stores: sub4 selects, disp = sext16(hw2)
            let name = match sub4 {
                8 => "sb",
                9 => "sh",
                10 => "sw",
                11 => "lbu",
                12 => "lb",
                13 => "lh",
                14 => "lw",
                15 => "lhu",
                _ => return None,
            };
            let disp = hw2 as u16 as i16;
            Some(mk(
                addr,
                chunk,
                name,
                format!("{}, {disp}({})", r(rn), r(mid)),
                normal,
                None,
            ))
        }
        13 => {
            // D808 jmp / D809 bsr: mask F80F0000 on hw1 form
            if hw1 & 0xF80F != 0xD808 && hw1 & 0xF80F != 0xD809 {
                return None;
            }
            let field = ((hw2 << 8) | (((hw1 >> 4) & 0x7F) << 1)) as u32;
            if hw1 & 0xF80F == 0xD808 {
                Some(mk(
                    addr,
                    chunk,
                    "jmp",
                    format!("0x{field:X}"),
                    InstrKind::Jump,
                    Some(u64::from(field)),
                ))
            } else {
                let disp = sext(field, 24);
                let target = (addr as i64 + disp) as u64;
                Some(mk(
                    addr,
                    chunk,
                    "bsr",
                    format!("0x{target:X}"),
                    InstrKind::Call,
                    Some(target),
                ))
            }
        }
        14 => {
            let disp = i64::from(hw2 as u16 as i16) << 1;
            let target = (addr as i64 + disp) as u64;
            // repeat/erepeat (bits19-16 == 9)
            if (hw1 & 0xF00F) == 0xE009 && mid == 0 {
                return Some(mk(
                    addr,
                    chunk,
                    "repeat",
                    format!("{}, 0x{target:X}", r(rn)),
                    normal,
                    Some(target),
                ));
            }
            if hw1 == 0xE019 {
                return Some(mk(
                    addr,
                    chunk,
                    "erepeat",
                    format!("0x{target:X}"),
                    normal,
                    Some(target),
                ));
            }
            match sub4 {
                0 => Some(mk(
                    addr,
                    chunk,
                    "beqi",
                    format!("{}, 0x{mid:X}, 0x{target:X}", r(rn)),
                    InstrKind::CondJump,
                    Some(target),
                )),
                1 => Some(mk(
                    addr,
                    chunk,
                    "beq",
                    format!("{}, {}, 0x{target:X}", r(rn), r(mid)),
                    InstrKind::CondJump,
                    Some(target),
                )),
                4 => Some(mk(
                    addr,
                    chunk,
                    "bnei",
                    format!("{}, 0x{mid:X}, 0x{target:X}", r(rn)),
                    InstrKind::CondJump,
                    Some(target),
                )),
                5 => Some(mk(
                    addr,
                    chunk,
                    "bne",
                    format!("{}, {}, 0x{target:X}", r(rn), r(mid)),
                    InstrKind::CondJump,
                    Some(target),
                )),
                8 => Some(mk(
                    addr,
                    chunk,
                    "bgei",
                    format!("{}, 0x{mid:X}, 0x{target:X}", r(rn)),
                    InstrKind::CondJump,
                    Some(target),
                )),
                12 => Some(mk(
                    addr,
                    chunk,
                    "blti",
                    format!("{}, 0x{mid:X}, 0x{target:X}", r(rn)),
                    InstrKind::CondJump,
                    Some(target),
                )),
                _ => None,
            }
        }
        _ => None, // F-major coprocessor forms: .inst (4 bytes)
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let read16 = |off: usize| -> Option<u32> {
        let b = bytes.get(off..off + 2)?;
        Some(u32::from(if le {
            u16::from_le_bytes(b.try_into().ok()?)
        } else {
            u16::from_be_bytes(b.try_into().ok()?)
        }))
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        let Some(hw1) = read16(off) else {
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &bytes[off..]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<String>(),
            ));
            break;
        };
        if hw1 >> 12 >= 12 {
            // 32-bit form
            match read16(off + 2) {
                Some(hw2) => {
                    let chunk = &bytes[off..off + 4];
                    let w = (hw1 << 16) | hw2;
                    match decode32(w, addr, chunk) {
                        Some(ins) => out.push(ins),
                        None => out.push(Instruction::new(
                            addr,
                            chunk.to_vec(),
                            ".inst",
                            &format!("0x{w:08X}"),
                        )),
                    }
                    off += 4;
                }
                None => {
                    out.push(Instruction::new(
                        addr,
                        bytes[off..off + 2].to_vec(),
                        ".inst",
                        &format!("0x{hw1:04X}"),
                    ));
                    off += 2;
                }
            }
        } else {
            let chunk = &bytes[off..off + 2];
            match decode16(hw1, addr, chunk) {
                Some(ins) => out.push(ins),
                None => out.push(Instruction::new(
                    addr,
                    chunk.to_vec(),
                    ".inst",
                    &format!("0x{hw1:04X}"),
                )),
            }
            off += 2;
        }
    }
    out
}
