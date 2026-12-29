//! Xtensa subset decoder: 24-bit core instructions plus the 16-bit
//! code-density (`.n`) forms listed below.
//!
//! Sources, checked before writing: Cadence *Xtensa Instruction Set
//! Architecture Summary* (Espressif mirror): instruction formats,
//! `B4const`/`B4constu` tables (section 2.2.2/2.2.3), ENTRY/MOVI/L32I
//! operation pages; the Asmonite Xtensa table (encodings cross-checked
//! against GNU objdump for ESP32 LX6/LX7); LLVM
//! `lib/Target/Xtensa/XtensaInstrInfo.td` / `XtensaInstrFormats.td`
//! (RI6/RI7/RRRN narrow layouts, CALLX/RETW forms). Encodings below are
//! (value, mask) pairs over the little-endian 24-bit word as the manual
//! numbers its bits: `op0` bits 3-0, `t` bits 7-4, `s` bits 11-8,
//! `r` bits 15-12, `op1` bits 19-16, `op2` bits 23-20.
//!
//! Length comes from the low *four* bits (`op0`), not two: 0-7 are
//! 24-bit forms, 8-13 are 16-bit code-density forms, 14/15 are reserved
//! (32-bit vector forms on ESP32-S3). This corrects the task brief.
//! Unknown or reserved forms become `.inst` at the length `op0` implies
//! (3 bytes for op0 <= 7, 2 bytes otherwise) so a sweep stays aligned on
//! a core without the 32-bit vector extension; on such a core an
//! op0 14/15 word is really 4 bytes and the listing will misalign after
//! it. That limitation is inherent to a subset sweep with no core config.
//! `little_endian == false` reverses each instruction's bytes (a BE core
//! puts `op0` in the top nibble of the first byte).
//!
//! Branch targets are absolute (`pc + 4 + offset`, offset sign-extended
//! from imm8/imm12; `j` uses the signed 18-bit field in bits 23-6).
//! CALLn targets are word-aligned: `((pc & !3) + 4) + (offset18 << 2)`.
//! `l32r` literals resolve to `rip_target`. Kinds are set explicitly
//! because `Instruction::new` only classifies x86 mnemonics.
//!
//! Coverage: entry, movi/addi/addmi, add/sub/and/or/xor/mov (or with
//! s == t), neg/abs, addx2/addx4, mul16s/mul16u/mull, min/max/minu/maxu,
//! sext/clamps, slli/srli/srai (+ SAR forms sll/srl/sra), extui,
//! beqz/bnez/bltz/bgez, beqi/bnei/blti/bgei/bltui/bgeui (b4const tables),
//! beq/bne/blt/bltu/bge/bgeu/bnone/bany/ball/bnall/bbc/bbs, bf/bt,
//! loop/loopnez/loopgtz, j/jx, call0/4/8/12, callx0/4/8/12, ret/retw,
//! l32r, l8ui/l16ui/l16si/l32i/l32ai, s8i/s16i/s32i, nop/memw/isync/
//! rsync/extw; narrow: l32i.n/s32i.n/add.n/addi.n/movi.n/beqz.n/bnez.n/
//! mov.n/ret.n/retw.n/nop.n/ill.n/break.n. Everything else is `.inst`.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn areg(n: u32) -> String {
    format!("a{}", n & 0xf)
}

fn sext(v: u32, bits: u32) -> i64 {
    let s = 32 - bits;
    (((v << s) as i32) >> s) as i64
}

/// B4const (signed): {-1,1,2,3,4,5,6,7,8,10,12,16,32,64,128,256}.
const B4CONST: [i64; 16] = [-1, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256];
/// B4constu (unsigned): {32768,65536,2,3,4,5,6,7,8,10,12,16,32,64,128,256}.
const B4CONSTU: [i64; 16] = [
    32768, 65536, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256,
];

fn decode24(w: u32, addr: u64) -> Option<Instruction> {
    let t = (w >> 4) & 0xf;
    let s = (w >> 8) & 0xf;
    let r = (w >> 12) & 0xf;
    let imm8 = (w >> 16) & 0xff;
    let imm8s = sext(imm8, 8);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, w.to_le_bytes()[0..3].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let mk_rip = |mnemonic: &str, operands: String, rip: u64| {
        let mut i = Instruction::new(addr, w.to_le_bytes()[0..3].to_vec(), mnemonic, &operands);
        i.kind = InstrKind::Normal;
        i.rip_target = Some(rip);
        Some(i)
    };

    // Exact barrier/nop words (mask 0xFFFFFF in the tables).
    match w {
        0x0020f0 => return mk("nop", String::new(), InstrKind::Nop, None),
        0x0020c0 => return mk("memw", String::new(), InstrKind::Normal, None),
        0x002000 => return mk("isync", String::new(), InstrKind::Normal, None),
        0x002010 => return mk("rsync", String::new(), InstrKind::Normal, None),
        0x0020d0 => return mk("extw", String::new(), InstrKind::Normal, None),
        _ => {}
    }
    // ret / retw / callx* / jx: CALLX format, s must be 0 for ret/retw.
    if (w & 0xfff0ff) == 0x000080 && s == 0 && r == 0 {
        return mk("ret", String::new(), InstrKind::Ret, None);
    }
    if (w & 0xfff0ff) == 0x000090 && s == 0 && r == 0 {
        return mk("retw", String::new(), InstrKind::Ret, None);
    }
    if (w & 0xfff0ff) == 0x0000a0 && r == 0 {
        return mk("jx", areg(s), InstrKind::Jump, None);
    }
    for (low, name) in [
        (0xc0u32, "callx0"),
        (0xd0, "callx4"),
        (0xe0, "callx8"),
        (0xf0, "callx12"),
    ] {
        if (w & 0xfff0ff) == low && r == 0 {
            return mk(name, areg(s), InstrKind::Call, None);
        }
    }

    let op0 = w & 0xf;
    match op0 {
        // L32R: imm16 bits 23-8, literal at ((pc+3) & !3) + (sext(imm16)<<2)
        // where the manual writes the offset as (0xFFFF0000|imm16) << 2.
        1 => {
            let imm16 = (w >> 8) & 0xffff;
            let off = sext(imm16, 16) << 2;
            let lit = (addr.wrapping_add(3) & !3u64).wrapping_add(off as u64);
            mk_rip("l32r", format!("{}, 0x{lit:X}", areg(t)), lit)
        }
        // LSAI group: r selects l8ui/l16ui/l32i/s8i/s16i/s32i/l16si/movi/
        // l32ai/addi/addmi (r = 3, 7, 8 are reserved here).
        2 => {
            let mem = |name: &str, shift: u32| {
                let off = (imm8 as i64) << shift;
                mk(
                    name,
                    format!("{}, {}, {}", areg(t), areg(s), fmt_imm(off)),
                    InstrKind::Normal,
                    None,
                )
            };
            match r {
                0 => mem("l8ui", 0),
                1 => mem("l16ui", 1),
                2 => mem("l32i", 2),
                4 => mem("s8i", 0),
                5 => mem("s16i", 1),
                6 => mem("s32i", 2),
                9 => mem("l16si", 1),
                11 => mem("l32ai", 2),
                10 => {
                    // movi: imm12 = (s << 8) | imm8, sign-extended.
                    let v = sext(((s) << 8) | imm8, 12);
                    mk(
                        "movi",
                        format!("{}, {}", areg(t), fmt_imm(v)),
                        InstrKind::Normal,
                        None,
                    )
                }
                12 => mk(
                    "addi",
                    format!("{}, {}, {}", areg(t), areg(s), fmt_imm(imm8s)),
                    InstrKind::Normal,
                    None,
                ),
                13 => mk(
                    "addmi",
                    format!("{}, {}, {}", areg(t), areg(s), fmt_imm(imm8s << 8)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        // CALLn: n in bits 5-4, offset18 in bits 23-6 (word units).
        5 => {
            let name = match (w >> 4) & 3 {
                0 => "call0",
                1 => "call4",
                2 => "call8",
                _ => "call12",
            };
            let off18 = sext(w >> 6, 18);
            let target = (addr & !3u64)
                .wrapping_add(4)
                .wrapping_add((off18 << 2) as u64);
            mk(name, format!("0x{target:X}"), InstrKind::Call, Some(target))
        }
        // SI group: j / entry / BRI12 / BRI8-const / bf-bt-loop.
        6 => {
            let tfield = (w >> 4) & 0xf;
            if (w & 0x3f) == 0x06 {
                // j: bits 5-4 = 00, signed 18-bit byte offset.
                let off = sext(w >> 6, 18);
                let target = addr.wrapping_add(4).wrapping_add(off as u64);
                return mk("j", format!("0x{target:X}"), InstrKind::Jump, Some(target));
            }
            if tfield == 0x3 {
                // entry: imm12 = framesize / 8.
                let imm12 = (w >> 12) & 0xfff;
                return mk(
                    "entry",
                    format!("{}, {}", areg(s), fmt_imm((imm12 as i64) << 3)),
                    InstrKind::Normal,
                    None,
                );
            }
            if ((w >> 4) & 3) == 1 {
                // BRI12 compare-with-zero: m (bits 7-6) selects the test.
                let name = match (w >> 6) & 3 {
                    0 => "beqz",
                    1 => "bnez",
                    2 => "bltz",
                    _ => "bgez",
                };
                let off = sext((w >> 12) & 0xfff, 12);
                let target = addr.wrapping_add(4).wrapping_add(off as u64);
                return mk(
                    name,
                    format!("{}, 0x{target:X}", areg(s)),
                    InstrKind::CondJump,
                    Some(target),
                );
            }
            if tfield == 0x7 {
                // bf/bt (boolean reg in s) and zero-overhead loops (r selects).
                let target = addr.wrapping_add(4).wrapping_add(imm8s as u64);
                let (name, ops) = match r {
                    0 => ("bf", format!("b{s}, 0x{target:X}")),
                    1 => ("bt", format!("b{s}, 0x{target:X}")),
                    8 => ("loop", format!("{}, 0x{target:X}", areg(s))),
                    9 => ("loopnez", format!("{}, 0x{target:X}", areg(s))),
                    10 => ("loopgtz", format!("{}, 0x{target:X}", areg(s))),
                    _ => return None,
                };
                return mk(name, ops, InstrKind::CondJump, Some(target));
            }
            if ((w >> 4) & 3) == 2 {
                // BRI8 const branches: t selects, r is the b4const index.
                let (name, konst) = match tfield {
                    2 => ("beqi", B4CONST[r as usize]),
                    6 => ("bnei", B4CONST[r as usize]),
                    10 => ("blti", B4CONST[r as usize]),
                    14 => ("bgei", B4CONST[r as usize]),
                    11 => ("bltui", B4CONSTU[r as usize]),
                    15 => ("bgeui", B4CONSTU[r as usize]),
                    _ => return None,
                };
                let target = addr.wrapping_add(4).wrapping_add(imm8s as u64);
                return mk(
                    name,
                    format!("{}, {}, 0x{target:X}", areg(s), fmt_imm(konst)),
                    InstrKind::CondJump,
                    Some(target),
                );
            }
            None
        }
        // Two-register branches: r selects, imm8 is the byte offset.
        7 => {
            let name = match r {
                0 => "bnone",
                1 => "beq",
                2 => "blt",
                3 => "bltu",
                4 => "ball",
                5 => "bbc",
                8 => "bany",
                9 => "bne",
                10 => "bge",
                11 => "bgeu",
                12 => "bnall",
                13 => "bbs",
                _ => return None,
            };
            let target = addr.wrapping_add(4).wrapping_add(imm8s as u64);
            mk(
                name,
                format!("{}, {}, 0x{target:X}", areg(s), areg(t)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        // RRR group (op0 = 0): arithmetic/logic/shift/min-max subset.
        0 => {
            let three = |name: &str| {
                mk(
                    name,
                    format!("{}, {}, {}", areg(r), areg(s), areg(t)),
                    InstrKind::Normal,
                    None,
                )
            };
            match w & 0xff00_0f {
                0x800000 => three("add"),
                0x900000 => three("addx2"),
                0xa00000 => three("addx4"),
                0xc00000 => three("sub"),
                0x000000 => three("and"),
                0x200000 => {
                    if s == t {
                        mk(
                            "mov",
                            format!("{}, {}", areg(r), areg(s)),
                            InstrKind::Normal,
                            None,
                        )
                    } else {
                        three("or")
                    }
                }
                0x300000 => three("xor"),
                0xc10000 => three("mul16u"),
                0xd10000 => three("mul16s"),
                0x820000 => three("mull"),
                0x430000 => three("min"),
                0x530000 => three("max"),
                0x630000 => three("minu"),
                0x730000 => three("maxu"),
                _ => {
                    // Two-register and immediate forms (fixed bits in s/t).
                    if (w & 0xff0f_0f) == 0x600000 && s == 0 {
                        return mk(
                            "neg",
                            format!("{}, {}", areg(r), areg(t)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff0f_0f) == 0x600100 && s == 1 {
                        return mk(
                            "abs",
                            format!("{}, {}", areg(r), areg(t)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xef00_0f) == 0x010000 {
                        // slli: stored shift is 32 - sa (sa in 1..=31).
                        let stored = (((w >> 20) & 1) << 4) | s;
                        if stored == 0 {
                            return None;
                        }
                        return mk(
                            "slli",
                            format!(
                                "{}, {}, {}",
                                areg(r),
                                areg(t),
                                fmt_imm((32 - stored) as i64)
                            ),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xef00_0f) == 0x210000 {
                        let sa = (((w >> 20) & 1) << 4) | s;
                        return mk(
                            "srai",
                            format!("{}, {}, {}", areg(r), areg(t), fmt_imm(sa as i64)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff00_0f) == 0x410000 {
                        // srli: imm4 is the s field, source is t.
                        return mk(
                            "srli",
                            format!("{}, {}, {}", areg(r), areg(t), fmt_imm(s as i64)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff00_ff) == 0xa10000 {
                        return mk(
                            "sll",
                            format!("{}, {}", areg(r), areg(s)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff0f_0f) == 0x910000 && s == 0 {
                        return mk(
                            "srl",
                            format!("{}, {}", areg(r), areg(t)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff0f_0f) == 0xb10000 && s == 0 {
                        return mk(
                            "sra",
                            format!("{}, {}", areg(r), areg(t)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0x0e00_0f) == 0x040000 {
                        // extui: width-1 in bits 23-20, shift split 16/8.
                        let width = ((w >> 20) & 0xf) + 1;
                        let shift = (((w >> 16) & 1) << 4) | s;
                        return mk(
                            "extui",
                            format!(
                                "{}, {}, {}, {}",
                                areg(r),
                                areg(t),
                                fmt_imm(shift as i64),
                                fmt_imm(width as i64)
                            ),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff00_0f) == 0x230000 {
                        return mk(
                            "sext",
                            format!("{}, {}, {}", areg(r), areg(s), fmt_imm((t + 7) as i64)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    if (w & 0xff00_0f) == 0x330000 {
                        return mk(
                            "clamps",
                            format!("{}, {}, {}", areg(r), areg(s), fmt_imm((t + 7) as i64)),
                            InstrKind::Normal,
                            None,
                        );
                    }
                    None
                }
            }
        }
        _ => None,
    }
}

fn decode16(h: u32, addr: u64) -> Option<Instruction> {
    let t = (h >> 4) & 0xf;
    let s = (h >> 8) & 0xf;
    let r = (h >> 12) & 0xf;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, (h as u16).to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match h & 0xf {
        8 => mk(
            "l32i.n",
            format!("{}, {}, {}", areg(t), areg(s), fmt_imm((r as i64) << 2)),
            InstrKind::Normal,
            None,
        ),
        9 => mk(
            "s32i.n",
            format!("{}, {}, {}", areg(t), areg(s), fmt_imm((r as i64) << 2)),
            InstrKind::Normal,
            None,
        ),
        10 => mk(
            "add.n",
            format!("{}, {}, {}", areg(r), areg(s), areg(t)),
            InstrKind::Normal,
            None,
        ),
        11 => {
            let v = if t == 0 { -1 } else { t as i64 };
            mk(
                "addi.n",
                format!("{}, {}, {}", areg(r), areg(s), fmt_imm(v)),
                InstrKind::Normal,
                None,
            )
        }
        12 => {
            if ((h >> 7) & 1) == 0 {
                // bit 7 is the RI7 `i` bit; bit 6 belongs to imm7.
                // movi.n: raw7 with the (imm6 & imm5) sign trick (-32..95).
                let raw = (((h >> 4) & 7) << 4) | r;
                let v = if raw & 0x60 == 0x60 {
                    raw as i64 - 128
                } else {
                    raw as i64
                };
                mk(
                    "movi.n",
                    format!("{}, {}", areg(s), fmt_imm(v)),
                    InstrKind::Normal,
                    None,
                )
            } else if ((h >> 7) & 1) == 1 {
                // beqz.n (bit6=0) / bnez.n (bit6=1): imm6 zero-extended.
                let imm6 = (((h >> 4) & 3) << 4) | r;
                let target = addr.wrapping_add(4).wrapping_add(imm6 as u64);
                let name = if ((h >> 6) & 1) == 1 {
                    "bnez.n"
                } else {
                    "beqz.n"
                };
                mk(
                    name,
                    format!("{}, 0x{target:X}", areg(s)),
                    InstrKind::CondJump,
                    Some(target),
                )
            } else {
                None
            }
        }
        13 => {
            if r == 0xf {
                let name = match (s, t) {
                    (0, 0) => Some(("ret.n", InstrKind::Ret)),
                    (0, 1) => Some(("retw.n", InstrKind::Ret)),
                    (0, 3) => Some(("nop.n", InstrKind::Nop)),
                    (0, 6) => Some(("ill.n", InstrKind::Normal)),
                    _ => None,
                };
                if let Some((n, k)) = name {
                    return mk(n, String::new(), k, None);
                }
                if t == 2 {
                    return mk("break.n", fmt_imm(s as i64), InstrKind::Normal, None);
                }
                None
            } else if r == 0 {
                mk(
                    "mov.n",
                    format!("{}, {}", areg(t), areg(s)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base.wrapping_add(off as u64);
        let op0 = if little_endian {
            bytes[off] & 0xf
        } else {
            bytes[off] >> 4
        };
        let width = if op0 <= 7 { 3 } else { 2 };
        if off + width > bytes.len() {
            // Dangling bytes that cannot complete the implied instruction:
            // keep the listing whole with one short `.inst` and stop.
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &bytes[off..]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            ));
            break;
        }
        let chunk = &bytes[off..off + width];
        let rev: Vec<u8> = if little_endian {
            chunk.to_vec()
        } else {
            chunk.iter().rev().copied().collect()
        };
        let decoded = if width == 3 {
            let w = (rev[0] as u32) | ((rev[1] as u32) << 8) | ((rev[2] as u32) << 16);
            decode24(w, addr)
        } else {
            let h = (rev[0] as u32) | ((rev[1] as u32) << 8);
            decode16(h, addr)
        };
        match decoded {
            Some(mut ins) => {
                ins.bytes = chunk.to_vec();
                out.push(ins);
            }
            None => out.push(Instruction::new(
                addr,
                chunk.to_vec(),
                ".inst",
                &chunk
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            )),
        }
        off += width;
    }
    out
}
