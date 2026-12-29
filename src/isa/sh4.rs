//! SuperH (SH4) subset decoder: 16-bit fixed-length instructions.
//! FPU (0xF...) and the less common system forms fall back to `.dw`.

use crate::model::{InstrKind, Instruction};

fn rn(n: u32) -> String {
    format!("r{}", n & 0xf)
}

fn decode(word: u16, addr: u64) -> Option<Instruction> {
    let n = ((word >> 8) & 0xf) as u32;
    let m = ((word >> 4) & 0xf) as u32;
    let lo = (word & 0xf) as u32;
    let imm8 = (word & 0xff) as i8 as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    match word >> 12 {
        0x0 => match word & 0xff {
            0x09 => mk("nop", String::new(), InstrKind::Nop, None),
            0x0b => mk("rts", String::new(), InstrKind::Ret, None),
            0x2b => mk("rte", String::new(), InstrKind::Ret, None),
            0x08 => mk("clrt", String::new(), InstrKind::Normal, None),
            0x18 => mk("sett", String::new(), InstrKind::Normal, None),
            0x28 => mk("clrmac", String::new(), InstrKind::Normal, None),
            0x38 => mk("ldtlb", String::new(), InstrKind::Normal, None),
            0x02 => mk("stc", format!("sr, {}", rn(n)), InstrKind::Normal, None),
            0x12 => mk("stc", format!("gbr, {}", rn(n)), InstrKind::Normal, None),
            0x22 => mk("stc", format!("vbr, {}", rn(n)), InstrKind::Normal, None),
            0x32 => mk("stc", format!("ssr, {}", rn(n)), InstrKind::Normal, None),
            0x42 => mk("stc", format!("spc, {}", rn(n)), InstrKind::Normal, None),
            0x0a => mk("sts", format!("mach, {}", rn(n)), InstrKind::Normal, None),
            0x1a => mk("sts", format!("macl, {}", rn(n)), InstrKind::Normal, None),
            0x2a => mk("sts", format!("pr, {}", rn(n)), InstrKind::Normal, None),
            0x29 => mk("movt", rn(n), InstrKind::Normal, None),
            _ => {
                if word & 0xff00 == 0x0400 {
                    mk(".dw", format!("0x{word:04X}"), InstrKind::Normal, None)
                } else {
                    None
                }
            }
        },
        0x1 => {
            let disp = (word & 0xf) * 4;
            mk(
                "mov.l",
                format!("@({disp}, {}), {}", rn(m), rn(n)),
                InstrKind::Normal,
                None,
            )
        }
        0x2 => {
            let name = match lo {
                0 => "mov.b",
                1 => "mov.w",
                2 => "mov.l",
                _ => "mov.b",
            };
            let mem = if lo == 3 {
                format!("@(r0, {})", rn(n))
            } else {
                format!("@{}", rn(n))
            };
            mk(name, format!("{}, {}", rn(m), mem), InstrKind::Normal, None)
        }
        0x3 => {
            let name = match lo {
                0 => "cmp/eq",
                2 => "cmp/hs",
                3 => "cmp/ge",
                4 => "div1",
                5 => "dmulu.l",
                6 => "cmp/hi",
                7 => "cmp/gt",
                8 => "sub",
                9 => "subc",
                10 => "subv",
                11 => "add",
                12 => "dmuls.l",
                13 => "addc",
                14 => "addv",
                _ => "cmp/str",
            };
            mk(
                name,
                format!("{}, {}", rn(m), rn(n)),
                InstrKind::Normal,
                None,
            )
        }
        0x4 => {
            // Shift / extend by low byte with n in bits11-8.
            let name = match word & 0xff {
                0x00 => Some("shll"),
                0x01 => Some("shlr"),
                0x08 => Some("shll2"),
                0x09 => Some("shlr2"),
                0x10 => Some("dt"),
                0x11 => Some("cmp/pz"),
                0x15 => Some("dt"),
                0x18 => Some("shll8"),
                0x19 => Some("shlr8"),
                0x20 => Some("shal"),
                0x21 => Some("shar"),
                0x28 => Some("shll16"),
                0x29 => Some("shlr16"),
                0x0b => Some("jsr"),
                0x2b => Some("jmp"),
                0x0a => Some("lds"),
                0x1a => Some("lds"),
                0x2a => Some("lds"),
                0x06 => Some("ldc"),
                0x16 => Some("ldc"),
                0x26 => Some("ldc"),
                0x36 => Some("ldc"),
                0x46 => Some("ldc"),
                _ => None,
            }?;
            let kind = match name {
                "jsr" => InstrKind::Call,
                "jmp" => InstrKind::Jump,
                _ => InstrKind::Normal,
            };
            let ops = match (name, lo) {
                ("jsr" | "jmp", _) => format!("@{}", rn(n)),
                ("lds", 0x0a) => format!("{}, mach", rn(n)),
                ("lds", 0x1a) => format!("{}, macl", rn(n)),
                ("lds", 0x2a) => format!("{}, pr", rn(n)),
                ("ldc", 0x06) => format!("{}, sr", rn(n)),
                ("ldc", 0x16) => format!("{}, gbr", rn(n)),
                ("ldc", 0x26) => format!("{}, vbr", rn(n)),
                ("ldc", 0x36) => format!("{}, ssr", rn(n)),
                ("ldc", 0x46) => format!("{}, spc", rn(n)),
                _ => rn(n),
            };
            mk(name, ops, kind, None)
        }
        0x5 => {
            let disp = (word & 0xff) * 4;
            mk(
                "mov.l",
                format!("@({disp}, gbr), {}", rn(n)),
                InstrKind::Normal,
                None,
            )
        }
        0x6 => {
            let (name, ops) = match lo {
                0 => ("mov.b", format!("@{}, {}", rn(m), rn(n))),
                1 => ("mov.w", format!("@{}, {}", rn(m), rn(n))),
                2 => ("mov.l", format!("@{}, {}", rn(m), rn(n))),
                3 => ("mov", format!("{}, {}", rn(m), rn(n))),
                4 => ("mov.b", format!("@{}+, {}", rn(m), rn(n))),
                5 => ("mov.w", format!("@{}+, {}", rn(m), rn(n))),
                6 => ("mov.l", format!("@{}+, {}", rn(m), rn(n))),
                7 => ("muls.w", format!("{}, {}", rn(m), rn(n))),
                12 => ("mov.b", format!("@({}, {}), {}", "r0", rn(m), rn(n))),
                _ => return None,
            };
            mk(name, ops, InstrKind::Normal, None)
        }
        0x7 => mk(
            "add",
            format!("{}, {}", crate::model::fmt_imm(imm8), rn(n)),
            InstrKind::Normal,
            None,
        ),
        0x8 => {
            let sub = (word >> 8) & 0xf;
            match sub {
                8 => {
                    let t = (addr as i64) + 4 + imm8 * 2;
                    mk(
                        "bt",
                        format!("0x{:X}", t as u64),
                        InstrKind::CondJump,
                        Some(t as u64),
                    )
                }
                9 => {
                    let t = (addr as i64) + 4 + imm8 * 2;
                    mk(
                        "bf",
                        format!("0x{:X}", t as u64),
                        InstrKind::CondJump,
                        Some(t as u64),
                    )
                }
                4 => mk(
                    "mov.w",
                    format!("@({}pc), {}", (word & 0xff) * 2, rn(n)),
                    InstrKind::Normal,
                    None,
                ),
                5 => mk(
                    "mov.l",
                    format!("@({}pc), {}", (word & 0xff) * 4, rn(n)),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        0x9 => mk(
            "mov.w",
            format!("@({}pc), {}", (word & 0xff) * 2, rn(n)),
            InstrKind::Normal,
            None,
        ),
        0xa => {
            let disp = (((word & 0xfff) as i16) << 4) >> 4;
            let t = (addr as i64) + 4 + disp as i64 * 2;
            mk(
                "bra",
                format!("0x{:X}", t as u64),
                InstrKind::Jump,
                Some(t as u64),
            )
        }
        0xb => {
            let disp = (((word & 0xfff) as i16) << 4) >> 4;
            let t = (addr as i64) + 4 + disp as i64 * 2;
            mk(
                "bsr",
                format!("0x{:X}", t as u64),
                InstrKind::Call,
                Some(t as u64),
            )
        }
        0xc => {
            let name = match (word >> 8) & 0xf {
                8 => "cmp/eq",
                9 => "and",
                10 => "xor",
                11 => "or",
                12 => "tst.b",
                13 => "and.b",
                14 => "or.b",
                15 => "xor.b",
                _ => return None,
            };
            let target = if name.contains(".b") {
                "@(r0, gbr)"
            } else {
                "r0"
            };
            mk(
                name,
                format!("{}, {target}", crate::model::fmt_imm(imm8)),
                InstrKind::Normal,
                None,
            )
        }
        0xd => mk(
            "mov.l",
            format!("@({}pc), {}", (word & 0xff) * 4, rn(n)),
            InstrKind::Normal,
            None,
        ),
        0xe => mk(
            "mov",
            format!("{}, {}", crate::model::fmt_imm(imm8), rn(n)),
            InstrKind::Normal,
            None,
        ),
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let word = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap());
        let addr = base + off as u64;
        match decode(word, addr) {
            Some(ins) => out.push(ins),
            None => out.push(Instruction::new(
                addr,
                bytes[off..off + 2].to_vec(),
                &format!(".dw 0x{word:04X}"),
                "",
            )),
        }
        off += 2;
    }
    out
}
