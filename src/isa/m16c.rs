//! Renesas M16C/60 subset decoder (little-endian byte stream).
//!
//! Encoding verified against the constructors in Ghidra's
//! `Processors/M16C/data/languages/M16C_60.slaspec` and the Renesas
//! software manual examples (e.g. `75 C1 0A 00` = `mov.w #10, r1`,
//! `F5 BF FF` at 0x1000 = `jsr.w 0xFC0`). Note that binutils'
//! CGEN-based m16c disassembly uses a different field layout and
//! mis-decodes these bytes, so it was not used as a source.
//!
//! Variable length: 1-byte S/S-short forms, 2-byte G/Q forms, then
//! extension bytes in stream order (source displacement/abs,
//! destination displacement/abs, immediate). The G/Q forms carry a
//! 4-bit addressing code per operand in byte b2 (high nibble src,
//! low nibble dst): 0-3 reg (r0l/r0h/r1l/r1h byte, r0-r3 word),
//! 4/5 a0/a1, 6/7 [a0]/[a1], 8-11 dsp:8[a0/a1/sb/fb] (fb signed),
//! 12-14 dsp:16[a0/a1/sb], 15 abs16. Multi-byte values are
//! little-endian (the `_le = false` sweep still reads the opcode
//! bytes in stream order but swaps 16-bit values; M16C code is LE).
//!
//! Relative targets follow the manual/Ghidra quirk: displacements
//! are based at the instruction start + 1 for jmp.b/jmp.w/jsr.w and
//! short jcc, start + 2 for long jcc and jmp.s (not at the next
//! instruction). `.a` forms take a 20-bit absolute address in the
//! three bytes after the opcode.
//!
//! Subset: G src,dst mov/add/sub/cmp/and/or/xor/tst/adc/sbb/mul/mulu,
//! G immediate forms of the same core ops, Q imm4 add/cmp/mov,
//! mov/push/pop via the 0x3A group (incl. dsp:8[sp]), push immediate,
//! short push/pop/inc/dec, pushm/popm, ldc/stc (imm, reg-direct and
//! control forms), fset/fclr, int, enter/exitd, jmp/jsr direct and
//! jmp.s, short and long conditional jumps, nop/brk/rts/reit/into/
//! wait. JMPI/JSRI indirect, bit operations, string ops, DSP and
//! `.L` forms, and the S-format 2/3-bit byte forms stay `.inst`
//! (1 byte, resync) - a width guess, not a decode.

use crate::model::{InstrKind, Instruction};

const REG8: [&str; 4] = ["r0l", "r0h", "r1l", "r1h"];
const REG16: [&str; 4] = ["r0", "r1", "r2", "r3"];
const AX: [&str; 2] = ["a0", "a1"];
const AXSF: [&str; 4] = ["a0", "a1", "sb", "fb"];
const CREG: [&str; 8] = ["_", "intbl", "intbh", "flg", "isp", "sp", "sb", "fb"];
const FLAG: [&str; 8] = ["c", "d", "z", "s", "b", "o", "i", "u"];

fn rd16(bytes: &[u8], pos: usize, le: bool) -> Option<u16> {
    let s = bytes.get(pos..pos + 2)?;
    Some(if le {
        u16::from_le_bytes(s.try_into().unwrap())
    } else {
        u16::from_be_bytes(s.try_into().unwrap())
    })
}

/// 4-bit addressing code at `pos` (extension bytes follow b2).
/// Returns operand text and extension byte count.
fn ea4(code: u8, word: bool, bytes: &[u8], pos: usize, le: bool) -> Option<(String, usize)> {
    match code {
        0..=3 => {
            let r = if word {
                REG16[code as usize]
            } else {
                REG8[code as usize]
            };
            Some((r.into(), 0))
        }
        4 | 5 => Some((AX[(code - 4) as usize].into(), 0)),
        6 | 7 => Some((format!("[{}]", AX[(code - 6) as usize]), 0)),
        8..=11 => {
            let base = AXSF[(code - 8) as usize];
            let d = *bytes.get(pos)?;
            if base == "fb" {
                Some((format!("{}[fb]", crate::model::fmt_imm(d as i8 as i64)), 1))
            } else {
                Some((format!("0x{d:02X}[{base}]"), 1))
            }
        }
        12..=14 => {
            let base = AX[(code - 12) as usize];
            let base = if code == 14 { "sb" } else { base };
            let d = rd16(bytes, pos, le)?;
            Some((format!("0x{d:04X}[{base}]"), 2))
        }
        _ => {
            let d = rd16(bytes, pos, le)?;
            Some((format!("0x{d:04X}"), 2))
        }
    }
}

fn imm(bytes: &[u8], pos: usize, word: bool, signed: bool, le: bool) -> Option<(String, usize)> {
    if word {
        let v = rd16(bytes, pos, le)?;
        let text = if signed {
            crate::model::fmt_imm(v as i16 as i64)
        } else {
            crate::model::fmt_imm(v as i64)
        };
        Some((format!("#{text}"), 2))
    } else {
        let v = *bytes.get(pos)?;
        let text = if signed {
            crate::model::fmt_imm(v as i8 as i64)
        } else {
            crate::model::fmt_imm(v as i64)
        };
        Some((format!("#{text}"), 1))
    }
}

fn rel_target(addr: u64, base: i64, disp: i64) -> u64 {
    (addr as i64 + base + disp) as u64
}

fn abs20(bytes: &[u8], pos: usize, le: bool) -> Option<u64> {
    let s = bytes.get(pos..pos + 3)?;
    let v = if le {
        s[0] as u32 | (s[1] as u32) << 8 | (s[2] as u32) << 16
    } else {
        ((s[0] as u32) << 16) | (s[1] as u32) << 8 | s[2] as u32
    };
    Some((v & 0xF_FFFF) as u64)
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let b0 = *bytes.first()?;
    let mk = |mnemonic: String,
              operands: String,
              kind: InstrKind,
              target: Option<u64>,
              n: usize|
     -> (Instruction, usize) {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), &mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    let word = b0 & 1 == 1;
    let size = if word { "w" } else { "b" };

    // One-byte forms.
    match b0 {
        0x04 => return Some(mk("nop".into(), String::new(), InstrKind::Nop, None, 1)),
        0x00 => return Some(mk("brk".into(), String::new(), InstrKind::Normal, None, 1)),
        0xf3 => return Some(mk("rts".into(), String::new(), InstrKind::Ret, None, 1)),
        0xfb => return Some(mk("reit".into(), String::new(), InstrKind::Ret, None, 1)),
        0xf6 => return Some(mk("into".into(), String::new(), InstrKind::Normal, None, 1)),
        _ => {}
    }
    // Short push/pop/inc/dec: bits2-0 = 010, bit3 selects the reg half.
    let short1 = |name: &str, word_form: bool| -> (Instruction, usize) {
        let reg = if word_form {
            AX[((b0 >> 3) & 1) as usize].to_string()
        } else {
            ["r0l", "r0h"][((b0 >> 3) & 1) as usize].to_string()
        };
        mk(
            format!("{name}.{}", if word_form { "w" } else { "b" }),
            reg,
            InstrKind::Normal,
            None,
            1,
        )
    };
    match b0 & 0xf7 {
        0x82 => return Some(short1("push", false)),
        0x92 => return Some(short1("pop", false)),
        0xc2 => return Some(short1("push", true)),
        0xd2 => return Some(short1("pop", true)),
        0xb2 => return Some(short1("inc", true)),
        0xf2 => return Some(short1("dec", true)),
        _ => {}
    }

    // jmp.b / jmp.w / jmp.a / jsr.w / jsr.a / jmps / jsrs.
    match b0 {
        0xfe => {
            let d = *bytes.get(1)? as i8 as i64;
            let t = rel_target(addr, 1, d);
            return Some(mk(
                "jmp.b".into(),
                format!("0x{t:X}"),
                InstrKind::Jump,
                Some(t),
                2,
            ));
        }
        0xf4 | 0xf5 => {
            let d = rd16(bytes, 1, le)? as i16 as i64;
            let t = rel_target(addr, 1, d);
            let (name, kind) = if b0 == 0xf4 {
                ("jmp.w", InstrKind::Jump)
            } else {
                ("jsr.w", InstrKind::Call)
            };
            return Some(mk(name.into(), format!("0x{t:X}"), kind, Some(t), 3));
        }
        0xfc | 0xfd => {
            let t = abs20(bytes, 1, le)?;
            let (name, kind) = if b0 == 0xfc {
                ("jmp.a", InstrKind::Jump)
            } else {
                ("jsr.a", InstrKind::Call)
            };
            return Some(mk(name.into(), format!("0x{t:05X}"), kind, Some(t), 4));
        }
        0xee | 0xef => {
            let v = *bytes.get(1)?;
            let (name, kind) = if b0 == 0xee {
                ("jmps", InstrKind::Jump)
            } else {
                ("jsrs", InstrKind::Call)
            };
            return Some(mk(
                name.into(),
                format!("#{}", crate::model::fmt_imm(v as i64)),
                kind,
                None,
                2,
            ));
        }
        _ => {}
    }
    // jmp.s: 0110 0ddd, unsigned disp3, target = addr + 2 + disp.
    if b0 & 0xf8 == 0x60 {
        let t = rel_target(addr, 2, (b0 & 7) as i64);
        return Some(mk(
            "jmp.s".into(),
            format!("0x{t:X}"),
            InstrKind::Jump,
            Some(t),
            1,
        ));
    }
    // Short conditional jumps: 0110 1ccc rel8, target = addr + 1 + rel8.
    if b0 & 0xf8 == 0x68 {
        const CND: [&str; 8] = ["geu", "gtu", "eq", "n", "ltu", "leu", "ne", "pz"];
        let d = *bytes.get(1)? as i8 as i64;
        let t = rel_target(addr, 1, d);
        return Some(mk(
            format!("j{}", CND[(b0 & 7) as usize]),
            format!("0x{t:X}"),
            InstrKind::CondJump,
            Some(t),
            2,
        ));
    }

    // 0x7C / 0x7D escape bytes.
    if b0 == 0x7c || b0 == 0x7d {
        let b1 = *bytes.get(1)?;
        let is_word = b0 == 0x7d;
        let sz = if is_word { "w" } else { "b" };
        match b1 {
            0xf2 if b0 == 0x7c => {
                let (im, n) = imm(bytes, 2, false, false, le)?;
                return Some(mk("enter".into(), im, InstrKind::Normal, None, 2 + n));
            }
            0xf2 if b0 == 0x7d => {
                return Some(mk(
                    "exitd".into(),
                    String::new(),
                    InstrKind::Normal,
                    None,
                    2,
                ));
            }
            0xf3 if b0 == 0x7d => {
                return Some(mk("wait".into(), String::new(), InstrKind::Normal, None, 2));
            }
            0xe2 => {
                let (im, n) = imm(bytes, 2, is_word, false, le)?;
                return Some(mk(format!("push.{sz}"), im, InstrKind::Normal, None, 2 + n));
            }
            _ => {}
        }
        if b0 == 0x7d && b1 & 0xf8 == 0xc8 {
            // Long conditional jump: 7D C8|cond3 rel8, base addr + 2.
            const CND3: [Option<&str>; 8] = [
                Some("le"),
                Some("o"),
                Some("ge"),
                None,
                Some("gt"),
                Some("no"),
                Some("lt"),
                None,
            ];
            let cond = CND3[(b1 & 7) as usize]?;
            let d = *bytes.get(2)? as i8 as i64;
            let t = rel_target(addr, 2, d);
            return Some(mk(
                format!("j{cond}"),
                format!("0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
                3,
            ));
        }
        return None;
    }

    // pushm / popm register lists.
    if b0 == 0xec || b0 == 0xed {
        let mask = *bytes.get(1)?;
        let order: [&str; 8] = if b0 == 0xec {
            ["r0", "r1", "r2", "r3", "a0", "a1", "sb", "fb"]
        } else {
            ["fb", "sb", "a1", "a0", "r3", "r2", "r1", "r0"]
        };
        let regs: Vec<&str> = order
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (0x80 >> i) != 0)
            .map(|(_, r)| *r)
            .collect();
        let name = if b0 == 0xec { "pushm" } else { "popm" };
        return Some(mk(
            name.into(),
            format!("({})", regs.join(", ")),
            InstrKind::Normal,
            None,
            2,
        ));
    }

    // 0xEB escape: int, ldc #imm, pushc/popc, fset/fclr.
    if b0 == 0xeb {
        let b1 = *bytes.get(1)?;
        if b1 >> 6 == 3 {
            let v = *bytes.get(2)? & 0x3f;
            return Some(mk(
                "int".into(),
                format!("#{}", crate::model::fmt_imm(v as i64)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        if b1 & 0x80 != 0 {
            return None;
        }
        let idx = ((b1 >> 4) & 7) as usize;
        match b1 & 0xf {
            0x0 if idx != 0 => {
                let (im, n) = imm(bytes, 2, true, false, le)?;
                return Some(mk(
                    "ldc".into(),
                    format!("{im}, {}", CREG[idx]),
                    InstrKind::Normal,
                    None,
                    2 + n,
                ));
            }
            0x2 if idx != 0 => {
                return Some(mk(
                    "pushc".into(),
                    CREG[idx].into(),
                    InstrKind::Normal,
                    None,
                    2,
                ));
            }
            0x3 if idx != 0 => {
                return Some(mk(
                    "popc".into(),
                    CREG[idx].into(),
                    InstrKind::Normal,
                    None,
                    2,
                ));
            }
            0x4 => {
                return Some(mk(
                    "fset".into(),
                    FLAG[idx].into(),
                    InstrKind::Normal,
                    None,
                    2,
                ));
            }
            0x5 => {
                return Some(mk(
                    "fclr".into(),
                    FLAG[idx].into(),
                    InstrKind::Normal,
                    None,
                    2,
                ));
            }
            _ => return None,
        }
    }

    // stc creg, dst / ldc src, creg (register form).
    if b0 == 0x7b || b0 == 0x7a {
        let b1 = *bytes.get(1)?;
        if b1 & 0x80 == 0 {
            return None;
        }
        let idx = ((b1 >> 4) & 7) as usize;
        if idx == 0 {
            return None;
        }
        let (text, n) = ea4(b1 & 0xf, true, bytes, 2, le)?;
        let operands = if b0 == 0x7b {
            format!("{}, {text}", CREG[idx])
        } else {
            format!("{text}, {}", CREG[idx])
        };
        let name = if b0 == 0x7b { "stc" } else { "ldc" };
        return Some(mk(name.into(), operands, InstrKind::Normal, None, 2 + n));
    }

    let b1 = *bytes.get(1)?;
    let s4 = b1 >> 4;
    let d4 = b1 & 0xf;
    let opc = b0 >> 1;

    // G-format src,dst ALU/mov group.
    let gname = match opc {
        0x39 => "mov",
        0x50 => "add",
        0x48 => "and",
        0x4c => "or",
        0x44 => "xor",
        0x54 => "sub",
        0x60 => "cmp",
        0x40 => "tst",
        0x58 => "adc",
        0x5c => "sbb",
        0x3c => "mul",
        0x38 => "mulu",
        _ => "",
    };
    if !gname.is_empty() {
        let (src, ns) = ea4(s4, word, bytes, 2, le)?;
        let (dst, nd) = ea4(d4, word, bytes, 2 + ns, le)?;
        return Some(mk(
            format!("{gname}.{size}"),
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            2 + ns + nd,
        ));
    }

    // G-format immediate group (0x3B): sub-opcode in b1 high nibble,
    // destination low nibble, immediate after destination extensions.
    if opc == 0x3b {
        let (name, signed) = match s4 {
            0x0 => ("tst", false),
            0x1 => ("xor", false),
            0x2 => ("and", false),
            0x3 => ("or", false),
            0x4 => ("add", true),
            0x5 => ("sub", true),
            0x6 => ("adc", true),
            0x7 => ("sbb", true),
            0x8 => ("cmp", true),
            0x9 => ("divx", true),
            0xc => ("divu", false),
            0xd => ("div", true),
            _ => return None,
        };
        let (dst, nd) = ea4(d4, word, bytes, 2, le)?;
        let (im, ni) = imm(bytes, 2 + nd, word, signed, le)?;
        return Some(mk(
            format!("{name}.{size}"),
            format!("{im}, {dst}"),
            InstrKind::Normal,
            None,
            2 + nd + ni,
        ));
    }

    // 0x3A group: mov #imm/dsp:8[sp], push/pop/neg/not single-dest.
    if opc == 0x3a {
        match s4 {
            0xc => {
                let (dst, nd) = ea4(d4, word, bytes, 2, le)?;
                let (im, ni) = imm(bytes, 2 + nd, word, false, le)?;
                return Some(mk(
                    format!("mov.{size}"),
                    format!("{im}, {dst}"),
                    InstrKind::Normal,
                    None,
                    2 + nd + ni,
                ));
            }
            0x4 | 0xd | 0x5 | 0x7 => {
                let (text, nd) = ea4(d4, word, bytes, 2, le)?;
                let name = match s4 {
                    0x4 => "push",
                    0xd => "pop",
                    0x5 => "neg",
                    _ => "not",
                };
                return Some(mk(
                    format!("{name}.{size}"),
                    text,
                    InstrKind::Normal,
                    None,
                    2 + nd,
                ));
            }
            0x3 | 0xb => {
                let (dst, nd) = ea4(d4, word, bytes, 2, le)?;
                let d = *bytes.get(2 + nd)? as i8;
                let sp = format!("{}[sp]", crate::model::fmt_imm(d as i64));
                let operands = if s4 == 0x3 {
                    format!("{dst}, {sp}")
                } else {
                    format!("{sp}, {dst}")
                };
                return Some(mk(
                    format!("mov.{size}"),
                    operands,
                    InstrKind::Normal,
                    None,
                    2 + nd + 1,
                ));
            }
            _ => return None,
        }
    }

    // Q-format imm4: add/cmp/mov, signed imm4 in b1 high nibble.
    let qname = match opc {
        0x64 => "add",
        0x68 => "cmp",
        0x6c => "mov",
        _ => "",
    };
    if !qname.is_empty() {
        let im4 = ((b1 >> 4) as i8) << 4 >> 4;
        let (dst, nd) = ea4(d4, word, bytes, 2, le)?;
        return Some(mk(
            format!("{qname}.{size}"),
            format!("#{}, {dst}", crate::model::fmt_imm(im4 as i64)),
            InstrKind::Normal,
            None,
            2 + nd,
        ));
    }

    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) => {
                out.push(ins);
                off += n.max(1);
            }
            None => {
                out.push(Instruction::new(
                    addr,
                    vec![bytes[off]],
                    ".inst",
                    &format!("{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
