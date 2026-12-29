//! Renesas RX subset decoder: variable-length instructions (1 byte and
//! up), registers `r0`-`r15`.
//!
//! Encoding (binutils `opcodes/rx-decode.opc` and the generated
//! `opcodes/rx-decode.c`, condition codes in `include/opcode/rx.h`:
//! https://github.com/redox-os/binutils-gdb/blob/master/opcodes/rx-decode.opc):
//! - The generic three-byte `mov` (`11sz sd ss rsrc rdst`) and the
//!   `1111 10sd` immediate form carry a 2-bit size (`sz`: 0=`b`,
//!   1=`w`, 2=`l`) and 2-bit displacement types (`sd`/`ss`:
//!   0=`[reg]`, 1=`[reg+disp8]`, 2=`[reg+disp16]`, 3=register), with
//!   displacements scaled by 1/2/4 for byte/word/long (`rx_disp`).
//! - Short `mov`/`movu` forms (`10sz ...` / `1011 ...`) encode a
//!   5-bit displacement split as `dsp:2:a:b` in the first two bytes.
//! - Branches are PC-relative to the branch instruction itself, as
//!   the decoder's `DC(pc + disp)` entries compute them (`bra.s`
//!   uses the `dsp3map` table `{8,9,10,3,4,5,6,7}`).
//! - Multi-byte immediates/displacements are little-endian when
//!   `le` is set and big-endian otherwise, following the two
//!   `RX_OPCODE_BIG_ENDIAN` branches of `immediate()`/`rx_disp()`.
//!
//! Covered: nop/rts/rtsd/brk, `bra`/`b<cond>` (`.s`/`.b`/`.w`) and
//! `bra.a`/`bsr.w`/`bsr.a`, register `jmp`/`jsr`/`bra.l`/`bsr.l`,
//! generic and short `mov`/`movu` (register, memory, immediate,
//! pre/post-inc-dec), `pushm`/`popm`/`push`/`pop`, the 4-bit and
//! sign-extended immediate ALU forms and the register/memory ALU
//! forms of add/sub/cmp/and/or/xor/mul (plus adc/sbb/abs/tst/max/
//! min/emul/div family via the `FD` escape and the three-register
//! `FF` forms), `shll`/`shar`/`shlr` by immediate, and `bset`/
//! `bclr`/`btst` by immediate. Float/double, DSP, string and
//! control-register forms are not decoded and fall back to `.inst`
//! at width 1.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct RxIsa;
//! impl Isa for RxIsa {
//!     fn id(&self) -> &'static str { "rx" }
//!     fn name(&self) -> &'static str { "Renesas RX" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         rx::sweep(bytes, base, true)
//!     }
//! }
//! // in names(): ("rx", "Renesas RX"), no "(stub)" suffix.
//! ```

use crate::model::{InstrKind, Instruction};

const CONDS: [&str; 16] = [
    "eq", "ne", "c", "nc", "gtu", "leu", "pz", "n", "ge", "lt", "gt", "le", "o", "no", "always",
    "never",
];
const BWL: [&str; 3] = ["b", "w", "l"];
const DSP3: [i64; 8] = [8, 9, 10, 3, 4, 5, 6, 7];

fn reg(n: u8) -> String {
    format!("r{}", n & 15)
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

fn pscale(sz: u8) -> i64 {
    [1, 2, 4][(sz & 3) as usize]
}

fn mem_disp(r: u8, disp: i64) -> String {
    if disp == 0 {
        format!("[{}]", reg(r))
    } else {
        format!("[{}+{}]", reg(r), crate::model::fmt_imm(disp))
    }
}

/// Displacement operand (`rx_disp`): type 0=`[reg]`, 1=disp8,
/// 2=disp16, 3=register. Returns (text, bytes consumed).
fn disp_op(
    bytes: &[u8],
    pos: usize,
    typ: u8,
    r: u8,
    scale: i64,
    le: bool,
) -> Option<(String, usize)> {
    match typ {
        3 => Some((reg(r), 0)),
        0 => Some((format!("[{}]", reg(r)), 0)),
        1 => {
            let d = *bytes.get(pos)? as i64 * scale;
            Some((mem_disp(r, d), 1))
        }
        2 => {
            let lo = *bytes.get(pos)? as u64;
            let hi = *bytes.get(pos + 1)? as u64;
            let v = if le { lo | hi << 8 } else { lo << 8 | hi };
            Some((mem_disp(r, v as i64 * scale), 2))
        }
        _ => None,
    }
}

fn imm_len(im: u8) -> usize {
    [4, 1, 2, 3][(im & 3) as usize]
}

/// Immediate field (`immediate()`): im 0=4 bytes, 1=1, 2=2, 3=3,
/// sign-extended when `sign` is set.
fn imm_op(bytes: &[u8], pos: usize, im: u8, sign: bool, le: bool) -> Option<(i64, usize)> {
    let n = imm_len(im);
    let mut v: u64 = 0;
    for i in 0..n {
        let byte = *bytes.get(pos + i)? as u64;
        if le {
            v |= byte << (8 * i);
        } else {
            v = (v << 8) | byte;
        }
    }
    let v = if sign {
        sx(v, (8 * n) as u32)
    } else {
        v as i64
    };
    Some((v, n))
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let b0 = *bytes.get(0)?;
    let mk =
        |mnemonic: String, operands: String, kind: InstrKind, target: Option<u64>, len: usize| {
            let mut i = Instruction::new(addr, bytes[..len].to_vec(), &mnemonic, &operands);
            i.kind = kind;
            i.target = target;
            (i, len)
        };
    let tgt = |disp: i64| -> u64 { (addr as i64 + disp) as u64 };

    match b0 {
        0x00 => return Some(mk("brk".into(), String::new(), InstrKind::Normal, None, 1)),
        0x01 => return Some(mk("dbt".into(), String::new(), InstrKind::Normal, None, 1)),
        0x02 => return Some(mk("rts".into(), String::new(), InstrKind::Ret, None, 1)),
        0x03 => return Some(mk("nop".into(), String::new(), InstrKind::Nop, None, 1)),
        0x04 | 0x05 => {
            let (disp, _) = imm_op(bytes, 1, 3, true, le)?;
            let t = tgt(disp);
            let (name, kind) = if b0 == 0x04 {
                ("bra.a", InstrKind::Jump)
            } else {
                ("bsr.a", InstrKind::Call)
            };
            return Some(mk(name.into(), format!("0x{t:X}"), kind, Some(t), 4));
        }
        0x08..=0x0F => {
            let t = tgt(DSP3[(b0 & 7) as usize]);
            return Some(mk(
                "bra.s".into(),
                format!("0x{t:X}"),
                InstrKind::Jump,
                Some(t),
                1,
            ));
        }
        0x10..=0x17 => {
            let t = tgt(DSP3[(b0 & 7) as usize]);
            let name = format!("b{}.s", CONDS[((b0 >> 3) & 1) as usize]);
            return Some(mk(
                name,
                format!("0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
                1,
            ));
        }
        0x20..=0x2F => {
            let (disp, _) = imm_op(bytes, 1, 1, true, le)?;
            let t = tgt(disp);
            if b0 == 0x2E {
                return Some(mk(
                    "bra.b".into(),
                    format!("0x{t:X}"),
                    InstrKind::Jump,
                    Some(t),
                    2,
                ));
            }
            let name = format!("b{}.b", CONDS[(b0 & 15) as usize]);
            return Some(mk(
                name,
                format!("0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
                2,
            ));
        }
        0x38 | 0x39 => {
            let (disp, _) = imm_op(bytes, 1, 2, true, le)?;
            let t = tgt(disp);
            let (name, kind) = if b0 == 0x38 {
                ("bra.w", InstrKind::Jump)
            } else {
                ("bsr.w", InstrKind::Call)
            };
            return Some(mk(name.into(), format!("0x{t:X}"), kind, Some(t), 3));
        }
        0x3C | 0x3D => {
            let (disp, _) = imm_op(bytes, 1, 2, true, le)?;
            let t = tgt(disp);
            let name = format!("b{}.w", CONDS[(b0 & 1) as usize]);
            return Some(mk(
                name,
                format!("0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
                3,
            ));
        }
        _ => {}
    }

    // 4-bit immediate ALU/mov forms (0110 00xx / 0110 01xx) and rtsd.
    if (0x60..=0x66).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let immm = b1 >> 4;
        let rdst = b1 & 15;
        if b0 == 0x63 && immm == 1 && rdst == 0 {
            return Some(mk("nop".into(), String::new(), InstrKind::Nop, None, 2));
        }
        let name = match b0 {
            0x60 => "sub",
            0x61 => "cmp",
            0x62 => "add",
            0x63 => "mul",
            0x64 => "and",
            0x65 => "or",
            _ => "mov",
        };
        return Some(mk(
            name.into(),
            format!("#{}, {}", crate::model::fmt_imm(immm as i64), reg(rdst)),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if b0 == 0x67 {
        let v = *bytes.get(1)?;
        return Some(mk(
            "rtsd".into(),
            format!("#{}", crate::model::fmt_imm(v as i64 * 4)),
            InstrKind::Ret,
            None,
            2,
        ));
    }
    // shll/shar/shlr #imm5, rdst (0110 100i / 101i / 110i).
    if (0x68..=0x6D).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let shift = ((b0 & 1) as i64) * 16 + (b1 >> 4) as i64;
        let name = match b0 & 0xFE {
            0x68 => "shlr",
            0x6A => "shar",
            _ => "shll",
        };
        return Some(mk(
            name.into(),
            format!("#{}, {}", crate::model::fmt_imm(shift), reg(b1 & 15)),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if b0 == 0x6E || b0 == 0x6F {
        let b1 = *bytes.get(1)?;
        let name = if b0 == 0x6E { "pushm" } else { "popm" };
        return Some(mk(
            name.into(),
            format!("{}-{}", reg(b1 >> 4), reg(b1 & 15)),
            InstrKind::Normal,
            None,
            2,
        ));
    }

    // Sign-extended immediate ALU (0111 00im add / 0111 01im and/or/cmp/mul).
    if (0x70..=0x77).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let im = b0 & 3;
        if b0 < 0x74 {
            let (v, n) = imm_op(bytes, 2, im, true, le)?;
            return Some(mk(
                "add".into(),
                format!(
                    "#{}, {}, {}",
                    crate::model::fmt_imm(v),
                    reg(b1 >> 4),
                    reg(b1 & 15)
                ),
                InstrKind::Normal,
                None,
                2 + n,
            ));
        }
        let top = b1 >> 4;
        let rdst = b1 & 15;
        // mov/cmp by unsigned imm8 are the dedicated 0x75 forms.
        if b0 == 0x75 && top == 4 {
            let v = *bytes.get(2)?;
            return Some(mk(
                "mov".into(),
                format!("#{}, {}", crate::model::fmt_imm(v as i64), reg(rdst)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        if b0 == 0x75 && top == 5 {
            let v = *bytes.get(2)?;
            return Some(mk(
                "cmp".into(),
                format!("#{}, {}", crate::model::fmt_imm(v as i64), reg(rdst)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        let name = match top {
            0 => "cmp",
            1 => "mul",
            2 => "and",
            3 => "or",
            _ => return None,
        };
        let (v, n) = imm_op(bytes, 2, im, true, le)?;
        if name == "mul" && v == 1 && rdst == 0 && im != 1 {
            return Some(mk("nop".into(), String::new(), InstrKind::Nop, None, 2 + n));
        }
        return Some(mk(
            name.into(),
            format!("#{}, {}", crate::model::fmt_imm(v), reg(rdst)),
            InstrKind::Normal,
            None,
            2 + n,
        ));
    }

    // bset/bclr/btst #imm5, rdst (0111 100b / 101b / 110b).
    if (0x78..=0x7D).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let bit = ((b0 & 1) as u8) * 16 + (b1 >> 4);
        let name = match b0 & 0xFE {
            0x78 => "bset",
            0x7A => "bclr",
            _ => "btst",
        };
        return Some(mk(
            name.into(),
            format!("#{}, {}", crate::model::fmt_imm(bit as i64), reg(b1 & 15)),
            InstrKind::Normal,
            None,
            2,
        ));
    }

    // 0111 1110 single-register ops and push/pop.
    if b0 == 0x7E {
        let b1 = *bytes.get(1)?;
        if b1 >= 0x80 && b1 < 0xE0 {
            let sz = (b1 >> 4) & 3;
            let rdst = b1 & 15;
            if sz == 3 {
                return Some(mk("pop".into(), reg(rdst), InstrKind::Normal, None, 2));
            }
            return Some(mk(
                format!("push.{}", BWL[sz as usize]),
                reg(rdst),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        let name = match b1 >> 4 {
            0x0 => "not",
            0x1 => "neg",
            0x2 => "abs",
            0x3 => "sat",
            0x4 => "rorc",
            0x5 => "rolc",
            _ => return None,
        };
        return Some(mk(name.into(), reg(b1 & 15), InstrKind::Normal, None, 2));
    }

    // 0111 1111 jmp/jsr/bra.l/bsr.l by register.
    if b0 == 0x7F {
        let b1 = *bytes.get(1)?;
        let (name, kind) = match b1 >> 4 {
            0x0 => ("jmp", InstrKind::Jump),
            0x1 => ("jsr", InstrKind::Call),
            0x4 => ("bra.l", InstrKind::Jump),
            0x5 => ("bsr.l", InstrKind::Call),
            _ => return None,
        };
        return Some(mk(name.into(), reg(b1 & 15), kind, None, 2));
    }

    // Register/memory ALU via SP source (0100 oo ss / 0101 0o ss).
    if (0x40..=0x57).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let ss = b0 & 3;
        let rsrc = b1 >> 4;
        let rdst = b1 & 15;
        let name = if b0 < 0x50 {
            match (b0 >> 2) & 3 {
                0 => "sub",
                1 => "cmp",
                2 => "add",
                _ => "mul",
            }
        } else if b0 & 4 == 0 {
            "and"
        } else {
            "or"
        };
        let (src, n) = disp_op(bytes, 2, ss, rsrc, 1, le)?;
        return Some(mk(
            name.into(),
            format!("{src}, {}", reg(rdst)),
            InstrKind::Normal,
            None,
            2 + n,
        ));
    }

    // movu with SP source (0101 1s ss).
    if (0x58..=0x5F).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let s = (b0 >> 2) & 1;
        let ss = b0 & 3;
        let (src, n) = disp_op(bytes, 2, ss, b1 >> 4, pscale(s), le)?;
        return Some(mk(
            format!("movu.{}", BWL[s as usize]),
            format!("{src}, {}", reg(b1 & 15)),
            InstrKind::Normal,
            None,
            2 + n,
        ));
    }

    // Short mov/movu (10sz ... and 1011 w ...), 3-bit registers.
    if (0x80..=0xBF).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let dsp = (b0 & 7) as i64;
        let a = ((b1 >> 7) & 1) as i64;
        let reg1 = (b1 >> 4) & 7;
        let bbit = ((b1 >> 3) & 1) as i64;
        let reg2 = b1 & 7;
        let disp5 = dsp * 4 + a * 2 + bbit;
        if b0 >= 0xB0 {
            let w = (b0 >> 3) & 1;
            let d = disp5 * pscale(w);
            return Some(mk(
                format!("movu.{}", BWL[w as usize]),
                format!("{}, {}", mem_disp(reg1, d), reg(reg2)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        let sz = (b0 >> 4) & 3;
        let d = disp5 * pscale(sz);
        let (name, ops) = if b0 & 0x08 != 0 {
            (
                format!("mov.{}", BWL[sz as usize]),
                format!("{}, {}", mem_disp(reg1, d), reg(reg2)),
            )
        } else {
            (
                format!("mov.{}", BWL[sz as usize]),
                format!("{}, {}", reg(reg2), mem_disp(reg1, d)),
            )
        };
        return Some(mk(name, ops, InstrKind::Normal, None, 2));
    }

    // Generic mov (11sz sd ss), C0-EF (sz != 3).
    if (0xC0..=0xEF).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let sz = (b0 >> 4) & 3;
        let sd = (b0 >> 2) & 3;
        let ss = b0 & 3;
        let rsrc = b1 >> 4;
        let rdst = b1 & 15;
        let scale = pscale(sz);
        let (src, dst, len) = if ss == 3 && sd != 3 {
            let (dst, n) = disp_op(bytes, 2, sd, rsrc, scale, le)?;
            (reg(rdst), dst, 2 + n)
        } else {
            let (src, n1) = disp_op(bytes, 2, ss, rsrc, scale, le)?;
            let (dst, n2) = disp_op(bytes, 2 + n1, sd, rdst, scale, le)?;
            (src, dst, 2 + n1 + n2)
        };
        return Some(mk(
            format!("mov.{}", BWL[sz as usize]),
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            len,
        ));
    }

    // mov #imm, dst (1111 10sd ...), F8-FB.
    if (0xF8..=0xFB).contains(&b0) {
        let b1 = *bytes.get(1)?;
        let sd = b0 & 3;
        let rdst = b1 >> 4;
        let im = (b1 >> 2) & 3;
        let sz = b1 & 3;
        if sz == 3 {
            return None;
        }
        let (dst, nd) = disp_op(bytes, 2, sd, rdst, pscale(sz), le)?;
        let unsigned = (im == 1 && sz == 0) || (im == 2 && sz == 1) || (im == 0 && sz == 2);
        let (v, n) = imm_op(bytes, 2 + nd, im, !unsigned, le)?;
        return Some(mk(
            format!("mov.{}", BWL[sz as usize]),
            format!("#{}, {dst}", crate::model::fmt_imm(v)),
            InstrKind::Normal,
            None,
            2 + nd + n,
        ));
    }

    // FC escape: register adc/sbb/abs, xor/tst with SP source.
    if b0 == 0xFC {
        let b1 = *bytes.get(1)?;
        match b1 >> 2 {
            0b001101 | 0b001100 => {
                let b2 = *bytes.get(2)?;
                let ss = b1 & 3;
                let name = if b1 >> 2 == 0b001101 { "xor" } else { "tst" };
                let (src, n) = disp_op(bytes, 3, ss, b2 >> 4, 1, le)?;
                return Some(mk(
                    name.into(),
                    format!("{src}, {}", reg(b2 & 15)),
                    InstrKind::Normal,
                    None,
                    3 + n,
                ));
            }
            _ => {}
        }
        if matches!(b1, 0x03 | 0x0B | 0x0F) {
            let b2 = *bytes.get(2)?;
            let name = match b1 {
                0x03 => "sbb",
                0x0B => "adc",
                _ => "abs",
            };
            return Some(mk(
                name.into(),
                format!("{}, {}", reg(b2 >> 4), reg(b2 & 15)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        return None;
    }

    // FD escape: mov/movu pre/post forms and immediate ALU family.
    if b0 == 0xFD {
        let b1 = *bytes.get(1)?;
        if b1 & 0xF8 == 0x20 && b1 & 0x08 == 0 {
            let p = (b1 >> 2) & 1;
            let sz = b1 & 3;
            if sz == 3 {
                return None;
            }
            let b2 = *bytes.get(2)?;
            let dst = if p == 1 {
                format!("[-{}]", reg(b2 >> 4))
            } else {
                format!("[{}+]", reg(b2 >> 4))
            };
            return Some(mk(
                format!("mov.{}", BWL[sz as usize]),
                format!("{}, {dst}", reg(b2 & 15)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        if b1 & 0xF8 == 0x28 || b1 & 0xF8 == 0x38 {
            let movu = b1 & 0xF8 == 0x38;
            let p = (b1 >> 2) & 1;
            let sz = b1 & 3;
            if sz == 3 || (movu && sz == 2) {
                return None;
            }
            let b2 = *bytes.get(2)?;
            let src = if p == 1 {
                format!("[-{}]", reg(b2 >> 4))
            } else {
                format!("[{}+]", reg(b2 >> 4))
            };
            let name = if movu {
                format!("movu.{}", BWL[sz as usize])
            } else {
                format!("mov.{}", BWL[sz as usize])
            };
            return Some(mk(
                name,
                format!("{src}, {}", reg(b2 & 15)),
                InstrKind::Normal,
                None,
                3,
            ));
        }
        if b1 & 0xF3 == 0x70 {
            let im = (b1 >> 2) & 3;
            let b2 = *bytes.get(2)?;
            let name = match b2 >> 4 {
                0x2 => "adc",
                0x4 => "max",
                0x5 => "min",
                0x6 => "emul",
                0x7 => "emulu",
                0x8 => "div",
                0x9 => "divu",
                0xC => "tst",
                0xD => "xor",
                0xE => "stz",
                0xF => "stnz",
                _ => return None,
            };
            let (v, n) = imm_op(bytes, 3, im, true, le)?;
            return Some(mk(
                name.into(),
                format!("#{}, {}", crate::model::fmt_imm(v), reg(b2 & 15)),
                InstrKind::Normal,
                None,
                3 + n,
            ));
        }
        return None;
    }

    // FF escape: three-register integer ALU.
    if b0 == 0xFF {
        let b1 = *bytes.get(1)?;
        let b2 = *bytes.get(2)?;
        let name = match b1 >> 4 {
            0x0 => "sub",
            0x2 => "add",
            0x3 => "mul",
            0x4 => "and",
            0x5 => "or",
            0x6 => "xor",
            _ => return None,
        };
        return Some(mk(
            name.into(),
            format!("{}, {}, {}", reg(b2 >> 4), reg(b2 & 15), reg(b1 & 15)),
            InstrKind::Normal,
            None,
            3,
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
                    bytes[off..off + 1].to_vec(),
                    ".inst",
                    &format!("{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
