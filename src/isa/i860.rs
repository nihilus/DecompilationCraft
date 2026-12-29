//! Intel i860 subset decoder: 32-bit fixed-length instructions.
//!
//! Fields and opcode patterns are from binutils
//! `include/opcode/i860.h` (match/lose table) and `opcodes/i860-dis.c`:
//! - opcode is bits 31-26; bit 26 is the immediate flag `I`;
//! - src1 = bits 15-11, src2 = bits 25-21, dest = bits 20-16
//!   (floating-point dest uses the same field);
//! - 16-bit immediate is bits 15-0, sign-extended except for the
//!   bitwise ops (and/or/xor family), which print it unsigned hex;
//! - load/store immediates are alignment-masked per size
//!   (ld.s `&0xfffe`, ld.l `&0xfffc`, fld.d `&0xfff8`, fld.q
//!   `&0xfff0`); store offsets are split: high 5 bits in the dest
//!   field (bits 20-16), low 11 bits in bits 10-0, then masked;
//! - CTRL branches (br/call/bc/bnc) use the 26-bit lbroff:
//!   target = pc+4+(sign_ext26(bits 25-0)<<2); bte/btne/bla use
//!   the split 16-bit sbroff the same way;
//! - core escape (opcode 010011) sub-opcodes are bits 4-0:
//!   1 lock, 2 calli, 4 intovr, 7 unlock; FP escape (010010)
//!   rows below are the match/lose pairs for the basic ops, and
//!   bit 9 set prefixes `d.` (dual) per i860-dis.c;
//! - instructions are fetched little-endian (`bfd_getl32` in
//!   i860-dis.c); `le = false` decodes big-endian words instead.
//!
//! Integer registers print as `sp`/`fp` for r2/r3 (grnames in
//! i860-dis.c), control registers from crnames. `nop` is exactly
//! shl r0,r0,r0 (0xA0000000); `fnop` is shrd r0,r0,r0. There are
//! no jmp/jal/blink mnemonics in binutils i860 - the real names
//! are bri (branch indirect), calli, br and call. Unlisted forms
//! (most FP escape ops, XP-only ops, reserved patterns) are
//! `.inst` words.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn ins(
    addr: u64,
    w: u32,
    mn: &str,
    ops: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut i = Instruction::new(addr, w.to_le_bytes().to_vec(), mn, ops);
    i.kind = kind;
    i.target = target;
    i
}

fn gr(n: u32) -> String {
    match n & 31 {
        2 => "sp".to_string(),
        3 => "fp".to_string(),
        v => format!("r{v}"),
    }
}

fn fr(n: u32) -> String {
    format!("f{}", n & 31)
}

const CR: [&str; 16] = [
    "fir", "psr", "dirbase", "db", "fsr", "epsr", "bear", "ccr", "p0", "p1", "p2", "p3", "--",
    "--", "--", "--",
];

fn sx(v: u32, bits: u32) -> i64 {
    let s = 32 - bits;
    (((v << s) as i32) >> s) as i64
}

/// FP escape subset: (name, match, lose, args) from i860.h.
/// args letters per i860-dis.c: e=fsrc1, f=fsrc2, g=fdest, d=idest.
const FP: [(&str, u32, u32, &str); 20] = [
    ("fmul.ss", 0x4800_0020, 0xb400_05df, "e,f,g"),
    ("fmul.sd", 0x4800_00a0, 0xb400_055f, "e,f,g"),
    ("fmul.dd", 0x4800_01a0, 0xb400_045f, "e,f,g"),
    ("fadd.ss", 0x4800_0030, 0xb400_05cf, "e,f,g"),
    ("fadd.sd", 0x4800_00b0, 0xb400_054f, "e,f,g"),
    ("fadd.dd", 0x4800_01b0, 0xb400_044f, "e,f,g"),
    ("fsub.ss", 0x4800_0031, 0xb400_05ce, "e,f,g"),
    ("fsub.sd", 0x4800_00b1, 0xb400_054e, "e,f,g"),
    ("fsub.dd", 0x4800_01b1, 0xb400_044e, "e,f,g"),
    ("frcp.ss", 0x4800_0022, 0xb400_05dd, "f,g"),
    ("frcp.sd", 0x4800_00a2, 0xb400_055d, "f,g"),
    ("frcp.dd", 0x4800_01a2, 0xb400_045d, "f,g"),
    ("famov.ss", 0x4800_0033, 0xb400_05cc, "e,g"),
    ("famov.sd", 0x4800_00b3, 0xb400_054c, "e,g"),
    ("famov.dd", 0x4800_01b3, 0xb400_044c, "e,g"),
    ("famov.ds", 0x4800_0133, 0xb400_04cc, "e,g"),
    ("fix.sd", 0x4800_00b2, 0xb400_054d, "e,g"),
    ("fix.dd", 0x4800_01b2, 0xb400_044d, "e,g"),
    ("ftrunc.sd", 0x4800_00ba, 0xb400_0545, "e,g"),
    ("fxfr", 0x4800_0040, 0xb400_05bf, "e,d"),
];

pub fn decode_word(w: u32, addr: u64) -> Option<Instruction> {
    if w == 0xa000_0000 {
        return Some(ins(addr, w, "nop", "", InstrKind::Nop, None));
    }
    if w == 0xb000_0000 {
        return Some(ins(addr, w, "fnop", "", InstrKind::Nop, None));
    }
    let op = w >> 26;
    let src2 = (w >> 21) & 31;
    let dest = (w >> 16) & 31;
    let src1 = (w >> 11) & 31;
    let imm16 = w & 0xffff;
    let simm = sx(imm16, 16);
    // Split store offset: bits 20-16 high, bits 10-0 low (i860-dis 'S/T/U').
    let split = |mask: u32| sx((((w >> 5) & 0xf800) | (w & 0x7ff)) & mask, 16);
    // sbroff split branch offset, PC-relative <<2 (i860-dis 'r').
    let sbroff_target = |a: u64| -> u64 {
        let v = sx(((w >> 5) & 0xf800) | (w & 0x7ff), 16);
        (a as i64 + 4 + (v << 2)) as u64
    };
    let lbroff_target = |a: u64| -> u64 {
        let v = sx(w & 0x03ff_ffff, 26);
        (a as i64 + 4 + (v << 2)) as u64
    };
    let r1 = gr(src1);
    let r2 = gr(src2);
    let rd = gr(dest);
    let alu3 = |mn: &str, w: u32, addr: u64| {
        if w >> 26 & 1 == 1 {
            ins(
                addr,
                w,
                mn,
                &format!(
                    "{}, {}, {}",
                    fmt_imm(sx(w & 0xffff, 16)),
                    gr(src2),
                    gr(dest)
                ),
                InstrKind::Normal,
                None,
            )
        } else {
            ins(
                addr,
                w,
                mn,
                &format!("{}, {}, {}", gr(src1), gr(src2), gr(dest)),
                InstrKind::Normal,
                None,
            )
        }
    };

    match op {
        // ld.b reg / ld.b #imm
        0x00 | 0x01 => {
            let ops = if op == 1 {
                format!("{}({}), {}", fmt_imm(simm), r2, rd)
            } else {
                format!("{}({}), {}", r1, r2, rd)
            };
            Some(ins(addr, w, "ld.b", &ops, InstrKind::Normal, None))
        }
        // ixfr isrc1,fdest
        0x02 => Some(ins(
            addr,
            w,
            "ixfr",
            &format!("{}, {}", r1, fr(dest)),
            InstrKind::Normal,
            None,
        )),
        // ld.s / ld.l (bit0 selects .l), reg and imm forms
        0x04 | 0x05 => {
            let long = w & 1 == 1;
            let mn = if long { "ld.l" } else { "ld.s" };
            let ops = if op == 5 {
                let m = if long { 0xfffc } else { 0xfffe };
                format!("{}({}), {}", fmt_imm(sx(imm16 & m, 16)), r2, rd)
            } else {
                format!("{}({}), {}", r1, r2, rd)
            };
            Some(ins(addr, w, mn, &ops, InstrKind::Normal, None))
        }
        // st.b isrc1,#imm(src2) (split offset)
        0x03 => Some(ins(
            addr,
            w,
            "st.b",
            &format!("{}, {}({})", r1, fmt_imm(split(0x7ff)), r2),
            InstrKind::Normal,
            None,
        )),
        // st.s / st.l
        0x07 => {
            let mn = if w & 1 == 1 { "st.l" } else { "st.s" };
            let m = if w & 1 == 1 { 0x7fc } else { 0x7fe };
            Some(ins(
                addr,
                w,
                mn,
                &format!("{}, {}({})", r1, fmt_imm(split(m)), r2),
                InstrKind::Normal,
                None,
            ))
        }
        // fld reg/imm, fst reg/imm: size bits 2-1 (0=.d 1=.l 2=.q), bit0 = ++
        0x08 | 0x09 | 0x0a | 0x0b => {
            let sz = (w >> 1) & 3;
            let sfx = match sz {
                0 => ".d",
                1 => ".l",
                2 => ".q",
                _ => return None,
            };
            let inc = if w & 1 == 1 { "++" } else { "" };
            let base = match op {
                0x08 | 0x09 => "fld",
                _ => "fst",
            };
            let imm = op & 1 == 1;
            let m = match sz {
                0 => 0xfff8u32,
                1 => 0xfffc,
                _ => 0xfff0,
            };
            let addr_text = if imm {
                format!("{}({}){}", fmt_imm(sx(imm16 & m, 16)), r2, inc)
            } else {
                format!("{}({}){}", r1, r2, inc)
            };
            let ops = if base == "fld" {
                format!("{}, {}", addr_text, fr(dest))
            } else {
                format!("{}, {}", fr(dest), addr_text)
            };
            Some(ins(
                addr,
                w,
                &format!("{base}{sfx}"),
                &ops,
                InstrKind::Normal,
                None,
            ))
        }
        // ld.c csrc,idest (control reg is src2 field & 0xf)
        0x0c => Some(ins(
            addr,
            w,
            "ld.c",
            &format!("{}, {}", CR[(src2 & 15) as usize], rd),
            InstrKind::Normal,
            None,
        )),
        // flush #imm(src2)[++] - size bits 2-1 must be 10
        0x0d => {
            if (w >> 1) & 3 != 2 {
                return None;
            }
            let inc = if w & 1 == 1 { "++" } else { "" };
            Some(ins(
                addr,
                w,
                "flush",
                &format!("{}({}){}", fmt_imm(sx(imm16 & 0xfff8, 16)), r2, inc),
                InstrKind::Normal,
                None,
            ))
        }
        // st.c isrc1,csrc
        0x0e => Some(ins(
            addr,
            w,
            "st.c",
            &format!("{}, {}", r1, CR[(src2 & 15) as usize]),
            InstrKind::Normal,
            None,
        )),
        // pst.d fdest,#imm(src2)[++] (imm form only, .d)
        0x0f => {
            if (w >> 1) & 3 != 0 {
                return None;
            }
            let inc = if w & 1 == 1 { "++" } else { "" };
            Some(ins(
                addr,
                w,
                "pst.d",
                &format!(
                    "{}, {}({}){}",
                    fr(dest),
                    fmt_imm(sx(imm16 & 0xfff8, 16)),
                    r2,
                    inc
                ),
                InstrKind::Normal,
                None,
            ))
        }
        // bri isrc1 (branch indirect, delayed)
        0x10 => Some(ins(addr, w, "bri", &r1, InstrKind::Jump, None)),
        // trap isrc1,isrc2,idest
        0x11 => Some(ins(
            addr,
            w,
            "trap",
            &format!("{r1}, {r2}, {rd}"),
            InstrKind::Normal,
            None,
        )),
        // FP escape: subset table; bit9 = dual (d. prefix)
        0x12 => {
            for &(name, m, lose, args) in FP.iter() {
                let bare = w & !0x200;
                if bare & m == m && bare & lose == 0 {
                    let e = fr(src1);
                    let f = fr(src2);
                    let g = fr(dest);
                    let d = gr(dest);
                    let ops = match args {
                        "e,f,g" => format!("{e}, {f}, {g}"),
                        "f,g" => format!("{f}, {g}"),
                        "e,d" => format!("{e}, {d}"),
                        _ => format!("{e}, {g}"),
                    };
                    let mn = if w & 0x200 != 0 {
                        format!("d.{name}")
                    } else {
                        name.to_string()
                    };
                    return Some(ins(addr, w, &mn, &ops, InstrKind::Normal, None));
                }
            }
            None
        }
        // core escape: low 5 bits select
        0x13 => match w & 31 {
            1 => Some(ins(addr, w, "lock", "", InstrKind::Normal, None)),
            2 => Some(ins(addr, w, "calli", &r1, InstrKind::Call, None)),
            4 => Some(ins(addr, w, "intovr", "", InstrKind::Normal, None)),
            7 => Some(ins(addr, w, "unlock", "", InstrKind::Normal, None)),
            _ => None,
        },
        // btne/bte reg and #const5 forms, sbroff target
        0x14 | 0x16 => {
            let mn = if op == 0x14 { "btne" } else { "bte" };
            let t = sbroff_target(addr);
            Some(ins(
                addr,
                w,
                mn,
                &format!("{r1}, {r2}, 0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
            ))
        }
        0x15 | 0x17 => {
            let mn = if op == 0x15 { "btne" } else { "bte" };
            let t = sbroff_target(addr);
            Some(ins(
                addr,
                w,
                mn,
                &format!("{}, {}, 0x{t:X}", src1, r2),
                InstrKind::CondJump,
                Some(t),
            ))
        }
        // pfld reg/imm (same size bits as fld)
        0x18 | 0x19 => {
            let sz = (w >> 1) & 3;
            let sfx = match sz {
                0 => ".d",
                1 => ".l",
                2 => ".q",
                _ => return None,
            };
            let inc = if w & 1 == 1 { "++" } else { "" };
            let m = match sz {
                0 => 0xfff8u32,
                1 => 0xfffc,
                _ => 0xfff0,
            };
            let addr_text = if op == 0x19 {
                format!("{}({}){}", fmt_imm(sx(imm16 & m, 16)), r2, inc)
            } else {
                format!("{}({}){}", r1, r2, inc)
            };
            Some(ins(
                addr,
                w,
                &format!("pfld{sfx}"),
                &format!("{}, {}", addr_text, fr(dest)),
                InstrKind::Normal,
                None,
            ))
        }
        // CTRL format: br / call / bc[.t] / bnc[.t], lbroff target
        0x1a..=0x1f => {
            let (mn, kind) = match op {
                0x1a => ("br", InstrKind::Jump),
                0x1b => ("call", InstrKind::Call),
                0x1c => ("bc", InstrKind::CondJump),
                0x1d => ("bc.t", InstrKind::CondJump),
                0x1e => ("bnc", InstrKind::CondJump),
                _ => ("bnc.t", InstrKind::CondJump),
            };
            let t = lbroff_target(addr);
            Some(ins(addr, w, mn, &format!("0x{t:X}"), kind, Some(t)))
        }
        // add/sub ordinal/signed, reg and imm (bits 28/27 select)
        0x20 | 0x21 => Some(alu3("addu", w, addr)),
        0x22 | 0x23 => Some(alu3("subu", w, addr)),
        0x24 | 0x25 => Some(alu3("adds", w, addr)),
        0x26 | 0x27 => Some(alu3("subs", w, addr)),
        // shifts
        0x28 | 0x29 => Some(alu3("shl", w, addr)),
        0x2a | 0x2b => Some(alu3("shr", w, addr)),
        0x2c => {
            let mn = if w & 0x200 != 0 { "d.shrd" } else { "shrd" };
            Some(ins(
                addr,
                w,
                mn,
                &format!("{r1}, {r2}, {rd}"),
                InstrKind::Normal,
                None,
            ))
        }
        // bla isrc1s,isrc2,sbroff (branch and link add)
        0x2d => {
            let t = sbroff_target(addr);
            Some(ins(
                addr,
                w,
                "bla",
                &format!("{r1}, {r2}, 0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
            ))
        }
        0x2e | 0x2f => Some(alu3("shra", w, addr)),
        // bitwise: bits 29-28 select and/andnot/or/xor, bit27 = high imm
        0x30..=0x3f => {
            let base = ["and", "andnot", "or", "xor"][((op >> 2) - 0xc) as usize];
            let high = (op >> 1) & 1 == 1;
            let imm = op & 1 == 1;
            if high && !imm {
                return None;
            }
            let mn = if high {
                format!("{base}h")
            } else {
                base.to_string()
            };
            let ops = if imm {
                // bitwise immediates print unsigned hex (i860-dis 'i')
                format!("0x{:X}, {}, {}", imm16, r2, rd)
            } else {
                format!("{r1}, {r2}, {rd}")
            };
            Some(ins(addr, w, &mn, &ops, InstrKind::Normal, None))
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
                out.push(Instruction::new(
                    addr,
                    chunk.to_vec(),
                    ".inst",
                    &format!("{word:08X}"),
                ));
            }
        }
        off += 4;
    }
    out
}
