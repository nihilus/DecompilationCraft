//! DEC VAX subset decoder: little-endian, byte-addressable, variable
//! length (1-byte opcode + operand specifiers with extension bytes).
//!
//! Encoding sources (checked against the manuals, not guessed):
//! - VAX MACRO and Instruction Set Reference Manual (VSI/OpenVMS),
//!   Table 5-1 "Addressing Modes" and Table D-2 "One-Byte Opcodes
//!   (Numeric Order)": operand modes, register numbers, opcode values.
//! - VAX Architecture Reference Manual (EY-3459E-DP), index mode:
//!   first specifier byte is mode 4 with the index register, the base
//!   mode specifier (and its extension) follows; text form `base[Rx]`.
//!
//! Operand specifier byte: high nibble = mode, low nibble = register.
//!   0-3  short literal, value = low 6 bits of specifier (0..=63), `$n`
//!   4    indexed: low nibble = index register, base specifier follows
//!   5    register `rn`            6  register deferred `(rn)`
//!   7    autodecrement `-(rn)`    8  autoincrement `(rn)+`
//!   8,r15 immediate: operand-size bytes follow (`$imm`)
//!   9    autoincrement deferred `@(rn)+`
//!   9,r15 absolute: 4-byte address follows (`@#addr`)
//!   A/C/E byte/word/long displacement `disp(rn)` (1/2/4 signed bytes);
//!        with r15 (pc) the text is the computed absolute address
//!   B/D/F same, deferred: `@disp(rn)`
//! Registers: r0-r11, r12=ap, r13=fp, r14=sp, r15=pc.
//!
//! Corrections to guesses in the original task text, per Table D-2:
//! `movl $1,r0` is `D0 01 50` (short literal, not a 0xC1 immediate -
//! 0xC1 is word-displacement r1); `pushl r0` is `DD 50` (0xFB is
//! CALLS); `mull2`/`mull3` are 0xC4/0xC5 (0x9C is ROTL); there is no
//! CALLL, PUSHB or PUSHW opcode - calls are CALLG (0xFA) / CALLS
//! (0xFB), and the push-address family is PUSHAB 0x9F / PUSHAW 0x3F /
//! PUSHAL 0xDF with PUSHL 0xDD pushing the longword value.
//!
//! Approximations (subset decoder, sweep lengths are what matter):
//! - Immediate (mode 8, pc) values are shown sign-extended from the
//!   operand size, so an unsigned mask prints negative.
//! - PC-relative operands print as the absolute address computed from
//!   `base`; deferred forms print `@addr` but export no target.
//! - Illegal-for-access-type specifiers (literal as destination,
//!   immediate as an address operand, register as an index base) are
//!   decoded leniently instead of faulting: lengths stay correct.
//! - Two-byte (0xFD-prefixed) opcodes, floating/packed/string/field
//!   instructions (EXTV included), CVT (except MOVZ*), CASE, ACB/SOB
//!   loops, PUSHR/POPR and queue instructions are not decoded; they
//!   resync as `.db`. Opcodes shared with floating point print the
//!   integer mnemonic (0xD4 clrl not clrf, 0xDE moval, 0xDF pushal).

use crate::model::{InstrKind, Instruction, fmt_imm};

struct Ctx<'a> {
    bytes: &'a [u8],
    pos: usize,
    addr: u64,
}

struct Op {
    text: String,
    abs: Option<u64>,
}

fn reg_name(n: u8) -> String {
    match n {
        12 => "ap".to_string(),
        13 => "fp".to_string(),
        14 => "sp".to_string(),
        15 => "pc".to_string(),
        n => format!("r{n}"),
    }
}

fn sign_extend(v: u64, bytes: usize) -> i64 {
    let shift = 64 - bytes * 8;
    ((v << shift) as i64) >> shift
}

impl<'a> Ctx<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn uint_le(&mut self, n: usize) -> Option<u64> {
        let s = self.take(n)?;
        let mut v = 0u64;
        for (i, b) in s.iter().enumerate() {
            v |= (*b as u64) << (8 * i);
        }
        Some(v)
    }
    fn disp(&mut self, n: usize) -> Option<i64> {
        let v = self.uint_le(n)?;
        Some(sign_extend(v, n))
    }

    /// One general operand specifier at operand-size `size` bytes
    /// (1/2/4 here; size only affects mode-8 immediate length and the
    /// indexed scale, neither of which changes displacement lengths).
    /// `as_base` is set for an index mode's base specifier, where a
    /// nested index specifier is illegal and fails the whole decode.
    fn operand(&mut self, size: usize, as_base: bool) -> Option<Op> {
        let spec = self.byte()?;
        let mode = spec >> 4;
        let reg = spec & 0x0f;
        let rn = reg_name(reg);
        let op = |text: String, abs: Option<u64>| Some(Op { text, abs });
        match mode {
            0..=3 => op(format!("${}", spec & 0x3f), None),
            4 => {
                if as_base {
                    return None;
                }
                let base = self.operand(size, true)?;
                op(format!("{}[{}]", base.text, rn), None)
            }
            5 => op(rn, None),
            6 => op(format!("({rn})"), None),
            7 => op(format!("-({rn})"), None),
            8 if reg == 15 => {
                let v = sign_extend(self.uint_le(size)?, size);
                op(format!("${}", fmt_imm(v)), None)
            }
            8 => op(format!("({rn})+"), None),
            9 if reg == 15 => {
                let a = self.uint_le(4)? as u32;
                op(format!("@#0x{a:X}"), Some(a as u64))
            }
            9 => op(format!("@({rn})+"), None),
            10..=15 => {
                let n = [1usize, 1, 2, 2, 4, 4][(mode - 10) as usize];
                let d = self.disp(n)?;
                if reg == 15 {
                    // PC after this specifier's extension bytes.
                    let eff = (self.addr + self.pos as u64).wrapping_add(d as u64);
                    if mode % 2 == 1 {
                        op(format!("@0x{eff:X}"), None)
                    } else {
                        op(format!("0x{eff:X}"), Some(eff))
                    }
                } else if mode % 2 == 1 {
                    op(format!("@{}({rn})", fmt_imm(d)), None)
                } else {
                    op(format!("{}({rn})", fmt_imm(d)), None)
                }
            }
            _ => None,
        }
    }

    fn operands(&mut self, sizes: &[usize]) -> Option<Vec<Op>> {
        sizes.iter().map(|&s| self.operand(s, false)).collect()
    }
    fn branch8(&mut self) -> Option<i64> {
        Some(self.byte()? as i8 as i64)
    }
    fn branch16(&mut self) -> Option<i64> {
        let v = self.uint_le(2)?;
        Some(sign_extend(v, 2))
    }
}

/// Regular one-byte opcodes: (opcode, mnemonic, operand sizes).
/// Two-operand forms are src,dst; three-operand forms src1,src2,dst.
const OPS: &[(u8, &str, &[usize])] = &[
    // Byte arithmetic/logic block and its word/long siblings.
    (0x80, "addb2", &[1, 1]),
    (0x81, "addb3", &[1, 1, 1]),
    (0x82, "subb2", &[1, 1]),
    (0x83, "subb3", &[1, 1, 1]),
    (0x84, "mulb2", &[1, 1]),
    (0x85, "mulb3", &[1, 1, 1]),
    (0x86, "divb2", &[1, 1]),
    (0x87, "divb3", &[1, 1, 1]),
    (0x88, "bisb2", &[1, 1]),
    (0x89, "bisb3", &[1, 1, 1]),
    (0x8A, "bicb2", &[1, 1]),
    (0x8B, "bicb3", &[1, 1, 1]),
    (0x8C, "xorb2", &[1, 1]),
    (0x8D, "xorb3", &[1, 1, 1]),
    (0x8E, "mnegb", &[1, 1]),
    (0xA0, "addw2", &[2, 2]),
    (0xA1, "addw3", &[2, 2, 2]),
    (0xA2, "subw2", &[2, 2]),
    (0xA3, "subw3", &[2, 2, 2]),
    (0xA4, "mulw2", &[2, 2]),
    (0xA5, "mulw3", &[2, 2, 2]),
    (0xA6, "divw2", &[2, 2]),
    (0xA7, "divw3", &[2, 2, 2]),
    (0xA8, "bisw2", &[2, 2]),
    (0xA9, "bisw3", &[2, 2, 2]),
    (0xAA, "bicw2", &[2, 2]),
    (0xAB, "bicw3", &[2, 2, 2]),
    (0xAC, "xorw2", &[2, 2]),
    (0xAD, "xorw3", &[2, 2, 2]),
    (0xAE, "mnegw", &[2, 2]),
    (0xC0, "addl2", &[4, 4]),
    (0xC1, "addl3", &[4, 4, 4]),
    (0xC2, "subl2", &[4, 4]),
    (0xC3, "subl3", &[4, 4, 4]),
    (0xC4, "mull2", &[4, 4]),
    (0xC5, "mull3", &[4, 4, 4]),
    (0xC6, "divl2", &[4, 4]),
    (0xC7, "divl3", &[4, 4, 4]),
    (0xC8, "bisl2", &[4, 4]),
    (0xC9, "bisl3", &[4, 4, 4]),
    (0xCA, "bicl2", &[4, 4]),
    (0xCB, "bicl3", &[4, 4, 4]),
    (0xCC, "xorl2", &[4, 4]),
    (0xCD, "xorl3", &[4, 4, 4]),
    (0xCE, "mnegl", &[4, 4]),
    // Move/test block. MOVZ* widen: destination size differs.
    (0x90, "movb", &[1, 1]),
    (0x91, "cmpb", &[1, 1]),
    (0x92, "mcomb", &[1, 1]),
    (0x93, "bitb", &[1, 1]),
    (0x94, "clrb", &[1]),
    (0x95, "tstb", &[1]),
    (0x96, "incb", &[1]),
    (0x97, "decb", &[1]),
    (0x9A, "movzbl", &[1, 4]),
    (0x9B, "movzbw", &[1, 2]),
    (0x9C, "rotl", &[4, 4, 4]),
    (0x9E, "movab", &[1, 4]),
    (0x9F, "pushab", &[1]),
    (0xB0, "movw", &[2, 2]),
    (0xB1, "cmpw", &[2, 2]),
    (0xB2, "mcomw", &[2, 2]),
    (0xB3, "bitw", &[2, 2]),
    (0xB4, "clrw", &[2]),
    (0xB5, "tstw", &[2]),
    (0xB6, "incw", &[2]),
    (0xB7, "decw", &[2]),
    (0xD0, "movl", &[4, 4]),
    (0xD1, "cmpl", &[4, 4]),
    (0xD2, "mcoml", &[4, 4]),
    (0xD3, "bitl", &[4, 4]),
    (0xD4, "clrl", &[4]),
    (0xD5, "tstl", &[4]),
    (0xD6, "incl", &[4]),
    (0xD7, "decl", &[4]),
    (0xD8, "adwc", &[4, 4]),
    (0xD9, "sbwc", &[4, 4]),
    (0xDD, "pushl", &[4]),
    (0xDE, "moval", &[4, 4]),
    (0xDF, "pushal", &[4]),
    // Zero-extend / move-address / push-address in the 0x3x row.
    (0x3C, "movzwl", &[2, 4]),
    (0x3E, "movaw", &[2, 4]),
    (0x3F, "pushaw", &[2]),
];

fn branch8_name(op: u8) -> &'static str {
    match op {
        0x10 => "bsbb",
        0x11 => "brb",
        0x12 => "bneq",
        0x13 => "beql",
        0x14 => "bgtr",
        0x15 => "bleq",
        0x18 => "bgeq",
        0x19 => "blss",
        0x1A => "bgtru",
        0x1B => "blequ",
        0x1C => "bvc",
        0x1D => "bvs",
        0x1E => "bgequ",
        0x1F => "blssu",
        _ => "?",
    }
}

fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let mut ctx = Ctx {
        bytes,
        pos: 0,
        addr,
    };
    let op = ctx.byte()?;
    macro_rules! mk {
        ($name:expr, $operands:expr, $kind:expr, $target:expr $(,)?) => {{
            let mut ins = Instruction::new(addr, bytes[..ctx.pos].to_vec(), $name, &$operands);
            ins.kind = $kind;
            ins.target = $target;
            (ins, ctx.pos)
        }};
    }
    match op {
        0x00 => return Some(mk!("halt", String::new(), InstrKind::Normal, None)),
        0x01 => return Some(mk!("nop", String::new(), InstrKind::Nop, None)),
        0x02 => return Some(mk!("rei", String::new(), InstrKind::Ret, None)),
        0x04 => return Some(mk!("ret", String::new(), InstrKind::Ret, None)),
        0x05 => return Some(mk!("rsb", String::new(), InstrKind::Ret, None)),
        // Byte-displacement branches and subroutine branch.
        0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x15 | 0x18 | 0x19 | 0x1A | 0x1B | 0x1C | 0x1D
        | 0x1E | 0x1F => {
            let d = ctx.branch8()?;
            let target = (addr as i64 + ctx.pos as i64 + d) as u64;
            let kind = match op {
                0x10 => InstrKind::Call,
                0x11 => InstrKind::Jump,
                _ => InstrKind::CondJump,
            };
            return Some(mk!(
                branch8_name(op),
                format!("0x{target:X}"),
                kind,
                Some(target),
            ));
        }
        // Word-displacement branch pair (no word conditional forms).
        0x30 | 0x31 => {
            let d = ctx.branch16()?;
            let target = (addr as i64 + ctx.pos as i64 + d) as u64;
            let (name, kind) = if op == 0x30 {
                ("bsbw", InstrKind::Call)
            } else {
                ("brw", InstrKind::Jump)
            };
            return Some(mk!(name, format!("0x{target:X}"), kind, Some(target)));
        }
        // Old-style subroutine jump/branch-over: address operand.
        0x16 | 0x17 => {
            let dst = ctx.operand(1, false)?;
            let (name, kind) = if op == 0x16 {
                ("jsb", InstrKind::Call)
            } else {
                ("jmp", InstrKind::Jump)
            };
            return Some(mk!(name, dst.text.clone(), kind, dst.abs));
        }
        // Branch on bit: pos.rl, base.vb, disp8.
        0xE0 | 0xE1 => {
            let pos_op = ctx.operand(4, false)?;
            let base_op = ctx.operand(1, false)?;
            let d = ctx.branch8()?;
            let target = (addr as i64 + ctx.pos as i64 + d) as u64;
            let name = if op == 0xE0 { "bbs" } else { "bbc" };
            return Some(mk!(
                name,
                format!("{}, {}, 0x{target:X}", pos_op.text, base_op.text),
                InstrKind::CondJump,
                Some(target),
            ));
        }
        // Branch on low bit: src.rl, disp8.
        0xE8 | 0xE9 => {
            let src = ctx.operand(4, false)?;
            let d = ctx.branch8()?;
            let target = (addr as i64 + ctx.pos as i64 + d) as u64;
            let name = if op == 0xE8 { "blbs" } else { "blbc" };
            return Some(mk!(
                name,
                format!("{}, 0x{target:X}", src.text),
                InstrKind::CondJump,
                Some(target),
            ));
        }
        // Procedure calls: CALLG arglist.ab,dst.ab; CALLS numarg.rl,dst.ab.
        0xFA | 0xFB => {
            let sizes: &[usize] = if op == 0xFA { &[1, 1] } else { &[4, 1] };
            let ops = ctx.operands(sizes)?;
            let text = ops
                .iter()
                .map(|o| o.text.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let target = ops.last().and_then(|o| o.abs);
            let name = if op == 0xFA { "callg" } else { "calls" };
            return Some(mk!(name, text, InstrKind::Call, target));
        }
        _ => {}
    }
    let row = OPS.iter().find(|r| r.0 == op)?;
    let ops = ctx.operands(row.2)?;
    let text = ops
        .iter()
        .map(|o| o.text.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    Some(mk!(row.1, text, InstrKind::Normal, None))
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 1 && off + n <= bytes.len() => {
                out.push(ins);
                off += n;
            }
            // Unknown opcode or truncated operand: 1-byte resync.
            _ => {
                out.push(Instruction::new(
                    addr,
                    vec![bytes[off]],
                    ".db",
                    &format!("0x{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
