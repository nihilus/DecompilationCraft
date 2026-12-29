//! Axis CRIS subset decoder (v0..v10 base forms plus the disjoint
//! v32-only forms), variable length in 2-byte units.
//!
//! Encodings verified against the binutils tables (sourceware
//! `binutils-gdb`, read via the NVIDIA/cuda-gdb mirror):
//! `opcodes/cris-opc.c` (mnemonic, match, lose, args per row),
//! `opcodes/cris-dis.c` (`bytes_to_skip`, `print_with_operands`:
//! `[pc+]` extension lengths, `o`/`b`/`n` branch targets),
//! `include/opcode/cris.h` (`CC_*`, `NOP_OPCODE[_V32]`, `BA_DWORD_OPCODE`,
//! `JUMP_PC_INCR_OPCODE_V32`). A row matches iff
//! `(word & match) == match && (word & lose) == 0` (`m` also rejects
//! size 3). CRIS is little-endian (`insn = bufp[0] + bufp[1]*256` in
//! cris-dis.c); `le = false` mirrors word reads for BE images.
//!
//! Bias/naming follow the binutils v0..v10 disassembler defaults:
//! quick-branch target `addr + 2 + disp`, 16-bit-branch `addr + 4 +
//! disp` (the v32 disassembler subtracts those 2/4); r15 prints `pc`.
//! V32-only `n` forms (ba/bsr/bsrc dword, jump/jsr N) use the v32
//! rule: `n` is PC-relative with bias 0, `N` is an absolute dword.
//! Prefix instructions (bdap/biap/dip and the push/pop aliases) are
//! not folded: their words fall back to `.inst`. Unknown or truncated
//! words also fall back to `.inst` at one 2-byte unit.
//!
//! Not in the binutils table, hence not decoded: `bset`/`bclr`/`bwst`
//! (only `btst`/`btstq` exist), `asl` (the shift is `lsl`), and `ld`/`st`
//! mnemonics (loads/stores are `move`/`movu`/`movs`/`movem`).

use crate::model::{InstrKind, Instruction};

struct Ctx<'a> {
    bytes: &'a [u8],
    pos: usize,
    le: bool,
}

impl<'a> Ctx<'a> {
    fn word(&mut self) -> Option<u16> {
        let s = self.bytes.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(if self.le {
            u16::from_le_bytes(s.try_into().unwrap())
        } else {
            u16::from_be_bytes(s.try_into().unwrap())
        })
    }
    fn ext32(&mut self) -> Option<u32> {
        let lo = self.word()? as u32;
        let hi = self.word()? as u32;
        Some((hi << 16) | lo)
    }
}

fn hit(w: u16, mat: u16, lose: u16) -> bool {
    w & mat == mat && w & lose == 0
}

fn reg(n: u16) -> String {
    match n & 15 {
        14 => "sp".to_string(),
        15 => "pc".to_string(),
        n => format!("r{n}"),
    }
}

/// `m` size modifier, bits 5:4; None for the invalid value 3.
fn size_m(w: u16) -> Option<&'static str> {
    match (w >> 4) & 3 {
        0 => Some(".b"),
        1 => Some(".w"),
        2 => Some(".d"),
        _ => None,
    }
}

/// `z` size modifier, bit 4.
fn size_z(w: u16) -> &'static str {
    if w & 0x10 == 0 { ".b" } else { ".w" }
}

/// Flag letters for `setf`/`clearf` (cris-dis.c `print_flags`, v8 names).
fn flag_str(w: u16) -> String {
    let bits = (((w >> 8) & 0xf0) | (w & 15)) as u32;
    "cvznxibm"
        .chars()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, c)| c)
        .collect()
}

/// Quick-branch mnemonics by CC (cris-opc.c table order: bcc before
/// bhs, bcs before blo, CC 15 is bwf outside v0..3/v32).
const B_QUICK_CC: [&str; 16] = [
    "bcc", "bcs", "bne", "beq", "bvc", "bvs", "bpl", "bmi", "bls", "bhi", "bge", "blt", "bgt",
    "ble", "ba", "bwf",
];
/// 16-bit-branch mnemonics (cris-dis.c prints `cris_cc_strings`, hence
/// bhs/blo where the quick form prints bcc/bcs).
const B_LONG_CC: [&str; 16] = [
    "bhs", "blo", "bne", "beq", "bvc", "bvs", "bpl", "bmi", "bls", "bhi", "bge", "blt", "bgt",
    "ble", "ba", "bwf",
];

enum Ext {
    /// SIZE_FIELD immediate: mode_size bytes, a byte takes a full word.
    Field { mode_size: u32, signed: bool },
    /// SIZE_FIX_32 immediate.
    Fix32,
}

impl<'a> Ctx<'a> {
    /// `s` operand: `[r]`, `[r+]`, or `[pc+]` immediate. The immediate
    /// text and (for jump/jsr) absolute target are returned.
    fn s_operand(&mut self, w: u16, ext: &Ext, jump_target: bool) -> Option<(String, Option<u64>)> {
        let low = w & 15;
        if w & 0x400 == 0 {
            return Some((format!("[{}]", reg(low)), None));
        }
        if low != 15 {
            return Some((format!("[{}+]", reg(low)), None));
        }
        match ext {
            Ext::Fix32 => {
                let v = self.ext32()?;
                let t = if jump_target { Some(v as u64) } else { None };
                Some((format!("0x{v:X}"), t))
            }
            Ext::Field { mode_size, signed } => {
                if *mode_size <= 2 {
                    let v = self.word()? as u32;
                    let text = if *signed {
                        let s = (v as u16) as i16 as i64;
                        crate::model::fmt_imm(s)
                    } else {
                        format!("0x{v:X}")
                    };
                    Some((text, None))
                } else {
                    let v = self.ext32()?;
                    let text = if *signed {
                        crate::model::fmt_imm(v as i32 as i64)
                    } else {
                        format!("0x{v:X}")
                    };
                    Some((text, None))
                }
            }
        }
    }
}

pub fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let mut ctx = Ctx { bytes, pos: 0, le };
    let w = ctx.word()?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    let r_hi = (w >> 12) & 15;
    let r_lo = w & 15;

    // Exact system words first: they also match the setf/clearf
    // patterns, but a full 16-bit match wins in binutils scoring.
    match w {
        // NOP_OPCODE (v0..10) and NOP_OPCODE_V32 in cris.h.
        0x050f | 0x05b0 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 2)),
        // ei / di rows in cris-opc.c (match|lose cover all 16 bits).
        0x25b0 => return Some(mk("ei", String::new(), InstrKind::Normal, None, 2)),
        0x25f0 => return Some(mk("di", String::new(), InstrKind::Normal, None, 2)),
        _ => {}
    }
    if hit(w, 0x05b0, 0x0a40) {
        return Some(mk("setf", flag_str(w), InstrKind::Normal, None, ctx.pos));
    }
    if hit(w, 0x05f0, 0x0a00) {
        return Some(mk("clearf", flag_str(w), InstrKind::Normal, None, ctx.pos));
    }
    if hit(w, 0xe930, 0x16c0) {
        // break C (cris_ver_v3p): 4-bit immediate in bits 3:0.
        return Some(mk(
            "break",
            format!("{}", w & 15),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }

    // Long branch "b": low byte 0xFF, bits 11:10 set, bit 9 clear,
    // CC in bits 15:12; 16-bit displacement follows.
    if w & 0x0dff == 0x0dff && w & 0x0200 == 0 {
        let disp = ctx.word()? as i16 as i64;
        let target = (addr as i64 + 4 + disp) as u64;
        let cc = (w >> 12) as usize;
        let kind = if cc == 14 {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return Some(mk(
            B_LONG_CC[cc],
            format!("0x{target:X}"),
            kind,
            Some(target),
            ctx.pos,
        ));
    }
    // Quick branch: CC in bits 15:12, bits 11:8 zero, `o` offset byte:
    // bits 7:1 hold the word offset, bit 0 its sign.
    if w & 0x0f00 == 0 {
        let byte = (w & 0xff) as u8;
        let word_off = ((byte >> 1) | ((byte & 1) << 7)) as i8 as i64;
        let target = (addr as i64 + 2 + word_off * 2) as u64;
        let cc = (w >> 12) as usize;
        let kind = if cc == 14 {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return Some(mk(
            B_QUICK_CC[cc],
            format!("0x{target:X}"),
            kind,
            Some(target),
            ctx.pos,
        ));
    }

    // V32 dword branches/calls (`n`: PC-relative, bias 0) and
    // jump/jsr `N` (absolute dword), all SIZE_FIX_32.
    if w == 0x0ebf {
        // BA_DWORD_OPCODE, "ba n".
        let d = ctx.ext32()? as i32 as i64;
        let target = (addr as i64 + d) as u64;
        return Some(mk(
            "ba",
            format!("0x{target:X}"),
            InstrKind::Jump,
            Some(target),
            ctx.pos,
        ));
    }
    if hit(w, 0xbebf, 0x4140) || hit(w, 0xbeff, 0x4100) {
        // bsr n / bsrc n.
        let name = if hit(w, 0xbebf, 0x4140) {
            "bsr"
        } else {
            "bsrc"
        };
        let d = ctx.ext32()? as i32 as i64;
        let target = (addr as i64 + d) as u64;
        return Some(mk(
            name,
            format!("0x{target:X}"),
            InstrKind::Call,
            Some(target),
            ctx.pos,
        ));
    }
    if w == 0x0dbf {
        // JUMP_PC_INCR_OPCODE_V32, "jump N".
        let t = ctx.ext32()? as u64;
        return Some(mk(
            "jump",
            format!("0x{t:X}"),
            InstrKind::Jump,
            Some(t),
            ctx.pos,
        ));
    }
    if hit(w, 0xbdbf, 0x4240) || hit(w, 0xbf3f, 0x40c0) {
        // jsr N / jsrc N.
        let name = if hit(w, 0xbdbf, 0x4240) {
            "jsr"
        } else {
            "jsrc"
        };
        let t = ctx.ext32()? as u64;
        return Some(mk(
            name,
            format!("0x{t:X}"),
            InstrKind::Call,
            Some(t),
            ctx.pos,
        ));
    }

    // Register jump/jsr forms.
    let jump_reg: [(u16, u16, &str, InstrKind); 4] = [
        (0x09b0, 0xf640, "jump", InstrKind::Jump),
        (0xb9b0, 0x4640, "jsr", InstrKind::Call),
        (0x39b0, 0xc640, "jsrc", InstrKind::Call), // v8..10 row
        (0xbb30, 0x44c0, "jsrc", InstrKind::Call), // v32p row
    ];
    for (mat, lose, name, kind) in jump_reg {
        if hit(w, mat, lose) {
            return Some(mk(name, reg(r_lo), kind, None, 2));
        }
    }
    // Memory jump/jsr: "jump s" / "jsr s", SIZE_FIX_32.
    let jump_s: [(u16, u16, &str, InstrKind); 2] = [
        (0x0930, 0xf2c0, "jump", InstrKind::Jump),
        (0xb930, 0x42c0, "jsr", InstrKind::Call),
    ];
    for (mat, lose, name, kind) in jump_s {
        if hit(w, mat, lose) {
            let (ops, target) = ctx.s_operand(w, &Ext::Fix32, true)?;
            return Some(mk(name, ops, kind, target, ctx.pos));
        }
    }

    // movem: store "R,y" and load "s,R", both SIZE_FIX_32.
    if hit(w, 0x0bf0, 0x0000) {
        let (mem, _) = ctx.s_operand(w, &Ext::Fix32, false)?;
        return Some(mk(
            "movem",
            format!("{}, {mem}", reg(r_hi)),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }
    if hit(w, 0x0bb0, 0x0040) {
        let (mem, _) = ctx.s_operand(w, &Ext::Fix32, false)?;
        return Some(mk(
            "movem",
            format!("{mem}, {}", reg(r_hi)),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }

    // Quick-immediate group: bits 5:0 (I unsigned / i signed) or
    // bits 4:0 (c unsigned) immediate, R in bits 15:12.
    const QUICK: [(u16, u16, &str, u8); 10] = [
        (0x0200, 0x0dc0, "addq", b'I'),
        (0x0280, 0x0d40, "subq", b'I'),
        (0x0240, 0x0d80, "moveq", b'i'),
        (0x0300, 0x0cc0, "andq", b'i'),
        (0x02c0, 0x0d00, "cmpq", b'i'),
        (0x0340, 0x0c80, "orq", b'i'),
        (0x0380, 0x0c60, "btstq", b'c'),
        (0x03a0, 0x0c40, "asrq", b'c'),
        (0x03c0, 0x0c20, "lslq", b'c'),
        (0x03e0, 0x0c00, "lsrq", b'c'),
    ];
    for (mat, lose, name, kind) in QUICK {
        if hit(w, mat, lose) {
            let imm = match kind {
                b'I' => (w & 0x3f) as i64,
                b'c' => (w & 0x1f) as i64,
                _ => {
                    let v = (w & 0x3f) as i64;
                    if v & 0x20 != 0 { v - 64 } else { v }
                }
            };
            return Some(mk(
                name,
                format!("{}, {}", crate::model::fmt_imm(imm), reg(r_hi)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
    }

    // `s,R` ALU/move forms with `m` size (SIZE_FIELD): the `[pc+]`
    // immediate takes mode_size bytes, a byte a full word.
    const S_M: [(u16, u16, &str); 6] = [
        (0x0a00, 0x01c0, "add"),
        (0x0a80, 0x0140, "sub"),
        (0x0ac0, 0x0100, "cmp"),
        (0x0a40, 0x0180, "move"),
        (0x0b00, 0x00c0, "and"),
        (0x0b40, 0x0080, "or"),
    ];
    for (mat, lose, name) in S_M {
        if hit(w, mat, lose) {
            if let Some(size) = size_m(w) {
                let mode_size = 1u32 << ((w >> 4) & 3);
                let ext = Ext::Field {
                    mode_size,
                    signed: false,
                };
                let (mem, _) = ctx.s_operand(w, &ext, false)?;
                return Some(mk(
                    &format!("{name}{size}"),
                    format!("{mem}, {}", reg(r_hi)),
                    InstrKind::Normal,
                    None,
                    ctx.pos,
                ));
            }
        }
    }
    // `s,R` forms with `z` size (SIZE_FIELD). Signed printing only
    // when bit 5 is set (cris-dis.c signedp rule); some rows' `lose`
    // mask already forbids bit 5.
    const S_Z: [(u16, u16, &str); 8] = [
        (0x0820, 0x03c0, "adds"),
        (0x0800, 0x03e0, "addu"),
        (0x0860, 0x0380, "movs"),
        (0x0840, 0x03a0, "movu"),
        (0x08a0, 0x0340, "subs"),
        (0x0880, 0x0360, "subu"),
        (0x08e0, 0x0300, "cmps"),
        (0x08c0, 0x0320, "cmpu"),
    ];
    for (mat, lose, name) in S_Z {
        if hit(w, mat, lose) {
            let mode_size = 1u32 << ((w >> 4) & 1);
            let ext = Ext::Field {
                mode_size,
                signed: w & 0x20 != 0,
            };
            let (mem, _) = ctx.s_operand(w, &ext, false)?;
            return Some(mk(
                &format!("{}{}", name, size_z(w)),
                format!("{mem}, {}", reg(r_hi)),
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
    }
    // Store form "move.m R,y" (SIZE_FIELD).
    if hit(w, 0x0bc0, 0x0000) {
        if let Some(size) = size_m(w) {
            let mode_size = 1u32 << ((w >> 4) & 3);
            let ext = Ext::Field {
                mode_size,
                signed: false,
            };
            let (mem, _) = ctx.s_operand(w, &ext, false)?;
            return Some(mk(
                &format!("move{size}"),
                format!("{}, {mem}", reg(r_hi)),
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
    }

    // Register-register group: "m r,R", "z r,R", or bare "r,R".
    // Source is the low nibble, destination the high nibble.
    const REG: [(u16, u16, &str, u8); 17] = [
        (0x0600, 0x09c0, "add", b'm'),
        (0x0680, 0x0940, "sub", b'm'),
        (0x06c0, 0x0900, "cmp", b'm'),
        (0x0640, 0x0980, "move", b'm'),
        (0x0700, 0x08c0, "and", b'm'),
        (0x0740, 0x0880, "or", b'm'),
        (0x04c0, 0x0b00, "lsl", b'm'),
        (0x07c0, 0x0800, "lsr", b'm'),
        (0x0780, 0x0840, "asr", b'm'),
        (0x0400, 0x0be0, "addu", b'z'),
        (0x0480, 0x0b60, "subu", b'z'),
        (0x0440, 0x0ba0, "movu", b'z'),
        (0x0460, 0x0b80, "movs", b'z'),
        (0x0420, 0x0bc0, "adds", b'z'),
        (0x04a0, 0x0b40, "subs", b'z'),
        (0x07b0, 0x0840, "xor", b'0'),
        (0x04f0, 0x0b00, "btst", b'0'),
    ];
    for (mat, lose, name, sk) in REG {
        if hit(w, mat, lose) {
            let size = match sk {
                b'm' => match size_m(w) {
                    Some(s) => s,
                    None => continue,
                },
                b'z' => size_z(w),
                _ => "",
            };
            // The "test.m D" row shares move's match/lose and wins
            // when both register fields are equal (cris-dis.c D bonus).
            if name == "move" && r_hi == r_lo {
                return Some(mk(
                    &format!("test{size}"),
                    reg(r_lo),
                    InstrKind::Normal,
                    None,
                    2,
                ));
            }
            return Some(mk(
                &format!("{name}{size}"),
                format!("{}, {}", reg(r_lo), reg(r_hi)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
    }
    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) if n >= 2 => {
                out.push(ins);
                off += n;
            }
            _ => {
                let w = if le {
                    u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
                } else {
                    u16::from_be_bytes(bytes[off..off + 2].try_into().unwrap())
                };
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    ".inst",
                    &format!("{w:04X}"),
                ));
                off += 2;
            }
        }
    }
    out
}
