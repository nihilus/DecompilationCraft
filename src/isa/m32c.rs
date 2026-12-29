//! Renesas M32C subset decoder (M32C/32-bit variant, little-endian).
//!
//! Variable-length: 1-byte S forms, 2-byte G forms, plus displacement
//! and immediate extension bytes. Patterns below are the bit strings
//! from the binutils simulator (`sim/m32c/m32c.opc`), read MSB-first
//! per stream byte (e.g. `1101 1110` = NOP = 0xDE, `1011 1011` =
//! JMP.B = 0xBB); extension bytes are read in simulator order -
//! source displacement, destination displacement, then immediate -
//! and multi-byte values are little-endian (`sim/m32c/mem.c`
//! `mem_get_hi`/`mem_get_psi`/`mem_get_si`).
//!
//! Addressing modes are `decode_sd23`/`decode_dest2` from
//! `sim/m32c/srcdest.c`: 5-bit codes 0..=19 (`[a0]`, `a0`,
//! `dsp:8/16/24[a0/a1/sb]`, signed `dsp:[fb]`, `abs16`/`abs24`,
//! `r0l/r0h/r1l/r1h` or `r0..r3`, `r2r0`/`r3r1` for .L). Codes >= 20
//! are invalid (the simulator aborts on them), which is also what
//! disambiguates overlaps such as 0xCE (JMP.W, not CMP.Q: dest
//! code 28+). Jcnd condition names are `h-cond32` from
//! `cpu/m32c.cpu`; m32c-opc.c (CGEN) gives the same first bytes
//! (jmp.b 0xBB, jmp.w 0xCE00.., jmp.a 0xCC000000..).
//!
//! Subset: G/L src-dest and imm forms of mov/add/sub/cmp/and/or/xor,
//! Q imm4 forms, S short forms, inc/dec/abs/neg/not/pop single-dest,
//! jmp/jsr (direct and indirect), jmps/jsrs, jmp.s, conditional
//! jumps, rts/reit, push/pop (imm, src/dest, pushm/popm). ISA forms
//! outside this subset, and invalid mode codes, become `.inst` -
//! 2 bytes for G-space first bytes (bit7 set), else 1 byte.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn ins(
    addr: u64,
    bytes: &[u8],
    len: usize,
    mn: &str,
    ops: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut i = Instruction::new(addr, bytes[..len].to_vec(), mn, ops);
    i.kind = kind;
    i.target = target;
    i
}

fn sx(v: u32, bits: u32) -> i64 {
    if bits >= 32 {
        v as i32 as i64
    } else {
        let s = 32 - bits;
        (((v << s) as i32) >> s) as i64
    }
}

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Rd<'a> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn le(&mut self, n: usize) -> Option<u32> {
        let s = self.b.get(self.p..self.p + n)?;
        self.p += n;
        let mut v = 0u32;
        for (i, x) in s.iter().enumerate() {
            v |= (*x as u32) << (8 * i);
        }
        Some(v)
    }
    fn les(&mut self, n: usize) -> Option<i64> {
        Some(sx(self.le(n)?, (8 * n) as u32))
    }
}

/// Addressing mode `code` (5 bits) at operand `size` (1, 2 or 4
/// bytes), consuming any displacement bytes from `rd`.
/// srcdest.c `modes23` + the .L register widening in `decode_sd23`.
fn operand23(rd: &mut Rd, code: u32, size: usize) -> Option<String> {
    let s = match code {
        0 => "[a0]".to_string(),
        1 => "[a1]".to_string(),
        2 => "a0".to_string(),
        3 => "a1".to_string(),
        4 => format!("{}[a0]", fmt_imm(rd.u8()? as i64)),
        5 => format!("{}[a1]", fmt_imm(rd.u8()? as i64)),
        6 => format!("{}[sb]", fmt_imm(rd.u8()? as i64)),
        7 => format!("{}[fb]", fmt_imm(rd.les(1)?)),
        8 => format!("{}[a0]", fmt_imm(rd.le(2)? as i64)),
        9 => format!("{}[a1]", fmt_imm(rd.le(2)? as i64)),
        10 => format!("{}[sb]", fmt_imm(rd.le(2)? as i64)),
        11 => format!("{}[fb]", fmt_imm(rd.les(2)?)),
        12 => format!("{}[a0]", fmt_imm(rd.le(3)? as i64)),
        13 => format!("{}[a1]", fmt_imm(rd.le(3)? as i64)),
        14 => format!("0x{:X}", rd.le(3)?),
        15 => format!("0x{:X}", rd.le(2)?),
        16..=19 => {
            let idx = (code - 16) as usize;
            match size {
                1 => ["r0h", "r1h", "r0l", "r1l"][idx].to_string(),
                2 => ["r2", "r3", "r0", "r1"][idx].to_string(),
                // .L: decode_sd23 widens r0->r2r0, r1->r3r1 and
                // aborts on r2/r3, so codes 16/17 are invalid here.
                _ if code >= 18 => ["r2r0", "r3r1"][idx - 2].to_string(),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(s)
}

/// `decode_dest2`: dd 0=r0l/r0, 1=abs16, 2=dsp:8[sb], 3=dsp:8[fb].
fn operand2(rd: &mut Rd, dd: u32, size: usize) -> Option<String> {
    operand23(rd, [18, 15, 6, 7][(dd & 3) as usize], size)
}

fn suffix(size: usize) -> &'static str {
    match size {
        1 => ".b",
        2 => ".w",
        _ => ".l",
    }
}

/// G/L src,dest: `1sss ddd w dd ss xxxx` (and .L with w-bit fixed 1
/// and xxxx <= 3). Source displacement bytes precede destination's.
fn g_src_dest(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    if bytes.len() < 2 || bytes[0] >> 7 == 0 {
        return None;
    }
    let (b0, b1) = (bytes[0], bytes[1]);
    let scode = (((b0 >> 4) & 7) << 2) | ((b1 >> 4) & 3);
    let dcode = (((b0 >> 1) & 7) << 2) | ((b1 >> 6) & 3);
    let w = (b0 & 1) as usize;
    let (base, size) = match b1 & 15 {
        0xb => ("mov", w + 1),
        0x8 => ("add", w + 1),
        0xa => ("sub", w + 1),
        0x6 => ("cmp", w + 1),
        0xd => ("and", w + 1),
        0x5 => ("or", w + 1),
        0x9 => ("xor", w + 1),
        0x3 if w == 1 => ("mov", 4),
        0x2 if w == 1 => ("add", 4),
        0x0 if w == 1 => ("sub", 4),
        0x1 if w == 1 => ("cmp", 4),
        _ => return None,
    };
    let mut rd = Rd { b: bytes, p: 2 };
    let src = operand23(&mut rd, scode as u32, size)?;
    let dst = operand23(&mut rd, dcode as u32, size)?;
    let mn = format!("{base}{}", suffix(size));
    Some((
        ins(
            addr,
            bytes,
            rd.p,
            &mn,
            &format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
        ),
        rd.p,
    ))
}

/// G imm/single-dest forms sharing `1ddd?` first bytes:
/// imm:   `(top!=8..9) dd mid low` with low E/F, per m32c.opc
/// single: inc/dec/not/abs/neg/pop/rolc/rorc dest-only forms.
fn imm_g(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    if bytes.len() < 2 || bytes[0] >> 7 == 0 {
        return None;
    }
    let (b0, b1) = (bytes[0], bytes[1]);
    let top = b0 >> 4;
    let mid = (b1 >> 4) & 3;
    let dcode = (((b0 >> 1) & 7) << 2) | ((b1 >> 6) & 3);
    let size = (b0 & 1) as usize + 1;
    // (top, low, mid) -> (mnemonic base, immediate follows dest disp)
    let (base, imm) = match (top, b1 & 15, mid) {
        (0x8, 0xe, 2) => ("add", true),
        (0x8, 0xe, 3) => ("sub", true),
        (0x8, 0xf, 3) => ("and", true),
        (0x8, 0xf, 2) => ("or", true),
        (0x9, 0xf, 2) => ("mov", true),
        (0x9, 0xe, 2) => ("cmp", true),
        (0x9, 0xe, 0) => ("xor", true),
        (0xa, 0xe, 0) => ("inc", false),
        (0xb, 0xe, 0) => ("dec", false),
        (0xa, 0xe, 1) => ("not", false),
        (0xa, 0xf, 1) => ("abs", false),
        (0xa, 0xf, 2) => ("neg", false),
        (0xb, 0xf, 2) => ("pop", false),
        (0xb, 0xe, 2) => ("rolc", false),
        (0xa, 0xe, 2) => ("rorc", false),
        _ => return None,
    };
    let mut rd = Rd { b: bytes, p: 2 };
    let dst = operand23(&mut rd, dcode as u32, size)?;
    let mn = format!("{base}{}", suffix(size));
    let ops = if imm {
        let v = rd.le(size)?;
        format!("#{}, {dst}", fmt_imm(v as i64))
    } else {
        dst
    };
    Some((
        ins(addr, bytes, rd.p, &mn, &ops, InstrKind::Normal, None),
        rd.p,
    ))
}

/// .L imm G: `add/sub/cmp/mov .L #imm32,dest`, second byte `dd11 0001`.
fn imm_l(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    if bytes.len() < 2 || bytes[0] & 1 == 1 {
        return None;
    }
    let (b0, b1) = (bytes[0], bytes[1]);
    if b1 & 15 != 1 || (b1 >> 4) & 3 != 3 {
        return None;
    }
    let base = match b0 >> 4 {
        0x8 => "add",
        0x9 => "sub",
        0xa => "cmp",
        0xb => "mov",
        _ => return None,
    };
    let dcode = (((b0 >> 1) & 7) << 2) | ((b1 >> 6) & 3);
    let mut rd = Rd { b: bytes, p: 2 };
    let dst = operand23(&mut rd, dcode as u32, 4)?;
    let v = rd.le(4)?;
    Some((
        ins(
            addr,
            bytes,
            rd.p,
            &format!("{base}.l"),
            &format!("#{}, {dst}", fmt_imm(v as i64)),
            InstrKind::Normal,
            None,
        ),
        rd.p,
    ))
}

/// Q imm4 forms: mov `1111 ddd w dd10 iiii`, cmp `1110 .. dd01 iiii`,
/// add `111L ddd w dd11 iiii` (L=1 => .L). Imm is sign-extended 4-bit.
fn q_forms(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    if bytes.len() < 2 || bytes[0] >> 5 != 7 {
        return None;
    }
    let (b0, b1) = (bytes[0], bytes[1]);
    let mid = (b1 >> 4) & 3;
    let dcode = (((b0 >> 1) & 7) << 2) | ((b1 >> 6) & 3);
    let (base, size) = match (b0 >> 4, mid) {
        (0xf, 2) => ("mov", (b0 & 1) as usize + 1),
        (0xe, 1) => ("cmp", (b0 & 1) as usize + 1),
        (0xe, 3) => ("add", (b0 & 1) as usize + 1),
        (0xf, 3) => ("add", 4),
        _ => return None,
    };
    let mut rd = Rd { b: bytes, p: 2 };
    let dst = operand23(&mut rd, dcode as u32, size)?;
    let v = sx((b1 & 15) as u32, 4);
    let mn = format!("{base}{}", suffix(size));
    Some((
        ins(
            addr,
            bytes,
            rd.p,
            &mn,
            &format!("#{}, {dst}", fmt_imm(v)),
            InstrKind::Normal,
            None,
        ),
        rd.p,
    ))
}

/// push src / push.l src / jmpi / jsri indirect forms (second byte
/// carries the low 2 bits of the 5-bit source code).
fn push_jmpi(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    if bytes.len() < 2 {
        return None;
    }
    let (b0, b1) = (bytes[0], bytes[1]);
    let scode = (((b0 >> 1) & 7) << 2) | ((b1 >> 6) & 3);
    let mid = (b1 >> 4) & 3;
    let w = b0 & 1;
    let (mn, size, kind): (&str, usize, InstrKind) = match (b0 >> 4, w, mid, b1 & 15) {
        (0xc, _, 0, 0xe) => (
            if w == 1 { "push.w" } else { "push.b" },
            w as usize + 1,
            InstrKind::Normal,
        ),
        (0xa, 0, 0, 0x1) => ("push.l", 4, InstrKind::Normal),
        (0xc, 1, 0, 0xf) => ("jmpi.w", 2, InstrKind::Jump),
        (0xc, 1, 1, 0xf) => ("jsri.w", 2, InstrKind::Call),
        (0x8, 0, 0, 0x1) => ("jmpi.a", 4, InstrKind::Jump),
        (0x9, 0, 0, 0x1) => ("jsri.a", 4, InstrKind::Call),
        _ => return None,
    };
    let mut rd = Rd { b: bytes, p: 2 };
    let src = operand23(&mut rd, scode as u32, size)?;
    Some((ins(addr, bytes, rd.p, mn, &src, kind, None), rd.p))
}

/// mov to/from dsp:8[SP] (signed 8-bit displacement).
fn dspsp_mov(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    if bytes.len() < 2 {
        return None;
    }
    let (b0, b1) = (bytes[0], bytes[1]);
    if (b1 >> 4) & 3 != 0 || b1 & 15 != 0xf {
        return None;
    }
    let code = (((b0 >> 1) & 7) << 2) | ((b1 >> 6) & 3);
    let size = (b0 & 1) as usize + 1;
    let mn = format!("mov{}", suffix(size));
    let mut rd = Rd { b: bytes, p: 2 };
    // m32c.opc order: src,dsp reads source disp then IMM8;
    // dsp,src reads IMM8 then destination disp.
    let ops = match b0 >> 4 {
        0xa => {
            let src = operand23(&mut rd, code as u32, size)?;
            let d = rd.les(1)?;
            format!("{src}, {}[sp]", fmt_imm(d))
        }
        0xb => {
            let d = rd.les(1)?;
            let dst = operand23(&mut rd, code as u32, size)?;
            format!("{}[sp], {dst}", fmt_imm(d))
        }
        _ => return None,
    };
    Some((
        ins(addr, bytes, rd.p, &mn, &ops, InstrKind::Normal, None),
        rd.p,
    ))
}

/// S short forms: `00dd mmm w` / `01dd mmm w` with operand2 dest/src.
fn s_forms(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let b0 = bytes[0];
    if b0 >> 6 != 0 && b0 >> 6 != 1 {
        return None;
    }
    let dd = (b0 >> 4) & 3;
    let mid = (b0 >> 1) & 7;
    let w = b0 & 1;
    let size = w as usize + 1;
    let mut rd = Rd { b: bytes, p: 1 };
    let (mn, ops) = match (b0 >> 6, mid) {
        (0, 0) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            (
                format!("mov{}", suffix(size)),
                format!("{}, {d}", if w == 1 { "r0" } else { "r0l" }),
            )
        }
        (0, 1) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            (format!("mov{}", suffix(size)), format!("#0, {d}"))
        }
        (0, 2) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            let v = rd.le(size)?;
            (
                format!("mov{}", suffix(size)),
                format!("#{}, {d}", fmt_imm(v as i64)),
            )
        }
        (0, 3) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            let v = rd.le(size)?;
            (
                format!("add{}", suffix(size)),
                format!("#{}, {d}", fmt_imm(v as i64)),
            )
        }
        (0, 4) => {
            let s = operand2(&mut rd, dd as u32, size)?;
            (
                format!("mov{}", suffix(size)),
                format!("{s}, {}", if w == 1 { "r0" } else { "r0l" }),
            )
        }
        (0, 7) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            let v = rd.le(size)?;
            (
                format!("sub{}", suffix(size)),
                format!("#{}, {d}", fmt_imm(v as i64)),
            )
        }
        (1, 0) => {
            let s = operand2(&mut rd, dd as u32, size)?;
            (
                format!("cmp{}", suffix(size)),
                format!("{s}, {}", if w == 1 { "r0" } else { "r0l" }),
            )
        }
        (1, 2) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            let v = rd.le(size)?;
            (
                format!("or{}", suffix(size)),
                format!("#{}, {d}", fmt_imm(v as i64)),
            )
        }
        (1, 3) => {
            // CMP.S immediate is sign-extended in the simulator.
            let d = operand2(&mut rd, dd as u32, size)?;
            let v = rd.les(size)?;
            (
                format!("cmp{}", suffix(size)),
                format!("#{}, {d}", fmt_imm(v)),
            )
        }
        (1, 4) => {
            let s = operand2(&mut rd, dd as u32, 4)?;
            ("mov.l".to_string(), format!("{s}, a{}", w))
        }
        (1, 6) => {
            let d = operand2(&mut rd, dd as u32, size)?;
            let v = rd.le(size)?;
            (
                format!("and{}", suffix(size)),
                format!("#{}, {d}", fmt_imm(v as i64)),
            )
        }
        (1, 7) => {
            let s = operand2(&mut rd, dd as u32, size)?;
            (
                format!("mov{}", suffix(size)),
                format!("{s}, {}", if w == 1 { "r1" } else { "r1l" }),
            )
        }
        _ => return None,
    };
    Some((
        ins(addr, bytes, rd.p, &mn, &ops, InstrKind::Normal, None),
        rd.p,
    ))
}

const JCC: [&str; 16] = [
    "jltu", "jleu", "jne", "jpz", "jno", "jgt", "jge", "", "jgeu", "jgtu", "jeq", "jn", "jo",
    "jle", "jlt", "",
];

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let b0 = *bytes.first()?;
    // Exact 1-byte forms (m32c.opc: NOP 11011110, RTS 11011111,
    // REIT 10011110 - the M32C spelling of RTI - BRK 00000000).
    match b0 {
        0xde => return Some((ins(addr, bytes, 1, "nop", "", InstrKind::Nop, None), 1)),
        0xdf => return Some((ins(addr, bytes, 1, "rts", "", InstrKind::Ret, None), 1)),
        0x9e => return Some((ins(addr, bytes, 1, "reit", "", InstrKind::Ret, None), 1)),
        0x00 => return Some((ins(addr, bytes, 1, "brk", "", InstrKind::Normal, None), 1)),
        _ => {}
    }
    // PUSH.size #IMM: 1010 111w (CGEN push32.b/w imm). First-byte
    // G readings are impossible: dest code would be >= 28.
    if b0 & 0xfe == 0xae {
        let size = (b0 & 1) as usize + 1;
        let mut rd = Rd { b: bytes, p: 1 };
        let v = rd.le(size)?;
        let mn = format!("push{}", suffix(size));
        return Some((
            ins(
                addr,
                bytes,
                rd.p,
                &mn,
                &format!("#{}", fmt_imm(v as i64)),
                InstrKind::Normal,
                None,
            ),
            rd.p,
        ));
    }
    // POPM (1000 1110) / PUSHM (1000 1111): register-mask byte.
    if b0 == 0x8e || b0 == 0x8f {
        if bytes.len() < 2 {
            return None;
        }
        let mask = bytes[1];
        let names: [&str; 8] = if b0 == 0x8e {
            ["r0", "r1", "r2", "r3", "a0", "a1", "sb", "fb"]
        } else {
            ["fb", "sb", "a1", "a0", "r3", "r2", "r1", "r0"]
        };
        let ops: Vec<&str> = (0..8)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| names[i])
            .collect();
        let mn = if b0 == 0x8e { "popm" } else { "pushm" };
        return Some((
            ins(addr, bytes, 2, mn, &ops.join(", "), InstrKind::Normal, None),
            2,
        ));
    }
    // Two-byte exact forms: B6 03 add.l #imm8,sp; B6 13 add.l
    // #imm16,sp; B6 53 push.l #imm32 (m32c.opc ADD.L/PUSH.L).
    if b0 == 0xb6 && bytes.len() >= 2 {
        let mut rd = Rd { b: bytes, p: 2 };
        let r = match bytes[1] {
            0x03 => {
                let v = rd.les(1)?;
                Some(("add.l", format!("#{}, sp", fmt_imm(v))))
            }
            0x13 => {
                let v = rd.les(2)?;
                Some(("add.l", format!("#{}, sp", fmt_imm(v))))
            }
            0x53 => {
                let v = rd.le(4)?;
                Some(("push.l", format!("#{}", fmt_imm(v as i64))))
            }
            _ => None,
        };
        if let Some((mn, ops)) = r {
            return Some((
                ins(addr, bytes, rd.p, mn, &ops, InstrKind::Normal, None),
                rd.p,
            ));
        }
    }
    if let Some(r) = g_src_dest(bytes, addr) {
        return Some(r);
    }
    if let Some(r) = imm_g(bytes, addr) {
        return Some(r);
    }
    if let Some(r) = imm_l(bytes, addr) {
        return Some(r);
    }
    if let Some(r) = push_jmpi(bytes, addr) {
        return Some(r);
    }
    if let Some(r) = q_forms(bytes, addr) {
        return Some(r);
    }
    // Direct jumps/calls (m32c.opc JMP.B/W/A, JSR.W/A, JMPS, JSRS).
    // Relative target = opcode_pc + 1 + disp (simulator formulas).
    match b0 {
        0xbb => {
            let d = bytes.get(1).map(|x| *x as i8 as i64)?;
            let t = (addr as i64 + 1 + d) as u64;
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "jmp.b",
                    &format!("0x{t:X}"),
                    InstrKind::Jump,
                    Some(t),
                ),
                2,
            ));
        }
        0xce => {
            let mut rd = Rd { b: bytes, p: 1 };
            let d = rd.les(2)?;
            let t = (addr as i64 + 1 + d) as u64;
            return Some((
                ins(
                    addr,
                    bytes,
                    3,
                    "jmp.w",
                    &format!("0x{t:X}"),
                    InstrKind::Jump,
                    Some(t),
                ),
                3,
            ));
        }
        0xcc => {
            let mut rd = Rd { b: bytes, p: 1 };
            let t = rd.le(3)? as u64;
            return Some((
                ins(
                    addr,
                    bytes,
                    4,
                    "jmp.a",
                    &format!("0x{t:X}"),
                    InstrKind::Jump,
                    Some(t),
                ),
                4,
            ));
        }
        0xcf => {
            let mut rd = Rd { b: bytes, p: 1 };
            let d = rd.les(2)?;
            let t = (addr as i64 + 1 + d) as u64;
            return Some((
                ins(
                    addr,
                    bytes,
                    3,
                    "jsr.w",
                    &format!("0x{t:X}"),
                    InstrKind::Call,
                    Some(t),
                ),
                3,
            ));
        }
        0xcd => {
            let mut rd = Rd { b: bytes, p: 1 };
            let t = rd.le(3)? as u64;
            return Some((
                ins(
                    addr,
                    bytes,
                    4,
                    "jsr.a",
                    &format!("0x{t:X}"),
                    InstrKind::Call,
                    Some(t),
                ),
                4,
            ));
        }
        0xdc | 0xdd => {
            let v = *bytes.get(1)?;
            let mn = if b0 == 0xdc { "jmps" } else { "jsrs" };
            let kind = if b0 == 0xdc {
                InstrKind::Jump
            } else {
                InstrKind::Call
            };
            return Some((ins(addr, bytes, 2, mn, &format!("#{v}"), kind, None), 2));
        }
        _ => {}
    }
    if let Some(r) = dspsp_mov(bytes, addr) {
        return Some(r);
    }
    // JMP.S: 01dd 101d, target = pc + 2 + (dd<<1 | d).
    if b0 & 0xce == 0x4a {
        let off = (((b0 >> 4) & 3) << 1) | (b0 & 1);
        let t = addr + 2 + off as u64;
        return Some((
            ins(
                addr,
                bytes,
                1,
                "jmp.s",
                &format!("0x{t:X}"),
                InstrKind::Jump,
                Some(t),
            ),
            1,
        ));
    }
    // Jcnd: 1ccc 101c disp8; cond = ccc<<1 | c (h-cond32 values).
    if b0 & 0x8e == 0x8a {
        let cond = (((b0 >> 4) & 7) << 1) | (b0 & 1);
        let name = JCC[cond as usize];
        if !name.is_empty() {
            let d = bytes.get(1).map(|x| *x as i8 as i64)?;
            let t = (addr as i64 + 1 + d) as u64;
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    name,
                    &format!("0x{t:X}"),
                    InstrKind::CondJump,
                    Some(t),
                ),
                2,
            ));
        }
    }
    // MOV.size:S #IMM,a0/a1: 10w1 110d, imm is 2 (w=0) or 3 (w=1) bytes.
    if b0 & 0xbe == 0xbc {
        let w = (b0 >> 6) & 1;
        let mut rd = Rd { b: bytes, p: 1 };
        let v = rd.le(if w == 1 { 3 } else { 2 })?;
        return Some((
            ins(
                addr,
                bytes,
                rd.p,
                if w == 1 { "mov.w" } else { "mov.b" },
                &format!("#{}, a{}", fmt_imm(v as i64), b0 & 1),
                InstrKind::Normal,
                None,
            ),
            rd.p,
        ));
    }
    // ADD.L:S #1/#2,A0/A1: 10i0 110d (imm value is i?2:1, no imm bytes).
    if b0 & 0xae == 0x88 {
        let v = if b0 & 0x40 != 0 { 2 } else { 1 };
        return Some((
            ins(
                addr,
                bytes,
                1,
                "add.l",
                &format!("#{v}, a{}", b0 & 1),
                InstrKind::Normal,
                None,
            ),
            1,
        ));
    }
    // ADD.L:Q #imm3,SP: 01ii 001i, imm = ii*2 + i + 1 (m32c.opc).
    if b0 & 0xce == 0x42 {
        let v = (((b0 >> 4) & 3) << 1) + (b0 & 1) + 1;
        return Some((
            ins(
                addr,
                bytes,
                1,
                "add.l",
                &format!("#{v}, sp"),
                InstrKind::Normal,
                None,
            ),
            1,
        ));
    }
    s_forms(bytes, addr)
}

pub fn sweep(bytes: &[u8], base: u64, _le: bool) -> Vec<Instruction> {
    // M32C is little-endian only; opcode bytes are stream-ordered.
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 1 => {
                out.push(ins);
                off += n;
            }
            _ => {
                // Unknown/truncated: G-space first bytes (bit7 set)
                // are at least 2-byte opcodes, everything else 1.
                let width = if bytes[off] >> 7 == 1 && off + 2 <= bytes.len() {
                    2
                } else {
                    1
                };
                let hex: String = bytes[off..off + width]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + width].to_vec(),
                    ".inst",
                    &hex,
                ));
                off += width;
            }
        }
    }
    out
}
