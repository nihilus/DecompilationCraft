//! Intel 8086 subset decoder: 16-bit ModRM addressing (`[bx+si+disp]`,
//! direct `disp16`), the ALU/mov/shift/mul-div groups, short and near
//! branches, string ops, and segment/rep/lock prefixes (consumed).
//! Unknown encodings decode to `None`; the sweep then emits a one-byte
//! `db` line, like IDA falling back to data.
//!
//! Intel syntax, IDA-flavoured immediates (`0x4C00`, `-0x10`).

use crate::model::{InstrKind, Instruction, fmt_imm};

const REG16: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
const REG8: [&str; 8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
const SEG: [&str; 4] = ["es", "cs", "ss", "ds"];
const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"];
const CC_JUMP: [&str; 16] = [
    "jo", "jno", "jb", "jnb", "jz", "jnz", "jbe", "jnbe", "js", "jns", "jp", "jnp", "jl", "jnl",
    "jle", "jnle",
];
const LOOP: [&str; 4] = ["loopne", "loope", "loop", "jcxz"];

fn reg16(i: u8) -> &'static str {
    REG16[(i & 7) as usize]
}
fn reg8(i: u8) -> &'static str {
    REG8[(i & 7) as usize]
}

struct ModRm {
    reg: u8,
    /// Register index when mod == 3, else the `[..]` memory text.
    rm_reg: Option<u8>,
    mem: Option<String>,
}

impl ModRm {
    fn is_mem(&self) -> bool {
        self.mem.is_some()
    }
    /// Register operand (`reg` field) at the given width.
    fn reg_text(&self, w: bool) -> String {
        if w {
            reg16(self.reg).to_string()
        } else {
            reg8(self.reg).to_string()
        }
    }
    /// `r/m` operand; in memory, optionally with a `byte/word ptr` word.
    fn rm_text(&self, w: bool, size_word: bool) -> String {
        if let Some(r) = self.rm_reg {
            if w {
                reg16(r).to_string()
            } else {
                reg8(r).to_string()
            }
        } else {
            let mem = self.mem.clone().unwrap_or_default();
            if size_word {
                format!("{} {mem}", if w { "word ptr" } else { "byte ptr" })
            } else {
                mem
            }
        }
    }
}

struct Dec<'a> {
    bytes: &'a [u8],
    pos: usize,
    seg: Option<&'static str>,
    rep: Option<u8>,
    lock: bool,
}

impl<'a> Dec<'a> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn u16le(&mut self) -> Option<u16> {
        let s = self.bytes.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_le_bytes(s.try_into().ok()?))
    }
    fn i8val(&mut self) -> Option<i64> {
        Some(self.u8()? as i8 as i64)
    }

    /// 16-bit ModRM: `mod`/`reg`/`r/m` with the 8086 addressing forms
    /// (`bx+si`, `bp+di`, direct `disp16` for mod 0 r/m 6, disp8/disp16).
    fn modrm(&mut self) -> Option<ModRm> {
        let b = self.u8()?;
        let modu = b >> 6;
        let reg = (b >> 3) & 7;
        let rm = b & 7;
        if modu == 3 {
            return Some(ModRm {
                reg,
                rm_reg: Some(rm),
                mem: None,
            });
        }
        let inner = if modu == 0 && rm == 6 {
            format!("0x{:04X}", self.u16le()?)
        } else {
            let mut text = match rm {
                0 => "bx+si".to_string(),
                1 => "bx+di".to_string(),
                2 => "bp+si".to_string(),
                3 => "bp+di".to_string(),
                4 => "si".to_string(),
                5 => "di".to_string(),
                6 => "bp".to_string(),
                _ => "bx".to_string(),
            };
            let disp: i64 = match modu {
                1 => self.i8val()?,
                2 => self.u16le()? as i16 as i64,
                _ => 0,
            };
            if disp > 0 {
                text.push_str(&format!("+{}", fmt_imm(disp)));
            } else if disp < 0 {
                text.push_str(&fmt_imm(disp));
            }
            text
        };
        let mem = match self.seg {
            Some(s) => format!("{s}:[{inner}]"),
            None => format!("[{inner}]"),
        };
        Some(ModRm {
            reg,
            rm_reg: None,
            mem: Some(mem),
        })
    }

    fn moffs(&self, disp: u16) -> String {
        match self.seg {
            Some(s) => format!("{s}:[0x{disp:04X}]"),
            None => format!("[0x{disp:04X}]"),
        }
    }

    fn rel8_target(&mut self, addr: u64) -> Option<u64> {
        let r = self.i8val()?;
        Some(addr.wrapping_add(self.pos as u64).wrapping_add(r as u64))
    }
    fn rel16_target(&mut self, addr: u64) -> Option<u64> {
        let r = self.u16le()? as i16 as i64;
        Some(addr.wrapping_add(self.pos as u64).wrapping_add(r as u64))
    }
}

/// Decode one instruction at `addr`: (mnemonic, operands, kind, target,
/// length). `None` when the encoding is outside the supported subset
/// or the bytes run out.
fn decode(bytes: &[u8], addr: u64) -> Option<(String, String, InstrKind, Option<u64>, usize)> {
    let mut dec = Dec {
        bytes,
        pos: 0,
        seg: None,
        rep: None,
        lock: false,
    };
    // Prefixes: segment overrides, lock, rep/repne. Consumed here; the
    // segment applies to the memory operand, rep to string ops below.
    loop {
        match dec.peek()? {
            0x26 => {
                dec.seg = Some("es");
                dec.pos += 1;
            }
            0x2e => {
                dec.seg = Some("cs");
                dec.pos += 1;
            }
            0x36 => {
                dec.seg = Some("ss");
                dec.pos += 1;
            }
            0x3e => {
                dec.seg = Some("ds");
                dec.pos += 1;
            }
            0xf0 => {
                dec.lock = true;
                dec.pos += 1;
            }
            0xf2 | 0xf3 => {
                dec.rep = Some(dec.u8()?);
            }
            _ => break,
        }
    }
    let opcode = dec.u8()?;
    let mut mnemonic: String;
    let mut operands = String::new();
    let mut kind = InstrKind::Normal;
    let mut target: Option<u64> = None;

    if matches!(
        opcode,
        0x06 | 0x07 | 0x0e | 0x0f | 0x16 | 0x17 | 0x1e | 0x1f
    ) {
        // Segment push/pop (0F is the 8086-only pop cs).
        let (mn, op) = match opcode {
            0x06 => ("push", "es"),
            0x07 => ("pop", "es"),
            0x0e => ("push", "cs"),
            0x0f => ("pop", "cs"),
            0x16 => ("push", "ss"),
            0x17 => ("pop", "ss"),
            0x1e => ("push", "ds"),
            _ => ("pop", "ds"),
        };
        mnemonic = mn.to_string();
        operands = op.to_string();
    } else if matches!(
        opcode,
        0x27 | 0x2f
            | 0x37
            | 0x3f
            | 0x9b
            | 0x9c
            | 0x9d
            | 0x9e
            | 0x9f
            | 0xce
            | 0xd7
            | 0xf5
            | 0xf8
            | 0xf9
            | 0xfa
            | 0xfb
            | 0xfc
            | 0xfd
    ) {
        mnemonic = match opcode {
            0x27 => "daa",
            0x2f => "das",
            0x37 => "aaa",
            0x3f => "aas",
            0x9b => "wait",
            0x9c => "pushf",
            0x9d => "popf",
            0x9e => "sahf",
            0x9f => "lahf",
            0xce => "into",
            0xd7 => "xlat",
            0xf5 => "cmc",
            0xf8 => "clc",
            0xf9 => "stc",
            0xfa => "cli",
            0xfb => "sti",
            0xfc => "cld",
            _ => "std",
        }
        .to_string();
    } else if opcode == 0xf4 {
        mnemonic = "hlt".to_string();
    } else if (0x40..=0x47).contains(&opcode) {
        mnemonic = "inc".to_string();
        operands = reg16(opcode & 7).to_string();
    } else if (0x48..=0x4f).contains(&opcode) {
        mnemonic = "dec".to_string();
        operands = reg16(opcode & 7).to_string();
    } else if (0x50..=0x57).contains(&opcode) {
        mnemonic = "push".to_string();
        operands = reg16(opcode & 7).to_string();
    } else if (0x58..=0x5f).contains(&opcode) {
        mnemonic = "pop".to_string();
        operands = reg16(opcode & 7).to_string();
    } else if (0x70..=0x7f).contains(&opcode) {
        mnemonic = CC_JUMP[(opcode & 0x0f) as usize].to_string();
        kind = InstrKind::CondJump;
        target = dec.rel8_target(addr);
        operands = format!("0x{:X}", target.unwrap());
    } else if (0x90..=0x97).contains(&opcode) {
        if opcode == 0x90 {
            mnemonic = "nop".to_string();
            kind = InstrKind::Nop;
        } else {
            mnemonic = "xchg".to_string();
            operands = format!("ax, {}", reg16(opcode & 7));
        }
    } else if (0xb0..=0xb7).contains(&opcode) {
        mnemonic = "mov".to_string();
        let imm = dec.u8()?;
        operands = format!("{}, {}", reg8(opcode & 7), fmt_imm(imm as i64));
    } else if (0xb8..=0xbf).contains(&opcode) {
        mnemonic = "mov".to_string();
        let imm = dec.u16le()?;
        operands = format!("{}, {}", reg16(opcode & 7), fmt_imm(imm as i64));
    } else if (0xe0..=0xe3).contains(&opcode) {
        mnemonic = LOOP[(opcode - 0xe0) as usize].to_string();
        kind = InstrKind::CondJump;
        target = dec.rel8_target(addr);
        operands = format!("0x{:X}", target.unwrap());
    } else if opcode == 0xe8 || opcode == 0xe9 {
        kind = if opcode == 0xe8 {
            mnemonic = "call".to_string();
            InstrKind::Call
        } else {
            mnemonic = "jmp".to_string();
            InstrKind::Jump
        };
        target = dec.rel16_target(addr);
        operands = format!("0x{:X}", target.unwrap());
    } else if opcode == 0xeb {
        mnemonic = "jmp".to_string();
        kind = InstrKind::Jump;
        target = dec.rel8_target(addr);
        operands = format!("0x{:X}", target.unwrap());
    } else if opcode == 0xea || opcode == 0x9a {
        let off = dec.u16le()?;
        let segv = dec.u16le()?;
        mnemonic = if opcode == 0xea {
            kind = InstrKind::Jump;
            "jmp".to_string()
        } else {
            kind = InstrKind::Call;
            "call".to_string()
        };
        target = Some(segv as u64 * 16 + off as u64);
        operands = format!("0x{segv:04X}:0x{off:04X}");
    } else if opcode == 0xc2 || opcode == 0xca {
        mnemonic = if opcode == 0xc2 {
            "ret".to_string()
        } else {
            "retf".to_string()
        };
        kind = InstrKind::Ret;
        let imm = dec.u16le()?;
        operands = fmt_imm(imm as i64);
    } else if opcode == 0xc3 || opcode == 0xcb || opcode == 0xcf {
        mnemonic = match opcode {
            0xc3 => "ret",
            0xcb => "retf",
            _ => "iret",
        }
        .to_string();
        kind = InstrKind::Ret;
    } else if opcode == 0xcc {
        mnemonic = "int3".to_string();
    } else if opcode == 0xcd {
        mnemonic = "int".to_string();
        let imm = dec.u8()?;
        operands = fmt_imm(imm as i64);
    } else if matches!(
        opcode,
        0xa4 | 0xa5 | 0xa6 | 0xa7 | 0xaa | 0xab | 0xac | 0xad | 0xae | 0xaf
    ) {
        let base = match opcode {
            0xa4 => "movsb",
            0xa5 => "movsw",
            0xa6 => "cmpsb",
            0xa7 => "cmpsw",
            0xaa => "stosb",
            0xab => "stosw",
            0xac => "lodsb",
            0xad => "lodsw",
            0xae => "scasb",
            _ => "scasw",
        };
        let compare = matches!(opcode, 0xa6 | 0xa7 | 0xae | 0xaf);
        mnemonic = match dec.rep {
            Some(0xf3) if compare => format!("repe {base}"),
            Some(0xf2) if compare => format!("repne {base}"),
            Some(_) => format!("rep {base}"),
            None => base.to_string(),
        };
    } else if opcode == 0xa8 || opcode == 0xa9 {
        mnemonic = "test".to_string();
        if opcode == 0xa8 {
            let imm = dec.u8()?;
            operands = format!("al, {}", fmt_imm(imm as i64));
        } else {
            let imm = dec.u16le()?;
            operands = format!("ax, {}", fmt_imm(imm as i64));
        }
    } else if (0xa0..=0xa3).contains(&opcode) {
        mnemonic = "mov".to_string();
        let disp = dec.u16le()?;
        let mem = dec.moffs(disp);
        operands = match opcode {
            0xa0 => format!("al, {mem}"),
            0xa1 => format!("ax, {mem}"),
            0xa2 => format!("{mem}, al"),
            _ => format!("{mem}, ax"),
        };
    } else if matches!(
        opcode,
        0xe4 | 0xe5 | 0xe6 | 0xe7 | 0xec | 0xed | 0xee | 0xef
    ) {
        let port_imm = dec.peek()?;
        let imm_port = !(0xec..=0xef).contains(&opcode);
        if imm_port {
            dec.u8()?;
        }
        let port = if imm_port {
            fmt_imm(port_imm as i64)
        } else {
            "dx".to_string()
        };
        let (mn, acc) = match opcode {
            0xe4 | 0xec => ("in", "al"),
            0xe5 | 0xed => ("in", "ax"),
            0xe6 | 0xee => ("out", "al"),
            _ => ("out", "ax"),
        };
        mnemonic = mn.to_string();
        operands = if mn == "in" {
            format!("{acc}, {port}")
        } else {
            format!("{port}, {acc}")
        };
    } else if opcode == 0xd4 || opcode == 0xd5 {
        mnemonic = if opcode == 0xd4 {
            "aam".to_string()
        } else {
            "aad".to_string()
        };
        let imm = dec.u8()?;
        if imm != 0x0a {
            operands = fmt_imm(imm as i64);
        }
    } else if (opcode & 0xc0) == 0x00 && (opcode & 0x07) <= 0x03 {
        // ALU r/m <-> reg, 00..3B rows.
        let w = opcode & 1 != 0;
        let d = opcode & 2 != 0;
        mnemonic = ALU[((opcode >> 3) & 7) as usize].to_string();
        let m = dec.modrm()?;
        operands = if d {
            format!("{}, {}", m.reg_text(w), m.rm_text(w, false))
        } else {
            format!("{}, {}", m.rm_text(w, false), m.reg_text(w))
        };
    } else if opcode < 0x40 && (opcode & 0x07) == 0x04 {
        mnemonic = ALU[((opcode >> 3) & 7) as usize].to_string();
        let imm = dec.u8()?;
        operands = format!("al, {}", fmt_imm(imm as i64));
    } else if opcode < 0x40 && (opcode & 0x07) == 0x05 {
        mnemonic = ALU[((opcode >> 3) & 7) as usize].to_string();
        let imm = dec.u16le()?;
        operands = format!("ax, {}", fmt_imm(imm as i64));
    } else if opcode == 0x86 || opcode == 0x87 {
        let w = opcode & 1 != 0;
        mnemonic = "xchg".to_string();
        let m = dec.modrm()?;
        operands = format!("{}, {}", m.rm_text(w, false), m.reg_text(w));
    } else if opcode == 0x84 || opcode == 0x85 {
        let w = opcode & 1 != 0;
        mnemonic = "test".to_string();
        let m = dec.modrm()?;
        operands = format!("{}, {}", m.rm_text(w, false), m.reg_text(w));
    } else if (0x88..=0x8b).contains(&opcode) {
        let w = opcode & 1 != 0;
        let d = opcode & 2 != 0;
        mnemonic = "mov".to_string();
        let m = dec.modrm()?;
        operands = if d {
            format!("{}, {}", m.reg_text(w), m.rm_text(w, false))
        } else {
            format!("{}, {}", m.rm_text(w, false), m.reg_text(w))
        };
    } else if opcode == 0x8c {
        mnemonic = "mov".to_string();
        let m = dec.modrm()?;
        let seg = SEG.get(m.reg as usize)?.to_string();
        operands = format!("{}, {seg}", m.rm_text(true, true));
    } else if opcode == 0x8d {
        mnemonic = "lea".to_string();
        let m = dec.modrm()?;
        if !m.is_mem() {
            return None;
        }
        operands = format!("{}, {}", reg16(m.reg), m.mem.clone().unwrap_or_default());
    } else if opcode == 0x8e {
        mnemonic = "mov".to_string();
        let m = dec.modrm()?;
        let seg = SEG.get(m.reg as usize)?.to_string();
        operands = format!("{seg}, {}", m.rm_text(true, true));
    } else if opcode == 0x8f {
        let m = dec.modrm()?;
        if m.reg != 0 {
            return None;
        }
        mnemonic = "pop".to_string();
        operands = m.rm_text(true, true);
    } else if opcode == 0xc4 || opcode == 0xc5 {
        mnemonic = if opcode == 0xc4 {
            "les".to_string()
        } else {
            "lds".to_string()
        };
        let m = dec.modrm()?;
        if !m.is_mem() {
            return None;
        }
        operands = format!("{}, {}", reg16(m.reg), m.mem.clone().unwrap_or_default());
    } else if opcode == 0xc6 || opcode == 0xc7 {
        let m = dec.modrm()?;
        if m.reg != 0 {
            return None;
        }
        let w = opcode & 1 != 0;
        mnemonic = "mov".to_string();
        if w {
            let imm = dec.u16le()?;
            operands = format!("{}, {}", m.rm_text(true, true), fmt_imm(imm as i64));
        } else {
            let imm = dec.u8()?;
            operands = format!("{}, {}", m.rm_text(false, true), fmt_imm(imm as i64));
        }
    } else if matches!(opcode, 0x80 | 0x81 | 0x82 | 0x83) {
        // ALU r/m, imm. 83 is the 80186 sign-extended imm8 form.
        let w = matches!(opcode, 0x81 | 0x83);
        let m = dec.modrm()?;
        mnemonic = ALU[m.reg as usize].to_string();
        if w && opcode == 0x83 {
            let imm = dec.u8()? as i8 as i64;
            operands = format!("{}, {}", m.rm_text(true, true), fmt_imm(imm));
        } else if w {
            let imm = dec.u16le()?;
            operands = format!("{}, {}", m.rm_text(true, true), fmt_imm(imm as i64));
        } else {
            let imm = dec.u8()?;
            operands = format!("{}, {}", m.rm_text(false, true), fmt_imm(imm as i64));
        }
    } else if matches!(opcode, 0xc0 | 0xc1) {
        // Shift r/m by imm8 (80186+ form; 8086 has only D0-D3).
        let w = opcode & 1 != 0;
        let m = dec.modrm()?;
        mnemonic = SHIFT[m.reg as usize].to_string();
        let imm = dec.u8()?;
        operands = format!("{}, {}", m.rm_text(w, true), fmt_imm(imm as i64));
    } else if (0xd0..=0xd3).contains(&opcode) {
        let w = opcode & 1 != 0;
        let by_cl = opcode & 2 != 0;
        let m = dec.modrm()?;
        mnemonic = SHIFT[m.reg as usize].to_string();
        operands = format!("{}, {}", m.rm_text(w, true), if by_cl { "cl" } else { "1" });
    } else if opcode == 0xf6 || opcode == 0xf7 {
        let w = opcode & 1 != 0;
        let m = dec.modrm()?;
        match m.reg {
            0 => {
                mnemonic = "test".to_string();
                if w {
                    let imm = dec.u16le()?;
                    operands = format!("{}, {}", m.rm_text(true, true), fmt_imm(imm as i64));
                } else {
                    let imm = dec.u8()?;
                    operands = format!("{}, {}", m.rm_text(false, true), fmt_imm(imm as i64));
                }
            }
            1 => return None,
            2 => {
                mnemonic = "not".to_string();
                operands = m.rm_text(w, true);
            }
            3 => {
                mnemonic = "neg".to_string();
                operands = m.rm_text(w, true);
            }
            4 => {
                mnemonic = "mul".to_string();
                operands = m.rm_text(w, true);
            }
            5 => {
                mnemonic = "imul".to_string();
                operands = m.rm_text(w, true);
            }
            6 => {
                mnemonic = "div".to_string();
                operands = m.rm_text(w, true);
            }
            _ => {
                mnemonic = "idiv".to_string();
                operands = m.rm_text(w, true);
            }
        }
    } else if opcode == 0xfe {
        let m = dec.modrm()?;
        match m.reg {
            0 => {
                mnemonic = "inc".to_string();
                operands = m.rm_text(false, true);
            }
            1 => {
                mnemonic = "dec".to_string();
                operands = m.rm_text(false, true);
            }
            _ => return None,
        }
    } else if opcode == 0xff {
        let m = dec.modrm()?;
        match m.reg {
            0 => {
                mnemonic = "inc".to_string();
                operands = m.rm_text(true, true);
            }
            1 => {
                mnemonic = "dec".to_string();
                operands = m.rm_text(true, true);
            }
            2 => {
                mnemonic = "call".to_string();
                kind = InstrKind::Call;
                operands = m.rm_text(true, true);
            }
            3 => {
                if !m.is_mem() {
                    return None;
                }
                mnemonic = "call".to_string();
                kind = InstrKind::Call;
                operands = format!("dword ptr {}", m.mem.clone().unwrap_or_default());
            }
            4 => {
                mnemonic = "jmp".to_string();
                kind = InstrKind::Jump;
                operands = m.rm_text(true, true);
            }
            5 => {
                if !m.is_mem() {
                    return None;
                }
                mnemonic = "jmp".to_string();
                kind = InstrKind::Jump;
                operands = format!("dword ptr {}", m.mem.clone().unwrap_or_default());
            }
            6 => {
                mnemonic = "push".to_string();
                operands = m.rm_text(true, true);
            }
            _ => return None,
        }
    } else {
        return None;
    }

    if dec.lock && dec.rep.is_none() {
        mnemonic = format!("lock {mnemonic}");
    }
    Some((mnemonic, operands, kind, target, dec.pos))
}

/// Linear-sweep `bytes` starting at `base`.
pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base.wrapping_add(off as u64);
        match decode(&bytes[off..], addr) {
            Some((mnemonic, operands, kind, target, len)) if len > 0 => {
                let mut ins =
                    Instruction::new(addr, bytes[off..off + len].to_vec(), &mnemonic, &operands);
                ins.kind = kind;
                ins.target = target;
                off += len;
                out.push(ins);
            }
            _ => {
                let mut ins =
                    Instruction::new(addr, vec![bytes[off]], "db", &format!("{:02X}", bytes[off]));
                ins.kind = InstrKind::Normal;
                off += 1;
                out.push(ins);
            }
        }
    }
    out
}
