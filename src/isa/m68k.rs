//! MC68000 subset decoder (big-endian words, the 68000 canonical form;
//! little-endian sweep is available for ColdFire-style images).
//! Effective-address modes decode to text; word/long immediates and
//! displacement extensions consume their extra words.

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
    fn peek(&self) -> Option<u16> {
        let s = self.bytes.get(self.pos..self.pos + 2)?;
        Some(if self.le {
            u16::from_le_bytes(s.try_into().unwrap())
        } else {
            u16::from_be_bytes(s.try_into().unwrap())
        })
    }
    /// Effective address text for mode/reg at operand `size` (0,1,2).
    fn ea(&mut self, mode: u16, reg: u16, size: u32) -> String {
        match mode {
            0 => format!("d{reg}"),
            1 => format!("a{reg}"),
            2 => format!("(a{reg})"),
            3 => format!("(a{reg})+"),
            4 => format!("-(a{reg})"),
            5 => {
                let d = self.word().unwrap_or(0) as i16;
                format!("{d}(a{reg})")
            }
            6 => {
                let ext = self.word().unwrap_or(0);
                let idx = (ext >> 12) & 7;
                let long = ext & 0x800 != 0;
                let idx_name = if long {
                    format!("a{idx}")
                } else {
                    format!("d{idx}")
                };
                let d = (ext & 0xff) as i8;
                format!("{d}(a{reg},{idx_name})")
            }
            7 => match reg {
                0 => {
                    let v = self.word().unwrap_or(0);
                    format!("${v:04X}.w")
                }
                1 => {
                    let hi = self.word().unwrap_or(0) as u32;
                    let lo = self.word().unwrap_or(0) as u32;
                    format!("${:08X}.l", (hi << 16) | lo)
                }
                2 => {
                    let d = self.word().unwrap_or(0) as i16;
                    format!("{d}(pc)")
                }
                3 => {
                    let ext = self.word().unwrap_or(0);
                    let idx = (ext >> 12) & 7;
                    let d = (ext & 0xff) as i8;
                    format!("{d}(pc,d{idx})")
                }
                4 => {
                    // Immediate: 1 word for byte/word, 2 for long.
                    if size == 2 {
                        let hi = self.word().unwrap_or(0) as u32;
                        let lo = self.word().unwrap_or(0) as u32;
                        format!("#${:08X}", (hi << 16) | lo)
                    } else {
                        let v = self.word().unwrap_or(0);
                        format!("#${v:04X}")
                    }
                }
                _ => format!("?7/{reg}"),
            },
            _ => format!("?{mode}/{reg}"),
        }
    }
    fn ea_from(&mut self, bits: u16, size: u32) -> String {
        let mode = ((bits >> 3) & 7) as u16;
        let reg = (bits & 7) as u16;
        self.ea(mode, reg, size)
    }
}

fn size_suffix(size: u32) -> &'static str {
    match size {
        0 => ".b",
        1 => ".w",
        _ => ".l",
    }
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let mut ctx = Ctx { bytes, pos: 0, le };
    let w = ctx.word()?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    let top4 = w >> 12;
    let size3 = ((w >> 6) & 3) as u32; // 0 byte, 1 word, 3 long maps below
    let real_size = if size3 == 3 { 2 } else { size3 };

    match w {
        0x4e71 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 2)),
        0x4e75 => return Some(mk("rts", String::new(), InstrKind::Ret, None, 2)),
        0x4e73 => return Some(mk("rte", String::new(), InstrKind::Ret, None, 2)),
        0x4e77 => return Some(mk("rtr", String::new(), InstrKind::Ret, None, 2)),
        0x4e70 => return Some(mk("reset", String::new(), InstrKind::Normal, None, 2)),
        0x4e72 => {
            let v = ctx.word().unwrap_or(0);
            return Some(mk(
                "stop",
                format!("#{v:04X}"),
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
        _ => {}
    }
    if w & 0xfff0 == 0x4e40 {
        return Some(mk(
            "trap",
            format!("#{}", w & 0xf),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    // LINK/UNLK: 0100 1110 0101 {0,1}rrr -- bits15-4 = 0x4e5, bit3
    // selects link (0) / unlk (1), bits2-0 are An. A 0xffe0 mask can
    // never match 0x4e50 (it clears bit4, which the value has set).
    if w & 0xfff0 == 0x4e50 {
        let reg = w & 7;
        if w & 0x0008 == 0 {
            let v = ctx.word().unwrap_or(0) as i16;
            return Some(mk(
                "link",
                format!("a{reg}, #{v}"),
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
        return Some(mk("unlk", format!("a{reg}"), InstrKind::Normal, None, 2));
    }

    // Immediate ALU group: 0000 xxss mode reg (ORI/ANDI/SUBI/ADDI/CMPI).
    let immop = match (w >> 8) & 0xff {
        0x00 => Some("ori"),
        0x02 => Some("andi"),
        0x04 => Some("subi"),
        0x06 => Some("addi"),
        0x0c => Some("cmpi"),
        _ => None,
    };
    if top4 == 0 && matches!((w >> 8) & 0xff, 0x00 | 0x02 | 0x04 | 0x06 | 0x0c) {
        if let Some(name) = immop {
            let ea = ctx.ea_from(w, real_size);
            return Some(mk(
                &format!("{name}{}", size_suffix(real_size)),
                ea,
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
    }
    // MOVEQ: 0111 rrr0 iiiiiiii
    if top4 == 0x7 && w & 0x0100 == 0 {
        let reg = (w >> 9) & 7;
        let imm = (w & 0xff) as i8;
        return Some(mk(
            "moveq",
            format!("#{}, d{reg}", crate::model::fmt_imm(imm as i64)),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    // MOVE: 00ss dddm mmss srrr (top bits 00, size != 10)
    if w >> 14 == 0 && ((w >> 12) & 3) != 2 {
        let sz = ((w >> 12) & 3) as u32;
        let real = if sz == 3 { 2 } else { sz };
        let dreg = (w >> 9) & 7;
        let dmode = (w >> 6) & 7;
        let smode = (w >> 3) & 7;
        let sreg = w & 7;
        let src = ctx.ea(smode, sreg, real);
        let dst = ctx.ea(dmode, dreg, real);
        return Some(mk(
            &format!("move{}", size_suffix(real)),
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }
    // LEA: 0100 rrrm mrrr (rrr != 0)
    if top4 == 0x4 && (w >> 9) & 7 != 0 && w & 0xffc0 != 0x4e00 {
        let reg = (w >> 9) & 7;
        let mode = (w >> 3) & 7;
        let oreg = w & 7;
        if mode >= 2 {
            let ea = ctx.ea(mode, oreg, 2);
            if !ea.starts_with('d') || mode == 2 {
                return Some(mk(
                    "lea",
                    format!("{ea}, a{reg}"),
                    InstrKind::Normal,
                    None,
                    ctx.pos,
                ));
            }
        }
    }
    // NEG/NOT/TST/NEGX single-operand group 0100 xxss ea.
    let single = match (w >> 8) & 0xff {
        0x40 => Some("negx"),
        0x44 => Some("neg"),
        0x46 => Some("not"),
        0x4a => Some("tst"),
        _ => None,
    };
    if top4 == 0x4 {
        if let Some(name) = single {
            let ea = ctx.ea_from(w, real_size);
            return Some(mk(
                &format!("{name}{}", size_suffix(real_size)),
                ea,
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
        // JSR/JMP through EA: 0100 1110 10ss ssss / 0100 1110 11ss
        if w & 0xffe0 == 0x4ea0 {
            let ea_start = ctx.pos;
            let ea = ctx.ea_from(w, 2);
            let _ = ea_start;
            return Some(mk("jsr", ea, InstrKind::Call, None, ctx.pos));
        }
        if w & 0xffe0 == 0x4ec0 {
            let ea = ctx.ea_from(w, 2);
            return Some(mk("jmp", ea, InstrKind::Jump, None, ctx.pos));
        }
        // PEA: 0100 0001 mode reg
        if w & 0xffc0 == 0x4100 {
            let ea = ctx.ea_from(w, 2);
            return Some(mk("pea", ea, InstrKind::Normal, None, ctx.pos));
        }
    }
    // ADDQ/SUBQ + DBcc/Scc: 0101 ...
    if top4 == 0x5 {
        if w & 0xffe0 == 0x50c0 {
            // DBcc Dn, disp16
            let cc = (w >> 8) & 0xf;
            let reg = w & 7;
            let d = ctx.word().unwrap_or(0) as i16;
            let target = (addr as i64 + 2 + d as i64 * 2) as u64;
            let name = DBCC[(cc & 0xf) as usize];
            return Some(mk(
                &format!("d{name}"),
                format!("d{reg}, 0x{target:X}"),
                InstrKind::CondJump,
                Some(target),
                ctx.pos,
            ));
        }
        let is_sub = w & 0x0100 != 0;
        let imm3 = (w >> 9) & 7;
        let mode = (w >> 3) & 7;
        let reg = w & 7;
        if mode == 1 {
            let ea = format!("#{imm3}, a{reg}");
            return Some(mk(
                if is_sub { "subq" } else { "addq" },
                ea,
                InstrKind::Normal,
                None,
                2,
            ));
        }
        if mode == 0 {
            let name = if is_sub { "subq" } else { "addq" };
            return Some(mk(
                name,
                format!("#{}, d{reg}", if imm3 == 0 { 8 } else { imm3 }),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        let ea = ctx.ea(mode, reg, real_size);
        return Some(mk(
            if is_sub { "subq" } else { "addq" },
            format!("#{imm3}, {ea}"),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }
    // Branches: 0110 cond disp8 (00 = word disp, FF = long disp).
    if top4 == 0x6 {
        let cond = (w >> 8) & 0xf;
        let disp8 = (w & 0xff) as i8 as i64;
        let (target, kind) = if disp8 == 0 {
            let d = ctx.word().unwrap_or(0) as i16 as i64;
            ((addr as i64 + 2 + d) as u64, true)
        } else if disp8 == -1 {
            let hi = ctx.word().unwrap_or(0) as u32;
            let lo = ctx.word().unwrap_or(0) as u32;
            (
                (addr as i64 + 2 + (((hi << 16) | lo) as i32) as i64) as u64,
                true,
            )
        } else {
            ((addr as i64 + 2 + disp8) as u64, false)
        };
        let _ = kind;
        let name = BCC[(cond & 0xf) as usize];
        let k = if cond == 0 {
            InstrKind::Jump
        } else if cond == 1 {
            InstrKind::Call
        } else {
            InstrKind::CondJump
        };
        return Some(mk(name, format!("0x{target:X}"), k, Some(target), ctx.pos));
    }
    // ALU groups OR/SUB/AND/ADD: nnnn rrrd ssss ssss
    let alu = match top4 {
        0x8 => Some("or"),
        0x9 => Some("sub"),
        0xb => Some("cmp"),
        0xc => Some("and"),
        0xd => Some("add"),
        _ => None,
    };
    if let Some(name) = alu {
        let reg = (w >> 9) & 7;
        let dir = w & 0x0100 != 0;
        let mode = (w >> 3) & 7;
        let oreg = w & 7;
        if dir {
            let ea = ctx.ea(mode, oreg, real_size);
            return Some(mk(
                &format!("{name}{}", size_suffix(real_size)),
                format!("d{reg}, {ea}"),
                InstrKind::Normal,
                None,
                ctx.pos,
            ));
        }
        let ea = ctx.ea(mode, oreg, real_size);
        return Some(mk(
            &format!("{name}{}", size_suffix(real_size)),
            format!("{ea}, d{reg}"),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }
    let _ = ctx.peek();
    None
}

const BCC: [&str; 16] = [
    "bra", "bsr", "bhi", "bls", "bcc", "bcs", "bne", "beq", "bvc", "bvs", "bpl", "bmi", "bge",
    "blt", "bgt", "ble",
];
const DBCC: [&str; 16] = [
    "dbt", "dbra", "dbhi", "dbls", "dbcc", "dbcs", "dbne", "dbeq", "dbvc", "dbvs", "dbpl", "dbmi",
    "dbge", "dblt", "dbgt", "dble",
];

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, little_endian) {
            Some((ins, n)) if n >= 2 => {
                out.push(ins);
                off += n;
            }
            _ => {
                let w = if little_endian {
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
