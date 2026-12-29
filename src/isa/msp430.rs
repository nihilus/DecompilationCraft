//! TI MSP430 (classic 16-bit core, MSP430X extensions excluded) subset
//! decoder: Format I double-operand, Format II single-operand and the
//! conditional/unconditional jumps.
//!
//! Format I (TI MSP430x Family User's Guide, instruction formats):
//! bits15-12 opcode (4 mov, 5 add, 6 addc, 7 subc, 8 sub, 9 cmp,
//! a dadd, b bit, c bic, d bis, e xor, f and; `bis` is the OR
//! operation), bits11-8 source register, bit7 Ad, bit6 BW (.b when
//! set), bits5-4 As, bits3-0 destination register. Extension words
//! follow in src-then-dst order.
//!
//! Source As modes: 00 register, 01 indexed X(Rn), 10 indirect @Rn,
//! 11 indirect-autoincrement @Rn+. Destination Ad is one bit: 0
//! register, 1 indexed (there is no indirect destination on this
//! core). Registers are
//! printed plainly: r0 is PC, r1 SP, r2 SR, r3 CG2. The CG special
//! cases need no extension word and are decoded as the constants the
//! hardware generates: r3 with any As is #0/#1/#2/#-1, r2 with
//! As=2/3 is #4/#8, r2 with As=1 is absolute `&addr`, PC with As=1 is
//! symbolic (the extension is a signed word offset from the address
//! of the extension word itself) and PC with As=3 is immediate.
//! Destination r2 with Ad=1 is absolute, destination PC with Ad=1 is
//! symbolic. Indexed offsets print signed decimal (`-4(r5)`),
//! immediates via `fmt_imm`.
//!
//! Format II: bits15-12 = 0001, bits11-10 = 00, bits9-7 sub-opcode
//! (0 rrc, 1 swpb, 2 rra, 3 sxt, 4 push, 5 call, 6 reti), bit6 BW
//! (shown only for rrc/rra/push, the forms that have a byte variant),
//! bits5-4 As, bits3-0 register, with the same source-mode decoding.
//! The reserved sub-opcode 7 and reserved bits11-10 patterns are
//! `.inst`. `reti` ignores its operand bits (no operand shown).
//! `call` records a target when its operand is immediate, absolute
//! or symbolic.
//!
//! Jumps: bits15-13 = 001, bits12-10 condition (0 jne, 1 jeq, 2 jnc,
//! 3 jc, 4 jn, 5 jge, 6 jl, 7 jmp), bits9-0 a signed word offset;
//! target = addr + 2 + 2*offset. The model classifier does not know
//! jeq/jge/jn/jc/jnc, so `kind` is set explicitly here.
//!
//! `mov #0, r3` (0x4303, the CG2 #0 source) is the NOP alias and is
//! decoded as `nop`. MSP430X (20-bit/CPUX) encodings are out of
//! scope: they land in `.inst` where the classic formats reject
//! them, or decode as their classic lookalike. A truncated
//! instruction (missing extension word) is a 2-byte `.inst`.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Msp430Isa { pub little_endian: bool }
//! impl Isa for Msp430Isa {
//!     fn id(&self) -> &'static str { "msp430" }
//!     fn name(&self) -> &'static str { "TI MSP430" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         msp430::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "msp430" => Msp430Isa { little_endian: true }
//! // in names(): ("msp430", "TI MSP430")     (no "(stub)" suffix)
//! ```

use crate::model::{InstrKind, Instruction};

fn read_word(bytes: &[u8], le: bool) -> u16 {
    let b = [bytes[0], bytes[1]];
    if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

struct Ctx<'a> {
    bytes: &'a [u8],
    le: bool,
    pos: usize,
}

impl<'a> Ctx<'a> {
    fn ext(&mut self) -> Option<u16> {
        let s = self.bytes.get(self.pos..self.pos + 2)?;
        let w = read_word(s, self.le);
        self.pos += 2;
        Some(w)
    }

    /// Source operand (As mode `mode` on register `reg`). The second
    /// field is the absolute address when the operand denotes one
    /// (immediate, absolute, symbolic), for `call` targets.
    fn source(&mut self, reg: u16, mode: u16, addr: u64) -> Option<(String, Option<u64>)> {
        match reg {
            3 => {
                let c = match mode {
                    0 => "#0",
                    1 => "#1",
                    2 => "#2",
                    _ => "#-1",
                };
                Some((c.to_string(), None))
            }
            2 => match mode {
                0 => Some(("r2".to_string(), None)),
                1 => {
                    let v = self.ext()?;
                    Some((format!("&0x{v:04X}"), Some(v as u64)))
                }
                2 => Some(("#4".to_string(), None)),
                _ => Some(("#8".to_string(), None)),
            },
            0 => match mode {
                0 => Some(("r0".to_string(), None)),
                1 => {
                    let ext_addr = addr + self.pos as u64;
                    let v = self.ext()? as i16 as i64;
                    let target = (ext_addr as i64 + v) as u64;
                    Some((format!("0x{target:X}"), Some(target)))
                }
                2 => Some(("@r0".to_string(), None)),
                _ => {
                    let v = self.ext()?;
                    Some((
                        format!("#{}", crate::model::fmt_imm(v as i64)),
                        Some(v as u64),
                    ))
                }
            },
            _ => match mode {
                0 => Some((format!("r{reg}"), None)),
                1 => {
                    let v = self.ext()? as i16;
                    Some((format!("{v}(r{reg})"), None))
                }
                2 => Some((format!("@r{reg}"), None)),
                _ => Some((format!("@r{reg}+"), None)),
            },
        }
    }

    /// Destination operand: Ad (1 bit) 0 = register, 1 = indexed,
    /// with PC indexed = symbolic and SR indexed = absolute.
    fn dest(&mut self, reg: u16, ad: u16, addr: u64) -> Option<String> {
        if ad == 0 {
            return Some(format!("r{reg}"));
        }
        match reg {
            0 => {
                let ext_addr = addr + self.pos as u64;
                let v = self.ext()? as i16 as i64;
                let target = (ext_addr as i64 + v) as u64;
                Some(format!("0x{target:X}"))
            }
            2 => {
                let v = self.ext()?;
                Some(format!("&0x{v:04X}"))
            }
            _ => {
                let v = self.ext()? as i16;
                Some(format!("{v}(r{reg})"))
            }
        }
    }
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let w = read_word(bytes, le);
    let mut ctx = Ctx { bytes, le, pos: 2 };
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };

    // NOP alias: mov #0, r3 (CG2 source As=0 generates #0).
    if w == 0x4303 {
        return Some(mk("nop", String::new(), InstrKind::Nop, None, 2));
    }

    // Jumps: bits15-13 = 001.
    if w >> 13 == 0b001 {
        let names = ["jne", "jeq", "jnc", "jc", "jn", "jge", "jl", "jmp"];
        let name = names[((w >> 10) & 7) as usize];
        let off = (((w & 0x3ff) as u32) << 22) as i32 >> 22;
        let target = (addr as i64 + 2 + off as i64 * 2) as u64;
        let kind = if name == "jmp" {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return Some(mk(name, format!("0x{target:X}"), kind, Some(target), 2));
    }

    // Format II single-operand: 0001 00sss ...
    if w >> 12 == 0x1 {
        if (w >> 10) & 3 != 0 {
            return None;
        }
        let sub = ((w >> 7) & 7) as usize;
        let names = ["rrc", "swpb", "rra", "sxt", "push", "call", "reti"];
        let name = names.get(sub)?;
        let bw = (w >> 6) & 1 == 1;
        if *name == "reti" {
            return Some(mk("reti", String::new(), InstrKind::Ret, None, 2));
        }
        let (op, abs) = ctx.source(w & 0xf, (w >> 4) & 3, addr)?;
        let full = if bw && matches!(*name, "rrc" | "rra" | "push") {
            format!("{name}.b")
        } else {
            name.to_string()
        };
        let (kind, target) = if *name == "call" {
            (InstrKind::Call, abs)
        } else {
            (InstrKind::Normal, None)
        };
        return Some(mk(&full, op, kind, target, ctx.pos));
    }

    // Format I double-operand: opcode nibble >= 4.
    if w >> 12 >= 4 {
        let names = [
            "mov", "add", "addc", "subc", "sub", "cmp", "dadd", "bit", "bic", "bis", "xor", "and",
        ];
        let name = names[((w >> 12) - 4) as usize];
        let bw = (w >> 6) & 1 == 1;
        let (src, _) = ctx.source((w >> 8) & 0xf, (w >> 4) & 3, addr)?;
        let dst = ctx.dest(w & 0xf, (w >> 7) & 1, addr)?;
        let full = if bw {
            format!("{name}.b")
        } else {
            name.to_string()
        };
        return Some(mk(
            &full,
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }

    None
}

pub fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
    Instruction::new(addr, chunk.to_vec(), ".inst", &hex)
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        if off + 2 > bytes.len() {
            out.push(inst(addr, &bytes[off..]));
            break;
        }
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) if n >= 2 => {
                out.push(ins);
                off += n;
            }
            _ => {
                out.push(inst(addr, &bytes[off..off + 2]));
                off += 2;
            }
        }
    }
    out
}
