//! PDP-11 subset decoder: double-operand instructions (mov/cmp/bit/bic/
//! bis/add/sub), the common single-operand group, jmp/jsr/rts, and
//! condition branches. Operands are written with PDP-11 modes
//! (`r5`, `(r5)`, `(r5)+`, `@(r5)+`, `-(r5)`, `@-(r5)`, `x(r5)`,
//! `@x(r5)`, `#x`, `@#x`).

use crate::model::{InstrKind, Instruction};

struct Ctx<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Ctx<'a> {
    fn word(&mut self) -> u16 {
        let w = u16::from_le_bytes(
            self.bytes
                .get(self.pos..self.pos + 2)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0, 0]),
        );
        self.pos += 2;
        w
    }
    fn operand(&mut self, mode: u16, reg: u16) -> String {
        match (mode, reg) {
            (0, _) => format!("r{reg}"),
            (1, _) => format!("(r{reg})"),
            (2, 7) => {
                let v = self.word();
                format!("#{v}")
            }
            (2, _) => format!("(r{reg})+"),
            (3, 7) => {
                let v = self.word();
                format!("@#{v}")
            }
            (3, _) => format!("@(r{reg})+"),
            (4, _) => format!("-(r{reg})"),
            (5, _) => format!("@-(r{reg})"),
            (6, _) => {
                let v = self.word() as i16;
                format!("{v}(r{reg})")
            }
            (7, _) => {
                let v = self.word() as i16;
                format!("@{v}(r{reg})")
            }
            _ => format!("?{mode}r{reg}"),
        }
    }
}

fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let mut ctx = Ctx { bytes, pos: 0 };
    let w = ctx.word();
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        (i, n)
    };
    // Fixed singles.
    match w {
        0x0000 => return Some(mk("halt", String::new(), InstrKind::Normal, None, 2)),
        0x0001 => return Some(mk("wait", String::new(), InstrKind::Normal, None, 2)),
        0x0002 => return Some(mk("rti", String::new(), InstrKind::Ret, None, 2)),
        0x0003 => return Some(mk("bpt", String::new(), InstrKind::Normal, None, 2)),
        0x0004 => return Some(mk("iot", String::new(), InstrKind::Normal, None, 2)),
        0x0005 => return Some(mk("reset", String::new(), InstrKind::Normal, None, 2)),
        0x00a0 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 2)),
        _ => {}
    }
    if w & 0xfff8 == 0x0080 {
        // RTS reg: octal 000200 + reg (bits15-3 fixed, reg in bits2-0).
        let r = w & 7;
        return Some(mk("rts", format!("r{r}"), InstrKind::Ret, None, 2));
    }
    // JMP: octal 000100 base; bits15-6 = 1, destination in bits5-0.
    if w >> 6 == 0b0000000001 {
        let mode = (w >> 3) & 7;
        let reg = w & 7;
        let op = ctx.operand(mode, reg);
        return Some(mk("jmp", op, InstrKind::Jump, None, ctx.pos));
    }
    // JSR: bits15-9 = octal 004, link register in bits8-6, destination
    // in bits5-0. Example: jsr r7, relative = octal 004767 = 0x09F7.
    if w >> 9 == 0b0000100 {
        let reg = (w >> 6) & 7;
        let mode = (w >> 3) & 7;
        let oreg = w & 7;
        let op = ctx.operand(mode, oreg);
        return Some(mk(
            "jsr",
            format!("r{reg}, {op}"),
            InstrKind::Call,
            None,
            ctx.pos,
        ));
    }
    // Branches: opcode in the top byte, signed word offset in bits7-0.
    let top = (w >> 8) as u8;
    let branch_name = BRANCHES.iter().find(|(b, _)| *b == top).map(|(_, n)| *n);
    if let Some(name) = branch_name {
        let off = (w & 0xff) as i8 as i64;
        let target = (addr as i64 + 2 + off * 2) as u64;
        return Some(mk(
            name,
            format!("0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
            2,
        ));
    }
    // Single-operand group: opcode bits15-6.
    let sop = (w >> 6) as u32;
    let single = match sop {
        0x003 => Some("swab"),
        0x028 => Some("clr"),
        0x029 => Some("com"),
        0x02a => Some("inc"),
        0x02b => Some("dec"),
        0x02c => Some("neg"),
        0x02d => Some("adc"),
        0x02e => Some("sbb"),
        0x02f => Some("tst"),
        0x030 => Some("ror"),
        0x031 => Some("rol"),
        0x032 => Some("asr"),
        0x033 => Some("asl"),
        0x034 => Some("mark"),
        0x035 => Some("mfps"),
        0x036 => Some("mtps"),
        _ => None,
    };
    if let Some(name) = single {
        let mode = (w >> 3) & 7;
        let reg = w & 7;
        let op = ctx.operand(mode, reg);
        return Some(mk(name, op, InstrKind::Normal, None, ctx.pos));
    }
    // Double-operand: opcode bits15-12.
    let dop_name = match w >> 12 {
        0x1 => Some("mov"),
        0x2 => Some("cmp"),
        0x3 => Some("bit"),
        0x4 => Some("bic"),
        0x5 => Some("bis"),
        0x6 => Some("add"),
        0xe => Some("sub"),
        _ => None,
    };
    if let Some(name) = dop_name {
        let smode = (w >> 9) & 7;
        let sreg = (w >> 6) & 7;
        let dmode = (w >> 3) & 7;
        let dreg = w & 7;
        let src = ctx.operand(smode, sreg);
        let dst = ctx.operand(dmode, dreg);
        return Some(mk(
            name,
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }
    // Byte forms: opcode bit15 set variants of the double group use the
    // same layout with a `b` suffix for movb/cmpb/bitb/bicb/bisb.
    let bop_name = match w >> 12 {
        0x9 => Some("movb"),
        0xa => Some("cmpb"),
        0xb => Some("bitb"),
        0xc => Some("bicb"),
        0xd => Some("bisb"),
        _ => None,
    };
    if let Some(name) = bop_name {
        let smode = (w >> 9) & 7;
        let sreg = (w >> 6) & 7;
        let dmode = (w >> 3) & 7;
        let dreg = w & 7;
        let src = ctx.operand(smode, sreg);
        let dst = ctx.operand(dmode, dreg);
        return Some(mk(
            name,
            format!("{src}, {dst}"),
            InstrKind::Normal,
            None,
            ctx.pos,
        ));
    }
    None
}

// Top byte -> branch mnemonic. Octal base codes (PDP-11 handbook):
// BR 000400, BNE 001000, BEQ 001400, BGE 002000, BLT 002400, BGT 003000,
// BLE 003400, BPL 100000, BMI 100400, BHI 101000, BLOS 101400,
// BVC 102000, BVS 102400, BCC 103000, BCS 103400 (low byte is the offset).
const BRANCHES: [(u8, &str); 15] = [
    (0x01, "br"),
    (0x02, "bne"),
    (0x03, "beq"),
    (0x04, "bge"),
    (0x05, "blt"),
    (0x06, "bgt"),
    (0x07, "ble"),
    (0x80, "bpl"),
    (0x81, "bmi"),
    (0x82, "bhi"),
    (0x83, "blos"),
    (0x84, "bvc"),
    (0x85, "bvs"),
    (0x86, "bcc"),
    (0x87, "bcs"),
];

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 2 => {
                out.push(ins);
                off += n;
            }
            _ => {
                let w = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap());
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    &format!(".dw 0x{w:04X}"),
                    "",
                ));
                off += 2;
            }
        }
    }
    out
}
