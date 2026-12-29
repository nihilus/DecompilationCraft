//! AVR8 (classic AVR) subset decoder: 16-bit instructions, with the
//! 32-bit `lds`/`sts`/`jmp`/`call` forms consuming a second word.

use crate::model::{InstrKind, Instruction};

fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let w = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
    let rd = ((w >> 4) & 0x1f) as u32;
    let rr = (((w >> 5) & 0x10) | (w & 0xf)) as u32;
    let mk =
        |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, words: usize| {
            let n = 2 * words;
            let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
            i.kind = kind;
            i.target = target;
            (i, n)
        };
    let second = |bytes: &[u8]| -> u16 {
        u16::from_le_bytes(
            bytes
                .get(2..4)
                .and_then(|s| s.try_into().ok())
                .unwrap_or([0, 0]),
        )
    };

    // Two-word forms first.
    if w & 0xfe0f == 0x9000 {
        let a = second(bytes);
        if bytes.len() < 4 {
            return None;
        }
        return Some(mk(
            "lds",
            format!("r{rd}, 0x{a:04X}"),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if w & 0xfe0f == 0x9200 {
        let a = second(bytes);
        if bytes.len() < 4 {
            return None;
        }
        return Some(mk(
            "sts",
            format!("0x{a:04X}, r{rd}"),
            InstrKind::Normal,
            None,
            2,
        ));
    }
    if w & 0xfe0e == 0x940c || w & 0xfe0e == 0x940e {
        if bytes.len() < 4 {
            return None;
        }
        let hi = second(bytes);
        let k = (((w & 0x01f0) >> 4) as u32) << 16 | ((w & 0x0001) as u32) << 16 | hi as u32;
        let target = (k as u64) * 2;
        let (name, kind) = if w & 0xfe0e == 0x940c {
            ("jmp", InstrKind::Jump)
        } else {
            ("call", InstrKind::Call)
        };
        return Some(mk(name, format!("0x{target:X}"), kind, Some(target), 2));
    }

    let simple = match w {
        0x0000 => Some(mk("nop", String::new(), InstrKind::Nop, None, 1)),
        0x9508 => Some(mk("ret", String::new(), InstrKind::Ret, None, 1)),
        0x9518 => Some(mk("reti", String::new(), InstrKind::Ret, None, 1)),
        0x9588 => Some(mk("sleep", String::new(), InstrKind::Normal, None, 1)),
        0x95a8 => Some(mk("wdr", String::new(), InstrKind::Normal, None, 1)),
        0x9598 => Some(mk("break", String::new(), InstrKind::Normal, None, 1)),
        0x9408 => Some(mk("sec", String::new(), InstrKind::Normal, None, 1)),
        0x9488 => Some(mk("clc", String::new(), InstrKind::Normal, None, 1)),
        0x9478 => Some(mk("sei", String::new(), InstrKind::Normal, None, 1)),
        0x9578 => Some(mk("sei", String::new(), InstrKind::Normal, None, 1)),
        0x9519 => Some(mk("cli", String::new(), InstrKind::Normal, None, 1)),
        0x94f8 => Some(mk("cli", String::new(), InstrKind::Normal, None, 1)),
        0x9509 => Some(mk("ijmp", String::new(), InstrKind::Jump, None, 1)),
        0x950a => Some(mk("eijmp", String::new(), InstrKind::Jump, None, 1)),
        _ => None,
    };
    if simple.is_some() {
        return simple;
    }

    // Register-register ALU: bits15-10 select the operation.
    let alu = match w >> 10 {
        0b000001 => Some("cpc"),
        0b000010 => Some("sbc"),
        0b000110 => Some("sub"),
        0b000100 => Some("cpse"),
        0b000101 => Some("cp"),
        0b000111 => Some("adc"),
        0b001000 => Some("and"),
        0b001001 => Some("eor"),
        0b001010 => Some("or"),
        0b001011 => Some("mov"),
        _ => None,
    };
    if let Some(name) = alu {
        // No mov r0,r0 -> nop alias: NOP is the distinct 0x0000
        // encoding above; 0x2c00 is MOV Rr,Rd (0010 11...) with rd=rr=0.
        if name == "eor" && rd == rr {
            return Some(mk("clr", format!("r{rd}"), InstrKind::Normal, None, 1));
        }
        if name == "and" && rd == rr {
            return Some(mk("tst", format!("r{rd}"), InstrKind::Normal, None, 1));
        }
        return Some(mk(
            name,
            format!("r{rd}, r{rr}"),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    // ADD is 0000 11rd....
    if w >> 10 == 0b000011 {
        return Some(mk(
            "add",
            format!("r{rd}, r{rr}"),
            InstrKind::Normal,
            None,
            1,
        ));
    }

    // Immediate group: 0x3=CPI 0x4=SBCI 0x5=SUBI 0x6=ORI 0x7=ANDI 0xE=LDI
    let imm = (((w >> 4) & 0xf0) | (w & 0xf)) as u32;
    let r16 = 16 + ((w >> 4) & 0xf);
    let immop = match w >> 12 {
        0x3 => Some("cpi"),
        0x4 => Some("sbci"),
        0x5 => Some("subi"),
        0x6 => Some("ori"),
        0x7 => Some("andi"),
        0xe => Some("ldi"),
        _ => None,
    };
    if let Some(name) = immop {
        if name == "ori" && imm == 0xff {
            return Some(mk("ser", format!("r{r16}"), InstrKind::Normal, None, 1));
        }
        return Some(mk(
            name,
            format!("r{r16}, {}", crate::model::fmt_imm(imm as i64)),
            InstrKind::Normal,
            None,
            1,
        ));
    }

    // INC/DEC: 1001 010d dddd 0011 / 1010
    if w & 0xfe0f == 0x9403 {
        return Some(mk("inc", format!("r{rd}"), InstrKind::Normal, None, 1));
    }
    if w & 0xfe0f == 0x940a {
        return Some(mk("dec", format!("r{rd}"), InstrKind::Normal, None, 1));
    }
    // PUSH/POP: 1001 001d dddd 1111 / 1001 000d dddd 1111
    if w & 0xfe0f == 0x920f {
        return Some(mk("push", format!("r{rd}"), InstrKind::Normal, None, 1));
    }
    if w & 0xfe0f == 0x900f {
        return Some(mk("pop", format!("r{rd}"), InstrKind::Normal, None, 1));
    }
    // MUL: 1001 11rd dddd rrrr
    if w >> 10 == 0b100111 {
        return Some(mk(
            "mul",
            format!("r{rd}, r{rr}"),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    // IN/OUT: 1011 0AAd dddd AAAA / 1011 1
    if w >> 12 == 0b1011 {
        let a = (((w >> 5) & 0x30) | (w & 0xf)) as u32;
        if w & 0x0800 == 0 {
            return Some(mk(
                "in",
                format!("r{rd}, 0x{a:X}"),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        return Some(mk(
            "out",
            format!("0x{a:X}, r{rd}"),
            InstrKind::Normal,
            None,
            1,
        ));
    }
    // RJMP/RCALL: 1100/1101 kkkk kkkk kkkk
    if w >> 12 == 0b1100 || w >> 12 == 0b1101 {
        let k = (w & 0xfff) as i16 as i64;
        let target = (addr as i64 + 2 + k * 2) as u64;
        let (name, kind) = if w >> 12 == 0b1100 {
            ("rjmp", InstrKind::Jump)
        } else {
            ("rcall", InstrKind::Call)
        };
        return Some(mk(name, format!("0x{target:X}"), kind, Some(target), 1));
    }
    // BRBS/BRBC: 1111 0c kkkkkkk sss / 1111 10
    if w >> 10 == 0b111100 || w >> 10 == 0b111101 {
        let k = (((w >> 3) & 0x7f) as i16) << 9 >> 9;
        let s = w & 7;
        let names_bset = [
            "brcs", "breq", "brmi", "brvs", "brlt", "brhs", "brts", "brie",
        ];
        let names_bclr = [
            "brcc", "brne", "brpl", "brvc", "brge", "brhc", "brtc", "brid",
        ];
        let name = if w >> 10 == 0b111100 {
            names_bset[s as usize]
        } else {
            names_bclr[s as usize]
        };
        let target = (addr as i64 + 2 + k as i64 * 2) as u64;
        return Some(mk(
            name,
            format!("0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
            1,
        ));
    }
    // SBIC/SBIS/SBI/CBI: 1001 1000/1001/1010/1011 AAAAA bbb
    let sbop = match w >> 11 {
        0b10011 => {
            let a = ((w >> 3) & 0x1f) as u32;
            let b = w & 7;
            let name = match (w >> 8) & 0x7 {
                0 => "cbi",
                1 => "sbic",
                2 => "sbi",
                _ => "sbis",
            };
            return Some(mk(
                name,
                format!("0x{a:X}, {b}"),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        _ => None::<()>,
    };
    let _ = sbop;
    None
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) => {
                out.push(ins);
                off += n.max(2);
            }
            None => {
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
