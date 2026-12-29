//! Zilog Z8K subset decoder (Z8001/Z8002 non-segmented forms).
//!
//! 16-bit base word plus extension words; canonical storage is
//! big-endian (`opcodes/z8k-dis.c` sets `display_endian =
//! BFD_ENDIAN_BIG` and fetches `(p[0]<<8)|p[1]`), `le` selects
//! little-endian words instead. Bit patterns are the `opt[]` table
//! in `opcodes/z8kgen.c` (which generates `z8k-opc.h`); field
//! semantics and lengths follow `z8k-dis.c`:
//! - register nibbles are the full 4-bit fields; a `REGN0` field
//!   (here: indirect/index register) of 0 selects the direct or
//!   immediate form instead (the disassembler rejects 0 there);
//! - byte registers: nibble >= 8 is `rl<n-8>`, else `rh<n>`
//!   (`CLASS_REG_BYTE`); long registers print as `rr<n>`;
//! - `jr` disp8: target = pc+2+disp*2 (`CLASS_DISP8`); `djnz`
//!   disp7: target = pc+2-disp7*2 (`CLASS_1DISP7`), `dbjnz` uses
//!   the low byte register;
//! - byte immediates in extension words carry the value in the
//!   low byte (the `imm8 imm8` patterns, length 4 in z8k-opc.h);
//! - condition codes are `codes[]` in z8k-dis.c.
//!
//! Subset: ld/ldb (register, @reg, imm, direct, indexed forms),
//! add/sub/and/or/xor/cp in word and byte forms, addl/subl/cpl,
//! inc/dec (+ byte) register and @reg forms, jp/jr/call/ret,
//! djnz/dbjnz, push/pop register forms. Anything else is a
//! 2-byte `.inst` word.

use crate::model::{InstrKind, Instruction};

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

struct Rd<'a> {
    b: &'a [u8],
    p: usize,
    le: bool,
}

impl<'a> Rd<'a> {
    fn word(&mut self) -> Option<u16> {
        let s = self.b.get(self.p..self.p + 2)?;
        self.p += 2;
        Some(if self.le {
            u16::from_le_bytes(s.try_into().unwrap())
        } else {
            u16::from_be_bytes(s.try_into().unwrap())
        })
    }
}

fn rb(n: u32) -> String {
    if n >= 8 {
        format!("rl{}", n - 8)
    } else {
        format!("rh{n}")
    }
}

const CC: [&str; 16] = [
    "f", "lt", "le", "ule", "ov/pe", "mi", "eq", "c/ult", "t", "ge", "gt", "ugt", "nov/po", "pl",
    "ne", "nc/uge",
];

const ALU: [&str; 6] = ["add", "sub", "or", "and", "xor", "cp"];

/// Direct/indexed address operand from an extension word.
/// `nib` is the index-register field (0 = direct address).
fn addr_op(rd: &mut Rd, nib: u32) -> Option<String> {
    let a = rd.word()?;
    if nib == 0 {
        Some(format!("0x{a:X}"))
    } else {
        Some(format!("0x{a:X}(r{nib})"))
    }
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let mut rd = Rd { b: bytes, p: 0, le };
    let w = rd.word()?;
    let top = (w >> 12) as u32;
    let op = ((w >> 8) & 15) as u32;
    let sn = ((w >> 4) & 15) as u32; // source / index / dest-indirect nibble
    let dn = (w & 15) as u32; // dest / low nibble
    let dst_is_byte = |n: u32| rb(n);

    // jr cc,disp8: 1110 cccc disp8
    if top == 0xe {
        let cc = op;
        let disp = (w & 0xff) as u8 as i8 as i64;
        let t = (addr as i64 + 2 + disp * 2) as u64;
        let kind = if cc == 8 {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return Some((
            ins(
                addr,
                bytes,
                2,
                "jr",
                &format!("{}, 0x{t:X}", CC[cc as usize]),
                kind,
                Some(t),
            ),
            2,
        ));
    }
    // djnz rd,disp7 (top bit set) / dbjnz rbd,disp7 (clear):
    // 1111 dddd {0,1}disp7, target = pc+2-disp7*2 (CLASS_1DISP7).
    if top == 0xf {
        let low = (w & 0xff) as u32;
        let t = (addr as i64 + 2 - ((low & 0x7f) as i64) * 2) as u64;
        let (mn, reg) = if low & 0x80 != 0 {
            ("djnz", format!("r{op}"))
        } else {
            ("dbjnz", rb(op))
        };
        return Some((
            ins(
                addr,
                bytes,
                2,
                mn,
                &format!("{reg}, 0x{t:X}"),
                InstrKind::CondJump,
                Some(t),
            ),
            2,
        ));
    }
    // ret cc: 1001 1110 0000 cccc
    if top == 9 && op == 0xe && sn == 0 {
        return Some((
            ins(addr, bytes, 2, "ret", CC[dn as usize], InstrKind::Ret, None),
            2,
        ));
    }
    // jp cc,@rd / jp cc,addr[(rd)]: 0001|0101 1110 {ddN0,0000} cccc
    if op == 0xe && (top == 1 || top == 5) {
        let cc = CC[dn as usize];
        if top == 1 {
            if sn == 0 {
                return None;
            }
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "jp",
                    &format!("{cc}, @r{sn}"),
                    InstrKind::CondJump,
                    None,
                ),
                2,
            ));
        }
        let a = addr_op(&mut rd, sn)?;
        // target is the extension word value itself
        let target = {
            let v = if le {
                u16::from_le_bytes(bytes[2..4].try_into().unwrap())
            } else {
                u16::from_be_bytes(bytes[2..4].try_into().unwrap())
            };
            v as u64
        };
        return Some((
            ins(
                addr,
                bytes,
                rd.p,
                "jp",
                &format!("{cc}, {a}"),
                InstrKind::CondJump,
                Some(target),
            ),
            rd.p,
        ));
    }
    // call @rd / call addr[(rd)]: low nibble must be 0000.
    if op == 0xf && dn == 0 && (top == 1 || top == 5) {
        if top == 1 {
            if sn == 0 {
                return None;
            }
            return Some((
                ins(
                    addr,
                    bytes,
                    2,
                    "call",
                    &format!("@r{sn}"),
                    InstrKind::Call,
                    None,
                ),
                2,
            ));
        }
        let a = addr_op(&mut rd, sn)?;
        let target = {
            let v = if le {
                u16::from_le_bytes(bytes[2..4].try_into().unwrap())
            } else {
                u16::from_be_bytes(bytes[2..4].try_into().unwrap())
            };
            v as u64
        };
        return Some((
            ins(addr, bytes, rd.p, "call", &a, InstrKind::Call, Some(target)),
            rd.p,
        ));
    }
    // inc/dec family: inc 1001, incb 1000, dec 1011, decb 1010
    // (op nibble); imm4m1 = low nibble + 1.
    if matches!(op, 8..=11) && matches!(top, 0xa | 2 | 6) {
        let (mn, byte) = match op {
            9 => ("inc", false),
            8 => ("incb", true),
            11 => ("dec", false),
            _ => ("decb", true),
        };
        let imm = dn + 1;
        let reg = |n: u32| {
            if byte {
                dst_is_byte(n)
            } else {
                format!("r{n}")
            }
        };
        let ops = match top {
            0xa => format!("{}, #{imm}", reg(sn)),
            2 => {
                if sn == 0 {
                    return None;
                }
                format!("@r{sn}, #{imm}")
            }
            _ => {
                let a = addr_op(&mut rd, sn)?;
                format!("{a}, #{imm}")
            }
        };
        return Some((
            ins(addr, bytes, rd.p, mn, &ops, InstrKind::Normal, None),
            rd.p,
        ));
    }
    // push: @rd,rs (1001 0011 ddN0 ssss), @rd,@rs (0001 ..),
    // @rd,imm16 (0000 1101 ddN0 1001), @rd,addr[(rs)] (0101 0011)
    if top == 9 && op == 3 && sn != 0 {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "push",
                &format!("@r{sn}, r{dn}"),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    if top == 1 && op == 3 && sn != 0 && dn != 0 {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "push",
                &format!("@r{sn}, @r{dn}"),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    if top == 0 && op == 0xd && dn == 9 && sn != 0 {
        let v = rd.word()?;
        return Some((
            ins(
                addr,
                bytes,
                rd.p,
                "push",
                &format!("@r{sn}, #0x{v:X}"),
                InstrKind::Normal,
                None,
            ),
            rd.p,
        ));
    }
    if top == 5 && op == 3 && sn != 0 {
        let a = addr_op(&mut rd, dn)?;
        return Some((
            ins(
                addr,
                bytes,
                rd.p,
                "push",
                &format!("@r{sn}, {a}"),
                InstrKind::Normal,
                None,
            ),
            rd.p,
        ));
    }
    // pop: rd,@rs (1001 0111 ssN0 dddd), @rd,@rs (0001 ..),
    // addr[(rd)],@rs (0101 0111 ssN0 ddN0 addr)
    if top == 9 && op == 7 && sn != 0 {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "pop",
                &format!("r{dn}, @r{sn}"),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    if top == 1 && op == 7 && sn != 0 && dn != 0 {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "pop",
                &format!("@r{dn}, @r{sn}"),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    if top == 5 && op == 7 && sn != 0 {
        let a = addr_op(&mut rd, dn)?;
        return Some((
            ins(
                addr,
                bytes,
                rd.p,
                "pop",
                &format!("{a}, @r{sn}"),
                InstrKind::Normal,
                None,
            ),
            rd.p,
        ));
    }
    // ldb rbd,imm8 short form: 1100 dddd imm8 (single word).
    if top == 0xc {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "ldb",
                &format!("{}, #0x{:X}", rb(op), w & 0xff),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    // ldk rd,imm4: 1011 1101 dddd imm4
    if top == 0xb && op == 0xd {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "ldk",
                &format!("r{sn}, #{dn}"),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    // ldl rrd,rrs register form: 1001 0100 ssss dddd
    if top == 9 && op == 4 {
        return Some((
            ins(
                addr,
                bytes,
                2,
                "ldl",
                &format!("rr{dn}, rr{sn}"),
                InstrKind::Normal,
                None,
            ),
            2,
        ));
    }
    // ld / ldb forms (z8kgen.c "ld rd,rs" family).
    let ld = match (top, op) {
        (0xa, 1) => Some(("ld", format!("r{dn}, r{sn}"))),
        (0xa, 0) => Some(("ldb", format!("{}, {}", rb(dn), rb(sn)))),
        (0x2, 1) if sn == 0 => {
            let v = rd.word()?;
            Some(("ld", format!("r{dn}, #0x{v:X}")))
        }
        (0x2, 1) => Some(("ld", format!("r{dn}, @r{sn}"))),
        (0x2, 0) if sn == 0 => {
            let v = rd.word()?;
            Some(("ldb", format!("{}, #0x{:X}", rb(dn), v & 0xff)))
        }
        (0x2, 0) => Some(("ldb", format!("{}, @r{sn}", rb(dn)))),
        (0x6, 1) => {
            let a = addr_op(&mut rd, sn)?;
            Some(("ld", format!("r{dn}, {a}")))
        }
        (0x6, 0) => {
            let a = addr_op(&mut rd, sn)?;
            Some(("ldb", format!("{}, {a}", rb(dn))))
        }
        (0x2, 0xf) if sn != 0 => Some(("ld", format!("@r{sn}, r{dn}"))),
        (0x2, 0xe) if sn != 0 => Some(("ldb", format!("@r{sn}, {}", rb(dn)))),
        (0x0, 0xd) if dn == 5 && sn != 0 => {
            let v = rd.word()?;
            Some(("ld", format!("@r{sn}, #0x{v:X}")))
        }
        (0x0, 0xc) if dn == 5 && sn != 0 => {
            let v = rd.word()?;
            Some(("ldb", format!("@r{sn}, #0x{:X}", v & 0xff)))
        }
        (0x6, 0xf) => {
            let a = addr_op(&mut rd, sn)?;
            Some(("ld", format!("{a}, r{dn}")))
        }
        (0x6, 0xe) => {
            let a = addr_op(&mut rd, sn)?;
            Some(("ldb", format!("{a}, {}", rb(dn))))
        }
        (0x3, 1) if sn != 0 => {
            let v = rd.word()?;
            Some(("ld", format!("r{dn}, r{sn}(#0x{v:X})")))
        }
        (0x3, 3) if sn != 0 => {
            let v = rd.word()?;
            Some(("ld", format!("r{sn}(#0x{v:X}), r{dn}")))
        }
        (0x3, 0) if sn != 0 => {
            let v = rd.word()?;
            Some(("ldb", format!("{}, r{sn}(#0x{v:X})", rb(dn))))
        }
        (0x3, 2) if sn != 0 => {
            let v = rd.word()?;
            Some(("ldb", format!("r{sn}(#0x{v:X}), {}", rb(dn))))
        }
        _ => None,
    };
    if let Some((mn, ops)) = ld {
        return Some((
            ins(addr, bytes, rd.p, mn, &ops, InstrKind::Normal, None),
            rd.p,
        ));
    }
    // Long ALU (addl/subl/cpl): top 1 (@rs/imm32), 5 (addr), 9 (reg).
    if matches!(top, 1 | 5 | 9) && matches!(op, 0 | 2 | 6) {
        let mn = match op {
            6 => "addl",
            2 => "subl",
            _ => "cpl",
        };
        let ops = match top {
            9 => format!("rr{dn}, rr{sn}"),
            1 if sn == 0 => {
                let hi = rd.word()? as u32;
                let lo = rd.word()? as u32;
                format!("rr{dn}, #0x{:X}", (hi << 16) | lo)
            }
            1 => format!("rr{dn}, @r{sn}"),
            _ => {
                let a = addr_op(&mut rd, sn)?;
                format!("rr{dn}, {a}")
            }
        };
        return Some((
            ins(addr, bytes, rd.p, mn, &ops, InstrKind::Normal, None),
            rd.p,
        ));
    }
    // Word/byte ALU: op odd = word, even = byte; ALU[op>>1].
    if matches!(top, 0 | 4 | 8) && op <= 11 {
        let byte = op % 2 == 0;
        let base = ALU[(op >> 1) as usize];
        let mn = if byte {
            format!("{base}b")
        } else {
            base.to_string()
        };
        let dst = if byte { rb(dn) } else { format!("r{dn}") };
        let ops = match top {
            8 => {
                let s = if byte { rb(sn) } else { format!("r{sn}") };
                format!("{dst}, {s}")
            }
            0 if sn == 0 => {
                let v = rd.word()?;
                if byte {
                    format!("{dst}, #0x{:X}", v & 0xff)
                } else {
                    format!("{dst}, #0x{v:X}")
                }
            }
            0 => format!("{dst}, @r{sn}"),
            _ => {
                let a = addr_op(&mut rd, sn)?;
                format!("{dst}, {a}")
            }
        };
        return Some((
            ins(addr, bytes, rd.p, &mn, &ops, InstrKind::Normal, None),
            rd.p,
        ));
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
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    ".inst",
                    &format!(
                        "{:04X}",
                        u16::from_be_bytes(bytes[off..off + 2].try_into().unwrap())
                    ),
                ));
                off += 2;
            }
        }
    }
    out
}
