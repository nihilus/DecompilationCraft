//! Renesas H8/300 (H8/H8H) subset decoder: variable-length, minimum 2 bytes.
//!
//! Encodings derived from the binutils opcode table `h8_opcodes` in
//! `include/opcode/h8300.h` (mirror of binutils-gdb at
//! https://github.com/ruyisdk/riscv-binutils/blob/binutils-2.46/include/opcode/h8300.h )
//! and the matching disassembler `opcodes/h8300-dis.c` in the same tree.
//! That disassembler extracts immediates big-endian (`(data[0] << 8) + data[1]`,
//! 32-bit constants shifted by 24/16/8/0) and bfd/elf32-h8300.c registers the
//! target as `TARGET_BIG_SYM elf32-h8300`, so the native byte order is
//! big-endian; `le=true` byte-swaps each 16-bit unit for symmetry with the
//! other registry decoders.  Unknown or out-of-subset words (including the
//! AV_H8S/AV_H8SX-only forms) fall back to `.inst` at the 2-byte minimum,
//! the same fallback width `bfd_h8_disassemble` uses (`.word`).
//!
//! Operand names follow binutils `h8300-dis.c`: byte register codes 0-7 are
//! `r0h`-`r7h`, 8-15 are `r0l`-`r7l`; word codes are `r0`-`r7`/`e0`-`e7`;
//! pointer-size codes (bit 3 clear) are `er0`-`er7`.
//!
//! Branches: binutils has only disp8 (even, `0x4<cond>`) and disp16
//! (`0x58<cond>0`, even) forms in the `BRANCH` macro - there is no disp12
//! form in this table, and the odd disp8 `bra/s` form is AV_H8SX-only, so
//! both stay `.inst` here.  `bsr` disp8/disp16 carry no even restriction.

use crate::model::{InstrKind, Instruction};

fn rb(n: u32) -> String {
    if n & 8 == 0 {
        format!("r{}h", n & 7)
    } else {
        format!("r{}l", n & 7)
    }
}

fn rw(n: u32) -> String {
    if n & 8 == 0 {
        format!("r{}", n & 7)
    } else {
        format!("e{}", n & 7)
    }
}

fn re(n: u32) -> String {
    format!("er{}", n & 7)
}

fn word_at(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let b = bytes.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn s8(v: u16) -> i64 {
    (v & 0xff) as u8 as i8 as i64
}

fn s16(v: u16) -> i64 {
    v as i16 as i64
}

const BCC: [&str; 16] = [
    "bra", "bf", "bhi", "bls", "bcc", "bcs", "bne", "beq", "bvc", "bvs", "bpl", "bmi", "bge",
    "blt", "bgt", "ble",
];

type Decoded = (Instruction, usize);

fn mk(bytes: &[u8], addr: u64, len: usize, mnemonic: &str, operands: String) -> Decoded {
    let mut i = Instruction::new(addr, bytes[..len].to_vec(), mnemonic, &operands);
    if mnemonic == "bra" {
        i.kind = InstrKind::Jump;
    } else if mnemonic == "bsr" {
        i.kind = InstrKind::Call;
    } else if BCC.contains(&mnemonic) {
        i.kind = InstrKind::CondJump;
    } else if mnemonic == "jmp" {
        i.kind = InstrKind::Jump;
    } else if mnemonic == "jsr" {
        i.kind = InstrKind::Call;
    } else if mnemonic == "rts" || mnemonic == "rte" {
        i.kind = InstrKind::Ret;
    } else if mnemonic == "nop" {
        i.kind = InstrKind::Nop;
    }
    (i, len)
}

fn branch(bytes: &[u8], addr: u64, len: usize, name: &str, disp: i64, operands: String) -> Decoded {
    let mut d = mk(bytes, addr, len, name, operands);
    d.0.target = Some((addr as i64 + len as i64 + disp) as u64);
    d
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<Decoded> {
    let w0 = word_at(bytes, 0, le)?;
    let n0 = ((w0 >> 12) & 0xf) as u32;
    let n1 = ((w0 >> 8) & 0xf) as u32;
    let n2 = ((w0 >> 4) & 0xf) as u32;
    let n3 = (w0 & 0xf) as u32;
    let w1 = |off: usize| word_at(bytes, off, le);

    // Exact one-word forms: nop/rts/rte/sleep/bpt (h8300.h O_NOP, O_RTS,
    // O_RTE, O_SLEEP, O_BPT entries).
    match w0 {
        0x0000 => return Some(mk(bytes, addr, 2, "nop", String::new())),
        0x5470 => return Some(mk(bytes, addr, 2, "rts", String::new())),
        0x5670 => return Some(mk(bytes, addr, 2, "rte", String::new())),
        0x0180 => return Some(mk(bytes, addr, 2, "sleep", String::new())),
        0x7aff => return Some(mk(bytes, addr, 2, "bpt", String::new())),
        _ => {}
    }

    // Two-word .l register forms with prefix 0x01f0: and.l/or.l/xor.l
    // (h8300.h: 0x0,0x1,0xF,0x0, 0x6,<6|4|5>, RS32, RD32; RS/RD bit3 clear).
    if w0 == 0x01f0 {
        let v1 = w1(2)?;
        let s = ((v1 >> 4) & 0xf) as u32;
        let d = (v1 & 0xf) as u32;
        let name = match (v1 >> 8) & 0xf {
            0x6 => Some("and.l"),
            0x4 => Some("or.l"),
            0x5 => Some("xor.l"),
            _ => None,
        };
        if let Some(name) = name {
            if s & 8 == 0 && d & 8 == 0 {
                return Some(mk(bytes, addr, 4, name, format!("{}, {}", re(s), re(d))));
            }
        }
        return None;
    }

    // push.l/pop.l with prefix 0x0100 (h8300.h O_MOV SL pop.l/push.l):
    // second word 0x6d7n / 0x6dfn, n = er code (bit3 clear).
    if w0 == 0x0100 {
        let v1 = w1(2)?;
        let reg = (v1 & 0xf) as u32;
        if reg & 8 == 0 {
            match v1 >> 4 {
                0x6d7 => return Some(mk(bytes, addr, 4, "pop.l", re(reg))),
                0x6df => return Some(mk(bytes, addr, 4, "push.l", re(reg))),
                _ => {}
            }
        }
        return None;
    }

    // Conditional branches, BRANCH macro: disp8 {0x4,op,PCREL8,DATA|B00}
    // (disp8 even) and disp16 {0x5,0x8,op,0x0,PCREL16,DATA3|B00} (even).
    if n0 == 0x4 {
        let disp = s8(w0);
        if disp & 1 == 0 {
            let t = (addr as i64) + 2 + disp;
            let name = BCC[n1 as usize];
            let mut d = mk(bytes, addr, 2, name, format!("0x{t:X}"));
            d.0.target = Some(t as u64);
            return Some(d);
        }
        return None;
    }
    if n0 == 0x5 && n1 == 0x8 && n3 == 0 {
        let disp = s16(w1(2)?);
        if disp & 1 == 0 {
            return Some(branch(
                bytes,
                addr,
                4,
                BCC[n2 as usize],
                disp,
                format!("0x{:X}", (addr as i64 + 4 + disp) as u64),
            ));
        }
        return None;
    }

    // bsr disp8 {0x5,0x5,PCREL8,DATA} / disp16 {0x5,0xC,0,0,PCREL16,DATA3}.
    if (w0 >> 8) == 0x55 {
        let disp = s8(w0);
        return Some(branch(
            bytes,
            addr,
            2,
            "bsr",
            disp,
            format!("0x{:X}", (addr as i64 + 2 + disp) as u64),
        ));
    }
    if w0 == 0x5c00 {
        let disp = s16(w1(2)?);
        return Some(branch(
            bytes,
            addr,
            4,
            "bsr",
            disp,
            format!("0x{:X}", (addr as i64 + 4 + disp) as u64),
        ));
    }

    // jmp/jsr: @Rn {0x5,0x9|0xD,RSIND,0}, abs24 {0x5,0xA|0xE,addr24},
    // @@abs8 {0x5,0xB|0xF,MEMIND} (h8300.h O_JMP/O_JSR entries).
    match w0 >> 8 {
        0x59 | 0x5d => {
            if n2 & 8 == 0 && n3 == 0 {
                let (name, op) = if w0 >> 8 == 0x59 {
                    ("jmp", format!("@r{n2}"))
                } else {
                    ("jsr", format!("@r{n2}"))
                };
                return Some(mk(bytes, addr, 2, name, op));
            }
            return None;
        }
        0x5a | 0x5e => {
            let a24 = (((w0 & 0xff) as u32) << 16) | w1(2)? as u32;
            let name = if w0 >> 8 == 0x5a { "jmp" } else { "jsr" };
            let mut d = mk(bytes, addr, 4, name, format!("0x{a24:X}"));
            d.0.target = Some(a24 as u64);
            return Some(d);
        }
        0x5b | 0x5f => {
            let name = if w0 >> 8 == 0x5b { "jmp" } else { "jsr" };
            return Some(mk(bytes, addr, 2, name, format!("@@0x{:X}", w0 & 0xff)));
        }
        _ => {}
    }

    // mulxu.b/divxu.b register forms {0x5,0x0|0x1,RS8,RD16} (h8300.h).
    if n0 == 0x5 && n1 <= 0x1 {
        let name = if n1 == 0 { "mulxu.b" } else { "divxu.b" };
        return Some(mk(bytes, addr, 2, name, format!("{}, {}", rb(n2), rw(n3))));
    }

    // .b immediate-to-register forms {OP,RD8,IMM8} (h8300.h O_ADD/O_CMP/
    // O_OR/O_XOR/O_AND/O_MOV SB and O_ADDX/O_SUBX): first nibble selects.
    // sub.b has no such AV_H8 form in the table (only to indirect dests).
    let imm8_name = match n0 {
        0x8 => Some("add.b"),
        0x9 => Some("addx"),
        0xa => Some("cmp.b"),
        0xb => Some("subx"),
        0xc => Some("or.b"),
        0xd => Some("xor.b"),
        0xe => Some("and.b"),
        0xf => Some("mov.b"),
        _ => None,
    };
    if let Some(name) = imm8_name {
        return Some(mk(
            bytes,
            addr,
            2,
            name,
            format!("#0x{:X}, {}", w0 & 0xff, rb(n1)),
        ));
    }

    // .w #imm16,Rd and .l #imm32,ERd: {0x7,0x9,OP3,RD16,IMM16} (mov.w OP3=0;
    // EXPAND_TWOOP_W OP3: add1 cmp2 sub3 or4 xor5 and6) and
    // {0x7,0xa,OP1,RD32,IMM32} (mov.l OP=0; EXPAND_TWOOP_L: add1 cmp2 sub3
    // or4 xor5 and6; RD32 bit3 clear).
    if (w0 >> 8) == 0x79 {
        let name = match n2 {
            0 => "mov.w",
            1 => "add.w",
            2 => "cmp.w",
            3 => "sub.w",
            4 => "or.w",
            5 => "xor.w",
            6 => "and.w",
            _ => return None,
        };
        let imm = w1(2)?;
        return Some(mk(bytes, addr, 4, name, format!("#0x{imm:X}, {}", rw(n3))));
    }
    if (w0 >> 8) == 0x7a {
        if n3 & 8 != 0 {
            return None;
        }
        let name = match n2 {
            0 => "mov.l",
            1 => "add.l",
            2 => "cmp.l",
            3 => "sub.l",
            4 => "or.l",
            5 => "xor.l",
            6 => "and.l",
            _ => return None,
        };
        let imm = ((w1(2)? as u32) << 16) | w1(4)? as u32;
        return Some(mk(bytes, addr, 6, name, format!("#0x{imm:X}, {}", re(n3))));
    }

    // mov.b/mov.w register <-> memory (MOVFROM_REG_BW/MOVTO_REG_BW in
    // h8300.h, AV_H8 entries): nibble1 selects size and addressing:
    //   OP1 (8=b,9=w):   @Rs,Rd (RS bit3=0) / Rs,@Rd (RD bit3=1)
    //   OP3 (c=b,d=w):   @Rs+,Rd / Rs,@-Rd
    //   OP4 (e=b,f=w):   @(disp16,Rs),Rd / Rs,@(disp16,Rd)
    //   OP2 (a=b,b=w):   abs16/abs32 forms, nibble2 = 0/2/8/10
    if n0 == 0x6 {
        let (name, op1, op2, op3, op4) = if matches!(n1, 0x8 | 0xa | 0xc | 0xe) {
            ("mov.b", 0x8u32, 0xau32, 0xcu32, 0xeu32)
        } else if matches!(n1, 0x9 | 0xb | 0xd | 0xf) {
            ("mov.w", 0x9u32, 0xbbu32, 0xdu32, 0xfu32)
        } else {
            ("", 0u32, 0u32, 0u32, 0u32)
        };
        if !name.is_empty() {
            if n1 == op1 {
                // 0x68/0x69sd: direction from bit3 of nibble2.
                let operands = if n2 & 8 == 0 {
                    format!("@r{n2}, {}", if name == "mov.b" { rb(n3) } else { rw(n3) })
                } else {
                    let dst = n2 & 7;
                    format!("{}, @r{dst}", if name == "mov.b" { rb(n3) } else { rw(n3) })
                };
                return Some(mk(bytes, addr, 2, name, operands));
            }
            if n1 == op3 {
                // push.w/pop.w first: {0x6,0xD,0x7|0xF,OR16} (mov.w only).
                if name == "mov.w" && n2 == 0x7 {
                    return Some(mk(bytes, addr, 2, "pop.w", rw(n3)));
                }
                if name == "mov.w" && n2 == 0xf {
                    return Some(mk(bytes, addr, 2, "push.w", rw(n3)));
                }
                let rs = if name == "mov.b" { rb(n3) } else { rw(n3) };
                let rd = if name == "mov.b" { rb(n3) } else { rw(n3) };
                let operands = if n2 & 8 == 0 {
                    format!("@r{n2}+, {rd}")
                } else {
                    format!("{rs}, @-r{}", n2 & 7)
                };
                return Some(mk(bytes, addr, 2, name, operands));
            }
            if n1 == op4 {
                let disp = w1(2)?;
                let reg = if name == "mov.b" { rb(n3) } else { rw(n3) };
                let operands = if n2 & 8 == 0 {
                    format!("@(0x{disp:X},r{n2}), {reg}")
                } else {
                    format!("{reg}, @(0x{disp:X},r{})", n2 & 7)
                };
                return Some(mk(bytes, addr, 4, name, operands));
            }
            if n1 == op2 {
                let reg = if name == "mov.b" { rb(n3) } else { rw(n3) };
                return Some(match n2 {
                    0 => {
                        let abs = w1(2)?;
                        mk(bytes, addr, 4, name, format!("@0x{abs:X}, {reg}"))
                    }
                    2 => {
                        let abs = ((w1(2)? as u32) << 16) | w1(4)? as u32;
                        mk(bytes, addr, 6, name, format!("@0x{abs:X}, {reg}"))
                    }
                    8 => {
                        let abs = w1(2)?;
                        mk(bytes, addr, 4, name, format!("{reg}, @0x{abs:X}"))
                    }
                    10 => {
                        let abs = ((w1(2)? as u32) << 16) | w1(4)? as u32;
                        mk(bytes, addr, 6, name, format!("{reg}, @0x{abs:X}"))
                    }
                    _ => return None,
                });
            }
        }
        // Bit operations with a register bit operand: EBITOP reg-bit forms
        // {0x6,<0 bset|1 bnot|2 bclr|3 btst>,RS8,RD8} (h8300.h BITOP/EBITOP).
        let bitreg = match n1 {
            0 => Some("bset"),
            1 => Some("bnot"),
            2 => Some("bclr"),
            3 => Some("btst"),
            _ => None,
        };
        if let Some(name) = bitreg {
            return Some(mk(bytes, addr, 2, name, format!("{}, {}", rb(n2), rb(n3))));
        }
        // .w register-register forms {0x6,<4 or.w|5 xor.w|6 and.w>,RS16,RD16}.
        let wname = match n1 {
            0x4 => Some("or.w"),
            0x5 => Some("xor.w"),
            0x6 => Some("and.w"),
            _ => None,
        };
        if let Some(name) = wname {
            return Some(mk(bytes, addr, 2, name, format!("{}, {}", rw(n2), rw(n3))));
        }
        // bst/bist #imm3,Rd8: {0x6,0x7,IMM3,RD8}, IMM3 bit3 clear = bst,
        // set = bist (h8300.h BITOP bst/bist).
        if n1 == 0x7 {
            let name = if n2 & 8 == 0 { "bst" } else { "bist" };
            return Some(mk(bytes, addr, 2, name, format!("#{}, {}", n2 & 7, rb(n3))));
        }
        return None;
    }

    // Bit operations #imm3,Rd8: {0x7,<op>,IMM3,RD8} (h8300.h BITOP/EBITOP
    // imm forms, op00+1 for the EBITOP set).  IMM3 bit3 clear is the plain
    // form; bit3 set is the inverted `bi*` form where one exists.
    if n0 == 0x7 {
        let plain = match n1 {
            0 => Some("bset"),
            1 => Some("bnot"),
            2 => Some("bclr"),
            3 => Some("btst"),
            4 => Some("bor"),
            5 => Some("bxor"),
            6 => Some("band"),
            _ => Some("bld"),
        };
        let inv = match n1 {
            4 => Some("bior"),
            5 => Some("bixor"),
            6 => Some("biand"),
            7 => Some("bild"),
            _ => None,
        };
        let name = if n2 & 8 == 0 { plain } else { inv };
        return match name {
            Some(name) => Some(mk(bytes, addr, 2, name, format!("#{}, {}", n2 & 7, rb(n3)))),
            None => None,
        };
    }

    // mov.b abs8 forms: Rs,abs8 {0x3,RS8,ABS8} and abs8,Rd {0x2,RD8,ABS8}.
    if n0 == 0x3 {
        return Some(mk(
            bytes,
            addr,
            2,
            "mov.b",
            format!("{}, @0x{:X}", rb(n1), w0 & 0xff),
        ));
    }
    if n0 == 0x2 {
        return Some(mk(
            bytes,
            addr,
            2,
            "mov.b",
            format!("@0x{:X}, {}", w0 & 0xff, rb(n1)),
        ));
    }

    // Register-register forms and CCR/unary forms (nibble0 0x0/0x1).
    if n0 <= 0x1 {
        // CCR immediate forms {0x0,<4 orc|5 xorc|6 andc|7 ldc>,IMM8} (h8300.h).
        if n0 == 0 && (0x4..=0x7).contains(&n1) {
            let name = match n1 {
                4 => "orc",
                5 => "xorc",
                6 => "andc",
                _ => "ldc",
            };
            return Some(mk(bytes, addr, 2, name, format!("#0x{:X}, ccr", w0 & 0xff)));
        }
        // ldc Rs8,ccr {0x0,0x3,CCR,Rs8} / stc ccr,Rd8 {0x0,0x2,CCR,Rd8}:
        // CCR code nibble must be 0 (h8300-dis.c ctrlreg check C_CCR=0).
        if n0 == 0 && n1 == 0x3 && n2 == 0 {
            return Some(mk(bytes, addr, 2, "ldc", format!("{}, ccr", rb(n3))));
        }
        if n0 == 0 && n1 == 0x2 && n2 == 0 {
            return Some(mk(bytes, addr, 2, "stc", format!("ccr, {}", rb(n3))));
        }
        // Unary .b forms UNOP {OP1,OP2,0,OR8}: daa 0x0f, das 0x1f,
        // inc 0x0a, dec.b 0x1a (nibble2 must be the literal 0).
        if n2 == 0 {
            let unop = match (n0, n1) {
                (0, 0xf) => Some("daa"),
                (1, 0xf) => Some("das"),
                (0, 0xa) => Some("inc"),
                (1, 0xa) => Some("dec.b"),
                _ => None,
            };
            if let Some(name) = unop {
                return Some(mk(bytes, addr, 2, name, rb(n3)));
            }
        }
        // adds/subs #kbit,Rp {0x0|0x1,0xB,KBIT,RDP}: KBIT nibble 0/8/9
        // maps to 1/2/4 (h8300-dis.c DBIT/KBIT extraction).
        if n1 == 0xb && matches!(n2, 0 | 0x8 | 0x9) {
            let imm = match n2 {
                0 => 1,
                8 => 2,
                _ => 4,
            };
            let name = if n0 == 0 { "adds" } else { "subs" };
            return Some(mk(bytes, addr, 2, name, format!("#{imm}, {}", rw(n3))));
        }
        // .b register-register (EXPAND_TWOOP_B reg entry {OP2,OP3,RS8,RD8}
        // plus explicit mov.b/addx/subx): operands rb(src), rb(dst).
        let bname = match (n0, n1) {
            (0, 0x8) => Some("add.b"),
            (0, 0xc) => Some("mov.b"),
            (0, 0xe) => Some("addx"),
            (1, 0x4) => Some("or.b"),
            (1, 0x5) => Some("xor.b"),
            (1, 0x6) => Some("and.b"),
            (1, 0x8) => Some("sub.b"),
            (1, 0xc) => Some("cmp.b"),
            (1, 0xe) => Some("subx"),
            _ => None,
        };
        if let Some(name) = bname {
            return Some(mk(bytes, addr, 2, name, format!("{}, {}", rb(n2), rb(n3))));
        }
        // .w register-register {<0|1|6>,<9|d|4|5|6>,RS16,RD16}.
        let wname = match (n0, n1) {
            (0, 0x9) => Some("add.w"),
            (0, 0xd) => Some("mov.w"),
            (1, 0x9) => Some("sub.w"),
            (1, 0xd) => Some("cmp.w"),
            (6, 0x4) => Some("or.w"),
            (6, 0x5) => Some("xor.w"),
            (6, 0x6) => Some("and.w"),
            _ => None,
        };
        if let Some(name) = wname {
            return Some(mk(bytes, addr, 2, name, format!("{}, {}", rw(n2), rw(n3))));
        }
        // .l register-register, one word: {<0|1>,<a|f>,B31|RS32,B30|RD32}
        // (RS bit3 set, RD bit3 clear): add.l 0xa, sub.l 0x1a, mov.l 0xf,
        // cmp.l 0x1f.
        let lname = match (n0, n1) {
            (0, 0xa) => Some("add.l"),
            (1, 0xa) => Some("sub.l"),
            (0, 0xf) => Some("mov.l"),
            (1, 0xf) => Some("cmp.l"),
            _ => None,
        };
        if let Some(name) = lname {
            if n2 & 8 != 0 && n3 & 8 == 0 {
                return Some(mk(
                    bytes,
                    addr,
                    2,
                    name,
                    format!("{}, {}", re(n2 & 7), re(n3)),
                ));
            }
        }
        return None;
    }

    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) if n >= 2 && off + n <= bytes.len() => {
                out.push(ins);
                off += n;
            }
            _ => {
                let w = word_at(bytes, off, le).unwrap_or(0);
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
