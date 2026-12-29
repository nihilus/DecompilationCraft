//! Panasonic (Matsushita) MN10200 subset decoder: 1-5 byte
//! instructions in the binutils FMT_1..FMT_7 layouts.
//!
//! Sources, fetched and read for this decoder (GNU binutils 2.44-3):
//! - `opcodes/m10200-opc.c` (opcode + operand tables) and
//!   `include/opcode/mn10200.h` (`FMT_1`..`FMT_7`, operand flags):
//!   <https://sources.debian.org/data/main/b/binutils/2.44-3/opcodes/m10200-opc.c>
//!   (also at sourceware.org/git, `opcodes/m10200-opc.c`)
//! - `opcodes/m10200-dis.c` (`print_insn_mn10200`): how memory bytes
//!   become the logical instruction word, and the PC-relative rule.
//!
//! Memory layout is *not* plain little-endian, despite the task
//! guess: byte 0 is always the opcode byte; 2- and 4/5-byte prefixes
//! are read big-endian (`bfd_getb16`), trailing 16-bit operands in
//! FMT_3/FMT_6 are little-endian, FMT_5 trailing words are
//! big-endian, and FMT_7 (5 byte) operands are reconstructed in
//! `m10200-dis.c` as `(insn & 0xffff) << 8 | extension` with the
//! extension taken from byte 2 and the low word from bytes 4,3 -
//! i.e. a 24-bit operand value `b3<<16 | b4<<8 | b2`. Lengths are
//! 1-5 bytes (FMT_1..FMT_7), dispatched from byte 0 exactly as in
//! `print_insn_mn10200`. Registers are `d0`-`d3`/`a0`-`a3` plus
//! `psw`/`mdr`. There is no `ret`/`dret` mnemonic: returns are
//! `rts` (0xFE) and `rti` (0xEB), calls are `jsr`. There are no
//! separate ld/st mnemonics: `mov`/`movb`/`movbu`/`movx` cover
//! loads and stores. PC-relative targets are
//! `(addr + insn_len + disp) & 0xFFFFFF` (`m10200-dis.c`).
//!
//! The unsigned/signed flavour of each immediate follows the
//! operand flags in the table (`SIMM*`/`SD*` signed, `IMM*`
//! unsigned, `*_MEM` a bare address in `(0x...)`).
//! Absolute-memory operands export no `target` (they are data).
//! Reserved encodings and truncated instructions are `.inst`
//! of the 1-byte minimum width (the FMT_1 size).
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Mn10200Isa { pub little_endian: bool }
//! impl Isa for Mn10200Isa {
//!     fn id(&self) -> &'static str { "mn10200" }
//!     fn name(&self) -> &'static str { "Panasonic MN10200" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         mn10200::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "mn10200" => Mn10200Isa { little_endian: true }
//! // in names(): ("mn10200", "Panasonic MN10200")  (no "(stub)" suffix)
//! ```
//!
//! `le` is accepted for registry symmetry; the MN10200 byte
//! layout above is fixed by the binutils reader and has no
//! big-endian variant, so it is not consulted.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn dreg(n: u32) -> String {
    format!("d{}", n & 3)
}

fn areg(n: u32) -> String {
    format!("a{}", n & 3)
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

fn sext24(v: u32) -> i64 {
    ((v << 8) as i32 >> 8) as i64
}

fn inst(
    addr: u64,
    chunk: &[u8],
    mnemonic: &str,
    operands: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, operands);
    i.kind = kind;
    i.target = target;
    i
}

fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let b0 = *bytes.first()?;
    let mk = |name: &str, ops: String, kind: InstrKind, target: Option<u64>, len: usize| {
        (inst(addr, &bytes[..len], name, &ops, kind, target), len)
    };
    let pcrel = |disp: i64, len: usize| -> (String, u64) {
        let t = ((addr as i64 + len as i64 + disp) as u64) & 0x00ff_ffff;
        (format!("0x{t:X}"), t)
    };
    let mem = |disp: i64, an: u32| format!("{}(a{})", fmt_imm(disp), an & 3);
    let abs = |a: u32| format!("(0x{a:X})");

    // One-byte exact forms (FMT_1): m10200-opc.c entries 0xF6/0xFE/
    // 0xEB/0xFF. 0xEB sits between the 2-byte branches 0xEA and the
    // 3-byte 0xEC group, so it must be claimed here.
    match b0 {
        0xf6 => return Some(mk("nop", String::new(), InstrKind::Nop, None, 1)),
        0xfe => return Some(mk("rts", String::new(), InstrKind::Ret, None, 1)),
        0xeb => return Some(mk("rti", String::new(), InstrKind::Ret, None, 1)),
        0xff => return Some(mk("break", String::new(), InstrKind::Normal, None, 1)),
        _ => {}
    }

    // FMT_1 register forms: high nibble opcode, bits3-2 = first
    // register operand, bits1-0 = second (DN1/DM0 style shifts in
    // mn10200-opc.c). 0x80 is the exception: equal register fields
    // promote to the 2-byte imm8 form handled below.
    let r1 = ((b0 >> 2) & 3) as u32;
    let r0 = (b0 & 3) as u32;
    match b0 >> 4 {
        0x0 => {
            return Some(mk(
                "mov",
                format!("{}, (a{})", dreg(r0), r1),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x1 => {
            return Some(mk(
                "movb",
                format!("{}, (a{})", dreg(r0), r1),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x2 => {
            return Some(mk(
                "mov",
                format!("(a{}), {}", r1, dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x3 => {
            return Some(mk(
                "movbu",
                format!("(a{}), {}", r1, dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0x9 => {
            return Some(mk(
                "add",
                format!("{}, {}", dreg(r1), dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xa => {
            return Some(mk(
                "sub",
                format!("{}, {}", dreg(r1), dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        0xb => {
            let name = match r1 {
                0 => "extx",
                1 => "extxu",
                2 => "extxb",
                _ => "extxbu",
            };
            return Some(mk(name, dreg(r0), InstrKind::Normal, None, 1));
        }
        0x8 if r1 != r0 => {
            return Some(mk(
                "mov",
                format!("{}, {}", dreg(r1), dreg(r0)),
                InstrKind::Normal,
                None,
                1,
            ));
        }
        _ => {}
    }

    // FMT_5 (3 bytes, b1/b2 big-endian) and FMT_6 (4 bytes) and
    // FMT_7 (5 bytes) are keyed on single prefix bytes.
    if b0 == 0xf5 {
        let b1 = *bytes.get(1)?;
        let b2 = *bytes.get(2)?;
        let sd8 = b2 as i8 as i64;
        // PC-relative branches first (mask 0xFFFF00 on the logical
        // word): the x-forms occupy 0xE0..0xEF, plain bvc/bvs/bnc/
        // bns 0xFC..0xFF.
        let branch = match b1 {
            0xe0 => Some("bltx"),
            0xe1 => Some("bgtx"),
            0xe2 => Some("bgex"),
            0xe3 => Some("blex"),
            0xe4 => Some("bcsx"),
            0xe5 => Some("bhix"),
            0xe6 => Some("bccx"),
            0xe7 => Some("blsx"),
            0xe8 => Some("beqx"),
            0xe9 => Some("bnex"),
            0xec => Some("bvcx"),
            0xed => Some("bvsx"),
            0xee => Some("bncx"),
            0xef => Some("bnsx"),
            0xfc => Some("bvc"),
            0xfd => Some("bvs"),
            0xfe => Some("bnc"),
            0xff => Some("bns"),
            _ => None,
        };
        if let Some(name) = branch {
            let (ops, t) = pcrel(sd8, 3);
            return Some(mk(name, ops, InstrKind::CondJump, Some(t), 3));
        }
        // Imm8-to-register forms (mask 0xFFFC00): bits3-2 of b1
        // fixed, register in bits1-0.
        let dn = (b1 & 3) as u32;
        match b1 & 0xfc {
            0x00 => {
                return Some(mk(
                    "and",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0x04 => {
                return Some(mk(
                    "btst",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0x08 => {
                return Some(mk(
                    "or",
                    format!("{}, {}", fmt_imm(b2 as i64), dreg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            0x0c => {
                return Some(mk(
                    "addnf",
                    format!("{}, {}", fmt_imm(sd8), areg(dn)),
                    InstrKind::Normal,
                    None,
                    3,
                ));
            }
            _ => {}
        }
        // Displacement forms (mask 0xFFF000): b1 high nibble picks
        // movx/movb/movbu and direction; AN1/DM0 in the low nibble.
        let an = ((b1 >> 2) & 3) as u32;
        let dm = (b1 & 3) as u32;
        let m = mem(sd8, an);
        let hit = match b1 >> 4 {
            0x7 => Some(("movx", format!("{m}, {}", dreg(dm)))),
            0x5 => Some(("movx", format!("{}, {m}", dreg(dm)))),
            0x2 => Some(("movb", format!("{m}, {}", dreg(dm)))),
            0x1 => Some(("movb", format!("{}, {m}", dreg(dm)))),
            0x3 => Some(("movbu", format!("{m}, {}", dreg(dm)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 3));
    }

    if b0 == 0xf7 {
        // FMT_6: BE16 prefix, LE16 trailing operand.
        let b1 = *bytes.get(1)?;
        let b2 = *bytes.get(2)?;
        let b3 = *bytes.get(3)?;
        let trail = u16::from_le_bytes([b2, b3]);
        let simm = trail as i16 as i64;
        let reg = (b1 & 3) as u32;
        // Exact PSW forms (mask 0xFFFF0000).
        match b1 {
            0x10 => {
                return Some(mk(
                    "and",
                    format!("{}, psw", fmt_imm(simm)),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            0x14 => {
                return Some(mk(
                    "or",
                    format!("{}, psw", fmt_imm(simm)),
                    InstrKind::Normal,
                    None,
                    4,
                ));
            }
            _ => {}
        }
        // Mask 0xFFFC0000: register operand in bits1-0 of b1.
        let hit = match b1 & 0xfc {
            0x00 => Some(("and", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0x04 => Some(("btst", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0x08 => Some(("add", format!("{}, {}", fmt_imm(simm), areg(reg)))),
            0x0c => Some(("sub", format!("{}, {}", fmt_imm(trail as i64), areg(reg)))),
            0x18 => Some(("add", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0x1c => Some(("sub", format!("{}, {}", fmt_imm(trail as i64), dreg(reg)))),
            0x20 => Some(("mov", format!("{}, {}", areg(reg), abs(trail as u32)))),
            0x30 => Some(("mov", format!("{}, {}", abs(trail as u32), areg(reg)))),
            0x40 => Some(("or", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0x48 => Some(("cmp", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            0x4c => Some(("xor", format!("{}, {}", fmt_imm(simm), dreg(reg)))),
            _ => None,
        };
        if let Some((name, ops)) = hit {
            return Some(mk(name, ops, InstrKind::Normal, None, 4));
        }
        // Mask 0xFFF00000: displacement forms, AN1/DM0 low nibble.
        let an = ((b1 >> 2) & 3) as u32;
        let dm = (b1 & 3) as u32;
        let m = mem(simm, an);
        let hit = match b1 >> 4 {
            0xc => Some(("mov", format!("{m}, {}", dreg(dm)))),
            0xb => Some(("mov", format!("{m}, {}", areg(dm)))),
            0x8 => Some(("mov", format!("{}, {m}", dreg(dm)))),
            0xa => Some(("mov", format!("{}, {m}", areg(dm)))),
            0xd => Some(("movb", format!("{m}, {}", dreg(dm)))),
            0x9 => Some(("movb", format!("{}, {m}", dreg(dm)))),
            0x7 => Some(("movx", format!("{m}, {}", dreg(dm)))),
            0x6 => Some(("movx", format!("{}, {m}", dreg(dm)))),
            0x5 => Some(("movbu", format!("{m}, {}", dreg(dm)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 4));
    }

    if b0 == 0xf4 {
        // FMT_7: 24-bit operand is b3<<16 | b4<<8 | b2 (see header).
        let b1 = *bytes.get(1)?;
        let b2 = *bytes.get(2)?;
        let b3 = *bytes.get(3)?;
        let b4 = *bytes.get(4)?;
        let imm24 = ((b3 as u32) << 16) | ((b4 as u32) << 8) | b2 as u32;
        let simm24 = sext24(imm24);
        match b1 {
            0xe0 => {
                let (ops, t) = pcrel(simm24, 5);
                return Some(mk("jmp", ops, InstrKind::Jump, Some(t), 5));
            }
            0xe1 => {
                let (ops, t) = pcrel(simm24, 5);
                return Some(mk("jsr", ops, InstrKind::Call, Some(t), 5));
            }
            _ => {}
        }
        let reg = (b1 & 3) as u32;
        let hit = match b1 & 0xfc {
            0x40 => Some(("mov", format!("{}, {}", dreg(reg), abs(imm24)))),
            0x44 => Some(("movb", format!("{}, {}", dreg(reg), abs(imm24)))),
            0x50 => Some(("mov", format!("{}, {}", areg(reg), abs(imm24)))),
            0x60 => Some(("add", format!("{}, {}", fmt_imm(imm24 as i64), dreg(reg)))),
            0x64 => Some(("add", format!("{}, {}", fmt_imm(imm24 as i64), areg(reg)))),
            0x68 => Some(("sub", format!("{}, {}", fmt_imm(imm24 as i64), dreg(reg)))),
            0x6c => Some(("sub", format!("{}, {}", fmt_imm(imm24 as i64), areg(reg)))),
            0x70 => Some(("mov", format!("{}, {}", fmt_imm(imm24 as i64), dreg(reg)))),
            0x74 => Some(("mov", format!("{}, {}", fmt_imm(imm24 as i64), areg(reg)))),
            0x78 => Some(("cmp", format!("{}, {}", fmt_imm(imm24 as i64), dreg(reg)))),
            0x7c => Some(("cmp", format!("{}, {}", fmt_imm(imm24 as i64), areg(reg)))),
            0xc0 => Some(("mov", format!("{}, {}", abs(imm24), dreg(reg)))),
            0xc4 => Some(("movb", format!("{}, {}", abs(imm24), dreg(reg)))),
            0xc8 => Some(("movbu", format!("{}, {}", abs(imm24), dreg(reg)))),
            0xd0 => Some(("mov", format!("{}, {}", abs(imm24), areg(reg)))),
            _ => None,
        };
        if let Some((name, ops)) = hit {
            return Some(mk(name, ops, InstrKind::Normal, None, 5));
        }
        // Mask 0xFFF00000 displacement forms. Display the 24-bit
        // displacement unsigned, as the IMM24 operand is unsigned.
        let an = ((b1 >> 2) & 3) as u32;
        let dm = (b1 & 3) as u32;
        let m = format!("{}(a{})", fmt_imm(imm24 as i64), an);
        let hit = match b1 >> 4 {
            0x8 => Some(("mov", format!("{m}, {}", dreg(dm)))),
            0xf => Some(("mov", format!("{m}, {}", areg(dm)))),
            0x0 => Some(("mov", format!("{}, {m}", dreg(dm)))),
            0x1 => Some(("mov", format!("{}, {m}", areg(dm)))),
            0xb => Some(("movx", format!("{m}, {}", dreg(dm)))),
            0x3 => Some(("movx", format!("{}, {m}", dreg(dm)))),
            0xa => Some(("movb", format!("{m}, {}", dreg(dm)))),
            0x2 => Some(("movb", format!("{}, {m}", dreg(dm)))),
            0x9 => Some(("movbu", format!("{m}, {}", dreg(dm)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 5));
    }

    // FMT_3 (3 bytes): opcode byte, then a little-endian 16-bit
    // operand. Registers ride in bits1-0 of byte 0 (extra_shift 16).
    if (b0 & 0xf0) == 0xc0 || (b0 & 0xfc) == 0xdc || (b0 & 0xfc) == 0xec {
        let trail = le16(bytes, 1)?;
        let reg = (b0 & 3) as u32;
        let hit = match b0 & 0xfc {
            0xc0 => Some(("mov", format!("{}, {}", dreg(reg), abs(trail as u32)))),
            0xc4 => Some(("movb", format!("{}, {}", dreg(reg), abs(trail as u32)))),
            0xc8 => Some(("mov", format!("{}, {}", abs(trail as u32), dreg(reg)))),
            0xcc => Some(("movbu", format!("{}, {}", abs(trail as u32), dreg(reg)))),
            0xdc => Some(("mov", format!("{}, {}", fmt_imm(trail as i64), areg(reg)))),
            0xec => Some(("cmp", format!("{}, {}", fmt_imm(trail as i64), areg(reg)))),
            _ => None,
        };
        return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 3));
    }
    if (b0 & 0xfc) == 0xf8 {
        let simm = le16(bytes, 1)? as i16 as i64;
        return Some(mk(
            "mov",
            format!("{}, {}", fmt_imm(simm), dreg(r0)),
            InstrKind::Normal,
            None,
            3,
        ));
    }
    if b0 == 0xfc || b0 == 0xfd {
        let disp = le16(bytes, 1)? as i16 as i64;
        let (ops, t) = pcrel(disp, 3);
        let (name, kind) = if b0 == 0xfc {
            ("jmp", InstrKind::Jump)
        } else {
            ("jsr", InstrKind::Call)
        };
        return Some(mk(name, ops, kind, Some(t), 3));
    }

    // Two-byte forms (FMT_2 with an 8-bit trailing operand, and
    // FMT_4 prefixes 0xF0..0xF3 in big-endian word order).
    let b1 = *bytes.get(1)?;
    let sd8 = b1 as i8 as i64;
    match b0 >> 4 {
        0x4 => {
            return Some(mk(
                "mov",
                format!("{}, {}", dreg(r0), mem(sd8, r1)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x5 => {
            return Some(mk(
                "mov",
                format!("{}, {}", areg(r0), mem(sd8, r1)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x6 => {
            return Some(mk(
                "mov",
                format!("{}, {}", mem(sd8, r1), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x7 => {
            return Some(mk(
                "mov",
                format!("{}, {}", mem(sd8, r1), areg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0x8 => {
            // Equal fields: the FMT_2 imm8 form (r1 == r0).
            return Some(mk(
                "mov",
                format!("{}, {}", fmt_imm(sd8), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        _ => {}
    }
    match b0 & 0xfc {
        0xd0 => {
            return Some(mk(
                "add",
                format!("{}, {}", fmt_imm(sd8), areg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xd4 => {
            return Some(mk(
                "add",
                format!("{}, {}", fmt_imm(sd8), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        0xd8 => {
            return Some(mk(
                "cmp",
                format!("{}, {}", fmt_imm(sd8), dreg(r0)),
                InstrKind::Normal,
                None,
                2,
            ));
        }
        _ => {}
    }
    if (0xe0..=0xea).contains(&b0) {
        let (name, kind) = match b0 {
            0xe0 => ("blt", InstrKind::CondJump),
            0xe1 => ("bgt", InstrKind::CondJump),
            0xe2 => ("bge", InstrKind::CondJump),
            0xe3 => ("ble", InstrKind::CondJump),
            0xe4 => ("bcs", InstrKind::CondJump),
            0xe5 => ("bhi", InstrKind::CondJump),
            0xe6 => ("bcc", InstrKind::CondJump),
            0xe7 => ("bls", InstrKind::CondJump),
            0xe8 => ("beq", InstrKind::CondJump),
            0xe9 => ("bne", InstrKind::CondJump),
            _ => ("bra", InstrKind::Jump),
        };
        let (ops, t) = pcrel(sd8, 2);
        return Some(mk(name, ops, kind, Some(t), 2));
    }

    // FMT_4 prefixes.
    let lo = (b1 & 3) as u32;
    let mid = ((b1 >> 2) & 3) as u32;
    match b0 {
        0xf0 => {
            if b1 == 0x10 {
                return Some(mk("syscall", String::new(), InstrKind::Normal, None, 2));
            }
            match b1 >> 4 {
                0x0 if b1 & 3 == 0 => {
                    return Some(mk("jmp", format!("(a{})", mid), InstrKind::Jump, None, 2));
                }
                0x0 if b1 & 3 == 1 => {
                    return Some(mk("jsr", format!("(a{})", mid), InstrKind::Call, None, 2));
                }
                0x2 => {
                    return Some(mk(
                        "bset",
                        format!("{}, (a{})", dreg(lo), mid),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0x3 => {
                    return Some(mk(
                        "bclr",
                        format!("{}, (a{})", dreg(lo), mid),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0x4..=0x7 => {
                    // bits7-6 = 01 (0xF040, mask 0xFFC0): movb load.
                    let di = ((b1 >> 4) & 3) as u32;
                    return Some(mk(
                        "movb",
                        format!("(d{di}, a{mid}), {}", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0x8..=0xb => {
                    // bits7-6 = 10 (0xF080): movbu load.
                    let di = ((b1 >> 4) & 3) as u32;
                    return Some(mk(
                        "movbu",
                        format!("(d{di}, a{mid}), {}", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xc..=0xf => {
                    // bits7-6 = 11 (0xF0C0): movb store.
                    let di = ((b1 >> 4) & 3) as u32;
                    return Some(mk(
                        "movb",
                        format!("{}, (d{di}, a{mid})", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                _ => return None,
            }
        }
        0xf1 => {
            let di = ((b1 >> 4) & 3) as u32;
            let memx = format!("(d{di}, a{mid})");
            let hit = match b1 >> 6 {
                0 => ("mov", format!("{memx}, {}", areg(lo))),
                1 => ("mov", format!("{memx}, {}", dreg(lo))),
                2 => ("mov", format!("{}, {memx}", areg(lo))),
                _ => ("mov", format!("{}, {memx}", dreg(lo))),
            };
            return Some(mk(hit.0, hit.1, InstrKind::Normal, None, 2));
        }
        0xf2 => {
            let first_d = dreg(mid);
            let first_a = areg(mid);
            let hit = match b1 >> 4 {
                0x0 => Some(("add", format!("{first_d}, {}", areg(lo)))),
                0x1 => Some(("sub", format!("{first_d}, {}", areg(lo)))),
                0x2 => Some(("cmp", format!("{first_d}, {}", areg(lo)))),
                0x3 => Some(("mov", format!("{first_d}, {}", areg(lo)))),
                0x4 => Some(("add", format!("{first_a}, {}", areg(lo)))),
                0x5 => Some(("sub", format!("{first_a}, {}", areg(lo)))),
                0x6 => Some(("cmp", format!("{first_a}, {}", areg(lo)))),
                0x7 => Some(("mov", format!("{first_a}, {}", areg(lo)))),
                0x8 => Some(("addc", format!("{first_d}, {}", dreg(lo)))),
                0x9 => Some(("subc", format!("{first_d}, {}", dreg(lo)))),
                0xc => Some(("add", format!("{first_a}, {}", dreg(lo)))),
                0xd => Some(("sub", format!("{first_a}, {}", dreg(lo)))),
                0xe => Some(("cmp", format!("{first_a}, {}", dreg(lo)))),
                0xf => Some(("mov", format!("{first_a}, {}", dreg(lo)))),
                _ => None,
            };
            return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 2));
        }
        0xf3 => {
            // Mask 0xFFFC single-register forms first.
            match b1 & 0xfc {
                0x30 => return Some(mk("rol", dreg(lo), InstrKind::Normal, None, 2)),
                0x34 => return Some(mk("ror", dreg(lo), InstrKind::Normal, None, 2)),
                0x38 => return Some(mk("asr", dreg(lo), InstrKind::Normal, None, 2)),
                0x3c => return Some(mk("lsr", dreg(lo), InstrKind::Normal, None, 2)),
                0xe0 => {
                    return Some(mk(
                        "mov",
                        format!("mdr, {}", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xe4 => return Some(mk("not", dreg(lo), InstrKind::Normal, None, 2)),
                0xf0 => {
                    return Some(mk(
                        "mov",
                        format!("psw, {}", dreg(lo)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                _ => {}
            }
            // Mask 0xFFF3: DN1 in bits3-2, bits1-0 fixed.
            match b1 & 0xf3 {
                0xc0 => {
                    return Some(mk(
                        "mov",
                        format!("{}, mdr", dreg(mid)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                0xc1 => return Some(mk("ext", dreg(mid), InstrKind::Normal, None, 2)),
                0xd0 => {
                    return Some(mk(
                        "mov",
                        format!("{}, psw", dreg(mid)),
                        InstrKind::Normal,
                        None,
                        2,
                    ));
                }
                _ => {}
            }
            // Mask 0xFFF0 register-register ALU.
            let hit = match b1 >> 4 {
                0x0 => Some(("and", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x1 => Some(("or", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x2 => Some(("xor", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x4 => Some(("mul", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x5 => Some(("mulu", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x6 => Some(("divu", format!("{}, {}", dreg(mid), dreg(lo)))),
                0x9 => Some(("cmp", format!("{}, {}", dreg(mid), dreg(lo)))),
                _ => None,
            };
            return hit.map(|(name, ops)| mk(name, ops, InstrKind::Normal, None, 2));
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let _ = le; // fixed byte layout, see header
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 1 && off + n <= bytes.len() => {
                out.push(ins);
                off += n;
            }
            _ => {
                out.push(Instruction::new(
                    addr,
                    vec![bytes[off]],
                    ".inst",
                    &format!("{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
