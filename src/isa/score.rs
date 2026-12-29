//! Subset Sunplus S+CORE (Score7) decoder: mixed 16/32-bit encoding,
//! little-endian by default (`le=false` reads big-endian halfwords).
//!
//! Sources, checked before writing: GNU binutils
//! `opcodes/score7-dis.c` (the value/mask table and the
//! `s7_print_insn` / `print_insn_score16` / `print_insn_score32`
//! printers) and `include/opcode/score-inst.h`, via
//! sourceware.org/git binutils-gdb HEAD. Encodings below are
//! (value, mask) pairs from that table, applied to the canonical
//! word the disassembler matches against (see "Word selection").
//! Register names are binutils' `regnames` table: r0-r26, gp (r27),
//! r29, r30, r31 for 32-bit forms; 16-bit forms carry 4-bit fields
//! (r0-r15). There is no `jal`/`jr` in Score7: the link forms are
//! `jl`/`jl!` (immediate) and the `br*l` register branches, and the
//! move mnemonic is `mv`/`mv!`, not `mov`. `subi`/`subri` exist only
//! as assembler pseudos over the `addi`/`addri` encodings, and there
//! is no `xori` immediate form: the disassembler names are kept.
//!
//! Word selection (`s7_print_insn`): at a halfword-odd address, or
//! when fewer than 4 bytes remain, the unit is 16-bit. Otherwise the
//! 32-bit word's bit 15 decides: clear means the low halfword alone
//! is a 16-bit instruction; set with bit 31 clear is a PCE pair (two
//! 16-bit instructions executed in parallel, printed high halfword
//! first); set with bit 31 also set is a 32-bit instruction whose
//! parity bits 15 and 31 are stripped before matching
//! (`(w & 0x7FFF) | ((w & 0x7FFF0000) >> 1)`). A PCE pair becomes one
//! `Instruction` whose mnemonic holds both slot texts joined by
//! `" || "` (the IA-64 bundle convention in this tree; `operands`
//! empty), with kind/target from the first control-flow slot.
//!
//! Subset: 32-bit `nop`, register ALU (`add`, `addc`, `sub`, `subc`,
//! `and`, `or`, `xor`, `not`, `neg`, `sll`, `srl`, `sra`, `rol`,
//! `ror`, plus their `.c` forms), immediate shifts, `mv<cond>`,
//! `addi`/`andi`/`ori`/`ldi`, `addri`/`andri`/`orri`, plain
//! loads/stores `lw/lh/lhu/lb/lbu/sw/sh/sb` with signed 15-bit
//! offset, conditional/unconditional branches `b<cond>[l]`, register
//! branches `br<cond>[l]`, `j`/`jl`; 16-bit `nop!`, `mv!`, RR ALU
//! `add!`...`xor!` (incl. `cmp!`, `neg!`, `not!`), register shifts,
//! `lw!`/`lh!`/`lbu!`/`sw!`/`sh!`/`sb!` (no offset), imm5 forms
//! (`lwp!`, `lhp!`, `lbup!`, `swp!`, `shp!`, `sbp!` with the imm5
//! scaled x4/x2/x1 as in the table's `%3-7d2`/`d1` printers;
//! binutils prints only rd and the scaled imm5 for these),
//! `slli!`/`srli!`, `ldiu!`, branches `b<cond>!`, register branches
//! `br<cond>[l]!`, `j!`/`jl!`. Everything else (DSP forms, `pop!`/
//! `push!`, pre/post-increment 32-bit loads/stores, `addis` and other
//! `*s` shifted-immediate forms, traps, system registers) is a
//! `.inst` unit of the correct width (2 or 4 bytes).
//!
//! Branch targets follow binutils exactly: 32-bit `%b` assembles a
//! 20-bit displacement from bits 15-24 (>>5) and bits 1-9 and adds
//! its sign extension to the instruction address (no +4); 16-bit
//! `%b` is `sext9((w & 0xFF) << 1)` added likewise; 32-bit `%j` is
//! `(pc & 0xFE000000) | (w & 0x01FFFFFE)`, 16-bit `%j` is
//! `(pc & 0xFFFFF000) | (w & 0x0FFE)`. Signed immediates print
//! through the model's `fmt_imm`; logical immediates are unsigned.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn reg32(n: u32) -> String {
    if n == 27 {
        "gp".to_string()
    } else {
        format!("r{n}")
    }
}

fn reg16(n: u32) -> String {
    format!("r{}", n & 0xf)
}

fn sext(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((value << shift) as i32) >> shift) as i64
}

/// One decoded unit before the caller attaches the raw bytes.
struct Decoded {
    mnemonic: String,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
}

impl Decoded {
    fn new(mnemonic: &str, operands: String) -> Self {
        Self {
            mnemonic: mnemonic.to_string(),
            operands,
            kind: InstrKind::Normal,
            target: None,
        }
    }

    fn text(&self) -> String {
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }
}

/// Condition suffixes for bits 10-14 (32-bit) / bits 8-11 (16-bit),
/// in table order: bcs, bcc, bgtu, bleu, beq, bne, bgt, ble, bge,
/// blt, bmi, bpl, bvs, bvc, bc nz, b.
const COND: [&str; 16] = [
    "cs", "cc", "gtu", "leu", "eq", "ne", "gt", "le", "ge", "lt", "mi", "pl", "vs", "vc", "cnz", "",
];

fn cond_kind(cond: u32, link: bool) -> InstrKind {
    if cond == 15 {
        if link {
            InstrKind::Call
        } else {
            InstrKind::Jump
        }
    } else {
        InstrKind::CondJump
    }
}

fn decode32(c: u32, addr: u64) -> Option<Decoded> {
    if c == 0 {
        let mut d = Decoded::new("nop", String::new());
        d.kind = InstrKind::Nop;
        return Some(d);
    }
    let opcode = (c >> 25) & 0x1f;
    let rd = reg32((c >> 20) & 0x1f);
    let ra = reg32((c >> 15) & 0x1f);
    let rb = reg32((c >> 10) & 0x1f);
    match opcode {
        4 => {
            // Branches: value 0x0800_0000, mask 0x3e007c01.
            let cond = (c >> 10) & 0x1f;
            if cond > 15 {
                return None;
            }
            let link = c & 1 == 1;
            let disp = i64::from(((c & 0x01ff_8000) >> 5) | (c & 0x3fe));
            let target = addr.wrapping_add(sext(disp as u32, 20) as u64);
            let name = format!("b{}{}", COND[cond as usize], if link { "l" } else { "" });
            let mut d = Decoded::new(&name, format!("0x{target:X}"));
            d.kind = cond_kind(cond, link);
            d.target = Some(target);
            Some(d)
        }
        2 => {
            // j / jl: value 0x0400_0000 / ..01, mask 0x3e000001.
            let target = (addr & 0xfe00_0000) | u64::from(c & 0x01ff_fffe);
            let mut d = Decoded::new(if c & 1 == 1 { "jl" } else { "j" }, format!("0x{target:X}"));
            d.kind = if c & 1 == 1 {
                InstrKind::Call
            } else {
                InstrKind::Jump
            };
            d.target = Some(target);
            Some(d)
        }
        16..=23 => {
            // Plain ld/st: mask 0x3e000000, signed 15-bit offset in
            // bits 0-14 (assembler Rd_rvalueRs_SI15 / Rd_lvalueRs_SI15).
            const NAMES: [&str; 8] = ["lw", "lh", "lhu", "lb", "sw", "sh", "lbu", "sb"];
            let off = sext(c & 0x7fff, 15);
            Some(Decoded::new(
                NAMES[(opcode - 16) as usize],
                format!("{rd}, [{ra}, {}]", fmt_imm(off)),
            ))
        }
        8 | 12 | 13 => {
            // addri (signed imm14) / andri / orri (unsigned imm14),
            // bits 1-14, bit 0 is the .c form.
            let (base, signed) = match opcode {
                8 => ("addri", true),
                12 => ("andri", false),
                _ => ("orri", false),
            };
            let imm = if signed {
                sext((c >> 1) & 0x3fff, 14)
            } else {
                i64::from((c >> 1) & 0x3fff)
            };
            let name = format!("{}{}", base, if c & 1 == 1 { ".c" } else { "" });
            Some(Decoded::new(&name, format!("{rd}, {ra}, {}", fmt_imm(imm))))
        }
        1 => {
            // Sub-opcode in bits 17-19 (mask 0x3e0e0001): 0 addi
            // (signed imm16), 4 andi, 5 ori (unsigned imm16), 6 ldi
            // (unsigned, bit 0 not part of the encoding).
            let sub = (c >> 17) & 7;
            let imm16 = (c >> 1) & 0xffff;
            let (base, imm) = match sub {
                0 => ("addi", sext(imm16, 16)),
                4 => ("andi", i64::from(imm16)),
                5 => ("ori", i64::from(imm16)),
                6 if c & 1 == 0 => ("ldi", i64::from(imm16)),
                _ => return None,
            };
            let name = if sub != 6 && c & 1 == 1 {
                format!("{base}.c")
            } else {
                base.to_string()
            };
            Some(Decoded::new(&name, format!("{rd}, {}", fmt_imm(imm))))
        }
        0 => {
            let funct = c & 0x3ff;
            if funct & 0x3fe == 0x08 {
                // Register branches br<cond>[l]: value cond<<10 | 8,
                // mask 0x3e007fff.
                let cond = (c >> 10) & 0x1f;
                if cond > 15 {
                    return None;
                }
                let link = funct & 1 == 1;
                let name = format!("br{}{}", COND[cond as usize], if link { "l" } else { "" });
                let mut d = Decoded::new(&name, ra);
                d.kind = cond_kind(cond, link);
                return Some(d);
            }
            if funct == 0x56 {
                // Conditional moves mv<cond>: value cond<<10 | 0x56,
                // mask 0x3e007fff. Cond 14 has no table entry.
                let cond = (c >> 10) & 0x1f;
                if cond > 15 || cond == 14 {
                    return None;
                }
                let name = format!("mv{}", COND[cond as usize]);
                return Some(Decoded::new(&name, format!("{rd}, {ra}")));
            }
            let rrr = match funct {
                0x10 => Some("add"),
                0x11 => Some("add.c"),
                0x12 => Some("addc"),
                0x13 => Some("addc.c"),
                0x14 => Some("sub"),
                0x15 => Some("sub.c"),
                0x16 => Some("subc"),
                0x17 => Some("subc.c"),
                0x20 => Some("and"),
                0x21 => Some("and.c"),
                0x22 => Some("or"),
                0x23 => Some("or.c"),
                0x26 => Some("xor"),
                0x27 => Some("xor.c"),
                0x30 => Some("sll"),
                0x31 => Some("sll.c"),
                0x34 => Some("srl"),
                0x35 => Some("srl.c"),
                0x36 => Some("sra"),
                0x37 => Some("sra.c"),
                0x38 => Some("ror"),
                0x39 => Some("ror.c"),
                0x3c => Some("rol"),
                0x3d => Some("rol.c"),
                _ => None,
            };
            if let Some(name) = rrr {
                return Some(Decoded::new(name, format!("{rd}, {ra}, {rb}")));
            }
            match funct {
                0x24 | 0x25 if (c >> 10) & 0x1f == 0 => {
                    let name = if funct == 0x25 { "not.c" } else { "not" };
                    Some(Decoded::new(name, format!("{rd}, {ra}")))
                }
                0x1e | 0x1f if ra == "r0" => {
                    let name = if funct == 0x1f { "neg.c" } else { "neg" };
                    Some(Decoded::new(name, format!("{rd}, {rb}")))
                }
                0x70 | 0x71 | 0x74 | 0x75 | 0x76 | 0x77 | 0x78 | 0x79 | 0x7c | 0x7d => {
                    let base = match funct & !1 {
                        0x70 => "slli",
                        0x74 => "srli",
                        0x76 => "srai",
                        0x78 => "rori",
                        _ => "roli",
                    };
                    let name = format!("{}{}", base, if funct & 1 == 1 { ".c" } else { "" });
                    let amt = (c >> 10) & 0x1f;
                    Some(Decoded::new(
                        &name,
                        format!("{rd}, {ra}, {}", fmt_imm(i64::from(amt))),
                    ))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn decode16(w: u16, addr: u64) -> Option<Decoded> {
    let w = u32::from(w);
    if w == 0 {
        let mut d = Decoded::new("nop!", String::new());
        d.kind = InstrKind::Nop;
        return Some(d);
    }
    let rd = reg16((w >> 8) & 0xf);
    let ra = reg16((w >> 4) & 0xf);
    let major = (w >> 12) & 7;
    match major {
        4 => {
            // b<cond>!: value 0x4000 + cond<<8, mask 0x7f00.
            let cond = (w >> 8) & 0xf;
            let disp = sext((w & 0xff) << 1, 9);
            let target = addr.wrapping_add(disp as u64);
            let name = format!("b{}!", COND[cond as usize]);
            let mut d = Decoded::new(&name, format!("0x{target:X}"));
            d.kind = cond_kind(cond, false);
            d.target = Some(target);
            Some(d)
        }
        3 => {
            // j! / jl!: value 0x3000 / 0x3001, mask 0x7001.
            if w & 0x7001 != 0x3000 {
                return None;
            }
            let target = (addr & 0xffff_f000) | u64::from(w & 0x0ffe);
            let mut d = Decoded::new(
                if w & 1 == 1 { "jl!" } else { "j!" },
                format!("0x{target:X}"),
            );
            d.kind = if w & 1 == 1 {
                InstrKind::Call
            } else {
                InstrKind::Jump
            };
            d.target = Some(target);
            Some(d)
        }
        5 => {
            // ldiu!: value 0x5000, mask 0x7000, unsigned imm8.
            Some(Decoded::new(
                "ldiu!",
                format!("{rd}, {}", fmt_imm(i64::from(w & 0xff))),
            ))
        }
        6 => match w & 0x7007 {
            0x6001 => Some(Decoded::new(
                "slli!",
                format!("{rd}, {}", fmt_imm(i64::from((w >> 3) & 0x1f))),
            )),
            0x6003 => Some(Decoded::new(
                "srli!",
                format!("{rd}, {}", fmt_imm(i64::from((w >> 3) & 0x1f))),
            )),
            _ => None,
        },
        7 => {
            // Base + scaled imm5 forms (mask 0x7007): lwp! d2,
            // lhp! d1, lbup!, swp! d2, shp! d1, sbp!.
            let (name, scale) = match w & 0x7007 {
                0x7000 => ("lwp!", 4),
                0x7001 => ("lhp!", 2),
                0x7003 => ("lbup!", 1),
                0x7004 => ("swp!", 4),
                0x7005 => ("shp!", 2),
                0x7007 => ("sbp!", 1),
                _ => return None,
            };
            // Binutils prints rd and the scaled imm5 only for
            // these forms (bits 4-7 are part of the imm5 field,
            // not a base register).
            let off = i64::from((w >> 3) & 0x1f) * scale;
            Some(Decoded::new(name, format!("{rd}, {}", fmt_imm(off))))
        }
        0 => {
            let sub = w & 0xf;
            if sub == 4 || sub == 0xc {
                // br<cond>[l]!: value cond<<8 | 4 (link: | 0xc),
                // mask 0x7f0f.
                let cond = (w >> 8) & 0xf;
                let link = sub == 0xc;
                let name = format!("br{}{}!", COND[cond as usize], if link { "l" } else { "" });
                let mut d = Decoded::new(&name, ra);
                d.kind = cond_kind(cond, link);
                return Some(d);
            }
            let name = match sub {
                3 => "mv!",
                8 => "sll!",
                9 => "addc!",
                10 => "srl!",
                11 => "sra!",
                _ => return None,
            };
            Some(Decoded::new(name, format!("{rd}, {ra}")))
        }
        2 => {
            let sub = w & 0xf;
            let rr = match sub {
                0 => Some("add!"),
                1 => Some("sub!"),
                2 => Some("neg!"),
                3 => Some("cmp!"),
                4 => Some("and!"),
                5 => Some("or!"),
                6 => Some("not!"),
                7 => Some("xor!"),
                _ => None,
            };
            if let Some(name) = rr {
                return Some(Decoded::new(name, format!("{rd}, {ra}")));
            }
            let ld = match sub {
                8 => Some("lw!"),
                9 => Some("lh!"),
                11 => Some("lbu!"),
                12 => Some("sw!"),
                13 => Some("sh!"),
                15 => Some("sb!"),
                _ => None,
            };
            ld.map(|name| Decoded::new(name, format!("{rd}, [{ra}]")))
        }
        _ => None,
    }
}

fn half(bytes: &[u8], off: usize, little_endian: bool) -> u16 {
    if little_endian {
        u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
    } else {
        u16::from_be_bytes(bytes[off..off + 2].try_into().unwrap())
    }
}

fn inst(bytes: &[u8], addr: u64) -> Instruction {
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    Instruction::new(addr, bytes.to_vec(), ".inst", &hex)
}

fn attach(d: Decoded, bytes: &[u8], addr: u64) -> Instruction {
    let mut ins = Instruction::new(addr, bytes.to_vec(), &d.mnemonic, &d.operands);
    ins.kind = d.kind;
    ins.target = d.target;
    ins
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base.wrapping_add(off as u64);
        if addr & 2 != 0 || off + 4 > bytes.len() {
            let chunk = &bytes[off..off + 2];
            match decode16(half(bytes, off, little_endian), addr) {
                Some(d) => out.push(attach(d, chunk, addr)),
                None => out.push(inst(chunk, addr)),
            }
            off += 2;
            continue;
        }
        let chunk4 = &bytes[off..off + 4];
        let word = if little_endian {
            u32::from_le_bytes(chunk4.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk4.try_into().unwrap())
        };
        if word & 0x8000 == 0 {
            match decode16((word & 0xffff) as u16, addr) {
                Some(d) => out.push(attach(d, &bytes[off..off + 2], addr)),
                None => out.push(inst(&bytes[off..off + 2], addr)),
            }
            off += 2;
        } else if word & 0x8000_8000 != 0x8000_8000 {
            // PCE pair: high halfword first, low halfword second.
            let slots = [
                decode16((word >> 16) as u16, addr).map(|d| d.text()),
                decode16((word & 0xffff) as u16, addr.wrapping_add(2)).map(|d| d.text()),
            ];
            let halves = [(word >> 16) as u16, (word & 0xffff) as u16];
            let texts: Vec<String> = slots
                .iter()
                .zip(halves.iter())
                .map(|(s, h)| match s {
                    Some(t) => t.clone(),
                    None => format!(".inst 0x{h:04X}"),
                })
                .collect();
            let first = decode16((word >> 16) as u16, addr);
            let second = decode16((word & 0xffff) as u16, addr.wrapping_add(2));
            let mut kind = InstrKind::Normal;
            let mut target = None;
            for d in [&first, &second] {
                if let Some(d) = d {
                    if matches!(
                        d.kind,
                        InstrKind::Call | InstrKind::Jump | InstrKind::CondJump | InstrKind::Ret
                    ) {
                        kind = d.kind;
                        target = d.target;
                        break;
                    }
                }
            }
            if kind == InstrKind::Normal
                && [first.as_ref(), second.as_ref()]
                    .iter()
                    .all(|d| matches!(d, Some(d) if d.kind == InstrKind::Nop))
            {
                kind = InstrKind::Nop;
            }
            let mut ins = Instruction::new(addr, chunk4.to_vec(), &texts.join(" || "), "");
            ins.kind = kind;
            ins.target = target;
            out.push(ins);
            off += 4;
        } else {
            let canonical = (word & 0x7fff) | ((word & 0x7fff_0000) >> 1);
            match decode32(canonical, addr) {
                Some(d) => out.push(attach(d, chunk4, addr)),
                None => out.push(inst(chunk4, addr)),
            }
            off += 4;
        }
    }
    out
}
