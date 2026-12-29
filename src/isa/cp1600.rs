//! General Instrument CP-1600/CP1610 (Intellivision) decoder.
//!
//! Derivation, against the task sketch: the CP-1600 manual
//! (General Instrument CP-1600 Microprocessor User's Manual, 1975,
//! ch. 3) states the basic instruction word is 10 bits in the *low*
//! bit positions of a 16-bit word and the high 6 bits are ignored
//! by the microcode - so the decle is `word & 0x3FF`, not bits15-10
//! as sketched in the request. A 10-bit opcode+operand decle is a
//! "decle"; Intellivision ROMs store one decle per 16-bit word
//! (`.bin` files big-endian, hence the `le` flag; converted ROMs
//! are little-endian). Registers R0-R7 (R6 stack pointer, R7 PC).
//! Following words (address, displacement, immediate) are full
//! 16-bit words as fetched on the 16-bit bus (MAME cp1610 core:
//! `cp1610_readop` returns a full word; branch offset likewise).
//!
//! Groups by decle (bits9-0), after the GI manual / MAME
//! 1610dasm.cpp / fileformats CP1610 tables:
//!
//! * `0000 000 ooo` control: 0 hlt, 1 sdbd, 2 eis, 3 dis, 5 tci,
//!   6 clrc, 7 setc. `0000 000 100` (0x004) is the 3-decle jump:
//!   decle2 `bbppppppii` (bb return register selector 0=R4,1=R5,
//!   2=R6, 3=none; pppppp address bits15-10; ii interrupt mode
//!   0 none, 1 enable (e), 2 disable (d), 3 reserved) then decle3
//!   address bits9-0. bb=3: j/je/jd; else jsr/jsre/jsrd with the
//!   link register operand first. There is no RET opcode: a return
//!   is `jr r4`/`jr r5`/`jr r6` (MOVR into R7 through the link
//!   register), see the aliases below.
//! * `0000 ooo ddd` single register: ooo 1 incr, 2 decr, 3 comr,
//!   4 negr, 5 adcr, 7 rswd (register bits2-0); ooo=6 splits:
//!   bits1-0 register with bit2=0 is gswd (R0-R3 only), 0x034/035
//!   nop, 0x036/037 sin.
//! * `0001 ooo mrr` shifts on R0-R3 (rr = bits1-0, m = bit2 is
//!   count-1): ooo 0 swap, 1 sll, 2 rlc, 3 sllc, 4 slr, 5 sar,
//!   6 rrc, 7 sarc. Count 1 prints no operand; count 2 prints
//!   `, 2`. By-two swap copies the low byte into both bytes (the
//!   manual's second SWAP form) - still printed `swap rN, 2` here.
//!   Aliases against the request sketch: rol = rlc, shl = sll,
//!   shr = slr (sar/sarc/sllc are the rest of the family).
//! * `0ooo sss ddd` register-register (src bits5-3, dst bits2-0,
//!   operands printed src, dst): ooo 2 movr, 3 addr, 4 subr,
//!   5 cmpr, 6 andr, 7 xorr. Aliases: movr rN,rN is tstr; movr to
//!   R7 (src != R7) is jr (jump through register, the sketch's
//!   jalr-side form; absolute call is jsr above); xorr rN,rN is
//!   clrr.
//! * `1000 zxc ccc` + displacement word branches: z (bit5) selects
//!   backward, x (bit4) external. Condition cccc with bit3 the
//!   negation: 0 b, 1 bc, 2 bov, 3 bpl, 4 beq, 5 blt, 6 ble,
//!   7 busc, 8 nopp (never), 9 bnc, 10 bnov, 11 bmi, 12 bneq
//!   (the sketch's bne; manual name BNEQ, alias BNZE), 13 bge,
//!   14 bgt, 15 besc. x=1 is bext with the external line printed
//!   as second operand. Displacement is unsigned magnitude in
//!   the following word: forward target dword = pc + 2 + disp,
//!   backward = pc + 1 - disp (ones-complement form; MAME:
//!   `PC += offset ^ dir`, dir = 0 or 0xFFFF). In this sweep's
//!   byte addresses (2 bytes per decle) that is
//!   addr + 4 + 2*disp forward, addr + 2 - 2*disp backward.
//! * `1ooo mmm rrr` (+ word when mmm = 0 or 7) memory ops: ooo
//!   1 mvo, 2 mvi, 3 add, 4 sub, 5 cmp, 6 and, 7 xor (the sketch's
//!   mov/add/sub/and/xor/cmp families). mmm is the mode: 0 direct
//!   (next word is the address), 1-5 indirect through R1-R5
//!   (R4/R5 then auto-increment - an assembler property, not
//!   printed), 6 stack through R6 (mvo/pshr and mvi/pulr get the
//!   assembler alias names; ALU forms stay `add@` etc.), 7
//!   immediate (mvii/addi/subi/cmpi/andi/xori; mvo becomes mvoi
//!   and its operand prints the address of the word it overwrites,
//!   following MAME). Operand order is the manual's: destination
//!   register last for loads/ALU, source register first for stores.
//!   Absolute jump/call targets (j/jsr family) are reported in
//!   this sweep's byte space as `base + 2*word_address`, the same
//!   convention as `pic::sweep`; branch targets are relative and
//!   need no origin assumption.
//!
//! Not modelled: sdbd (0x001 decodes as its own instruction; its
//! prefix effect - two data decles after immediates, double
//! accesses after indirects - is not applied, so a stream using
//! SDBD byte mode will mis-decode the following instruction's
//! length), and the reserved jump ii=3 form. Anything reserved or
//! truncated (a multi-decle form at end of input) is a `.inst` of
//! width 2 (the first decle), per the request.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct Cp1600Isa { pub little_endian: bool }
//! impl Isa for Cp1600Isa {
//!     fn id(&self) -> &'static str { "cp1600" }
//!     fn name(&self) -> &'static str { "CP-1600 (CP1610)" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         cp1600::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "cp1600" => Cp1600Isa { little_endian: true }
//! // in names(): ("cp1600", "CP-1600 (CP1610)")  (no "(stub)" suffix)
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

fn make(
    addr: u64,
    chunk: &[u8],
    mnemonic: &str,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut ins = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
    ins.kind = kind;
    ins.target = target;
    ins
}

pub fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
    Instruction::new(addr, chunk.to_vec(), ".inst", &hex)
}

fn r(n: u16) -> String {
    format!("r{n}")
}

/// One following word (address/displacement/immediate), full 16 bits.
fn next_word(bytes: &[u8], pos: usize, le: bool) -> Option<u16> {
    bytes.get(pos..pos + 2).map(|s| read_word(s, le))
}

fn decode(bytes: &[u8], addr: u64, base: u64, le: bool) -> Option<(Instruction, usize)> {
    let op = read_word(&bytes[..2], le) & 0x3ff;
    let n2 = 2usize;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        Some((make(addr, &bytes[..n], mnemonic, operands, kind, target), n))
    };

    // Jumps: decle 0x004 plus two address decles (3 decles total).
    if op == 0x004 {
        let d2 = next_word(bytes, 2, le)? as u32;
        let d3 = next_word(bytes, 4, le)? as u32;
        let bb = (d2 >> 8) & 3;
        let ii = d2 & 3;
        if ii == 3 {
            return None;
        }
        let word_addr = (((d2 >> 2) & 0x3f) << 10) | (d3 & 0x3ff);
        let target = base + 2 * word_addr as u64;
        let ops = format!("0x{target:X}");
        return if bb == 3 {
            let name = ["j", "je", "jd"][ii as usize];
            mk(name, ops, InstrKind::Jump, Some(target), 6)
        } else {
            let name = ["jsr", "jsre", "jsrd"][ii as usize];
            mk(
                name,
                format!("{}, {ops}", r((bb + 4) as u16)),
                InstrKind::Call,
                Some(target),
                6,
            )
        };
    }

    // Branches: 1000 zxc ccc + displacement word.
    if (0x200..=0x23f).contains(&op) {
        let disp = next_word(bytes, 2, le)? as i64;
        let backward = op & 0x20 != 0;
        let target = if backward {
            (addr as i64 + 2 - 2 * disp) as u64
        } else {
            (addr as i64 + 4 + 2 * disp) as u64
        };
        if op & 0x10 != 0 {
            return mk(
                "bext",
                format!("0x{target:X}, {}", op & 0xf),
                InstrKind::CondJump,
                Some(target),
                4,
            );
        }
        let names = [
            "b", "bc", "bov", "bpl", "beq", "blt", "ble", "busc", "nopp", "bnc", "bnov", "bmi",
            "bneq", "bge", "bgt", "besc",
        ];
        let name = names[(op & 0xf) as usize];
        let (kind, tgt) = match name {
            "b" => (InstrKind::Jump, Some(target)),
            "nopp" => (InstrKind::Nop, None),
            _ => (InstrKind::CondJump, Some(target)),
        };
        return mk(name, format!("0x{target:X}"), kind, tgt, 4);
    }

    // Memory forms: 1ooo mmm rrr, extra word when mmm is 0 or 7.
    if op & 0x200 != 0 {
        let groups = ["mvo", "mvi", "add", "sub", "cmp", "and", "xor"];
        let name = groups[((op >> 6) & 7) as usize - 1];
        let mode = (op >> 3) & 7;
        let reg = op & 7;
        return match mode {
            0 => {
                let a = next_word(bytes, 2, le)?;
                if name == "mvo" {
                    mk(
                        "mvo",
                        format!("{}, 0x{a:X}", r(reg)),
                        InstrKind::Normal,
                        None,
                        4,
                    )
                } else {
                    mk(
                        name,
                        format!("0x{a:X}, {}", r(reg)),
                        InstrKind::Normal,
                        None,
                        4,
                    )
                }
            }
            7 => {
                let v = next_word(bytes, 2, le)?;
                if name == "mvo" {
                    // Register overwrites the following word: print
                    // that word's address, not its current value.
                    mk(
                        "mvoi",
                        format!("{}, 0x{:X}", r(reg), addr + 2),
                        InstrKind::Normal,
                        None,
                        4,
                    )
                } else {
                    let imm_name = format!("{name}i");
                    mk(
                        &imm_name,
                        format!("#0x{v:04X}, {}", r(reg)),
                        InstrKind::Normal,
                        None,
                        4,
                    )
                }
            }
            6 => {
                if name == "mvo" {
                    mk("pshr", r(reg), InstrKind::Normal, None, n2)
                } else if name == "mvi" {
                    mk("pulr", r(reg), InstrKind::Normal, None, n2)
                } else {
                    let at_name = format!("{name}@");
                    mk(
                        &at_name,
                        format!("@{}, {}", r(6), r(reg)),
                        InstrKind::Normal,
                        None,
                        n2,
                    )
                }
            }
            _ => {
                let at_name = format!("{name}@");
                if name == "mvo" {
                    mk(
                        &at_name,
                        format!("{}, @{}", r(reg), r(mode)),
                        InstrKind::Normal,
                        None,
                        n2,
                    )
                } else {
                    mk(
                        &at_name,
                        format!("@{}, {}", r(mode), r(reg)),
                        InstrKind::Normal,
                        None,
                        n2,
                    )
                }
            }
        };
    }

    // Register-register: 0ooo sss ddd.
    if (0x080..=0x1ff).contains(&op) {
        let names = ["movr", "addr", "subr", "cmpr", "andr", "xorr"];
        let name = names[((op >> 6) & 7) as usize - 2];
        let src = (op >> 3) & 7;
        let dst = op & 7;
        if name == "movr" && src == dst {
            return mk("tstr", r(src), InstrKind::Normal, None, n2);
        }
        if name == "movr" && dst == 7 {
            return mk("jr", r(src), InstrKind::Jump, None, n2);
        }
        if name == "xorr" && src == dst {
            return mk("clrr", r(dst), InstrKind::Normal, None, n2);
        }
        return mk(
            name,
            format!("{}, {}", r(src), r(dst)),
            InstrKind::Normal,
            None,
            n2,
        );
    }

    // Shifts: 0001 ooo mrr on R0-R3.
    if (0x040..=0x07f).contains(&op) {
        let names = ["swap", "sll", "rlc", "sllc", "slr", "sar", "rrc", "sarc"];
        let name = names[((op >> 3) & 7) as usize];
        let ops = if op & 4 != 0 {
            format!("{}, 2", r(op & 3))
        } else {
            r(op & 3)
        };
        return mk(name, ops, InstrKind::Normal, None, n2);
    }

    // Single-register and control: 0000 ooo ddd.
    let sub = (op >> 3) & 7;
    let reg = op & 7;
    match sub {
        0 => {
            let name = match reg {
                0 => "hlt",
                1 => "sdbd",
                2 => "eis",
                3 => "dis",
                5 => "tci",
                6 => "clrc",
                7 => "setc",
                _ => return None, // 4 is the jump form, handled above
            };
            mk(name, String::new(), InstrKind::Normal, None, n2)
        }
        1 => mk("incr", r(reg), InstrKind::Normal, None, n2),
        2 => mk("decr", r(reg), InstrKind::Normal, None, n2),
        3 => mk("comr", r(reg), InstrKind::Normal, None, n2),
        4 => mk("negr", r(reg), InstrKind::Normal, None, n2),
        5 => mk("adcr", r(reg), InstrKind::Normal, None, n2),
        7 => mk("rswd", r(reg), InstrKind::Normal, None, n2),
        _ => {
            // sub == 6: gswd (R0-R3) / nop / sin split on bit2
            if reg < 4 {
                mk("gswd", r(reg), InstrKind::Normal, None, n2)
            } else if reg < 6 {
                mk("nop", String::new(), InstrKind::Nop, None, n2)
            } else {
                mk("sin", String::new(), InstrKind::Normal, None, n2)
            }
        }
    }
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
        match decode(&bytes[off..], addr, base, le) {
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
