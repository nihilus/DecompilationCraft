//! IBM z/Architecture (s390x) subset decoder: big-endian, variable
//! length (2/4/6 bytes). Integer GPR instructions only; everything
//! else becomes `.inst` with the length the opcode's top two bits
//! promise (see below).
//!
//! Every opcode/minor below was measured with `s390x-linux-gnu-as`
//! and `-objdump` (GNU Binutils 2.42), not taken from memory; the
//! unit tests cite the measured bytes. Formats used (Principles of
//! Operation figures, field order as in memory):
//!
//! - RR/RX/RS: `op | R1 | R2-or-X2 | B | D12`; RX D12 and RS D are
//!   unsigned 12-bit. SI: `op | I8 | B | D12`. SS-a: `op | L1 | B1 |
//!   D1 | B2 | D2`, length is L1+1.
//! - RI: `op | R1-or-mask + minor | I16`; RIL: `op | R1 + minor |
//!   I32`. Branch displacements are the signed field shifted left
//!   by one, from the instruction address. LARL (C0/0) is the one
//!   PC-relative non-branch: it exports `rip_target`, not `target`.
//! - RRE: `B9 | minor | 0 | R1 R2`. RXY (E3): `op | R1 | X2 | B2 |
//!   D20 | minor`, where D20 is a *split* field: high 8 bits in
//!   byte 4, low 12 bits where RX keeps D12 (byte 2 low nibble +
//!   byte 3), signed. Measured: `lg %r2,4104(%r15)` (objdump's
//!   decimal) is `e3 20 f0 08 01 04`. EB is the same D20 with the
//!   second field a register (or mask/imm8 for SIY), never an index.
//! - RX-style absolute branches (BC/BAL/BCT/BAS, BXH/BXLE, BCTG,
//!   BXHG/BXLEG) target the storage address D(X,B); `target` is set
//!   only when X and B are both zero, so it is the plain displacement.
//!   BRXH/BRXLE/BRXHG/BRXLG instead carry a PC-relative D16<<1 in
//!   bytes 2-3 (measured: `brxh` at 0x1000 with bytes2-3 `00 08`
//!   targets 0x1010).
//!
//! Lengths: the top two bits of the first byte give the length -
//! 00: 2, 01: 4, 10: 4, 11: 6 - which is how the hardware fetches.
//! Unknown opcodes and unimplemented minors therefore emit `.inst`
//! spanning that promised length (a truncated tail emits `.inst`
//! for the remaining bytes), so a sweep stays on instruction
//! boundaries instead of resyncing mid-instruction at a flat
//! 2 bytes. Sweep always covers every input byte.
//!
//! Mnemonics are the canonical IBM ones (`bc`, `brc`, `brasl`),
//! registers print GNU-style (`%r14`), memory operands print IBM
//! order `disp(%index,%base)` (base alone when there is no index,
//! plain disp when both fields are zero, `%r0` for a zero base when
//! an index is present), immediates/displacements go through
//! `fmt_imm`, and shift/bit amounts print decimal as objdump does.
//! Reserved fields (e.g. the zero nibble in RS shifts) are accepted
//! leniently, as objdump rejects some encodings this decoder reads.
//!
//! Not decoded (`.inst` at the architectural length): floating
//! point (RR 20-3F, RX 60-7F, most E3 minors), EX (44) and EXRL,
//! CRJ/CRB-style RIE compares (EC except the RISBG family and
//! BRXHG/BRXLG), C0/C2 minors 2/3/6/7, access-register LAM/STAM,
//! vector and channel instructions, and the 01-prefixed miscellany
//! (SAM64 and friends).
//!
//! Corrections to four opcode hints in the originating task text,
//! all measured: SVC is 0A (0F is CLCL), BRAS is A7/minor5 (C5 is
//! the 6-byte BPRP), the PC-relative unconditional branch is
//! BRC/BRCL with mask F (C8 is LPD), and 47F0 is BC (BCR is 07);
//! likewise A7 with minor F4-half is BRC mask F, while LGHI is
//! A7/minor9. `BASSM`/`BASR`/`BALR` with a zero link field are
//! jumps, with any other link field calls; `br %r14` is classified
//! Ret, like PowerPC `blr`.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn reg(n: u32) -> String {
    format!("%r{n}")
}

fn creg(n: u32) -> String {
    format!("%c{n}")
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// Architectural instruction length from the first byte's top bits.
fn promised_len(first: u8) -> usize {
    match first >> 6 {
        0 => 2,
        1 | 2 => 4,
        _ => 6,
    }
}

/// RX memory operand: `(index, base, unsigned disp12)`.
fn rx_mem(b: &[u8]) -> (u32, u32, i64) {
    let index = (b[1] & 0xf) as u32;
    let base = (b[2] >> 4) as u32;
    let disp = i64::from(((b[2] & 0xf) as u32) << 8 | b[3] as u32);
    (index, base, disp)
}

/// RS/SI-style memory operand: `(base, unsigned disp12)`.
fn rs_mem(b: &[u8]) -> (u32, i64) {
    let base = (b[2] >> 4) as u32;
    let disp = i64::from(((b[2] & 0xf) as u32) << 8 | b[3] as u32);
    (base, disp)
}

/// Split 20-bit signed displacement shared by RXY and EB forms.
fn disp20(b: &[u8]) -> i64 {
    let v = ((b[4] as u32) << 12) | (((b[2] & 0xf) as u32) << 8) | b[3] as u32;
    sx(u64::from(v), 20)
}

fn imm16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[2], b[3]])
}

fn imm32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[2], b[3], b[4], b[5]])
}

/// `disp(%index,%base)`, with the omissions objdump makes.
fn fmt_mem_rx(disp: i64, index: u32, base: u32) -> String {
    if index == 0 && base == 0 {
        fmt_imm(disp)
    } else if index == 0 {
        format!("{}({})", fmt_imm(disp), reg(base))
    } else {
        format!("{}({},{})", fmt_imm(disp), reg(index), reg(base))
    }
}

/// `disp(%base)`, or plain `disp` with no base.
fn fmt_mem_rs(disp: i64, base: u32) -> String {
    if base == 0 {
        fmt_imm(disp)
    } else {
        format!("{}({})", fmt_imm(disp), reg(base))
    }
}

/// Absolute target of an RX memory branch, when it is knowable.
fn abs_target_rx(index: u32, base: u32, disp: i64) -> Option<u64> {
    if index == 0 && base == 0 {
        Some(disp as u64)
    } else {
        None
    }
}

fn abs_target_rs(base: u32, disp: i64) -> Option<u64> {
    if base == 0 { Some(disp as u64) } else { None }
}

/// Link-save branch kind: a zero link field discards the return
/// address (a jump), anything else saves it (a call).
fn link_kind(link: u32) -> InstrKind {
    if link == 0 {
        InstrKind::Jump
    } else {
        InstrKind::Call
    }
}

fn decode(b: &[u8], addr: u64) -> Option<Instruction> {
    let n1 = (b[1] >> 4) as u32;
    let n2 = (b[1] & 0xf) as u32;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, b.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let rr = |name: &str| {
        mk(
            name,
            format!("{}, {}", reg(n1), reg(n2)),
            InstrKind::Normal,
            None,
        )
    };
    match b[0] {
        // RR, 2 bytes.
        0x05 => mk(
            "balr",
            format!("{}, {}", reg(n1), reg(n2)),
            link_kind(n1),
            None,
        ),
        0x06 => mk(
            "bctr",
            format!("{}, {}", reg(n1), reg(n2)),
            InstrKind::CondJump,
            None,
        ),
        0x07 => {
            // BCR mask,%r2; mask 0 is NOPR, mask F is BR (a return
            // when it branches through the link register %r14).
            if n1 == 0 {
                mk("nopr", reg(n2), InstrKind::Nop, None)
            } else if n1 == 0xf {
                let kind = if n2 == 14 {
                    InstrKind::Ret
                } else {
                    InstrKind::Jump
                };
                mk("br", reg(n2), kind, None)
            } else {
                mk(
                    "bcr",
                    format!("{n1}, {}", reg(n2)),
                    InstrKind::CondJump,
                    None,
                )
            }
        }
        0x0A => mk("svc", fmt_imm(i64::from(b[1])), InstrKind::Normal, None),
        0x0B => rr("bsm"),
        0x0C => mk(
            "bassm",
            format!("{}, {}", reg(n1), reg(n2)),
            link_kind(n1),
            None,
        ),
        0x0D => mk(
            "basr",
            format!("{}, {}", reg(n1), reg(n2)),
            link_kind(n1),
            None,
        ),
        0x0E => rr("mvcl"),
        0x0F => rr("clcl"),
        0x10..=0x1F => {
            let name = match b[0] {
                0x10 => "lpr",
                0x11 => "lnr",
                0x12 => "ltr",
                0x13 => "lcr",
                0x14 => "nr",
                0x15 => "clr",
                0x16 => "or",
                0x17 => "xr",
                0x18 => "lr",
                0x19 => "cr",
                0x1A => "ar",
                0x1B => "sr",
                0x1C => "mr",
                0x1D => "dr",
                0x1E => "alr",
                _ => "slr",
            };
            rr(name)
        }
        // RX, 4 bytes.
        0x40..=0x5F => {
            let (index, base, disp) = rx_mem(b);
            let mem = fmt_mem_rx(disp, index, base);
            match b[0] {
                0x44 => None, // EX executes another instruction; not decoded.
                0x45 => mk(
                    "bal",
                    format!("{}, {mem}", reg(n1)),
                    link_kind(n1),
                    abs_target_rx(index, base, disp),
                ),
                0x46 => mk(
                    "bct",
                    format!("{}, {mem}", reg(n1)),
                    InstrKind::CondJump,
                    abs_target_rx(index, base, disp),
                ),
                0x47 => {
                    if n1 == 0 {
                        mk("nop", mem, InstrKind::Nop, None)
                    } else {
                        mk(
                            "bc",
                            format!("{n1}, {mem}"),
                            if n1 == 0xf {
                                InstrKind::Jump
                            } else {
                                InstrKind::CondJump
                            },
                            abs_target_rx(index, base, disp),
                        )
                    }
                }
                0x4D => mk(
                    "bas",
                    format!("{}, {mem}", reg(n1)),
                    link_kind(n1),
                    abs_target_rx(index, base, disp),
                ),
                _ => {
                    let name = match b[0] {
                        0x40 => "sth",
                        0x41 => "la",
                        0x42 => "stc",
                        0x43 => "ic",
                        0x48 => "lh",
                        0x49 => "ch",
                        0x4A => "ah",
                        0x4B => "sh",
                        0x4C => "mh",
                        0x4E => "cvd",
                        0x4F => "cvb",
                        0x50 => "st",
                        0x54 => "n",
                        0x55 => "cl",
                        0x56 => "o",
                        0x57 => "x",
                        0x58 => "l",
                        0x59 => "c",
                        0x5A => "a",
                        0x5B => "s",
                        0x5C => "m",
                        0x5D => "d",
                        0x5E => "al",
                        0x5F => "sl",
                        _ => return None,
                    };
                    mk(name, format!("{}, {mem}", reg(n1)), InstrKind::Normal, None)
                }
            }
        }
        // RS / SI / RI / RRE, 4 bytes.
        0x80..=0xBF => match b[0] {
            0x80 => {
                let (base, disp) = rs_mem(b);
                mk("ssm", fmt_mem_rs(disp, base), InstrKind::Normal, None)
            }
            0x82 => {
                let (base, disp) = rs_mem(b);
                mk("lpsw", fmt_mem_rs(disp, base), InstrKind::Normal, None)
            }
            0x84 | 0x85 => {
                let target = (addr as i64 + (sx(u64::from(imm16(b)), 16) << 1)) as u64;
                mk(
                    if b[0] == 0x84 { "brxh" } else { "brxle" },
                    format!("{}, {}, 0x{target:X}", reg(n1), reg(n2)),
                    InstrKind::CondJump,
                    Some(target),
                )
            }
            0x86 | 0x87 => {
                let (base, disp) = rs_mem(b);
                mk(
                    if b[0] == 0x86 { "bxh" } else { "bxle" },
                    format!("{}, {}, {}", reg(n1), reg(n2), fmt_mem_rs(disp, base)),
                    InstrKind::CondJump,
                    abs_target_rs(base, disp),
                )
            }
            // RS shifts: the D3 field is the shift amount; with a
            // base field present objdump prints it as a memory operand.
            0x88..=0x8F => {
                let name = match b[0] {
                    0x88 => "srl",
                    0x89 => "sll",
                    0x8A => "sra",
                    0x8B => "sla",
                    0x8C => "srdl",
                    0x8D => "sldl",
                    0x8E => "srda",
                    _ => "slda",
                };
                let (base, disp) = rs_mem(b);
                let amt = if base == 0 {
                    format!("{disp}")
                } else {
                    fmt_mem_rs(disp, base)
                };
                mk(name, format!("{}, {amt}", reg(n1)), InstrKind::Normal, None)
            }
            0x90 | 0x98 => {
                let (base, disp) = rs_mem(b);
                mk(
                    if b[0] == 0x90 { "stm" } else { "lm" },
                    format!("{}, {}, {}", reg(n1), reg(n2), fmt_mem_rs(disp, base)),
                    InstrKind::Normal,
                    None,
                )
            }
            // SI: imm8 in byte 1, memory in bytes 2-3.
            0x91..=0x97 => {
                let (base, disp) = rs_mem(b);
                let mem = fmt_mem_rs(disp, base);
                if b[0] == 0x93 {
                    mk("ts", mem, InstrKind::Normal, None)
                } else {
                    let name = match b[0] {
                        0x91 => "tm",
                        0x92 => "mvi",
                        0x94 => "ni",
                        0x95 => "cli",
                        0x96 => "oi",
                        _ => "xi",
                    };
                    mk(
                        name,
                        format!("{mem}, {}", fmt_imm(i64::from(b[1]))),
                        InstrKind::Normal,
                        None,
                    )
                }
            }
            0xA5 => {
                let name = [
                    "iihh", "iihl", "iilh", "iill", "nihh", "nihl", "nilh", "nill", "oihh", "oihl",
                    "oilh", "oill", "llihh", "llihl", "llilh", "llill",
                ][n2 as usize];
                mk(
                    name,
                    format!("{}, {}", reg(n1), fmt_imm(i64::from(imm16(b)))),
                    InstrKind::Normal,
                    None,
                )
            }
            0xA7 => {
                let imm_u = i64::from(imm16(b));
                let imm_s = sx(u64::from(imm16(b)), 16);
                let target = (addr as i64 + (imm_s << 1)) as u64;
                match n2 {
                    0..=3 => {
                        let name = ["tmlh", "tmll", "tmhh", "tmhl"][n2 as usize];
                        mk(
                            name,
                            format!("{}, {}", reg(n1), fmt_imm(imm_u)),
                            InstrKind::Normal,
                            None,
                        )
                    }
                    4 => mk(
                        "brc",
                        format!("{n1}, 0x{target:X}"),
                        if n1 == 0xf {
                            InstrKind::Jump
                        } else {
                            InstrKind::CondJump
                        },
                        Some(target),
                    ),
                    5 => mk(
                        "bras",
                        format!("{}, 0x{target:X}", reg(n1)),
                        link_kind(n1),
                        Some(target),
                    ),
                    6 => mk(
                        "brct",
                        format!("{}, 0x{target:X}", reg(n1)),
                        InstrKind::CondJump,
                        Some(target),
                    ),
                    7 => mk(
                        "brctg",
                        format!("{}, 0x{target:X}", reg(n1)),
                        InstrKind::CondJump,
                        Some(target),
                    ),
                    _ => {
                        let name = ["lhi", "lghi", "ahi", "aghi", "mhi", "mghi", "chi", "cghi"]
                            [(n2 - 8) as usize];
                        mk(
                            name,
                            format!("{}, {}", reg(n1), fmt_imm(imm_s)),
                            InstrKind::Normal,
                            None,
                        )
                    }
                }
            }
            0xA8 | 0xA9 => {
                let (base, disp) = rs_mem(b);
                mk(
                    if b[0] == 0xA8 { "mvcle" } else { "clcle" },
                    format!("{}, {}, {}", reg(n1), reg(n2), fmt_mem_rs(disp, base)),
                    InstrKind::Normal,
                    None,
                )
            }
            0xAC | 0xAD => {
                let (base, disp) = rs_mem(b);
                mk(
                    if b[0] == 0xAC { "stnsm" } else { "stosm" },
                    format!("{}, {}", fmt_mem_rs(disp, base), fmt_imm(i64::from(b[1]))),
                    InstrKind::Normal,
                    None,
                )
            }
            0xB1 => {
                let (base, disp) = rs_mem(b);
                mk(
                    "lra",
                    format!("{}, {}", reg(n1), fmt_mem_rs(disp, base)),
                    InstrKind::Normal,
                    None,
                )
            }
            0xB2 if b[1] == 0xB2 => {
                let (base, disp) = rs_mem(b);
                mk("lpswe", fmt_mem_rs(disp, base), InstrKind::Normal, None)
            }
            0xB6 | 0xB7 => {
                let (base, disp) = rs_mem(b);
                mk(
                    if b[0] == 0xB6 { "stctl" } else { "lctl" },
                    format!("{}, {}, {}", creg(n1), creg(n2), fmt_mem_rs(disp, base)),
                    InstrKind::Normal,
                    None,
                )
            }
            // RRE: minor opcode in byte 1, registers in byte 3.
            0xB9 => {
                let (r1, r2) = ((b[3] >> 4) as u32, (b[3] & 0xf) as u32);
                let name = match b[1] {
                    0x00 => "lpgr",
                    0x01 => "lngr",
                    0x02 => "ltgr",
                    0x03 => "lcgr",
                    0x04 => "lgr",
                    0x08 => "agr",
                    0x09 => "sgr",
                    0x0A => "algr",
                    0x0B => "slgr",
                    0x0C => "msgr",
                    0x0D => "dsgr",
                    0x10 => "lpgfr",
                    0x11 => "lngfr",
                    0x12 => "ltgfr",
                    0x13 => "lcgfr",
                    0x14 => "lgfr",
                    0x16 => "llgfr",
                    0x17 => "llgtr",
                    0x18 => "agfr",
                    0x19 => "sgfr",
                    0x1A => "algfr",
                    0x1B => "slgfr",
                    0x1C => "msgfr",
                    0x1D => "dsgfr",
                    0x20 => "cgr",
                    0x21 => "clgr",
                    0x26 => "lbr",
                    0x27 => "lhr",
                    0x30 => "cgfr",
                    0x31 => "clgfr",
                    0x46 => "bctgr",
                    0x80 => "ngr",
                    0x81 => "ogr",
                    0x82 => "xgr",
                    0x83 => "flogr",
                    0x84 => "llgcr",
                    0x85 => "llghr",
                    0x86 => "mlgr",
                    0x87 => "dlgr",
                    0x88 => "alcgr",
                    0x89 => "slbgr",
                    0x94 => "llcr",
                    0x95 => "llhr",
                    0x96 => "mlr",
                    0x97 => "dlr",
                    0x98 => "alcr",
                    0x99 => "slbr",
                    _ => return None,
                };
                let kind = if b[1] == 0x46 {
                    InstrKind::CondJump
                } else {
                    InstrKind::Normal
                };
                mk(name, format!("{}, {}", reg(r1), reg(r2)), kind, None)
            }
            0xBA | 0xBB => {
                let (base, disp) = rs_mem(b);
                mk(
                    if b[0] == 0xBA { "cs" } else { "cds" },
                    format!("{}, {}, {}", reg(n1), reg(n2), fmt_mem_rs(disp, base)),
                    InstrKind::Normal,
                    None,
                )
            }
            0xBD | 0xBE | 0xBF => {
                let (base, disp) = rs_mem(b);
                let name = match b[0] {
                    0xBD => "clm",
                    0xBE => "stcm",
                    _ => "icm",
                };
                mk(
                    name,
                    format!("{}, {n2}, {}", reg(n1), fmt_mem_rs(disp, base)),
                    InstrKind::Normal,
                    None,
                )
            }
            _ => None,
        },
        // RIL, 6 bytes: C0 group.
        0xC0 => {
            let imm_u = imm32(b);
            let imm_s = sx(u64::from(imm_u), 32);
            let target = (addr as i64 + (imm_s << 1)) as u64;
            match n2 {
                0 => {
                    let mut i = mk(
                        "larl",
                        format!("{}, 0x{target:X}", reg(n1)),
                        InstrKind::Normal,
                        None,
                    )?;
                    i.rip_target = Some(target);
                    Some(i)
                }
                1 => mk(
                    "lgfi",
                    format!("{}, {}", reg(n1), fmt_imm(imm_s)),
                    InstrKind::Normal,
                    None,
                ),
                4 => mk(
                    "brcl",
                    format!("{n1}, 0x{target:X}"),
                    if n1 == 0xf {
                        InstrKind::Jump
                    } else {
                        InstrKind::CondJump
                    },
                    Some(target),
                ),
                5 => mk(
                    "brasl",
                    format!("{}, 0x{target:X}", reg(n1)),
                    link_kind(n1),
                    Some(target),
                ),
                2 | 3 => None,
                _ => {
                    let name = [
                        "xihf", "xilf", "iihf", "iilf", "nihf", "nilf", "oihf", "oilf", "llihf",
                        "llilf",
                    ][(n2 - 6) as usize];
                    mk(
                        name,
                        format!("{}, {}", reg(n1), fmt_imm(i64::from(imm_u))),
                        InstrKind::Normal,
                        None,
                    )
                }
            }
        }
        // RIL, 6 bytes: C2 group, signed 32-bit immediate arithmetic.
        0xC2 => {
            let name = match n2 {
                0 => "msgfi",
                1 => "msfi",
                4 => "slgfi",
                5 => "slfi",
                8 => "agfi",
                9 => "afi",
                10 => "algfi",
                11 => "alfi",
                12 => "cgfi",
                13 => "cfi",
                14 => "clgfi",
                15 => "clfi",
                _ => return None,
            };
            mk(
                name,
                format!("{}, {}", reg(n1), fmt_imm(sx(u64::from(imm32(b)), 32))),
                InstrKind::Normal,
                None,
            )
        }
        // SS-a, 6 bytes.
        0xD0..=0xD7 | 0xDC | 0xDD => {
            let name = match b[0] {
                0xD0 => "trtr",
                0xD1 => "mvn",
                0xD2 => "mvc",
                0xD3 => "mvz",
                0xD4 => "nc",
                0xD5 => "clc",
                0xD6 => "oc",
                0xD7 => "xc",
                0xDC => "tr",
                _ => "trt",
            };
            let len = u32::from(b[1]) + 1;
            let b1 = (b[2] >> 4) as u32;
            let d1 = i64::from(((b[2] & 0xf) as u32) << 8 | b[3] as u32);
            let b2 = (b[4] >> 4) as u32;
            let d2 = i64::from(((b[4] & 0xf) as u32) << 8 | b[5] as u32);
            // Objdump always parenthesises the first address, %r0 included.
            let first = format!("{}({len},{})", fmt_imm(d1), reg(b1));
            mk(
                name,
                format!("{first}, {}", fmt_mem_rs(d2, b2)),
                InstrKind::Normal,
                None,
            )
        }
        // RXY-a, 6 bytes: minor opcode in byte 5.
        0xE3 => {
            let disp = disp20(b);
            let mem = fmt_mem_rx(disp, n2, (b[2] >> 4) as u32);
            if b[5] == 0x46 {
                return mk(
                    "bctg",
                    format!("{}, {mem}", reg(n1)),
                    InstrKind::CondJump,
                    abs_target_rx(n2, (b[2] >> 4) as u32, disp),
                );
            }
            let name = match b[5] {
                0x02 => "ltg",
                0x04 => "lg",
                0x08 => "ag",
                0x09 => "sg",
                0x0A => "alg",
                0x0B => "slg",
                0x0C => "msg",
                0x0D => "dsg",
                0x12 => "lt",
                0x14 => "lgf",
                0x15 => "lgh",
                0x16 => "llgf",
                0x18 => "agf",
                0x19 => "sgf",
                0x1A => "algf",
                0x1B => "slgf",
                0x1C => "msgf",
                0x1D => "dsgf",
                0x20 => "cg",
                0x21 => "clg",
                0x24 => "stg",
                0x30 => "cgf",
                0x31 => "clgf",
                0x32 => "ltgf",
                0x34 => "cgh",
                0x38 => "agh",
                0x39 => "sgh",
                0x3C => "mgh",
                0x50 => "sty",
                0x54 => "ny",
                0x55 => "cly",
                0x56 => "oy",
                0x57 => "xy",
                0x58 => "ly",
                0x59 => "cy",
                0x5A => "ay",
                0x5B => "sy",
                0x5E => "aly",
                0x5F => "sly",
                0x70 => "sthy",
                0x71 => "lay",
                0x72 => "stcy",
                0x73 => "icy",
                0x76 => "lb",
                0x77 => "lgb",
                0x78 => "lhy",
                0x79 => "chy",
                0x7A => "ahy",
                0x7B => "shy",
                0x7C => "mhy",
                0x80 => "ng",
                0x81 => "og",
                0x82 => "xg",
                0x84 => "mg",
                0x86 => "mlg",
                0x87 => "dlg",
                0x88 => "alcg",
                0x89 => "slbg",
                0x90 => "llgc",
                0x91 => "llgh",
                0x94 => "llc",
                0x95 => "llh",
                0x96 => "ml",
                0x97 => "dl",
                0x98 => "alc",
                0x99 => "slb",
                _ => return None,
            };
            mk(name, format!("{}, {mem}", reg(n1)), InstrKind::Normal, None)
        }
        // EB, 6 bytes: RRF shifts, RXY-b memory forms, SIY.
        0xEB => {
            let disp = disp20(b);
            let base = (b[2] >> 4) as u32;
            let mem = fmt_mem_rs(disp, base);
            match b[5] {
                0x0A => mk(
                    "srag",
                    format!("{}, {}, {disp}", reg(n1), reg(n2)),
                    InstrKind::Normal,
                    None,
                ),
                0x0B => mk(
                    "slag",
                    format!("{}, {}, {disp}", reg(n1), reg(n2)),
                    InstrKind::Normal,
                    None,
                ),
                0x0C => mk(
                    "srlg",
                    format!("{}, {}, {disp}", reg(n1), reg(n2)),
                    InstrKind::Normal,
                    None,
                ),
                0x0D => mk(
                    "sllg",
                    format!("{}, {}, {disp}", reg(n1), reg(n2)),
                    InstrKind::Normal,
                    None,
                ),
                0x1C => mk(
                    "rllg",
                    format!("{}, {}, {disp}", reg(n1), reg(n2)),
                    InstrKind::Normal,
                    None,
                ),
                0x1D => mk(
                    "rll",
                    format!("{}, {}, {disp}", reg(n1), reg(n2)),
                    InstrKind::Normal,
                    None,
                ),
                0x04 | 0x14 | 0x24 | 0x26 | 0x30 | 0x31 | 0x3E | 0x90 | 0x96 => {
                    let name = match b[5] {
                        0x04 => "lmg",
                        0x14 => "csy",
                        0x24 => "stmg",
                        0x26 => "stmh",
                        0x30 => "csg",
                        0x31 => "cdsy",
                        0x3E => "cdsg",
                        0x90 => "stmy",
                        _ => "lmh",
                    };
                    mk(
                        name,
                        format!("{}, {}, {mem}", reg(n1), reg(n2)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x20 | 0x21 | 0x23 | 0x2B | 0x2C | 0x2D | 0x80 | 0x81 => {
                    let name = match b[5] {
                        0x20 => "clmh",
                        0x21 => "clmy",
                        0x23 => "clt",
                        0x2B => "clgt",
                        0x2C => "stcmh",
                        0x2D => "stcmy",
                        0x80 => "icmh",
                        _ => "icmy",
                    };
                    mk(
                        name,
                        format!("{}, {n2}, {mem}", reg(n1)),
                        InstrKind::Normal,
                        None,
                    )
                }
                0x44 | 0x45 => mk(
                    if b[5] == 0x44 { "bxhg" } else { "bxleg" },
                    format!("{}, {}, {mem}", reg(n1), reg(n2)),
                    InstrKind::CondJump,
                    abs_target_rs(base, disp),
                ),
                // SIY: imm8 in byte 1, D20 memory operand.
                0x51 | 0x52 | 0x54 | 0x55 | 0x56 | 0x57 | 0x6A | 0x6E | 0x7A | 0x7E => {
                    let name = match b[5] {
                        0x51 => "tmy",
                        0x52 => "mviy",
                        0x54 => "niy",
                        0x55 => "cliy",
                        0x56 => "oiy",
                        0x57 => "xiy",
                        0x6A => "asi",
                        0x6E => "alsi",
                        0x7A => "agsi",
                        _ => "algsi",
                    };
                    mk(
                        name,
                        format!("{mem}, {}", fmt_imm(i64::from(b[1]))),
                        InstrKind::Normal,
                        None,
                    )
                }
                _ => None,
            }
        }
        // EC, 6 bytes: RISBG family (RIE) and BRXHG/BRXLG.
        0xEC => match b[5] {
            0x51 | 0x54 | 0x55 | 0x56 | 0x57 | 0x59 | 0x5D => {
                let name = match b[5] {
                    0x51 => "risblg",
                    0x54 => "rnsbg",
                    0x55 => "risbg",
                    0x56 => "rosbg",
                    0x57 => "rxsbg",
                    0x59 => "risbgn",
                    _ => "risbhg",
                };
                let mut ops = format!("{}, {}, {}, {}", reg(n1), reg(n2), b[2], b[3]);
                if b[4] != 0 {
                    ops += &format!(", {}", b[4]);
                }
                mk(name, ops, InstrKind::Normal, None)
            }
            0x44 | 0x45 => {
                let target = (addr as i64 + (sx(u64::from(imm16(b)), 16) << 1)) as u64;
                mk(
                    if b[5] == 0x44 { "brxhg" } else { "brxlg" },
                    format!("{}, {}, 0x{target:X}", reg(n1), reg(n2)),
                    InstrKind::CondJump,
                    Some(target),
                )
            }
            _ => None,
        },
        _ => None,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        let len = promised_len(bytes[off]);
        if off + len > bytes.len() {
            // Truncated tail: one `.inst` for what is left.
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &hex(&bytes[off..]),
            ));
            break;
        }
        let chunk = &bytes[off..off + len];
        match decode(chunk, addr) {
            Some(ins) => out.push(ins),
            None => out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex(chunk))),
        }
        off += len;
    }
    out
}
