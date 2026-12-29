//! PA-RISC (HPPA) subset decoder: 32-bit fixed-length instructions.
//!
//! Sources, checked before writing: *PA-RISC 2.0 Architecture*
//! (HP, Appendix C opcode tables C-1..C-25 and the Chapter 7 instruction
//! descriptions) and binutils `include/opcode/hppa.h` together with
//! `opcodes/hppa-dis.c` / `bfd/libhppa.h` for the exact immediate-field
//! extraction (`extract_12/17/21`, `low_sign_extend`, the `#` and `d`
//! long-displacement forms). Encodings below follow those tables, not
//! the rough major-opcode ranges in the task sketch: the real major
//! assignments (bits 31-26) are 0x00 system, 0x01 mem-mgmt, 0x02
//! arith/log, 0x03 indexed/short ld/st, 0x08 `ldil`, 0x0A `addil`,
//! 0x0C/0x0E FP compute, 0x0D `ldo`, 0x10-0x1F long ld/st, 0x20-0x2D
//! compare/add branches and `addi`/`subi`, 0x30-0x36 branch-on-bit /
//! shift-extract-deposit, 0x38 `be`, 0x39 `ble`, 0x3A `b`/`bl`/`blr`/
//! `bv`/`bve`, 0x3B `cmpib`, 0x3C/0x3D deposit. There is no
//! near-0x00 `nop`: `nop` is exactly `or %r0,%r0,%r0` =
//! 0x08000240 (major 0x02, ext6 0x09, all register fields 0), whereas
//! the guessed 0x08000000 is `andcm %r0,%r0,%r0` (ext6 0x00).
//!
//! PA-RISC is big-endian; `le = true` only re-reads each word
//! little-endian (for register dumps), matching the other decoders.
//!
//! Branch targets: PC-relative branches (`b`, `bl`, `gate`, `comb`,
//! `comib`, `cmpb`, `cmpib`, `addb`, `addib`, `movb`, `movib`, `bb`)
//! target `pc + 8 + (disp << 2)` - the `+8` is architectural (the
//! delay-slot instruction at `pc+4` executes first; spec operations
//! read `IAOQ_Front + disp + 8`). `be`/`ble` are *not* PC-relative:
//! their target is `GR[b] + (disp << 2)` in space `sr`, so `target`
//! is `None` unless `b` is `r0`, where it is the sign-extended
//! displacement itself. `bv`/`blr`/`bve` targets depend on register
//! contents, so `target` is `None` there too.
//!
//! Ignored on purpose (documented subset): all condition completers
//! and the nullify (`n`) bit, carry/trap completers that are folded
//! into the base mnemonic in major 0x02 / `addi` / `subi`, and the
//! space (`s`), cache-control (`cc`) and base-modify (`m`/`a`/`u`)
//! completers of loads/stores (except the `ldwm`/`stwm` major
//! opcodes and the indexed-vs-short bit). FP format completers are
//! likewise dropped. Anything outside the subset - SPOP (0x04),
//! fused FP (0x06/0x26/0x2E), FP compute (0x0C/0x0E), multimedia
//! (0x3E), coprocessor loads/stores with uid != 0, `probe`, wide-mode
//! long displacements (space bits non-zero in the `#`/`d` forms),
//! halfword arithmetic, `shladd`, and the undefined majors
//! (0x07/0x15/0x1D/0x37/0x3F) - becomes a `.inst` word.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

fn fr(n: u32) -> String {
    format!("fr{}", n & 31)
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    (((v << shift) as i32) >> shift) as i64
}

/// PA "low sign" immediates (imm5/imm11): the sign bit sits in the
/// *low* bit of the field, the magnitude bits above it
/// (`low_sign_extend` in libhppa.h: rotate right by one, then
/// sign-extend).
fn low_sign(field: u32, bits: u32) -> i64 {
    let rot = (field >> 1) | ((field & 1) << (bits - 1));
    sext(rot, bits)
}

/// Byte displacement of the 12-bit branch format, already `<< 2`.
/// Field layout: bits 12-3 hold disp[9:0], bit 2 disp[10], bit 0 the
/// sign at disp[11]; bit 1 is the nullify bit.
pub fn disp12(w: u32) -> i64 {
    let a = ((w >> 3) & 0x3ff) | (((w >> 2) & 1) << 10) | ((w & 1) << 11);
    sext(a, 12) << 2
}

/// Byte displacement of the 17-bit branch format (disp12 fields plus
/// bits 20-16 as disp[15:11] and bit 0 as the sign at disp[16]).
pub fn disp17(w: u32) -> i64 {
    let a =
        ((w >> 3) & 0x3ff) | (((w >> 2) & 1) << 10) | (((w >> 16) & 0x1f) << 11) | ((w & 1) << 16);
    sext(a, 17) << 2
}

/// Byte displacement of the 22-bit `b,l` long format (disp17 fields
/// plus bits 25-21 as disp[20:16], bit 0 as sign at disp[21]).
pub fn disp22(w: u32) -> i64 {
    let a = ((w >> 3) & 0x3ff)
        | (((w >> 2) & 1) << 10)
        | (((w >> 16) & 0x1f) << 11)
        | (((w >> 21) & 0x1f) << 16)
        | ((w & 1) << 21);
    sext(a, 22) << 2
}

/// HP-numbered field extraction (HP bit 0 is the MSB), translated
/// from `GET_FIELD` in hppa-dis.c; used only by `imm21`.
fn hp(w: u32, from: u32, to: u32) -> u32 {
    (w >> (31 - to)) & ((1u32 << (to - from + 1)) - 1)
}

/// The permuted 21-bit immediate of `ldil`/`addil`, returned already
/// shifted left 11 (`extract_21` in hppa-dis.c).
pub fn imm21(w: u32) -> i64 {
    let word = (w & 0x1fff_ff) << 11;
    let mut val = hp(word, 20, 20) << 11;
    val |= hp(word, 9, 19);
    val <<= 2;
    val |= hp(word, 5, 6);
    val <<= 5;
    val |= hp(word, 0, 4);
    val <<= 2;
    val |= hp(word, 7, 8);
    sext(val, 21) << 11
}

/// `d`-form long displacement (fldw/fstw/ldw/stw modify formats):
/// bits 13-3 are disp[12:2], bit 0 is the sign at disp[13].
fn disp_d(w: u32) -> i64 {
    let a = ((w >> 3) & 0x7ff) | ((w & 1) << 11);
    sext(a, 12) << 2
}

/// `#`-form long displacement (ldd/std/fldd/fstd): bits 13-4 are
/// disp[12:3] before the shift, bit 0 is disp[13] (the sign).
fn disp_hash(w: u32) -> i64 {
    let a = ((w >> 4) & 0x3ff) | ((w & 1) << 10);
    sext(a, 11) << 3
}

/// The 3-bit space-register field of `be`/`ble`/`mfsp`/`mtsp`
/// (`extract_3`: HP bit 18 (conv bit 13) is the top bit).
fn space3(w: u32) -> u32 {
    (((w >> 13) & 1) << 2) | ((w >> 14) & 3)
}

pub fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let major = word >> 26;
    let a = (word >> 21) & 31; // bits 25-21: first register field
    let b = (word >> 16) & 31; // bits 20-16: second register field
    let c = word & 31; // bits 4-0: last field (t / r / im5)
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_be_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // PC-relative branch target: architectural `pc + 8 + disp`.
    let pc_target = |disp: i64| addr.wrapping_add(8).wrapping_add(disp as u64);
    let tgt = |disp: i64| format!("0x{:X}", pc_target(disp));

    match major {
        // System control (format 33): opcode extension in bits 12-5.
        0x00 => {
            if word == 0x0000_0400 {
                return mk("sync", String::new(), InstrKind::Normal, None);
            }
            if word == 0x0010_0400 {
                return mk("syncdma", String::new(), InstrKind::Normal, None);
            }
            match (word >> 5) & 0xff {
                // BREAK: im13 in bits 25-13, im5 in bits 4-0.
                0x00 => mk(
                    "break",
                    format!(
                        "{}, {}",
                        fmt_imm(((word >> 13) & 0x1fff) as i64),
                        fmt_imm(c as i64)
                    ),
                    InstrKind::Normal,
                    None,
                ),
                0x60 | 0x65 => {
                    let ops = if c == 0 {
                        String::new()
                    } else {
                        format!("cr{c}")
                    };
                    mk("rfi", ops, InstrKind::Ret, None)
                }
                // SSM/RSM: 10-bit mask in bits 25-16, saved mask to GR t.
                0x6b => mk(
                    "ssm",
                    format!("{}, {}", fmt_imm(((word >> 16) & 0x3ff) as i64), r(c)),
                    InstrKind::Normal,
                    None,
                ),
                0x73 => mk(
                    "rsm",
                    format!("{}, {}", fmt_imm(((word >> 16) & 0x3ff) as i64), r(c)),
                    InstrKind::Normal,
                    None,
                ),
                0x25 => mk(
                    "mfsp",
                    format!("%sr{}, {}", space3(word), r(c)),
                    InstrKind::Normal,
                    None,
                ),
                0xc1 => mk(
                    "mtsp",
                    format!("{}, %sr{}", r(b), space3(word)),
                    InstrKind::Normal,
                    None,
                ),
                0xa5 => mk("mfia", r(c), InstrKind::Normal, None),
                0x45 => mk("mfctl", format!("cr{a}, {}", r(c)), InstrKind::Normal, None),
                0xc2 => mk("mtctl", format!("{}, cr{a}", r(b)), InstrKind::Normal, None),
                0xc3 => mk("mtsm", r(b), InstrKind::Normal, None),
                0xc6 => mk("mtsarcm", r(b), InstrKind::Normal, None),
                0x85 => {
                    let s2 = (word >> 14) & 3;
                    let mem = if s2 == 0 {
                        format!("({})", r(a))
                    } else {
                        format!("(%sr{s2}, {})", r(a))
                    };
                    mk("ldsid", format!("{mem}, {}", r(c)), InstrKind::Normal, None)
                }
                _ => None,
            }
        }
        // Memory management: bit 12 set = data forms (extension in
        // bits 13-6), clear = instruction forms (extension in 12-6).
        // The `,l`/scope completer bit (0x10) is folded away.
        0x01 => {
            if (word >> 12) & 1 == 1 {
                let ext8 = (word >> 6) & 0xff;
                let name = match ext8 & !0x10 {
                    0x48 => "pdtlb",
                    0x49 => "pdtlbe",
                    0x4a => "fdc",
                    0x4b => "fdce",
                    0x4c => "lci",
                    0x4d => "lpa",
                    0x4e => "pdc",
                    0x4f => "fic",
                    _ => return None,
                };
                let mem = if ext8 & 0x80 != 0 {
                    format!("{}({})", fmt_imm(b as i64), r(a))
                } else {
                    format!("{}({})", r(b), r(a))
                };
                let ops = if name == "lpa" || name == "lci" {
                    format!("{mem}, {}", r(c))
                } else {
                    mem
                };
                mk(name, ops, InstrKind::Normal, None)
            } else {
                let name = match (word >> 6) & 0x7f {
                    0x08 | 0x18 => "pitlb",
                    0x09 | 0x19 => "pitlbe",
                    0x0a => "fic",
                    0x0b => "fice",
                    _ => return None,
                };
                mk(
                    name,
                    format!("{}(%sr{}, {})", r(b), space3(word), r(a)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        // Arithmetic/logical (format 8): assembly order is r1
        // (bits 20-16), r2 (bits 25-21), t (bits 4-0); the opcode
        // extension is bits 11-6. Condition/carry completers in
        // bits 15-12 and bit 5 (and the e1/e2 bits inside ext6) are
        // folded into the base mnemonic.
        0x02 => {
            if word == 0x0800_0240 {
                return mk("nop", String::new(), InstrKind::Nop, None);
            }
            let name = match (word >> 6) & 63 {
                0x00 => "andcm",
                0x08 => "and",
                0x09 => "or",
                0x0a => "xor",
                0x0e => "uxor",
                0x18 | 0x1c | 0x28 | 0x38 | 0x3c => "add",
                0x10 | 0x13 | 0x14 | 0x30 | 0x33 | 0x34 => "sub",
                0x22 => "cmpclr",
                0x26 | 0x27 => "uaddcm",
                _ => return None,
            };
            mk(
                name,
                format!("{}, {}, {}", r(b), r(a), r(c)),
                InstrKind::Normal,
                None,
            )
        }
        // Indexed/short load/store: bit 12 selects short (im5 in the
        // bits 20-16 field for loads, in bits 4-0 for stores, both
        // low-sign encoded) over indexed (register in bits 20-16).
        0x03 => {
            let ext4 = (word >> 6) & 15;
            if (word >> 12) & 1 == 0 {
                let name = match ext4 {
                    0 => "ldb",
                    1 => "ldh",
                    2 => "ldw",
                    3 => "ldd",
                    _ => return None,
                };
                mk(
                    name,
                    format!("{}({}), {}", r(b), r(a), r(c)),
                    InstrKind::Normal,
                    None,
                )
            } else if ext4 <= 3 {
                let name = ["ldb", "ldh", "ldw", "ldd"][ext4 as usize];
                mk(
                    name,
                    format!("{}({}), {}", fmt_imm(low_sign(b, 5)), r(a), r(c)),
                    InstrKind::Normal,
                    None,
                )
            } else if (8..=11).contains(&ext4) {
                let name = ["stb", "sth", "stw", "std"][(ext4 - 8) as usize];
                mk(
                    name,
                    format!("{}, {}({})", r(b), fmt_imm(low_sign(c, 5)), r(a)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                None
            }
        }
        0x05 => mk(
            "diag",
            fmt_imm((word & 0x03ff_ffff) as i64),
            InstrKind::Normal,
            None,
        ),
        0x08 => mk(
            "ldil",
            format!("{}, {}", fmt_imm(imm21(word)), r(a)),
            InstrKind::Normal,
            None,
        ),
        // Coprocessor word/doubleword ld/st (formats 39-42). Only
        // uid 0 (the FP unit: fldw/fstw/fldd/fstd) is decoded;
        // bit 9 selects store, bit 12 short over indexed.
        0x09 | 0x0b => {
            if (word >> 6) & 7 != 0 {
                return None;
            }
            let store = (word >> 9) & 1 == 1;
            let name = match (major, store) {
                (0x09, false) => "fldw",
                (0x09, true) => "fstw",
                (0x0b, false) => "fldd",
                _ => "fstd",
            };
            let mem = if (word >> 12) & 1 == 1 {
                format!("{}({})", fmt_imm(low_sign(b, 5)), r(a))
            } else {
                format!("{}({})", r(b), r(a))
            };
            let ops = if store {
                format!("{}, {mem}", fr(c))
            } else {
                format!("{mem}, {}", fr(c))
            };
            mk(name, ops, InstrKind::Normal, None)
        }
        // ADDIL: destination is implicitly r1 (spec format 7).
        0x0a => mk(
            "addil",
            format!("{}, {}", fmt_imm(imm21(word)), r(a)),
            InstrKind::Normal,
            None,
        ),
        // LDO (and its LDI pseudo-form when the base is r0): the low
        // 16 bits are the assembled displacement directly.
        0x0d => {
            let disp = sext(word & 0xffff, 16);
            if a == 0 {
                mk(
                    "ldi",
                    format!("{}, {}", fmt_imm(disp), r(b)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "ldo",
                    format!("{}({}), {}", fmt_imm(disp), r(a), r(b)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        // Long-displacement loads/stores, format 1: low 16 bits are
        // the displacement (space bits are its top two bits).
        0x10..=0x13 => {
            let name = match major {
                0x10 => "ldb",
                0x11 => "ldh",
                0x12 => "ldw",
                _ => "ldwm",
            };
            mk(
                name,
                format!("{}({}), {}", fmt_imm(sext(word & 0xffff, 16)), r(a), r(b)),
                InstrKind::Normal,
                None,
            )
        }
        0x18..=0x1b => {
            let name = match major {
                0x18 => "stb",
                0x19 => "sth",
                0x1a => "stw",
                _ => "stwm",
            };
            mk(
                name,
                format!("{}, {}({})", r(b), fmt_imm(sext(word & 0xffff, 16)), r(a)),
                InstrKind::Normal,
                None,
            )
        }
        // Doubleword long forms (`#` displacement, step 8). Bit 1
        // selects the FP register file; bits 15-14 must be zero in
        // this narrow form (non-zero is the wide-mode encoding).
        0x14 => {
            if (word >> 14) & 3 != 0 {
                return None;
            }
            if (word >> 1) & 1 == 1 {
                mk(
                    "fldd",
                    format!("{}({}), {}", fmt_imm(disp_hash(word)), r(a), fr(b)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "ldd",
                    format!("{}({}), {}", fmt_imm(disp_hash(word)), r(a), r(b)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        0x1c => {
            if (word >> 14) & 3 != 0 {
                return None;
            }
            if (word >> 1) & 1 == 1 {
                mk(
                    "fstd",
                    format!("{}, {}({})", fr(b), fmt_imm(disp_hash(word)), r(a)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                mk(
                    "std",
                    format!("{}, {}({})", r(b), fmt_imm(disp_hash(word)), r(a)),
                    InstrKind::Normal,
                    None,
                )
            }
        }
        // Word long forms (`d` displacement, step 4). 0x16/0x1E are
        // the `,ma` FP forms; on 0x17/0x1F bit 2 (with bit 1 clear)
        // selects the integer modify form over fldw/fstw.
        0x16 => {
            if (word >> 14) & 3 != 0 {
                return None;
            }
            mk(
                "fldw",
                format!("{}({}), {}", fmt_imm(disp_d(word)), r(a), fr(b)),
                InstrKind::Normal,
                None,
            )
        }
        0x17 => {
            if (word >> 14) & 3 != 0 {
                return None;
            }
            if (word >> 2) & 1 == 0 {
                mk(
                    "fldw",
                    format!("{}({}), {}", fmt_imm(disp_d(word)), r(a), fr(b)),
                    InstrKind::Normal,
                    None,
                )
            } else if (word >> 1) & 1 == 0 {
                mk(
                    "ldw",
                    format!("{}({}), {}", fmt_imm(disp_d(word)), r(a), r(b)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                None
            }
        }
        0x1e => {
            if (word >> 14) & 3 != 0 {
                return None;
            }
            mk(
                "fstw",
                format!("{}, {}({})", fr(b), fmt_imm(disp_d(word)), r(a)),
                InstrKind::Normal,
                None,
            )
        }
        0x1f => {
            if (word >> 14) & 3 != 0 {
                return None;
            }
            if (word >> 2) & 1 == 0 {
                mk(
                    "fstw",
                    format!("{}, {}({})", fr(b), fmt_imm(disp_d(word)), r(a)),
                    InstrKind::Normal,
                    None,
                )
            } else if (word >> 1) & 1 == 0 {
                mk(
                    "stw",
                    format!("{}, {}({})", r(b), fmt_imm(disp_d(word)), r(a)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                None
            }
        }
        // Compare-and-branch (format 17). The negated-condition
        // majors keep their PA-1.1 `f` names; 0x27/0x2F are the
        // 64-bit `cmpb` pair. Condition completers are ignored.
        0x20 | 0x22 | 0x27 | 0x2f => {
            let name = match major {
                0x20 => "comb",
                0x22 => "combf",
                _ => "cmpb",
            };
            let d = disp12(word);
            mk(
                name,
                format!("{}, {}, {}", r(b), r(a), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        0x21 | 0x23 | 0x3b => {
            let name = match major {
                0x21 => "comib",
                0x23 => "comibf",
                _ => "cmpib",
            };
            let d = disp12(word);
            mk(
                name,
                format!("{}, {}, {}", fmt_imm(low_sign(b, 5)), r(a), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        0x24 => mk(
            "cmpiclr",
            format!(
                "{}, {}, {}",
                fmt_imm(low_sign(word & 0x7ff, 11)),
                r(a),
                r(b)
            ),
            InstrKind::Normal,
            None,
        ),
        0x25 => mk(
            "subi",
            format!(
                "{}, {}, {}",
                fmt_imm(low_sign(word & 0x7ff, 11)),
                r(a),
                r(b)
            ),
            InstrKind::Normal,
            None,
        ),
        0x2c | 0x2d => mk(
            "addi",
            format!(
                "{}, {}, {}",
                fmt_imm(low_sign(word & 0x7ff, 11)),
                r(a),
                r(b)
            ),
            InstrKind::Normal,
            None,
        ),
        0x28 | 0x2a => {
            let d = disp12(word);
            mk(
                "addb",
                format!("{}, {}, {}", r(b), r(a), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        0x29 | 0x2b => {
            let d = disp12(word);
            mk(
                "addib",
                format!("{}, {}, {}", fmt_imm(low_sign(b, 5)), r(a), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        0x32 => {
            let d = disp12(word);
            mk(
                "movb",
                format!("{}, {}, {}", r(b), r(a), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        0x33 => {
            let d = disp12(word);
            mk(
                "movib",
                format!("{}, {}, {}", fmt_imm(low_sign(b, 5)), r(a), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        // Branch on bit: 0x30 takes the bit from SAR (pos field
        // must be zero), 0x31 has a fixed 5-bit pos in bits 25-21
        // (the upper pos bit in the condition field is ignored).
        0x30 => {
            if a != 0 {
                return None;
            }
            let d = disp12(word);
            mk(
                "bb",
                format!("{}, sar, {}", r(b), tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        0x31 => {
            let d = disp12(word);
            mk(
                "bb",
                format!("{}, {}, {}", r(b), a, tgt(d)),
                InstrKind::CondJump,
                Some(pc_target(d)),
            )
        }
        // Shift pair / extract (majors 0x34, fixed doubleword 0x36).
        // Extension bits 12-10: 110/111 = fixed extru/extrs,
        // 10x = variable extract (x = sign-extend bit, bit 9 =
        // doubleword), 0xx = shift pair (bit 10 = doubleword,
        // bit 11 = complement of the shift amount's top bit,
        // bits 9-5 = cpos; all zero with bits 12-11 clear means
        // the SAR form). pos/len encodings follow hppa-dis.c:
        // word len = 32-raw, doubleword len = (cl+1)*32-raw.
        0x34 => {
            let e3 = (word >> 10) & 7;
            let raw_len = word & 31;
            if e3 == 6 || e3 == 7 {
                let name = if e3 == 6 { "extru" } else { "extrs" };
                mk(
                    name,
                    format!("{}, {}, {}, {}", r(a), (word >> 5) & 31, 32 - raw_len, r(b)),
                    InstrKind::Normal,
                    None,
                )
            } else if e3 >= 4 {
                if (word >> 5) & 7 != 0 {
                    return None;
                }
                let se = (word >> 10) & 1 == 1;
                if (word >> 9) & 1 == 0 {
                    if (word >> 8) & 1 != 0 {
                        return None;
                    }
                    mk(
                        if se { "extrs" } else { "extru" },
                        format!("{}, sar, {}, {}", r(a), 32 - raw_len, r(b)),
                        InstrKind::Normal,
                        None,
                    )
                } else {
                    let len = (((word >> 8) & 1) + 1) * 32 - raw_len;
                    mk(
                        "extrd",
                        format!("{}, sar, {}, {}", r(a), len, r(b)),
                        InstrKind::Normal,
                        None,
                    )
                }
            } else {
                let dbl = (word >> 10) & 1 == 1;
                let cpos = (word >> 5) & 31;
                let name = if dbl { "shrpd" } else { "shrpw" };
                if e3 < 2 && cpos == 0 {
                    mk(
                        name,
                        format!("{}, {}, sar, {}", r(b), r(a), r(c)),
                        InstrKind::Normal,
                        None,
                    )
                } else {
                    let sa = if dbl {
                        63 - ((((word >> 11) & 1) << 5) | cpos)
                    } else {
                        31 - cpos
                    };
                    mk(
                        name,
                        format!("{}, {}, {}, {}", r(b), r(a), sa, r(c)),
                        InstrKind::Normal,
                        None,
                    )
                }
            }
        }
        0x36 => {
            let pos = (((word >> 11) & 1) << 5) | ((word >> 5) & 31);
            let len = ((((word >> 12) & 1) + 1) * 32) - (word & 31);
            mk(
                "extrd",
                format!("{}, {}, {}, {}", r(a), pos, len, r(b)),
                InstrKind::Normal,
                None,
            )
        }
        // Deposit (0x35 word/variable, 0x3C/0x3D fixed doubleword).
        // t is the bits 25-21 field, the source/im5 is bits 20-16.
        // Fixed word pos is 31-cpos; fixed doubleword pos is
        // 63-cat(cp,cpos). The nz (zeroing) bit 10 is ignored.
        0x35 => {
            let raw_len = word & 31;
            let src_reg = r(b);
            let src_imm = fmt_imm(low_sign(b, 5));
            match (word >> 11) & 3 {
                0 | 2 => {
                    if (word >> 5) & 7 != 0 {
                        return None;
                    }
                    let dbl = (word >> 9) & 1 == 1;
                    let imm = (word >> 11) & 3 == 2;
                    if !dbl && (word >> 8) & 1 != 0 {
                        return None;
                    }
                    let len = if dbl {
                        (((word >> 8) & 1) + 1) * 32 - raw_len
                    } else {
                        32 - raw_len
                    };
                    let name = match (imm, dbl) {
                        (false, false) => "depw",
                        (false, true) => "depd",
                        (true, false) => "depwi",
                        (true, true) => "depdi",
                    };
                    let src = if imm { src_imm } else { src_reg };
                    mk(
                        name,
                        format!("{src}, sar, {}, {}", len, r(a)),
                        InstrKind::Normal,
                        None,
                    )
                }
                1 | 3 => {
                    let imm = (word >> 11) & 3 == 3;
                    let pos = 31 - ((word >> 5) & 31);
                    let src = if imm { src_imm } else { src_reg };
                    mk(
                        if imm { "depwi" } else { "depw" },
                        format!("{src}, {}, {}, {}", pos, 32 - raw_len, r(a)),
                        InstrKind::Normal,
                        None,
                    )
                }
                _ => None,
            }
        }
        0x3c | 0x3d => {
            let cpos = ((word >> 11) & 1) << 5 | ((word >> 5) & 31);
            let pos = 63 - cpos;
            let len = ((((word >> 12) & 1) + 1) * 32) - (word & 31);
            let src = if major == 0x3d {
                fmt_imm(low_sign(b, 5))
            } else {
                r(b)
            };
            mk(
                if major == 0x3d { "depdi" } else { "depd" },
                format!("{src}, {}, {}, {}", pos, len, r(a)),
                InstrKind::Normal,
                None,
            )
        }
        // Branch external: target = GR[b] + disp in space sr, so
        // only b == r0 gives a static target. 0x38 is be, 0x39 is
        // be,l (link in r31), printed `ble`.
        0x38 | 0x39 => {
            let d = disp17(word);
            let sr = space3(word);
            let mem = if sr == 0 {
                format!("{}({})", fmt_imm(d), r(a))
            } else {
                format!("{}(%sr{sr}, {})", fmt_imm(d), r(a))
            };
            let (name, kind) = if major == 0x38 {
                ("be", InstrKind::Jump)
            } else {
                ("ble", InstrKind::Call)
            };
            let target = if a == 0 { Some(d as u64) } else { None };
            mk(name, mem, kind, target)
        }
        // Unconditional branch group (format 20/21/22): sub-opcode
        // in bits 15-13, bit 12 distinguishes the vectored forms.
        0x3a => {
            if word == 0xe800_4005 {
                return mk("clrbts", String::new(), InstrKind::Normal, None);
            }
            if word == 0xe800_4001 {
                return mk("pushnom", String::new(), InstrKind::Normal, None);
            }
            if word & 0xffe0_ffff == 0xe800_4001 {
                return mk("pushbts", r(a), InstrKind::Normal, None);
            }
            if word & 0xffff_f007 == 0xe800_4005 {
                return mk(
                    "popbts",
                    format!("{}", (word >> 3) & 0x1ff),
                    InstrKind::Normal,
                    None,
                );
            }
            let ext3 = (word >> 13) & 7;
            let pbit = (word >> 12) & 1;
            match (ext3, pbit) {
                (2, 0) => {
                    let kind = if a == 0 {
                        InstrKind::Jump
                    } else {
                        InstrKind::Call
                    };
                    mk("blr", format!("{}, {}", r(b), r(a)), kind, None)
                }
                (6, 0) => mk("bv", format!("{}({})", r(b), r(a)), InstrKind::Jump, None),
                (6, 1) => {
                    if word == 0xe840_d000 {
                        mk("ret", String::new(), InstrKind::Ret, None)
                    } else {
                        mk("bve", format!("({})", r(a)), InstrKind::Jump, None)
                    }
                }
                (7, 1) => mk("bve", format!("({}), r2", r(a)), InstrKind::Call, None),
                (0, _) => {
                    let d = disp17(word);
                    if a == 0 {
                        mk("b", tgt(d), InstrKind::Jump, Some(pc_target(d)))
                    } else {
                        mk(
                            "bl",
                            format!("{}, {}", tgt(d), r(a)),
                            InstrKind::Call,
                            Some(pc_target(d)),
                        )
                    }
                }
                (1, _) => {
                    let d = disp17(word);
                    mk(
                        "gate",
                        format!("{}, {}", tgt(d), r(a)),
                        InstrKind::Call,
                        Some(pc_target(d)),
                    )
                }
                (4, _) | (5, _) => {
                    let d = disp22(word);
                    mk(
                        "bl",
                        format!("{}, r2", tgt(d)),
                        InstrKind::Call,
                        Some(pc_target(d)),
                    )
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if little_endian {
            u32::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u32::from_be_bytes(chunk.try_into().unwrap())
        };
        let addr = base.wrapping_add(off as u64);
        match decode_word(word, addr) {
            Some(mut ins) => {
                ins.bytes = chunk.to_vec();
                out.push(ins);
            }
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
