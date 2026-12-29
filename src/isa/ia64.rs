//! Intel IA-64 (Itanium) subset decoder: 128-bit bundles, three
//! 41-bit syllables each.
//!
//! Sources, checked before writing: binutils-gdb 2.43
//! `opcodes/ia64-dis.c` (bundle extraction, lines 99-106),
//! `opcodes/ia64-opc.c` (`ia64_templ_desc`, the template table),
//! `opcodes/ia64-opc-a.c` / `-b.c` / `-m.c` / `-i.c` / `-f.c` /
//! `-x.c` (opcode masks) and `bfd/cpu-ia64-opc.c` (operand bit
//! fields). Every encoding used in the tests below was also
//! probed against the local `objdump -b binary -m ia64-elf64`.
//!
//! Bundle format (little-endian, 16 bytes): bit 0 is the stop
//! bit `s` (stop after slot 2), bits 1-4 are the 4-bit template,
//! then slot 0 at bits 5-45, slot 1 at bits 46-86 and slot 2 at
//! bits 87-127. (Some descriptions fold `s` into a nominal 5-bit
//! template field in bits 0-4; binutils extracts the two fields
//! separately, as here.) The template names the execution unit
//! of each slot (M/I/B/F, plus L/X for the long MLX template)
//! and, for templates 1 and 5, a stop after slot 1 resp. slot 0.
//!
//! Deviation from the one-Instruction-per-instruction convention
//! of the other decoders: one `Instruction` per *bundle*, with
//! `addr` = bundle address, `bytes` = the 16 bundle bytes, and
//! `mnemonic` holding the whole listing text (slots joined by
//! `" ; "`, or `" ;; "` where a stop follows a slot, trailing
//! `";;"` for the `s` bit; `operands` empty). Slot addresses
//! inside a bundle do not exist (the IP points at the bundle),
//! so per-syllable instructions would need invented addresses.
//! The bundle `kind`/`target` come from the first control-flow
//! syllable (call/jump/cond-jump/ret), else `Nop` when every
//! syllable is a nop, else `Normal`. Syllables outside the
//! subset become `.inst 0x...` with the 41-bit syllable value.
//!
//! Subset: nop/break/hint in every unit; A-type ALU reg/imm8/
//! imm14/imm22 (`add`/`sub`/`and`/`andcm`/`or`/`xor`/`addp4`/
//! `shladd`, the imm14=0 `mov` pseudo and the `addl` imm22 form
//! with r3 in r0-r3, printed `mov` when r3=0); `cmp`/`cmp4` reg
//! and imm8 forms; M-type basic integer `ld`/`st` (no-update,
//! load post-increment by register, post-increment by imm9),
//! `mov.m`/`mov.i` to/from application registers and imm8 to an
//! ar, `alloc`; I-type `zxt`/`sxt`/`czx` and `mov r=ip/pr/b`;
//! B-type indirect `br.cond`/`br.ia`/`br.ret`/`br.call` and
//! immediate `br.cond`/`br.call`/`br.wexit`/`br.wtop`/`br.cloop`/
//! `br.cexit`/`br.ctop`; MLX long `movl`, `brl.call`, `brl.cond`,
//! `nop.x`/`break.x`/`hint.x`. Everything else (F arithmetic,
//! parallel/SIMD, privileged forms, `brp`, 16-byte and exchange
//! M forms) is `.inst`.
//!
//! Branch targets: short forms use the signed 25-bit `tgt25c`
//! displacement (bits 13-32 + bit 36, scaled by 16) added to the
//! bundle address; long `brl` forms use the signed 60-bit
//! `tgt64` displacement (X bits 13-32 and 36, L bits 2-40,
//! scaled by 16), likewise IP-relative. Signed immediates print
//! through the model's `fmt_imm` (IDA style), not binutils'
//! decimal spelling.

use crate::model::{InstrKind, Instruction, fmt_imm};

pub const MASK41: u64 = 0x1ff_ffff_ffff;

/// One decoded syllable, before bundle assembly.
struct Slot {
    text: String,
    kind: InstrKind,
    target: Option<u64>,
    /// Printed without a `(pN)` predicate prefix.
    no_pred: bool,
}

impl Slot {
    fn new(text: String) -> Self {
        Self {
            text,
            kind: InstrKind::Normal,
            target: None,
            no_pred: false,
        }
    }

    fn nop(text: String) -> Self {
        Self {
            text,
            kind: InstrKind::Nop,
            target: None,
            no_pred: false,
        }
    }

    fn inst(syllable: u64) -> Self {
        Self::new(format!(".inst 0x{:011X}", syllable & MASK41))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Unit {
    M,
    I,
    B,
    F,
    L,
    X,
    Nil,
}

/// (name, slot units, stop after slot index+1 == value, 0 = none).
/// Reserved templates have no units. From `ia64_templ_desc`.
const TEMPLATES: [(&str, [Unit; 3], u64); 16] = [
    ("MII", [Unit::M, Unit::I, Unit::I], 0),
    ("MII", [Unit::M, Unit::I, Unit::I], 2),
    ("MLX", [Unit::M, Unit::L, Unit::X], 0),
    ("-3-", [Unit::Nil; 3], 0),
    ("MMI", [Unit::M, Unit::M, Unit::I], 0),
    ("MMI", [Unit::M, Unit::M, Unit::I], 1),
    ("MFI", [Unit::M, Unit::F, Unit::I], 0),
    ("MMF", [Unit::M, Unit::M, Unit::F], 0),
    ("MIB", [Unit::M, Unit::I, Unit::B], 0),
    ("MBB", [Unit::M, Unit::B, Unit::B], 0),
    ("-a-", [Unit::Nil; 3], 0),
    ("BBB", [Unit::B, Unit::B, Unit::B], 0),
    ("MMB", [Unit::M, Unit::M, Unit::B], 0),
    ("-d-", [Unit::Nil; 3], 0),
    ("MFB", [Unit::M, Unit::F, Unit::B], 0),
    ("-f-", [Unit::Nil; 3], 0),
];

fn sext(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

pub fn major(s: u64) -> u64 {
    (s >> 37) & 0xf
}

fn qp(s: u64) -> u64 {
    s & 0x3f
}

pub fn r1(s: u64) -> u64 {
    (s >> 6) & 0x7f
}

pub fn r2(s: u64) -> u64 {
    (s >> 13) & 0x7f
}

pub fn r3(s: u64) -> u64 {
    (s >> 20) & 0x7f
}

pub fn p1(s: u64) -> u64 {
    (s >> 6) & 0x3f
}

pub fn p2(s: u64) -> u64 {
    (s >> 27) & 0x3f
}

/// imm8: bits 13-19 + bit 36, signed.
pub fn imm8(s: u64) -> i64 {
    sext(((s >> 13) & 0x7f) | (((s >> 36) & 1) << 7), 8)
}

/// imm14: bits 13-19, 27-32 + bit 36, signed.
pub fn imm14(s: u64) -> i64 {
    sext(
        ((s >> 13) & 0x7f) | (((s >> 27) & 0x3f) << 7) | (((s >> 36) & 1) << 13),
        14,
    )
}

/// imm22: bits 13-19, 27-35, 22-26 + bit 36, signed.
pub fn imm22(s: u64) -> i64 {
    sext(
        ((s >> 13) & 0x7f)
            | (((s >> 27) & 0x1ff) << 7)
            | (((s >> 22) & 0x1f) << 16)
            | (((s >> 36) & 1) << 21),
        22,
    )
}

/// imm9b (load post-increment): bits 13-19, 27 + bit 36, signed.
pub fn imm9b(s: u64) -> i64 {
    sext(
        ((s >> 13) & 0x7f) | (((s >> 27) & 1) << 7) | (((s >> 36) & 1) << 8),
        9,
    )
}

/// imm9a (store post-increment): bits 6-12, 27 + bit 36, signed.
fn imm9a(s: u64) -> i64 {
    sext(
        ((s >> 6) & 0x7f) | (((s >> 27) & 1) << 7) | (((s >> 36) & 1) << 8),
        9,
    )
}

/// immu21: bits 6-25 + bit 36, unsigned.
fn immu21(s: u64) -> u64 {
    ((s >> 6) & 0xf_ffff) | (((s >> 36) & 1) << 20)
}

/// immu19 (hint.m): bits 6-9, 12-25 + bit 36, unsigned.
fn immu19(s: u64) -> u64 {
    ((s >> 6) & 0xf) | (((s >> 12) & 0x3fff) << 4) | (((s >> 36) & 1) << 18)
}

/// tgt25c displacement: bits 13-32 + bit 36, signed, scaled by 16.
fn tgt25c_disp(s: u64) -> i64 {
    sext(((s >> 13) & 0xf_ffff) | (((s >> 36) & 1) << 20), 21) * 16
}

/// Application register names (`ia64-dis.c` table).
fn ar_name(n: u64) -> String {
    match n {
        0..=7 => format!("ar.k{n}"),
        16 => "ar.rsc".to_string(),
        17 => "ar.bsp".to_string(),
        18 => "ar.bspstore".to_string(),
        19 => "ar.rnat".to_string(),
        21 => "ar.fcr".to_string(),
        24 => "ar.eflag".to_string(),
        25 => "ar.csd".to_string(),
        26 => "ar.ssd".to_string(),
        27 => "ar.cflg".to_string(),
        28 => "ar.fsr".to_string(),
        29 => "ar.fir".to_string(),
        30 => "ar.fdr".to_string(),
        32 => "ar.ccv".to_string(),
        36 => "ar.unat".to_string(),
        40 => "ar.fpsr".to_string(),
        44 => "ar.itc".to_string(),
        45 => "ar.ruc".to_string(),
        64 => "ar.pfs".to_string(),
        65 => "ar.lc".to_string(),
        66 => "ar.ec".to_string(),
        _ => format!("ar{n}"),
    }
}

fn with_pred(mut slot: Slot, syllable: u64) -> Slot {
    let q = qp(syllable);
    if q != 0 && !slot.no_pred {
        slot.text = format!("(p{q:02}) {}", slot.text);
    }
    slot
}

fn hex_imm21(name: &str, s: u64, nop: bool) -> Slot {
    let text = format!("{name} 0x{:X}", immu21(s));
    if nop {
        Slot::nop(text)
    } else {
        Slot::new(text)
    }
}

// ---------------------------------------------------------------- A-type

fn decode_cmp(s: u64) -> Option<Slot> {
    let maj = major(s);
    let x2 = (s >> 34) & 3;
    let tb = (s >> 36) & 1;
    let ta = (s >> 33) & 1;
    let c = (s >> 12) & 1;
    let unc = if c == 1 { ".unc" } else { "" };
    let name: String;
    let second: String;
    if x2 < 2 {
        // Register form. tb/ta select the completer family; the
        // tb=1 families compare against r0 (the r2 field is not
        // part of the encoding there). Pseudo aliases (cmp.le
        // for cmp.lt with swapped operands, ...) fold to the
        // canonical first table entry, as in binutils.
        let base = match (maj, tb, ta) {
            (12, 0, 0) => format!("cmp.lt{unc}"),
            (12, 0, 1) => {
                if c == 1 {
                    "cmp.ne.and".to_string()
                } else {
                    "cmp.eq.and".to_string()
                }
            }
            (12, 1, 0) => {
                if c == 1 {
                    "cmp.le.and".to_string()
                } else {
                    "cmp.gt.and".to_string()
                }
            }
            (12, 1, 1) => {
                if c == 1 {
                    "cmp.lt.and".to_string()
                } else {
                    "cmp.ge.and".to_string()
                }
            }
            (13, 0, 0) => format!("cmp.ltu{unc}"),
            (13, 0, 1) => {
                if c == 1 {
                    "cmp.ne.or".to_string()
                } else {
                    "cmp.eq.or".to_string()
                }
            }
            (13, 1, 0) => {
                if c == 1 {
                    "cmp.le.or".to_string()
                } else {
                    "cmp.gt.or".to_string()
                }
            }
            (13, 1, 1) => {
                if c == 1 {
                    "cmp.lt.or".to_string()
                } else {
                    "cmp.ge.or".to_string()
                }
            }
            (14, 0, 0) => format!("cmp.eq{unc}"),
            (14, 0, 1) => {
                if c == 1 {
                    "cmp.ne.or.andcm".to_string()
                } else {
                    "cmp.eq.or.andcm".to_string()
                }
            }
            (14, 1, 0) => {
                if c == 1 {
                    "cmp.le.or.andcm".to_string()
                } else {
                    "cmp.gt.or.andcm".to_string()
                }
            }
            _ => {
                if c == 1 {
                    "cmp.lt.or.andcm".to_string()
                } else {
                    "cmp.ge.or.andcm".to_string()
                }
            }
        };
        name = if x2 == 1 {
            format!("cmp4{}", &base[3..])
        } else {
            base
        };
        second = if tb == 1 {
            "r0".to_string()
        } else {
            format!("r{}", r2(s))
        };
    } else {
        // imm8 form; bit 36 (tb) is the immediate sign bit here.
        let base = match (maj, ta) {
            (12, 0) => format!("cmp.lt{unc}"),
            (12, _) => {
                if c == 1 {
                    "cmp.ne.and".to_string()
                } else {
                    "cmp.eq.and".to_string()
                }
            }
            (13, 0) => format!("cmp.ltu{unc}"),
            (13, _) => {
                if c == 1 {
                    "cmp.ne.or".to_string()
                } else {
                    "cmp.eq.or".to_string()
                }
            }
            (14, 0) => format!("cmp.eq{unc}"),
            _ => {
                if c == 1 {
                    "cmp.ne.or.andcm".to_string()
                } else {
                    "cmp.eq.or.andcm".to_string()
                }
            }
        };
        name = if x2 == 3 {
            format!("cmp4{}", &base[3..])
        } else {
            base
        };
        second = fmt_imm(imm8(s));
    }
    Some(Slot::new(format!(
        "{name} p{}, p{}={second}, r{}",
        p1(s),
        p2(s),
        r3(s)
    )))
}

fn decode_a(s: u64) -> Option<Slot> {
    match major(s) {
        8 => {
            let x2a = (s >> 34) & 3;
            let ve = (s >> 33) & 1;
            if ve != 0 {
                return None;
            }
            if x2a == 0 {
                let x4 = (s >> 29) & 0xf;
                let x2b = (s >> 27) & 3;
                let reg = format!("r{}=r{}, r{}", r1(s), r2(s), r3(s));
                let text = match (x4, x2b) {
                    (0, 0) => format!("add {reg}"),
                    (0, 1) => format!("add {reg}, 1"),
                    (1, 1) => format!("sub {reg}"),
                    (1, 0) => format!("sub {reg}, 1"),
                    (2, 0) => format!("addp4 {reg}"),
                    (3, 0) => format!("and {reg}"),
                    (3, 1) => format!("andcm {reg}"),
                    (3, 2) => format!("or {reg}"),
                    (3, 3) => format!("xor {reg}"),
                    (4, _) => {
                        format!("shladd r{}=r{}, {}, r{}", r1(s), r2(s), x2b + 1, r3(s))
                    }
                    (6, _) => format!("shladdp4 r{}=r{}, {}, r{}", r1(s), r2(s), x2b + 1, r3(s)),
                    (9, 1) => format!("sub r{}={}, r{}", r1(s), fmt_imm(imm8(s)), r3(s)),
                    (11, 0) => {
                        format!("and r{}={}, r{}", r1(s), fmt_imm(imm8(s)), r3(s))
                    }
                    (11, 1) => {
                        format!("andcm r{}={}, r{}", r1(s), fmt_imm(imm8(s)), r3(s))
                    }
                    (11, 2) => {
                        format!("or r{}={}, r{}", r1(s), fmt_imm(imm8(s)), r3(s))
                    }
                    (11, 3) => {
                        format!("xor r{}={}, r{}", r1(s), fmt_imm(imm8(s)), r3(s))
                    }
                    _ => return None,
                };
                Some(Slot::new(text))
            } else if x2a == 2 {
                let v = imm14(s);
                if v == 0 {
                    Some(Slot::new(format!("mov r{}=r{}", r1(s), r3(s))))
                } else {
                    Some(Slot::new(format!(
                        "adds r{}={}, r{}",
                        r1(s),
                        fmt_imm(v),
                        r3(s)
                    )))
                }
            } else if x2a == 3 {
                Some(Slot::new(format!(
                    "addp4 r{}={}, r{}",
                    r1(s),
                    fmt_imm(imm14(s)),
                    r3(s)
                )))
            } else {
                None // x2a == 1: parallel (SIMD) forms, out of subset
            }
        }
        9 => {
            let base = (s >> 20) & 3;
            if base == 0 {
                Some(Slot::new(format!("mov r{}={}", r1(s), fmt_imm(imm22(s)))))
            } else {
                Some(Slot::new(format!(
                    "addl r{}={}, r{base}",
                    r1(s),
                    fmt_imm(imm22(s))
                )))
            }
        }
        12 | 13 | 14 => decode_cmp(s),
        _ => None,
    }
}

// ---------------------------------------------------------------- M-type

/// Integer load base name (without cache-hint completer) by x6a.
fn ld_base(x6a: u64) -> Option<String> {
    let size = [1, 2, 4, 8][(x6a & 3) as usize];
    let completer = match x6a {
        0x00..=0x03 => "",
        0x04..=0x07 => ".s",
        0x08..=0x0b => ".a",
        0x0c..=0x0f => ".sa",
        0x10..=0x13 => ".bias",
        0x14..=0x17 => ".acq",
        0x1b => return Some("ld8.fill".to_string()),
        0x20..=0x23 => ".c.clr",
        0x24..=0x27 => ".c.nc",
        0x28..=0x2b => ".c.clr.acq",
        _ => return None,
    };
    Some(format!("ld{size}{completer}"))
}

fn st_base(x6a: u64) -> Option<&'static str> {
    Some(match x6a {
        0x30 => "st1",
        0x31 => "st2",
        0x32 => "st4",
        0x33 => "st8",
        0x34 => "st1.rel",
        0x35 => "st2.rel",
        0x36 => "st4.rel",
        0x37 => "st8.rel",
        0x3b => "st8.spill",
        _ => return None,
    })
}

/// Hint completer for no-update loads (bit 19 = hlfa) and stores
/// (bit 12 = hlf): canonical binutils names (ld hint 1 is `.nt1`,
/// store hint 1 is `.d1`; the `.d4`-.d7 forms set the extra bit).
fn hint_suffix(extra_bit: bool, hint: u64, store: bool) -> &'static str {
    match (extra_bit, hint) {
        (false, 0) => "",
        (false, 1) => {
            if store {
                ".d1"
            } else {
                ".nt1"
            }
        }
        (false, 2) => ".d2",
        (false, _) => ".nta",
        (true, 0) => ".d4",
        (true, 1) => ".d5",
        (true, 2) => ".d6",
        _ => ".d7",
    }
}

fn decode_m(s: u64) -> Option<Slot> {
    match major(s) {
        0 => {
            if ((s >> 33) & 7) != 0 {
                return None; // chk.a forms, out of subset
            }
            let x4 = (s >> 27) & 0xf;
            let x2 = (s >> 31) & 3;
            let y = (s >> 26) & 1;
            if x4 == 0 && x2 == 0 {
                Some(hex_imm21("break.m", s, false))
            } else if x4 == 1 && x2 == 0 && y == 0 {
                Some(hex_imm21("nop.m", s, true))
            } else if x4 == 1 && x2 == 0 && y == 1 && ((s >> 10) & 3) == 0 {
                Some(Slot::new(format!("hint.m {}", immu19(s))))
            } else if x4 == 8 && x2 == 2 {
                Some(Slot::new(format!(
                    "mov.m {}={}",
                    ar_name(r3(s)),
                    fmt_imm(imm8(s))
                )))
            } else {
                None
            }
        }
        1 => {
            let x3 = (s >> 33) & 7;
            if x3 == 6 {
                // alloc r1=ar.pfs, sof, sol, sor (sor field x8)
                let mut slot = Slot::new(format!(
                    "alloc r{}=ar.pfs, {}, {}, {}",
                    r1(s),
                    (s >> 13) & 0x7f,
                    (s >> 20) & 0x7f,
                    ((s >> 27) & 0xf) * 8,
                ));
                slot.no_pred = true;
                Some(slot)
            } else if x3 == 0 {
                match (s >> 27) & 0x3f {
                    0x2a => Some(Slot::new(format!("mov.m {}=r{}", ar_name(r3(s)), r2(s)))),
                    0x22 => Some(Slot::new(format!("mov.m r{}={}", r1(s), ar_name(r3(s))))),
                    _ => None,
                }
            } else {
                None
            }
        }
        4 => {
            let m = (s >> 36) & 1;
            let x = (s >> 27) & 1;
            let x6a = (s >> 30) & 0x3f;
            let hint = (s >> 28) & 3;
            if m == 0 && x == 0 {
                if let Some(base) = ld_base(x6a) {
                    let suf = hint_suffix(((s >> 19) & 1) == 1, hint, false);
                    Some(Slot::new(format!("{base}{suf} r{}=[r{}]", r1(s), r3(s))))
                } else if let Some(base) = st_base(x6a) {
                    let suf = hint_suffix(((s >> 12) & 1) == 1, hint, true);
                    Some(Slot::new(format!("{base}{suf} [r{}]=r{}", r3(s), r2(s))))
                } else {
                    None
                }
            } else if m == 1 && x == 0 {
                // Integer load, post-increment by register.
                let base = ld_base(x6a)?;
                let suf = match hint {
                    0 => "",
                    1 => ".nt1",
                    3 => ".nta",
                    _ => return None,
                };
                Some(Slot::new(format!(
                    "{base}{suf} r{}=[r{}], r{}",
                    r1(s),
                    r3(s),
                    r2(s)
                )))
            } else {
                None
            }
        }
        5 => {
            let x6a = (s >> 30) & 0x3f;
            let hint = (s >> 28) & 3;
            if let Some(base) = ld_base(x6a) {
                let suf = match hint {
                    0 => "",
                    1 => ".nt1",
                    3 => ".nta",
                    _ => return None,
                };
                Some(Slot::new(format!(
                    "{base}{suf} r{}=[r{}], {}",
                    r1(s),
                    r3(s),
                    fmt_imm(imm9b(s))
                )))
            } else if let Some(base) = st_base(x6a) {
                let suf = match hint {
                    0 => "",
                    3 => ".nta",
                    _ => return None,
                };
                Some(Slot::new(format!(
                    "{base}{suf} [r{}]=r{}, {}",
                    r3(s),
                    r2(s),
                    fmt_imm(imm9a(s))
                )))
            } else {
                None
            }
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- I-type

fn decode_i(s: u64) -> Option<Slot> {
    if major(s) != 0 || ((s >> 33) & 7) != 0 {
        return None;
    }
    let x6 = (s >> 27) & 0x3f;
    let yb = (s >> 26) & 1;
    match x6 {
        0x00 => Some(hex_imm21("break.i", s, false)),
        0x01 if yb == 0 => Some(hex_imm21("nop.i", s, true)),
        0x01 => Some(hex_imm21("hint.i", s, false)),
        0x2a => Some(Slot::new(format!("mov.i {}=r{}", ar_name(r3(s)), r2(s)))),
        0x32 => Some(Slot::new(format!("mov.i r{}={}", r1(s), ar_name(r3(s))))),
        0x0a => Some(Slot::new(format!(
            "mov.i {}={}",
            ar_name(r3(s)),
            fmt_imm(imm8(s))
        ))),
        0x31 => Some(Slot::new(format!("mov r{}=b{}", r1(s), (s >> 13) & 7))),
        0x30 => Some(Slot::new(format!("mov r{}=ip", r1(s)))),
        0x33 => Some(Slot::new(format!("mov r{}=pr", r1(s)))),
        0x10 => Some(Slot::new(format!("zxt1 r{}=r{}", r1(s), r3(s)))),
        0x11 => Some(Slot::new(format!("zxt2 r{}=r{}", r1(s), r3(s)))),
        0x12 => Some(Slot::new(format!("zxt4 r{}=r{}", r1(s), r3(s)))),
        0x14 => Some(Slot::new(format!("sxt1 r{}=r{}", r1(s), r3(s)))),
        0x15 => Some(Slot::new(format!("sxt2 r{}=r{}", r1(s), r3(s)))),
        0x16 => Some(Slot::new(format!("sxt4 r{}=r{}", r1(s), r3(s)))),
        0x18 => Some(Slot::new(format!("czx1.l r{}=r{}", r1(s), r3(s)))),
        0x19 => Some(Slot::new(format!("czx2.l r{}=r{}", r1(s), r3(s)))),
        0x1c => Some(Slot::new(format!("czx1.r r{}=r{}", r1(s), r3(s)))),
        0x1d => Some(Slot::new(format!("czx2.r r{}=r{}", r1(s), r3(s)))),
        _ => None,
    }
}

// ---------------------------------------------------------------- F-type

fn decode_f(s: u64) -> Option<Slot> {
    if major(s) != 0 || ((s >> 33) & 1) != 0 {
        return None;
    }
    match ((s >> 27) & 0x3f, (s >> 26) & 1) {
        (0, _) => Some(hex_imm21("break.f", s, false)),
        (1, 0) => Some(hex_imm21("nop.f", s, true)),
        (1, 1) => Some(hex_imm21("hint.f", s, false)),
        _ => None,
    }
}

// ---------------------------------------------------------------- B-type

fn wh_name(wha: u64) -> &'static str {
    ["sptk", "spnt", "dptk", "dpnt"][(wha & 3) as usize]
}

/// Branch completer suffix: `.{wh}.{few|many}[.clr]`.
fn wh_suffix(wha: u64, pa: u64, d: u64) -> String {
    format!(
        ".{}{}",
        wh_name(wha),
        if pa == 1 { ".many" } else { ".few" },
    ) + if d == 1 { ".clr" } else { "" }
}

/// Canonical btype-0 branch name: with the default (sptk)
/// hint and no predicate binutils prints the `br.*` alias,
/// otherwise `br.cond.*` (verified against objdump).
fn br_cond_name(wha: u64, pa: u64, d: u64, syllable: u64) -> String {
    if wha == 0 && qp(syllable) == 0 {
        format!(
            "br{}{}",
            if pa == 1 { ".many" } else { ".few" },
            if d == 1 { ".clr" } else { "" }
        )
    } else {
        format!("br.cond{}", wh_suffix(wha, pa, d))
    }
}

fn br_kind(wha: u64, syllable: u64) -> InstrKind {
    if wha != 0 || qp(syllable) != 0 {
        InstrKind::CondJump
    } else {
        InstrKind::Jump
    }
}

fn branch_slot(name: String, operands: String, kind: InstrKind, target: Option<u64>) -> Slot {
    Slot {
        text: if operands.is_empty() {
            name
        } else {
            format!("{name} {operands}")
        },
        kind,
        target,
        no_pred: false,
    }
}

fn decode_b(s: u64, addr: u64) -> Option<Slot> {
    let wha = (s >> 33) & 3;
    let pa = (s >> 12) & 1;
    let d = (s >> 35) & 1;
    let b2 = (s >> 13) & 7;
    match major(s) {
        0 => {
            let x6 = (s >> 27) & 0x3f;
            let btype = (s >> 6) & 7;
            if x6 == 0 {
                Some(hex_imm21("break.b", s, false))
            } else if x6 == 0x20 && btype == 0 {
                Some(branch_slot(
                    br_cond_name(wha, pa, d, s),
                    format!("b{b2}"),
                    br_kind(wha, s),
                    None,
                ))
            } else if x6 == 0x20 && btype == 1 {
                Some(branch_slot(
                    format!("br.ia{}", wh_suffix(wha, pa, d)),
                    format!("b{b2}"),
                    InstrKind::Jump,
                    None,
                ))
            } else if x6 == 0x21 && btype == 4 {
                Some(branch_slot(
                    format!("br.ret{}", wh_suffix(wha, pa, d)),
                    format!("b{b2}"),
                    InstrKind::Ret,
                    None,
                ))
            } else {
                None
            }
        }
        1 => {
            // br.call indirect: dest b in bits 6-8, source in 13-15.
            let whc = (s >> 32) & 7;
            let wha2 = match whc {
                1 => 0,
                3 => 1,
                5 => 2,
                7 => 3,
                _ => return None,
            };
            Some(branch_slot(
                format!("br.call{}", wh_suffix(wha2, pa, d)),
                format!("b{}=b{}", (s >> 6) & 7, b2),
                InstrKind::Call,
                None,
            ))
        }
        2 => match (s >> 27) & 0x3f {
            0 => Some(hex_imm21("nop.b", s, true)),
            1 => Some(hex_imm21("hint.b", s, false)),
            _ => None,
        },
        4 => {
            let btype = (s >> 6) & 7;
            let target = addr.wrapping_add(tgt25c_disp(s) as u64);
            let name = match btype {
                0 => br_cond_name(wha, pa, d, s),
                2 => format!("br.wexit{}", wh_suffix(wha, pa, d)),
                3 => format!("br.wtop{}", wh_suffix(wha, pa, d)),
                5 => format!("br.cloop{}", wh_suffix(wha, pa, d)),
                6 => format!("br.cexit{}", wh_suffix(wha, pa, d)),
                7 => format!("br.ctop{}", wh_suffix(wha, pa, d)),
                _ => return None,
            };
            let kind = if btype == 0 {
                br_kind(wha, s)
            } else {
                InstrKind::Jump
            };
            let mut slot = branch_slot(name, format!("0x{target:X}"), kind, Some(target));
            // cloop/cexit/ctop are not predicated in the tables.
            slot.no_pred = btype >= 5;
            Some(slot)
        }
        5 => {
            let target = addr.wrapping_add(tgt25c_disp(s) as u64);
            Some(branch_slot(
                format!("br.call{}", wh_suffix(wha, pa, d)),
                format!("b{}=0x{:X}", (s >> 6) & 7, target),
                InstrKind::Call,
                Some(target),
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- X-type

fn tgt64_disp(sx: u64, sl: u64) -> i64 {
    let raw =
        ((sx >> 13) & 0xf_ffff) | (((sx >> 36) & 1) << 59) | (((sl >> 2) & 0x7ff_ffff_ffff) << 20);
    sext(raw, 60) * 16
}

pub fn immu64(sx: u64, sl: u64) -> u64 {
    ((sx >> 13) & 0x7f)
        | (((sx >> 27) & 0x1ff) << 7)
        | (((sx >> 22) & 0x1f) << 16)
        | (((sx >> 21) & 1) << 21)
        | (sl << 22)
        | (((sx >> 36) & 1) << 63)
}

fn immu62(sx: u64, sl: u64) -> u64 {
    ((sl & MASK41) << 21) | (((sx >> 36) & 1) << 20) | ((sx >> 6) & 0xf_ffff)
}

fn decode_x(sx: u64, sl: u64, addr: u64) -> Option<Slot> {
    let wha = (sx >> 33) & 3;
    let pa = (sx >> 12) & 1;
    let d = (sx >> 35) & 1;
    match major(sx) {
        0 => {
            if ((sx >> 33) & 7) != 0 {
                return None;
            }
            match ((sx >> 27) & 0x3f, (sx >> 26) & 1) {
                (0, _) => Some(Slot::new(format!("break.x 0x{:X}", immu62(sx, sl)))),
                (1, 0) => Some(Slot::nop(format!("nop.x 0x{:X}", immu62(sx, sl)))),
                (1, 1) => Some(Slot::new(format!("hint.x 0x{:X}", immu62(sx, sl)))),
                _ => None,
            }
        }
        6 => {
            if ((sx >> 20) & 1) != 0 {
                return None; // vc form is not movl
            }
            Some(Slot::new(format!(
                "movl r{}=0x{:X}",
                r1(sx),
                immu64(sx, sl)
            )))
        }
        0xc => {
            if ((sx >> 6) & 7) != 0 {
                return None;
            }
            let target = addr.wrapping_add(tgt64_disp(sx, sl) as u64);
            let name = if wha == 0 && qp(sx) == 0 {
                format!(
                    "brl{}{}",
                    if pa == 1 { ".many" } else { ".few" },
                    if d == 1 { ".clr" } else { "" }
                )
            } else {
                format!("brl.cond{}", wh_suffix(wha, pa, d))
            };
            Some(branch_slot(
                name,
                format!("0x{target:X}"),
                br_kind(wha, sx),
                Some(target),
            ))
        }
        0xd => {
            let target = addr.wrapping_add(tgt64_disp(sx, sl) as u64);
            Some(branch_slot(
                format!("brl.call{}", wh_suffix(wha, pa, d)),
                format!("b{}=0x{:X}", (sx >> 6) & 7, target),
                InstrKind::Call,
                Some(target),
            ))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- bundles

fn decode_slot(unit: Unit, syllable: u64, addr: u64) -> Slot {
    let decoded = match unit {
        Unit::Nil | Unit::L | Unit::X => None,
        Unit::F => decode_f(syllable),
        Unit::B => decode_b(syllable, addr),
        Unit::M | Unit::I => {
            if major(syllable) >= 8 {
                // A-type in an I or M slot (binutils unit_to_type).
                decode_a(syllable)
            } else if unit == Unit::M {
                decode_m(syllable)
            } else {
                decode_i(syllable)
            }
        }
    };
    match decoded {
        Some(slot) => with_pred(slot, syllable),
        None => Slot::inst(syllable),
    }
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= bytes.len() {
        let chunk = &bytes[off..off + 16];
        let addr = base.wrapping_add(off as u64);
        let t0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let s_bit = t0 & 1;
        let template = ((t0 >> 1) & 0xf) as usize;
        let syllables = [
            (t0 >> 5) & MASK41,
            ((t0 >> 46) & 0x3ffff) | ((t1 & 0x7fffff) << 18),
            (t1 >> 23) & MASK41,
        ];
        let (_tname, units, group_boundary) = TEMPLATES[template];

        // (text, kind, target, stop-after) per listing entry. The
        // MLX long form counts as one entry spanning slots 1-2.
        let mut entries: Vec<(String, InstrKind, Option<u64>, bool)> = Vec::new();
        if units == [Unit::M, Unit::L, Unit::X] {
            let first = decode_slot(Unit::M, syllables[0], addr);
            entries.push((first.text, first.kind, first.target, false));
            match decode_x(syllables[2], syllables[1], addr) {
                Some(slot) => {
                    let slot = with_pred(slot, syllables[2]);
                    entries.push((slot.text, slot.kind, slot.target, s_bit == 1));
                }
                None => {
                    entries.push((
                        Slot::inst(syllables[1]).text,
                        InstrKind::Normal,
                        None,
                        false,
                    ));
                    entries.push((
                        Slot::inst(syllables[2]).text,
                        InstrKind::Normal,
                        None,
                        s_bit == 1,
                    ));
                }
            }
        } else {
            for (i, unit) in units.iter().enumerate() {
                let slot = decode_slot(*unit, syllables[i], addr);
                let stop = group_boundary == i as u64 + 1 || (i == 2 && s_bit == 1);
                entries.push((slot.text, slot.kind, slot.target, stop));
            }
        }

        let mut text = String::new();
        for (i, (slot_text, _, _, stop)) in entries.iter().enumerate() {
            if i > 0 {
                text.push_str(if entries[i - 1].3 { " ;; " } else { " ; " });
            }
            text.push_str(slot_text);
            let _ = stop;
        }
        if entries.last().map(|e| e.3).unwrap_or(false) && s_bit == 1 {
            text.push_str(";;");
        }

        let mut kind = InstrKind::Normal;
        let mut target = None;
        for (_, k, t, _) in &entries {
            if matches!(
                k,
                InstrKind::Call | InstrKind::Jump | InstrKind::CondJump | InstrKind::Ret
            ) {
                kind = *k;
                target = *t;
                break;
            }
        }
        if kind == InstrKind::Normal && entries.iter().all(|e| e.1 == InstrKind::Nop) {
            kind = InstrKind::Nop;
        }

        // `mnemonic` carries the whole bundle listing (see header);
        // `operands` stays empty so `text()` is the listing.
        let mut ins = Instruction::new(addr, chunk.to_vec(), &text, "");
        ins.kind = kind;
        ins.target = target;
        out.push(ins);
        off += 16;
    }
    out
}
