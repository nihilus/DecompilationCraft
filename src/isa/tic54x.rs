//! Subset TI TMS320C54x decoder (binutils `opcodes/tic54x-opc.c`
//! templates + `opcodes/tic54x-dis.c` operand sprinters).
//!
//! 16-bit little-endian words (`bfd_getl16` in print_insn_tic54x;
//! `le` is ignored -- C54x is LE-only). Most instructions are one
//! word; long-immediate/branch forms take a second word, and a
//! single-address Smem operand with MOD>=12 (`IS_LKADDR`) pushes
//! that second word one place later (`get_insn_size`).
//!
//! Operand rendering follows tic54x-dis.c: `SRC` = bit9 acc,
//! `DST`/`SRC1` = bit8 acc (DST printed only when it differs from
//! SRC where the template marks it optional), `SHIFT` = signed
//! 5-bit bits4-0, `SHFT` = unsigned bits3-0, Smem direct =
//! `DP+0xNN` (bits6-0), Smem indirect = `*arN` forms by MOD
//! (bits6-3) with ARF bits2-0, dual X/Ymem nibbles likewise,
//! MMR = low-7-bit memory-mapped register name, conditions via
//! `sprint_condition`/`sprint_cc2`.
//!
//! Coverage: the single-instruction (non-parallel) template subset
//! -- far branch/call, accumulator ALU (`add`/`sub`/`and`/`or`/
//! `xor`/`sftl`/`sfta` SRC forms, `abs`/`neg`/`cmpl`/`norm`/`rnd`/
//! `exp`/`sat`/`rol`/`ror`/`sftc`/`max`/`min` F4xx group),
//! single-address Smem ALU/load/store forms, dual-operand
//! Xmem/Ymem forms, `ld` immediate forms (`#k8u`, `#k5/ASM`,
//! `#k3/ARP`, `#k9/DP`, 16-bit `lk`), long-immediate ALU forms,
//! `movi`-style `stm`/`st`, `mvkd`/`mvdk`/`mvdm`/`mvmd`/`mvdp`/
//! `mvpd`/`portr`/`portw`, `addm`/`andm`/`orm`/`xorm`/`cmpm`/`bitf`,
//! branches (`b`/`bd`/`call`/`calld`, conditional `bc`/`cc`(+d),
//! `banz`(+d), `bacc`/`cala` far forms), returns (incl. conditional
//! `rc`/`rcd`), `rpt` forms, `frame`, `idle`, `trap`, `intr`,
//! `cmpr`, `rsbx`/`ssbx`, `nop`/`estop`/`reset`, `mar`/`delay`/
//! `ltd`/`reada`/`writa`, `popm`/`pshm`/`popd`/`pshd`, `stlm`.
//!
//! Not decoded (sweep as `.inst` words): parallel instructions
//! (`FL_PAR` tic54x_paroptab -- the `ld`+`mac` dual-issue forms;
//! only the single form is listed, per the task), the 32-bit
//! Lmem group (`dadd`/`dld`/`dst`/... 0x5000-0x5FFF), FL_EXT
//! two-word-opcode forms (`0x6Fxx` long forms), and FIRs/macp/macd
//! variants not listed above. Program-memory operands (`pmad`)
//! are absolute *word* addresses as encoded in the second word
//! (C54x is word-addressed; see opcodes.d `b 11c`).
//!
//! Precedence note: where binutils' linear table search lets a
//! broad FC00/FE00 template shadow a narrower FF00 one (e.g. the
//! `ld ...,16` template over `rpt` at 0x47xx), this decoder checks
//! the narrower template first.

use crate::model::{InstrKind, Instruction};

fn acc9(w: u32) -> &'static str {
    if w & 0x200 != 0 { "b" } else { "a" }
}
fn acc8(w: u32) -> &'static str {
    if w & 0x100 != 0 { "b" } else { "a" }
}
fn shift5(w: u32) -> i32 {
    let v = (w & 0x1F) as i32;
    if w & 0x10 != 0 { v - 32 } else { v }
}
fn is_lkaddr(w: u32) -> bool {
    (w & 0x80) != 0 && ((w >> 3) & 0xF) >= 12
}
fn mod4(w: u32) -> u32 {
    (w >> 3) & 0xF
}
fn arf(w: u32) -> u32 {
    w & 7
}

/// Smem operand text; `lk` is the long-address word when present.
fn smem(w: u32, lk: Option<u32>) -> String {
    if w & 0x80 == 0 {
        return format!("DP+0x{:02X}", w & 0x7F);
    }
    let m = mod4(w);
    let a = arf(w);
    if m < 12 {
        let f = [
            format!("*ar{a}"),
            format!("*ar{a}-"),
            format!("*ar{a}+"),
            format!("*+ar{a}"),
            format!("*ar{a}-0B"),
            format!("*ar{a}-0"),
            format!("*ar{a}+0"),
            format!("*ar{a}+0B"),
            format!("*ar{a}-%"),
            format!("*ar{a}-0%"),
            format!("*ar{a}+%"),
            format!("*ar{a}+0%"),
        ];
        return f[m as usize].clone();
    }
    let addr = lk.unwrap_or(0);
    match m {
        12 => format!("*ar{a}(0x{addr:X})"),
        13 => format!("+*ar{a}(0x{addr:X})"),
        14 => format!("+*ar{a}(0x{addr:X})%"),
        _ => format!("*(0x{addr:X})"),
    }
}

fn dual(c: u32) -> String {
    let ar = (c & 3) + 2;
    match (c >> 2) & 3 {
        0 => format!("*ar{ar}"),
        1 => format!("*ar{ar}-"),
        2 => format!("*ar{ar}+"),
        _ => format!("*ar{ar}+0%"),
    }
}

fn mmr(idx: u32) -> String {
    let name = match idx {
        0 => "imr",
        1 => "ifr",
        6 => "st0",
        7 => "st1",
        8 => "al",
        9 => "ah",
        10 => "ag",
        11 => "bl",
        12 => "bh",
        13 => "bg",
        14 => "t",
        15 => "trn",
        16 => "ar0",
        17 => "ar1",
        18 => "ar2",
        19 => "ar3",
        20 => "ar4",
        21 => "ar5",
        22 => "ar6",
        23 => "ar7",
        24 => "sp",
        25 => "bk",
        26 => "brc",
        27 => "rsa",
        28 => "rea",
        29 => "pmst",
        30 => "xpc",
        31 => "m1f",
        0x20 => "drr0",
        0x21 => "dxr0",
        0x22 => "spc0",
        0x23 => "spce0",
        0x24 => "tim",
        0x25 => "prd",
        0x26 => "tcr",
        0x28 => "swwsr",
        0x29 => "bscr",
        0x2C => "hpic",
        0x30 => "drr1",
        0x31 => "dxr1",
        0x32 => "spc1",
        0x33 => "tcsr",
        0x38 => "axr0",
        0x39 => "bkx0",
        0x3A => "arr0",
        0x3B => "bkr0",
        0x3C => "axr1",
        0x3D => "bkx1",
        0x3E => "arr1",
        0x3F => "bkr1",
        0x40 => "bdrr1",
        0x41 => "bdxr1",
        0x42 => "bspc1",
        0x58 => "clkmd",
        _ => return format!("MMR({idx})"),
    };
    name.to_string()
}

fn cond(w: u32) -> String {
    let b = w & 0xFF;
    let cmp = ["??", "??", "geq", "lt", "neq", "eq", "gt", "leq"];
    let mut s = String::new();
    if b & 0x40 != 0 {
        let acc = if b & 8 != 0 { 'b' } else { 'a' };
        if b & 7 != 0 {
            s.push_str(&format!("{}{}", acc, cmp[(b & 7) as usize]));
            if b & 0x20 != 0 {
                s.push_str(", ");
            }
        }
        if b & 0x20 != 0 {
            s.push_str(&format!(
                "{}{}",
                acc,
                if b & 0x10 != 0 { "ov" } else { "nov" }
            ));
        }
    } else if b & 0x3F != 0 {
        if b & 0x30 != 0 {
            s.push_str(if b & 0x30 == 0x30 { "tc" } else { "ntc" });
            if b & 0x0F != 0 {
                s.push_str(", ");
            }
        }
        if b & 0x0C != 0 {
            s.push_str(if b & 0x0C == 0x0C { "c" } else { "nc" });
            if b & 0x03 != 0 {
                s.push_str(", ");
            }
        }
        if b & 0x03 != 0 {
            s.push_str(if b & 0x03 == 0x03 { "bio" } else { "nbio" });
        }
    } else {
        s.push_str("unc");
    }
    s
}

fn cc2(w: u32) -> String {
    [
        "??", "??", "ageq", "alt", "aneq", "aeq", "agt", "aleq", "??", "??", "bgeq", "blt", "bneq",
        "beq", "bgt", "bleq",
    ][(w & 0xF) as usize]
        .to_string()
}

struct Dec {
    name: &'static str,
    operands: String,
    kind: InstrKind,
    target: Option<u64>,
    words: usize,
}

fn dec(name: &'static str, operands: String, words: usize) -> Dec {
    Dec {
        name,
        operands,
        kind: InstrKind::Normal,
        target: None,
        words,
    }
}

/// Decode one instruction. `w2`/`w3` are the following words when the
/// slice has them (lk-address word / second template word).
fn decode(w: u32, w2: Option<u32>, w3: Option<u32>) -> Option<Dec> {
    let lk = is_lkaddr(w);
    let extra = if lk { 1 } else { 0 };
    let sm = |base_words: usize| -> (String, usize) {
        // Smem operand + total words for a 1-word template (base 1)
        // or a template whose Smem operand precedes a second word.
        let total = base_words + extra;
        let lkword = if lk {
            Some(if base_words == 1 {
                w2.unwrap_or(0)
            } else {
                w2.unwrap_or(0)
            })
        } else {
            None
        };
        (smem(w, lkword), total)
    };
    let w2v = w2.unwrap_or(0);
    let both = |name: &'static str, kind: InstrKind, ops: String, words: usize| {
        let mut d = dec(name, ops, words);
        d.kind = kind;
        d
    };
    // -- exact / narrow templates first (see header precedence) --
    macro_rules! exact {
        ($val:expr, $name:expr, $kind:expr) => {
            if w == $val {
                return Some(both($name, $kind, String::new(), 1));
            }
        };
    }
    exact!(0xF495, "nop", InstrKind::Nop);
    exact!(0xF4F0, "estop", InstrKind::Normal);
    exact!(0xF7E0, "reset", InstrKind::Normal);
    exact!(0xFC00, "ret", InstrKind::Ret);
    exact!(0xFE00, "retd", InstrKind::Ret);
    exact!(0xF4E4, "fret", InstrKind::Ret);
    exact!(0xF6E4, "fretd", InstrKind::Ret);
    exact!(0xF4E5, "frete", InstrKind::Ret);
    exact!(0xF6E5, "freted", InstrKind::Ret);
    exact!(0xF4EB, "rete", InstrKind::Ret);
    exact!(0xF6EB, "reted", InstrKind::Ret);
    exact!(0xF49B, "retf", InstrKind::Ret);
    exact!(0xF69B, "retfd", InstrKind::Ret);
    // conditional return rc/rcd
    if w & 0xFF00 == 0xFC00 {
        return Some(both("rc", InstrKind::Ret, cond(w), 1));
    }
    if w & 0xFF00 == 0xFE00 {
        return Some(both("rcd", InstrKind::Ret, cond(w), 1));
    }
    // far branch/call (xpmad: upper addr bits in word1 low 7)
    for (val, name, kind) in [
        (0xF880u32, "fb", InstrKind::Jump),
        (0xFA80, "fbd", InstrKind::Jump),
        (0xF980, "fcall", InstrKind::Call),
        (0xFB80, "fcalld", InstrKind::Call),
    ] {
        if w & 0xFF80 == val {
            let a = w2v | ((w & 0x7F) << 16);
            let mut d = both(name, kind, format!("0x{a:X}"), 2);
            d.target = Some(u64::from(a));
            return Some(d);
        }
    }
    // pmad branches/calls (exact word1)
    for (val, name, kind) in [
        (0xF073u32, "b", InstrKind::Jump),
        (0xF273, "bd", InstrKind::Jump),
        (0xF074, "call", InstrKind::Call),
        (0xF274, "calld", InstrKind::Call),
    ] {
        if w == val {
            let mut d = both(name, kind, format!("0x{w2v:X}"), 2);
            d.target = Some(u64::from(w2v));
            return Some(d);
        }
    }
    // conditional branches
    for (val, name) in [
        (0xF800u32, "bc"),
        (0xFA00, "bcd"),
        (0xF900, "cc"),
        (0xFB00, "ccd"),
    ] {
        if w & 0xFF00 == val {
            let mut d = both(
                name,
                InstrKind::CondJump,
                format!("0x{w2v:X}, {}", cond(w)),
                2,
            );
            d.target = Some(u64::from(w2v));
            return Some(d);
        }
    }
    for (val, name) in [(0x6C00u32, "banz"), (0x6E00, "banzd")] {
        if w & 0xFF00 == val {
            let (s, words) = sm(2);
            let _ = words;
            let mut d = both(
                name,
                InstrKind::CondJump,
                format!("0x{w2v:X}, {s}"),
                2 + extra,
            );
            d.target = Some(u64::from(w2v));
            return Some(d);
        }
    }
    // rpt forms
    if w == 0xF070 {
        return Some(dec("rpt", format!("#{}", w2v), 2));
    }
    if w == 0xF072 || w == 0xF272 {
        let name = if w == 0xF072 { "rptb" } else { "rptbd" };
        return Some(dec(name, format!("0x{w2v:X}"), 2));
    }
    if w & 0xFEFF == 0xF071 {
        return Some(dec("rptz", format!("{}, #{}", acc8(w), w2v), 2));
    }
    // F4xx accumulator-register group
    if w & 0xFCFF == 0xF485 {
        let (src, dst) = (acc9(w), acc8(w));
        let ops = if dst != src {
            format!("{src},{dst}")
        } else {
            src.to_string()
        };
        return Some(dec("abs", ops, 1));
    }
    for (mask, val, name, form) in [
        (0xFCFFu32, 0xF484u32, "neg", 0),
        (0xFCFF, 0xF493, "cmpl", 0),
        (0xFCFF, 0xF48F, "norm", 0),
        (0xFCFF, 0xF49F, "rnd", 0),
        (0xFCFF, 0xF481, "sub", 1),
        (0xFCFF, 0xF482, "ld", 2),
        (0xFCFF, 0xF480, "add", 1),
        (0xFCFF, 0xF488, "maca", 3),
        (0xFCFF, 0xF489, "macar", 3),
        (0xFCFF, 0xF48A, "masa", 3),
        (0xFCFF, 0xF48B, "masar", 3),
    ] {
        if w & mask == val {
            let (src, dst) = (acc9(w), acc8(w));
            let ops = match form {
                0 => {
                    if dst != src {
                        format!("{src},{dst}")
                    } else {
                        src.to_string()
                    }
                }
                1 => {
                    if dst != src {
                        format!("{src},asm,{dst}")
                    } else {
                        format!("{src},asm")
                    }
                }
                2 => format!("{src},asm,{dst}"),
                _ => {
                    if dst != src {
                        format!("t,{src},{dst}")
                    } else {
                        format!("t,{src}")
                    }
                }
            };
            return Some(dec(name, ops, 1));
        }
    }
    for (mask, val, name) in [
        (0xFEFFu32, 0xF48Eu32, "exp"),
        (0xFEFF, 0xF483, "sat"),
        (0xFEFF, 0xF491, "rol"),
        (0xFEFF, 0xF492, "roltc"),
        (0xFEFF, 0xF490, "ror"),
        (0xFEFF, 0xF494, "sftc"),
        (0xFEFF, 0xF48C, "mpya"),
    ] {
        if w & mask == val {
            return Some(dec(name, acc8(w).to_string(), 1));
        }
    }
    for (mask, val, name) in [(0xFEFFu32, 0xF486u32, "max"), (0xFEFF, 0xF487, "min")] {
        if w & mask == val {
            return Some(dec(name, acc8(w).to_string(), 1));
        }
    }
    if w & 0xFCFF == 0xF48D {
        return Some(dec("squr", format!("a,{}", acc8(w)), 1));
    }
    // SRC-form ALU with optional SHIFT/DST (F4xx/F0xx, mask FCE0)
    for (val, name, shift_always) in [
        (0xF400u32, "add", false),
        (0xF420, "sub", false),
        (0xF440, "ld", false),
        (0xF460, "sfta", true),
        (0xF080, "and", false),
        (0xF0A0, "or", false),
        (0xF0C0, "xor", false),
        (0xF0E0, "sftl", true),
    ] {
        if w & 0xFCE0 == val {
            let (src, dst, sh) = (acc9(w), acc8(w), shift5(w));
            let mut ops = src.to_string();
            if shift_always || sh != 0 {
                ops.push_str(&format!(",{sh}"));
            }
            if dst != src {
                ops.push_str(&format!(",{dst}"));
            }
            return Some(dec(name, ops, 1));
        }
    }
    // bacc/cala family (SRC1 = bit8)
    for (mask, val, name, kind) in [
        (0xFEFFu32, 0xF4E2u32, "bacc", InstrKind::Jump),
        (0xFEFF, 0xF6E2, "baccd", InstrKind::Jump),
        (0xFEFF, 0xF4E3, "cala", InstrKind::Call),
        (0xFEFF, 0xF6E3, "calad", InstrKind::Call),
        (0xFEFF, 0xF4E6, "fbacc", InstrKind::Jump),
        (0xFEFF, 0xF6E6, "fbaccd", InstrKind::Jump),
        (0xFEFF, 0xF4E7, "fcala", InstrKind::Call),
        (0xFEFF, 0xF6E7, "fcalad", InstrKind::Call),
    ] {
        if w & mask == val {
            return Some(both(name, kind, acc8(w).to_string(), 1));
        }
    }
    if w & 0xFCFF == 0xF4E1 {
        let code = (w >> 8) & 3;
        let n = if code == 0 {
            1
        } else if code == 2 {
            2
        } else {
            3
        };
        return Some(dec("idle", format!("{n}"), 1));
    }
    if w & 0xFFE0 == 0xF4C0 {
        return Some(dec("trap", format!("{}", w & 31), 1));
    }
    if w & 0xFFE0 == 0xF7C0 {
        return Some(both("intr", InstrKind::Call, format!("{}", w & 31), 1));
    }
    if w & 0xFCF8 == 0xF4A8 {
        let cc3 = ["eq", "lt", "gt", "neq"][((w >> 8) & 3) as usize];
        return Some(dec("cmpr", format!("{cc3},ar{}", w & 7), 1));
    }
    for (val, name) in [(0xF4B0u32, "rsbx"), (0xF5B0, "ssbx")] {
        if w & 0xFDF0 == val {
            let n = (w >> 9) & 1;
            let sbit = if n == 0 {
                [
                    "0", "1", "2", "3", "4", "5", "6", "7", "8", "ovb", "ova", "c", "tc", "13",
                    "14", "15",
                ][(w & 15) as usize]
            } else {
                [
                    "0", "1", "2", "3", "4", "cmpt", "frct", "c16", "sxm", "ovm", "10", "intm",
                    "hm", "xf", "cpl", "braf",
                ][(w & 15) as usize]
            };
            return Some(dec(name, format!("st{n},{sbit}"), 1));
        }
    }
    // ld immediate register forms
    if w & 0xFE00 == 0xE800 {
        return Some(dec("ld", format!("#{},{}", w & 0xFF, acc8(w)), 1));
    }
    if w & 0xFFE0 == 0xED00 {
        let k5 = (((w & 31) ^ 16) as i32) - 16;
        return Some(dec("ld", format!("#{k5},asm"), 1));
    }
    if w & 0xFFF8 == 0xF4A0 {
        return Some(dec("ld", format!("#{},arp", w & 7), 1));
    }
    if w & 0xFE00 == 0xEA00 {
        return Some(dec("ld", format!("#{},dp", w & 0x1FF), 1));
    }
    if w & 0xFF00 == 0xEE00 {
        let k8 = (w & 0xFF) as u8 as i8;
        return Some(dec("frame", format!("{k8}"), 1));
    }
    if w & 0xFF00 == 0xEC00 {
        return Some(dec("rpt", format!("#{}", w & 0xFF), 1));
    }
    // long-immediate (lk = second word, signed) ALU forms
    for (val, mask, name, unsigned) in [
        (0xF000u32, 0xFCF0u32, "add", false),
        (0xF010, 0xFCF0, "sub", false),
        (0xF030, 0xFCF0, "and", false),
        (0xF040, 0xFCF0, "or", false),
        (0xF050, 0xFCF0, "xor", true),
    ] {
        if w & mask == val {
            let imm = if unsigned {
                w2v.to_string()
            } else {
                format!("{}", w2v as u16 as i16)
            };
            let (src, dst, sh) = (acc9(w), acc8(w), w & 15);
            let mut ops = format!("#{imm}");
            if sh != 0 {
                ops.push_str(&format!(",{sh}"));
            }
            ops.push_str(&format!(",{src}"));
            if dst != src {
                ops.push_str(&format!(",{dst}"));
            }
            return Some(dec(name, ops, 2));
        }
    }
    if w & 0xFEF0 == 0xF020 {
        let sh = w & 15;
        let mut ops = format!("#{}", w2v as u16 as i16);
        if sh != 0 {
            ops.push_str(&format!(",{sh}"));
        }
        ops.push_str(&format!(",{}", acc8(w)));
        return Some(dec("ld", ops, 2));
    }
    if w & 0xFCFF == 0xF067 {
        let (src, dst) = (acc9(w), acc8(w));
        let ops = if dst != src {
            format!("#{}, {src},{dst}", w2v as u16 as i16)
        } else {
            format!("#{}, {src}", w2v as u16 as i16)
        };
        return Some(dec("mac", ops, 2));
    }
    if w & 0xFEFF == 0xF066 {
        return Some(dec("mpy", format!("#{},{}", w2v as u16 as i16, acc8(w)), 2));
    }
    // dual Xmem/Ymem forms
    let dual_pair = |w: u32| (dual((w >> 4) & 15), dual(w & 15));
    if w & 0xFF00 == 0xE300 {
        let (x, y) = dual_pair(w);
        return Some(dec("abdst", format!("{x},{y}"), 1));
    }
    if w & 0xFF00 == 0xE100 {
        let (x, y) = dual_pair(w);
        return Some(dec("lms", format!("{x},{y}"), 1));
    }
    if w & 0xFF00 == 0xE200 {
        let (x, y) = dual_pair(w);
        return Some(dec("sqdst", format!("{x},{y}"), 1));
    }
    if w & 0xFF00 == 0xE700 {
        return Some(dec(
            "mvmm",
            format!("{},{}", mmr(((w >> 4) & 15) + 16), mmr((w & 15) + 16)),
            1,
        ));
    }
    if w & 0xFF00 == 0xE000 {
        let (x, y) = dual_pair(w);
        return Some(dec("firs", format!("{x},{y},0x{w2v:X}"), 2));
    }
    for (val, name, srcform) in [
        (0xA000u32, "add", 2),
        (0xA200, "sub", 2),
        (0xA400, "mpy", 2),
        (0xA600, "macsu", 1),
        (0xB000, "mac", 0),
        (0xB400, "macr", 0),
        (0xB800, "mas", 0),
        (0xBC00, "masr", 0),
    ] {
        if w & 0xFE00 == val {
            let (x, y) = dual_pair(w);
            let ops = match srcform {
                2 => format!("{x},{y},{}", acc8(w)),
                1 => format!("{x},{y},{}", acc8(w)),
                _ => {
                    let (src, dst) = (acc9(w), acc8(w));
                    if dst != src {
                        format!("{x},{y},{src},{dst}")
                    } else {
                        format!("{x},{y},{src}")
                    }
                }
            };
            return Some(dec(name, ops, 1));
        }
    }
    // sth/stl via Xmem: SRC1, SHFT, Xmem
    for (val, name) in [(0x9800u32, "stl"), (0x9A00, "sth")] {
        if w & 0xFE00 == val {
            let x = dual((w >> 4) & 15);
            return Some(dec(name, format!("{}, {},{}", acc8(w), w & 15, x), 1));
        }
    }
    if w & 0xFE00 == 0x9E00 {
        let x = dual((w >> 4) & 15);
        return Some(dec("saccd", format!("{},{x},{}", acc8(w), cc2(w)), 1));
    }
    for (val, name) in [(0x9D00u32, "srccd"), (0x9C00, "strcd")] {
        if w & 0xFF00 == val {
            let x = dual((w >> 4) & 15);
            return Some(dec(name, format!("{x},{}", cc2(w)), 1));
        }
    }
    if w & 0xFF00 == 0x9600 {
        let x = dual((w >> 4) & 15);
        return Some(dec("bit", format!("{x},{}", w & 15), 1));
    }
    // 2-word Smem/memory move group (FF00)
    for (val, name, form) in [
        (0x7000u32, "mvkd", 0),
        (0x7100, "mvdk", 1),
        (0x7200, "mvdm", 2),
        (0x7300, "mvmd", 3),
        (0x7C00, "mvpd", 4),
        (0x7D00, "mvdp", 5),
        (0x7400, "portr", 6),
        (0x7500, "portw", 7),
        (0x7600, "st", 8),
        (0x7700, "stm", 9),
    ] {
        if w & 0xFF00 == val {
            // With lk addressing the lk word is word2 and the
            // template's second word is word3.
            let second = if extra == 1 { w3.unwrap_or(0) } else { w2v };
            let (s, _) = sm(2);
            let ops = match form {
                0 => format!("0x{second:X},{s}"),
                1 => format!("{s},0x{second:X}"),
                2 => format!("0x{second:X},{}", mmr(w & 0x7F)),
                3 => format!("{},0x{second:X}", mmr(w & 0x7F)),
                4 => format!("0x{second:X},{s}"),
                5 => format!("{s},0x{second:X}"),
                6 => format!("pa{second},{s}"),
                7 => format!("{s},pa{second}"),
                8 => format!("#{},{}", second as u16 as i16, s),
                _ => format!("#{},{}", second as u16 as i16, mmr(w & 0x7F)),
            };
            return Some(dec(name, ops, 2 + extra));
        }
    }
    // lk + Smem memory ops
    for (val, name, form, unsigned) in [
        (0x6B00u32, "addm", 0, false),
        (0x6800, "andm", 0, false),
        (0x6900, "orm", 0, false),
        (0x6A00, "xorm", 0, true),
        (0x6000, "cmpm", 1, false),
        (0x6100, "bitf", 1, false),
    ] {
        if w & 0xFF00 == val {
            let second = if extra == 1 { w3.unwrap_or(0) } else { w2v };
            let imm = if unsigned {
                second.to_string()
            } else {
                format!("{}", second as u16 as i16)
            };
            let (s, _) = sm(2);
            let ops = if form == 0 {
                format!("#{imm},{s}")
            } else {
                format!("{s},#{imm}")
            };
            return Some(dec(name, ops, 2 + extra));
        }
    }
    // narrow FF00 Smem specials before the FE00 group
    for (val, name, suffix) in [
        (0x3000u32, "ld", ",t"),
        (0x4600, "ld", ",dp"),
        (0x3200, "ld", ",asm"),
        (0x3100, "mpya", ""),
        (0x3300, "masa", ",b"),
        (0x3500, "maca", ",b"),
        (0x3700, "macar", ",b"),
        (0x3600, "poly", ""),
        (0x3400, "bitt", ""),
        (0x4C00, "ltd", ""),
        (0x4D00, "delay", ""),
        (0x4B00, "pshd", ""),
        (0x8B00, "popd", ""),
        (0x6D00, "mar", ""),
        (0x7E00, "reada", ""),
        (0x7F00, "writa", ""),
        (0x4700, "rpt", ""),
    ] {
        if w & 0xFF00 == val {
            let (s, words) = sm(1);
            return Some(dec(name, format!("{s}{suffix}"), words));
        }
    }
    for (val, name) in [(0x8A00u32, "popm"), (0x4A00, "pshm")] {
        if w & 0xFF00 == val {
            return Some(dec(name, mmr(w & 0x7F), 1));
        }
    }
    if w & 0xFF00 == 0x8C00 {
        let (s, words) = sm(1);
        return Some(dec("st", format!("t,{s}"), words));
    }
    if w & 0xFF00 == 0x8D00 {
        let (s, words) = sm(1);
        return Some(dec("st", format!("trn,{s}"), words));
    }
    // FE00 Smem ALU/load group (SRC1/DST = bit8)
    for (val, name, form) in [
        (0x0000u32, "add", 0),
        (0x0200, "adds", 0),
        (0x0400, "add", 1),
        (0x0600, "addc", 0),
        (0x0800, "sub", 0),
        (0x0A00, "subs", 0),
        (0x0C00, "sub", 1),
        (0x0E00, "subb", 0),
        (0x1000, "ld", 0),
        (0x1200, "ldu", 0),
        (0x1400, "ld", 1),
        (0x1600, "ldr", 0),
        (0x1800, "and", 0),
        (0x1A00, "or", 0),
        (0x1C00, "xor", 0),
        (0x1E00, "subc", 0),
        (0x2800, "mac", 0),
        (0x2A00, "macr", 0),
        (0x2C00, "mas", 0),
        (0x2E00, "masr", 0),
        (0x3800, "squra", 0),
        (0x3A00, "squrs", 0),
    ] {
        if w & 0xFE00 == val {
            let (s, words) = sm(1);
            let ops = if form == 1 {
                format!("{s},ts,{}", acc8(w))
            } else {
                format!("{s},{}", acc8(w))
            };
            return Some(dec(name, ops, words));
        }
    }
    // ld Smem,16,DST (FC00) -- after narrow 4600/4700 above
    if w & 0xFC00 == 0x4400 {
        let (s, words) = sm(1);
        return Some(dec("ld", format!("{s},16,{}", acc8(w)), words));
    }
    if w & 0xFC00 == 0x3C00 {
        let (s, words) = sm(1);
        let (src, dst) = (acc9(w), acc8(w));
        let ops = if dst != src {
            format!("{s},16,{src},{dst}")
        } else {
            format!("{s},16,{src}")
        };
        return Some(dec("add", ops, words));
    }
    if w & 0xFC00 == 0x4000 {
        let (s, words) = sm(1);
        let (src, dst) = (acc9(w), acc8(w));
        let ops = if dst != src {
            format!("{s},16,{src},{dst}")
        } else {
            format!("{s},16,{src}")
        };
        return Some(dec("sub", ops, words));
    }
    // mpy/squr Smem,DST (FE00)
    for (val, name) in [
        (0x2000u32, "mpy"),
        (0x2200, "mpyr"),
        (0x2400, "mpyu"),
        (0x2600, "squr"),
    ] {
        if w & 0xFE00 == val {
            let (s, words) = sm(1);
            return Some(dec(name, format!("{s},{}", acc8(w)), words));
        }
    }
    // ldm/stlm with MMR
    if w & 0xFE00 == 0x4800 {
        return Some(dec("ldm", format!("{},{}", mmr(w & 0x7F), acc8(w)), 1));
    }
    if w & 0xFE00 == 0x8800 {
        return Some(dec("stlm", format!("{},{}", acc8(w), mmr(w & 0x7F)), 1));
    }
    // stl/sth Smem (SRC1 first; ASM forms have asm middle operand)
    for (val, name, asm) in [
        (0x8000u32, "stl", false),
        (0x8200, "sth", false),
        (0x8400, "stl", true),
        (0x8600, "sth", true),
    ] {
        if w & 0xFE00 == val {
            let (s, words) = sm(1);
            let ops = if asm {
                format!("{},asm,{s}", acc8(w))
            } else {
                format!("{},{}", acc8(w), s)
            };
            return Some(dec(name, ops, words));
        }
    }
    if w & 0xFE00 == 0x8E00 {
        let (s, words) = sm(1);
        return Some(dec("cmps", format!("{},{}", acc8(w), s), words));
    }
    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let _ = le; // C54x words are little-endian (bfd_getl16)
    let read = |off: usize| -> Option<u32> {
        let b = bytes.get(off..off + 2)?;
        Some(u32::from(u16::from_le_bytes(b.try_into().ok()?)))
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        let Some(w) = read(off) else {
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &bytes[off..]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<String>(),
            ));
            break;
        };
        let w2 = read(off + 2);
        let w3 = read(off + 4);
        match decode(w, w2, w3) {
            Some(d) if d.words >= 1 && off + d.words * 2 <= bytes.len() => {
                let chunk = bytes[off..off + d.words * 2].to_vec();
                let mut ins = Instruction::new(addr, chunk, d.name, &d.operands);
                ins.kind = d.kind;
                ins.target = d.target;
                out.push(ins);
                off += d.words * 2;
            }
            _ => {
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    ".inst",
                    &format!("0x{w:04X}"),
                ));
                off += 2;
            }
        }
    }
    out
}
