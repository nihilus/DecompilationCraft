//! Subset ARM32 decoder: A32 data-processing (immediate and register
//! operand2), multiply, word/byte and extra (halfword/double) load/store,
//! block transfers (including the `push`/`pop` stack idioms), branches
//! and `bx`/`blx`, `svc` and hint-space nops, plus the
//! Thumb-16 forms compilers emit for the same work (immediate
//! `mov`/`cmp`/`add`/`sub`, shifted-register moves, high-register
//! ops, `push`/`pop`, conditional and unconditional branches and
//! the two-halfword `bl`/`blx`), plus a Thumb-2 wide subset:
//! `b.w`/`b<cond>.w`/`bl`/`blx`, data processing with modified or
//! plain binary immediates (`movw`/`movt` included), data
//! processing on shifted registers and shift-by-register, wide
//! single and dual load/store, `ldm`/`stm` (with `push.w`/`pop.w`),
//! the `tbb`/`tbh` table branches and the wide hint/barrier space.
//! Also NEON load/store multiple structures (vld1-vld4/vst1-vst4), NEON
//! three-register integer/FP arithmetic, logical, compare, long/wide
//! and pairwise ops, two-register misc/permute/narrowing, shift by
//! immediate, movi/mvni, and generic coprocessor
//! (`cdp`/`mcr`/`mrc`/`mcrr`/`mrrc`/`ldc`/`stc` and the `2` forms),
//! the common VFP/NEON forms in both states (`vldr`/`vstr`/`vpush`/
//! `vpop`/`vmov`/`vdup`, scalar `vadd`/`vsub`/`vcvt`, NEON
//! `vadd.i`/`vsub.i`/`vmov.i`), the unconditional A32 space
//! (`pld`/`pli`/`pldw`, `srs`/`rfe`, `setend`, `cps`, barriers,
//! `clrex`), `sdiv`/`udiv`/`usad8` and the Thumb-2 multiply class.
//! Anything outside the subset becomes a fixed-width `.inst` line
//! so the listing stays aligned.
//!
//! Encodings cross-checked against binutils `opcodes/arm-dis.c`
//! and `bfd/cpu-arm.c` (Debian sources mirror:
//! <https://sources.debian.org/data/main/b/binutils/2.44-3/opcodes/arm-dis.c>,
//! <https://sources.debian.org/data/main/b/binutils/2.44-3/bfd/cpu-arm.c>;
//! googlesource:
//! <https://gnu.googlesource.com/binutils-gdb/+/refs/heads/master/opcodes/arm-dis.c?format=TEXT>).
//! In Thumb, bits 15-11 of the first halfword select the length
//! (`arm-dis.c` `print_insn`: 11101/11110/11111 are 32-bit), which
//! `sweep_thumb` honours for every wide prefix, decoded or not.

use crate::model::{InstrKind, Instruction};

// Cond 1110 (AL) is the default/unconditional suffix, so it is omitted
// like cond 1111 below: 0xE3A00001 (cond=E, 001, opcode 1101, Rd=0,
// imm=1) is `mov r0, #1`, not `moval`.
const COND: [&str; 16] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "", "",
];

fn reg(n: u32) -> String {
    match n & 15 {
        13 => "sp".to_string(),
        14 => "lr".to_string(),
        15 => "pc".to_string(),
        n => format!("r{n}"),
    }
}

fn sx(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Operand2 register field (bits 11-0): Rm with an immediate or
/// register-controlled shift.
fn fmt_shifted_reg(field: u32) -> String {
    let rm = reg(field & 15);
    let shift_type = (field >> 5) & 3;
    let shift_name = ["lsl", "lsr", "asr", "ror"][shift_type as usize];
    if (field >> 4) & 1 == 1 {
        let rs = reg((field >> 8) & 15);
        format!("{rm}, {shift_name} {rs}")
    } else {
        let amt = (field >> 7) & 31;
        match shift_type {
            0 if amt == 0 => rm,
            3 if amt == 0 => format!("{rm}, rrx"),
            _ => {
                let amt = if (shift_type == 1 || shift_type == 2) && amt == 0 {
                    32
                } else {
                    amt
                };
                format!("{rm}, {shift_name} #{amt}")
            }
        }
    }
}

fn fmt_op2(word: u32) -> String {
    if (word >> 25) & 1 == 1 {
        let imm = (word & 0xff).rotate_right(((word >> 8) & 15) * 2);
        format!("#0x{imm:X}")
    } else {
        fmt_shifted_reg(word & 0xfff)
    }
}

fn reg_list(mask: u16) -> String {
    let regs: Vec<String> = (0..16)
        .filter(|i| (mask >> i) & 1 == 1)
        .map(|i| reg(i as u32))
        .collect();
    format!("{{{}}}", regs.join(", "))
}

/// DMB/DSB option names (`arm-dis.c` `data_barrier_option`); the
/// unnamed options print as a bare immediate in libbfd.
fn barrier_option(opt: u32) -> String {
    match opt & 15 {
        15 => "sy".to_string(),
        14 => "st".to_string(),
        13 => "ld".to_string(),
        11 => "ish".to_string(),
        10 => "ishst".to_string(),
        9 => "ishld".to_string(),
        7 => "un".to_string(),
        6 => "unst".to_string(),
        3 => "osh".to_string(),
        2 => "oshst".to_string(),
        1 => "oshld".to_string(),
        _ => format!("#0x{:X}", opt & 15),
    }
}

fn s_reg(lo: u32, hi: u32) -> String {
    format!("s{}", lo * 2 + hi)
}

fn d_reg(lo: u32, hi: u32) -> String {
    format!("d{}", lo + hi * 16)
}

fn neon_reg(dnum: u32, q: bool) -> String {
    if q {
        format!("q{}", dnum / 2)
    } else {
        format!("d{dnum}")
    }
}

/// VFP/NEON multiple-transfer register list (`%B`/`%y3` in
/// `arm-dis.c`): the start register is in bits 15-12 (bit 22 is its
/// high bit) and imm8 is the count, halved for double registers.
fn vfp_list(word: u32) -> String {
    let imm8 = word & 0xff;
    let (start, count, pfx) = if (word >> 8) & 15 == 11 {
        (
            ((word >> 12) & 15) + (((word >> 22) & 1) << 4),
            (imm8 / 2).max(1),
            "d",
        )
    } else {
        (
            ((word >> 12) & 15) * 2 + ((word >> 22) & 1),
            imm8.max(1),
            "s",
        )
    };
    if count <= 1 {
        format!("{{{pfx}{start}}}")
    } else {
        format!("{{{pfx}{start}-{pfx}{}}}", start + count - 1)
    }
}

/// Coprocessor address operand (`%A` in `arm-dis.c`): `Rn` is bits
/// 19-16, P/U/W are bits 24/23/21 and the offset is imm8 * 4, with
/// the `{option}` form when P and W are both clear.
fn fmt_coproc_addr(word: u32) -> String {
    let rn = reg((word >> 16) & 15);
    let p = (word >> 24) & 1 == 1;
    let u = (word >> 23) & 1 == 1;
    let w = (word >> 21) & 1 == 1;
    let imm8 = word & 0xff;
    let imm = imm8 * 4;
    let off = if u {
        format!("0x{imm:X}")
    } else {
        format!("-0x{imm:X}")
    };
    if p {
        let bang = if w { "!" } else { "" };
        if imm == 0 && u {
            format!("[{rn}]{bang}")
        } else {
            format!("[{rn}, #{off}]{bang}")
        }
    } else if w {
        format!("[{rn}], #{off}")
    } else {
        format!("[{rn}], {{{imm8}}}")
    }
}

/// NEON data-processing and immediate-move forms. `word` is in A32
/// shape (cond 1111, bits 27-25 = 001); Thumb EFxx halfword pairs
/// are translated by the caller exactly as `print_insn_neon` does.
/// Load/store-structure forms (F4xx) return `None` here: the sweep
/// still consumes 4 bytes, so the listing cannot desync.
fn decode_neon(word: u32, addr: u64, cc: &str) -> Option<Instruction> {
    let word_bytes = word.to_le_bytes().to_vec();
    let mk = |mnemonic: String, operands: String| {
        let mut i = Instruction::new(addr, word_bytes.clone(), &mnemonic, &operands);
        i.kind = InstrKind::Normal;
        Some(i)
    };
    let class = (word >> 25) & 7;
    // NEON load/store multiple structures: 1111 0100 0 D L 0 Rn Vd type size align Rm.
    if class == 0b010 {
        let l = (word >> 21) & 1 == 1;
        let d = (word >> 22) & 1;
        let rn = (word >> 16) & 15;
        let vd = ((word >> 12) & 15) | (d << 4);
        let ty = (word >> 8) & 15;
        let size = (word >> 6) & 3;
        let align = (word >> 4) & 3;
        let rm = word & 15;
        let (n, count) = match ty {
            0x7 => (1, 1),
            0xa => (1, 2),
            0x6 => (1, 3),
            0x2 => (1, 4),
            0x8 => (2, 2),
            0x3 => (2, 4),
            0x4 => (3, 3),
            0x0 => (4, 4),
            _ => return None,
        };
        if vd + count - 1 > 31 {
            return None;
        }
        let name = format!("{}{}.{}", if l { "vld" } else { "vst" }, n, 8u32 << size);
        let list = if count == 1 {
            format!("{{d{vd}}}")
        } else {
            format!("{{d{vd}-d{}}}", vd + count - 1)
        };
        let align_s = match align {
            0 => String::new(),
            1 => " :64".to_string(),
            2 => " :128".to_string(),
            _ => " :256".to_string(),
        };
        let base = reg(rn);
        let addr_op = if rm == 15 {
            format!("[{base}{align_s}]")
        } else if rm == 13 {
            format!("[{base}{align_s}]!")
        } else {
            format!("[{base}], {}", reg(rm))
        };
        return mk(format!("{name}{cc}"), format!("{list}, {addr_op}"));
    }
    if class != 0b001 {
        return None;
    }
    // VMOV (immediate): class bits 27-25 = 001, bit 23 = 1,
    // bits 21-19 = 000, cmode in bits 11-8 plus bit 5, imm8 split over
    // bit 24, bits 18-16 and bits 3-0 (bit 4 = 1, bit 7 = 0, bit 6 = Q).
    if (word >> 23) & 1 == 1
        && (word >> 19) & 7 == 0
        && (word >> 4) & 1 == 1
        && (word >> 7) & 1 == 0
        && (word >> 8) & 15 != 0xf
    {
        let cmode = (((word >> 8) & 15) << 1) | ((word >> 5) & 1);
        if let Some(suffix) = match cmode {
            0b11100 => Some("i8"),
            0b10000 => Some("i16"),
            0b00000 | 0b11000 => Some("i32"),
            0b11101 => Some("i64"),
            _ => None,
        } {
            let imm8 = (((word >> 24) & 1) << 7) | (((word >> 16) & 7) << 4) | (word & 15);
            let val = imm8 as u64;
            let dnum = ((word >> 12) & 15) + (((word >> 22) & 1) << 4);
            return mk(
                format!("vmov{cc}.{suffix}"),
                format!("{}, #0x{val:X}", neon_reg(dnum, (word >> 6) & 1 == 1)),
            );
        }
    }
    let u = (word >> 24) & 1 == 1;
    let bit23 = (word >> 23) & 1 == 1;
    let d_bit = (word >> 22) & 1;
    let size = (word >> 20) & 3;
    let opc = (word >> 8) & 15;
    let b4 = (word >> 4) & 1 == 1;
    let q = (word >> 6) & 1 == 1;
    let vd_num = ((word >> 12) & 15) | (d_bit << 4);
    let vn_num = ((word >> 16) & 15) | (((word >> 7) & 1) << 4);
    let vm_num = (word & 15) | (((word >> 5) & 1) << 4);
    let vd = neon_reg(vd_num, q);
    let vn = neon_reg(vn_num, q);
    let vm = neon_reg(vm_num, q);
    let sz_bits = 8u32 << size;
    let isz = format!(".i{sz_bits}");
    let su = |u: bool, sz: u32| format!(".{}{}", if u { "u" } else { "s" }, sz);
    let three =
        |name: &str, suffix: &str| mk(format!("{name}{cc}{suffix}"), format!("{vd}, {vn}, {vm}"));

    if !bit23 {
        // Three registers of the same length: bit23 = 0.
        // Logical bitwise ops: opc=1, bit4=1, size bits select the op.
        if opc == 1 && b4 {
            let name = match (u, size) {
                (false, 0) => "vand",
                (false, 1) => "vbic",
                (false, 2) => "vorr",
                (false, 3) => "vorn",
                (true, 0) => "veor",
                (true, 1) => "vbsl",
                (true, 2) => "vbit",
                _ => "vbif",
            };
            if name == "vorr" && vn == vm {
                return mk(format!("vmov{cc}"), format!("{vd}, {vn}"));
            }
            return three(name, "");
        }
        // Integer ops keyed by (opc, bit4, U).
        let int = match (opc, b4, u) {
            (8, false, false) => Some(("vadd", false)),
            (8, false, true) => Some(("vsub", false)),
            (8, true, true) => Some(("vceq", false)),
            (9, false, false) => Some(("vmla", false)),
            (9, false, true) => Some(("vmls", false)),
            (9, true, false) => Some(("vmul", false)),
            (0, true, false) => Some(("vqadd", true)),
            (0, true, true) => Some(("vqadd", true)),
            (0, false, false) => Some(("vhadd", true)),
            (0, false, true) => Some(("vhadd", true)),
            (2, true, false) => Some(("vqsub", true)),
            (2, true, true) => Some(("vqsub", true)),
            (2, false, false) => Some(("vhsub", true)),
            (2, false, true) => Some(("vhsub", true)),
            (6, true, false) => Some(("vmin", true)),
            (6, true, true) => Some(("vmin", true)),
            (6, false, false) => Some(("vmax", true)),
            (6, false, true) => Some(("vmax", true)),
            (7, false, false) => Some(("vabd", true)),
            (7, false, true) => Some(("vabd", true)),
            (7, true, false) => Some(("vaba", true)),
            (7, true, true) => Some(("vaba", true)),
            (3, false, false) => Some(("vcgt", true)),
            (3, false, true) => Some(("vcgt", true)),
            (3, true, false) => Some(("vcge", true)),
            (3, true, true) => Some(("vcge", true)),
            (4, false, false) => Some(("vshl", true)),
            (4, false, true) => Some(("vshl", true)),
            (4, true, false) => Some(("vqshl", true)),
            (4, true, true) => Some(("vqshl", true)),
            (5, false, false) => Some(("vrshl", true)),
            (5, false, true) => Some(("vrshl", true)),
            (5, true, false) => Some(("vqrshl", true)),
            (5, true, true) => Some(("vqrshl", true)),
            (0xb, false, false) => Some(("vqdmulh", false)),
            (0xb, false, true) => Some(("vqrdmulh", false)),
            (0xb, true, false) => Some(("vpadd", false)),
            _ => None,
        };
        if let Some((name, signed)) = int {
            let suf = if name == "vqdmulh" || name == "vqrdmulh" || name == "vpadd" {
                isz.clone()
            } else if signed {
                su(u, sz_bits)
            } else {
                isz.clone()
            };
            if matches!(name, "vshl" | "vqshl" | "vrshl" | "vqrshl") {
                return mk(format!("{name}{cc}{suf}"), format!("{vd}, {vm}, {vn}"));
            }
            return three(name, &suf);
        }
        // NEON floating-point three-same forms (f32 keys from GAS).
        let fp = match (opc, b4, u, size) {
            (0xd, false, false, 0) => Some("vadd"),
            (0xd, false, false, 2) => Some("vsub"),
            (0xd, true, false, 0) => Some("vmla"),
            (0xd, true, false, 2) => Some("vmls"),
            (0xd, true, true, 0) => Some("vmul"),
            (0xc, true, false, 0) => Some("vfma"),
            (0xc, true, false, 2) => Some("vfms"),
            (0xf, false, false, 2) => Some("vmin"),
            (0xf, false, false, 0) => Some("vmax"),
            (0xe, false, false, 0) => Some("vceq"),
            (0xe, false, true, 2) => Some("vcgt"),
            (0xe, false, true, 0) => Some("vcge"),
            _ => None,
        };
        if let Some(name) = fp {
            return mk(format!("{name}{cc}.f32"), format!("{vd}, {vn}, {vm}"));
        }
        return None;
    }
    // bit23 = 1: long/wide, shift-by-immediate, or two-register misc.
    if b4 {
        // Shift by immediate. imm6 bits21..16; bit7 = L (64-bit form).
        let l64 = (word >> 7) & 1 == 1;
        let imm6 = (word >> 16) & 0x3f;
        let dest = neon_reg(vd_num, q);
        let src = neon_reg(vm_num, q);
        if opc == 5 {
            let (esize, shift) = if l64 {
                (64u32, imm6)
            } else {
                let es = if imm6 >= 32 {
                    32
                } else if imm6 >= 16 {
                    16
                } else if imm6 >= 8 {
                    8
                } else {
                    return None;
                };
                (es, imm6 - es)
            };
            if shift == 0 || shift >= esize {
                return None;
            }
            return mk(
                format!("vshl{cc}.i{esize}"),
                format!("{dest}, {src}, #{shift}"),
            );
        }
        if opc == 0 || opc == 1 {
            let (esize, shift) = if l64 {
                (64u32, 64u32 + (if opc == 1 { 0 } else { 0 }) - imm6)
            } else {
                let es = if imm6 >= 32 {
                    32
                } else if imm6 >= 16 {
                    16
                } else if imm6 >= 8 {
                    8
                } else {
                    return None;
                };
                (es, 2 * es - imm6)
            };
            if shift == 0 || shift > esize {
                return None;
            }
            let name = if opc == 1 { "vsra" } else { "vshr" };
            return mk(
                format!("{name}{cc}{}", su(u, esize)),
                format!("{dest}, {src}, #{shift}"),
            );
        }
        return None;
    }
    if size == 3 {
        // Two registers, miscellaneous / permute / compare / narrowing.
        let op_hi = (word >> 16) & 15;
        let b7 = (word >> 7) & 1 == 1;
        let vd2 = neon_reg(vd_num, q);
        let vm2 = neon_reg(vm_num, q);
        // VABS / VNEG integer and f32: op_hi low2 = 01, size in high bits.
        if op_hi & 3 == 1 {
            let sz = (op_hi >> 2) & 3;
            if opc == 3 && sz <= 2 {
                let name = if b7 { "vneg" } else { "vabs" };
                return mk(
                    format!("{name}{cc}.s{}", 8u32 << sz),
                    format!("{vd2}, {vm2}"),
                );
            }
            if opc == 7 && sz == 2 {
                let name = if b7 { "vneg" } else { "vabs" };
                return mk(format!("{name}{cc}.f32"), format!("{vd2}, {vm2}"));
            }
        }
        // VREV64 / VREV32 / VREV16.
        if opc == 0 && op_hi & 3 == 0 {
            let sz = (op_hi >> 2) & 3;
            if b7 {
                if sz <= 1 {
                    return mk(
                        format!("vrev32{cc}.{}", 8u32 << sz),
                        format!("{vd2}, {vm2}"),
                    );
                }
            } else if sz <= 2 {
                return mk(
                    format!("vrev64{cc}.{}", 8u32 << sz),
                    format!("{vd2}, {vm2}"),
                );
            }
        }
        if opc == 1 && op_hi == 0 && !b7 {
            return mk(format!("vrev16{cc}.8"), format!("{vd2}, {vm2}"));
        }
        // VZIP / VUZP / VTRN.
        if op_hi & 3 == 2 {
            let sz = (op_hi >> 2) & 3;
            if sz <= 2 {
                let name = match (opc, b7) {
                    (1, true) => "vzip",
                    (1, false) => "vuzp",
                    (0, true) => "vtrn",
                    _ => "",
                };
                if !name.is_empty() {
                    return mk(
                        format!("{name}{cc}.{}", 8u32 << sz),
                        format!("{vd2}, {vm2}"),
                    );
                }
            }
            // VSWP: same header with op_hi = 2, opc=0, bit7=0.
            if op_hi == 2 && opc == 0 && !b7 {
                return mk(format!("vswp{cc}"), format!("{vd2}, {vm2}"));
            }
            // VMOVN (narrowing move): opc=2, bit7=0.
            if opc == 2 && !b7 && (op_hi == 2 || op_hi == 6) {
                let src_sz = if op_hi == 2 { 16 } else { 32 };
                let dst = neon_reg(vd_num, false);
                let src = neon_reg(vm_num, true);
                return mk(format!("vmovn{cc}.i{src_sz}"), format!("{dst}, {src}"));
            }
        }
        return None;
    }
    // bit23 = 1, bit4 = 0, bits21:20 != 11: long/wide arithmetic.
    let op3 = opc;
    let name = match (op3, u) {
        (0, false) => "vaddl",
        (0, true) => "vaddl",
        (1, false) => "vaddw",
        (1, true) => "vaddw",
        (2, false) => "vsubl",
        (2, true) => "vsubl",
        (3, false) => "vsubw",
        (3, true) => "vsubw",
        (8, false) => "vmlal",
        (8, true) => "vmlal",
        (0xa, false) => "vmlsl",
        (0xa, true) => "vmlsl",
        (0xc, false) => "vmull",
        (0xc, true) => "vmull",
        (0xd, false) => "vqdmull",
        _ => return None,
    };
    if matches!(name, "vqdmull") && u {
        return None;
    }
    let dest = neon_reg(vd_num, true);
    let wide = matches!(name, "vaddw" | "vsubw");
    let src_n = if wide {
        neon_reg(vn_num, true)
    } else {
        neon_reg(vn_num, false)
    };
    let src_m = neon_reg(vm_num, false);
    mk(
        format!("{name}{cc}{}", su(u, sz_bits)),
        format!("{dest}, {src_n}, {src_m}"),
    )
}

/// Coprocessor instructions shared by A32 (cond in bits 31-28, or
/// the `2` forms when cond is 1111) and Thumb-2 (the ECxx-EExx
/// space, presented with the A32 cond nibble 1110). `cc` is the
/// suffix after the base mnemonic (`""`, a condition, or `"2"`).
/// VFP (cp10/cp11) forms are tried first, mirroring libbfd's
/// `print_insn_coprocessor` before the generic table; unmatched
/// cp10/cp11 encodings stay `.inst` at the correct length.
fn decode_coproc(word: u32, addr: u64, cc: &str, allow_vfp: bool) -> Option<Instruction> {
    let word_bytes = word.to_le_bytes().to_vec();
    let mk = |mnemonic: String, operands: String| {
        let mut i = Instruction::new(addr, word_bytes.clone(), &mnemonic, &operands);
        i.kind = InstrKind::Normal;
        Some(i)
    };
    let cp = (word >> 8) & 15;
    if allow_vfp && (cp == 10 || cp == 11) {
        let vd_s = s_reg((word >> 12) & 15, (word >> 22) & 1);
        let vd_d = d_reg((word >> 12) & 15, (word >> 22) & 1);
        let vn_s = s_reg((word >> 16) & 15, (word >> 7) & 1);
        let vn_d = d_reg((word >> 16) & 15, (word >> 7) & 1);
        let vm_s = s_reg(word & 15, (word >> 5) & 1);
        let vm_d = d_reg(word & 15, (word >> 5) & 1);
        // VMOV between a double/single register and two core regs.
        if word & 0x0ff0_00d0 == 0x0c40_0010 || word & 0x0ff0_00d0 == 0x0c50_0010 {
            let pair_reg = if cp == 11 {
                d_reg(word & 15, (word >> 5) & 1)
            } else {
                s_reg(word & 15, (word >> 5) & 1)
            };
            let r_lo = reg((word >> 12) & 15);
            let r_hi = reg((word >> 16) & 15);
            return if word & 0x0010_0000 != 0 {
                mk(format!("vmov{cc}"), format!("{r_lo}, {r_hi}, {pair_reg}"))
            } else {
                mk(format!("vmov{cc}"), format!("{pair_reg}, {r_lo}, {r_hi}"))
            };
        }
        // VLDM/VSTM single/multiple, with the sp push/pop idioms.
        let multi = [
            (0x0d2d_0b00u32, 0x0fbf_0f01u32, "vpush"),
            (0x0d2d_0a00, 0x0fbf_0f00, "vpush"),
            (0x0cbd_0b00, 0x0fbf_0f01, "vpop"),
            (0x0cbd_0a00, 0x0fbf_0f00, "vpop"),
            (0x0d20_0b00, 0x0fb0_0f01, "vstmdb"),
            (0x0d20_0a00, 0x0fb0_0f00, "vstmdb"),
            (0x0d30_0b00, 0x0fb0_0f01, "vldmdb"),
            (0x0d30_0a00, 0x0fb0_0f00, "vldmdb"),
            (0x0c80_0b00, 0x0f90_0f01, "vstmia"),
            (0x0c80_0a00, 0x0f90_0f00, "vstmia"),
            (0x0c90_0b00, 0x0f90_0f01, "vldmia"),
            (0x0c90_0a00, 0x0f90_0f00, "vldmia"),
        ];
        for (value, mask, name) in multi {
            if word & mask == value {
                let list = vfp_list(word);
                let operands = if name == "vpush" || name == "vpop" {
                    list
                } else if name.ends_with("db") {
                    format!("{}!, {list}", reg((word >> 16) & 15))
                } else if (word >> 21) & 1 == 1 {
                    format!("{}!, {list}", reg((word >> 16) & 15))
                } else {
                    format!("{}, {list}", reg((word >> 16) & 15))
                };
                return mk(format!("{name}{cc}"), operands);
            }
        }
        // VLDR/VSTR single: the remaining cp10/cp11 load/store space.
        if (word >> 25) & 7 == 0b110 {
            if (word >> 24) & 1 == 0 && (word >> 21) & 1 == 0 {
                return None;
            }
            let name = if (word >> 20) & 1 == 1 {
                "vldr"
            } else {
                "vstr"
            };
            let vreg = if cp == 11 { vd_d.clone() } else { vd_s.clone() };
            return mk(
                format!("{name}{cc}"),
                format!("{vreg}, {}", fmt_coproc_addr(word)),
            );
        }
        // VDUP from a core register (NEON scalar transfer).
        let vdup = match word & 0x0ff0_0f70 {
            0x0e80_0b10 => Some(("32", false)),
            0x0e80_0b30 => Some(("16", false)),
            0x0ea0_0b10 => Some(("32", true)),
            0x0ea0_0b30 => Some(("16", true)),
            0x0ec0_0b10 => Some(("8", false)),
            0x0ee0_0b10 => Some(("8", true)),
            _ => None,
        };
        if let Some((size, q)) = vdup {
            let dnum = ((word >> 16) & 15) + (((word >> 7) & 1) << 4);
            return mk(
                format!("vdup{cc}.{size}"),
                format!("{}, {}", neon_reg(dnum, q), reg((word >> 12) & 15)),
            );
        }
        // VMOV between a core register and one NEON lane.
        if word & 0x0fd0_0f70 == 0x0e00_0b10 || word & 0x0fd0_0f70 == 0x0e10_0b10 {
            let dnum = ((word >> 16) & 15) + (((word >> 7) & 1) << 4);
            let lane = format!("d{}[{}]", dnum, (word >> 21) & 1);
            let rt = reg((word >> 12) & 15);
            return if (word >> 20) & 1 == 1 {
                mk(format!("vmov{cc}.32"), format!("{rt}, {lane}"))
            } else {
                mk(format!("vmov{cc}.32"), format!("{lane}, {rt}"))
            };
        }
        // VMRS/VMSR system-register transfers.
        if word & 0x0ff0_0fff == 0x0ee0_0a10 || word & 0x0ff0_0fff == 0x0ef0_0a10 {
            const SYSREGS: [&str; 16] = [
                "fpsid",
                "fpscr",
                "fpscr_nzcvqc",
                "",
                "",
                "mvfr2",
                "mvfr1",
                "mvfr0",
                "fpexc",
                "fpinst",
                "fpinst2",
                "",
                "",
                "",
                "",
                "",
            ];
            let spec = SYSREGS[((word >> 16) & 15) as usize];
            if spec.is_empty() {
                return None;
            }
            let rt = reg((word >> 12) & 15);
            return if (word >> 20) & 1 == 1 {
                let src = if rt == "pc" && spec == "fpscr" {
                    "apsr_nzcv".to_string()
                } else {
                    rt
                };
                mk(format!("vmrs{cc}"), format!("{src}, {spec}"))
            } else {
                mk(format!("vmsr{cc}"), format!("{spec}, {rt}"))
            };
        }
        // VMOV single register to/from a core register.
        if word & 0x0ff0_0f7f == 0x0e00_0a10 || word & 0x0ff0_0f7f == 0x0e10_0a10 {
            if cp != 10 {
                return None;
            }
            let sreg_v = s_reg((word >> 16) & 15, (word >> 7) & 1);
            let rt = reg((word >> 12) & 15);
            return if (word >> 20) & 1 == 1 {
                mk(format!("vmov{cc}"), format!("{rt}, {sreg_v}"))
            } else {
                mk(format!("vmov{cc}"), format!("{sreg_v}, {rt}"))
            };
        }
        if (word >> 24) & 15 == 14 {
            // VFP data processing, two-register miscellaneous forms:
            // exact mask/value pairs from the coprocessor table.
            let f64_ = cp == 11;
            let fsfx = if f64_ { "f64" } else { "f32" };
            let two = |name: &str, suffix: &str, dst: &str, src: &str| {
                mk(format!("{name}{cc}{suffix}"), format!("{dst}, {src}"))
            };
            match word & 0x0fbf_0fd0 {
                0x0eb0_0a40 | 0x0eb0_0b40 => {
                    return two(
                        "vmov",
                        &format!(".{fsfx}"),
                        if f64_ { &vd_d } else { &vd_s },
                        if f64_ { &vm_d } else { &vm_s },
                    );
                }
                0x0eb0_0ac0 | 0x0eb0_0bc0 => {
                    return two(
                        "vabs",
                        &format!(".{fsfx}"),
                        if f64_ { &vd_d } else { &vd_s },
                        if f64_ { &vm_d } else { &vm_s },
                    );
                }
                0x0eb1_0a40 | 0x0eb1_0b40 => {
                    return two(
                        "vneg",
                        &format!(".{fsfx}"),
                        if f64_ { &vd_d } else { &vd_s },
                        if f64_ { &vm_d } else { &vm_s },
                    );
                }
                0x0eb1_0ac0 | 0x0eb1_0bc0 => {
                    return two(
                        "vsqrt",
                        &format!(".{fsfx}"),
                        if f64_ { &vd_d } else { &vd_s },
                        if f64_ { &vm_d } else { &vm_s },
                    );
                }
                _ => {}
            }
            match word & 0x0fbf_0fd0 {
                0x0eb7_0ac0 => return two("vcvt", ".f64.f32", &vd_d, &vm_s),
                0x0eb7_0bc0 => return two("vcvt", ".f32.f64", &vd_s, &vm_d),
                _ => {}
            }
            if word & 0x0fbf_0f50 == 0x0eb8_0a40 || word & 0x0fbf_0f50 == 0x0eb8_0b40 {
                let sgn = if (word >> 7) & 1 == 1 { "s" } else { "u" };
                return two(
                    "vcvt",
                    &format!(".{fsfx}.{sgn}32"),
                    if f64_ { &vd_d } else { &vd_s },
                    if f64_ { &vm_d } else { &vm_s },
                );
            }
            if word & 0x0fbe_0f50 == 0x0ebc_0a40 || word & 0x0fbe_0f50 == 0x0ebc_0b40 {
                let sgn = if (word >> 16) & 1 == 1 { "s" } else { "u" };
                return two(
                    "vcvt",
                    &format!(".{sgn}32.{fsfx}"),
                    if f64_ { &vd_s } else { &vd_s },
                    if f64_ { &vm_d } else { &vm_s },
                );
            }
            // Three-register arithmetic: opcode bits 23-20, bit 6
            // selects the negated/subtract form, bit 4 must be 0.
            if (word >> 4) & 1 == 0 {
                let name = match ((word >> 20) & 15, (word >> 6) & 1) {
                    (0, 0) => "vmla",
                    (0, 1) => "vmls",
                    (1, 0) => "vnmls",
                    (1, 1) => "vnmla",
                    (2, 0) => "vmul",
                    (2, 1) => "vnmul",
                    (3, 0) => "vadd",
                    (3, 1) => "vsub",
                    (8, 0) => "vdiv",
                    _ => return None,
                };
                let (vd, vn, vm) = if f64_ {
                    (&vd_d, &vn_d, &vm_d)
                } else {
                    (&vd_s, &vn_s, &vm_s)
                };
                return mk(format!("{name}{cc}.{fsfx}"), format!("{vd}, {vn}, {vm}"));
            }
            return None;
        }
        return None;
    }
    // Generic coprocessor space (libbfd generic_coprocessor_opcodes).
    if word & 0x0ff0_0000 == 0x0c40_0000 || word & 0x0ff0_0000 == 0x0c50_0000 {
        let name = if (word >> 20) & 1 == 1 {
            "mrrc"
        } else {
            "mcrr"
        };
        return mk(
            format!("{name}{cc}"),
            format!(
                "p{cp}, #0x{:X}, {}, {}, cr{}",
                (word >> 4) & 15,
                reg((word >> 12) & 15),
                reg((word >> 16) & 15),
                word & 15
            ),
        );
    }
    if word & 0x0f00_0010 == 0x0e00_0000 {
        let opc2 = (word >> 5) & 7;
        let tail = if opc2 != 0 {
            format!(", {{{opc2}}}")
        } else {
            String::new()
        };
        return mk(
            format!("cdp{cc}"),
            format!(
                "p{cp}, #0x{:X}, cr{}, cr{}, cr{}{tail}",
                (word >> 20) & 15,
                (word >> 12) & 15,
                (word >> 16) & 15,
                word & 15
            ),
        );
    }
    if word & 0x0f10_0010 == 0x0e10_0010 {
        let rt = if word & 0x0f10_f010 == 0x0e10_f010 {
            "apsr_nzcv".to_string()
        } else {
            reg((word >> 12) & 15)
        };
        let opc2 = (word >> 5) & 7;
        let tail = if opc2 != 0 {
            format!(", {{{opc2}}}")
        } else {
            String::new()
        };
        return mk(
            format!("mrc{cc}"),
            format!(
                "p{cp}, #0x{:X}, {rt}, cr{}, cr{}{tail}",
                (word >> 21) & 7,
                (word >> 16) & 15,
                word & 15
            ),
        );
    }
    if word & 0x0f10_0010 == 0x0e00_0010 {
        let opc2 = (word >> 5) & 7;
        let tail = if opc2 != 0 {
            format!(", {{{opc2}}}")
        } else {
            String::new()
        };
        return mk(
            format!("mcr{cc}"),
            format!(
                "p{cp}, #0x{:X}, {}, cr{}, cr{}{tail}",
                (word >> 21) & 7,
                reg((word >> 12) & 15),
                (word >> 16) & 15,
                word & 15
            ),
        );
    }
    if word & 0x0e10_0000 == 0x0c00_0000 || word & 0x0e10_0000 == 0x0c10_0000 {
        let load = (word >> 20) & 1 == 1;
        let l = if (word >> 22) & 1 == 1 { "l" } else { "" };
        let base = if load { "ldc" } else { "stc" };
        let name = if cc == "2" {
            format!("{base}2{l}")
        } else {
            format!("{base}{l}{cc}")
        };
        return mk(
            name,
            format!("p{cp}, cr{}, {}", (word >> 12) & 15, fmt_coproc_addr(word)),
        );
    }
    None
}

/// Unconditional A32 space (cond 1111): NEON, preload hints,
/// barriers, `setend`/`cps`, `srs`/`rfe`, and coprocessor `2`
/// forms. Anything else is `.inst` at the usual 4-byte width.
fn decode_uncond_a32(word: u32, addr: u64) -> Option<Instruction> {
    let word_bytes = word.to_le_bytes().to_vec();
    let mk = |mnemonic: String, operands: String| {
        let mut i = Instruction::new(addr, word_bytes.clone(), &mnemonic, &operands);
        i.kind = InstrKind::Normal;
        Some(i)
    };
    if let Some(ins) = decode_neon(word, addr, "") {
        return Some(ins);
    }
    // PLD/PLDW/PLI immediate and register-offset forms: the Rt
    // field is 1111 in the load/store-shaped encodings (bfd masks).
    let preload = if word & 0xfd70_f000 == 0xf450_f000 {
        Some("pli")
    } else if word & 0xfc70_f000 == 0xf410_f000 {
        Some("pldw")
    } else if word & 0xfc70_f000 == 0xf450_f000 {
        Some("pld")
    } else {
        None
    };
    if let Some(name) = preload {
        let rn = reg((word >> 16) & 15);
        let address = if (word >> 25) & 1 == 1 {
            if (word >> 4) & 1 == 1 {
                return None;
            }
            let shifted = fmt_shifted_reg(word & 0xfff);
            if (word >> 23) & 1 == 1 {
                format!("[{rn}, {shifted}]")
            } else {
                format!("[{rn}, -{shifted}]")
            }
        } else {
            let imm = word & 0xfff;
            if imm == 0 && (word >> 23) & 1 == 1 {
                format!("[{rn}]")
            } else if (word >> 23) & 1 == 1 {
                format!("[{rn}, #0x{imm:X}]")
            } else {
                format!("[{rn}, #-0x{imm:X}]")
            }
        };
        return mk(name.to_string(), address);
    }
    // Barriers and CLREX share the F57FF0xx template.
    if word == 0xf57f_f01f {
        return mk("clrex".to_string(), String::new());
    }
    let barrier = match word & 0xffff_fff0 {
        0xf57f_f050 => Some("dmb"),
        0xf57f_f040 => Some("dsb"),
        0xf57f_f060 => Some("isb"),
        _ => None,
    };
    if let Some(name) = barrier {
        let operands = if name == "isb" && word & 15 != 15 {
            format!("#0x{:X}", word & 15)
        } else {
            barrier_option(word & 15)
        };
        return mk(name.to_string(), operands);
    }
    if word & 0xffff_fc00 == 0xf101_0000 {
        return mk(
            "setend".to_string(),
            if (word >> 9) & 1 == 1 { "be" } else { "le" }.to_string(),
        );
    }
    // CPS: imask bits 8-6 are a/i/f, bit 5 (with-mode forms) keeps
    // the mode in bits 4-0.
    let cps_flags = |w: u32| -> String {
        let mut f = String::new();
        if (w >> 8) & 1 == 1 {
            f.push('a');
        }
        if (w >> 7) & 1 == 1 {
            f.push('i');
        }
        if (w >> 6) & 1 == 1 {
            f.push('f');
        }
        f
    };
    if word & 0xffff_fe3f == 0xf108_0000 || word & 0xffff_fe20 == 0xf10a_0000 {
        let flags = cps_flags(word);
        let ops = if word & 0xffff_fe3f == 0xf108_0000 {
            flags
        } else {
            format!("{flags}, #0x{:X}", word & 31)
        };
        return mk("cpsie".to_string(), ops);
    }
    if word & 0xffff_fe3f == 0xf10c_0000 || word & 0xffff_fe20 == 0xf10e_0000 {
        let flags = cps_flags(word);
        let ops = if word & 0xffff_fe3f == 0xf10c_0000 {
            flags
        } else {
            format!("{flags}, #0x{:X}", word & 31)
        };
        return mk("cpsid".to_string(), ops);
    }
    if word & 0xfff1_fe20 == 0xf100_0000 {
        return mk("cps".to_string(), format!("#0x{:X}", word & 31));
    }
    // SRS/RFE (ARMv6): suffix from P (bit 24) and U (bit 23).
    if word & 0xfe5f_ffc0 == 0xf84d_0500 {
        let p = (word >> 24) & 1;
        let u = (word >> 23) & 1;
        let mode = match (p, u) {
            (1, 0) => "srsdb",
            (0, 1) => "srsia",
            _ => return None,
        };
        let bang = if (word >> 21) & 1 == 1 { "!" } else { "" };
        return mk(
            mode.to_string(),
            format!("{}{bang}, #0x{:X}", reg((word >> 16) & 15), word & 31),
        );
    }
    if word & 0xfe50_ffff == 0xf810_0a00 {
        let name = format!(
            "rfe{}{}",
            if (word >> 23) & 1 == 1 { "i" } else { "d" },
            if (word >> 24) & 1 == 1 { "b" } else { "a" }
        );
        let bang = if (word >> 21) & 1 == 1 { "!" } else { "" };
        return mk(name, format!("{}{bang}", reg((word >> 16) & 15)));
    }
    // Coprocessor `2` forms share the generic decoder.
    if (word >> 25) & 7 == 0b110 || (word >> 24) & 15 == 0b1110 {
        return decode_coproc(word, addr, "2", false);
    }
    None
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let word_bytes = word.to_le_bytes().to_vec();
    let mk = |mnemonic: String, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word_bytes.clone(), &mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let cond = (word >> 28) & 15;
    let cc = COND[cond as usize];

    // BX / BLX register.
    if word & 0x0fff_fff0 == 0x012f_ff10 || word & 0x0fff_fff0 == 0x012f_ff30 {
        let rm = reg(word & 15);
        if word & 0x0fff_fff0 == 0x012f_ff30 {
            return mk(format!("blx{cc}"), rm, InstrKind::Call, None);
        }
        let kind = if word & 15 == 14 {
            InstrKind::Ret
        } else {
            InstrKind::Jump
        };
        return mk(format!("bx{cc}"), rm, kind, None);
    }

    // Universal nop: `mov r0, r0`.
    if word == 0xe1a0_0000 {
        return mk("nop".to_string(), String::new(), InstrKind::Nop, None);
    }

    // DBG is the hint-space form with bits 7-4 = 1111 (option in 3-0).
    if cond != 15 && word & 0x0fff_fff0 == 0x0320_f0f0 {
        return mk(
            format!("dbg{cc}"),
            format!("#0x{:X}", word & 15),
            InstrKind::Normal,
            None,
        );
    }

    // Hint space: cond 0011 0010 0000 1111 0000 imm8 (NOP/YIELD/WFE/...).
    if cond != 15 && word & 0x0fff_ff00 == 0x0320_f000 {
        let hint = word & 0xff;
        let name = match hint {
            0 => "nop",
            1 => "yield",
            2 => "wfe",
            3 => "wfi",
            4 => "sev",
            5 => "sevl",
            _ => "hint",
        };
        let operands = if hint > 5 {
            format!("#0x{hint:X}")
        } else {
            String::new()
        };
        let kind = if hint == 0 {
            InstrKind::Nop
        } else {
            InstrKind::Normal
        };
        return mk(format!("{name}{cc}"), operands, kind, None);
    }

    // MOVW / MOVT wide immediates (test opcodes with S clear).
    let top8 = (word >> 20) & 0xff;
    if cond != 15 && (top8 == 0x30 || top8 == 0x34) {
        let imm16 = ((word >> 4) & 0xf000) | (word & 0xfff);
        let name = if top8 == 0x30 { "movw" } else { "movt" };
        return mk(
            format!("{name}{cc}"),
            format!("{}, #0x{imm16:X}", reg((word >> 12) & 15)),
            InstrKind::Normal,
            None,
        );
    }

    // Integer divide and USAD8 (ARMv7VE / ARMv6): these sit in the
    // load/store-shaped miscellaneous space, bits 7-4 = 0001.
    if cond != 15 && word & 0x0ff0_f0f0 == 0x0710_f010 {
        return mk(
            format!("sdiv{cc}"),
            format!(
                "{}, {}, {}",
                reg((word >> 16) & 15),
                reg(word & 15),
                reg((word >> 8) & 15)
            ),
            InstrKind::Normal,
            None,
        );
    }
    if cond != 15 && word & 0x0ff0_f0f0 == 0x0730_f010 {
        return mk(
            format!("udiv{cc}"),
            format!(
                "{}, {}, {}",
                reg((word >> 16) & 15),
                reg(word & 15),
                reg((word >> 8) & 15)
            ),
            InstrKind::Normal,
            None,
        );
    }
    if cond != 15 && word & 0x0ff0_f0f0 == 0x0780_f010 {
        return mk(
            format!("usad8{cc}"),
            format!(
                "{}, {}, {}",
                reg((word >> 16) & 15),
                reg(word & 15),
                reg((word >> 8) & 15)
            ),
            InstrKind::Normal,
            None,
        );
    }
    if cond != 15 && word & 0x0ff0_00f0 == 0x0780_0010 {
        return mk(
            format!("usada8{cc}"),
            format!(
                "{}, {}, {}, {}",
                reg((word >> 16) & 15),
                reg(word & 15),
                reg((word >> 8) & 15),
                reg((word >> 12) & 15)
            ),
            InstrKind::Normal,
            None,
        );
    }

    // B / BL, and BLX immediate (cond == 15, bit 24 is H).
    if (word >> 25) & 7 == 0b101 {
        let imm = sx((word & 0x00ff_ffff) as u64, 24) * 4;
        if cond == 15 {
            let target = (addr as i64 + 8 + imm + (((word >> 24) & 1) as i64) * 2) as u64;
            return mk(
                "blx".to_string(),
                format!("0x{target:X}"),
                InstrKind::Call,
                Some(target),
            );
        }
        let target = (addr as i64 + 8 + imm) as u64;
        let link = (word >> 24) & 1 == 1;
        let (m, kind) = if link {
            (format!("bl{cc}"), InstrKind::Call)
        } else if cond == 14 {
            ("b".to_string(), InstrKind::Jump)
        } else {
            (format!("b{cc}"), InstrKind::CondJump)
        };
        return mk(m, format!("0x{target:X}"), kind, Some(target));
    }

    // SVC (formerly SWI): 1111 in bits 27-24, imm24.
    if cond != 15 && (word >> 24) & 0xf == 0xf {
        return mk(
            format!("svc{cc}"),
            format!("#0x{:X}", word & 0x00ff_ffff),
            InstrKind::Normal,
            None,
        );
    }

    // Coprocessor space: bits 27-25 = 110 (load/store coprocessor,
    // MCRR/MRRC) or bits 27-24 = 1110 (CDP/MCR/MRC, VFP data
    // processing and transfers). Cond 1111 here is the `2` forms,
    // handled with the rest of the unconditional space below.
    if cond != 15 && ((word >> 25) & 7 == 0b110 || (word >> 24) & 15 == 0b1110) {
        return decode_coproc(word, addr, cc, true);
    }

    // Remaining unconditional (cond == 15) encodings: NEON,
    // preloads, barriers, system hints and coprocessor `2` forms.
    if cond == 15 {
        return decode_uncond_a32(word, addr);
    }

    // Block transfer: LDM / STM, with the sp idioms named push/pop.
    if (word >> 25) & 7 == 0b100 {
        let p = (word >> 24) & 1 == 1;
        let u = (word >> 23) & 1 == 1;
        let s_bit = (word >> 22) & 1 == 1;
        let w = (word >> 21) & 1 == 1;
        let l = (word >> 20) & 1 == 1;
        let rn = (word >> 16) & 15;
        let list = (word & 0xffff) as u16;
        let list_str = reg_list(list);
        let loads_pc = l && list & (1 << 15) != 0;
        if rn == 13 && w && ((p && !u && !l) || (!p && u && l)) {
            let (m, kind) = if l {
                (
                    "pop",
                    if loads_pc {
                        InstrKind::Ret
                    } else {
                        InstrKind::Normal
                    },
                )
            } else {
                ("push", InstrKind::Normal)
            };
            let suffix = if s_bit { "^" } else { "" };
            return mk(
                format!("{m}{cc}"),
                format!("{list_str}{suffix}"),
                kind,
                None,
            );
        }
        let mode = match (p, u) {
            (false, true) => "ia",
            (true, true) => "ib",
            (false, false) => "da",
            (true, false) => "db",
        };
        let m = format!("{}{mode}{cc}", if l { "ldm" } else { "stm" });
        let suffix = if s_bit { "^" } else { "" };
        let bang = if w { "!" } else { "" };
        let kind = if loads_pc {
            InstrKind::Ret
        } else {
            InstrKind::Normal
        };
        return mk(
            m,
            format!("{}{bang}, {list_str}{suffix}", reg(rn)),
            kind,
            None,
        );
    }

    // Load/store word and byte, immediate or register offset.
    if (word >> 26) & 3 == 0b01 {
        let i = (word >> 25) & 1 == 1;
        let p = (word >> 24) & 1 == 1;
        let u = (word >> 23) & 1 == 1;
        let b = (word >> 22) & 1 == 1;
        let w = (word >> 21) & 1 == 1;
        let l = (word >> 20) & 1 == 1;
        let rn = reg((word >> 16) & 15);
        let rd = reg((word >> 12) & 15);
        if i && (word >> 4) & 1 == 1 {
            return None;
        }
        let offset = if i {
            let shifted = fmt_shifted_reg(word & 0xfff);
            if u { shifted } else { format!("-{shifted}") }
        } else {
            let imm = word & 0xfff;
            if u || imm == 0 {
                format!("0x{imm:X}")
            } else {
                format!("-0x{imm:X}")
            }
        };
        let hash = if i { "" } else { "#" };
        let address = if p {
            let bang = if w { "!" } else { "" };
            if !i && word & 0xfff == 0 {
                format!("[{rn}]{bang}")
            } else {
                format!("[{rn}, {hash}{offset}]{bang}")
            }
        } else {
            format!("[{rn}], {hash}{offset}")
        };
        let m = format!(
            "{}{}{cc}",
            if l { "ldr" } else { "str" },
            if b { "b" } else { "" }
        );
        return mk(m, format!("{rd}, {address}"), InstrKind::Normal, None);
    }

    // Data processing.
    if (word >> 26) & 3 == 0 {
        let imm = (word >> 25) & 1 == 1;
        // Register operand2 with bits 7 and 4 set is the multiply /
        // extra load-store space, not data processing.
        if !imm && (word >> 4) & 1 == 1 && (word >> 7) & 1 == 1 {
            let sh = (word >> 5) & 3;
            if sh == 0 {
                // Bits 7-4 == 1001: MUL/MLA, long multiply, MLS, SWP.
                let top = (word >> 20) & 0xff;
                let rm = reg(word & 15);
                let rs = reg((word >> 8) & 15);
                let f_lo = reg((word >> 12) & 15);
                let f_hi = reg((word >> 16) & 15);
                let s_sfx = if (word >> 20) & 1 == 1 { "s" } else { "" };
                if top >> 3 == 0b00001 {
                    let name = match ((word >> 22) & 1, (word >> 21) & 1) {
                        (0, 0) => "umull",
                        (0, 1) => "umlal",
                        (1, 0) => "smull",
                        _ => "smlal",
                    };
                    return mk(
                        format!("{name}{cc}{s_sfx}"),
                        format!("{f_lo}, {f_hi}, {rm}, {rs}"),
                        InstrKind::Normal,
                        None,
                    );
                }
                if top >> 3 == 0b00010 {
                    if top & 3 != 0 {
                        return None;
                    }
                    let name = if (word >> 22) & 1 == 1 { "swpb" } else { "swp" };
                    return mk(
                        format!("{name}{cc}"),
                        format!("{f_lo}, {rm}, [{f_hi}]"),
                        InstrKind::Normal,
                        None,
                    );
                }
                if top == 0x06 {
                    return mk(
                        format!("mls{cc}"),
                        format!("{f_hi}, {rm}, {rs}, {f_lo}"),
                        InstrKind::Normal,
                        None,
                    );
                }
                if top >> 1 <= 1 {
                    let operands = if (word >> 21) & 1 == 1 {
                        format!("{f_hi}, {rm}, {rs}, {f_lo}")
                    } else {
                        format!("{f_hi}, {rm}, {rs}")
                    };
                    let name = if (word >> 21) & 1 == 1 { "mla" } else { "mul" };
                    return mk(
                        format!("{name}{cc}{s_sfx}"),
                        operands,
                        InstrKind::Normal,
                        None,
                    );
                }
                return None;
            }
            // Extra load/store: bits 7-4 == 1SH1 (halfword, signed, double).
            let p = (word >> 24) & 1 == 1;
            let u = (word >> 23) & 1 == 1;
            let i_bit = (word >> 22) & 1 == 1;
            let w = (word >> 21) & 1 == 1;
            let l = (word >> 20) & 1 == 1;
            let rn = reg((word >> 16) & 15);
            let rd_n = (word >> 12) & 15;
            let rd = reg(rd_n);
            let name = match (sh, l) {
                (1, false) => "strh",
                (1, true) => "ldrh",
                (2, true) => "ldrsb",
                (3, true) => "ldrsh",
                (2, false) => "ldrd",
                _ => "strd",
            };
            let offset = if i_bit {
                let imm8 = ((word >> 4) & 0xf0) | (word & 0xf);
                if u {
                    format!("0x{imm8:X}")
                } else {
                    format!("-0x{imm8:X}")
                }
            } else {
                let rm = reg(word & 15);
                if u { rm } else { format!("-{rm}") }
            };
            let address = if p {
                let bang = if w { "!" } else { "" };
                let imm8 = ((word >> 4) & 0xf0) | (word & 0xf);
                if i_bit && imm8 == 0 {
                    format!("[{rn}]{bang}")
                } else if i_bit {
                    format!("[{rn}, #{offset}]{bang}")
                } else {
                    format!("[{rn}, {offset}]{bang}")
                }
            } else if i_bit {
                format!("[{rn}], #{offset}")
            } else {
                format!("[{rn}], {offset}")
            };
            let operands = if matches!(name, "ldrd" | "strd") && rd_n % 2 == 0 && rd_n < 15 {
                format!("{rd}, {}, {address}", reg(rd_n + 1))
            } else {
                format!("{rd}, {address}")
            };
            return mk(format!("{name}{cc}"), operands, InstrKind::Normal, None);
        }
        let opcode = (word >> 21) & 15;
        let s = (word >> 20) & 1 == 1;
        // Test opcodes with S clear are the hint / MRS / MSR space.
        if (8..=11).contains(&opcode) && !s {
            return None;
        }
        let rn = reg((word >> 16) & 15);
        let rd = reg((word >> 12) & 15);
        let op2 = fmt_op2(word);
        const NAMES: [&str; 16] = [
            "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq", "cmp", "cmn",
            "orr", "mov", "bic", "mvn",
        ];
        let base = NAMES[opcode as usize];
        let (operands, kind) = match opcode {
            8..=11 => (format!("{rn}, {op2}"), InstrKind::Normal),
            13 | 15 => {
                let kind = if opcode == 13 && (word >> 12) & 15 == 15 {
                    InstrKind::Ret
                } else {
                    InstrKind::Normal
                };
                (format!("{rd}, {op2}"), kind)
            }
            _ => (format!("{rd}, {rn}, {op2}"), InstrKind::Normal),
        };
        let sfx = if s && !(8..=11).contains(&opcode) {
            "s"
        } else {
            ""
        };
        return mk(format!("{base}{cc}{sfx}"), operands, kind, None);
    }

    None
}

/// ARM-state (A32) linear sweep from `base`: fixed 4-byte instructions,
/// undecodable words and a trailing partial word stay honest (`.inst` /
/// `db`). This always starts in ARM state; Thumb code is decoded by
/// [`sweep_thumb`] instead - callers pick the state from the ELF header
/// (e.g. a Thumb entry point / `$t` mapping symbol) before sweeping.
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
        let addr = base + off as u64;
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
    if off < bytes.len() {
        out.push(Instruction::new(
            base + off as u64,
            bytes[off..].to_vec(),
            "db",
            &bytes[off..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    out
}

/// ThumbExpandImm (ARMv7-M ARM, DDI0403, "Modified immediate constants
/// in Thumb instructions"): the 12-bit field `i:imm3:imm8` is not a
/// plain number. The top bits `i:imm3:a` (`a` = imm8 bit 7) select a
/// replication of the byte imm8, or a rotation of `0x80|imm8[6:0]`.
fn thumb_expand_imm(i: u32, imm3: u32, imm8: u32) -> u32 {
    let ctrl = (i << 4) | (imm3 << 1) | (imm8 >> 7);
    match ctrl {
        0..=1 => imm8,
        2..=3 => imm8 | (imm8 << 16),
        4..=5 => (imm8 << 8) | (imm8 << 24),
        6..=7 => imm8 * 0x0101_0101,
        _ => (0x80 | (imm8 & 0x7f)).rotate_right(ctrl),
    }
}

/// Shifted register operand for the Thumb-2 shifted-register forms:
/// `Rm{, lsl #n}`, with LSR/ASR #0 meaning 32 and ROR #0 meaning RRX.
fn fmt_thumb_shift(rm: u32, amt: u32, stype: u32) -> String {
    let rm = reg(rm);
    let name = ["lsl", "lsr", "asr", "ror"][stype as usize];
    match (stype, amt) {
        (0, 0) => rm,
        (3, 0) => format!("{rm}, rrx"),
        (1, 0) | (2, 0) => format!("{rm}, {name} #32"),
        _ => format!("{rm}, {name} #{amt}"),
    }
}

/// Data-processing opcode in bits 8-5 of the first halfword, shared by
/// the modified-immediate and shifted-register encodings (ARMv7-M
/// ARM, Tables A5-10 and A5-14). Values not listed here (the PKH
/// space, 0101/0111/1001/1100/1111) are outside the subset.
fn thumb_dp_base(op: u32) -> Option<&'static str> {
    Some(match op {
        0 => "and",
        1 => "bic",
        2 => "orr",
        3 => "orn",
        4 => "eor",
        8 => "add",
        10 => "adc",
        11 => "sbc",
        13 => "sub",
        14 => "rsb",
        _ => return None,
    })
}

/// Suffix for a flag-setting wide data-processing mnemonic: `adds.w`.
fn thumb_sfx(s: u32) -> &'static str {
    if s == 1 { "s.w" } else { ".w" }
}

fn decode_thumb(word: u16, addr: u64) -> Option<Instruction> {
    let word_bytes = word.to_le_bytes().to_vec();
    let mk = |mnemonic: String, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word_bytes.clone(), &mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };

    // PUSH / POP: 1011 010R / 1011 110R, register list in bits 7-0,
    // R adding lr (push) or pc (pop); bit 11 selects pop.
    if word & 0xf600 == 0xb400 {
        let pop = word & 0x0800 != 0;
        let mut regs: Vec<String> = (0..8)
            .filter(|i| (word >> i) & 1 == 1)
            .map(|i| reg(i as u32))
            .collect();
        if word & 0x0100 != 0 {
            regs.push(if pop {
                "pc".to_string()
            } else {
                "lr".to_string()
            });
        }
        let kind = if pop && word & 0x0100 != 0 {
            InstrKind::Ret
        } else {
            InstrKind::Normal
        };
        let m = if pop { "pop" } else { "push" };
        return mk(
            m.to_string(),
            format!("{{{}}}", regs.join(", ")),
            kind,
            None,
        );
    }

    // High-register operations and BX/BLX: 010001 op H1 H2 Rm Rd.
    if word >> 10 == 0b010001 {
        let op = (word >> 8) & 3;
        let rm = (((word >> 6) & 1) << 3) | ((word >> 3) & 7);
        let rd = (((word >> 7) & 1) << 3) | (word & 7);
        if op == 3 {
            if word & 7 != 0 {
                return None;
            }
            let kind = if rm == 14 {
                InstrKind::Ret
            } else {
                InstrKind::Jump
            };
            let rm = reg(rm as u32);
            if word & 0x0080 != 0 {
                return mk("blx".to_string(), rm, InstrKind::Call, None);
            }
            return mk("bx".to_string(), rm, kind, None);
        }
        let m = ["add", "cmp", "mov"][op as usize];
        return mk(
            m.to_string(),
            format!("{}, {}", reg(rd as u32), reg(rm as u32)),
            InstrKind::Normal,
            None,
        );
    }

    // Immediate mov/cmp/add/sub: 001 op Rd imm8.
    if word >> 13 == 0b001 {
        let op = (word >> 11) & 3;
        let rdn = reg(((word >> 8) & 7) as u32);
        let imm = word & 0xff;
        let (m, operands) = match op {
            0 => ("movs", format!("{rdn}, #0x{imm:X}")),
            1 => ("cmp", format!("{rdn}, #0x{imm:X}")),
            2 => ("adds", format!("{rdn}, {rdn}, #0x{imm:X}")),
            _ => ("subs", format!("{rdn}, {rdn}, #0x{imm:X}")),
        };
        return mk(m.to_string(), operands, InstrKind::Normal, None);
    }

    // Add/subtract register or imm3: 00011 I op Rm/imm3 Rn Rd.
    if word >> 11 == 0b00011 {
        let rd = reg((word & 7) as u32);
        let rn = reg(((word >> 3) & 7) as u32);
        let src = if (word >> 10) & 1 == 1 {
            format!("#0x{:X}", (word >> 6) & 7)
        } else {
            reg(((word >> 6) & 7) as u32)
        };
        let m = if (word >> 9) & 1 == 1 { "subs" } else { "adds" };
        return mk(
            m.to_string(),
            format!("{rd}, {rn}, {src}"),
            InstrKind::Normal,
            None,
        );
    }

    // Shifted moves: 000 op imm5 Rm Rd (op 3 is the form above).
    if word >> 13 == 0b000 {
        let op = (word >> 11) & 3;
        let imm5 = (word >> 6) & 31;
        let rm = reg(((word >> 3) & 7) as u32);
        let rd = reg((word & 7) as u32);
        if op == 0 && imm5 == 0 {
            return mk(
                "movs".to_string(),
                format!("{rd}, {rm}"),
                InstrKind::Normal,
                None,
            );
        }
        let amt = if (op == 1 || op == 2) && imm5 == 0 {
            32
        } else {
            imm5
        };
        let m = ["lsls", "lsrs", "asrs"][op as usize];
        return mk(
            m.to_string(),
            format!("{rd}, {rm}, #{amt}"),
            InstrKind::Normal,
            None,
        );
    }

    // Conditional branch and SVC: 1101 cond imm8.
    if word >> 12 == 0xd {
        let cond = (word >> 8) & 15;
        if cond == 15 {
            return mk(
                "svc".to_string(),
                format!("#0x{:X}", word & 0xff),
                InstrKind::Normal,
                None,
            );
        }
        if cond == 14 {
            return None;
        }
        let target = (addr as i64 + 4 + sx((word & 0xff) as u64, 8) * 2) as u64;
        return mk(
            format!("b{}", COND[cond as usize]),
            format!("0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
        );
    }

    // Unconditional branch: 11100 imm11.
    if word >> 11 == 0b11100 {
        let target = (addr as i64 + 4 + sx((word & 0x7ff) as u64, 11) * 2) as u64;
        return mk(
            "b".to_string(),
            format!("0x{target:X}"),
            InstrKind::Jump,
            Some(target),
        );
    }

    // PC-relative load: 01001 Rd imm8 (literal at Align(PC,4) + imm8*4).
    if word >> 11 == 0b01001 {
        let rd = reg(((word >> 8) & 7) as u32);
        let imm = (word & 0xff) as u64 * 4;
        let lit = ((addr + 4) & !3) + imm;
        let mut i = Instruction::new(
            addr,
            word_bytes.clone(),
            "ldr",
            &format!("{rd}, [pc, #0x{imm:X}]"),
        );
        i.rip_target = Some(lit);
        return Some(i);
    }

    // ADR (pc- or sp-relative): 10100 / 10101 Rd imm8.
    if word >> 11 == 0b10100 {
        let rd = reg(((word >> 8) & 7) as u32);
        let target = ((addr + 4) & !3) + (word & 0xff) as u64 * 4;
        return mk(
            "adr".to_string(),
            format!("{rd}, 0x{target:X}"),
            InstrKind::Normal,
            Some(target),
        );
    }
    if word >> 11 == 0b10101 {
        let rd = reg(((word >> 8) & 7) as u32);
        let imm = (word & 0xff) as u64 * 4;
        return mk(
            "add".to_string(),
            format!("{rd}, sp, #0x{imm:X}"),
            InstrKind::Normal,
            None,
        );
    }

    // Adjust sp: 1011 0000 x imm7 (x = subtract).
    if word & 0xff00 == 0xb000 {
        let imm = (word & 0x7f) as u64 * 4;
        let name = if word & 0x80 != 0 { "sub" } else { "add" };
        return mk(
            name.to_string(),
            format!("sp, #0x{imm:X}"),
            InstrKind::Normal,
            None,
        );
    }

    // Register-offset load/store: 0101 op Rm Rn Rd.
    if word >> 12 == 0b0101 {
        const NAMES: [&str; 8] = [
            "str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh",
        ];
        let name = NAMES[((word >> 9) & 7) as usize];
        let rm = reg(((word >> 6) & 7) as u32);
        let rn = reg(((word >> 3) & 7) as u32);
        let rd = reg((word & 7) as u32);
        return mk(
            name.to_string(),
            format!("{rd}, [{rn}, {rm}]"),
            InstrKind::Normal,
            None,
        );
    }

    // Immediate-offset word/byte load/store: 011 B L imm5 Rn Rd.
    if word >> 13 == 0b011 {
        let byte = (word >> 12) & 1 == 1;
        let load = (word >> 11) & 1 == 1;
        let imm = ((word >> 6) & 31) as u64 * if byte { 1 } else { 4 };
        let rn = reg(((word >> 3) & 7) as u32);
        let rd = reg((word & 7) as u32);
        let name = match (byte, load) {
            (false, false) => "str",
            (false, true) => "ldr",
            (true, false) => "strb",
            _ => "ldrb",
        };
        let address = if imm == 0 {
            format!("[{rn}]")
        } else {
            format!("[{rn}, #0x{imm:X}]")
        };
        return mk(
            name.to_string(),
            format!("{rd}, {address}"),
            InstrKind::Normal,
            None,
        );
    }

    // Immediate-offset halfword load/store: 1000 L imm5 Rn Rd.
    if word >> 12 == 0b1000 {
        let load = (word >> 11) & 1 == 1;
        let imm = ((word >> 6) & 31) as u64 * 2;
        let rn = reg(((word >> 3) & 7) as u32);
        let rd = reg((word & 7) as u32);
        let address = if imm == 0 {
            format!("[{rn}]")
        } else {
            format!("[{rn}, #0x{imm:X}]")
        };
        return mk(
            if load { "ldrh" } else { "strh" }.to_string(),
            format!("{rd}, {address}"),
            InstrKind::Normal,
            None,
        );
    }

    // SP-relative load/store: 1001 L Rd imm8.
    if word >> 12 == 0b1001 {
        let load = (word >> 11) & 1 == 1;
        let rd = reg(((word >> 8) & 7) as u32);
        let imm = (word & 0xff) as u64 * 4;
        let address = if imm == 0 {
            "[sp]".to_string()
        } else {
            format!("[sp, #0x{imm:X}]")
        };
        return mk(
            if load { "ldr" } else { "str" }.to_string(),
            format!("{rd}, {address}"),
            InstrKind::Normal,
            None,
        );
    }

    // ALU ops on registers: 010000 op Rm Rdn.
    if word >> 10 == 0b010000 {
        const NAMES: [&str; 16] = [
            "ands", "eors", "lsls", "lsrs", "asrs", "adcs", "sbcs", "rors", "tst", "rsbs", "cmp",
            "cmn", "orrs", "muls", "bics", "mvns",
        ];
        let op = ((word >> 6) & 15) as usize;
        let rm = reg(((word >> 3) & 7) as u32);
        let rdn = reg((word & 7) as u32);
        let operands = if op == 13 {
            format!("{rdn}, {rm}, {rdn}")
        } else {
            format!("{rdn}, {rm}")
        };
        return mk(NAMES[op].to_string(), operands, InstrKind::Normal, None);
    }

    // Load/store multiple: 1100 L Rn reglist8.
    if word >> 12 == 0b1100 {
        let load = (word >> 11) & 1 == 1;
        let rn_n = ((word >> 8) & 7) as u32;
        let rn = reg(rn_n);
        let list = (word & 0xff) as u16;
        let bang = if load || (list >> rn_n) & 1 == 0 {
            "!"
        } else {
            ""
        };
        return mk(
            if load { "ldm" } else { "stm" }.to_string(),
            format!("{rn}{bang}, {}", reg_list(list)),
            InstrKind::Normal,
            None,
        );
    }

    None
}

/// Wide branches (second halfword bits 15-14 = `11` for BL/BLX,
/// `10` for B.W/B<cond>.W; bit 12 splits the pair). The Thumb PC
/// reads as `addr + 4`, so targets are `addr + 4 + offset` (BLX
/// also aligns down to 4). Offsets (ARMv7-M ARM, "Branches and
/// miscellaneous control"): 25-bit `S:I1:I2:imm10:imm11:`0`` for
/// BL/BLX/B.W, with I1/I2 the J1/J2 bits inverted-xored with S;
/// the conditional form is 21-bit `S:J1:J2:imm6:imm11:`0`` with
/// J1/J2 used directly. Cond 1110/1111 in the conditional form is
/// the miscellaneous-control space.
fn thumb_branch(first: u16, second: u16, addr: u64) -> Option<Instruction> {
    let mut bytes = first.to_le_bytes().to_vec();
    bytes.extend(second.to_le_bytes());
    let s = ((first >> 10) & 1) as u64;
    let j1 = ((second >> 13) & 1) as u64;
    let j2 = ((second >> 11) & 1) as u64;
    let i1 = (!((j1 ^ s) & 1)) & 1;
    let i2 = (!((j2 ^ s) & 1)) & 1;
    let wide_imm = (s << 24)
        | (i1 << 23)
        | (i2 << 22)
        | (((first & 0x03ff) as u64) << 12)
        | (((second & 0x07ff) as u64) << 1);
    let out = |bytes: Vec<u8>, mnemonic: &str, kind: InstrKind, target: u64| {
        let mut i = Instruction::new(addr, bytes, mnemonic, &format!("0x{target:X}"));
        i.kind = kind;
        i.target = Some(target);
        Some(i)
    };
    if (second >> 14) & 3 == 0b11 {
        let offset = sx(wide_imm, 25);
        if (second >> 12) & 1 == 1 {
            let target = (addr as i64 + 4 + offset) as u64;
            return out(bytes, "bl", InstrKind::Call, target);
        }
        if second & 1 != 0 {
            return None;
        }
        let target = ((addr as i64 + 4 + offset) & !3) as u64;
        return out(bytes, "blx", InstrKind::Call, target);
    }
    if (second >> 12) & 1 == 1 {
        let target = (addr as i64 + 4 + sx(wide_imm, 25)) as u64;
        return out(bytes, "b.w", InstrKind::Jump, target);
    }
    let cond = (first >> 6) & 15;
    if cond >= 14 {
        return None;
    }
    // The conditional form's J1/J2 are offset bits 19/18 directly,
    // unlike the inverted-xor I1/I2 of the 25-bit forms above.
    let imm = (s << 20)
        | (j1 << 19)
        | (j2 << 18)
        | (((first & 0x003f) as u64) << 12)
        | (((second & 0x07ff) as u64) << 1);
    let target = (addr as i64 + 4 + sx(imm, 21)) as u64;
    out(
        bytes,
        &format!("b{}.w", COND[cond as usize]),
        InstrKind::CondJump,
        target,
    )
}

/// One complete Thumb-2 wide instruction (first halfword top bits
/// 11101/11110/11111 plus its second halfword). Encoding groups
/// follow the ARMv7-M ARM 32-bit Thumb encoding tables (DDI0403,
/// A5): 11101 = load/store multiple, dual and shifted-register
/// data processing; 11110 = immediate data processing, branches
/// and miscellaneous control; 11111 = single load/store and
/// register data processing. Anything else returns `None`, and the
/// sweep emits a 4-byte `.inst`.
fn decode_thumb2(first: u16, second: u16, addr: u64) -> Option<Instruction> {
    let mut bytes = first.to_le_bytes().to_vec();
    bytes.extend(second.to_le_bytes());
    let mk = |mnemonic: String, operands: String, kind: InstrKind| {
        let mut i = Instruction::new(addr, bytes.clone(), &mnemonic, &operands);
        i.kind = kind;
        Some(i)
    };
    match first >> 11 {
        0b11101 => {
            match (first >> 9) & 3 {
                // Data processing (shifted register): 11101 01 op S Rn,
                // 0 imm3 Rd imm2 type Rm.
                0b01 => {
                    if second >> 15 != 0 {
                        return None;
                    }
                    let op = (first >> 5) & 15;
                    let base = thumb_dp_base(op as u32)?;
                    let s = (first >> 4) & 1;
                    let rn = (first & 15) as u32;
                    let rd = ((second >> 8) & 15) as u32;
                    let rm = (second & 15) as u32;
                    let amt = (((second >> 12) & 7) << 2) | ((second >> 6) & 3);
                    let stype = (second >> 4) & 3;
                    let shifted = fmt_thumb_shift(rm, amt as u32, stype as u32);
                    if rd == 15 && s == 1 {
                        let test = match op {
                            0 => Some("tst.w"),
                            4 => Some("teq.w"),
                            8 => Some("cmn.w"),
                            13 => Some("cmp.w"),
                            _ => None,
                        };
                        if let Some(t) = test {
                            return mk(
                                t.to_string(),
                                format!("{}, {shifted}", reg(rn)),
                                InstrKind::Normal,
                            );
                        }
                    }
                    if rn == 15 && op == 2 {
                        // Shifted MOV is the LSL/LSR/ASR/ROR/RRX alias.
                        if stype == 0 && amt == 0 {
                            return mk(
                                format!("mov{}", thumb_sfx(s as u32)),
                                format!("{}, {shifted}", reg(rd)),
                                InstrKind::Normal,
                            );
                        }
                        if stype == 3 && amt == 0 {
                            return mk(
                                format!("rrx{}", thumb_sfx(s as u32)),
                                format!("{}, {}", reg(rd), reg(rm)),
                                InstrKind::Normal,
                            );
                        }
                        let amt = if (stype == 1 || stype == 2) && amt == 0 {
                            32
                        } else {
                            amt
                        };
                        let name = ["lsl", "lsr", "asr", "ror"][stype as usize];
                        return mk(
                            format!("{name}{}", thumb_sfx(s as u32)),
                            format!("{}, {}, #{amt}", reg(rd), reg(rm)),
                            InstrKind::Normal,
                        );
                    }
                    if rn == 15 && op == 3 {
                        return mk(
                            format!("mvn{}", thumb_sfx(s as u32)),
                            format!("{}, {shifted}", reg(rd)),
                            InstrKind::Normal,
                        );
                    }
                    mk(
                        format!("{base}{}", thumb_sfx(s as u32)),
                        format!("{}, {}, {shifted}", reg(rd), reg(rn)),
                        InstrKind::Normal,
                    )
                }
                // Load/store multiple (bit 6 clear) and dual (bit 6 set):
                // 11101 00 P U x W L Rn, reglist16 / Rt Rt2 imm8x4.
                // SRS/RFE share this space with fixed templates.
                0b00 => {
                    let given = ((first as u32) << 16) | second as u32;
                    if given & 0xffd0_ffe0 == 0xe800_c000 || given & 0xffd0_ffe0 == 0xe980_c000 {
                        let mode = if given & 0xffd0_ffe0 == 0xe800_c000 {
                            "srsdb"
                        } else {
                            "srsia"
                        };
                        let bang = if (given >> 21) & 1 == 1 { "!" } else { "" };
                        return mk(
                            mode.to_string(),
                            format!("{}{bang}, #0x{:X}", reg((given >> 16) & 15), given & 31),
                            InstrKind::Normal,
                        );
                    }
                    if given & 0xffd0_ffff == 0xe990_c000 || given & 0xffd0_ffff == 0xe810_c000 {
                        let name = if given & 0xffd0_ffff == 0xe990_c000 {
                            "rfeia"
                        } else {
                            "rfedb"
                        };
                        let bang = if (given >> 21) & 1 == 1 { "!" } else { "" };
                        return mk(
                            name.to_string(),
                            format!("{}{bang}", reg((given >> 16) & 15)),
                            InstrKind::Normal,
                        );
                    }
                    // Table branch: hw1 111010001101 Rn (0xE8D0|Rn),
                    // hw2 1111 0000 000H Rm (0xF000|H<<4|Rm; H=bit4,
                    // 0 = byte entries, 1 = halfword entries; ARM ARM
                    // DDI0487 F5.1.258, verified against GAS/objdump:
                    // `tbb [pc, r0]` = E8DF F000, `tbh [pc, r0]` =
                    // E8DF F010). Target stays None: entries are
                    // PC-relative offsets the decoder sweep cannot
                    // resolve (no segment bytes here); resolution is
                    // the lifter's, via decompiler::jumptables
                    // (TbbU8/TbhU16 read_table_entries).
                    if first & 0xfff0 == 0xe8d0 && second & 0xffe0 == 0xf000 {
                        let half = second >> 4 & 1 == 1;
                        let rn = reg((first & 15) as u32);
                        let rm = reg((second & 15) as u32);
                        let operands = if half {
                            format!("[{rn}, {rm}, lsl #1]")
                        } else {
                            format!("[{rn}, {rm}]")
                        };
                        return mk(
                            if half {
                                "tbh".to_string()
                            } else {
                                "tbb".to_string()
                            },
                            operands,
                            InstrKind::Jump,
                        );
                    }
                    let p = (first >> 8) & 1 == 1;
                    let u = (first >> 7) & 1 == 1;
                    let w = (first >> 5) & 1 == 1;
                    let l = (first >> 4) & 1 == 1;
                    let rn = (first & 15) as u32;
                    if (first >> 6) & 1 == 0 {
                        let list = second;
                        if rn == 13 && w && p && !u && !l {
                            return mk("push.w".to_string(), reg_list(list), InstrKind::Normal);
                        }
                        if rn == 13 && w && !p && u && l {
                            let kind = if list & (1 << 15) != 0 {
                                InstrKind::Ret
                            } else {
                                InstrKind::Normal
                            };
                            return mk("pop.w".to_string(), reg_list(list), kind);
                        }
                        let mode = match (p, u) {
                            (false, true) => "ia",
                            (true, true) => "ib",
                            (false, false) => "da",
                            (true, false) => "db",
                        };
                        let bang = if w { "!" } else { "" };
                        return mk(
                            format!("{}{mode}.w", if l { "ldm" } else { "stm" }),
                            format!("{}{bang}, {}", reg(rn), reg_list(list)),
                            InstrKind::Normal,
                        );
                    }
                    // P=0,W=0 is the exclusive/table-branch space.
                    if !p && !w {
                        return None;
                    }
                    let rt = (second >> 12) & 15;
                    let rt2 = (second >> 8) & 15;
                    let imm = (second & 0xff) as u32 * 4;
                    let off = if imm == 0 {
                        "0x0".to_string()
                    } else if u {
                        format!("0x{imm:X}")
                    } else {
                        format!("-0x{imm:X}")
                    };
                    let rn_s = reg(rn);
                    let address = match (p, w) {
                        (true, false) => {
                            if imm == 0 {
                                format!("[{rn_s}]")
                            } else {
                                format!("[{rn_s}, #{off}]")
                            }
                        }
                        (true, true) => {
                            if imm == 0 {
                                format!("[{rn_s}]!")
                            } else {
                                format!("[{rn_s}, #{off}]!")
                            }
                        }
                        _ => format!("[{rn_s}], #{off}"),
                    };
                    mk(
                        if l {
                            "ldrd".to_string()
                        } else {
                            "strd".to_string()
                        },
                        format!("{}, {}, {address}", reg(rt as u32), reg(rt2 as u32)),
                        InstrKind::Normal,
                    )
                }
                // Coprocessor and NEON transfers (11101 1x): the
                // ECxx-EExx space is the A32 coprocessor encoding
                // with cond 1110; EFxx is NEON data processing,
                // translated to its A32 F2xx/F3xx shape as in
                // libbfd `print_insn_neon`.
                0b10 | 0b11 => {
                    let given = ((first as u32) << 16) | second as u32;
                    if (given >> 24) & 0xff == 0xef {
                        let bit28 = given & (1 << 28);
                        let mut translated = given & 0x00ff_ffff;
                        translated |= if bit28 != 0 { 0xf300_0000 } else { 0xf200_0000 };
                        decode_neon(translated, addr, "")
                    } else {
                        decode_coproc(given, addr, "", true)
                    }
                }
                _ => None,
            }
        }
        0b11110 => {
            if second >> 15 == 0 {
                let i_bit = (first >> 10) & 1;
                if (first >> 9) & 1 == 0 {
                    // Data processing (modified immediate):
                    // 11110 i 0 op S Rn, 0 imm3 Rd imm8.
                    let op = (first >> 5) & 15;
                    let base = thumb_dp_base(op as u32)?;
                    let s = (first >> 4) & 1;
                    let rn = (first & 15) as u32;
                    let rd = ((second >> 8) & 15) as u32;
                    let imm = thumb_expand_imm(
                        i_bit as u32,
                        ((second >> 12) & 7) as u32,
                        (second & 0xff) as u32,
                    );
                    let op2 = format!("#0x{imm:X}");
                    if rd == 15 && s == 1 {
                        let test = match op {
                            0 => Some("tst.w"),
                            4 => Some("teq.w"),
                            8 => Some("cmn.w"),
                            13 => Some("cmp.w"),
                            _ => None,
                        };
                        if let Some(t) = test {
                            return mk(
                                t.to_string(),
                                format!("{}, {op2}", reg(rn)),
                                InstrKind::Normal,
                            );
                        }
                    }
                    if rn == 15 && op == 2 {
                        return mk(
                            format!("mov{}", thumb_sfx(s as u32)),
                            format!("{}, {op2}", reg(rd)),
                            InstrKind::Normal,
                        );
                    }
                    if rn == 15 && op == 3 {
                        return mk(
                            format!("mvn{}", thumb_sfx(s as u32)),
                            format!("{}, {op2}", reg(rd)),
                            InstrKind::Normal,
                        );
                    }
                    return mk(
                        format!("{base}{}", thumb_sfx(s as u32)),
                        format!("{}, {}, {op2}", reg(rd), reg(rn)),
                        InstrKind::Normal,
                    );
                }
                // Data processing (plain binary immediate):
                // 11110 i 1 op5 Rn, 0 imm3 Rd imm8.
                let imm12 = ((i_bit as u32) << 11)
                    | ((((second >> 12) & 7) as u32) << 8)
                    | ((second & 0xff) as u32);
                let rd = ((second >> 8) & 15) as u32;
                return match (first >> 4) & 31 {
                    0b00000 => mk(
                        "addw".to_string(),
                        format!("{}, {}, #0x{imm12:X}", reg(rd), reg((first & 15) as u32)),
                        InstrKind::Normal,
                    ),
                    0b01010 => mk(
                        "subw".to_string(),
                        format!("{}, {}, #0x{imm12:X}", reg(rd), reg((first & 15) as u32)),
                        InstrKind::Normal,
                    ),
                    0b00100 => mk(
                        "movw".to_string(),
                        format!(
                            "{}, #0x{:X}",
                            reg(rd),
                            (((first & 15) as u32) << 12) | imm12
                        ),
                        InstrKind::Normal,
                    ),
                    0b01100 => mk(
                        "movt".to_string(),
                        format!(
                            "{}, #0x{:X}",
                            reg(rd),
                            (((first & 15) as u32) << 12) | imm12
                        ),
                        InstrKind::Normal,
                    ),
                    _ => None,
                };
            }
            // Hints and barriers sit in the conditional-branch space
            // (cond 1110); check their exact templates first.
            if first == 0xf3af && second >> 8 == 0x80 {
                let hint = second & 0xff;
                if hint >> 4 == 15 {
                    return mk(
                        "dbg".to_string(),
                        format!("#0x{:X}", hint & 15),
                        InstrKind::Normal,
                    );
                }
                let (name, kind) = match hint {
                    0 => ("nop.w", InstrKind::Nop),
                    1 => ("yield.w", InstrKind::Normal),
                    2 => ("wfe.w", InstrKind::Normal),
                    3 => ("wfi.w", InstrKind::Normal),
                    4 => ("sev.w", InstrKind::Normal),
                    5 => ("sevl.w", InstrKind::Normal),
                    _ => ("hint.w", InstrKind::Normal),
                };
                let operands = match hint {
                    0..=5 => String::new(),
                    _ => format!("#0x{hint:X}"),
                };
                return mk(name.to_string(), operands, kind);
            }
            if first == 0xf3bf && second == 0x8f2f {
                return mk("clrex".to_string(), String::new(), InstrKind::Normal);
            }
            if first == 0xf3bf && second >> 8 == 0x8f {
                let name = match (second >> 4) & 15 {
                    4 => "dsb",
                    5 => "dmb",
                    6 => "isb",
                    _ => return None,
                };
                let opt = second & 15;
                let operands = if opt == 15 {
                    "sy".to_string()
                } else {
                    format!("#0x{opt:X}")
                };
                return mk(name.to_string(), operands, InstrKind::Normal);
            }
            // CPS wide forms (F3AF84xx-F3AF87xx): a/i/f in bits
            // 7-5 of the second halfword, mode in bits 4-0 for the
            // 85/87 templates.
            {
                let given = ((first as u32) << 16) | second as u32;
                let cps = |name: &str, with_mode: bool| {
                    let mut flags = String::new();
                    if (given >> 7) & 1 == 1 {
                        flags.push('a');
                    }
                    if (given >> 6) & 1 == 1 {
                        flags.push('i');
                    }
                    if (given >> 5) & 1 == 1 {
                        flags.push('f');
                    }
                    let ops = if with_mode {
                        format!("{flags}, #0x{:X}", given & 31)
                    } else {
                        flags
                    };
                    mk(name.to_string(), ops, InstrKind::Normal)
                };
                if given & 0xffff_ff1f == 0xf3af_8400 {
                    return cps("cpsie.w", false);
                }
                if given & 0xffff_ff1f == 0xf3af_8600 {
                    return cps("cpsid.w", false);
                }
                if given & 0xffff_ff00 == 0xf3af_8500 {
                    return cps("cpsie", true);
                }
                if given & 0xffff_ff00 == 0xf3af_8700 {
                    return cps("cpsid", true);
                }
            }
            thumb_branch(first, second, addr)
        }
        0b11111 => match (first >> 8) & 7 {
            // Data processing (register), shift-by-register forms:
            // 11111 010 op3 S Rm, 1111 Rd 0000 Rs.
            0b010 => {
                let given = ((first as u32) << 16) | second as u32;
                let rd = reg(((second >> 8) & 15) as u32);
                let rn = reg((first & 15) as u32);
                let rm = reg((second & 15) as u32);
                if second >> 12 == 0b1111 && (second >> 4) & 15 == 0 {
                    let op = (first >> 5) & 7;
                    if op <= 3 {
                        let name = ["lsl", "lsr", "asr", "ror"][op as usize];
                        return mk(
                            format!("{name}{}", thumb_sfx(((first >> 4) & 1) as u32)),
                            format!("{rd}, {rn}, {rm}"),
                            InstrKind::Normal,
                        );
                    }
                }
                // REV/RBIT/CLZ/SEL and sign/zero-extend forms: the
                // remaining FAxx templates with bits 15-12 = 1111.
                match given & 0xfff0_f0f0 {
                    0xfa90_f080 => mk(
                        "rev.w".to_string(),
                        format!("{rd}, {rn}"),
                        InstrKind::Normal,
                    ),
                    0xfa90_f090 => mk(
                        "rev16.w".to_string(),
                        format!("{rd}, {rn}"),
                        InstrKind::Normal,
                    ),
                    0xfa90_f0a0 => mk(
                        "rbit.w".to_string(),
                        format!("{rd}, {rn}"),
                        InstrKind::Normal,
                    ),
                    0xfa90_f0b0 => mk(
                        "revsh.w".to_string(),
                        format!("{rd}, {rn}"),
                        InstrKind::Normal,
                    ),
                    0xfab0_f080 => mk("clz".to_string(), format!("{rd}, {rn}"), InstrKind::Normal),
                    0xfaa0_f080 => mk(
                        "sel".to_string(),
                        format!("{rd}, {rn}, {rm}"),
                        InstrKind::Normal,
                    ),
                    _ => {
                        let rot = ((given >> 4) & 3) * 8;
                        let rotsfx = if rot != 0 {
                            format!(", ror #{rot}")
                        } else {
                            String::new()
                        };
                        let ext = match given & 0xfff0_f0c0 {
                            0xfa0f_f080 => Some("sxth.w"),
                            0xfa1f_f080 => Some("uxth.w"),
                            0xfa2f_f080 => Some("sxtb16"),
                            0xfa3f_f080 => Some("uxtb16"),
                            0xfa4f_f080 => Some("sxtb.w"),
                            0xfa5f_f080 => Some("uxtb.w"),
                            _ => None,
                        };
                        if let Some(name) = ext {
                            return mk(
                                name.to_string(),
                                format!("{rd}, {rm}{rotsfx}"),
                                InstrKind::Normal,
                            );
                        }
                        let exta = match given & 0xfff0_f0c0 {
                            0xfa00_f080 => Some("sxtah"),
                            0xfa10_f080 => Some("uxtah"),
                            0xfa20_f080 => Some("sxtab16"),
                            0xfa30_f080 => Some("uxtab16"),
                            0xfa40_f080 => Some("sxtab"),
                            0xfa50_f080 => Some("uxtab"),
                            _ => None,
                        };
                        match exta {
                            Some(name) => mk(
                                name.to_string(),
                                format!("{rd}, {rn}, {rm}{rotsfx}"),
                                InstrKind::Normal,
                            ),
                            None => None,
                        }
                    }
                }
            }
            // Single load/store: 11111 000/001 (unsigned/signed) size L Rn.
            0b000 | 0b001 => {
                let signed = (first >> 8) & 7 == 0b001;
                let size = (first >> 5) & 3;
                let load = (first >> 4) & 1 == 1;
                let rn = (first & 15) as u32;
                let rt = ((second >> 12) & 15) as u32;
                let stem = if signed {
                    if !load {
                        return None;
                    }
                    match size {
                        0 => "ldrsb".to_string(),
                        1 => "ldrsh".to_string(),
                        _ => return None,
                    }
                } else {
                    let sfx = match size {
                        0 => "b",
                        1 => "h",
                        2 => "",
                        _ => return None,
                    };
                    format!("{}{sfx}", if load { "ldr" } else { "str" })
                };
                // Rt=pc in these forms is a preload, not a load to pc.
                let preload = if rt == 15 && load {
                    match (signed, size) {
                        (false, 0) => Some("pld"),
                        (false, 1) => Some("pldw"),
                        (true, 0) => Some("pli"),
                        _ => None,
                    }
                } else {
                    None
                };
                let literal = |ins: &mut Instruction, imm: u64, up: bool| {
                    if load && rn == 15 && preload.is_none() {
                        let base = (addr + 4) & !3;
                        ins.rip_target = Some(if up { base + imm } else { base - imm });
                    }
                };
                if (first >> 7) & 1 == 1 {
                    // imm12 form: Rt, imm12.
                    let imm = (second & 0xfff) as u64;
                    let rn_s = reg(rn);
                    let address = if imm == 0 {
                        format!("[{rn_s}]")
                    } else {
                        format!("[{rn_s}, #0x{imm:X}]")
                    };
                    if let Some(p) = preload {
                        return mk(p.to_string(), address, InstrKind::Normal);
                    }
                    let mut ins = mk(
                        format!("{stem}.w"),
                        format!("{}, {address}", reg(rt)),
                        InstrKind::Normal,
                    )?;
                    literal(&mut ins, imm, true);
                    return Some(ins);
                }
                if (second >> 11) & 1 == 1 {
                    // imm8 form: Rt, 1 P U W imm8. The pattern
                    // 1110 is the unprivileged (T) form (+imm8);
                    // P=0,W=0 patterns are unallocated.
                    let p = (second >> 10) & 1 == 1;
                    let u = (second >> 9) & 1 == 1;
                    let w = (second >> 8) & 1 == 1;
                    let unpriv = (second >> 8) & 15 == 0b1110;
                    if !p && !w && !unpriv {
                        return None;
                    }
                    let imm = (second & 0xff) as u64;
                    let off = if imm == 0 {
                        "0x0".to_string()
                    } else if u {
                        format!("0x{imm:X}")
                    } else {
                        format!("-0x{imm:X}")
                    };
                    let rn_s = reg(rn);
                    let address = match (p, w) {
                        (true, false) | (false, false) => {
                            if imm == 0 {
                                format!("[{rn_s}]")
                            } else {
                                format!("[{rn_s}, #{off}]")
                            }
                        }
                        (true, true) => {
                            if imm == 0 {
                                format!("[{rn_s}]!")
                            } else {
                                format!("[{rn_s}, #{off}]!")
                            }
                        }
                        _ => format!("[{rn_s}], #{off}"),
                    };
                    if let Some(pre) = preload {
                        if !unpriv {
                            return mk(pre.to_string(), address, InstrKind::Normal);
                        }
                    }
                    let mut ins = mk(
                        if unpriv {
                            format!("{stem}t.w")
                        } else {
                            format!("{stem}.w")
                        },
                        format!("{}, {address}", reg(rt)),
                        InstrKind::Normal,
                    )?;
                    if !unpriv {
                        literal(&mut ins, imm, u);
                    }
                    return Some(ins);
                }
                // Register form: Rt, 000000 imm2 Rm (LSL shift only).
                if (second >> 6) & 0x1f != 0 {
                    return None;
                }
                let rm = (second & 15) as u32;
                let imm2 = (second >> 4) & 3;
                let address = if imm2 == 0 {
                    format!("[{}, {}]", reg(rn), reg(rm))
                } else {
                    format!("[{}, {}, lsl #{imm2}]", reg(rn), reg(rm))
                };
                if let Some(p) = preload {
                    return mk(p.to_string(), address, InstrKind::Normal);
                }
                mk(
                    format!("{stem}.w"),
                    format!("{}, {address}", reg(rt)),
                    InstrKind::Normal,
                )
            }
            // Multiply, divide and long-multiply class:
            // 11111 011 op Rn, Ra/RdLo Rd/RdHi op2 Rm.
            0b011 => {
                let given = ((first as u32) << 16) | second as u32;
                let rd = reg(((second >> 8) & 15) as u32);
                let rn = reg((first & 15) as u32);
                let rm = reg((second & 15) as u32);
                let ra = reg(((second >> 12) & 15) as u32);
                match given & 0xfff0_f0f0 {
                    0xfb00_f000 => mk(
                        "mul.w".to_string(),
                        format!("{rd}, {rn}, {rm}"),
                        InstrKind::Normal,
                    ),
                    0xfb90_f0f0 => mk(
                        "sdiv".to_string(),
                        format!("{rd}, {rn}, {rm}"),
                        InstrKind::Normal,
                    ),
                    0xfbb0_f0f0 => mk(
                        "udiv".to_string(),
                        format!("{rd}, {rn}, {rm}"),
                        InstrKind::Normal,
                    ),
                    0xfb70_f000 => mk(
                        "usad8".to_string(),
                        format!("{rd}, {rn}, {rm}"),
                        InstrKind::Normal,
                    ),
                    _ => match given & 0xfff0_00f0 {
                        0xfb00_0000 => mk(
                            "mla".to_string(),
                            format!("{rd}, {rn}, {rm}, {ra}"),
                            InstrKind::Normal,
                        ),
                        0xfb00_0010 => mk(
                            "mls".to_string(),
                            format!("{rd}, {rn}, {rm}, {ra}"),
                            InstrKind::Normal,
                        ),
                        0xfb70_0000 => mk(
                            "usada8".to_string(),
                            format!("{rd}, {rn}, {rm}, {ra}"),
                            InstrKind::Normal,
                        ),
                        0xfb80_0000 => mk(
                            "smull".to_string(),
                            format!("{ra}, {rd}, {rn}, {rm}"),
                            InstrKind::Normal,
                        ),
                        0xfba0_0000 => mk(
                            "umull".to_string(),
                            format!("{ra}, {rd}, {rn}, {rm}"),
                            InstrKind::Normal,
                        ),
                        0xfbc0_0000 => mk(
                            "smlal".to_string(),
                            format!("{ra}, {rd}, {rn}, {rm}"),
                            InstrKind::Normal,
                        ),
                        0xfbe0_0000 => mk(
                            "umlal".to_string(),
                            format!("{ra}, {rd}, {rn}, {rm}"),
                            InstrKind::Normal,
                        ),
                        0xfbe0_0060 => mk(
                            "umaal".to_string(),
                            format!("{ra}, {rd}, {rn}, {rm}"),
                            InstrKind::Normal,
                        ),
                        _ => None,
                    },
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// Thumb-state linear sweep from `base`: 2-byte instructions, plus
/// the 4-byte Thumb-2 forms. A first halfword with top bits
/// 11101/11110/11111 always consumes the following halfword when one
/// is present, decoded or not (`.inst` of width 4); a truncated wide
/// prefix at the end becomes one `.inst` of the remaining bytes.
/// Undecodable halfwords become `.inst`; a lone trailing byte is `db`.
pub fn sweep_thumb(bytes: &[u8], base: u64, little_endian: bool) -> Vec<Instruction> {
    let half = |chunk: &[u8]| {
        if little_endian {
            u16::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u16::from_be_bytes(chunk.try_into().unwrap())
        }
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base + off as u64;
        let first = half(&bytes[off..off + 2]);
        // Wide Thumb-2 prefix: always consume the second halfword.
        if matches!(first >> 11, 0b11101 | 0b11110 | 0b11111) {
            if off + 4 > bytes.len() {
                let hex: String = bytes[off..].iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, bytes[off..].to_vec(), ".inst", &hex));
                off = bytes.len();
                break;
            }
            let second = half(&bytes[off + 2..off + 4]);
            match decode_thumb2(first, second, addr) {
                Some(mut ins) => {
                    ins.bytes = bytes[off..off + 4].to_vec();
                    out.push(ins);
                }
                None => {
                    let hex: String = bytes[off..off + 4]
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect();
                    out.push(Instruction::new(
                        addr,
                        bytes[off..off + 4].to_vec(),
                        ".inst",
                        &hex,
                    ));
                }
            }
            off += 4;
            continue;
        }
        match decode_thumb(first, addr) {
            Some(mut ins) => {
                ins.bytes = bytes[off..off + 2].to_vec();
                out.push(ins);
            }
            None => {
                let hex: String = bytes[off..off + 2]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect();
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 2].to_vec(),
                    ".inst",
                    &hex,
                ));
            }
        }
        off += 2;
    }
    if off < bytes.len() {
        out.push(Instruction::new(
            base + off as u64,
            bytes[off..].to_vec(),
            "db",
            &bytes[off..]
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" "),
        ));
    }
    out
}
