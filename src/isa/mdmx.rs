//! Subset MIPS MDMX ("MadMax" Digital Media Extension) decoder, plus the
//! COP1 floating-point instructions the MDMX name list is often confused
//! with. Sources, checked against each other:
//!
//! - MIPS Digital Media Extension spec (MIPS64 Vol. IV-b, App. C, Rev 1.0):
//!   Table C-7 `function` map and the per-instruction diagrams layout
//!   `COP2 fmt/sel vt vs vd func` (bits 31-26, 25-21, 20-16, 15-11, 10-6,
//!   5-0), section C.2 register/memory model, section C.4 fmt/sel selects.
//! - binutils `sim/mips/mdmx.igen` (+ `sb1.igen`) and QEMU `disas/mips.c`
//!   (MX rows): the same `function` map under primary opcode 011110.
//!   QEMU's commit for MSA states OPC_MDMX = 0x1E<<26, OPC_MSA = OPC_MDMX.
//!
//! The two sources disagree on the primary opcode only (spec diagrams and
//! VR5400-era binaries: COP2 010010 = 0x12; MIPS64/SB-1 binaries and
//! binutils/QEMU: 011110 = 0x1E, later reused by MSA). Both are decoded
//! here with the identical field layout; a word in this space on a real
//! MSA binary will mis-decode or fall to `.inst` - this decoder is for
//! MDMX binaries (registry id `mdmx`), selected by the user.
//!
//! Corrections to common guesses (all verified in the sources above):
//! `maddf`/`msubf`/`mul.s`/`max.s`/... are COP1 (opcode 0x11, fmt bits
//! 25-21), not COP2 and not MDMX; `ldc2` is opcode 0x36, `sdc2` 0x3E,
//! `lwc2` 0x32, `swc2` 0x3A (0x35/0x3D are `ldc1`/`sdc1`, which spec
//! section C.2 names as the MDMX data path: MDMX shares the FPU register
//! file and has no load/store of its own). No `exp2`, `s.2s.d`, `maddm`,
//! `cvt_ps_sf` or "dual" family exists in the MDMX or COP1 tables - `exp2`
//! is an MSA name (`fexp2`), and the MDMX accumulator ops (adda/addl/...)
//! are the closest thing to "dual" ops. Those names are not invented here;
//! `cvt.ps.s` (a real COP1 conversion) is included.
//!
//! Covered: MDMX vector/accumulate/compare/round/align/shuffle/RAC/WAC
//! under 0x1E and 0x12, SB-1 additions pavg/pabsdiff/pabsdifc, COP1/COP1X
//! FP subset (incl. Release-6 maddf/msubf/min/max), COP1/COP2 word and
//! doubleword load/store. Everything else is a 4-byte `.inst` word.
//! Omitted on purpose: MDMX-overlapping MSA, indexed COP1X loads/stores,
//! COP1 `c.*` compares beyond eq/lt/le, trunc.*, paired-single unpack
//! conversions (cvt.s.pu/pl), and the VR5400-only operand spellings.

use crate::model::{Instruction, fmt_imm};

const GPR: [&str; 32] = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
    "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1", "gp", "sp", "fp",
    "ra",
];

fn gpr(n: u32) -> &'static str {
    GPR[(n & 31) as usize]
}

fn fr(n: u32) -> String {
    format!("$f{}", n & 31)
}

fn fields(word: u32) -> (u32, u32, u32, u32, u32) {
    // (bits25-21, bits20-16, bits15-11, bits10-6, bits5-0)
    (
        (word >> 21) & 31,
        (word >> 16) & 31,
        (word >> 11) & 31,
        (word >> 6) & 31,
        word & 63,
    )
}

fn mk(word: u32, addr: u64, mnemonic: &str, operands: String) -> Instruction {
    Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands)
}

// --- MDMX (primary opcode 0x1E, or 0x12 COP2; see header) ----------------

fn mdmx_fmt(fmts: u32) -> Option<&'static str> {
    // Spec Table C-1 / C-2: low bits 00/10 are OB element forms, 01 is QH,
    // 11 is the reserved BW/L forms (binutils check_mdmx_fmtsel).
    if fmts & 0x03 == 0x03 {
        None
    } else if fmts & 0x01 == 0 {
        Some("ob")
    } else {
        Some("qh")
    }
}

fn mdmx_q(fmts: u32, vt: u32) -> String {
    // VT select (spec Table C-2): bit25 0 = replicate one element,
    // 10 = whole vector register, 11 = vt field as a 5-bit immediate.
    if fmts & 0x10 == 0 {
        let elem = if fmts & 0x01 == 0 {
            (fmts >> 1) & 0x07
        } else {
            (fmts >> 2) & 0x03
        };
        format!("{}[{elem}]", fr(vt))
    } else if fmts & 0x18 == 0x10 {
        fr(vt)
    } else {
        format!("{}", vt & 31)
    }
}

fn mdmx_suffix(fmts: u32, base: &str) -> Option<String> {
    mdmx_fmt(fmts).map(|f| format!("{base}.{f}"))
}

fn decode_shfl(shop: u32) -> Option<&'static str> {
    // binutils mdmx.igen SHOP decoding, cross-checked against QEMU rows.
    if shop & 0x11 == 0 {
        match (shop >> 1) & 0x07 {
            3 => Some("shfl.upsl.ob"),
            4 => Some("shfl.pach.ob"),
            6 => Some("shfl.mixh.ob"),
            7 => Some("shfl.mixl.ob"),
            _ => None,
        }
    } else if shop & 0x03 == 0x01 {
        match (shop >> 2) & 0x07 {
            0 => Some("shfl.mixh.qh"),
            1 => Some("shfl.mixl.qh"),
            2 => Some("shfl.pach.qh"),
            4 => Some("shfl.bfla.qh"),
            6 => Some("shfl.repa.qh"),
            7 => Some("shfl.repb.qh"),
            _ => None,
        }
    } else {
        None
    }
}

fn decode_mdmx(word: u32, addr: u64) -> Option<Instruction> {
    let (fmts, vt, vs, vd, func) = fields(word);
    let q = mdmx_q(fmts, vt);
    match func {
        0x3f => {
            // RAC: bits25-22 = 1000/0000/0100 select H/L/M, bit21 = fmt.
            if vt != 0 || vs != 0 {
                return None;
            }
            let base = match fmts >> 1 {
                0x8 => "rach",
                0x0 => "racl",
                0x4 => "racm",
                _ => return None,
            };
            let m = mdmx_suffix(fmts & 1, base)?;
            Some(mk(word, addr, &m, fr(vd)))
        }
        0x3e => {
            // WAC: same H/L select in bits25-22; bit10 field (vd) is 0.
            if vd != 0 {
                return None;
            }
            let fmt = if fmts & 1 == 0 { "ob" } else { "qh" };
            match fmts >> 1 {
                0x8 if vt == 0 => Some(mk(word, addr, &format!("wach.{fmt}"), fr(vs))),
                0x0 => Some(mk(
                    word,
                    addr,
                    &format!("wacl.{fmt}"),
                    format!("{}, {}", fr(vs), fr(vt)),
                )),
                _ => None,
            }
        }
        0x1f => {
            let m = decode_shfl(fmts)?;
            Some(mk(
                word,
                addr,
                m,
                format!("{}, {}, {}", fr(vd), fr(vs), fr(vt)),
            ))
        }
        0x18..=0x1b => {
            // ALNI/ALNV: func bit1 = fmtop (0 OB, 1 QH), bit0 = I/V form.
            let fmt = if func & 0x02 == 0 { "ob" } else { "qh" };
            let base = if func & 0x01 == 0 { "alni" } else { "alnv" };
            let operands = if func & 0x01 == 0 {
                if fmts >> 3 != 0 {
                    return None;
                }
                format!("{}, {}, {}, {}", fr(vd), fr(vs), fr(vt), fmts & 0x07)
            } else {
                format!("{}, {}, {}, ${}", fr(vd), fr(vs), fr(vt), gpr(fmts))
            };
            Some(mk(word, addr, &format!("{base}.{fmt}"), operands))
        }
        0x32 | 0x33 | 0x36 | 0x37 | 0x35 => {
            // Accumulator ops: bits9-6 must be 0, bit10 is the L form.
            // 0x35 is the SB-1-only pabsdifc (no L form in sb1.igen).
            if vd & 0x0f != 0 {
                return None;
            }
            let l = vd >> 4 & 1;
            if func == 0x35 && l == 1 {
                return None;
            }
            let base = match (func, l) {
                (0x32, 0) => "muls",
                (0x32, _) => "mulsl",
                (0x33, 0) => "mula",
                (0x33, _) => "mull",
                (0x36, 0) => "suba",
                (0x36, _) => "subl",
                (0x37, 0) => "adda",
                (0x37, _) => "addl",
                _ => "pabsdifc",
            };
            let m = mdmx_suffix(fmts, base)?;
            Some(mk(word, addr, &m, format!("{}, {}", fr(vs), q)))
        }
        0x20 | 0x21 | 0x22 | 0x24 | 0x25 | 0x26 => {
            // Round accumulator to FPR; vs field must be 0. The signed
            // forms (0x24-0x26) exist only as QH (mdmx.igen SEL,01 forms).
            if vs != 0 {
                return None;
            }
            let (base, signed) = match func {
                0x20 => ("rzu", false),
                0x21 => ("rnau", false),
                0x22 => ("rneu", false),
                0x24 => ("rzs", true),
                0x25 => ("rnas", true),
                _ => ("rnes", true),
            };
            let m = if signed {
                if fmts & 0x03 != 0x01 {
                    return None;
                }
                format!("{base}.qh")
            } else {
                mdmx_suffix(fmts, base)?
            };
            Some(mk(word, addr, &m, format!("{}, {}", fr(vd), q)))
        }
        0x01 | 0x04 | 0x05 => {
            // Vector compares write the FP condition codes; vd field is 0.
            if vd != 0 {
                return None;
            }
            let base = match func {
                0x01 => "c.eq",
                0x04 => "c.lt",
                _ => "c.le",
            };
            let m = mdmx_suffix(fmts, base)?;
            Some(mk(word, addr, &m, format!("{}, {}", fr(vs), q)))
        }
        0x00 | 0x13 => {
            // MSGN and SRA exist only in QH (SEL,01 fmtsel forms).
            if fmts & 0x03 != 0x01 {
                return None;
            }
            let base = if func == 0x00 { "msgn" } else { "sra" };
            Some(mk(
                word,
                addr,
                &format!("{base}.qh"),
                format!("{}, {}, {}", fr(vd), fr(vs), q),
            ))
        }
        _ => {
            // Plain vector ALU: vd, vs, vt-select.
            let base = match func {
                0x02 => "pickf",
                0x03 => "pickt",
                0x06 => "min",
                0x07 => "max",
                0x08 => "pavg",     // SB-1 addition, reserved in base MDMX
                0x09 => "pabsdiff", // SB-1 addition, reserved in base MDMX
                0x0a => "sub",
                0x0b => "add",
                0x0c => "and",
                0x0d => "xor",
                0x0e => "or",
                0x0f => "nor",
                0x10 => "sll",
                0x12 => "srl",
                0x30 => "mul",
                _ => return None,
            };
            let m = mdmx_suffix(fmts, base)?;
            Some(mk(word, addr, &m, format!("{}, {}, {}", fr(vd), fr(vs), q)))
        }
    }
}

// --- COP1 (opcode 0x11): FP subset named in the task, not MDMX proper ----

fn cop1_name(fmt: u32, func: u32) -> Option<(&'static str, bool)> {
    // (mnemonic, binary?) for fmt s=16, d=17, ps=22 etc. Conversions and
    // rounding have the source format in fmt, so they are table-driven in
    // decode_cop1 and do not pass through here.
    let sfx = match fmt {
        16 => "s",
        17 => "d",
        22 => "ps",
        _ => return None,
    };
    let (base, binary, r6) = match func {
        0x00 => ("add", true, false),
        0x01 => ("sub", true, false),
        0x02 => ("mul", true, false),
        0x03 => ("div", true, false),
        0x04 => ("sqrt", false, false),
        0x05 => ("abs", false, false),
        0x06 => ("mov", false, false),
        0x07 => ("neg", false, false),
        0x16 => ("rsqrt", false, false),
        0x18 => ("maddf", true, true),
        0x19 => ("msubf", true, true),
        0x1a => ("rint", false, true),
        0x1b => ("class", false, true),
        0x1c => ("min", true, true),
        0x1d => ("mina", true, true),
        0x1e => ("max", true, true),
        0x1f => ("maxa", true, true),
        _ => return None,
    };
    if r6 && fmt == 22 {
        return None;
    }
    // Leak-free static names: rebuild the few suffixed forms explicitly.
    let name: &'static str = match (base, sfx) {
        ("add", "s") => "add.s",
        ("add", "d") => "add.d",
        ("add", "ps") => "add.ps",
        ("sub", "s") => "sub.s",
        ("sub", "d") => "sub.d",
        ("sub", "ps") => "sub.ps",
        ("mul", "s") => "mul.s",
        ("mul", "d") => "mul.d",
        ("mul", "ps") => "mul.ps",
        ("div", "s") => "div.s",
        ("div", "d") => "div.d",
        ("div", "ps") => "div.ps",
        ("sqrt", "s") => "sqrt.s",
        ("sqrt", "d") => "sqrt.d",
        ("sqrt", "ps") => "sqrt.ps",
        ("abs", "s") => "abs.s",
        ("abs", "d") => "abs.d",
        ("abs", "ps") => "abs.ps",
        ("mov", "s") => "mov.s",
        ("mov", "d") => "mov.d",
        ("mov", "ps") => "mov.ps",
        ("neg", "s") => "neg.s",
        ("neg", "d") => "neg.d",
        ("neg", "ps") => "neg.ps",
        ("rsqrt", "s") => "rsqrt.s",
        ("rsqrt", "d") => "rsqrt.d",
        ("rsqrt", "ps") => "rsqrt.ps",
        ("maddf", "s") => "maddf.s",
        ("maddf", "d") => "maddf.d",
        ("msubf", "s") => "msubf.s",
        ("msubf", "d") => "msubf.d",
        ("rint", "s") => "rint.s",
        ("rint", "d") => "rint.d",
        ("class", "s") => "class.s",
        ("class", "d") => "class.d",
        ("min", "s") => "min.s",
        ("min", "d") => "min.d",
        ("mina", "s") => "mina.s",
        ("mina", "d") => "mina.d",
        ("max", "s") => "max.s",
        ("max", "d") => "max.d",
        ("maxa", "s") => "maxa.s",
        ("maxa", "d") => "maxa.d",
        _ => return None,
    };
    Some((name, binary))
}

fn decode_cop1(word: u32, addr: u64) -> Option<Instruction> {
    let (fmt, ft, fs, fd, func) = fields(word);
    // cvt.ps.s is the one conversion with a third register operand.
    if fmt == 16 && func == 0x26 {
        return Some(mk(
            word,
            addr,
            "cvt.ps.s",
            format!("{}, {}, {}", fr(fd), fr(fs), fr(ft)),
        ));
    }
    // Unary conversions/rounding: mnemonic spells dest.src formats.
    let unary_cvt: Option<&'static str> = match (fmt, func) {
        (17, 0x20) => Some("cvt.s.d"),
        (16, 0x21) => Some("cvt.d.s"),
        (16, 0x24) => Some("cvt.w.s"),
        (17, 0x24) => Some("cvt.w.d"),
        (16, 0x25) => Some("cvt.l.s"),
        (17, 0x25) => Some("cvt.l.d"),
        (20, 0x20) => Some("cvt.s.w"),
        (20, 0x21) => Some("cvt.d.w"),
        (21, 0x20) => Some("cvt.s.l"),
        (21, 0x21) => Some("cvt.d.l"),
        (16, 0x08) => Some("round.l.s"),
        (17, 0x08) => Some("round.l.d"),
        (16, 0x0a) => Some("ceil.l.s"),
        (17, 0x0a) => Some("ceil.l.d"),
        (16, 0x0b) => Some("floor.l.s"),
        (17, 0x0b) => Some("floor.l.d"),
        (16, 0x0c) => Some("round.w.s"),
        (17, 0x0c) => Some("round.w.d"),
        (16, 0x0e) => Some("ceil.w.s"),
        (17, 0x0e) => Some("ceil.w.d"),
        (16, 0x0f) => Some("floor.w.s"),
        (17, 0x0f) => Some("floor.w.d"),
        _ => None,
    };
    if let Some(name) = unary_cvt {
        if ft != 0 {
            return None;
        }
        return Some(mk(word, addr, name, format!("{}, {}", fr(fd), fr(fs))));
    }
    // Classic compares write condition code 0; fd field must be 0.
    let cmp: Option<&'static str> = match (fmt, func) {
        (16, 0x32) => Some("c.eq.s"),
        (17, 0x32) => Some("c.eq.d"),
        (16, 0x3c) => Some("c.lt.s"),
        (17, 0x3c) => Some("c.lt.d"),
        (16, 0x3e) => Some("c.le.s"),
        (17, 0x3e) => Some("c.le.d"),
        _ => None,
    };
    if let Some(name) = cmp {
        if fd != 0 {
            return None;
        }
        return Some(mk(word, addr, name, format!("{}, {}", fr(fs), fr(ft))));
    }
    let (name, binary) = cop1_name(fmt, func)?;
    if binary {
        Some(mk(
            word,
            addr,
            name,
            format!("{}, {}, {}", fr(fd), fr(fs), fr(ft)),
        ))
    } else {
        if ft != 0 {
            return None;
        }
        Some(mk(word, addr, name, format!("{}, {}", fr(fd), fr(fs))))
    }
}

fn decode_cop1x(word: u32, addr: u64) -> Option<Instruction> {
    // COP1X multiply-adds: opcode 010011, fr ft fs fd func, where func
    // bits 5-3 select madd/msub/nmadd/nmsub and bits 2-0 the format.
    let (fr_, ft, fs, fd, func) = fields(word);
    let sfx = match func & 0x07 {
        0 => "s",
        1 => "d",
        _ => return None,
    };
    let name = match (func >> 3, sfx) {
        (0b100, "s") => "madd.s",
        (0b100, _) => "madd.d",
        (0b101, "s") => "msub.s",
        (0b101, _) => "msub.d",
        (0b110, "s") => "nmadd.s",
        (0b110, _) => "nmadd.d",
        (0b111, "s") => "nmsub.s",
        (0b111, _) => "nmsub.d",
        _ => return None,
    };
    Some(mk(
        word,
        addr,
        name,
        format!("{}, {}, {}, {}", fr(fd), fr(fr_), fr(fs), fr(ft)),
    ))
}

fn decode_loadstore(word: u32, addr: u64, name: &str) -> Option<Instruction> {
    let base = (word >> 21) & 31;
    let ft = (word >> 16) & 31;
    let imm = (word & 0xffff) as i16 as i64;
    Some(mk(
        word,
        addr,
        name,
        format!("{}, {}(${})", fr(ft), fmt_imm(imm), gpr(base)),
    ))
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    match word >> 26 {
        0x11 => decode_cop1(word, addr),
        0x13 => decode_cop1x(word, addr),
        0x1e | 0x12 => decode_mdmx(word, addr),
        0x31 => decode_loadstore(word, addr, "lwc1"),
        0x35 => decode_loadstore(word, addr, "ldc1"),
        0x39 => decode_loadstore(word, addr, "swc1"),
        0x3d => decode_loadstore(word, addr, "sdc1"),
        0x32 => decode_loadstore(word, addr, "lwc2"),
        0x36 => decode_loadstore(word, addr, "ldc2"),
        0x3a => decode_loadstore(word, addr, "swc2"),
        0x3e => decode_loadstore(word, addr, "sdc2"),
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
    out
}
