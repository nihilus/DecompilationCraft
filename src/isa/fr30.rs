//! Fujitsu FR30 subset decoder: 16-bit instructions with a few
//! 32/48-bit forms, in the byte order the caller selects.
//!
//! Sources, checked before writing (binutils-gdb 2.44, fetched from
//! sources.debian.org): `opcodes/fr30-opc.c` (CGEN opcode table and
//! instruction formats), `cpu/fr30.cpu` (field layouts, scaling and
//! register names), `opcodes/fr30-dis.c` (register-list printing),
//! `bfd/elf32-fr30.c`, and the gas testsuite vectors in
//! `gas/testsuite/gas/fr30/allinsn.s` / `allinsn.d`, from which the
//! unit-test encodings below are taken verbatim.
//!
//! Corrections to the guessed encodings in the task: FR30 is
//! big-endian, not little-endian. `fr30.cpu` declares
//! `(endian big)` and `elf32-fr30.c` is a `TARGET_BIG_SYM` target;
//! the gas dump shows `add r0,r1` as bytes `a6 01`, i.e. the
//! halfword 0xA601 stored most-significant byte first. The `le`
//! parameter of `sweep` therefore defaults to *false* at the call
//! site (see the registration snippet in the handoff). Neither do
//! the low bits of the first halfword select the long forms: the
//! 32-bit forms are specific top-bit patterns - `ldi:20`
//! (0x9B00, mask 0xFF00), `ldi:32` (0x9F80, mask 0xFFF0, 48 bits)
//! and the coprocessor group (0x9FC0..0x9FF0, mask 0xFFF0) - while
//! everything else in the subset is one halfword. The coprocessor
//! forms are outside the subset but are still consumed at their
//! full length as `.inst` so the sweep stays aligned. The xor
//! mnemonic is spelt `eor` in binutils. There is no push/pop
//! mnemonic: the stack idioms are `st ri,@-r15` / `ld @r15+,ri`
//! and the `ldm`/`stm` register-list forms, which is what is
//! decoded here under their binutils names.
//!
//! Field layout (16-bit halfword, CGEN `insn-lsb0? #f`, so fields
//! are numbered from the most-significant bit): opcode nibbles at
//! bits 15-12 and 11-8, `Rj`/`u4`/`m4` at bits 7-4, `Ri` at bits
//! 3-0; `i8` at bits 11-4; displacements at bits 11-4 scaled by
//! 1/2/4 (`disp8`/`disp9`/`disp10`); branch `rel9` at bits 7-0
//! signed and scaled by 2 from `addr + 2`; call `rel12` at bits
//! 10-0 signed, scaled by 2 from `addr + 2`. Registers print as
//! `r0`..`r15` (r13/r14/r15 are also accepted as ac/fp/sp by gas;
//! binutils output uses the plain names). Anything outside the
//! subset becomes a 2-byte (or full multi-halfword) `.inst`.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn rn(n: u32) -> String {
    format!("r{}", n & 0xf)
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v as u64) << shift) as i64 >> shift
}

fn halfword(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(if le {
        u16::from_le_bytes(s.try_into().unwrap())
    } else {
        u16::from_be_bytes(s.try_into().unwrap())
    })
}

/// Full length of a multi-halfword form, used to keep the sweep
/// aligned on forms outside the subset (the coprocessor group).
fn multi_len(first: u16) -> Option<usize> {
    if first & 0xff00 == 0x9b00 {
        Some(4) // ldi:20
    } else if first & 0xfff0 == 0x9f80 {
        Some(6) // ldi:32
    } else if matches!(first & 0xfff0, 0x9fc0 | 0x9fd0 | 0x9fe0 | 0x9ff0) {
        Some(4) // copop/copld/copst/copsv (outside the subset)
    } else {
        None
    }
}

fn reglist(v: u32, base: u32, load: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    for i in 0..8u32 {
        let bit = if load {
            (v >> i) & 1
        } else {
            (v >> (7 - i)) & 1
        };
        if bit == 1 {
            parts.push(format!("r{}", base + i));
        }
    }
    format!("({})", parts.join(","))
}

const BRANCH_CC: [&str; 16] = [
    "bra", "bno", "beq", "bne", "bc", "bnc", "bn", "bp", "bv", "bnv", "blt", "bge", "ble", "bgt",
    "bls", "bhi",
];

pub fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let w = halfword(bytes, 0, le)?;
    let ri = (w & 0xf) as u32;
    let rj = ((w >> 4) & 0xf) as u32;
    let top = w >> 8;
    let op1 = w >> 12;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some((i, n))
    };

    // Fixed whole-word forms (div3 format, mask 0xFFFF).
    match w {
        0x9720 => return mk("ret", String::new(), InstrKind::Ret, None, 2),
        0x9730 => return mk("reti", String::new(), InstrKind::Ret, None, 2),
        0x9f20 => return mk("ret:d", String::new(), InstrKind::Ret, None, 2),
        0x9fa0 => return mk("nop", String::new(), InstrKind::Nop, None, 2),
        0x9f60 => return mk("div3", String::new(), InstrKind::Normal, None, 2),
        0x9f70 => return mk("div4s", String::new(), InstrKind::Normal, None, 2),
        0x9f90 => return mk("leave", String::new(), InstrKind::Normal, None, 2),
        _ => {}
    }
    // ldi:32 (48 bits): immediate is the next two halfwords.
    if w & 0xfff0 == 0x9f80 {
        let hi = halfword(bytes, 2, le)? as u32;
        let lo = halfword(bytes, 4, le)? as u32;
        let imm = ((hi << 16) | lo) as i32 as i64;
        return mk(
            "ldi:32",
            format!("{}, {}", fmt_imm(imm), rn(ri)),
            InstrKind::Normal,
            None,
            6,
        );
    }
    // ldi:20 (32 bits): top 4 immediate bits at bits 7-4, low 16 in
    // the second halfword (f-i20-4 / f-i20-16 in fr30.cpu).
    if w & 0xff00 == 0x9b00 {
        let lo = halfword(bytes, 2, le)? as u32;
        let imm = ((rj << 16) | lo) as i64;
        return mk(
            "ldi:20",
            format!("{}, {}", fmt_imm(imm), rn(ri)),
            InstrKind::Normal,
            None,
            4,
        );
    }
    // Coprocessor forms are outside the subset; sweep() consumes
    // them at full length as .inst.
    if multi_len(w) == Some(4) && w & 0xfff0 >= 0x9fc0 {
        return None;
    }
    // Branches: op1 E = plain, F = delayed (:d). rel9 at bits 7-0.
    if op1 == 0xe || op1 == 0xf {
        let cc = ((w >> 8) & 0xf) as usize;
        let name = BRANCH_CC[cc];
        let mnemonic = if op1 == 0xf {
            format!("{name}:d")
        } else {
            name.to_string()
        };
        let target = addr
            .wrapping_add(2)
            .wrapping_add((sext((w & 0xff) as u32, 8) * 2) as u64);
        let kind = if cc == 0 {
            InstrKind::Jump
        } else {
            InstrKind::CondJump
        };
        return mk(&mnemonic, format!("0x{target:X}"), kind, Some(target), 2);
    }
    // call label12 / call:d label12: bit 11 selects the delayed form.
    if op1 == 0xd {
        let target = addr
            .wrapping_add(2)
            .wrapping_add((sext((w & 0x7ff) as u32, 11) * 2) as u64);
        let name = if w & 0x0800 != 0 { "call:d" } else { "call" };
        return mk(
            name,
            format!("0x{target:X}"),
            InstrKind::Call,
            Some(target),
            2,
        );
    }
    // ldi:8: unsigned 8-bit immediate at bits 11-4.
    if op1 == 0xc {
        let imm = ((w >> 4) & 0xff) as i64;
        return mk(
            "ldi:8",
            format!("{}, {}", fmt_imm(imm), rn(ri)),
            InstrKind::Normal,
            None,
            2,
        );
    }
    // @($R14,$disp) load/store forms: op1 2/3 = word (disp10, x4),
    // 4/5 = halfword (disp9, x2), 6/7 = byte (disp8, x1). The
    // displacement field is bits 11-4, sign-extended.
    if (2..=7).contains(&op1) {
        let (name, scale, is_load) = match op1 {
            2 => ("ld", 4, true),
            3 => ("st", 4, false),
            4 => ("lduh", 2, true),
            5 => ("sth", 2, false),
            6 => ("ldub", 1, true),
            _ => ("stb", 1, false),
        };
        let disp = sext(((w >> 4) & 0xff) as u32, 8) * scale;
        let ops = if is_load {
            format!("@(r14, {disp}), {}", rn(ri))
        } else {
            format!("{}, @(r14, {disp})", rn(ri))
        };
        return mk(name, ops, InstrKind::Normal, None, 2);
    }

    // Everything below is selected by the top byte (op1:op2).
    let (mnemonic, operands): (&str, String) = match top {
        // ld/lduh/ldub @($R13,$Rj),$Ri and st $Ri,@($R13,$Rj)
        0x00 => ("ld", format!("@(r13, {}), {}", rn(rj), rn(ri))),
        0x01 => ("lduh", format!("@(r13, {}), {}", rn(rj), rn(ri))),
        0x02 => ("ldub", format!("@(r13, {}), {}", rn(rj), rn(ri))),
        0x10 => ("st", format!("{}, @(r13, {})", rn(ri), rn(rj))),
        0x11 => ("sth", format!("{}, @(r13, {})", rn(ri), rn(rj))),
        0x12 => ("stb", format!("{}, @(r13, {})", rn(ri), rn(rj))),
        // ld/st @($R15,$udisp6): bits 7-4 unsigned, scaled by 4.
        0x03 => ("ld", format!("@(r15, {}), {}", rj * 4, rn(ri))),
        0x13 => ("st", format!("{}, @(r15, {})", rn(ri), rj * 4)),
        // ld/st through a general register.
        0x04 => ("ld", format!("@{}, {}", rn(rj), rn(ri))),
        0x05 => ("lduh", format!("@{}, {}", rn(rj), rn(ri))),
        0x06 => ("ldub", format!("@{}, {}", rn(rj), rn(ri))),
        0x14 => ("st", format!("{}, @{}", rn(ri), rn(rj))),
        0x15 => ("sth", format!("{}, @{}", rn(ri), rn(rj))),
        0x16 => ("stb", format!("{}, @{}", rn(ri), rn(rj))),
        // Stack idioms (div0s format): bits 7-4 are the sub-opcode.
        0x07 if rj == 0 => ("ld", format!("@r15+, {}", rn(ri))),
        0x07 if rj == 1 => ("mov", format!("{}, ps", rn(ri))),
        0x17 if rj == 0 => ("st", format!("{}, @-r15", rn(ri))),
        0x17 if rj == 1 => ("mov", format!("ps, {}", rn(ri))),
        0x0f => ("enter", fmt_imm((w & 0xff) as i64 * 4)),
        0xa3 => ("addsp", fmt_imm(sext((w & 0xff) as u32, 8) * 4)),
        // Register-list load/store: low byte is the mask (ldm bits
        // ascend from r0, stm bits descend from bit 7; fr30-dis.c).
        0x8c => ("ldm0", reglist((w & 0xff) as u32, 0, true)),
        0x8d => ("ldm1", reglist((w & 0xff) as u32, 8, true)),
        0x8e => ("stm0", reglist((w & 0xff) as u32, 0, false)),
        0x8f => ("stm1", reglist((w & 0xff) as u32, 8, false)),
        // 4-bit unsigned immediate forms.
        0xa0 => ("addn", format!("{}, {}", fmt_imm(rj as i64), rn(ri))),
        0xa4 => ("add", format!("{}, {}", fmt_imm(rj as i64), rn(ri))),
        0xa8 => ("cmp", format!("{}, {}", fmt_imm(rj as i64), rn(ri))),
        0xb0 => ("lsr", format!("{}, {}", fmt_imm(rj as i64), rn(ri))),
        0xb4 => ("lsl", format!("{}, {}", fmt_imm(rj as i64), rn(ri))),
        0xb8 => ("asr", format!("{}, {}", fmt_imm(rj as i64), rn(ri))),
        // 4-bit minus forms: field value - 16, range -16..=-1 (f-m4).
        0xa1 => ("addn2", format!("{}, {}", fmt_imm(rj as i64 - 16), rn(ri))),
        0xa5 => ("add2", format!("{}, {}", fmt_imm(rj as i64 - 16), rn(ri))),
        0xa9 => ("cmp2", format!("{}, {}", fmt_imm(rj as i64 - 16), rn(ri))),
        // Register-register forms.
        0x82 => ("and", format!("{}, {}", rn(rj), rn(ri))),
        0x8b => ("mov", format!("{}, {}", rn(rj), rn(ri))),
        0x92 => ("or", format!("{}, {}", rn(rj), rn(ri))),
        0x9a => ("eor", format!("{}, {}", rn(rj), rn(ri))),
        0xa2 => ("addn", format!("{}, {}", rn(rj), rn(ri))),
        0xa6 => ("add", format!("{}, {}", rn(rj), rn(ri))),
        0xa7 => ("addc", format!("{}, {}", rn(rj), rn(ri))),
        0xaa => ("cmp", format!("{}, {}", rn(rj), rn(ri))),
        0xab => ("mulu", format!("{}, {}", rn(rj), rn(ri))),
        0xac => ("sub", format!("{}, {}", rn(rj), rn(ri))),
        0xad => ("subc", format!("{}, {}", rn(rj), rn(ri))),
        0xae => ("subn", format!("{}, {}", rn(rj), rn(ri))),
        0xaf => ("mul", format!("{}, {}", rn(rj), rn(ri))),
        0xb2 => ("lsr", format!("{}, {}", rn(rj), rn(ri))),
        0xb6 => ("lsl", format!("{}, {}", rn(rj), rn(ri))),
        0xba => ("asr", format!("{}, {}", rn(rj), rn(ri))),
        0xbb => ("muluh", format!("{}, {}", rn(rj), rn(ri))),
        0xbf => ("mulh", format!("{}, {}", rn(rj), rn(ri))),
        // div0s-format group 0x97: bits 7-4 select within the group.
        // Sub-opcodes 2/3 are ret/reti (whole-word forms, above).
        0x97 if rj == 0 => ("jmp", format!("@{}", rn(ri))),
        0x97 if rj == 1 => ("call", format!("@{}", rn(ri))),
        0x97 if rj == 4 => ("div0s", rn(ri)),
        0x97 if rj == 5 => ("div0u", rn(ri)),
        0x97 if rj == 6 => ("div1", rn(ri)),
        0x97 if rj == 7 => ("div2", rn(ri)),
        // Delayed forms in group 0x9f (ret:d is a whole-word form).
        0x9f if rj == 0 => ("jmp:d", format!("@{}", rn(ri))),
        0x9f if rj == 1 => ("call:d", format!("@{}", rn(ri))),
        _ => return None,
    };
    let kind = match mnemonic {
        "jmp" | "jmp:d" => InstrKind::Jump,
        "call" | "call:d" => InstrKind::Call,
        _ => InstrKind::Normal,
    };
    mk(mnemonic, operands, kind, None, 2)
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base.wrapping_add(off as u64);
        match decode(&bytes[off..], addr, le) {
            Some((ins, n)) if n >= 2 => {
                out.push(ins);
                off += n;
            }
            _ => {
                // Unknown or truncated form: emit `.inst` for one
                // halfword, or for the full multi-halfword length
                // when the first halfword is a known long-form
                // prefix, so alignment is preserved.
                let first = halfword(bytes, off, le).unwrap_or(0);
                let mut n = multi_len(first)
                    .map(|full| full.min(bytes.len() - off))
                    .unwrap_or(2);
                n &= !1;
                if n < 2 {
                    n = 2;
                }
                let mut ops = String::new();
                let mut o = off;
                while o + 2 <= off + n {
                    if !ops.is_empty() {
                        ops.push(' ');
                    }
                    ops.push_str(&format!("{:04X}", halfword(bytes, o, le).unwrap_or(0)));
                    o += 2;
                }
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + n].to_vec(),
                    ".inst",
                    &ops,
                ));
                off += n;
            }
        }
    }
    out
}
