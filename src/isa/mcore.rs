//! Subset Motorola M*Core decoder (binutils `opcodes/mcore-opc.h` table
//! + `opcodes/mcore-dis.c` operand classes and masks).
//!
//! Despite the "16/32-bit" shorthand sometimes used for the family,
//! every M*Core instruction in the binutils table is a single 16-bit
//! halfword (`print_insn_mcore` always returns 2). The 32-bit values
//! used by `lrw`/`jmpi`/`jsri` are literal-pool loads: the instruction
//! halfword indexes a word in the pool after the code, it is not a
//! second instruction halfword.
//!
//! Matching follows the binutils table order with its per-class masks
//! (`imsk[]` in mcore-dis.c): read the 16-bit word, test the rows
//! below in order. Operand classes from mcore-dis.c:
//! O1/JMP/JSR = low reg; O2/MULSH = low reg, bits7-4 reg; OC =
//! low reg + control reg bits8-4; OI = reg, bits8-4 imm + 1;
//! OB-family/SI = reg, bits8-4 imm; I7 = reg, bits10-4 imm7;
//! LS = bits11-8 reg, (low reg, scaled imm4); BR = 10-bit PC-rel.
//!
//! Coverage: the full non-alias table -- system (`bkpt`..`idly4`,
//! `trap`), unary O1 forms, `ldq`/`stq`, `ldm`/`stm`, two-register
//! O2 ALU/shift/compare forms, `mfcr`/`mtcr`, `psrclr`/`psrset`
//! (matched before `mfcr`, whose mask would otherwise claim them;
//! control-register field 31 is otherwise unused), immediate ALU
//! forms, the `bmaski` mask forms (OMa/OMb/OMc masks), `divu`/`divs`,
//! `bgeni`, bit ops, shift-immediate forms (distinguished from
//! `xsr`/`asrc`/`lslc`/`lsrc` by the O1 vs SIa masks), `movi`,
//! `mulsh`, literal-pool `lrw`/`jmpi`/`jsri`, loads/stores, and
//! `bt`/`bf`/`br`/`bsr`. Assembler-only aliases (`rts` = `jmp r15`,
//! `neg`, `nop` = `mov r0,r0`, the relaxable `jbt`/`jbr`/`jbsr`,
//! `mclri`/`mgeni`/`mseti`/`mtsti`, `rolc`, ...) decode under their
//! canonical binutils-disassembler names, exactly as
//! `print_insn_mcore` prints them. Unassigned spaces (0x0800-0x09FF
//! diadic space, 0x2600-0x27FF, most of 0x4000-0x5FFF, 0x6900-0x6FFF)
//! become `.inst` halfwords.

use crate::model::{InstrKind, Instruction};

fn r(n: u32) -> String {
    format!("r{}", n & 15)
}

fn cr(n: u32) -> &'static str {
    match n & 31 {
        0 => "psr",
        1 => "vbr",
        2 => "epsr",
        3 => "fpsr",
        4 => "epc",
        5 => "fpc",
        6 => "ss0",
        7 => "ss1",
        8 => "ss2",
        9 => "ss3",
        10 => "ss4",
        11 => "gcr",
        12 => "gsr",
        _ => "??",
    }
}

fn read_pool(bytes: &[u8], base: u64, pool_addr: u64, le: bool) -> Option<u32> {
    let off = pool_addr.checked_sub(base)? as usize;
    let chunk = bytes.get(off..off + 4)?;
    Some(if le {
        u32::from_le_bytes(chunk.try_into().unwrap())
    } else {
        u32::from_be_bytes(chunk.try_into().unwrap())
    })
}

pub fn decode(
    inst: u32,
    addr: u64,
    chunk: &[u8],
    bytes: &[u8],
    base: u64,
    le: bool,
) -> Option<Instruction> {
    let lo = inst & 15;
    let hi = (inst >> 4) & 15;
    let imm5 = (inst >> 4) & 31;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // O0 exact words, then OT trap (mask FFFC).
    let exact = match inst {
        0x0000 => Some(("bkpt", InstrKind::Normal)),
        0x0001 => Some(("sync", InstrKind::Normal)),
        0x0002 => Some(("rte", InstrKind::Ret)),
        0x0003 => Some(("rfi", InstrKind::Ret)),
        0x0004 => Some(("stop", InstrKind::Normal)),
        0x0005 => Some(("wait", InstrKind::Normal)),
        0x0006 => Some(("doze", InstrKind::Normal)),
        0x0007 => Some(("idly4", InstrKind::Normal)),
        _ => None,
    };
    if let Some((name, kind)) = exact {
        return mk(name, String::new(), kind, None);
    }
    if inst & 0xFFFC == 0x0008 {
        return mk("trap", format!("{}", inst & 3), InstrKind::Normal, None);
    }
    // RQ / RM queue and register-list forms (mask FFF0).
    match inst & 0xFFF0 {
        0x0040 => {
            return mk(
                "ldq",
                format!("r4-r7, ({})", r(lo)),
                InstrKind::Normal,
                None,
            );
        }
        0x0050 => {
            return mk(
                "stq",
                format!("r4-r7, ({})", r(lo)),
                InstrKind::Normal,
                None,
            );
        }
        0x0060 => {
            return mk(
                "ldm",
                format!("{}-r15, (r0)", r(lo)),
                InstrKind::Normal,
                None,
            );
        }
        0x0070 => {
            return mk(
                "stm",
                format!("{}-r15, (r0)", r(lo)),
                InstrKind::Normal,
                None,
            );
        }
        _ => {}
    }
    // X1 extract-byte forms.
    match inst & 0xFFF0 {
        0x0100 => return mk("xtrb3", format!("r1, {}", r(lo)), InstrKind::Normal, None),
        0x0110 => return mk("xtrb2", format!("r1, {}", r(lo)), InstrKind::Normal, None),
        0x0120 => return mk("xtrb1", format!("r1, {}", r(lo)), InstrKind::Normal, None),
        0x0130 => return mk("xtrb0", format!("r1, {}", r(lo)), InstrKind::Normal, None),
        _ => {}
    }
    // O1 unary forms (mask FFF0), incl. register jump/call.
    let o1 = match inst & 0xFFF0 {
        0x0020 => Some(("mvc", InstrKind::Normal)),
        0x0030 => Some(("mvcv", InstrKind::Normal)),
        0x0080 => Some(("dect", InstrKind::Normal)),
        0x0090 => Some(("decf", InstrKind::Normal)),
        0x00A0 => Some(("inct", InstrKind::Normal)),
        0x00B0 => Some(("incf", InstrKind::Normal)),
        0x00C0 => Some(("jmp", InstrKind::Jump)),
        0x00D0 => Some(("jsr", InstrKind::Call)),
        0x00E0 => Some(("ff1", InstrKind::Normal)),
        0x00F0 => Some(("brev", InstrKind::Normal)),
        0x0140 => Some(("zextb", InstrKind::Normal)),
        0x0150 => Some(("sextb", InstrKind::Normal)),
        0x0160 => Some(("zexth", InstrKind::Normal)),
        0x0170 => Some(("sexth", InstrKind::Normal)),
        0x0180 => Some(("declt", InstrKind::Normal)),
        0x0190 => Some(("tstnbz", InstrKind::Normal)),
        0x01A0 => Some(("decgt", InstrKind::Normal)),
        0x01B0 => Some(("decne", InstrKind::Normal)),
        0x01C0 => Some(("clrt", InstrKind::Normal)),
        0x01D0 => Some(("clrf", InstrKind::Normal)),
        0x01E0 => Some(("abs", InstrKind::Normal)),
        0x01F0 => Some(("not", InstrKind::Normal)),
        _ => None,
    };
    if let Some((name, kind)) = o1 {
        return mk(name, r(lo).to_string(), kind, None);
    }
    // OPSR before OC (see header note).
    if inst & 0xFFF8 == 0x11F0 {
        return mk(
            "psrclr",
            [
                "af", "ie", "fe", "fe,ie", "ee", "ee,ie", "ee,fe", "ee,fe,ie",
            ][(inst & 7) as usize]
                .to_string(),
            InstrKind::Normal,
            None,
        );
    }
    if inst & 0xFFF8 == 0x11F8 {
        return mk(
            "psrset",
            [
                "af", "ie", "fe", "fe,ie", "ee", "ee,ie", "ee,fe", "ee,fe,ie",
            ][(inst & 7) as usize]
                .to_string(),
            InstrKind::Normal,
            None,
        );
    }
    // OC control-register moves (mask FE00).
    match inst & 0xFE00 {
        0x1000 => {
            return mk(
                "mfcr",
                format!("{}, {}", r(lo), cr((inst >> 4) & 31)),
                InstrKind::Normal,
                None,
            );
        }
        0x1800 => {
            return mk(
                "mtcr",
                format!("{}, {}", r(lo), cr((inst >> 4) & 31)),
                InstrKind::Normal,
                None,
            );
        }
        _ => {}
    }
    // BL loopt: 4-bit backward offset in bits3-0 (tc-mcore.c
    // BFD_RELOC_MCORE_PCREL_IMM4BY2), reg in bits7-4.
    if inst & 0xFF00 == 0x0400 {
        let off = (((inst & 15) ^ 8).wrapping_sub(8)) as i32;
        let target = (addr as i64 + 2 + i64::from(off) * 2) as u64;
        return mk(
            "loopt",
            format!("{}, 0x{target:X}", r(hi)),
            InstrKind::Normal,
            Some(target),
        );
    }
    // O2 two-register forms (mask FF00).
    let o2 = match inst & 0xFF00 {
        0x0200 => Some("movt"),
        0x0300 => Some("mult"),
        0x0500 => Some("subu"),
        0x0600 => Some("addc"),
        0x0700 => Some("subc"),
        0x0A00 => Some("movf"),
        0x0B00 => Some("lsr"),
        0x0C00 => Some("cmphs"),
        0x0D00 => Some("cmplt"),
        0x0E00 => Some("tst"),
        0x0F00 => Some("cmpne"),
        0x1200 => Some("mov"),
        0x1300 => Some("bgenr"),
        0x1400 => Some("rsub"),
        0x1500 => Some("ixw"),
        0x1600 => Some("and"),
        0x1700 => Some("xor"),
        0x1A00 => Some("asr"),
        0x1B00 => Some("lsl"),
        0x1C00 => Some("addu"),
        0x1D00 => Some("ixh"),
        0x1E00 => Some("or"),
        0x1F00 => Some("andn"),
        0x6800 => Some("mulsh"),
        _ => None,
    };
    if let Some(name) = o2 {
        return mk(
            name,
            format!("{}, {}", r(lo), r(hi)),
            InstrKind::Normal,
            None,
        );
    }
    // OI immediate forms: imm5 + 1 (mask FE00).
    match inst & 0xFE00 {
        0x2000 => {
            return mk(
                "addi",
                format!("{}, {}", r(lo), imm5 + 1),
                InstrKind::Normal,
                None,
            );
        }
        0x2200 => {
            return mk(
                "cmplti",
                format!("{}, {}", r(lo), imm5 + 1),
                InstrKind::Normal,
                None,
            );
        }
        0x2400 => {
            return mk(
                "subi",
                format!("{}, {}", r(lo), imm5 + 1),
                InstrKind::Normal,
                None,
            );
        }
        _ => {}
    }
    // bmaski mask forms, in table order OMa (FFF0), divu, OMb (FF80),
    // OMc (FF00).
    if inst & 0xFFF0 == 0x2C00 {
        return mk(
            "bmaski",
            format!("{}, {}", r(lo), imm5),
            InstrKind::Normal,
            None,
        );
    }
    if inst & 0xFFF0 == 0x2C10 {
        return mk("divu", format!("{}, r1", r(lo)), InstrKind::Normal, None);
    }
    if inst & 0xFF80 == 0x2C80 {
        return mk(
            "bmaski",
            format!("{}, {}", r(lo), imm5),
            InstrKind::Normal,
            None,
        );
    }
    if inst & 0xFF00 == 0x2D00 {
        return mk(
            "bmaski",
            format!("{}, {}", r(lo), imm5),
            InstrKind::Normal,
            None,
        );
    }
    if inst & 0xFFF0 == 0x3210 {
        return mk("divs", format!("{}, r1", r(lo)), InstrKind::Normal, None);
    }
    // OB bit/imm forms (mask FE00), plus bgeni OBRa/b/c.
    if inst & 0xFFF0 == 0x3270 {
        return mk(
            "bgeni",
            format!("{}, {}", r(lo), imm5),
            InstrKind::Normal,
            None,
        );
    }
    if inst & 0xFF80 == 0x3280 {
        return mk(
            "bgeni",
            format!("{}, {}", r(lo), imm5),
            InstrKind::Normal,
            None,
        );
    }
    if inst & 0xFF00 == 0x3300 {
        return mk(
            "bgeni",
            format!("{}, {}", r(lo), imm5),
            InstrKind::Normal,
            None,
        );
    }
    match inst & 0xFE00 {
        0x2800 => {
            return mk(
                "rsubi",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x2A00 => {
            return mk(
                "cmpnei",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x2E00 => {
            return mk(
                "andi",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x3000 => {
            return mk(
                "bclri",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x3400 => {
            return mk(
                "bseti",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x3600 => {
            return mk(
                "btsti",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        _ => {}
    }
    // Shift forms: exact-nibble O1-style (reg only) before SIa imm.
    match inst & 0xFFF0 {
        0x3800 => return mk("xsr", r(lo).to_string(), InstrKind::Normal, None),
        0x3A00 => return mk("asrc", r(lo).to_string(), InstrKind::Normal, None),
        0x3C00 => return mk("lslc", r(lo).to_string(), InstrKind::Normal, None),
        0x3E00 => return mk("lsrc", r(lo).to_string(), InstrKind::Normal, None),
        _ => {}
    }
    match inst & 0xFE00 {
        0x3800 => {
            return mk(
                "rotli",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x3A00 => {
            return mk(
                "asri",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x3C00 => {
            return mk(
                "lsli",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        0x3E00 => {
            return mk(
                "lsri",
                format!("{}, {}", r(lo), imm5),
                InstrKind::Normal,
                None,
            );
        }
        _ => {}
    }
    // I7 movi (mask F800).
    if inst & 0xF800 == 0x6000 {
        return mk(
            "movi",
            format!("{}, {}", r(lo), (inst >> 4) & 0x7F),
            InstrKind::Normal,
            None,
        );
    }
    // Literal pool: jmpi (0x70xx), jsri (0x7Fxx), else lrw.
    if inst & 0xF000 == 0x7000 {
        let pool = (addr + 2 + u64::from(inst & 0xFF) * 4) & !3;
        let lit = read_pool(bytes, base, pool, le);
        let shown = lit.unwrap_or(pool as u32);
        return match inst & 0xFF00 {
            0x7000 => mk(
                "jmpi",
                format!("0x{shown:X}"),
                InstrKind::Jump,
                lit.map(u64::from),
            ),
            0x7F00 => mk(
                "jsri",
                format!("0x{shown:X}"),
                InstrKind::Call,
                lit.map(u64::from),
            ),
            _ => mk(
                "lrw",
                format!("{}, 0x{shown:X}", r((inst >> 8) & 15)),
                InstrKind::Normal,
                None,
            ),
        };
    }
    // LS loads/stores (mask F000).
    if inst & 0xF000 >= 0x8000 && inst & 0xF000 <= 0xD000 {
        let (name, scale) = match inst & 0xF000 {
            0x8000 => ("ld", 2),
            0x9000 => ("st", 2),
            0xA000 => ("ldb", 0),
            0xB000 => ("stb", 0),
            0xC000 => ("ldh", 1),
            _ => ("sth", 1),
        };
        let disp = ((inst >> 4) & 15) << scale;
        return mk(
            name,
            format!("{}, ({}, {})", r((inst >> 8) & 15), r(lo), disp),
            InstrKind::Normal,
            None,
        );
    }
    // BR branches (mask F800).
    let br = match inst & 0xF800 {
        0xE000 => Some(("bt", InstrKind::CondJump)),
        0xE800 => Some(("bf", InstrKind::CondJump)),
        0xF000 => Some(("br", InstrKind::Jump)),
        0xF800 => Some(("bsr", InstrKind::Call)),
        _ => None,
    };
    if let Some((name, kind)) = br {
        // 11-bit signed offset in bits10-0 (tc-mcore.c
        // BFD_RELOC_MCORE_PCREL_IMM11BY2 stores val/2 in 11 bits).
        // Note: mcore-dis.c masks only 0x3FF and applies a
        // ^0x400/-0x400 sequence that is the identity on 10 bits,
        // losing the sign bit; the assembler encoding is used here.
        let off = (((inst & 0x7FF) ^ 0x400).wrapping_sub(0x400)) as i32;
        let target = (addr as i64 + 2 + i64::from(off) * 2) as u64;
        return mk(name, format!("0x{target:X}"), kind, Some(target));
    }
    None
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        if off + 2 > bytes.len() {
            out.push(Instruction::new(
                addr,
                bytes[off..].to_vec(),
                ".inst",
                &format!("{:02X}", bytes[off]),
            ));
            break;
        }
        let chunk = &bytes[off..off + 2];
        let inst = u32::from(if le {
            u16::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u16::from_be_bytes(chunk.try_into().unwrap())
        });
        match decode(inst, addr, chunk, bytes, base, le) {
            Some(ins) => out.push(ins),
            None => out.push(Instruction::new(
                addr,
                chunk.to_vec(),
                ".inst",
                &format!("0x{inst:04X}"),
            )),
        }
        off += 2;
    }
    out
}
