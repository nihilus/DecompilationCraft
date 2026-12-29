//! Intel 8085 decoder: the official 8085 opcode table (246 defined
//! opcodes). The ten codes Intel leaves undefined - 08, 10, 18, 28,
//! 38, CB, D9, DD, ED, FD (they do things on the 8085H and in some
//! clones, but are not in the 8085 manual) - sweep as `.inst`.
//!
//! The table is regular and decoded by pattern:
//!
//! ```text
//! 40-7F  MOV dst,src matrix (76 = HLT)
//! 80-BF  ADD ADC SUB SBB ANA XRA ORA CMP r   (r = B C D E H L M A)
//! C0-FF  row: RNZ..RM, POP, JNZ..JM, JMP, CNZ..CM, PUSH,
//!        ADI ACI SUI SBI ANI XRI ORI CPI, RST 0-7, RET/CALL,
//!        IN/OUT, XTHL PCHL XCHG SPHL DI EI
//! 00-3F  LXI/INX/DCX/DAD rp, INR/DCR/MVI r, STAX/LDAX B/D,
//!        SHLD/LHLD/STA/LDA, RLC RRC RAL RAR DAA CMA STC CMC,
//!        RIM (20) and SIM (30) - the 8085 additions to the 8080
//! ```
//!
//! Register pairs are spelled as the Intel manual spells them:
//! `B`, `D`, `H`, `SP` (and `PSW` for PUSH/POP). `M` is memory at
//! (HL). 16-bit operands are little-endian (`lo, hi`). Instruction
//! lengths 1-3 bytes. Immediates print as `0xNN`, addresses `0xNNNN`.

use crate::model::{InstrKind, Instruction};

/// 8-bit registers/memory by encoding: B C D E H L M A.
const REG8: [&str; 8] = ["b", "c", "d", "e", "h", "l", "m", "a"];
/// Register pairs for LXI/INX/DCX/DAD, manual spelling.
const RP: [&str; 4] = ["b", "d", "h", "sp"];
/// Register pairs for PUSH/POP.
const RP_STACK: [&str; 4] = ["b", "d", "h", "psw"];
/// ALU by bits 5-3 of the opcode.
const ALU: [&str; 8] = ["add", "adc", "sub", "sbb", "ana", "xra", "ora", "cmp"];
const ALU_IMM: [&str; 8] = ["adi", "aci", "sui", "sbi", "ani", "xri", "ori", "cpi"];
/// Condition codes NZ Z NC C PO PE P M.
const CC_JUMP: [&str; 8] = ["jnz", "jz", "jnc", "jc", "jpo", "jpe", "jp", "jm"];
const CC_CALL: [&str; 8] = ["cnz", "cz", "cnc", "cc", "cpo", "cpe", "cp", "cm"];
const CC_RET: [&str; 8] = ["rnz", "rz", "rnc", "rc", "rpo", "rpe", "rp", "rm"];

pub fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let op = *bytes.first()?;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>, n: usize| {
        let mut i = Instruction::new(addr, bytes[..n].to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some((i, n))
    };
    let imm8 = |bytes: &[u8]| -> Option<u8> { bytes.get(1).copied() };
    let addr16 = |bytes: &[u8]| -> Option<u16> {
        Some(u16::from_le_bytes([*bytes.get(1)?, *bytes.get(2)?]))
    };
    let reg = |field: u8| REG8[(field & 7) as usize];

    // MOV matrix 40-7F, except 76 HLT.
    if (0x40..=0x7F).contains(&op) {
        if op == 0x76 {
            return mk("hlt", String::new(), InstrKind::Normal, None, 1);
        }
        return mk(
            "mov",
            format!("{}, {}", reg(op >> 3), reg(op)),
            InstrKind::Normal,
            None,
            1,
        );
    }

    // ALU register/memory 80-BF; the accumulator is implicit.
    if (0x80..=0xBF).contains(&op) {
        return mk(
            ALU[((op >> 3) & 7) as usize],
            reg(op).to_string(),
            InstrKind::Normal,
            None,
            1,
        );
    }

    // The C0-FF row, by low bits. Mask patterns first; the exact
    // singletons (C3 JMP, C9 RET, CD CALL, D3 OUT, DB IN, E3 XTHL,
    // E9 PCHL, EB XCHG, F3 DI, F9 SPHL, FB EI) cannot collide with
    // them, and the undefined CB/D9/DD/ED/FD match none of them.
    let rp = ((op >> 4) & 3) as usize;
    let cc = ((op >> 3) & 7) as usize;
    if op & 0xC7 == 0xC0 {
        return mk(CC_RET[cc], String::new(), InstrKind::Ret, None, 1);
    }
    if op & 0xCF == 0xC1 {
        return mk("pop", RP_STACK[rp].to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xC7 == 0xC2 {
        let a = addr16(bytes)?;
        return mk(
            CC_JUMP[cc],
            format!("0x{a:04X}"),
            InstrKind::CondJump,
            Some(u64::from(a)),
            3,
        );
    }
    if op & 0xC7 == 0xC4 {
        let a = addr16(bytes)?;
        return mk(
            CC_CALL[cc],
            format!("0x{a:04X}"),
            InstrKind::Call,
            Some(u64::from(a)),
            3,
        );
    }
    if op & 0xCF == 0xC5 {
        return mk("push", RP_STACK[rp].to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xC7 == 0xC6 {
        return mk(
            ALU_IMM[cc],
            format!("0x{:02X}", imm8(bytes)?),
            InstrKind::Normal,
            None,
            2,
        );
    }
    if op & 0xC7 == 0xC7 {
        // RST n: call to the fixed vector at 8*n.
        let n = cc as u64;
        return mk("rst", format!("{n}"), InstrKind::Call, Some(8 * n), 1);
    }
    match op {
        0xC3 => {
            let a = addr16(bytes)?;
            return mk(
                "jmp",
                format!("0x{a:04X}"),
                InstrKind::Jump,
                Some(u64::from(a)),
                3,
            );
        }
        0xC9 => return mk("ret", String::new(), InstrKind::Ret, None, 1),
        0xCD => {
            let a = addr16(bytes)?;
            return mk(
                "call",
                format!("0x{a:04X}"),
                InstrKind::Call,
                Some(u64::from(a)),
                3,
            );
        }
        0xD3 => {
            return mk(
                "out",
                format!("0x{:02X}", imm8(bytes)?),
                InstrKind::Normal,
                None,
                2,
            );
        }
        0xDB => {
            return mk(
                "in",
                format!("0x{:02X}", imm8(bytes)?),
                InstrKind::Normal,
                None,
                2,
            );
        }
        0xE3 => return mk("xthl", String::new(), InstrKind::Normal, None, 1),
        0xE9 => return mk("pchl", String::new(), InstrKind::Jump, None, 1),
        0xEB => return mk("xchg", String::new(), InstrKind::Normal, None, 1),
        0xF3 => return mk("di", String::new(), InstrKind::Normal, None, 1),
        0xF9 => return mk("sphl", String::new(), InstrKind::Normal, None, 1),
        0xFB => return mk("ei", String::new(), InstrKind::Normal, None, 1),
        _ => {}
    }

    // Register-pair and register patterns in 00-3F.
    if op & 0xCF == 0x01 {
        let a = addr16(bytes)?;
        return mk(
            "lxi",
            format!("{}, 0x{a:04X}", RP[rp]),
            InstrKind::Normal,
            None,
            3,
        );
    }
    if op & 0xCF == 0x03 {
        return mk("inx", RP[rp].to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xCF == 0x09 {
        return mk("dad", RP[rp].to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xCF == 0x0B {
        return mk("dcx", RP[rp].to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xC7 == 0x04 {
        return mk("inr", reg(op >> 3).to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xC7 == 0x05 {
        return mk("dcr", reg(op >> 3).to_string(), InstrKind::Normal, None, 1);
    }
    if op & 0xC7 == 0x06 {
        return mk(
            "mvi",
            format!("{}, 0x{:02X}", reg(op >> 3), imm8(bytes)?),
            InstrKind::Normal,
            None,
            2,
        );
    }

    // Remaining singletons, including the 8085-only RIM/SIM.
    match op {
        0x00 => mk("nop", String::new(), InstrKind::Nop, None, 1),
        0x02 => mk("stax", "b".to_string(), InstrKind::Normal, None, 1),
        0x12 => mk("stax", "d".to_string(), InstrKind::Normal, None, 1),
        0x0A => mk("ldax", "b".to_string(), InstrKind::Normal, None, 1),
        0x1A => mk("ldax", "d".to_string(), InstrKind::Normal, None, 1),
        0x07 => mk("rlc", String::new(), InstrKind::Normal, None, 1),
        0x0F => mk("rrc", String::new(), InstrKind::Normal, None, 1),
        0x17 => mk("ral", String::new(), InstrKind::Normal, None, 1),
        0x1F => mk("rar", String::new(), InstrKind::Normal, None, 1),
        0x20 => mk("rim", String::new(), InstrKind::Normal, None, 1),
        0x27 => mk("daa", String::new(), InstrKind::Normal, None, 1),
        0x2F => mk("cma", String::new(), InstrKind::Normal, None, 1),
        0x30 => mk("sim", String::new(), InstrKind::Normal, None, 1),
        0x37 => mk("stc", String::new(), InstrKind::Normal, None, 1),
        0x3F => mk("cmc", String::new(), InstrKind::Normal, None, 1),
        0x22 => {
            let a = addr16(bytes)?;
            mk("shld", format!("0x{a:04X}"), InstrKind::Normal, None, 3)
        }
        0x2A => {
            let a = addr16(bytes)?;
            mk("lhld", format!("0x{a:04X}"), InstrKind::Normal, None, 3)
        }
        0x32 => {
            let a = addr16(bytes)?;
            mk("sta", format!("0x{a:04X}"), InstrKind::Normal, None, 3)
        }
        0x3A => {
            let a = addr16(bytes)?;
            mk("lda", format!("0x{a:04X}"), InstrKind::Normal, None, 3)
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n > 0 => {
                out.push(ins);
                off += n;
            }
            _ => {
                // Undefined opcode, or truncated at the buffer end.
                out.push(Instruction::new(
                    addr,
                    bytes[off..off + 1].to_vec(),
                    ".inst",
                    &format!("{:02X}", bytes[off]),
                ));
                off += 1;
            }
        }
    }
    out
}
