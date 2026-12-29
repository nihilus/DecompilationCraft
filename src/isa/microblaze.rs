//! Xilinx MicroBlaze subset decoder (32-bit fixed width, either byte
//! order): Type A immediate forms, Type B register forms, immediate
//! and register branches, returns, loads/stores and the FPU/FSL-free
//! core. Anything else becomes a `.inst` word so the listing stays
//! 4-byte aligned.
//!
//! Sources: GNU binutils `opcodes/microblaze-opc.h` and
//! `opcodes/microblaze-dis.c` (opcode/mask table and operand printing;
//! NetBSD binutils mirror of sourceware binutils-gdb) and AMD UG984
//! instruction summary (field positions: opcode bits 31-26, Rd 25-21,
//! Ra 20-16, Rb 15-11, Imm16 15-0). PC-relative immediate branches
//! target `addr + sx16(imm)` (binutils `microblaze_get_target_address`);
//! register branches have no static target. The `imm` prefix word is
//! decoded on its own; a following instruction keeps its own low
//! Imm16, so prefixed 32-bit immediates/targets are not folded.
//! `nop` is the binutils encoding `or r0, r0, r0` (0x8000_0000, UG984
//! assembler note); `addi r0, r0, 0` is also shown as `nop`.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn r(n: u32) -> String {
    format!("r{}", n & 31)
}

pub fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let prim = word >> 26;
    let rd = (word >> 21) & 31;
    let ra = (word >> 16) & 31;
    let rb = (word >> 11) & 31;
    let low11 = word & 0x7ff;
    let imm = (word & 0xffff) as i16 as i64;
    let uimm = (word & 0xffff) as i64;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    let reg3 = |name: &str| {
        mk(
            name,
            format!("{}, {}, {}", r(rd), r(ra), r(rb)),
            InstrKind::Normal,
            None,
        )
    };
    let imm_op = |name: &str, value: i64| {
        mk(
            name,
            format!("{}, {}, {}", r(rd), r(ra), fmt_imm(value)),
            InstrKind::Normal,
            None,
        )
    };

    // binutils: nop is the exact word or r0, r0, r0.
    if word == 0x8000_0000 {
        return mk("nop", String::new(), InstrKind::Nop, None);
    }
    // imm prefix: high 16 bits fixed at 0xB000 (OPCODE_MASK_H12).
    if word >> 16 == 0xB000 {
        return mk("imm", fmt_imm(uimm), InstrKind::Normal, None);
    }

    match prim {
        0..=7 => {
            // Arithmetic Type B; prim 5 low bits 1/3 are cmp/cmpu.
            let name = if prim == 5 {
                match low11 {
                    0 => "rsubk",
                    1 => "cmp",
                    3 => "cmpu",
                    _ => return None,
                }
            } else {
                if low11 != 0 {
                    return None;
                }
                [
                    "add", "rsub", "addc", "rsubc", "addk", "rsubk", "addkc", "rsubkc",
                ][prim as usize]
            };
            Some(reg3(name)?)
        }
        8..=15 => {
            // Arithmetic Type A immediate forms.
            if prim == 8 && rd == 0 && ra == 0 && imm == 0 {
                return mk("nop", String::new(), InstrKind::Nop, None);
            }
            let name = [
                "addi", "rsubi", "addic", "rsubic", "addik", "rsubik", "addikc", "rsubikc",
            ][(prim - 8) as usize];
            Some(imm_op(name, imm)?)
        }
        16 => {
            let name = match low11 {
                0 => "mul",
                1 => "mulh",
                2 => "mulhsu",
                3 => "mulhu",
                _ => return None,
            };
            Some(reg3(name)?)
        }
        17 => {
            // Barrel shifts, register form: sub-opcode in bits 10-9.
            let name = match (word >> 9) & 3 {
                0 => "bsrl",
                1 => "bsra",
                2 => "bsll",
                _ => return None,
            };
            Some(reg3(name)?)
        }
        18 => {
            let name = match low11 {
                0 => "idiv",
                2 => "idivu",
                _ => return None,
            };
            Some(reg3(name)?)
        }
        22 => {
            // FPU register forms (low11 selects the operation).
            let (name, unary) = match low11 {
                0x000 => ("fadd", false),
                0x080 => ("frsub", false),
                0x100 => ("fmul", false),
                0x180 => ("fdiv", false),
                0x200 => ("fcmp.un", false),
                0x210 => ("fcmp.lt", false),
                0x220 => ("fcmp.eq", false),
                0x230 => ("fcmp.le", false),
                0x240 => ("fcmp.gt", false),
                0x250 => ("fcmp.ne", false),
                0x260 => ("fcmp.ge", false),
                0x280 => ("flt", true),
                0x300 => ("fint", true),
                0x380 => ("fsqrt", true),
                _ => return None,
            };
            if unary {
                Some(mk(
                    name,
                    format!("{}, {}", r(rd), r(ra)),
                    InstrKind::Normal,
                    None,
                )?)
            } else {
                Some(reg3(name)?)
            }
        }
        24 => Some(imm_op("muli", imm)?),
        25 => {
            // Barrel shifts, immediate form: imm5 in bits 4-0,
            // sub-opcode in bits 10-9; Rb field and bits 8-5 are 0.
            if rb != 0 || (word >> 5) & 0xf != 0 {
                return None;
            }
            let name = match (word >> 9) & 3 {
                0 => "bsrli",
                1 => "bsrai",
                2 => "bslli",
                _ => return None,
            };
            Some(mk(
                name,
                format!("{}, {}, {}", r(rd), r(ra), word & 31),
                InstrKind::Normal,
                None,
            )?)
        }
        32..=35 => {
            // Logical Type B plus the pcmp* byte-compare forms.
            let name = match low11 {
                0 => ["or", "and", "xor", "andn"][(prim - 32) as usize],
                0x400 => ["pcmpbf", "pcmpbc", "pcmpeq", "pcmpne"][(prim - 32) as usize],
                _ => return None,
            };
            Some(reg3(name)?)
        }
        36 => {
            // Unary Rd, Ra forms; the low16 is the fixed sub-opcode.
            if low11 == 0x1e0 || low11 == 0x1e2 {
                let name = if low11 == 0x1e0 { "swapb" } else { "swaph" };
                return Some(mk(
                    name,
                    format!("{}, {}", r(rd), r(ra)),
                    InstrKind::Normal,
                    None,
                )?);
            }
            let name = match word & 0xffff {
                0x0001 => "sra",
                0x0021 => "src",
                0x0041 => "srl",
                0x0060 => "sext8",
                0x0061 => "sext16",
                0x00e0 => "clz",
                _ => return None,
            };
            Some(mk(
                name,
                format!("{}, {}", r(rd), r(ra)),
                InstrKind::Normal,
                None,
            )?)
        }
        38 => {
            // Register branches: bits 20-16 select br/bra/brk forms,
            // low11 must be 0. Target is in Rb (or PC+Rb), so no
            // static target.
            if low11 != 0 {
                return None;
            }
            match (word >> 16) & 31 {
                0 => Some(mk("br", r(rb), InstrKind::Jump, None)?),
                16 => Some(mk("brd", r(rb), InstrKind::Jump, None)?),
                8 => Some(mk("bra", r(rb), InstrKind::Jump, None)?),
                24 => Some(mk("brad", r(rb), InstrKind::Jump, None)?),
                20 => Some(mk(
                    "brld",
                    format!("{}, {}", r(rd), r(rb)),
                    InstrKind::Call,
                    None,
                )?),
                28 => Some(mk(
                    "brald",
                    format!("{}, {}", r(rd), r(rb)),
                    InstrKind::Call,
                    None,
                )?),
                12 => Some(mk(
                    "brk",
                    format!("{}, {}", r(rd), r(rb)),
                    InstrKind::Normal,
                    None,
                )?),
                _ => None,
            }
        }
        39 => {
            // Conditional register branches: cond bits 23-21,
            // delay bit 25, bit 24 and low11 fixed 0.
            if (word >> 24) & 1 != 0 || low11 != 0 {
                return None;
            }
            let base = match (word >> 21) & 7 {
                0 => "beq",
                1 => "bne",
                2 => "blt",
                3 => "ble",
                4 => "bgt",
                5 => "bge",
                _ => return None,
            };
            let name = if (word >> 25) & 1 != 0 {
                format!("{base}d")
            } else {
                base.to_string()
            };
            Some(mk(
                &name,
                format!("{}, {}", r(ra), r(rb)),
                InstrKind::CondJump,
                None,
            )?)
        }
        40..=43 => {
            // Logical immediate forms; imm is zero-extended.
            let name = ["ori", "andi", "xori", "andni"][(prim - 40) as usize];
            Some(imm_op(name, uimm)?)
        }
        45 => {
            // Returns: sub-opcode in bits 25-21, Ra and imm16.
            let name = match rd {
                16 => "rtsd",
                17 => "rtid",
                18 => "rtbd",
                20 => "rted",
                _ => return None,
            };
            Some(mk(
                name,
                format!("{}, {}", r(ra), fmt_imm(imm)),
                InstrKind::Ret,
                None,
            )?)
        }
        46 => {
            // Immediate branches: bits 20-16 select the form.
            // 0/16/20 are PC-relative, 8/24/28 absolute; 12 is brki.
            match (word >> 16) & 31 {
                0 => {
                    let t = (addr as i64 + imm) as u64;
                    Some(mk("bri", format!("0x{t:X}"), InstrKind::Jump, Some(t))?)
                }
                16 => {
                    let t = (addr as i64 + imm) as u64;
                    Some(mk("brid", format!("0x{t:X}"), InstrKind::Jump, Some(t))?)
                }
                8 => {
                    let t = imm as u64;
                    Some(mk("brai", format!("0x{t:X}"), InstrKind::Jump, Some(t))?)
                }
                24 => {
                    let t = imm as u64;
                    Some(mk("braid", format!("0x{t:X}"), InstrKind::Jump, Some(t))?)
                }
                20 => {
                    let t = (addr as i64 + imm) as u64;
                    Some(mk(
                        "brlid",
                        format!("{}, 0x{t:X}", r(rd)),
                        InstrKind::Call,
                        Some(t),
                    )?)
                }
                28 => {
                    let t = imm as u64;
                    Some(mk(
                        "bralid",
                        format!("{}, 0x{t:X}", r(rd)),
                        InstrKind::Call,
                        Some(t),
                    )?)
                }
                12 => Some(mk(
                    "brki",
                    format!("{}, {}", r(rd), fmt_imm(imm)),
                    InstrKind::Normal,
                    None,
                )?),
                _ => None,
            }
        }
        47 => {
            // Conditional immediate branches, PC-relative.
            if (word >> 24) & 1 != 0 {
                return None;
            }
            let base = match (word >> 21) & 7 {
                0 => "beqi",
                1 => "bnei",
                2 => "blti",
                3 => "blei",
                4 => "bgti",
                5 => "bgei",
                _ => return None,
            };
            let name = if (word >> 25) & 1 != 0 {
                format!("{base}d")
            } else {
                base.to_string()
            };
            let t = (addr as i64 + imm) as u64;
            Some(mk(
                &name,
                format!("{}, 0x{t:X}", r(ra)),
                InstrKind::CondJump,
                Some(t),
            )?)
        }
        48..=50 | 52..=54 => {
            // Register loads/stores: Rd is the loaded/stored register,
            // address is Ra+Rb; low11 picks plain/reverse/exclusive/ea.
            let (plain, rev, ea, x) = match prim {
                48 => ("lbu", "lbur", "lbuea", None),
                49 => ("lhu", "lhur", "lhuea", None),
                50 => ("lw", "lwr", "lwea", Some("lwx")),
                52 => ("sb", "sbr", "sbea", None),
                53 => ("sh", "shr", "shea", None),
                _ => ("sw", "swr", "swea", Some("swx")),
            };
            let name = match low11 {
                0 => plain,
                0x200 => rev,
                0x080 => ea,
                0x400 => match x {
                    Some(n) => n,
                    None => return None,
                },
                _ => return None,
            };
            Some(reg3(name)?)
        }
        56..=58 => {
            // Immediate loads, signed address immediate.
            let name = ["lbui", "lhui", "lwi"][(prim - 56) as usize];
            Some(imm_op(name, imm)?)
        }
        60..=62 => {
            let name = ["sbi", "shi", "swi"][(prim - 60) as usize];
            Some(imm_op(name, imm)?)
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= bytes.len() {
        let chunk = &bytes[off..off + 4];
        let word = if le {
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
