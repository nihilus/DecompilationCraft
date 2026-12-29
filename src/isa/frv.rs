//! Fujitsu FR-V subset decoder, one `Instruction` per 32-bit
//! instruction slot, in the byte order the caller selects.
//!
//! Sources, checked before writing (binutils-gdb 2.44, fetched
//! from sources.debian.org): `opcodes/frv-opc.c` (CGEN formats and
//! opcode values, including the VLIW packing tables),
//! `cpu/frv.cpu` (field layouts, major categories, condition-code
//! and register keywords, `nop`/`ret` macro definitions),
//! `opcodes/frv-dis.c`, `bfd/elf32-frv.c`, and the gas testsuite
//! vectors in `gas/testsuite/gas/frv/allinsn.s` /
//! `gas/testsuite/gas/frv/allinsn.d`, from which the unit-test
//! encodings below are taken verbatim.
//!
//! Corrections to the guessed encodings in the task: a FR-V
//! instruction is 32 bits, not 64. The ISA definition in
//! `frv.cpu` says `(base-insn-bitsize 32)` and
//! `(parallel-insns 8)`: a VLIW packet is a *sequence* of 32-bit
//! instructions (up to 8 slots in a packet on FR550), terminated
//! by the pack bit. There are no 64-bit instruction words and no
//! opcode in bits 63-58. Pack bit 31 is 1 on the last instruction
//! of a packet and 0 (printed `.p` by binutils) on the others;
//! the keyword table in `frv.cpu` is `(("" 1) (".p" 0) (".P" 0))`.
//! This sweep emits one `Instruction` per 32-bit slot and does
//! not group packets; unknown slots become a 4-byte `.inst`,
//! not width 8. Byte order is big-endian in binutils
//! (`(endian big)` in `frv.cpu`, `TARGET_BIG_SYM` in
//! `elf32-frv.c`; the gas dump shows `add sp,sp,sp` as bytes
//! `82 00 10 01`), so the `le` parameter should be passed false
//! at the call site (see the registration snippet in the
//! handoff).
//!
//! Layout of a 32-bit slot (MSB first), from the `ifmt_*` format
//! masks in `frv-opc.c` and the `f-*` fields in `frv.cpu`
//! (`insn-lsb0? #t`): bit 31 pack, bits 30-25 `GRk`, bits 24-18
//! the 7-bit primary opcode `op`, bits 17-12 `GRi`, bits 11-10
//! `ICCi_1` (must be 0 in the plain forms below), bits 9-6
//! `ope2` (bits 11-6 `ope1` in the load/store forms), bits 5-0
//! `GRj`. Immediate forms reuse bits 11-0 as signed `d12`.
//! Registers print as `gr0`..`gr63` (gas also accepts `sp` for
//! gr1 and `fp` for gr2; binutils prints those aliases).
//!
//! `ret` has no encoding of its own in binutils: it is a
//! NO-DIS macro alias for one exact `bralr` word
//! (`(+ pack ICC_ra (ICCi_2-null) OP_0E hint_taken OPE3_02
//! (ccond-null) (s12-null))`), decoded as `ret` here. `nop` is
//! likewise the macro alias for `ori gr0,0,gr0`. Branch targets:
//! `label16` (bits 15-0, signed, x4 from the instruction
//! address) for the OP_06 branches and `label24` (bits 30-25
//! sign-extended <<18 | bits 17-0, signed, x4) for `call`.
//! Float/media majors, conditional-execute (`c*`) and
//! condition-code (`*cc`) forms, and everything else outside
//! the subset become a 4-byte `.inst`.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn gr(n: u32) -> String {
    format!("gr{}", n & 0x3f)
}

fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v as u64) << shift) as i64 >> shift
}

/// Integer branch condition names, `f-int-cc` bits 30-27
/// (`int-cc` enum in frv.cpu, in declaration order).
const INT_CC: [&str; 16] = [
    "nev", "c", "v", "lt", "eq", "ls", "n", "le", "ra", "nc", "nv", "ge", "ne", "hi", "p", "gt",
];

pub fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let grk = (word >> 25) & 0x3f;
    let op = (word >> 18) & 0x7f;
    let gri = (word >> 12) & 0x3f;
    let grj = word & 0x3f;
    let icci1 = (word >> 10) & 0x3;
    let ope2 = (word >> 6) & 0xf;
    let ope1 = (word >> 6) & 0x3f;
    let d12 = sext(word & 0xfff, 12);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_le_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };

    // Macro aliases first: nop is ori gr0,0,gr0 (op 34, all other
    // low fields zero) and ret is the single bralr word with
    // ICC_ra, hint_taken, OPE3_02 and all null fields zero. The
    // pack bit (bit 31) is excluded from both patterns.
    let low = word & 0x7fff_ffff;
    if low == 0x0088_0000 {
        return mk("nop", String::new(), InstrKind::Nop, None);
    }
    if low == 0x403a_4000 {
        return mk("ret", String::new(), InstrKind::Ret, None);
    }

    match op {
        // Register-register ALU: op 0 = add/sub group, op 1 =
        // and/or/xor group, selected by ope2 (bits 9-6). The
        // *cc forms share these opcodes but have ICCi_1 in bits
        // 11-10, so nonzero there is outside the subset.
        0 | 1 if icci1 == 0 => {
            let name = match (op, ope2) {
                (0, 0) => "add",
                (0, 4) => "sub",
                (1, 0) => "and",
                (1, 2) => "or",
                (1, 4) => "xor",
                _ => return None,
            };
            mk(
                name,
                format!("{}, {}, {}", gr(gri), gr(grj), gr(grk)),
                InstrKind::Normal,
                None,
            )
        }
        // Loads through @(GRi,GRj): op 2, selected by ope1 bits 11-6.
        2 => {
            let name = match ope1 {
                0 => "ldsb",
                1 => "ldub",
                2 => "ldsh",
                3 => "lduh",
                4 => "ld",
                _ => return None,
            };
            mk(
                name,
                format!("@({}, {}), {}", gr(gri), gr(grj), gr(grk)),
                InstrKind::Normal,
                None,
            )
        }
        // Stores through @(GRi,GRj): op 3, source register in GRk.
        3 => {
            let name = match ope1 {
                0 => "stb",
                1 => "sth",
                2 => "st",
                _ => return None,
            };
            mk(
                name,
                format!("{}, @({}, {})", gr(grk), gr(gri), gr(grj)),
                InstrKind::Normal,
                None,
            )
        }
        // PC-relative integer branches: condition in bits 30-27,
        // ICCi_2 register in bits 26-25, hint in bits 17-16 (any
        // value is accepted by the binutils disassembler, so it
        // is not printed), label16 in bits 15-0 scaled by 4.
        6 => {
            let cc = ((word >> 27) & 0xf) as usize;
            let icci2 = (word >> 25) & 0x3;
            let target = addr.wrapping_add((sext(word & 0xffff, 16) * 4) as u64);
            match cc {
                8 if icci2 == 0 => mk(
                    "bra",
                    format!("0x{target:X}"),
                    InstrKind::Jump,
                    Some(target),
                ),
                0 if icci2 == 0 && word & 0xffff == 0 => {
                    // bno: the label16 field is a null field.
                    mk("bno", String::new(), InstrKind::CondJump, None)
                }
                0 | 8 => None,
                _ => mk(
                    &format!("b{}", INT_CC[cc]),
                    format!("icc{icci2}, 0x{target:X}"),
                    InstrKind::CondJump,
                    Some(target),
                ),
            }
        }
        // jmpl/calll (op 12) and jmpil/callil (op 13): bits 30-26
        // are a null field, bit 25 is the link indicator. Other
        // OP_0E branch-to-LR forms (bralr/beqlr/...) are outside
        // the subset except the exact ret pattern handled above.
        12 if (word >> 26) & 0x1f == 0 && (word >> 6) & 0x3f == 0 => {
            let link = (word >> 25) & 1 == 1;
            let (name, kind) = if link {
                ("calll", InstrKind::Call)
            } else {
                ("jmpl", InstrKind::Jump)
            };
            mk(name, format!("@({}, {})", gr(gri), gr(grj)), kind, None)
        }
        13 if (word >> 26) & 0x1f == 0 => {
            let link = (word >> 25) & 1 == 1;
            let (name, kind) = if link {
                ("callil", InstrKind::Call)
            } else {
                ("jmpil", InstrKind::Jump)
            };
            mk(
                name,
                format!("@({}, {})", gr(gri), fmt_imm(d12)),
                kind,
                None,
            )
        }
        // call label24: bits 30-25 are the sign-extended high
        // 6 bits of the 24-bit field, bits 17-0 the low 18 bits;
        // the combined signed value is scaled by 4 from pc.
        15 => {
            let hi = sext((word >> 25) & 0x3f, 6);
            let disp = hi * (1 << 18) + (word & 0x3ffff) as i64;
            let target = addr.wrapping_add((disp * 4) as u64);
            mk(
                "call",
                format!("0x{target:X}"),
                InstrKind::Call,
                Some(target),
            )
        }
        // Immediate ALU: signed d12 in bits 11-0.
        16 => mk(
            "addi",
            format!("{}, {}, {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        20 => mk(
            "subi",
            format!("{}, {}, {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        32 => mk(
            "andi",
            format!("{}, {}, {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        34 => mk(
            "ori",
            format!("{}, {}, {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        36 => mk(
            "xori",
            format!("{}, {}, {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        // Immediate loads through @(GRi,$d12).
        48 => mk(
            "ldsbi",
            format!("@({}, {}), {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        49 => mk(
            "ldshi",
            format!("@({}, {}), {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        50 => mk(
            "ldi",
            format!("@({}, {}), {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        53 => mk(
            "ldubi",
            format!("@({}, {}), {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        54 => mk(
            "lduhi",
            format!("@({}, {}), {}", gr(gri), fmt_imm(d12), gr(grk)),
            InstrKind::Normal,
            None,
        ),
        // Immediate stores through @(GRi,$d12).
        80 => mk(
            "stbi",
            format!("{}, @({}, {})", gr(grk), gr(gri), fmt_imm(d12)),
            InstrKind::Normal,
            None,
        ),
        81 => mk(
            "sthi",
            format!("{}, @({}, {})", gr(grk), gr(gri), fmt_imm(d12)),
            InstrKind::Normal,
            None,
        ),
        82 => mk(
            "sti",
            format!("{}, @({}, {})", gr(grk), gr(gri), fmt_imm(d12)),
            InstrKind::Normal,
            None,
        ),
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
        let addr = base.wrapping_add(off as u64);
        match decode_word(word, addr) {
            Some(mut ins) => {
                ins.bytes = chunk.to_vec();
                out.push(ins);
            }
            None => {
                out.push(Instruction::new(
                    addr,
                    chunk.to_vec(),
                    ".inst",
                    &format!("{word:08X}"),
                ));
            }
        }
        off += 4;
    }
    out
}
