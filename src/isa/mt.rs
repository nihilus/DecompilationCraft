//! Subset decoder for the Morpho Technologies MT (MorphoSys mRISC)
//! scalar core, from binutils `cpu/mt.cpu` field definitions and the
//! `mt_cgen_insn_opcode_table` in `opcodes/mt-opc.c` (value + ifmt
//! mask per row).
//!
//! Layout (32-bit big-endian words; `le` is honoured when the caller
//! supplies a little-endian stream, but the mt.cpu machines are
//! big-endian): bit31 `f-msys` (1 = MorphoSys frame-buffer insn),
//! bits30-25 `f-opc`, bit24 `f-imm`, sr1 bits23-20, sr2/dr bits19-16,
//! drrr bits15-12, imm16 bits15-0. Registers are 4-bit `R0`..`R15`
//! (mt.cpu h-spr keywords; 12 also `fp`, 13 `sp`, 14 `ra`, 15 `ira` --
//! we print the numeric names so operands round-trip).
//!
//! Coverage is the scalar (msys=0) subset only, matching each row's
//! ifmt mask so stray bits fail to `.inst`:
//! - reg-reg ALU/shift (`add`..`asr`): top byte opc<<1, imm=0,
//!   dest drrr, sources sr1/sr2, low 12 bits must be zero;
//!   word `0x12000000` alone is `nop` (ifmt_nop, full mask).
//! - immediate ALU/shift/load-word (`addi`..`ldw`): imm=1,
//!   dest dr, source sr1, imm16 signed (`imm16`) or zero-extended
//!   (`imm16z` for addui/subui/andi/ori/xori/nandi/nori/xnori).
//! - `stw` (source sr2 stored via sr1+imm16s), `ldui` (bits23-20
//!   must be zero), branches `brlt/brle/breq/brne` and `jmp`
//!   (imm16o: target = addr + sext(imm16), verified by the gas
//!   misc/allinsn vectors where imm 0 branches to itself; these
//!   have a delay slot in hardware, the listing target is the
//!   semantic pc+imm from mt.cpu `(dset pc (add pc (ext SI imm16o)))`).
//! - `jal` drrr,sr1 (other fields zero), `dbnz` sr1,imm16o,
//!   `loop` sr1,loopsize and `loopi` #imm16l,loopsize
//!   (target = addr+8+(loopo<<2), from mt.cpu f-loopo handlers and
//!   the ms2.d vectors), `ei`/`di`/`break`/`iflush` (exact words),
//!   `si` frdrrr and `reti` sr1 (ifmt masks).
//!
//! MorphoSys frame-buffer instructions (bit31=1: `ldfb`, `stfb`,
//! `fbcb` family, `dfbc`, `wfbi`, ... roughly half the mt-opc table,
//! distinguished among themselves by many overlapping FC masks) are
//! NOT decoded: they sweep as one `.inst` word each, keeping the
//! listing 4-byte aligned. The scalar encodings above are the part
//! verified end-to-end by gas/testsuite/gas/mt/{allinsn,misc,ms2}.d.

use crate::model::{InstrKind, Instruction, fmt_imm};

fn r(n: u32) -> String {
    format!("R{}", n & 15)
}

fn sext16(v: u32) -> i64 {
    i64::from(v as u16 as i16)
}

/// (reg-form, imm-form) mnemonics by 6-bit f-opc for the ALU group.
/// Rows from mt_cgen_insn_opcode_table (value >> 24 gives
/// opc<<1|msys<<7|imm; the u-forms have their own imm mnemonics).
fn alu_op(opc: u32) -> Option<(&'static str, &'static str)> {
    Some(match opc {
        0x00 => ("add", "addi"),
        0x01 => ("addu", "addui"),
        0x02 => ("sub", "subi"),
        0x03 => ("subu", "subui"),
        0x04 => ("mul", "muli"),
        0x08 => ("and", "andi"),
        0x09 => ("or", "ori"),
        0x0a => ("xor", "xori"),
        0x0b => ("nand", "nandi"),
        0x0c => ("nor", "nori"),
        0x0d => ("xnor", "xnori"),
        0x10 => ("lsl", "lsli"),
        0x11 => ("lsr", "lsri"),
        0x12 => ("asr", "asri"),
        _ => return None,
    })
}

fn decode_word(word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
    if word == 0x1200_0000 {
        let mut i = Instruction::new(addr, chunk.to_vec(), "nop", "");
        i.kind = InstrKind::Nop;
        return Some(i);
    }
    if word & 0x8000_0000 != 0 {
        return None; // MorphoSys frame-buffer insn: .inst word
    }
    let opc = (word >> 25) & 0x3F;
    let imm_flag = (word >> 24) & 1;
    let sr1 = (word >> 20) & 15;
    let sr2dr = (word >> 16) & 15;
    let drrr = (word >> 12) & 15;
    let imm16 = word & 0xFFFF;
    let simm = sext16(imm16);
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // Exact-word system forms (ifmt_ei / ifmt_nop masks are FFFFFFFF).
    let exact = match word {
        0x6000_0000 => Some("ei"),
        0x6200_0000 => Some("di"),
        0x6800_0000 => Some("break"),
        0x6A00_0000 => Some("iflush"),
        _ => None,
    };
    if let Some(name) = exact {
        return mk(name, String::new(), InstrKind::Normal, None);
    }
    // si: ifmt_si mask FFFF0FFF - frdrrr is the operand.
    if word & 0xFFFF_0FFF == 0x6400_0000 {
        return mk("si", r(drrr).to_string(), InstrKind::Normal, None);
    }
    // reti: ifmt_reti mask FF0FFFFF - sr1 operand.
    if word & 0xFF0F_FFFF == 0x6600_0000 {
        return mk("reti", r(sr1).to_string(), InstrKind::Ret, None);
    }
    // ALU group.
    if let Some((reg_name, imm_name)) = alu_op(opc) {
        if imm_flag == 0 {
            if word & 0xFFF == 0 {
                return mk(
                    reg_name,
                    format!("{}, {}, {}", r(drrr), r(sr1), r(sr2dr)),
                    InstrKind::Normal,
                    None,
                );
            }
            return None;
        }
        // Immediate forms exist for every ALU opc in the table
        // (muli included); signedness per row (see immkind_is_signed).
        return imm_form(
            imm_name,
            immkind_is_signed(opc),
            sr1,
            sr2dr,
            imm16,
            addr,
            chunk,
        );
    }
    match opc {
        // ldui opc=14 (0x1d), imm=1; bits23-20 must be 0 (mask FFF00000)
        0x0E if imm_flag == 1 && sr1 == 0 => mk(
            "ldui",
            format!("{}, #{}", r(sr2dr), fmt_imm(i64::from(imm16))),
            InstrKind::Normal,
            None,
        ),
        0x0E => None,
        // ldw is opc 0x20 (val 0x41), stw opc 0x21 (val 0x43).
        0x20 if imm_flag == 1 => mk(
            "ldw",
            format!("{}, {}, #{}", r(sr2dr), r(sr1), fmt_imm(simm)),
            InstrKind::Normal,
            None,
        ),
        0x21 if imm_flag == 1 => mk(
            "stw",
            format!("{}, {}, #{}", r(sr2dr), r(sr1), fmt_imm(simm)),
            InstrKind::Normal,
            None,
        ),
        0x18 | 0x19 | 0x1A | 0x1D if imm_flag == 1 => {
            // brlt 0x18(0x31), brle 0x19(0x33), breq 0x1A(0x35),
            // brne 0x1D(0x3B)
            let name = match opc {
                0x18 => "brlt",
                0x19 => "brle",
                0x1A => "breq",
                _ => "brne",
            };
            let target = (addr as i64 + simm) as u64;
            mk(
                name,
                format!("{}, {}, 0x{target:X}", r(sr1), r(sr2dr)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        0x1B if imm_flag == 1 && sr1 == 0 && sr2dr == 0 => {
            let target = (addr as i64 + simm) as u64;
            mk(
                "jmp",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            )
        }
        0x1C if imm_flag == 0 && sr2dr == 0 && word & 0xFFF == 0 => {
            // jal: sr1 is the jump-register source, drrr the link reg
            mk(
                "jal",
                format!("{}, {}", r(drrr), r(sr1)),
                InstrKind::Call,
                None,
            )
        }
        0x1E if imm_flag == 1 && sr2dr == 0 => {
            let target = (addr as i64 + simm) as u64;
            mk(
                "dbnz",
                format!("{}, 0x{target:X}", r(sr1)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        0x1F if imm_flag == 0 && sr2dr == 0 && (word >> 8) & 0xFF == 0 => {
            // loop sr1, loopsize: bits7-0 loopo, mask FF0FFF00.
            let target = addr + 8 + u64::from(word & 0xFF) * 4;
            mk(
                "loop",
                format!("{}, 0x{target:X}", r(sr1)),
                InstrKind::Normal,
                Some(target),
            )
        }
        0x1F if imm_flag == 1 => {
            // loopi #imm16l(bits23-8), loopsize(bits7-0)
            let target = addr + 8 + u64::from(word & 0xFF) * 4;
            mk(
                "loopi",
                format!(
                    "#{}, 0x{target:X}",
                    fmt_imm(i64::from((word >> 8) & 0xFFFF))
                ),
                InstrKind::Normal,
                Some(target),
            )
        }
        _ => None,
    }
}

fn immkind_is_signed(opc: u32) -> bool {
    // signed imm16 rows: addi, subi, muli, lsli, lsri, asri
    matches!(opc, 0x00 | 0x02 | 0x04 | 0x10 | 0x11 | 0x12)
}

fn imm_form(
    name: &str,
    signed: bool,
    sr1: u32,
    dr: u32,
    imm16: u32,
    addr: u64,
    chunk: &[u8],
) -> Option<Instruction> {
    let v = if signed {
        sext16(imm16)
    } else {
        i64::from(imm16)
    };
    let mut i = Instruction::new(
        addr,
        chunk.to_vec(),
        name,
        &format!("{}, {}, #{}", r(dr), r(sr1), fmt_imm(v)),
    );
    i.kind = InstrKind::Normal;
    Some(i)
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
        match decode_word(word, addr, chunk) {
            Some(ins) => out.push(ins),
            None => {
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
