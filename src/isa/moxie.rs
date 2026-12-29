//! Moxie (Red Hat) subset decoder: 16-bit instructions with 4- and
//! 6-byte immediate forms, either byte order (`le` selects it).
//!
//! Encoding (binutils `opcodes/moxie-opc.c` / `opcodes/moxie-dis.c`,
//! https://gnu.googlesource.com/binutils-gdb/+/master/opcodes/moxie-opc.c):
//! - Form 1, bit 15 = 0: `0oooooooaaaabbbb` - 7-bit opcode, A, B.
//!   Operand flavours: none, A, A+B, A+imm32 (`ldi.*`/`lda.*`),
//!   imm32 only (`swi`), imm32 address (`jsra`/`jmpa`),
//!   `A,(B)` loads, `(A),B` stores, `imm32,A` absolute stores
//!   (`sta.*`), and the 2-byte-offset forms (`ldo.*`/`sto.*`,
//!   imm16 in the following halfword).
//! - Form 2, bits 15-14 = `10`: `10ooaaaavvvvvvvv` - `inc`/`dec`/
//!   `gsr`/`ssr` on register A with an unsigned 8-bit immediate.
//! - Form 3, bits 15-14 = `11`: `11oooovvvvvvvvvv` - branches with a
//!   signed 10-bit PC-relative immediate scaled by 2; the target is
//!   `addr + 2 + disp` (binutils `INST2OFFSET`).
//!
//! Registers use the binutils names: index 0 is `$fp`, 1 is `$sp`,
//! 2..15 are `$r0`..`$r13`. There is no `br r14` return idiom in the
//! current table: `ret` is a dedicated no-argument Form 1 opcode
//! (0x04). `push`/`pop` are Form 1 A,B instructions and print both
//! registers exactly as binutils does.
//!
//! Covered: every non-`bad` Form 1 opcode (0x01-0x39 except the bad
//! slots), all of Form 2, and the ten Form 3 branches. Bad/reserved
//! slots and truncated immediate forms become `.inst` at width 2 so
//! the sweep stays aligned; a lone trailing byte emits nothing.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct MoxieIsa;
//! impl Isa for MoxieIsa {
//!     fn id(&self) -> &'static str { "moxie" }
//!     fn name(&self) -> &'static str { "Moxie (Red Hat)" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         moxie::sweep(bytes, base, false)
//!     }
//! }
//! // in names(): ("moxie", "Moxie (Red Hat)"), no "(stub)" suffix.
//! ```

use crate::model::{InstrKind, Instruction};

const REGS: [&str; 16] = [
    "$fp", "$sp", "$r0", "$r1", "$r2", "$r3", "$r4", "$r5", "$r6", "$r7", "$r8", "$r9", "$r10",
    "$r11", "$r12", "$r13",
];

const FORM3: [&str; 10] = [
    "beq", "bne", "blt", "bgt", "bltu", "bgtu", "bge", "ble", "bgeu", "bleu",
];

fn reg(n: u32) -> &'static str {
    REGS[(n & 15) as usize]
}

fn sx(v: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((v << shift) as i64) >> shift
}

/// Form 1 operand flavour, after binutils `MOXIE_F1_*`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum F1 {
    Narg,
    A,
    AB,
    A4,
    Four,
    Mem,
    AiB,
    ABi,
    FourA,
    ABi2,
    AiB2,
}

impl F1 {
    fn len(self) -> usize {
        match self {
            F1::A4 | F1::Four | F1::Mem | F1::FourA => 6,
            F1::ABi2 | F1::AiB2 => 4,
            _ => 2,
        }
    }
}

/// (mnemonic, flavour, kind) for a Form 1 opcode, or `None` for the
/// `bad` slots (0x00, 0x16-0x18, 0x3a-0x7f).
fn form1(op: u32) -> Option<(&'static str, F1, InstrKind)> {
    use F1::*;
    use InstrKind::*;
    Some(match op {
        0x01 => ("ldi.l", A4, Normal),
        0x02 => ("mov", AB, Normal),
        0x03 => ("jsra", Mem, Call),
        0x04 => ("ret", Narg, Ret),
        0x05 => ("add", AB, Normal),
        0x06 => ("push", AB, Normal),
        0x07 => ("pop", AB, Normal),
        0x08 => ("lda.l", A4, Normal),
        0x09 => ("sta.l", FourA, Normal),
        0x0a => ("ld.l", ABi, Normal),
        0x0b => ("st.l", AiB, Normal),
        0x0c => ("ldo.l", ABi2, Normal),
        0x0d => ("sto.l", AiB2, Normal),
        0x0e => ("cmp", AB, Normal),
        0x0f => ("nop", Narg, Nop),
        0x10 => ("sex.b", AB, Normal),
        0x11 => ("sex.s", AB, Normal),
        0x12 => ("zex.b", AB, Normal),
        0x13 => ("zex.s", AB, Normal),
        0x14 => ("umul.x", AB, Normal),
        0x15 => ("mul.x", AB, Normal),
        0x19 => ("jsr", A, Call),
        0x1a => ("jmpa", Mem, Jump),
        0x1b => ("ldi.b", A4, Normal),
        0x1c => ("ld.b", ABi, Normal),
        0x1d => ("lda.b", A4, Normal),
        0x1e => ("st.b", AiB, Normal),
        0x1f => ("sta.b", FourA, Normal),
        0x20 => ("ldi.s", A4, Normal),
        0x21 => ("ld.s", ABi, Normal),
        0x22 => ("lda.s", A4, Normal),
        0x23 => ("st.s", AiB, Normal),
        0x24 => ("sta.s", FourA, Normal),
        0x25 => ("jmp", A, Jump),
        0x26 => ("and", AB, Normal),
        0x27 => ("lshr", AB, Normal),
        0x28 => ("ashl", AB, Normal),
        0x29 => ("sub", AB, Normal),
        0x2a => ("neg", AB, Normal),
        0x2b => ("or", AB, Normal),
        0x2c => ("not", AB, Normal),
        0x2d => ("ashr", AB, Normal),
        0x2e => ("xor", AB, Normal),
        0x2f => ("mul", AB, Normal),
        0x30 => ("swi", Four, Normal),
        0x31 => ("div", AB, Normal),
        0x32 => ("udiv", AB, Normal),
        0x33 => ("mod", AB, Normal),
        0x34 => ("umod", AB, Normal),
        0x35 => ("brk", Narg, Normal),
        0x36 => ("ldo.b", ABi2, Normal),
        0x37 => ("sto.b", AiB2, Normal),
        0x38 => ("ldo.s", ABi2, Normal),
        0x39 => ("sto.s", AiB2, Normal),
        _ => return None,
    })
}

fn read16(chunk: &[u8], le: bool) -> u32 {
    let b = [chunk[0], chunk[1]];
    u32::from(if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    })
}

fn read32(chunk: &[u8], le: bool) -> u32 {
    let b = [chunk[0], chunk[1], chunk[2], chunk[3]];
    if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
    Instruction::new(addr, chunk.to_vec(), ".inst", &hex)
}

/// Decode one instruction whose full byte length fits in `chunk`.
fn decode(hw: u32, addr: u64, chunk: &[u8], le: bool) -> Option<Instruction> {
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, chunk.to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    if hw & 0x8000 == 0 {
        let (name, flavour, kind) = form1(hw >> 8)?;
        let a = reg((hw >> 4) & 15);
        let b = reg(hw & 15);
        let operands = match flavour {
            F1::Narg => String::new(),
            F1::A => a.to_string(),
            F1::AB => format!("{a}, {b}"),
            F1::A4 => format!("{a}, 0x{:X}", read32(&chunk[2..6], le)),
            F1::Four => format!("0x{:X}", read32(&chunk[2..6], le)),
            F1::Mem => format!("0x{:X}", read32(&chunk[2..6], le)),
            F1::AiB => format!("({a}), {b}"),
            F1::ABi => format!("{a}, ({b})"),
            F1::FourA => format!("0x{:X}, {a}", read32(&chunk[2..6], le)),
            F1::ABi2 => format!("{a}, 0x{:X}({b})", read16(&chunk[2..4], le)),
            F1::AiB2 => format!("0x{:X}({a}), {b}", read16(&chunk[2..4], le)),
        };
        let target = if flavour == F1::Mem {
            Some(read32(&chunk[2..6], le) as u64)
        } else {
            None
        };
        mk(name, operands, kind, target)
    } else if hw & 0x4000 == 0 {
        // Form 2: opcode bits 13-12, A bits 11-8, imm8 bits 7-0.
        let name = ["inc", "dec", "gsr", "ssr"][((hw >> 12) & 3) as usize];
        mk(
            name,
            format!("{}, 0x{:X}", reg((hw >> 8) & 15), hw & 0xff),
            InstrKind::Normal,
            None,
        )
    } else {
        // Form 3: opcode bits 13-10, signed imm10 scaled by 2.
        let op = (hw >> 10) & 15;
        if op >= FORM3.len() as u32 {
            return None;
        }
        let disp = sx((hw & 0x3ff) as u64, 10) * 2;
        let target = addr.wrapping_add(2).wrapping_add(disp as u64);
        mk(
            FORM3[op as usize],
            format!("0x{target:X}"),
            InstrKind::CondJump,
            Some(target),
        )
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 2 <= bytes.len() {
        let addr = base.wrapping_add(off as u64);
        let hw = read16(&bytes[off..off + 2], le);
        let len = if hw & 0x8000 == 0 {
            form1(hw >> 8).map_or(2, |(_, f, _)| f.len())
        } else {
            2
        };
        if off + len > bytes.len() {
            // Truncated immediate form: emit its first halfword only.
            out.push(inst(addr, &bytes[off..off + 2]));
            off += 2;
            continue;
        }
        let chunk = &bytes[off..off + len];
        match decode(hw, addr, chunk, le) {
            Some(ins) => out.push(ins),
            None => out.push(inst(addr, chunk)),
        }
        off += len;
    }
    out
}
