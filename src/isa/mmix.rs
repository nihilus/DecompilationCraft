//! MMIX (Knuth) subset decoder: fixed 32-bit big-endian instructions
//! `OP X Y Z` (OP bits 31-24, then three operand bytes). `le` selects
//! little-endian word order for uniformity with the other decoders;
//! the native order is big-endian, as in binutils (`bfd_getb32`).
//!
//! Encoding (binutils `opcodes/mmix-opc.c` / `opcodes/mmix-dis.c` and
//! Knuth's opcode summary, https://gnu.googlesource.com/binutils-gdb/+/master/opcodes/mmix-opc.c):
//! - Most opcodes come in pairs: bit 0 of OP is the immediate bit.
//!   Even OP takes `$Z` (register Z), odd OP takes the unsigned
//!   byte Z as an immediate. General registers print as `$0`..`$255`.
//! - Exact-opcode FP forms (`fcmp`, `fadd`, `fix`, ...) take three
//!   registers, or a rounding mode in Y when Y is 1-4 (`ROUND_OFF`,
//!   `ROUND_UP`, `ROUND_DOWN`, `ROUND_NEAR`): `flot`/`flotu`/
//!   `sflot`/`sflotu` are the Z-paired rounding forms, `fix`/`fixu`/
//!   `fsqrt`/`fint` the exact ones. Y > 4 is not an instruction here.
//! - Conditional branches (`bn`..`bev`, predicted `pb*`): `$X` plus a
//!   target from the YZ field scaled by 4; OP bit 0 set subtracts
//!   256 KiB (backward form). `jmp` uses the full XYZ field the same
//!   way, `pushj`/`geta` reuse the YZ form.
//! - Loads/stores (`ldb`/`ldw`/`ldo`/`ldt`, `stb`/`stw`/`sto`/`stt`
//!   and the other cache forms) print binutils' three operands
//!   `$X,$Y,$Z|Z`: the effective address is $Y plus a register or
//!   unsigned byte offset. `preld`/`prego`/`stco`/`syncd`/`prest`/
//!   `syncid` instead print a plain decimal X as the first operand.
//! - Special registers for `get`/`put` use Knuth's names (`rJ` = 4,
//!   `rA` = 21, ...); `get` requires Y = 0 and Z < 32, `put` requires
//!   Y = 0 and X < 32 (binutils prints `*illegal*` for the latter
//!   when immediate; this subset leaves those as `.inst`). `set`
//!   is the `or` with a zero immediate alias (OP 0xC1, Z = 0; the
//!   0xFF in the binutils entry is a lose-bit mask forcing Z = 0).
//! - `pop` is the subroutine return (kind Ret), `pushj`/`pushgo`
//!   are calls, `jmp`/`go`/`resume` jumps, `trap`/`trip`/`swym`
//!   print their X,Y,Z bytes decimally.
//!
//! Covered: every opcode byte except the constraint violations
//! above (`fix` with Y > 4, `put`/`get` field violations, `save`
//! with YZ != 0, `unsave`/`resume` with nonzero must-be-zero bytes),
//! which become `.inst` words at width 4. The assembler pseudos
//! (`loc`, `prefix`, `byte`, ...) have no encoding and are not
//! decoded.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct MmixIsa;
//! impl Isa for MmixIsa {
//!     fn id(&self) -> &'static str { "mmix" }
//!     fn name(&self) -> &'static str { "MMIX (Knuth)" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         mmix::sweep(bytes, base, false)
//!     }
//! }
//! // in names(): ("mmix", "MMIX (Knuth)"), no "(stub)" suffix.
//! ```

use crate::model::{InstrKind, Instruction};

/// Special register names by code number (Knuth; binutils
/// `mmix_spec_regs`): index is the code, 0..31.
const SPEC: [&str; 32] = [
    "rB", "rD", "rE", "rH", "rJ", "rM", "rR", "rBB", "rC", "rN", "rO", "rS", "rI", "rT", "rTT",
    "rK", "rQ", "rU", "rV", "rG", "rL", "rA", "rF", "rP", "rW", "rX", "rY", "rZ", "rWW", "rXX",
    "rYY", "rZZ",
];

const ROUND: [&str; 5] = ["", "ROUND_OFF", "ROUND_UP", "ROUND_DOWN", "ROUND_NEAR"];

/// Conditional branch names by (OP & 0xFE) - 0x40 over 2.
const CONDBR: [&str; 16] = [
    "bn", "bz", "bp", "bod", "bnn", "bnz", "bnp", "bev", "pbn", "pbz", "pbp", "pbod", "pbnn",
    "pbnz", "pbnp", "pbev",
];

const SETH_E: [&str; 16] = [
    "seth", "setmh", "setml", "setl", "inch", "incmh", "incml", "incl", "orh", "ormh", "orml",
    "orl", "andnh", "andnmh", "andnml", "andnl",
];

fn reg(n: u32) -> String {
    format!("${n}")
}

/// `$Z` when bit 0 of the opcode is clear, else the raw byte Z.
fn zop(imm: bool, z: u32) -> String {
    if imm { z.to_string() } else { reg(z) }
}

/// Name for a Z-paired three-operand instruction (regs_z form).
fn regs_z_name(base: u32) -> Option<&'static str> {
    Some(match base {
        0x18 => "mul",
        0x1a => "mulu",
        0x1c => "div",
        0x1e => "divu",
        0x20 => "add",
        0x22 => "addu",
        0x24 => "sub",
        0x26 => "subu",
        0x28 => "2addu",
        0x2a => "4addu",
        0x2c => "8addu",
        0x2e => "16addu",
        0x30 => "cmp",
        0x32 => "cmpu",
        0x38 => "sl",
        0x3a => "slu",
        0x3c => "sr",
        0x3e => "sru",
        0x60 => "csn",
        0x62 => "csz",
        0x64 => "csp",
        0x66 => "csod",
        0x68 => "csnn",
        0x6a => "csnz",
        0x6c => "csnp",
        0x6e => "csev",
        0x70 => "zsn",
        0x72 => "zsz",
        0x74 => "zsp",
        0x76 => "zsod",
        0x78 => "zsnn",
        0x7a => "zsnz",
        0x7c => "zsnp",
        0x7e => "zsev",
        0x80 => "ldb",
        0x82 => "ldbu",
        0x84 => "ldw",
        0x86 => "ldwu",
        0x88 => "ldt",
        0x8a => "ldtu",
        0x8c => "ldo",
        0x8e => "ldou",
        0x90 => "ldsf",
        0x92 => "ldht",
        0x94 => "cswap",
        0x96 => "ldunc",
        0x98 => "ldvts",
        0xa0 => "stb",
        0xa2 => "stbu",
        0xa4 => "stw",
        0xa6 => "stwu",
        0xa8 => "stt",
        0xaa => "sttu",
        0xac => "sto",
        0xae => "stou",
        0xb0 => "stsf",
        0xb2 => "stht",
        0xb6 => "stunc",
        0xc0 => "or",
        0xc2 => "orn",
        0xc4 => "nor",
        0xc6 => "xor",
        0xc8 => "and",
        0xca => "andn",
        0xcc => "nand",
        0xce => "nxor",
        0xd0 => "bdif",
        0xd2 => "wdif",
        0xd4 => "tdif",
        0xd6 => "odif",
        0xd8 => "mux",
        0xda => "sadd",
        0xdc => "mor",
        0xde => "mxor",
        _ => return None,
    })
}

fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
    let op = word >> 24;
    let x = (word >> 16) & 0xff;
    let y = (word >> 8) & 0xff;
    let z = word & 0xff;
    let imm = op & 1 == 1;
    let yz = (y << 8) | z;
    let xyz = (x << 16) | (y << 8) | z;
    let mk = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        let mut i = Instruction::new(addr, word.to_be_bytes().to_vec(), mnemonic, &operands);
        i.kind = kind;
        i.target = target;
        Some(i)
    };
    // YZ target shared by conditional branches, pushj and geta:
    // YZ*4 forward, minus 256 KiB in the backward (odd-opcode) form.
    let yz_target = |backward: bool| {
        let mut off = (yz as i64) * 4;
        if backward {
            off -= 65536 * 4;
        }
        addr.wrapping_add(off as u64)
    };
    let regs_z = format!("{}, {}, {}", reg(x), reg(y), zop(imm, z));

    // Exact-opcode specials that override the Z-paired ranges.
    match op {
        0x00 => {
            return mk("trap", format!("{x}, {y}, {z}"), InstrKind::Normal, None);
        }
        0xff => {
            return mk("trip", format!("{x}, {y}, {z}"), InstrKind::Normal, None);
        }
        0xfd => {
            return mk("swym", format!("{x}, {y}, {z}"), InstrKind::Normal, None);
        }
        0xc1 if z == 0 => {
            return mk(
                "set",
                format!("{}, {}", reg(x), reg(y)),
                InstrKind::Normal,
                None,
            );
        }
        0xf8 => {
            return mk("pop", format!("{x}, {yz}"), InstrKind::Ret, None);
        }
        0xf9 => {
            if x != 0 || y != 0 {
                return None;
            }
            return mk("resume", format!("{z}"), InstrKind::Jump, None);
        }
        0xfa => {
            if yz != 0 {
                return None;
            }
            return mk("save", format!("{}, 0", reg(x)), InstrKind::Normal, None);
        }
        0xfb => {
            if x != 0 || y != 0 {
                return None;
            }
            return mk("unsave", format!("0, {}", reg(z)), InstrKind::Normal, None);
        }
        0xfc => {
            return mk("sync", format!("{xyz}"), InstrKind::Normal, None);
        }
        0xfe => {
            if y != 0 || z >= 32 {
                return None;
            }
            return mk(
                "get",
                format!("{}, {}", reg(x), SPEC[z as usize]),
                InstrKind::Normal,
                None,
            );
        }
        _ => {}
    }
    // 0xE0-0xEF: $X,YZ immediate forms (seth, inch, orh, andnl, ...).
    if (0xe0..=0xef).contains(&op) {
        return mk(
            SETH_E[(op - 0xe0) as usize],
            format!("{}, 0x{yz:X}", reg(x)),
            InstrKind::Normal,
            None,
        );
    }
    // Exact three-register FP forms (no immediate variant).
    let fp_regs = match op {
        1 => Some("fcmp"),
        2 => Some("fun"),
        3 => Some("feql"),
        4 => Some("fadd"),
        6 => Some("fsub"),
        16 => Some("fmul"),
        17 => Some("fcmpe"),
        18 => Some("fune"),
        19 => Some("feqle"),
        20 => Some("fdiv"),
        22 => Some("frem"),
        _ => None,
    };
    if let Some(name) = fp_regs {
        return mk(
            name,
            format!("{}, {}, {}", reg(x), reg(y), reg(z)),
            InstrKind::Normal,
            None,
        );
    }
    // Exact rounding forms: Y is 0 (no mode) or 1-4 (rounding mode).
    let fp_round = match op {
        5 => Some("fix"),
        7 => Some("fixu"),
        21 => Some("fsqrt"),
        23 => Some("fint"),
        _ => None,
    };
    if let Some(name) = fp_round {
        if y > 4 {
            return None;
        }
        let operands = if y == 0 {
            format!("{}, {}", reg(x), reg(z))
        } else {
            format!("{}, {}, {}", reg(x), ROUND[y as usize], reg(z))
        };
        return mk(name, operands, InstrKind::Normal, None);
    }

    // Z-paired forms: dispatch on the opcode with bit 0 masked off.
    let base = op & 0xfe;
    match base {
        // flot/flotu/sflot/sflotu: rounding mode in Y, Z-paired source.
        0x08 | 0x0a | 0x0c | 0x0e => {
            if y > 4 {
                return None;
            }
            let name = match base {
                0x08 => "flot",
                0x0a => "flotu",
                0x0c => "sflot",
                _ => "sflotu",
            };
            let operands = if y == 0 {
                format!("{}, {}", reg(x), zop(imm, z))
            } else {
                format!("{}, {}, {}", reg(x), ROUND[y as usize], zop(imm, z))
            };
            mk(name, operands, InstrKind::Normal, None)
        }
        // neg/negu: Y prints as a plain decimal, not a register.
        0x34 | 0x36 => mk(
            if base == 0x34 { "neg" } else { "negu" },
            format!("{}, {}, {}", reg(x), y, zop(imm, z)),
            InstrKind::Normal,
            None,
        ),
        // Conditional branches, predicted forms included.
        0x40..=0x5e => {
            let target = yz_target(imm);
            mk(
                CONDBR[((base - 0x40) / 2) as usize],
                format!("{}, 0x{target:X}", reg(x)),
                InstrKind::CondJump,
                Some(target),
            )
        }
        // preld/prego/stco/syncd/prest/syncid: plain decimal X first.
        0x9a | 0x9c | 0xb4 | 0xb8 | 0xba | 0xbc => {
            let name = match base {
                0x9a => "preld",
                0x9c => "prego",
                0xb4 => "stco",
                0xb8 => "syncd",
                0xba => "prest",
                _ => "syncid",
            };
            mk(
                name,
                format!("{x}, {}, {}", reg(y), zop(imm, z)),
                InstrKind::Normal,
                None,
            )
        }
        0x9e => mk("go", regs_z.clone(), InstrKind::Jump, None),
        0xbe => mk("pushgo", regs_z.clone(), InstrKind::Call, None),
        // jmp: full XYZ field scaled by 4, backward bit subtracts 64 MiB.
        0xf0 => {
            let mut off = (xyz as i64) * 4;
            if imm {
                off -= 256 * 65536 * 4;
            }
            let target = addr.wrapping_add(off as u64);
            mk(
                "jmp",
                format!("0x{target:X}"),
                InstrKind::Jump,
                Some(target),
            )
        }
        0xf2 => {
            let target = yz_target(imm);
            mk(
                "pushj",
                format!("{}, 0x{target:X}", reg(x)),
                InstrKind::Call,
                Some(target),
            )
        }
        0xf4 => {
            let target = yz_target(imm);
            mk(
                "geta",
                format!("{}, 0x{target:X}", reg(x)),
                InstrKind::Normal,
                Some(target),
            )
        }
        0xf6 => {
            if y != 0 || x >= 32 {
                return None;
            }
            mk(
                "put",
                format!("{}, {}", SPEC[x as usize], zop(imm, z)),
                InstrKind::Normal,
                None,
            )
        }
        _ => match regs_z_name(base) {
            Some(name) => mk(name, regs_z.clone(), InstrKind::Normal, None),
            None => None,
        },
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
                let hex: String = chunk.iter().map(|b| format!("{b:02X}")).collect();
                out.push(Instruction::new(addr, chunk.to_vec(), ".inst", &hex));
            }
        }
        off += 4;
    }
    out
}
