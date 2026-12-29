//! BPF / eBPF disassembler: 64-bit instructions, both byte orders.
//!
//! Encoding (Linux kernel `Documentation/networking/filter.rst` and
//! `include/uapi/linux/bpf.h`/`bpf_common.h`): byte 0 is the opcode,
//! byte 1 packs `dst_reg` in the low nibble and `src_reg` in the high
//! nibble, then a signed 16-bit offset and a signed 32-bit immediate,
//! each read in the stream byte order (`le`). The low three opcode bits
//! are the class (LD 0, LDX 1, ST 2, STX 3, ALU 4, JMP 5, JMP32 6,
//! ALU64 7); ALU/JMP split the rest into a 4-bit operation and the
//! source bit (0x08: K immediate / X register); LD-family instructions
//! split it into a 3-bit mode (bits 5-7) and a 2-bit size (bits 3-4:
//! W/H/B/DW).
//!
//! Mnemonics follow the kernel's symbolic spelling (`add64`, `mov32`,
//! `jeq`, `ldx`, `lddw`, `exit`), operands are `rN`/`wN` registers or
//! `*(u32 *)(rN+off)` memory operands. Branch targets are absolute
//! byte addresses (`addr + 8 + off*8`, offsets count instructions).
//!
//! ## Classic BPF shares this head
//!
//! Classic (cBPF) instructions are the same 8-byte struct read as
//! `{code, jt, jf, k}`. Many classic opcodes are *also* valid eBPF
//! encodings with different field meanings: classic JA/JEQ/JGT/JGE/
//! JSET vs eBPF JMP, classic RET (class 6) vs eBPF JMP32, classic
//! MISC/TAX/TXA (0x07/0x87) vs eBPF ALU64 add64/neg64, classic
//! ST/STX/LDX-MEM vs eBPF MEM forms. A sweep cannot tell the two
//! dialects apart per instruction, so this decoder is eBPF-first:
//! every opcode with a valid eBPF meaning is read as eBPF. Classic
//! forms are decoded only for opcodes eBPF leaves undefined: LD-IMM
//! (0x00, `A = k`), LD-MEM (0x60, `A = M[k]`), LD-LEN (0x80),
//! LD-MSH (0xb0), LDX-IMM (0x01, `X = k`) and LDX-LEN (0x81, whose
//! W size also keeps it out of eBPF's MEMSX). LD-ABS/LD-IND are valid
//! in both dialects and decode as the packet loads `ldabs`/`ldind`.
//! Classic conditional jumps (whose `jt`/`jf` bytes the eBPF reading
//! merges into `off16`/register fields), RET and MISC are therefore
//! *not* listed here; feeding a classic program to this sweep reads
//! those instructions as their eBPF doubles.
//!
//! ## Coverage
//!
//! ALU/ALU64 (incl. `end` conversions 0xd4/0xd7 by immediate size and
//! sign, `neg` in immediate form), JMP/JMP32 conditional jumps, `ja`,
//! `call` (helper id, subprogram pseudo-call and `callx`), `exit`,
//! `jcond`, LDX/ST/STX memory forms (all sizes), sign-extending LDX
//! (MEMSX byte/half), atomics in STX mode 0xc0 (add/or/and/xor, xchg,
//! cmpxchg, optional fetch bit), LD-ABS/LD-IND, `lddw` (0x18, two
//! slots shown as one 64-bit immediate), and the classic forms above.
//! Unknown opcodes and a truncated tail become `.inst` at the true
//! 8-byte (16-byte for `lddw`) stride, so the sweep resynchronises.
//! Not distinguished: MUL high-half variants (the `off` field),
//! MOVSX immediate forms, load-acquire/store-release immediate bits
//! (0x100/0x110 on MEM loads/stores), and the `src_reg` unwind-exit
//! variant of `exit` all print as their base mnemonic.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct BpfIsa { pub little_endian: bool }
//! impl Isa for BpfIsa {
//!     fn id(&self) -> &'static str { "bpf" }
//!     fn name(&self) -> &'static str { "BPF / eBPF" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         bpf::sweep(bytes, base, self.little_endian)
//!     }
//! }
//! // in by_id(): "bpf" | "ebpf" => Some(Box::new(BpfIsa { little_endian: true })),
//! // in names(): ("bpf", "BPF/eBPF"),
//! ```

use crate::model::{InstrKind, Instruction, fmt_imm};

fn i16_at(bytes: &[u8], off: usize, le: bool) -> i16 {
    let b = [bytes[off], bytes[off + 1]];
    if le {
        i16::from_le_bytes(b)
    } else {
        i16::from_be_bytes(b)
    }
}

fn i32_at(bytes: &[u8], off: usize, le: bool) -> i32 {
    let b = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
    if le {
        i32::from_le_bytes(b)
    } else {
        i32::from_be_bytes(b)
    }
}

fn mk(
    addr: u64,
    chunk: &[u8],
    mnemonic: &str,
    operands: &str,
    kind: InstrKind,
    target: Option<u64>,
) -> Instruction {
    let mut ins = Instruction::new(addr, chunk.to_vec(), mnemonic, operands);
    ins.kind = kind;
    ins.target = target;
    ins
}

pub fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    mk(
        addr,
        chunk,
        ".inst",
        &chunk
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" "),
        InstrKind::Normal,
        None,
    )
}

fn mem(ty: &str, reg: u8, off: i16) -> String {
    format!("*({ty} *)(r{reg}{off:+})")
}

fn size_ty(size: u8) -> &'static str {
    match size {
        0x08 => "u16",
        0x10 => "u8",
        0x18 => "u64",
        _ => "u32",
    }
}

fn size_suffix(size: u8) -> &'static str {
    match size {
        0x08 => "h",
        0x10 => "b",
        _ => "w",
    }
}

fn jump_target(addr: u64, off: i16) -> u64 {
    (addr as i64).wrapping_add(8).wrapping_add((off as i64) * 8) as u64
}

fn alu_name(op: u8) -> Option<&'static str> {
    Some(match op {
        0x00 => "add",
        0x10 => "sub",
        0x20 => "mul",
        0x30 => "div",
        0x40 => "or",
        0x50 => "and",
        0x60 => "lsh",
        0x70 => "rsh",
        0x80 => "neg",
        0x90 => "mod",
        0xa0 => "xor",
        0xb0 => "mov",
        0xc0 => "arsh",
        0xd0 => "end",
        _ => return None,
    })
}

fn jmp_name(op: u8) -> Option<&'static str> {
    Some(match op {
        0x00 => "ja",
        0x10 => "jeq",
        0x20 => "jgt",
        0x30 => "jge",
        0x40 => "jset",
        0x50 => "jne",
        0x60 => "jsgt",
        0x70 => "jsge",
        0xa0 => "jlt",
        0xb0 => "jle",
        0xc0 => "jslt",
        0xd0 => "jsle",
        _ => return None,
    })
}

fn src_operand(is_x: bool, src: u8, imm: i32, prefix: char) -> String {
    if is_x {
        format!("{prefix}{src}")
    } else {
        fmt_imm(imm as i64)
    }
}

fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
    let opcode = bytes[0];
    let regs = bytes[1];
    let dst = regs & 0x0f;
    let src = regs >> 4;
    let off = i16_at(bytes, 2, le);
    let imm = i32_at(bytes, 4, le);
    let class = opcode & 0x07;
    let is_x = opcode & 0x08 != 0;
    let chunk = &bytes[..8];
    let some = |mnemonic: &str, operands: String, kind: InstrKind, target: Option<u64>| {
        Some((mk(addr, chunk, mnemonic, &operands, kind, target), 8usize))
    };

    match class {
        0x00 => {
            // LD
            let mode = opcode & 0xe0;
            let size = opcode & 0x18;
            if opcode == 0x18 {
                // LD_DW_IMM: lddw, second slot carries the high half.
                let hi = i32_at(bytes, 12, le) as u32 as u64;
                let value = (hi << 32) | (imm as u32 as u64);
                return Some((
                    mk(
                        addr,
                        &bytes[..16],
                        "lddw",
                        &format!("r{dst}, 0x{value:X}"),
                        InstrKind::Normal,
                        None,
                    ),
                    16,
                ));
            }
            match mode {
                // Packet loads, shared with classic BPF_LD_ABS/IND.
                0x20 if size != 0x18 => some(
                    &format!("ldabs{}", size_suffix(size)),
                    format!("0x{:X}", imm as u32),
                    InstrKind::Normal,
                    None,
                ),
                0x40 if size != 0x18 => some(
                    &format!("ldind{}", size_suffix(size)),
                    format!("0x{:X}", imm as u32),
                    InstrKind::Normal,
                    None,
                ),
                // Classic-only forms eBPF does not define.
                0x00 if opcode == 0x00 => some(
                    "ld",
                    format!("A, {}", fmt_imm(imm as i64)),
                    InstrKind::Normal,
                    None,
                ),
                0x60 if opcode == 0x60 => {
                    some("ld", format!("A, M[{imm}]"), InstrKind::Normal, None)
                }
                0x80 if opcode == 0x80 => {
                    some("ld", "A, pktlen".to_string(), InstrKind::Normal, None)
                }
                0xa0 if opcode == 0xb0 => some(
                    "ld",
                    format!("A, msh byte [{imm}]"),
                    InstrKind::Normal,
                    None,
                ),
                _ => None,
            }
        }
        0x01 => {
            // LDX
            let mode = opcode & 0xe0;
            let size = opcode & 0x18;
            match mode {
                0x60 => some(
                    "ldx",
                    format!("r{dst}, {}", mem(size_ty(size), src, off)),
                    InstrKind::Normal,
                    None,
                ),
                // Sign-extending loads exist only for byte/half.
                0x80 if size == 0x08 || size == 0x10 => some(
                    "ldxsx",
                    format!(
                        "r{dst}, {}",
                        mem(if size == 0x08 { "s16" } else { "s8" }, src, off)
                    ),
                    InstrKind::Normal,
                    None,
                ),
                0x00 if opcode == 0x01 => some(
                    "ldx",
                    format!("X, {}", fmt_imm(imm as i64)),
                    InstrKind::Normal,
                    None,
                ),
                0x80 if opcode == 0x81 => {
                    some("ldx", "X, pktlen".to_string(), InstrKind::Normal, None)
                }
                _ => None,
            }
        }
        0x02 => {
            // ST (store immediate)
            if opcode & 0xe0 == 0x60 {
                let size = opcode & 0x18;
                some(
                    "st",
                    format!("{}, {}", mem(size_ty(size), dst, off), fmt_imm(imm as i64)),
                    InstrKind::Normal,
                    None,
                )
            } else {
                None
            }
        }
        0x03 => {
            // STX (store register / atomic)
            let mode = opcode & 0xe0;
            let size = opcode & 0x18;
            match mode {
                0x60 => some(
                    "stx",
                    format!("{}, r{src}", mem(size_ty(size), dst, off)),
                    InstrKind::Normal,
                    None,
                ),
                0xc0 if size == 0x00 || size == 0x18 => {
                    let low = imm & 0xff;
                    let name = match low & !0x01 {
                        0x00 => "add",
                        0x40 => "or",
                        0x50 => "and",
                        0xa0 => "xor",
                        0xe0 => "xchg",
                        0xf0 => "cmpxchg",
                        _ => return None,
                    };
                    let mut operands = format!("{}, r{src}", mem(size_ty(size), dst, off));
                    if low & 0x01 != 0 && (low & !0x01) != 0xe0 && (low & !0x01) != 0xf0 {
                        operands.push_str(" (fetch)");
                    }
                    if name == "cmpxchg" {
                        operands.push_str(", cmp r0");
                    }
                    some(
                        &format!("atomic_{name}{}", if size == 0x18 { "64" } else { "32" }),
                        operands,
                        InstrKind::Normal,
                        None,
                    )
                }
                _ => None,
            }
        }
        0x04 | 0x07 => {
            // ALU (32-bit) / ALU64
            let wide = class == 0x07;
            let suffix = if wide { "64" } else { "32" };
            let prefix = if wide { 'r' } else { 'w' };
            let dst_r = format!("{prefix}{dst}");
            let name = alu_name(opcode & 0xf0)?;
            if name == "end" {
                if is_x {
                    return None;
                }
                let conv = match imm {
                    16 => "le16",
                    32 => "le32",
                    64 => "le64",
                    -16 => "be16",
                    -32 => "be32",
                    -64 => "be64",
                    _ => return None,
                };
                return some(conv, dst_r, InstrKind::Normal, None);
            }
            if name == "neg" {
                if is_x {
                    return None;
                }
                return some(&format!("neg{suffix}"), dst_r, InstrKind::Normal, None);
            }
            some(
                &format!("{name}{suffix}"),
                format!("{dst_r}, {}", src_operand(is_x, src, imm, prefix)),
                InstrKind::Normal,
                None,
            )
        }
        0x05 | 0x06 => {
            // JMP / JMP32
            let is32 = class == 0x06;
            let prefix = if is32 { 'w' } else { 'r' };
            let op = opcode & 0xf0;
            if op == 0x80 {
                // CALL: JMP only.
                if is32 {
                    return None;
                }
                if opcode == 0x8d {
                    return some("call", format!("r{src}"), InstrKind::Call, None);
                }
                if opcode != 0x85 {
                    return None;
                }
                if src == 1 {
                    let t = (addr as i64).wrapping_add(8).wrapping_add((imm as i64) * 8) as u64;
                    return some("call", format!("0x{t:X}"), InstrKind::Call, Some(t));
                }
                return some("call", format!("#{}", imm as u32), InstrKind::Call, None);
            }
            if op == 0x90 {
                // EXIT: JMP only, immediate and register (unwind) slots.
                if is32 || (opcode != 0x95 && opcode != 0x9d) {
                    return None;
                }
                return some("exit", String::new(), InstrKind::Ret, None);
            }
            if op == 0xe0 {
                if is32 || opcode != 0xe5 {
                    return None;
                }
                let t = jump_target(addr, off);
                return some("jcond", format!("0x{t:X}"), InstrKind::CondJump, Some(t));
            }
            let name = jmp_name(op)?;
            let base_name = format!("{}{}", name, if is32 { "32" } else { "" });
            let t = jump_target(addr, off);
            if name == "ja" {
                return some(&base_name, format!("0x{t:X}"), InstrKind::Jump, Some(t));
            }
            some(
                &base_name,
                format!(
                    "{prefix}{dst}, {}, 0x{t:X}",
                    src_operand(is_x, src, imm, prefix)
                ),
                InstrKind::CondJump,
                Some(t),
            )
        }
        _ => None,
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        let rest = &bytes[off..];
        if rest.len() < 8 || (rest[0] == 0x18 && rest.len() < 16) {
            out.push(inst(addr, rest));
            break;
        }
        match decode(rest, addr, le) {
            Some((ins, n)) => {
                out.push(ins);
                off += n;
            }
            None => {
                out.push(inst(addr, &rest[..8]));
                off += 8;
            }
        }
    }
    out
}
