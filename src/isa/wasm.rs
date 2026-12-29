//! WebAssembly (core, MVP/2.0) instruction decoder.
//!
//! Variable-length: every operand is a LEB128 (or a short fixed field for
//! `f32.const`/`f64.const`/`memory.size`), so the job here is correct
//! *length* parsing and an honest mnemonic/operand text. There is no
//! address space to resolve against:
//!
//! * `call`/`call_indirect`/`return_call*` carry a *function index*, and
//!   `br`/`br_if` a *label index* (nesting depth), not a byte address.
//!   They are tagged `Call`/`Jump`/`CondJump` for colouring/lifting, but
//!   `target` is deliberately `None` and the index is left in the operand
//!   text. Resolving a function index needs the module's import list and
//!   code-body map, which a byte sweep cannot see.
//! * `br_table` (0x0E) is a `Jump` with no single target: the whole label
//!   vector plus the default label are consumed for length only, and the
//!   operand text records `N targets [...]`.
//!
//! Operand text forms: blocktype names (`i32`, `$type3`, empty for 0x40),
//! plain decimal indices (`local.get 2`), `align=A offset=O` memargs
//! (raw LEB values; align flags for multi-memory are not split out), and
//! decimal constants.
//!
//! Unknown opcodes (and truncated/invalid-LEB instructions) become a
//! one-byte `.inst` and the sweep resynchronises at the next byte. That
//! is a *resync attempt*, not a guarantee: if the unknown instruction
//! had immediates, its immediate bytes will be misdecoded as opcodes
//! until the stream happens to realign. Uncovered here, becoming such
//! `.inst` bytes: the 0xFB (GC), 0xFC-prefix extensions beyond the listed
//! misc ops, 0xFD (SIMD) and 0xFE (threads/atomics) prefixes, the
//! exception-handling opcodes (0x06..0x09), and `call_ref` (0x14/0x15).

use crate::model::{InstrKind, Instruction};

const I32_CMP: [&str; 11] = [
    "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s",
    "i32.le_u", "i32.ge_s", "i32.ge_u",
];
const I64_CMP: [&str; 11] = [
    "i64.eqz", "i64.eq", "i64.ne", "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s",
    "i64.le_u", "i64.ge_s", "i64.ge_u",
];
const F32_CMP: [&str; 6] = ["f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge"];
const F64_CMP: [&str; 6] = ["f64.eq", "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge"];
const I32_ARITH: [&str; 18] = [
    "i32.clz",
    "i32.ctz",
    "i32.popcnt",
    "i32.add",
    "i32.sub",
    "i32.mul",
    "i32.div_s",
    "i32.div_u",
    "i32.rem_s",
    "i32.rem_u",
    "i32.and",
    "i32.or",
    "i32.xor",
    "i32.shl",
    "i32.shr_s",
    "i32.shr_u",
    "i32.rotl",
    "i32.rotr",
];
const I64_ARITH: [&str; 18] = [
    "i64.clz",
    "i64.ctz",
    "i64.popcnt",
    "i64.add",
    "i64.sub",
    "i64.mul",
    "i64.div_s",
    "i64.div_u",
    "i64.rem_s",
    "i64.rem_u",
    "i64.and",
    "i64.or",
    "i64.xor",
    "i64.shl",
    "i64.shr_s",
    "i64.shr_u",
    "i64.rotl",
    "i64.rotr",
];
const F32_ARITH: [&str; 14] = [
    "f32.abs",
    "f32.neg",
    "f32.ceil",
    "f32.floor",
    "f32.trunc",
    "f32.nearest",
    "f32.sqrt",
    "f32.add",
    "f32.sub",
    "f32.mul",
    "f32.div",
    "f32.min",
    "f32.max",
    "f32.copysign",
];
const F64_ARITH: [&str; 14] = [
    "f64.abs",
    "f64.neg",
    "f64.ceil",
    "f64.floor",
    "f64.trunc",
    "f64.nearest",
    "f64.sqrt",
    "f64.add",
    "f64.sub",
    "f64.mul",
    "f64.div",
    "f64.min",
    "f64.max",
    "f64.copysign",
];
const CONVERSIONS: [&str; 30] = [
    "i32.wrap_i64",
    "i32.trunc_f32_s",
    "i32.trunc_f32_u",
    "i32.trunc_f64_s",
    "i32.trunc_f64_u",
    "i64.extend_i32_s",
    "i64.extend_i32_u",
    "i64.trunc_f32_s",
    "i64.trunc_f32_u",
    "i64.trunc_f64_s",
    "i64.trunc_f64_u",
    "f32.convert_i32_s",
    "f32.convert_i32_u",
    "f32.convert_i64_s",
    "f32.convert_i64_u",
    "f32.demote_f64",
    "f64.convert_i32_s",
    "f64.convert_i32_u",
    "f64.convert_i64_s",
    "f64.convert_i64_u",
    "f64.promote_f32",
    "i32.reinterpret_f32",
    "i64.reinterpret_f64",
    "f32.reinterpret_i32",
    "f64.reinterpret_i64",
    "i32.extend8_s",
    "i32.extend16_s",
    "i64.extend8_s",
    "i64.extend16_s",
    "i64.extend32_s",
];
const LOADS: [&str; 14] = [
    "i32.load",
    "i64.load",
    "f32.load",
    "f64.load",
    "i32.load8_s",
    "i32.load8_u",
    "i32.load16_s",
    "i32.load16_u",
    "i64.load8_s",
    "i64.load8_u",
    "i64.load16_s",
    "i64.load16_u",
    "i64.load32_s",
    "i64.load32_u",
];
const STORES: [&str; 9] = [
    "i32.store",
    "i64.store",
    "f32.store",
    "f64.store",
    "i32.store8",
    "i32.store16",
    "i64.store8",
    "i64.store16",
    "i64.store32",
];
const TRUNC_SAT: [&str; 8] = [
    "i32.trunc_sat_f32_s",
    "i32.trunc_sat_f32_u",
    "i32.trunc_sat_f64_s",
    "i32.trunc_sat_f64_u",
    "i64.trunc_sat_f32_s",
    "i64.trunc_sat_f32_u",
    "i64.trunc_sat_f64_s",
    "i64.trunc_sat_f64_u",
];

/// No-immediate mnemonic for `opcode`, when it has none.
fn no_imm(opcode: u8) -> Option<&'static str> {
    Some(match opcode {
        0x00 => "unreachable",
        0x01 => "nop",
        0x05 => "else",
        0x0B => "end",
        0x0F => "return",
        0x1A => "drop",
        0x1B => "select",
        0xD1 => "ref.is_null",
        0x45..=0x4F => I32_CMP[(opcode - 0x45) as usize],
        0x50..=0x5A => I64_CMP[(opcode - 0x50) as usize],
        0x5B..=0x60 => F32_CMP[(opcode - 0x5B) as usize],
        0x61..=0x66 => F64_CMP[(opcode - 0x61) as usize],
        0x67..=0x78 => I32_ARITH[(opcode - 0x67) as usize],
        0x79..=0x8A => I64_ARITH[(opcode - 0x79) as usize],
        0x8B..=0x98 => F32_ARITH[(opcode - 0x8B) as usize],
        0x99..=0xA6 => F64_ARITH[(opcode - 0x99) as usize],
        0xA7..=0xC4 => CONVERSIONS[(opcode - 0xA7) as usize],
        _ => return None,
    })
}

fn read_leb_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    for _ in 0..5 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return u32::try_from(result).ok();
        }
    }
    None // overlong for u32
}

fn read_leb_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= ((b & 0x7F) as u64) << shift;
        }
        shift += 7;
        if b & 0x80 == 0 {
            return Some(result);
        }
    }
    None
}

/// Signed LEB128 in at most `max_bytes` bytes (5 for s33/s32, 10 for s64).
fn read_leb_s(bytes: &[u8], pos: &mut usize, max_bytes: usize) -> Option<i64> {
    let mut result: i64 = 0;
    let mut shift = 0u32;
    for _ in 0..max_bytes {
        let b = *bytes.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= ((b & 0x7F) as i64) << shift;
        }
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && b & 0x40 != 0 {
                result |= -1i64 << shift;
            }
            return Some(result);
        }
    }
    None
}

fn valtype_name(b: u8) -> String {
    match b {
        0x7F => "i32".into(),
        0x7E => "i64".into(),
        0x7D => "f32".into(),
        0x7C => "f64".into(),
        0x7B => "v128".into(),
        0x70 => "funcref".into(),
        0x6F => "externref".into(),
        0x64 => "ref".into(),
        0x63 => "ref null".into(),
        _ => format!("0x{b:02X}"),
    }
}

/// s33 blocktype/heaptype value to operand text.
fn s33_name(v: i64) -> String {
    match v {
        -64 => String::new(), // empty blocktype
        -1 => "i32".into(),
        -2 => "i64".into(),
        -3 => "f32".into(),
        -4 => "f64".into(),
        -5 => "v128".into(),
        -16 => "func".into(),
        -17 => "extern".into(),
        _ if v >= 0 => format!("$type{v}"),
        _ => v.to_string(),
    }
}

/// One valtype for `select` (0x1C): one byte, plus an s33 heaptype after
/// `ref`/`ref null`. Returns its text.
fn read_valtype(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let b = *bytes.get(*pos)?;
    *pos += 1;
    let mut name = valtype_name(b);
    if b == 0x64 || b == 0x63 {
        let ht = read_leb_s(bytes, pos, 5)?;
        name = format!("{name} {}", s33_name(ht));
    }
    Some(name)
}

/// Decode the instruction at `pc`. `None` means unknown opcode, truncated
/// bytes, or an overlong/out-of-range LEB; the caller emits `.inst`.
fn decode(bytes: &[u8], pc: usize, base: u64) -> Option<(Instruction, usize)> {
    let opcode = *bytes.get(pc)?;
    let mut pos = pc + 1;
    let (mnemonic, operands, kind): (String, String, InstrKind) = match opcode {
        0x02 | 0x03 | 0x04 => {
            let bt = read_leb_s(bytes, &mut pos, 5)?;
            let m = match opcode {
                0x02 => "block",
                0x03 => "loop",
                _ => "if",
            };
            (m.into(), s33_name(bt), InstrKind::Normal)
        }
        0x0C => {
            let label = read_leb_u32(bytes, &mut pos)?;
            (format!("br"), label.to_string(), InstrKind::Jump)
        }
        0x0D => {
            let label = read_leb_u32(bytes, &mut pos)?;
            ("br_if".into(), label.to_string(), InstrKind::CondJump)
        }
        0x0E => {
            // br_table: vec(labelidx) + default labelidx; length only.
            let count = read_leb_u32(bytes, &mut pos)?;
            let mut targets = Vec::new();
            for _ in 0..count {
                targets.push(read_leb_u32(bytes, &mut pos)?);
            }
            let default = read_leb_u32(bytes, &mut pos)?;
            let list = targets
                .iter()
                .map(|t| t.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            (
                "br_table".into(),
                format!("{count} targets [{list}; default {default}]"),
                InstrKind::Jump,
            )
        }
        0x10 => {
            let f = read_leb_u32(bytes, &mut pos)?;
            ("call".into(), f.to_string(), InstrKind::Call)
        }
        0x12 => {
            let f = read_leb_u32(bytes, &mut pos)?;
            ("return_call".into(), f.to_string(), InstrKind::Call)
        }
        0x11 | 0x13 => {
            let typeidx = read_leb_u32(bytes, &mut pos)?;
            let tableidx = read_leb_u32(bytes, &mut pos)?;
            let m = if opcode == 0x11 {
                "call_indirect"
            } else {
                "return_call_indirect"
            };
            (
                m.into(),
                format!("type {typeidx}, table {tableidx}"),
                InstrKind::Call,
            )
        }
        0x1C => {
            let n = read_leb_u32(bytes, &mut pos)?;
            let mut types = Vec::new();
            for _ in 0..n {
                types.push(read_valtype(bytes, &mut pos)?);
            }
            ("select".into(), types.join(", "), InstrKind::Normal)
        }
        0x20 | 0x21 | 0x22 => {
            let idx = read_leb_u32(bytes, &mut pos)?;
            let m = match opcode {
                0x20 => "local.get",
                0x21 => "local.set",
                _ => "local.tee",
            };
            (m.into(), idx.to_string(), InstrKind::Normal)
        }
        0x23 | 0x24 => {
            let idx = read_leb_u32(bytes, &mut pos)?;
            let m = if opcode == 0x23 {
                "global.get"
            } else {
                "global.set"
            };
            (m.into(), idx.to_string(), InstrKind::Normal)
        }
        0x25 | 0x26 => {
            let idx = read_leb_u32(bytes, &mut pos)?;
            let m = if opcode == 0x25 {
                "table.get"
            } else {
                "table.set"
            };
            (m.into(), idx.to_string(), InstrKind::Normal)
        }
        0x28..=0x35 => {
            let align = read_leb_u32(bytes, &mut pos)?;
            let offset = read_leb_u64(bytes, &mut pos)?;
            (
                LOADS[(opcode - 0x28) as usize].into(),
                format!("align={align} offset={offset}"),
                InstrKind::Normal,
            )
        }
        0x36..=0x3E => {
            let align = read_leb_u32(bytes, &mut pos)?;
            let offset = read_leb_u64(bytes, &mut pos)?;
            (
                STORES[(opcode - 0x36) as usize].into(),
                format!("align={align} offset={offset}"),
                InstrKind::Normal,
            )
        }
        0x3F | 0x40 => {
            // memory.size/grow: one reserved (memidx) byte, 0x00 in MVP.
            let mem = *bytes.get(pos)?;
            pos += 1;
            let m = if opcode == 0x3F {
                "memory.size"
            } else {
                "memory.grow"
            };
            let operands = if mem == 0 {
                String::new()
            } else {
                mem.to_string()
            };
            (m.into(), operands, InstrKind::Normal)
        }
        0x41 => {
            let v = read_leb_s(bytes, &mut pos, 5)?;
            let v = i32::try_from(v).ok()?;
            ("i32.const".into(), v.to_string(), InstrKind::Normal)
        }
        0x42 => {
            let v = read_leb_s(bytes, &mut pos, 10)?;
            ("i64.const".into(), v.to_string(), InstrKind::Normal)
        }
        0x43 => {
            let raw = bytes.get(pos..pos + 4)?;
            pos += 4;
            let v = f32::from_le_bytes(raw.try_into().ok()?);
            ("f32.const".into(), format!("{v}"), InstrKind::Normal)
        }
        0x44 => {
            let raw = bytes.get(pos..pos + 8)?;
            pos += 8;
            let v = f64::from_le_bytes(raw.try_into().ok()?);
            ("f64.const".into(), format!("{v}"), InstrKind::Normal)
        }
        0xD0 => {
            let ht = read_leb_s(bytes, &mut pos, 5)?;
            ("ref.null".into(), s33_name(ht), InstrKind::Normal)
        }
        0xD2 => {
            let f = read_leb_u32(bytes, &mut pos)?;
            ("ref.func".into(), f.to_string(), InstrKind::Normal)
        }
        0xFC => {
            let sub = read_leb_u32(bytes, &mut pos)?;
            match sub {
                0..=7 => (
                    TRUNC_SAT[sub as usize].into(),
                    String::new(),
                    InstrKind::Normal,
                ),
                8 => {
                    let data = read_leb_u32(bytes, &mut pos)?;
                    let mem = read_leb_u32(bytes, &mut pos)?;
                    (
                        "memory.init".into(),
                        format!("data={data} mem={mem}"),
                        InstrKind::Normal,
                    )
                }
                9 => {
                    let data = read_leb_u32(bytes, &mut pos)?;
                    ("data.drop".into(), data.to_string(), InstrKind::Normal)
                }
                10 => {
                    let dst = read_leb_u32(bytes, &mut pos)?;
                    let src = read_leb_u32(bytes, &mut pos)?;
                    (
                        "memory.copy".into(),
                        format!("mem={dst} mem={src}"),
                        InstrKind::Normal,
                    )
                }
                11 => {
                    let mem = read_leb_u32(bytes, &mut pos)?;
                    ("memory.fill".into(), mem.to_string(), InstrKind::Normal)
                }
                12 => {
                    let elem = read_leb_u32(bytes, &mut pos)?;
                    let table = read_leb_u32(bytes, &mut pos)?;
                    (
                        "table.init".into(),
                        format!("elem={elem} table={table}"),
                        InstrKind::Normal,
                    )
                }
                13 => {
                    let elem = read_leb_u32(bytes, &mut pos)?;
                    ("elem.drop".into(), elem.to_string(), InstrKind::Normal)
                }
                14 => {
                    let dst = read_leb_u32(bytes, &mut pos)?;
                    let src = read_leb_u32(bytes, &mut pos)?;
                    (
                        "table.copy".into(),
                        format!("table={dst} table={src}"),
                        InstrKind::Normal,
                    )
                }
                15 => {
                    let t = read_leb_u32(bytes, &mut pos)?;
                    ("table.grow".into(), t.to_string(), InstrKind::Normal)
                }
                16 => {
                    let t = read_leb_u32(bytes, &mut pos)?;
                    ("table.size".into(), t.to_string(), InstrKind::Normal)
                }
                17 => {
                    let t = read_leb_u32(bytes, &mut pos)?;
                    ("table.fill".into(), t.to_string(), InstrKind::Normal)
                }
                _ => return None, // unknown 0xFC sub-opcode: .inst on the prefix byte
            }
        }
        _ => {
            let m = no_imm(opcode)?;
            let kind = match m {
                "nop" => InstrKind::Nop,
                "return" => InstrKind::Ret,
                _ => InstrKind::Normal,
            };
            (m.into(), String::new(), kind)
        }
    };
    if pos <= pc {
        return None;
    }
    let mut ins = Instruction::new(
        base + pc as u64,
        bytes[pc..pos].to_vec(),
        &mnemonic,
        &operands,
    );
    ins.kind = kind;
    ins.target = None; // index-space operand, not an address (see module doc)
    Some((ins, pos))
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        match decode(bytes, pc, base) {
            Some((ins, next)) => {
                out.push(ins);
                pc = next;
            }
            None => {
                let opcode = bytes[pc];
                out.push(Instruction::new(
                    base + pc as u64,
                    vec![opcode],
                    ".inst",
                    &format!("0x{opcode:02X}"),
                ));
                pc += 1;
            }
        }
    }
    out
}
