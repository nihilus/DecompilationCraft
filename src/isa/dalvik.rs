//! Dalvik bytecode disassembler (DEX code items).
//!
//! The stream is a sequence of 16-bit code units; the opcode is the
//! low byte of the first unit. DEX stores units little-endian, which
//! is what registration passes (`le = true`); `le = false` reads a
//! byte-swapped unit stream. Instruction length is a property of the
//! opcode's format (the first digit of the format name is the unit
//! count): 1-unit `10x/12x/11n/11x/10t`, 2-unit `20t/22x/21t/21s/21h/
//! 21c/23x/22b/22t/22s/22c`, 3-unit `32x/30t/31t/31i/31c/35c/3rc`,
//! 4-unit `45cc/4rcc` (invoke-polymorphic), 5-unit `51l`
//! (`const-wide`, the only 64-bit literal form). Branch offsets count
//! code units, so targets are `addr + offset*2` in byte addresses.
//! Registers print as `vN`; constant-pool references print as
//! `#0x...` (string/type/field/method/call-site indices are not
//! resolved here - that needs the enclosing DEX file).
//!
//! Three payloads are pseudo-instructions occupying the `nop` opcode
//! space, recognised by their header unit: packed-switch (`0x0100`),
//! sparse-switch (`0x0200`) and fill-array-data (`0x0300`). A linear
//! sweep that reaches one emits `.packed-switch-payload` /
//! `.sparse-switch-payload` / `.fill-array-data-payload` and skips
//! its whole body (header, keys and targets, or the raw data units),
//! so the instruction after it stays in sync.
//!
//! Coverage: every defined opcode `0x00-0xff` from the ART opcode
//! list - moves, constants (incl. `const-wide/16` 21s/2 units,
//! `const-wide/32` 31i/3, `const-wide` 51l/5), `const-string[/jumbo]`,
//! monitor, type/array construction, field access (instance 22c,
//! static 21c), `invoke-*` (35c/3rc), `invoke-polymorphic[/range]`
//! (45cc/4rcc), `invoke-custom[/range]`, `const-method-handle/type`,
//! branches (`goto` 10t, `goto/16` 20t, `goto/32` 30t, `if-*`
//! 21t/22t, packed/sparse-switch 31t), comparisons, unary ops and
//! the binop families (23x, /2addr 12x, lit16 22s, lit8 22b). Unused
//! opcode holes and a truncated tail become `.inst` (one unit, or the
//! remaining bytes), so the sweep resynchronises at the next unit.
//! Reserved must-be-zero bits are not validated and switch payload
//! targets are shown as the raw relative offsets they are encoded
//! with (they are relative to the switch instruction, not to the
//! payload), so a corrupt stream can still decode plausibly.
//!
//! Registration (in `isa/mod.rs`, not done here):
//!
//! ```text
//! pub struct DalvikIsa;
//! impl Isa for DalvikIsa {
//!     fn id(&self) -> &'static str { "dalvik" }
//!     fn name(&self) -> &'static str { "Dalvik bytecode" }
//!     fn sweep(&self, bytes: &[u8], base: u64) -> Vec<Instruction> {
//!         dalvik::sweep(bytes, base, true)
//!     }
//! }
//! // in by_id(): "dalvik" => Some(Box::new(DalvikIsa)),
//! // in names(): ("dalvik", "Dalvik bytecode"),
//! ```

use crate::model::{InstrKind, Instruction, fmt_imm};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fmt {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F32x,
    F30t,
    F31t,
    F31i,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
}

impl Fmt {
    fn units(self) -> usize {
        match self {
            Fmt::F10x | Fmt::F12x | Fmt::F11n | Fmt::F11x | Fmt::F10t => 1,
            Fmt::F20t
            | Fmt::F22x
            | Fmt::F21t
            | Fmt::F21s
            | Fmt::F21h
            | Fmt::F21c
            | Fmt::F23x
            | Fmt::F22b
            | Fmt::F22t
            | Fmt::F22s
            | Fmt::F22c => 2,
            Fmt::F32x | Fmt::F30t | Fmt::F31t | Fmt::F31i | Fmt::F31c | Fmt::F35c | Fmt::F3rc => 3,
            Fmt::F45cc | Fmt::F4rcc => 4,
            Fmt::F51l => 5,
        }
    }
}

const CMP_NAMES: [&str; 5] = [
    "cmpl-float",
    "cmpg-float",
    "cmpl-double",
    "cmpg-double",
    "cmp-long",
];
const IF2_NAMES: [&str; 6] = ["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"];
const IF1_NAMES: [&str; 6] = ["if-eqz", "if-nez", "if-ltz", "if-gez", "if-gtz", "if-lez"];
const ARRAY_NAMES: [&str; 14] = [
    "aget",
    "aget-wide",
    "aget-object",
    "aget-boolean",
    "aget-byte",
    "aget-char",
    "aget-short",
    "aput",
    "aput-wide",
    "aput-object",
    "aput-boolean",
    "aput-byte",
    "aput-char",
    "aput-short",
];
const FIELD_NAMES: [&str; 14] = [
    "iget",
    "iget-wide",
    "iget-object",
    "iget-boolean",
    "iget-byte",
    "iget-char",
    "iget-short",
    "iput",
    "iput-wide",
    "iput-object",
    "iput-boolean",
    "iput-byte",
    "iput-char",
    "iput-short",
];
const STATIC_NAMES: [&str; 14] = [
    "sget",
    "sget-wide",
    "sget-object",
    "sget-boolean",
    "sget-byte",
    "sget-char",
    "sget-short",
    "sput",
    "sput-wide",
    "sput-object",
    "sput-boolean",
    "sput-byte",
    "sput-char",
    "sput-short",
];
const INVOKE_NAMES: [&str; 5] = [
    "invoke-virtual",
    "invoke-super",
    "invoke-direct",
    "invoke-static",
    "invoke-interface",
];
const INVOKE_RANGE_NAMES: [&str; 5] = [
    "invoke-virtual/range",
    "invoke-super/range",
    "invoke-direct/range",
    "invoke-static/range",
    "invoke-interface/range",
];
const UNOP_NAMES: [&str; 21] = [
    "neg-int",
    "not-int",
    "neg-long",
    "not-long",
    "neg-float",
    "neg-double",
    "int-to-long",
    "int-to-float",
    "int-to-double",
    "long-to-int",
    "long-to-float",
    "long-to-double",
    "float-to-int",
    "float-to-long",
    "float-to-double",
    "double-to-int",
    "double-to-long",
    "double-to-float",
    "int-to-byte",
    "int-to-char",
    "int-to-short",
];
const BINOP_NAMES: [&str; 32] = [
    "add-int",
    "sub-int",
    "mul-int",
    "div-int",
    "rem-int",
    "and-int",
    "or-int",
    "xor-int",
    "shl-int",
    "shr-int",
    "ushr-int",
    "add-long",
    "sub-long",
    "mul-long",
    "div-long",
    "rem-long",
    "and-long",
    "or-long",
    "xor-long",
    "shl-long",
    "shr-long",
    "ushr-long",
    "add-float",
    "sub-float",
    "mul-float",
    "div-float",
    "rem-float",
    "add-double",
    "sub-double",
    "mul-double",
    "div-double",
    "rem-double",
];
const BINOP_2ADDR_NAMES: [&str; 32] = [
    "add-int/2addr",
    "sub-int/2addr",
    "mul-int/2addr",
    "div-int/2addr",
    "rem-int/2addr",
    "and-int/2addr",
    "or-int/2addr",
    "xor-int/2addr",
    "shl-int/2addr",
    "shr-int/2addr",
    "ushr-int/2addr",
    "add-long/2addr",
    "sub-long/2addr",
    "mul-long/2addr",
    "div-long/2addr",
    "rem-long/2addr",
    "and-long/2addr",
    "or-long/2addr",
    "xor-long/2addr",
    "shl-long/2addr",
    "shr-long/2addr",
    "ushr-long/2addr",
    "add-float/2addr",
    "sub-float/2addr",
    "mul-float/2addr",
    "div-float/2addr",
    "rem-float/2addr",
    "add-double/2addr",
    "sub-double/2addr",
    "mul-double/2addr",
    "div-double/2addr",
    "rem-double/2addr",
];
const LIT16_NAMES: [&str; 11] = [
    "add-int/lit16",
    "sub-int/lit16",
    "mul-int/lit16",
    "div-int/lit16",
    "rem-int/lit16",
    "and-int/lit16",
    "or-int/lit16",
    "xor-int/lit16",
    "shl-int/lit16",
    "shr-int/lit16",
    "ushr-int/lit16",
];
const LIT8_NAMES: [&str; 11] = [
    "add-int/lit8",
    "sub-int/lit8",
    "mul-int/lit8",
    "div-int/lit8",
    "rem-int/lit8",
    "and-int/lit8",
    "or-int/lit8",
    "xor-int/lit8",
    "shl-int/lit8",
    "shr-int/lit8",
    "ushr-int/lit8",
];

fn info(op: u8) -> Option<(&'static str, Fmt, InstrKind)> {
    use InstrKind::*;
    Some(match op {
        0x00 => ("nop", Fmt::F10x, Nop),
        0x01 => ("move", Fmt::F12x, Normal),
        0x02 => ("move/from16", Fmt::F22x, Normal),
        0x03 => ("move/16", Fmt::F32x, Normal),
        0x04 => ("move-wide", Fmt::F12x, Normal),
        0x05 => ("move-wide/from16", Fmt::F22x, Normal),
        0x06 => ("move-wide/16", Fmt::F32x, Normal),
        0x07 => ("move-object", Fmt::F12x, Normal),
        0x08 => ("move-object/from16", Fmt::F22x, Normal),
        0x09 => ("move-object/16", Fmt::F32x, Normal),
        0x0a => ("move-result", Fmt::F11x, Normal),
        0x0b => ("move-result-wide", Fmt::F11x, Normal),
        0x0c => ("move-result-object", Fmt::F11x, Normal),
        0x0d => ("move-exception", Fmt::F11x, Normal),
        0x0e => ("return-void", Fmt::F10x, Ret),
        0x0f => ("return", Fmt::F11x, Ret),
        0x10 => ("return-wide", Fmt::F11x, Ret),
        0x11 => ("return-object", Fmt::F11x, Ret),
        0x12 => ("const/4", Fmt::F11n, Normal),
        0x13 => ("const/16", Fmt::F21s, Normal),
        0x14 => ("const", Fmt::F31i, Normal),
        0x15 => ("const/high16", Fmt::F21h, Normal),
        0x16 => ("const-wide/16", Fmt::F21s, Normal),
        0x17 => ("const-wide/32", Fmt::F31i, Normal),
        0x18 => ("const-wide", Fmt::F51l, Normal),
        0x19 => ("const-wide/high16", Fmt::F21h, Normal),
        0x1a => ("const-string", Fmt::F21c, Normal),
        0x1b => ("const-string/jumbo", Fmt::F31c, Normal),
        0x1c => ("const-class", Fmt::F21c, Normal),
        0x1d => ("monitor-enter", Fmt::F11x, Normal),
        0x1e => ("monitor-exit", Fmt::F11x, Normal),
        0x1f => ("check-cast", Fmt::F21c, Normal),
        0x20 => ("instance-of", Fmt::F22c, Normal),
        0x21 => ("array-length", Fmt::F12x, Normal),
        0x22 => ("new-instance", Fmt::F21c, Normal),
        0x23 => ("new-array", Fmt::F22c, Normal),
        0x24 => ("filled-new-array", Fmt::F35c, Call),
        0x25 => ("filled-new-array/range", Fmt::F3rc, Call),
        0x26 => ("fill-array-data", Fmt::F31t, Normal),
        0x27 => ("throw", Fmt::F11x, Ret),
        0x28 => ("goto", Fmt::F10t, Jump),
        0x29 => ("goto/16", Fmt::F20t, Jump),
        0x2a => ("goto/32", Fmt::F30t, Jump),
        0x2b => ("packed-switch", Fmt::F31t, CondJump),
        0x2c => ("sparse-switch", Fmt::F31t, CondJump),
        0x2d..=0x31 => (CMP_NAMES[(op - 0x2d) as usize], Fmt::F23x, Normal),
        0x32..=0x37 => (IF2_NAMES[(op - 0x32) as usize], Fmt::F22t, CondJump),
        0x38..=0x3d => (IF1_NAMES[(op - 0x38) as usize], Fmt::F21t, CondJump),
        0x44..=0x51 => (ARRAY_NAMES[(op - 0x44) as usize], Fmt::F23x, Normal),
        0x52..=0x5f => (FIELD_NAMES[(op - 0x52) as usize], Fmt::F22c, Normal),
        0x60..=0x6d => (STATIC_NAMES[(op - 0x60) as usize], Fmt::F21c, Normal),
        0x6e..=0x72 => (INVOKE_NAMES[(op - 0x6e) as usize], Fmt::F35c, Call),
        0x74..=0x78 => (INVOKE_RANGE_NAMES[(op - 0x74) as usize], Fmt::F3rc, Call),
        0x7b..=0x8f => (UNOP_NAMES[(op - 0x7b) as usize], Fmt::F12x, Normal),
        0x90..=0xaf => (BINOP_NAMES[(op - 0x90) as usize], Fmt::F23x, Normal),
        0xb0..=0xcf => (BINOP_2ADDR_NAMES[(op - 0xb0) as usize], Fmt::F12x, Normal),
        0xd0..=0xda => (LIT16_NAMES[(op - 0xd0) as usize], Fmt::F22s, Normal),
        0xe0..=0xea => (LIT8_NAMES[(op - 0xe0) as usize], Fmt::F22b, Normal),
        0xfa => ("invoke-polymorphic", Fmt::F45cc, Call),
        0xfb => ("invoke-polymorphic/range", Fmt::F4rcc, Call),
        0xfc => ("invoke-custom", Fmt::F35c, Call),
        0xfd => ("invoke-custom/range", Fmt::F3rc, Call),
        0xfe => ("const-method-handle", Fmt::F21c, Normal),
        0xff => ("const-method-type", Fmt::F21c, Normal),
        _ => return None,
    })
}

fn unit(bytes: &[u8], off: usize, le: bool) -> u16 {
    let b = [bytes[off], bytes[off + 1]];
    if le {
        u16::from_le_bytes(b)
    } else {
        u16::from_be_bytes(b)
    }
}

fn units_u32(bytes: &[u8], off: usize, le: bool) -> u32 {
    (unit(bytes, off, le) as u32) | ((unit(bytes, off + 2, le) as u32) << 16)
}

fn units_i32(bytes: &[u8], off: usize, le: bool) -> i32 {
    units_u32(bytes, off, le) as i32
}

fn code_target(addr: u64, off_units: i64) -> u64 {
    (addr as i64).wrapping_add(off_units.wrapping_mul(2)) as u64
}

fn reg_range(first: u16, count: u16) -> String {
    match count {
        0 => "{}".to_string(),
        1 => format!("{{v{first}}}"),
        n => format!("{{v{first}..v{}}}", first + n - 1),
    }
}

fn regs35(u0: u16, u2: u16) -> String {
    let count = ((u0 >> 8) & 0x0f) as usize;
    let regs = [
        u2 & 0x0f,
        (u2 >> 4) & 0x0f,
        (u2 >> 8) & 0x0f,
        (u2 >> 12) & 0x0f,
        (u0 >> 12) & 0x0f,
    ];
    let list: Vec<String> = regs[..count.min(5)]
        .iter()
        .map(|r| format!("v{r}"))
        .collect();
    format!("{{{}}}", list.join(", "))
}

pub fn operands(
    op: u8,
    fmt: Fmt,
    bytes: &[u8],
    pc: usize,
    addr: u64,
    le: bool,
) -> (String, Option<u64>) {
    let u0 = unit(bytes, pc, le);
    let u1 = |i: usize| unit(bytes, pc + 2 * i, le);
    let a8 = (u0 >> 8) as u8;
    let an = (u0 >> 8) & 0x0f;
    let bn = (u0 >> 12) & 0x0f;
    let branch = |off: i64| {
        let t = code_target(addr, off);
        (format!("0x{t:X}"), Some(t))
    };
    match fmt {
        Fmt::F10x => (String::new(), None),
        Fmt::F12x => (format!("v{an}, v{bn}"), None),
        Fmt::F11n => {
            let lit = ((u0 >> 12) & 0x0f) as i64 - if (u0 >> 15) & 1 == 1 { 16 } else { 0 };
            (format!("v{an}, #{}", fmt_imm(lit)), None)
        }
        Fmt::F11x => (format!("v{a8}"), None),
        Fmt::F10t => {
            let (s, t) = branch((a8 as i8) as i64);
            (s, t)
        }
        Fmt::F20t => branch((u1(1) as i16) as i64),
        Fmt::F21t => {
            let t = code_target(addr, (u1(1) as i16) as i64);
            (format!("v{a8}, 0x{t:X}"), Some(t))
        }
        Fmt::F21s => (format!("v{a8}, #{}", fmt_imm((u1(1) as i16) as i64)), None),
        Fmt::F21h => {
            if op == 0x19 {
                (format!("v{a8}, #0x{:x}", (u1(1) as u64) << 48), None)
            } else {
                (format!("v{a8}, #0x{:x}", (u1(1) as u32) << 16), None)
            }
        }
        Fmt::F21c => (format!("v{a8}, #0x{:x}", u1(1)), None),
        Fmt::F22x => (format!("v{a8}, v{}", u1(1)), None),
        Fmt::F32x => (format!("v{a8}, v{}", units_u32(bytes, pc + 2, le)), None),
        Fmt::F23x => (format!("v{an}, v{bn}, v{}", u1(1) & 0x0f), None),
        Fmt::F22b => (
            format!("v{an}, v{bn}, #{}", fmt_imm((u1(1) as u8 as i8) as i64)),
            None,
        ),
        Fmt::F22t => {
            let t = code_target(addr, (u1(1) as i16) as i64);
            (format!("v{an}, v{bn}, 0x{t:X}"), Some(t))
        }
        Fmt::F22s => (
            format!("v{an}, v{bn}, #{}", fmt_imm((u1(1) as i16) as i64)),
            None,
        ),
        Fmt::F22c => (format!("v{an}, v{bn}, #0x{:x}", u1(1)), None),
        Fmt::F30t => branch(units_i32(bytes, pc + 2, le) as i64),
        Fmt::F31t => {
            let t = code_target(addr, units_i32(bytes, pc + 2, le) as i64);
            (format!("v{a8}, 0x{t:X}"), Some(t))
        }
        Fmt::F31i => (
            format!("v{a8}, #{}", fmt_imm(units_i32(bytes, pc + 2, le) as i64)),
            None,
        ),
        Fmt::F31c => (
            format!("v{a8}, #0x{:x}", units_u32(bytes, pc + 2, le)),
            None,
        ),
        Fmt::F35c => (format!("{}, #0x{:x}", regs35(u0, u1(2)), u1(1)), None),
        Fmt::F3rc => (
            format!("{}, #0x{:x}", reg_range(u1(2), a8 as u16), u1(1)),
            None,
        ),
        Fmt::F45cc => (
            format!("{}, #0x{:x}, #0x{:x}", regs35(u0, u1(2)), u1(1), u1(3)),
            None,
        ),
        Fmt::F4rcc => (
            format!(
                "{}, #0x{:x}, #0x{:x}",
                reg_range(u1(2), a8 as u16),
                u1(1),
                u1(3)
            ),
            None,
        ),
        Fmt::F51l => {
            let lo = units_u32(bytes, pc + 2, le) as u64;
            let hi = units_u32(bytes, pc + 6, le) as u64;
            (format!("v{a8}, #{}", ((hi << 32) | lo) as i64), None)
        }
    }
}

pub fn inst(addr: u64, chunk: &[u8]) -> Instruction {
    let mut ins = Instruction::new(addr, chunk.to_vec(), ".inst", "");
    ins.kind = InstrKind::Normal;
    ins.operands = chunk
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    ins
}

pub fn payload(bytes: &[u8], pc: usize, addr: u64, le: bool) -> (Instruction, usize) {
    let rest = &bytes[pc..];
    let avail_units = rest.len() / 2;
    let u_at = |i: usize| unit(bytes, pc + 2 * i, le);
    let (mnemonic, mut text, need_units): (&str, String, u64) = match u_at(0) {
        0x0100 => {
            let size = if avail_units >= 2 { u_at(1) as u64 } else { 0 };
            let need = 4u64.saturating_add(size.saturating_mul(2));
            let mut text = format!("size={size}");
            if avail_units >= 4 {
                text.push_str(&format!(", first={}", units_i32(bytes, pc + 4, le)));
            }
            let shown = (size.min(8) as usize).min(avail_units.saturating_sub(4) / 2);
            if shown > 0 {
                let targets: Vec<String> = (0..shown)
                    .map(|i| format!("{}", units_i32(bytes, pc + 8 + 4 * i, le)))
                    .collect();
                text.push_str(&format!(", targets=[{}]", targets.join(", ")));
            }
            (".packed-switch-payload", text, need)
        }
        0x0200 => {
            let size = if avail_units >= 2 { u_at(1) as u64 } else { 0 };
            let need = 2u64.saturating_add(size.saturating_mul(4));
            let mut text = format!("size={size}");
            let pairs = (size.min(8) as usize).min(avail_units.saturating_sub(2) / 4);
            if pairs > 0 {
                let keys: Vec<String> = (0..pairs)
                    .map(|i| format!("{}", units_i32(bytes, pc + 4 + 4 * i, le)))
                    .collect();
                let targets: Vec<String> = (0..pairs)
                    .map(|i| {
                        format!(
                            "{}",
                            units_i32(bytes, pc + 4 + 4 * (size as usize) + 4 * i, le)
                        )
                    })
                    .collect();
                text.push_str(&format!(
                    ", keys=[{}], targets=[{}]",
                    keys.join(", "),
                    targets.join(", ")
                ));
            }
            (".sparse-switch-payload", text, need)
        }
        _ => {
            // 0x0300 fill-array-data
            let width = if avail_units >= 2 { u_at(1) as u64 } else { 0 };
            let count = if avail_units >= 4 {
                units_u32(bytes, pc + 4, le) as u64
            } else {
                0
            };
            let data_units = width.saturating_mul(count).saturating_add(1) / 2;
            (
                ".fill-array-data-payload",
                format!("elem_width={width}, size={count}"),
                4u64.saturating_add(data_units),
            )
        }
    };
    let need_bytes = (need_units as usize).saturating_mul(2);
    let consumed = if need_bytes <= rest.len() && need_bytes > 0 {
        need_bytes
    } else {
        rest.len()
    };
    if consumed < need_bytes {
        text.push_str(", truncated");
    }
    let mut ins = Instruction::new(addr, rest[..consumed].to_vec(), mnemonic, &text);
    ins.kind = InstrKind::Normal;
    (ins, consumed)
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let addr = base + pc as u64;
        let rest = &bytes[pc..];
        if rest.len() < 2 {
            out.push(inst(addr, rest));
            break;
        }
        let u0 = unit(bytes, pc, le);
        if matches!(u0, 0x0100 | 0x0200 | 0x0300) {
            let (ins, n) = payload(bytes, pc, addr, le);
            out.push(ins);
            pc += n.max(2);
            continue;
        }
        let op = (u0 & 0xff) as u8;
        let known = if op == 0x00 { u0 == 0 } else { true };
        let def = if known { info(op) } else { None };
        match def {
            None => {
                out.push(inst(addr, &rest[..2]));
                pc += 2;
            }
            Some((mnemonic, fmt, kind)) => {
                let n = fmt.units() * 2;
                if pc + n > bytes.len() {
                    out.push(inst(addr, rest));
                    break;
                }
                let (text, target) = operands(op, fmt, bytes, pc, addr, le);
                let mut ins = Instruction::new(addr, rest[..n].to_vec(), mnemonic, &text);
                ins.kind = kind;
                ins.target = target;
                out.push(ins);
                pc += n;
            }
        }
    }
    out
}
