//! Subset picoJava (PJ) decoder, following binutils `opcodes/pj-opc.c`
//! (the 512-entry `pj_opc_info` table: opcode, length, operand kinds)
//! and `opcodes/pj-dis.c` for operand/tableswitch rendering.
//!
//! PJ is a JVM-style stack-machine bytecode: one opcode byte, then
//! big-endian operands. Lengths are the pj-opc.c `len` values, which
//! mostly match JVM but differ where noted below. `le` is ignored:
//! multi-byte operands are big-endian in `pj-dis.c` (`get_int`).
//!
//! Differences from the repo's JVM subset (`jvm.rs`), all from the
//! PJ table:
//! - `0xba` is `bad_ba` (reserved, 1 byte), not `invokedynamic`;
//!   `0xdb`, `0xf7..0xfe` are likewise `bad_*` reserved bytes.
//! - `0xc4` `wide` has table length 1: `pj-dis.c` prints a lone
//!   `wide` and does not decode a following index (unlike JVM).
//!   We follow the PJ table here and list `wide` as one byte.
//! - PJ-only `*_quick` forms (`0xcb..0xe9`), `aldc_quick` family,
//!   `load_*_index`/`store_*_index` (`0xee..0xf6`), `sethi`
//!   (`0xed`), and `multianewarray_quick` at length 3 (not 4).
//! - Escape page `0xff xx`: second-byte table in pj-opc.c
//!   (`load_word`, `priv_*`, `read_*`/`write_*`, `return0/1/2`,
//!   `call`, ...), all length 2 with no operands. Entries named
//!   `bad` in the table sweep as 2-byte `.inst`.
//!
//! Operand rendering follows the table arg kinds (O_8/O_16 signed,
//! O_U8/O_U16 unsigned constant-pool or local indices, O_R16/O_R32
//! PC-relative branches from the instruction address). Where the
//! table marks an operand `O_N` despite a nonzero length (`ldc`,
//! `new`, `checkcast`, ...), binutils prints no operand; we print
//! the index/dimension bytes that are there, as `jvm.rs` does.
//! `tableswitch`/`lookupswitch` padding aligns the first int32 to
//! an absolute 4-byte boundary (`(addr+3) & ~3` in pj-dis.c).
//! Reserved `bad_*` bytes and truncated tables sweep as `.inst`.

use crate::model::{InstrKind, Instruction};

fn op(name: &'static str, len: usize, kind: InstrKind) -> (&'static str, usize, InstrKind) {
    (name, len, kind)
}

const ARRAY_LOAD: [&str; 8] = [
    "iaload", "laload", "faload", "daload", "aaload", "baload", "caload", "saload",
];
const ARRAY_STORE: [&str; 8] = [
    "iastore", "lastore", "fastore", "dastore", "aastore", "bastore", "castore", "sastore",
];
const ALU: [&str; 36] = [
    "iadd", "ladd", "fadd", "dadd", "isub", "lsub", "fsub", "dsub", "imul", "lmul", "fmul", "dmul",
    "idiv", "ldiv", "fdiv", "ddiv", "irem", "lrem", "frem", "drem", "ineg", "lneg", "fneg", "dneg",
    "ishl", "lshl", "ishr", "lshr", "iushr", "lushr", "iand", "land", "ior", "lor", "ixor", "lxor",
];
const IFXX: [&str; 14] = [
    "ifeq",
    "ifne",
    "iflt",
    "ifge",
    "ifgt",
    "ifle",
    "if_icmpeq",
    "if_icmpne",
    "if_icmplt",
    "if_icmpge",
    "if_icmpgt",
    "if_icmple",
    "if_acmpeq",
    "if_acmpne",
];
const LOAD_IDX: [&str; 5] = ["iload", "lload", "fload", "dload", "aload"];
const STORE_IDX: [&str; 5] = ["istore", "lstore", "fstore", "dstore", "astore"];
const INDEX_OPS: [&str; 9] = [
    "load_word_index",
    "load_short_index",
    "load_char_index",
    "load_byte_index",
    "load_ubyte_index",
    "store_word_index",
    "na_store_word_index",
    "store_short_index",
    "store_byte_index",
];

/// (name, len, kind) for single-byte opcodes 0x00..=0xfe.
/// None = reserved `bad_*`, tableswitch/lookupswitch (variable).
fn simple(b: u8) -> Option<(&'static str, usize, InstrKind)> {
    use InstrKind::*;
    Some(match b {
        0x00 => op("nop", 1, Nop),
        0x01 => op("aconst_null", 1, Normal),
        0x02 => op("iconst_m1", 1, Normal),
        0x03..=0x08 => op(
            [
                "iconst_0", "iconst_1", "iconst_2", "iconst_3", "iconst_4", "iconst_5",
            ][(b - 0x03) as usize],
            1,
            Normal,
        ),
        0x09 => op("lconst_0", 1, Normal),
        0x0a => op("lconst_1", 1, Normal),
        0x0b => op("fconst_0", 1, Normal),
        0x0c => op("fconst_1", 1, Normal),
        0x0d => op("fconst_2", 1, Normal),
        0x0e => op("dconst_0", 1, Normal),
        0x0f => op("dconst_1", 1, Normal),
        0x10 => op("bipush", 2, Normal),
        0x11 => op("sipush", 3, Normal),
        0x12 => op("ldc", 2, Normal),
        0x13 => op("ldc_w", 3, Normal),
        0x14 => op("ldc2_w", 3, Normal),
        0x15..=0x19 => op(LOAD_IDX[(b - 0x15) as usize], 2, Normal),
        0x1a..=0x1d => op(
            ["iload_0", "iload_1", "iload_2", "iload_3"][(b - 0x1a) as usize],
            1,
            Normal,
        ),
        0x1e..=0x21 => op(
            ["lload_0", "lload_1", "lload_2", "lload_3"][(b - 0x1e) as usize],
            1,
            Normal,
        ),
        0x22..=0x25 => op(
            ["fload_0", "fload_1", "fload_2", "fload_3"][(b - 0x22) as usize],
            1,
            Normal,
        ),
        0x26..=0x29 => op(
            ["dload_0", "dload_1", "dload_2", "dload_3"][(b - 0x26) as usize],
            1,
            Normal,
        ),
        0x2a..=0x2d => op(
            ["aload_0", "aload_1", "aload_2", "aload_3"][(b - 0x2a) as usize],
            1,
            Normal,
        ),
        0x2e..=0x35 => op(ARRAY_LOAD[(b - 0x2e) as usize], 1, Normal),
        0x36..=0x3a => op(STORE_IDX[(b - 0x36) as usize], 2, Normal),
        0x3b..=0x3e => op(
            ["istore_0", "istore_1", "istore_2", "istore_3"][(b - 0x3b) as usize],
            1,
            Normal,
        ),
        0x3f..=0x42 => op(
            ["lstore_0", "lstore_1", "lstore_2", "lstore_3"][(b - 0x3f) as usize],
            1,
            Normal,
        ),
        0x43..=0x46 => op(
            ["fstore_0", "fstore_1", "fstore_2", "fstore_3"][(b - 0x43) as usize],
            1,
            Normal,
        ),
        0x47..=0x4a => op(
            ["dstore_0", "dstore_1", "dstore_2", "dstore_3"][(b - 0x47) as usize],
            1,
            Normal,
        ),
        0x4b..=0x4e => op(
            ["astore_0", "astore_1", "astore_2", "astore_3"][(b - 0x4b) as usize],
            1,
            Normal,
        ),
        0x4f..=0x56 => op(ARRAY_STORE[(b - 0x4f) as usize], 1, Normal),
        0x57 => op("pop", 1, Normal),
        0x58 => op("pop2", 1, Normal),
        0x59 => op("dup", 1, Normal),
        0x5a => op("dup_x1", 1, Normal),
        0x5b => op("dup_x2", 1, Normal),
        0x5c => op("dup2", 1, Normal),
        0x5d => op("dup2_x1", 1, Normal),
        0x5e => op("dup2_x2", 1, Normal),
        0x5f => op("swap", 1, Normal),
        0x60..=0x83 => op(ALU[(b - 0x60) as usize], 1, Normal),
        0x84 => op("iinc", 3, Normal),
        0x85 => op("i2l", 1, Normal),
        0x86 => op("i2f", 1, Normal),
        0x87 => op("i2d", 1, Normal),
        0x88 => op("l2i", 1, Normal),
        0x89 => op("l2f", 1, Normal),
        0x8a => op("l2d", 1, Normal),
        0x8b => op("f2i", 1, Normal),
        0x8c => op("f2l", 1, Normal),
        0x8d => op("f2d", 1, Normal),
        0x8e => op("d2i", 1, Normal),
        0x8f => op("d2l", 1, Normal),
        0x90 => op("d2f", 1, Normal),
        0x91 => op("i2b", 1, Normal),
        0x92 => op("i2c", 1, Normal),
        0x93 => op("i2s", 1, Normal),
        0x94 => op("lcmp", 1, Normal),
        0x95 => op("fcmpl", 1, Normal),
        0x96 => op("fcmpg", 1, Normal),
        0x97 => op("dcmpl", 1, Normal),
        0x98 => op("dcmpg", 1, Normal),
        0x99..=0xa6 => op(IFXX[(b - 0x99) as usize], 3, CondJump),
        0xa7 => op("goto", 3, Jump),
        0xa8 => op("jsr", 3, Call),
        0xa9 => op("ret", 2, Ret),
        0xaa | 0xab => return None, // tableswitch / lookupswitch
        0xac => op("ireturn", 1, Ret),
        0xad => op("lreturn", 1, Ret),
        0xae => op("freturn", 1, Ret),
        0xaf => op("dreturn", 1, Ret),
        0xb0 => op("areturn", 1, Ret),
        0xb1 => op("return", 1, Ret),
        0xb2 => op("getstatic", 3, Normal),
        0xb3 => op("putstatic", 3, Normal),
        0xb4 => op("getfield", 3, Normal),
        0xb5 => op("putfield", 3, Normal),
        0xb6 => op("invokevirtual", 3, Call),
        0xb7 => op("invokespecial", 3, Call),
        0xb8 => op("invokestatic", 3, Call),
        0xb9 => op("invokeinterface", 5, Call),
        0xbb => op("new", 3, Normal),
        0xbc => op("newarray", 2, Normal),
        0xbd => op("anewarray", 3, Normal),
        0xbe => op("arraylength", 1, Normal),
        0xbf => op("athrow", 1, Ret),
        0xc0 => op("checkcast", 3, Normal),
        0xc1 => op("instanceof", 3, Normal),
        0xc2 => op("monitorenter", 1, Normal),
        0xc3 => op("monitorexit", 1, Normal),
        0xc4 => op("wide", 1, Normal), // PJ table len 1 (see header)
        0xc5 => op("multianewarray", 4, Normal),
        0xc6 => op("ifnull", 3, CondJump),
        0xc7 => op("ifnonnull", 3, CondJump),
        0xc8 => op("goto_w", 5, Jump),
        0xc9 => op("jsr_w", 5, Call),
        0xca => op("breakpoint", 1, Normal),
        0xcb => op("ldc_quick", 2, Normal),
        0xcc => op("ldc_w_quick", 3, Normal),
        0xcd => op("ldc2_w_quick", 3, Normal),
        0xce => op("getfield_quick", 3, Normal),
        0xcf => op("putfield_quick", 3, Normal),
        0xd0 => op("getfield2_quick", 3, Normal),
        0xd1 => op("putfield2_quick", 3, Normal),
        0xd2 => op("getstatic_quick", 3, Normal),
        0xd3 => op("putstatic_quick", 3, Normal),
        0xd4 => op("getstatic2_quick", 3, Normal),
        0xd5 => op("putstatic2_quick", 3, Normal),
        0xd6 => op("invokevirtual_quick", 3, Call),
        0xd7 => op("invokenonvirtual_quick", 3, Call),
        0xd8 => op("invokesuper_quick", 3, Call),
        0xd9 => op("invokestatic_quick", 3, Call),
        0xda => op("invokeinterface_quick", 3, Call),
        0xdc => op("aastore_quick", 1, Normal),
        0xdd => op("new_quick", 3, Normal),
        0xde => op("anewarray_quick", 3, Normal),
        0xdf => op("multianewarray_quick", 3, Normal),
        0xe0 => op("checkcast_quick", 3, Normal),
        0xe1 => op("instanceof_quick", 3, Normal),
        0xe2 => op("invokevirtiual_quick_w", 3, Call), // binutils spelling
        0xe3 => op("getfield_quick_w", 3, Normal),
        0xe4 => op("putfield_quick_w", 3, Normal),
        0xe5 => op("nonnull_quick", 1, Normal),
        0xe6 => op("agetfield_quick", 3, Normal),
        0xe7 => op("aputfield_quick", 3, Normal),
        0xe8 => op("agetstatic_quick", 3, Normal),
        0xe9 => op("aputstatic_quick", 3, Normal),
        0xea => op("aldc_quick", 2, Normal),
        0xeb => op("aldc_w_quick", 3, Normal),
        0xec => op("exit_sync_method", 1, Normal),
        0xed => op("sethi", 3, Normal),
        0xee..=0xf6 => op(INDEX_OPS[(b - 0xee) as usize], 3, Normal),
        _ => return None, // 0xba, 0xdb, 0xf7..=0xfe bad_*; 0xff escape
    })
}

/// Escape-page second byte (pj-opc.c entries 0xff00..). None = `bad`.
fn escape(b2: u8) -> Option<(&'static str, InstrKind)> {
    use InstrKind::*;
    Some(match b2 {
        0x00 => ("load_ubyte", Normal),
        0x01 => ("load_byte", Normal),
        0x02 => ("load_char", Normal),
        0x03 => ("load_short", Normal),
        0x04 => ("load_word", Normal),
        0x05 => ("priv_ret_from_trap", Ret),
        0x06 => ("priv_read_dcache_tag", Normal),
        0x07 => ("priv_read_dcache_data", Normal),
        0x0a => ("load_char_oe", Normal),
        0x0b => ("load_short_oe", Normal),
        0x0c => ("load_word_oe", Normal),
        0x0d => ("return0", Ret),
        0x0e => ("priv_read_icache_tag", Normal),
        0x0f => ("priv_read_icache_data", Normal),
        0x10 => ("ncload_ubyte", Normal),
        0x11 => ("ncload_byte", Normal),
        0x12 => ("ncload_char", Normal),
        0x13 => ("ncload_short", Normal),
        0x14 => ("ncload_word", Normal),
        0x15 => ("iucmp", Normal),
        0x16 => ("priv_powerdown", Normal),
        0x17 => ("cache_invalidate", Normal),
        0x1a => ("ncload_char_oe", Normal),
        0x1b => ("ncload_short_oe", Normal),
        0x1c => ("ncload_word_oe", Normal),
        0x1d => ("return1", Ret),
        0x1e => ("cache_flush", Normal),
        0x1f => ("cache_index_flush", Normal),
        0x20 => ("store_byte", Normal),
        0x22 => ("store_short", Normal),
        0x24 => ("store_word", Normal),
        0x25 => ("soft_trap", Normal),
        0x26 => ("priv_write_dcache_tag", Normal),
        0x27 => ("priv_write_dcache_data", Normal),
        0x2a => ("store_short_oe", Normal),
        0x2c => ("store_word_oe", Normal),
        0x2d => ("return2", Ret),
        0x2e => ("priv_write_icache_tag", Normal),
        0x2f => ("priv_write_icache_data", Normal),
        0x30 => ("ncstore_byte", Normal),
        0x32 => ("ncstore_short", Normal),
        0x34 => ("ncstore_word", Normal),
        0x36 => ("priv_reset", Normal),
        0x37 => ("get_current_class", Normal),
        0x3a => ("ncstore_short_oe", Normal),
        0x3c => ("ncstore_word_oe", Normal),
        0x3d => ("call", Call),
        0x3e => ("zero_line", Normal),
        0x3f => ("priv_update_optop", Normal),
        0x40 => ("read_pc", Normal),
        0x41 => ("read_vars", Normal),
        0x42 => ("read_frame", Normal),
        0x43 => ("read_optop", Normal),
        0x44 => ("priv_read_oplim", Normal),
        0x45 => ("read_const_pool", Normal),
        0x46 => ("priv_read_psr", Normal),
        0x47 => ("priv_read_trapbase", Normal),
        0x48 => ("priv_read_lockcount0", Normal),
        0x49 => ("priv_read_lockcount1", Normal),
        0x4c => ("priv_read_lockaddr0", Normal),
        0x4d => ("priv_read_lockaddr1", Normal),
        0x50 => ("priv_read_userrange1", Normal),
        0x51 => ("priv_read_gc_config", Normal),
        0x52 => ("priv_read_brk1a", Normal),
        0x53 => ("priv_read_brk2a", Normal),
        0x54 => ("priv_read_brk12c", Normal),
        0x55 => ("priv_read_userrange2", Normal),
        0x57 => ("priv_read_versionid", Normal),
        0x58 => ("priv_read_hcr", Normal),
        0x59 => ("priv_read_sc_bottom", Normal),
        0x5a..=0x5d => (
            [
                "read_global0",
                "read_global1",
                "read_global2",
                "read_global3",
            ][(b2 - 0x5a) as usize],
            Normal,
        ),
        0x60 => ("write_pc", Normal),
        0x61 => ("write_vars", Normal),
        0x62 => ("write_frame", Normal),
        0x63 => ("write_optop", Normal),
        0x64 => ("priv_write_oplim", Normal),
        0x65 => ("write_const_pool", Normal),
        0x66 => ("priv_write_psr", Normal),
        0x67 => ("priv_write_trapbase", Normal),
        0x68 => ("priv_write_lockcount0", Normal),
        0x69 => ("priv_write_lockcount1", Normal),
        0x6c => ("priv_write_lockaddr0", Normal),
        0x6d => ("priv_write_lockaddr1", Normal),
        0x70 => ("priv_write_userrange1", Normal),
        0x71 => ("priv_write_gc_config", Normal),
        0x72 => ("priv_write_brk1a", Normal),
        0x73 => ("priv_write_brk2a", Normal),
        0x74 => ("priv_write_brk12c", Normal),
        0x75 => ("priv_write_userrange2", Normal),
        0x79 => ("priv_write_sc_bottom", Normal),
        0x7a..=0x7d => (
            [
                "write_global0",
                "write_global1",
                "write_global2",
                "write_global3",
            ][(b2 - 0x7a) as usize],
            Normal,
        ),
        _ => return None,
    })
}

fn u1(bytes: &[u8], off: usize) -> Option<u8> {
    bytes.get(off).copied()
}
fn i1(bytes: &[u8], off: usize) -> Option<i8> {
    bytes.get(off).map(|b| *b as i8)
}
fn u2(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}
fn i2(bytes: &[u8], off: usize) -> Option<i16> {
    u2(bytes, off).map(|v| v as i16)
}
fn i4(bytes: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_be_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

fn inst1(addr: u64, b: u8) -> Instruction {
    Instruction::new(addr, vec![b], ".inst", &format!("0x{b:02X}"))
}

/// tableswitch/lookupswitch: returns (instruction, total length).
/// Absolute-address alignment like pj-dis.c; None if truncated.
fn switch(bytes: &[u8], pc: usize, base: u64, table: bool) -> Option<(Instruction, usize)> {
    let addr = base + pc as u64;
    // first int32 at the next absolute 4-byte boundary after opcode
    let cur = ((addr + 4) & !3) as usize - base as usize;
    let rel = |v: i32| (addr as i64 + i64::from(v)) as u64;
    if table {
        let default = i4(bytes, cur)?;
        let low = i4(bytes, cur + 4)?;
        let high = i4(bytes, cur + 8)?;
        let count = i64::from(high) - i64::from(low) + 1;
        if count < 0 {
            return None;
        }
        let end = cur
            .checked_add(12)?
            .checked_add((count as usize).checked_mul(4)?)?;
        if end > bytes.len() {
            return None;
        }
        let mut operands = format!("default 0x{:X}, {low}..={high}", rel(default));
        let show = (count as usize).min(8);
        for i in 0..show {
            let v = i4(bytes, cur + 12 + i * 4).unwrap_or(0);
            operands.push_str(&format!(", {}:0x{:X}", low as i64 + i as i64, rel(v)));
        }
        if count as usize > show {
            operands.push_str(", ...");
        }
        let mut ins = Instruction::new(addr, bytes[pc..end].to_vec(), "tableswitch", &operands);
        ins.kind = InstrKind::Normal;
        ins.target = Some(rel(default));
        Some((ins, end - pc))
    } else {
        let default = i4(bytes, cur)?;
        let npairs = i4(bytes, cur + 4)?;
        if npairs < 0 {
            return None;
        }
        let end = cur
            .checked_add(8)?
            .checked_add((npairs as usize).checked_mul(8)?)?;
        if end > bytes.len() {
            return None;
        }
        let mut operands = format!("default 0x{:X}", rel(default));
        let show = (npairs as usize).min(8);
        for i in 0..show {
            let m = i4(bytes, cur + 8 + i * 8).unwrap_or(0);
            let v = i4(bytes, cur + 8 + i * 8 + 4).unwrap_or(0);
            operands.push_str(&format!(", {m}:0x{:X}", rel(v)));
        }
        if npairs as usize > show {
            operands.push_str(", ...");
        }
        let mut ins = Instruction::new(addr, bytes[pc..end].to_vec(), "lookupswitch", &operands);
        ins.kind = InstrKind::Normal;
        ins.target = Some(rel(default));
        Some((ins, end - pc))
    }
}

pub fn sweep(bytes: &[u8], base: u64, le: bool) -> Vec<Instruction> {
    let _ = le; // PJ operands are big-endian (pj-dis.c get_int)
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let opcode = bytes[pc];
        let addr = base + pc as u64;
        if opcode == 0xaa || opcode == 0xab {
            match switch(bytes, pc, base, opcode == 0xaa) {
                Some((ins, len)) => {
                    out.push(ins);
                    pc += len;
                }
                None => {
                    out.push(inst1(addr, opcode));
                    pc += 1;
                }
            }
            continue;
        }
        if opcode == 0xff {
            match u1(bytes, pc + 1).and_then(|b2| escape(b2).map(|e| (b2, e))) {
                Some((_, (name, kind))) => {
                    let mut ins = Instruction::new(addr, bytes[pc..pc + 2].to_vec(), name, "");
                    ins.kind = kind;
                    out.push(ins);
                    pc += 2;
                }
                None => {
                    // `bad` escape or truncated: consume what is there
                    let n = if pc + 1 < bytes.len() { 2 } else { 1 };
                    let hex: String = bytes[pc..pc + n]
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect();
                    out.push(Instruction::new(
                        addr,
                        bytes[pc..pc + n].to_vec(),
                        ".inst",
                        &hex,
                    ));
                    pc += n;
                }
            }
            continue;
        }
        let Some((name, len, kind)) = simple(opcode) else {
            out.push(inst1(addr, opcode));
            pc += 1;
            continue;
        };
        if pc + len > bytes.len() {
            out.push(inst1(addr, opcode));
            pc += 1;
            continue;
        }
        let chunk = bytes[pc..pc + len].to_vec();
        let mut operands = String::new();
        let mut target: Option<u64> = None;
        match opcode {
            0x10 => operands = format!("{}", i1(bytes, pc + 1).unwrap_or(0)),
            0x11 | 0xed => operands = format!("{}", i2(bytes, pc + 1).unwrap_or(0)),
            0x12 | 0xcb | 0xea => operands = format!("#{}", u1(bytes, pc + 1).unwrap_or(0)),
            0x13
            | 0x14
            | 0xb2..=0xb8
            | 0xbb
            | 0xbd
            | 0xc0
            | 0xc1
            | 0xcc..=0xda
            | 0xdd..=0xe1
            | 0xe2..=0xe9
            | 0xeb => operands = format!("#{}", u2(bytes, pc + 1).unwrap_or(0)),
            0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => {
                operands = format!("{}", u1(bytes, pc + 1).unwrap_or(0))
            }
            0x84 => {
                operands = format!(
                    "{}, {}",
                    u1(bytes, pc + 1).unwrap_or(0),
                    i1(bytes, pc + 2).unwrap_or(0)
                )
            }
            0x99..=0xa8 | 0xc6 | 0xc7 => {
                let t = (addr as i64 + i64::from(i2(bytes, pc + 1).unwrap_or(0))) as u64;
                operands = format!("0x{t:X}");
                target = Some(t);
            }
            0xb9 => {
                operands = format!(
                    "#{n}, {c}",
                    n = u2(bytes, pc + 1).unwrap_or(0),
                    c = u1(bytes, pc + 3).unwrap_or(0)
                )
            }
            0xc5 => {
                operands = format!(
                    "#{n}, {d}",
                    n = u2(bytes, pc + 1).unwrap_or(0),
                    d = u1(bytes, pc + 3).unwrap_or(0)
                )
            }
            0xc8 | 0xc9 => {
                let t = (addr as i64 + i64::from(i4(bytes, pc + 1).unwrap_or(0))) as u64;
                operands = format!("0x{t:X}");
                target = Some(t);
            }
            0xee..=0xf6 => {
                operands = format!(
                    "{}, {}",
                    u1(bytes, pc + 1).unwrap_or(0),
                    i1(bytes, pc + 2).unwrap_or(0)
                )
            }
            _ => {}
        }
        let mut ins = Instruction::new(addr, chunk, name, &operands);
        ins.kind = kind;
        ins.target = target;
        out.push(ins);
        pc += len;
    }
    out
}
