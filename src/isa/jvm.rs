//! JVM bytecode disassembler (Java class file code attribute).
//! Decodes common opcodes 0x00..0xff into the shared Instruction model.

use crate::model::{InstrKind, Instruction};

#[derive(Clone, Copy)]
struct Op {
    mnemonic: &'static str,
    len: usize, // total instruction length including opcode; 0 = variable
    kind: InstrKind,
}

fn op(mnemonic: &'static str, len: usize, kind: InstrKind) -> Op {
    Op {
        mnemonic,
        len,
        kind,
    }
}

fn simple(b: u8) -> Option<Op> {
    use InstrKind::*;
    Some(match b {
        0x00 => op("nop", 1, Nop),
        0x01 => op("aconst_null", 1, Normal),
        0x02 => op("iconst_m1", 1, Normal),
        0x03 => op("iconst_0", 1, Normal),
        0x04 => op("iconst_1", 1, Normal),
        0x05 => op("iconst_2", 1, Normal),
        0x06 => op("iconst_3", 1, Normal),
        0x07 => op("iconst_4", 1, Normal),
        0x08 => op("iconst_5", 1, Normal),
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
        0x15 => op("iload", 2, Normal),
        0x16 => op("lload", 2, Normal),
        0x17 => op("fload", 2, Normal),
        0x18 => op("dload", 2, Normal),
        0x19 => op("aload", 2, Normal),
        0x1a => op("iload_0", 1, Normal),
        0x1b => op("iload_1", 1, Normal),
        0x1c => op("iload_2", 1, Normal),
        0x1d => op("iload_3", 1, Normal),
        0x1e => op("lload_0", 1, Normal),
        0x1f => op("lload_1", 1, Normal),
        0x20 => op("lload_2", 1, Normal),
        0x21 => op("lload_3", 1, Normal),
        0x22 => op("fload_0", 1, Normal),
        0x23 => op("fload_1", 1, Normal),
        0x24 => op("fload_2", 1, Normal),
        0x25 => op("fload_3", 1, Normal),
        0x26 => op("dload_0", 1, Normal),
        0x27 => op("dload_1", 1, Normal),
        0x28 => op("dload_2", 1, Normal),
        0x29 => op("dload_3", 1, Normal),
        0x2a => op("aload_0", 1, Normal),
        0x2b => op("aload_1", 1, Normal),
        0x2c => op("aload_2", 1, Normal),
        0x2d => op("aload_3", 1, Normal),
        0x2e => op("iaload", 1, Normal),
        0x2f => op("laload", 1, Normal),
        0x30 => op("faload", 1, Normal),
        0x31 => op("daload", 1, Normal),
        0x32 => op("aaload", 1, Normal),
        0x33 => op("baload", 1, Normal),
        0x34 => op("caload", 1, Normal),
        0x35 => op("saload", 1, Normal),
        0x36 => op("istore", 2, Normal),
        0x37 => op("lstore", 2, Normal),
        0x38 => op("fstore", 2, Normal),
        0x39 => op("dstore", 2, Normal),
        0x3a => op("astore", 2, Normal),
        0x3b => op("istore_0", 1, Normal),
        0x3c => op("istore_1", 1, Normal),
        0x3d => op("istore_2", 1, Normal),
        0x3e => op("istore_3", 1, Normal),
        0x3f => op("lstore_0", 1, Normal),
        0x40 => op("lstore_1", 1, Normal),
        0x41 => op("lstore_2", 1, Normal),
        0x42 => op("lstore_3", 1, Normal),
        0x43 => op("fstore_0", 1, Normal),
        0x44 => op("fstore_1", 1, Normal),
        0x45 => op("fstore_2", 1, Normal),
        0x46 => op("fstore_3", 1, Normal),
        0x47 => op("dstore_0", 1, Normal),
        0x48 => op("dstore_1", 1, Normal),
        0x49 => op("dstore_2", 1, Normal),
        0x4a => op("dstore_3", 1, Normal),
        0x4b => op("astore_0", 1, Normal),
        0x4c => op("astore_1", 1, Normal),
        0x4d => op("astore_2", 1, Normal),
        0x4e => op("astore_3", 1, Normal),
        0x4f => op("iastore", 1, Normal),
        0x50 => op("lastore", 1, Normal),
        0x51 => op("fastore", 1, Normal),
        0x52 => op("dastore", 1, Normal),
        0x53 => op("aastore", 1, Normal),
        0x54 => op("bastore", 1, Normal),
        0x55 => op("castore", 1, Normal),
        0x56 => op("sastore", 1, Normal),
        0x57 => op("pop", 1, Normal),
        0x58 => op("pop2", 1, Normal),
        0x59 => op("dup", 1, Normal),
        0x5a => op("dup_x1", 1, Normal),
        0x5b => op("dup_x2", 1, Normal),
        0x5c => op("dup2", 1, Normal),
        0x5d => op("dup2_x1", 1, Normal),
        0x5e => op("dup2_x2", 1, Normal),
        0x5f => op("swap", 1, Normal),
        0x60 => op("iadd", 1, Normal),
        0x61 => op("ladd", 1, Normal),
        0x62 => op("fadd", 1, Normal),
        0x63 => op("dadd", 1, Normal),
        0x64 => op("isub", 1, Normal),
        0x65 => op("lsub", 1, Normal),
        0x66 => op("fsub", 1, Normal),
        0x67 => op("dsub", 1, Normal),
        0x68 => op("imul", 1, Normal),
        0x69 => op("lmul", 1, Normal),
        0x6a => op("fmul", 1, Normal),
        0x6b => op("dmul", 1, Normal),
        0x6c => op("idiv", 1, Normal),
        0x6d => op("ldiv", 1, Normal),
        0x6e => op("fdiv", 1, Normal),
        0x6f => op("ddiv", 1, Normal),
        0x70 => op("irem", 1, Normal),
        0x71 => op("lrem", 1, Normal),
        0x72 => op("frem", 1, Normal),
        0x73 => op("drem", 1, Normal),
        0x74 => op("ineg", 1, Normal),
        0x75 => op("lneg", 1, Normal),
        0x76 => op("fneg", 1, Normal),
        0x77 => op("dneg", 1, Normal),
        0x78 => op("ishl", 1, Normal),
        0x79 => op("lshl", 1, Normal),
        0x7a => op("ishr", 1, Normal),
        0x7b => op("lshr", 1, Normal),
        0x7c => op("iushr", 1, Normal),
        0x7d => op("lushr", 1, Normal),
        0x7e => op("iand", 1, Normal),
        0x7f => op("land", 1, Normal),
        0x80 => op("ior", 1, Normal),
        0x81 => op("lor", 1, Normal),
        0x82 => op("ixor", 1, Normal),
        0x83 => op("lxor", 1, Normal),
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
        0x99 => op("ifeq", 3, CondJump),
        0x9a => op("ifne", 3, CondJump),
        0x9b => op("iflt", 3, CondJump),
        0x9c => op("ifge", 3, CondJump),
        0x9d => op("ifgt", 3, CondJump),
        0x9e => op("ifle", 3, CondJump),
        0x9f => op("if_icmpeq", 3, CondJump),
        0xa0 => op("if_icmpne", 3, CondJump),
        0xa1 => op("if_icmplt", 3, CondJump),
        0xa2 => op("if_icmpge", 3, CondJump),
        0xa3 => op("if_icmpgt", 3, CondJump),
        0xa4 => op("if_icmple", 3, CondJump),
        0xa5 => op("if_acmpeq", 3, CondJump),
        0xa6 => op("if_acmpne", 3, CondJump),
        0xa7 => op("goto", 3, Jump),
        0xa8 => op("jsr", 3, Call),
        0xa9 => op("ret", 2, Ret),
        0xaa => return None, // tableswitch
        0xab => return None, // lookupswitch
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
        0xba => op("invokedynamic", 5, Call),
        0xbb => op("new", 3, Normal),
        0xbc => op("newarray", 2, Normal),
        0xbd => op("anewarray", 3, Normal),
        0xbe => op("arraylength", 1, Normal),
        0xbf => op("athrow", 1, Ret),
        0xc0 => op("checkcast", 3, Normal),
        0xc1 => op("instanceof", 3, Normal),
        0xc2 => op("monitorenter", 1, Normal),
        0xc3 => op("monitorexit", 1, Normal),
        0xc4 => return None, // wide
        0xc5 => op("multianewarray", 4, Normal),
        0xc6 => op("ifnull", 3, CondJump),
        0xc7 => op("ifnonnull", 3, CondJump),
        0xc8 => op("goto_w", 5, Jump),
        0xc9 => op("jsr_w", 5, Call),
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

fn branch_target(base: u64, pc: usize, delta: i32) -> u64 {
    ((pc as i64) + (delta as i64) + (base as i64)) as u64
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut pc: usize = 0;
    while pc < bytes.len() {
        let opcode = bytes[pc];
        // variable-length instructions
        if opcode == 0xaa {
            // tableswitch (JVMS tableswitch): 0..3 padding bytes after
            // the opcode align the default field to a 4-byte boundary
            // measured from the start of the code array. pc is that
            // offset (sweep is called on one method's code), so the pad
            // depends only on pc, not on base.
            let start = pc;
            let pad = (4 - ((pc + 1) % 4)) % 4;
            let cur = pc + 1 + pad;
            if cur + 12 > bytes.len() {
                break;
            }
            let default = i4(bytes, cur).unwrap_or(0);
            let low = i4(bytes, cur + 4).unwrap_or(0);
            let high = i4(bytes, cur + 8).unwrap_or(0);
            let count = (high as i64 - low as i64 + 1).max(0) as usize;
            let table_end = cur + 12 + count.saturating_mul(4);
            if table_end > bytes.len() || count > 65536 {
                break;
            }
            let mut operands = format!(
                "low={low} high={high} count={count} default=0x{:x}",
                branch_target(base, pc, default)
            );
            for i in 0..count {
                let off = i4(bytes, cur + 12 + i * 4).unwrap_or(0);
                let v = low as i64 + i as i64;
                operands.push_str(&format!(", {v}:0x{:x}", branch_target(base, pc, off)));
            }
            let mut ins = Instruction::new(
                base + start as u64,
                bytes[start..table_end].to_vec(),
                "tableswitch",
                &operands,
            );
            ins.target = Some(branch_target(base, pc, default));
            out.push(ins);
            pc = table_end;
            continue;
        }
        if opcode == 0xab {
            // lookupswitch (JVMS lookupswitch): same 4-byte alignment
            // padding as tableswitch, then default and npairs
            // (match, offset) pairs whose match values the JVMS
            // requires in ascending order; kept in file order here.
            let start = pc;
            let pad = (4 - ((pc + 1) % 4)) % 4;
            let cur = pc + 1 + pad;
            if cur + 8 > bytes.len() {
                break;
            }
            let default = i4(bytes, cur).unwrap_or(0);
            let npairs = i4(bytes, cur + 4).unwrap_or(0).max(0) as usize;
            let table_end = cur + 8 + npairs.saturating_mul(8);
            if table_end > bytes.len() || npairs > 65536 {
                break;
            }
            let mut operands = format!(
                "npairs={npairs} default=0x{:x}",
                branch_target(base, pc, default)
            );
            for i in 0..npairs {
                let m = i4(bytes, cur + 8 + i * 8).unwrap_or(0);
                let off = i4(bytes, cur + 8 + i * 8 + 4).unwrap_or(0);
                operands.push_str(&format!(", {m}:0x{:x}", branch_target(base, pc, off)));
            }
            let mut ins = Instruction::new(
                base + start as u64,
                bytes[start..table_end].to_vec(),
                "lookupswitch",
                &operands,
            );
            ins.target = Some(branch_target(base, pc, default));
            out.push(ins);
            pc = table_end;
            continue;
        }
        if opcode == 0xc4 {
            // wide
            let Some(real) = u1(bytes, pc + 1) else {
                break;
            };
            let (mnemonic, len) = match real {
                0x84 => ("wide iinc", 6), // opcode, iinc, index2, const2
                0x15 => ("wide iload", 4),
                0x16 => ("wide lload", 4),
                0x17 => ("wide fload", 4),
                0x18 => ("wide dload", 4),
                0x19 => ("wide aload", 4),
                0x36 => ("wide istore", 4),
                0x37 => ("wide lstore", 4),
                0x38 => ("wide fstore", 4),
                0x39 => ("wide dstore", 4),
                0x3a => ("wide astore", 4),
                0xa9 => ("wide ret", 4),
                _ => ("wide ?", 2),
            };
            if pc + len > bytes.len() {
                break;
            }
            let chunk = bytes[pc..pc + len].to_vec();
            let operands = if real == 0x84 {
                let idx = u2(bytes, pc + 2).unwrap_or(0);
                let c = i2(bytes, pc + 4).unwrap_or(0);
                format!("{idx}, {c}")
            } else if len == 4 {
                format!("{}", u2(bytes, pc + 2).unwrap_or(0))
            } else {
                format!("#0x{real:02x}")
            };
            let ins = Instruction::new(base + pc as u64, chunk, mnemonic, &operands);
            out.push(ins);
            pc += len;
            continue;
        }

        if let Some(def) = simple(opcode) {
            if pc + def.len > bytes.len() {
                break;
            }
            let chunk = bytes[pc..pc + def.len].to_vec();
            let mut operands = String::new();
            let mut target: Option<u64> = None;
            match opcode {
                0x10 => {
                    operands = format!("{}", i1(bytes, pc + 1).unwrap_or(0));
                }
                0x11 => {
                    operands = format!("{}", i2(bytes, pc + 1).unwrap_or(0));
                }
                0x12 => {
                    operands = format!("#{}", u1(bytes, pc + 1).unwrap_or(0));
                }
                0x13 | 0x14 | 0xb2 | 0xb3 | 0xb4 | 0xb5 | 0xb6 | 0xb7 | 0xb8 | 0xbb | 0xbd
                | 0xc0 | 0xc1 => {
                    operands = format!("#{}", u2(bytes, pc + 1).unwrap_or(0));
                }
                0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => {
                    operands = format!("{}", u1(bytes, pc + 1).unwrap_or(0));
                }
                0x84 => {
                    let idx = u1(bytes, pc + 1).unwrap_or(0);
                    let c = i1(bytes, pc + 2).unwrap_or(0);
                    operands = format!("{idx}, {c}");
                }
                0x99..=0xa8 | 0xc6 | 0xc7 => {
                    let off = i2(bytes, pc + 1).unwrap_or(0) as i32;
                    let t = branch_target(base, pc, off);
                    operands = format!("0x{t:x}");
                    target = Some(t);
                }
                0xb9 => {
                    // invokeinterface indexbyte1,2,count,0
                    let idx = u2(bytes, pc + 1).unwrap_or(0);
                    let count = u1(bytes, pc + 3).unwrap_or(0);
                    operands = format!("#{idx}, {count}");
                }
                0xba => {
                    // invokedynamic indexbyte1,2,0,0
                    let idx = u2(bytes, pc + 1).unwrap_or(0);
                    operands = format!("#{idx}");
                }
                0xc5 => {
                    // multianewarray
                    let idx = u2(bytes, pc + 1).unwrap_or(0);
                    let dims = u1(bytes, pc + 3).unwrap_or(0);
                    operands = format!("#{idx}, {dims}");
                }
                0xc8 | 0xc9 => {
                    let off = i4(bytes, pc + 1).unwrap_or(0);
                    let t = branch_target(base, pc, off);
                    operands = format!("0x{t:x}");
                    target = Some(t);
                }
                _ => {}
            }
            let mut ins = Instruction::new(base + pc as u64, chunk, def.mnemonic, &operands);
            ins.kind = def.kind;
            ins.target = target;
            out.push(ins);
            pc += def.len;
        } else {
            // unknown/reserved
            let chunk = vec![opcode];
            out.push(Instruction::new(
                base + pc as u64,
                chunk,
                ".byte",
                &format!("0x{opcode:02x}"),
            ));
            pc += 1;
        }
    }
    out
}
