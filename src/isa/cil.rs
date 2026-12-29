//! CIL (Common Intermediate Language, ECMA-335) disassembler.
//! Decodes CIL opcodes into the shared Instruction model.

use crate::model::{InstrKind, Instruction};

#[derive(Clone, Copy)]
struct Op {
    mnemonic: &'static str,
    len: usize, // total length including opcode byte(s); 0 = variable/special
    kind: InstrKind,
}

fn op(mnemonic: &'static str, len: usize, kind: InstrKind) -> Op {
    Op {
        mnemonic,
        len,
        kind,
    }
}

fn u1(bytes: &[u8], off: usize) -> Option<u8> {
    bytes.get(off).copied()
}
fn i1(bytes: &[u8], off: usize) -> Option<i8> {
    bytes.get(off).map(|b| *b as i8)
}
fn u2(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}
fn u4(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}
fn i4(bytes: &[u8], off: usize) -> Option<i32> {
    u4(bytes, off).map(|v| v as i32)
}
fn i8(bytes: &[u8], off: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        bytes.get(off..off + 8)?.try_into().ok()?,
    ))
}
fn f32v(bytes: &[u8], off: usize) -> Option<f32> {
    u4(bytes, off).map(f32::from_bits)
}
fn f64v(bytes: &[u8], off: usize) -> Option<f64> {
    Some(f64::from_le_bytes(
        bytes.get(off..off + 8)?.try_into().ok()?,
    ))
}

fn branch_target(base: u64, pc: usize, instr_len: usize, delta: i64) -> u64 {
    ((pc as i64) + (instr_len as i64) + delta + (base as i64)) as u64
}

fn tok(bytes: &[u8], off: usize) -> Option<u32> {
    u4(bytes, off)
}

fn simple(opcode: u8) -> Option<Op> {
    use InstrKind::*;
    Some(match opcode {
        0x00 => op("nop", 1, Nop),
        0x01 => op("break", 1, Normal),
        0x02 => op("ldarg.0", 1, Normal),
        0x03 => op("ldarg.1", 1, Normal),
        0x04 => op("ldarg.2", 1, Normal),
        0x05 => op("ldarg.3", 1, Normal),
        0x06 => op("ldloc.0", 1, Normal),
        0x07 => op("ldloc.1", 1, Normal),
        0x08 => op("ldloc.2", 1, Normal),
        0x09 => op("ldloc.3", 1, Normal),
        0x0A => op("stloc.0", 1, Normal),
        0x0B => op("stloc.1", 1, Normal),
        0x0C => op("stloc.2", 1, Normal),
        0x0D => op("stloc.3", 1, Normal),
        0x0E => op("ldarg.s", 2, Normal),
        0x0F => op("ldarga.s", 2, Normal),
        0x10 => op("starg.s", 2, Normal),
        0x11 => op("ldloc.s", 2, Normal),
        0x12 => op("ldloca.s", 2, Normal),
        0x13 => op("stloc.s", 2, Normal),
        0x14 => op("ldnull", 1, Normal),
        0x15 => op("ldc.i4.m1", 1, Normal),
        0x16 => op("ldc.i4.0", 1, Normal),
        0x17 => op("ldc.i4.1", 1, Normal),
        0x18 => op("ldc.i4.2", 1, Normal),
        0x19 => op("ldc.i4.3", 1, Normal),
        0x1A => op("ldc.i4.4", 1, Normal),
        0x1B => op("ldc.i4.5", 1, Normal),
        0x1C => op("ldc.i4.6", 1, Normal),
        0x1D => op("ldc.i4.7", 1, Normal),
        0x1E => op("ldc.i4.8", 1, Normal),
        0x1F => op("ldc.i4.s", 2, Normal),
        0x20 => op("ldc.i4", 5, Normal),
        0x21 => op("ldc.i8", 9, Normal),
        0x22 => op("ldc.r4", 5, Normal),
        0x23 => op("ldc.r8", 9, Normal),
        0x25 => op("dup", 1, Normal),
        0x26 => op("pop", 1, Normal),
        0x27 => op("jmp", 5, Jump),
        0x28 => op("call", 5, Call),
        0x29 => op("calli", 5, Call),
        0x2A => op("ret", 1, Ret),
        0x2B => op("br.s", 2, Jump),
        0x2C => op("brfalse.s", 2, CondJump),
        0x2D => op("brtrue.s", 2, CondJump),
        0x2E => op("beq.s", 2, CondJump),
        0x2F => op("bge.s", 2, CondJump),
        0x30 => op("bgt.s", 2, CondJump),
        0x31 => op("ble.s", 2, CondJump),
        0x32 => op("blt.s", 2, CondJump),
        0x33 => op("bne.un.s", 2, CondJump),
        0x34 => op("bge.un.s", 2, CondJump),
        0x35 => op("bgt.un.s", 2, CondJump),
        0x36 => op("ble.un.s", 2, CondJump),
        0x37 => op("blt.un.s", 2, CondJump),
        0x38 => op("br", 5, Jump),
        0x39 => op("brfalse", 5, CondJump),
        0x3A => op("brtrue", 5, CondJump),
        0x3B => op("beq", 5, CondJump),
        0x3C => op("bge", 5, CondJump),
        0x3D => op("bgt", 5, CondJump),
        0x3E => op("ble", 5, CondJump),
        0x3F => op("blt", 5, CondJump),
        0x40 => op("bne.un", 5, CondJump),
        0x41 => op("bge.un", 5, CondJump),
        0x42 => op("bgt.un", 5, CondJump),
        0x43 => op("ble.un", 5, CondJump),
        0x44 => op("blt.un", 5, CondJump),
        0x45 => return None, // switch
        0x46 => op("ldind.i1", 1, Normal),
        0x47 => op("ldind.u1", 1, Normal),
        0x48 => op("ldind.i2", 1, Normal),
        0x49 => op("ldind.u2", 1, Normal),
        0x4A => op("ldind.i4", 1, Normal),
        0x4B => op("ldind.u4", 1, Normal),
        0x4C => op("ldind.i8", 1, Normal),
        0x4D => op("ldind.i", 1, Normal),
        0x4E => op("ldind.r4", 1, Normal),
        0x4F => op("ldind.r8", 1, Normal),
        0x50 => op("ldind.ref", 1, Normal),
        0x51 => op("stind.ref", 1, Normal),
        0x52 => op("stind.i1", 1, Normal),
        0x53 => op("stind.i2", 1, Normal),
        0x54 => op("stind.i4", 1, Normal),
        0x55 => op("stind.i8", 1, Normal),
        0x56 => op("stind.r4", 1, Normal),
        0x57 => op("stind.r8", 1, Normal),
        0x58 => op("add", 1, Normal),
        0x59 => op("sub", 1, Normal),
        0x5A => op("mul", 1, Normal),
        0x5B => op("div", 1, Normal),
        0x5C => op("div.un", 1, Normal),
        0x5D => op("rem", 1, Normal),
        0x5E => op("rem.un", 1, Normal),
        0x5F => op("and", 1, Normal),
        0x60 => op("or", 1, Normal),
        0x61 => op("xor", 1, Normal),
        0x62 => op("shl", 1, Normal),
        0x63 => op("shr", 1, Normal),
        0x64 => op("shr.un", 1, Normal),
        0x65 => op("neg", 1, Normal),
        0x66 => op("not", 1, Normal),
        0x67 => op("conv.i1", 1, Normal),
        0x68 => op("conv.i2", 1, Normal),
        0x69 => op("conv.i4", 1, Normal),
        0x6A => op("conv.i8", 1, Normal),
        0x6B => op("conv.r4", 1, Normal),
        0x6C => op("conv.r8", 1, Normal),
        0x6D => op("conv.u4", 1, Normal),
        0x6E => op("conv.u8", 1, Normal),
        0x6F => op("callvirt", 5, Call),
        0x70 => op("cpobj", 5, Normal),
        0x71 => op("ldobj", 5, Normal),
        0x72 => op("ldstr", 5, Normal),
        0x73 => op("newobj", 5, Call),
        0x74 => op("castclass", 5, Normal),
        0x75 => op("isinst", 5, Normal),
        0x76 => op("conv.r.un", 1, Normal),
        0x79 => op("unbox", 5, Normal),
        0x7A => op("throw", 1, Ret),
        0x7B => op("ldfld", 5, Normal),
        0x7C => op("ldflda", 5, Normal),
        0x7D => op("stfld", 5, Normal),
        0x7E => op("ldsfld", 5, Normal),
        0x7F => op("ldsflda", 5, Normal),
        0x80 => op("stsfld", 5, Normal),
        0x81 => op("stobj", 5, Normal),
        0x82 => op("conv.ovf.i1.un", 1, Normal),
        0x83 => op("conv.ovf.i2.un", 1, Normal),
        0x84 => op("conv.ovf.i4.un", 1, Normal),
        0x85 => op("conv.ovf.i8.un", 1, Normal),
        0x86 => op("conv.ovf.u1.un", 1, Normal),
        0x87 => op("conv.ovf.u2.un", 1, Normal),
        0x88 => op("conv.ovf.u4.un", 1, Normal),
        0x89 => op("conv.ovf.u8.un", 1, Normal),
        0x8A => op("conv.ovf.i.un", 1, Normal),
        0x8B => op("conv.ovf.u.un", 1, Normal),
        0x8C => op("box", 5, Normal),
        0x8D => op("newarr", 5, Normal),
        0x8E => op("ldlen", 1, Normal),
        0x8F => op("ldelema", 5, Normal),
        0x90 => op("ldelem.i1", 1, Normal),
        0x91 => op("ldelem.u1", 1, Normal),
        0x92 => op("ldelem.i2", 1, Normal),
        0x93 => op("ldelem.u2", 1, Normal),
        0x94 => op("ldelem.i4", 1, Normal),
        0x95 => op("ldelem.u4", 1, Normal),
        0x96 => op("ldelem.i8", 1, Normal),
        0x97 => op("ldelem.i", 1, Normal),
        0x98 => op("ldelem.r4", 1, Normal),
        0x99 => op("ldelem.r8", 1, Normal),
        0x9A => op("ldelem.ref", 1, Normal),
        0x9B => op("stelem.i", 1, Normal),
        0x9C => op("stelem.i1", 1, Normal),
        0x9D => op("stelem.i2", 1, Normal),
        0x9E => op("stelem.i4", 1, Normal),
        0x9F => op("stelem.i8", 1, Normal),
        0xA0 => op("stelem.r4", 1, Normal),
        0xA1 => op("stelem.r8", 1, Normal),
        0xA2 => op("stelem.ref", 1, Normal),
        0xA3 => op("ldelem", 5, Normal),
        0xA4 => op("stelem", 5, Normal),
        0xA5 => op("unbox.any", 5, Normal),
        0xB3 => op("conv.ovf.i1", 1, Normal),
        0xB4 => op("conv.ovf.u1", 1, Normal),
        0xB5 => op("conv.ovf.i2", 1, Normal),
        0xB6 => op("conv.ovf.u2", 1, Normal),
        0xB7 => op("conv.ovf.i4", 1, Normal),
        0xB8 => op("conv.ovf.u4", 1, Normal),
        0xB9 => op("conv.ovf.i8", 1, Normal),
        0xBA => op("conv.ovf.u8", 1, Normal),
        0xC2 => op("refanyval", 5, Normal),
        0xC3 => op("ckfinite", 1, Normal),
        0xC6 => op("mkrefany", 5, Normal),
        0xD0 => op("ldtoken", 5, Normal),
        0xD1 => op("conv.u2", 1, Normal),
        0xD2 => op("conv.u1", 1, Normal),
        0xD3 => op("conv.i", 1, Normal),
        0xD4 => op("conv.ovf.i", 1, Normal),
        0xD5 => op("conv.ovf.u", 1, Normal),
        0xD6 => op("add.ovf", 1, Normal),
        0xD7 => op("add.ovf.un", 1, Normal),
        0xD8 => op("mul.ovf", 1, Normal),
        0xD9 => op("mul.ovf.un", 1, Normal),
        0xDA => op("sub.ovf", 1, Normal),
        0xDB => op("sub.ovf.un", 1, Normal),
        0xDC => op("endfinally", 1, Ret),
        0xDD => op("leave", 5, Jump),
        0xDE => op("leave.s", 2, Jump),
        0xDF => op("stind.i", 1, Normal),
        0xE0 => op("conv.u", 1, Normal),
        _ => return None,
    })
}

fn simple_fe(op2: u8) -> Option<Op> {
    use InstrKind::*;
    Some(match op2 {
        0x00 => op("arglist", 2, Normal),
        0x01 => op("ceq", 2, Normal),
        0x02 => op("cgt", 2, Normal),
        0x03 => op("cgt.un", 2, Normal),
        0x04 => op("clt", 2, Normal),
        0x05 => op("clt.un", 2, Normal),
        0x06 => op("ldftn", 6, Normal),
        0x07 => op("ldvirtftn", 6, Normal),
        0x09 => op("ldarg", 4, Normal),
        0x0A => op("ldarga", 4, Normal),
        0x0B => op("starg", 4, Normal),
        0x0C => op("ldloc", 4, Normal),
        0x0D => op("ldloca", 4, Normal),
        0x0E => op("stloc", 4, Normal),
        0x0F => op("localloc", 2, Normal),
        0x11 => op("endfilter", 2, Ret),
        0x12 => op("unaligned.", 3, Normal), // prefix
        0x13 => op("volatile.", 2, Normal),  // prefix
        0x14 => op("tail.", 2, Normal),      // prefix
        0x15 => op("initobj", 6, Normal),
        0x16 => op("constrained.", 6, Normal), // prefix
        0x17 => op("cpblk", 2, Normal),
        0x18 => op("initblk", 2, Normal),
        0x19 => op("no.", 3, Normal), // prefix
        0x1A => op("rethrow", 2, Ret),
        0x1C => op("sizeof", 6, Normal),
        0x1D => op("refanytype", 2, Normal),
        0x1E => op("readonly.", 2, Normal), // prefix
        _ => return None,
    })
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut pc: usize = 0;
    while pc < bytes.len() {
        let opcode = bytes[pc];
        let addr = base + pc as u64;

        if opcode == 0xFE {
            let Some(op2) = u1(bytes, pc + 1) else {
                break;
            };
            let Some(def) = simple_fe(op2) else {
                // unknown prefixed opcode, consume 2 bytes
                let raw = bytes[pc..pc + 2].to_vec();
                out.push(Instruction::new(
                    addr,
                    raw,
                    ".db",
                    &format!("0xFE 0x{op2:02X}"),
                ));
                pc += 2;
                continue;
            };
            let len = def.len;
            if pc + len > bytes.len() {
                break;
            }
            let raw = bytes[pc..pc + len].to_vec();
            let mut ins = Instruction::new(addr, raw, def.mnemonic, "");
            ins.kind = def.kind;
            // operands
            match op2 {
                0x06 | 0x07 | 0x15 | 0x16 | 0x1C => {
                    // token (4 bytes) after 2-byte opcode
                    if let Some(t) = tok(bytes, pc + 2) {
                        ins.operands = format!("0x{t:08X}");
                    }
                }
                0x09 | 0x0A | 0x0B => {
                    // ldarg/ldarga/starg u16
                    if let Some(v) = u2(bytes, pc + 2) {
                        ins.operands = v.to_string();
                    }
                }
                0x0C | 0x0D | 0x0E => {
                    // ldloc/ldloca/stloc u16
                    if let Some(v) = u2(bytes, pc + 2) {
                        ins.operands = v.to_string();
                    }
                }
                0x12 | 0x19 => {
                    // unaligned. / no. u8
                    if let Some(v) = u1(bytes, pc + 2) {
                        ins.operands = v.to_string();
                    }
                }
                _ => {}
            }
            out.push(ins);
            pc += len;
            continue;
        }

        if opcode == 0x45 {
            // switch: opcode + u32 count + count*i32 targets
            let Some(count) = u4(bytes, pc + 1) else {
                break;
            };
            let count_usize = count as usize;
            // bound to avoid insane allocations
            if count_usize > 4096 {
                break;
            }
            let len = 1 + 4 + count_usize * 4;
            if pc + len > bytes.len() {
                break;
            }
            let raw = bytes[pc..pc + len].to_vec();
            let mut ins = Instruction::new(addr, raw, "switch", &format!("({count} targets)"));
            ins.kind = InstrKind::CondJump;
            // store no single target; decompiler can see it's a switch
            out.push(ins);
            pc += len;
            continue;
        }

        let Some(def) = simple(opcode) else {
            let raw = vec![opcode];
            out.push(Instruction::new(
                addr,
                raw,
                ".db",
                &format!("0x{opcode:02X}"),
            ));
            pc += 1;
            continue;
        };
        let len = def.len;
        if pc + len > bytes.len() {
            break;
        }
        let raw = bytes[pc..pc + len].to_vec();
        let mut ins = Instruction::new(addr, raw, def.mnemonic, "");
        ins.kind = def.kind;

        match opcode {
            0x0E | 0x0F | 0x10 | 0x11 | 0x12 | 0x13 => {
                // short arg/local forms
                if let Some(v) = u1(bytes, pc + 1) {
                    ins.operands = v.to_string();
                }
            }
            0x1F => {
                if let Some(v) = i1(bytes, pc + 1) {
                    ins.operands = v.to_string();
                }
            }
            0x20 => {
                if let Some(v) = i4(bytes, pc + 1) {
                    ins.operands = v.to_string();
                }
            }
            0x21 => {
                if let Some(v) = i8(bytes, pc + 1) {
                    ins.operands = v.to_string();
                }
            }
            0x22 => {
                if let Some(v) = f32v(bytes, pc + 1) {
                    ins.operands = format!("{v}");
                }
            }
            0x23 => {
                if let Some(v) = f64v(bytes, pc + 1) {
                    ins.operands = format!("{v}");
                }
            }
            0x2B | 0x2C | 0x2D | 0x2E | 0x2F | 0x30 | 0x31 | 0x32 | 0x33 | 0x34 | 0x35 | 0x36
            | 0x37 | 0xDE => {
                if let Some(d) = i1(bytes, pc + 1) {
                    let target = branch_target(base, pc, len, d as i64);
                    ins.operands = format!("0x{target:08X}");
                    ins.target = Some(target);
                }
            }
            0x38 | 0x39 | 0x3A | 0x3B | 0x3C | 0x3D | 0x3E | 0x3F | 0x40 | 0x41 | 0x42 | 0x43
            | 0x44 | 0xDD => {
                if let Some(d) = i4(bytes, pc + 1) {
                    let target = branch_target(base, pc, len, d as i64);
                    ins.operands = format!("0x{target:08X}");
                    ins.target = Some(target);
                }
            }
            0x27 | 0x28 | 0x29 | 0x6F | 0x70 | 0x71 | 0x72 | 0x73 | 0x74 | 0x75 | 0x79 | 0x7B
            | 0x7C | 0x7D | 0x7E | 0x7F | 0x80 | 0x81 | 0x8C | 0x8D | 0x8F | 0xA3 | 0xA4 | 0xA5
            | 0xC2 | 0xC6 | 0xD0 => {
                if let Some(t) = tok(bytes, pc + 1) {
                    ins.operands = format!("0x{t:08X}");
                }
            }
            _ => {}
        }

        out.push(ins);
        pc += len;
    }
    out
}
