//! VB5/VB6 P-Code subset disassembler.
//!
//! Produces a linear, hexdump-like instruction stream with mnemonic names
//! for common opcodes. The encoding is little-endian. This is a
//! best-effort subset so unknown opcodes decode as `Pb_XX` with no
//! operands. Lead bytes: FB/FC/FD/FE/FF select the prefixed tables
//! (sandsprite tables 1-5; the pre-existing `lead1`..`lead4` functions
//! below are named by lead byte FE..FB, and the FF table is `lead0_ext`).
//!
//! The expanded table-0 and prefixed entries were added only where
//! three public sources agree on mnemonic and operand-byte count:
//! the sandsprite VB6 P-Code Reference
//! (https://sandsprite.com/vbdec/vbpcode_reference.html, encoding and
//! total instruction length per card, MSVBVM60 6.00.8268), the
//! ATRAPSLLC/visualbasic-rs `data/opcodes.csv`
//! (https://github.com/ATRAPSLLC/visualbasic-rs, size = bytes after the
//! lead byte, handlers in MSVBVM60 6.00.8176/9848), and the DotFix
//! VB5/6 public opcode table
//! (https://www.dotfixsoft.com/vb_pcode_table.htm, size including the
//! opcode byte but not the lead byte). Operand bytes here are
//! total-1 in every case. Slots where the sources disagree on the
//! name (the R4/R8 suffixes) are left unchanged, as are variable-length
//! named-call forms whose length is not fixed. The pre-existing entries
//! were audited against the same three sources: where all three agree
//! on (mnemonic, total length) and contradict the old entry, the entry
//! was corrected to the agreed mnemonic and operand-byte count (the
//! instruction kind is unchanged).
//!
//! Status: RESEARCH (best-effort, see docs/ARCHITECTURE.md)

use crate::model::{InstrKind, Instruction};

fn rd_u8(bytes: &[u8], off: usize) -> Option<u8> {
    bytes.get(off).copied()
}

fn rd_u16(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}

fn rd_i16(bytes: &[u8], off: usize) -> Option<i16> {
    Some(i16::from_le_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}

fn rd_u32(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

struct OpInfo {
    mnemonic: &'static str,
    /// Number of operand bytes following the opcode byte(s).
    size: u8,
    kind: InstrKind,
}

pub const fn op(mnemonic: &'static str, size: u8, kind: InstrKind) -> OpInfo {
    OpInfo {
        mnemonic,
        size,
        kind,
    }
}

fn lead0(opcode: u8) -> OpInfo {
    match opcode {
        0x00 => op("LargeBos", 2, InstrKind::Normal),
        0x01 => op("InvalidExcode", 0, InstrKind::Normal),
        0x02 => op("SelectCaseByte", 0, InstrKind::Normal),
        0x03 => op("SelectCaseWord", 0, InstrKind::Normal),
        0x04 => op("FLdRfVar", 2, InstrKind::Normal),
        0x05 => op("ImpAdLdRf", 2, InstrKind::Normal),
        0x06 => op("MemLdRfVar", 2, InstrKind::Normal),
        0x07 => op("FMemLdRf", 4, InstrKind::Normal),
        0x08 => op("ImpAdLdPr", 2, InstrKind::Normal),
        0x09 => op("ImpAdCallHresult", 4, InstrKind::Normal),
        0x0A => op("ImpAdCallFPR4", 4, InstrKind::Call),
        0x0B => op("ImpAdCallI2", 4, InstrKind::Call),
        0x0C => op("ImpAdCallCy", 4, InstrKind::Call),
        0x0D => op("VCallHresult", 4, InstrKind::Call),
        0x0E => op("VCallFPR8", 2, InstrKind::Call),
        0x0F => op("VCallAd", 2, InstrKind::Call),
        0x10 => op("ThisVCallHresult", 4, InstrKind::Call),
        0x11 => op("ExitProcHresult", 0, InstrKind::Ret),
        0x12 => op("ThisVCallAd", 2, InstrKind::Ret),
        0x13 => op("ExitProcHresult", 0, InstrKind::Ret),
        0x14 => op("ExitProcR4", 0, InstrKind::Ret),
        0x15 => op("ExitProcI2", 0, InstrKind::Ret),
        0x16 => op("ExitProcR4", 0, InstrKind::Ret),
        0x18 => op("ExitProcCy", 0, InstrKind::Ret),
        0x1A => op("FFree1Ad", 2, InstrKind::Normal),
        0x1B => op("LitStr", 2, InstrKind::Normal),
        0x1C => op("BranchF", 2, InstrKind::CondJump),
        0x1D => op("BranchT", 2, InstrKind::CondJump),
        0x1E => op("Branch", 2, InstrKind::Jump),
        0x1F => op("CRec2Ansi", 2, InstrKind::Normal),
        0x20 => op("CRec2Uni", 2, InstrKind::Normal),
        0x21 => op("FLdPrThis", 0, InstrKind::Normal),
        0x22 => op("ImpAdLdPr", 2, InstrKind::Normal),
        0x23 => op("FStStrNoPop", 2, InstrKind::Normal),
        0x24 => op("NewIfNullPr", 2, InstrKind::Normal),
        0x25 => op("PopAdLdVar", 0, InstrKind::Normal),
        0x26 => op("AryDescTemp", 2, InstrKind::Normal),
        0x27 => op("LitVar_Missing", 2, InstrKind::Normal),
        0x28 => op("LitVarI2", 4, InstrKind::Normal),
        0x2A => op("ConcatStr", 0, InstrKind::Normal),
        0x2B => op("PopTmpLdAd2", 2, InstrKind::Normal),
        0x2C => op("LateIdSt", 4, InstrKind::Normal),
        0x2D => op("AryUnlock", 2, InstrKind::Normal),
        0x2E => op("AryLock", 2, InstrKind::Normal),
        0x2F => op("FFree1Str", 2, InstrKind::Normal),
        0x30 => op("PopTmpLdAd8", 2, InstrKind::Normal),
        0x32 => op("FStStrCopy", 0, InstrKind::Normal),
        0x33 => op("LdFixedStr", 2, InstrKind::Normal),
        0x3A => op("LitVarStr", 4, InstrKind::Normal),
        0x3B => op("Ary1StStrCopy", 0, InstrKind::Normal),
        0x3D => op("CastAd", 2, InstrKind::Normal),
        0x40 => op("Ary1LdRf", 0, InstrKind::Normal),
        0x41 => op("Ary1LdPr", 0, InstrKind::Call),
        0x43 => op("FStStrCopy", 2, InstrKind::Normal),
        0x44 => op("CVarI2", 2, InstrKind::Normal),
        0x45 => op("Error", 0, InstrKind::Normal),
        0x46 => op("CVarStr", 2, InstrKind::Call),
        0x47 => op("StFixedStr", 2, InstrKind::Call),
        0x4A => op("FnLenStr", 0, InstrKind::Normal),
        0x4D => op("CVarRef", 4, InstrKind::Normal),
        0x4E => op("FStVarCopyObj", 2, InstrKind::Normal),
        0x4F => op("MidStr", 2, InstrKind::Normal),
        0x50 => op("CI4Str", 0, InstrKind::Normal),
        0x51 => op("GtStr", 0, InstrKind::Normal),
        0x52 => op("Ary1StVar", 0, InstrKind::Normal),
        0x53 => op("CBoolCy", 0, InstrKind::Call),
        0x5C => op("BranchFVar", 2, InstrKind::Ret),
        0x5D => op("HardType", 0, InstrKind::Ret),
        0x64 => op("NextI2", 4, InstrKind::CondJump),
        0x65 => op("NextStepI2", 4, InstrKind::CondJump),
        0x6B => op("FLdI2", 2, InstrKind::CondJump),
        0x6C => op("ILdRf", 2, InstrKind::CondJump),
        0x7A => op("ImpAdStI2", 2, InstrKind::Normal),
        0x7B => op("ImpAdStR4", 2, InstrKind::Normal),
        0x7C => op("ImpAdStCy", 2, InstrKind::Normal),
        0x7D => op("ImpAdStFPR4", 2, InstrKind::Normal),
        0x7E => op("ImpAdStFPR8", 2, InstrKind::Normal),
        0x7F => op("ILdI2", 2, InstrKind::Normal),
        // String, errors, late-bound loads, constants (table 0).
        0x34 => op("CStr2Ansi", 0, InstrKind::Normal),
        0x38 => op("CopyBytes", 2, InstrKind::Normal),
        0x3E => op("FLdZeroAd", 2, InstrKind::Normal),
        0x3F => op("CVarCy", 2, InstrKind::Normal),
        0x48 => op("ILdPr", 2, InstrKind::Normal),
        0x49 => op("PopAdLd4", 0, InstrKind::Normal),
        0x4B => op("OnErrorGoto", 2, InstrKind::Normal),
        0x4C => op("FnLBound", 0, InstrKind::Normal),
        0x56 => op("NewIfNullAd", 2, InstrKind::Normal),
        0x57 => op("LateMemLdVar", 4, InstrKind::Normal),
        0x58 => op("MemLdPr", 2, InstrKind::Normal),
        0x61 => op("LateIdLdVar", 6, InstrKind::Normal),
        0x62 => op("IStDarg", 2, InstrKind::Normal),
        0x63 => op("LitVar_TRUE", 2, InstrKind::Normal),
        // Frame/indirect/member loads and stores (table 0).
        0x6D => op("FLdR8", 2, InstrKind::Normal),
        0x6E => op("FLdFPR4", 2, InstrKind::Normal),
        0x6F => op("FLdFPR8", 2, InstrKind::Normal),
        0x70 => op("FStI2", 2, InstrKind::Normal),
        0x71 => op("FStR4", 2, InstrKind::Normal),
        0x72 => op("FStR8", 2, InstrKind::Normal),
        0x73 => op("FStFPR4", 2, InstrKind::Normal),
        0x74 => op("FStFPR8", 2, InstrKind::Normal),
        0x75 => op("ImpAdLdI2", 2, InstrKind::Normal),
        0x76 => op("ImpAdLdI4", 2, InstrKind::Normal),
        0x77 => op("ImpAdLdCy", 2, InstrKind::Normal),
        0x78 => op("ImpAdLdFPR4", 2, InstrKind::Normal),
        0x79 => op("ImpAdLdFPR8", 2, InstrKind::Normal),
        0x80 => op("ILdI4", 2, InstrKind::Normal),
        0x81 => op("ILdR8", 2, InstrKind::Normal),
        0x82 => op("ILdFPR4", 2, InstrKind::Normal),
        0x83 => op("ILdFPR8", 2, InstrKind::Normal),
        0x84 => op("IStI2", 2, InstrKind::Normal),
        0x85 => op("IStI4", 2, InstrKind::Normal),
        0x86 => op("IStR8", 2, InstrKind::Normal),
        0x87 => op("IStFPR4", 2, InstrKind::Normal),
        0x88 => op("IStFPR8", 2, InstrKind::Normal),
        0x89 => op("MemLdI2", 2, InstrKind::Normal),
        0x8A => op("MemLdStr", 2, InstrKind::Normal),
        0x8B => op("MemLdR8", 2, InstrKind::Normal),
        0x8C => op("MemLdFPR4", 2, InstrKind::Normal),
        0x8D => op("MemLdFPR8", 2, InstrKind::Normal),
        0x8E => op("MemStI2", 2, InstrKind::Normal),
        0x8F => op("MemStI4", 2, InstrKind::Normal),
        0x90 => op("MemStR8", 2, InstrKind::Normal),
        0x91 => op("MemStFPR4", 2, InstrKind::Normal),
        0x92 => op("MemStFPR8", 2, InstrKind::Normal),
        0x93 => op("FMemLdI2", 4, InstrKind::Normal),
        0x94 => op("FMemLdR4", 4, InstrKind::Normal),
        0x95 => op("FMemLdCy", 4, InstrKind::Normal),
        0x96 => op("FMemLdFPR4", 4, InstrKind::Normal),
        0x97 => op("FMemLdFPR8", 4, InstrKind::Normal),
        0x98 => op("FMemStI2", 4, InstrKind::Normal),
        0x99 => op("FMemStI4", 4, InstrKind::Normal),
        0x9A => op("FMemStR8", 4, InstrKind::Normal),
        0x9B => op("FMemStFPR4", 4, InstrKind::Normal),
        0x9C => op("FMemStFPR8", 4, InstrKind::Normal),
        // 1-D SafeArray element loads/stores (table 0).
        0x9D => op("Ary1LdI2", 0, InstrKind::Normal),
        0x9E => op("Ary1LdI4", 0, InstrKind::Normal),
        0x9F => op("Ary1LdCy", 0, InstrKind::Normal),
        0xA0 => op("Ary1LdFPR4", 0, InstrKind::Normal),
        0xA1 => op("Ary1LdFPR8", 0, InstrKind::Normal),
        0xA2 => op("Ary1StI2", 0, InstrKind::Normal),
        0xA3 => op("Ary1StI4", 0, InstrKind::Normal),
        0xA4 => op("Ary1StCy", 0, InstrKind::Normal),
        0xA5 => op("Ary1StFPR4", 0, InstrKind::Normal),
        0xA6 => op("Ary1StFPR8", 0, InstrKind::Normal),
        0xA7 => op("AryLdPr", 2, InstrKind::Normal),
        0xA8 => op("AryLdRf", 2, InstrKind::Normal),
        // Arithmetic (table 0; 0xAF skipped: SubR4/SubR8 name disagreement).
        0xA9 => op("AddI2", 0, InstrKind::Normal),
        0xAA => op("AddI4", 0, InstrKind::Normal),
        0xAB => op("AddR8", 0, InstrKind::Normal),
        0xAC => op("AddCy", 0, InstrKind::Normal),
        0xAD => op("SubI2", 0, InstrKind::Normal),
        0xAE => op("SubI4", 0, InstrKind::Normal),
        0xB0 => op("SubCy", 0, InstrKind::Normal),
        0xB1 => op("MulI2", 0, InstrKind::Normal),
        0xB2 => op("MulI4", 0, InstrKind::Normal),
        0xB3 => op("MulR8", 0, InstrKind::Normal),
        0xB4 => op("MulCy", 0, InstrKind::Normal),
        0xB5 => op("MulCyI2", 0, InstrKind::Normal),
        0xB6 => op("DivR8", 0, InstrKind::Normal),
        0xB7 => op("UMiI2", 0, InstrKind::Normal),
        0xB8 => op("UMiI4", 0, InstrKind::Normal),
        0xB9 => op("UMiR8", 0, InstrKind::Normal),
        0xBA => op("UMiCy", 0, InstrKind::Normal),
        0xBB => op("FnAbsI2", 0, InstrKind::Normal),
        0xBC => op("FnAbsI4", 0, InstrKind::Normal),
        0xBD => op("FnAbsR4", 0, InstrKind::Normal),
        0xBE => op("FnAbsCy", 0, InstrKind::Normal),
        0xBF => op("IDvI2", 0, InstrKind::Normal),
        0xC0 => op("IDvI4", 0, InstrKind::Normal),
        0xC1 => op("ModI2", 0, InstrKind::Normal),
        0xC2 => op("ModI4", 0, InstrKind::Normal),
        0xC3 => op("NotI4", 0, InstrKind::Normal),
        0xC4 => op("AndI4", 0, InstrKind::Normal),
        0xC5 => op("OrI4", 0, InstrKind::Normal),
        // Comparison (table 0; 0xC8/0xDC skipped: EqR4/EqR8, GtR4/GtR8 disagreement).
        0xC6 => op("EqI2", 0, InstrKind::Normal),
        0xC7 => op("EqI4", 0, InstrKind::Normal),
        0xC9 => op("EqCy", 0, InstrKind::Normal),
        0xCA => op("EqCyR8", 0, InstrKind::Normal),
        0xCB => op("NeI2", 0, InstrKind::Normal),
        0xCC => op("NeI4", 0, InstrKind::Normal),
        0xCD => op("NeR8", 0, InstrKind::Normal),
        0xCE => op("NeCy", 0, InstrKind::Normal),
        0xCF => op("NeCyR8", 0, InstrKind::Normal),
        0xD0 => op("LtI2", 0, InstrKind::Normal),
        0xD1 => op("LtI4", 0, InstrKind::Normal),
        0xD2 => op("LtR8", 0, InstrKind::Normal),
        0xD3 => op("LtCy", 0, InstrKind::Normal),
        0xD4 => op("LtCyR8", 0, InstrKind::Normal),
        0xD5 => op("LeI2", 0, InstrKind::Normal),
        0xD6 => op("LeI4", 0, InstrKind::Normal),
        0xD7 => op("LeR8", 0, InstrKind::Normal),
        0xD8 => op("LeCy", 0, InstrKind::Normal),
        0xD9 => op("LeCyR8", 0, InstrKind::Normal),
        0xDA => op("GtI2", 0, InstrKind::Normal),
        0xDB => op("GtI4", 0, InstrKind::Normal),
        0xDD => op("GtCy", 0, InstrKind::Normal),
        0xDE => op("GtCyR8", 0, InstrKind::Normal),
        0xDF => op("GeI2", 0, InstrKind::Normal),
        0xE0 => op("GeI4", 0, InstrKind::Normal),
        0xE1 => op("GeR8", 0, InstrKind::Normal),
        0xE2 => op("GeCy", 0, InstrKind::Normal),
        0xE3 => op("GeCyR8", 0, InstrKind::Normal),
        // Numeric conversions (table 0).
        0xE4 => op("CI2I4", 0, InstrKind::Normal),
        0xE5 => op("CI2R8", 0, InstrKind::Normal),
        0xE6 => op("CI2Cy", 0, InstrKind::Normal),
        0xE7 => op("CI4UI1", 0, InstrKind::Normal),
        0xE8 => op("CI4R8", 0, InstrKind::Normal),
        0xE9 => op("CI4Cy", 0, InstrKind::Normal),
        0xEA => op("CR4R4", 0, InstrKind::Normal),
        0xEB => op("CR8I2", 0, InstrKind::Normal),
        0xEC => op("CR8I4", 0, InstrKind::Normal),
        0xED => op("CR8R8", 0, InstrKind::Normal),
        0xEE => op("CR8Cy", 0, InstrKind::Normal),
        0xEF => op("CCyI2", 0, InstrKind::Normal),
        0xF0 => op("CCyI4", 0, InstrKind::Normal),
        0xF1 => op("CCyR4", 0, InstrKind::Normal),
        0xF2 => op("CDateR8", 0, InstrKind::Normal),
        // Literal constants (table 0).
        0xF3 => op("LitI2", 2, InstrKind::Normal),
        0xF4 => op("LitI2_Byte", 1, InstrKind::Normal),
        0xF5 => op("LitI4", 4, InstrKind::Normal),
        0xF6 => op("LitCy", 8, InstrKind::Normal),
        0xF7 => op("LitCy4", 4, InstrKind::Normal),
        0xF8 => op("LitI2FP", 2, InstrKind::Normal),
        0xF9 => op("LitR4FP", 4, InstrKind::Normal),
        0xFA => op("LitDate", 8, InstrKind::Normal),
        0xFB => op("Lead4", 0, InstrKind::Normal), // handled as prefix
        0xFC => op("Lead3", 0, InstrKind::Normal),
        0xFD => op("Lead2", 0, InstrKind::Normal),
        0xFE => op("Lead1", 0, InstrKind::Normal),
        0xFF => op("Lead0", 0, InstrKind::Normal),
        _ => op("Pb", 0, InstrKind::Normal),
    }
}

fn lead1(opcode: u8) -> OpInfo {
    match opcode {
        0x00 => op("ThisVCallUI1", 2, InstrKind::Normal),
        0x01 => op("ThisVCallI2", 2, InstrKind::Normal),
        0x02 => op("ThisVCallI2", 2, InstrKind::Normal),
        0x0D => op("ThisVCallCbFrame", 4, InstrKind::Normal),
        0x0E => op("StLsetFixStr", 2, InstrKind::Normal),
        0x13 => op("VCallR4", 2, InstrKind::Call),
        0x14 => op("VCallR8", 2, InstrKind::Normal),
        0x16 => op("FLdPrVar", 2, InstrKind::Normal),
        0x17 => op("VCallStr", 2, InstrKind::Call),
        0x19 => op("VCallFPR8", 2, InstrKind::Call),
        0x1A => op("VCallFPR8", 2, InstrKind::Call),
        0x1C => op("VCallFPR8", 2, InstrKind::Normal),
        0x1D => op("VCallCbFrame", 4, InstrKind::Normal),
        0x1E => op("StFixedStrR", 2, InstrKind::Normal),
        0x1F => op("StFixedStrRFree", 2, InstrKind::Normal),
        0x22 => op("BranchFVar", 2, InstrKind::CondJump),
        0x23 => op("ImpAdCallR4", 4, InstrKind::CondJump),
        0x24 => op("ImpAdCallR8", 4, InstrKind::CondJump),
        0x25 => op("ImpAdCallCy", 4, InstrKind::CondJump),
        0x28 => op("CStrVarVal", 2, InstrKind::Normal),
        0x2A => op("CI2Var", 0, InstrKind::Normal),
        0x2B => op("CI4Var", 0, InstrKind::Normal),
        0x2C => op("CR4Var", 0, InstrKind::Normal),
        0x2D => op("ImpAdCallCbFrame", 8, InstrKind::Normal),
        0x3A => op("LitVarI2", 4, InstrKind::Normal),
        0x3B => op("LitVarI4", 6, InstrKind::Normal),
        0x3E => op("LitI2", 2, InstrKind::Normal),
        0x3F => op("LitI4", 4, InstrKind::Normal),
        0x5E => op("LockFile", 2, InstrKind::Call),
        0x5F => op("ImpAdCallFPR8", 4, InstrKind::Call),
        0x60 => op("EraseDestruct", 2, InstrKind::Call),
        0x64 => op("ForI4", 4, InstrKind::Call),
        // Late-bound calls/loads/stores (FE prefix, table 4).
        0x98 => op("LateMemCall", 4, InstrKind::Call),
        0x99 => op("LateMemLdVar", 4, InstrKind::Normal),
        0x9A => op("LateMemCallLdVar", 6, InstrKind::Call),
        0x9B => op("LateMemSt", 2, InstrKind::Normal),
        0x9C => op("LateMemCallSt", 4, InstrKind::Call),
        0x9D => op("LateMemStAd", 4, InstrKind::Normal),
        0xA0 => op("LateIdCall", 6, InstrKind::Call),
        0xA1 => op("LateIdLdVar", 6, InstrKind::Normal),
        0xA2 => op("LateIdCallLdVar", 8, InstrKind::Call),
        0xA3 => op("LateIdSt", 4, InstrKind::Normal),
        0xA4 => op("LateIdCallSt", 6, InstrKind::Call),
        0xA5 => op("LateIdStAd", 6, InstrKind::Normal),
        // For/For-step loop entry (FE prefix, table 4; 0x64 ForI4 slot pre-existing).
        0x62 => op("ForUI1", 4, InstrKind::Normal),
        0x63 => op("ForI2", 4, InstrKind::Normal),
        0x65 => op("ForR4", 4, InstrKind::Normal),
        0x66 => op("ForR8", 4, InstrKind::Normal),
        0x67 => op("ForCy", 4, InstrKind::Normal),
        0x68 => op("ForVar", 4, InstrKind::Normal),
        0x6A => op("ForStepUI1", 4, InstrKind::Normal),
        0x6B => op("ForStepI2", 4, InstrKind::Normal),
        0x6C => op("ForStepI4", 4, InstrKind::Normal),
        0x6D => op("ForStepR4", 4, InstrKind::Normal),
        0x6E => op("ForStepR8", 4, InstrKind::Normal),
        0x6F => op("ForStepCy", 4, InstrKind::Normal),
        // InStr/string-compare builtins (FE prefix, table 4).
        0xFB => op("FnInStrB4", 0, InstrKind::Normal),
        0xFC => op("FnInStrB4Var", 2, InstrKind::Normal),
        0xFD => op("FnInStr4", 0, InstrKind::Normal),
        0xFE => op("FnInStr4Var", 2, InstrKind::Normal),
        0xFF => op("FnStrComp3", 0, InstrKind::Normal),
        _ => op("PbLead1", 0, InstrKind::Normal),
    }
}

fn lead2(opcode: u8) -> OpInfo {
    match opcode {
        0x00 => op("FStVarCopy", 2, InstrKind::Normal),
        0x01 => op("OnErrorResumeNext", 0, InstrKind::Normal),
        0x03 => op("Resume", 2, InstrKind::Jump),
        0x0C => op("Resume", 2, InstrKind::Normal),
        0x0E => op("AryUnlock", 2, InstrKind::Normal),
        0x12 => op("FStVar", 4, InstrKind::Normal),
        0x19 => op("ILdFPR4", 2, InstrKind::Call),
        0x1E => op("ILdRf", 2, InstrKind::Normal),
        0x1F => op("IStI2", 2, InstrKind::Normal),
        0x20 => op("IStUI1", 2, InstrKind::Normal),
        0x21 => op("IStI2", 2, InstrKind::Normal),
        0x34 => op("PrintComma", 0, InstrKind::Normal),
        0x3C => op("PrintTab", 0, InstrKind::Normal),
        0x3D => op("Close", 0, InstrKind::Normal),
        0x5E => op("IWMemStDargUnkFunc", 2, InstrKind::Normal),
        // Branches and Gosub (FD prefix, table 3; 2-byte %l target).
        0x04 => op("BranchF", 2, InstrKind::CondJump),
        0x05 => op("BranchFVar", 2, InstrKind::CondJump),
        0x06 => op("BranchFVarFree", 2, InstrKind::CondJump),
        0x07 => op("BranchT", 2, InstrKind::CondJump),
        0x08 => op("BranchTVar", 2, InstrKind::CondJump),
        0x09 => op("BranchTVarFree", 2, InstrKind::CondJump),
        0x0A => op("Gosub", 2, InstrKind::Jump),
        _ => op("PbLead2", 0, InstrKind::Normal),
    }
}

fn lead3(opcode: u8) -> OpInfo {
    match opcode {
        0x00 => op("CStrR8", 0, InstrKind::Call),
        0x04 => op("LitVarStr", 4, InstrKind::Normal),
        0x05 => op("BranchFVarFree", 2, InstrKind::CondJump),
        0x06 => op("CCyI4", 0, InstrKind::CondJump),
        0x0A => op("CCyVar", 0, InstrKind::Normal),
        0x0B => op("CCyStr", 0, InstrKind::Normal),
        0x16 => op("CI2I4", 0, InstrKind::Normal),
        0x1C => op("CI4UI1", 0, InstrKind::Normal),
        0x1D => op("CI4UI1", 0, InstrKind::Normal),
        0x58 => op("CStr2Uni", 0, InstrKind::Normal),
        _ => op("PbLead3", 0, InstrKind::Normal),
    }
}

fn lead4(opcode: u8) -> OpInfo {
    match opcode {
        0x04 => op("FStAd", 2, InstrKind::Normal),
        0x08 => op("FStStr", 2, InstrKind::Normal),
        0x0C => op("LitI4", 4, InstrKind::Normal),
        0x11 => op("XorI4", 0, InstrKind::Normal),
        0x1E => op("New", 2, InstrKind::Call),
        0x26 => op("CallAd", 2, InstrKind::Call),
        // Logic, Variant/text comparison, Variant arithmetic/string (FB prefix, table 1).
        0x01 => op("ImpUI1", 0, InstrKind::Normal),
        0x02 => op("ImpI4", 0, InstrKind::Normal),
        0x07 => op("ImpVar", 2, InstrKind::Normal),
        0x09 => op("EqvUI1", 0, InstrKind::Normal),
        0x0A => op("EqvI4", 0, InstrKind::Normal),
        0x0F => op("EqvVar", 2, InstrKind::Normal),
        0x17 => op("XorVar", 2, InstrKind::Normal),
        0x19 => op("OrI2", 0, InstrKind::Normal),
        0x1F => op("OrVar", 2, InstrKind::Normal),
        0x21 => op("AndUI1", 0, InstrKind::Normal),
        0x27 => op("AndVar", 2, InstrKind::Normal),
        0x2F => op("EqVar", 2, InstrKind::Normal),
        0x30 => op("EqStr", 0, InstrKind::Normal),
        0x31 => op("EqTextVar", 2, InstrKind::Normal),
        0x32 => op("EqTextStr", 0, InstrKind::Normal),
        0x33 => op("EqVarBool", 0, InstrKind::Normal),
        0x3C => op("NeVar", 2, InstrKind::Normal),
        0x3D => op("NeStr", 0, InstrKind::Normal),
        0x49 => op("LeVar", 2, InstrKind::Normal),
        0x4A => op("LeStr", 0, InstrKind::Normal),
        0x56 => op("GeVar", 2, InstrKind::Normal),
        0x57 => op("GeStr", 0, InstrKind::Normal),
        0x63 => op("LtVar", 2, InstrKind::Normal),
        0x64 => op("LtStr", 0, InstrKind::Normal),
        0x70 => op("GtVar", 2, InstrKind::Normal),
        0x71 => op("GtStr", 0, InstrKind::Normal),
        0x7D => op("LikeVar", 2, InstrKind::Normal),
        0x7E => op("LikeStr", 0, InstrKind::Normal),
        0x8E => op("AddUI1", 0, InstrKind::Normal),
        0x94 => op("AddVar", 2, InstrKind::Normal),
        0x9C => op("SubVar", 2, InstrKind::Normal),
        0xA4 => op("ModVar", 2, InstrKind::Normal),
        0xAC => op("IDvVar", 2, InstrKind::Normal),
        0xB4 => op("MulVar", 2, InstrKind::Normal),
        0xBC => op("DivVar", 2, InstrKind::Normal),
        0xC4 => op("NotVar", 2, InstrKind::Normal),
        0xCC => op("UMiVar", 2, InstrKind::Normal),
        0xCE => op("PwrVar", 2, InstrKind::Normal),
        0xCF => op("PwrR8R8", 0, InstrKind::Normal),
        0xD9 => op("FnAbsVar", 2, InstrKind::Normal),
        0xDE => op("FnFixR8", 0, InstrKind::Normal),
        0xE6 => op("FnIntR8", 0, InstrKind::Normal),
        0xEB => op("FnLenVar", 2, InstrKind::Normal),
        0xED => op("FnLenBVar", 2, InstrKind::Normal),
        0xEE => op("FnLenBStr", 0, InstrKind::Normal),
        0xEF => op("ConcatVar", 2, InstrKind::Normal),
        0xFC => op("CStrI2", 0, InstrKind::Normal),
        0xFD => op("CStrUI1", 0, InstrKind::Normal),
        0xFE => op("CStrI4", 0, InstrKind::Normal),
        0xFF => op("CStrR4", 0, InstrKind::Normal),
        _ => op("PbLead4", 0, InstrKind::Normal),
    }
}

fn lead0_ext(opcode: u8) -> OpInfo {
    match opcode {
        // Events, array moves, late Variant member access, calls (FF prefix, table 5).
        0x00 => op("FnStrComp3Var", 2, InstrKind::Normal),
        0x01 => op("StAryMove", 0, InstrKind::Normal),
        0x02 => op("StAryCopy", 0, InstrKind::Normal),
        0x09 => op("IStVarCopyObj", 2, InstrKind::Normal),
        0x0C => op("RaiseEvent", 6, InstrKind::Call),
        0x1A => op("LitI2_Byte", 1, InstrKind::Normal),
        0x1E => op("ImpAdCallNonVirt", 4, InstrKind::Call),
        0x2B => op("VCallFPR8", 2, InstrKind::Call),
        0x2C => op("ThisVCallHidden", 2, InstrKind::Call),
        0x3D => op("VarLateMemLdRfVar", 4, InstrKind::Normal),
        0x41 => op("VarLateMemLdVar", 4, InstrKind::Normal),
        0x42 => op("VarLateMemCallLdVar", 6, InstrKind::Call),
        0x43 => op("VarLateMemSt", 2, InstrKind::Normal),
        0x44 => op("VarLateMemCallSt", 4, InstrKind::Call),
        0x45 => op("VarLateMemStAd", 4, InstrKind::Normal),
        _ => op("PbLead0", 0, InstrKind::Normal),
    }
}

fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
    let b0 = rd_u8(bytes, 0)?;
    let (info, prefix_len, op_byte) = match b0 {
        0xFE => (lead1(rd_u8(bytes, 1)?), 2usize, rd_u8(bytes, 1)?),
        0xFD => (lead2(rd_u8(bytes, 1)?), 2usize, rd_u8(bytes, 1)?),
        0xFC => (lead3(rd_u8(bytes, 1)?), 2usize, rd_u8(bytes, 1)?),
        0xFB => (lead4(rd_u8(bytes, 1)?), 2usize, rd_u8(bytes, 1)?),
        0xFF => (lead0_ext(rd_u8(bytes, 1)?), 2usize, rd_u8(bytes, 1)?),
        _ => (lead0(b0), 1usize, b0),
    };

    let total = prefix_len + info.size as usize;
    if bytes.len() < total {
        // Truncated: emit what we have as raw bytes.
        let n = bytes.len().max(1);
        let raw = bytes[..n].to_vec();
        let mut ins = Instruction::new(addr, raw, ".db", &format!("0x{b0:02X}"));
        ins.kind = InstrKind::Normal;
        return Some((ins, n));
    }

    let raw = bytes[..total].to_vec();
    let mnemonic = if info.mnemonic == "Pb" {
        format!("Pb_{b0:02X}")
    } else if info.mnemonic == "PbLead1" {
        format!("Lead1_{op_byte:02X}")
    } else if info.mnemonic == "PbLead2" {
        format!("Lead2_{op_byte:02X}")
    } else if info.mnemonic == "PbLead3" {
        format!("Lead3_{op_byte:02X}")
    } else if info.mnemonic == "PbLead4" {
        format!("Lead4_{op_byte:02X}")
    } else if info.mnemonic == "PbLead0" {
        format!("Lead0_{op_byte:02X}")
    } else {
        info.mnemonic.to_string()
    };

    let operands = format_operands(&bytes[prefix_len..total], info.size, &mnemonic);
    let mut ins = Instruction::new(addr, raw, &mnemonic, &operands);
    ins.kind = info.kind;
    if matches!(info.kind, InstrKind::Jump | InstrKind::CondJump) && info.size == 2 {
        if let Some(off) = rd_i16(bytes, prefix_len) {
            let target = (addr as i64 + total as i64 + off as i64) as u64;
            ins.target = Some(target);
            ins.operands = format!("loc_{target:X}");
        }
    }
    Some((ins, total))
}

fn format_operands(arg: &[u8], size: u8, _mnemonic: &str) -> String {
    match size {
        0 => String::new(),
        1 => rd_u8(arg, 0)
            .map(|v| format!("0x{v:02X}"))
            .unwrap_or_default(),
        2 => rd_u16(arg, 0)
            .map(|v| format!("0x{v:04X}"))
            .unwrap_or_default(),
        4 => rd_u32(arg, 0)
            .map(|v| format!("0x{v:08X}"))
            .unwrap_or_default(),
        8 => {
            let lo = rd_u32(arg, 0).unwrap_or(0);
            let hi = rd_u32(arg, 4).unwrap_or(0);
            format!("0x{hi:08X}{lo:08X}")
        }
        _ => arg
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let addr = base + off as u64;
        match decode(&bytes[off..], addr) {
            Some((ins, n)) if n >= 1 => {
                let is_terminal = matches!(ins.kind, InstrKind::Ret)
                    && matches!(
                        ins.mnemonic.as_str(),
                        "ExitProcHresult" | "ExitProcI2" | "ExitProcR4" | "ExitProcCy"
                    );
                out.push(ins);
                off += n;
                if is_terminal {
                    break;
                }
            }
            _ => {
                let b = bytes[off];
                out.push(Instruction::new(
                    addr,
                    vec![b],
                    ".db",
                    &format!("0x{b:02X}"),
                ));
                off += 1;
            }
        }
    }
    out
}
