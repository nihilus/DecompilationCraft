//! DATA is not code: there is no instruction stream to decode.
//!
//! The sweep emits one `.byte 0xNN` directive per input byte (mnemonic
//! `.byte`, kind `Normal`, no target), so a listing of a data segment
//! shows data directives rather than `.inst` code stubs. One item per
//! byte keeps every byte addressable and keeps the sweep total: the
//! output always covers the input exactly, including a trailing odd
//! byte. No endianness applies.

use crate::model::{InstrKind, Instruction};

pub fn sweep(bytes: &[u8], base: u64) -> Vec<Instruction> {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, b) in bytes.iter().enumerate() {
        let mut ins = Instruction::new(base + i as u64, vec![*b], ".byte", &format!("0x{b:02X}"));
        ins.kind = InstrKind::Normal;
        out.push(ins);
    }
    out
}
