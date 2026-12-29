//! Library-level registration tests for Intel IA-64.
//!
//! These go through `isa::by_id` rather than calling
//! `ia64::sweep(bytes, base)` directly, so a decoder that exists in
//! its module but is never registered (or still resolves to the
//! fixed-width `.inst` stub) fails here. The bundle packing and
//! expected texts are copied from the unit tests in
//! `src/isa/ia64.rs` (`nop_and_break_bundles`): a 16-byte
//! little-endian bundle is `s | template << 1 | slot0 << 5 |
//! slot1 << 46 | slot2 << 87` as a `u128`, template 0 is MII with
//! no stop, and a nop syllable is `1 << 27`.
//!
//! The decoder emits one `Instruction` per bundle: `mnemonic`
//! holds the whole slot listing and `operands` is empty. An
//! all-zero bundle is therefore *not* nop padding: syllable 0 is
//! `break` (imm21 = 0) in each slot.

use decompilation_craft::isa::{Isa, by_id};

fn isa() -> Box<dyn Isa> {
    let isa = by_id("ia64").expect("by_id(\"ia64\") must exist");
    assert_eq!(
        isa.id(),
        "ia64",
        "by_id(\"ia64\") resolved to the wrong ISA"
    );
    assert!(!isa.name().trim().is_empty());
    isa
}

fn bundle(template: u64, slots: [u64; 3]) -> Vec<u8> {
    let v: u128 = ((template as u128) << 1)
        | ((slots[0] as u128) << 5)
        | ((slots[1] as u128) << 46)
        | ((slots[2] as u128) << 87);
    v.to_le_bytes().to_vec()
}

#[test]
fn ia64_registered() {
    let _ = isa();
}

#[test]
fn ia64_zero_bundle_sweeps() {
    let out = isa().sweep(&[0u8; 16], 0x1000);
    assert_eq!(out.len(), 1, "one instruction per 16-byte bundle");
    assert_eq!(out[0].addr, 0x1000);
    assert_eq!(out[0].bytes.len(), 16);
    assert!(out[0].operands.is_empty(), "bundle listing is in mnemonic");
    assert!(!out[0].mnemonic.trim().is_empty());
    assert_ne!(
        out[0].mnemonic.trim(),
        ".inst",
        "ia64 must decode, not fall back to the .inst stub"
    );
    assert_eq!(out[0].text(), "break.m 0x0 ; break.i 0x0 ; break.i 0x0");
}

#[test]
fn ia64_nop_bundle_decodes() {
    // nop.m/.i syllable, imm21 = 0 (src/isa/ia64.rs `nop_and_break_bundles`).
    const NOP: u64 = 1 << 27;
    let bytes = bundle(0, [NOP, NOP, NOP]);
    let out = isa().sweep(&bytes, 0x1000);
    assert_eq!(out.len(), 1, "one instruction per 16-byte bundle");
    assert_eq!(out[0].addr, 0x1000);
    assert_eq!(out[0].bytes, bytes);
    assert!(!out[0].mnemonic.trim().is_empty());
    assert_ne!(
        out[0].mnemonic.trim(),
        ".inst",
        "ia64 must decode, not fall back to the .inst stub"
    );
    assert_eq!(out[0].text(), "nop.m 0x0 ; nop.i 0x0 ; nop.i 0x0");
}
