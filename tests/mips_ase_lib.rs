//! Library-level registration tests for the MIPS ASEs.
//!
//! The per-decoder unit tests call each module's `sweep` directly; these
//! go through `isa::by_id` instead, so a decoder that exists in its
//! module but is never registered (or registered with the wrong
//! endianness or id) fails here. Hand-encoded words are copied from the
//! unit tests named in each test.

use decompilation_craft::isa::{Isa, by_id};

fn isa(id: &str) -> Box<dyn Isa> {
    assert!(by_id(id).is_some(), "by_id({id:?}) must exist");
    if let Some(isa) = by_id(id) {
        assert_eq!(isa.id(), id, "by_id({id:?}) resolved to the wrong ISA");
        isa
    } else {
        panic!("by_id({id:?}) returned None; registration wiring is missing");
    }
}

fn check_first(isa: &dyn Isa, bytes: &[u8], expected: &str) {
    let out = isa.sweep(bytes, 0x1000);
    assert!(
        !out.is_empty(),
        "{}: sweep produced no instructions for {bytes:02X?}",
        isa.id()
    );
    assert!(
        out.iter().all(|ins| !ins.mnemonic.trim().is_empty()),
        "{}: sweep produced an empty mnemonic",
        isa.id()
    );
    assert!(
        out[0].mnemonic.contains(expected),
        "{}: expected first mnemonic to contain {expected:?}, got {:?}",
        isa.id(),
        out[0].mnemonic
    );
}

#[test]
fn mips16_registered() {
    let isa = isa("mips16");
    // jr $ra: RR 11101, rx=000, ry-subop=001, funct=00000 -> 0xE820
    // (src/isa/mips16.rs `jr_ra_li_move`).
    check_first(isa.as_ref(), &0xE820u16.to_le_bytes(), "jr");
    // li $a0, 1: LI 01101, rx=100 ($a0), imm8=1 -> 0x6C01.
    check_first(isa.as_ref(), &0x6C01u16.to_le_bytes(), "li");
}

#[test]
fn micromips_registered() {
    let isa = isa("micromips");
    // move $a0,$v0: MOVE16 major 000011, rd5=4, rs5=2 -> 0x0C82
    // (src/isa/micromips.rs `move16_li16`).
    check_first(isa.as_ref(), &0x0C82u16.to_le_bytes(), "move");
    // li $a0,1: LI16 major 111011, rd3=6 (m16 -> $a0), imm7=1 -> 0xEF01.
    check_first(isa.as_ref(), &0xEF01u16.to_le_bytes(), "li");
}

#[test]
fn mipsdsp_registered() {
    let isa = isa("mipsdsp");
    // lbux $t2, $s4($k0) (LLVM valid.s 0x7F54518A):
    // 011111 | base 26<<21 | index 20<<16 | rd 10<<11 | LX op 00110<<6
    // | funct 001010 (src/isa/mips_dsp.rs `indexed_loads`).
    check_first(isa.as_ref(), &0x7f54_518au32.to_le_bytes(), "lbux");
    // addq_s.ph $t2, $t3, $t4 (LLVM 0x7D6C5390):
    // 011111 | 11<<21 | 12<<16 | 10<<11 | op 01110<<6 | funct 010000
    // (src/isa/mips_dsp.rs `addq_sc_addsc_mult`).
    check_first(isa.as_ref(), &0x7d6c_5390u32.to_le_bytes(), "addq_s.ph");
}

#[test]
fn mdmx_registered() {
    let isa = isa("mdmx");
    // maddf.s $f2,$f4,$f6 = 010001 10000 00110 00100 00010 011000
    // = 0x11<<26 | 16<<21 | 6<<16 | 4<<11 | 2<<6 | 0x18 = 0x46062098
    // (src/isa/mdmx.rs `maddf_s_and_d`).
    check_first(isa.as_ref(), &0x4606_2098u32.to_le_bytes(), "maddf.s");
    // .d form only changes fmt 16 -> 17 (bit 21): 0x46262098.
    check_first(isa.as_ref(), &0x4626_2098u32.to_le_bytes(), "maddf.d");
}
