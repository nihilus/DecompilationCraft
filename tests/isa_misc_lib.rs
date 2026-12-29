//! Library tests for the miscellaneous ISAs reached through the
//! `isa::by_id` registry. The hand-encoded vectors are copied from the
//! per-ISA unit tests in `src/isa/{arm32,alpha,vax,i8086,ppc,riscv}.rs`
//! (with their comments); word vectors are fed little-endian, matching
//! the `by_id` variants under test (`aarch32`, `alpha`, `ppc64le`,
//! `rv64`).

use decompilation_craft::isa::{self, Isa};

const BASE: u64 = 0x1000;

fn first_mnemonic(id: &str, bytes: &[u8]) -> String {
    let decoder = isa::by_id(id).unwrap_or_else(|| panic!("expected isa '{id}' to be registered"));
    let ins = decoder.sweep(bytes, BASE);
    assert!(!ins.is_empty(), "sweep for '{id}' produced no instructions");
    ins[0].mnemonic.clone()
}

fn assert_first_mnemonic_contains(id: &str, bytes: &[u8], expected: &str) {
    let mnemonic = first_mnemonic(id, bytes);
    assert!(
        mnemonic.contains(expected),
        "{id}: expected first mnemonic containing '{expected}', got '{mnemonic}'"
    );
}

#[test]
fn misc_isas_are_registered() {
    for id in ["aarch32", "alpha", "vax", "i8086", "ppc64le", "rv64"] {
        assert!(isa::by_id(id).is_some(), "by_id(\"{id}\") should be Some");
    }
}

#[test]
fn aarch32_sweep() {
    // mov r0, #1 (arm32.rs `common_a32`)
    assert_first_mnemonic_contains("aarch32", &0xe3a0_0001_u32.to_le_bytes(), "mov");
    // add r0, r0, #1 (arm32.rs `common_a32`)
    assert_first_mnemonic_contains("aarch32", &0xe280_0001_u32.to_le_bytes(), "add");
}

#[test]
fn alpha_sweep() {
    // lda $sp,-16($sp): opcode 0x08, Ra=Rb=30 ($sp), disp16=-16 (alpha.rs `memory_format`)
    assert_first_mnemonic_contains("alpha", &0x23de_fff0_u32.to_le_bytes(), "lda");
    // nop: bis $zero,$zero,$zero (alpha.rs `nop_unop_ecop_pal_and_conversions`)
    assert_first_mnemonic_contains("alpha", &0x47ff_041f_u32.to_le_bytes(), "nop");
}

#[test]
fn vax_sweep() {
    // MOVL D0; src 0x01 = short literal 1; dst 0x50 = mode 5 (register), r0 (vax.rs `movl_short_literal_register`)
    assert_first_mnemonic_contains("vax", &[0xD0, 0x01, 0x50], "movl");
    // PUSHL = 0xDD; dst 0x50 = (register), r0 (vax.rs `pushl_is_dd_not_fb`)
    assert_first_mnemonic_contains("vax", &[0xDD, 0x50], "pushl");
}

#[test]
fn i8086_sweep() {
    // mov ax, 0x4C00 (i8086.rs `mov_ax_imm_and_int21h`, first word of B8 00 4C CD 21)
    assert_first_mnemonic_contains("i8086", &[0xB8, 0x00, 0x4C], "mov");
    // xor ax, ax (i8086.rs `xor_ax_ax`)
    assert_first_mnemonic_contains("i8086", &[0x31, 0xC0], "xor");
}

#[test]
fn ppc64le_sweep() {
    // li r3, 1: addi 3,0,1 = 0x38600001 (ppc.rs `common_ppc`)
    assert_first_mnemonic_contains("ppc64le", &0x3860_0001_u32.to_le_bytes(), "li");
    // blr: bclr 20,0,0 = 0x4e800020 (ppc.rs `common_ppc`)
    assert_first_mnemonic_contains("ppc64le", &0x4e80_0020_u32.to_le_bytes(), "blr");
}

#[test]
fn rv64_sweep() {
    // addi sp, sp, -0x20 (typical prologue) (riscv.rs `common_riscv`)
    assert_first_mnemonic_contains("rv64", &0xfe01_0113_u32.to_le_bytes(), "addi");
    // nop (riscv.rs `common_riscv`)
    assert_first_mnemonic_contains("rv64", &0x0000_0013_u32.to_le_bytes(), "nop");
}
