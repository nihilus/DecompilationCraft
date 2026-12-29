//! MIPS16e2 EXTEND-prefix forms (`src/isa/mips16.rs`): the groups
//! added beyond the original MIPS16e extended immediates.
//!
//! Every 32-bit word is two halfwords, EXTEND (`11110`) first. The
//! encodings are hand-built from the documented fields (MD01172
//! encoding diagrams; binutils `mips16-opc.c` ASE_MIPS16E2/_MT
//! match/mask templates, operand letters `9`/`T`/`N`/`O`/`Q`/`r`)
//! and cross-checked against the binutils `mips16e2.d`
//! disassembly vectors quoted in the comments. All forms must be
//! consumed as one 4-byte unit, unknown ones as 4-byte `.inst`.

use decompilation_craft::isa::mips16::sweep;
use decompilation_craft::model::Instruction;

fn sweep_words(words: &[u16]) -> Vec<Instruction> {
    let mut bytes = Vec::new();
    for w in words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    sweep(&bytes, 0x1000, true)
}

/// One 32-bit EXTEND form: exactly one instruction, 4 bytes.
fn one(hw1: u16, hw2: u16) -> Instruction {
    let out = sweep_words(&[hw1, hw2]);
    assert_eq!(out.len(), 1, "{hw1:04X} {hw2:04X}");
    assert_eq!(out[0].bytes.len(), 4, "length of {hw1:04X} {hw2:04X}");
    out[0].clone()
}

fn check(hw1: u16, hw2: u16, mnemonic: &str, operands: &str) {
    let i = one(hw1, hw2);
    assert_eq!(i.mnemonic, mnemonic, "{hw1:04X} {hw2:04X}");
    assert_eq!(i.operands, operands, "{hw1:04X} {hw2:04X}");
}

/// Reserved EXTEND sub-opcode: `.inst`, still a 4-byte unit (the
/// operand text is the raw bytes in memory order, not asserted).
fn check_inst(hw1: u16, hw2: u16) {
    assert_eq!(one(hw1, hw2).mnemonic, ".inst", "{hw1:04X} {hw2:04X}");
}

#[test]
fn gp_relative_loads_and_stores() {
    // LWSP/SWSP major with sel (hw2 bits 7-5) != 0 is the $gp form
    // with the generic imm16 (MD01172 LB diagram: sel=3 = lb).
    // rx=010 is $v0 in all vectors below (binutils mips16e2.d).
    check(0xF000, 0x9220, "lw", "v0, 0(gp)"); // sel 1
    check(0xF7EF, 0x923F, "lw", "v0, 32767(gp)");
    check(0xF000, 0x9240, "lh", "v0, 0(gp)"); // sel 2
    check(0xF000, 0x9260, "lb", "v0, 0(gp)"); // sel 3
    check(0xF000, 0x9280, "lhu", "v0, 0(gp)"); // sel 4
    check(0xF000, 0x92A0, "lbu", "v0, 0(gp)"); // sel 5
    check(0xF000, 0xD220, "sw", "v0, 0(gp)"); // SWSP sel 1
    check(0xF000, 0xD240, "sh", "v0, 0(gp)"); // sel 2
    check(0xF000, 0xD260, "sb", "v0, 0(gp)"); // sel 3
    // sel 0 is still the $sp form decoded before: hw2 0x9200 is
    // op 10010, rx=010, sel=000, imm16 low bits 0.
    check(0xF000, 0x9200, "lw", "v0, 0(sp)");
    check(0xF000, 0xD200, "sw", "v0, 0(sp)");
}

#[test]
fn ll_sc_lwl_lwr_swl_swr_pref_cache_offset9() {
    // sel 6/7 offset9 forms: offset is prefix bits 8-5 (high) and
    // hw2 bits 4-0 (low), base rb is prefix bits 2-0 ($v1 = 011),
    // data register rx ($v0) is hw2 bits 10-8. Prefix bits 10-9 are
    // 00; bits 4-3 are 00 at sel 6 and 0x for sel 7 (bit 4 = L/R).
    // Vectors: binutils mips16e2.d (lwl/lwr block, cache/pref).
    check(0xF003, 0x92C0, "ll", "v0, 0(v1)"); // sel 6, bits 4-3 = 00
    check(0xF103, 0x92C0, "ll", "v0, -256(v1)"); // offset9 = 100000000b
    check(0xF003, 0x92E0, "lwl", "v0, 0(v1)"); // sel 7, bit4 = 0
    check(0xF013, 0x92E0, "lwr", "v0, 0(v1)"); // sel 7, bit4 = 1
    check(0xF1E3, 0x92FF, "lwl", "v0, -1(v1)"); // offset9 all ones
    check(0xF003, 0xD2C0, "sc", "v0, 0(v1)");
    check(0xF003, 0xD2E0, "swl", "v0, 0(v1)");
    check(0xF013, 0xD2E0, "swr", "v0, 0(v1)");
    // PREF/CACHE (store sel 4/5): prefix bits 4-0 are the 5-bit
    // hint/op, bits 10-9 are 00, base is rx.
    check(0xF008, 0xD380, "pref", "0x8, 0(v1)");
    check(0xF002, 0xD3A0, "cache", "0x2, 0(v1)");
    check(0xF102, 0xD3A0, "cache", "0x2, -256(v1)");
    // Reserved prefix bits set: still one 4-byte unit, now `.inst`.
    check_inst(0xF403, 0x92C0); // ll, bit10 set
    check_inst(0xF00B, 0x92C0); // ll, bit3 set
    check_inst(0xF208, 0xD380); // pref, bit9 set
}

#[test]
fn ext_and_ins() {
    // SHIFT major, funct 8 = EXT, 4 = INS. pos is prefix bits 10-6,
    // the size/msb field is prefix bits 4-0, bit 5 must be set for
    // EXT and selects rx vs $zero for INS; dest is ry, source rx.
    // hw2 0x3348: rx=011 ($v1), ry=010 ($v0), funct 01000.
    check(0xF03F, 0x3348, "ext", "v0, v1, 0x0, 0x20"); // size field 31
    check(0xF1A6, 0x3348, "ext", "v0, v1, 0x6, 0x7"); // pos 6, size 6+1
    check(0xF7E0, 0x3348, "ext", "v0, v1, 0x1F, 0x1"); // pos 31, size 1
    // hw2 0x3344 is the same with funct 00100 (INS).
    check(0xF03F, 0x3344, "ins", "v0, v1, 0x0, 0x20"); // msb 31
    check(0xF1AC, 0x3344, "ins", "v0, v1, 0x6, 0x7"); // pos 6, msb 12
    // INS $zero source: bit5 = 0 and rx = 0; hw2 0x30C4 has ry=110
    // ($a2, the dest) and rx=000.
    check(0xF01F, 0x30C4, "ins", "a2, zero, 0x0, 0x20");
    check(0xF18C, 0x30C4, "ins", "a2, zero, 0x6, 0x7"); // pos 6, msb 12
    // Invalid ranges are reserved (MD01172: INS lsb>msb and
    // EXT pos+size>32 are UNPREDICTABLE): 4-byte `.inst` each.
    check_inst(0xF163, 0x3344); // ins pos 5 > msb 3
    check_inst(0xF7E1, 0x3348); // ext pos 31 + size 2
    check_inst(0xF01F, 0x3348); // ext bit5 = 0
    check_inst(0xF01F, 0x32C4); // ins $zero form, rx != 0
}

#[test]
fn movz_movn_movtz_movtn() {
    // SHIFT funct 6/10 test ry, 22/26 test $t8 (ry field 0). Bit 5
    // selects rb (prefix bits 2-0, bits 4-3 zero) over $zero
    // (prefix bits 4-0 zero); dest is rx. hw2 0x3286: rx=010 ($v0),
    // ry=100 ($a0), funct 00110; prefix 0xF023: bit5=1, rb=011 ($v1).
    check(0xF023, 0x3286, "movz", "v0, v1, a0");
    check(0xF000, 0x3286, "movz", "v0, zero, a0");
    check(0xF023, 0x328A, "movn", "v0, v1, a0"); // funct 01010
    check(0xF000, 0x328A, "movn", "v0, zero, a0");
    check(0xF023, 0x3216, "movtz", "v0, v1"); // funct 10110, ry = 0
    check(0xF023, 0x321A, "movtn", "v0, v1"); // funct 11010
    check(0xF000, 0x321A, "movtn", "v0, zero");
    // hi2/lo-style reserved fields -> `.inst`, length kept.
    check_inst(0xF023, 0x3256); // movtz with ry = 010
    check_inst(0xF02B, 0x3286); // movz rb form, bit3 set
}

#[test]
fn sync_pause_ehb_rdhwr() {
    // SYNC funct 10100: stype is prefix bits 10-6, all other fields
    // zero; named stypes print the binutils alias mnemonic.
    check(0xF000, 0x3014, "sync", "");
    check(0xF340, 0x3014, "sync", "0xD"); // stype 13
    check(0xF100, 0x3014, "sync_wmb", ""); // stype 4 alias
    check(0xF400, 0x3014, "sync_mb", ""); // stype 16 alias
    // Exact-word forms (binutils masks are ffffffff).
    check(0xF140, 0x3018, "pause", "");
    check(0xF0C0, 0x3010, "ehb", "");
    // RDHWR funct 01100: HWR number is prefix bits 4-0, dest is ry,
    // rx and prefix bits 10-5 are zero. hw2 0x304C: ry=010 ($v0).
    // (binutils prints named HWRs such as hwr_synci_step for 1; this
    // decoder prints the number, as for other immediates.)
    check(0xF001, 0x304C, "rdhwr", "v0, 1");
    check(0xF01D, 0x308C, "rdhwr", "a0, 29"); // ry=100 ($a0), HWR 29
    check_inst(0xF000, 0x3034); // sync with ry != 0
    check_inst(0xF001, 0x314C); // rdhwr with rx != 0
}

#[test]
fn mfc0_mtc0_di_ei_and_mt() {
    // I8/MOVR32 major (hw2 op 01100, rx field 111), extended:
    // MFC0/MTC0 have prefix bits 10-8 = 0, bits 4-1 = 0, bit 0 the
    // direction (0 = mfc0), sel at prefix bits 7-5 and the CP0
    // register at hw2 bits 4-0; the GPR operand is ry (hw2 bits 7-5).
    // Vectors: binutils mips16e2.d (it prints named CP0 registers
    // for 5 = pagemask etc.; this decoder prints the number).
    check(0xF000, 0x6765, "mfc0", "v1, 5"); // ry=011, reg 5, sel 0
    check(0xF060, 0x67ED, "mfc0", "a3, 13, 3"); // ry=111, reg 13, sel 3
    check(0xF001, 0x6765, "mtc0", "v1, 5"); // prefix bit0 = 1
    check(0xF061, 0x67ED, "mtc0", "a3, 13, 3");
    // DI/EI: exact word without a register operand, prefix-bit1
    // form with ry. hw2 0x674C has ry=010 ($v0), funct bits 01100.
    check(0xF006, 0x670C, "di", "");
    check(0xF002, 0x674C, "di", "v0");
    check(0xF007, 0x670C, "ei", "");
    check(0xF003, 0x674C, "ei", "v0");
    // MT forms: same shapes, funct bits 00001/00000 in hw2 bits 4-0.
    check(0xF026, 0x6701, "dmt", "");
    check(0xF022, 0x6741, "dmt", "v0");
    check(0xF027, 0x6701, "emt", "");
    check(0xF023, 0x6781, "emt", "a0"); // ry=100
    check(0xF026, 0x6700, "dvpe", "");
    check(0xF022, 0x6740, "dvpe", "v0");
    check(0xF027, 0x6700, "evpe", "");
    check(0xF023, 0x6740, "evpe", "v0");
    // Near-miss templates stay `.inst` at full length: the DI
    // register form with the operand-free prefix, and MFC0 with
    // prefix bits 10-8 nonzero.
    check_inst(0xF006, 0x674C);
    check_inst(0xF100, 0x6765);
}

#[test]
fn unknown_extend_consumes_four_bytes_and_resyncs() {
    // A following `jr $ra` (0xE820) must land at base+4 after every
    // form, decoded or not: the sweep never loses sync on EXTEND.
    for (hw1, hw2) in [
        (0xF023u16, 0x3286u16), // movz (new)
        (0xF03F, 0x3348),       // ext (new)
        (0xF000, 0x9220),       // lw gp (new)
        (0xF000, 0xE801),       // RR suffix: non-extensible, `.inst`
        (0xF000, 0x3261),       // SHIFT f=01: extended DSLL is
        // MIPS64-only, stays `.inst` here
        (0xF000, 0x3800), // op 00111: beta/MIPS64 LD, `.inst`
    ] {
        let out = sweep_words(&[hw1, hw2, 0xE820]);
        assert_eq!(out.len(), 2, "{hw1:04X} {hw2:04X}");
        assert_eq!(out[0].bytes.len(), 4, "{hw1:04X} {hw2:04X}");
        assert_eq!(out[1].mnemonic, "jr");
        assert_eq!(out[1].addr, 0x1004);
    }
    assert_eq!(one(0xF000, 0xE801).mnemonic, ".inst");
    assert_eq!(one(0xF000, 0x3261).mnemonic, ".inst");
    assert_eq!(one(0xF000, 0x3800).mnemonic, ".inst");
}
