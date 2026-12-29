//! AArch64 SVE subset decoding through `isa::aarch64::sweep`.
//!
//! Words are derived from the documented fields (binutils
//! `opcodes/aarch64-tbl.h` opcode/mask pairs; ARM ARM SVE encoding
//! index) and cross-checked against `aarch64-linux-gnu-as`/`-objdump`:
//!
//! - `cntd x0` = `04e0e3e0`: top byte `04`, size=11 (d), bit 21 = 1,
//!   imm4 bits 19:16 = 0 (mul #1), bits 15:10 = 111000 (CNT scalar),
//!   pattern bits 9:5 = 11111 (`all`), Rd = 0. `all, mul #1` is elided.
//! - `add z0.s, p0/m, z0.s, z2.s` = `04800040`: size=10 (s), bit 21 = 0,
//!   opc bits 18:16 = 000 (ADD), bits 15:13 = 000, Pg bits 12:10 = 0,
//!   Zm bits 9:5 = 2, Zdn bits 4:0 = 0 (predicated ADD is tied: the
//!   first source is the destination register).
//! - `ld1b {z0.s}, p0/z, [x1]` = `a440a020`: bits 31:25 = 1010010
//!   (contiguous load), dtype bits 24:21 = 0010 (msz=b, esz=s),
//!   imm4 = 0, bits 15:13 = 101 (scalar+imm), Pg = 0, Rn = x1, Zt = z0.
//! - `whilelt p0.s, x0, x1` = `25a11400`: top byte `25`, size=10 (s),
//!   bit 21 = 1, Rm = 1, bits 15:13 = 000, sf bit 12 = 1 (x regs),
//!   U=0/lt=1/eq(bit 4)=0, Rn = 0, Pd = 0.

use decompilation_craft::isa::aarch64::sweep;

fn decode(word: u32) -> (String, String) {
    let out = sweep(&word.to_le_bytes(), 0x1000, true);
    assert_eq!(out.len(), 1, "one word, one instruction: {out:?}");
    assert_eq!(out[0].bytes.len(), 4, "SVE instructions are 4 bytes");
    (out[0].mnemonic.clone(), out[0].operands.clone())
}

#[test]
fn sve_predicate_and_while() {
    let cases: &[(u32, &str, &str)] = &[
        (0x2518_e100, "ptrue", "p0.b, vl8"), // size=00, pattern=8 (vl8)
        (0x2598_e3e0, "ptrue", "p0.s"),      // pattern=31 (all, elided)
        (0x2559_e3c2, "ptrues", "p2.h, mul3"),
        (0x2518_e401, "pfalse", "p1.b"),
        (0x2550_c020, "ptest", "p0, p1.b"),
        (0x2521_1400, "whilelt", "p0.b, x0, x1"),
        (0x25a1_1400, "whilelt", "p0.s, x0, x1"),
        (0x25e1_1410, "whilele", "p0.d, x0, x1"),
        (0x2563_1040, "whilege", "p0.h, x2, x3"), // SVE2 form, same space
        (0x252c_9000, "setffr", ""),
        (0x2528_9060, "wrffr", "p3.b"),
        (0x2518_f020, "rdffr", "p0.b, p1/z"),
        (0x2519_f000, "rdffr", "p0.b"),
        (0x2558_f020, "rdffrs", "p0.b, p1/z"),
    ];
    for (word, mn, ops) in cases {
        assert_eq!(
            decode(*word),
            (mn.to_string(), ops.to_string()),
            "{word:#010x}"
        );
    }
}

#[test]
fn sve_integer_dp() {
    let cases: &[(u32, &str, &str)] = &[
        (0x0480_0040, "add", "z0.s, p0/m, z0.s, z2.s"),
        (0x0481_0040, "sub", "z0.s, p0/m, z0.s, z2.s"),
        (0x049a_0040, "and", "z0.s, p0/m, z0.s, z2.s"),
        (0x0498_0040, "orr", "z0.s, p0/m, z0.s, z2.s"),
        (0x0459_0ca0, "eor", "z0.h, p3/m, z0.h, z5.h"),
        (0x04db_0040, "bic", "z0.d, p0/m, z0.d, z2.d"),
        (0x04a2_0020, "add", "z0.s, z1.s, z2.s"),
        (0x04e2_0420, "sub", "z0.d, z1.d, z2.d"),
        (0x25a0_c020, "add", "z0.s, z0.s, #1"),
        (0x25a1_c020, "sub", "z0.s, z0.s, #1"),
        (0x2560_ffe0, "add", "z0.h, z0.h, #65280"), // imm8=255, sh=1
        (0x05a0_c020, "mov", "z0.s, p0/m, z1.s"),
        (0x05a8_a020, "mov", "z0.s, p0/m, w1"), // CPY general source
        (0x04d5_a020, "uxtw", "z0.d, p0/m, z1.d"),
        (0x0492_a020, "sxth", "z0.s, p0/m, z1.s"),
        (0x0450_a020, "sxtb", "z0.h, p0/m, z1.h"),
    ];
    for (word, mn, ops) in cases {
        assert_eq!(
            decode(*word),
            (mn.to_string(), ops.to_string()),
            "{word:#010x}"
        );
    }
}

#[test]
fn sve_cnt_inc_dec() {
    let cases: &[(u32, &str, &str)] = &[
        (0x0421_e100, "cntb", "x0, vl8, mul #2"),
        (0x04e0_e3e0, "cntd", "x0"),
        (0x0431_e500, "decb", "x0, vl8, mul #2"),
        (0x04f1_c100, "incd", "z0.d, vl8, mul #2"),
        (0x252c_8800, "incp", "x0, p0.b"),
        (0x25ac_8000, "incp", "z0.s, p0.s"),
        (0x252d_8800, "decp", "x0, p0.b"),
        (0x25e0_8020, "cntp", "x0, p0, p1.d"),
    ];
    for (word, mn, ops) in cases {
        assert_eq!(
            decode(*word),
            (mn.to_string(), ops.to_string()),
            "{word:#010x}"
        );
    }
}

#[test]
fn sve_loads_stores() {
    let cases: &[(u32, &str, &str)] = &[
        (0xa440_a020, "ld1b", "{z0.s}, p0/z, [x1]"),
        (0xa4c0_a020, "ld1h", "{z0.s}, p0/z, [x1]"),
        (0xa540_a020, "ld1w", "{z0.s}, p0/z, [x1]"),
        (0xa5e0_a020, "ld1d", "{z0.d}, p0/z, [x1]"),
        (0xa442_4020, "ld1b", "{z0.s}, p0/z, [x1, x2]"),
        (0xa441_a020, "ld1b", "{z0.s}, p0/z, [x1, #1, mul vl]"),
        (0xa442_6020, "ldff1b", "{z0.s}, p0/z, [x1, x2]"),
        (0xa400_e020, "ldnt1b", "{z0.b}, p0/z, [x1]"),
        (0xa420_e020, "ld2b", "{z0.b-z1.b}, p0/z, [x1]"),
        (0xe440_e020, "st1b", "{z0.s}, p0, [x1]"),
        (0xe540_e020, "st1w", "{z0.s}, p0, [x1]"),
        (0xe5e0_e020, "st1d", "{z0.d}, p0, [x1]"),
        (0x8440_c020, "ld1rb", "{z0.s}, p0/z, [x1]"),
        (0x8522_4020, "ld1w", "{z0.s}, p0/z, [x1, z2.s, uxtw #2]"),
        (0xc5c2_c020, "ld1d", "{z0.d}, p0/z, [x1, z2.d]"),
        (0xe562_8020, "st1w", "{z0.s}, p0, [x1, z2.s, uxtw #2]"),
    ];
    for (word, mn, ops) in cases {
        assert_eq!(
            decode(*word),
            (mn.to_string(), ops.to_string()),
            "{word:#010x}"
        );
    }
}

#[test]
fn sve_range_unknown_is_inst_and_base_still_decodes() {
    // Bits 28:25 = 0010 but no implemented SVE form: `.inst`, width 4,
    // never a base-ISA mnemonic stolen by a generic mask.
    for word in [0x04ff_ffffu32, 0x25ff_ffffu32, 0x0400_2000u32] {
        let out = sweep(&word.to_le_bytes(), 0x1000, true);
        assert_eq!(out[0].mnemonic, ".inst", "{word:#010x}");
        assert_eq!(out[0].bytes.len(), 4);
    }
    // Base words outside the SVE range decode as before (movz x0, #1).
    assert_eq!(
        decode(0xd280_0020),
        ("movz".to_string(), "x0, #0x1".to_string())
    );
    // A mixed stream stays aligned at 4 bytes per instruction.
    let mut bytes = 0x0480_0040u32.to_le_bytes().to_vec();
    bytes.extend(0xd65f_03c0u32.to_le_bytes()); // ret
    bytes.extend(0xa440_a020u32.to_le_bytes());
    let out = sweep(&bytes, 0x1000, true);
    assert_eq!(out.len(), 3);
    assert_eq!(out[0].mnemonic, "add");
    assert_eq!(out[1].mnemonic, "ret");
    assert_eq!(out[2].mnemonic, "ld1b");
    for (i, ins) in out.iter().enumerate() {
        assert_eq!(ins.addr, 0x1000 + 4 * i as u64);
        assert_eq!(ins.bytes.len(), 4);
    }
}
