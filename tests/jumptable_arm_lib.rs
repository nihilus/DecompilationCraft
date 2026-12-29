//! Jump-table branch recognition at the decoder level.
//!
//! Thumb-2 `tbb`/`tbh` encodings are GAS-assembled
//! (`arm-none-eabi-as -mcpu=cortex-m3`) and read back with
//! `arm-none-eabi-objdump`: `tbb [pc, r0]` = E8DF F000,
//! `tbh [pc, r0]` = E8DF F010. Fields (ARM ARM DDI0487 F5.1.258):
//! hw1 = 111010001101 Rn (0xE8D0|Rn), hw2 = 1111 0000 000H Rm
//! (0xF000|H<<4|Rm, H = bit 4: 0 byte entries, 1 halfword).
//! The decoder sets Jump with no target: entries are PC-relative
//! offsets needing segment bytes, so resolution is deferred to
//! the lifter via `decompiler::jumptables` (TbbU8/TbhU16).
//!
//! A32 `ldr pc, [pc, rN, lsl #2]` and AArch64 `br xN` /
//! register-offset `ldr xT, [xB, xI, lsl #3]` words likewise come
//! from GAS (`-march=armv7-a` / `aarch64-linux-gnu-as`) read back
//! with objdump, as noted per vector.

use decompilation_craft::isa::aarch64::sweep as sweep64;
use decompilation_craft::isa::arm32::{sweep, sweep_thumb};
use decompilation_craft::model::{InstrKind, Instruction};

fn t32(first: u16, second: u16) -> Instruction {
    let mut bytes = first.to_le_bytes().to_vec();
    bytes.extend(second.to_le_bytes());
    let out = sweep_thumb(&bytes, 0x1000, true);
    assert_eq!(out.len(), 1, "one wide Thumb instruction");
    out.into_iter().next().unwrap()
}

fn a32(word: u32) -> Instruction {
    sweep(&word.to_le_bytes(), 0x1000, true)
        .into_iter()
        .next()
        .unwrap()
}

fn a64(word: u32) -> Instruction {
    let out = sweep64(&word.to_le_bytes(), 0x400000, true);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].bytes.len(), 4, "AArch64 length stays 4");
    out.into_iter().next().unwrap()
}

#[test]
fn thumb_tbb_tbh_pc_table() {
    let i = t32(0xe8df, 0xf000); // tbb [pc, r0]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("tbb", "[pc, r0]")
    );
    assert_eq!(i.kind, InstrKind::Jump);
    assert_eq!(i.target, None, "entries unresolvable at decode time");
    assert_eq!(i.bytes.len(), 4);

    let i = t32(0xe8df, 0xf010); // tbh [pc, r0] (H = bit 4 of hw2)
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("tbh", "[pc, r0, lsl #1]")
    );
    assert_eq!(i.kind, InstrKind::Jump);
    assert_eq!(i.target, None);
    assert_eq!(i.bytes.len(), 4);

    let i = t32(0xe8df, 0xf003); // tbb [pc, r3]
    assert_eq!(i.operands, "[pc, r3]");
    let i = t32(0xe8df, 0xf013); // tbh [pc, r3]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("tbh", "[pc, r3, lsl #1]")
    );
}

#[test]
fn thumb_tbb_tbh_register_base() {
    let i = t32(0xe8d1, 0xf002); // tbb [r1, r2]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("tbb", "[r1, r2]")
    );
    let i = t32(0xe8d1, 0xf012); // tbh [r1, r2, lsl #1]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("tbh", "[r1, r2, lsl #1]")
    );
    assert_eq!(i.kind, InstrKind::Jump);
}

#[test]
fn thumb_table_branch_mask_is_tight() {
    // hw2 bits 11-8 nonzero or bits 7-4 = 0100 (exclusive space)
    // must not decode as tbb/tbh: width stays 4 as `.inst`.
    for second in [0xf100u16, 0xf040, 0xf020] {
        let i = t32(0xe8df, second);
        assert_eq!(i.mnemonic, ".inst", "second halfword {second:#06x}");
        assert_eq!(i.bytes.len(), 4);
    }
}

#[test]
fn thumb_b_w_regression_after_tbb() {
    // b.w . = F7FF BFFE (GAS `b.w .`): target is its own address.
    let mut bytes = 0xe8dfu16.to_le_bytes().to_vec();
    bytes.extend(0xf010u16.to_le_bytes()); // tbh [pc, r0]
    bytes.extend(0xf7ffu16.to_le_bytes());
    bytes.extend(0xbffeu16.to_le_bytes()); // b.w .
    let out = sweep_thumb(&bytes, 0x1000, true);
    assert_eq!(out.len(), 2, "tbb/tbh must not desync the sweep");
    assert_eq!(out[0].mnemonic, "tbh");
    assert_eq!(out[1].mnemonic, "b.w");
    assert_eq!(out[1].kind, InstrKind::Jump);
    assert_eq!(out[1].target, Some(0x1004));
    assert_eq!(out[1].bytes.len(), 4);
}

#[test]
fn a32_ldr_pc_jump_table_load() {
    // GAS -march=armv7-a: `ldr pc, [pc, r0, lsl #2]` = E79FF100,
    // already decoded by the load/store word path (just a ldr;
    // idiom recognition is the lifter's job, not the decoder's).
    let i = a32(0xe79f_f100);
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("ldr", "pc, [pc, r0, lsl #2]")
    );
    let i = a32(0xe79f_f001); // ldr pc, [pc, r1]
    assert_eq!(i.operands, "pc, [pc, r1]");
}

#[test]
fn aarch64_br_blr_register() {
    let i = a64(0xd61f_0200); // br x16 (GAS)
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("br", "x16"));
    assert_eq!(i.kind, InstrKind::Jump);
    assert_eq!(i.target, None);
    let i = a64(0xd61f_0000); // br x0
    assert_eq!(i.operands, "x0");
    let i = a64(0xd63f_0120); // blr x9 (GAS)
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("blr", "x9"));
    assert_eq!(i.kind, InstrKind::Call);
}

#[test]
fn aarch64_register_offset_table_load() {
    // All GAS-verified (aarch64-linux-gnu-as + objdump).
    let i = a64(0xf862_7820); // ldr x0, [x1, x2, lsl #3]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("ldr", "x0, [x1, x2, lsl #3]")
    );
    assert_eq!(i.kind, InstrKind::Normal);
    let i = a64(0xf862_5820); // ldr x0, [x1, w2, uxtw #3]
    assert_eq!(i.operands, "x0, [x1, w2, uxtw #3]");
    let i = a64(0xf862_d820); // ldr x0, [x1, w2, sxtw #3]
    assert_eq!(i.operands, "x0, [x1, w2, sxtw #3]");
    let i = a64(0xf862_f820); // ldr x0, [x1, x2, sxtx #3]
    assert_eq!(i.operands, "x0, [x1, x2, sxtx #3]");
    let i = a64(0xf862_6820); // ldr x0, [x1, x2]
    assert_eq!(i.operands, "x0, [x1, x2]");
    let i = a64(0xf822_7820); // str x0, [x1, x2, lsl #3]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("str", "x0, [x1, x2, lsl #3]")
    );
    let i = a64(0x3862_7820); // ldrb w0, [x1, x2, lsl #0]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("ldrb", "w0, [x1, x2, lsl #0]")
    );
}

#[test]
fn aarch64_ldur_not_register_offset() {
    // `ldur x0, [x1, #8]` = F8408020: same bits 29-24 but bit 21
    // clear (unscaled immediate), so it must not become a
    // register-offset load; it stays `.inst` at width 4.
    let i = a64(0xf840_8020);
    assert_eq!(i.mnemonic, ".inst");
}

#[test]
fn aarch64_table_dispatch_pair() {
    // The idiom tail: table load then `br` — two instructions,
    // the second a Jump with no resolved target.
    let mut bytes = 0xf862_7820u32.to_le_bytes().to_vec();
    bytes.extend(0xd61f_0000u32.to_le_bytes()); // br x0
    let out = sweep64(&bytes, 0x400000, true);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].mnemonic, "ldr");
    assert_eq!(
        (out[1].mnemonic.as_str(), out[1].kind),
        ("br", InstrKind::Jump)
    );
    assert_eq!(out[1].target, None);
}
