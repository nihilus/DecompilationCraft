//! ARM32 coverage completed against libbfd `opcodes/arm-dis.c`.
//!
//! Vectors are the encodings produced by GAS (`arm-none-eabi-as
//! -march=armv7-a/armv7ve -mfpu=neon-vfpv4`) and read back with
//! `arm-none-eabi-objdump` (the installed libbfd), cross-checked
//! against the table entries in binutils 2.44 `opcodes/arm-dis.c`
//! (`thumb32_opcodes`, `coprocessor_opcodes` /
//! `generic_coprocessor_opcodes`, `neon_opcodes`, `arm_opcodes`)
//! and the length rule in `print_insn` there: a Thumb first
//! halfword with bits 15-11 in {11101, 11110, 11111} is 32-bit.
//! Sources:
//! <https://sources.debian.org/data/main/b/binutils/2.44-3/opcodes/arm-dis.c>,
//! <https://sources.debian.org/data/main/b/binutils/2.44-3/bfd/cpu-arm.c>,
//! <https://gnu.googlesource.com/binutils-gdb/+/refs/heads/master/opcodes/arm-dis.c?format=TEXT>.
//!
//! Everything goes through the public sweeps, as in
//! `isa_core_unit_lib.rs`. Immediates print in this decoder's
//! hex style where libbfd prints decimal (e.g. `cpsie i, #0x13`).

use decompilation_craft::isa::arm32::{sweep, sweep_thumb};
use decompilation_craft::model::{InstrKind, Instruction};

fn a32(word: u32) -> Instruction {
    sweep(&word.to_le_bytes(), 0x1000, true)
        .into_iter()
        .next()
        .unwrap()
}

fn t32(first: u16, second: u16) -> Instruction {
    let mut bytes = first.to_le_bytes().to_vec();
    bytes.extend(second.to_le_bytes());
    sweep_thumb(&bytes, 0x1000, true)
        .into_iter()
        .next()
        .unwrap()
}

#[test]
fn a32_generic_coprocessor() {
    let i = a32(0xee13_27a4); // cdp p7, 1, cr2, cr3, cr4, {5}
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("cdp", "p7, #0x1, cr2, cr3, cr4, {5}")
    );
    let i = a32(0xee43_07b4); // mcr p7, 2, r0, cr3, cr4, {5}
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("mcr", "p7, #0x2, r0, cr3, cr4, {5}")
    );
    let i = a32(0xee53_07b4); // mrc p7, 2, r0, cr3, cr4, {5}
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("mrc", "p7, #0x2, r0, cr3, cr4, {5}")
    );
    let i = a32(0xee53_f7b4); // mrc p7, 2, APSR_nzcv, cr3, cr4, {5}
    assert_eq!(i.operands, "p7, #0x2, apsr_nzcv, cr3, cr4, {5}");
    let i = a32(0xec41_0732); // mcrr p7, 3, r0, r1, cr2
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("mcrr", "p7, #0x3, r0, r1, cr2")
    );
    let i = a32(0xec51_0732); // mrrc p7, 3, r0, r1, cr2
    assert_eq!(i.mnemonic, "mrrc");
    let i = a32(0xed80_2702); // stc p7, cr2, [r0, #8]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("stc", "p7, cr2, [r0, #0x8]")
    );
    let i = a32(0xed90_2702); // ldc p7, cr2, [r0, #8]
    assert_eq!(i.mnemonic, "ldc");
    let i = a32(0xece0_2702); // stcl p7, cr2, [r0], {2} (option form)
    assert_eq!(i.bytes.len(), 4);
    let _ = i;
    // Coprocessor `2` forms (cond 1111).
    let i = a32(0xfe43_07b4); // mcr2 p7, 2, r0, cr3, cr4, {5}
    assert_eq!(i.mnemonic, "mcr2");
    let i = a32(0xfd90_2702); // ldc2 p7, cr2, [r0, #8]
    assert_eq!(i.mnemonic, "ldc2");
}

#[test]
fn a32_vfp_common() {
    let i = a32(0xee30_0a81); // vadd.f32 s0, s1, s2
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vadd.f32", "s0, s1, s2")
    );
    let i = a32(0xee31_0b42); // vsub.f64 d0, d1, d2
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vsub.f64", "d0, d1, d2")
    );
    let i = a32(0xee00_0a10); // vmov s0, r0
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vmov", "s0, r0")
    );
    let i = a32(0xee02_2a90); // vmov s5, r2
    assert_eq!(i.operands, "s5, r2");
    let i = a32(0xec41_0b15); // vmov d5, r0, r1
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vmov", "d5, r0, r1")
    );
    let i = a32(0xed90_0a01); // vldr s0, [r0, #4]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vldr", "s0, [r0, #0x4]")
    );
    let i = a32(0xed01_0b02); // vstr d0, [r1, #-8]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vstr", "d0, [r1, #-0x8]")
    );
    let i = a32(0xed2d_8b0a); // vpush {d8-d12}
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vpush", "{d8-d12}")
    );
    let i = a32(0xecbd_8b0a); // vpop {d8-d12}
    assert_eq!(i.mnemonic, "vpop");
    let i = a32(0xeeb7_0ac0); // vcvt.f64.f32 d0, s0
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vcvt.f64.f32", "d0, s0")
    );
    let i = a32(0xeeb8_0ac0); // vcvt.f32.s32 s0, s0
    assert_eq!(i.mnemonic, "vcvt.f32.s32");
    let i = a32(0xeebd_0ac0); // vcvt.s32.f32 s0, s0
    assert_eq!(i.mnemonic, "vcvt.s32.f32");
    let i = a32(0xee80_0b10); // vdup.32 d0, r0
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vdup.32", "d0, r0")
    );
}

#[test]
fn a32_neon_common() {
    let i = a32(0xf201_0802); // vadd.i8 d0, d1, d2 (cond 1111 form)
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vadd.i8", "d0, d1, d2")
    );
    let i = a32(0xf311_0802); // vsub.i16 d0, d1, d2
    assert_eq!(i.mnemonic, "vsub.i16");
    let i = a32(0xf280_0e11); // vmov.i8 d0, #1
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vmov.i8", "d0, #0x1")
    );
    let i = a32(0xf280_0051); // vmov.i32 q0, #1
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vmov.i32", "q0, #0x1")
    );
    // NEON load/store structure (F4xx) now decodes to vld1.8; the sweep
    // must stay width-correct so following words stay aligned.
    let mut bytes = 0xf420_070fu32.to_le_bytes().to_vec();
    bytes.extend(0xe3a0_0001u32.to_le_bytes());
    let ins = sweep(&bytes, 0x1000, true);
    assert_eq!(ins.len(), 2);
    assert_eq!(
        (ins[0].mnemonic.as_str(), ins[0].operands.as_str()),
        ("vld1.8", "{d0}, [r0]")
    );
    assert_eq!(ins[0].bytes.len(), 4);
    assert_eq!(ins[1].mnemonic, "mov");
}

#[test]
fn a32_unconditional_and_divide() {
    let i = a32(0xf5d0_f004); // pld [r0, #4]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("pld", "[r0, #0x4]")
    );
    let i = a32(0xf4d0_f000); // pli [r0]
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("pli", "[r0]"));
    let i = a32(0xf96d_0513); // srsdb sp!, #19
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("srsdb", "sp!, #0x13")
    );
    let i = a32(0xf8bd_0a00); // rfeia sp!
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("rfeia", "sp!"));
    let i = a32(0xf101_0200); // setend be
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("setend", "be"));
    let i = a32(0xf10a_0093); // cpsie i, #19
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("cpsie", "i, #0x13")
    );
    let i = a32(0xe320_f0f4); // dbg #4 (was "hint #0xF4")
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("dbg", "#0x4"));
    let i = a32(0xf57f_f05f); // dmb sy
    assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("dmb", "sy"));
    let i = a32(0xf57f_f01f); // clrex
    assert_eq!(i.mnemonic, "clrex");
    let i = a32(0xe710_f211); // sdiv r0, r1, r2
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("sdiv", "r0, r1, r2")
    );
    let i = a32(0xe730_f211); // udiv r0, r1, r2
    assert_eq!(i.mnemonic, "udiv");
    let i = a32(0xe780_f211); // usad8 r0, r1, r2
    assert_eq!(i.mnemonic, "usad8");
    // The all-ones word is still a width-correct `.inst`.
    let ins = sweep(&[0xff, 0xff, 0xff, 0xff], 0x1000, true);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, ".inst");
}

#[test]
fn thumb2_wide_subset_from_sibling() {
    // bne.w (Thumb-2 conditional branch, PC+4), label at +0xa8 rel.
    let i = t32(0xf040, 0x8052);
    assert_eq!(i.mnemonic, "bne.w");
    assert_eq!(i.kind, InstrKind::CondJump);
    assert_eq!(i.target, Some(0x10a8));
    let i = t32(0xf000, 0xb850); // b.w
    assert_eq!(i.mnemonic, "b.w");
    assert_eq!(i.kind, InstrKind::Jump);
    let i = t32(0xf000, 0xf84e); // bl
    assert_eq!(i.mnemonic, "bl");
    assert_eq!(i.kind, InstrKind::Call);
    let i = t32(0xf000, 0xe84c); // blx
    assert_eq!(i.mnemonic, "blx");
    let i = t32(0xf101, 0x0001); // add.w r0, r1, #1 (modified imm)
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("add.w", "r0, r1, #0x1")
    );
    let i = t32(0xf201, 0x1023); // addw r0, r1, #0x123 (plain imm12)
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("addw", "r0, r1, #0x123")
    );
    let i = t32(0xf241, 0x2034); // movw r0, #0x1234
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("movw", "r0, #0x1234")
    );
    let i = t32(0xf8d1, 0x0004); // ldr.w r0, [r1, #4]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("ldr.w", "r0, [r1, #0x4]")
    );
    let i = t32(0xe92d, 0x4070); // push.w {r4, r5, r6, lr}
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("push.w", "{r4, r5, r6, lr}")
    );
    let i = t32(0xe8bd, 0x8070); // pop.w {r4, r5, r6, pc}
    assert_eq!(i.mnemonic, "pop.w");
    assert_eq!(i.kind, InstrKind::Ret);
    let i = t32(0xf3af, 0x8000); // nop.w
    assert_eq!(i.mnemonic, "nop.w");
    assert_eq!(i.kind, InstrKind::Nop);
    let i = t32(0xeb01, 0x0002); // add.w r0, r1, r2 (shifted register)
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("add.w", "r0, r1, r2")
    );
}

#[test]
fn thumb2_multiply_and_coprocessor() {
    let i = t32(0xfb01, 0xf002); // mul.w r0, r1, r2
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("mul.w", "r0, r1, r2")
    );
    let i = t32(0xfb01, 0x3002); // mla r0, r1, r2, r3
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("mla", "r0, r1, r2, r3")
    );
    let i = t32(0xfb71, 0xf002); // usad8 r0, r1, r2
    assert_eq!(i.mnemonic, "usad8");
    // SDIV/UDIV Thumb encodings (FB90/FBB0 templates).
    let i = t32(0xfb91, 0xf0f2); // sdiv r0, r1, r2
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("sdiv", "r0, r1, r2")
    );
    let i = t32(0xfbb1, 0xf0f2); // udiv r0, r1, r2
    assert_eq!(i.mnemonic, "udiv");
    // Coprocessor/VFP in Thumb use the A32-shaped ECxx-EExx space.
    let i = t32(0xee13, 0x27a4); // cdp p7, 1, cr2, cr3, cr4, {5}
    assert_eq!(i.mnemonic, "cdp");
    let i = t32(0xed90, 0x0a01); // vldr s0, [r0, #4]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vldr", "s0, [r0, #0x4]")
    );
    let i = t32(0xee30, 0x0a81); // vadd.f32 s0, s1, s2
    assert_eq!(i.mnemonic, "vadd.f32");
    let i = t32(0xef01, 0x0802); // vadd.i8 d0, d1, d2 (NEON EFxx)
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("vadd.i8", "d0, d1, d2")
    );
    let i = t32(0xef80, 0x0e11); // vmov.i8 d0, #1
    assert_eq!(i.mnemonic, "vmov.i8");
    let i = t32(0xf890, 0xf004); // pld [r0, #4]
    assert_eq!(
        (i.mnemonic.as_str(), i.operands.as_str()),
        ("pld", "[r0, #0x4]")
    );
}

#[test]
fn thumb2_undecoded_stays_four_bytes() {
    // A NEON load/store-structure pair (vld1.8 {d0}, [r0]) and an
    // MVE-shaped pair are outside the mnemonic subset, but both
    // must consume exactly one 4-byte slot: the following Thumb-16
    // `movs r0, #1` must stay aligned.
    let mut bytes = 0xf920u16.to_le_bytes().to_vec();
    bytes.extend(0x070fu16.to_le_bytes());
    bytes.extend(0x2001u16.to_le_bytes());
    let ins = sweep_thumb(&bytes, 0x1000, true);
    assert_eq!(ins.len(), 2);
    assert_eq!(ins[0].mnemonic, ".inst");
    assert_eq!(ins[0].bytes.len(), 4);
    assert_eq!(ins[1].mnemonic, "movs");
    // A truncated wide prefix at the end is one `.inst` of what
    // remains, never a separate halfword decode.
    let ins = sweep_thumb(&0xf920u16.to_le_bytes(), 0x1000, true);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, ".inst");
    assert_eq!(ins[0].bytes.len(), 2);
}
