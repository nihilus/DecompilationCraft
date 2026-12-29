//! Library tests for the Thumb-2 wide decoder in `isa::arm32`.
//!
//! Every vector is hand-encoded from its documented fields (ARMv7-M
//! ARM, DDI0403: the 32-bit Thumb encoding tables A5, plus
//! ThumbExpandImm for modified immediates) and cross-checked against
//! `arm-none-eabi-as`/`objdump` output for the same assembly. The PC
//! model is the Thumb one: PC reads as instruction address + 4.

use decompilation_craft::isa::arm32::sweep_thumb;
use decompilation_craft::model::{InstrKind, Instruction};

const BASE: u64 = 0x1000;

fn wide(first: u16, second: u16) -> Instruction {
    wide_at(first, second, BASE)
}

fn wide_at(first: u16, second: u16, addr: u64) -> Instruction {
    let mut bytes = first.to_le_bytes().to_vec();
    bytes.extend(second.to_le_bytes());
    let ins = sweep_thumb(&bytes, addr, true);
    assert_eq!(ins.len(), 1, "{first:04X} {second:04X} at {addr:X}");
    assert_eq!(ins[0].bytes.len(), 4);
    ins.into_iter().next().unwrap()
}

#[test]
fn wide_branches() {
    // BL to self: offset -4 = S:I1:I2:imm10:imm11:0 with S=1,
    // imm10=0x3FF, imm11=0x7FE, J1=J2=1 (I = NOT(J xor S) = 1).
    // hw1 = 11110 1 1111111111, hw2 = 11 1 1 1 11111111110.
    let i = wide(0xF7FF, 0xFFFE);
    assert_eq!(i.mnemonic, "bl");
    assert_eq!(i.kind, InstrKind::Call);
    assert_eq!(i.target, Some(BASE));

    // BL forward +0x1000: S=0, imm10=1 (offset bits 21-12), imm11=0,
    // J1=J2=1 (I = NOT(1 xor 0) = 0). Target = BASE+4+0x1000.
    let i = wide(0xF001, 0xF800);
    assert_eq!(i.mnemonic, "bl");
    assert_eq!(i.target, Some(BASE + 4 + 0x1000));

    // BLX forward +0x100: hw2 = 11 J1 0 J2 imm10L:0, imm10L=0x40.
    let i = wide(0xF000, 0xE880);
    assert_eq!(i.mnemonic, "blx");
    assert_eq!(i.target, Some(BASE + 4 + 0x100));

    // B.W unconditional to self: same fields as BL-to-self but
    // hw2 = 10 J1 1 J2 imm11.
    let i = wide(0xF7FF, 0xBFFE);
    assert_eq!(i.mnemonic, "b.w");
    assert_eq!(i.kind, InstrKind::Jump);
    assert_eq!(i.target, Some(BASE));

    // BEQ.W forward +4: S=0, cond=0000 (EQ), imm6=0, J1=J2=0 used
    // directly as offset bits 19/18, imm11=2.
    // hw1 = 11110 0 0000 000000, hw2 = 10 0 0 0 00000000010.
    let i = wide(0xF000, 0x8002);
    assert_eq!(i.mnemonic, "beq.w");
    assert_eq!(i.kind, InstrKind::CondJump);
    assert_eq!(i.target, Some(BASE + 8));

    // BEQ.W to self: S=1, cond=0000, imm6=0x3F, J1=J2=1, imm11=0x7FE.
    let i = wide(0xF43F, 0xAFFE);
    assert_eq!(i.mnemonic, "beq.w");
    assert_eq!(i.target, Some(BASE));
}

#[test]
fn wide_immediate_data_processing() {
    // ADD.W r0, r1, #1 (modified immediate). ThumbExpandImm with
    // i=0, imm3=0, imm8=1: control i:imm3:a = 00000, so the constant
    // is the plain byte 0x01. op=1000 (ADD), S=0, Rn=r1.
    // hw1 = 11110 0 0 1000 0 0001, hw2 = 0 000 0000 00000001.
    let i = wide(0xF101, 0x0001);
    assert_eq!(i.mnemonic, "add.w");
    assert_eq!(i.operands, "r0, r1, #0x1");

    // ORR.W r0, r1, #0xFF00: control i:imm3:a = 1:100:0 = 24, so the
    // constant is (0x80|0x7F) ROR 24 = 0xFF00. op=0010 (ORR), S=0.
    // hw1 = 11110 1 0 0010 0 0001, hw2 = 0 100 0000 01111111.
    let i = wide(0xF441, 0x407F);
    assert_eq!(i.mnemonic, "orr.w");
    assert_eq!(i.operands, "r0, r1, #0xFF00");

    // MOV.W r0, #0x80000000: ORR with Rn=pc; control 0:100:0 = 8,
    // constant 0x80 ROR 8 = 0x80000000.
    let i = wide(0xF04F, 0x4000);
    assert_eq!(i.mnemonic, "mov.w");
    assert_eq!(i.operands, "r0, #0x80000000");

    // CMP.W r1, #1: SUB (op=1101) with S=1 and Rd=pc is the test
    // alias; operands drop the destination.
    let i = wide(0xF1B1, 0x0F01);
    assert_eq!(i.mnemonic, "cmp.w");
    assert_eq!(i.operands, "r1, #0x1");

    // MOVW r0, #0x1234 (plain binary immediate): imm16 =
    // imm4:i:imm3:imm8 = 1:0:010:0x34. op5=00100 in hw1 bits 8-4,
    // imm4 in hw1 bits 3-0, Rd in hw2 bits 11-8.
    // hw1 = 11110 0 1 00100 0001, hw2 = 0 010 0000 00110100.
    let i = wide(0xF241, 0x2034);
    assert_eq!(i.mnemonic, "movw");
    assert_eq!(i.operands, "r0, #0x1234");

    // MOVT r0, #0x1234: same fields, op5=01100.
    let i = wide(0xF2C1, 0x2034);
    assert_eq!(i.mnemonic, "movt");
    assert_eq!(i.operands, "r0, #0x1234");

    // ADDW r0, r1, #0x101: imm12 = i:imm3:imm8 = 0:001:0x01, op5=00000.
    let i = wide(0xF201, 0x1001);
    assert_eq!(i.mnemonic, "addw");
    assert_eq!(i.operands, "r0, r1, #0x101");
}

#[test]
fn wide_register_data_processing() {
    // ADD.W r0, r1, r2, lsl #3 (shifted register): op=1000, S=0,
    // Rn=r1; hw2 imm3:imm2 = 000:11 = 3, type=00 (LSL), Rm=r2, Rd=r0.
    // hw1 = 11101 01 1000 0 0001, hw2 = 0 000 0000 11 00 0010.
    let i = wide(0xEB01, 0x00C2);
    assert_eq!(i.mnemonic, "add.w");
    assert_eq!(i.operands, "r0, r1, r2, lsl #3");

    // LSL.W r0, r1, #3: shifted MOV (ORR with Rn=pc, LSL #3) takes
    // the shift mnemonic.
    let i = wide(0xEA4F, 0x00C1);
    assert_eq!(i.mnemonic, "lsl.w");
    assert_eq!(i.operands, "r0, r1, #3");

    // RRX.W r0, r1: shifted MOV with type=11 (ROR) and amount 0.
    let i = wide(0xEA4F, 0x0031);
    assert_eq!(i.mnemonic, "rrx.w");
    assert_eq!(i.operands, "r0, r1");

    // LSL.W r0, r1, r2 (shift by register): hw1 Rm field = r1,
    // hw2 Rs field = r2, op3=000 (LSL), S=0, Rd=r0 (hw2 bits 11-8,
    // with hw2 bits 15-12 = 1111 and bits 7-4 = 0000).
    // hw1 = 11111 010 000 0 0001, hw2 = 1111 0000 0000 0010.
    let i = wide(0xFA01, 0xF002);
    assert_eq!(i.mnemonic, "lsl.w");
    assert_eq!(i.operands, "r0, r1, r2");

    // MOV.W r0, r2 (unshifted) and MVN.W r0, r2 form the plain moves.
    let i = wide(0xEA4F, 0x0002);
    assert_eq!(i.mnemonic, "mov.w");
    assert_eq!(i.operands, "r0, r2");
    let i = wide(0xEA6F, 0x0002);
    assert_eq!(i.mnemonic, "mvn.w");
    assert_eq!(i.operands, "r0, r2");
}

#[test]
fn wide_load_store_single() {
    // LDR.W r0, [r1, #8] (imm12): hw1 = 11111 000 1101 0001
    // (bit 7 = imm12 form, size=10 word, L=1, Rn=r1),
    // hw2 = Rt(0000) imm12(000000001000).
    let i = wide(0xF8D1, 0x0008);
    assert_eq!(i.mnemonic, "ldr.w");
    assert_eq!(i.operands, "r0, [r1, #0x8]");

    // LDRB.W r0, [r1, #8] (imm12, size=00).
    let i = wide(0xF891, 0x0008);
    assert_eq!(i.mnemonic, "ldrb.w");
    assert_eq!(i.operands, "r0, [r1, #0x8]");

    // LDR.W r0, [r1, #-8] (imm8): bit 7 clear, hw2 bits 11-8 = 1100
    // (P=1, U=0, W=0), imm8=8.
    let i = wide(0xF851, 0x0C08);
    assert_eq!(i.mnemonic, "ldr.w");
    assert_eq!(i.operands, "r0, [r1, #-0x8]");

    // LDR.W r0, [r1], #8 (post-indexed): hw2 bits 11-8 = 1011.
    let i = wide(0xF851, 0x0B08);
    assert_eq!(i.operands, "r0, [r1], #0x8");

    // LDRT.W r0, [r1, #8] (unprivileged): hw2 bits 11-8 = 1110.
    let i = wide(0xF851, 0x0E08);
    assert_eq!(i.mnemonic, "ldrt.w");
    assert_eq!(i.operands, "r0, [r1, #0x8]");

    // LDRB.W r0, [r1, r2, lsl #2] (register offset): hw2 bits 11-6
    // = 000000, imm2=2 (bits 5-4), Rm=r2.
    let i = wide(0xF811, 0x0022);
    assert_eq!(i.mnemonic, "ldrb.w");
    assert_eq!(i.operands, "r0, [r1, r2, lsl #2]");

    // LDR.W r0, [pc, #8] (literal): rip_target follows the aligned
    // PC+4 base: ((BASE+4) & !3) + 8.
    let i = wide(0xF8DF, 0x0008);
    assert_eq!(i.mnemonic, "ldr.w");
    assert_eq!(i.operands, "r0, [pc, #0x8]");
    assert_eq!(i.rip_target, Some(BASE + 4 + 8));

    // PLD [r0, #8]: LDRB imm12 with Rt=pc is the preload.
    let i = wide(0xF890, 0xF008);
    assert_eq!(i.mnemonic, "pld");
    assert_eq!(i.operands, "[r0, #0x8]");
}

#[test]
fn wide_load_store_multiple_and_dual() {
    // PUSH.W {r4, lr}: STMDB sp! = 11101 00 P=1 U=0 0 W=1 L=0 Rn=1101,
    // reglist bits 14 (lr) and 4 (r4).
    // hw1 = 11101 00100101101, hw2 = 0100000000010000.
    let i = wide(0xE92D, 0x4010);
    assert_eq!(i.mnemonic, "push.w");
    assert_eq!(i.operands, "{r4, lr}");

    // POP.W {r4, pc}: LDMIA sp! (P=0, U=1, W=1, L=1), reglist pc+r4.
    let i = wide(0xE8BD, 0x8010);
    assert_eq!(i.mnemonic, "pop.w");
    assert_eq!(i.operands, "{r4, pc}");
    assert_eq!(i.kind, InstrKind::Ret);

    // LDMIA.W r0!, {r1, r2} and STMDB.W r0!, {r1, r2} (generic forms).
    let i = wide(0xE8B0, 0x0006);
    assert_eq!(i.mnemonic, "ldmia.w");
    assert_eq!(i.operands, "r0!, {r1, r2}");
    let i = wide(0xE920, 0x0006);
    assert_eq!(i.mnemonic, "stmdb.w");
    assert_eq!(i.operands, "r0!, {r1, r2}");

    // LDRD r0, r1, [r2, #8]: hw1 = 11101 00 P=1 U=1 1 W=0 L=1 Rn=0010,
    // hw2 = Rt(0000) Rt2(0001) imm8(00000010); imm8 is scaled by 4.
    let i = wide(0xE9D2, 0x0102);
    assert_eq!(i.mnemonic, "ldrd");
    assert_eq!(i.operands, "r0, r1, [r2, #0x8]");
}

#[test]
fn wide_hints_and_unknown() {
    // NOP.W is the hint template hw1=0xF3AF, hw2=0x8000+hint.
    let i = wide(0xF3AF, 0x8000);
    assert_eq!(i.mnemonic, "nop.w");
    assert_eq!(i.kind, InstrKind::Nop);
    let i = wide(0xF3AF, 0x8001);
    assert_eq!(i.mnemonic, "yield.w");
    let i = wide(0xF3AF, 0x8003);
    assert_eq!(i.mnemonic, "wfi.w");

    // DMB sy: hw1=0xF3BF, hw2 bits 15-8 = 0x8F, type 0101 (DMB) in
    // bits 7-4, option 1111 (sy) in bits 3-0.
    let i = wide(0xF3BF, 0x8F5F);
    assert_eq!(i.mnemonic, "dmb");
    assert_eq!(i.operands, "sy");

    // MUL.W decodes (4 bytes) and the sweep stays aligned on the next
    // instruction.
    let mut bytes = 0xFB01u16.to_le_bytes().to_vec();
    bytes.extend(0xF002u16.to_le_bytes());
    bytes.extend(0xF3AFu16.to_le_bytes());
    bytes.extend(0x8000u16.to_le_bytes());
    let ins = sweep_thumb(&bytes, BASE, true);
    assert_eq!(ins.len(), 2);
    assert_eq!(ins[0].mnemonic, "mul.w");
    assert_eq!(ins[0].operands, "r0, r1, r2");
    assert_eq!(ins[0].bytes.len(), 4);
    assert_eq!(ins[1].mnemonic, "nop.w");
    assert_eq!(ins[1].addr, BASE + 4);

    // A wide prefix truncated at the end of the buffer is one
    // trailing .inst, not a 2-byte decode of its first halfword.
    let ins = sweep_thumb(&[0x00, 0xF0, 0x00], BASE, true);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, ".inst");
    assert_eq!(ins[0].bytes.len(), 3);
}

#[test]
fn wide_big_endian() {
    // LDR.W r0, [r1, #8] with each halfword stored big-endian.
    let ins = sweep_thumb(&[0xF8, 0xD1, 0x00, 0x08], BASE, false);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, "ldr.w");
    assert_eq!(ins[0].operands, "r0, [r1, #0x8]");
    assert_eq!(ins[0].bytes.len(), 4);
}

#[test]
fn wide_at_unaligned_base() {
    // Branch targets are PC+4 based at any address: BL to self at
    // BASE+2 still targets itself.
    let i = wide_at(0xF7FF, 0xFFFE, BASE + 2);
    assert_eq!(i.target, Some(BASE + 2));
}
