//! Unit tests moved from `src/isa/{x86_64,i8086,aarch64,arm32,riscv}.rs`.
//!
//! Everything goes through the public functions
//! (`decompilation_craft::isa::<module>::{decode,linear_sweep,sweep,
//! sweep_thumb,to_att,canonical_reg}`). The private helpers the
//! originals used were `decode_word` in `aarch64` and `arm32`,
//! `decode_thumb` in `arm32`, and `decode` in `riscv`; for each, a
//! public-sweep shim with the same signature is defined in the
//! module below (one little-endian word/halfword sweeps to the same
//! instruction; undecodable inputs sweep to `.inst` where the
//! private helper returned `None`, a case no moved test relies on),
//! so no item had to be widened to `pub` and every test body is
//! preserved verbatim.

mod x86_64 {
    use decompilation_craft::isa::x86_64::{Decoded, canonical_reg, decode, linear_sweep, to_att};
    use decompilation_craft::model::InstrKind;

    fn d(hex: &str) -> Decoded {
        let bytes: Vec<u8> = hex
            .split_whitespace()
            .map(|h| u8::from_str_radix(h, 16).unwrap())
            .collect();
        decode(&bytes, 0x401000).expect("decode")
    }

    #[test]
    fn prologue_and_epilogue() {
        assert_eq!(d("55").mnemonic, "push");
        assert_eq!(d("55").operands, "rbp");
        let m = d("48 89 e5");
        assert_eq!(
            (m.mnemonic.as_str(), m.operands.as_str()),
            ("mov", "rbp, rsp")
        );
        let s = d("48 83 ec 48");
        assert_eq!(
            (s.mnemonic.as_str(), s.operands.as_str()),
            ("sub", "rsp, 0x48")
        );
        assert_eq!(d("c9").mnemonic, "leave");
        assert_eq!(d("c3").kind, InstrKind::Ret);
    }

    #[test]
    fn stack_slots_and_args() {
        let m = d("89 7d e8");
        // disp8 0xe8 as i8 is -24; fmt_imm renders values outside -9..=9 in
        // hex, hence -0x18 (cf. -96 -> -0x60 for the disp32 case below).
        assert_eq!(m.operands, "[rbp-0x18], edi");
        let m = d("48 8b 45 f8");
        assert_eq!(m.operands, "rax, [rbp-8]");
        let m = d("48 89 b5 a0 ff ff ff");
        assert_eq!(m.operands, "[rbp-96], rsi".replace("96", "0x60"));
    }

    #[test]
    fn calls_jumps_lea() {
        let c = d("e8 00 00 00 00");
        assert_eq!(c.mnemonic, "call");
        assert_eq!(c.target, Some(0x401005));
        assert_eq!(c.kind, InstrKind::Call);
        let j = d("74 05");
        assert_eq!(j.mnemonic, "jz");
        assert_eq!(j.target, Some(0x401007));
        let lea = d("48 8d 35 00 10 00 00");
        assert_eq!(lea.mnemonic, "lea");
        assert_eq!(lea.rip_target, Some(0x402007));
        let f3 = d("f3 0f 1e fa");
        assert_eq!(f3.mnemonic, "endbr64");
        assert_eq!(f3.len, 4);
    }

    #[test]
    fn rip_relative_and_syscall() {
        let m = d("ff 15 00 20 00 00");
        assert_eq!(m.mnemonic, "call");
        assert_eq!(m.rip_target, Some(0x403006));
        assert_eq!(d("0f 05").mnemonic, "syscall");
    }

    #[test]
    fn sweep_recovers() {
        let ins = linear_sweep(&[0x55, 0x48, 0x89, 0xe5, 0x90, 0xc3], 0x1000);
        assert_eq!(ins.len(), 4);
        assert_eq!(ins[3].mnemonic, "ret");
    }

    #[test]
    fn canonical_names() {
        assert_eq!(canonical_reg("eax"), "rax");
        assert_eq!(canonical_reg("sil"), "rsi");
        assert_eq!(canonical_reg("r8d"), "r8");
        assert_eq!(canonical_reg("ah"), "rax");
        assert_eq!(canonical_reg("rip"), "rip");
    }

    #[test]
    fn att_syntax_basic() {
        let p = d("55");
        let (m, o) = to_att(&p.mnemonic, &p.operands);
        assert_eq!((m.as_str(), o.as_str()), ("pushq", "%rbp"));

        let m2 = d("48 89 e5");
        let (m, o) = to_att(&m2.mnemonic, &m2.operands);
        assert_eq!((m.as_str(), o.as_str()), ("movq", "%rsp, %rbp"));

        let s = d("48 83 ec 48");
        let (m, o) = to_att(&s.mnemonic, &s.operands);
        assert_eq!((m.as_str(), o.as_str()), ("subq", "$0x48, %rsp"));

        let c = d("e8 00 00 00 00");
        let (m, o) = to_att(&c.mnemonic, &c.operands);
        assert_eq!((m.as_str(), o.as_str()), ("call", "0x401005"));
    }
}

mod i8086 {
    use decompilation_craft::isa::i8086::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one(bytes: &[u8]) -> Instruction {
        let v = sweep(bytes, 0x100);
        assert_eq!(v.len(), 1, "expected one instruction: {v:?}");
        v.into_iter().next().unwrap()
    }

    #[test]
    fn mov_ax_imm_and_int21h() {
        let v = sweep(&[0xB8, 0x00, 0x4C, 0xCD, 0x21], 0x100);
        assert_eq!(v.len(), 2);
        assert_eq!(
            (v[0].mnemonic.as_str(), v[0].operands.as_str()),
            ("mov", "ax, 0x4C00")
        );
        assert_eq!(v[0].bytes, [0xB8, 0x00, 0x4C]);
        assert_eq!(
            (v[1].mnemonic.as_str(), v[1].operands.as_str()),
            ("int", "0x21")
        );
        assert_eq!(v[1].addr, 0x103);
    }

    #[test]
    fn xor_ax_ax() {
        let i = one(&[0x31, 0xC0]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("xor", "ax, ax")
        );
    }

    #[test]
    fn ret_only() {
        let i = one(&[0xC3]);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
    }

    #[test]
    fn jmp_self() {
        let i = one(&[0xEB, 0xFE]);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x100));
        assert_eq!(i.operands, "0x100");
    }

    #[test]
    fn push_pop_and_mem_mov() {
        assert_eq!(one(&[0x50]).operands, "ax");
        assert_eq!(one(&[0x50]).mnemonic, "push");
        assert_eq!(one(&[0x58]).mnemonic, "pop");
        let i = one(&[0x89, 0x07]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "[bx], ax")
        );
        let i = one(&[0x8B, 0x07]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "ax, [bx]")
        );
    }

    #[test]
    fn alu_imm_shift_and_mul() {
        let i = one(&[0x83, 0xC0, 0x05]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("add", "ax, 5"));
        let i = one(&[0xD1, 0xE0]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("shl", "ax, 1"));
        let i = one(&[0xF7, 0xE2]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("mul", "dx"));
    }

    #[test]
    fn rep_movsb_and_prefix() {
        let i = one(&[0xF3, 0xA4]);
        assert_eq!(i.mnemonic, "rep movsb");
        assert_eq!(i.bytes, [0xF3, 0xA4]);
        let i = one(&[0x26, 0x8B, 0x07]);
        assert_eq!(i.operands, "ax, es:[bx]");
    }

    #[test]
    fn unknown_is_db() {
        let i = one(&[0x63]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("db", "63"));
    }
}

mod aarch64 {
    use decompilation_craft::isa::aarch64::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Public-sweep equivalent of the private `decode_word`: one
    // little-endian word sweeps to the same instruction (a word
    // `decode_word` would reject sweeps to `.inst` instead of
    // `None`; no test here relies on the `None` case).
    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        sweep(&word.to_le_bytes(), addr, true).into_iter().next()
    }

    fn w(word: u32) -> Vec<u8> {
        word.to_le_bytes().to_vec()
    }

    #[test]
    fn common_instructions() {
        let ins = decode_word(0xd65f_03c0, 0x400000).unwrap();
        assert_eq!(ins.mnemonic, "ret");
        assert_eq!(ins.kind, InstrKind::Ret);
        let ins = decode_word(0xd280_0020, 0x400000).unwrap(); // movz x0, #1
        assert_eq!(ins.operands, "x0, #0x1");
        let ins = decode_word(0x9100_8020, 0x400000).unwrap(); // add x0, x1, #0x20 -> check fields
        assert_eq!(ins.mnemonic, "add");
        // 0xF9400420: size=11, 111001, load, imm12=1 scaled by 8 = 8, Rn=x1, Rt=x0.
        let ins = decode_word(0xf940_0420, 0x400000).unwrap(); // ldr x0, [x1, #8]
        assert_eq!(ins.mnemonic, "ldr");
        assert_eq!(ins.operands, "x0, [x1, #8]");
        let ins = decode_word(0x9400_0001, 0x400000).unwrap(); // bl +4
        assert_eq!(ins.mnemonic, "bl");
        assert_eq!(ins.target, Some(0x400004));
        // 0xA9BF7BFD: 64-bit STP, mode bits 25-23 = 011 (pre-index), imm7 = -2
        // scaled by 8 = -16 (fmt_imm prints -0x10), Rt2=x30, Rn=sp, Rt=x29.
        let ins = decode_word(0xa9bf_7bfd, 0x400000).unwrap(); // stp x29, x30, [sp, #-16]!
        assert_eq!(ins.mnemonic, "stp");
        assert_eq!(ins.operands, "x29, x30, [sp, #-0x10]!");
        // 0xF1000420: sf=1, op=1 (sub), S=1, 10001, sh=0, imm12=1, Rn=x1, Rd=x0
        // (Rd != 31, so not the cmp alias) => subs x0, x1, #1.
        let ins = decode_word(0xf100_0420, 0x400000).unwrap();
        assert_eq!(ins.mnemonic, "subs");
        assert_eq!(ins.operands, "x0, x1, 1");
    }

    #[test]
    fn sweep_stays_aligned() {
        let mut bytes = w(0xd503_201f);
        bytes.extend(w(0xdead_beef));
        bytes.extend(w(0xd65f_03c0));
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 3);
        assert_eq!(ins[0].mnemonic, "nop");
        assert_eq!(ins[1].mnemonic, ".inst");
        assert_eq!(ins[2].mnemonic, "ret");
    }
}

mod arm32 {
    use decompilation_craft::isa::arm32::{sweep, sweep_thumb};
    use decompilation_craft::model::{InstrKind, Instruction};

    // Public-sweep equivalents of the private `decode_word` /
    // `decode_thumb`: one little-endian word/halfword sweeps to
    // the same instruction (an undecodable one sweeps to `.inst`
    // instead of `None`; no test here relies on the `None` case).
    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        sweep(&word.to_le_bytes(), addr, true).into_iter().next()
    }

    fn decode_thumb(word: u16, addr: u64) -> Option<Instruction> {
        sweep_thumb(&word.to_le_bytes(), addr, true)
            .into_iter()
            .next()
    }

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    fn t(word: u16) -> Instruction {
        decode_thumb(word, 0x1000).unwrap()
    }

    #[test]
    fn common_a32() {
        let i = d(0xe3a0_0001); // mov r0, #1
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r0, #0x1");
        let i = d(0xe280_0001); // add r0, r0, #1
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r0, r0, #0x1");
        let i = d(0xe082_1003); // add r1, r2, r3
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");
        let i = d(0xe591_0004); // ldr r0, [r1, #4]
        assert_eq!(i.mnemonic, "ldr");
        assert_eq!(i.operands, "r0, [r1, #0x4]");
        let i = d(0xe92d_4010); // push {r4, lr}
        assert_eq!(i.mnemonic, "push");
        assert_eq!(i.operands, "{r4, lr}");
        let i = d(0xe8bd_8010); // pop {r4, pc}
        assert_eq!(i.mnemonic, "pop");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = d(0xe12f_ff1e); // bx lr
        assert_eq!(i.mnemonic, "bx");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = d(0xea00_0000); // b +8
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.target, Some(0x1008));
        let i = d(0xeb00_0000); // bl +8
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn a32_big_endian_sweep() {
        let ins = sweep(&[0xe3, 0xa0, 0x00, 0x01], 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "mov");
        assert_eq!(ins[0].bytes, vec![0xe3, 0xa0, 0x00, 0x01]);
    }

    #[test]
    fn common_thumb() {
        let i = t(0x2001); // movs r0, #1
        assert_eq!(i.mnemonic, "movs");
        assert_eq!(i.operands, "r0, #0x1");
        let i = t(0x2801); // cmp r0, #1
        assert_eq!(i.mnemonic, "cmp");
        let i = t(0x3001); // adds r0, r0, #1
        assert_eq!(i.mnemonic, "adds");
        let i = t(0xb510); // push {r4, lr}
        assert_eq!(i.mnemonic, "push");
        assert_eq!(i.operands, "{r4, lr}");
        let i = t(0xbd10); // pop {r4, pc}
        assert_eq!(i.mnemonic, "pop");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = t(0xd0fe); // beq .
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x1000));
        let i = t(0xe7fe); // b .
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.target, Some(0x1000));
        let i = t(0x4770); // bx lr
        assert_eq!(i.mnemonic, "bx");
        assert_eq!(i.kind, InstrKind::Ret);
        // bl +0: F000 F800
        let mut bytes = 0xf000u16.to_le_bytes().to_vec();
        bytes.extend(0xf800u16.to_le_bytes());
        let ins = sweep_thumb(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "bl");
        assert_eq!(ins[0].target, Some(0x1004));
        assert_eq!(ins[0].bytes.len(), 4);
    }

    #[test]
    fn a32_mul_extra_svc_nop() {
        let i = d(0xe000_0291); // mul r0, r1, r2
        assert_eq!(i.mnemonic, "mul");
        assert_eq!(i.operands, "r0, r1, r2");
        let i = d(0xe020_3291); // mla r0, r1, r2, r3
        assert_eq!(i.mnemonic, "mla");
        assert_eq!(i.operands, "r0, r1, r2, r3");
        let i = d(0xe081_0293); // umull r0, r1, r3, r2
        assert_eq!(i.mnemonic, "umull");
        assert_eq!(i.operands, "r0, r1, r3, r2");
        let i = d(0xe1c1_00b4); // strh r0, [r1, #4]
        assert_eq!(i.mnemonic, "strh");
        assert_eq!(i.operands, "r0, [r1, #0x4]");
        let i = d(0xe191_00d2); // ldrsb r0, [r1, r2] (P=1 pre-indexed reg offset)
        assert_eq!(i.mnemonic, "ldrsb");
        assert_eq!(i.operands, "r0, [r1, r2]");
        let i = d(0xe1c2_00d8); // ldrd r0, r1, [r2, #8]
        assert_eq!(i.mnemonic, "ldrd");
        assert_eq!(i.operands, "r0, r1, [r2, #0x8]");
        let i = d(0xef12_3456); // svc #0x123456
        assert_eq!(i.mnemonic, "svc");
        assert_eq!(i.operands, "#0x123456");
        let i = d(0xe320_f000); // hint-space nop
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        let i = d(0xe1a0_0000); // mov r0, r0
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        let i = d(0x23a0_0001); // movcs r0, #1
        assert_eq!(i.mnemonic, "movcs");
        let i = d(0xe310_0001); // tst r0, #1
        assert_eq!(i.mnemonic, "tst");
        assert_eq!(i.operands, "r0, #0x1");
        let i = d(0xe4d1_2003); // ldrb r2, [r1], #3
        assert_eq!(i.mnemonic, "ldrb");
        assert_eq!(i.operands, "r2, [r1], #0x3");
        // Undecodable word stays a 4-byte .inst.
        let ins = sweep(&[0xff, 0xff, 0xff, 0xff], 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 4);
        // Trailing partial word is bounds-safe `db`.
        let ins = sweep(&[0x01, 0x00], 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "db");
    }

    #[test]
    fn thumb_load_store_and_alu() {
        let i = t(0x4801); // ldr r0, [pc, #4]
        assert_eq!(i.mnemonic, "ldr");
        assert_eq!(i.operands, "r0, [pc, #0x4]");
        assert_eq!(i.rip_target, Some(0x1008));
        let i = t(0x7888); // ldrb r0, [r1, #2]
        assert_eq!(i.mnemonic, "ldrb");
        assert_eq!(i.operands, "r0, [r1, #0x2]");
        let i = t(0x8053); // strh r3, [r2, #2]
        assert_eq!(i.mnemonic, "strh");
        assert_eq!(i.operands, "r3, [r2, #0x2]");
        let i = t(0x5888); // ldr r0, [r1, r2]
        assert_eq!(i.mnemonic, "ldr");
        assert_eq!(i.operands, "r0, [r1, r2]");
        let i = t(0x9902); // ldr r1, [sp, #8]
        assert_eq!(i.mnemonic, "ldr");
        assert_eq!(i.operands, "r1, [sp, #0x8]");
        let i = t(0x4088); // lsls r0, r1
        assert_eq!(i.mnemonic, "lsls");
        assert_eq!(i.operands, "r0, r1");
        let i = t(0xb002); // add sp, #8
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "sp, #0x8");
        let i = t(0xc905); // ldm r1!, {r0, r2}
        assert_eq!(i.mnemonic, "ldm");
        assert_eq!(i.operands, "r1!, {r0, r2}");
    }
}

mod riscv {
    use decompilation_craft::isa::riscv::sweep;
    use decompilation_craft::model::Instruction;

    // Public-sweep equivalent of the private `decode`: one
    // little-endian word sweeps to the same instruction (a word
    // `decode` would reject sweeps to `.inst` instead of `None`;
    // no test here relies on the `None` case).
    fn decode(word: u32, addr: u64, is64: bool) -> Option<Instruction> {
        sweep(&word.to_le_bytes(), addr, is64).into_iter().next()
    }

    fn d(word: u32) -> Instruction {
        decode(word, 0x10000, true).unwrap()
    }

    #[test]
    fn common_riscv() {
        assert_eq!(d(0x0000_0013).mnemonic, "nop");
        let i = d(0xfe010113); // addi sp, sp, -0x20 (typical prologue)
        assert_eq!(i.mnemonic, "addi");
        assert!(i.operands.contains("sp"), "{}", i.operands);
        let i = d(0x00008067); // jalr zero, ra, 0  -> ret encoding shape
        assert_eq!(i.mnemonic, "jalr");
        let i = d(0x00100073); // ebreak
        assert_eq!(i.mnemonic, "ebreak");
        let i = d(0x02a60633); // mul a2, a2, a0? funct7=1 mul-ish
        assert_eq!(i.mnemonic, "mul");
    }

    #[test]
    fn jal_target() {
        // jal ra, +0x10 : imm encoding for 16 -> bits set accordingly.
        let ins = decode(0x010000ef, 0x10000, true).unwrap();
        assert_eq!(ins.mnemonic, "jal");
        assert_eq!(ins.target, Some(0x10010));
    }
}
