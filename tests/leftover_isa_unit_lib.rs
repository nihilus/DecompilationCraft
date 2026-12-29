//! Leftover unit tests moved from the `#[cfg(test)]` modules of ISA
//! decoders that landed after the main `*_unit_lib.rs` migration wave
//! (see final-sweep report): `src/isa/{vb_pcode, bpf, cp1600, cr16, dalvik, data, hcs08, hcs12, hppa, i8048, i8051, i8085, ia64, loongarch, m6502, m6800, m8c, mcs96, msp430, nanomips, nds32, pic, s390x, sparc, z80}.rs`.
//!
//! Bodies are verbatim from the in-source test modules, with
//! `use super::*;` replaced by a glob import of the public module
//! (`decompilation_craft::isa::<stem>::*`) and `crate::` rewritten to
//! `decompilation_craft::`. Private items the bodies reference were
//! widened to `pub` in their `src/isa/<stem>.rs` files (listed in the
//! sweep report); no assertion was changed.

mod vb_pcode_tests {
    use decompilation_craft::isa::vb_pcode::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::vb_pcode::*; replaced by the pub import above)

    #[test]
    fn decodes_common_opcodes() {
        // LitStr 0x1234, BranchFVar: 0x5C is BranchFVar (2 operand bytes)
        // per the VB opcode audit; it was named EndProc before the audit.
        let bytes = [0x1B, 0x34, 0x12, 0x5C, 0x00, 0x00];
        let ins = sweep(&bytes, 0x1000);
        assert_eq!(ins[0].mnemonic, "LitStr");
        assert_eq!(ins[0].operands, "0x1234");
        assert_eq!(ins[1].mnemonic, "BranchFVar");
        assert_eq!(ins.len(), 2);
    }

    #[test]
    fn decodes_branches() {
        let bytes = [0x1C, 0x02, 0x00, 0x00, 0x00];
        let ins = sweep(&bytes, 0x100);
        assert_eq!(ins[0].mnemonic, "BranchF");
        assert_eq!(ins[0].kind, InstrKind::CondJump);
        assert!(ins[0].target.is_some());
    }

    #[test]
    fn decodes_lead_prefix() {
        // FE 3E 05 00 => Lead1 LitI2 0x0005
        let bytes = [0xFE, 0x3E, 0x05, 0x00, 0x5C];
        let ins = sweep(&bytes, 0);
        assert_eq!(ins[0].mnemonic, "LitI2");
        assert_eq!(ins[0].operands, "0x0005");
    }
}

mod bpf_tests {
    use decompilation_craft::isa::bpf::*;

    // (use decompilation_craft::isa::bpf::*; replaced by the pub import above)
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, true).into_iter().next().unwrap()
    }

    #[test]
    fn exit_and_mov() {
        let i = one(&[0x95, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "exit");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.bytes.len(), 8);

        let i = one(&[0xb7, 0x01, 0, 0, 0x2a, 0, 0, 0]);
        assert_eq!(i.mnemonic, "mov64");
        assert_eq!(i.operands, "r1, 0x2A");

        let i = one(&[0xbf, 0x21, 0, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "mov64");
        assert_eq!(i.operands, "r1, r2");

        let i = one(&[0x04, 0x01, 0, 0, 1, 0, 0, 0]);
        assert_eq!(i.mnemonic, "add32");
        assert_eq!(i.operands, "w1, 1");
    }

    #[test]
    fn lddw_consumes_two_slots() {
        // Slot 1 imm32 = 0x12345678, slot 2 imm32 = -1 (the high half).
        let mut bytes = vec![0x18, 0x01, 0, 0, 0x78, 0x56, 0x34, 0x12];
        bytes.extend([0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        let all = sweep(&bytes, 0x1000, true);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].mnemonic, "lddw");
        assert_eq!(all[0].bytes.len(), 16);
        assert_eq!(all[0].operands, "r1, 0xFFFFFFFF12345678");
    }

    #[test]
    fn loads_stores() {
        let i = one(&[0x61, 0x21, 8, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "ldx");
        assert_eq!(i.operands, "r1, *(u32 *)(r2+8)");

        let i = one(&[0x62, 0x01, 0xf8, 0xff, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(i.mnemonic, "st");
        assert_eq!(i.operands, "*(u32 *)(r1-8), 0x11223344");

        let i = one(&[0x7b, 0x21, 0, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "stx");
        assert_eq!(i.operands, "*(u64 *)(r1+0), r2");

        let i = one(&[0x91, 0x21, 0, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "ldxsx");
        assert_eq!(i.operands, "r1, *(s8 *)(r2+0)");

        let i = one(&[0xc3, 0x21, 0, 0, 1, 0, 0, 0]);
        assert_eq!(i.mnemonic, "atomic_add32");
        assert_eq!(i.operands, "*(u32 *)(r1+0), r2 (fetch)");
    }

    #[test]
    fn jumps_and_call() {
        let i = one(&[0x15, 0x01, 2, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "jeq");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1018));
        assert_eq!(i.operands, "r1, 0, 0x1018");

        let i = one(&[0x05, 0, 1, 0, 0, 0, 0, 0]);
        assert_eq!(i.mnemonic, "ja");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1010));

        let i = one(&[0x85, 0, 0, 0, 5, 0, 0, 0]);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "#5");
        assert_eq!(i.target, None);

        let i = one(&[0x85, 0x10, 0, 0, 2, 0, 0, 0]);
        assert_eq!(i.operands, "0x1018");
        assert_eq!(i.target, Some(0x1018));
    }

    #[test]
    fn endian_conversions_and_be_stream() {
        let i = one(&[0xd4, 0x01, 0, 0, 16, 0, 0, 0]);
        assert_eq!(i.mnemonic, "le16");
        assert_eq!(i.operands, "w1");

        let i = one(&[0xd7, 0x01, 0, 0, 0xc0, 0xff, 0xff, 0xff]);
        assert_eq!(i.mnemonic, "be64");
        assert_eq!(i.operands, "r1");

        let be = sweep(&[0xb7, 0x01, 0, 0, 0, 0, 0, 0x2a], 0x1000, false);
        assert_eq!(be[0].operands, "r1, 0x2A");
    }

    #[test]
    fn classic_and_resync() {
        let i = one(&[0x20, 0, 0, 0, 12, 0, 0, 0]);
        assert_eq!(i.mnemonic, "ldabsw");
        assert_eq!(i.operands, "0xC");

        let i = one(&[0x00, 0, 0, 0, 0x2a, 0, 0, 0]);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "A, 0x2A");

        let mut bytes = vec![0xff; 8];
        bytes.extend([0x95, 0, 0, 0, 0, 0, 0, 0]);
        let all = sweep(&bytes, 0x1000, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, ".inst");
        assert_eq!(all[1].mnemonic, "exit");

        let tail = sweep(&[0x95, 0, 0], 0x1000, true);
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].mnemonic, ".inst");
        assert_eq!(tail[0].bytes.len(), 3);
    }
}

mod cp1600_tests {
    use decompilation_craft::isa::cp1600::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::cp1600::*; replaced by the pub import above)

    fn words(ws: &[u16], le: bool, base: u64) -> Vec<Instruction> {
        let mut bytes = Vec::new();
        for w in ws {
            bytes.extend_from_slice(&if le { w.to_le_bytes() } else { w.to_be_bytes() });
        }
        sweep(&bytes, base, le)
    }

    fn one(word: u16) -> Instruction {
        words(&[word], true, 0x1000).into_iter().next().unwrap()
    }

    #[test]
    fn control_and_single_register() {
        // hlt is decle 0x000; the ignored top six bits may be set
        // (0xFC00 storage word still decodes as hlt - see header).
        let i = one(0x0000);
        assert_eq!(i.mnemonic, "hlt");
        assert_eq!(i.operands, "");
        assert_eq!(one(0xFC00).mnemonic, "hlt");
        // incr r0: 0000 001 000 = 0x008; decr r7 = 0x017
        assert_eq!(one(0x008).mnemonic, "incr");
        assert_eq!(one(0x008).operands, "r0");
        let i = one(0x017);
        assert_eq!(i.mnemonic, "decr");
        assert_eq!(i.operands, "r7");
        // adcr r3: 0000 101 011 = 0x02B
        let i = one(0x02B);
        assert_eq!(i.mnemonic, "adcr");
        assert_eq!(i.operands, "r3");
        // nop 0x034
        let i = one(0x034);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
    }

    #[test]
    fn shifts_swap_rlc_rrc() {
        // swap r0 (x1): 0001 000 0 00 = 0x040; by two sets bit2: 0x044
        let i = one(0x040);
        assert_eq!(i.mnemonic, "swap");
        assert_eq!(i.operands, "r0");
        let i = one(0x044);
        assert_eq!(i.mnemonic, "swap");
        assert_eq!(i.operands, "r0, 2");
        // sll r1, 2 (the shl of the sketch): 0001 001 1 01 = 0x04D
        let i = one(0x04D);
        assert_eq!(i.mnemonic, "sll");
        assert_eq!(i.operands, "r1, 2");
        // rlc r0 (rol): 0001 010 0 00 = 0x050; rrc r2: 0x070|2 = 0x072
        assert_eq!(one(0x050).mnemonic, "rlc");
        let i = one(0x072);
        assert_eq!(i.mnemonic, "rrc");
        assert_eq!(i.operands, "r2");
        // slr r3: 0001 100 0 11 = 0x063
        let i = one(0x063);
        assert_eq!(i.mnemonic, "slr");
        assert_eq!(i.operands, "r3");
    }

    #[test]
    fn register_register_and_aliases() {
        // movr r1, r0: 0010<<6 | 1<<3 | 0 = 0x088 (src, dst order)
        let i = one(0x088);
        assert_eq!(i.mnemonic, "movr");
        assert_eq!(i.operands, "r1, r0");
        // addr r1, r0: 0x0C0 | 1<<3 = 0x0C8
        let i = one(0x0C8);
        assert_eq!(i.mnemonic, "addr");
        assert_eq!(i.operands, "r1, r0");
        // cmpr r0, r7: 0x140 - no store, no alias
        let i = one(0x147);
        assert_eq!(i.mnemonic, "cmpr");
        assert_eq!(i.operands, "r0, r7");
        assert_eq!(i.kind, InstrKind::Normal);
        // tstr alias: movr r2, r2 = 0x080 | 2<<3 | 2 = 0x092
        let i = one(0x092);
        assert_eq!(i.mnemonic, "tstr");
        assert_eq!(i.operands, "r2");
        // jr alias: movr r5, r7 = 0x080 | 5<<3 | 7 = 0x0AF (a return
        // when the source is the link register r4/r5/r6; there is
        // no ret decle)
        let i = one(0x0AF);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.operands, "r5");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        // clrr alias: xorr r3, r3 = 0x1C0 | 3<<3 | 3 = 0x1DB
        let i = one(0x1DB);
        assert_eq!(i.mnemonic, "clrr");
        assert_eq!(i.operands, "r3");
    }

    #[test]
    fn branches_forward_backward() {
        let at = 0x1000u64;
        // b +3 at 0x1000: decle 0x200, disp word 3 ->
        // target = addr + 4 + 2*3 = 0x100A (2 decles = addr+4)
        let out = words(&[0x200, 0x003], true, at);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "b");
        assert_eq!(out[0].target, Some(0x100A));
        assert_eq!(out[0].kind, InstrKind::Jump);
        assert_eq!(out[0].bytes.len(), 4);
        // bc +0: decle 0x201, disp 0 -> next instruction 0x1004
        let out = words(&[0x201, 0x000], true, at);
        assert_eq!(out[0].mnemonic, "bc");
        assert_eq!(out[0].target, Some(0x1004));
        assert_eq!(out[0].kind, InstrKind::CondJump);
        // beq backward 5: decle 0x224 (z=1, cond 4), disp 5 ->
        // target = addr + 2 - 2*5 = 0x0FF8
        let out = words(&[0x224, 0x005], true, at);
        assert_eq!(out[0].mnemonic, "beq");
        assert_eq!(out[0].target, Some(0x0FF8));
        assert_eq!(out[0].kind, InstrKind::CondJump);
        // bneq (sketch's bne) backward 2: decle 0x22C, disp 2 ->
        // target = addr + 2 - 2*2 = 0xFFE
        let out = words(&[0x22C, 0x002], true, at);
        assert_eq!(out[0].mnemonic, "bneq");
        assert_eq!(out[0].target, Some(0xFFE));
        // blt forward 1: 0x205; bge backward 1: 0x22D
        let out = words(&[0x205, 0x001], true, at);
        assert_eq!(out[0].mnemonic, "blt");
        assert_eq!(out[0].target, Some(0x1006));
        let out = words(&[0x22D, 0x001], true, at);
        assert_eq!(out[0].mnemonic, "bge");
        assert_eq!(out[0].target, Some(0x1000));
        assert_eq!(out[0].kind, InstrKind::CondJump);
    }

    #[test]
    fn jumps_and_jsr_three_decles() {
        // jsr r5, word address 0x1234 at base 0: decle1 0x004,
        // decle2 bb=1 (r5)<<8 | addr15-10 (0x1234>>10 = 4)<<2 | ii=0
        // = 0x110, decle3 0x1234 & 0x3FF = 0x234. Target reported
        // as base + 2*0x1234 = 0x2468.
        let out = words(&[0x004, 0x110, 0x234], true, 0);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "jsr");
        assert_eq!(out[0].operands, "r5, 0x2468");
        assert_eq!(out[0].target, Some(0x2468));
        assert_eq!(out[0].kind, InstrKind::Call);
        assert_eq!(out[0].bytes.len(), 6);
        // j word 5 at base 0: decle2 bb=3<<8 = 0x300, decle3 = 5
        let out = words(&[0x004, 0x300, 0x005], true, 0);
        assert_eq!(out[0].mnemonic, "j");
        assert_eq!(out[0].target, Some(0xA));
        assert_eq!(out[0].kind, InstrKind::Jump);
        // reserved ii=3: decle2 = 3<<8 | 3 = 0x303 -> .inst width 2
        let out = words(&[0x004, 0x303, 0x000], true, 0);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
    }

    #[test]
    fn memory_modes() {
        // mvii #0x0123, r0: 1 010 111 000 = 0x2B8, imm word 0x0123
        // (the Intellivision-wiki Immediate Mode example)
        let out = words(&[0x2B8, 0x0123], true, 0x1000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "mvii");
        assert_eq!(out[0].operands, "#0x0123, r0");
        assert_eq!(out[0].bytes.len(), 4);
        // addi #0x10, r2: 1 011 111 010 = 0x2FA, imm 0x0010
        let out = words(&[0x2FA, 0x0010], true, 0x1000);
        assert_eq!(out[0].mnemonic, "addi");
        assert_eq!(out[0].operands, "#0x0010, r2");
        // mvi direct r1 from 0x200: 1 010 000 001 = 0x281, addr word
        let out = words(&[0x281, 0x0200], true, 0x1000);
        assert_eq!(out[0].mnemonic, "mvi");
        assert_eq!(out[0].operands, "0x200, r1");
        // mvo direct: 1 001 000 000 = 0x240, source register first
        let out = words(&[0x240, 0x0200], true, 0x1000);
        assert_eq!(out[0].mnemonic, "mvo");
        assert_eq!(out[0].operands, "r0, 0x200");
        // mvi@ through r4 (auto-incrementing pointer): mode 4 ->
        // 0x280 | 4<<3 | 1 = 0x2A1, one decle, operands @r4, r1
        let i = one(0x2A1);
        assert_eq!(i.mnemonic, "mvi@");
        assert_eq!(i.operands, "@r4, r1");
        assert_eq!(i.bytes.len(), 2);
        // pshr r0: mvo mode 6 = 0x270; pulr r1: mvi mode 6 = 0x2B1
        let i = one(0x270);
        assert_eq!(i.mnemonic, "pshr");
        assert_eq!(i.operands, "r0");
        let i = one(0x2B1);
        assert_eq!(i.mnemonic, "pulr");
        assert_eq!(i.operands, "r1");
        // mvoi r0 at 0x1000 overwrites word at 0x1002: 0x278 + value
        let out = words(&[0x278, 0xBEEF], true, 0x1000);
        assert_eq!(out[0].mnemonic, "mvoi");
        assert_eq!(out[0].operands, "r0, 0x1002");
        assert_eq!(out[0].bytes.len(), 4);
    }

    #[test]
    fn truncated_big_endian_and_stride() {
        // truncated mvii (immediate word missing) -> .inst width 2
        let out = words(&[0x2B8], true, 0x1000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
        assert_eq!(out[0].operands, "B802"); // stored LE bytes B8 02
        // truncated branch (displacement missing) -> .inst width 2
        let out = words(&[0x200], true, 0x1000);
        assert_eq!(out[0].mnemonic, ".inst");
        // big-endian words (the .bin ROM layout): mvii #0x0123, r0
        let out = words(&[0x2B8, 0x0123], false, 0x1000);
        assert_eq!(out[0].mnemonic, "mvii");
        assert_eq!(out[0].operands, "#0x0123, r0");
        // stride: hlt then incr r0 at successive decles
        let out = words(&[0x000, 0x008], true, 0x1000);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].addr, 0x1002);
        assert_eq!(out[1].mnemonic, "incr");
        // lone trailing byte
        let out = sweep(&[0x00], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod cr16_tests {
    use decompilation_craft::isa::cr16::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::cr16::*; replaced by the pub import above)

    fn d(word: u16) -> Instruction {
        sweep(&word.to_le_bytes(), 0x1000, true)[0].clone()
    }

    fn d2(w1: u16, w2: u16) -> Instruction {
        let mut b = w1.to_le_bytes().to_vec();
        b.extend_from_slice(&w2.to_le_bytes());
        sweep(&b, 0x1000, true)[0].clone()
    }

    #[test]
    fn common_cr16() {
        assert_eq!(d(0x0200).mnemonic, "nop");
        assert_eq!(d(0x79fe).kind, InstrKind::Ret); // retx
        assert_eq!(d(0x7dde).mnemonic, "di");
        assert_eq!(d(0x7dfe).mnemonic, "ei");
        // movw r1, r2: 01 1 1100 0010 0001 1 (reg form, bit0 = 1).
        let i = d(0x7843);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("movw", "r1, r2")
        );
        // movb #-2, r3: 00 0 1100 0011 11110 (short imm5).
        let i = d(0x187e);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("movb", "-2, r3")
        );
        // addw #0x1234, r1: medium form, low5 = 10001, imm16 word follows.
        let i = d2(0x2031, 0x1234);
        assert_eq!(i.mnemonic, "addw");
        assert_eq!(i.operands, "0x1234, r1");
        assert_eq!(i.bytes.len(), 4);
        // subb r4, r5: 01 0 1111 0101 0100 1.
        let i = d(0x5ea9);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("subb", "r4, r5")
        );
        // cmpw #5, r6: 00 1 0111 0110 00101.
        let i = d(0x2ec5);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("cmpw", "5, r6")
        );
        // beq +16: 010 disp(=16) cond(0) disp-lo; target = addr + 16.
        let i = d(0x4010);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x1010));
        assert_eq!(i.kind, InstrKind::CondJump);
        // bne -4 (medium): first word 0001010 cond(1) d16(1) 111 0.
        let i = d2(0x143e, 0xfffc);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0x0ffc));
        assert_eq!(i.bytes.len(), 4);
        // bal ra, +32: 0011010 link(ra) d16(0) 111 0, disp16 = 0x20.
        let i = d2(0x35ce, 0x0020);
        assert_eq!(i.mnemonic, "bal");
        assert_eq!(i.operands, "ra, 0x1020");
        assert_eq!(i.kind, InstrKind::Call);
        // jal ra, r3: 0111010 link(ra) target(r3) 1.
        let i = d(0x75c7);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.kind),
            ("jal", "ra, r3", InstrKind::Call)
        );
        // jump r5 / jge r5: 0101010 cond(14/13) target 1.
        assert_eq!(d(0x55cb).mnemonic, "jump");
        assert_eq!(d(0x55ab).mnemonic, "jge");
        // loadw 5(r6), r2: 10 1 disp(d4-d1=2) r2 r6 d0=1.
        let i = d(0xa44d);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("loadw", "5(r6), r2")
        );
        // loadb 0x100(r6), r2: medium disp, bits12-11 = 10, bit0 = 1.
        let i = d2(0x904d, 0x0100);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("loadb", "0x100(r6), r2")
        );
        assert_eq!(i.bytes.len(), 4);
        // storw r3, 0x3000: absolute form, base field = 1111.
        let i = d2(0xf87f, 0x3000);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("storw", "r3, 0x3000")
        );
        // tbit r4, r5; seq r7; movxb r1, r2; lpr r1, psr; excp svc.
        assert_eq!(d(0x76a9).mnemonic, "tbit");
        assert_eq!(d(0x6ee0).mnemonic, "sle"); // cond field 7 = le, reg r0
        assert_eq!(d(0x6842).mnemonic, "movxb");
        assert_eq!(d(0x6022).operands, "r1, psr");
        assert_eq!(d(0x7bea).operands, "svc");
    }

    #[test]
    fn big_endian_and_reserved() {
        // movw r1, r2 read big-endian.
        let ins = sweep(&0x7843u16.to_be_bytes(), 0x1000, false);
        assert_eq!(ins[0].mnemonic, "movw");
        // Reserved: class 01, i = 0, opc 0010, bit0 = 1 (Table A-2).
        let ins = sweep(&0x4441u16.to_le_bytes(), 0x1000, true);
        assert!(ins[0].mnemonic.starts_with(".dw"), "{}", ins[0].mnemonic);
    }
}

mod dalvik_tests {
    use decompilation_craft::isa::dalvik::*;

    // (use decompilation_craft::isa::dalvik::*; replaced by the pub import above)
    use decompilation_craft::model::{InstrKind, Instruction};

    fn enc(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn one(units: &[u16]) -> Instruction {
        sweep(&enc(units), 0x100, true).into_iter().next().unwrap()
    }

    #[test]
    fn basics() {
        let i = one(&[0x000e]);
        assert_eq!(i.mnemonic, "return-void");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.bytes.len(), 2);

        let i = one(&[0x2101]);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "v1, v2");

        let i = one(&[0x1112]);
        assert_eq!(i.mnemonic, "const/4");
        assert_eq!(i.operands, "v1, #1");

        let i = one(&[0xf112]);
        assert_eq!(i.operands, "v1, #-1");

        let i = one(&[0x0213, 0xfffb]);
        assert_eq!(i.mnemonic, "const/16");
        assert_eq!(i.operands, "v2, #-5");
        let i2 = sweep(&enc(&[0x0213, 0xfffb, 0x000e]), 0x100, true);
        assert_eq!(i2.len(), 2);
        assert_eq!(i2[1].mnemonic, "return-void");
    }

    #[test]
    fn wide_consts() {
        let i = one(&[0x0416, 0xff9c]);
        assert_eq!(i.mnemonic, "const-wide/16");
        assert_eq!(i.operands, "v4, #-0x64");
        assert_eq!(i.bytes.len(), 4);

        let i = one(&[0x0417, 0x0001, 0x0000]);
        assert_eq!(i.mnemonic, "const-wide/32");
        assert_eq!(i.bytes.len(), 6);

        let i = one(&[0x0418, 0xffff, 0xffff, 0xffff, 0xffff]);
        assert_eq!(i.mnemonic, "const-wide");
        assert_eq!(i.operands, "v4, #-1");
        assert_eq!(i.bytes.len(), 10);

        let i = one(&[0x0419, 0x8000]);
        assert_eq!(i.mnemonic, "const-wide/high16");
        assert_eq!(i.operands, "v4, #0x8000000000000000");
    }

    #[test]
    fn branches() {
        let i = one(&[0xff28]);
        assert_eq!(i.mnemonic, "goto");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0xfe));

        let i = one(&[0x0338, 0x0004]);
        assert_eq!(i.mnemonic, "if-eqz");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x108));
        assert_eq!(i.operands, "v3, 0x108");

        let i = one(&[0x1232, 0x0002]);
        assert_eq!(i.mnemonic, "if-eq");
        assert_eq!(i.operands, "v2, v1, 0x104");

        let i = one(&[0x0029, 0xfffe]);
        assert_eq!(i.mnemonic, "goto/16");
        assert_eq!(i.target, Some(0xfc));

        let i = one(&[0x002a, 0x0003, 0x0000]);
        assert_eq!(i.mnemonic, "goto/32");
        assert_eq!(i.target, Some(0x106));
        assert_eq!(i.bytes.len(), 6);
    }

    #[test]
    fn invokes_and_refs() {
        let i = one(&[0x026e, 0x1234, 0x0010]);
        assert_eq!(i.mnemonic, "invoke-virtual");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "{v0, v1}, #0x1234");
        assert_eq!(i.bytes.len(), 6);

        let i = one(&[0x0377, 0x0042, 0x0005]);
        assert_eq!(i.mnemonic, "invoke-static/range");
        assert_eq!(i.operands, "{v5..v7}, #0x42");

        let i = one(&[0x0962, 0x1234]);
        assert_eq!(i.mnemonic, "sget-object");
        assert_eq!(i.operands, "v9, #0x1234");

        let i = one(&[0x215e, 0x00aa]);
        assert_eq!(i.mnemonic, "iput-char");
        assert_eq!(i.operands, "v1, v2, #0xaa");
    }

    #[test]
    fn arith_and_unknown() {
        let i = one(&[0x21e0, 0x00ff]);
        assert_eq!(i.mnemonic, "add-int/lit8");
        assert_eq!(i.operands, "v1, v2, #-1");

        let all = sweep(&enc(&[0x00eb, 0x000e]), 0x100, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, ".inst");
        assert_eq!(all[0].bytes.len(), 2);
        assert_eq!(all[1].mnemonic, "return-void");
        assert_eq!(all[1].addr, 0x102);
    }

    #[test]
    fn switch_payloads_skip() {
        // packed: ident, size=2, first=5, targets +16, -32 (units)
        let mut bytes = enc(&[0x0100, 2, 5, 0, 0x10, 0, 0xffe0, 0xffff]);
        bytes.extend(enc(&[0x000e]));
        let all = sweep(&bytes, 0x100, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, ".packed-switch-payload");
        assert!(all[0].operands.contains("size=2"));
        assert!(all[0].operands.contains("first=5"));
        assert_eq!(all[0].bytes.len(), 16);
        assert_eq!(all[1].mnemonic, "return-void");
        assert_eq!(all[1].addr, 0x110);

        // sparse: ident, size=1, key=7, target=+3
        let all = sweep(&enc(&[0x0200, 1, 7, 0, 3, 0, 0x000e]), 0x100, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, ".sparse-switch-payload");
        assert_eq!(all[0].bytes.len(), 12);
        assert_eq!(all[1].mnemonic, "return-void");
    }
}

mod data_tests {
    use decompilation_craft::isa::data::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::data::*; replaced by the pub import above)

    #[test]
    fn one_byte_directive_per_input_byte() {
        let ins = sweep(&[0x00, 0xFF, 0x41], 0x2000);
        assert_eq!(ins.len(), 3);
        assert_eq!(ins[0].mnemonic, ".byte");
        assert_eq!(ins[0].operands, "0x00");
        assert_eq!(ins[0].addr, 0x2000);
        assert_eq!(ins[0].bytes, [0x00]);
        assert_eq!(ins[0].kind, InstrKind::Normal);
        assert_eq!(ins[1].text(), ".byte 0xFF");
        assert_eq!(ins[2].addr, 0x2002);
        assert!(ins.iter().all(|i| i.target.is_none()));
    }

    #[test]
    fn empty_input_sweeps_to_nothing() {
        assert!(sweep(&[], 0x2000).is_empty());
    }
}

mod hcs08_tests {
    use decompilation_craft::isa::hcs08::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::hcs08::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x100).unwrap().0
    }

    #[test]
    fn common_hcs08() {
        // LDAA #$nn is 0xA6 in the real S08 map (imm8, big-endian
        // table but a single operand byte here).
        let i = d(&[0xA6, 0x42]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("ldaa", "#$42"));
        assert_eq!(i.bytes.len(), 2);
        // 0x86 is PULA (1 byte), not a load: the often-quoted
        // "86 nn = LDAA#" vector belongs to the HCS12/HC11, whose
        // opcode map is different (see hcs12.rs).
        let i = d(&[0x86]);
        assert_eq!(i.mnemonic, "pula");
        assert_eq!(i.bytes.len(), 1);
        // 20 rel: BRA, rel8 from the next instruction.
        let i = d(&[0x20, 0xFE]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bra", Some(0x100)));
        assert_eq!(i.kind, InstrKind::Jump);
        let i = d(&[0x27, 0x02]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("beq", InstrKind::CondJump));
        assert_eq!(i.target, Some(0x104));
        // Direct/extended/indexed loads; extended is big-endian.
        assert_eq!(d(&[0xB6, 0x12]).operands, "$12");
        let i = d(&[0xC6, 0x12, 0x34]);
        assert_eq!((i.operands.as_str(), i.bytes.len()), ("$1234", 3));
        assert_eq!(d(&[0xE6, 0x05]).operands, "$05,x");
        assert_eq!(d(&[0xD6, 0x12, 0x34]).operands, "$1234,x");
        assert_eq!(d(&[0xF6]).operands, ",x");
        // Stores have no immediate form: STAA ext is 0xC7.
        let i = d(&[0xC7, 0x12, 0x34]);
        assert_eq!((i.mnemonic.as_str(), i.bytes.len()), ("staa", 3));
        // ALU A forms and stack/inherent singles.
        assert_eq!(d(&[0xAB, 0x01]).mnemonic, "adda");
        assert_eq!(d(&[0xA4, 0x01]).mnemonic, "anda");
        assert_eq!(d(&[0xAA, 0x01]).mnemonic, "oraa");
        assert_eq!(d(&[0xA8, 0x01]).mnemonic, "eora");
        assert_eq!(d(&[0x87]).mnemonic, "psha");
        assert_eq!(d(&[0x81]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x80]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x83]).mnemonic, "swi");
        assert_eq!(d(&[0x84]).mnemonic, "tap");
        assert_eq!(d(&[0x85]).mnemonic, "tpa");
        assert_eq!(d(&[0x9D]).kind, InstrKind::Nop);
        // JMP/JSR direct and extended carry the address as target.
        let i = d(&[0xBC, 0x12]);
        assert_eq!((i.kind, i.target), (InstrKind::Jump, Some(0x12)));
        let i = d(&[0xCD, 0x12, 0x34]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jsr", InstrKind::Call));
        assert_eq!(i.target, Some(0x1234));
        // BSR rel8.
        let i = d(&[0xAD, 0xFE]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bsr", Some(0x100)));
        // SP-relative page 0x9E: ldaa n8,sp / n16,sp.
        let i = d(&[0x9E, 0xE6, 0x05]);
        assert_eq!((i.operands.as_str(), i.bytes.len()), ("$05,sp", 3));
        let i = d(&[0x9E, 0xD6, 0x12, 0x34]);
        assert_eq!((i.operands.as_str(), i.bytes.len()), ("$1234,sp", 4));
        // Memory RMW direct forms.
        assert_eq!(d(&[0x3C, 0x10]).mnemonic, "inc");
        assert_eq!(d(&[0x38, 0x10]).mnemonic, "asl");
        // BRSET bit,dir,rel (0x02 = bit 1).
        let i = d(&[0x02, 0x10, 0x05]);
        assert_eq!(
            (i.mnemonic.as_str(), i.kind),
            ("brset", InstrKind::CondJump)
        );
        assert_eq!(i.bytes.len(), 3);
        // Illegal byte 0x8D becomes a 1-byte .inst in a sweep.
        let out = sweep(&[0x8D, 0x9D], 0x100);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 1);
        assert_eq!(out[1].mnemonic, "nop");
    }
}

mod hcs12_tests {
    use decompilation_craft::isa::hcs12::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::hcs12::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x100).unwrap().0
    }

    #[test]
    fn common_hcs12() {
        // 86 nn: LDAA #imm8 (2 bytes).
        let i = d(&[0x86, 0x42]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("ldaa", "#$42"));
        assert_eq!(i.bytes.len(), 2);
        assert_eq!(d(&[0xC6, 0x42]).mnemonic, "ldab");
        // CD hi lo per the opcode table is LDY #imm16 (big-endian);
        // the 16-bit immediate loads are CC=ldd, CD=ldy, CE=ldx,
        // CF=lds, each followed by a big-endian imm16.
        let i = d(&[0xCD, 0x12, 0x34]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ldy", "#$1234")
        );
        assert_eq!(i.bytes.len(), 3);
        assert_eq!(d(&[0xCC, 0x12, 0x34]).mnemonic, "ldd");
        assert_eq!(d(&[0xCE, 0x12, 0x34]).mnemonic, "ldx");
        assert_eq!(d(&[0xCF, 0x12, 0x34]).mnemonic, "lds");
        // 16-bit ALU: 83 subd #, C3 addd #.
        assert_eq!(d(&[0x83, 0x12, 0x34]).mnemonic, "subd");
        assert_eq!(d(&[0xC3, 0x12, 0x34]).mnemonic, "addd");
        // Short rel8 branches and BSR.
        let i = d(&[0x20, 0xFE]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bra", Some(0x100)));
        assert_eq!(i.kind, InstrKind::Jump);
        let i = d(&[0x27, 0x02]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("beq", InstrKind::CondJump));
        assert_eq!(i.target, Some(0x104));
        let i = d(&[0x07, 0xFE]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("bsr", InstrKind::Call));
        assert_eq!(i.target, Some(0x100));
        // Long branch via the 18 page: LBRA rel16 (4 bytes).
        let i = d(&[0x18, 0x20, 0x00, 0x02]);
        assert_eq!((i.mnemonic.as_str(), i.bytes.len()), ("lbra", 4));
        assert_eq!(i.target, Some(0x106));
        assert_eq!(i.kind, InstrKind::Jump);
        // JSR extended/direct carry the address as target.
        let i = d(&[0x16, 0x12, 0x34]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("jsr", Some(0x1234)));
        assert_eq!(d(&[0x17, 0x12]).target, Some(0x12));
        // Indexed postbytes: 5-bit (A6 05 = ldaa 5,x), 9-bit
        // (postbyte E1 = 111rr0zs with rr=00, z=0, s=1 and imm8
        // FF gives offset -1), auto postinc (30 = 00 1 1 0000 =
        // 1,x+), accumulator and [D,x] forms.
        let i = d(&[0xA6, 0x05]);
        assert_eq!((i.operands.as_str(), i.bytes.len()), ("5,x", 2));
        let i = d(&[0xA6, 0xE1, 0xFF]);
        assert_eq!((i.operands.as_str(), i.bytes.len()), ("-1,x", 3));
        let i = d(&[0xA6, 0x30]);
        assert_eq!(i.operands, "1,x+");
        assert_eq!(d(&[0xA6, 0xE4]).operands, "a,x");
        assert_eq!(d(&[0xA6, 0xE7]).operands, "[d,x]");
        // Stores: 5A direct, 7A extended (big-endian address).
        assert_eq!(d(&[0x5A, 0x12]).mnemonic, "staa");
        let i = d(&[0x7A, 0x12, 0x34]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("staa", "$1234")
        );
        assert_eq!(d(&[0x5C, 0x12]).mnemonic, "std");
        // Stack and return forms.
        assert_eq!(d(&[0x34]).mnemonic, "pshx");
        assert_eq!(d(&[0x30]).mnemonic, "pulx");
        assert_eq!(d(&[0x3D]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x0B]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x3F]).mnemonic, "swi");
        // Inherent A/B and pseudo-inherent flag forms.
        assert_eq!(d(&[0x48]).mnemonic, "asla");
        assert_eq!(d(&[0x87]).mnemonic, "clra");
        assert_eq!(d(&[0xA7]).mnemonic, "nop");
        assert_eq!(d(&[0x10, 0xFE]).mnemonic, "clc");
        assert_eq!(d(&[0x18, 0x06]).mnemonic, "aba");
        // The 0x04 rel9 loop-primitive group is omitted: .inst.
        let out = sweep(&[0x04, 0x00], 0x100);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 1);
    }
}

mod hppa_tests {
    use decompilation_craft::isa::hppa::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::hppa::*; replaced by the pub import above)

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    #[test]
    fn nop_and_arith_log() {
        // nop is `or r0,r0,r0`: major 0x02, ext6 (bits 11-6) = 0x09,
        // register fields bits 25-21/20-16/4-0 all zero, condition
        // and carry bits clear: 0x08000240 exactly. The guessed
        // 0x08000000 has ext6 = 0x00 and is `andcm r0,r0,r0`.
        let i = d(0x0800_0240);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(i.operands, "");
        let i = d(0x0800_0000);
        assert_eq!(i.mnemonic, "andcm");
        assert_eq!(i.operands, "r0, r0, r0");
        // add r1,r2,r3: major 02, r2 field (25-21) = 2, r1 field
        // (20-16) = 1, ext6 = 0x18, t = 3.
        let i = d(0x0841_0603);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");
        assert_eq!(d(0x0841_0403).mnemonic, "sub"); // ext6 0x10
        assert_eq!(d(0x0841_0203).mnemonic, "and"); // ext6 0x08
        assert_eq!(d(0x0841_0243).mnemonic, "or"); // ext6 0x09
        assert_eq!(d(0x0841_0283).mnemonic, "xor"); // ext6 0x0a
    }

    #[test]
    fn immediates() {
        // ldil imm21=0x1234 (permuted field 0x2d0012 low21), t=r1;
        // the printed immediate is the value shifted left 11.
        let i = d(0x202d_0012);
        assert_eq!(i.mnemonic, "ldil");
        assert_eq!(i.operands, "0x91A000, r1");
        // addil, same immediate, base field r30; target is implicit r1.
        let i = d(0x2bcd_0012);
        assert_eq!(i.mnemonic, "addil");
        assert_eq!(i.operands, "0x91A000, r30");
        // ldo -16(r30),r3: major 0D, disp16 = 0xfff0.
        let i = d(0x37c3_fff0);
        assert_eq!(i.mnemonic, "ldo");
        assert_eq!(i.operands, "-0x10(r30), r3");
        // ldi pseudo-form: base r0, disp16 = 42.
        let i = d(0x3405_002a);
        assert_eq!(i.mnemonic, "ldi");
        assert_eq!(i.operands, "0x2A, r5");
        // addi -8,r30,r3: imm11 field 0x7f1 (low-sign: sign bit in
        // bit 0 of the field, magnitude 8 above it).
        let i = d(0xb7c3_07f1);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "-8, r30, r3");
        // subi 8,r30,r3: imm11 field 0x10.
        let i = d(0x97c3_0010);
        assert_eq!(i.mnemonic, "subi");
        assert_eq!(i.operands, "8, r30, r3");
        assert_eq!(d(0x9022_0000).mnemonic, "cmpiclr"); // imm11 = 0
    }

    #[test]
    fn memory() {
        // ldw long: major 0x12, disp16 = 8, base r30, t r3.
        let i = d(0x4bc3_0008);
        assert_eq!(i.mnemonic, "ldw");
        assert_eq!(i.operands, "8(r30), r3");
        assert_eq!(d(0x4fc3_0008).mnemonic, "ldwm"); // major 0x13
        // stw long: major 0x1A, source field r1, disp16 = -4.
        let i = d(0x6bc1_fffc);
        assert_eq!(i.mnemonic, "stw");
        assert_eq!(i.operands, "r1, -4(r30)");
        // ldw short: major 03, bit12 = 1, im5 field (20-16) = 16
        // encodes +8 low-sign, ext4 = 2.
        let i = d(0x0fd0_1083);
        assert_eq!(i.mnemonic, "ldw");
        assert_eq!(i.operands, "8(r30), r3");
        // ldw indexed: bit12 = 0, x field = r1.
        let i = d(0x0fc1_0083);
        assert_eq!(i.operands, "r1(r30), r3");
        // stb/ldd short-store shapes: stw short carries its im5 in
        // bits 4-0 (16 -> +8); ldb short im5 field 25 -> -4.
        let i = d(0x0fc1_1290);
        assert_eq!(i.mnemonic, "stw");
        assert_eq!(i.operands, "r1, 8(r30)");
        let i = d(0x0fd9_1003);
        assert_eq!(i.mnemonic, "ldb");
        assert_eq!(i.operands, "-4(r30), r3");
        // ldd `#` long form: major 0x14, imm10 field = 8, sign 0,
        // disp = 8 << 3 = 64; bit1 set makes it fldd.
        let i = d(0x53c3_0080);
        assert_eq!(i.mnemonic, "ldd");
        assert_eq!(i.operands, "0x40(r30), r3");
        let i = d(0x53c3_0082);
        assert_eq!(i.mnemonic, "fldd");
        assert_eq!(i.operands, "0x40(r30), fr3");
    }

    #[test]
    fn fp_load_store() {
        // fldw indexed: major 0x09, uid (bits 8-6) = 0, bit9 = 0.
        let i = d(0x27c1_0003);
        assert_eq!(i.mnemonic, "fldw");
        assert_eq!(i.operands, "r1(r30), fr3");
        // fstw short: bit12 = 1 (im5 in bits 20-16 = +8), bit9 = 1.
        let i = d(0x27d0_1203);
        assert_eq!(i.mnemonic, "fstw");
        assert_eq!(i.operands, "fr3, 8(r30)");
        // fldw long `d` form: major 0x16, imm11 field = 8 -> 32.
        let i = d(0x5bc3_0040);
        assert_eq!(i.mnemonic, "fldw");
        assert_eq!(i.operands, "0x20(r30), fr3");
    }

    #[test]
    fn pc_relative_branches() {
        // b: major 0x3A, ext3 = 0, t field = r0, disp17 word = 16
        // (byte 0x40). Target = pc + 8 + 0x40 (delay slot first).
        let i = d(0xe800_0080);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1048));
        // The nullify bit (bit 1) changes nothing we print.
        let i = d(0xe800_0082);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.target, Some(0x1048));
        // bl r31: ext3 = 0, t field = r31, disp17 word = -4 (-16 bytes).
        let i = d(0xebff_1fe5);
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1000 + 8 - 16));
        // bl long: ext3 = 5, disp22 word = 0x4000 (0x10000 bytes).
        let i = d(0xe808_a000);
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x11008));
        assert_eq!(i.operands, "0x11008, r2");
        // comb r1,r2,-16: major 0x20, disp12 word = -4.
        let i = d(0x8041_1fe5);
        assert_eq!(i.mnemonic, "comb");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0xff8));
        // comib 5,r3,+16 (im5 field 10 -> 5) and cmpib (major 0x3B).
        let i = d(0x846a_0020);
        assert_eq!(i.mnemonic, "comib");
        assert_eq!(i.operands, "5, r3, 0x1018");
        assert_eq!(d(0xec6a_0020).mnemonic, "cmpib");
        assert_eq!(d(0xec6a_0020).target, Some(0x1018));
        // addb/addib/movib/bb share the disp12 format.
        assert_eq!(d(0xa041_0010).mnemonic, "addb");
        let i = d(0xa7dd_0010); // addib -2,r30
        assert_eq!(i.mnemonic, "addib");
        assert_eq!(i.operands, "-2, r30, 0x1010");
        assert_eq!(d(0xcc7f_0010).mnemonic, "movib");
        let i = d(0xc4a1_0010); // bb fixed: pos field r1-pair = 5
        assert_eq!(i.mnemonic, "bb");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1010));
    }

    #[test]
    fn be_ble_and_register_branches() {
        // be with b = r0 and disp17 word = 8: target is GR[r0] + 32.
        let i = d(0xe000_0040);
        assert_eq!(i.mnemonic, "be");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(32));
        assert_eq!(i.operands, "0x20(r0)");
        // ble (major 0x39): b = r31, sr = 4, disp = 32. The target
        // is r31 + 32 in space 4, so no static target is claimed.
        let i = d(0xe7e0_2040);
        assert_eq!(i.mnemonic, "ble");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, None);
        assert_eq!(i.operands, "0x20(%sr4, r31)");
        // blr x=r2,t=r31: ext3 = 2, bit12 = 0.
        let i = d(0xebe2_4000);
        assert_eq!(i.mnemonic, "blr");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "r2, r31");
        // bv x=r0,b=r2 (the usual PLT jump shape): ext3 = 6, bit12 = 0.
        let i = d(0xe840_c000);
        assert_eq!(i.mnemonic, "bv");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r0(r2)");
        // bve with b = r2 is the binutils `ret` pseudo-form.
        let i = d(0xe840_d000);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        // bve,l is a call through b.
        let i = d(0xe820_f000);
        assert_eq!(i.mnemonic, "bve");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "(r1), r2");
    }

    #[test]
    fn shifts_extract_deposit() {
        // extru r1,7,10,r2: major 0x34, bits 12-10 = 110, pos field
        // (bits 9-5) = 7, len field (bits 4-0) = 22 -> len 32-22.
        let i = d(0xd022_18f6);
        assert_eq!(i.mnemonic, "extru");
        assert_eq!(i.operands, "r1, 7, 10, r2");
        // extrs: bits 12-10 = 111, pos 31, len field 31 -> len 1.
        let i = d(0xd022_1fff);
        assert_eq!(i.mnemonic, "extrs");
        assert_eq!(i.operands, "r1, 31, 1, r2");
        // variable extru through sar: bits 12-10 = 100, bit9 = 0.
        let i = d(0xd022_1016);
        assert_eq!(i.mnemonic, "extru");
        assert_eq!(i.operands, "r1, sar, 10, r2");
        // extrd fixed (major 0x36): pos = 56, len = 50 (cl bit12 = 1,
        // len field 14: (1+1)*32-14 = 50).
        let i = d(0xd822_1b0e);
        assert_eq!(i.mnemonic, "extrd");
        assert_eq!(i.operands, "r1, 56, 50, r2");
        // shrpw r1,r2,8,r3: bits 12-10 = 010, cpos = 31-8 = 23.
        let i = d(0xd041_0ae3);
        assert_eq!(i.mnemonic, "shrpw");
        assert_eq!(i.operands, "r1, r2, 8, r3");
        // depwi 9,10,10,r3: major 0x35, bits 12-11 = 11 (fixed imm),
        // im5 field 18 -> 9, cpos = 21 -> pos 10, len field 22.
        let i = d(0xd472_1ab6);
        assert_eq!(i.mnemonic, "depwi");
        assert_eq!(i.operands, "9, 10, 10, r3");
        // depd r1,56,50,r3: major 0x3C, cl = 1, cp+cpos = 7 -> pos 56.
        let i = d(0xf061_14ee);
        assert_eq!(i.mnemonic, "depd");
        assert_eq!(i.operands, "r1, 56, 50, r3");
    }

    #[test]
    fn system() {
        assert_eq!(d(0x0000_0400).mnemonic, "sync");
        // break im5=3 in bits 4-0, im13=5 in bits 25-13.
        let i = d(0x0000_a003);
        assert_eq!(i.mnemonic, "break");
        assert_eq!(i.operands, "5, 3");
        // fdc r1(r30): major 01, data bit12 set, ext8 = 0x4A.
        let i = d(0x07c1_1280);
        assert_eq!(i.mnemonic, "fdc");
        assert_eq!(i.operands, "r1(r30)");
        // mfctl cr11,r3 / mtctl r3,cr11 (ext8 0x45 / 0xC2).
        let i = d(0x0160_08a3);
        assert_eq!(i.mnemonic, "mfctl");
        assert_eq!(i.operands, "cr11, r3");
        let i = d(0x0163_1840);
        assert_eq!(i.mnemonic, "mtctl");
        assert_eq!(i.operands, "r3, cr11");
        // ssm with 10-bit mask 5, saved to r3.
        let i = d(0x0005_0d63);
        assert_eq!(i.mnemonic, "ssm");
        assert_eq!(i.operands, "5, r3");
        // mfsp %sr5,r3 and ldsid (r30),r3.
        let i = d(0x0000_64a3);
        assert_eq!(i.mnemonic, "mfsp");
        assert_eq!(i.operands, "%sr5, r3");
        assert_eq!(d(0x03c0_10a3).mnemonic, "ldsid");
        // diag takes the whole low 26 bits.
        let i = d(0x1400_0123);
        assert_eq!(i.mnemonic, "diag");
        assert_eq!(i.operands, "0x123");
    }

    #[test]
    fn sweep_endian_unknown_and_bounds() {
        let be = 0x0800_0240u32.to_be_bytes(); // nop, big-endian
        let ins = sweep(&be, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "nop");
        assert_eq!(ins[0].bytes, be.to_vec());
        let le = 0x0841_0603u32.to_le_bytes(); // add r1,r2,r3, little-endian read
        let ins = sweep(&le, 0x1000, true);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].operands, "r1, r2, r3");
        assert_eq!(ins[0].bytes, le.to_vec());
        // Undefined major 0x07 and a coprocessor ld/st with uid != 0
        // both fall back to .inst words.
        let mut bytes = 0x1c00_0123u32.to_be_bytes().to_vec();
        bytes.extend(0x27c1_0043u32.to_be_bytes()); // fldw shape, uid = 1
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[1].mnemonic, ".inst");
        assert_eq!(ins[1].addr, 0x1004);
        // Bounds-safe: empty and partial trailing words emit nothing.
        assert!(sweep(&[], 0x1000, false).is_empty());
        assert!(sweep(&[0x08, 0x00, 0x02], 0x1000, false).is_empty());
        let mut partial = be.to_vec();
        partial.push(0xff);
        assert_eq!(sweep(&partial, 0x1000, false).len(), 1);
    }
}

mod i8048_tests {
    use decompilation_craft::isa::i8048::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::i8048::*; replaced by the pub import above)

    fn d(b: &[u8]) -> Instruction {
        decode(b, 0x100).unwrap().0
    }

    #[test]
    fn inc_a_is_17_not_04() {
        // 0x17 = 0001 0111 INC A (manual). 0x04 is JMP addr11 page 0.
        assert_eq!(d(&[0x17]).mnemonic, "inc");
        assert_eq!(d(&[0x17]).operands, "a");
        let j = d(&[0x04, 0x42]);
        assert_eq!(j.mnemonic, "jmp");
        assert_eq!(j.target, Some(0x42));
    }

    #[test]
    fn mov_and_alu_forms() {
        // MOV A,#data = 0x23; MOV A,R5 = 0xFD; MOV R3,A = 0xAB.
        assert_eq!(d(&[0x23, 0x5A]).text(), "mov a, #0x5A");
        assert_eq!(d(&[0xFD]).text(), "mov a, r5");
        assert_eq!(d(&[0xAB]).text(), "mov r3, a");
        // ADD A,# = 0x03, ADD A,@R1 = 0x61, ORL A,R0 = 0x48, XRL A,# = 0xD3.
        assert_eq!(d(&[0x03, 0x10]).mnemonic, "add");
        assert_eq!(d(&[0x61]).text(), "add a, @r1");
        assert_eq!(d(&[0x48]).text(), "orl a, r0");
        assert_eq!(d(&[0xD3, 0xFF]).mnemonic, "xrl");
        assert_eq!(d(&[0x07]).text(), "dec a");
        assert_eq!(d(&[0xC9]).text(), "dec r1");
    }

    #[test]
    fn branches_ports_and_control() {
        // CALL addr11: 0x54 = 0101 0100, page bits 010 -> 0x200, +0x10.
        let c = d(&[0x54, 0x10]);
        assert_eq!(c.mnemonic, "call");
        assert_eq!(c.kind, InstrKind::Call);
        assert_eq!(c.target, Some(0x210));
        // JZ addr8 (0xC6) replaces PC7-0 only: at 0x100, 0x42 -> 0x142.
        let z = d(&[0xC6, 0x42]);
        assert_eq!(z.mnemonic, "jz");
        assert_eq!(z.target, Some(0x142));
        // JB3 addr8 = 0x72.
        let b = d(&[0x72, 0x00]);
        assert_eq!(b.mnemonic, "jb3");
        assert_eq!(b.kind, InstrKind::CondJump);
        // DJNZ R2, addr8 = 0xEA.
        assert_eq!(d(&[0xEA, 0x00]).mnemonic, "djnz");
        // IN A,P2 = 0x0A, OUTL P1,A = 0x39, ANL P2,# = 0x9A.
        assert_eq!(d(&[0x0A]).text(), "in a, p2");
        assert_eq!(d(&[0x39]).text(), "outl p1, a");
        assert_eq!(d(&[0x9A, 0xF0]).text(), "anl p2, #0xF0");
        // DA A = 0x57, CPL A = 0x37, SWAP A = 0x47, SEL RB1 = 0xD5.
        assert_eq!(d(&[0x57]).text(), "da a");
        assert_eq!(d(&[0x37]).text(), "cpl a");
        assert_eq!(d(&[0x47]).text(), "swap a");
        assert_eq!(d(&[0xD5]).text(), "sel rb1");
        assert_eq!(d(&[0x35]).text(), "dis tcnti");
        assert_eq!(d(&[0x65]).text(), "stop tcnt");
        assert_eq!(d(&[0x93]).kind, InstrKind::Ret); // RETR
        // Unassigned opcode 0x01 has no documented 8048 meaning.
        assert!(decode(&[0x01], 0).is_none());
    }

    #[test]
    fn sweep_advances_by_length() {
        let v = sweep(&[0x23, 0x01, 0x17, 0x00], 0x200);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].addr, 0x202);
        assert_eq!(v[2].mnemonic, "nop");
    }
}

mod i8051_tests {
    use decompilation_craft::isa::i8051::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::i8051::*; replaced by the pub import above)

    fn d(b: &[u8]) -> Instruction {
        decode(b, 0x100).unwrap().0
    }

    #[test]
    fn mov_a_imm_is_74() {
        // 0x74 nn = MOV A,#nn (manual).
        let i = d(&[0x74, 0x2A]);
        assert_eq!(i.text(), "mov a, #0x2A");
        assert_eq!(i.bytes.len(), 2);
        // MOV DPTR,#0x1234 = 0x90 0x12 0x34 (big-endian).
        assert_eq!(d(&[0x90, 0x12, 0x34]).text(), "mov dptr, #0x1234");
    }

    #[test]
    fn sjmp_and_ljmp_targets() {
        // SJMP rel: 0x80 0xFE at 0x100 -> 0x100 (next PC 0x102, rel -2).
        let s = d(&[0x80, 0xFE]);
        assert_eq!(s.mnemonic, "sjmp");
        assert_eq!(s.target, Some(0x100));
        // LJMP addr16: 0x02 0x12 0x34 -> 0x1234.
        let l = d(&[0x02, 0x12, 0x34]);
        assert_eq!(l.mnemonic, "ljmp");
        assert_eq!(l.target, Some(0x1234));
        assert_eq!(l.kind, InstrKind::Jump);
        // AJMP addr11: 0x21 0x00 at 0x100 -> page 0, addr 0x100.
        let a = d(&[0x21, 0x00]);
        assert_eq!(a.mnemonic, "ajmp");
        assert_eq!(a.target, Some(0x100));
        // ACALL addr11 page 7: 0xF1 0x55.
        let c = d(&[0xF1, 0x55]);
        assert_eq!(c.mnemonic, "acall");
        assert_eq!(c.kind, InstrKind::Call);
        assert_eq!(c.target, Some(0x755));
    }

    #[test]
    fn alu_and_bit_forms() {
        assert_eq!(d(&[0x24, 0x01]).text(), "add a, #1");
        assert_eq!(d(&[0x29]).text(), "add a, r1");
        assert_eq!(d(&[0x94, 0xFF]).mnemonic, "subb");
        assert_eq!(d(&[0x54, 0x0F]).text(), "anl a, #0xF");
        assert_eq!(d(&[0x85, 0x30, 0x40]).text(), "mov 0x30, 0x40");
        // SETB bit / CPL bit: bit address is the second byte.
        assert_eq!(d(&[0xD2, 0xD0]).text(), "setb 0xD0");
        assert_eq!(d(&[0xB2, 0xD7]).text(), "cpl 0xD7");
        assert_eq!(d(&[0xC0, 0x20]).text(), "push 0x20");
        assert_eq!(d(&[0xD0, 0x20]).text(), "pop 0x20");
        assert_eq!(d(&[0xA4]).text(), "mul ab");
        assert_eq!(d(&[0x84]).text(), "div ab");
        assert_eq!(d(&[0xD4]).text(), "da a");
        assert_eq!(d(&[0xC4]).text(), "swap a");
        assert_eq!(d(&[0x93]).text(), "movc a, @a+dptr");
        assert_eq!(d(&[0xE0]).text(), "movx a, @dptr");
        // JB bit,rel: 0x20 0xD0 0x00 at 0x100 -> 0x103.
        let j = d(&[0x20, 0xD0, 0x00]);
        assert_eq!(j.mnemonic, "jb");
        assert_eq!(j.target, Some(0x103));
        // DJNZ R3,rel: 0xDB 0xFE at 0x100 -> 0x100.
        let dj = d(&[0xDB, 0xFE]);
        assert_eq!(dj.target, Some(0x100));
        // CJNE A,#imm,rel: 0xB4.
        assert_eq!(d(&[0xB4, 0x10, 0x00]).mnemonic, "cjne");
        // 0xA5 is reserved on the classic 8051.
        assert!(decode(&[0xA5], 0).is_none());
    }

    #[test]
    fn sweep_advances_by_length() {
        let v = sweep(&[0x74, 0x01, 0x80, 0xFE, 0x22], 0x200);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].addr, 0x202);
        assert_eq!(v[2].mnemonic, "ret");
    }
}

mod i8085_tests {
    use decompilation_craft::isa::i8085::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::i8085::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x8000).unwrap().0
    }

    #[test]
    fn official_table_count() {
        // 246 defined opcodes; the 10 undefined codes must not decode.
        let n = (0u16..=0xff)
            .filter(|&op| decode(&[op as u8, 0x12, 0x34], 0x8000).is_some())
            .count();
        assert_eq!(n, 246);
        for op in [0x08u8, 0x10, 0x18, 0x28, 0x38, 0xCB, 0xD9, 0xDD, 0xED, 0xFD] {
            assert!(decode(&[op, 0x12, 0x34], 0x8000).is_none(), "{op:02X}");
        }
    }

    #[test]
    fn mov_matrix_and_mvi() {
        // 77 MOV M,A; 7E MOV A,M; 41 MOV B,C; 76 HLT; 00 NOP
        let i = d(&[0x77]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("mov", "m, a"));
        assert_eq!(d(&[0x7E]).operands, "a, m");
        assert_eq!(d(&[0x41]).operands, "b, c");
        assert_eq!(d(&[0x76]).mnemonic, "hlt");
        assert_eq!(d(&[0x00]).kind, InstrKind::Nop);
        // 3E MVI A,0x05; 36 MVI M,data
        let i = d(&[0x3E, 0x05]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mvi", "a, 0x05")
        );
        assert_eq!(i.bytes.len(), 2);
        assert_eq!(d(&[0x36, 0x99]).operands, "m, 0x99");
    }

    #[test]
    fn pairs_and_single_register_ops() {
        // 31 LXI SP,0x1234 (lo hi); 03 INX B; 3B DCX SP; 29 DAD H
        let i = d(&[0x31, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("lxi", "sp, 0x1234")
        );
        assert_eq!(i.bytes.len(), 3);
        assert_eq!(i.target, None); // an immediate value, not a jump
        assert_eq!(d(&[0x03]).operands, "b");
        assert_eq!(d(&[0x3B]).mnemonic, "dcx");
        assert_eq!(d(&[0x29]).operands, "h");
        // 34 INR M; 3D DCR A; 02 STAX B; 1A LDAX D
        assert_eq!(d(&[0x34]).operands, "m");
        assert_eq!(d(&[0x3D]).operands, "a");
        assert_eq!(d(&[0x02]).operands, "b");
        assert_eq!(d(&[0x1A]).mnemonic, "ldax");
        // 32 STA addr16; 3A LDA; 22 SHLD; 2A LHLD
        assert_eq!(d(&[0x32, 0x34, 0x12]).operands, "0x1234");
        assert_eq!(d(&[0x2A, 0x34, 0x12]).mnemonic, "lhld");
    }

    #[test]
    fn alu_groups() {
        // 80 ADD B; 86 ADD M; A7 ANA A; BE CMP M; 90 SUB B; 9F SBB A
        // A8 XRA B; B8 CMP B (8-blocks run ADD ADC SUB SBB ANA XRA ORA CMP)
        assert_eq!(
            (d(&[0x80]).mnemonic.as_str(), d(&[0x80]).operands.as_str()),
            ("add", "b")
        );
        assert_eq!(d(&[0x86]).operands, "m");
        assert_eq!(d(&[0xA7]).mnemonic, "ana");
        assert_eq!(d(&[0xBE]).mnemonic, "cmp");
        assert_eq!(d(&[0x90]).mnemonic, "sub");
        assert_eq!(d(&[0x9F]).mnemonic, "sbb");
        assert_eq!(d(&[0xA8]).mnemonic, "xra");
        assert_eq!(d(&[0xB8]).mnemonic, "cmp");
        assert_eq!(d(&[0xB8]).operands, "b");
        // immediates: C6 ADI, D6 SUI, FE CPI
        assert_eq!(d(&[0xC6, 0x05]).operands, "0x05");
        assert_eq!(d(&[0xD6, 0x05]).mnemonic, "sui");
        assert_eq!(d(&[0xFE, 0x05]).mnemonic, "cpi");
        assert_eq!(d(&[0xFE, 0x05]).bytes.len(), 2);
    }

    #[test]
    fn branches_calls_returns() {
        // C3 JMP 0x1234; C2 JNZ; CA JZ
        let i = d(&[0xC3, 0x34, 0x12]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jmp", InstrKind::Jump));
        assert_eq!(i.target, Some(0x1234));
        let i = d(&[0xC2, 0x00, 0x80]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jnz", InstrKind::CondJump));
        assert_eq!(i.target, Some(0x8000));
        // CD CALL; C4 CNZ; DC CC (call if carry)
        assert_eq!(d(&[0xCD, 0x34, 0x12]).kind, InstrKind::Call);
        assert_eq!(d(&[0xC4, 0x34, 0x12]).mnemonic, "cnz");
        let i = d(&[0xDC, 0x34, 0x12]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("cc", InstrKind::Call));
        // C9 RET; C0 RNZ; F8 RM
        assert_eq!(d(&[0xC9]).kind, InstrKind::Ret);
        assert_eq!(d(&[0xC0]).mnemonic, "rnz");
        assert_eq!(d(&[0xF8]).mnemonic, "rm");
        // EF RST 5 -> vector 0x28; C7 RST 0 -> 0x0000
        let i = d(&[0xEF]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("rst", "5"));
        assert_eq!((i.kind, i.target), (InstrKind::Call, Some(0x28)));
        assert_eq!(d(&[0xC7]).target, Some(0x0000));
        // E9 PCHL jumps through HL: Jump kind, no known target
        let i = d(&[0xE9]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("pchl", InstrKind::Jump));
        assert_eq!(i.target, None);
    }

    #[test]
    fn stack_io_and_control() {
        // F5 PUSH PSW; C1 POP B; E5 PUSH H; EB XCHG; F9 SPHL; E3 XTHL
        assert_eq!(d(&[0xF5]).operands, "psw");
        assert_eq!(d(&[0xC1]).operands, "b");
        assert_eq!(d(&[0xE5]).operands, "h");
        assert_eq!(d(&[0xEB]).mnemonic, "xchg");
        assert_eq!(d(&[0xF9]).mnemonic, "sphl");
        assert_eq!(d(&[0xE3]).mnemonic, "xthl");
        // DB IN port; D3 OUT port
        let i = d(&[0xDB, 0x10]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("in", "0x10"));
        assert_eq!(i.bytes.len(), 2);
        assert_eq!(d(&[0xD3, 0x20]).mnemonic, "out");
        // 20 RIM; 30 SIM; F3 DI; FB EI; 07 RLC; 27 DAA; 2F CMA; 37 STC; 3F CMC
        for (op, name) in [
            (0x20u8, "rim"),
            (0x30, "sim"),
            (0xF3, "di"),
            (0xFB, "ei"),
            (0x07, "rlc"),
            (0x0F, "rrc"),
            (0x17, "ral"),
            (0x1F, "rar"),
            (0x27, "daa"),
            (0x2F, "cma"),
            (0x37, "stc"),
            (0x3F, "cmc"),
        ] {
            assert_eq!(d(&[op]).mnemonic, name, "{op:02X}");
        }
    }

    #[test]
    fn illegal_and_truncated() {
        // CB (undocumented RSTV) is .inst, one byte, then resync.
        let v = sweep(&[0xCB, 0x3E, 0x05], 0x8000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[1].mnemonic, "mvi");
        // LXI missing its high operand byte: .inst for the opcode
        // byte, resync one byte later (0x34 alone is INR M).
        let v = sweep(&[0x31, 0x34], 0x8000);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 1);
        assert_eq!(v[1].mnemonic, "inr");
    }

    #[test]
    fn sweep_lengths() {
        // MVI A,5 / LXI SP,0x1234 / RET
        let v = sweep(&[0x3E, 0x05, 0x31, 0x34, 0x12, 0xC9], 0x8000);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].addr, 0x8002);
        assert_eq!(v[2].addr, 0x8005);
    }
}

mod ia64_tests {
    use decompilation_craft::isa::ia64::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::ia64::*; replaced by the pub import above)

    const NOP: u64 = 1 << 27; // nop.m/.i/.f syllable, imm21 = 0

    fn bundle(template: u64, slots: [u64; 3]) -> Vec<u8> {
        bundle_s(template, 0, slots)
    }

    fn bundle_s(template: u64, s_bit: u64, slots: [u64; 3]) -> Vec<u8> {
        let v: u128 = (s_bit as u128)
            | ((template as u128) << 1)
            | ((slots[0] as u128) << 5)
            | ((slots[1] as u128) << 46)
            | ((slots[2] as u128) << 87);
        v.to_le_bytes().to_vec()
    }

    fn enc_imm14(v: i64) -> u64 {
        let u = v as u64;
        ((u & 0x7f) << 13) | (((u >> 7) & 0x3f) << 27) | (((u >> 13) & 1) << 36)
    }

    fn enc_imm22(v: i64) -> u64 {
        let u = v as u64;
        ((u & 0x7f) << 13)
            | (((u >> 7) & 0x1ff) << 27)
            | (((u >> 16) & 0x1f) << 22)
            | (((u >> 21) & 1) << 36)
    }

    fn enc_tgt25c(disp: i64) -> u64 {
        let v = ((disp >> 4) as u64) & 0x1f_ffff;
        ((v & 0xf_ffff) << 13) | (((v >> 20) & 1) << 36)
    }

    fn one(bytes: &[u8]) -> Instruction {
        let v = sweep(bytes, 0x1000);
        assert_eq!(v.len(), 1);
        v.into_iter().next().unwrap()
    }

    fn syl_b_ret(b2: u64) -> u64 {
        // major 0, x6 = 0x21, btype = 4 (bits 6-8), sptk/few hints.
        (0x21 << 27) | (4 << 6) | (b2 << 13)
    }

    #[test]
    fn nop_and_break_bundles() {
        // nop.m: major 0, x3 = 0 (bits 33-35), x4 = 1 (bits 27-30)
        // -> syllable 1 << 27 = 0x8000000 (the GAS "nil" syllable
        // 0x0008000000). nop.i encodes identically; the template
        // slot unit supplies the .m/.i completer.
        let i = one(&bundle(0, [NOP, NOP, NOP]));
        assert_eq!(i.text(), "nop.m 0x0 ; nop.i 0x0 ; nop.i 0x0");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(i.addr, 0x1000);
        assert_eq!(i.bytes.len(), 16);
        assert!(i.operands.is_empty());
        // break forms are syllable 0 with imm21 = 0.
        let i = one(&bundle(0, [0, 0, 0]));
        assert_eq!(i.text(), "break.m 0x0 ; break.i 0x0 ; break.i 0x0");
        assert_eq!(i.kind, InstrKind::Normal);
        // nop.b: major 2, x6 = 0 -> 2 << 37.
        let i = one(&bundle(8, [NOP, NOP, 2 << 37]));
        assert_eq!(i.text(), "nop.m 0x0 ; nop.i 0x0 ; nop.b 0x0");
    }

    #[test]
    fn a_type_alu_and_immediates() {
        // add r1=r2,r3 in the I slot; slots around it are nops.
        let add = (8 << 37) | (1 << 6) | (2 << 13) | (3 << 20);
        let i = one(&bundle(0, [NOP, add, NOP]));
        assert!(i.text().contains("add r1=r2, r3"), "{}", i.text());
        // adds r1=0x123,r3 (imm14 form, x2a = 2 at bits 34-35).
        let adds = (8 << 37) | (2 << 34) | (1 << 6) | enc_imm14(0x123) | (3 << 20);
        let i = one(&bundle(0, [NOP, adds, NOP]));
        assert!(i.text().contains("adds r1=0x123, r3"), "{}", i.text());
        // imm14 = 0 folds to the mov pseudo, as in binutils.
        let mov = (8 << 37) | (2 << 34) | (1 << 6) | (3 << 20);
        let i = one(&bundle(0, [NOP, mov, NOP]));
        assert!(i.text().contains("mov r1=r3"), "{}", i.text());
        // mov r1=imm22 (major 9, source r0) and addl r1=imm22,r2.
        let movi = (9 << 37) | (1 << 6) | enc_imm22(0x12345);
        let i = one(&bundle(0, [NOP, movi, NOP]));
        assert!(i.text().contains("mov r1=0x12345"), "{}", i.text());
        let addl = movi | (2 << 20);
        let i = one(&bundle(0, [NOP, addl, NOP]));
        assert!(i.text().contains("addl r1=0x12345, r2"), "{}", i.text());
        // xor imm8 (x4 = 11, x2b = 3) and a predicated add.
        let xori = (8 << 37) | (1 << 6) | (0x55 << 13) | (3 << 20) | (11 << 29) | (3 << 27);
        let i = one(&bundle(0, [NOP, xori, NOP]));
        assert!(i.text().contains("xor r1=0x55, r3"), "{}", i.text());
        let p = one(&bundle(0, [NOP, add | 12, NOP]));
        assert!(p.text().contains("(p12) add r1=r2, r3"), "{}", p.text());
    }

    #[test]
    fn cmp_forms() {
        // cmp.lt p1,p2=r2,r3 (major 12, x2 = 0).
        let c = (12 << 37) | (1 << 6) | (2 << 13) | (3 << 20) | (2 << 27);
        let i = one(&bundle(0, [NOP, c, NOP]));
        assert!(i.text().contains("cmp.lt p1, p2=r2, r3"), "{}", i.text());
        // cmp.eq p1,p2=r2,r3 (major 14).
        let c = (14 << 37) | (1 << 6) | (2 << 13) | (3 << 20) | (2 << 27);
        let i = one(&bundle(0, [NOP, c, NOP]));
        assert!(i.text().contains("cmp.eq p1, p2=r2, r3"), "{}", i.text());
    }

    #[test]
    fn branches_ret_call_cond() {
        // br.ret.sptk.few b0: major 0, x6 = 0x21, btype = 4.
        let i = one(&bundle(8, [NOP, NOP, syl_b_ret(0)]));
        assert!(i.text().contains("br.ret.sptk.few b0"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.target, None);
        // br.call.sptk.few b1=0x1040 (major 5, +0x40 from 0x1000).
        let call = (5 << 37) | (1 << 6) | enc_tgt25c(0x40);
        let i = one(&bundle(8, [NOP, NOP, call]));
        assert!(
            i.text().contains("br.call.sptk.few b1=0x1040"),
            "{}",
            i.text()
        );
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1040));
        // br.cond immediate, backwards: major 4, btype 0, -0x10.
        let cond = (4 << 37) | enc_tgt25c(-0x10) | (1 << 33) | 5;
        let i = one(&bundle(8, [NOP, NOP, cond]));
        assert!(
            i.text().contains("(p05) br.cond.spnt.few 0xFF0"),
            "{}",
            i.text()
        );
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0xFF0));
    }

    #[test]
    fn loads_stores_and_ar_moves() {
        // ld8 r1=[r3]: major 4, x6a = 3 (bits 30-35), no update.
        let ld8 = (4 << 37) | (3 << 30) | (1 << 6) | (3 << 20);
        let i = one(&bundle(0, [ld8, NOP, NOP]));
        assert!(i.text().contains("ld8 r1=[r3]"), "{}", i.text());
        // st8 [r3]=r2: x6a = 0x33.
        let st8 = (4 << 37) | (0x33 << 30) | (2 << 13) | (3 << 20);
        let i = one(&bundle(0, [st8, NOP, NOP]));
        assert!(i.text().contains("st8 [r3]=r2"), "{}", i.text());
        // ld8 post-increment by imm9 (major 5), -16.
        let imm9b = |v: i64| -> u64 {
            let u = v as u64;
            ((u & 0x7f) << 13) | (((u >> 7) & 1) << 27) | (((u >> 8) & 1) << 36)
        };
        let ld8i = (5 << 37) | (3 << 30) | (1 << 6) | imm9b(-16) | (3 << 20);
        let i = one(&bundle(0, [ld8i, NOP, NOP]));
        assert!(i.text().contains("ld8 r1=[r3], -0x10"), "{}", i.text());
        // mov.m r1=ar.bsp (major 1, x6b = 0x22, ar 17) and reverse.
        let m1 = (1 << 37) | (0x22 << 27) | (1 << 6) | (17 << 20);
        let i = one(&bundle(0, [m1, NOP, NOP]));
        assert!(i.text().contains("mov.m r1=ar.bsp"), "{}", i.text());
        let m2 = (1 << 37) | (0x2a << 27) | (2 << 13) | (17 << 20);
        let i = one(&bundle(0, [m2, NOP, NOP]));
        assert!(i.text().contains("mov.m ar.bsp=r2"), "{}", i.text());
        // alloc r1=ar.pfs,16,8,16 (major 1, x3 = 6, sor field 2*8).
        let alloc = (1 << 37) | (6 << 33) | (1 << 6) | (16 << 13) | (8 << 20) | (2 << 27);
        let i = one(&bundle(0, [alloc, NOP, NOP]));
        assert!(
            i.text().contains("alloc r1=ar.pfs, 16, 8, 16"),
            "{}",
            i.text()
        );
    }

    #[test]
    fn mlx_long_forms() {
        // movl r1 = 0x123456789abcdef0 via template 2 (MLX):
        // L syllable (slot 1) carries imm bits 22-62, X (slot 2)
        // the rest (see immu64). Only two listing entries result.
        let imm: u64 = 0x1234_5678_9abc_def0;
        let l = (imm >> 22) & MASK41;
        let x = (6 << 37)
            | (1 << 6)
            | ((imm & 0x7f) << 13)
            | (((imm >> 7) & 0x1ff) << 27)
            | (((imm >> 16) & 0x1f) << 22)
            | (((imm >> 21) & 1) << 21)
            | (((imm >> 63) & 1) << 36);
        let i = one(&bundle(2, [NOP, l, x]));
        assert_eq!(i.text(), "nop.m 0x0 ; movl r1=0x123456789ABCDEF0");
        // nop.x with imm62 = 5 (X syllable bits 6-25).
        let i = one(&bundle(2, [NOP, 0, NOP | (5 << 6)]));
        assert!(i.text().contains("nop.x 0x5"), "{}", i.text());
    }

    #[test]
    fn stops_unknown_and_bounds() {
        // Template 1 (MII) stops after slot 1; the s bit stops
        // after slot 2 (trailing ";;").
        let i = one(&bundle(1, [NOP, NOP, NOP]));
        assert_eq!(i.text(), "nop.m 0x0 ; nop.i 0x0 ;; nop.i 0x0");
        let i = one(&bundle_s(0, 1, [NOP, NOP, NOP]));
        assert_eq!(i.text(), "nop.m 0x0 ; nop.i 0x0 ; nop.i 0x0;;");
        // Reserved template 3: every syllable is .inst hex.
        let i = one(&bundle(3, [0, 0, 0]));
        assert_eq!(
            i.text(),
            ".inst 0x00000000000 ; .inst 0x00000000000 ; .inst 0x00000000000"
        );
        // Unknown A-type major 10 in an I slot -> .inst syllable.
        let unk = (10 << 37) | (1 << 6) | (2 << 20);
        let i = one(&bundle(0, [NOP, unk, NOP]));
        assert!(
            i.text().contains(&format!(".inst 0x{unk:011X}")),
            "{}",
            i.text()
        );
        // Bounds: empty and partial trailing bundles emit nothing.
        assert!(sweep(&[], 0x1000).is_empty());
        assert!(sweep(&[0u8; 15], 0x1000).is_empty());
        let mut sixteen_plus = bundle(0, [NOP, NOP, NOP]);
        sixteen_plus.extend_from_slice(&[0xff; 5]);
        assert_eq!(sweep(&sixteen_plus, 0x1000).len(), 1);
    }
}

mod loongarch_tests {
    use decompilation_craft::isa::loongarch::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::loongarch::*; replaced by the pub import above)

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x10000).unwrap()
    }

    // Vector derivations below use the field layouts from the header:
    // 3R: sub<<15 | rk<<10 | rj<<5 | rd; imm: top<<22 | si12<<10 |
    // rj<<5 | rd; shifts: sub<<16 | amount<<10 | rj<<5 | rd (plus the
    // fixed bit 15 on .w); lu/pc: top<<25 | si20<<5 | rd; cond branch:
    // top<<26 | off<<10 | rj<<5 | rk; b/bl: top<<26 | (off&0xffff)<<10
    // | (off>>16)&0x3ff; jirl: 0x13<<26 | si16<<10 | rj<<5 | rd;
    // ld/st: 0x0a<<26 | sub<<22 | si12<<10 | rj<<5 | rd; csr:
    // 1<<26 | csr<<10 | rj<<5 | rd. Most words are the exact words
    // loongarch64-linux-gnu-as emits for the named instruction;
    // the rest were encoded by these formulas and round-tripped
    // through loongarch64-linux-gnu-objdump -b binary.

    #[test]
    fn nop_move_ret() {
        // 0x03400000: andi $r0,$r0,0 (top 13<<22, si12/rj/rd all 0);
        // the word GNU/LLVM assemblers emit for `nop`.
        let i = d(0x0340_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // 0x03800000: ori $r0,$r0,0 (top 14<<22) folds the same way.
        assert_eq!(d(0x0380_0000).mnemonic, "nop");
        // 0x02800000: addi.w $r0,$r0,0 (top 10<<22).
        assert_eq!(d(0x0280_0000).mnemonic, "nop");
        // move via addi.w $r4,$r5,0: 10<<22 | 5<<5 | 4.
        let i = d(0x0280_00a4);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "$a0, $a1");
        // move via or $r4,$r5,$r0: 0x2a<<15 | 5<<5 | 4.
        let i = d(0x0015_00a4);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "$a0, $a1");
        // ret: jirl $r0,$r1,0 = 0x13<<26 | 1<<5.
        let i = d(0x4c00_0020);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        // jirl with a link register is a call, without one a jump.
        // 0x4c0010a4: si16=4 (byte 16), rj=5, rd=4.
        let i = d(0x4c00_10a4);
        assert_eq!(i.mnemonic, "jirl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, None);
        assert_eq!(i.operands, "$a0, $a1, 0x10");
        // 0x4c0000a0: si16=0, rj=5, rd=0.
        let i = d(0x4c00_00a0);
        assert_eq!(i.mnemonic, "jirl");
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn immediate_alu() {
        // addi.w $r4,$r5,-16: 10<<22 | (-16&0xfff)<<10 | 5<<5 | 4.
        let i = d(0x02bf_c0a4);
        assert_eq!(i.mnemonic, "addi.w");
        assert_eq!(i.operands, "$a0, $a1, -0x10");
        // addi.d $r3,$r3,-32: 11<<22 | (-32&0xfff)<<10 | 3<<5 | 3.
        let i = d(0x02ff_8063);
        assert_eq!(i.mnemonic, "addi.d");
        assert_eq!(i.operands, "$sp, $sp, -0x20");
        // slti $r4,$r5,10: 8<<22 | 10<<10 | 5<<5 | 4.
        let i = d(0x0200_28a4);
        assert_eq!(i.mnemonic, "slti");
        assert_eq!(i.operands, "$a0, $a1, 0xA");
        // sltui $r4,$r5,-1: 9<<22 | 0xfff<<10 | 5<<5 | 4.
        let i = d(0x027f_fca4);
        assert_eq!(i.mnemonic, "sltui");
        assert_eq!(i.operands, "$a0, $a1, -1");
        // andi $r4,$r5,0xff: 13<<22 | 0xff<<10 | 5<<5 | 4 (zero-ext).
        let i = d(0x0343_fca4);
        assert_eq!(i.mnemonic, "andi");
        assert_eq!(i.operands, "$a0, $a1, 0xFF");
        // ori $r4,$r5,0x123: 14<<22 | 0x123<<10 | 5<<5 | 4.
        let i = d(0x0384_8ca4);
        assert_eq!(i.mnemonic, "ori");
        assert_eq!(i.operands, "$a0, $a1, 0x123");
        // xori $r4,$r5,0xff: 15<<22 | 0xff<<10 | 5<<5 | 4.
        let i = d(0x03c3_fca4);
        assert_eq!(i.mnemonic, "xori");
        // lu52i.d $r4,$r5,-1: 12<<22 | 0xfff<<10 | 5<<5 | 4.
        let i = d(0x033f_fca4);
        assert_eq!(i.mnemonic, "lu52i.d");
        assert_eq!(i.operands, "$a0, $a1, -1");
    }

    #[test]
    fn lu_and_pc_immediates() {
        // si20=0x12345, rd=4: top7<<25 | 0x12345<<5 | 4, tops
        // 0x0a lu12i.w, 0x0b lu32i.d, 0x0c pcaddi, 0x0d pcalau12i,
        // 0x0e pcaddu12i, 0x0f pcaddu18i.
        for (word, name) in [
            (0x1424_68a4, "lu12i.w"),
            (0x1624_68a4, "lu32i.d"),
            (0x1824_68a4, "pcaddi"),
            (0x1a24_68a4, "pcalau12i"),
            (0x1c24_68a4, "pcaddu12i"),
            (0x1e24_68a4, "pcaddu18i"),
        ] {
            let i = d(word);
            assert_eq!(i.mnemonic, name, "{word:08x}");
            assert_eq!(i.operands, "$a0, 0x12345", "{word:08x}");
            assert_eq!(i.kind, InstrKind::Normal);
        }
        // lu12i.w $r4,-1: 0x0a<<25 | 0xfffff<<5 | 4.
        let i = d(0x15ff_ffe4);
        assert_eq!(i.mnemonic, "lu12i.w");
        assert_eq!(i.operands, "$a0, -1");
    }

    #[test]
    fn three_register() {
        // rd=4 ($a0), rj=5 ($a1), rk=6 ($a2) throughout:
        // sub<<15 | 6<<10 | 5<<5 | 4.
        for (word, name) in [
            (0x0010_18a4, "add.w"),
            (0x0010_98a4, "add.d"),
            (0x0011_18a4, "sub.w"),
            (0x0011_98a4, "sub.d"),
            (0x0012_18a4, "slt"),
            (0x0012_98a4, "sltu"),
            (0x0013_18a4, "maskeqz"),
            (0x0013_98a4, "masknez"),
            (0x0014_18a4, "nor"),
            (0x0014_98a4, "and"),
            (0x0015_18a4, "or"),
            (0x0015_98a4, "xor"),
            (0x0016_18a4, "orn"),
            (0x0016_98a4, "andn"),
            (0x0017_18a4, "sll.w"),
            (0x0017_98a4, "srl.w"),
            (0x0018_18a4, "sra.w"),
            (0x0018_98a4, "sll.d"),
            (0x0019_18a4, "srl.d"),
            (0x0019_98a4, "sra.d"),
            (0x001a_18a4, "rotr.b"),
            (0x001a_98a4, "rotr.h"),
            (0x001b_18a4, "rotr.w"),
            (0x001b_98a4, "rotr.d"),
            (0x001c_18a4, "mul.w"),
            (0x001c_98a4, "mulh.w"),
            (0x001d_18a4, "mulh.wu"),
            (0x001d_98a4, "mul.d"),
            (0x001e_18a4, "mulh.d"),
            (0x001e_98a4, "mulh.du"),
            (0x001f_18a4, "mulw.d.w"),
            (0x001f_98a4, "mulw.d.wu"),
            (0x0020_18a4, "div.w"),
            (0x0020_98a4, "mod.w"),
            (0x0021_18a4, "div.wu"),
            (0x0021_98a4, "mod.wu"),
            (0x0022_18a4, "div.d"),
            (0x0022_98a4, "mod.d"),
            (0x0023_18a4, "div.du"),
            (0x0023_98a4, "mod.du"),
        ] {
            let i = d(word);
            assert_eq!(i.mnemonic, name, "{word:08x}");
            assert_eq!(i.operands, "$a0, $a1, $a2", "{word:08x}");
            assert_eq!(i.kind, InstrKind::Normal, "{word:08x}");
        }
    }

    #[test]
    fn immediate_shifts() {
        // .w: sub<<16 | 1<<15 | shamt5<<10 | 5<<5 | 4.
        // slli.w $r4,$r5,3: 0x40<<16 | 1<<15 | 3<<10 | ...
        let i = d(0x0040_8ca4);
        assert_eq!(i.mnemonic, "slli.w");
        assert_eq!(i.operands, "$a0, $a1, #3");
        // srli.w ...,31: 0x44<<16 | 1<<15 | 31<<10 | ...
        let i = d(0x0044_fca4);
        assert_eq!(i.mnemonic, "srli.w");
        assert_eq!(i.operands, "$a0, $a1, #31");
        // srai.w ...,3: 0x48<<16 | 1<<15 | 3<<10 | ...
        let i = d(0x0048_8ca4);
        assert_eq!(i.mnemonic, "srai.w");
        // .d: sub<<16 | shamt6<<10 | 5<<5 | 4, no fixed bit 15.
        // slli.d ...,3: bit 15 clear, amount is bits [15:10] = 3.
        let i = d(0x0041_0ca4);
        assert_eq!(i.mnemonic, "slli.d");
        assert_eq!(i.operands, "$a0, $a1, #3");
        // slli.d ...,40: 0x41<<16 | 40<<10 | ... (bit 15 is amount data).
        let i = d(0x0041_a0a4);
        assert_eq!(i.mnemonic, "slli.d");
        assert_eq!(i.operands, "$a0, $a1, #40");
        // srli.d ...,40: 0x45<<16 | 40<<10 | ...
        let i = d(0x0045_a0a4);
        assert_eq!(i.mnemonic, "srli.d");
        assert_eq!(i.operands, "$a0, $a1, #40");
        // srai.d ...,63: 0x49<<16 | 63<<10 | ...
        let i = d(0x0049_fca4);
        assert_eq!(i.mnemonic, "srai.d");
        assert_eq!(i.operands, "$a0, $a1, #63");
    }

    #[test]
    fn branches() {
        // Conditional: top<<26 | 4<<10 | rj=4<<5 | rk=5, byte
        // offset 4*4=16 from 0x10000. Tops 0x16..0x1b.
        for (word, name) in [
            (0x5800_1085, "beq"),
            (0x5c00_1085, "bne"),
            (0x6000_1085, "blt"),
            (0x6400_1085, "bge"),
            (0x6800_1085, "bltu"),
            (0x6c00_1085, "bgeu"),
        ] {
            let i = d(word);
            assert_eq!(i.mnemonic, name, "{word:08x}");
            assert_eq!(i.kind, InstrKind::CondJump, "{word:08x}");
            assert_eq!(i.target, Some(0x10010), "{word:08x}");
            assert_eq!(i.operands, "$a0, $a1, 0x10010", "{word:08x}");
        }
        // Backward beq: 0x16<<26 | (-2&0xffff)<<10 | 4<<5 | 5 at
        // 0x10008 targets 0x10000 (the assembler's own word).
        let i = decode_word(0x5bff_f885, 0x10008).unwrap();
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x10000));
        // b: rotated offs26. 0x50100000 at 0x10000: low half
        // 1024 in [25:10], high half 0 in [9:0]; 1024*4 = 0x1000.
        // A straight [25:0] read would give 0x100000<<2, i.e.
        // target 0x410000, so this pins the rotation.
        let i = d(0x5010_0000);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x11000));
        // b -4: offs26=-1 encodes to all-ones in both halves.
        let i = decode_word(0x53ff_ffff, 0x10004).unwrap();
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.target, Some(0x10000));
        // bl +16: 0x15<<26 | 4<<10.
        let i = d(0x5400_1000);
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x10010));
        // bl +1M: offs26=262144 = 0x40000: low half 0 in [25:10],
        // high half 4 in [9:0] -> word 0x54000004.
        let i = d(0x5400_0004);
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.target, Some(0x110000));
    }

    #[test]
    fn loads_stores() {
        // rd=4 ($a0), rj=3 ($sp), si12=8 unless noted:
        // 0x0a<<26 | sub<<22 | si12<<10 | 3<<5 | 4.
        for (word, name) in [
            (0x2800_2064, "ld.b"),
            (0x2840_2064, "ld.h"),
            (0x2880_2064, "ld.w"),
            (0x28c0_2064, "ld.d"),
            (0x2900_2064, "st.b"),
            (0x2940_2064, "st.h"),
            (0x2980_2064, "st.w"),
            (0x29c0_2064, "st.d"),
            (0x2a00_2064, "ld.bu"),
            (0x2a40_2064, "ld.hu"),
            (0x2a80_2064, "ld.wu"),
        ] {
            let i = d(word);
            assert_eq!(i.mnemonic, name, "{word:08x}");
            assert_eq!(i.operands, "$a0, $sp, 8", "{word:08x}");
            assert_eq!(i.kind, InstrKind::Normal, "{word:08x}");
        }
        // ld.d $r4,$r3,-8: sub 3, si12=-8 -> 0x28ffe064 (assembler word).
        let i = d(0x28ff_e064);
        assert_eq!(i.mnemonic, "ld.d");
        assert_eq!(i.operands, "$a0, $sp, -8");
        // st.d $r4,$r3,-8: sub 7, si12=-8.
        let i = d(0x29ff_e064);
        assert_eq!(i.mnemonic, "st.d");
        assert_eq!(i.operands, "$a0, $sp, -8");
        // ld.wu $r4,$r3,-4: sub 10, si12=-4.
        let i = d(0x2abf_f064);
        assert_eq!(i.mnemonic, "ld.wu");
        assert_eq!(i.operands, "$a0, $sp, -4");
    }

    #[test]
    fn csr_and_system() {
        // csr=0x10, rd=4: 1<<26 | 0x10<<10 | rj<<5 | 4 with
        // rj=0 csrrd, rj=1 csrwr, rj=5 csrxchg.
        let i = d(0x0400_4004);
        assert_eq!(i.mnemonic, "csrrd");
        assert_eq!(i.operands, "$a0, 0x10");
        let i = d(0x0400_4024);
        assert_eq!(i.mnemonic, "csrwr");
        assert_eq!(i.operands, "$a0, 0x10");
        let i = d(0x0400_40a4);
        assert_eq!(i.mnemonic, "csrxchg");
        assert_eq!(i.operands, "$a0, $a1, 0x10");
        // ertn is the single fixed word 0x06483800.
        let i = d(0x0648_3800);
        assert_eq!(i.mnemonic, "ertn");
        assert_eq!(i.kind, InstrKind::Ret);
        // syscall/break: 0x56<<15 / 0x54<<15 | code15.
        let i = d(0x002b_0123);
        assert_eq!(i.mnemonic, "syscall");
        assert_eq!(i.operands, "0x123");
        assert_eq!(i.kind, InstrKind::Normal);
        let i = d(0x002a_7abc);
        assert_eq!(i.mnemonic, "break");
        assert_eq!(i.operands, "0x7ABC");
        // dbar/ibar: 0x70e4<<15 / 0x70e5<<15 | hint15.
        let i = d(0x3872_0123);
        assert_eq!(i.mnemonic, "dbar");
        assert_eq!(i.operands, "0x123");
        let i = d(0x3872_8123);
        assert_eq!(i.mnemonic, "ibar");
        assert_eq!(i.operands, "0x123");
    }

    #[test]
    fn sweep_endian_unknown_and_bounds() {
        // LE: nop, an unknown word, addi.w -16 (0x02bfc0a4).
        let mut bytes = 0x0340_0000u32.to_le_bytes().to_vec();
        bytes.extend(0xdead_beefu32.to_le_bytes());
        bytes.extend(0x02bf_c0a4u32.to_le_bytes());
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 3);
        assert_eq!(ins[0].mnemonic, "nop");
        assert_eq!(ins[0].addr, 0x1000);
        assert_eq!(ins[1].mnemonic, ".inst");
        assert_eq!(ins[1].operands, "EFBEADDE");
        assert_eq!(ins[1].addr, 0x1004);
        assert_eq!(ins[1].bytes.len(), 4);
        assert_eq!(ins[2].mnemonic, "addi.w");
        assert_eq!(ins[2].addr, 0x1008);
        // BE: the same word in big-endian bytes decodes identically
        // and keeps its original bytes.
        let be = 0x02bf_c0a4u32.to_be_bytes();
        let ins = sweep(&be, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "addi.w");
        assert_eq!(ins[0].operands, "$a0, $a1, -0x10");
        assert_eq!(ins[0].bytes, be.to_vec());
        // Reserved/out-of-subset slots stay .inst (all three are
        // `.word` in GNU objdump): slli.w with bit 15 clear
        // (0x40<<16 | 5<<5 | 4), preld (ld/st sub 11, si12=8,
        // rj=3, rd=4), csrrd with a >14-bit CSR field.
        for word in [0x0040_00a4u32, 0x2ac0_2064, 0x07ff_fc04] {
            let ins = sweep(&word.to_le_bytes(), 0x1000, true);
            assert_eq!(ins.len(), 1, "{word:08x}");
            assert_eq!(ins[0].mnemonic, ".inst", "{word:08x}");
            assert_eq!(ins[0].bytes.len(), 4, "{word:08x}");
        }
        // Bounds-safe: empty input and a partial trailing word
        // emit no partial instruction (as in the MIPS decoder).
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0x00, 0x00, 0x40], 0x1000, true).is_empty());
        let mut partial = 0x0340_0000u32.to_le_bytes().to_vec();
        partial.push(0xff);
        assert_eq!(sweep(&partial, 0x1000, true).len(), 1);
    }
}

mod m6502_tests {
    use decompilation_craft::isa::m6502::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::m6502::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x8000).unwrap().0
    }

    #[test]
    fn official_table_count() {
        // 151 official opcodes (6502 datasheet table); the other 105
        // are illegal/undocumented and must not decode.
        let n = (0u16..=0xff)
            .filter(|&op| opcode(op as u8).is_some())
            .count();
        assert_eq!(n, 151);
    }

    #[test]
    fn loads_and_addressing_modes() {
        let i = d(&[0xA9, 0x12]); // LDA #$12 (A9)
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("lda", "#$12"));
        assert_eq!(i.bytes.len(), 2);
        let i = d(&[0xA5, 0x12]); // LDA $12 (A5, zero page)
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("lda", "$12"));
        let i = d(&[0xAD, 0x34, 0x12]); // LDA $1234 (AD, lo hi)
        assert_eq!(i.operands, "$1234");
        assert_eq!(i.bytes.len(), 3);
        assert_eq!(i.target, None); // a memory operand is not a jump target
        let i = d(&[0xBD, 0x34, 0x12]); // LDA $1234,X (BD)
        assert_eq!(i.operands, "$1234,X");
        let i = d(&[0xB9, 0x34, 0x12]); // LDA $1234,Y (B9)
        assert_eq!(i.operands, "$1234,Y");
        let i = d(&[0xA1, 0x12]); // LDA ($12,X) (A1)
        assert_eq!(i.operands, "($12,X)");
        let i = d(&[0xB1, 0x12]); // LDA ($12),Y (B1)
        assert_eq!(i.operands, "($12),Y");
        let i = d(&[0xB6, 0x12]); // LDX $12,Y (B6, zero-page,Y)
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("ldx", "$12,Y"));
        let i = d(&[0xBE, 0x34, 0x12]); // LDX $1234,Y (BE)
        assert_eq!(i.operands, "$1234,Y");
        let i = d(&[0x96, 0x12]); // STX $12,Y (96)
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("stx", "$12,Y"));
        let i = d(&[0x0A]); // ASL a (0A, accumulator)
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("asl", "a"));
        assert_eq!(i.bytes.len(), 1);
        let i = d(&[0x16, 0x12]); // ASL $12,X (16)
        assert_eq!(i.operands, "$12,X");
    }

    #[test]
    fn control_flow() {
        // JSR $6000 (20 lo hi)
        let i = d(&[0x20, 0x00, 0x60]);
        assert_eq!(i.mnemonic, "jsr");
        assert_eq!(i.operands, "$6000");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x6000));
        // JMP $6000 (4C) and JMP ($6000) (6C, indirect: no target)
        let i = d(&[0x4C, 0x00, 0x60]);
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x6000));
        let i = d(&[0x6C, 0x00, 0x60]);
        assert_eq!(i.operands, "($6000)");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        // BNE -2 at $8000 -> $8000 (D0 FE); BEQ +16 -> $8012 (F0 10)
        let i = d(&[0xD0, 0xFE]);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x8000));
        let i = d(&[0xF0, 0x10]);
        assert_eq!(i.target, Some(0x8012));
        // RTS/RTI return; BRK is a software interrupt (Normal); NOP
        assert_eq!(d(&[0x60]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x40]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x00]).kind, InstrKind::Normal);
        assert_eq!(d(&[0x00]).bytes.len(), 1);
        assert_eq!(d(&[0xEA]).kind, InstrKind::Nop);
    }

    #[test]
    fn illegal_and_truncated() {
        // 0x02 and 0xFF are illegal: .inst, one byte, then resync.
        let v = sweep(&[0x02, 0xA9, 0x12], 0x8000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 1);
        assert_eq!(v[1].mnemonic, "lda");
        assert_eq!(v[1].addr, 0x8001);
        assert_eq!(sweep(&[0xFF], 0x8000)[0].mnemonic, ".inst");
        // absolute LDA missing its high byte at end of buffer
        let v = sweep(&[0xAD, 0x34], 0x8000);
        assert!(
            v.iter()
                .all(|i| i.mnemonic == ".inst" && i.bytes.len() == 1)
        );
    }

    #[test]
    fn sweep_lengths() {
        // LDA #$01 / STA $2000 / RTS
        let v = sweep(&[0xA9, 0x01, 0x8D, 0x00, 0x20, 0x60], 0x8000);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].addr, 0x8000);
        assert_eq!(v[1].addr, 0x8002);
        assert_eq!(v[1].operands, "$2000");
        assert_eq!(v[2].addr, 0x8005);
    }
}

mod m6800_tests {
    use decompilation_craft::isa::m6800::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::m6800::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x1000).unwrap().0
    }

    #[test]
    fn official_table_count() {
        // Manual Table 3-1: 197 valid machine codes, 59 unassigned.
        let n = (0u16..=0xff)
            .filter(|&op| decode(&[op as u8, 0x12, 0x34], 0x1000).is_some())
            .count();
        assert_eq!(n, 197);
    }

    #[test]
    fn accumulator_group() {
        // Table 3-1, row 8x immediate: 86 LDAA #data8; C6 LDAB.
        let i = d(&[0x86, 0x12]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("ldaa", "#$12"));
        assert_eq!(i.bytes.len(), 2);
        assert_eq!(d(&[0xC6, 0x12]).mnemonic, "ldab");
        assert_eq!(d(&[0x8B, 0x05]).mnemonic, "adda"); // 8B ADDA #
        assert_eq!(d(&[0xF0, 0x12, 0x34]).mnemonic, "subb"); // F0 SUBB ext
        assert_eq!(d(&[0xF0, 0x12, 0x34]).operands, "$1234");
        // 96 LDAA direct, B7 STAA extended, A7 STAA indexed
        assert_eq!(d(&[0x96, 0x12]).operands, "$12");
        let i = d(&[0xB7, 0x12, 0x34]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("staa", "$1234")
        );
        assert_eq!(d(&[0xA7, 0x10]).operands, "$10,X");
        // 87 STAA immediate does not exist
        assert!(decode(&[0x87, 0x12], 0x1000).is_none());
        assert!(decode(&[0x83, 0x12], 0x1000).is_none()); // column 3
    }

    #[test]
    fn index_and_stack_pointer_ops() {
        // 8E LDS #data16 (3 bytes, big-endian); CE is LDX #data16,
        // not LDS - the two differ by group (A: 8E, B: CE).
        let i = d(&[0x8E, 0x12, 0x34]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("lds", "#$1234")
        );
        assert_eq!(i.bytes.len(), 3);
        let i = d(&[0xCE, 0x12, 0x34]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ldx", "#$1234")
        );
        // LDS indexed is AE, LDX indexed is EE; STX indexed is EF.
        assert_eq!(d(&[0xAE, 0x10]).mnemonic, "lds");
        assert_eq!(d(&[0xAE, 0x10]).operands, "$10,X");
        assert_eq!(d(&[0xEE, 0x10]).mnemonic, "ldx");
        assert_eq!(d(&[0xEF, 0x10]).mnemonic, "stx");
        assert_eq!(d(&[0xEF, 0x10]).bytes.len(), 2);
        // CPX immediate 8C is 3 bytes; CPX direct 9C is 2.
        assert_eq!(d(&[0x8C, 0x12, 0x34]).operands, "#$1234");
        assert_eq!(d(&[0x8C, 0x12, 0x34]).bytes.len(), 3);
        assert_eq!(d(&[0x9C, 0x12]).bytes.len(), 2);
        // 30 TSX, 35 TXS, 32 PULA, 36 PSHA (inherent row 3x)
        assert_eq!(d(&[0x30]).mnemonic, "tsx");
        assert_eq!(d(&[0x35]).mnemonic, "txs");
        assert_eq!(d(&[0x32]).mnemonic, "pula");
        assert_eq!(d(&[0x36]).mnemonic, "psha");
        assert_eq!(d(&[0x31]).mnemonic, "ins");
        assert_eq!(d(&[0x34]).mnemonic, "des");
    }

    #[test]
    fn single_operand_and_control() {
        // 40 NEGA, 60 NEG indexed, 7F CLR extended, 6E JMP indexed
        let i = d(&[0x40]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("nega", ""));
        assert_eq!(d(&[0x60, 0x10]).operands, "$10,X");
        assert_eq!(d(&[0x7F, 0x12, 0x34]).operands, "$1234");
        let i = d(&[0x6E, 0x10]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jmp", InstrKind::Jump));
        assert_eq!(i.target, None);
        let i = d(&[0x7E, 0x12, 0x34]); // JMP extended
        assert_eq!(i.target, Some(0x1234));
        // JSR indexed AD / extended BD
        let i = d(&[0xAD, 0x10]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jsr", InstrKind::Call));
        assert_eq!(i.target, None);
        assert_eq!(d(&[0xBD, 0x12, 0x34]).target, Some(0x1234));
        // inherent row: 01 NOP, 08 INX, 1B ABA, 39 RTS, 3B RTI
        assert_eq!(d(&[0x01]).kind, InstrKind::Nop);
        assert_eq!(d(&[0x08]).mnemonic, "inx");
        assert_eq!(d(&[0x1B]).mnemonic, "aba");
        assert_eq!(d(&[0x39]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x3B]).kind, InstrKind::Ret);
    }

    #[test]
    fn branches() {
        // 20 BRA rel, 27 BEQ rel, 8D BSR rel (signed, from PC+2)
        let i = d(&[0x20, 0x10]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("bra", InstrKind::Jump));
        assert_eq!(i.target, Some(0x1012));
        let i = d(&[0x27, 0xFE]); // BEQ -2
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1000));
        let i = d(&[0x8D, 0xFE]); // BSR -2
        assert_eq!((i.mnemonic.as_str(), i.kind), ("bsr", InstrKind::Call));
        assert_eq!(i.target, Some(0x1000));
        assert_eq!(d(&[0x24, 0x00]).mnemonic, "bcc"); // 24 BCC
    }

    #[test]
    fn unassigned_and_truncated() {
        // 00, 21 (BRN is a 6801 addition), 9D and C7 are unassigned.
        for op in [0x00u8, 0x21, 0x9D, 0xC7, 0x38] {
            assert!(decode(&[op, 0x12, 0x34], 0x1000).is_none(), "{op:02X}");
            assert_eq!(sweep(&[op], 0x1000)[0].mnemonic, ".inst");
        }
        // resync after an unassigned byte
        let v = sweep(&[0x00, 0x86, 0x12], 0x1000);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].mnemonic, "ldaa");
        // extended form truncated at end of buffer -> .inst bytes
        let v = sweep(&[0xB6, 0x12], 0x1000);
        assert!(v.iter().all(|i| i.mnemonic == ".inst"));
    }

    #[test]
    fn sweep_lengths() {
        // LDAA #$01 / LDS $10,X / RTS
        let v = sweep(&[0x86, 0x01, 0xAE, 0x10, 0x39], 0x1000);
        assert_eq!(v.len(), 3);
        assert_eq!(v[2].addr, 0x1004);
    }
}

mod m8c_tests {
    use decompilation_craft::isa::m8c::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::m8c::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, false)[0].clone()
    }

    #[test]
    fn common_m8c() {
        assert_eq!(d(&[0x40]).mnemonic, "nop"); // nop
        // mov a, #0x42: opcode 0x50 + imm8.
        let i = d(&[0x50, 0x42]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "a, #0x42")
        );
        // add a, #1: ALU group op73=0, op20=1 -> 0x01.
        let i = d(&[0x01, 0x01]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("add", "a, #1"));
        // sub a, [x+0x10]: op73=2, op20=3 -> 0x13.
        let i = d(&[0x13, 0x10]);
        assert_eq!(i.operands, "a, [x+0x10]");
        // adc a, [x-1]: op73=1, op20=3 -> 0x0B, disp8 = 0xFF.
        let i = d(&[0x0b, 0xff]);
        assert_eq!(i.operands, "a, [x-1]");
        // mov [0x20], a: 0x53; mov [0x20], #0x7F: 0x55 (3 bytes).
        assert_eq!(d(&[0x53, 0x20]).operands, "0x20, a");
        let i = d(&[0x55, 0x20, 0x7f]);
        assert_eq!(i.bytes.len(), 3);
        assert_eq!(i.operands, "0x20, #0x7F");
        // cmp a, #5.
        assert_eq!(d(&[0x39, 0x05]).mnemonic, "cmp");
        // push a / pop x / ret / reti.
        assert_eq!(d(&[0x08]).operands, "a");
        assert_eq!(d(&[0x20]).mnemonic, "pop");
        assert_eq!(d(&[0x7f]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x7e]).mnemonic, "reti");
        // jmp +16: rel12 word 0x810 -> target = addr + 1 + 16.
        let i = d(&[0x80, 0x10]);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.target, Some(0x1011));
        assert_eq!(i.kind, InstrKind::Jump);
        // call -4: word 0x9FFC -> target = addr + 2 - 4.
        let i = d(&[0x90, 0xfc]);
        // NOTE: srel12 low byte 0xFC with top nibble 9 gives rel = -4:
        // word bytes [0x9F,0xFC]? see below; [0x90,0xFC] is rel 0x0FC.
        assert_eq!(i.target, Some(0x10fe));
        // jz +0: word 0xA000, target = addr + 1.
        let i = d(&[0xa0, 0x00]);
        assert_eq!(i.mnemonic, "jz");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1001));
        // lcall 0x1234: 0x7C + addr16 big-endian, 3 bytes.
        let i = d(&[0x7c, 0x12, 0x34]);
        assert_eq!(i.mnemonic, "lcall");
        assert_eq!(i.target, Some(0x1234));
        assert_eq!(i.bytes.len(), 3);
        // inc a / dec x / inc [0x20] / swap a, x / mov x, sp.
        assert_eq!(d(&[0x74]).mnemonic, "inc");
        assert_eq!(d(&[0x79]).operands, "x");
        assert_eq!(d(&[0x76, 0x20]).operands, "0x20");
        assert_eq!(d(&[0x4b]).operands, "a, x");
        assert_eq!(d(&[0x4f]).operands, "x, sp");
        // add sp, #-2: 0x38 + simm8 0xFE.
        assert_eq!(d(&[0x38, 0xfe]).operands, "sp, #-2");
        // and f, #0xF0: 0x70.
        assert_eq!(d(&[0x70, 0xf0]).mnemonic, "and");
        // asl [x+4] / rrc a.
        assert_eq!(d(&[0x66, 0x04]).operands, "[x+4]");
        assert_eq!(d(&[0x6d]).mnemonic, "rrc");
    }

    #[test]
    fn little_endian_and_truncated() {
        // lcall operand bytes little-endian under le=true.
        let i = sweep(&[0x7c, 0x34, 0x12], 0x1000, true)[0].clone();
        assert_eq!(i.target, Some(0x1234));
        // Truncated mov a, #imm: one-byte .inst fallback, no panic.
        let ins = sweep(&[0x50], 0x1000, false);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 1);
        // Truncated rel12 form: width capped at the remaining byte.
        let ins = sweep(&[0x80], 0x1000, false);
        assert_eq!(ins[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, false).is_empty());
    }
}

mod mcs96_tests {
    use decompilation_craft::isa::mcs96::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::mcs96::*; replaced by the pub import above)

    fn d(b: &[u8]) -> Instruction {
        decode(b, 0x100).unwrap().0
    }

    #[test]
    fn nop_is_fd_skip_is_00() {
        // 0xFD = NOP; 0x00 nn = SKIP (2 bytes), per the opcode tables.
        assert_eq!(d(&[0xFD]).mnemonic, "nop");
        let s = d(&[0x00, 0x03]);
        assert_eq!(s.mnemonic, "skip");
        assert_eq!(s.bytes.len(), 2);
    }

    #[test]
    fn alu_modes_and_order() {
        // LD dst,src direct: 0xA0 src dst (bytes are operand, then dst reg).
        assert_eq!(d(&[0xA0, 0x10, 0x12]).text(), "ld 0x12, 0x10");
        // LD with imm16: 0xA1 lo hi dst.
        assert_eq!(d(&[0xA1, 0x34, 0x12, 0x10]).text(), "ld 0x10, #0x1234");
        // ADD 2-op word direct: 0x64 src dst.
        assert_eq!(d(&[0x64, 0x10, 0x12]).text(), "add 0x12, 0x10");
        // Byte form imm8: ADDB 0x75 imm dst.
        assert_eq!(d(&[0x75, 0x05, 0x11]).text(), "addb 0x11, #0x05");
        // 3-operand ADD: 0x44 src res dst order in bytes, printed dst,src1,src2.
        assert_eq!(d(&[0x44, 0x10, 0x12, 0x14]).text(), "add 0x14, 0x12, 0x10");
        // Indirect auto-increment: odd address byte.
        assert_eq!(d(&[0xA2, 0x13, 0x10]).text(), "ld 0x10, [0x12]+");
        // Indexed short: even base byte + signed offset.
        assert_eq!(d(&[0xA3, 0x12, 0x04, 0x10]).text(), "ld 0x10, 0x4[0x12]");
        // 0xFE-prefixed signed MUL: FE 6C src dst.
        assert_eq!(d(&[0xFE, 0x6C, 0x10, 0x12]).text(), "mul 0x12, 0x10");
        // Unary/shift: INC word reg 0x07; SHL count,reg 0x09.
        assert_eq!(d(&[0x07, 0x10]).text(), "inc 0x10");
        assert_eq!(d(&[0x09, 0x03, 0x10]).text(), "shl #3, 0x10");
        // ST reg,reg: 0xC0 src dst bytes, printed dst, src.
        assert_eq!(d(&[0xC0, 0x10, 0x12]).text(), "st 0x12, 0x10");
    }

    #[test]
    fn branches_and_calls() {
        // SJMP disp11 0: 0x20 0x00 at 0x100 -> 0x102.
        let s = d(&[0x20, 0x00]);
        assert_eq!(s.target, Some(0x102));
        // SCALL disp11 -2: 0x2F 0xFE at 0x100 -> 0x100.
        let c = d(&[0x2F, 0xFE]);
        assert_eq!(c.mnemonic, "scall");
        assert_eq!(c.target, Some(0x100));
        // LCALL imm16 LE: 0xEF 0x34 0x12 -> 0x1234.
        let l = d(&[0xEF, 0x34, 0x12]);
        assert_eq!(l.mnemonic, "lcall");
        assert_eq!(l.target, Some(0x1234));
        assert_eq!(l.kind, InstrKind::Call);
        // LJMP: 0xE7.
        assert_eq!(d(&[0xE7, 0x00, 0x20]).target, Some(0x2000));
        // JNE rel8: 0xD7 0xFE -> JE-family cond jump back to 0x100.
        let j = d(&[0xD7, 0xFE]);
        assert_eq!(j.mnemonic, "jne");
        assert_eq!(j.kind, InstrKind::CondJump);
        assert_eq!(j.target, Some(0x100));
        // JBS reg.bit, disp11: 0x3A reg 0x00.
        let b = d(&[0x3A, 0x10, 0x00]);
        assert_eq!(b.mnemonic, "jbs");
        assert_eq!(b.target, Some(0x103 + 0x200));
        // DJNZ reg, rel8: 0xE0 reg 0xFE.
        let dj = d(&[0xE0, 0x10, 0xFE]);
        assert_eq!(dj.mnemonic, "djnz");
        assert_eq!(dj.target, Some(0x101));
        assert_eq!(d(&[0xF0]).kind, InstrKind::Ret);
    }

    #[test]
    fn sweep_advances_and_unknowns() {
        let v = sweep(&[0xA0, 0x10, 0x12, 0xFD, 0xE7, 0x00, 0x20], 0x200);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].mnemonic, "nop");
        assert_eq!(v[2].addr, 0x204);
        // 0x10 is unassigned; a truncated LD falls back to .inst bytes.
        assert!(decode(&[0x10], 0).is_none());
        assert!(decode(&[0xA1, 0x00], 0).is_none());
    }
}

mod msp430_tests {
    use decompilation_craft::isa::msp430::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::msp430::*; replaced by the pub import above)

    fn words(ws: &[u16], le: bool) -> Vec<Instruction> {
        let mut bytes = Vec::new();
        for w in ws {
            bytes.extend_from_slice(&if le { w.to_le_bytes() } else { w.to_be_bytes() });
        }
        sweep(&bytes, 0x1000, le)
    }

    fn one(word: u16) -> Instruction {
        words(&[word], true).into_iter().next().unwrap()
    }

    #[test]
    fn format_i_mov_imm_abs_derived_by_fields() {
        // mov #1, &0x200 by fields: opcode 4<<12 = 0x4000, source PC
        // with As=3 (immediate, bits5-4) -> 3<<4, BW=0, destination
        // SR (r2) with Ad=1 (bit7, absolute) -> 1<<7 | 2. First word
        // = 0x4000|0x30|0x80|0x02 = 0x40B2 (LE bytes B2 40), then the
        // immediate word 0x0001, then the absolute address 0x0200.
        let out = words(&[0x40B2, 0x0001, 0x0200], true);
        assert_eq!(out.len(), 1);
        let i = &out[0];
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "#1, &0x0200");
        assert_eq!(i.bytes.len(), 6);
        assert_eq!(&i.bytes[..2], &[0xB2, 0x40]);
        // mov r5, r6: 4<<12 | 5<<8 | 6 = 0x4506
        let i = one(0x4506);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r5, r6");
        // mov @r5+, r6: src r5 As=3 -> 0x4500 | 3<<4 | 6 = 0x4536
        let i = one(0x4536);
        assert_eq!(i.operands, "@r5+, r6");
        // mov -4(r5), r6: src r5 As=1, ext 0xFFFC = -4:
        // 0x4500 | 1<<4 | 6 = 0x4516, ext word 0xFFFC
        let out = words(&[0x4516, 0xFFFC], true);
        assert_eq!(out[0].mnemonic, "mov");
        assert_eq!(out[0].operands, "-4(r5), r6");
    }

    #[test]
    fn format_i_byte_bis_cmp_indexed() {
        // add.b #4, r7: opcode 5, CG1 r2 As=2 is #4 (no ext), BW=1:
        // 0x5000 | 2<<8 | 1<<6 | 2<<4 | 7 = 0x5267
        let i = one(0x5267);
        assert_eq!(i.mnemonic, "add.b");
        assert_eq!(i.operands, "#4, r7");
        assert_eq!(i.bytes.len(), 2);
        // cmp #0x1234, 16(r6): opcode 9, src PC As=3 imm, BW=0,
        // dst r6 Ad=1: 0x9000 | 3<<4 | 1<<7 | 6 = 0x90B6, exts
        // 0x1234 then 0x0010 (src ext before dst ext)
        let out = words(&[0x90B6, 0x1234, 0x0010], true);
        assert_eq!(out[0].mnemonic, "cmp");
        assert_eq!(out[0].operands, "#0x1234, 16(r6)");
        assert_eq!(out[0].bytes.len(), 6);
        // bis r5, r6: opcode 0xD -> 0xD506 (the OR operation)
        let i = one(0xD506);
        assert_eq!(i.mnemonic, "bis");
        assert_eq!(i.operands, "r5, r6");
    }

    #[test]
    fn format_ii_single_and_aliases() {
        // nop alias 0x4303 = mov #0, r3 (see header)
        let i = one(0x4303);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // push r5: 0x1000 | 4<<7 | 5 = 0x1205
        let i = one(0x1205);
        assert_eq!(i.mnemonic, "push");
        assert_eq!(i.operands, "r5");
        // swpb r5: 0x1000 | 1<<7 | 5 = 0x1085
        let i = one(0x1085);
        assert_eq!(i.mnemonic, "swpb");
        assert_eq!(i.operands, "r5");
        // rra.b r6: 0x1000 | 2<<7 | 1<<6 | 6 = 0x1146
        let i = one(0x1146);
        assert_eq!(i.mnemonic, "rra.b");
        assert_eq!(i.operands, "r6");
        // reti: 0x1300 exactly
        let i = one(0x1300);
        assert_eq!(i.mnemonic, "reti");
        assert_eq!(i.kind, InstrKind::Ret);
        // call #0x2000: 0x1000 | 5<<7 | 3<<4 | 0 = 0x12B0, ext 0x2000
        let out = words(&[0x12B0, 0x2000], true);
        assert_eq!(out[0].mnemonic, "call");
        assert_eq!(out[0].operands, "#0x2000");
        assert_eq!(out[0].kind, InstrKind::Call);
        assert_eq!(out[0].target, Some(0x2000));
        assert_eq!(out[0].bytes.len(), 4);
    }

    #[test]
    fn jumps_relative_targets() {
        // jmp +2 words at 0x1000: 0x2000 | 7<<10 | 2 = 0x3C02,
        // target = 0x1000 + 2 + 2*2 = 0x1006
        let i = one(0x3C02);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::Jump);
        // jeq -1: 0x2000 | 1<<10 | 0x3FF = 0x27FF (offset -1),
        // target = 0x1000 + 2 - 2 = 0x1000
        let i = one(0x27FF);
        assert_eq!(i.mnemonic, "jeq");
        assert_eq!(i.target, Some(0x1000));
        assert_eq!(i.kind, InstrKind::CondJump);
        // jge +0: 0x2000 | 5<<10 = 0x3400, target = next word
        let i = one(0x3400);
        assert_eq!(i.mnemonic, "jge");
        assert_eq!(i.target, Some(0x1002));
        assert_eq!(i.kind, InstrKind::CondJump);
    }

    #[test]
    fn symbolic_and_unknown_and_truncated() {
        // mov symbolic: src PC As=1, dst r6: 0x4000|1<<4|6 = 0x4016,
        // ext 0x0010 at 0x1002 -> target 0x1012
        let out = words(&[0x4016, 0x0010], true);
        assert_eq!(out[0].operands, "0x1012, r6");
        // top nibble 0 is not an instruction
        let i = one(0x0000);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.operands, "0000");
        // Format II reserved sub-opcode 7: 0x1000 | 7<<7 = 0x1380
        let i = one(0x1380);
        assert_eq!(i.mnemonic, ".inst");
        // truncated mov #1, &0x200 (extension words missing)
        let out = sweep(&[0xB2, 0x40], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
        // lone trailing byte and empty input
        let out = sweep(&[0x01], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }

    #[test]
    fn big_endian_and_sweep_advance() {
        // mov r5, r6 stored big-endian
        let out = words(&[0x4506], false);
        assert_eq!(out[0].mnemonic, "mov");
        assert_eq!(out[0].operands, "r5, r6");
        // two instructions advance by their lengths
        let out = words(&[0x4506, 0x1205], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].addr, 0x1002);
        assert_eq!(out[1].mnemonic, "push");
    }
}

mod nanomips_tests {
    use decompilation_craft::isa::nanomips::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::nanomips::*; replaced by the pub import above)

    fn sweep_words(words: &[u16], little_endian: bool) -> Vec<Instruction> {
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&if little_endian {
                w.to_le_bytes()
            } else {
                w.to_be_bytes()
            });
        }
        sweep(&bytes, 0x1000, little_endian)
    }

    fn one16(word: u16) -> Instruction {
        sweep_words(&[word], true).into_iter().next().unwrap()
    }

    /// 32-bit word -> its two halfwords, major halfword first.
    fn one32(word: u32) -> Instruction {
        sweep_words(&[(word >> 16) as u16, (word & 0xFFFF) as u16], true)
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn move_and_li16() {
        // move $a0,$v0: P16_MV major 0x04, rd5=4, rs5=2
        //   0x04<<10 | 4<<5 | 2 = 0x1082
        let i = one16(0x1082);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "a0, v0");
        assert_eq!(i.bytes.len(), 2);

        // li $a0,5: LI16 major 0x34, rt3=4, imm7=5 -> 0xD205
        // (LLVM 16bit.mir encoding bytes [0x05,0xd2] little-endian)
        let i = one16(0xD205);
        assert_eq!(i.mnemonic, "li");
        assert_eq!(i.operands, "a0, 5");

        // li $a0,-1: imm7=127 -> 0xD27F
        let i = one16(0xD27F);
        assert_eq!(i.operands, "a0, -1");
    }

    #[test]
    fn addiu16_family() {
        // addiu $a0,$sp,4: ADDIUR1SP major 0x1C, rt3=4(a0), bit6=1, imm6=1
        //   0x1C<<10 | 4<<7 | 1<<6 | 1 = 0x7241 (LLVM bytes [0x41,0x72])
        let i = one16(0x7241);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "a0, sp, 4");

        // addiu $a0,$a1,4: ADDIUR2 major 0x24, bit3=0, rt3=4, rs3=5, imm3=1
        //   0x24<<10 | 4<<7 | 5<<4 | 1 = 0x9251 (LLVM bytes [0x51,0x92])
        let i = one16(0x9251);
        assert_eq!(i.operands, "a0, a1, 4");

        // addiu $t2,$t2,-1: ADDIURS5 major 0x24, bit3=1, rt5=10, imm4=15
        //   0x24<<10 | 10<<5 | 1<<4 | 1<<3 | 7 = 0x915F
        let i = one16(0x915F);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "t2, t2, -1");
    }

    #[test]
    fn alu16() {
        // and $a0,$a1,$a0: POOL16C major 0x14, rt3=4, rs3=5, bits3-2=2 (and)
        //   0x14<<10 | 4<<7 | 5<<4 | 2<<2 = 0x5258 (LLVM bytes [0x58,0x52])
        let i = one16(0x5258);
        assert_eq!(i.mnemonic, "and");
        assert_eq!(i.operands, "a0, a1, a0");

        // addu $a0,$s2,$s3: P16_ADDU major 0x2C, rt3=3 ($s3), rs3=2 ($s2),
        // rd3=4 ($a0), bit0=0 (GPR3 map: 2 -> $s2, 3 -> $s3, 4 -> $a0)
        //   0x2C<<10 | 3<<7 | 2<<4 | 4<<1 = 0xB1A8
        let i = one16(0xB1A8);
        assert_eq!(i.mnemonic, "addu");
        assert_eq!(i.operands, "a0, s2, s3");

        // sll $a0,$s2,2: P16_SHIFT major 0x0C, rt3=4, rs3=2, bit3=0, sa=2
        let w: u16 = (0x0C << 10) | (4 << 7) | (2 << 4) | 2;
        let i = one16(w);
        assert_eq!(i.mnemonic, "sll");
        assert_eq!(i.operands, "a0, s2, 2");
    }

    #[test]
    fn branches16() {
        // beqzc $a0,+6 at 0x1000: BEQZC16 major 0x26, rs3=4, offset field8=3
        // (bits6-1=3, bit0 sign=0) -> 0x26<<10 | 4<<7 | 3<<1 = 0x9A06
        // target 0x1002 + 3<<1 = 0x1008
        let i = one16(0x9A06);
        assert_eq!(i.mnemonic, "beqzc");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::CondJump);

        // bc +4: BC16 major 0x06, field bits9-1=2 -> 0x06<<10 | 2<<1 = 0x1804
        // target 0x1002 + 2<<1 = 0x1006
        let i = one16(0x1804);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::Jump);

        // jrc $ra: P16_BR major 0x36, rs5=31, low4=0, bit4=0 -> 0xDBE0
        let i = one16(0xDBE0);
        assert_eq!(i.mnemonic, "jrc");
        assert_eq!(i.kind, InstrKind::Jump);

        // jalrc $ra: bit4=1 -> 0xDBF0
        let i = one16(0xDBF0);
        assert_eq!(i.mnemonic, "jalrc");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn loads_stores16() {
        // lw $a0,16($s0): LW16 major 0x05, rt3=4, base3=0, off4=4
        //   0x05<<10 | 4<<7 | 4 = 0x1604
        let i = one16(0x1604);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "a0, 0x10(s0)");

        // lw $ra,4($sp): LWSP16 major 0x0D, rt5=31, off5=1
        //   0x0D<<10 | 31<<5 | 1 = 0x37E1
        let i = one16(0x37E1);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "ra, 4(sp)");

        // lw $a0,0x40($gp): LWGP16 major 0x15, rt3=4, off7=16
        //   0x15<<10 | 4<<7 | 16 = 0x5610
        let i = one16(0x5610);
        assert_eq!(i.operands, "a0, 0x40(gp)");
    }

    #[test]
    fn addiu32_and_pool32a0() {
        // addiu $a0,$zero,1: P_ADDIU major 0, rt4, rs0, imm16=1 -> 0x00800001
        let i = one32(0x0080_0001);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "a0, zero, 1");

        // add $a0,$v0,$v1: POOL32A major 0x08, sub0, funct7 0x22 (ADD),
        // rt3 ($v1), rs2 ($v0), rd4 ($a0)
        //   0x08<<26 | 3<<21 | 2<<16 | 4<<11 | 0x22<<3 = 0x20622110
        let i = one32(0x2062_2110);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a0, v0, v1");
        assert_eq!(i.bytes.len(), 4);

        // mul: funct7 0x03 -> same layout with 0x03<<3 = 0x18: 0x20622018
        let i = one32(0x2062_2018);
        assert_eq!(i.mnemonic, "mul");

        // nop: sll $zero,$zero,0 in P.U12/P_SHIFT -> 0x20<<26 | 0x0C<<12
        let i = one32(0x8000_C000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
    }

    #[test]
    fn imm32_and_lui() {
        // lui $a0,0x12345000: P_LUI major 0x38, imm20=0x12345 descrambled:
        // imm[8:0]=0x145 at bits20-12, imm[18:9]=0x091 at bits11-2, bit19=0
        //   0x38<<26 | 4<<21 | 0x145<<12 | 0x91<<2 = 0xE0945244
        let i = one32(0xE094_5244);
        assert_eq!(i.mnemonic, "lui");
        assert_eq!(i.operands, "a0, 0x12345000");

        // addiu $a0,$v1,-1: P_U12 subop 8 (ADDIUNEG), imm12=1
        //   0x20<<26 | 4<<21 | 3<<16 | 8<<12 | 1 = 0x80838001
        let i = one32(0x8083_8001);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "a0, v1, -1");

        // ori $a0,$v0,0xff: P_U12 subop 0
        //   0x20<<26 | 4<<21 | 2<<16 | 0xff = 0x808200FF
        let i = one32(0x8082_00FF);
        assert_eq!(i.mnemonic, "ori");
        assert_eq!(i.operands, "a0, v0, 0xFF");
    }

    #[test]
    fn loads_stores32() {
        // lw $ra,20($sp): P_LS_U12 major 0x21, subop 8 (lw), rt31, rs29
        //   0x21<<26 | 31<<21 | 29<<16 | 8<<12 | 20 = 0x87FD8014
        let i = one32(0x87FD_8014);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "ra, 0x14(sp)");

        // sw $v0,8($sp): subop 9 -> 0x21<<26|2<<21|29<<16|9<<12|8 = 0x845D9008
        let i = one32(0x845D_9008);
        assert_eq!(i.mnemonic, "sw");
        assert_eq!(i.operands, "v0, 8(sp)");

        // lw $a0,0x40($gp): P_GP_W subop 2, offset field bits20-2 = 16
        //   0x10<<26 | 4<<21 | 16<<2 | 2 = 0x40800042
        let i = one32(0x4080_0042);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "a0, 0x40(gp)");
    }

    #[test]
    fn branches32() {
        // beqc $v0,$v1,+4 at 0x1000: P_BR1 major 0x22, subop0, rt3, rs2,
        // descrambled15 = 2 (encoded bits13-1 = 2 -> low15 = 4)
        //   0x22<<26 | 3<<21 | 2<<16 | 4 = 0x88620004; target 0x1004+4
        let i = one32(0x8862_0004);
        assert_eq!(i.mnemonic, "beqc");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::CondJump);

        // balc +8: P_BAL major 0x0A, bit25=1, descrambled26 = 4 (low = 8)
        //   0x0A<<26 | 1<<25 | 8 = 0x2A000008; target 0x1004+8 = 0x100C
        let i = one32(0x2A00_0008);
        assert_eq!(i.mnemonic, "balc");
        assert_eq!(i.target, Some(0x100C));
        assert_eq!(i.kind, InstrKind::Call);

        // jalrc $ra,$t9: P_J major 0x12, subop0, rt31, rs25
        //   0x12<<26 | 31<<21 | 25<<16 = 0x4BF90000
        let i = one32(0x4BF9_0000);
        assert_eq!(i.mnemonic, "jalrc");
        assert_eq!(i.operands, "ra, t9");
        assert_eq!(i.kind, InstrKind::Call);

        // beqic $a0,3,+8: P_BRI major 0x32, subop0, rt4, u3, descrambled12=4
        // (encoded bits10-1 = 4 -> low12 = 8)
        //   0x32<<26 | 4<<21 | 3<<11 | 8 = 0xC8801808
        let i = one32(0xC880_1808);
        assert_eq!(i.mnemonic, "beqic");
        assert_eq!(i.target, Some(0x100C));
        assert_eq!(i.kind, InstrKind::CondJump);
    }

    #[test]
    fn unknown_truncation_and_resync() {
        // POOL32F major 0x28 is FPU: .inst width 4, next insn aligned.
        // word 0x28<<26 = 0xA0000000, then move16 halfword 0x1082.
        let out = sweep_words(&[0xA000, 0x0000, 0x1082], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
        assert_eq!(out[1].mnemonic, "move");
        assert_eq!(out[1].addr, 0x1004);

        // 48-bit P48I form: major6 0x18 consumes 6 bytes as .inst.
        // halfwords 0x6000, 0x0000, 0x0000 then move16.
        let out = sweep_words(&[0x6000, 0x0000, 0x0000, 0x1082], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 6);
        assert_eq!(out[1].mnemonic, "move");
        assert_eq!(out[1].addr, 0x1006);

        // Truncated 32-bit form: first halfword only, no panic.
        let out = sweep_words(&[0x87FD], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);

        // Lone trailing byte and empty input.
        let out = sweep(&[0x01], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }

    #[test]
    fn big_endian_and_mixed_widths() {
        // Big-endian jalrc: halfwords stored BE.
        let out = sweep_words(&[0x4BF9, 0x0000], false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "jalrc");
        assert_eq!(out[0].bytes.len(), 4);

        // Mixed stream: move16 (2 bytes) then add32 (4 bytes) at +2.
        let out = sweep_words(&[0x1082, 0x2062, 0x2110], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, "move");
        assert_eq!(out[1].mnemonic, "add");
        assert_eq!(out[1].addr, 0x1002);
    }
}

mod nds32_tests {
    use decompilation_craft::isa::nds32::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::nds32::*; replaced by the pub import above)

    fn sweep_words(words: &[u16], little_endian: bool) -> Vec<Instruction> {
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&if little_endian {
                w.to_le_bytes()
            } else {
                w.to_be_bytes()
            });
        }
        sweep(&bytes, 0x1000, little_endian)
    }

    fn one16(word: u16) -> Instruction {
        sweep_words(&[word], true).into_iter().next().unwrap()
    }

    /// 32-bit word -> its two halfwords, major halfword first.
    fn one32(word: u32) -> Instruction {
        sweep_words(&[(word >> 16) as u16, (word & 0xFFFF) as u16], true)
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn alu32_core() {
        // add r1, r2, r3: ALU1 op6 0x20, rt1, ra2, rb3, sub 0
        //   0x20<<25 | 1<<20 | 2<<15 | 3<<10 = 0x40110C00
        let i = one32(0x4011_0C00);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");
        assert_eq!(i.bytes.len(), 4);

        // sub/and/or/xor/nor/slt share the layout (sub 1..6)
        assert_eq!(one32(0x4011_0C01).mnemonic, "sub");
        assert_eq!(one32(0x4011_0C02).mnemonic, "and");
        assert_eq!(one32(0x4011_0C04).mnemonic, "or");
        assert_eq!(one32(0x4011_0C03).mnemonic, "xor");
        assert_eq!(one32(0x4011_0C06).mnemonic, "slt");

        // slli r1, r2, 3: sub 8, imm5 in rb field
        //   0x40110000 | 3<<10 | 8 = 0x40110C08
        let i = one32(0x4011_0C08);
        assert_eq!(i.mnemonic, "slli");
        assert_eq!(i.operands, "r1, r2, 3");

        // mul r1, r2, r3: ALU2 sub10 0x24 -> 0x42110C24
        let i = one32(0x4211_0C24);
        assert_eq!(i.mnemonic, "mul");
        assert_eq!(i.operands, "r1, r2, r3");

        // nop is the srli r0,r0,0 alias 0x40000009
        let i = one32(0x4000_0009);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
    }

    #[test]
    fn imm32_and_moves() {
        // addi r1, r2, -1: op6 0x28, imm15 = 0x7FFF
        //   0x28<<25 | 1<<20 | 2<<15 | 0x7FFF = 0x50117FFF
        let i = one32(0x5011_7FFF);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r1, r2, -1");

        // andi r1, r2, 0x7FFF: op6 0x2A -> 0x54117FFF
        let i = one32(0x5411_7FFF);
        assert_eq!(i.mnemonic, "andi");
        assert_eq!(i.operands, "r1, r2, 0x7FFF");

        // movi r1, -5: op6 0x22, imm20 sext = 0xFFFFB -> 0x441FFFFB
        let i = one32(0x441F_FFFB);
        assert_eq!(i.mnemonic, "movi");
        assert_eq!(i.operands, "r1, -5");
    }

    #[test]
    fn branches32() {
        // beq r1, r2, +8 at 0x1000: op6 0x26, imm14 = 4 (<<1)
        //   0x26<<25 | 1<<20 | 2<<15 | 4 = 0x4C110004
        let i = one32(0x4C11_0004);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::CondJump);

        // bne: same with bit14 set -> 0x4C114004
        let i = one32(0x4C11_4004);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0x1008));

        // beqz r1, -4: BR2 sub2, imm16 = 0xFFFE
        //   0x27<<25 | 1<<20 | 2<<16 | 0xFFFE = 0x4E12FFFE
        let i = one32(0x4E12_FFFE);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.operands, "r1, 0xFFC");
        assert_eq!(i.target, Some(0xFFC));

        // jal +0x20 at 0x1000: JI bit24, imm24 = 0x10 (<<1)
        //   0x24<<25 | 1<<24 | 0x10 = 0x49000010
        let i = one32(0x4900_0010);
        assert_eq!(i.mnemonic, "jal");
        assert_eq!(i.target, Some(0x1020));
        assert_eq!(i.kind, InstrKind::Call);

        // j -4: JI imm24 = 0xFFFFFE (sext -2, <<1 = -4) -> 0x48FFFFFE
        let i = one32(0x48FF_FFFE);
        assert_eq!(i.mnemonic, "j");
        assert_eq!(i.target, Some(0xFFC));
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn jumps_reg32() {
        // jr lp: JREG op6 0x25, rb30, sub0, rd0 -> 0x4A007800
        let i = one32(0x4A00_7800);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.operands, "lp");
        assert_eq!(i.kind, InstrKind::Jump);

        // ret lp: rd field = 1 -> 0x4A007820
        let i = one32(0x4A00_7820);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);

        // jral lp, r5: sub1 -> 0x4A000000 | 30<<20 | 5<<10 | 1 = 0x4BE01401
        let i = one32(0x4BE0_1401);
        assert_eq!(i.mnemonic, "jral");
        assert_eq!(i.operands, "lp, r5");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn loads_stores32() {
        // lwi r1, 12(r2): op6 0x02, imm15 = 3 (<<2) -> 0x04110003
        let i = one32(0x0411_0003);
        assert_eq!(i.mnemonic, "lwi");
        assert_eq!(i.operands, "r1, 0xC(r2)");

        // swi r1, -4(r2): op6 0x0A, imm15 = -1 -> 0x14117FFF
        let i = one32(0x1411_7FFF);
        assert_eq!(i.mnemonic, "swi");
        assert_eq!(i.operands, "r1, -4(r2)");

        // lb r1, [r2+r3<<1]: MEM op6 0x1C, sv1, sub8 0
        //   0x1C<<25 | 1<<20 | 2<<15 | 3<<10 | 1<<8 = 0x38110D00
        let i = one32(0x3811_0D00);
        assert_eq!(i.mnemonic, "lb");
        assert_eq!(i.operands, "r1, [r2+r3<<1]");

        // lwi r1, 8(gp): GP op6 0x1E sub3 110, imm17 = 2 (<<2)
        //   0x1E<<25 | 1<<20 | 6<<17 | 2 = 0x3C1C0002
        let i = one32(0x3C1C_0002);
        assert_eq!(i.mnemonic, "lwi.gp");
        assert_eq!(i.operands, "r1, 8(gp)");
    }

    #[test]
    fn compressed16() {
        // mov55 r1, r2: 100000 <<10 | 1<<5 | 2 = 0x8022
        let i = one16(0x8022);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r1, r2");
        assert_eq!(i.bytes.len(), 2);

        // movi55 r1, -1: 100001 <<10 | 1<<5 | 31 = 0x843F
        let i = one16(0x843F);
        assert_eq!(i.mnemonic, "movi");
        assert_eq!(i.operands, "r1, -1");

        // addi45 r1, 5: 1000110 <<9 | 1<<5 | 5 = 0x8C25
        let i = one16(0x8C25);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r1, r1, 5");

        // add333 r1, r2, r3: 1001100 <<9 | 1<<6 | 2<<3 | 3 = 0x9853
        let i = one16(0x9853);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");

        // lwi333 r1, 8(r2): 1010000 <<9 | 1<<6 | 2<<3 | 2 = 0xA052
        let i = one16(0xA052);
        assert_eq!(i.mnemonic, "lwi");
        assert_eq!(i.operands, "r1, 8(r2)");

        // nop16: srli45 r0, 0 = 0x9200
        let i = one16(0x9200);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);

        // addi10.sp -4: 111011 <<10 | 0x3FC = 0xEFFC
        let i = one16(0xEFFC);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "sp, sp, -4");
    }

    #[test]
    fn branches16() {
        // beqz38 r1, +6 at 0x1000: 11000 <<11 | 1<<8 | 3 = 0xC103
        let i = one16(0xC103);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::CondJump);

        // j8 +4: 11010101 <<8 | 2 = 0xD502; target 0x1000 + 2<<1 = 0x1004
        let i = one16(0xD502);
        assert_eq!(i.mnemonic, "j");
        assert_eq!(i.target, Some(0x1004));
        assert_eq!(i.kind, InstrKind::Jump);

        // jr5 r5: INSN_JR5 0xDD00 | 5 = 0xDD05
        let i = one16(0xDD05);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.kind, InstrKind::Jump);

        // ret5 lp: INSN_RET5 0xDD80 | 30 = 0xDD9E
        let i = one16(0xDD9E);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
    }

    #[test]
    fn unknown_truncation_and_resync() {
        // COP op6 0x35 is outside the subset: .inst at width 4, and a
        // following 16-bit mov55 stays aligned.
        // word 0x35<<25 = 0x6A000000, then mov55 halfword 0x8022.
        let out = sweep_words(&[0x6A00, 0x0000, 0x8022], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
        assert_eq!(out[1].mnemonic, "mov");
        assert_eq!(out[1].addr, 0x1004);

        // Undecoded 16-bit form (movpi45 top7 1111101): .inst at width 2.
        // 1111101 <<9 | 1<<5 | 3 = 0xFA23
        let i = one16(0xFA23);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 2);

        // Truncated 32-bit form at end of buffer: first halfword only.
        let out = sweep_words(&[0x4011], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
    }

    #[test]
    fn big_endian_and_mixed() {
        // Big-endian jr lp: halfwords 0x4A00, 0x7800 stored BE.
        let out = sweep_words(&[0x4A00, 0x7800], false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "jr");
        assert_eq!(out[0].bytes.len(), 4);

        // Mixed stream: mov55 (2 bytes) then add (4 bytes) at +2.
        let out = sweep_words(&[0x8022, 0x4011, 0x0C00], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, "mov");
        assert_eq!(out[1].mnemonic, "add");
        assert_eq!(out[1].addr, 0x1002);

        // Truncated 32-bit form at end of buffer: first halfword only.
        let out = sweep_words(&[0x4011], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);

        // Lone trailing byte and empty input.
        let out = sweep(&[0x01], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod pic_tests {
    use decompilation_craft::isa::pic::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::pic::*; replaced by the pub import above)

    fn words(ws: &[u16], le: bool) -> Vec<Instruction> {
        words_at(ws, le, 0x1000)
    }

    fn words_at(ws: &[u16], le: bool, base: u64) -> Vec<Instruction> {
        let mut bytes = Vec::new();
        for w in ws {
            bytes.extend_from_slice(&if le { w.to_le_bytes() } else { w.to_be_bytes() });
        }
        sweep(&bytes, base, le)
    }

    fn one(word: u16) -> Instruction {
        words(&[word], true).into_iter().next().unwrap()
    }

    #[test]
    fn byte_oriented_file_ops() {
        // addwf 0x20, f: opcode 000111<<8 | d=1<<7 | 0x20 = 0x07A0
        let i = one(0x07A0);
        assert_eq!(i.mnemonic, "addwf");
        assert_eq!(i.operands, "0x20, f");
        // movf 0x20, w: 001000<<8 | 0<<7 | 0x20 = 0x0820
        let i = one(0x0820);
        assert_eq!(i.mnemonic, "movf");
        assert_eq!(i.operands, "0x20, w");
        // movwf 0x20: 000000<<8 | 1<<7 | 0x20 = 0x00A0
        let i = one(0x00A0);
        assert_eq!(i.mnemonic, "movwf");
        assert_eq!(i.operands, "0x20");
        // clrf 0x20: 000001<<8 | 1<<7 | 0x20 = 0x01A0; clrw = 0x0100
        let i = one(0x01A0);
        assert_eq!(i.mnemonic, "clrf");
        assert_eq!(i.operands, "0x20");
        let i = one(0x0100);
        assert_eq!(i.mnemonic, "clrw");
        assert_eq!(i.operands, "");
        // subwf/decfsz/incfsz/swapf spot covers, same field layout:
        // subwf 0x20,w = 0x0220; decfsz 0x20,w = 0x0B20;
        // incfsz 0x20,f = 0x0FA0; swapf 0x20,w = 0x0E20; rlf f = 0x0DA0
        let cases = [
            (0x0220u16, "subwf", "0x20, w"),
            (0x0B20, "decfsz", "0x20, w"),
            (0x0FA0, "incfsz", "0x20, f"),
            (0x0E20, "swapf", "0x20, w"),
            (0x0DA0, "rlf", "0x20, f"),
            (0x0C20, "rrf", "0x20, w"),
            (0x0920, "comf", "0x20, w"),
            (0x0A20, "incf", "0x20, w"),
        ];
        for (w, name, ops) in cases {
            let i = one(w);
            assert_eq!(i.mnemonic, name, "word {w:#06X}");
            assert_eq!(i.operands, ops, "word {w:#06X}");
        }
    }

    #[test]
    fn bit_oriented_file_ops() {
        // bsf 0x05, 3: 0101<<10 | 3<<7 | 5 = 0x1585
        let i = one(0x1585);
        assert_eq!(i.mnemonic, "bsf");
        assert_eq!(i.operands, "0x05, 3");
        // bcf 0x05, 0: 0100<<10 | 0 | 5 = 0x1005
        let i = one(0x1005);
        assert_eq!(i.mnemonic, "bcf");
        assert_eq!(i.operands, "0x05, 0");
        // btfss 0x03, 0: 0111<<10 | 3 = 0x1C03 (skip-next: Normal)
        let i = one(0x1C03);
        assert_eq!(i.mnemonic, "btfss");
        assert_eq!(i.operands, "0x03, 0");
        assert_eq!(i.kind, InstrKind::Normal);
        // btfsc 0x03, 7: 0110<<10 | 7<<7 | 3 = 0x1B83
        let i = one(0x1B83);
        assert_eq!(i.mnemonic, "btfsc");
        assert_eq!(i.operands, "0x03, 7");
    }

    #[test]
    fn literal_and_misc() {
        // movlw 0x55: 110000<<8 | 0x55 = 0x3055
        let i = one(0x3055);
        assert_eq!(i.mnemonic, "movlw");
        assert_eq!(i.operands, "0x55");
        // addlw 1: 111110<<8 | 1 = 0x3E01; sublw 1 = 0x3C01
        let i = one(0x3E01);
        assert_eq!(i.mnemonic, "addlw");
        assert_eq!(i.operands, "0x01");
        let i = one(0x3C01);
        assert_eq!(i.mnemonic, "sublw");
        // andlw/iorlw/xorlw at 0x39/0x38/0x3A <<8
        assert_eq!(one(0x397F).mnemonic, "andlw");
        assert_eq!(one(0x397F).operands, "0x7F");
        assert_eq!(one(0x3801).mnemonic, "iorlw");
        assert_eq!(one(0x3AFF).mnemonic, "xorlw");
        // retlw 0x07: 110100<<8 | 7 = 0x3407, a return
        let i = one(0x3407);
        assert_eq!(i.mnemonic, "retlw");
        assert_eq!(i.operands, "0x07");
        assert_eq!(i.kind, InstrKind::Ret);
        // movlw don't-care bits9-8: 0x3300 | 0x55 also movlw 0x55
        // (bits11-10 stay 00, bits9-8 are x in the datasheet table)
        let i = one(0x3355);
        assert_eq!(i.mnemonic, "movlw");
        assert_eq!(i.operands, "0x55");
        // return = 0x0008, retfie = 0x0009 (datasheet summary)
        let i = one(0x0008);
        assert_eq!(i.mnemonic, "return");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = one(0x0009);
        assert_eq!(i.mnemonic, "retfie");
        assert_eq!(i.kind, InstrKind::Ret);
        // sleep 0x0063, clrwdt 0x0064, nop 0x0000
        assert_eq!(one(0x0063).mnemonic, "sleep");
        assert_eq!(one(0x0064).mnemonic, "clrwdt");
        let i = one(0x0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
    }

    #[test]
    fn call_goto_targets_are_base_plus_2k() {
        // goto 0x123 at base 0x1000: 101<<11 | 0x123 = 0x2923,
        // target = base + 2*k = 0x1000 + 0x246 = 0x1246
        let i = one(0x2923);
        assert_eq!(i.mnemonic, "goto");
        assert_eq!(i.operands, "0x1246");
        assert_eq!(i.target, Some(0x1246));
        assert_eq!(i.kind, InstrKind::Jump);
        // call 0x010 at base 0: 100<<11 | 0x10 = 0x2010 -> 0x20
        let out = words_at(&[0x2010], true, 0);
        assert_eq!(out[0].mnemonic, "call");
        assert_eq!(out[0].target, Some(0x20));
        assert_eq!(out[0].kind, InstrKind::Call);
    }

    #[test]
    fn unknown_endians_and_stride() {
        // reserved misc pattern 0x0001 (opcode 0, bit7=0, low != known)
        let i = one(0x0001);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.operands, "0100"); // LE storage bytes 01 00
        // clrw with f != 0 is reserved: 000001 0 0000001 = 0x0101
        assert_eq!(one(0x0101).mnemonic, ".inst");
        // top storage bits15-14 ignored: 0xF055 & 0x3FFF = movlw 0x55
        let i = one(0xF055);
        assert_eq!(i.mnemonic, "movlw");
        assert_eq!(i.operands, "0x55");
        // big-endian storage unit
        let out = words(&[0x3055], false);
        assert_eq!(out[0].mnemonic, "movlw");
        assert_eq!(out[0].operands, "0x55");
        // stride is 2 bytes; lone trailing byte is a 1-byte .inst
        let out = words(&[0x3055, 0x0000], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].addr, 0x1002);
        let out = sweep(&[0x55], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod s390x_tests {
    use decompilation_craft::isa::s390x::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::s390x::*; replaced by the pub import above)

    fn total_len(ins: &[Instruction]) -> usize {
        ins.iter().map(|i| i.bytes.len()).sum()
    }

    fn one(bytes: &[u8]) -> Instruction {
        let ins = sweep(bytes, 0x1000);
        assert_eq!(ins.len(), 1, "{ins:?}");
        assert_eq!(total_len(&ins), bytes.len());
        ins.into_iter().next().unwrap()
    }

    #[test]
    fn nopr_br_bcr() {
        // Assembler (Binutils 2.42): nopr %r7 = 07 07, br %r14 = 07 fe,
        // bcr 8,%r2 = 07 82 (objdump aliases mask 8 to `ber`; the
        // canonical BCR mnemonic is kept).
        let i = one(&[0x07, 0x07]);
        assert_eq!(i.mnemonic, "nopr");
        assert_eq!(i.operands, "%r7");
        assert_eq!(i.kind, InstrKind::Nop);
        let i = one(&[0x07, 0xFE]);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = one(&[0x07, 0x82]);
        assert_eq!(i.mnemonic, "bcr");
        assert_eq!(i.operands, "8, %r2");
        assert_eq!(i.kind, InstrKind::CondJump);
        // balr %r2,%r3 = 05 23, bctr %r2,%r3 = 06 23 (measured).
        let i = one(&[0x05, 0x23]);
        assert_eq!(i.mnemonic, "balr");
        assert_eq!(i.kind, InstrKind::Call);
        let i = one(&[0x06, 0x23]);
        assert_eq!(i.mnemonic, "bctr");
        assert_eq!(i.kind, InstrKind::CondJump);
    }

    #[test]
    fn bc_and_nop_absolute() {
        // 47 f0 00 83: BC mask F to absolute 0x83 (objdump `b 131`).
        // The 47 opcode is BC, not BCR (07); the target is the plain
        // displacement because index and base fields are zero.
        let i = one(&[0x47, 0xF0, 0x00, 0x83]);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.operands, "15, 0x83");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x83));
        // nop 255 = 47 00 00 ff (assembler-measured).
        let i = one(&[0x47, 0x00, 0x00, 0xFF]);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // With an index/base the target is a computed address: no target.
        let i = one(&[0x47, 0xF0, 0x10, 0x08]);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.operands, "15, 8(%r1)");
        assert_eq!(i.target, None);
    }

    #[test]
    fn brc_bras_pc_relative() {
        // a7 f4 00 83 at 0x1000: BRC mask F, I16 0x83 << 1 = 0x106,
        // target 0x1106 (objdump alias `j`). A7 minor 4 is BRC;
        // LGHI is minor 9 (below).
        let i = one(&[0xA7, 0xF4, 0x00, 0x83]);
        assert_eq!(i.mnemonic, "brc");
        assert_eq!(i.operands, "15, 0x1106");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1106));
        // Negative: a7 84 ff fe, mask 8, I16 -2 << 1 = -4 (assembler
        // `je` form); target 0xffc.
        let i = one(&[0xA7, 0x84, 0xFF, 0xFE]);
        assert_eq!(i.mnemonic, "brc");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0xFFC));
        // brct %r2,+10 at 0x1000 = a7 26 00 05 (measured): 5<<1.
        let i = one(&[0xA7, 0x26, 0x00, 0x05]);
        assert_eq!(i.mnemonic, "brct");
        assert_eq!(i.target, Some(0x100A));
        // bras %r14 = a7 e5 00 7a at assembler offset 0x2c targeted
        // +0xf4; here at 0x1000 it targets 0x10f4 and is a call.
        // (0xC5 is not BRAS: it is the 6-byte BPRP, measured.)
        let i = one(&[0xA7, 0xE5, 0x00, 0x7A]);
        assert_eq!(i.mnemonic, "bras");
        assert_eq!(i.operands, "%r14, 0x10F4");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x10F4));
        // bras with link %r0 is a jump, not a call.
        let i = one(&[0xA7, 0x05, 0x00, 0x7A]);
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn ril_branches_and_larl() {
        // brasl %r14 at assembler offset 0x30 targeted +0xf0:
        // c0 e5 00 00 00 78, I32 0x78 << 1 (measured).
        let i = one(&[0xC0, 0xE5, 0x00, 0x00, 0x00, 0x78]);
        assert_eq!(i.mnemonic, "brasl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x10F0));
        assert_eq!(i.bytes.len(), 6);
        // larl %r2 at assembler offset 0x10e targeted +0x12:
        // c0 20 00 00 00 09 (measured). PC-relative load-address,
        // exported as rip_target.
        let i = one(&[0xC0, 0x20, 0x00, 0x00, 0x00, 0x09]);
        assert_eq!(i.mnemonic, "larl");
        assert_eq!(i.operands, "%r2, 0x1012");
        assert_eq!(i.kind, InstrKind::Normal);
        assert_eq!(i.target, None);
        assert_eq!(i.rip_target, Some(0x1012));
        // brxh/brxle are the PC-relative indexed branches:
        // 84 23 00 08 at 0x1000 targets 0x1000 + 8<<1 (measured).
        let i = one(&[0x84, 0x23, 0x00, 0x08]);
        assert_eq!(i.mnemonic, "brxh");
        assert_eq!(i.target, Some(0x1010));
    }

    #[test]
    fn basr_bassm_bas_bsm() {
        // basr %r14,%r2 = 0d e2, bassm %r14,%r2 = 0c e2,
        // bas %r2,16(%r15) = 4d 20 f0 10, bsm %r2,%r3 = 0b 23.
        let i = one(&[0x0D, 0xE2]);
        assert_eq!(i.mnemonic, "basr");
        assert_eq!(i.kind, InstrKind::Call);
        let i = one(&[0x0C, 0xE2]);
        assert_eq!(i.mnemonic, "bassm");
        assert_eq!(i.kind, InstrKind::Call);
        let i = one(&[0x4D, 0x20, 0xF0, 0x10]);
        assert_eq!(i.mnemonic, "bas");
        assert_eq!(i.operands, "%r2, 0x10(%r15)");
        assert_eq!(i.kind, InstrKind::Call);
        let i = one(&[0x0B, 0x23]);
        assert_eq!(i.mnemonic, "bsm");
        assert_eq!(i.operands, "%r2, %r3");
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn rr_arithmetic_and_moves() {
        // lr %r2,%r3 = 18 23, ltr = 12 23, lcr = 13 23,
        // ar = 1a 23, alr = 1e 23, sr = 1b 23, slr = 1f 23 (measured).
        for (bytes, name) in [
            (&[0x18, 0x23][..], "lr"),
            (&[0x12, 0x23][..], "ltr"),
            (&[0x13, 0x23][..], "lcr"),
            (&[0x1A, 0x23][..], "ar"),
            (&[0x1E, 0x23][..], "alr"),
            (&[0x1B, 0x23][..], "sr"),
            (&[0x1F, 0x23][..], "slr"),
        ] {
            let i = one(bytes);
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands, "%r2, %r3");
            assert_eq!(i.bytes.len(), 2);
        }
        // lgr %r2,%r3 = b9 04 00 23 (RRE, minor in byte 1).
        let i = one(&[0xB9, 0x04, 0x00, 0x23]);
        assert_eq!(i.mnemonic, "lgr");
        assert_eq!(i.operands, "%r2, %r3");
        // mvcl %r2,%r3 = 0e 23; 0f 23 is clcl, not svc.
        let i = one(&[0x0E, 0x23]);
        assert_eq!(i.mnemonic, "mvcl");
        let i = one(&[0x0F, 0x23]);
        assert_eq!(i.mnemonic, "clcl");
    }

    #[test]
    fn immediates_ri_ril() {
        // lghi %r2,5 = a7 29 00 05; lghi %r4,123 = a7 49 00 7b;
        // lhi %r2,5 = a7 28 00 05 (measured).
        let i = one(&[0xA7, 0x29, 0x00, 0x05]);
        assert_eq!(i.mnemonic, "lghi");
        assert_eq!(i.operands, "%r2, 5");
        let i = one(&[0xA7, 0x49, 0x00, 0x7B]);
        assert_eq!(i.mnemonic, "lghi");
        assert_eq!(i.operands, "%r4, 0x7B");
        let i = one(&[0xA7, 0x28, 0x00, 0x05]);
        assert_eq!(i.mnemonic, "lhi");
        // ahi %r2,-16 = a7 2a ff f0; aghi = a7 2b (measured).
        let i = one(&[0xA7, 0x2A, 0xFF, 0xF0]);
        assert_eq!(i.mnemonic, "ahi");
        assert_eq!(i.operands, "%r2, -0x10");
        // afi %r2,0x1234 = c2 29 00 00 12 34; agfi = c2 28 (measured).
        let i = one(&[0xC2, 0x29, 0x00, 0x00, 0x12, 0x34]);
        assert_eq!(i.mnemonic, "afi");
        assert_eq!(i.operands, "%r2, 0x1234");
        let i = one(&[0xC2, 0x28, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(i.mnemonic, "agfi");
        assert_eq!(i.operands, "%r2, 0x12345678");
        // lgfi %r2,0x12345678 = c0 21 12 34 56 78 (measured).
        let i = one(&[0xC0, 0x21, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(i.mnemonic, "lgfi");
        assert_eq!(i.operands, "%r2, 0x12345678");
        // chi %r2,5 = a7 2e 00 05, cghi = a7 2f (measured).
        let i = one(&[0xA7, 0x2E, 0x00, 0x05]);
        assert_eq!(i.mnemonic, "chi");
    }

    #[test]
    fn si_format() {
        // oi 8(%r15),1 = 96 01 f0 08; mvi ...,4 = 92 04 f0 08;
        // tm ...,0x20 = 91 20 f0 08 (measured; SI opcodes are 91-97,
        // imm8 is byte 1, memory is bytes 2-3).
        let i = one(&[0x96, 0x01, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "oi");
        assert_eq!(i.operands, "8(%r15), 1");
        let i = one(&[0x92, 0x04, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "mvi");
        assert_eq!(i.operands, "8(%r15), 4");
        let i = one(&[0x91, 0x20, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "tm");
        assert_eq!(i.operands, "8(%r15), 0x20");
        // SIY: asi 8(%r15),5 = eb 05 f0 08 00 6a (measured).
        let i = one(&[0xEB, 0x05, 0xF0, 0x08, 0x00, 0x6A]);
        assert_eq!(i.mnemonic, "asi");
        assert_eq!(i.operands, "8(%r15), 5");
        assert_eq!(i.bytes.len(), 6);
    }

    #[test]
    fn loads_and_stores() {
        // lh %r2,8(%r15) = 48 20 f0 08; l = 58 ... (RX, measured).
        let i = one(&[0x48, 0x20, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "lh");
        assert_eq!(i.operands, "%r2, 8(%r15)");
        let i = one(&[0x58, 0x20, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "l");
        // RXY minors (measured): llh 95, llgf 16, lg 04, stg 24.
        for (minor, name) in [(0x95u8, "llh"), (0x16, "llgf"), (0x04, "lg"), (0x24, "stg")] {
            let i = one(&[0xE3, 0x20, 0xF0, 0x08, 0x00, minor]);
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands, "%r2, 8(%r15)");
            assert_eq!(i.bytes.len(), 6);
        }
        // Split D20: byte 4 = 01 adds 1<<12 (objdump: 4104(%r15)
        // in decimal; printed here through fmt_imm).
        let i = one(&[0xE3, 0x20, 0xF0, 0x08, 0x01, 0x95]);
        assert_eq!(i.mnemonic, "llh");
        assert_eq!(i.operands, "%r2, 0x1008(%r15)");
        // st %r2,8(%r15) = 50 20 f0 08; sth = 40 ... (measured).
        let i = one(&[0x50, 0x20, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "st");
        let i = one(&[0x40, 0x20, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, "sth");
        // No base/index: plain displacement.
        let i = one(&[0x58, 0x20, 0x00, 0x08]);
        assert_eq!(i.operands, "%r2, 8");
    }

    #[test]
    fn string_instructions() {
        // MVC length 8, dest 16(%r15), src 0(%r1) lies in
        // d2 07 f0 10 10 00 (measured against objdump; SS-a fields
        // are op|L1=7|B1=F|D1=0x010|B2=1|D2=0). XC is d7, same fields.
        let i = one(&[0xD2, 0x07, 0xF0, 0x10, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "mvc");
        assert_eq!(i.operands, "0x10(8,%r15), 0(%r1)");
        assert_eq!(i.bytes.len(), 6);
        let i = one(&[0xD7, 0x07, 0xF0, 0x10, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "xc");
        assert_eq!(i.operands, "0x10(8,%r15), 0(%r1)");
        // mvcle %r2,%r4,5(%r15) = a8 24 f0 05 (measured; RS layout).
        let i = one(&[0xA8, 0x24, 0xF0, 0x05]);
        assert_eq!(i.mnemonic, "mvcle");
        assert_eq!(i.operands, "%r2, %r4, 5(%r15)");
        assert_eq!(i.bytes.len(), 4);
    }

    #[test]
    fn shifts_and_risbg() {
        // srl %r2,4 = 88 20 00 04; sll = 89, sra = 8a, srda = 8e
        // (measured; shift is the 12-bit D3 field, decimal).
        for (op, name) in [
            (0x88u8, "srl"),
            (0x89, "sll"),
            (0x8A, "sra"),
            (0x8E, "srda"),
        ] {
            let i = one(&[op, 0x20, 0x00, 0x04]);
            assert_eq!(i.mnemonic, name);
            assert_eq!(i.operands, "%r2, 4");
        }
        // Register shifts: rllg %r2,%r3,4 = eb 23 00 04 00 1c,
        // srlg = ... 0c (measured; amount is the split D20 field).
        let i = one(&[0xEB, 0x23, 0x00, 0x04, 0x00, 0x1C]);
        assert_eq!(i.mnemonic, "rllg");
        assert_eq!(i.operands, "%r2, %r3, 4");
        let i = one(&[0xEB, 0x23, 0x00, 0x04, 0x00, 0x0C]);
        assert_eq!(i.mnemonic, "srlg");
        assert_eq!(i.operands, "%r2, %r3, 4");
        // risbg %r2,%r3,0,63 = ec 23 00 3f 00 55 (measured; the
        // rotate field byte 4 is 0 and objdump omits it).
        let i = one(&[0xEC, 0x23, 0x00, 0x3F, 0x00, 0x55]);
        assert_eq!(i.mnemonic, "risbg");
        assert_eq!(i.operands, "%r2, %r3, 0, 63");
        let i = one(&[0xEC, 0x23, 0x00, 0x3F, 0x01, 0x55]);
        assert_eq!(i.operands, "%r2, %r3, 0, 63, 1");
    }

    #[test]
    fn svc_lpsw() {
        // svc 5 = 0a 05 (measured; 0F is CLCL, above).
        let i = one(&[0x0A, 0x05]);
        assert_eq!(i.mnemonic, "svc");
        assert_eq!(i.operands, "5");
        // lpsw 16(%r1) = 82 00 10 10; lpswe = b2 b2 10 10 (measured).
        let i = one(&[0x82, 0x00, 0x10, 0x10]);
        assert_eq!(i.mnemonic, "lpsw");
        assert_eq!(i.operands, "0x10(%r1)");
        let i = one(&[0xB2, 0xB2, 0x10, 0x10]);
        assert_eq!(i.mnemonic, "lpswe");
        assert_eq!(i.operands, "0x10(%r1)");
    }

    #[test]
    fn unknown_and_truncated() {
        // EX (44) is deliberately not decoded: a 4-byte .inst.
        let i = one(&[0x44, 0x20, 0xF0, 0x08]);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 4);
        // Unknown major with top bits 11: 6-byte .inst, the
        // architectural length, so the sweep stays aligned.
        let i = one(&[0xFF, 0x01, 0x02, 0x03, 0x04, 0x05]);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 6);
        // Unknown 2-byte opcode (00 is reserved here): 2-byte .inst.
        let i = one(&[0x00, 0x23]);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 2);
        // Truncated tail (a7 promises 4 bytes, 3 present) and a
        // single trailing byte both sweep as .inst of what remains.
        let ins = sweep(&[0xA7, 0xF4, 0x00], 0x1000);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 3);
        let ins = sweep(&[0x07], 0x1000);
        assert_eq!(ins[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000).is_empty());
    }

    #[test]
    fn sweep_mixed_lengths() {
        // nopr %r7 (2) + lghi %r2,5 (4) + brasl %r14,+0xf0-ish (6)
        // + br %r14 (2), all measured encodings concatenated.
        let bytes = [
            0x07, 0x07, 0xA7, 0x29, 0x00, 0x05, 0xC0, 0xE5, 0x00, 0x00, 0x00, 0x78, 0x07, 0xFE,
        ];
        let ins = sweep(&bytes, 0x1000);
        assert_eq!(ins.len(), 4);
        assert_eq!(total_len(&ins), bytes.len());
        let names: Vec<&str> = ins.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(names, ["nopr", "lghi", "brasl", "br"]);
        assert_eq!(ins[0].addr, 0x1000);
        assert_eq!(ins[1].addr, 0x1002);
        assert_eq!(ins[2].addr, 0x1006);
        assert_eq!(ins[3].addr, 0x100C);
        // brasl at 0x1006 with I32 0x78: 0x1006 + 0xf0 = 0x10f6.
        assert_eq!(ins[2].target, Some(0x10F6));
        assert_eq!(ins[3].kind, InstrKind::Ret);
    }
}

mod sparc_tests {
    use decompilation_craft::isa::sparc::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::sparc::*; replaced by the pub import above)

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000, false).unwrap()
    }

    fn d64(word: u32) -> Instruction {
        decode_word(word, 0x1000, true).unwrap()
    }

    #[test]
    fn branches_and_call() {
        // be +8: op 00, a=0, cond 0001, op2 010, disp22=2.
        let i = d(0x0280_0002);
        assert_eq!(i.mnemonic, "be");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.operands, "0x1008");
        // be,a: annul bit 29 set.
        let i = d(0x2280_0002);
        assert_eq!(i.mnemonic, "be,a");
        assert_eq!(i.kind, InstrKind::CondJump);
        // ba +0: cond 1000 is the unconditional branch.
        let i = d(0x1080_0000);
        assert_eq!(i.mnemonic, "ba");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1000));
        // bne -4: disp22 all ones sign-extends to -4 (scaled).
        let i = d(0x12bf_ffff);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0xffc));
        // fbe +8: op2 110, cond 1001 in the FP table.
        let i = d(0x1380_0002);
        assert_eq!(i.mnemonic, "fbe");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1008));
        // call +16: op 01, disp30=4 scaled by 4.
        let i = d(0x4000_0004);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1010));
        // call -4: disp30 all ones sign-extends to -4 (scaled).
        let i = d(0x7fff_ffff);
        assert_eq!(i.target, Some(0xffc));
    }

    #[test]
    fn sethi_nop_unimp() {
        // nop: sethi %hi(0), %g0 = 0x01000000.
        let i = d(0x0100_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(i.operands, "");
        // sethi %hi(0x12345000), %g1: rd=1 at bits 29-25, op2 100,
        // imm22 = 0x12345000 >> 10 = 0x48D14, giving 0x03048D14.
        let i = d(0x0304_8d14);
        assert_eq!(i.mnemonic, "sethi");
        assert_eq!(i.operands, "%hi(0x12345000), %g1");
        // unimp 0: word zero (op2 000 with the rd field zero).
        let i = d(0x0000_0000);
        assert_eq!(i.mnemonic, "unimp");
        assert_eq!(i.operands, "0");
        // op2 100 with rd=0 and imm22=1 is not nop: it is sethi.
        let i = d(0x0100_0001);
        assert_eq!(i.mnemonic, "sethi");
        assert_eq!(i.operands, "%hi(0x400), %g0");
    }

    #[test]
    fn alu_and_shifts() {
        // add %g0, 1, %g1 derived field by field:
        //   op=10 <<30 | rd=1 <<25 | op3=0 <<19 | rs1=0 <<14
        //   | i=1 <<13 | imm13=1
        //   = 0x80000000 | 0x02000000 | 0x2000 | 0x1 = 0x82002001.
        // (The guessed 0x82006001 also sets bit 14, so its rs1 is
        // %g1 and it decodes as add %g1, 1, %g1; asserted below.)
        let i = d(0x8200_2001);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "%g0, 1, %g1");
        assert_eq!(i.kind, InstrKind::Normal);
        let i = d(0x8200_6001);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "%g1, 1, %g1");
        // add %g1, %g2, %g3 (register form, i=0).
        let i = d(0x8600_4002);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "%g1, %g2, %g3");
        // sub %g1, %g2, %g3 and subcc %g1, 5, %g3 (op3 4 and 20).
        let i = d(0x8620_4002);
        assert_eq!(i.mnemonic, "sub");
        assert_eq!(i.operands, "%g1, %g2, %g3");
        let i = d(0x86a0_6005);
        assert_eq!(i.mnemonic, "subcc");
        assert_eq!(i.operands, "%g1, 5, %g3");
        // addcc register form (op3 16).
        let i = d(0x8680_4002);
        assert_eq!(i.mnemonic, "addcc");
        // Negative imm13 prints through fmt_imm.
        // add %g1, -1, %g3: imm13 = 0x1fff.
        let i = d(0x8600_7fff);
        assert_eq!(i.operands, "%g1, -1, %g3");
        // Shifts, immediate and register forms (op3 37/38/39).
        let i = d(0x8728_6005);
        assert_eq!(i.mnemonic, "sll");
        assert_eq!(i.operands, "%g1, 5, %g3");
        let i = d(0x8730_4002);
        assert_eq!(i.mnemonic, "srl");
        assert_eq!(i.operands, "%g1, %g2, %g3");
        let i = d(0x8738_6005);
        assert_eq!(i.mnemonic, "sra");
        assert_eq!(i.operands, "%g1, 5, %g3");
    }

    #[test]
    fn control_instructions() {
        // ret: jmpl %i7+8, %g0 = op3 56, rd=0, rs1=31, i=1, imm=8.
        let i = d(0x81c7_e008);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.operands, "");
        // jmpl %g1 + 5, %g3 (rd field is the link register).
        let i = d(0x87c0_6005);
        assert_eq!(i.mnemonic, "jmpl");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "%g1 + 5, %g3");
        assert_eq!(i.target, None);
        // restore with every field zero (canonical encoding).
        let i = d(0x81e8_0000);
        assert_eq!(i.mnemonic, "restore");
        assert_eq!(i.operands, "%g0, %g0, %g0");
        // save %o6, -128, %o6: imm13 = -128 prints as -0x80.
        let i = d(0x9de3_bf80);
        assert_eq!(i.mnemonic, "save");
        assert_eq!(i.operands, "%o6, -0x80, %o6");
        // flush %g1 + 5 (op3 59).
        let i = d(0x81d8_6005);
        assert_eq!(i.mnemonic, "flush");
        assert_eq!(i.operands, "%g1 + 5");
        // ta 5: op3 58, rd field = 8 (condition always), rs1=0.
        let i = d(0x91d0_2005);
        assert_eq!(i.mnemonic, "ta");
        assert_eq!(i.operands, "5");
        // tn %g1 + 5: same op3 with condition field 0.
        let i = d(0x81d0_6005);
        assert_eq!(i.mnemonic, "tn");
        assert_eq!(i.operands, "%g1 + 5");
        // rett %g1 + 5 (op3 57, rd=0) is the V8 return.
        let i = d(0x81c8_6005);
        assert_eq!(i.mnemonic, "rett");
        assert_eq!(i.kind, InstrKind::Ret);
        // wr %g1, %g1, %y and rd %y, %g1 (op3 48 and 40).
        let i = d(0x8180_4001);
        assert_eq!(i.mnemonic, "wr");
        assert_eq!(i.operands, "%g1, %g1, %y");
        let i = d(0x8340_0000);
        assert_eq!(i.mnemonic, "rd");
        assert_eq!(i.operands, "%y, %g1");
        let i = d(0x8340_c000);
        assert_eq!(i.operands, "%asr3, %g1");
    }

    #[test]
    fn loads_and_stores() {
        // ld [%g1 + 5], %g2 (op3 0, rd=2).
        let i = d(0xc400_6005);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "[%g1 + 5], %g2");
        // ld [%g1 + %g2], %g2 (register addressing).
        let i = d(0xc400_4002);
        assert_eq!(i.operands, "[%g1 + %g2], %g2");
        // st %g2, [%g1 + 5] (op3 4).
        let i = d(0xc420_6005);
        assert_eq!(i.mnemonic, "st");
        assert_eq!(i.operands, "%g2, [%g1 + 5]");
        // Signed and unsigned byte/halfword forms.
        assert_eq!(d(0xc448_6005).mnemonic, "ldsb");
        assert_eq!(d(0xc448_6005).operands, "[%g1 + 5], %g2");
        assert_eq!(d(0xc450_6005).mnemonic, "ldsh");
        assert_eq!(d(0xc408_6005).mnemonic, "ldub");
        assert_eq!(d(0xc410_6005).mnemonic, "lduh");
        let i = d(0xc428_6005);
        assert_eq!(i.mnemonic, "stb");
        assert_eq!(i.operands, "%g2, [%g1 + 5]");
        assert_eq!(d(0xc430_6005).mnemonic, "sth");
        // Integer double (op3 3) on SPARC32.
        let i = d(0xc418_6005);
        assert_eq!(i.mnemonic, "ldd");
        assert_eq!(i.operands, "[%g1 + 5], %g2");
        // FP single and double forms name %f registers.
        let i = d(0xc700_6005);
        assert_eq!(i.mnemonic, "ldf");
        assert_eq!(i.operands, "[%g1 + 5], %f3");
        let i = d(0xc720_6005);
        assert_eq!(i.mnemonic, "stf");
        assert_eq!(i.operands, "%f3, [%g1 + 5]");
        let i = d(0xc918_6005);
        assert_eq!(i.mnemonic, "ldd");
        assert_eq!(i.operands, "[%g1 + 5], %f4");
        let i = d(0xc938_6005);
        assert_eq!(i.mnemonic, "std");
        assert_eq!(i.operands, "%f4, [%g1 + 5]");
    }

    #[test]
    fn sparc64_forms() {
        // Integer registers are %x names on SPARC64.
        let i = d64(0x8200_2001);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "%x0, 1, %x1");
        // Carry ops spell addc/subc on V9, addx/subx on V8.
        let i = d64(0x8640_4002);
        assert_eq!(i.mnemonic, "addc");
        assert_eq!(i.operands, "%x1, %x2, %x3");
        assert_eq!(d(0x8640_4002).mnemonic, "addx");
        // mulx/sdivx exist only on SPARC64 (op3 9 and 45).
        assert_eq!(d64(0x8648_4002).mnemonic, "mulx");
        assert!(decode_word(0x8648_4002, 0x1000, false).is_none());
        assert_eq!(d64(0x8768_4002).mnemonic, "sdivx");
        assert!(decode_word(0x8768_4002, 0x1000, false).is_none());
        // sllx: bit 12 set, 6-bit amount in bits 5-0 (imm) or a
        // register operand (reg form word 0x87285002).
        let i = d64(0x8728_7005);
        assert_eq!(i.mnemonic, "sllx");
        assert_eq!(i.operands, "%x1, 5, %x3");
        let i = d64(0x8728_5002);
        assert_eq!(i.mnemonic, "sllx");
        assert_eq!(i.operands, "%x1, %x2, %x3");
        assert!(decode_word(0x8728_7005, 0x1000, false).is_none());
        // 64-bit loads/stores: ldsw/ldx/stx (op3 8/11/14).
        let i = d64(0xc440_6005);
        assert_eq!(i.mnemonic, "ldsw");
        assert_eq!(i.operands, "[%x1 + 5], %x2");
        let i = d64(0xc458_6005);
        assert_eq!(i.mnemonic, "ldx");
        assert_eq!(i.operands, "[%x1 + 5], %x2");
        let i = d64(0xc470_6005);
        assert_eq!(i.mnemonic, "stx");
        assert_eq!(i.operands, "%x2, [%x1 + 5]");
        assert!(decode_word(0xc458_6005, 0x1000, false).is_none());
        // RETURN is op3 57 on SPARC64 (RETT spelling on V8).
        let i = d64(0x81cf_e008);
        assert_eq!(i.mnemonic, "return");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.operands, "%x31 + 8");
        // DONE/RETRY are the exact op3=62 encodings on SPARC64.
        assert_eq!(d64(0x81f0_0000).mnemonic, "done");
        assert_eq!(d64(0x83f0_0000).mnemonic, "retry");
        assert!(decode_word(0x81f0_0000, 0x1000, false).is_none());
        // The 32-bit ret alias is recognised on SPARC64 too.
        assert_eq!(d64(0x81c7_e008).mnemonic, "ret");
    }

    #[test]
    fn sweep_endian_unknown_and_bounds() {
        // Big-endian (default) and little-endian word order.
        let be = 0x8200_2001u32.to_be_bytes();
        let ins = sweep(&be, 0x1000, false, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].bytes, be.to_vec());
        let le = 0x8200_2001u32.to_le_bytes();
        let ins = sweep(&le, 0x1000, true, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].operands, "%g0, 1, %g1");
        assert_eq!(ins[0].bytes, le.to_vec());
        // SPARC64 selection rides along with the byte order.
        let ins = sweep(&be, 0x1000, false, true);
        assert_eq!(ins[0].operands, "%x0, 1, %x1");
        // Unknown words (here op2 000 with a nonzero rd field)
        // become .inst with the raw bytes as the operand.
        let ins = sweep(&0x0200_0001u32.to_be_bytes(), 0x1000, false, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].operands, "02000001");
        assert_eq!(ins[0].kind, InstrKind::Normal);
        // Bounds-safe: empty input and a partial trailing word
        // emit nothing extra.
        assert!(sweep(&[], 0x1000, false, false).is_empty());
        assert!(sweep(&[0x82, 0x00, 0x20], 0x1000, false, false).is_empty());
        let mut partial = be.to_vec();
        partial.push(0xff);
        assert_eq!(sweep(&partial, 0x1000, false, false).len(), 1);
    }
}

mod z80_tests {
    use decompilation_craft::isa::z80::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // (use decompilation_craft::isa::z80::*; replaced by the pub import above)

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x100).unwrap().0
    }

    #[test]
    fn common_z80() {
        // 3E nn: LD A,n (2 bytes, immediate second byte).
        let i = d(&[0x3E, 0x42]);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "a, 0x42");
        assert_eq!(i.bytes.len(), 2);
        // C3 lo hi: JP nn, little-endian target.
        let i = d(&[0xC3, 0x34, 0x12]);
        assert_eq!(i.mnemonic, "jp");
        assert_eq!(i.target, Some(0x1234));
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.bytes.len(), 3);
        // 18 rel: JR, rel signed from the next instruction.
        let i = d(&[0x18, 0xFE]);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.target, Some(0x100));
        assert_eq!(i.kind, InstrKind::Jump);
        // CB 00: RLC B.
        let i = d(&[0xCB, 0x00]);
        assert_eq!(i.mnemonic, "rlc");
        assert_eq!(i.operands, "b");
        assert_eq!(i.bytes.len(), 2);
        // CB 7F: BIT 7,A; CB 38: SRL B; CB 30: SLL B (undocumented).
        let i = d(&[0xCB, 0x7F]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("bit", "7, a"));
        assert_eq!(d(&[0xCB, 0x38]).mnemonic, "srl");
        assert_eq!(d(&[0xCB, 0x30]).mnemonic, "sll");
        // Conditional jr/call/jp/ret forms and their kinds.
        let i = d(&[0x20, 0x02]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jr", InstrKind::CondJump));
        assert_eq!(i.target, Some(0x104));
        let i = d(&[0xC2, 0x34, 0x12]);
        assert_eq!((i.kind, i.target), (InstrKind::CondJump, Some(0x1234)));
        assert_eq!(d(&[0xCC, 0x34, 0x12]).kind, InstrKind::Call);
        assert_eq!(d(&[0xC8]).kind, InstrKind::Ret);
        assert_eq!(d(&[0xC9]).kind, InstrKind::Ret);
        // DJNZ loop branch, RST vector, stack and exchange forms.
        let i = d(&[0x10, 0xFE]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("djnz", InstrKind::CondJump));
        assert_eq!(d(&[0xFF]).target, Some(0x38));
        assert_eq!(d(&[0xC5]).operands, "bc");
        assert_eq!(d(&[0xF1]).operands, "af");
        assert_eq!(d(&[0xE3]).operands, "(sp), hl");
        assert_eq!(d(&[0xEB]).operands, "de, hl");
        assert_eq!(d(&[0xD9]).mnemonic, "exx");
        // ld r,r' matrix and halt; ALU a,r and a,n.
        assert_eq!(d(&[0x40]).operands, "b, b");
        assert_eq!(d(&[0x76]).mnemonic, "halt");
        assert_eq!(d(&[0x80]).operands, "a, b");
        assert_eq!(d(&[0xC6, 0x05]).operands, "a, 0x05");
        // ED subset: reti/retn/neg/im/ld i,a are 2 bytes.
        assert_eq!(d(&[0xED, 0x4D]).mnemonic, "reti");
        assert_eq!(d(&[0xED, 0x4D]).kind, InstrKind::Ret);
        assert_eq!(d(&[0xED, 0x45]).mnemonic, "retn");
        assert_eq!(d(&[0xED, 0x44]).mnemonic, "neg");
        assert_eq!(d(&[0xED, 0x7E]).operands, "2");
        assert_eq!(d(&[0xED, 0x47]).operands, "i, a");
        assert_eq!(d(&[0xED, 0xA0]).mnemonic, "ldi");
        // ld (nn),rp is ED + opcode + little-endian nn (4 bytes).
        let i = d(&[0xED, 0x43, 0x34, 0x12]);
        assert_eq!(i.bytes.len(), 4);
        assert_eq!(i.operands, "(0x1234), bc");
        // DD prefix is not decoded: 1-byte .inst, next byte afresh.
        let out = sweep(&[0xDD, 0x21, 0x34, 0x12], 0x100);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 1);
        // Truncated instruction at end of buffer becomes .inst bytes.
        let out = sweep(&[0x3E], 0x100);
        assert_eq!(out[0].mnemonic, ".inst");
    }
}

// --- Final-sweep additions: tests not copied by earlier waves ---
// mipsx, mmix and mt keep their bodies verbatim behind a
// public-sweep decode_word shim (see each module); mn10200,
// mn10300 and moxie already used only the public sweep.
mod mipsx_mig {
    use decompilation_craft::isa::mipsx::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Public-sweep shim for the private decode_word helper: big-endian
    // sweep of the same word; undecodable words sweep to `.inst`.
    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        let ins = sweep(&word.to_be_bytes(), addr, false);
        match ins.into_iter().next() {
            Some(i) if i.mnemonic != ".inst" => Some(i),
            _ => None,
        }
    }

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x401000).unwrap()
    }

    // Word = TY<<30 | OP<<27 | Src1<<22 | Src2<<17 | Dest<<12 | Func.

    #[test]
    fn compute_core() {
        // TY=01 OP=100 Src1=0 Src2=0 Dest=0 Func=0x019: nop (add r0,r0,r0).
        assert_eq!(d(0x6000_0019).mnemonic, "nop");
        // add r1,r2,r3: TY01 OP100, fields 1,2,3, Func 0x019.
        let i = d(0x6044_3019);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");
        // mov r7,r8: add Func 0x019 with Src2=0 (manual §4.4.12).
        let i = d(0x61C0_8019);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r7, r8");
        // sub r4,r5,r6: Func 0x066; and r1,r2,r3: Func 0x023.
        assert_eq!(d(0x610A_6066).mnemonic, "sub");
        assert_eq!(d(0x6044_3023).mnemonic, "and");
        // or Func 0x03B, xor Func 0x01B, subnc Func 0x026, bic Func 0x00B.
        assert_eq!(d(0x6044_303B).mnemonic, "or");
        assert_eq!(d(0x6044_301B).mnemonic, "xor");
        assert_eq!(d(0x6044_3026).mnemonic, "subnc");
        assert_eq!(d(0x6044_300B).mnemonic, "bic");
        // not r1,r3: Func 0x00F with Src2=0.
        let i = d(0x6040_300F);
        assert_eq!(i.mnemonic, "not");
        assert_eq!(i.operands, "r1, r3");
        // Unknown ALU func 0x000 stays undecodable.
        assert!(decode_word(0x6044_3000, 0x401000).is_none());
    }

    #[test]
    fn compute_muldiv_shifts() {
        // mstart r2,r3: TY01 OP000 Src1=0 Src2=2 Dest=3 Func 0x0E6 (§4.4.3).
        let i = d(0x4004_30E6);
        assert_eq!(i.mnemonic, "mstart");
        assert_eq!(i.operands, "r2, r3");
        // mstep r1,r2,r3: Func 0x099; dstep r1,r2,r1: Func 0x166.
        assert_eq!(d(0x4044_3099).mnemonic, "mstep");
        assert_eq!(d(0x4044_1166).mnemonic, "dstep");
        // rotlb/rotlcb r1,r2,r3: TY01 OP001 Func 0x0C0 / 0x080 (§§4.4.14-15).
        assert_eq!(d(0x4844_30C0).mnemonic, "rotlb");
        assert_eq!(d(0x4844_3080).mnemonic, "rotlcb");
        // asr r4,r3,#5 (manual §4.4.13 example): e=32-5=27=bbb 110,dddd 1000
        // -> Func bits 11-7=00010, bits 6-0=1101000 -> 0x168. Src2=0.
        let i = d(0x4900_3168);
        assert_eq!(i.mnemonic, "asr");
        assert_eq!(i.operands, "r4, r3, #5");
        // sh r3,r0,r3,#24 (doc §5 example): e=8=bbb 010,dddd 0001 ->
        // Func bits 11-7=00100, bits 6-0=0100001 -> 0x221.
        let i = d(0x48C0_3221);
        assert_eq!(i.mnemonic, "sh");
        assert_eq!(i.operands, "r3, r0, r3, #24");
        // dddd=0000 is not a one-hot amount: invalid.
        assert!(decode_word(0x4800_0200, 0x401000).is_none());
        // ESS-only shlv Func 0x180 is not in the manual: invalid here.
        assert!(decode_word(0x4844_3180, 0x401000).is_none());
    }

    #[test]
    fn memory_and_coprocessor() {
        // ld 20[r29],r2: TY10 OP000 Src1=29 Src2=2 Offset17=20 (§4.2.1).
        let i = d(0x8744_0014);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "0x14[r29], r2");
        // st 20[r29],r2: OP=010 (§4.2.2).
        let i = d(0x9744_0014);
        assert_eq!(i.mnemonic, "st");
        assert_eq!(i.operands, "0x14[r29], r2");
        // ldt OP=001 / stt OP=011: through (cache-bypassing) forms.
        assert_eq!(d(0x8F44_0014).mnemonic, "ldt");
        assert_eq!(d(0x9F44_0014).mnemonic, "stt");
        // ldf OP=100 / stf OP=110 with FP register field 3.
        assert_eq!(d(0xA746_0014).mnemonic, "ldf");
        assert_eq!(d(0xB746_0014).mnemonic, "stf");
        // movfrc OP=101 Src1=0 Dest=2, Cop1 field 0x12345 (§4.2.7).
        let i = d(0xA805_2345);
        assert_eq!(i.mnemonic, "movfrc");
        assert_eq!(i.operands, "0x12345, r2");
        // movtoc OP=111 Src1=0 Src2=2 (§4.2.8); aluc is movfrc to r0 (§4.2.9).
        assert_eq!(d(0xB805_2345).mnemonic, "movtoc");
        assert_eq!(d(0xA801_2345).mnemonic, "aluc");
        // movfrc with Src1 != 0 is not the manual form.
        assert!(decode_word(0xA845_2345, 0x401000).is_none());
    }

    #[test]
    fn compute_immediate_and_jumps() {
        // addi r29,#-16,r29: TY11 OP100 Src1=29 Dest(Src2 field)=29
        // Immed17=-16 (§4.5.1). 17-bit signed, no sign-extension tricks.
        let i = d(0xE77B_FFF0);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r29, #-0x10, r29");
        // jspci r0,#0x10,r31: TY11 OP000, Call (Dest!=0, §4.5.4); with
        // Src1=r0 the word target 0x10 is the byte target 0x40.
        let i = d(0xC03E_0010);
        assert_eq!(i.mnemonic, "jspci");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x40));
        // jspci r5,#0,r0: Dest=0 is a plain (computed) jump, no target.
        let i = d(0xC140_0000);
        assert_eq!(i.mnemonic, "jspci");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        // jspci r31,#0,r0 is the return sequence (doc §6): Ret kind.
        let i = d(0xC7C0_0000);
        assert_eq!(i.kind, InstrKind::Ret);
        // jpc / jpcrs: TY11 OP101/111 Func=0x003 (§§4.5.2-3).
        let i = d(0xE800_0003);
        assert_eq!(i.mnemonic, "jpc");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(d(0xF800_0003).mnemonic, "jpcrs");
    }

    #[test]
    fn special_regs_trap_hsc() {
        // movfrs psw,r2 = 0xD8040001 (ghidra-mipsx encoding test vector):
        // TY11 OP011, Dest bits 16-12=0, Func bits 11-3=0, Spec=001 PSW,
        // register in Src2 field bits 21-17 (§4.5.5).
        let i = d(0xD804_0001);
        assert_eq!(i.mnemonic, "movfrs");
        assert_eq!(i.operands, "psw, r2");
        assert_eq!(d(0xD804_0002).operands, "md, r2");
        assert_eq!(d(0xD804_0004).operands, "pcm4, r2");
        // movtos r2,md: TY11 OP010 Src1=2 Spec=010 (§4.5.6).
        let i = d(0xD080_0002);
        assert_eq!(i.mnemonic, "movtos");
        assert_eq!(i.operands, "r2, md");
        assert_eq!(d(0xD080_0004).operands, "r2, pcm1");
        // Spec=011 has no manual name: undecodable.
        assert!(decode_word(0xD804_0003, 0x401000).is_none());
        // trap 5: TY11 OP110 Src1=0, Func bits 10-3 = ~5 & 0xFF = 0xFA,
        // bits 2-0 = 011 (§4.5.7). Word target = 5<<3 words = byte 0xA0.
        let i = d(0xF000_07D3);
        assert_eq!(i.mnemonic, "trap");
        assert_eq!(i.operands, "5");
        assert_eq!(i.kind, InstrKind::Normal);
        assert_eq!(i.target, Some(0xA0));
        // hsc (§4.5.8) is the single word 0xCFC00000.
        assert_eq!(d(0xCFC0_0000).mnemonic, "hsc");
        // Other TY11/OP001 words are unused in the manual (ESS andi only).
        assert!(decode_word(0xC800_0001, 0x401000).is_none());
    }

    #[test]
    fn sweep_both_byte_orders_and_inst() {
        // Big-endian (the ESS/manual byte order): nop then beq word above.
        let be: [u8; 8] = [0x60, 0x00, 0x00, 0x19, 0x08, 0x44, 0x00, 0x0E];
        let out = sweep(&be, 0x401000, false);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, "nop");
        assert_eq!(out[1].mnemonic, "beq");
        assert_eq!(out[1].bytes, [0x08, 0x44, 0x00, 0x0E]);
        // Little-endian sweep of the same words.
        let le: [u8; 8] = [0x19, 0x00, 0x00, 0x60, 0x0E, 0x00, 0x44, 0x08];
        let out = sweep(&le, 0x401000, true);
        assert_eq!(out[0].mnemonic, "nop");
        assert_eq!(out[1].mnemonic, "beq");
        // Undecodable word stays a 4-byte .inst at its address.
        let out = sweep(&[0x00, 0x00, 0x00, 0x00], 0x401000, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].addr, 0x401000);
        assert_eq!(out[0].bytes.len(), 4);
    }
}

mod mmix_mig {
    use decompilation_craft::isa::mmix::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Public-sweep shim for the private decode_word helper: big-endian
    // sweep of the same word; undecodable words sweep to `.inst`.
    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        let ins = sweep(&word.to_be_bytes(), addr, false);
        match ins.into_iter().next() {
            Some(i) if i.mnemonic != ".inst" => Some(i),
            _ => None,
        }
    }

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    // Words are OP<<24 | X<<16 | Y<<8 | Z throughout.

    #[test]
    fn arithmetic_and_immediate_forms() {
        // add $1,$2,$3: OP 0x20 (even: $Z register form).
        let i = d(0x2001_0203);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "$1, $2, $3");
        // add $1,$2,7: OP 0x21 flips bit 0, so Z is an immediate byte.
        let i = d(0x2101_0207);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "$1, $2, 7");
        // neg $1,3,7: OP 0x35 (neg immediate form); Y prints decimal.
        // (The pair is neg 0x34/0x35 and negu 0x36/0x37 in binutils.)
        let i = d(0x3501_0307);
        assert_eq!(i.mnemonic, "neg");
        assert_eq!(i.operands, "$1, 3, 7");
        // fadd $1,$2,$3: exact OP 0x04, no immediate variant.
        let i = d(0x0401_0203);
        assert_eq!(i.mnemonic, "fadd");
        assert_eq!(i.operands, "$1, $2, $3");
        // seth $1,0x1234: OP 0xE0, YZ immediate.
        let i = d(0xe001_1234);
        assert_eq!(i.mnemonic, "seth");
        assert_eq!(i.operands, "$1, 0x1234");
        // set $1,$2 is OP 0xC1 with Z = 0 (the binutils entry's
        // 0xFF is a lose-bit mask on Z); with Z = 7 it is or.
        let i = d(0xc101_0200);
        assert_eq!(i.mnemonic, "set");
        assert_eq!(i.operands, "$1, $2");
        let i = d(0xc101_0207);
        assert_eq!(i.mnemonic, "or");
        assert_eq!(i.operands, "$1, $2, 7");
    }

    #[test]
    fn rounding_modes() {
        // flot $1,ROUND_UP,$3: OP 0x08, Y=2 selects the mode.
        let i = d(0x0801_0203);
        assert_eq!(i.mnemonic, "flot");
        assert_eq!(i.operands, "$1, ROUND_UP, $3");
        // Y=0 omits the mode operand.
        let i = d(0x0801_0003);
        assert_eq!(i.operands, "$1, $3");
        // fix $1,$3: exact OP 0x05 with Y=0.
        let i = d(0x0501_0003);
        assert_eq!(i.mnemonic, "fix");
        assert_eq!(i.operands, "$1, $3");
        // Y=5 is not a rounding mode: no instruction at this word.
        assert!(decode_word(0x0801_0503, 0x1000).is_none());
        assert!(decode_word(0x0501_0503, 0x1000).is_none());
    }

    #[test]
    fn loads_stores_and_specials() {
        // ldb $1,$2,8: OP 0x81 is the immediate-offset form of ldb.
        let i = d(0x8101_0208);
        assert_eq!(i.mnemonic, "ldb");
        assert_eq!(i.operands, "$1, $2, 8");
        // ldou $1,$2,$3: OP 0x8E register form.
        let i = d(0x8e01_0203);
        assert_eq!(i.mnemonic, "ldou");
        assert_eq!(i.operands, "$1, $2, $3");
        // sto is OP 0xAC/0xAD in the store half.
        assert_eq!(d(0xac01_0203).mnemonic, "sto");
        // go $1,$2,$3 jumps indirectly (no static target);
        // pushgo is the call form at OP 0xBE.
        let i = d(0x9e01_0203);
        assert_eq!(i.mnemonic, "go");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        let i = d(0xbe01_0203);
        assert_eq!(i.mnemonic, "pushgo");
        assert_eq!(i.kind, InstrKind::Call);
        // syncd prints a plain decimal X as its first operand.
        let i = d(0xb800_0203);
        assert_eq!(i.mnemonic, "syncd");
        assert_eq!(i.operands, "0, $2, $3");
        // get $1,rJ: OP 0xFE, Y=0, Z=4 is the rJ code.
        let i = d(0xfe01_0004);
        assert_eq!(i.mnemonic, "get");
        assert_eq!(i.operands, "$1, rJ");
        // put rJ,$2 / puti rJ,9: OP 0xF6/0xF7, X=4 is the rJ code.
        let i = d(0xf604_0002);
        assert_eq!(i.mnemonic, "put");
        assert_eq!(i.operands, "rJ, $2");
        let i = d(0xf704_0009);
        assert_eq!(i.operands, "rJ, 9");
        // put with X=40 (no such special register) or Y!=0: no insn.
        assert!(decode_word(0xf628_0002, 0x1000).is_none());
        assert!(decode_word(0xf604_0102, 0x1000).is_none());
        // pop 0,0 returns; save $255,0 needs YZ=0.
        let i = d(0xf800_0000);
        assert_eq!(i.mnemonic, "pop");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.operands, "0, 0");
        let i = d(0xfaff_0000);
        assert_eq!(i.mnemonic, "save");
        assert_eq!(i.operands, "$255, 0");
        assert!(decode_word(0xfaff_0001, 0x1000).is_none());
        // swym/trip print X,Y,Z decimally.
        assert_eq!(d(0xfd00_0000).mnemonic, "swym");
        let i = d(0xff01_0203);
        assert_eq!(i.mnemonic, "trip");
        assert_eq!(i.operands, "1, 2, 3");
    }
}

mod mn10200_mig {
    use decompilation_craft::isa::mn10200::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, true)[0].clone()
    }

    fn total(ins: &[Instruction]) -> usize {
        ins.iter().map(|i| i.bytes.len()).sum()
    }

    #[test]
    fn fmt1_one_byte_forms() {
        assert_eq!(d(&[0xf6]).mnemonic, "nop"); // 0xF6
        let i = d(&[0xfe]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("rts", InstrKind::Ret));
        assert_eq!(d(&[0xeb]).mnemonic, "rti");
        // mov d1,d2: 0x80 | DN1(1)<<2 | DM0(2) = 0x86 (fields differ,
        // so this stays the 1-byte form, not the imm8 promotion).
        let i = d(&[0x86]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "d1, d2")
        );
        assert_eq!(i.bytes.len(), 1);
        // movb d1,(a2): 0x10 | AN1(2)<<2 | DM0(1) = 0x19.
        let i = d(&[0x19]);
        assert_eq!(i.operands, "d1, (a2)");
        // add d2,d3: 0x90 | 2<<2 | 3 = 0x9B.
        assert_eq!(d(&[0x9b]).operands, "d2, d3");
        // extxu d1: 0xB4 | DN0(1) = 0xB5 (bits3-2 = 01 selects extxu).
        let i = d(&[0xb5]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("extxu", "d1"));
    }

    #[test]
    fn fmt2_two_byte_forms() {
        // mov -5,d1: equal fields 0x80|1<<2|1 = 0x85, imm8 0xFB = -5.
        let i = d(&[0x85, 0xfb]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "-5, d1")
        );
        assert_eq!(i.bytes.len(), 2);
        // mov -4(a1),d2: 0x60 | AN1(1)<<2 | DM0(2) = 0x66, disp8 -4.
        let i = d(&[0x66, 0xfc]);
        assert_eq!(i.operands, "-4(a1), d2");
        // add #9,a3: 0xD0|3, imm8 9.
        let i = d(&[0xd3, 0x09]);
        assert_eq!(i.operands, "9, a3");
        // beq +4 at 0x1000: 0xE8, target = 0x1000+2+4 (MN10200 PCREL
        // adds the instruction length).
        let i = d(&[0xe8, 0x04]);
        assert_eq!((i.mnemonic.as_str()), "beq");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::CondJump);
        // bra -2 branches to itself.
        let i = d(&[0xea, 0xfe]);
        assert_eq!(i.target, Some(0x1000));
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn fmt4_prefix_forms() {
        // jmp (a2): F0, AN1(2)<<2 = 0x08.
        let i = d(&[0xf0, 0x08]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("jmp", "(a2)"));
        assert_eq!(i.kind, InstrKind::Jump);
        // jsr (a1): F0, 0x01 | AN1(1)<<2 = 0x05.
        let i = d(&[0xf0, 0x05]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jsr", InstrKind::Call));
        assert_eq!(i.operands, "(a1)");
        // bset d2,(a1): F0, 0x20 | 1<<2 | 2 = 0x26.
        let i = d(&[0xf0, 0x26]);
        assert_eq!(i.operands, "d2, (a1)");
        // mov (d1,a2),d3: F1, bits7-6=01, DI(1)<<4 | AN1(2)<<2 | DM0(3)
        // = 0x40|0x10|0x08|0x03 = 0x5B.
        let i = d(&[0xf1, 0x5b]);
        assert_eq!(i.operands, "(d1, a2), d3");
        // add d1,a2 via F3? No: F2, high nibble 0 (add DM1,AN0),
        // DM1(1)<<2 | AN0(2) = 0x06.
        let i = d(&[0xf2, 0x06]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "d1, a2")
        );
        // and d1,d2: F3, high nibble 0, DN1(1)<<2|DM0(2) = 0x06.
        let i = d(&[0xf3, 0x06]);
        assert_eq!(i.mnemonic, "and");
        // syscall: F0 0x10 exactly.
        assert_eq!(d(&[0xf0, 0x10]).mnemonic, "syscall");
    }

    #[test]
    fn fmt3_three_byte_forms() {
        // mov (0x1234),d1: 0xC8|DN0(1) = 0xC9, LE16 imm 0x34,0x12.
        let i = d(&[0xc9, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "(0x1234), d1")
        );
        assert_eq!(i.bytes.len(), 3);
        // mov 0x1234,d2: 0xF8|2 = 0xFA, LE16 0x1234.
        let i = d(&[0xfa, 0x34, 0x12]);
        assert_eq!(i.operands, "0x1234, d2");
        // jmp pcrel +4: 0xFC, LE16 4 -> 0x1000+3+4.
        let i = d(&[0xfc, 0x04, 0x00]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("jmp", Some(0x1007)));
    }

    #[test]
    fn fmt5_fmt6_fmt7_forms() {
        // movb 8(a1),d2 (FMT_5): F5, 0x20|AN1(1)<<2|DM0(2) = 0x26, disp8 8.
        let i = d(&[0xf5, 0x26, 0x08]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("movb", "8(a1), d2")
        );
        assert_eq!(i.bytes.len(), 3);
        // and 0x42,d1 (FMT_5): F5, DN0(1), imm8 0x42.
        let i = d(&[0xf5, 0x01, 0x42]);
        assert_eq!(i.operands, "0x42, d1");
        // bvc +4 (FMT_5): F5, 0xFC, disp8 4 -> 0x1000+3+4.
        let i = d(&[0xf5, 0xfc, 0x04]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bvc", Some(0x1007)));
        // add -4,d1 (FMT_6): F7, 0x18|DN0(1) = 0x19, LE16 0xFFFC.
        let i = d(&[0xf7, 0x19, 0xfc, 0xff]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "-4, d1")
        );
        assert_eq!(i.bytes.len(), 4);
        // mov 8(a1),d2 (FMT_6): F7, 0xC0|AN1(1)<<2|DM0(2) = 0xC6, LE16 8.
        let i = d(&[0xf7, 0xc6, 0x08, 0x00]);
        assert_eq!(i.operands, "8(a1), d2");
        // mov imm24 0x123456,d1 (FMT_7): F4, 0x70|1, then the scrambled
        // operand bytes low=0x56 (byte2), high=0x12 (byte3),
        // mid=0x34 (byte4): value = 0x12<<16|0x34<<8|0x56.
        let i = d(&[0xf4, 0x71, 0x56, 0x12, 0x34]);
        assert_eq!(i.operands, "0x123456, d1");
        assert_eq!(i.bytes.len(), 5);
        // jmp pcrel +8 (FMT_7): F4 E0, operand bytes 08,00,00 -> +8.
        let i = d(&[0xf4, 0xe0, 0x08, 0x00, 0x00]);
        assert_eq!(i.target, Some(0x1000 + 5 + 8));
    }

    #[test]
    fn unknown_truncated_and_sweep() {
        // F3 0x70: high nibble 7 has no FMT_4 entry -> 1-byte .inst.
        let ins = sweep(&[0xf3, 0x70], 0x1000, true);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 1);
        assert_eq!(total(&ins), 2);
        // Truncated FMT_6: missing trailing operand bytes.
        let ins = sweep(&[0xf7, 0xc6], 0x1000, true);
        assert!(ins.iter().all(|i| i.mnemonic == ".inst"));
        assert_eq!(total(&ins), 2);
        // A mixed stream advances by decoded lengths.
        let ins = sweep(&[0xf6, 0x85, 0x09, 0xfe], 0x1000, true);
        let names: Vec<&str> = ins.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(names, ["nop", "mov", "rts"]);
        assert_eq!(ins[2].addr, 0x1003);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod mn10300_mig {
    use decompilation_craft::isa::mn10300::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, true)[0].clone()
    }

    fn total(ins: &[Instruction]) -> usize {
        ins.iter().map(|i| i.bytes.len()).sum()
    }

    #[test]
    fn fmt_s0_one_byte_forms() {
        assert_eq!(d(&[0xcb]).mnemonic, "nop");
        // mov d1,d2: 0x80 | DM1(1)<<2 | DN0(2) = 0x86.
        let i = d(&[0x86]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "d1, d2")
        );
        assert_eq!(i.bytes.len(), 1);
        // mov -5,d1: equal fields 0x80|1<<2|1 = 0x85, byte 0xFB = -5
        // (2-byte FMT_S1 form, not the 1-byte mov).
        let i = d(&[0x85, 0xfb]);
        assert_eq!(i.operands, "-5, d1");
        assert_eq!(i.bytes.len(), 2);
        // inc d2: mask 0xF3 = 0x40, DN1(2)<<2 -> 0x48. inc a1: 0x41|1<<2.
        assert_eq!(d(&[0x48]).operands, "d2");
        assert_eq!(d(&[0x45]).operands, "a1");
        assert_eq!(d(&[0x48]).mnemonic, "inc");
        // extb d3: 0x10|3. clr d1: 0x00|1<<2 = 0x04.
        assert_eq!(d(&[0x13]).mnemonic, "extb");
        assert_eq!(d(&[0x04]).operands, "d1");
        // add d1,d2 (0xE0 group): 0xE0|1<<2|2 = 0xE6.
        assert_eq!(d(&[0xe6]).operands, "d1, d2");
        // mov sp,a2: 0x3C|2.
        assert_eq!(d(&[0x3e]).operands, "sp, a2");
        // mov (a1),d2: 0x70 | DN1(2)<<2 | AM0(1) = 0x79.
        let i = d(&[0x79]);
        assert_eq!(i.operands, "(a1), d2");
    }

    #[test]
    fn fmt_d0_register_forms() {
        // add d1,a2: F1, 0x60 | DM1(1)<<2 | AN0(2) = 0x66.
        let i = d(&[0xf1, 0x66]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "d1, a2")
        );
        // mul d2,d3: F2, 0x40 | 2<<2 | 3 = 0x4B.
        let i = d(&[0xf2, 0x4b]);
        assert_eq!(i.operands, "d2, d3");
        assert_eq!(i.mnemonic, "mul");
        // div: F2, 0x60|... ; and/or/xor: F2 0x00/0x10/0x20 groups.
        assert_eq!(d(&[0xf2, 0x60]).mnemonic, "div");
        assert_eq!(d(&[0xf2, 0x04]).mnemonic, "and");
        assert_eq!(d(&[0xf2, 0x14]).mnemonic, "or");
        assert_eq!(d(&[0xf2, 0x24]).mnemonic, "xor");
        // ext d3: F2, 0xD0|3.
        let i = d(&[0xf2, 0xd3]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("ext", "d3"));
        // mov (a1),a2: F0, AM0(1) | AN1(2)<<2 = 0x09.
        let i = d(&[0xf0, 0x09]);
        assert_eq!(i.operands, "(a1), a2");
        // mov d1,(a2) via indexed DI: F3, bits7-6=01, DM2(1)<<4 |
        // DI(2)<<2 | AN0(3) = 0x40|0x10|0x08|0x03 = 0x5B.
        let i = d(&[0xf3, 0x5b]);
        assert_eq!(i.operands, "d1, (d2, a3)");
        // movm (sp),[d2,d3]: CE, reglist 0xC0.
        let i = d(&[0xce, 0xc0]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("movm", "(sp), [d2, d3]")
        );
    }

    #[test]
    fn immediate_and_memory_forms() {
        // add -5,d1 (FMT_S1): 0x28|DN0(1) = 0x29, imm8 0xFB.
        let i = d(&[0x29, 0xfb]);
        assert_eq!(i.operands, "-5, d1");
        // mov 0x1234,d2 (FMT_S2): 0x2C|2 = 0x2E, LE16 0x34,0x12.
        let i = d(&[0x2e, 0x34, 0x12]);
        assert_eq!(i.operands, "0x1234, d2");
        assert_eq!(i.bytes.len(), 3);
        // mov d1,(0x1234) (FMT_S2 store): 0x01|DM1(1)<<2 = 0x05.
        let i = d(&[0x05, 0x34, 0x12]);
        assert_eq!(i.operands, "d1, (0x1234)");
        // mov -5(a2),d1 (FMT_D1): F8, DN1(1)<<2|AM0(2) = 0x06, sd8 -5.
        let i = d(&[0xf8, 0x06, 0xfb]);
        assert_eq!(i.operands, "-5(a2), d1");
        assert_eq!(i.bytes.len(), 3);
        // add -4,d1 (FMT_D2): FA, 0xC0|1 = 0xC1, LE16 0xFFFC.
        let i = d(&[0xfa, 0xc1, 0xfc, 0xff]);
        assert_eq!(i.operands, "-4, d1");
        assert_eq!(i.bytes.len(), 4);
        // mov 0x12345678,d1 (FMT_D4): FC, 0xCC|1 = 0xCD, LE32 at
        // bytes 2..6 = 78 56 34 12.
        let i = d(&[0xfc, 0xcd, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!(i.operands, "0x12345678, d1");
        assert_eq!(i.bytes.len(), 6);
        // calls +16 (FMT_D4): FC FF, LE32 16.
        let i = d(&[0xfc, 0xff, 0x10, 0x00, 0x00, 0x00]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("calls", Some(0x1010)));
        // mov (sp),d0 (FMT_S1): 0x58|0, imm byte 0 is the (sp) form.
        let i = d(&[0x58, 0x00]);
        assert_eq!(i.operands, "(sp), d0");
        // mov 8(sp),d0: same prefix, imm8 8.
        let i = d(&[0x58, 0x08]);
        assert_eq!(i.operands, "8(sp), d0");
    }

    #[test]
    fn am33_d6_extended_registers() {
        // mov a1,d1: F9 0x08, RM2=9 -> a1 (RREG 8..11 are a0-a3),
        // RN0=13 -> d1 (12..15 are d0-d3); byte2 = 0x9D.
        let i = d(&[0xf9, 0x08, 0x9d]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "a1, d1")
        );
        assert_eq!(i.bytes.len(), 3);
        // extb r1,r2: F9 0x28, RM2=1 -> r1, RN0=2 -> r2.
        let i = d(&[0xf9, 0x28, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("extb", "r1, r2")
        );
        // mov sp,r2 via XRREG: F9 0xE8, XRM2=0 -> sp, RN0=2 -> r2.
        let i = d(&[0xf9, 0xe8, 0x02]);
        assert_eq!(i.operands, "sp, r2");
        // inc r5 (single RN02 operand): F9 0xB8, byte2 low nibble 5.
        let i = d(&[0xf9, 0xb8, 0x05]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("inc", "r5"));
    }

    #[test]
    fn unknown_truncated_and_sweep() {
        // 0xF6 is a udf/AM30-only prefix here: 1-byte .inst, then
        // 0x00 decodes as clr d0 on its own.
        let ins = sweep(&[0xf6, 0x00], 0x1000, true);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 1);
        assert_eq!(ins[1].mnemonic, "clr");
        assert_eq!(total(&ins), 2);
        // Truncated FMT_D2 (missing LE16 operand).
        let ins = sweep(&[0xfa, 0xc1], 0x1000, true);
        assert!(ins.iter().all(|i| i.mnemonic == ".inst"));
        assert_eq!(total(&ins), 2);
        // Mixed stream advances by decoded lengths.
        let ins = sweep(&[0xcb, 0xca, 0x04, 0xdf, 0xc0, 0x04], 0x1000, true);
        let names: Vec<&str> = ins.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(names, ["nop", "bra", "ret"]);
        assert_eq!(ins[2].addr, 0x1003);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod moxie_mig {
    use decompilation_craft::isa::moxie::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(hw: u16, addr: u64) -> Instruction {
        // Single 2-byte-form instruction, big-endian.
        let ins = sweep(&hw.to_be_bytes(), addr, false);
        assert_eq!(ins.len(), 1);
        ins.into_iter().next().unwrap()
    }

    #[test]
    fn form1_register_ops() {
        // mov $r0, $r1: opcode 0x02<<8 | A=2<<4 | B=3 (reg 2 = $r0).
        let i = d(0x0223, 0x1000);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "$r0, $r1");
        assert_eq!(i.kind, InstrKind::Normal);
        // add with $sp (reg 1) as operand B.
        let i = d(0x0521, 0x1000);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "$r0, $sp");
        // push/pop print both A,B registers, as binutils does.
        let i = d(0x0612, 0x1000);
        assert_eq!(i.mnemonic, "push");
        assert_eq!(i.operands, "$sp, $r0");
        assert_eq!(d(0x0712, 0x1000).mnemonic, "pop");
        // ld.l $r0, ($r1): opcode 0x0a, ABi flavour.
        let i = d(0x0a23, 0x1000);
        assert_eq!(i.mnemonic, "ld.l");
        assert_eq!(i.operands, "$r0, ($r1)");
        // st.b ($r0), $r1: opcode 0x1e, AiB flavour.
        let i = d(0x1e23, 0x1000);
        assert_eq!(i.mnemonic, "st.b");
        assert_eq!(i.operands, "($r0), $r1");
        // ret is opcode 0x04 with no operands (not a branch to a reg).
        let i = d(0x0400, 0x1000);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.operands, "");
        // nop is opcode 0x0f.
        let i = d(0x0f00, 0x1000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // jsr $r3 (opcode 0x19, A=5): call through A, no target.
        let i = d(0x1950, 0x1000);
        assert_eq!(i.mnemonic, "jsr");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, None);
        // jmp $r3 (opcode 0x25, A=5).
        let i = d(0x2550, 0x1000);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn form1_immediate_lengths() {
        // ldi.l $r0, 0x12345678: opcode 0x01, A=2, imm32 BE follows;
        // total length 6 (2-byte opcode + 4-byte immediate).
        let mut bytes = 0x0120u16.to_be_bytes().to_vec();
        bytes.extend(0x1234_5678u32.to_be_bytes());
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "ldi.l");
        assert_eq!(ins[0].operands, "$r0, 0x12345678");
        assert_eq!(ins[0].bytes.len(), 6);
        // sta.l 0x12345678, $r0: opcode 0x09, FourA flavour.
        let mut bytes = 0x0920u16.to_be_bytes().to_vec();
        bytes.extend(0x1234_5678u32.to_be_bytes());
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins[0].mnemonic, "sta.l");
        assert_eq!(ins[0].operands, "0x12345678, $r0");
        // jmpa 0x10000: opcode 0x1a, Mem flavour supplies the target.
        let mut bytes = 0x1a00u16.to_be_bytes().to_vec();
        bytes.extend(0x0001_0000u32.to_be_bytes());
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins[0].mnemonic, "jmpa");
        assert_eq!(ins[0].kind, InstrKind::Jump);
        assert_eq!(ins[0].target, Some(0x10000));
        // ldo.l $r0, 0x10($r1): opcode 0x0c, ABi2 flavour, imm16.
        let mut bytes = 0x0c23u16.to_be_bytes().to_vec();
        bytes.extend(0x0010u16.to_be_bytes());
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "ldo.l");
        assert_eq!(ins[0].operands, "$r0, 0x10($r1)");
        assert_eq!(ins[0].bytes.len(), 4);
        // sto.s 0x10($r0), $r1: opcode 0x39, AiB2 flavour.
        let mut bytes = 0x3923u16.to_be_bytes().to_vec();
        bytes.extend(0x0010u16.to_be_bytes());
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins[0].mnemonic, "sto.s");
        assert_eq!(ins[0].operands, "0x10($r0), $r1");
    }

    #[test]
    fn form2_and_form3() {
        // inc $sp, 0x4: 10<<14 | opcode 0<<12 | A=1<<8 | imm 4 = 0x8104.
        let i = d(0x8104, 0x1000);
        assert_eq!(i.mnemonic, "inc");
        assert_eq!(i.operands, "$sp, 0x4");
        // dec $r0, 0xFF: 10<<14 | 1<<12 | 2<<8 | 0xff = 0x92FF.
        let i = d(0x92ff, 0x1000);
        assert_eq!(i.mnemonic, "dec");
        assert_eq!(i.operands, "$r0, 0xFF");
        // beq +8 from 0x1000: 11<<14 | opcode 0<<10 | imm10 4
        // = 0xC004; target = addr + 2 + 4*2 = 0x100A.
        let i = d(0xc004, 0x1000);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x100a));
        // beq -2 (imm10 = -1): 0xC3FF targets the instruction itself.
        let i = d(0xc3ff, 0x1000);
        assert_eq!(i.target, Some(0x1000));
        // bleu (opcode 9): 11<<14 | 9<<10 = 0xE400, imm10 0 -> +2.
        let i = d(0xe400, 0x1000);
        assert_eq!(i.mnemonic, "bleu");
        assert_eq!(i.target, Some(0x1002));
    }

    #[test]
    fn bad_truncated_and_endian() {
        // bad slot 0x00 and reserved Form 3 opcode 10 (0xE800) are
        // .inst at width 2.
        let i = d(0x0000, 0x1000);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 2);
        let i = d(0xe800, 0x1000);
        assert_eq!(i.mnemonic, ".inst");
        // Truncated ldi.l (first halfword only) becomes .inst width 2.
        let ins = sweep(&0x0120u16.to_be_bytes(), 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 2);
        // Little-endian: mov $r0,$r1 stored LE decodes identically.
        let ins = sweep(&0x0223u16.to_le_bytes(), 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "mov");
        assert_eq!(ins[0].operands, "$r0, $r1");
        assert_eq!(ins[0].bytes, 0x0223u16.to_le_bytes().to_vec());
        // Bounds: empty input and one lone byte emit nothing.
        assert!(sweep(&[], 0x1000, false).is_empty());
        assert!(sweep(&[0x02], 0x1000, false).is_empty());
    }
}

mod mt_mig {
    use decompilation_craft::isa::mt::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Public-sweep shim for the private decode_word helper: big-endian
    // sweep of the same chunk; undecodable words sweep to `.inst`.
    fn decode_word(_word: u32, addr: u64, chunk: &[u8]) -> Option<Instruction> {
        let ins = sweep(chunk, addr, false);
        match ins.into_iter().next() {
            Some(i) if i.mnemonic != ".inst" => Some(i),
            _ => None,
        }
    }

    fn d(word: u32, addr: u64) -> Instruction {
        decode_word(word, addr, &word.to_be_bytes()).unwrap()
    }

    #[test]
    fn alu_reg() {
        // add R0,R1,R2 = 00 12 00 00 (gas misc.d): sr1=1,sr2=2,drrr=0
        let i = d(0x0012_0000, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "R0, R1, R2")
        );
        // add R1,R2,R3 = 00 23 10 00
        let i = d(0x0023_1000, 0);
        assert_eq!(i.operands, "R1, R2, R3");
        // addu R0,R0,R0 = 02 00 00 00; nor = 18.., lsl = 20..
        assert_eq!(d(0x0200_0000, 0).mnemonic, "addu");
        assert_eq!(d(0x1800_0000, 0).mnemonic, "nor");
        assert_eq!(d(0x2000_0000, 0).mnemonic, "lsl");
        // nop exact word
        let i = d(0x1200_0000, 0);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // reg form with nonzero low-12 bits does not match ifmt_add
        assert!(decode_word(0x0012_0001, 0, &0x0012_0001u32.to_be_bytes()).is_none());
    }

    #[test]
    fn alu_imm() {
        // addui R12,R13,#1 = 03 dc 00 01 (misc.d): dr=12,sr1=13
        let i = d(0x03DC_0001, 0);
        assert_eq!(i.mnemonic, "addui");
        assert_eq!(i.operands, "R12, R13, #1");
        // addui R0,R1,#$ffff zero-extended (misc.d 03 10 ff ff)
        let i = d(0x0310_FFFF, 0);
        assert_eq!(i.operands, "R0, R1, #0xFFFF");
        // addi is signed: addi R0,R0,#-1 = 01 00 ff ff
        let i = d(0x0100_FFFF, 0);
        assert_eq!(i.operands, "R0, R0, #-1");
        // muli R0,R0,#0 = 09 00 00 00 (allinsn.d has mul reg only;
        // imm row is val 0x09000000 in mt-opc.c)
        assert_eq!(d(0x0900_0000, 0).mnemonic, "muli");
        // andi zero-extended = 11 00 00 00
        assert_eq!(d(0x1100_0000, 0).mnemonic, "andi");
        // lsli signed = 21.., asri = 25..
        assert_eq!(d(0x2100_0000, 0).mnemonic, "lsli");
        assert_eq!(d(0x2500_0000, 0).mnemonic, "asri");
    }

    #[test]
    fn system_and_ldst() {
        assert_eq!(d(0x6000_0000, 0).mnemonic, "ei");
        assert_eq!(d(0x6200_0000, 0).mnemonic, "di");
        assert_eq!(d(0x6800_0000, 0).mnemonic, "break");
        // si R0 = 64 00 00 00 (drrr bits15-12 = 0)
        assert_eq!(d(0x6400_0000, 0).operands, "R0");
        // reti R0 = 66 00 00 00
        let i = d(0x6600_0000, 0);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("reti", InstrKind::Ret));
        // ldw R0,R0,#0 = 41 00 00 00; stw = 43..
        assert_eq!(d(0x4100_0000, 0).mnemonic, "ldw");
        assert_eq!(d(0x4300_0000, 0).mnemonic, "stw");
        // ldui R0,#0 = 1d 00 00 00
        let i = d(0x1D00_0000, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ldui", "R0, #0")
        );
    }

    #[test]
    fn loops() {
        // loop R1,0x1c at 0: 3e 10 00 05 (ms2.d): sr1=1, loopo=5
        // target = 0+8+5*4 = 0x1c
        let i = d(0x3E10_0005, 0);
        assert_eq!(i.mnemonic, "loop");
        assert_eq!(i.operands, "R1, 0x1C");
        assert_eq!(i.target, Some(0x1C));
        // loopi #16,0x1c at 4: 3f 00 10 04: imm16l bits23-8 = 0x10
        let i = d(0x3F00_1004, 4);
        assert_eq!(i.mnemonic, "loopi");
        assert_eq!(i.operands, "#0x10, 0x1C");
    }

    #[test]
    fn morphosys_words_are_inst() {
        // ldfb word 0x84000000 (msys bit set) -> .inst, aligned sweep
        let v = sweep(&0x8400_0000u32.to_be_bytes(), 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 4);
        // ldui with sr1 field nonzero is not ldui (mask FFF00000)
        assert!(decode_word(0x1D10_0000, 0, &0x1D10_0000u32.to_be_bytes()).is_none());
        assert!(sweep(&[], 0, false).is_empty());
        assert_eq!(sweep(&[0u8; 3], 0, false).len(), 0);
    }
}
