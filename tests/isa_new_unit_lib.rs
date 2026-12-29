//! Unit tests moved from `src/isa/{bpf,dalvik,m6502,m6800,i8085,i8048,z80,
//! msp430,pic,cp1600,vb_pcode}.rs` plus the registry test from
//! `src/isa/mod.rs`. There were no unit tests in `src/isa/cil.rs`
//! or `src/isa/jvm.rs` to move.
//!
//! Each ISA keeps its own module below so the moved test bodies are
//! preserved verbatim; only the imports change, to the public API:
//! `decompilation_craft::isa::<module>::sweep` (and, where the
//! originals used them, the already-public `decode`/`opcode` in
//! `m6502`, `m6800`, `i8085`, `i8048` and `z80`). No item had to be
//! widened for this move.

mod bpf {
    use decompilation_craft::isa::bpf::sweep;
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

mod dalvik {
    use decompilation_craft::isa::dalvik::sweep;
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

mod m6502 {
    use decompilation_craft::isa::m6502::{decode, opcode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod m6800 {
    use decompilation_craft::isa::m6800::{decode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod i8085 {
    use decompilation_craft::isa::i8085::{decode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod i8048 {
    use decompilation_craft::isa::i8048::{decode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod z80 {
    use decompilation_craft::isa::z80::{decode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod msp430 {
    use decompilation_craft::isa::msp430::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod pic {
    use decompilation_craft::isa::pic::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod cp1600 {
    use decompilation_craft::isa::cp1600::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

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

mod vb_pcode {
    use decompilation_craft::isa::vb_pcode::sweep;
    use decompilation_craft::model::InstrKind;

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

mod registry {
    use decompilation_craft::isa::{by_id, names};

    #[test]
    fn registry_covers_ghidra_processors() {
        // Every Ghidra/Processors directory (checked on GitHub) plus the
        // alf targets and the requested extras must resolve.
        for id in [
            "6502",
            "6800",
            "8048",
            "8051",
            "8085",
            "aarch64",
            "aarch32",
            "avr8",
            "bpf",
            "cp1600",
            "cr16",
            "dalvik",
            "hcs08",
            "hcs12",
            "hexagon",
            "jvm",
            "loongarch64",
            "m16c",
            "m8c",
            "mcs96",
            "mips",
            "nds32",
            "hppa",
            "pic",
            "ppc64",
            "rv64",
            "sparc",
            "sh4",
            "msp430",
            "toy",
            "v850",
            "xtensa",
            "z80",
            "tricore",
            "x86_64",
            "i386",
            "aarch64be",
            "rv32",
            "loongarch32",
            "nanomips",
            "mipsbe",
            "ppc32",
            "s390x",
            "alpha",
            "pdp11",
            "arc",
            "mc68k",
            "ebpf",
            "superh4",
            "parisc",
        ] {
            assert!(by_id(id).is_some(), "missing ISA {id}");
        }
        assert!(names().len() >= 50);
    }
}

// --- n-z migration (second wave) ---
// Modules moved from `src/isa/{nios2,or1k,pj,pru,rl78,rx,score,sm83,spu,
// tic54x,tilegx,toy,tricore,v850,w65,wasm,xc16x,xstormy16,xtensa,z8k}.rs`.
// Bodies verbatim except `use super::*;` replaced by the pub imports at
// each module head. Where the originals called the private
// `decode_word`/`decode` helpers (nios2, or1k, spu, tricore, v850, w65,
// z8k), a local shim with the same signature is defined in the module,
// backed by the public `sweep` (which delegates to the same helper) and
// mapping the `.inst` placeholder back to `None`. `w65::opcode` and
// `w65::Mode` were widened to `pub` (the `table_is_complete` test calls
// `opcode` directly; no public equivalent exists).

mod nios2 {
    use decompilation_craft::isa::nios2::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        sweep(&word.to_le_bytes(), addr, true)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
    }

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x10000).unwrap()
    }

    #[test]
    fn common_nios2() {
        // addi r11, r9, 129: A=9<<27 | B=11<<22 | 129<<6 | OP=4.
        let i = d(0x4AC0_2044);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r11, r9, 0x81");
        // add r8, r9, r10: A=9 | B=10 | C=8(dest) | OPX=49 | OP=58.
        let i = d(0x4A91_883A);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r8, r9, r10");
        // subi is addi with negated imm: A=1 | B=2 | -5<<6 | OP=4,
        // and disassembles as addi (no subi opcode exists). Register
        // 1 prints as its binutils name "at".
        let i = d(0x08BF_FEC4);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r2, at, -5");
        // cmpgei r2, r1, 0: A=1 | B=2 | OP=8.
        let i = d(0x0880_0008);
        assert_eq!(i.mnemonic, "cmpgei");
        // cmplt r2, r1, r3: OPX=16, dest C=2.
        let i = d(0x08C4_803A);
        assert_eq!(i.mnemonic, "cmplt");
        assert_eq!(i.operands, "r2, at, r3");
        // ldw r2, 8(r1): A=1 | B=2 | 8<<6 | OP=23.
        let i = d(0x0880_0217);
        assert_eq!(i.mnemonic, "ldw");
        assert_eq!(i.operands, "r2, 8(at)");
        // stwio r2, 0(r1): OP=53.
        assert_eq!(d(0x0880_0035).mnemonic, "stwio");
        // mov r8, r9: add OPX with B=0.
        let i = d(0x4811_883A);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r8, r9");
        // nop: add OPX all fields zero.
        let i = d(0x0001_883A);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // movi r2, 42: addi with A=0. movhi r11, 0x100: orhi OP=52, A=0.
        assert_eq!(d(0x0080_0A84).mnemonic, "movi");
        assert_eq!(d(0x02C0_4034).mnemonic, "movhi");
        // slli r2, r1, 3: OPX=18, A=1, C=2, imm5=3, B=0.
        let i = d(0x0804_90FA);
        assert_eq!(i.mnemonic, "slli");
        assert_eq!(i.operands, "r2, at, 3");
    }

    #[test]
    fn branches_calls_and_specials() {
        // beq r15, r7, +8 at 0x10000: OP=38, target = PC+4+8.
        let i = d(0x79C0_0226);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1000C));
        // br -4 (loop to self): OP=6, imm16 = 0xFFFC.
        let i = d(0x003F_FF06);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x10000));
        // call with IMM26 field 0x1234: OP=0 at 0x10000,
        // target = (PC & 0xF0000000) | (field<<2) = 0x48D0.
        let i = d(0x0004_8D00);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x48D0));
        // jmpi field 0x10: OP=1, target (PC & 0xF0000000) | 0x40;
        // the top nibble of 0x10000 is zero, so the target is 0x40.
        let i = d(0x0000_0401);
        assert_eq!(i.mnemonic, "jmpi");
        assert_eq!(i.target, Some(0x40));
        // jmp r9: OPX=13, A=9. callr r9: OPX=29, A=9.
        let i = d(0x4800_683A);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r9");
        let i = d(0x4800_E83A);
        assert_eq!(i.mnemonic, "callr");
        assert_eq!(i.kind, InstrKind::Call);
        // ret: OPX=5, A=31, rest 0. eret: OPX=1, A=29, B=30.
        let i = d(0xF800_283A);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = d(0xEF80_083A);
        assert_eq!(i.mnemonic, "eret");
        assert_eq!(i.kind, InstrKind::Ret);
        // break 2: OPX=52, C=30, imm5=2. trap 7: OPX=45, C=29, imm5=7.
        let i = d(0x003D_A0BA);
        assert_eq!(i.mnemonic, "break");
        assert_eq!(i.operands, "2");
        let i = d(0x003B_69FA);
        assert_eq!(i.mnemonic, "trap");
        assert_eq!(i.operands, "7");
    }

    #[test]
    fn sweep_endianness_and_inst() {
        // addi r11, r9, 129 little-endian (the Nios II default).
        let bytes = 0x4AC0_2044u32.to_le_bytes();
        assert_eq!(sweep(&bytes, 0x10000, true)[0].mnemonic, "addi");
        let be = 0x4AC0_2044u32.to_be_bytes();
        assert_eq!(sweep(&be, 0x10000, false)[0].mnemonic, "addi");
        // OP=2 is undefined in R1: .inst, width 4.
        let out = sweep(&0x0000_0002u32.to_le_bytes(), 0x10000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
    }
}

mod or1k {
    use decompilation_craft::isa::or1k::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        sweep(&word.to_le_bytes(), addr, true)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
    }

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x401000).unwrap_or_else(|| panic!("no decode for {word:#010x}"))
    }

    #[test]
    fn common_or1k() {
        // l.addi r3,r4,5 by fields: 0x27<<26 | 3<<21 | 4<<16 | 5
        // = 0x9c640005. Cross-check: allinsn.d has l.addi r1,r1,1
        // assembled as 9c 21 00 01, the same field layout.
        let i = d(0x9c64_0005);
        assert_eq!(i.mnemonic, "l.addi");
        assert_eq!(i.operands, "r3, r4, 5");
        // l.add r29,r7,r4 = e3 a7 20 00 (allinsn.d, l_add+0x14).
        let i = d(0xe3a7_2000);
        assert_eq!(i.mnemonic, "l.add");
        assert_eq!(i.operands, "r29, r7, r4");
        // l.j -4 at 0x401000: word 0x03ffffff (allinsn.d: l.j -4 at
        // 0x8 is 03 ff ff ff, target 4 = 8 + (-1<<2)); not PC+4-based.
        let i = d(0x03ff_ffff);
        assert_eq!(i.mnemonic, "l.j");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x400ffc));
        // l.jal with disp26 = 1 (allinsn pattern 04 00 00 01).
        let i = d(0x0400_0001);
        assert_eq!(i.mnemonic, "l.jal");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x401004));
        // l.bf -4: opcode 0x04, disp26 all ones.
        let i = d(0x13ff_ffff);
        assert_eq!(i.mnemonic, "l.bf");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x400ffc));
        // l.jr r31 = 44 00 f8 00 (allinsn.d, l_jr+4).
        let i = d(0x4400_f800);
        assert_eq!(i.mnemonic, "l.jr");
        assert_eq!(i.operands, "r31");
        assert_eq!(i.kind, InstrKind::Jump);
        // l.lwz r31,-1(r31) by fields: 0x21<<26 | 31<<21 | 31<<16 |
        // 0xffff; same layout as allinsn.d's l.lhs r15,32767(r15)
        // = 99 ef 7f ff.
        let i = d(0x87ff_ffff);
        assert_eq!(i.mnemonic, "l.lwz");
        assert_eq!(i.operands, "r31, -1(r31)");
        // l.sw -1(r31),r31 = d7 ff ff ff (allinsn.d, l_sw+4): split
        // imm, high5 in bits 25-21, rA bits 20-16, rB bits 15-11.
        let i = d(0xd7ff_ffff);
        assert_eq!(i.mnemonic, "l.sw");
        assert_eq!(i.operands, "-1(r31), r31");
        // l.swa -4(r5),r6 by fields (manual split layout):
        // 0x33<<26 | 31<<21 | 5<<16 | 6<<11 | 0x7fc.
        let i = d((0x33 << 26) | (31 << 21) | (5 << 16) | (6 << 11) | 0x7fc);
        assert_eq!(i.mnemonic, "l.swa");
        assert_eq!(i.operands, "-4(r5), r6");
        // l.slli r31,r31,63 = bb ff 00 3f (allinsn.d, l_slli+4).
        let i = d(0xbbff_003f);
        assert_eq!(i.mnemonic, "l.slli");
        assert_eq!(i.operands, "r31, r31, #63");
        // l.sfgtsi r31,-1 = bd 5f ff ff (allinsn.d, l_sfgtsi+4).
        let i = d(0xbd5f_ffff);
        assert_eq!(i.mnemonic, "l.sfgtsi");
        assert_eq!(i.operands, "r31, -1");
        // l.sfeq r31,r31 by fields: 0x39<<26 | 0<<21 | 31<<16 |
        // 31<<11 (sub-opcode 0, low 11 bits zero).
        let i = d((0x39 << 26) | (31 << 16) | (31 << 11));
        assert_eq!(i.mnemonic, "l.sfeq");
        assert_eq!(i.operands, "r31, r31");
        // l.movhi r1,0xdead = 18 20 de ad (allinsn.d, l_hi).
        let i = d(0x1820_dead);
        assert_eq!(i.mnemonic, "l.movhi");
        assert_eq!(i.operands, "r1, 0xDEAD");
        // l.nop with and without its imm16 (0x15000000 base).
        let i = d(0x1500_0000);
        assert_eq!(i.mnemonic, "l.nop");
        assert_eq!(i.kind, InstrKind::Nop);
        let i = d(0x1500_0005);
        assert_eq!(i.operands, "0x5");
        // l.sys / l.trap: 0x20000000 / 0x21000000 bases (allinsn.d).
        assert_eq!(d(0x2000_0000).mnemonic, "l.sys");
        let i = d(0x2100_0001);
        assert_eq!(i.mnemonic, "l.trap");
        assert_eq!(i.operands, "0x1");
        assert_eq!(d(0x2400_0000).mnemonic, "l.rfe");
        // l.mul r31,r31,r31 = e3 ff fb 06 (allinsn.d, l_mul+4):
        // bits 10-4 = 0x30 marks the mul/div family.
        let i = d(0xe3ff_fb06);
        assert_eq!(i.mnemonic, "l.mul");
        assert_eq!(i.operands, "r31, r31, r31");
        // l.muld r3,r4 = e0 03 23 07 (allinsn.d); rD field is zero.
        let i = d(0xe003_2307);
        assert_eq!(i.mnemonic, "l.muld");
        assert_eq!(i.operands, "r3, r4");
        // l.mac r1,r2 = c4 01 10 01 (allinsn.d, l_mac).
        let i = d(0xc401_1001);
        assert_eq!(i.mnemonic, "l.mac");
        assert_eq!(i.operands, "r1, r2");
        // l.mtspr r30,r6,0x3b77 = c0 fe 33 77 (allinsn.d, l_mtspr+0x14).
        let i = d(0xc0fe_3377);
        assert_eq!(i.mnemonic, "l.mtspr");
        assert_eq!(i.operands, "r30, r6, 0x3B77");
        // l.adrp r3 with disp21 = 0 (08 60 00 00, allinsn.d) at an
        // address inside page 0x400000.
        let i = decode_word(0x0860_0000, 0x4018_40).unwrap();
        assert_eq!(i.mnemonic, "l.adrp");
        assert_eq!(i.operands, "r3, 0x400000");
        // ALU-group extensions by fields (or1k-opc.c base values):
        // l.ff1 r3,r4: 0xe000000f | 3<<21 | 4<<16.
        let i = d(0xe064_000f);
        assert_eq!(i.mnemonic, "l.ff1");
        assert_eq!(i.operands, "r3, r4");
        // l.cmov r3,r4,r5: 0xe000000e | 3<<21 | 4<<16 | 5<<11.
        let i = d(0xe064_280e);
        assert_eq!(i.mnemonic, "l.cmov");
        assert_eq!(i.operands, "r3, r4, r5");
        // l.extbs r3,r4: 0xe000004c | 3<<21 | 4<<16.
        let i = d(0xe064_004c);
        assert_eq!(i.mnemonic, "l.extbs");
        assert_eq!(i.operands, "r3, r4");
        // l.macrc r3: 0x06<<26 | 1<<16 | 3<<21.
        let i = d(0x1861_0000);
        assert_eq!(i.mnemonic, "l.macrc");
        assert_eq!(i.operands, "r3");
        // Unallocated major opcode 0x07 is not an instruction.
        assert!(decode_word(0x1c00_0000, 0x401000).is_none());
        // Sweep honours the little-endian flag (canonical is BE).
        let le = sweep(&0x9c64_0005u32.to_le_bytes(), 0x401000, true);
        assert_eq!(le.len(), 1);
        assert_eq!(le[0].mnemonic, "l.addi");
        let be = sweep(&0x9c64_0005u32.to_be_bytes(), 0x401000, false);
        assert_eq!(be[0].mnemonic, "l.addi");
        let bad = sweep(&0x1c00_0000u32.to_be_bytes(), 0x401000, false);
        assert_eq!(bad[0].mnemonic, ".inst");
    }
}

mod pj {
    use decompilation_craft::isa::pj::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0, false).into_iter().next().unwrap()
    }

    #[test]
    fn stack_and_const_ops() {
        // nop, aconst_null, iconst_5, iload_0, iadd, pop
        let v = sweep(&[0x00, 0x01, 0x08, 0x1A, 0x60, 0x57], 0, false);
        let names: Vec<&str> = v.iter().map(|i| i.mnemonic.as_str()).collect();
        assert_eq!(
            names,
            ["nop", "aconst_null", "iconst_5", "iload_0", "iadd", "pop"]
        );
        assert_eq!(v[0].kind, InstrKind::Nop);
        // bipush -1 (0x10 0xff), sipush 0x1234 (0x11)
        let i = one(&[0x10, 0xFF]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("bipush", "-1"));
        let i = one(&[0x11, 0x12, 0x34]);
        assert_eq!(i.operands, "4660");
        // iinc 3,-2
        let i = one(&[0x84, 0x03, 0xFE]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("iinc", "3, -2")
        );
        // iload 7 / istore 2 (U8 local index)
        assert_eq!(one(&[0x15, 0x07]).operands, "7");
        assert_eq!(one(&[0x36, 0x02]).operands, "2");
    }

    #[test]
    fn branches_calls_returns() {
        // ifeq +5 at 0x100 -> 0x105
        let v = sweep(&[0x99, 0x00, 0x05], 0x100, false);
        assert_eq!(v[0].mnemonic, "ifeq");
        assert_eq!(v[0].target, Some(0x105));
        assert_eq!(v[0].kind, InstrKind::CondJump);
        // goto_w -4 (0xc8 ff ff ff fc) at 0x100 -> 0xFC
        let v = sweep(&[0xC8, 0xFF, 0xFF, 0xFF, 0xFC], 0x100, false);
        assert_eq!(v[0].mnemonic, "goto_w");
        assert_eq!(v[0].target, Some(0xFC));
        assert_eq!(v[0].kind, InstrKind::Jump);
        assert_eq!(v[0].bytes.len(), 5);
        // invokeinterface #0x123,2 (0xb9 .. count 2, zero byte)
        let i = one(&[0xB9, 0x01, 0x23, 0x02, 0x00]);
        assert_eq!(i.mnemonic, "invokeinterface");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "#291, 2");
        // ireturn / ret kinds
        assert_eq!(one(&[0xAC]).kind, InstrKind::Ret);
        assert_eq!(one(&[0xA9, 0x04]).kind, InstrKind::Ret);
    }

    #[test]
    fn pj_specifics() {
        // ldc_quick #9 (0xcb, PJ-only)
        let i = one(&[0xCB, 0x09]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ldc_quick", "#9")
        );
        // multianewarray_quick is 3 bytes in PJ table (0xdf)
        let v = sweep(&[0xDF, 0x00, 0x2A, 0x00], 0, false);
        assert_eq!(v[0].mnemonic, "multianewarray_quick");
        assert_eq!(v[0].bytes.len(), 3);
        // multianewarray (0xc5) is 4 bytes: #idx, dims
        let i = one(&[0xC5, 0x00, 0x2A, 0x03]);
        assert_eq!(i.operands, "#42, 3");
        // load_word_index 4,-8 (0xee, args U8,O_8)
        let i = one(&[0xEE, 0x04, 0xF8]);
        assert_eq!(i.mnemonic, "load_word_index");
        assert_eq!(i.operands, "4, -8");
        // sethi signed imm16 (0xed)
        let i = one(&[0xED, 0xFF, 0x00]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("sethi", "-256")
        );
        // wide is 1 byte in the PJ table (pj-dis.c does not expand)
        let v = sweep(&[0xC4, 0x15, 0x04], 0, false);
        assert_eq!(v[0].mnemonic, "wide");
        assert_eq!(v[0].bytes.len(), 1);
        assert_eq!(v[1].mnemonic, "iload");
        // invokevirtiual_quick_w keeps binutils' spelling (0xe2)
        assert_eq!(one(&[0xE2, 0, 1]).mnemonic, "invokevirtiual_quick_w");
    }

    #[test]
    fn escape_page() {
        // FF 04 load_word; FF 0d return0; FF 3d call
        let i = one(&[0xFF, 0x04]);
        assert_eq!(i.mnemonic, "load_word");
        assert_eq!(i.bytes.len(), 2);
        let i = one(&[0xFF, 0x0D]);
        assert_eq!(i.mnemonic, "return0");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = one(&[0xFF, 0x3D]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("call", InstrKind::Call));
        // FF 08 is `bad` in the table -> 2-byte .inst, then resync
        let v = sweep(&[0xFF, 0x08, 0x00], 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 2);
        assert_eq!(v[1].mnemonic, "nop");
        // bad_ba 0xba -> 1-byte .inst
        let v = sweep(&[0xBA, 0x00], 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[1].mnemonic, "nop");
    }

    #[test]
    fn switches() {
        // tableswitch at pc 0 (base 0x1000): opcode + 3 pad bytes,
        // default=+32, low=1, high=2, targets +40,+48
        let mut b = vec![0xAA, 0, 0, 0];
        b.extend_from_slice(&32i32.to_be_bytes());
        b.extend_from_slice(&1i32.to_be_bytes());
        b.extend_from_slice(&2i32.to_be_bytes());
        b.extend_from_slice(&40i32.to_be_bytes());
        b.extend_from_slice(&48i32.to_be_bytes());
        let v = sweep(&b, 0x1000, false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, "tableswitch");
        assert_eq!(v[0].bytes.len(), 24);
        assert_eq!(v[0].target, Some(0x1020));
        assert!(v[0].operands.contains("1..=2"), "{}", v[0].operands);
        // lookupswitch: default=+24, npairs=1, (7 -> +32)
        let mut b = vec![0xAB, 0, 0, 0];
        b.extend_from_slice(&24i32.to_be_bytes());
        b.extend_from_slice(&1i32.to_be_bytes());
        b.extend_from_slice(&7i32.to_be_bytes());
        b.extend_from_slice(&32i32.to_be_bytes());
        let v = sweep(&b, 0x1000, false);
        assert_eq!(v[0].mnemonic, "lookupswitch");
        assert_eq!(v[0].bytes.len(), 20);
        assert_eq!(v[0].target, Some(0x1018));
        // truncated switch -> .inst opcode byte, resync
        let v = sweep(&[0xAA, 0x00], 0x1000, false);
        assert_eq!(v[0].mnemonic, ".inst");
    }

    #[test]
    fn truncated_and_unknown() {
        // sipush missing a byte -> .inst then resync at next byte
        let v = sweep(&[0x11, 0x00], 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[1].mnemonic, "nop");
        assert!(sweep(&[], 0, false).is_empty());
    }
}

mod pru {
    use decompilation_craft::isa::pru::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32) -> Instruction {
        let v = sweep(&word.to_le_bytes(), 0x1000, true);
        assert_eq!(v.len(), 1);
        v.into_iter().next().unwrap()
    }

    // Format-1 word builder: subop at bits 28-25, IO at 24, then the
    // RS2/imm8, RS1 and RD fields with their selectors (pru.h).
    fn fmt1(
        subop: u32,
        io: u32,
        rs2_or_imm8: u32,
        rs2sel: u32,
        rs1: u32,
        rdsel: u32,
        rd: u32,
    ) -> u32 {
        (subop << 25)
            | (io << 24)
            | (rs2_or_imm8 << 16)
            | (rs2sel << 21)
            | (rs1 << 8)
            | (7 << 13)
            | (rdsel << 5)
            | rd
    }

    #[test]
    fn alu_format1() {
        // add r1, r2, r3 (subop 0, register operand).
        let i = d(fmt1(0, 0, 3, 7, 2, 7, 1));
        assert_eq!(i.mnemonic, "add");
        // RS1=2 with selector 7 prints as sp (binutils reg table).
        assert_eq!(i.operands, "r1, sp, ra");
        // sub r1, r2, #10 (subop 2, IO=1).
        let i = d(fmt1(2, 1, 10, 0, 2, 7, 1));
        assert_eq!(i.mnemonic, "sub");
        assert_eq!(i.operands, "r1, sp, 0xA");
        // lsl r1, r2.b0, #3 (subop 4; RS1SEL=0).
        let w = fmt1(4, 1, 3, 0, 2, 7, 1) & !(7 << 13);
        let i = d(w);
        assert_eq!(i.mnemonic, "lsl");
        assert_eq!(i.operands, "r1, sp.b0, 3");
        // xor r5, r6, r7 (subop 10).
        let i = d(fmt1(10, 0, 7, 7, 6, 7, 5));
        assert_eq!(i.mnemonic, "xor");
        assert_eq!(i.operands, "r5, r6, r7");
        // mov r1, r2: or (subop 9) with IO=1, imm8=0.
        let i = d(fmt1(9, 1, 0, 0, 2, 7, 1));
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r1, sp");
        // nop macro word.
        let i = d((9 << 25) | (7 << 21) | (7 << 13) | (7 << 5));
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // not r1, r2 (subop 11, IO=1).
        let i = d(fmt1(11, 1, 0, 0, 5, 7, 1));
        assert_eq!(i.mnemonic, "not");
        assert_eq!(i.operands, "r1, r5");
    }

    #[test]
    fn control_format2() {
        // jmp #0x40 (imm16 word address 0x40 -> byte 0x100).
        let i = d((1 << 29) | (1 << 24) | (0x40 << 8));
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.target, Some(0x100));
        assert_eq!(i.kind, InstrKind::Jump);
        // ret macro: jmp ra.w2 (RS2=3, RS2SEL=6, IO=0).
        let i = d((1 << 29) | (6 << 21) | (3 << 16));
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        // call #0x40: jal with RD=3, RDSEL=6.
        let i = d((1 << 29) | (1 << 25) | (1 << 24) | (0x40 << 8) | (6 << 5) | 3);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x100));
        // ldi r1, 0x1234 (subop 2, imm16 bits 8-23).
        let i = d((1 << 29) | (2 << 25) | (0x1234 << 8) | (7 << 5) | 1);
        assert_eq!(i.mnemonic, "ldi");
        assert_eq!(i.operands, "r1, 0x1234");
        // halt (subop 5).
        let i = d((1 << 29) | (5 << 25));
        assert_eq!(i.mnemonic, "halt");
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn quick_and_bit_branches() {
        // qbgt +8, r5, #7: fmt4 (1<<30), GT (1<<29), IO=1 imm8=7,
        // RS1=5, BROFF low byte 2 (2 words = 8 bytes).
        let w = (1 << 30) | (1 << 29) | (1 << 24) | (7 << 16) | (7 << 13) | (5 << 8) | 2;
        let i = d(w);
        assert_eq!(i.mnemonic, "qbgt");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::CondJump);
        assert!(i.operands.contains("r5"), "{}", i.operands);
        // qba -4: GT|EQ|LT all set, BROFF=-1 (0x3FF).
        let w = (1 << 30) | (7 << 27) | (3 << 25) | 0xff;
        let i = d(w);
        assert_eq!(i.mnemonic, "qba");
        assert_eq!(i.target, Some(0xffc));
        assert_eq!(i.kind, InstrKind::Jump);
        // qbbs +8, r5, #1: fmt5 (6<<29), BS (1<<28), IO=1.
        let w = (6 << 29) | (1 << 28) | (1 << 24) | (1 << 16) | (7 << 13) | (5 << 8) | 2;
        let i = d(w);
        assert_eq!(i.mnemonic, "qbbs");
        assert_eq!(i.target, Some(0x1008));
        // wbc r5, #1: qbbs with BROFF=0.
        let w2 = w & !0xff;
        let i = d(w2);
        assert_eq!(i.mnemonic, "wbc");
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn load_store_burst() {
        // lbbo r1, r5, #3, 4: fmt 111, LOADSTORE bit 28, IO=1
        // imm8=3 at bits 16-23, RS1=5, burstlen raw 3 -> prints 4
        // (bits 13-15 = 1, bit 7 = 1), RD=1 with RDB=7.
        let w = (7 << 29)
            | (1 << 28)
            | (1 << 24)
            | (3 << 16)
            | (1 << 13)
            | (5 << 8)
            | (7 << 5)
            | 1
            | (1 << 7);
        let i = d(w);
        assert_eq!(i.mnemonic, "lbbo");
        assert_eq!(i.operands, "r1, r5, 3, 4");
        // sbco r1, 24, #0, 20: fmt 100, CB=24 at bits 8-12,
        // burstlen raw 19 -> prints 20 (bits 25-27=1 <<4=16,
        // bits 13-15=1 <<1=2, bit7=1).
        let w = (4 << 29) | (1 << 24) | (1 << 13) | (24 << 8) | (7 << 5) | 1 | (1 << 7) | (1 << 25);
        let i = d(w);
        assert_eq!(i.mnemonic, "sbco");
        assert_eq!(i.operands, "r1, 0x18, 0, 20");
        // Unknown format 101 -> .inst 4 bytes.
        let i = d(5 << 29);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 4);
        // Bounds.
        assert!(sweep(&[0u8; 3], 0x1000, true).is_empty());
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod rl78 {
    use decompilation_craft::isa::rl78::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, true)[0].clone()
    }

    #[test]
    fn basics_and_moves() {
        assert_eq!(d(&[0x00]).mnemonic, "nop"); // nop
        assert_eq!(d(&[0xD7]).mnemonic, "ret"); // ret
        assert_eq!(d(&[0xD6]).mnemonic, "mulu"); // mulu x
        let i = d(&[0x53, 0x2A]); // mov b, #0x2A (reg code 3 = b)
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "b, #0x2A");
        assert_eq!(d(&[0x63]).operands, "a, b"); // mov a, b
        assert_eq!(d(&[0x73]).operands, "b, a"); // mov b, a
        let i = d(&[0x8B]); // mov a, [hl]
        assert_eq!(i.operands, "a, [hl]");
        let i = d(&[0xCD, 0x10, 0x05]); // mov [saddr 0xFFF10], #5
        assert_eq!(i.operands, "[0xFFF10], #5");
        assert_eq!(i.bytes.len(), 3);
    }

    #[test]
    fn alu_byte_and_word() {
        let i = d(&[0x0C, 0x05]); // add a, #5
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a, #5");
        let i = d(&[0x0E, 0x10]); // add a, [hl+0x10]
        assert_eq!(i.operands, "a, [hl+0x10]");
        let i = d(&[0x61, 0x0B]); // add a, b (61 escape, group 0, dir=1)
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a, b");
        let i = d(&[0x61, 0x03]); // add b, a
        assert_eq!(i.operands, "b, a");
        let i = d(&[0x24, 0x34, 0x12]); // subw ax, #0x1234
        assert_eq!(i.mnemonic, "subw");
        assert_eq!(i.operands, "ax, #0x1234");
        assert_eq!(d(&[0x47]).operands, "ax, hl"); // cmpw ax, hl
        let i = d(&[0x82]); // inc c (reg code 2)
        assert_eq!(i.mnemonic, "inc");
        assert_eq!(i.operands, "c");
        assert_eq!(d(&[0xB5]).mnemonic, "decw"); // decw de
        assert_eq!(d(&[0x61, 0x59, 0x04]).operands, "[hl+4]"); // inc [hl+4]
    }

    #[test]
    fn movw_push_pop() {
        let i = d(&[0x32, 0x34, 0x12]); // movw bc, #0x1234
        assert_eq!(i.mnemonic, "movw");
        assert_eq!(i.operands, "bc, #0x1234");
        assert_eq!(d(&[0xAB]).operands, "ax, [hl]"); // movw ax, [hl]
        assert_eq!(d(&[0xC3]).mnemonic, "push"); // push bc
        assert_eq!(d(&[0xC3]).operands, "bc");
        assert_eq!(d(&[0xC6]).mnemonic, "pop"); // pop hl
        assert_eq!(d(&[0x61, 0xDD]).mnemonic, "push"); // push psw
        assert_eq!(d(&[0x61, 0xFC]).mnemonic, "reti");
        assert_eq!(d(&[0x61, 0xFC]).kind, InstrKind::Ret);
    }

    #[test]
    fn branches_and_calls() {
        // bc +2: target = addr + 2 + 2.
        let i = d(&[0xDC, 0x02]);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1004));
        // bnc -2: target = addr itself.
        let i = d(&[0xDE, 0xFE]);
        assert_eq!(i.target, Some(0x1000));
        // br rel8 +0.
        let i = d(&[0xEF, 0x00]);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1002));
        // br rel16 +0x1234.
        let i = d(&[0xEE, 0x34, 0x12]);
        assert_eq!(i.target, Some(0x1003 + 0x1234));
        // call abs16.
        let i = d(&[0xFD, 0x34, 0x12]);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1234));
        // call rel16 +1.
        let i = d(&[0xFE, 0x01, 0x00]);
        assert_eq!(i.target, Some(0x1004));
        // bh via the 61 escape, -1.
        let i = d(&[0x61, 0xC3, 0xFF]);
        assert_eq!(i.mnemonic, "bh");
        assert_eq!(i.target, Some(0x1002));
    }

    #[test]
    fn unknown_and_truncated() {
        // 0x11 is the ES prefix: not decoded, .inst at width 1.
        let out = sweep(&[0x11], 0x1000, true);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 1);
        // Truncated add a,#imm8 becomes .inst width 1.
        let out = sweep(&[0x0C], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        // A known instruction followed by a truncated one resyncs at 1 byte.
        let out = sweep(&[0x00, 0x0C], 0x1000, true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, "nop");
        assert_eq!(out[1].mnemonic, ".inst");
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod rx {
    use decompilation_craft::isa::rx::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, true)[0].clone()
    }

    #[test]
    fn control_and_branches() {
        assert_eq!(d(&[0x03]).mnemonic, "nop");
        assert_eq!(d(&[0x02]).mnemonic, "rts");
        assert_eq!(d(&[0x02]).kind, InstrKind::Ret);
        // bra.b +5: target = addr + disp (binutils DC(pc+disp)).
        let i = d(&[0x2E, 0x05]);
        assert_eq!(i.mnemonic, "bra.b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1005));
        // beq.b -2.
        let i = d(&[0x20, 0xFE]);
        assert_eq!(i.mnemonic, "beq.b");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x0FFE));
        // bra.s dsp=3 -> +3 (dsp3map[3]).
        let i = d(&[0x0B]);
        assert_eq!(i.mnemonic, "bra.s");
        assert_eq!(i.target, Some(0x1003));
        // bsr.w +0x10.
        let i = d(&[0x39, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "bsr.w");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1010));
        // jmp r3 / jsr r3.
        let i = d(&[0x7F, 0x03]);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r3");
        assert_eq!(d(&[0x7F, 0x13]).mnemonic, "jsr");
    }

    #[test]
    fn mov_forms() {
        // Generic mov.b r1, r2: C0|(0<<4)|(3<<2)|3 = CF, b1 = 0x12.
        let i = d(&[0xCF, 0x12]);
        assert_eq!(i.mnemonic, "mov.b");
        assert_eq!(i.operands, "r1, r2");
        // Generic mov.l [r1+8], r2: sz2 sd3 ss1 -> ED, b1 0x12, disp8 2 (x4).
        let i = d(&[0xED, 0x12, 0x02]);
        assert_eq!(i.mnemonic, "mov.l");
        assert_eq!(i.operands, "[r1+8], r2");
        // mov.l #imm32, r1 via the F8-FB immediate form.
        let i = d(&[0xFB, 0x12, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!(i.mnemonic, "mov.l");
        assert_eq!(i.operands, "#0x12345678, r1");
        assert_eq!(i.bytes.len(), 6);
        // mov #5, r1 (4-bit immediate form, 66 51).
        let i = d(&[0x66, 0x51]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "#5, r1");
        // movu.b [r1], r2 (58 12).
        let i = d(&[0x58, 0x12]);
        assert_eq!(i.mnemonic, "movu.b");
        assert_eq!(i.operands, "[r1], r2");
        // Short mov.w load: 98 (sz1, load, dsp0), b1 a=0 src=1 b=0 dst=2.
        let i = d(&[0x98, 0x12]);
        assert_eq!(i.mnemonic, "mov.w");
        assert_eq!(i.operands, "[r1], r2");
    }

    #[test]
    fn alu_and_stack() {
        // add r1, r2 via SP form (4B 12).
        let i = d(&[0x4B, 0x12]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2");
        // add #4, r2 (62 42).
        let i = d(&[0x62, 0x42]);
        assert_eq!(i.operands, "#4, r2");
        // and #imm8 signed, r1: b0 75 (im1), b1 21, imm 0xFF -> -1.
        let i = d(&[0x75, 0x21, 0xFF]);
        assert_eq!(i.mnemonic, "and");
        assert_eq!(i.operands, "#-1, r1");
        // Three-register add via FF: srca=r3, srcb=r4, rdst=r1.
        let i = d(&[0xFF, 0x21, 0x34]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r3, r4, r1");
        // shll #5, r1.
        let i = d(&[0x6C, 0x51]);
        assert_eq!(i.mnemonic, "shll");
        assert_eq!(i.operands, "#5, r1");
        // pushm r4-r5 / popm.
        assert_eq!(d(&[0x6E, 0x45]).mnemonic, "pushm");
        assert_eq!(d(&[0x6E, 0x45]).operands, "r4-r5");
        // push.l r3 (7E A3) and pop r2 (7E B2).
        assert_eq!(d(&[0x7E, 0xA3]).mnemonic, "push.l");
        assert_eq!(d(&[0x7E, 0xB2]).mnemonic, "pop");
        assert_eq!(d(&[0x7E, 0xB2]).operands, "r2");
    }

    #[test]
    fn unknown_and_endian() {
        // 03 3A is not a decoded form: .inst at width 1.
        let out = sweep(&[0x3A], 0x1000, true);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 1);
        // Big-endian immediate form: mov.l #0x12345678, r1 stored BE.
        let i = sweep(&[0xFB, 0x12, 0x12, 0x34, 0x56, 0x78], 0x1000, false)[0].clone();
        assert_eq!(i.operands, "#0x12345678, r1");
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod score {
    use decompilation_craft::isa::score::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    /// Encode a canonical 32-bit word the way memory holds it:
    /// bits 0-14 and 16-30 of the canonical word, parity bits 15
    /// and 31 set (binutils strips them before matching).
    fn enc32(c: u32) -> [u8; 4] {
        ((c & 0x7fff) | 0x8000 | ((c & 0x3fff_8000) << 1) | 0x8000_0000).to_le_bytes()
    }

    fn one32(c: u32) -> Instruction {
        let v = sweep(&enc32(c), 0x1000, true);
        assert_eq!(v.len(), 1, "{v:?}");
        v.into_iter().next().unwrap()
    }

    fn one16(w: u16, addr: u64) -> Instruction {
        // At an odd halfword the unit is 16-bit regardless of bit 15.
        let v = sweep(&w.to_le_bytes(), addr, true);
        assert_eq!(v.len(), 1, "{v:?}");
        v.into_iter().next().unwrap()
    }

    #[test]
    fn alu32() {
        // add r1, r2, r3: funct 0x10, rb=3, ra=2, rd=1.
        let i = one32((1 << 20) | (2 << 15) | (3 << 10) | 0x10);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");
        assert_eq!(i.bytes.len(), 4);
        // xor.c r4, r5, r6: funct 0x27.
        let i = one32((4 << 20) | (5 << 15) | (6 << 10) | 0x27);
        assert_eq!(i.mnemonic, "xor.c");
        // mv r1, r2: funct 0x56 with cond 15 in bits 10-14.
        let i = one32((1 << 20) | (2 << 15) | (15 << 10) | 0x56);
        assert_eq!(i.mnemonic, "mv");
        assert_eq!(i.operands, "r1, r2");
        // nop: canonical word 0.
        let i = one32(0);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // andi r1, 0xFF: opcode 1, subop 4 at bits 17-19, imm16 bits 1-16.
        let i = one32(0x0208_0000 | (1 << 20) | (0xff << 1));
        assert_eq!(i.mnemonic, "andi");
        assert_eq!(i.operands, "r1, 0xFF");
        // addri r1, r2, -1: opcode 8, imm14 bits 1-14 = 0x3FFF.
        let i = one32(0x1000_0000 | (1 << 20) | (2 << 15) | (0x3fff << 1));
        assert_eq!(i.mnemonic, "addri");
        assert_eq!(i.operands, "r1, r2, -1");
        // gp is r27 in binutils' regnames.
        let i = one32((27 << 20) | (2 << 15) | (3 << 10) | 0x10);
        assert!(i.operands.starts_with("gp,"), "{}", i.operands);
    }

    #[test]
    fn loads_stores32() {
        // lw r1, [r2, -4]: opcode 16, offset sext15(0x7FFC) = -4.
        let i = one32(0x2000_0000 | (1 << 20) | (2 << 15) | 0x7ffc);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "r1, [r2, -4]");
        // sb r3, [r2, 8]: opcode 23.
        let i = one32(0x2e00_0000 | (3 << 20) | (2 << 15) | 8);
        assert_eq!(i.mnemonic, "sb");
        assert_eq!(i.operands, "r3, [r2, 8]");
        // lbu r1, [r2, 0]: opcode 22.
        let i = one32(0x2c00_0000 | (1 << 20) | (2 << 15));
        assert_eq!(i.mnemonic, "lbu");
        assert_eq!(i.operands, "r1, [r2, 0]");
    }

    #[test]
    fn branches_and_jumps32() {
        // beq to pc+8: opcode 4, cond 4 at bits 10-14, disp field
        // bits 1-9 = 4 (disp = 8).
        let i = one32(0x0800_1000 | (4 << 1));
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::CondJump);
        // b backwards by 16: cond 15, disp19 = -8 split as word
        // bits 1-9 = 0x3F0 and bits 15-24 = 0x3FF<<15, giving the
        // 20-bit assembled disp 0xFFFF0.
        let i = one32(0x0800_3c00 | 0x01ff_8000 | 0x3f0);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x0ff0));
        // bl: link bit set.
        let i = one32(0x0800_3c01 | 0x01ff_8000 | 0x3f0);
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.kind, InstrKind::Call);
        // jl 0x1008 at pc 0x1000: target=(pc&0xFE000000)|(w&0x1FFFFFE).
        let i = one32(0x0400_0001 | 0x1008);
        assert_eq!(i.mnemonic, "jl");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::Call);
        // brl r3: funct cond 15 <<10 | 9.
        let i = one32((15 << 10) | 9 | (3 << 15));
        assert_eq!(i.mnemonic, "brl");
        assert_eq!(i.operands, "r3");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn forms16() {
        // add! r1, r2: 0x2000 | rd<<8 | ra<<4.
        let i = one16(0x2000 | (1 << 8) | (2 << 4), 0x1002);
        assert_eq!(i.mnemonic, "add!");
        assert_eq!(i.operands, "r1, r2");
        assert_eq!(i.bytes.len(), 2);
        // mv! r3, r4: 0x0003.
        let i = one16(0x0003 | (3 << 8) | (4 << 4), 0x1002);
        assert_eq!(i.mnemonic, "mv!");
        // nop! is the all-zero halfword.
        let i = one16(0, 0x1002);
        assert_eq!(i.mnemonic, "nop!");
        assert_eq!(i.kind, InstrKind::Nop);
        // lw! r1, [r2]: 0x2008.
        let i = one16(0x2008 | (1 << 8) | (2 << 4), 0x1002);
        assert_eq!(i.mnemonic, "lw!");
        assert_eq!(i.operands, "r1, [r2]");
        // lwp! r1, 12: imm5 3 at bits 3-7, scaled x4 (no base
        // register operand in the binutils printing).
        let i = one16(0x7000 | (1 << 8) | (3 << 3), 0x1002);
        assert_eq!(i.mnemonic, "lwp!");
        assert_eq!(i.operands, "r1, 0xC");
        // ldiu! r1, 0x42: 0x5000.
        let i = one16(0x5000 | (1 << 8) | 0x42, 0x1002);
        assert_eq!(i.mnemonic, "ldiu!");
        assert_eq!(i.operands, "r1, 0x42");
        // beq! forward: cond 4, low byte 2 -> disp 4.
        let i = one16(0x4400 | 2, 0x1002);
        assert_eq!(i.mnemonic, "beq!");
        assert_eq!(i.target, Some(0x1006));
        // j! 0x1012 from 0x1002: (pc&0xFFFFF000)|(w&0xFFE)=0x1012.
        let i = one16(0x3000 | 0x12, 0x1002);
        assert_eq!(i.mnemonic, "j!");
        assert_eq!(i.target, Some(0x1012));
    }

    #[test]
    fn word_selection_and_unknown() {
        // A 16-bit unit at an even address (bit 15 clear), another
        // at the odd halfword, then a 32-bit unit at +4.
        let mut bytes = (0x2000u16 | (1 << 8) | (2 << 4)).to_le_bytes().to_vec();
        bytes.extend_from_slice(&(0x0003u16 | (3 << 8) | (4 << 4)).to_le_bytes());
        bytes.extend_from_slice(&enc32((1 << 20) | (2 << 15) | (3 << 10) | 0x10));
        let v = sweep(&bytes, 0x1000, true);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].mnemonic, "add!");
        assert_eq!(v[0].bytes.len(), 2);
        assert_eq!(v[1].mnemonic, "mv!");
        assert_eq!(v[2].mnemonic, "add");
        assert_eq!(v[2].bytes.len(), 4);
        // PCE pair: bit 15 set, bit 31 clear -> one joined entry,
        // high halfword first (add! r1, r2 || mv! r3, r4).
        let first: u16 = 0x2000 | (1 << 8) | (2 << 4);
        let second: u16 = 0x0003 | (3 << 8) | (4 << 4);
        let word = (u32::from(first) << 16) | u32::from(second) | 0x8000;
        let v = sweep(&word.to_le_bytes(), 0x1000, true);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].text(), "add! r1, r2 || mv! r3, r4");
        assert_eq!(v[0].bytes.len(), 4);
        // Unknown 32-bit canonical opcode -> .inst with 4 bytes.
        let i = one32(0x3800_0000);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 4);
        // Trailing single byte and empty input emit nothing.
        assert!(sweep(&[0x12], 0x1000, true).is_empty());
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod sm83 {
    use decompilation_craft::isa::sm83::{decode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x100).unwrap().0
    }

    #[test]
    fn common_sm83() {
        // 3E nn: LD A,n (2 bytes, immediate second byte).
        let i = d(&[0x3E, 0x01]);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "a, 0x01");
        assert_eq!(i.bytes.len(), 2);
        // C9: RET.
        let i = d(&[0xC9]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("ret", InstrKind::Ret));
        // C3 lo hi: JP nn, little-endian target.
        let i = d(&[0xC3, 0x50, 0x01]);
        assert_eq!(i.mnemonic, "jp");
        assert_eq!(i.target, Some(0x0150));
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.bytes.len(), 3);
        // 18 rel / 20 rel: JR, rel signed from the next instruction.
        let i = d(&[0x18, 0xFE]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jr", InstrKind::Jump));
        assert_eq!(i.target, Some(0x100));
        let i = d(&[0x20, 0x02]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jr", InstrKind::CondJump));
        assert_eq!(i.target, Some(0x104));
        assert_eq!(i.operands, "nz, 0x104");
        // Conditional jp/call/ret forms and their kinds (cc = nz/z/nc/c).
        let i = d(&[0xC2, 0x34, 0x12]);
        assert_eq!((i.kind, i.target), (InstrKind::CondJump, Some(0x1234)));
        assert_eq!(d(&[0xCC, 0x34, 0x12]).kind, InstrKind::Call);
        assert_eq!(d(&[0xCC, 0x34, 0x12]).target, Some(0x1234));
        assert_eq!(d(&[0xD8]).mnemonic, "ret");
        assert_eq!(d(&[0xD8]).kind, InstrKind::Ret);
        // ld r,r' matrix and halt; ALU a,r and a,n.
        assert_eq!(d(&[0x40]).operands, "b, b");
        assert_eq!(d(&[0x7F]).operands, "a, a");
        assert_eq!(d(&[0x76]).mnemonic, "halt");
        assert_eq!(d(&[0x86]).operands, "a, (hl)");
        assert_eq!(d(&[0xC6, 0x05]).operands, "a, 0x05");
        assert_eq!(d(&[0xFE, 0x05]).mnemonic, "cp");
        // RST vectors, stack forms.
        assert_eq!(d(&[0xFF]).target, Some(0x38));
        assert_eq!(d(&[0xC5]).operands, "bc");
        assert_eq!(d(&[0xF1]).operands, "af");
        // CB 00: RLC B; CB 30: SWAP B (SM83, not Z80 SLL); CB 7F: BIT 7,A.
        let i = d(&[0xCB, 0x00]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("rlc", "b"));
        assert_eq!(i.bytes.len(), 2);
        assert_eq!(d(&[0xCB, 0x30]).mnemonic, "swap");
        assert_eq!(d(&[0xCB, 0x37]).operands, "a");
        let i = d(&[0xCB, 0x7F]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("bit", "7, a"));
        assert_eq!(d(&[0xCB, 0x38]).mnemonic, "srl");
        assert_eq!(d(&[0xCB, 0x86]).operands, "0, (hl)");
        assert_eq!(d(&[0xCB, 0xC6]).mnemonic, "set");
        // Truncated instruction at end of buffer becomes .inst bytes.
        let out = sweep(&[0x3E], 0x100);
        assert_eq!(out[0].mnemonic, ".inst");
    }

    #[test]
    fn sm83_only_forms() {
        // 08 lo hi: LD (nn),SP (no Z80 EX AF,AF' here).
        let i = d(&[0x08, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ld", "(0x1234), sp")
        );
        assert_eq!(i.bytes.len(), 3);
        // 22/2A/32/3A: LD (HL+/-),A / LD A,(HL+/-).
        assert_eq!(d(&[0x22]).operands, "(hl+), a");
        assert_eq!(d(&[0x2A]).operands, "a, (hl+)");
        assert_eq!(d(&[0x32]).operands, "(hl-), a");
        assert_eq!(d(&[0x3A]).operands, "a, (hl-)");
        // E0/F0: LDH (n),A / LDH A,(n) at 0xFF00+n (2 bytes).
        let i = d(&[0xE0, 0x44]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ldh", "(0xFF44), a")
        );
        assert_eq!(i.bytes.len(), 2);
        let i = d(&[0xF0, 0x44]);
        assert_eq!(i.operands, "a, (0xFF44)");
        // E2/F2: LDH (C),A / LDH A,(C) (1 byte).
        assert_eq!(d(&[0xE2]).operands, "(0xFF00+c), a");
        assert_eq!(d(&[0xF2]).operands, "a, (0xFF00+c)");
        // EA/FA: LD (nn),A / LD A,(nn).
        assert_eq!(d(&[0xEA, 0x00, 0xC0]).operands, "(0xC000), a");
        assert_eq!(d(&[0xFA, 0x00, 0xC0]).operands, "a, (0xC000)");
        // E8/F8: ADD SP,e / LD HL,SP+e, signed byte offset.
        assert_eq!(d(&[0xE8, 0x05]).operands, "sp+5");
        assert_eq!(d(&[0xE8, 0xFF]).operands, "sp-1");
        assert_eq!(d(&[0xF8, 0x05]).operands, "hl, sp+5");
        assert_eq!(d(&[0xF8, 0xFE]).operands, "hl, sp-2");
        assert_eq!(d(&[0xF8, 0xFE]).bytes.len(), 2);
        // 10 00: STOP with its padding byte (2 bytes total).
        let i = d(&[0x10, 0x00]);
        assert_eq!(i.mnemonic, "stop");
        assert_eq!(i.bytes.len(), 2);
        // D9: RETI; E9: JP HL with no absolute target.
        assert_eq!(d(&[0xD9]).mnemonic, "reti");
        assert_eq!(d(&[0xD9]).kind, InstrKind::Ret);
        let i = d(&[0xE9]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jp", InstrKind::Jump));
        assert_eq!(i.target, None);
    }

    #[test]
    fn invalid_opcodes_are_inst() {
        // The 11 invalid SM83 bytes must not fall into a masked group
        // (E4/F4 share the CALL cc pattern) and sweep as 1-byte .inst.
        for op in [
            0xD3, 0xDB, 0xDD, 0xE3, 0xE4, 0xEB, 0xEC, 0xED, 0xF4, 0xFC, 0xFD,
        ] {
            assert!(decode(&[op, 0x00, 0x00], 0x100).is_none(), "0x{op:02X}");
            let out = sweep(&[op], 0x100);
            assert_eq!(out[0].mnemonic, ".inst", "0x{op:02X}");
            assert_eq!(out[0].bytes.len(), 1);
        }
    }

    #[test]
    fn sweep_ld_a_ret() {
        // The GB test ROM's code at 0x150: LD A,1; RET.
        let out = sweep(&[0x3E, 0x01, 0xC9], 0x150);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].addr, 0x150);
        assert_eq!(out[0].mnemonic, "ld");
        assert_eq!(out[0].operands, "a, 0x01");
        assert_eq!(out[1].addr, 0x152);
        assert_eq!(
            (out[1].mnemonic.as_str(), out[1].kind),
            ("ret", InstrKind::Ret)
        );
    }
}

mod spu {
    use decompilation_craft::isa::spu::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode_word(word: u32, addr: u64) -> Option<Instruction> {
        sweep(&word.to_be_bytes(), addr, false)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
    }

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    // Words are opcode11<<21 | RB<<14 | RA<<7 | RT for RR forms,
    // with the immediate fields noted per test.

    #[test]
    fn rr_arithmetic_and_logic() {
        // a $3,$1,$2: opcode 0x0c0 (SPU spells add-with-carry-free
        // as plain "a"), RT=3, RA=1, RB=2.
        let i = d(0x1800_8083);
        assert_eq!(i.mnemonic, "a");
        assert_eq!(i.operands, "$3, $1, $2");
        // and is opcode 0x0c1, same fields.
        let i = d(0x1820_8083);
        assert_eq!(i.mnemonic, "and");
        assert_eq!(i.operands, "$3, $1, $2");
        // shl $3,$1,$2 is opcode 0x05b shifted family member.
        let i = d((0x05bu32 << 21) | (2 << 14) | (1 << 7) | 3);
        assert_eq!(i.mnemonic, "shl");
        // fa / dfma: single and double FP three-register forms.
        assert_eq!(
            d((0x2c4u32 << 21) | (2 << 14) | (1 << 7) | 3).mnemonic,
            "fa"
        );
        assert_eq!(
            d((0x35cu32 << 21) | (2 << 14) | (1 << 7) | 3).mnemonic,
            "dfma"
        );
    }

    #[test]
    fn rrr_fused_and_permute() {
        // shufb $4,$1,$2,$3: top4 0xB (opcode 0x580), RC=4, RA=1,
        // RB=2, RT=3 - RC prints first, RT last (binutils order).
        let i = d(0xb080_8083);
        assert_eq!(i.mnemonic, "shufb");
        assert_eq!(i.operands, "$4, $1, $2, $3");
        // fma $4,$1,$2,$3: top4 0xE (opcode 0x700).
        let i = d(0xe080_8083);
        assert_eq!(i.mnemonic, "fma");
        assert_eq!(i.operands, "$4, $1, $2, $3");
        // selb: top4 0x4 (opcode 0x400).
        let i = d((0x400u32 << 21) | (4 << 21) | (2 << 14) | (1 << 7) | 3);
        assert_eq!(i.mnemonic, "selb");
    }

    #[test]
    fn ri10_immediates_and_quadwords() {
        // ai $3,$1,-1: opcode 0x0e0, I10 = -1.
        let i = d(0x1cff_c083);
        assert_eq!(i.mnemonic, "ai");
        assert_eq!(i.operands, "$3, $1, -1");
        // ahi is the 0x0e8 sibling; andi/orhi share the layout.
        assert_eq!(
            d((0x0e8u32 << 21) | (5 << 14) | (1 << 7) | 3).mnemonic,
            "ahi"
        );
        assert_eq!(
            d((0x0a0u32 << 21) | (5 << 14) | (1 << 7) | 3).mnemonic,
            "andi"
        );
        // hgti $1,5: halt forms print RA,I10 (no RT operand).
        let i = d(0x4f01_4083);
        assert_eq!(i.mnemonic, "hgti");
        assert_eq!(i.operands, "$1, 5");
        // lqd $3,32($1): opcode 0x1a0, I10=2, byte offset = 2*16.
        let i = d(0x3400_8083);
        assert_eq!(i.mnemonic, "lqd");
        assert_eq!(i.operands, "$3, 32($1)");
        // stqd $3,-16($1): opcode 0x120, I10=-1.
        let i = d(0x24ff_c083);
        assert_eq!(i.mnemonic, "stqd");
        assert_eq!(i.operands, "$3, -16($1)");
    }

    #[test]
    fn ri16_branches_word_scaled() {
        // br +16 at 0x1000: opcode 0x190, I16 field = 4 words.
        let i = d(0x3200_0200);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1010));
        // brz $3,-4: opcode 0x100, I16 = -1 (word).
        let i = d(0x207f_ff83);
        assert_eq!(i.mnemonic, "brz");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0xffc));
        assert_eq!(i.operands, "$3, 0xFFC");
        // bra 0x100: opcode 0x180, U16 field 0x40 counts words,
        // so the byte address is 0x40*4 = 0x100, not 0x40.
        let i = d(0x3000_2000);
        assert_eq!(i.mnemonic, "bra");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x100));
        // brasl $7,0x100: opcode 0x188 sets the link register RT.
        let i = d(0x3100_2007);
        assert_eq!(i.mnemonic, "brasl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x100));
        // lqa $3,0x100: opcode 0x184, absolute word-scaled address.
        let i = d(0x3080_2003);
        assert_eq!(i.mnemonic, "lqa");
        assert_eq!(i.operands, "$3, 0x100");
        assert_eq!(i.target, None);
        // il $3,-1: opcode 0x204 sign-extends the I16 field.
        let i = d(0x40ff_ff83);
        assert_eq!(i.mnemonic, "il");
        assert_eq!(i.operands, "$3, -1");
        // ila $3,0x12345: opcode 0x210, U18 field in decimal.
        let i = d(0x4291_a283);
        assert_eq!(i.mnemonic, "ila");
        assert_eq!(i.operands, "$3, 74565");
    }

    #[test]
    fn ri8_ri7_and_indirect_branches() {
        // cflts $3,$1,73: opcode 0x3b0, U8=100, bias 173-100=73.
        let i = d(0x7619_0083);
        assert_eq!(i.mnemonic, "cflts");
        assert_eq!(i.operands, "$3, $1, 73");
        // roti $3,$1,-2: opcode 0x078, I7 = -2.
        let i = d(0x0f1f_8083);
        assert_eq!(i.mnemonic, "roti");
        assert_eq!(i.operands, "$3, $1, -2");
        // cbd $2,3($1): opcode 0x1f4, I7=3 in the (RA) form.
        let i = d(0x3e80_c082);
        assert_eq!(i.mnemonic, "cbd");
        assert_eq!(i.operands, "$2, 3($1)");
        // bi $5: opcode 0x1a8 jumps through RA, no target.
        let i = d(0x3500_0280);
        assert_eq!(i.mnemonic, "bi");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        // bisl $3,$5: opcode 0x1a9 is the link-setting form.
        let i = d(0x3520_0283);
        assert_eq!(i.mnemonic, "bisl");
        assert_eq!(i.kind, InstrKind::Call);
        // biz $3,$1: opcode 0x128 conditional indirect branch.
        let i = d((0x128u32 << 21) | (1 << 7) | 3);
        assert_eq!(i.mnemonic, "biz");
        assert_eq!(i.kind, InstrKind::CondJump);
        // iret: opcode 0x1aa with RA field zero prints bare.
        let i = d(0x3540_0000);
        assert_eq!(i.mnemonic, "iret");
        assert_eq!(i.kind, InstrKind::Ret);
    }

    #[test]
    fn system_and_nops() {
        // stop word 0 is bare; word 5 is the U14 immediate form.
        let i = d(0x0000_0000);
        assert_eq!(i.mnemonic, "stop");
        assert_eq!(i.operands, "");
        let i = d(0x0000_0005);
        assert_eq!(i.mnemonic, "stop");
        assert_eq!(i.operands, "5");
        // lnop (0x001) and nop (0x201) are the two pipeline nops.
        let i = d(0x0020_0000);
        assert_eq!(i.mnemonic, "lnop");
        assert_eq!(i.kind, InstrKind::Nop);
        let i = d(0x4020_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(i.operands, "");
        // sync vs syncc: bit 20 is the FB 0x40 feature bit.
        assert_eq!(d(0x0040_0000).mnemonic, "sync");
        assert_eq!(d(0x0050_0000).mnemonic, "syncc");
        // mfspr $3,$sp9: opcode 0x00c prints a special register.
        let i = d(0x0180_0483);
        assert_eq!(i.mnemonic, "mfspr");
        assert_eq!(i.operands, "$3, $sp9");
    }

    #[test]
    fn sweep_endian_unknown_and_bounds() {
        // Big-endian a $3,$1,$2.
        let be = 0x1800_8083u32.to_be_bytes();
        let ins = sweep(&be, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "a");
        assert_eq!(ins[0].bytes, be.to_vec());
        // Little-endian word order decodes the same word.
        let le = 0x1800_8083u32.to_le_bytes();
        let ins = sweep(&le, 0x1000, true);
        assert_eq!(ins[0].operands, "$3, $1, $2");
        assert_eq!(ins[0].bytes, le.to_vec());
        // Unassigned opcode slot 0x010 is a .inst word.
        let ins = sweep(&0x0200_0000u32.to_be_bytes(), 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].operands, "02000000");
        // LBT hint form (hbra, opcode & 0x7f0 = 0x080) is undecoded.
        let ins = sweep(&(0x080u32 << 21).to_be_bytes(), 0x1000, false);
        assert_eq!(ins[0].mnemonic, ".inst");
        // Bounds-safe: empty input and a partial trailing word.
        assert!(sweep(&[], 0x1000, false).is_empty());
        assert!(sweep(&[0x18, 0x00], 0x1000, false).is_empty());
    }
}

mod tic54x {
    use decompilation_craft::isa::tic54x::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one(words: &[u16]) -> Instruction {
        let mut b = Vec::new();
        for w in words {
            b.extend_from_slice(&w.to_le_bytes());
        }
        sweep(&b, 0, true).into_iter().next().unwrap()
    }

    #[test]
    fn accumulator_forms() {
        // f495 nop, f485 abs a, f585 abs a,b (bit8 dst)
        assert_eq!(one(&[0xF495]).mnemonic, "nop");
        assert_eq!(one(&[0xF495]).kind, InstrKind::Nop);
        let i = one(&[0xF485]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("abs", "a"));
        let i = one(&[0xF585]);
        assert_eq!(i.operands, "a,b");
        // f510 add a,-16,b: SRC b? bit9=0 -> src a... w=0xF510:
        // SRC bit9=0(a)?? 0xF510 bit9 (0x200) = 0 -> a; shift bits4-0=16 -> -16;
        // DST bit8=1 -> b, != src so printed. (opcodes.d: add a,-16,b)
        let i = one(&[0xF510]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a,-16,b");
        // f580 add a,asm,b
        let i = one(&[0xF580]);
        assert_eq!(i.operands, "a,asm,b");
        // f080 and a (shift 0 and dst==src omitted)
        let i = one(&[0xF080]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("and", "a"));
        // rol/ror by SRC1 bit8
        assert_eq!(one(&[0xF490]).operands, "a");
        assert_eq!(one(&[0xF590]).operands, "b");
    }

    #[test]
    fn smem_forms() {
        // 0090 add *ar0+,a: Smem low byte 0x90: indirect bit7=1,
        // MOD=(0x90>>3)&15=2 -> *ar0+, ARF=0; SRC1 bit8=0 -> a
        let i = one(&[0x0090]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "*ar0+,a")
        );
        // 0491 add *ar1+,ts,a (TS form 0x0400)
        let i = one(&[0x0491]);
        assert_eq!(i.operands, "*ar1+,ts,a");
        // direct: ld DP+0x12,a = 0x1012 (bit7=0)
        let i = one(&[0x1012]);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "DP+0x12,a");
        // lk form: ld *ar2(0x1234),a : word1 low = mod12<<3 | arf2 | 0x80
        // = 0x80|0x60|2 = 0xE2; word = 0x10E2, lk word 0x1234
        let i = one(&[0x10E2, 0x1234]);
        assert_eq!(i.operands, "*ar2(0x1234),a");
        assert_eq!(i.bytes.len(), 4);
        // stl a,*ar0+ = 0x8090? stl SRC1,Smem: 0x8000|0x90
        let i = one(&[0x8090]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("stl", "a,*ar0+")
        );
        // mar *ar3 = 0x6D93? mar Smem FF00 low 0x93: mod2 -> *ar3+
        let i = one(&[0x6D93]);
        assert_eq!(i.mnemonic, "mar");
        assert_eq!(i.operands, "*ar3+");
    }

    #[test]
    fn dual_and_immediate() {
        // e39a abdst *ar3+,*ar4+ : X=(0x9A>>4)=9 -> mod2,ar(1+2=3);
        // Y=0xA -> mod2, ar(2+2=4)
        let i = one(&[0xE39A]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("abdst", "*ar3+,*ar4+")
        );
        // a09a add *ar3+,*ar4+,a (DST bit8=0)
        let i = one(&[0xA09A]);
        assert_eq!(i.operands, "*ar3+,*ar4+,a");
        // ld #0x12,b = E912 (k8u, DST bit8=1)
        let i = one(&[0xE912]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("ld", "#18,b"));
        // frame #-1 = EEFF (k8 signed)
        let i = one(&[0xEEFF]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("frame", "-1"));
        // ldm: 0x4808+? ldm mmr,dst: word 0x4800|8(al) = st0? MMR(8)=al
        let i = one(&[0x4808]);
        assert_eq!(i.mnemonic, "ldm");
        assert_eq!(i.operands, "al,a");
    }

    #[test]
    fn branches_returns() {
        // b 0x11c: f073 + word2 0x011c
        let i = one(&[0xF073, 0x011C]);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x11C));
        assert_eq!(i.bytes.len(), 4);
        // call f074
        assert_eq!(one(&[0xF074, 0x0010]).kind, InstrKind::Call);
        // bc addr,aeq,aov: f875 + 011c (opcodes.d): cond byte 0x75:
        // bit6 set, acc a(bit3=0), cmp[5]=eq, bit5 -> ov
        let i = one(&[0xF875, 0x011C]);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.operands, "0x11C, aeq, aov");
        // ret/retd/rc
        assert_eq!(one(&[0xFC00]).kind, InstrKind::Ret);
        let i = one(&[0xFC75]);
        assert_eq!(i.mnemonic, "rc");
        assert_eq!(i.operands, "aeq, aov");
        // bacc a = f4e2; cala b = f5e3? cala SRC1 bit8: f4e3|0x100=f5e3
        let i = one(&[0xF4E2]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("bacc", InstrKind::Jump));
        assert_eq!(one(&[0xF5E3]).operands, "b");
        // banz: 6c91 + pmad; Sind low byte 0x91 -> *ar1+
        let i = one(&[0x6C91, 0x011C]);
        assert_eq!(i.mnemonic, "banz");
        assert_eq!(i.operands, "0x11C, *ar1+");
    }

    #[test]
    fn long_immediate() {
        // add #-32768,a : f000 + 8000 (lk signed16)
        let i = one(&[0xF000, 0x8000]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "#-32768,a")
        );
        assert_eq!(i.bytes.len(), 4);
        // add #0,16,a,b: f160 + 0000 (SHFT bit4? word=0xF160: shft=w&15=0?
        // template F060 mask FCFF with OP_16: word1 low bits = 0x60;
        // our lk-shift form mask FCF0 val F000: 0xF160&FCF0=F010? hmm
        // 0xF160 is the ,16, form (F060|0x100 dst bit). Check via
        // addm instead: addm #1,*ar1+ = 6b91 + 0001
        let i = one(&[0x6B91, 0x0001]);
        assert_eq!(i.mnemonic, "addm");
        assert_eq!(i.operands, "#1,*ar1+");
        // mvkd: 7000-form: mvkd dmad,smem with direct smem 0x12:
        // word1=0x7012, word2=0x2000 (dmad)
        let i = one(&[0x7012, 0x2000]);
        assert_eq!(i.mnemonic, "mvkd");
        assert_eq!(i.operands, "0x2000,DP+0x12");
    }

    #[test]
    fn unknown_parallel_and_truncated() {
        // Lmem group 0x5000 (dadd) not decoded -> .inst word
        let v = sweep(&0x5000u16.to_le_bytes(), 0, true);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 2);
        // truncated 2-word form at end -> .inst, resync by word
        let v = sweep(&[0x73, 0xF0], 0, true);
        assert_eq!(v[0].mnemonic, ".inst");
        assert!(sweep(&[], 0, true).is_empty());
        // odd trailing byte
        let v = sweep(&[0x95], 0, true);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, ".inst");
    }
}

mod tilegx {
    use decompilation_craft::isa::tilegx::{sweep, sweep_tilepro};
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one(w: u64) -> Instruction {
        let v = sweep(&w.to_le_bytes(), 0x1000, true);
        assert_eq!(v.len(), 1, "{v:?}");
        v.into_iter().next().unwrap()
    }

    fn one_pro(w: u64) -> Instruction {
        let v = sweep_tilepro(&w.to_le_bytes(), 0x1000, true);
        assert_eq!(v.len(), 1, "{v:?}");
        v.into_iter().next().unwrap()
    }

    // Fixed slot values from the OPS table (tilegx-opc.c).
    const FNOP_X0: u64 = 0x5148_3000;
    const FNOP_X1: u64 = 0x286a_3000_0000_0000;
    const FNOP_Y0: u64 = 0x300c_3000;
    const FNOP_Y1: u64 = 0x1c06_4000_0000_0000;

    #[test]
    fn x_bundle_alu() {
        // add r1, r2, r3 in X0 (value 0x500c0000 + fields), fnop X1.
        let add_x0 = 0x500c_0000 | 1 | (2 << 6) | (3 << 12);
        let i = one(FNOP_X1 | add_x0);
        assert!(i.text().contains("add r1, r2, r3"), "{}", i.text());
        assert_eq!(i.bytes.len(), 8);
        assert!(i.operands.is_empty());
        // addi r1, r2, -1 in X0: imm8 field 0xFF at bits 12-19.
        let addi_x0 = 0x4010_0000 | 1 | (2 << 6) | (0xff << 12);
        let i = one(FNOP_X1 | addi_x0);
        assert!(i.text().contains("addi r1, r2, -1"), "{}", i.text());
        // movei r1, 5 beats addi-with-srcA-zero: SrcA field all
        // ones at bits 6-11, imm8 5 at bits 12-19 (value 0x40100fc0).
        let movei_x0 = 0x4010_0fc0 | 1 | (5 << 12);
        let i = one(FNOP_X1 | movei_x0);
        assert!(i.text().contains("movei r1, 5"), "{}", i.text());
        // mulx r1, r2, r3 in X0 (value 0x50d00000).
        let mulx_x0 = 0x50d0_0000 | 1 | (2 << 6) | (3 << 12);
        let i = one(FNOP_X1 | mulx_x0);
        assert!(i.text().contains("mulx r1, r2, r3"), "{}", i.text());
        // swint0 in X1.
        let i = one(0x286b_1000_0000_0000 | FNOP_X0);
        assert!(i.text().contains("swint0"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn y_bundle_load_and_alu() {
        // Y bundle: ld1s r1, r2 in Y2 (mode 01 in bits 63-62,
        // dest at bits 51-56, address register at bits 20-25),
        // add r3, r4, r5 in Y0, fnop in Y1.
        let add_y0 = 0x2804_0000 | 3 | (4 << 6) | (5 << 12);
        let ld_y2 = 0x4000_0000_0000_0000 | (1 << 51) | (2 << 20);
        let i = one(ld_y2 | FNOP_Y1 | add_y0);
        assert!(i.text().contains("add r3, r4, r5"), "{}", i.text());
        assert!(i.text().contains("ld1s r1, r2"), "{}", i.text());
        // st r2, r1 in Y2 (address r2 first, value r1 second in
        // binutils operand order): value 0xc200000004000000 sets
        // mode 11, bit 57 and bit 26; add fields.
        let st_y2 = 0xc200_0000_0400_0000 | (1 << 51) | (2 << 20);
        let i = one(st_y2 | FNOP_Y1 | FNOP_Y0);
        assert!(i.text().contains("st r2, r1"), "{}", i.text());
    }

    #[test]
    fn branches_and_jumps() {
        // beqz r5, +16 bytes: BrOff = 2 (low 6 bits at 31-36),
        // SrcA = 5 at bits 37-42 (value 0x1440000000000000).
        let beqz_x1 = 0x1440_0000_0000_0000 | (2 << 31) | (5 << 37);
        let i = one(beqz_x1 | FNOP_X0);
        assert!(i.text().contains("beqz r5, 0x1010"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1010));
        // jal +32 bytes: JumpOff = 4 at bits 31-57.
        let jal_x1 = 0x2000_0000_0000_0000 | (4 << 31);
        let i = one(jal_x1 | FNOP_X0);
        assert!(i.text().contains("jal 0x1020"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1020));
        // jr lr (r55) in X1: value 0x286a700000000000, SrcA at 37.
        let jr_x1 = 0x286a_7000_0000_0000 | (55 << 37);
        let i = one(jr_x1 | FNOP_X0);
        assert!(i.text().contains("jr lr"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Jump);
        // jalr r5 in X1.
        let jalr_x1 = 0x286a_6000_0000_0000 | (5 << 37);
        let i = one(jalr_x1 | FNOP_X0);
        assert!(i.text().contains("jalr r5"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Call);
    }

    // Fixed slot values from the PRO_OPS table (tilepro-opc.c).
    const PRO_FNOP_X0: u64 = 0x7016_5000;
    const PRO_FNOP_X1: u64 = 0x400b_2800_0000_0000;
    const PRO_FNOP_Y0: u64 = 0x8000_0000_680a_5000;
    const PRO_FNOP_Y1: u64 = 0xd805_0800_0000_0000;

    #[test]
    fn tilepro_x_bundle_alu() {
        // Multi-slot X bundle (mode bit 63 clear): add r1, r2, r3
        // in X0 (value 0x000c0000 + fields), fnop in X1.
        let add_x0 = 0x000c_0000 | 1 | (2 << 6) | (3 << 12);
        let i = one_pro(PRO_FNOP_X1 | add_x0);
        assert_eq!(i.text(), "add r1, r2, r3 ; fnop", "{}", i.text());
        assert_eq!(i.bytes.len(), 8);
        assert!(i.operands.is_empty());
        // addi r1, r2, -1 in X0: imm8 field 0xFF at bits 12-19.
        let addi_x0 = 0x4030_0000 | 1 | (2 << 6) | (0xff << 12);
        let i = one_pro(PRO_FNOP_X1 | addi_x0);
        assert!(i.text().contains("addi r1, r2, -1"), "{}", i.text());
        // movei r1, 5 beats addi-with-srcA-zero: SrcA field all
        // ones at bits 6-11, imm8 5 at bits 12-19 (value 0x40800fc0).
        let movei_x0 = 0x4080_0fc0 | 1 | (5 << 12);
        let i = one_pro(PRO_FNOP_X1 | movei_x0);
        assert!(i.text().contains("movei r1, 5"), "{}", i.text());
        // moveli r1, 0x1234 in X0 (value 0x20000fc0, imm16 at bits 12-27).
        let moveli_x0 = 0x2000_0fc0 | 1 | (0x1234 << 12);
        let i = one_pro(PRO_FNOP_X1 | moveli_x0);
        assert!(i.text().contains("moveli r1, 0x1234"), "{}", i.text());
        // shli r1, r2, 3 in X0 (value 0x70080000, ShAmt at bits 12-16).
        let shli_x0 = 0x7008_0000 | 1 | (2 << 6) | (3 << 12);
        let i = one_pro(PRO_FNOP_X1 | shli_x0);
        assert!(i.text().contains("shli r1, r2, 3"), "{}", i.text());
        // swint0 in X1.
        let i = one_pro(0x400b_9000_0000_0000 | PRO_FNOP_X0);
        assert!(i.text().contains("swint0"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn tilepro_y_bundle_load_and_store() {
        // Y bundle (mode bit 63 set): lw r1, r2 in Y2 (value
        // 0x8400000000000000, dest SrcBDest_Y2 bits 20-25 = 1,
        // address SrcA_Y2 = 2: operand bit 1 at bundle bit 51),
        // add r3, r4, r5 in Y0, fnop in Y1.
        let add_y0 = 0x8000_0000_0800_0000 | 3 | (4 << 6) | (5 << 12);
        let lw_y2 = 0x8400_0000_0000_0000 | (1 << 20) | (2 << 50);
        let i = one_pro(lw_y2 | PRO_FNOP_Y1 | add_y0);
        assert_eq!(
            i.text(),
            "add r3, r4, r5 ; fnop ; lw r1, r2",
            "{}",
            i.text()
        );
        assert_eq!(i.kind, InstrKind::Normal);
        // sw r2, r1 in Y2 (address r2 first, value r1 second):
        // value 0x8700000000000000, SrcA_Y2 = 2, SrcBDest_Y2 = 1.
        let sw_y2 = 0x8700_0000_0000_0000 | (1 << 20) | (2 << 50);
        let i = one_pro(sw_y2 | PRO_FNOP_Y1 | PRO_FNOP_Y0);
        assert!(i.text().contains("sw r2, r1"), "{}", i.text());
    }

    #[test]
    fn tilepro_branches_and_jumps() {
        // bz r5, +16 bytes: BrOff = 2 (low 15 bits at bits 43-57),
        // SrcA = 5 at bits 37-42 (value 0x2800000000000000); the
        // branch mask also fixes bundle bits 27-30 to zero, so
        // the X0 slot is an add (Opcode_X0 = 0), not an fnop.
        let bz_x1 = 0x2800_0000_0000_0000 | (2 << 43) | (5 << 37);
        let add_x0 = 0x000c_0000 | 1 | (2 << 6) | (3 << 12);
        let i = one_pro(bz_x1 | add_x0);
        assert!(i.text().contains("bz r5, 0x1010"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1010));
        // jal +32 bytes: JOffLong = 4 in its low-15-bits field at
        // bits 43-57 (value 0x6000000000000000).
        let jal_x1 = 0x6000_0000_0000_0000 | (4 << 43);
        let i = one_pro(jal_x1 | PRO_FNOP_X0);
        assert!(i.text().contains("jal 0x1020"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1020));
        // jr lr (r55) in X1: value 0x0818000000000000, SrcA at 37.
        let jr_x1 = 0x0818_0000_0000_0000 | (55 << 37);
        let i = one_pro(jr_x1 | PRO_FNOP_X0);
        assert!(i.text().contains("jr lr"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Jump);
        // jalr r5 in X1.
        let jalr_x1 = 0x0814_0000_0000_0000 | (5 << 37);
        let i = one_pro(jalr_x1 | PRO_FNOP_X0);
        assert!(i.text().contains("jalr r5"), "{}", i.text());
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn tilepro_nop_unknown_and_bounds() {
        // All-nop X bundle -> kind Nop.
        let i = one_pro(0x400b_8800_0000_0000 | 0x7016_6000);
        assert_eq!(i.kind, InstrKind::Nop);
        assert!(i.text().contains("nop"), "{}", i.text());
        // Zero word: no slot matches -> .inst segments, 8 bytes.
        let i = one_pro(0);
        assert!(i.text().contains(".inst 0x00000000"), "{}", i.text());
        assert_eq!(i.bytes.len(), 8);
        assert_eq!(i.kind, InstrKind::Normal);
        // Unknown X0 slot keeps a known fnop X1 slot.
        let i = one_pro(PRO_FNOP_X1);
        assert_eq!(i.text(), ".inst 0x00000000 ; fnop", "{}", i.text());
        // Bounds: partial trailing bundle emits nothing.
        assert!(sweep_tilepro(&[], 0x1000, true).is_empty());
        assert!(sweep_tilepro(&[0u8; 7], 0x1000, true).is_empty());
    }

    #[test]
    fn nop_unknown_and_bounds() {
        // All-fnop X bundle -> kind Nop.
        let i = one(FNOP_X1 | FNOP_X0);
        assert_eq!(i.kind, InstrKind::Nop);
        assert!(i.text().contains("fnop"), "{}", i.text());
        // Zero word: no slot matches -> .inst slots, 8 bytes total.
        let i = one(0);
        assert!(i.text().contains(".inst"), "{}", i.text());
        assert_eq!(i.bytes.len(), 8);
        // Bounds: partial trailing bundle emits nothing.
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0u8; 7], 0x1000, true).is_empty());
        // TILEPro: one Instruction per 8-byte bundle; zero
        // bundles decode to .inst slots.
        let v = sweep_tilepro(&[0u8; 16], 0x1000, true);
        assert_eq!(v.len(), 2);
        assert!(v[0].mnemonic.contains(".inst"), "{}", v[0].mnemonic);
        assert_eq!(v[0].bytes.len(), 8);
        assert_eq!(v[1].addr, 0x1008);
    }
}

mod toy {
    use decompilation_craft::isa::toy::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u16) -> Instruction {
        sweep(&word.to_le_bytes(), 0x1000, true)[0].clone()
    }

    #[test]
    fn common_toy() {
        // imm r1, #0x123: 00 01 0001 00100011 (bits13-12 = imm top).
        let i = d(0x1123);
        assert_eq!(i.mnemonic, "imm");
        assert_eq!(i.operands, "r1, #0x123");
        // simm r2, #-1: 01 11 0010 11111111, raw10 = 0x3FF sign-extended.
        let i = d(0x72ff);
        assert_eq!(i.mnemonic, "simm");
        assert_eq!(i.operands, "r2, #-1");
        // add r1, r2: 1100 0000 0001 0010.
        let i = d(0xc012);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "r1, r2")
        );
        // add r1, #-2: imm4 form, simm4 = 1110.
        assert_eq!(d(0xc81e).operands, "r1, #-2");
        // xor r3, r4 / load r1, [r2] / store [r1], r2 / mov r1, r2.
        assert_eq!(d(0xd234).mnemonic, "xor");
        assert_eq!(d(0xd612).operands, "r1, [r2]");
        assert_eq!(d(0xd712).operands, "[r1], r2");
        assert_eq!(d(0xdf12).mnemonic, "mov");
        // lsl r1, #3 and inv r2.
        assert_eq!(d(0xdd13).operands, "r1, #3");
        assert_eq!(d(0xde20).mnemonic, "inv");
        // brne +5: 1110 disp8(=5) 0 cc=1; target = addr + 5 (Rel82).
        let i = d(0xe051);
        assert_eq!(i.mnemonic, "brne");
        assert_eq!(i.target, Some(0x1005));
        assert_eq!(i.kind, InstrKind::CondJump);
        // br (cc=7, unconditional) +5.
        let i = d(0xe057);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.kind, InstrKind::Jump);
        // brdseq r3: 1111 0001 0011 0000.
        let i = d(0xf130);
        assert_eq!(i.mnemonic, "brdseq");
        assert_eq!(i.operands, "r3");
        // push/pop r5, ret.
        assert_eq!(d(0xf250).mnemonic, "push");
        assert_eq!(d(0xf350).operands, "r5");
        let i = d(0xf400);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        // callds -4: Rel8 signed bits7-0.
        let i = d(0xf5fc);
        assert_eq!(i.mnemonic, "callds");
        assert_eq!(i.target, Some(0x0ffc));
        // call r2 (register, no target) and call +16 (Rel11, bit11 set).
        let i = d(0xf620);
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, None);
        let i = d(0xf810);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.target, Some(0x1010));
        // skne skips to inst_next2 = addr + 4.
        let i = d(0x8001);
        assert_eq!(i.mnemonic, "skne");
        assert_eq!(i.target, Some(0x1004));
        // user_four r1, r2.
        assert_eq!(d(0xa412).mnemonic, "user_four");
    }

    #[test]
    fn reserved_and_big_endian() {
        // 1001 (0x9) is unallocated in the basic Toy spec.
        assert_eq!(d(0x9000).mnemonic, ".dw 0x9000");
        // Same imm word read big-endian.
        let ins = sweep(&[0x11, 0x23], 0x1000, false);
        assert_eq!(ins[0].mnemonic, "imm");
        assert!(sweep(&[0x11], 0x1000, true).is_empty());
    }
}

mod tricore {
    use decompilation_craft::isa::tricore::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
        sweep(bytes, addr, le)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
            .map(|i| {
                let n = i.bytes.len();
                (i, n)
            })
    }

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x1000, true).unwrap().0
    }

    #[test]
    fn sixteen_bit() {
        assert_eq!(d(&[0x00, 0x00]).mnemonic, "nop");
        let i = d(&[0x00, 0x90]);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        // mov d1,d2: SRR major 0x02, s1d=1, s2=2 -> 0x2102 LE
        let i = d(&[0x02, 0x21]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "d1, d2");
        // add d2,d3: SRR major 0x42 -> 0x3242 LE
        let i = d(&[0x42, 0x32]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "d2, d3");
        // add d3,#-1: SRC major 0xc2, const4=0xf -> 0xF3C2 LE
        let i = d(&[0xC2, 0xF3]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "d3, #-1");
        // mov #0x20,d15: SC major 0xda, const8=0x20 -> 0x20DA LE
        let i = d(&[0xDA, 0x20]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "#0x20, d15");
        // j +8: SB major 0x3c, disp8=4 -> target pc+4*2
        let i = d(&[0x3C, 0x04]);
        assert_eq!(i.mnemonic, "j");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1008));
        // call -4: SB major 0x5c, disp8=-2 (0xfe)
        let i = d(&[0x5C, 0xFE]);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0xFFC));
        // sh d4,#3: SRC major 0x06, s1d=4, const4=3 -> 0x3406 LE
        let i = d(&[0x06, 0x34]);
        assert_eq!(i.mnemonic, "sh");
        assert_eq!(i.operands, "d4, #3");
    }

    #[test]
    fn thirty_two_bit() {
        // add d1,d2,d3: RR 0x0b, d=1,s1=2,s2=3 -> 0x1000320B LE
        let i = d(&[0x0B, 0x32, 0x00, 0x10]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "d1, d2, d3");
        assert_eq!(i.bytes.len(), 4);
        // mul d1,d2,d3: RR 0x00a00073 -> 0x10A03273 LE
        let i = d(&[0x73, 0x32, 0xA0, 0x10]);
        assert_eq!(i.mnemonic, "mul");
        assert_eq!(i.operands, "d1, d2, d3");
        // add d1,d2,#-1: RC 0x8b, const9=0x1ff -> 0x101FF28B LE
        let i = d(&[0x8B, 0xF2, 0x1F, 0x10]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "d1, d2, #-1");
        // mov d2,#0x1234: RLC 0x3b, imm16 bits27-12 -> 0x2123403B LE
        let i = d(&[0x3B, 0x40, 0x23, 0x21]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "d2, #0x1234");
        // addi d1,d2,#5: RLC 0x1b -> 0x1000521B LE
        let i = d(&[0x1B, 0x52, 0x00, 0x10]);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "d1, d2, #5");
        // ld.w d1,0x10[a4]: BOL 0x19, off16=0x10 is a signed byte
        // offset (unscaled) -> w = 0x00104119 LE
        let i = d(&[0x19, 0x41, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "ld.w");
        assert_eq!(i.operands, "d1, 0x10[a4]");
        // call +16: B low 0x6d, disp24=8 -> 0x0000086D LE
        let i = d(&[0x6D, 0x08, 0x00, 0x00]);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1010));
    }

    #[test]
    fn sweep_unknown() {
        // nop, then unknown 16-bit space (major 0x04) -> .inst width 2
        let all = sweep(&[0x00, 0x00, 0x04, 0x00], 0x1000, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, "nop");
        assert_eq!(all[1].mnemonic, ".inst");
        assert_eq!(all[1].bytes.len(), 2);
        // unknown 32-bit space (bit0=1) -> .inst width 4
        let all = sweep(&[0xFF, 0xFF, 0xFF, 0xFF], 0x1000, true);
        assert_eq!(all[0].mnemonic, ".inst");
        assert_eq!(all[0].bytes.len(), 4);
    }
}

mod v850 {
    use decompilation_craft::isa::v850::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
        sweep(bytes, addr, le)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
            .map(|i| {
                let n = i.bytes.len();
                (i, n)
            })
    }

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x1000, true).unwrap().0
    }

    #[test]
    fn formats_i_ii_vi() {
        assert_eq!(d(&[0x00, 0x00]).mnemonic, "nop");
        // mov r1,r2: op6=0, r1=1, r2=2 -> 0x1001 LE
        let i = d(&[0x01, 0x10]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r1, r2");
        // add #-1,r2: op6=0x12, imm5=-1 (0x1f), r2=2 -> 0x125F LE
        let i = d(&[0x5F, 0x12]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "#-1, r2");
        // shl #4,r3: op6=0x16, imm5=4, r2=3 -> 0x1AC4 LE
        let i = d(&[0xC4, 0x1A]);
        assert_eq!(i.mnemonic, "shl");
        assert_eq!(i.operands, "#4, r3");
        // addi #-5,r1,r2: op6=0x30=0x1601, imm16=0xFFFB LE
        let i = d(&[0x01, 0x16, 0xFB, 0xFF]);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "#-5, r1, r2");
        assert_eq!(i.bytes.len(), 4);
        // movea #0x1234,r1,r2: op6=0x31 -> (2<<11)|(0x31<<5)|1 = 0x1621
        let i = d(&[0x21, 0x16, 0x34, 0x12]);
        assert_eq!(i.mnemonic, "movea");
        assert_eq!(i.operands, "#0x1234, r1, r2");
        // andi #0xFF,r1,r2: op6=0x36 -> 0x16C1, imm16=0x00FF
        let i = d(&[0xC1, 0x16, 0xFF, 0x00]);
        assert_eq!(i.mnemonic, "andi");
        assert_eq!(i.operands, "#0xFF, r1, r2");
    }

    #[test]
    fn mul_ld_jarl_branch() {
        // mul r2,r3,r4: lo (3<<11)|0x7e0|2=0x1FE2, hi (4<<11)|0x220=0x2220
        let i = d(&[0xE2, 0x1F, 0x20, 0x22]);
        assert_eq!(i.mnemonic, "mul");
        assert_eq!(i.operands, "r2, r3, r4");
        assert_eq!(i.bytes.len(), 4);
        // ld.w 0x20[r5],r4: base is bits4-0 (=5), dest bits15-11 (=4);
        // lo (4<<11)|0x720|1|5=0x2725, disp16=0x20
        let i = d(&[0x25, 0x27, 0x20, 0x00]);
        assert_eq!(i.mnemonic, "ld.w");
        assert_eq!(i.operands, "0x20[r5], r4");
        // st.b r1,0x10[r2]: R2 field (bits15-11)=1 is the source,
        // R1 field (bits4-0)=2 is the base; lo=0x0F42, disp16=0x10
        let i = d(&[0x42, 0x0F, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "st.b");
        assert_eq!(i.operands, "r1, 0x10[r2]");
        // jarl +0x10,r5: lo (5<<11)|0x780=0x2F80, hi=0x0010
        let i = d(&[0x80, 0x2F, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "jarl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1010));
        // be +16: cond=2, disp9 bit4 -> bit11, pattern 0x580 -> 0x0D82 LE
        let i = d(&[0x82, 0x0D]);
        assert_eq!(i.mnemonic, "be");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1010));
        // br -2: cond=5; disp9=-2 has disp[8:4]=11111 (bits15-11)
        // and disp[3:1]=111 (bits6-4), pattern bits10-7=1011:
        // w = 0xF800|0x580|0x70|5 = 0xFDF5 LE
        let i = d(&[0xF5, 0xFD]);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0xFFE));
        // jmp r5: (w & 0xffe0)==0x60
        let i = d(&[0x65, 0x00]);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r5");
        // reti: 0x0140_07e0 LE bytes
        let i = d(&[0xE0, 0x07, 0x40, 0x01]);
        assert_eq!(i.mnemonic, "reti");
        assert_eq!(i.kind, InstrKind::Ret);
    }

    #[test]
    fn sweep_unknown() {
        let all = sweep(&[0x00, 0x00, 0x65, 0x00], 0x1000, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, "nop");
        assert_eq!(all[1].mnemonic, "jmp");
        // halfword 0x0300: opcode field 0x18 is unassigned -> .inst
        let all = sweep(&[0x00, 0x03], 0x1000, true);
        assert_eq!(all[0].mnemonic, ".inst");
        assert_eq!(all[0].bytes.len(), 2);
    }
}

mod w65 {
    use decompilation_craft::isa::w65::{opcode, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode(bytes: &[u8], addr: u64) -> Option<(Instruction, usize)> {
        sweep(bytes, addr, true)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
            .map(|i| {
                let n = i.bytes.len();
                (i, n)
            })
    }

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x8000).unwrap().0
    }

    #[test]
    fn table_is_complete() {
        // w65-optable assigns all 256 opcode bytes (unlike the 6502's
        // 151), and generates no duplicates.
        let n = (0u16..=0xff).map(|op| opcode(op as u8)).count();
        assert_eq!(n, 256);
    }

    #[test]
    fn classic_6502_forms() {
        // LDA #$1234: A9 is Imm16 in w65 (3 bytes), not 6502's 2-byte imm
        let i = d(&[0xA9, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("lda", "#$1234")
        );
        assert_eq!(i.bytes.len(), 3);
        // LDA $12 (direct, A5), LDA $1234 (absolute, AD)
        assert_eq!(d(&[0xA5, 0x12]).operands, "<$12");
        assert_eq!(d(&[0xAD, 0x34, 0x12]).operands, "!$1234");
        // STA $12,X (95) / LDA ($12),Y (B1) / LDA ($12,X) (A1)
        assert_eq!(d(&[0x95, 0x12]).operands, "<$12,x");
        assert_eq!(d(&[0xB1, 0x12]).operands, "(<$12),y");
        assert_eq!(d(&[0xA1, 0x12]).operands, "(<$12,x)");
        // ASL a (0A), INX (E8), NOP (EA)
        assert_eq!(d(&[0x0A]).operands, "a");
        assert_eq!(d(&[0xEA]).kind, InstrKind::Nop);
        // JSR $6000 (20), JMP $6000 (4C), RTS (60)
        let i = d(&[0x20, 0x00, 0x60]);
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x6000));
        assert_eq!(d(&[0x60]).kind, InstrKind::Ret);
    }

    #[test]
    fn branches() {
        // BNE -2 at $8000 -> $8000 (D0 FE), BRA +16 -> $8012 (80 10)
        let i = d(&[0xD0, 0xFE]);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0x8000));
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(d(&[0x80, 0x10]).target, Some(0x8012));
        // BRL +0x20: 82 20 00 at $8000 -> $8000+3+0x20 = $8023
        let i = d(&[0x82, 0x20, 0x00]);
        assert_eq!(i.mnemonic, "brl");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x8023));
        assert_eq!(i.bytes.len(), 3);
        // PER (62) is PC-relative-long push, not a branch
        let i = d(&[0x62, 0x20, 0x00]);
        assert_eq!(i.mnemonic, "per");
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn new_65816_modes() {
        // LDA [al],kx: BF 34 12 00 -> >$001234,x (4 bytes)
        let i = d(&[0xBF, 0x34, 0x12, 0x00]);
        assert_eq!(i.mnemonic, "lda");
        assert_eq!(i.operands, ">$001234,x");
        assert_eq!(i.bytes.len(), 4);
        // LDA [$12],y (B7) and LDA ($12,s),y (B3 stack-relative)
        assert_eq!(d(&[0xB7, 0x12]).operands, "[$12],y");
        assert_eq!(d(&[0xB3, 0x12]).operands, "($12,s),y");
        // LDA $12,s (A3)
        assert_eq!(d(&[0xA3, 0x12]).operands, "$12,s");
        // JMP [a] (6C) indirect has no target; JMP (a,x) 7C
        let i = d(&[0x6C, 0x00, 0x60]);
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        assert_eq!(d(&[0x7C, 0x00, 0x60]).operands, "($6000,x)");
        // MVN src,dst banks: 54 dst src -> prints $src,$dst (w65 DISASM)
        let i = d(&[0x54, 0x01, 0x02]);
        assert_eq!(i.mnemonic, "mvn");
        assert_eq!(i.operands, "$02,$01");
        assert_eq!(i.bytes.len(), 3);
        // RTL (6B) returns; COP #$02 (02) 8-bit imm mode
        assert_eq!(d(&[0x6B]).kind, InstrKind::Ret);
        let i = d(&[0x02, 0x7F]);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("cop", "#$7F"));
        assert_eq!(i.bytes.len(), 2);
        // REP #$30 (C2) / SEP #$20 (E2): IMMCOP 8-bit
        assert_eq!(d(&[0xC2, 0x30]).operands, "#$30");
        assert_eq!(d(&[0xE2, 0x20]).operands, "#$20");
        // PEA $1234 (F4 abs), PEI <$12 (D4 dir)
        assert_eq!(d(&[0xF4, 0x34, 0x12]).operands, "!$1234");
        assert_eq!(d(&[0xD4, 0x12]).operands, "<$12");
        // BIT #$12 (89 imm16 in w65)
        let i = d(&[0x89, 0x34, 0x12]);
        assert_eq!(i.operands, "#$1234");
    }

    #[test]
    fn truncation() {
        // absolute LDA missing high byte -> .inst bytes, resync
        let v = sweep(&[0xAD, 0x34], 0x8000, true);
        assert!(
            v.iter()
                .all(|i| i.mnemonic == ".inst" && i.bytes.len() == 1)
        );
        // LDA #$1234 (3 bytes) then RTS
        let v = sweep(&[0xA9, 0x34, 0x12, 0x60], 0x8000, false);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].addr, 0x8003);
        assert_eq!(v[1].mnemonic, "rts");
        assert!(sweep(&[], 0x8000, true).is_empty());
    }
}

mod wasm {
    use decompilation_craft::isa::wasm::sweep;
    use decompilation_craft::model::InstrKind;

    fn mnems(bytes: &[u8]) -> Vec<String> {
        sweep(bytes, 0x1000)
            .iter()
            .map(|i| i.mnemonic.clone())
            .collect()
    }

    #[test]
    fn consts_drop_end() {
        // i32.const 42; drop; end
        let ins = sweep(&[0x41, 42, 0x1A, 0x0B], 0x1000);
        assert_eq!(mnems(&[0x41, 42, 0x1A, 0x0B]), ["i32.const", "drop", "end"]);
        assert_eq!(ins[0].operands, "42");
        assert_eq!(ins[0].bytes, [0x41, 42]);
        assert_eq!(ins[1].addr, 0x1002);
        assert_eq!(ins[2].addr, 0x1003);
    }

    #[test]
    fn sleb_widths_and_signs() {
        // i32.const 300 (sleb AC 02), i32.const -1 (7F), i64.const -5 (7B)
        let ins = sweep(&[0x41, 0xAC, 0x02, 0x41, 0x7F, 0x42, 0x7B], 0);
        assert_eq!(ins[0].operands, "300");
        assert_eq!(ins[0].bytes.len(), 3);
        assert_eq!(ins[1].operands, "-1");
        assert_eq!(ins[1].bytes.len(), 2);
        assert_eq!(ins[2].mnemonic, "i64.const");
        assert_eq!(ins[2].operands, "-5");
        // f32.const 1.5; f64.const -2.5
        let ins = sweep(
            &[
                0x43, 0x00, 0x00, 0xC0, 0x3F, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0xC0,
            ],
            0,
        );
        assert_eq!(ins[0].operands, "1.5");
        assert_eq!(ins[1].operands, "-2.5");
        assert_eq!(ins[1].bytes.len(), 9);
    }

    #[test]
    fn control_and_calls_have_no_address_target() {
        // block (void); br_if 1; br 0; call 3; call_indirect type 0 table 0;
        // return_call 2; return_call_indirect type 1 table 0; end
        let bytes = [
            0x02, 0x40, 0x0D, 0x01, 0x0C, 0x00, 0x10, 0x03, 0x11, 0x00, 0x00, 0x12, 0x02, 0x13,
            0x01, 0x00, 0x0F, 0x0B,
        ];
        let ins = sweep(&bytes, 0);
        assert_eq!(
            mnems(&bytes),
            [
                "block",
                "br_if",
                "br",
                "call",
                "call_indirect",
                "return_call",
                "return_call_indirect",
                "return",
                "end"
            ]
        );
        assert_eq!(ins[0].operands, "");
        assert_eq!(ins[1].kind, InstrKind::CondJump);
        assert_eq!(ins[2].kind, InstrKind::Jump);
        assert_eq!(ins[3].kind, InstrKind::Call);
        assert_eq!(ins[3].operands, "3");
        assert_eq!(ins[4].kind, InstrKind::Call);
        assert_eq!(ins[4].operands, "type 0, table 0");
        assert_eq!(ins[5].operands, "2");
        assert_eq!(ins[6].operands, "type 1, table 0");
        assert_eq!(ins[7].kind, InstrKind::Ret);
        for i in &ins {
            assert_eq!(i.target, None, "{} must not fake an address", i.mnemonic);
        }
        // loop with i32 result blocktype; if with a type-index blocktype
        let ins = sweep(&[0x03, 0x7F, 0x04, 0x02], 0);
        assert_eq!(ins[0].operands, "i32");
        assert_eq!(ins[1].operands, "$type2");
    }

    #[test]
    fn br_table_consumes_its_vector() {
        // br_table [0, 1] default 2; end -- if the vector were not
        // consumed, 00/01/02 would surface as extra instructions.
        let bytes = [0x0E, 0x02, 0x00, 0x01, 0x02, 0x0B];
        let ins = sweep(&bytes, 0);
        assert_eq!(mnems(&bytes), ["br_table", "end"]);
        assert_eq!(ins[0].kind, InstrKind::Jump);
        assert_eq!(ins[0].target, None);
        assert_eq!(ins[0].bytes.len(), 5);
        assert!(ins[0].operands.contains("2 targets"));
        assert!(ins[0].operands.contains("default 2"));
    }

    #[test]
    fn variables_memory_and_refs() {
        // local.get 1; local.set 2; local.tee 3; global.get 4; global.set 5;
        // table.get 0; i32.load align=2 offset=16; i32.store align=2 offset=0;
        // memory.size; memory.grow; ref.null func; ref.is_null; ref.func 7;
        // select (typed) i32
        let bytes = [
            0x20, 0x01, 0x21, 0x02, 0x22, 0x03, 0x23, 0x04, 0x24, 0x05, 0x25, 0x00, 0x28, 0x02,
            0x10, 0x36, 0x02, 0x00, 0x3F, 0x00, 0x40, 0x00, 0xD0, 0x70, 0xD1, 0xD2, 0x07, 0x1C,
            0x01, 0x7F,
        ];
        let ins = sweep(&bytes, 0);
        assert_eq!(
            mnems(&bytes),
            [
                "local.get",
                "local.set",
                "local.tee",
                "global.get",
                "global.set",
                "table.get",
                "i32.load",
                "i32.store",
                "memory.size",
                "memory.grow",
                "ref.null",
                "ref.is_null",
                "ref.func",
                "select"
            ]
        );
        assert_eq!(ins[0].operands, "1");
        assert_eq!(ins[4].operands, "5");
        assert_eq!(ins[6].operands, "align=2 offset=16");
        assert_eq!(ins[7].operands, "align=2 offset=0");
        assert_eq!(ins[8].bytes, [0x3F, 0x00]);
        assert_eq!(ins[10].operands, "func");
        assert_eq!(ins[12].operands, "7");
        assert_eq!(ins[13].operands, "i32");
    }

    #[test]
    fn numeric_and_conversion_no_immediates() {
        // i32.add; i64.rotr; f32.sqrt; i32.wrap_i64; i64.extend32_s; nop; end
        // Every byte after the first opcode must stay an opcode boundary.
        let bytes = [0x6A, 0x8A, 0x91, 0xA7, 0xC4, 0x01, 0x0B];
        let ins = sweep(&bytes, 0);
        assert_eq!(
            mnems(&bytes),
            [
                "i32.add",
                "i64.rotr",
                "f32.sqrt",
                "i32.wrap_i64",
                "i64.extend32_s",
                "nop",
                "end"
            ]
        );
        assert!(ins.iter().all(|i| i.bytes.len() == 1));
        assert_eq!(ins[5].kind, InstrKind::Nop);
        // 0xFC misc: i32.trunc_sat_f64_s (sub 2), memory.copy with two memidx bytes
        let ins = sweep(&[0xFC, 0x02, 0xFC, 0x0A, 0x00, 0x00], 0);
        assert_eq!(ins[0].mnemonic, "i32.trunc_sat_f64_s");
        assert_eq!(ins[1].mnemonic, "memory.copy");
        assert_eq!(ins[1].bytes.len(), 4);
    }

    #[test]
    fn unknown_and_truncated_become_inst_and_resync() {
        // 0xFF is not a core opcode: one .inst byte, then the nop decodes.
        let ins = sweep(&[0xFF, 0x01, 0x0B], 0);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes, [0xFF]);
        assert_eq!(ins[1].mnemonic, "nop");
        // Truncated i32.const (no LEB byte) and an unterminated LEB.
        let ins = sweep(&[0x41], 0);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        // Unterminated LEB: the 0x41 becomes .inst; the stray 0x80 is
        // then misdecoded as i64.div_u -- the documented desync caveat.
        let ins = sweep(&[0x41, 0x80], 0);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[1].mnemonic, "i64.div_u");
    }
}

mod xc16x {
    use decompilation_craft::isa::xc16x::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn w(word: u16) -> Vec<u8> {
        word.to_le_bytes().to_vec()
    }

    fn d(words: &[u16]) -> Instruction {
        let mut bytes = Vec::new();
        for x in words {
            bytes.extend(x.to_le_bytes());
        }
        sweep(&bytes, 0x1000, true)[0].clone()
    }

    #[test]
    fn basics_and_alu() {
        assert_eq!(d(&[0x00CC]).mnemonic, "nop");
        assert_eq!(d(&[0x00CB]).mnemonic, "ret");
        assert_eq!(d(&[0x00CB]).kind, InstrKind::Ret);
        // add r1, r2: dr=1, sr=2, op1=0, op2=0.
        let i = d(&[0x1200]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2");
        // addb rl1, rh0: drb=2 (rl1), srb=1 (rh0), op1=0, op2=1.
        let i = d(&[0x2101]);
        assert_eq!(i.mnemonic, "addb");
        assert_eq!(i.operands, "rl1, rh0");
        // sub r3, #5 (#data3): op1=2, op2=8, dr=3, data3=5.
        let i = d(&[0x3528]);
        assert_eq!(i.mnemonic, "sub");
        assert_eq!(i.operands, "r3, #5");
        // add r1, [r2] (:10ii) and [r2+] (:11ii).
        assert_eq!(d(&[0x1A08]).operands, "r1, [r2]");
        assert_eq!(d(&[0x1E08]).operands, "r1, [r2+]");
        // cmp r1, r2: op1=4, op2=0.
        let i = d(&[0x1240]);
        assert_eq!(i.mnemonic, "cmp");
        assert_eq!(i.operands, "r1, r2");
    }

    #[test]
    fn mov_and_immediates() {
        // mov r1, r2: F0 nm.
        let i = d(&[0x12F0]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r1, r2");
        // mov r1, #5 (#data4): E0, imm in high nibble, reg in low.
        let i = d(&[0x51E0]);
        assert_eq!(i.operands, "r1, #5");
        // mov r0, #0x1234 (E6, reg8 0xF0 = r0, imm16 LE second word).
        let i = d(&[0xF0E6, 0x1234]);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r0, #0x1234");
        assert_eq!(i.bytes.len(), 4);
        // add dpp0, #1 (reg8 0 = DPP0 segment register).
        let i = d(&[0x0006, 0x0001]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "dpp0, #1");
        // movb rl0, #0x12 (E7, regb8 0xF0 = rl0).
        let i = d(&[0xF0E7, 0x0012]);
        assert_eq!(i.mnemonic, "movb");
        assert_eq!(i.operands, "rl0, #0x12");
        // mov r1, [r2] (A8) and mov [r2], r1 (B8).
        assert_eq!(d(&[0x12A8]).operands, "r1, [r2]");
        assert_eq!(d(&[0x12B8]).operands, "[r2], r1");
        // mov r1, [r2+0x10] (D4, disp16 second word).
        let i = d(&[0x12D4, 0x0010]);
        assert_eq!(i.operands, "r1, [r2+0x10]");
        assert_eq!(i.bytes.len(), 4);
    }

    #[test]
    fn branches_calls_stack() {
        // jmpr cc_z, -1: low 0x2D, rel 0xFF -> target = addr+2-2.
        let i = d(&[0xFF2D]);
        assert_eq!(i.mnemonic, "jmpr");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1000));
        assert!(i.operands.starts_with("cc_z"), "{}", i.operands);
        // jmpr cc_uc, +2: unconditional.
        let i = d(&[0x020D]);
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1006));
        // callr -2.
        let i = d(&[0xFEBB]);
        assert_eq!(i.mnemonic, "callr");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x0FFE));
        // calla cc_uc, 0x2000: CA 00 00 20.
        let bytes = [0xCA, 0x00, 0x00, 0x20];
        let i = sweep(&bytes, 0x1000, true)[0].clone();
        assert_eq!(i.mnemonic, "calla");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x2000));
        // jmps seg 1, 0x1234: FA 01 34 12.
        let bytes = [0xFA, 0x01, 0x34, 0x12];
        let i = sweep(&bytes, 0x1000, true)[0].clone();
        assert_eq!(i.mnemonic, "jmps");
        assert_eq!(i.target, Some(0x1234));
        // jb r0.3, +1: 8A F0 01 30.
        let bytes = [0x8A, 0xF0, 0x01, 0x30];
        let i = sweep(&bytes, 0x1000, true)[0].clone();
        assert_eq!(i.mnemonic, "jb");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.operands, "r0.3, 0x1006");
        // push r5 (EC F5), pop sp (FC 09), retp r1 (EB F1).
        assert_eq!(d(&[0xF5EC]).operands, "r5");
        assert_eq!(d(&[0x09FC]).mnemonic, "pop");
        assert_eq!(d(&[0x09FC]).operands, "sp");
        assert_eq!(d(&[0xF1EB]).mnemonic, "retp");
    }

    #[test]
    fn mul_shift_bit_and_unknown() {
        // mul r1, r2: low 0x0B.
        let i = d(&[0x120B]);
        assert_eq!(i.mnemonic, "mul");
        assert_eq!(i.operands, "r1, r2");
        // div r3: low 0x4B, duplicated nibble 0x33.
        let i = d(&[0x334B]);
        assert_eq!(i.mnemonic, "div");
        assert_eq!(i.operands, "r3");
        // shl r1, #3: low 0x5C, imm4=3 in high nibble, reg low.
        let i = d(&[0x315C]);
        assert_eq!(i.mnemonic, "shl");
        assert_eq!(i.operands, "r1, #3");
        // bset r0.5: low 0x5F, reg8 0xF0 = r0.
        let i = d(&[0xF05F]);
        assert_eq!(i.mnemonic, "bset");
        assert_eq!(i.operands, "r0.5");
        // Unknown low byte 0x83 (cmpi1 with op2=3) -> .inst width 2.
        let out = sweep(&w(0x0083), 0x1000, true);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
        // Truncated double-word form -> .inst width 2.
        let out = sweep(&w(0xF0E6), 0x1000, true);
        assert_eq!(out[0].mnemonic, ".inst");
        // Big-endian words decode identically with le=false.
        let out = sweep(&0x1200u16.to_be_bytes(), 0x1000, false);
        assert_eq!(out[0].mnemonic, "add");
        assert_eq!(out[0].bytes, 0x1200u16.to_be_bytes().to_vec());
        assert!(sweep(&[0x00], 0x1000, true).is_empty());
    }
}

mod xstormy16 {
    use decompilation_craft::isa::xstormy16::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn sweep_words(words: &[u16]) -> Vec<Instruction> {
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        sweep(&bytes, 0x1000, true)
    }

    fn one(word: u16) -> Instruction {
        sweep_words(&[word]).into_iter().next().unwrap()
    }

    fn two(w1: u16, w2: u16) -> Instruction {
        let out = sweep_words(&[w1, w2]);
        assert_eq!(out.len(), 1, "words {w1:04X} {w2:04X}");
        out.into_iter().next().unwrap()
    }

    #[test]
    fn system_and_nop_not_mov_alias() {
        // allinsn.d nop/ret vectors: nop is 0x0000, ret 0x0003.
        let i = one(0x0000);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("nop", InstrKind::Nop));
        assert_eq!(one(0x0003).mnemonic, "ret");
        assert_eq!(one(0x0003).kind, InstrKind::Ret);
        assert_eq!(one(0x0002).mnemonic, "iret");
        assert_eq!(one(0x0002).kind, InstrKind::Ret);
        assert_eq!(one(0x0005).mnemonic, "brk");
        assert_eq!(one(0x0008).mnemonic, "halt");
        assert_eq!(one(0x000a).mnemonic, "hold");
        assert_eq!(one(0x000b).mnemonic, "holdx");
        assert_eq!(one(0x000f).mnemonic, "reset");
        // mov r0,r0 (allinsn.d movgrgr: 00 46) is NOT nop.
        let i = one(0x4600);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "r0, r0")
        );
        // mul/div/sdiv/divlh/sdivlh are operand-less (implicit R0/R1/R2).
        assert_eq!(one(0x00d0).mnemonic, "mul");
        assert_eq!(one(0x00c0).mnemonic, "div");
        assert_eq!(one(0x00c8).mnemonic, "sdiv");
        assert_eq!(one(0x00e0).mnemonic, "divlh");
        assert_eq!(one(0x00e8).mnemonic, "sdivlh");
        assert_eq!(one(0x00d0).operands, "");
    }

    #[test]
    fn push_pop_inc_dec() {
        // push r15 / pop r12: allinsn.d pushgr 8f 00, popgr 9c 00.
        assert_eq!(
            (one(0x008f).mnemonic.as_str(), one(0x008f).operands.as_str()),
            ("push", "r15")
        );
        assert_eq!(
            (one(0x009c).mnemonic.as_str(), one(0x009c).operands.as_str()),
            ("pop", "r12")
        );
        // inc r15,#3: 3f 30; plain inc r0: 00 30; dec r0: 40 30.
        let i = one(0x303f);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("inc", "r15, #3")
        );
        assert_eq!(
            (one(0x3000).mnemonic.as_str(), one(0x3000).operands.as_str()),
            ("inc", "r0")
        );
        assert_eq!(
            (one(0x3040).mnemonic.as_str(), one(0x3040).operands.as_str()),
            ("dec", "r0")
        );
        let i = one(0x307f); // dec r15,#3: 7f 30
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("dec", "r15, #3")
        );
    }

    #[test]
    fn mov_immediates() {
        // mov r7,#0xff (movgrimm8: ff 2f), 2 bytes.
        let i = one(0x2fff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.bytes.len()),
            ("mov", "r7, #0xFF", 2)
        );
        // mov Rx,#0xff (movimm8: ff 47).
        let i = one(0x47ff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "Rx, #0xFF")
        );
        // mov r15,#0xffff (movgrimm16: 3f 31 ff ff), 4 bytes.
        let i = two(0x313f, 0xffff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.bytes.len()),
            ("mov", "r15, #0xFFFF", 4)
        );
        // mov.b r2,RxH (movhighgr: d2 30).
        let i = one(0x30d2);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.b", "r2, RxH")
        );
        // mov.w second word is consumed, sweep stays aligned after it.
        let out = sweep_words(&[0x313f, 0xffff, 0x0000]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].addr, 0x1004);
    }

    #[test]
    fn mov_memory_forms() {
        // mov.w r7,0xff (movlgrmem: ff 8f); mov.w 0x7fff,r7 (movhmemgr: ff bf).
        let i = one(0x8fff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "r7, 0xFF")
        );
        let i = one(0xbfff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "0x7FFF, r7")
        );
        // mov.b r0,(r0): 00 70; mov.w r7,(r15): f7 71.
        let i = one(0x7000);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.b", "r0, (r0)")
        );
        let i = one(0x71f7);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "r7, (r15)")
        );
        // Post-inc load and pre-dec store: 00 60, f7 6b (movgripredecgr r7).
        assert_eq!(one(0x6000).operands, "r0, (r0++)");
        let i = one(0x6bf7);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "(--r15), r7")
        );
        // Indexed: mov.w r7,(r15,-1): ff 71 ff 0f (imm12=-1 in word2).
        let i = two(0x71ff, 0x0fff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.bytes.len()),
            ("mov.w", "r7, (r15, -1)", 4)
        );
        // Far indexed: movf.w r4,(r12,r8,-2048): 8c 75 00 48.
        let i = two(0x758c, 0x4800);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("movf.w", "r4, (r12, r8, -0x800)")
        );
        // Direct-memory immediate: mov.w 0xff,#0xffff: ff 79 ff ff.
        let i = two(0x79ff, 0xffff);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "0xFF, #0xFFFF")
        );
    }

    #[test]
    fn alu_and_logical() {
        // and r15,r5: 5f 40; add r12,r7: 7c 49; sub r9,r15: f9 4d.
        assert_eq!(
            (one(0x405f).mnemonic.as_str(), one(0x405f).operands.as_str()),
            ("and", "r15, r5")
        );
        assert_eq!(
            (one(0x497c).mnemonic.as_str(), one(0x497c).operands.as_str()),
            ("add", "r12, r7")
        );
        assert_eq!(
            (one(0x4df9).mnemonic.as_str(), one(0x4df9).operands.as_str()),
            ("sub", "r9, r15")
        );
        // xor Rx,#0xd0: d0 45; add r10,#9 (imm4): 9a 51.
        assert_eq!(
            (one(0x45d0).mnemonic.as_str(), one(0x45d0).operands.as_str()),
            ("xor", "Rx, #0xD0")
        );
        assert_eq!(
            (one(0x519a).mnemonic.as_str(), one(0x519a).operands.as_str()),
            ("add", "r10, #9")
        );
        // and r10,#0x434d (imm16): 0a 31 4d 43.
        let i = two(0x310a, 0x434d);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.bytes.len()),
            ("and", "r10, #0x434D", 4)
        );
        // swpb r12: 8c 30; shl r2,r3: 32 3e.
        assert_eq!(
            (one(0x308c).mnemonic.as_str(), one(0x308c).operands.as_str()),
            ("swpb", "r12")
        );
        assert_eq!(
            (one(0x3e32).mnemonic.as_str(), one(0x3e32).operands.as_str()),
            ("shl", "r2, r3")
        );
    }

    #[test]
    fn jumps_calls_and_far() {
        // jmp r9,r15: 5f 00 (Rbj bit4=1 -> r9); call r8,r0: a0 00.
        let i = one(0x005f);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.kind),
            ("jmp", "r9, r15", InstrKind::Jump)
        );
        let i = one(0x00a0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.kind),
            ("call", "r8, r0", InstrKind::Call)
        );
        // br r12 / callr r1 (register, PC-relative at runtime: no target).
        let i = one(0x002c);
        assert_eq!(
            (i.mnemonic.as_str(), i.kind, i.target),
            ("br", InstrKind::Jump, None)
        );
        let i = one(0x0011);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("callr", InstrKind::Call));
        // br rel12a -2 bytes: fe 1f at 0x1000 targets itself.
        let i = one(0x1ffe);
        assert_eq!(
            (i.mnemonic.as_str(), i.target, i.kind),
            ("br", Some(0x1000), InstrKind::Jump)
        );
        // callr rel12a +0: 01 10 -> 0x1002.
        let i = one(0x1001);
        assert_eq!(
            (i.mnemonic.as_str(), i.target, i.kind),
            ("callr", Some(0x1002), InstrKind::Call)
        );
        // jmpf 0xa3c06d: 6d 02 c0 a3 (abs24 low byte first).
        let i = two(0x026d, 0xa3c0);
        assert_eq!(
            (
                i.mnemonic.as_str(),
                i.operands.as_str(),
                i.target,
                i.kind,
                i.bytes.len()
            ),
            ("jmpf", "0xA3C06D", Some(0xa3c06d), InstrKind::Jump, 4)
        );
        // callf 0xceb256: 56 01 b2 ce.
        let i = two(0x0156, 0xceb2);
        assert_eq!(
            (i.mnemonic.as_str(), i.target, i.kind),
            ("callf", Some(0xceb256), InstrKind::Call)
        );
        // icallf 0xffff ff: ff 03 ff ff.
        let i = two(0x03ff, 0xffff);
        assert_eq!((i.mnemonic.as_str(), i.target), ("icallf", Some(0xffffff)));
    }

    #[test]
    fn conditional_and_bit_branches() {
        // bge +0 rel8-2: 00 d0 at 0x1000 -> 0x1002.
        let i = one(0xd000);
        assert_eq!(
            (i.mnemonic.as_str(), i.target, i.kind),
            ("bge", Some(0x1002), InstrKind::CondJump)
        );
        // bz -1 rel8-2: ff df -> 0x1001.
        let i = one(0xdfff);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bz", Some(0x1001)));
        // bge r0,r0 rel12=0: 00 0d 00 00 -> pc+4.
        let i = two(0x0d00, 0x0000);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.target),
            ("bge", "r0, r0, 0x1004", Some(0x1004))
        );
        // bz r7,#0xff rel12=-1: ff 2e ff ff -> 0x1003.
        let i = two(0x2eff, 0xffff);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bz", Some(0x1003)));
        // bpl Rx,#0x8000 rel8=-128: 80 c8 00 80 -> 0xf84.
        let i = two(0xc880, 0x8000);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str(), i.target),
            ("bpl", "Rx, #0x8000, 0xF84", Some(0xf84))
        );
        // bp r0,#12 rel12=1075: c0 05 33 04 -> 0x1437.
        let i = two(0x05c0, 0x0433);
        assert_eq!(
            (i.mnemonic.as_str(), i.target, i.kind),
            ("bp", Some(0x1437), InstrKind::CondJump)
        );
        // bn 0xff,#7 rel12=-1 (memory bit test): ff 7c ff 7f -> 0x1003.
        let i = two(0x7cff, 0x7fff);
        assert_eq!((i.mnemonic.as_str(), i.target), ("bn", Some(0x1003)));
    }

    #[test]
    fn bit_set_clear() {
        // set1 r6,#10: a6 09; clr1 r15,r0: 0f 0a.
        assert_eq!(
            (one(0x09a6).mnemonic.as_str(), one(0x09a6).operands.as_str()),
            ("set1", "r6, #0xA")
        );
        assert_eq!(
            (one(0x0a0f).mnemonic.as_str(), one(0x0a0f).operands.as_str()),
            ("clr1", "r15, r0")
        );
        // set1 0xff,#7 (low mem): ff ef; clr1 0x7fff,#7 (high mem): ff fe.
        assert_eq!(
            (one(0xefff).mnemonic.as_str(), one(0xefff).operands.as_str()),
            ("set1", "0xFF, #7")
        );
        assert_eq!(
            (one(0xfeff).mnemonic.as_str(), one(0xfeff).operands.as_str()),
            ("clr1", "0x7FFF, #7")
        );
    }

    #[test]
    fn unknown_truncated_and_endian() {
        // Reserved 0x0004 and the unused syscall slot 0x0001 stay .inst/2.
        for w in [0x0004u16, 0x0001, 0x3400] {
            let i = one(w);
            assert_eq!(
                (i.mnemonic.as_str(), i.bytes.len()),
                (".inst", 2),
                "{w:04X}"
            );
        }
        // Truncated 32-bit jmpf: lone first word is .inst width 2.
        let out = sweep(&[0x6d, 0x02], 0x1000, true);
        assert_eq!(
            (out.len(), out[0].mnemonic.as_str(), out[0].bytes.len()),
            (1, ".inst", 2)
        );
        // Big-endian word read when le=false (target itself is LE-only).
        let out = sweep(&0x4600u16.to_be_bytes(), 0x1000, false);
        assert_eq!(
            (out[0].mnemonic.as_str(), out[0].operands.as_str()),
            ("mov", "r0, r0")
        );
        // Lone trailing byte and empty input do not panic.
        let out = sweep(&[0x01], 0x1000, true);
        assert_eq!((out.len(), out[0].bytes.len()), (1, 1));
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod xtensa {
    use decompilation_craft::isa::xtensa::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d24(w: u32) -> Instruction {
        sweep(&le24(w), 0x1000, true).into_iter().next().unwrap()
    }
    fn d16(h: u32) -> Instruction {
        sweep(&(h as u16).to_le_bytes(), 0x1000, true)
            .into_iter()
            .next()
            .unwrap()
    }
    fn le24(w: u32) -> Vec<u8> {
        w.to_le_bytes()[0..3].to_vec()
    }

    #[test]
    fn entry_and_immediates() {
        // entry: low byte 0x36, imm12 = framesize/8 = 4 -> 32 bytes.
        let i = d24(0x0000_4136);
        assert_eq!(i.mnemonic, "entry");
        assert_eq!(i.operands, "a1, 0x20");
        assert_eq!(i.kind, InstrKind::Normal);
        // movi a2,-1: imm12=0xFFF split imm8=0xFF, s=0xF, r=10.
        let i = d24(0xffaf_22);
        assert_eq!(i.mnemonic, "movi");
        assert_eq!(i.operands, "a2, -1");
        let i = d24(0x05a0_22);
        assert_eq!(i.operands, "a2, 5");
        // addi a2,a1,-8: r=12, imm8=0xF8.
        let i = d24(0xf8c1_22);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "a2, a1, -8");
        // addmi a2,a1,256: r=13, imm8=1 << 8.
        let i = d24(0x01d1_22);
        assert_eq!(i.mnemonic, "addmi");
        assert_eq!(i.operands, "a2, a1, 0x100");
    }

    #[test]
    fn alu_and_shifts() {
        // add a2,a1,a3: op2=8; sub op2=12; and op2=0; xor op2=3.
        let i = d24(0x8021_30);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a2, a1, a3");
        assert_eq!(d24(0xc021_30).mnemonic, "sub");
        assert_eq!(d24(0x0021_30).mnemonic, "and");
        assert_eq!(d24(0x3021_30).mnemonic, "xor");
        // or a2,a1,a3; mov when s == t (or-alias).
        assert_eq!(d24(0x2021_30).mnemonic, "or");
        let i = d24(0x2021_10);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "a2, a1");
        assert_eq!(d24(0x6020_20).mnemonic, "neg");
        assert_eq!(d24(0x6021_20).mnemonic, "abs");
        assert_eq!(d24(0xd121_30).mnemonic, "mul16s");
        assert_eq!(d24(0x4321_30).mnemonic, "min");
        // slli a2,a1,3: stored = 32-3 = 29 (bit20=1, s field=13).
        let i = d24(0x112d_10);
        assert_eq!(i.mnemonic, "slli");
        assert_eq!(i.operands, "a2, a1, 3");
        // srli a2,a1,5: imm4 in s field.
        let i = d24(0x4125_10);
        assert_eq!(i.mnemonic, "srli");
        assert_eq!(i.operands, "a2, a1, 5");
        // srai a2,a1,3: sa4=0, s field=3.
        let i = d24(0x2123_10);
        assert_eq!(i.mnemonic, "srai");
        assert_eq!(i.operands, "a2, a1, 3");
        // sext a2,a1,7: t field = 0 -> bit 7.
        let i = d24(0x2321_00);
        assert_eq!(i.mnemonic, "sext");
        assert_eq!(i.operands, "a2, a1, 7");
        // extui a2,a1,3,8: width-1=7 at bits 23-20, shift=3 in s.
        let i = d24(0x7423_10);
        assert_eq!(i.mnemonic, "extui");
        assert_eq!(i.operands, "a2, a1, 3, 8");
    }

    #[test]
    fn mem_and_literal() {
        // l32i a2,a1,8: r=2, imm8=2 (scaled x4).
        let i = d24(0x0221_22);
        assert_eq!(i.mnemonic, "l32i");
        assert_eq!(i.operands, "a2, a1, 8");
        // s32i a2,a1,8: r=6.
        let i = d24(0x0261_22);
        assert_eq!(i.mnemonic, "s32i");
        assert_eq!(i.operands, "a2, a1, 8");
        assert_eq!(d24(0x0201_22).mnemonic, "l8ui");
        // l32r a2, imm16=-4: literal at ((0x1000+3)&!3) - 16 = 0xFF0.
        let i = d24(0xfffc_21);
        assert_eq!(i.mnemonic, "l32r");
        assert_eq!(i.rip_target, Some(0xff0));
        assert_eq!(i.target, None);
    }

    #[test]
    fn branches_and_calls() {
        // beqz a2,+8: BRI12 imm12=8, bits7-4=0001.
        let i = d24(0x0000_8216);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x100c));
        assert_eq!(i.operands, "a2, 0x100C");
        // bnez a2,-4: imm12=0xFFC, bits7-4=0101 -> target = pc itself.
        let i = d24(0xffc2_56);
        assert_eq!(i.mnemonic, "bnez");
        assert_eq!(i.target, Some(0x1000));
        // beqi a3, 8 (b4const[8]=8), -8: t=2, r=8, imm8=0xF8.
        let i = d24(0xf883_26);
        assert_eq!(i.mnemonic, "beqi");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0xffc));
        assert_eq!(i.operands, "a3, 8, 0xFFC");
        // bnei a3,-1 (b4const[0]), +16: t=6, r=0, imm8=16.
        let i = d24(0x1003_66);
        assert_eq!(i.mnemonic, "bnei");
        assert_eq!(i.operands, "a3, -1, 0x1014");
        // beq a1,a2,+8: op0=7, r=1, s=1, t=2, imm8=8.
        let i = d24(0x0008_1127);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x100c));
        assert_eq!(i.operands, "a1, a2, 0x100C");
    }

    #[test]
    fn jumps_calls_returns() {
        // j +16: offset18=16 at bits 23-6, low bits 000110.
        let i = d24(0x0000_0406);
        assert_eq!(i.mnemonic, "j");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1014));
        // call8 +32: offset field 8 (x4), n=2 at bits 5-4, op0=5.
        let i = d24(0x0000_0225);
        assert_eq!(i.mnemonic, "call8");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1024));
        // call0 at pc (offset -4 in word units = -1 field).
        let i = d24(0x00ff_ffc5);
        assert_eq!(i.mnemonic, "call0");
        assert_eq!(i.target, Some(0x1000));
        // retw / ret / callx8 / jx.
        let i = d24(0x0000_0090);
        assert_eq!(i.mnemonic, "retw");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = d24(0x0000_0080);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        let i = d24(0x0000_02e0);
        assert_eq!(i.mnemonic, "callx8");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "a2");
        let i = d24(0x0000_01a0);
        assert_eq!(i.mnemonic, "jx");
        assert_eq!(i.kind, InstrKind::Jump);
        // nop / memw barriers.
        let i = d24(0x0020_f0);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(d24(0x0020_c0).mnemonic, "memw");
    }

    #[test]
    fn narrow() {
        // l32i.n a2,a1,8: imm4=2, op0=8.
        let i = d16(0x2128);
        assert_eq!(i.mnemonic, "l32i.n");
        assert_eq!(i.operands, "a2, a1, 8");
        let i = d16(0x2129);
        assert_eq!(i.mnemonic, "s32i.n");
        // add.n a2,a1,a3.
        let i = d16(0x213a);
        assert_eq!(i.mnemonic, "add.n");
        assert_eq!(i.operands, "a2, a1, a3");
        // addi.n: field 15 -> 15; field 0 -> -1.
        let i = d16(0x21fb);
        assert_eq!(i.operands, "a2, a1, 0xF");
        let i = d16(0x210b);
        assert_eq!(i.operands, "a2, a1, -1");
        // movi.n a2,5 (raw7=5) and a2,-32 (raw7=96, sign trick).
        let i = d16(0x520c);
        assert_eq!(i.mnemonic, "movi.n");
        assert_eq!(i.operands, "a2, 5");
        let i = d16(0x026c);
        assert_eq!(i.operands, "a2, -0x20");
        // beqz.n a2,+8 (imm6=8, forward only).
        let i = d16(0x828c);
        assert_eq!(i.mnemonic, "beqz.n");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x100c));
        // bnez.n a2,+4.
        let i = d16(0x42cc);
        assert_eq!(i.mnemonic, "bnez.n");
        assert_eq!(i.target, Some(0x1008));
        // mov.n a2,a1; ret.n; retw.n; nop.n; ill.n; break.n 3.
        let i = d16(0x012d);
        assert_eq!(i.mnemonic, "mov.n");
        assert_eq!(i.operands, "a2, a1");
        assert_eq!(d16(0xf00d).mnemonic, "ret.n");
        assert_eq!(d16(0xf00d).kind, InstrKind::Ret);
        assert_eq!(d16(0xf01d).mnemonic, "retw.n");
        assert_eq!(d16(0xf01d).kind, InstrKind::Ret);
        assert_eq!(d16(0xf03d).kind, InstrKind::Nop);
        assert_eq!(d16(0xf06d).mnemonic, "ill.n");
        let i = d16(0xf32d);
        assert_eq!(i.mnemonic, "break.n");
        assert_eq!(i.operands, "3");
    }

    #[test]
    fn sweep_lengths_and_fallbacks() {
        // Stream: entry (3) + movi.n (2) + retw (3) stays aligned.
        let mut bytes = le24(0x0000_4136);
        bytes.extend(0x520c_u16.to_le_bytes());
        bytes.extend(le24(0x0000_0090));
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 3);
        assert_eq!(ins[0].mnemonic, "entry");
        assert_eq!(ins[1].mnemonic, "movi.n");
        assert_eq!(ins[1].addr, 0x1003);
        assert_eq!(ins[2].mnemonic, "retw");
        assert_eq!(ins[2].addr, 0x1005);
        // Unknown 24-bit form (op0=0, op2=15): .inst width 3.
        let ins = sweep(&le24(0xf000_00), 0x1000, true);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 3);
        // Reserved op0=15: .inst at minimum unit (2 bytes, see header).
        let ins = sweep(&le24(0x0000_000f), 0x1000, true);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 2);
        // BE: reversed bytes decode the same logical word.
        let mut be_bytes = le24(0x0000_4136);
        be_bytes.reverse();
        let ins = sweep(&be_bytes, 0x1000, false);
        assert_eq!(ins[0].mnemonic, "entry");
        assert_eq!(ins[0].bytes, be_bytes);
        // Bounds: empty/lone byte yield nothing; dangling pair is .inst.
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0x36], 0x1000, true).is_empty());
        let ins = sweep(&[0x36, 0x41], 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 2);
    }
}

mod z8k {
    use decompilation_craft::isa::z8k::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn decode(bytes: &[u8], addr: u64, le: bool) -> Option<(Instruction, usize)> {
        sweep(bytes, addr, le)
            .into_iter()
            .next()
            .filter(|i| i.mnemonic != ".inst")
            .map(|i| {
                let n = i.bytes.len();
                (i, n)
            })
    }

    fn d(word: u16) -> Instruction {
        decode(&word.to_be_bytes(), 0x1000, false).unwrap().0
    }
    fn d2(w: u16, ext: u16) -> Instruction {
        let b = [w.to_be_bytes(), ext.to_be_bytes()].concat();
        decode(&b, 0x1000, false).unwrap().0
    }

    #[test]
    fn common_z8k() {
        // add r3,r2: 1000 0001 0010 0011
        let i = d(0x8123);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r3, r2");
        // addb rh3,rh2: 1000 0000 0010 0011
        let i = d(0x8023);
        assert_eq!(i.mnemonic, "addb");
        assert_eq!(i.operands, "rh3, rh2");
        // add r3,@r2: 0000 0001 0010 0011
        let i = d(0x0123);
        assert_eq!(i.operands, "r3, @r2");
        // add r3,#0x1234: 0000 0001 0000 0011 + imm16
        let i = d2(0x0103, 0x1234);
        assert_eq!(i.operands, "r3, #0x1234");
        assert_eq!(i.bytes.len(), 4);
        // add r3,0x2000(r2): 0100 0001 0010 0011 + addr16
        let i = d2(0x4123, 0x2000);
        assert_eq!(i.operands, "r3, 0x2000(r2)");
        // cp byte form: 1000 1010 0010 0011 = cpb rh3,rh2
        let i = d(0x8A23);
        assert_eq!(i.mnemonic, "cpb");
        // ld r3,r2: 1010 0001 0010 0011
        let i = d(0xA123);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "r3, r2");
        // ldb rh3,#0x42 (short): 1100 0011 01000010
        let i = d(0xC342);
        assert_eq!(i.mnemonic, "ldb");
        assert_eq!(i.operands, "rh3, #0x42");
        assert_eq!(i.bytes.len(), 2);
        // inc r3,#3 (imm4m1=2): 1010 1001 0011 0010
        let i = d(0xA932);
        assert_eq!(i.mnemonic, "inc");
        assert_eq!(i.operands, "r3, #3");
        // jr eq,+2 words: 1110 0110 00000010 -> pc+2+4
        let i = d(0xE602);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::CondJump);
        // djnz r3,-1 word: 1111 0011 10000001 -> pc+2-2
        let i = d(0xF381);
        assert_eq!(i.mnemonic, "djnz");
        assert_eq!(i.target, Some(0x1000));
        // jp eq,0x2000: 0101 1110 0000 0110 + addr16
        let i = d2(0x5E06, 0x2000);
        assert_eq!(i.mnemonic, "jp");
        assert_eq!(i.target, Some(0x2000));
        // call @r3: 0001 1111 0011 0000
        let i = d(0x1F30);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.operands, "@r3");
        assert_eq!(i.kind, InstrKind::Call);
        // ret t: 1001 1110 0000 1000
        let i = d(0x9E08);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.operands, "t");
        assert_eq!(i.kind, InstrKind::Ret);
        // push @r3,r2: 1001 0011 0011 0010
        let i = d(0x9332);
        assert_eq!(i.mnemonic, "push");
        assert_eq!(i.operands, "@r3, r2");
        // pop r3,@r2: 1001 0111 0010 0011
        let i = d(0x9723);
        assert_eq!(i.mnemonic, "pop");
        assert_eq!(i.operands, "r3, @r2");
        // addl rr4,rr2: 1001 0110 0010 0100
        let i = d(0x9624);
        assert_eq!(i.mnemonic, "addl");
        assert_eq!(i.operands, "rr4, rr2");
    }

    #[test]
    fn sweep_be_and_inst() {
        let all = sweep(&[0x81, 0x23, 0xA9, 0x32], 0x1000, false);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, "add");
        assert_eq!(all[1].mnemonic, "inc");
        // ldr-family word outside subset stays .inst, width 2
        let all = sweep(&[0x31, 0x03], 0x1000, false);
        assert_eq!(all[0].mnemonic, ".inst");
        assert_eq!(all[0].bytes.len(), 2);
    }
}

// --- a-m migration (arc..microblaze) ---

mod arc_tests {
    use decompilation_craft::isa::arc::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d32(w: u32) -> Instruction {
        decode32(w, 0x1000, None).unwrap()
    }
    fn d32l(w: u32, limm: u32) -> Instruction {
        decode32(w, 0x1000, Some(limm)).unwrap()
    }
    fn d16(h: u32) -> Instruction {
        decode16(h, 0x1000).unwrap()
    }
    /// ARC LE memory bytes for a logical word: high half LE, low half LE.
    fn mem32(w: u32) -> Vec<u8> {
        let mut v = ((w >> 16) as u16).to_le_bytes().to_vec();
        v.extend((w as u16).to_le_bytes());
        v
    }

    #[test]
    fn nop_brk_sleep_seti() {
        // nop: 00100110010010100111000000000000 = mov 0,0 (ZA form), tbl.
        let i = d32(0x264a_7000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // brk: exact tbl word 0x256F003F.
        assert_eq!(d32(0x256f_003f).mnemonic, "brk");
        // sleep r2: 00100001001011110000CCCCCC111111 with C=2.
        let i = d32(0x212f_00bf);
        assert_eq!(i.mnemonic, "sleep");
        assert_eq!(i.operands, "r2");
        // sleep u6 form (mode 01), u6 = 0.
        let i = d32(0x216f_003f);
        assert_eq!(i.mnemonic, "sleep");
        assert_eq!(i.operands, "0");
        assert_eq!(d32(0x266f_003f).mnemonic, "seti");
        assert_eq!(d16(0x78e0).mnemonic, "nop_s");
        assert_eq!(d16(0x78e0).kind, InstrKind::Nop);
    }

    #[test]
    fn alu_reg_u6_s12() {
        // add<.f> a,b,c 00100bbb00000000FBBBCCCCCCAAAAAA: r1,r2,r3.
        let i = d32(0x2200_00c1);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3");
        let i = d32(0x2200_80c1); // F=1
        assert_eq!(i.mnemonic, "add.f");
        // and subop 000100, or 000101, bxor 00010010, rsub 00001110.
        assert_eq!(d32(0x2204_00c1).mnemonic, "and");
        assert_eq!(d32(0x2205_00c1).mnemonic, "or");
        assert_eq!(d32(0x2212_00c1).mnemonic, "bxor");
        let i = d32(0x220e_00c1);
        assert_eq!(i.mnemonic, "rsub");
        assert_eq!(i.operands, "r1, r2, r3");
        // add<.f> a,b,u6: mode 01, u6=5.
        let i = d32(0x2240_0141);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, 5");
        // add<.f> b,b,s12: mode 10, s12=-1 (split 111111/111111).
        let i = d32(0x2280_0fff);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r2, r2, -1");
        // cc two-operand form: mode 11, bit15=F, C=3, cc=1 (eq), B=2.
        let i = d32(0x22c0_80c1);
        assert_eq!(i.mnemonic, "add.f.eq");
        assert_eq!(i.operands, "r2, r2, r3");
        assert_eq!(i.kind, InstrKind::Normal);
    }

    #[test]
    fn mov_cmp_flag() {
        // mov b,c: subop 00001010, dest=B=2, src=C=3.
        let i = d32(0x220a_00c0);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r2, r3");
        // mov b,u6: mode 01.
        let i = d32(0x224a_0140);
        assert_eq!(i.operands, "r2, 5");
        // mov b,s12 (mode 10), s12 = 4: low6=4 at bits 11-6, high6=0.
        let i = d32(0x228a_0100);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r2, 4");
        // cmp b,c: subop 00001100 with bit15 fixed 1.
        let i = d32(0x220c_80c0);
        assert_eq!(i.mnemonic, "cmp");
        assert_eq!(i.operands, "r2, r3");
        assert!(decode32(0x220c_00c0, 0x1000, None).is_none());
        // flag c: subop 00101001 (mode 00), C=3.
        let i = d32(0x2029_00c0);
        assert_eq!(i.mnemonic, "flag");
        assert_eq!(i.operands, "r3");
        // flag u6 form (mode 01): u6=7.
        let i = d32(0x2069_01c0);
        assert_eq!(i.operands, "7");
    }

    #[test]
    fn shifts_three_operand() {
        // Major-5 SHFT2 asl a,b,c 00101bbbMM000000FBBBCCCCCCAAAAAA
        // (MM = mode): asl r0,r1,r2 (gas arc/asl.d word 0x29000080).
        let i = d32(0x2900_0080);
        assert_eq!(i.mnemonic, "asl");
        assert_eq!(i.operands, "r0, r1, r2");
        // lsr a,b,u6: mode 01, subop 1 (gas arc/lsr.d word 0x29410000).
        let i = d32(0x2941_0000);
        assert_eq!(i.mnemonic, "lsr");
        assert_eq!(i.operands, "r0, r1, 0");
        // asr<.f> a,b,c: subop 2, F=1 (tbl 0x28020000 | F | fields).
        let i = d32(0x2902_8080);
        assert_eq!(i.mnemonic, "asr.f");
        assert_eq!(i.operands, "r0, r1, r2");
        // asl b,b,s12: mode 10, dest = B = 2, s12 = 4 (low6 at bits 11-6).
        let i = d32(0x2a80_0100);
        assert_eq!(i.mnemonic, "asl");
        assert_eq!(i.operands, "r2, r2, 4");
        // asl<.cc> b,b,c: mode 11, bit5=0, cc=1 (eq), B=C-dest 6, C=8
        // (gas arc/asl.d word 0x2EC00201).
        let i = d32(0x2ec0_0201);
        assert_eq!(i.mnemonic, "asl.eq");
        assert_eq!(i.operands, "r6, r6, r8");
        // asl a,b,limm: mode 00, subop 0, C=62 (gas word 0x29000F80).
        let w = 0x2900_0f80;
        assert!(needs_limm(w));
        let i = d32l(w, 0x100);
        assert_eq!(i.mnemonic, "asl");
        assert_eq!(i.operands, "r0, r1, 0x100");
        // Sweep decodes the major-5 word at width 4.
        let ins = sweep(&mem32(0x2900_0080), 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "asl");
        assert_eq!(ins[0].bytes.len(), 4);
    }

    #[test]
    fn shifts_sop_two_operand() {
        // Major-4 SOP asl<.f> b,c: subop 0x2F, selector 0 in bits 5-0,
        // B=2, C=3 (tbl 0x202F0000 with fields filled in).
        let i = d32(0x222f_00c0);
        assert_eq!(i.mnemonic, "asl");
        assert_eq!(i.operands, "r2, r3");
        // lsr<.f> b,u6: mode 01, selector 2, F=1, u6=5.
        let i = d32(0x226f_8142);
        assert_eq!(i.mnemonic, "lsr.f");
        assert_eq!(i.operands, "r2, 5");
        // ror b,c: selector 3, same fields as the asl word.
        let i = d32(0x222f_00c3);
        assert_eq!(i.mnemonic, "ror");
        assert_eq!(i.operands, "r2, r3");
        // sexb b,c: selector 5 in the same SOP table.
        let i = d32(0x222f_00c5);
        assert_eq!(i.mnemonic, "sexb");
        assert_eq!(i.operands, "r2, r3");
        // rrc 0,limm: B=62 (ZA dest), C=62, selector 4 (tbl 0x262F7F84).
        let w = 0x262f_7f84;
        assert!(needs_limm(w));
        let i = d32l(w, 7);
        assert_eq!(i.mnemonic, "rrc");
        assert_eq!(i.operands, "0, 7");
    }

    #[test]
    fn sr_lr_auxreg() {
        // lr b,[aux]: subop 0x2A mode 00, B=2, aux = C field = 0x3C
        // (tbl 0x202A0000 with fields filled in).
        let i = d32(0x222a_0f00);
        assert_eq!(i.mnemonic, "lr");
        assert_eq!(i.operands, "r2, [0x3C]");
        // lr b,u6-aux: mode 01, aux = u6 = 5.
        let i = d32(0x226a_0140);
        assert_eq!(i.mnemonic, "lr");
        assert_eq!(i.operands, "r2, [5]");
        // sr b,[aux]: subop 0x2B mode 00, B=2 (source), aux = C = 0xA.
        let i = d32(0x222b_0280);
        assert_eq!(i.mnemonic, "sr");
        assert_eq!(i.operands, "r2, [0xA]");
        // sr b,limm-aux: mode 00 with C=62, aux is the following word.
        let w = 0x222b_0f80;
        assert!(needs_limm(w));
        let i = d32l(w, 0x10);
        assert_eq!(i.mnemonic, "sr");
        assert_eq!(i.operands, "r2, [0x10]");
        // sr limm,u6-aux: mode 01 with B=62, source is the limm word.
        let w = 0x266b_70c0;
        assert!(needs_limm(w));
        let i = d32l(w, 0x123);
        assert_eq!(i.mnemonic, "sr");
        assert_eq!(i.operands, "0x123, [3]");
        // lr 0,limm-aux: B=62 is the ZA destination, aux is the limm.
        let w = 0x262a_7f80;
        assert!(needs_limm(w));
        let i = d32l(w, 7);
        assert_eq!(i.mnemonic, "lr");
        assert_eq!(i.operands, "0, [7]");
    }

    #[test]
    fn lp_forms() {
        // lp s13: subop 0x28 mode 10, SIMM13_A16_20 = 0x39<<1 = 114
        // (gas arc/lp.d word 0x20A80E40 at addr 0 -> target 0x72).
        let i = d32(0x20a8_0e40);
        assert_eq!(i.mnemonic, "lp");
        assert_eq!(i.operands, "0x1072");
        assert_eq!(i.kind, InstrKind::Normal);
        assert_eq!(i.target, Some(0x1072));
        // lp u7: mode 01, UIMM7_A16_20 = field 4 << 1 = 8.
        let i = d32(0x2068_0100);
        assert_eq!(i.mnemonic, "lp");
        assert_eq!(i.target, Some(0x1008));
        // lp.ne u7: mode 11, bit5=1, cc=2 (ne), field 0x2F<<1 = 94
        // (gas arc/lp.d word 0x20E80BE2).
        let i = d32(0x20e8_0be2);
        assert_eq!(i.mnemonic, "lp.ne");
        assert_eq!(i.target, Some(0x105e));
        // lp s13 = -2: bits 11-6 and 5-0 all set (13-bit sign field;
        // bit 0 of the byte offset is always clear).
        let i = d32(0x20a8_0fff);
        assert_eq!(i.mnemonic, "lp");
        assert_eq!(i.target, Some(0xffe));
    }

    #[test]
    fn limm_consumption() {
        // mov b,limm: mode 00, B=2, C=62 (111110) -> following word.
        let w = 0x220a_0f80;
        assert!(needs_limm(w));
        let i = d32l(w, 0x1234_5678);
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.operands, "r2, 0x12345678");
        // add a,b,limm: A=1, C=62.
        let w = 0x2200_0f81;
        assert!(needs_limm(w));
        let i = d32l(w, 0xdead_beef);
        assert_eq!(i.operands, "r1, r2, -0x21524111");
        // Sweep consumes both words (8 bytes) in LE middle-endian order.
        let mut bytes = mem32(0x220a_0f80);
        bytes.extend(mem32(0x1234_5678));
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "mov");
        assert_eq!(ins[0].bytes.len(), 8);
        // Truncated limm at buffer end: .inst width 4.
        let ins = sweep(&mem32(0x220a_0f80), 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 4);
    }

    #[test]
    fn branches() {
        // b.eq s21=+8: low10=4 at bits 26-17, cc=1 at bits 4-0.
        let i = d32(0x0008_0001);
        assert_eq!(i.mnemonic, "b.eq");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1008));
        // b s25=-4 (bit16=1): fields 0x3FE/0x3FF/0xF per SIMM25_A16_5 insert.
        let i = d32(0x07fd_ffcf);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0xffc));
        // b.d s25=+8: delay bit 5 set.
        let i = d32(0x0009_0020);
        assert_eq!(i.mnemonic, "b.d");
        assert_eq!(i.target, Some(0x1008));
        // bl s25(A32)=+0x1000: bit17=1, high field 2 at bits 15-6.
        let i = d32(0x0802_0080);
        assert_eq!(i.mnemonic, "bl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x2000));
        // bl.cc: bit17=0, cc=2 (ne), A32 s21=+8 (field differs from A16).
        let i = d32(0x0808_0002);
        assert_eq!(i.mnemonic, "bl.ne");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1008));
    }

    #[test]
    fn jumps() {
        // j [blink]: subop 0x20 mode 00, C=31 (tbl exact 0x202007C0).
        let i = d32(0x2020_07c0);
        assert_eq!(i.mnemonic, "j");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "[blink]");
        // jl [r2]: subop 0x22, C=2.
        let i = d32(0x2022_0080);
        assert_eq!(i.mnemonic, "jl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "[r2]");
        // jl s12 (mode 10): s12=+8 -> PC-relative target.
        let i = d32(0x20a2_0200);
        assert_eq!(i.mnemonic, "jl");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1008));
        // j.d [r2]: subop 0x21.
        let i = d32(0x2021_0080);
        assert_eq!(i.mnemonic, "j.d");
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn loads_stores() {
        // ld a,[b,s9]: major 00010, B=2, imm9=4, ZZ=00 (word), A=1.
        let i = d32(0x1204_0001);
        assert_eq!(i.mnemonic, "ld.w");
        assert_eq!(i.operands, "r1, [r2, 4]");
        // ld.b r1,[sp]: B=28 (low 4, high 3), ZZ=01.
        let i = d32(0x1400_3081);
        assert_eq!(i.mnemonic, "ld.b");
        assert_eq!(i.operands, "r1, [sp]");
        // ld b,c-indexed form: bits 21-19=110, ZZ=00 at bits 18-17, C=3.
        let i = d32(0x2230_00c1);
        assert_eq!(i.mnemonic, "ld.w");
        assert_eq!(i.operands, "r1, [r2, r3]");
        // st.w r1,[r2,4]: major 00011, B=2 low bits at 26-24, C=1 at bits 11-6.
        let i = d32(0x1a04_0040);
        assert_eq!(i.mnemonic, "st.w");
        assert_eq!(i.operands, "r1, [r2, 4]");
        // st.h r0,[r0]: ZZ=10 at bits 2-1.
        let i = d32(0x1800_0004);
        assert_eq!(i.mnemonic, "st.h");
        assert_eq!(i.operands, "r0, [r0]");
        // ld a,[limm]: top byte 0x16, bits 14-12=111, ZZ=00, A=1, imm9=0.
        let w = 0x1600_7001;
        assert!(needs_limm(w));
        let i = d32l(w, 0x2000);
        assert_eq!(i.mnemonic, "ld.w");
        assert_eq!(i.operands, "r1, [0x2000]");
    }

    #[test]
    fn compressed() {
        // mov_s b,u8 11011bbb uuuuuuuu: b=2, imm=5.
        let i = d16(0xda05);
        assert_eq!(i.mnemonic, "mov_s");
        assert_eq!(i.operands, "r2, 5");
        // add_s sp,sp,u7: 11000000101uuuuu, u7 field 4 -> imm 16.
        let i = d16(0xc0a4);
        assert_eq!(i.mnemonic, "add_s");
        assert_eq!(i.operands, "sp, sp, 0x10");
        // add_s b,sp,u7: 11000bbb100uuuuu, b=1, field 2 -> imm 8.
        let i = d16(0xc182);
        assert_eq!(i.operands, "r1, sp, 8");
        // add_s c,b,u3 01101bbbccc00uuu: c=3,b=2,u3=5.
        let i = d16(0x6a65);
        assert_eq!(i.operands, "r3, r2, 5");
        // add_s a,b,c 01100bbbccc11aaa: a=1,b=2,c=3.
        let i = d16(0x6279);
        assert_eq!(i.operands, "r1, r2, r3");
        // ld_s a,b,c (bits 4-3 = 00), c=3 at bits 7-5.
        let i = d16(0x6261);
        assert_eq!(i.mnemonic, "ld_s");
        assert_eq!(i.operands, "r1, [r2, r3]");
        // b_s: 1111000 + simm9 field 2 -> +4 bytes.
        let i = d16(0xf002);
        assert_eq!(i.mnemonic, "b_s");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1004));
        // jli_s u10=1.
        let i = d16(0x5801);
        assert_eq!(i.mnemonic, "jli_s");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "1");
        // jl_s [r2]: 0x7840 | b=2<<8.
        let i = d16(0x7a40);
        assert_eq!(i.mnemonic, "jl_s");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "[r2]");
    }

    #[test]
    fn sweep_orders_and_fallbacks() {
        // LE stream: nop (32-bit) then mov_s (16-bit) keeps alignment.
        let mut bytes = mem32(0x264a_7000);
        bytes.extend(0xda05u16.to_le_bytes());
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, "nop");
        assert_eq!(ins[0].bytes, mem32(0x264a_7000));
        assert_eq!(ins[1].mnemonic, "mov_s");
        assert_eq!(ins[1].addr, 0x1004);
        // BE: plain big-endian words.
        let ins = sweep(&0x264a_7000u32.to_be_bytes(), 0x1000, false);
        assert_eq!(ins[0].mnemonic, "nop");
        let ins = sweep(&0xda05u16.to_be_bytes(), 0x1000, false);
        assert_eq!(ins[0].mnemonic, "mov_s");
        // Unknown major (00110, FP/DSP space): .inst width 4.
        let ins = sweep(&mem32(0x3000_0000), 0x1000, true);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 4);
        // Unknown 16-bit form (01110 high-reg group): .inst width 2.
        let ins = sweep(&0x7000u16.to_le_bytes(), 0x1000, true);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 2);
        // Bounds: empty and lone byte yield nothing; dangling halfword .inst.
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0x00], 0x1000, true).is_empty());
        assert_eq!(sweep(&[0x00, 0x70, 0x4a], 0x1000, true).len(), 1);
    }
}

mod cris_tests {
    use decompilation_craft::isa::cris::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Words are assembled from the cris-opc.c match/lose rows with the
    // operand fields filled in; each comment gives the derivation.
    fn d(words: &[u16]) -> Instruction {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        decode(&bytes, 0x1000, true).unwrap().0
    }

    #[test]
    fn system_words() {
        // NOP_OPCODE 0x050F (v0..10), NOP_OPCODE_V32 0x05B0.
        assert_eq!(d(&[0x050f]).mnemonic, "nop");
        assert_eq!(d(&[0x050f]).kind, InstrKind::Nop);
        assert_eq!(d(&[0x05b0]).mnemonic, "nop");
        // ei 0x25B0/0xDA4F, di 0x25F0/0xDA0F: exact words.
        assert_eq!(d(&[0x25b0]).mnemonic, "ei");
        assert_eq!(d(&[0x25f0]).mnemonic, "di");
        // setf: match 0x05B0 lose 0x0A40; flags low bit0=c, high bit3=m.
        let i = d(&[0x85b1]);
        assert_eq!(i.mnemonic, "setf");
        assert_eq!(i.operands, "cm");
        // clearf: match 0x05F0 lose 0x0A00; flags low bit1=v, high bit0=x.
        let i = d(&[0x15f2]);
        assert_eq!(i.mnemonic, "clearf");
        assert_eq!(i.operands, "vx");
        // break: match 0xE930 lose 0x16C0, C=3 in bits 3:0.
        let i = d(&[0xe933]);
        assert_eq!(i.mnemonic, "break");
        assert_eq!(i.operands, "3");
    }

    #[test]
    fn quick_immediates() {
        // moveq: 0x0240/0x0D80, i=-1 (bits 5:0 = 0x3F), R=5.
        let i = d(&[0x527f]);
        assert_eq!(i.mnemonic, "moveq");
        assert!(i.operands.contains("-1"), "{}", i.operands);
        assert!(i.operands.contains("r5"), "{}", i.operands);
        // addq: 0x0200/0x0DC0, I=63 unsigned, R=3.
        let i = d(&[0x323f]);
        assert_eq!(i.mnemonic, "addq");
        assert!(
            i.operands.contains("63") || i.operands.contains("0x3F"),
            "{}",
            i.operands
        );
        // subq: 0x0280/0x0D40, I=1, R=2. cmpq: 0x02C0/0x0D00, i=5, R=1.
        assert_eq!(d(&[0x2281]).mnemonic, "subq");
        assert_eq!(d(&[0x12c5]).mnemonic, "cmpq");
        // andq: 0x0300/0x0CC0, i=16, R=4.
        assert_eq!(d(&[0x4310]).mnemonic, "andq");
        // asrq: 0x03A0/0x0C40, c=2, R=7. lslq: 0x03C0/0x0C20, c=3, R=6.
        let i = d(&[0x73a2]);
        assert_eq!(i.mnemonic, "asrq");
        assert!(i.operands.contains('2'), "{}", i.operands);
        assert_eq!(d(&[0x63c3]).mnemonic, "lslq");
        // btstq: 0x0380/0x0C60, c=9, R=2.
        assert_eq!(d(&[0x2389]).mnemonic, "btstq");
    }

    #[test]
    fn register_forms() {
        // move.d r3,r5: 0x0640/0x0980, m=2, r=3, R=5.
        let i = d(&[0x5663]);
        assert_eq!(i.mnemonic, "move.d");
        assert_eq!(i.operands, "r3, r5");
        // move.b same with m=0; move.w m=1.
        assert_eq!(d(&[0x5643]).mnemonic, "move.b");
        assert_eq!(d(&[0x5653]).mnemonic, "move.w");
        // test.d r5: move row with R==r, taken by the "m D" test row.
        let i = d(&[0x5665]);
        assert_eq!(i.mnemonic, "test.d");
        assert_eq!(i.operands, "r5");
        // movu.w: 0x0440/0x0BA0, z=1 (.w), r=3, R=5.
        assert_eq!(d(&[0x5453]).mnemonic, "movu.w");
        // addu.b: 0x0400/0x0BE0, z=0. sub.d: 0x0680/0x0940, m=2.
        assert_eq!(d(&[0x5403]).mnemonic, "addu.b");
        assert_eq!(d(&[0x56a3]).mnemonic, "sub.d");
        // cmp.d 0x06C0/0x0900, and.d 0x0700/0x08C0, or.d 0x0740/0x0880.
        assert_eq!(d(&[0x56e3]).mnemonic, "cmp.d");
        assert_eq!(d(&[0x5723]).mnemonic, "and.d");
        assert_eq!(d(&[0x5763]).mnemonic, "or.d");
        // xor r3,r5: 0x07B0/0x0840, no size letter.
        let i = d(&[0x57b3]);
        assert_eq!(i.mnemonic, "xor");
        assert_eq!(i.operands, "r3, r5");
        // Shifts: lsl.d 0x04C0/0x0B00 m=2; lsr.b 0x07C0/0x0800 m=0;
        // asr.w 0x0780/0x0840 m=1.
        assert_eq!(d(&[0x54e3]).mnemonic, "lsl.d");
        assert_eq!(d(&[0x57c3]).mnemonic, "lsr.b");
        assert_eq!(d(&[0x5793]).mnemonic, "asr.w");
        // btst r1,r2: 0x04F0/0x0B00.
        let i = d(&[0x24f1]);
        assert_eq!(i.mnemonic, "btst");
        assert_eq!(i.operands, "r1, r2");
    }

    #[test]
    fn memory_forms() {
        // move.d [r3],r5: 0x0A40/0x0180, m=2, bit10=0, r=3, R=5.
        let i = d(&[0x5a63]);
        assert_eq!(i.mnemonic, "move.d");
        assert_eq!(i.operands, "[r3], r5");
        assert_eq!(i.bytes.len(), 2);
        // [r3+]: bit10 set.
        let i = d(&[0x5e63]);
        assert_eq!(i.operands, "[r3+], r5");
        // [pc+] move.d: low nibble 15, SIZE_FIELD mode 4 -> 4 extension
        // bytes (low word first): 0x56781234. Total 6 bytes.
        let i = d(&[0x5e6f, 0x1234, 0x5678]);
        assert_eq!(i.mnemonic, "move.d");
        assert_eq!(i.bytes.len(), 6);
        assert!(i.operands.contains("0x56781234"), "{}", i.operands);
        assert!(i.operands.contains("r5"), "{}", i.operands);
        // [pc+] move.b: mode 1 -> one extension word 0x00AB. 4 bytes.
        let i = d(&[0x5e4f, 0x00ab]);
        assert_eq!(i.mnemonic, "move.b");
        assert_eq!(i.bytes.len(), 4);
        assert!(i.operands.contains("0xAB"), "{}", i.operands);
        // movu.b [pc+]: 0x0840/0x03A0, z=0, bit10, low=15, ext 0x00AB.
        let i = d(&[0x5c4f, 0x00ab]);
        assert_eq!(i.mnemonic, "movu.b");
        assert_eq!(i.bytes.len(), 4);
        // cmps.b [pc+] signed: 0x08E0/0x0300 (bit5 in match = sign),
        // R=2, ext 0xFFFE = -2. Word 0x2CEF.
        let i = d(&[0x2cef, 0xfffe]);
        assert_eq!(i.mnemonic, "cmps.b");
        assert_eq!(i.bytes.len(), 4);
        assert!(i.operands.contains("-2"), "{}", i.operands);
        // Store move.w r5,[r3]: "move.m R,y" 0x0BC0/0x0000, m=1.
        let i = d(&[0x5bd3]);
        assert_eq!(i.mnemonic, "move.w");
        assert_eq!(i.operands, "r5, [r3]");
        // add.b [r3],r5: 0x0A00/0x01C0, m=0.
        let i = d(&[0x5a03]);
        assert_eq!(i.mnemonic, "add.b");
        assert_eq!(i.operands, "[r3], r5");
    }

    #[test]
    fn branches() {
        // Quick beq: CC_EQ=3 in bits 15:12, word offset +1 (byte 0x02).
        // Target = 0x1000 + 2 + 2 = 0x1004.
        let i = d(&[0x3002]);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x1004));
        assert_eq!(i.kind, InstrKind::CondJump);
        // Quick bne word offset -2 (byte 0xFD): 0x1000+2-4 = 0x0FFE.
        let i = d(&[0x20fd]);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0x0ffe));
        // Quick bgt (CC_GT=0xC) word offset +2 (byte 0x04): 0x1006.
        let i = d(&[0xc004]);
        assert_eq!(i.mnemonic, "bgt");
        assert_eq!(i.target, Some(0x1006));
        // Quick ba (CC_A=0xE), offset 0: 0x1002, unconditional.
        let i = d(&[0xe000]);
        assert_eq!(i.mnemonic, "ba");
        assert_eq!(i.target, Some(0x1002));
        assert_eq!(i.kind, InstrKind::Jump);
        // Zero word: bcc to next-but-one (binutils special case agrees).
        let i = d(&[0x0000]);
        assert_eq!(i.mnemonic, "bcc");
        assert_eq!(i.target, Some(0x1002));
        // Long beq: 0x3DFF pattern, disp16 +8: 0x1000+4+8 = 0x100C.
        let i = d(&[0x3dff, 0x0008]);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x100c));
        assert_eq!(i.bytes.len(), 4);
    }

    #[test]
    fn v32_dword_forms() {
        // ba dword: exact 0x0EBF (BA_DWORD_OPCODE), n=+0x40, bias 0.
        let i = d(&[0x0ebf, 0x0040, 0x0000]);
        assert_eq!(i.mnemonic, "ba");
        assert_eq!(i.target, Some(0x1040));
        assert_eq!(i.bytes.len(), 6);
        assert_eq!(i.kind, InstrKind::Jump);
        // bsr n: 0xBEBF/0x4140, n=+0x100.
        let i = d(&[0xbebf, 0x0100, 0x0000]);
        assert_eq!(i.mnemonic, "bsr");
        assert_eq!(i.target, Some(0x1100));
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.bytes.len(), 6);
        // jump N: exact 0x0DBF (JUMP_PC_INCR_OPCODE_V32), absolute.
        let i = d(&[0x0dbf, 0x2000, 0x0000]);
        assert_eq!(i.mnemonic, "jump");
        assert_eq!(i.target, Some(0x2000));
        assert_eq!(i.kind, InstrKind::Jump);
        // jsr N: 0xBDBF/0x4240, absolute 0x3000.
        let i = d(&[0xbdbf, 0x3000, 0x0000]);
        assert_eq!(i.mnemonic, "jsr");
        assert_eq!(i.target, Some(0x3000));
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn jumps() {
        // jump r9: 0x09B0/0xF640.
        let i = d(&[0x09b9]);
        assert_eq!(i.mnemonic, "jump");
        assert_eq!(i.operands, "r9");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        // jsr r4: 0xB9B0/0x4640.
        let i = d(&[0xb9b4]);
        assert_eq!(i.mnemonic, "jsr");
        assert_eq!(i.operands, "r4");
        assert_eq!(i.kind, InstrKind::Call);
        // jsrc r2 (v8..10 row): 0x39B0/0xC640.
        assert_eq!(d(&[0x39b2]).mnemonic, "jsrc");
        // jsr [pc+]: 0xB930/0x42C0 FIX_32 immediate 0x4000, 6 bytes.
        let i = d(&[0xbd3f, 0x4000, 0x0000]);
        assert_eq!(i.mnemonic, "jsr");
        assert_eq!(i.target, Some(0x4000));
        assert_eq!(i.bytes.len(), 6);
        // jump [r6]: 0x0930/0xF2C0, bit10=0.
        let i = d(&[0x0936]);
        assert_eq!(i.mnemonic, "jump");
        assert_eq!(i.operands, "[r6]");
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn movem_and_fallbacks() {
        // movem [pc+],r7: 0x0BB0/0x0040 FIX_32 ext 0x1111, 6 bytes.
        // Word = 0x7000 | 0x0BB0 | bit10 | 15 = 0x7FBF.
        let i = d(&[0x7fbf, 0x1111, 0x0000]);
        assert_eq!(i.mnemonic, "movem");
        assert_eq!(i.bytes.len(), 6);
        assert!(i.operands.contains("0x1111"), "{}", i.operands);
        assert!(i.operands.contains("r7"), "{}", i.operands);
        // Unknown word -> .inst one unit.
        let out = sweep(&[0xff, 0xff], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
        // Truncated [pc+] move (0x5E6F alone) -> .inst, not a 6-byte insn.
        let out = sweep(&[0x6f, 0x5e], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        // Big-endian read of the nop word.
        let out = sweep(&[0x05, 0x0f], 0x1000, false);
        assert_eq!(out[0].mnemonic, "nop");
        // Sweep advances past a 6-byte instruction to the next word.
        let bytes: Vec<u8> = [0x5e6fu16, 0x1234, 0x5678, 0xe000]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let out = sweep(&bytes, 0x2000, true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].bytes.len(), 6);
        assert_eq!(out[1].addr, 0x2006);
        assert_eq!(out[1].mnemonic, "ba");
    }
}

mod d10v_tests {
    use decompilation_craft::isa::d10v::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u16) -> Instruction {
        decode(word, 0x1000, &word.to_le_bytes()).unwrap()
    }

    #[test]
    fn alu_and_moves() {
        // add r3, r5: 0x0200 | 3<<5 | 5<<1 (RDST/RSRC fields).
        let i = d(0x026a);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r3, r5");
        // sub r1, r2: opcode 0x0000.
        let i = d(0x0024);
        assert_eq!(i.mnemonic, "sub");
        assert_eq!(i.operands, "r1, r2");
        // addi r3, 5: UNUM4S field stored raw (d10v-dis prints it raw).
        let i = d(0x026b);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r3, 5");
        // mv sp, r0: r15 prints as sp.
        let i = d(0x41e0);
        assert_eq!(i.mnemonic, "mv");
        assert_eq!(i.operands, "sp, r0");
        // ldi.s r2, -1: NUM4 signed field 0xf = -1.
        let i = d(0x405f);
        assert_eq!(i.mnemonic, "ldi.s");
        assert_eq!(i.operands, "r2, -1");
        // cmp r3, r4 (RSRC2, RSRC); mul r3, r4.
        let i = d(0x0668);
        assert_eq!(i.mnemonic, "cmp");
        assert_eq!(i.operands, "r3, r4");
        assert_eq!(d(0x2e68).mnemonic, "mul");
        // slli r3, 4 (UNUM4 raw field).
        let i = d(0x2269);
        assert_eq!(i.mnemonic, "slli");
        assert_eq!(i.operands, "r3, 4");
        // abs reg/acc unary forms.
        assert_eq!(d(0x4667).operands, "r3"); // abs (0x4607 form)
        assert_eq!(d(0x5707).operands, "a1"); // abs (0x5607 form)
    }

    #[test]
    fn accumulators() {
        // add a1, r6: ADST bit8=1, RSRCE bits4..1=6 (0x1201 form).
        let i = d(0x130d);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a1, r6");
        // add a0, a1: 0x1203 form, ASRC bit4=1.
        let i = d(0x1213);
        assert_eq!(i.operands, "a0, a1");
        // mac a1, r3, r2: ADST0 bit0=1 (0x2a00 form).
        let i = d(0x2a65);
        assert_eq!(i.mnemonic, "mac");
        assert_eq!(i.operands, "a1, r3, r2");
        // mvfaclo r3, a1 (0x1e02 form); mvtc r3, psw; mvfc r3, pc.
        let i = d(0x1e72);
        assert_eq!(i.mnemonic, "mvfaclo");
        assert_eq!(i.operands, "r3, a1");
        let i = d(0x5606);
        assert_eq!(i.mnemonic, "mvtc");
        assert_eq!(i.operands, "r3, psw");
        let i = d(0x5264);
        assert_eq!(i.mnemonic, "mvfc");
        assert_eq!(i.operands, "r3, pc");
        // sac before rac: 0x5299 also matches rac's mask, binutils
        // order wins and names it sac.
        let i = d(0x5299);
        assert_eq!(i.mnemonic, "sac");
        assert_eq!(i.operands, "r4, a1");
    }

    #[test]
    fn memory() {
        // ld r3, @r4 / @r4+ / @r4- (0x6000/0x6001/0x6401 forms).
        assert_eq!(d(0x6068).operands, "r3, @r4");
        assert_eq!(d(0x6069).operands, "r3, @r4+");
        let i = d(0x6469);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "r3, @r4-");
        // st r3, @r4 and the @-sp predecrement-to-sp store (0x6c1f).
        assert_eq!(d(0x6868).operands, "r3, @r4");
        let i = d(0x6c7f);
        assert_eq!(i.mnemonic, "st");
        assert_eq!(i.operands, "r3, @-sp");
        // ldb r3, @r4.
        assert_eq!(d(0x7068).mnemonic, "ldb");
    }

    #[test]
    fn branches_and_system() {
        assert_eq!(d(0x5e00).mnemonic, "nop"); // nop is exactly 0x5e00
        assert_eq!(d(0x5e00).kind, InstrKind::Nop);
        // bra.s +8: ANUM8=2 scaled by 4, based at 0x1000.
        let i = d(0x4802);
        assert_eq!(i.mnemonic, "bra.s");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1008));
        // bra.s -4 / bl.s +8 / brf0t.s +4.
        assert_eq!(d(0x48ff).target, Some(0xffc));
        let i = d(0x4902);
        assert_eq!(i.mnemonic, "bl.s");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1008));
        let i = d(0x4b01);
        assert_eq!(i.mnemonic, "brf0t.s");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1004));
        // jmp r5 / jl r5 (register forms, no immediate target).
        let i = d(0x4c0a);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        let i = d(0x4d0a);
        assert_eq!(i.mnemonic, "jl");
        assert_eq!(i.kind, InstrKind::Call);
        // rte/rtd are the return instructions; trap 5 is a call.
        assert_eq!(d(0x5f40).mnemonic, "rte");
        assert_eq!(d(0x5f40).kind, InstrKind::Ret);
        assert_eq!(d(0x5f60).kind, InstrKind::Ret);
        let i = d(0x5f0a);
        assert_eq!(i.mnemonic, "trap");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "5");
        assert_eq!(d(0x5fc0).mnemonic, "sleep");
    }

    #[test]
    fn sweep_endian_unknown_and_bounds() {
        // nop, bra.s +8 in little-endian halfwords.
        let le: Vec<u8> = [0x5e00u16, 0x4802]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let ins = sweep(&le, 0x1000, true);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, "nop");
        assert_eq!(ins[1].mnemonic, "bra.s");
        assert_eq!(ins[1].target, Some(0x1008 + 2)); // based at its own addr 0x1002
        assert_eq!(ins[1].bytes, vec![0x02, 0x48]);
        // Same words big-endian.
        let be: Vec<u8> = [0x5e00u16, 0x4802]
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
        let ins = sweep(&be, 0x1000, false);
        assert_eq!(ins[0].mnemonic, "nop");
        assert_eq!(ins[1].bytes, vec![0x48, 0x02]);
        // Unknown halfword -> .inst at 2-byte width, bytes preserved.
        let ins = sweep(&[0xff, 0xff], 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes, vec![0xff, 0xff]);
        // Empty/partial trailing bytes emit nothing.
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0x00], 0x1000, true).is_empty());
    }
}

mod d30v_tests {
    use decompilation_craft::isa::d30v::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32) -> Instruction {
        decode_short(word, 0x1000, &word.to_le_bytes()).unwrap()
    }

    #[test]
    fn alu_short_forms() {
        // add.s r1, r2, r3: IALU1(4) op2=0 mod0 Ra=1 Rb=2 Rc=3.
        let i = d(0x0800_1083);
        assert_eq!(i.mnemonic, "add.s");
        assert_eq!(i.operands, "r1, r2, r3");
        // add.s r1, r2, -1: mod2, imm6 field 0x3f sign-extended.
        let i = d(0x0808_10bf);
        assert_eq!(i.mnemonic, "add.s");
        assert_eq!(i.operands, "r1, r2, -1");
        // sub.s sp, r0, r62: Ra=63 prints sp, Rc=62 prints r62.
        let i = d(0x0823_f03e);
        assert_eq!(i.mnemonic, "sub.s");
        assert_eq!(i.operands, "sp, r0, r62");
        // ecc=1 (tx) suffix: add.s/tx.
        let i = d(0x1800_1083);
        assert_eq!(i.mnemonic, "add.s/tx");
        // bit 31 (slot marker) is ignored by opcode lookup.
        assert_eq!(d(0x8800_1083).mnemonic, "add.s");
        // abs is SHORT_U (Ra, Rb), no .s/.l (single format).
        let i = d(0x0880_1040); // IALU1 op2=8 mod0 Ra=1 Rb=1
        assert_eq!(i.mnemonic, "abs");
        assert_eq!(i.operands, "r1, r1");
        // btst f1, r2, r3: LOGIC op2=0 SHORT_AF, Fa bits 17..15=1.
        let i = d(0x0200_8083);
        assert_eq!(i.mnemonic, "btst");
        assert_eq!(i.operands, "f1, r2, r3");
        // cmpeq.s / cmpgt.s: CC bits 17..15, flag dest bits 14..12.
        let i = d(0x02c0_0083);
        assert_eq!(i.mnemonic, "cmpeq.s");
        assert_eq!(i.operands, "f0, r2, r3");
        let i = d(0x02c1_7083);
        assert_eq!(i.mnemonic, "cmpgt.s");
        assert_eq!(i.operands, "c, r2, r3");
    }

    #[test]
    fn ialu2_and_memory() {
        // mac0/mac1 r1, r2, r3: IALU2 op2=0x14, mod0 vs mod1.
        let i = d(0x0b40_1083);
        assert_eq!(i.mnemonic, "mac0");
        assert_eq!(i.operands, "r1, r2, r3");
        let i = d(0x0b44_1083);
        assert_eq!(i.mnemonic, "mac1");
        // mulx a1, r2, r3: SHORT_AA, Aa is bit 17.
        let i = d(0x0b82_0083);
        assert_eq!(i.mnemonic, "mulx");
        assert_eq!(i.operands, "a1, r2, r3");
        // mvfacc r5, a1, r3: SHORT_RA, Ab is bit 11.
        let i = d(0x0bf0_5803);
        assert_eq!(i.mnemonic, "mvfacc");
        assert_eq!(i.operands, "r5, a1, r3");
        // sat r1, r2, 5: SHORT_A5 imm5 field.
        let i = d(0x0a88_1085);
        assert_eq!(i.mnemonic, "sat");
        assert_eq!(i.operands, "r1, r2, 5");
        // ldw.s r1, @(r2, r3) and the post-increment form (mod1).
        let i = d(0x0440_1083);
        assert_eq!(i.mnemonic, "ldw.s");
        assert_eq!(i.operands, "r1, @(r2, r3)");
        let i = d(0x0444_1083);
        assert_eq!(i.operands, "r1, @(r2+, r3)");
        // stw.s r1, @(r2, -8): IMEM op2=0x14 mod2 imm6=-8.
        let i = d(0x0548_10b8);
        assert_eq!(i.mnemonic, "stw.s");
        assert_eq!(i.operands, "r1, @(r2, -8)");
        // modinc r2, 5: IMEM op2=7 mod1, Rb field + imm5.
        let i = d(0x0474_0085);
        assert_eq!(i.mnemonic, "modinc");
        assert_eq!(i.operands, "r2, 5");
    }

    #[test]
    fn branches_and_system() {
        // nop is exactly 0x00F00000 (d30v.h NOP).
        let i = d(0x00f0_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // bra.s r5 (SHORT_B1 register form, mod0).
        let i = d(0x0000_0005);
        assert_eq!(i.mnemonic, "bra.s");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r5");
        assert_eq!(i.target, None);
        // bra.s +16: SHORT_B2r mod2, imm18 field 2 scaled by 8.
        let i = d(0x0008_0002);
        assert_eq!(i.mnemonic, "bra.s");
        assert_eq!(i.target, Some(0x1010));
        assert_eq!(i.operands, "0x1010");
        // jmp.s absolute 0x1000: imm18 field 0x200 scaled by 8.
        let i = d(0x0018_0200);
        assert_eq!(i.mnemonic, "jmp.s");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1000));
        // bsr.s r62 register call.
        let i = d(0x0020_003e);
        assert_eq!(i.mnemonic, "bsr.s");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "r62");
        // jmptnz r3, r4 (SHORT_B3b mod1 register form).
        let i = d(0x0054_3004);
        assert_eq!(i.mnemonic, "jmptnz.s");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r3, r4");
        // trap 5: SHORT_T imm5 (mod2).
        let i = d(0x0098_0005);
        assert_eq!(i.mnemonic, "trap.s");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.operands, "5");
        // rtd is a return.
        let i = d(0x00a0_0000);
        assert_eq!(i.mnemonic, "rtd");
        assert_eq!(i.kind, InstrKind::Ret);
        // mvfsys r1, psw / mvfsys r1, c (Fake id 3 = flag reg) /
        // mvtsys pswl, r2 (Fake id 1).
        let i = d(0x01e0_1000);
        assert_eq!(i.mnemonic, "mvfsys");
        assert_eq!(i.operands, "r1, psw");
        let i = d(0x01e0_11c3);
        assert_eq!(i.operands, "r1, c");
        let i = d(0x00e0_0081);
        assert_eq!(i.mnemonic, "mvtsys");
        assert_eq!(i.operands, "pswl, r2");
    }

    #[test]
    fn long_forms_and_sweep() {
        // and.l r5, r6, 0x1234: w1 = bit31|LOGIC(1)<<25|0x18<<20|
        // mod2<<18|5<<12|6<<6, w2 = bit31|imm32 low/mid pieces.
        let (w1, w2) = (0x8388_5180u32, 0x8000_1234u32);
        let mut bytes = w1.to_le_bytes().to_vec();
        bytes.extend(w2.to_le_bytes());
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "and.l");
        assert_eq!(ins[0].operands, "r5, r6, 0x1234");
        assert_eq!(ins[0].bytes.len(), 8);
        // bra.l +0x20 at 0x1000: LONG_Ur rel32.
        let bytes: Vec<u8> = [0x8008_0000u32, 0x8000_0020]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "bra.l");
        assert_eq!(ins[0].kind, InstrKind::Jump);
        assert_eq!(ins[0].target, Some(0x1020));
        // Two SHORTs sweep as two instructions.
        let bytes: Vec<u8> = [0x0800_1083u32, 0x00f0_0000]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, "add.s");
        assert_eq!(ins[1].mnemonic, "nop");
        assert_eq!(ins[1].addr, 0x1004);
        // Big-endian sweep reads the same word.
        let ins = sweep(&0x0800_1083u32.to_be_bytes(), 0x1000, false);
        assert_eq!(ins[0].mnemonic, "add.s");
        assert_eq!(ins[0].bytes, 0x0800_1083u32.to_be_bytes().to_vec());
        // Unknown SHORT (op1=3 reserved) -> .inst at 4-byte width.
        let ins = sweep(&0x0600_0000u32.to_le_bytes(), 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 4);
        // Unknown LONG candidate (IALU2 has no LONG) -> one 8-byte .inst.
        let bytes: Vec<u8> = [0x8a00_0000u32, 0x8000_0000]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let ins = sweep(&bytes, 0x1000, true);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 8);
        // Empty/partial trailing words emit nothing.
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0x83, 0x10], 0x1000, true).is_empty());
    }
}

mod dlx_tests {
    use decompilation_craft::isa::dlx::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32, addr: u64) -> Instruction {
        decode_word(word, addr, &word.to_be_bytes()).unwrap()
    }

    #[test]
    fn rtype() {
        // add r3,r1,r2: funct 0x20, rs1=1, rs2=2, rd=3
        //   1<<21 | 2<<16 | 3<<11 | 0x20 = 0x00221820 (gas rtype.d)
        let i = d(0x0022_1820, 0);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r3, r1, r2");
        assert_eq!(d(0x0000_0000, 0).mnemonic, "nop");
        assert_eq!(d(0x0000_0000, 0).kind, InstrKind::Nop);
        // mult r5,r6,r7: funct 5 -> 6<<21|7<<16|5<<11|5 = 0x00C72805
        let i = d(0x00C7_2805, 0);
        assert_eq!(i.mnemonic, "mult");
        assert_eq!(i.operands, "r5, r6, r7");
        // mvts r10,r5: funct 0x30 -> 5<<21|10<<11|0x30 = 0x00A05030
        let i = d(0x00A0_5030, 0);
        assert_eq!(i.mnemonic, "mvts");
        assert_eq!(i.operands, "r10, r5");
    }

    #[test]
    fn itype_and_lhi() {
        // addi r3,r1,0x7fff: op8, rs1=1, rs2=3 (gas itype.d 20 23 7f ff)
        let i = d(0x2023_7FFF, 0);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r3, r1, 0x7FFF");
        // addui r3,r1,0xfffb (24 23 ff fb): zero-extended -> 0xFFFB
        let i = d(0x2423_FFFB, 0);
        assert_eq!(i.mnemonic, "addui");
        assert!(i.operands.contains("0xFFFB"), "{}", i.operands);
        // subi is sign-extended: subi r4,r2,0x0030 (28 44 00 30)
        let i = d(0x2844_0030, 0);
        assert_eq!(i.mnemonic, "subi");
        assert_eq!(i.operands, "r4, r2, 0x30");
        // lhi r3,0x7fff: op15 (3c 03 7f ff), rs field ignored
        let i = d(0x3C03_7FFF, 0);
        assert_eq!(i.mnemonic, "lhi");
        assert_eq!(i.operands, "r3, 0x7FFF");
        // slli r16,r17,0x1c: op54 (da 30 00 1c)
        let i = d(0xDA30_001C, 0);
        assert_eq!(i.mnemonic, "slli");
        assert_eq!(i.operands, "r16, r17, 0x001C");
    }

    #[test]
    fn loads_stores() {
        // lw r1,0x7fff[r2]: op35 (8c 41 7f ff)
        let i = d(0x8C41_7FFF, 0);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "r1, 0x7FFF[r2]");
        // sw 0x001c[r0],r3: op43 (ac 03 00 1c)
        let i = d(0xAC03_001C, 0);
        assert_eq!(i.mnemonic, "sw");
        assert_eq!(i.operands, "0x001C[r0], r3");
        // ldstw r3,0x0000[r2]: op44 (b0 43 00 00)
        let i = d(0xB043_0000, 0);
        assert_eq!(i.mnemonic, "ldstw");
        assert_eq!(i.operands, "r3, 0x0000[r2]");
        // sb 0x003c[r0],r3: op40 (a0 03 00 3c)
        assert_eq!(d(0xA003_003C, 0).mnemonic, "sb");
    }

    #[test]
    fn branches_and_jumps() {
        // beqz r4,0x3c at 0: op4, rs1=4, imm16=0x38 -> 0+4+0x38 = 0x3c
        // (gas branch.d 10 80 00 38; note imm is NOT shifted <<2)
        let i = d(0x1080_0038, 0);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.target, Some(0x3C));
        assert_eq!(i.kind, InstrKind::CondJump);
        // bnez r5,0 at 8: imm16 = -12 -> 8+4-12 = 0 (14 a0 ff f4)
        let i = d(0x14A0_FFF4, 8);
        assert_eq!(i.mnemonic, "bnez");
        assert_eq!(i.target, Some(0));
        // j at 0x10: imm26=0x30 -> 0x10+4+0x30 = 0x44 (08 00 00 30)
        let i = d(0x0800_0030, 0x10);
        assert_eq!(i.mnemonic, "j");
        assert_eq!(i.target, Some(0x44));
        assert_eq!(i.kind, InstrKind::Jump);
        // jal at 0x18: imm26=0x20 -> 0x3c (0c 00 00 20)
        let i = d(0x0C00_0020, 0x18);
        assert_eq!(i.mnemonic, "jal");
        assert_eq!(i.target, Some(0x3C));
        assert_eq!(i.kind, InstrKind::Call);
        // jr r31: op18, rs1=31 (4b e0 00 00)
        let i = d(0x4BE0_0000, 0);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.operands, "r31");
        // rfe: op16
        let i = d(0x4000_0000, 0);
        assert_eq!(i.mnemonic, "rfe");
        assert_eq!(i.kind, InstrKind::Ret);
        // break at 0x20: imm26=0x18 -> 0x3c (50 00 00 18)
        let i = d(0x5000_0018, 0x20);
        assert_eq!(i.mnemonic, "break");
        assert_eq!(i.target, Some(0x3C));
    }

    #[test]
    fn unknown_and_endian() {
        // op 1 and op 63 are unassigned in dlx.h -> .inst, still 4 bytes
        let v = sweep(&[0x04, 0x00, 0x00, 0x00, 0, 0, 0, 0], 0, false);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[1].mnemonic, "nop");
        // little-endian stream: add r3,r1,r2 stored LE
        let v = sweep(&0x0022_1820u32.to_le_bytes(), 0, true);
        assert_eq!(v[0].mnemonic, "add");
        assert_eq!(v[0].bytes.len(), 4);
        // truncated tail is dropped (fixed width)
        assert_eq!(sweep(&[0x00, 0x00], 0, false).len(), 0);
        assert!(sweep(&[], 0, false).is_empty());
    }
}

mod fr30_tests {
    use decompilation_craft::isa::fr30::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(words: &[u16]) -> Instruction {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        decode(&bytes, 0x1000, false).unwrap().0
    }

    fn d_at(words: &[u16], addr: u64) -> Instruction {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        decode(&bytes, addr, false).unwrap().0
    }

    #[test]
    fn alu_register_and_immediate() {
        // gas fr30/allinsn.d vectors (big-endian bytes shown there).
        let i = d(&[0xa601]); // a6 01: add r0,r1
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r0, r1");
        let i = d(&[0xa402]); // a4 02: add 0x0,r2 (u4 form)
        assert_eq!(i.operands, "0, r2");
        let i = d(&[0xa5f3]); // a5 f3: add2 -1,r3 (m4 field 15 -> -1)
        assert_eq!(i.mnemonic, "add2");
        assert_eq!(i.operands, "-1, r3");
        let i = d(&[0xa109]); // a1 09: addn2 -16,r9 (m4 field 0 -> -16)
        assert_eq!(i.operands, "-0x10, r9");
        assert_eq!(d(&[0xacab]).mnemonic, "sub"); // sub r10,r11
        assert_eq!(d(&[0xacab]).operands, "r10, r11");
        assert_eq!(d(&[0xaade]).mnemonic, "cmp"); // cmp r13,r14 (ac,fp in .s)
        let i = d(&[0xa81f]); // cmp 0x1,r15 (sp in .s)
        assert_eq!(i.operands, "1, r15");
        assert_eq!(d(&[0x8212]).mnemonic, "and"); // and r1,r2
        assert_eq!(d(&[0x929a]).mnemonic, "or"); // or r9,r10
        let i = d(&[0x9aef]); // eor r14,r15 (binutils spells xor as eor)
        assert_eq!(i.mnemonic, "eor");
        assert_eq!(i.operands, "r14, r15");
        let i = d(&[0x8b34]); // mov r3,r4
        assert_eq!(i.mnemonic, "mov");
        assert_eq!(i.bytes, vec![0x8b, 0x34]);
    }

    #[test]
    fn mul_and_div() {
        assert_eq!(d(&[0xafef]).mnemonic, "mul"); // mul r14,r15
        assert_eq!(d(&[0xabde]).mnemonic, "mulu"); // mulu r13,r14
        assert_eq!(d(&[0xbf12]).mnemonic, "mulh"); // mulh r1,r2
        assert_eq!(d(&[0xbbf0]).mnemonic, "muluh"); // muluh r15,r0
        let i = d(&[0x9743]); // div0s r3
        assert_eq!(i.mnemonic, "div0s");
        assert_eq!(i.operands, "r3");
        assert_eq!(d(&[0x9754]).mnemonic, "div0u"); // div0u r4
        assert_eq!(d(&[0x9765]).mnemonic, "div1"); // div1 r5
        assert_eq!(d(&[0x9776]).mnemonic, "div2"); // div2 r6
        assert_eq!(d(&[0x9f60]).mnemonic, "div3"); // div3 (no operands)
        assert_eq!(d(&[0x9f70]).mnemonic, "div4s"); // div4s
    }

    #[test]
    fn loads_and_stores() {
        let i = d(&[0x0434]); // ld @r3,r4
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "@r3, r4");
        let i = d(&[0x0056]); // ld @(r13,r5),r6
        assert_eq!(i.operands, "@(r13, r5), r6");
        let i = d(&[0x27f7]); // ld @(r14,508),r7 (disp10 127 x4)
        assert_eq!(i.operands, "@(r14, 508), r7");
        let i = d(&[0x03f8]); // ld @(r15,0x3c),r8 (udisp6 15 x4 = 60)
        assert_eq!(i.operands, "@(r15, 60), r8");
        let i = d(&[0x0709]); // ld @r15+,r9 (pop idiom)
        assert_eq!(i.operands, "@r15+, r9");
        let i = d(&[0x480f]); // lduh @(r14,-256),r15 (disp9 -128 x2)
        assert_eq!(i.mnemonic, "lduh");
        assert_eq!(i.operands, "@(r14, -256), r15");
        let i = d(&[0x6801]); // ldub @(r14,-128),r1 (disp8 -128)
        assert_eq!(i.operands, "@(r14, -128), r1");
        let i = d(&[0x1432]); // st r2,@r3
        assert_eq!(i.mnemonic, "st");
        assert_eq!(i.operands, "r2, @r3");
        let i = d(&[0x3806]); // st r6,@(r14,-512) (disp10 -128 x4)
        assert_eq!(i.operands, "r6, @(r14, -512)");
        let i = d(&[0x13f7]); // st r7,@(r15,0x3c)
        assert_eq!(i.operands, "r7, @(r15, 60)");
        let i = d(&[0x1708]); // st r8,@-r15 (push idiom)
        assert_eq!(i.operands, "r8, @-r15");
        let i = d(&[0x7802]); // stb r2,@(r14,-128)
        assert_eq!(i.mnemonic, "stb");
        assert_eq!(i.operands, "r2, @(r14, -128)");
    }

    #[test]
    fn register_lists() {
        // fr30-dis.c: ldm mask bits ascend from r0, stm descend from bit 7.
        let i = d(&[0x8c8d]); // ldm0 (r0,r2,r3,r7)
        assert_eq!(i.mnemonic, "ldm0");
        assert_eq!(i.operands, "(r0,r2,r3,r7)");
        let i = d(&[0x8d89]); // ldm1 (r8,r11,r15)
        assert_eq!(i.operands, "(r8,r11,r15)");
        let i = d(&[0x8e30]); // stm0 (r2,r3)
        assert_eq!(i.mnemonic, "stm0");
        assert_eq!(i.operands, "(r2,r3)");
        let i = d(&[0x8f06]); // stm1 (r13,r14)
        assert_eq!(i.operands, "(r13,r14)");
    }

    #[test]
    fn branches_calls_and_returns() {
        // allinsn.d: at 0xb0, `bra 0 <add>` is bytes e0 a7
        // (rel9 = -89, target = 0xb0 + 2 - 178 = 0).
        let i = d_at(&[0xe0a7], 0xb0);
        assert_eq!(i.mnemonic, "bra");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0));
        // beq:d at 0xe0 (f2 f7) targets jmp_d at 0xd0.
        let i = d_at(&[0xf2f7], 0xe0);
        assert_eq!(i.mnemonic, "beq:d");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0xd0));
        // call at 0x15a (d7 52) targets 0: rel12 = -174, x2 from pc+2.
        let i = d_at(&[0xd752], 0x15a);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0));
        let i = d(&[0xdf50]); // call:d (bit 11 set)
        assert_eq!(i.mnemonic, "call:d");
        let i = d(&[0x9709]); // jmp @r9
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "@r9");
        assert_eq!(d(&[0x9f0b]).mnemonic, "jmp:d"); // jmp:d @r11
        assert_eq!(d(&[0x971a]).mnemonic, "call"); // call @r10
        assert_eq!(d(&[0x971a]).kind, InstrKind::Call);
        let i = d(&[0x9720]); // ret
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(d(&[0x9f20]).mnemonic, "ret:d");
        assert_eq!(d(&[0x9fa0]).mnemonic, "nop"); // nop
        assert_eq!(d(&[0x9fa0]).kind, InstrKind::Nop);
    }

    #[test]
    fn immediate_loads_and_long_forms() {
        let i = d(&[0xcff2]); // ldi:8 0xff,r2
        assert_eq!(i.mnemonic, "ldi:8");
        assert_eq!(i.operands, "0xFF, r2");
        // ldi:20 has no allinsn vector; layout derived from
        // f-i20-4 (bits 7-4) and f-i20-16 (second halfword):
        // imm 0x12345 -> r6 gives first halfword 0x9b16.
        let bytes = [0x9b, 0x16, 0x23, 0x45];
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "ldi:20");
        assert_eq!(ins[0].operands, "0x12345, r6");
        assert_eq!(ins[0].bytes.len(), 4);
        // ldi:32 from allinsn.d: 9f 80 12 34 56 78 -> #0x12345678,r0.
        let bytes = [0x9f, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9f, 0xa0];
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, "ldi:32");
        assert_eq!(ins[0].operands, "0x12345678, r0");
        assert_eq!(ins[0].bytes.len(), 6);
        assert_eq!(ins[1].mnemonic, "nop");
        assert_eq!(ins[1].addr, 0x1006);
        let i = d(&[0x0fff]); // enter 0x3fc (u10 field 0xff x4)
        assert_eq!(i.mnemonic, "enter");
        assert_eq!(i.operands, "0x3FC");
        let i = d(&[0xa380]); // addsp -512 (s10 -128 x4)
        assert_eq!(i.mnemonic, "addsp");
        assert_eq!(i.operands, "-0x200");
    }

    #[test]
    fn sweep_endian_unknown_and_truncated() {
        // Canonical FR30 byte order is big-endian (see header):
        // 0xa601 stored as a6 01. With le=true the same logical
        // halfword is read from 01 a6.
        let ins = sweep(&[0xa6, 0x01], 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].bytes, vec![0xa6, 0x01]);
        let ins = sweep(&[0x01, 0xa6], 0x1000, true);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].operands, "r0, r1");
        // mov $rs1,$ri (0xb700, dedicated-register form) is outside
        // the subset and falls back to .inst.
        let ins = sweep(&[0xb7, 0x55], 0x1000, false);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].operands, "B755");
        // A coprocessor long form outside the subset is consumed
        // whole (4 bytes) so alignment is kept: copop bytes from
        // allinsn.d are 9f cf 01 34, followed here by a nop.
        let ins = sweep(&[0x9f, 0xcf, 0x01, 0x34, 0x9f, 0xa0], 0x1000, false);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].bytes.len(), 4);
        assert_eq!(ins[1].mnemonic, "nop");
        // Truncated multi-halfword forms at end of buffer emit one
        // .inst over the available halfwords and never panic.
        let ins = sweep(&[0x9b, 0x16], 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, ".inst");
        let ins = sweep(&[0x9f, 0x80, 0x12, 0x34], 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].bytes.len(), 4);
        assert!(sweep(&[], 0x1000, false).is_empty());
        assert!(sweep(&[0xa6], 0x1000, false).is_empty());
    }
}

mod frv_tests {
    use decompilation_craft::isa::frv::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    fn d_at(word: u32, addr: u64) -> Instruction {
        decode_word(word, addr).unwrap()
    }

    #[test]
    fn alu_register_forms() {
        // gas frv/allinsn.d vectors; sp is gr1 (frv.cpu gr-names).
        let i = d(0x8200_1001); // add sp,sp,sp
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "gr1, gr1, gr1");
        let i = d(0x8200_1101); // sub sp,sp,sp (ope2 = 4)
        assert_eq!(i.mnemonic, "sub");
        assert_eq!(i.operands, "gr1, gr1, gr1");
        assert_eq!(d(0x8204_1001).mnemonic, "and"); // and sp,sp,sp (op 1, ope2 0)
        assert_eq!(d(0x8204_1081).mnemonic, "or"); // or sp,sp,sp (ope2 2)
        assert_eq!(d(0x8204_1101).mnemonic, "xor"); // xor sp,sp,sp (ope2 4)
        // The *cc forms share op 0/1 but set ICCi_1 (bits 11-10);
        // they are outside the subset.
        assert!(decode_word(0x8200_1401, 0x1000).is_none());
    }

    #[test]
    fn alu_immediate_forms_and_nop() {
        let i = d(0x8240_1000); // addi sp,0,sp (op 16)
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "gr1, 0, gr1");
        assert_eq!(d(0x8250_1000).mnemonic, "subi"); // subi (op 20)
        assert_eq!(d(0x8280_1000).mnemonic, "andi"); // andi (op 32)
        assert_eq!(d(0x8288_1000).mnemonic, "ori"); // ori (op 34)
        assert_eq!(d(0x8290_1000).mnemonic, "xori"); // xori (op 36)
        // Negative d12: addi gr1,-1,gr1 has low bits 0xfff.
        let i = d(0x8240_1fff);
        assert_eq!(i.operands, "gr1, -1, gr1");
        // nop is the macro alias for ori gr0,0,gr0, with or
        // without the pack bit (allinsn.d bytes 80 88 00 00).
        let i = d(0x8088_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(d(0x0088_0000).mnemonic, "nop");
    }

    #[test]
    fn loads_and_stores() {
        // Register+register forms: op 2 loads, op 3 stores,
        // selected by ope1 (bits 11-6).
        let i = d(0x8208_1001); // ldsb @(sp,sp),sp
        assert_eq!(i.mnemonic, "ldsb");
        assert_eq!(i.operands, "@(gr1, gr1), gr1");
        assert_eq!(d(0x8208_1041).mnemonic, "ldub");
        assert_eq!(d(0x8208_1081).mnemonic, "ldsh");
        assert_eq!(d(0x8208_10c1).mnemonic, "lduh");
        let i = d(0x8208_1101); // ld @(sp,sp),sp
        assert_eq!(i.mnemonic, "ld");
        let i = d(0x820c_1001); // stb sp,@(sp,sp)
        assert_eq!(i.mnemonic, "stb");
        assert_eq!(i.operands, "gr1, @(gr1, gr1)");
        assert_eq!(d(0x820c_1041).mnemonic, "sth");
        let i = d(0x820c_1081); // st sp,@(sp,sp)
        assert_eq!(i.mnemonic, "st");
        assert_eq!(i.operands, "gr1, @(gr1, gr1)");
        // Immediate forms: op 48/49/50/53/54 loads, 80/81/82 stores.
        let i = d(0x82c0_1000); // ldsbi @(sp,0),sp
        assert_eq!(i.mnemonic, "ldsbi");
        assert_eq!(i.operands, "@(gr1, 0), gr1");
        assert_eq!(d(0x82c4_1000).mnemonic, "ldshi");
        assert_eq!(d(0x82c8_1000).mnemonic, "ldi");
        assert_eq!(d(0x82d4_1000).mnemonic, "ldubi");
        assert_eq!(d(0x82d8_1000).mnemonic, "lduhi");
        let i = d(0x8340_1000); // stbi sp,@(sp,0)
        assert_eq!(i.mnemonic, "stbi");
        assert_eq!(i.operands, "gr1, @(gr1, 0)");
        assert_eq!(d(0x8344_1000).mnemonic, "sthi");
        assert_eq!(d(0x8348_1000).mnemonic, "sti");
    }

    #[test]
    fn branches_call_and_ret() {
        // allinsn.d: bra at 0x41c is c0 1a fe f9 -> target 0
        // (label16 = -263, x4 from pc).
        let i = d_at(0xc01a_fef9, 0x41c);
        assert_eq!(i.mnemonic, "bra");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0));
        assert_eq!(i.operands, "0x0");
        // beq icc0,0x0,0 at 0x420 (a0 18 fe f8): condition eq is
        // int-cc 4 in bits 30-27.
        let i = d_at(0xa018_fef8, 0x420);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0));
        assert_eq!(i.operands, "icc0, 0x0");
        // bne at 0x424 (e0 18 fe f7): int-cc 12.
        let i = d_at(0xe018_fef7, 0x424);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0));
        // bno (80 18 00 00): int-cc 0 with a null label16 field.
        let i = d(0x8018_0000);
        assert_eq!(i.mnemonic, "bno");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, None);
        // call at 0x5a4 (fe 3f fe 97) targets 0 via label24:
        // high field -1 (bits 30-25 all set) << 18 plus low field.
        let i = d_at(0xfe3f_fe97, 0x5a4);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0));
        // ret is the NO-DIS macro alias for the bralr word
        // c0 3a 40 00 in allinsn.d.
        let i = d(0xc03a_4000);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        // jmpl/jmpil from allinsn.d (80 30 10 01 / 80 34 10 00);
        // setting LI (bit 25) gives calll/callil by the same
        // OP_0C/OP_0D definition in frv.cpu.
        let i = d(0x8030_1001);
        assert_eq!(i.mnemonic, "jmpl");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "@(gr1, gr1)");
        let i = d(0x8230_1001);
        assert_eq!(i.mnemonic, "calll");
        assert_eq!(i.kind, InstrKind::Call);
        let i = d(0x8034_1000);
        assert_eq!(i.mnemonic, "jmpil");
        assert_eq!(i.operands, "@(gr1, 0)");
        assert_eq!(d(0x8234_1000).mnemonic, "callil");
    }

    #[test]
    fn sweep_endian_unknown_and_bounds() {
        // Canonical FR-V byte order is big-endian: the word
        // 0x82001001 is stored as 82 00 10 01.
        let be = 0x8200_1001u32.to_be_bytes();
        let ins = sweep(&be, 0x1000, false);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].bytes, be.to_vec());
        let le = 0x8200_1001u32.to_le_bytes();
        let ins = sweep(&le, 0x1000, true);
        assert_eq!(ins[0].mnemonic, "add");
        assert_eq!(ins[0].bytes, le.to_vec());
        // Unknown major opcode (op 127) and a float-major word
        // fall back to a 4-byte .inst (one slot, not 8 bytes).
        let mut bytes = 0x81fc_0000u32.to_be_bytes().to_vec();
        bytes.extend(0xf81e_fef9u32.to_be_bytes()); // fbra: OP 7
        let ins = sweep(&bytes, 0x1000, false);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].mnemonic, ".inst");
        assert_eq!(ins[0].operands, "81FC0000");
        assert_eq!(ins[0].bytes.len(), 4);
        assert_eq!(ins[1].mnemonic, ".inst");
        // Bounds-safe: empty and partial trailing slots are
        // dropped without panicking (as in the Alpha decoder).
        assert!(sweep(&[], 0x1000, false).is_empty());
        assert!(sweep(&[0x82, 0x00, 0x10], 0x1000, false).is_empty());
        let mut partial = be.to_vec();
        partial.push(0xff);
        assert_eq!(sweep(&partial, 0x1000, false).len(), 1);
    }
}

mod h8300_tests {
    use decompilation_craft::isa::h8300::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, false)[0].clone()
    }

    #[test]
    fn common_h8300() {
        assert_eq!(d(&[0x00, 0x00]).mnemonic, "nop");
        // mov.b #0x12, r0l: {0xF,RD8=8,IMM8} = F8 12
        let i = d(&[0xf8, 0x12]);
        assert_eq!(i.mnemonic, "mov.b");
        assert!(i.operands.contains("#0x12"), "{}", i.operands);
        assert!(i.operands.contains("r0l"), "{}", i.operands);
        assert_eq!(i.bytes.len(), 2);
        // mov.w r1, r2: {0x0,0xD,1,2} = 0D12
        let i = d(&[0x0d, 0x12]);
        assert_eq!(i.mnemonic, "mov.w");
        assert_eq!(i.operands, "r1, r2");
        // mov.l er1, er2: {0x0,0xF,8|1,2} = 0F92
        let i = d(&[0x0f, 0x92]);
        assert_eq!(i.mnemonic, "mov.l");
        assert_eq!(i.operands, "er1, er2");
        // add.b r0h, r1l: EXPAND_TWOOP_B reg entry {0x0,0x8,0,9} = 0809
        let i = d(&[0x08, 0x09]);
        assert_eq!(i.mnemonic, "add.b");
        assert_eq!(i.operands, "r0h, r1l");
        // add.w #0x1234, r2: {0x7,0x9,0x1,2,imm16} = 7912 1234
        let i = d(&[0x79, 0x12, 0x12, 0x34]);
        assert_eq!(i.mnemonic, "add.w");
        assert_eq!(i.bytes.len(), 4);
        assert!(i.operands.contains("#0x1234"), "{}", i.operands);
        // mov.l #0x12345678, er2: {0x7,0xA,0x0,2,imm32}
        let i = d(&[0x7a, 0x02, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(i.mnemonic, "mov.l");
        assert_eq!(i.bytes.len(), 6);
        assert!(i.operands.contains("er2"), "{}", i.operands);
        // cmp.w r1, r2: {0x1,0xD,1,2} = 1D12; and.w r1,r2: 6612
        assert_eq!(d(&[0x1d, 0x12]).mnemonic, "cmp.w");
        assert_eq!(d(&[0x66, 0x12]).mnemonic, "and.w");
        // bra +4 (disp8 even): 4004 -> 0x1000+2+4
        let i = d(&[0x40, 0x04]);
        assert_eq!(i.mnemonic, "bra");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::Jump);
        // bcc +4: 4404
        let i = d(&[0x44, 0x04]);
        assert_eq!(i.mnemonic, "bcc");
        assert_eq!(i.kind, InstrKind::CondJump);
        // bra disp16 +8: 5800 0008 -> 0x1000+4+8
        let i = d(&[0x58, 0x00, 0x00, 0x08]);
        assert_eq!(i.mnemonic, "bra");
        assert_eq!(i.target, Some(0x100c));
        assert_eq!(i.bytes.len(), 4);
        // bsr disp8 +4: 5504 (no even restriction in the table entry)
        let i = d(&[0x55, 0x04]);
        assert_eq!(i.mnemonic, "bsr");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::Call);
        // jmp @r1: {0x5,0x9,1,0} = 5910; jsr @r2: 5D20
        let i = d(&[0x59, 0x10]);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.operands, "@r1");
        assert_eq!(d(&[0x5d, 0x20]).kind, InstrKind::Call);
        // jmp abs24 0x123456: 5A12 3456
        let i = d(&[0x5a, 0x12, 0x34, 0x56]);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.target, Some(0x123456));
        assert_eq!(i.bytes.len(), 4);
        assert_eq!(d(&[0x54, 0x70]).mnemonic, "rts");
        assert_eq!(d(&[0x54, 0x70]).kind, InstrKind::Ret);
        assert_eq!(d(&[0x56, 0x70]).mnemonic, "rte");
        // push.w r1: 6DF1; pop.w r2: 6D72; push.l er3: 0100 6DF3
        assert_eq!(d(&[0x6d, 0xf1]).mnemonic, "push.w");
        assert_eq!(d(&[0x6d, 0x72]).mnemonic, "pop.w");
        let i = d(&[0x01, 0x00, 0x6d, 0xf3]);
        assert_eq!(i.mnemonic, "push.l");
        assert_eq!(i.bytes.len(), 4);
        // mov.b @r1, r0l: MOVTO {0x6,0x8,1,8} = 6818
        let i = d(&[0x68, 0x18]);
        assert_eq!(i.mnemonic, "mov.b");
        assert_eq!(i.operands, "@r1, r0l");
        // mov.w r1, @(0x20,r2): MOVFROM {0x6,0xF,8|2,1,disp16} = 6FA1 0020
        let i = d(&[0x6f, 0xa1, 0x00, 0x20]);
        assert_eq!(i.mnemonic, "mov.w");
        assert_eq!(i.bytes.len(), 4);
        assert!(i.operands.contains("0x20"), "{}", i.operands);
        // mov.b r0l, @0x42: {0x3,8,0x42} = 3842
        let i = d(&[0x38, 0x42]);
        assert_eq!(i.mnemonic, "mov.b");
        assert!(i.operands.contains("@0x42"), "{}", i.operands);
        // bset #3, r0l: BITOP imm {0x7,0x0,0x3,8} = 7038
        let i = d(&[0x70, 0x38]);
        assert_eq!(i.mnemonic, "bset");
        assert_eq!(i.operands, "#3, r0l");
        // inc r0l: UNOP {0x0,0xA,0,8} = 0A08
        assert_eq!(d(&[0x0a, 0x08]).mnemonic, "inc");
        // Odd disp8 bra is the AV_H8SX bra/s form: out of subset -> .inst.
        let i = d(&[0x40, 0x03]);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 2);
        // Unknown prefix word -> .inst at minimum width 2.
        let i = d(&[0x01, 0x01]);
        assert_eq!(i.mnemonic, ".inst");
        // Sweep advances by decoded lengths.
        let v = sweep(&[0x00, 0x00, 0xf8, 0x12, 0x54, 0x70], 0x1000, false);
        assert_eq!(v.len(), 3);
        assert_eq!(v[2].addr, 0x1004);
    }
}

mod hexagon_tests {
    use decompilation_craft::isa::hexagon::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Encoders derived field-by-field from the encode_pp.def /
    // encode_subinsn.def patterns cited in the header. PP is the
    // parse field (bits15-14); 3 = packet end unless noted.
    const END: u32 = 3;

    fn le_words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn one(words: &[u32]) -> Instruction {
        let v = sweep(&le_words(words), 0x1000, true);
        assert_eq!(v.len(), 1, "{v:?}");
        v.into_iter().next().unwrap()
    }

    // V2A32_RRR_ENC: 1111 Maj(27-24) Min(23-21) Rs(20-16) PP Rt(12-8) Rd(4-0).
    fn alu3(maj: u32, min: u32, rs: u32, rt: u32, rd: u32, pp: u32) -> u32 {
        0xf << 28 | maj << 24 | min << 21 | rs << 16 | pp << 14 | rt << 8 | rd
    }

    // A2_tfr: 0111 0000 011 Rs PP 0 ----- --- Rd.
    fn tfr(rs: u32, rd: u32, pp: u32) -> u32 {
        0x7 << 28 | 3 << 21 | rs << 16 | pp << 14 | rd
    }

    // A2_tfrsi: 0111 1000 ii-iiiii PPiiiiii iiiddddd, imm bits
    // 23-22,20-16,13-8,7-5 (bit21 '-').
    fn tfrsi(imm: u32, rd: u32, pp: u32) -> u32 {
        let u = imm & 0xffff;
        0x7 << 28
            | 8 << 24
            | ((u >> 14) & 3) << 22
            | ((u >> 9) & 0x1f) << 16
            | pp << 14
            | ((u >> 3) & 0x3f) << 8
            | (u & 7) << 5
            | rd
    }

    // A2_tfril/h: 0111 0001/0010 ii1xxxxx PPiiiiii iiiiiiii.
    fn tfri_half(maj: u32, imm: u32, rx: u32, pp: u32) -> u32 {
        0x7 << 28
            | maj << 24
            | ((imm >> 14) & 3) << 22
            | 1 << 21
            | rx << 16
            | pp << 14
            | ((imm >> 8) & 0x3f) << 8
            | (imm & 0xff)
    }

    // A2_addi: 1011 iiiiiii Rs PPiiiiii iiiddddd (imm 27-21,13-8,7-5).
    fn addi(imm: u32, rs: u32, rd: u32, pp: u32) -> u32 {
        let u = imm & 0xffff;
        0xb << 28
            | ((u >> 9) & 0x7f) << 21
            | rs << 16
            | pp << 14
            | ((u >> 3) & 0x3f) << 8
            | (u & 7) << 5
            | rd
    }

    // L2_load*_io: 1001 0ii Type Rs PPiiiiii iiiddddd.
    fn load_io(typ: u32, rs: u32, raw11: u32, rd: u32, pp: u32) -> u32 {
        0x9 << 28
            | ((raw11 >> 9) & 3) << 25
            | typ << 21
            | rs << 16
            | pp << 14
            | ((raw11 >> 3) & 0x3f) << 8
            | (raw11 & 7) << 5
            | rd
    }

    // S2_store*_io: 1010 0ii Type Rs PPi ttttt iiiiiiii.
    fn store_io(typ: u32, rs: u32, rt: u32, raw11: u32, pp: u32) -> u32 {
        0xa << 28
            | ((raw11 >> 9) & 3) << 25
            | typ << 21
            | rs << 16
            | pp << 14
            | ((raw11 >> 8) & 1) << 13
            | rt << 8
            | (raw11 & 0xff)
    }

    // J2_jump/J2_call: 0101 100i/101i iiiiiiii PPiiiiii iiiiiii-.
    fn jump_imm(call: bool, imm22: u32, pp: u32) -> u32 {
        let code = if call { 0b101 } else { 0b100 };
        let u = imm22 & 0x3f_ffff;
        0x5 << 28
            | code << 25
            | ((u >> 21) & 1) << 24
            | ((u >> 13) & 0xff) << 16
            | pp << 14
            | ((u >> 7) & 0x3f) << 8
            | (u & 0x7f) << 1
    }

    // J2_jumpr: 0101 0010 100 Rs PP------ --------.
    fn jumpr(rs: u32, pp: u32) -> u32 {
        0x5 << 28 | 2 << 24 | 4 << 21 | rs << 16 | pp << 14
    }

    // J2_callr: 0101 0000 101 Rs PP------ --------.
    fn callr(rs: u32, pp: u32) -> u32 {
        0x5 << 28 | 5 << 21 | rs << 16 | pp << 14
    }

    // J2_jumpt/f family: 0101 1100 ii s iiiii PPi PT DN uu iiiiiii-.
    fn cond_jump(sense: u32, pu: u32, pt: u32, dn: u32, raw15: u32, pp: u32) -> u32 {
        0x5 << 28
            | 0xc << 24
            | ((raw15 >> 13) & 3) << 22
            | sense << 21
            | ((raw15 >> 8) & 0x1f) << 16
            | pp << 14
            | ((raw15 >> 7) & 1) << 13
            | pt << 12
            | dn << 11
            | pu << 8
            | (raw15 & 0x7f) << 1
    }

    // S2_allocframe: 1010 00001 00xxxxx PP000iii iiiiiiii (_rb: bit13=1).
    fn allocframe(rx: u32, raw11: u32, pp: u32, rb: bool) -> u32 {
        0xa << 28
            | 4 << 21
            | rx << 16
            | pp << 14
            | (rb as u32) << 13
            | ((raw11 >> 8) & 7) << 8
            | (raw11 & 0xff)
    }

    // L2_deallocframe: 1001 0000000 Rs PP0----- ---ddddd.
    fn deallocframe(rs: u32, rd: u32, pp: u32) -> u32 {
        0x9 << 28 | rs << 16 | pp << 14 | rd
    }

    // L4_return: 1001 0110000 Rs PP0000-- ---ddddd.
    fn dealloc_return(rs: u32, rd: u32, pp: u32) -> u32 {
        0x9 << 28 | 0x30 << 21 | rs << 16 | pp << 14 | rd
    }

    // A2_nop: 0111 1111 0------- PP------ --------.
    fn nop(pp: u32) -> u32 {
        0x7f << 24 | pp << 14
    }

    // A4_ext (immext): ICLASS 0000, u26 = bits27-16,13-8,7-0.
    fn immext(raw26: u32, pp: u32) -> u32 {
        ((raw26 >> 14) & 0xfff) << 16 | pp << 14 | ((raw26 >> 8) & 0x3f) << 8 | (raw26 & 0xff)
    }

    // Duplex: ICLASS=(bits31-29,bit13), high=(28-16), PP=00, low=(12-0).
    fn duplex(class4: u32, low: u32, high: u32) -> u32 {
        ((class4 >> 1) & 7) << 29 | high << 16 | (class4 & 1) << 13 | low
    }

    // Duplex register: 0-7 -> r0-r7, 8-15 -> r16-r23.
    fn sr(r: u32) -> u32 {
        if r < 8 { r } else { r - 8 }
    }

    #[test]
    fn alu3op_reg_reg() {
        // A2_add MajOp 0011 MinOp 000: r1 = add(r2, r3).
        let i = one(&[alu3(3, 0, 2, 3, 1, END)]);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2, r3; packet_end");
        // A2_sub MajOp 0011 MinOp 001: Rd = sub(Rt, Rs) -- the Rs
        // field (2) is the subtrahend, the Rt field (3) the minuend.
        let i = one(&[alu3(3, 1, 2, 3, 1, END)]);
        assert_eq!(i.mnemonic, "sub");
        assert_eq!(i.operands, "r1, r3, r2; packet_end");
        // A2_and/or/xor: MajOp 0001, MinOp 000/001/011.
        for (min, op) in [(0, "and"), (1, "or"), (3, "xor")] {
            let i = one(&[alu3(1, min, 2, 3, 1, END)]);
            assert_eq!(i.mnemonic, op);
            assert_eq!(i.operands, "r1, r2, r3; packet_end");
        }
    }

    #[test]
    fn transfer_and_nop() {
        // A2_tfr: r17 = r21, printed as mov.
        let i = one(&[tfr(21, 17, END)]);
        assert_eq!(i.text(), "mov r17, r21; packet_end");
        // A2_tfrsi #s16: 0x1234 and -1.
        let i = one(&[tfrsi(0x1234, 1, END)]);
        assert_eq!(i.text(), "mov r1, #0x1234; packet_end");
        let i = one(&[tfrsi(0xffff, 1, END)]);
        assert_eq!(i.text(), "mov r1, #-1; packet_end");
        // A2_tfril (MajOp 0001): r17.l = #0x15; tfrih r17.h.
        let i = one(&[tfri_half(1, 0x15, 17, END)]);
        assert_eq!(i.text(), "mov r17.l, #0x15; packet_end");
        let i = one(&[tfri_half(2, 0x8000, 17, END)]);
        assert_eq!(i.text(), "mov r17.h, #0x8000; packet_end");
        // A2_addi: r1 = add(r2, #-16) (imm raw = -16 as u16).
        let i = one(&[addi((-16i32) as u32 & 0xffff, 2, 1, END)]);
        assert_eq!(i.text(), "add r1, r2, #-0x10; packet_end");
        // A2_nop with end parse bits is the canonical 0x7F00C000.
        let i = one(&[nop(END)]);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.operands, "packet_end");
        assert_eq!(i.kind, InstrKind::Nop);
        assert_eq!(i.bytes, vec![0x00, 0xC0, 0x00, 0x7F]);
    }

    #[test]
    fn jumps_calls_and_targets() {
        // jump +0x40 from 0x1000: imm22 raw = 0x40 >> 2 = 16.
        let i = one(&[jump_imm(false, 16, END)]);
        assert_eq!(i.text(), "jump 0x1040; packet_end");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1040));
        // call -0x10: raw22 = (-4) & 0x3FFFFF.
        let i = one(&[jump_imm(true, (-4i32) as u32 & 0x3f_ffff, END)]);
        assert_eq!(i.text(), "call 0xFF0; packet_end");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0xFF0));
        // jumpr r31 / callr r5 (register targets: no imm target).
        let i = one(&[jumpr(31, END)]);
        assert_eq!(i.text(), "jumpr r31; packet_end");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        let i = one(&[callr(5, END)]);
        assert_eq!(i.text(), "callr r5; packet_end");
        assert_eq!(i.kind, InstrKind::Call);
        // Conditional jump: sense=1 (!p0), DN=1 (.new), PT=0 (:nt),
        // disp +0x18 (raw15 = 6).
        let i = one(&[cond_jump(1, 0, 0, 1, 6, END)]);
        assert_eq!(i.mnemonic, "jump:nt");
        assert_eq!(i.operands, "if (!p0.new) 0x1018; packet_end");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1018));
    }

    #[test]
    fn loads_stores_io() {
        // L2_loadri_io Type 1100 (memw, scale 2): raw 2 -> +8.
        let i = one(&[load_io(0b1100, 2, 2, 1, END)]);
        assert_eq!(i.text(), "memw r1, r2+#8; packet_end");
        // L2_loadrb_io Type 1000 (memb), raw -4 -> #-4.
        let i = one(&[load_io(0b1000, 2, (-4i32) as u32 & 0x7ff, 1, END)]);
        assert_eq!(i.text(), "memb r1, r2+#-4; packet_end");
        // L2_loadrh_io Type 1010 (memh, scale 1): raw 4 -> +8.
        let i = one(&[load_io(0b1010, 2, 4, 1, END)]);
        assert_eq!(i.text(), "memh r1, r2+#8; packet_end");
        // L2_loadrub_io Type 1001 / memuh 1011.
        let i = one(&[load_io(0b1001, 2, 3, 1, END)]);
        assert_eq!(i.text(), "memub r1, r2+#3; packet_end");
        let i = one(&[load_io(0b1011, 2, 3, 1, END)]);
        assert_eq!(i.text(), "memuh r1, r2+#6; packet_end");
        // L2_loadrd_io Type 1110 (memd, scale 3), pair dest r17:16.
        let i = one(&[load_io(0b1110, 2, 1, 16, END)]);
        assert_eq!(i.text(), "memd r17:16, r2+#8; packet_end");
        // S2_storeri_io Type 1100: memw(r29+#-4) = r31 (raw -1 -> -4).
        let i = one(&[store_io(0b1100, 29, 31, (-1i32) as u32 & 0x7ff, END)]);
        assert_eq!(i.text(), "memw r29+#-4, r31; packet_end");
        // S2_storerb_io Type 1000: memb(r2+#0) = r3.
        let i = one(&[store_io(0b1000, 2, 3, 0, END)]);
        assert_eq!(i.text(), "memb r2+#0, r3; packet_end");
        // S2_storerf_io Type 1011: upper-half source Rt.H.
        let i = one(&[store_io(0b1011, 2, 3, 0, END)]);
        assert_eq!(i.text(), "memh r2+#0, r3.H; packet_end");
        // S2_storerd_io Type 1110: pair source r21:20.
        let i = one(&[store_io(0b1110, 2, 20, 1, END)]);
        assert_eq!(i.text(), "memd r2+#8, r21:20; packet_end");
    }

    #[test]
    fn stack_frame_ops() {
        // S2_allocframe Rx=r29 (canonical): raw11 8 -> #0x40.
        let i = one(&[allocframe(29, 8, END, false)]);
        assert_eq!(i.text(), "allocframe #0x40; packet_end");
        // L2_deallocframe canonical r31:30/r30 prints plain.
        let i = one(&[deallocframe(30, 30, END)]);
        assert_eq!(i.mnemonic, "deallocframe");
        assert_eq!(i.operands, "packet_end");
        assert_eq!(i.kind, InstrKind::Normal);
        // L4_return canonical: dealloc_return, Ret kind.
        let i = one(&[dealloc_return(30, 30, END)]);
        assert_eq!(i.mnemonic, "dealloc_return");
        assert_eq!(i.operands, "packet_end");
        assert_eq!(i.kind, InstrKind::Ret);
    }

    #[test]
    fn duplex_subinstructions() {
        // SA1_tfr low (10000 ssssdddd): r1 = r17 (subreg 9 = r17).
        let low_tfr = 0b10000 << 8 | sr(17) << 4 | sr(1);
        // SA1_seti high (010iiiiiidddd): r2 = #5.
        let high_seti = 0b010 << 10 | 5 << 4 | sr(2);
        // Duplex class 3 = A/A; slot0 (low) prints first, both
        // halves joined by ";" in the operands, mnemonic duplex.
        let i = one(&[duplex(3, low_tfr, high_seti)]);
        assert_eq!(i.mnemonic, "duplex");
        assert_eq!(i.operands, "r1 = r17; r2 = #5; packet_end");
        // Duplex class 5 = L2/A: SL2_loadri_sp (1110iiiiiidddd)
        // r1 = memw(r29+#8), then SA1_inc (10001ssssdddd) r2 = add(r3,#1).
        let low_ld = 0b1110 << 9 | 2 << 4 | sr(1);
        let high_inc = 0b10001 << 8 | sr(3) << 4 | sr(2);
        let i = one(&[duplex(5, low_ld, high_inc)]);
        assert_eq!(
            i.operands,
            "r1 = memw(r29+#8); r2 = add(r3, #1); packet_end"
        );
        // Duplex class 7 = S2/A: SS2_allocframe (1110iiiii----)
        // allocframe(#8), then SA1_setin1 (1101--0--dddd) r3 = #-1.
        let low_af = 0b1110 << 9 | 1 << 4;
        let high_neg1 = 0b1101 << 9 | sr(3);
        let i = one(&[duplex(7, low_af, high_neg1)]);
        assert_eq!(i.operands, "allocframe(#8); r3 = #-1; packet_end");
        // Duplex class 15 is reserved: whole word is .inst.
        let w = duplex(15, low_tfr, high_seti);
        let i = one(&[w]);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.operands, format!("0x{w:08X}; packet_end"));
        // Unknown L2 sub-instruction (top7 1111110) becomes a
        // 13-bit .inst segment; the L1 high half still decodes.
        // Duplex class 1 = L2/L1; high = SL1_loadri_io r1 = memw(r2+#0).
        let high_ld = sr(2) << 4 | sr(1);
        let i = one(&[duplex(1, 0b1111110 << 6, high_ld)]);
        assert_eq!(i.operands, ".inst 0x1F80; r1 = memw(r2+#0); packet_end");
    }

    #[test]
    fn full_packet_and_endloop() {
        // { r1 = add(r2,#0x10); r3 = memw(r1+#0); jump +0x40 }
        // at 0x1000: parse 01,01,11, one Instruction per word.
        // The jump immediate is relative to the packet base
        // (0x1000): raw22 = 0x40 >> 2 = 16 -> target 0x1040.
        let words = [
            addi(16, 2, 1, 1),
            load_io(0b1100, 1, 0, 3, 1),
            jump_imm(false, 16, END),
        ];
        let v = sweep(&le_words(&words), 0x1000, true);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].addr, 0x1000);
        assert_eq!(v[0].bytes.len(), 4);
        assert_eq!(v[0].text(), "add r1, r2, #0x10");
        assert_eq!(v[1].addr, 0x1004);
        assert_eq!(v[1].text(), "memw r3, r1+#0");
        assert_eq!(v[2].addr, 0x1008);
        assert_eq!(v[2].text(), "jump 0x1040; packet_end");
        assert_eq!(v[2].kind, InstrKind::Jump);
        assert_eq!(v[2].target, Some(0x1040));
        // Endloop0: first-word parse 10, annotated in operands.
        let v = sweep(&le_words(&[nop(2), nop(END)]), 0x1000, true);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].operands, "endloop0");
        assert_eq!(v[1].operands, "packet_end");
        assert_eq!(v[1].kind, InstrKind::Nop);
        // Endloop1: second-word parse 10 (needs 3 words to end).
        let v = sweep(&le_words(&[nop(1), nop(2), nop(END)]), 0x1000, true);
        assert_eq!(v[1].operands, "endloop1");
        // Both loops ending on the same packet.
        let v = sweep(&le_words(&[nop(2), nop(2), nop(END)]), 0x1000, true);
        assert_eq!(v[0].operands, "endloop0");
        assert_eq!(v[1].operands, "endloop1");
        assert_eq!(v[2].operands, "packet_end");
    }

    #[test]
    fn unknown_extender_and_bounds() {
        // ICLASS 1000 (XTYPE) word is outside the subset.
        let w = 0x8 << 28 | END << 14 | 0x123;
        let i = one(&[w]);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.operands, format!("0x{w:08X}; packet_end"));
        // immext word (ICLASS 0000, parse 01) does not end the
        // packet; the following word does. u26 = bits27-16,13-8,7-0.
        let raw = 0x123u32;
        let ext = ((raw >> 14) & 0xfff) << 16 | 1 << 14 | ((raw >> 8) & 0x3f) << 8 | (raw & 0xff);
        let v = sweep(&le_words(&[ext, tfr(2, 1, END)]), 0x1000, true);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].text(), "immext #0x123");
        assert_eq!(v[1].text(), "mov r1, r2; packet_end");
        // Bounds: empty input emits nothing; a partial trailing
        // word becomes one .inst with the bytes present.
        assert!(sweep(&[], 0x1000, true).is_empty());
        let v = sweep(&[0u8; 3], 0x1000, true);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 3);
        let mut bytes = le_words(&[nop(END)]);
        bytes.extend_from_slice(&[0xff; 2]);
        let v = sweep(&bytes, 0x1000, true);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].mnemonic, ".inst");
        assert_eq!(v[1].bytes.len(), 2);
        // Big-endian read of the same word decodes identically.
        let be: Vec<u8> = nop(END).to_be_bytes().to_vec();
        let v = sweep(&be, 0x1000, false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, "nop");
    }

    #[test]
    fn immext_extends_following_immediate() {
        // Extender supplies bits 31-6, the following word supplies
        // bits 5-0 of its semantic immediate (overlapping in-word
        // bits are zero in a valid extended encoding).
        // tfrsi: value 0x12345678 -> ext = v>>6, field low6 = v&0x3f.
        let v: u32 = 0x1234_5678;
        let words = [
            immext((v >> 6) & 0x3ff_ffff, 1),
            tfrsi(v & 0x3f, 1, 1),
            tfrsi(0x7fff, 2, END),
        ];
        let out = sweep(&le_words(&words), 0x1000, true);
        assert_eq!(out.len(), 3);
        assert_eq!(
            out[0].text(),
            format!("immext #0x{:X}", (v >> 6) & 0x3ff_ffff)
        );
        assert_eq!(out[1].text(), "mov r1, #0x12345678");
        // Consumed: the next tfrsi prints its in-word s16 only.
        assert_eq!(out[2].text(), "mov r2, #0x7FFF; packet_end");
        // Negative extended tfrsi: -0x12345.
        let v = (-0x12345i32) as u32;
        let out = sweep(
            &le_words(&[immext((v >> 6) & 0x3ff_ffff, 1), tfrsi(v & 0x3f, 3, END)]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "mov r3, #-0x12345; packet_end");
        // addi extended: Rd = add(Rs, ##s32), value 0x10040.
        let v: u32 = 0x1_0040;
        let out = sweep(
            &le_words(&[immext((v >> 6) & 0x3ff_ffff, 1), addi(v & 0x3f, 2, 1, END)]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "add r1, r2, #0x10040; packet_end");
        // Load io offset extended (unscaled): memw offset 0x12344.
        // Semantic base is raw<<2; raw low4 = offset bits 5:2.
        let v: u32 = 0x1_2344;
        let out = sweep(
            &le_words(&[
                immext((v >> 6) & 0x3ff_ffff, 1),
                load_io(0b1100, 2, (v >> 2) & 0xf, 1, END),
            ]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "memw r1, r2+#0x12344; packet_end");
        // Store io offset extended: memw offset 0x234.
        let v: u32 = 0x234;
        let out = sweep(
            &le_words(&[
                immext((v >> 6) & 0x3ff_ffff, 1),
                store_io(0b1100, 2, 3, (v >> 2) & 0xf, END),
            ]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "memw r2+#0x234, r3; packet_end");
        // Direct jump target extended: offset 0x12340 from packet base.
        let v: u32 = 0x1_2340;
        let out = sweep(
            &le_words(&[
                immext((v >> 6) & 0x3ff_ffff, 1),
                jump_imm(false, (v >> 2) & 0xf, END),
            ]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "jump 0x13340; packet_end");
        assert_eq!(out[1].target, Some(0x13340));
        // Plain allocframe extended (u11:3 semantic, unsigned combined).
        let v: u32 = 0x1_2348;
        let out = sweep(
            &le_words(&[
                immext((v >> 6) & 0x3ff_ffff, 1),
                allocframe(29, (v >> 3) & 7, END, false),
            ]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "allocframe #0x12348; packet_end");
        // tfril is not an extendable form: extender is consumed
        // with no effect on the in-word u16.
        let out = sweep(
            &le_words(&[immext(0x123, 1), tfri_half(1, 0x15, 17, END)]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "mov r17.l, #0x15; packet_end");
    }

    #[test]
    fn immext_alone_at_eof_and_packet_end() {
        // Lone immext (parse 01) at EOF: emitted plain, no follower.
        let out = sweep(&le_words(&[immext(0x123, 1)]), 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text(), "immext #0x123");
        // immext ending a packet (parse 11) also stands alone.
        let out = sweep(&le_words(&[immext(0x123, END)]), 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text(), "immext #0x123; packet_end");
        // An extender does not leak across a packet boundary.
        let v: u32 = 0x1234_5678;
        let out = sweep(
            &le_words(&[immext((v >> 6) & 0x3ff_ffff, END), tfrsi(0x10, 1, END)]),
            0x1000,
            true,
        );
        assert_eq!(out[1].text(), "mov r1, #0x10; packet_end");
    }

    #[test]
    fn immext_before_duplex_slot1_only() {
        // SA1_seti in slot 1 (high half) is extendable;
        // SA1_addi (#s7) likewise. Slot-0 halves are not.
        let low_tfr = 0b10000 << 8 | sr(17) << 4 | sr(1);
        let high_seti = 0b010 << 10 | 5 << 4 | sr(2);
        // Extended seti value 0x1C5: ext = v>>6 = 7, low6 = 5.
        let v: u32 = 0x1c5;
        let out = sweep(
            &le_words(&[
                immext((v >> 6) & 0x3ff_ffff, 1),
                duplex(3, low_tfr, high_seti),
            ]),
            0x1000,
            true,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].mnemonic, "duplex");
        assert_eq!(out[1].operands, "r1 = r17; r2 = #0x1C5; packet_end");
        // Slot-1 SA1_inc is not extendable: unchanged.
        let high_inc = 0b10001 << 8 | sr(3) << 4 | sr(2);
        let out = sweep(
            &le_words(&[immext(7, 1), duplex(3, low_tfr, high_inc)]),
            0x1000,
            true,
        );
        assert_eq!(out[1].operands, "r1 = r17; r2 = add(r3, #1); packet_end");
        // Slot-0 seti does not take the extension (high half is tfr).
        let low_seti = 0b010 << 10 | 5 << 4 | sr(1);
        let high_tfr = 0b10000 << 8 | sr(17) << 4 | sr(2);
        let out = sweep(
            &le_words(&[immext(7, 1), duplex(3, low_seti, high_tfr)]),
            0x1000,
            true,
        );
        assert_eq!(out[1].operands, "r1 = #5; r2 = r17; packet_end");
    }
}

mod i860_tests {
    use decompilation_craft::isa::i860::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    #[test]
    fn common_i860() {
        let i = d(0xA000_0000); // shl r0,r0,r0
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // addu r1,r2,r3: op 100000, src2=2, dest=3, src1=1
        let i = d(0x8000_0000 | (2 << 21) | (3 << 16) | (1 << 11));
        assert_eq!(i.mnemonic, "addu");
        assert_eq!(i.operands, "r1, sp, fp"); // grnames: r2=sp, r3=fp
        // adds #-5,r2,r3: op 100101, imm16 = 0xFFFB
        let i = d(0x9400_0000 | (2 << 21) | (3 << 16) | 0xFFFB);
        assert_eq!(i.mnemonic, "adds");
        assert!(i.operands.contains("-5"), "{}", i.operands);
        // and #0x1234,r2,r3: op 110001 (bitwise imm is unsigned hex)
        let i = d(0xC400_0000 | (2 << 21) | (3 << 16) | 0x1234);
        assert_eq!(i.mnemonic, "and");
        assert!(i.operands.contains("0x1234"), "{}", i.operands);
        // orh: op 111011
        let i = d(0xEC00_0000 | (2 << 21) | (3 << 16) | 0x1234);
        assert_eq!(i.mnemonic, "orh");
        // ld.l r1(r2),r3: op 000100 bit0=1, src1=1, src2=2, dest=3
        let i = d(0x1000_0001 | (2 << 21) | (3 << 16) | (1 << 11));
        assert_eq!(i.mnemonic, "ld.l");
        assert_eq!(i.operands, "r1(sp), fp");
        // ld.b #0x10(sp),r1: op 000001, src2=2 (sp), dest=1, imm=0x10
        let i = d(0x0400_0000 | (2 << 21) | (1 << 16) | 0x10);
        assert_eq!(i.mnemonic, "ld.b");
        assert_eq!(i.operands, "0x10(sp), r1");
        // st.l fp,8(sp): op 000111 bit0=1, src1=3 (fp), src2=2,
        // split imm: dest field 0 (high), low11 = 8
        let i = d(0x1C00_0001 | (2 << 21) | (3 << 11) | 8);
        assert_eq!(i.mnemonic, "st.l");
        assert_eq!(i.operands, "fp, 8(sp)");
        // fld.d r1(r2),f4: op 001000, size bits 00, fdest=4
        let i = d(0x2000_0000 | (2 << 21) | (4 << 16) | (1 << 11));
        assert_eq!(i.mnemonic, "fld.d");
        assert_eq!(i.operands, "r1(sp), f4");
        // fld.l #0x10(sp)++,f4: op 001001, size bits 01, bit0=1, imm 0x10
        let i = d(0x2400_0003 | (2 << 21) | (4 << 16) | 0x10);
        assert_eq!(i.mnemonic, "fld.l");
        assert_eq!(i.operands, "0x10(sp)++, f4");
        // bc +2 words: op 011100, lbroff=2 -> pc+4+8
        let i = d(0x7000_0002);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.target, Some(0x100C));
        assert_eq!(i.kind, InstrKind::CondJump);
        // call -1 words: op 011011, lbroff=-1 -> pc+4-4 = pc
        let i = d(0x6C00_0000 | 0x03FF_FFFF);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.target, Some(0x1000));
        assert_eq!(i.kind, InstrKind::Call);
        // bte r1,r2,+1 word: op 010110, src1=1, src2=2, sbroff low=1
        let i = d(0x5800_0000 | (2 << 21) | (1 << 11) | 1);
        assert_eq!(i.mnemonic, "bte");
        assert_eq!(i.target, Some(0x1008));
        // bri r31: op 010000, src1 field = 31
        let i = d(0x4000_0000 | (31 << 11));
        assert_eq!(i.mnemonic, "bri");
        assert_eq!(i.operands, "r31");
        assert_eq!(i.kind, InstrKind::Jump);
        // trap r1,r2,r3: op 010001
        let i = d(0x4400_0000 | (2 << 21) | (3 << 16) | (1 << 11));
        assert_eq!(i.mnemonic, "trap");
        assert_eq!(i.operands, "r1, sp, fp");
        // fadd.ss f1,f2,f3: FP escape match 0x48000030 + fields
        let i = d(0x4800_0030 | (2 << 21) | (3 << 16) | (1 << 11));
        assert_eq!(i.mnemonic, "fadd.ss");
        assert_eq!(i.operands, "f1, f2, f3");
        // dual bit set -> d. prefix
        let i = d(0x4800_0030 | (2 << 21) | (3 << 16) | (1 << 11) | 0x200);
        assert_eq!(i.mnemonic, "d.fadd.ss");
        // shl #5,r2,r3: op 101001
        let i = d(0xA400_0000 | (2 << 21) | (3 << 16) | 5);
        assert_eq!(i.mnemonic, "shl");
        assert!(i.operands.starts_with("5,"), "{}", i.operands);
        // calli r31: core escape op 010011 low5=2, src1=31
        let i = d(0x4C00_0002 | (31 << 11));
        assert_eq!(i.mnemonic, "calli");
        assert_eq!(i.kind, InstrKind::Call);
        // intovr: core escape low5=4
        let i = d(0x4C00_0004);
        assert_eq!(i.mnemonic, "intovr");
    }

    #[test]
    fn sweep_le_inst() {
        let words: [u32; 2] = [0xA000_0000, 0x4C00_0000];
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let all = sweep(&bytes, 0x1000, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].mnemonic, "nop");
        // core escape with low5=0 is reserved -> .inst, width 4
        assert_eq!(all[1].mnemonic, ".inst");
        assert_eq!(all[1].bytes.len(), 4);
    }
}

mod ip2k_tests {
    use decompilation_craft::isa::ip2k::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u16, addr: u64) -> Instruction {
        decode(u32::from(word), addr, &word.to_be_bytes()).unwrap()
    }

    #[test]
    fn jmp_call_absolute() {
        // e0 01 jmp $00002 at 0 and again at 8: absolute target
        let i = d(0xE001, 0);
        assert_eq!((i.mnemonic.as_str(), i.target), ("jmp", Some(2)));
        let i = d(0xE001, 8);
        assert_eq!(i.target, Some(2));
        // f0 00 jmp $02000: bits12-0 = 0x1000 <<1
        let i = d(0xF000, 2);
        assert_eq!(i.target, Some(0x2000));
        assert_eq!(i.operands, "$02000");
        // e5 c8 jmp $00b90
        assert_eq!(d(0xE5C8, 0xA).target, Some(0xB90));
        // c0 02 call $00004 (call: bits15-13=110, target 2<<1)
        let i = d(0xC002, 0x10);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.target, Some(4));
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn bit_ops() {
        // b2 01 sb $01,1 : fr=0x01 (unnamed -> $01), bit=(0xB201>>9)&7=1
        let i = d(0xB201, 0x20);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("sb", "$01, 1"));
        // be 19 sb INTED,7 : fr=0x19, bit=7
        let i = d(0xBE19, 0x22);
        assert_eq!(i.operands, "INTED, 7");
        // b8 19 sb INTED,4
        assert_eq!(d(0xB819, 0x24).operands, "INTED, 4");
        // 92 01 setb $01,1 ; 82 01 clrb
        assert_eq!(d(0x9201, 0x40).mnemonic, "setb");
        assert_eq!(d(0x8201, 0x50).mnemonic, "clrb");
        // ae 0b snb STATUS,7
        assert_eq!(d(0xAE0B, 0x32).operands, "STATUS, 7");
    }

    #[test]
    fn lit8_group() {
        // 7f 19 xor W,#$19
        let i = d(0x7F19, 0x62);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("xor", "W,#$19")
        );
        // 78 00 retw #$00 (no W operand, Ret kind)
        let i = d(0x7800, 0xC0);
        assert_eq!(i.mnemonic, "retw");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.operands, "#$00");
        // 71 19 loadl #$19 ; 70 00 loadh #$00
        assert_eq!(d(0x7119, 0x122).operands, "#$19");
        assert_eq!(d(0x7000, 0x130).mnemonic, "loadh");
        // 74 00 push #$00 ; 7c 00 mov W,#$00
        assert_eq!(d(0x7400, 0).mnemonic, "push");
        assert_eq!(d(0x7C00, 0).operands, "W,#$00");
        // 75 00 is a hole in the table -> None (.inst via sweep)
        assert!(decode(0x7500, 0, &[0x75, 0x00]).is_none());
    }

    #[test]
    fn fr_w_group() {
        // mov fr,W = 0x0200|fr ; mov W,fr = 0x2000|fr (fr=0x19 INTED)
        let i = d(0x0219, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "INTED,W")
        );
        let i = d(0x2019, 0);
        assert_eq!(i.operands, "W,INTED");
        // inc fr = 0x2a19 alone-form
        let i = d(0x2A19, 0);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("inc", "INTED"));
        // addc fr,W = 0x5e19 ; subc W,fr = 0x4819
        assert_eq!(d(0x5E19, 0).operands, "INTED,W");
        assert_eq!(d(0x4819, 0).operands, "W,INTED");
        // clr/test alone forms
        assert_eq!(d(0x0619, 0).mnemonic, "clr");
        assert_eq!(d(0x2219, 0).mnemonic, "test");
        // unnamed fr prints $xx
        assert_eq!(d(0x2A38, 0).operands, "$38");
        // 0x5200 hole -> None
        assert!(decode(0x5200, 0, &[0x52, 0x00]).is_none());
    }

    #[test]
    fn control_words() {
        assert_eq!(d(0x0000, 0).kind, InstrKind::Nop);
        // reti #3 = 000b
        let i = d(0x000B, 0x476);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("reti", "#$3"));
        assert_eq!(i.kind, InstrKind::Ret);
        // ret = 0007, system = 00ff
        assert_eq!(d(0x0007, 0).kind, InstrKind::Ret);
        assert_eq!(d(0x00FF, 0).mnemonic, "system");
        // speed #$19 = 0119
        let i = d(0x0119, 0x442);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("speed", "#$19")
        );
        // page raw field: 0015 -> #$5
        let i = d(0x0015, 0x45C);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("page", "#$5"));
        // skip words
        assert_eq!(d(0xA009, 0).mnemonic, "skip");
        assert_eq!(d(0xB00B, 0).mnemonic, "sc");
        assert_eq!(d(0xA40B, 0).mnemonic, "snz");
    }

    #[test]
    fn sweep_misc() {
        // holes sweep as .inst halfwords, alignment kept
        let v = sweep(&[0x75, 0x00, 0x00, 0x00], 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[1].mnemonic, "nop");
        // little-endian stream: xor W,#$19 stored LE
        let v = sweep(&0x7F19u16.to_le_bytes(), 0, true);
        assert_eq!(v[0].mnemonic, "xor");
        assert!(sweep(&[], 0, false).is_empty());
        assert_eq!(sweep(&[0x00], 0, false)[0].mnemonic, ".inst");
    }
}

mod iq2000_tests {
    use decompilation_craft::isa::iq2000::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32, addr: u64) -> Instruction {
        decode_word(word, addr, &word.to_be_bytes()).unwrap()
    }

    #[test]
    fn special() {
        // add r0,r0,r0 = 00 00 00 20 (allinsn.d); nop is all-zero
        assert_eq!(d(0x0000_0020, 0).mnemonic, "add");
        let i = d(0, 0);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // sll r1,r2,3: funct0, rt2, rd1, sa3 -> 0|2<<16|1<<11|3<<6
        let i = d(0x0002_08C0, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("sll", "r1, r2, 3")
        );
        // sllv r1,r2,r3: funct4 -> 3<<21|2<<16|1<<11|4
        assert_eq!(d(0x0062_0804, 0).mnemonic, "sllv");
        // jr r31: funct8, rs31 -> 31<<21|8 = 0x03E00008
        let i = d(0x03E0_0008, 0);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jr", InstrKind::Jump));
        // jalr r31,r1-style: funct9, rd1, rs31
        let i = d(0x03E0_0809, 0);
        assert_eq!(i.mnemonic, "jalr");
        assert_eq!(i.kind, InstrKind::Call);
        // ado16 funct 0x29, mrgb funct 0x2d (mask field 0)
        assert_eq!(d(0x0000_0029, 0).mnemonic, "ado16");
        assert_eq!(d(0x0000_002D, 0).mnemonic, "mrgb");
        // syscall exact funct C with code 0
        assert_eq!(d(0x0000_000C, 0).mnemonic, "syscall");
        // break exact word
        assert_eq!(d(0x0000_000D, 0).mnemonic, "break");
    }

    #[test]
    fn imm_and_loads() {
        // addi r0,r0,0xfffc = 20 00 ff fc (signed -4 -> fmt_imm 0xFFFC? no:
        // simm=-4 prints -4) - binutils prints 0xfffc raw; we print signed.
        let i = d(0x2000_FFFC, 4);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r0, r0, -4");
        // addiu r0,r0,4 = 24 00 00 04
        assert_eq!(d(0x2400_0004, 8).operands, "r0, r0, 4");
        // andi r0,r0,0xdead = 30 00 de ad (zero-extended)
        let i = d(0x3000_DEAD, 0x18);
        assert_eq!(i.operands, "r0, r0, 0xDEAD");
        // lui r1,0x1234: op15 rs0 rt1 imm -> 0x3C011234
        let i = d(0x3C01_1234, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("lui", "r1, 0x1234")
        );
        // lw r1,8(r2): op35 rs2 rt1 imm8 -> 0x8C410008
        let i = d(0x8C41_0008, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("lw", "r1, 8(r2)")
        );
        // sw r1,8(r2): op43 -> 0xAC41_0008
        assert_eq!(d(0xAC41_0008, 0).mnemonic, "sw");
        // ldw/sdw ops 48/56
        assert_eq!(d(0xC000_0000, 0).mnemonic, "ldw");
        assert_eq!(d(0xE000_0000, 0).mnemonic, "sdw");
        // andoi op44 B0..., orui op47 BC..., andoui op63 FC...
        assert_eq!(d(0xB000_0000, 0).mnemonic, "andoi");
        assert_eq!(d(0xBC00_0000, 0).mnemonic, "orui");
        assert_eq!(d(0xFC00_0000, 0).mnemonic, "andoui");
    }

    #[test]
    fn branches_jumps() {
        // beq r0,r0,target0 at 0x8c: imm 0xffdc=-36 -> 0x8c+4-144=0
        let i = d(0x1000_FFDC, 0x8C);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0));
        assert_eq!(i.kind, InstrKind::CondJump);
        // beql at 0x90 imm 0xffdb=-37 -> 0x90+4-148=0
        let i = d(0x5000_FFDB, 0x90);
        assert_eq!(i.target, Some(0));
        // bltz r1,+2: op1 rt0 rs1 imm2 -> 5<<... word=1<<26|1<<21|2
        let i = d(0x0420_0002, 0x100);
        assert_eq!(i.mnemonic, "bltz");
        assert_eq!(i.target, Some(0x10C));
        // bgez rt=1, blez op6 rt0
        assert_eq!(d(0x0421_0000, 0).mnemonic, "bgez");
        assert_eq!(d(0x1800_0000, 0).mnemonic, "blez");
        assert_eq!(d(0x1C00_0000, 0).mnemonic, "bgtz");
        // jal 0 = 0c 00 00 00 at 0x1fc -> target 0 (index 0, pc top 0)
        let i = d(0x0C00_0000, 0x1FC);
        assert_eq!(i.mnemonic, "jal");
        assert_eq!(i.target, Some(0));
        assert_eq!(i.kind, InstrKind::Call);
        // j with index 0x10 at 0x1000 -> 0x40
        let i = d(0x0800_0010, 0x1000);
        assert_eq!(i.target, Some(0x40));
    }

    #[test]
    fn cop_and_unknown() {
        // mfc0 r1,r2: op16 rs0 rt1 rd2 funct0 -> 0x40010800? compute:
        // 16<<26 | 1<<16 | 2<<11 = 0x40010800... rt=1<<16, rd=2<<11
        let w = (16u32 << 26) | (1 << 16) | (2 << 11);
        let i = d(w, 0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mfc0", "r1, r2")
        );
        // rfe exact
        assert_eq!(d(0x4200_0010, 0).mnemonic, "rfe");
        // COP2 CAM word (op19) -> .inst via sweep
        let v = sweep(&0x4C00_0000u32.to_be_bytes(), 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        // ram op39 (0x9C..) is op39? ram val 9C000000 op=39 -> not covered
        let v = sweep(&0x9C00_0000u32.to_be_bytes(), 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert!(sweep(&[], 0, false).is_empty());
        assert_eq!(sweep(&[0u8; 2], 0, false).len(), 0);
    }
}

mod lm32_tests {
    use decompilation_craft::isa::lm32::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    #[test]
    fn common_lm32() {
        // nop: addi r0, r0, 0 = OP 13<<26.
        let i = d(0x3400_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        // addi r1, r0, 1: OP13 | R1=1<<16 | 1.
        let i = d(0x3401_0001);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r1, r0, 1");
        // No subi opcode: addi r1, r0, -1 disassembles as addi.
        let i = d(0x3401_FFFF);
        assert_eq!(i.mnemonic, "addi");
        assert_eq!(i.operands, "r1, r0, -1");
        // add r3, r1, r2: OP45 | R0=1<<21 | R1=2<<16 | R2=3<<11.
        let i = d(0xB422_1800);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r3, r1, r2");
        assert_eq!(d(0xC822_1800).mnemonic, "sub");
        assert_eq!(d(0x8822_1800).mnemonic, "mul");
        // muli r1, r0, 3: OP2 | R1=1<<16 | 3.
        assert_eq!(d(0x0801_0003).mnemonic, "muli");
        // andi r1, r0, 0xFF: OP8, unsigned imm.
        let i = d(0x2001_00FF);
        assert_eq!(i.mnemonic, "andi");
        assert_eq!(i.operands, "r1, r0, 0xFF");
        // lw r5, (r4+8): OP10 | R0=4<<21 | R1=5<<16 | 8.
        let i = d(0x2885_0008);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "r5, (r4+8)");
        // sw (r4+8), r5: OP22, same fields.
        let i = d(0x5885_0008);
        assert_eq!(i.mnemonic, "sw");
        assert_eq!(i.operands, "(r4+8), r5");
        // sextb/sexth r3, r1: OP44/55 | R0=1<<21 | R2=3<<11.
        assert_eq!(d(0xB020_1800).mnemonic, "sextb");
        assert_eq!(d(0xDC20_1800).mnemonic, "sexth");
        assert_eq!(d(0xB020_1800).operands, "r3, r1");
        // cmpge r3, r1, r2: OP59 register form.
        assert_eq!(d(0xEC22_1800).mnemonic, "cmpge");
    }

    #[test]
    fn branches_calls_and_returns() {
        // be r1, r2, +16 at 0x1000: OP17 | 1<<21 | 2<<16 | imm=4 (<<2).
        let i = d(0x4422_0004);
        assert_eq!(i.mnemonic, "be");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1010));
        assert_eq!(i.operands, "r1, r2, 0x1010");
        // bne r1, r2, -4: OP23, imm16 = 0xFFFF (-1<<2).
        let i = d(0x5C22_FFFF);
        assert_eq!(i.mnemonic, "bne");
        assert_eq!(i.target, Some(0x0FFC));
        // bg is OP18; bgeu OP20, bgu OP21 share the format.
        assert_eq!(d(0x4822_0002).mnemonic, "bg");
        // calli +16: OP62 | call field 4 (<<2) at 0x1000.
        let i = d(0xF800_0004);
        assert_eq!(i.mnemonic, "calli");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1010));
        // bi -8: OP56 | call field 0x3FFFFFE (sx26 = -2, <<2 = -8).
        let i = d(0xE3FF_FFFE);
        assert_eq!(i.mnemonic, "bi");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x0FF8));
        // b r15 / call r15: OP48/54 | R0=15<<21, other fields zero.
        let i = d(0xC1E0_0000);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.operands, "r15");
        let i = d(0xD9E0_0000);
        assert_eq!(i.mnemonic, "call");
        assert_eq!(i.kind, InstrKind::Call);
        // ret/eret/bret are b r29/r30/r31 exact words, not b r15.
        let i = d(0xC3A0_0000);
        assert_eq!(i.mnemonic, "ret");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(d(0xC3C0_0000).mnemonic, "eret");
        assert_eq!(d(0xC3C0_0000).kind, InstrKind::Ret);
        // break/scall exact raise words.
        assert_eq!(d(0xAC00_0002).mnemonic, "break");
        assert_eq!(d(0xAC00_0007).mnemonic, "scall");
    }

    #[test]
    fn sweep_endianness_and_inst() {
        // addi r1, r0, 1 big-endian (the LM32 binutils default).
        let be = 0x3401_0001u32.to_be_bytes();
        assert_eq!(sweep(&be, 0x1000, false)[0].mnemonic, "addi");
        let le = 0x3401_0001u32.to_le_bytes();
        assert_eq!(sweep(&le, 0x1000, true)[0].mnemonic, "addi");
        // raise with another exception number is undecoded: .inst.
        let out = sweep(&0xAC00_0003u32.to_be_bytes(), 0x1000, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
    }
}

mod m16c_tests {
    use decompilation_craft::isa::m16c::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        sweep(bytes, 0x1000, true)[0].clone()
    }

    #[test]
    fn core_forms() {
        assert_eq!(d(&[0x04]).mnemonic, "nop");
        let i = d(&[0xf3]);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("rts", InstrKind::Ret));
        assert_eq!(d(&[0xfb]).mnemonic, "reit");
        // mov.w r0, r1: G group 0x39<<1|1 = 0x73, b2 src0/dst1.
        let i = d(&[0x73, 0x01]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "r0, r1")
        );
        // mov.b r0l, r1h: byte regs code0/code3.
        let i = d(&[0x72, 0x03]);
        assert_eq!(i.operands, "r0l, r1h");
        // mov.w #10, r1: 75 C1 0A 00 (0x3A group, sub C, imm16 LE).
        let i = d(&[0x75, 0xc1, 0x0a, 0x00]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov.w", "#0xA, r1")
        );
        assert_eq!(i.bytes.len(), 4);
        // add.w #0x1234, r0: 0x3B group sub4, imm16 after dst code.
        let i = d(&[0x77, 0x40, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add.w", "#0x1234, r0")
        );
        // mov.b #0x12, [a0]: dst code 6.
        let i = d(&[0x74, 0xc6, 0x12]);
        assert_eq!(i.operands, "#0x12, [a0]");
        // mov.w dsp:16[a1], r2: src code 13, dst code 2.
        let i = d(&[0x73, 0xd2, 0x00, 0x01]);
        assert_eq!(i.operands, "0x0100[a1], r2");
        assert_eq!(i.bytes.len(), 4);
        // mov.w dsp:8[a0], abs16: extension order src then dst.
        let i = d(&[0x73, 0x8f, 0x20, 0x00, 0x30]);
        assert_eq!(i.operands, "0x20[a0], 0x3000");
        assert_eq!(i.bytes.len(), 5);
        // mov.w -2[fb], r0: src code 11 is signed dsp:8[fb].
        let i = d(&[0x73, 0xb0, 0xfe]);
        assert_eq!(i.operands, "-2[fb], r0");
        // sub.b r4-ish regs via G group 0x54<<1 = 0xA8: src1 dst2.
        let i = d(&[0xa8, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("sub.b", "r0h, r1l")
        );
        // add.b #3, r1l: Q form (0x64<<1), imm4 = 3, dst code 2.
        let i = d(&[0xc8, 0x32]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add.b", "#3, r1l")
        );
        // cmp.w #-1, r0: Q form 0x68<<1|1 = 0xD1, imm4 nibble F.
        let i = d(&[0xd1, 0xf0]);
        assert_eq!(i.operands, "#-1, r0");
    }

    #[test]
    fn jumps_and_system() {
        // jmp.b +2: base is addr+1 (manual quirk), not addr+2.
        let i = d(&[0xfe, 0x02]);
        assert_eq!(i.target, Some(0x1003));
        assert_eq!(i.kind, InstrKind::Jump);
        // jmp.w +16: addr+1+16.
        assert_eq!(d(&[0xf4, 0x10, 0x00]).target, Some(0x1011));
        // jsr.w -65: F5 BF FF at 0x1000 -> 0x0FC0.
        let i = d(&[0xf5, 0xbf, 0xff]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("jsr.w", Some(0x0fc0)));
        assert_eq!(i.kind, InstrKind::Call);
        // jsr.a 0x1000: FD + abs20 LE 00 10 00.
        let i = d(&[0xfd, 0x00, 0x10, 0x00]);
        assert_eq!(i.target, Some(0x1000));
        assert_eq!(i.bytes.len(), 4);
        // jeq short +5: 0110 1010 rel8, base addr+1.
        let i = d(&[0x6a, 0x05]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("jeq", Some(0x1006)));
        assert_eq!(i.kind, InstrKind::CondJump);
        // jle long +5: 7D C8 05, base addr+2.
        let i = d(&[0x7d, 0xc8, 0x05]);
        assert_eq!((i.mnemonic.as_str(), i.target), ("jle", Some(0x1007)));
        // jmp.s +3: 0110 0011, base addr+2.
        assert_eq!(d(&[0x63]).target, Some(0x1005));
        // ldc #0x1234, flg: EB 30 imm16 (creg 3 in bits6-4).
        let i = d(&[0xeb, 0x30, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("ldc", "#0x1234, flg")
        );
        // stc sp, r0: 7B D0 (creg 5 = sp).
        assert_eq!(d(&[0x7b, 0xd0]).operands, "sp, r0");
        // fset c: EB 04 (flag 0, sub 4).
        assert_eq!(d(&[0xeb, 0x04]).mnemonic, "fset");
    }

    #[test]
    fn push_pop_and_fallback() {
        // push.w r1: 0x3A group sub4; pop.b [a0]: sub D dst code 6.
        assert_eq!(d(&[0x75, 0x41]).operands, "r1");
        assert_eq!(d(&[0x74, 0xd6]).operands, "[a0]");
        // push.w #0x1234: 7D E2 imm16.
        let i = d(&[0x7d, 0xe2, 0x34, 0x12]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("push.w", "#0x1234")
        );
        // push.b r0h short form 0x8A, inc.w a1 short form 0xBA.
        assert_eq!(d(&[0x8a]).operands, "r0h");
        assert_eq!(d(&[0xba]).mnemonic, "inc.w");
        // pushm mask bit7+bit0 = r0, fb in Ghidra list order (bit7 first).
        let i = d(&[0xec, 0x81]);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("pushm", "(r0, fb)")
        );
        // Truncated jmp.b and unknown bytes resync one byte at a time.
        let ins = sweep(&[0xfe], 0x1000, true);
        assert_eq!((ins[0].mnemonic.as_str(), ins[0].bytes.len()), (".inst", 1));
        let ins = sweep(&[0xff, 0x04], 0x1000, true);
        assert_eq!(ins.len(), 2);
        assert_eq!(ins[1].mnemonic, "nop");
        assert!(sweep(&[], 0x1000, true).is_empty());
    }
}

mod m32c_tests {
    use decompilation_craft::isa::m32c::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(bytes: &[u8]) -> Instruction {
        decode(bytes, 0x1000).unwrap().0
    }

    #[test]
    fn common_m32c() {
        assert_eq!(d(&[0xDE]).mnemonic, "nop");
        let i = d(&[0xDF]);
        assert_eq!(i.mnemonic, "rts");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(d(&[0x9E]).mnemonic, "reit"); // REIT, return from interrupt
        // jmp.b +5: 10111011 00000101, target = 0x1000+1+5
        let i = d(&[0xBB, 0x05]);
        assert_eq!(i.mnemonic, "jmp.b");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.bytes.len(), 2);
        // jmp.w disp16 = 0x10 (LE 10 00): target = 0x1000+1+0x10
        let i = d(&[0xCE, 0x10, 0x00]);
        assert_eq!(i.target, Some(0x1011));
        assert_eq!(i.bytes.len(), 3);
        // jmp.s: 01 01 101 1 = 0x5B, offset field = 3, target = pc+2+3
        let i = d(&[0x5B]);
        assert_eq!(i.mnemonic, "jmp.s");
        assert_eq!(i.target, Some(0x1005));
        assert_eq!(i.bytes.len(), 1);
        // jeq (cond 10) disp8=-2: 11011010 11111110, target = pc+1-2
        let i = d(&[0xDA, 0xFE]);
        assert_eq!(i.mnemonic, "jeq");
        assert_eq!(i.target, Some(0xFFF));
        // jsr.w disp16=0x10
        let i = d(&[0xCF, 0x10, 0x00]);
        assert_eq!(i.mnemonic, "jsr.w");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1011));
    }

    #[test]
    fn mov_add_forms() {
        // mov.w r0,r1: 1 100 100 1 / 11 10 1011
        // src code 18 (sss=100,ss=10), dest code 19 (ddd=100,dd=11)
        let i = d(&[0xC9, 0xEB]);
        assert_eq!(i.mnemonic, "mov.w");
        assert_eq!(i.operands, "r0, r1");
        assert_eq!(i.bytes.len(), 2);
        // mov.b [a0],r0l: 1 000 100 0 / 10 00 1011 (src 0, dest 18)
        let i = d(&[0x88, 0x8B]);
        assert_eq!(i.mnemonic, "mov.b");
        assert_eq!(i.operands, "[a0], r0l");
        // mov.w dsp16[a1],abs16: src code 9 (sss=010,ss=01, disp16 LE
        // 0x1234), dest code 15 (ddd=011,dd=11, abs16 LE 0x0200), w=1
        let i = d(&[0xA7, 0xDB, 0x34, 0x12, 0x00, 0x02]);
        assert_eq!(i.mnemonic, "mov.w");
        assert!(i.operands.contains("0x1234[a1]"), "{}", i.operands);
        assert!(i.operands.contains("0x200"), "{}", i.operands);
        assert_eq!(i.bytes.len(), 6);
        // add.b #7,r0l: 1000 100 0 / 10 10 1110, then imm8
        let i = d(&[0x88, 0xAE, 0x07]);
        assert_eq!(i.mnemonic, "add.b");
        assert_eq!(i.operands, "#7, r0l");
        assert_eq!(i.bytes.len(), 3);
        // add.l #0x12345678,r2r0: 1000 100 0 / 10 11 0001, imm32 LE
        let i = d(&[0x88, 0xB1, 0x78, 0x56, 0x34, 0x12]);
        assert_eq!(i.mnemonic, "add.l");
        assert_eq!(i.operands, "#0x12345678, r2r0");
        assert_eq!(i.bytes.len(), 6);
        // sub.w r3,a0: 1 100 000 1 / 10 01 1010 (src 17, dest 2)
        let i = d(&[0xC1, 0x9A]);
        assert_eq!(i.mnemonic, "sub.w");
        assert_eq!(i.operands, "r3, a0");
        // cmp.w #-1,r0 (Q imm4): 1110 100 1 / 10 01 1111
        let i = d(&[0xE9, 0x9F]);
        assert_eq!(i.mnemonic, "cmp.w");
        assert_eq!(i.operands, "#-1, r0");
        // mov.b #7,abs16 (S form 00 01 010 0 = 0x14; abs16 LE, imm8)
        let i = d(&[0x14, 0x34, 0x12, 0x07]);
        assert_eq!(i.mnemonic, "mov.b");
        assert_eq!(i.operands, "#7, 0x1234");
        assert_eq!(i.bytes.len(), 4);
    }

    #[test]
    fn push_pop_sweep() {
        // push.w #0x1234: 1010 1111, imm16 LE
        let i = d(&[0xAF, 0x34, 0x12]);
        assert_eq!(i.mnemonic, "push.w");
        assert_eq!(i.operands, "#0x1234");
        // pop.w r0: 1011 100 1 / 10 10 1111 (dest code 18)
        let i = d(&[0xB9, 0xAF]);
        assert_eq!(i.mnemonic, "pop.w");
        assert_eq!(i.operands, "r0");
        let all = sweep(&[0xDE, 0xBB, 0x05, 0xDF], 0x1000, true);
        assert_eq!(all.len(), 3);
        assert_eq!(all[1].mnemonic, "jmp.b");
        assert_eq!(all[2].mnemonic, "rts");
        // unknown G-space byte stays .inst at opcode width 2
        let all = sweep(&[0xFF, 0xFF], 0x1000, true);
        assert_eq!(all[0].mnemonic, ".inst");
        assert_eq!(all[0].bytes.len(), 2);
    }
}

mod m32r_tests {
    use decompilation_craft::isa::m32r::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Little-endian frame for A (first insn) followed by B: memory order
    // is B_lo B_hi A_lo A_hi (Sakamoto gdb-patches note, see module doc).
    fn frame_le(a: u16, b: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&b.to_le_bytes());
        v.extend_from_slice(&a.to_le_bytes());
        v
    }

    fn d16le(a: u16) -> Instruction {
        sweep(&frame_le(a, 0x7000), 0x1000, true)[0].clone()
    }

    fn d32le(v: u32) -> Instruction {
        // LE word: low halfword first in memory.
        let mut b = Vec::new();
        b.extend_from_slice(&(v as u16).to_le_bytes());
        b.extend_from_slice(&((v >> 16) as u16).to_le_bytes());
        sweep(&b, 0x1000, true)[0].clone()
    }

    #[test]
    fn common_m32r() {
        assert_eq!(d16le(0x7000).mnemonic, "nop");
        // add r1, r2: OP1_0 dr=1 OP2_10 sr=2 = 0x01a2 (bin-op macro).
        let i = d16le(0x01a2);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r1, r2");
        assert_eq!(i.bytes, vec![0xa2, 0x01]); // bytes of the A slot
        // sub r1,r2 OP2_2 = 0x0122; and OP2_12 = 0x01c2; or OP2_14 = 0x01e2;
        // xor OP2_13 = 0x01d2.
        assert_eq!(d16le(0x0122).mnemonic, "sub");
        assert_eq!(d16le(0x01c2).mnemonic, "and");
        assert_eq!(d16le(0x01e2).mnemonic, "or");
        assert_eq!(d16le(0x01d2).mnemonic, "xor");
        // addi r1, #-1: OP1_4 dr=1 simm8=0xff = 0x41ff.
        let i = d16le(0x41ff);
        assert_eq!(i.mnemonic, "addi");
        assert!(i.operands.contains("#-1"), "{}", i.operands);
        // ldi8 r1, #5: OP1_6 = 0x6105.
        let i = d16le(0x6105);
        assert_eq!(i.mnemonic, "ldi8");
        // mv r1, r2: OP1_1 OP2_8 = 0x1182.  mul: OP2_6 = 0x1162.
        assert_eq!(d16le(0x1182).mnemonic, "mv");
        assert_eq!(d16le(0x1162).mnemonic, "mul");
        // sll r1, r2 (reg shift OP1_1 OP2_4 = 0x1142); slli r1, #3:
        // OP1_5 f-shift-op2=2 (bits7-5) dr=1 uimm5=3 = 0x5143.
        assert_eq!(d16le(0x1142).mnemonic, "sll");
        let i = d16le(0x5143);
        assert_eq!(i.mnemonic, "slli");
        assert!(i.operands.contains("#3"), "{}", i.operands);
        // mvfc r1, psw: OP1_1 OP2_9 dr=1 scr=0 = 0x1190.
        let i = d16le(0x1190);
        assert_eq!(i.mnemonic, "mvfc");
        assert_eq!(i.operands, "r1, psw");
        // mvtc r2, psw: OP1_1 OP2_10 dcr=0 sr=2 = 0x10a2.
        let i = d16le(0x10a2);
        assert_eq!(i.mnemonic, "mvtc");
        assert_eq!(i.operands, "r2, psw");
        // ld r1, @r2: OP1_2 OP2_12 = 0x21c2.  st r1, @r2: OP2_4 = 0x2142.
        let i = d16le(0x21c2);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "r1, @r2");
        assert_eq!(d16le(0x2142).mnemonic, "st");
        // ld+ r1, @r2+: OP2_14 = 0x21e2.
        let i = d16le(0x21e2);
        assert_eq!(i.operands, "r1, @r2+");
        // bra.s +8: OP1_7 cond=15 disp8=2 = 0x7f02; target (pc&-4)+2*4.
        let i = d16le(0x7f02);
        assert_eq!(i.mnemonic, "bra.s");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::Jump);
        // bc.s -8: cond=12 disp8=0xfe = 0x7cfe.
        let i = d16le(0x7cfe);
        assert_eq!(i.mnemonic, "bc.s");
        assert_eq!(i.target, Some(0x0ff8));
        assert_eq!(i.kind, InstrKind::CondJump);
        // bl.s: cond=14 = 0x7e02, sets r14 (link) -> Call.
        let i = d16le(0x7e02);
        assert_eq!(i.mnemonic, "bl.s");
        assert_eq!(i.kind, InstrKind::Call);
        // jmp r2: OP1_1 f-r1=15 OP2_12 sr=2 = 0x1fc2.
        let i = d16le(0x1fc2);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.operands, "r2");
        assert_eq!(i.kind, InstrKind::Jump);
        // jl r2: f-r1=14 = 0x1ec2 -> Call.  jmp r14 (0x1fce) is the
        // return idiom -> kind Ret.
        assert_eq!(d16le(0x1ec2).kind, InstrKind::Call);
        assert_eq!(d16le(0x1fce).kind, InstrKind::Ret);
        // trap #4: OP1_1 OP2_15 (f-r1 0) uimm4=4 = 0x10f4.
        let i = d16le(0x10f4);
        assert_eq!(i.mnemonic, "trap");
        assert_eq!(i.operands, "#4");
        // add3 r1, r2, #3: OP1_8 OP2_10 dr=1 sr=2 imm16=3 = 0x81a20003.
        let i = d32le(0x81a2_0003);
        assert_eq!(i.mnemonic, "add3");
        assert_eq!(i.bytes.len(), 4);
        assert!(i.operands.contains("#3"), "{}", i.operands);
        // and3 r1, r2, #0xff00: OP2_12 = 0x81c2ff00.
        let i = d32le(0x81c2_ff00);
        assert_eq!(i.mnemonic, "and3");
        assert!(i.operands.contains("#0xFF00"), "{}", i.operands);
        // ldh r1, @(8, r2): OP1_10 OP2_10 = 0xa1a20008.
        let i = d32le(0xa1a2_0008);
        assert_eq!(i.mnemonic, "ldh");
        assert_eq!(i.operands, "r1, @(8, r2)");
        // stb r1, @(4, r2): OP1_10 OP2_0 = 0xa1020004.
        let i = d32le(0xa102_0004);
        assert_eq!(i.mnemonic, "stb");
        // beq r1, r2, +16: OP1_11 OP2_0 dr=1 sr=2 imm16=4 = 0xb1020004.
        let i = d32le(0xb102_0004);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, Some(0x1000 + 16));
        assert_eq!(i.kind, InstrKind::CondJump);
        // beqz r2, ...: OP2_8 (f-r1 0) = 0xb0820004.
        let i = d32le(0xb082_0004);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.operands, "r2, 0x1010");
        // bra.l +8: OP1_15 cond=15 disp24=2 = 0xff000002.
        let i = d32le(0xff00_0002);
        assert_eq!(i.mnemonic, "bra.l");
        assert_eq!(i.target, Some(0x1008));
        // cmpi r2, #-1: OP1_8 (f-r1 0) OP2_4 sr=2 imm16=0xffff = 0x8042ffff.
        let i = d32le(0x8042_ffff);
        assert_eq!(i.mnemonic, "cmpi");
        // div r1, r2: OP1_9 OP2_0 dr=1 sr=2 imm16=0 = 0x91020000.
        assert_eq!(d32le(0x9102_0000).mnemonic, "div");
        // seth r1, #0x1234: OP1_13 OP2_12 dr=1 sr=0 = 0xd1c01234.
        let i = d32le(0xd1c0_1234);
        assert_eq!(i.mnemonic, "seth");
        // ld24 r1, 0x123456: OP1_14 dr=1 uimm24 = 0xe1123456.
        let i = d32le(0xe112_3456);
        assert_eq!(i.mnemonic, "ld24");
        assert!(i.operands.contains("0x123456"), "{}", i.operands);
        // Unknown 16-bit slot (OP1_5 shift-op2=7) -> .inst, width 2.
        let i = d16le(0x51e3);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 2);
        // Unknown 32-bit slot (OP1_12) -> .inst, width 4.
        let i = d32le(0xc000_0000);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 4);
        // Big-endian frame: add A then nop B in memory order.
        let v = sweep(&[0x01, 0xa2, 0x70, 0x00], 0x1000, false);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].mnemonic, "add");
        assert_eq!(v[1].mnemonic, "nop");
        assert_eq!(v[1].addr, 0x1002);
        // Parallel nop B (0xf000 = nop | 0x8000) decodes as nop.
        let v = sweep(&frame_le(0x01a2, 0xf000), 0x1000, true);
        assert_eq!(v[1].mnemonic, "nop");
    }
}

mod mcore_tests {
    use decompilation_craft::isa::mcore::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one(word: u16, addr: u64) -> Instruction {
        let b = word.to_be_bytes();
        decode(u32::from(word), addr, &b, &b, addr, false).unwrap()
    }

    #[test]
    fn unary_and_system() {
        // allinsn.d vectors (addresses are word offsets in the .d file)
        let i = one(0x01E0, 0);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("abs", "r0"));
        assert_eq!(one(0x0000, 0x20).mnemonic, "bkpt");
        assert_eq!(one(0x0002, 0).kind, InstrKind::Ret); // rte
        // trap 2: OT mask FFFC, imm2 = 2 (0x000a)
        let i = one(0x000A, 0xF0);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("trap", "2"));
        // jmp r15 (alias rts prints as jmp in binutils dis)
        let i = one(0x00CF, 0xC8);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.kind, InstrKind::Jump);
        // mvc r13 = 0x002d; ff1 r10 = 0x00ea
        assert_eq!(one(0x002D, 0).operands, "r13");
        assert_eq!(one(0x00EA, 0).mnemonic, "ff1");
        // xtrb3 r1,r13 = 0x010d (X1 class: r1, low reg)
        let i = one(0x010D, 0);
        assert_eq!(i.operands, "r1, r13");
    }

    #[test]
    fn two_reg_and_imm() {
        // addc r1,r2 = 0x0621 (O2: FF00 base 0x0600)
        let i = one(0x0621, 2);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("addc", "r1, r2")
        );
        // addu r4,r5 = 0x1c54; subu r9,r3 = 0x0539
        assert_eq!(one(0x1C54, 6).mnemonic, "addu");
        assert_eq!(one(0x0539, 0xE8).operands, "r9, r3");
        // mov r4,r3 = 0x1234 in .d foolit (pool data decoded as mov)
        let i = one(0x1234, 0x86);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "r4, r3")
        );
        // addi r3,1 = 0x2003 (OI imm5+1 = 1)
        let i = one(0x2003, 4);
        assert_eq!(i.operands, "r3, 1");
        // cmplti r13,32 = 0x23fd (imm5=31, +1 = 32)
        let i = one(0x23FD, 0x3E);
        assert_eq!(i.operands, "r13, 32");
        // andi r8,2 = 0x2e28 (OB imm5 raw)
        let i = one(0x2E28, 0xA);
        assert_eq!(i.operands, "r8, 2");
        // movi r7,127 = 0x67f7 (I7 imm7 bits10-4)
        let i = one(0x67F7, 0xA4);
        assert_eq!(i.operands, "r7, 127");
        // mfcr r2,psr = 0x1002 (OC: cr bits8-4 = 0)
        let i = one(0x1002, 0x9E);
        assert_eq!(i.mnemonic, "mfcr");
        assert_eq!(i.operands, "r2, psr");
        // divu r8,r1 = 0x2c18 (O1R1 exact-nibble row)
        let i = one(0x2C18, 0x50);
        assert_eq!(i.operands, "r8, r1");
        // bmaski rows: 0x2c83 (OMb) -> r3, 8 ; 0x2df3 (OMc) -> r3, 31
        assert_eq!(one(0x2C83, 0x22).operands, "r3, 8");
        assert_eq!(one(0x2DF3, 0x24).operands, "r3, 31");
        // bgeni rows: 0x3270 -> r0,7 ; 0x3280 -> r0,8 ; 0x33f0 -> r0,31
        assert_eq!(one(0x3270, 0x18).operands, "r0, 7");
        assert_eq!(one(0x3280, 0x1A).operands, "r0, 8");
        assert_eq!(one(0x33F0, 0x1C).operands, "r0, 31");
    }

    #[test]
    fn shifts() {
        // xsr r11 = 0x380b (exact nibble, O1-style reg only)
        let i = one(0x380B, 0xFA);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("xsr", "r11"));
        // rotli r9,26 = 0x39a9 (SIa imm form)
        let i = one(0x39A9, 0xBE);
        assert_eq!(i.mnemonic, "rotli");
        assert_eq!(i.operands, "r9, 26");
        // asri r14,31 = 0x3bfe; lsrc r0 = 0x3e00 (exact nibble)
        assert_eq!(one(0x3BFE, 0x12).mnemonic, "asri");
        assert_eq!(one(0x3E00, 0x98).mnemonic, "lsrc");
        // mulsh r8,r9-style: 0x6898 -> mulsh (FF00 row 0x6800)
        assert_eq!(one(0x6898, 0).mnemonic, "mulsh");
    }

    #[test]
    fn loads_stores_branches() {
        // ld r7,(r8,4) = 0x8718: isiz[bits14-13=0]=2, disp=1<<2=4
        let i = one(0x8718, 0x72);
        assert_eq!(i.mnemonic, "ld");
        assert_eq!(i.operands, "r7, (r8, 4)");
        // ldb r9,(r10,15) = 0xa9fa: isiz[1]=0, disp=15
        let i = one(0xA9FA, 0x74);
        assert_eq!(i.operands, "r9, (r10, 15)");
        // ldh r5,(r6,2) = 0xc516: isiz[2]=1, disp=1<<1=2
        let i = one(0xC516, 0x70);
        assert_eq!(i.operands, "r5, (r6, 2)");
        // st r2,(r3,60) = 0x92f3: disp=15<<2=60
        let i = one(0x92F3, 0xDA);
        assert_eq!(i.operands, "r2, (r3, 60)");
        // br at 0x26: 0xf7ff -> off10=-1, target=0x26+2-2=0x26
        let i = one(0xF7FF, 0x26);
        assert_eq!(i.mnemonic, "br");
        assert_eq!(i.target, Some(0x26));
        assert_eq!(i.kind, InstrKind::Jump);
        // bsr at 0x2c: 0xffe9 -> off11 = 0x7e9 sext11 -23,
        // target = 0x2c+2-46 = 0
        let i = one(0xFFE9, 0x2C);
        assert_eq!(i.mnemonic, "bsr");
        assert_eq!(i.target, Some(0));
        assert_eq!(i.kind, InstrKind::Call);
        // bt at 0x2e: 0xe7e8 -> off11 = 0x7e8 sext11 -24, target=0x2e+2-48=0
        let i = one(0xE7E8, 0x2E);
        assert_eq!(i.target, Some(0));
        assert_eq!(i.kind, InstrKind::CondJump);
        // loopt r8,0x7e at 0x80: 0x048e, imm4=14 -> sext4=-2, target 0x80+2-4
        let i = one(0x048E, 0x80);
        assert_eq!(i.mnemonic, "loopt");
        assert_eq!(i.operands, "r8, 0x7E");
        // ldm r2-r15,(r0) = 0x0062; ldq r4-r7,(r1) = 0x0041
        assert_eq!(one(0x0062, 0x7C).operands, "r2-r15, (r0)");
        assert_eq!(one(0x0041, 0x7E).operands, "r4-r7, (r1)");
    }

    #[test]
    fn literal_pool() {
        // Buffer: lrw r9 at 0 (0x7901, pool addr = (0+2+4)&~3 = 4),
        // literal 0x4321 at offset 4 (big-endian stream).
        let mut buf = vec![0x79, 0x01, 0x00, 0x00, 0x00, 0x00, 0x43, 0x21];
        let v = sweep(&buf, 0x1000, false);
        assert_eq!(v[0].mnemonic, "lrw");
        assert_eq!(v[0].operands, "r9, 0x4321");
        // jmpi pool at (0x1000+2+ (9<<2))&~3 = 0x1026&~3 = 0x1024:
        // place literal there.
        buf = vec![0u8; 0x28];
        buf[0] = 0x70;
        buf[1] = 0x09;
        let v = sweep(&buf, 0x1000, false);
        assert_eq!(v[0].mnemonic, "jmpi");
        assert_eq!(v[0].kind, InstrKind::Jump);
        assert_eq!(v[0].target, Some(0));
        // jsri with literal out of range: operand shows pool address,
        // no target.
        let v = sweep(&[0x7F, 0x08], 0x1000, false);
        assert_eq!(v[0].mnemonic, "jsri");
        assert_eq!(v[0].target, None);
    }

    #[test]
    fn unknown_and_endian() {
        // 0x4000-0x5fff space -> .inst halfword
        let v = sweep(&[0x40, 0x00, 0x00, 0x00], 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 2);
        assert_eq!(v[1].mnemonic, "bkpt");
        // little-endian: addi r3,1 = 0x2003 stored LE
        let v = sweep(&0x2003u16.to_le_bytes(), 0, true);
        assert_eq!(v[0].mnemonic, "addi");
        // odd trailing byte -> one .inst byte
        let v = sweep(&[0x20], 0, false);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].bytes.len(), 1);
        assert!(sweep(&[], 0, false).is_empty());
    }
}

mod mep_tests {
    use decompilation_craft::isa::mep::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn one16(w: u16) -> Instruction {
        let b = w.to_be_bytes();
        decode16(u32::from(w), 0, &b).unwrap()
    }
    fn one16a(w: u16, addr: u64) -> Instruction {
        let b = w.to_be_bytes();
        decode16(u32::from(w), addr, &b).unwrap()
    }
    fn one32(w: u32) -> Instruction {
        let b = w.to_be_bytes();
        decode32(w, 0, &b).unwrap()
    }
    fn one32a(w: u32, addr: u64) -> Instruction {
        let b = w.to_be_bytes();
        decode32(w, addr, &b).unwrap()
    }

    #[test]
    fn mov_and_alu16() {
        // nop = 0x0000; mov $2,$3 = 02 30 (0230)
        assert_eq!(one16(0x0000).mnemonic, "nop");
        let i = one16(0x0230);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "$2, $3")
        );
        // mov $sp,$10 = 0fa0; mov $sp,$0 = 0f00
        assert_eq!(one16(0x0FA0).operands, "$sp, $10");
        // mov $11,-1 = 5bff (movi8, simm8)
        let i = one16(0x5BFF);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("mov", "$11, -1")
        );
        // add $12,2 = 6c08 (simm6 bits7-2 = 2)
        let i = one16(0x6C08);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add", "$12, 2")
        );
        // add $12,-1 = 6cfc
        assert_eq!(one16(0x6CFC).operands, "$12, -1");
        // sub $8,$gp = 08e4
        let i = one16(0x08E4);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("sub", "$8, $gp")
        );
        // add3 $6,$11,$3 = 9b36
        let i = one16(0x9B36);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add3", "$6, $11, $3")
        );
        // slt3 $0,$gp,$8 = 0e82 (literal $0 first operand)
        let i = one16(0x0E82);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("slt3", "$0, $gp, $8")
        );
        // slt3i form: $0,$6,0x2 = 6611 (uimm5 bits7-3 = 2)
        let i = one16(0x6611);
        assert_eq!(i.mnemonic, "slt3");
        assert_eq!(i.operands, "$0, $6, 0x2");
    }

    #[test]
    fn loads16() {
        // sb $7,($8) = 0788; sb $5,($9) = 0598; sb $7,($gp) = 07e8
        let i = one16(0x0788);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("sb", "$7, ($8)")
        );
        assert_eq!(one16(0x0598).operands, "$5, ($9)");
        assert_eq!(one16(0x07E8).operands, "$7, ($gp)");
        // lw $1,($2)-style: major0 sub14: word 01 2e? use sb-family:
        // lw $3,($4) = 0x034E
        let i = one16(0x034E);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("lw", "$3, ($4)")
        );
        // jmp $2 = 102e; jsr $sp = 10ff (rm bits7-4=15)
        let i = one16(0x102E);
        assert_eq!((i.mnemonic.as_str(), i.kind), ("jmp", InstrKind::Jump));
        assert_eq!(i.operands, "$2");
        assert_eq!(one16(0x10FF).operands, "$sp");
        // extb $tp = 1d0d
        let i = one16(0x1D0D);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("extb", "$tp"));
        // ssarb 2($8) = 128c; ssarb 1($tp) = 11dc (disp2 bits9-8)
        let i = one16(0x128C);
        assert_eq!(i.operands, "2($8)");
        assert_eq!(one16(0x11DC).operands, "1($tp)");
        // tas $7,($tp) = 27d4
        let i = one16(0x27D4);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("tas", "$7, ($tp)")
        );
    }

    #[test]
    fn branches16() {
        // bra B002 at 0x3da -> 0x3dc (disp11=1 <<1, base=addr)
        let i = one16a(0xB002, 0x3DA);
        assert_eq!(i.mnemonic, "bra");
        assert_eq!(i.target, Some(0x3DC));
        // bra BFFE at 0x3dc -> 0x3da (disp11=-1)
        let i = one16a(0xBFFE, 0x3DC);
        assert_eq!(i.target, Some(0x3DA));
        // beqz $1 at 0x3e4: a1fe disp7=-1 -> 0x3e2
        let i = one16a(0xA1FE, 0x3E4);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.target, Some(0x3E2));
        assert_eq!(i.kind, InstrKind::CondJump);
        // bnez $8 at 0x3ee: a803 disp7=1 -> 0x3f0
        let i = one16a(0xA803, 0x3EE);
        assert_eq!(i.mnemonic, "bnez");
        assert_eq!(i.target, Some(0x3F0));
        // bsr bit0=1: b001 at 0x480 -> 0x480 (disp11=0)
        let i = one16a(0xB001, 0x480);
        assert_eq!(i.mnemonic, "bsr");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn system16() {
        assert_eq!(one16(0x7002).mnemonic, "ret");
        assert_eq!(one16(0x7002).kind, InstrKind::Ret);
        assert_eq!(one16(0x7000).mnemonic, "di");
        assert_eq!(one16(0x7010).mnemonic, "ei");
        // cache 0x1,($tp) = 71d4 (cimm4 bits11-8=1, rm=13)
        let i = one16(0x71D4);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("cache", "0x1, ($tp)")
        );
        // swi 0x2 = 7026 (uimm2 bits5-4=2)
        let i = one16(0x7026);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("swi", "0x2"));
        // bsetm ($10),0x0 = 20a0; bsetm ($sp),0x4 = 24f0 (imm3 bits10-8)
        let i = one16(0x20A0);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("bsetm", "($10), 0x0")
        );
        assert_eq!(one16(0x24F0).operands, "($sp), 0x4");
        // btstm $0,($gp),0x1 = 21e3
        let i = one16(0x21E3);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("btstm", "$0, ($gp), 0x1")
        );
        // stc $tp,$lo = 7d88 (low byte 0x88)
        let i = one16(0x7D88);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("stc", "$tp, $lo")
        );
        // add3i sp form: add3 $11,$sp,0x4 = 4b04 (disp bits6-2=1 <<2)
        let i = one16(0x4B04);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("add3", "$11, $sp, 0x4")
        );
    }

    #[test]
    fn forms32() {
        // sb $7,-1($11) = c7b8 ffff
        let i = one32(0xC7B8_FFFF);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("sb", "$7, -1($11)")
        );
        assert_eq!(i.bytes.len(), 4);
        // sb $tp,1($gp) = cde8 0001
        let i = one32(0xCDE8_0001);
        assert_eq!(i.operands, "$tp, 1($gp)");
        // sh $2,-2($12) = c2c9 fffe
        let i = one32(0xC2C9_FFFE);
        assert_eq!(i.operands, "$2, -2($12)");
        // mov imm16: C001-shaped: mov $0,2 = c001 0002 (simm16)
        let i = one32(0xC001_0002);
        assert_eq!((i.mnemonic.as_str(), i.operands.as_str()), ("mov", "$0, 2"));
        // movu $8... movh $8,0x2 = c821 0002
        let i = one32(0xC821_0002);
        assert_eq!(
            (i.mnemonic.as_str(), i.operands.as_str()),
            ("movh", "$8, 2")
        );
        // jmp24: d828 0000 -> target 4 ((hw1>>4)&0x7f=2 <<1)
        let i = one32(0xD828_0000);
        assert_eq!(i.mnemonic, "jmp");
        assert_eq!(i.target, Some(4));
        // beqi $tp,0x3,self: ed30 0000 at 0x3f8
        let i = one32a(0xED30_0000, 0x3F8);
        assert_eq!(i.mnemonic, "beqi");
        assert_eq!(i.target, Some(0x3F8));
        // repeat $4 at 0x4ae: e409 0001 -> target 0x4b0
        let i = one32a(0xE409_0001, 0x4AE);
        assert_eq!(i.mnemonic, "repeat");
        assert_eq!(i.target, Some(0x4B0));
        assert!(i.operands.starts_with("$4"), "{}", i.operands);
    }

    #[test]
    fn sweep_lengths() {
        // 16-bit mov (0230) then 32-bit sb16 (c7b8ffff) then nop (0000)
        let mut b = vec![0x02, 0x30, 0xC7, 0xB8, 0xFF, 0xFF, 0x00, 0x00];
        let v = sweep(&b, 0, false);
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].addr, 2);
        assert_eq!(v[1].bytes.len(), 4);
        assert_eq!(v[2].addr, 6);
        // F-major coproc word sweeps as one 4-byte .inst
        b = vec![0xF5, 0x04, 0x00, 0x04, 0x00, 0x00];
        let v = sweep(&b, 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 4);
        assert_eq!(v[1].mnemonic, "nop");
        // little-endian stream: mov $2,$3 LE bytes 30 02
        let v = sweep(&[0x30, 0x02], 0, true);
        assert_eq!(v[0].mnemonic, "mov");
        // truncated 32-bit form at end -> 2-byte .inst
        let v = sweep(&[0xC7, 0xB8], 0, false);
        assert_eq!(v[0].mnemonic, ".inst");
        assert_eq!(v[0].bytes.len(), 2);
        assert!(sweep(&[], 0, false).is_empty());
    }
}

mod microblaze_tests {
    use decompilation_craft::isa::microblaze::*;
    use decompilation_craft::model::{InstrKind, Instruction};

    fn d(word: u32) -> Instruction {
        decode_word(word, 0x1000).unwrap()
    }

    #[test]
    fn common_microblaze() {
        // nop: or r0, r0, r0 (binutils) and addi r0, r0, 0.
        let i = d(0x8000_0000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
        let i = d(0x2000_0000); // addi r0, r0, 0
        assert_eq!(i.mnemonic, "nop");
        // addik r3, r1, -4: 12<<26 | 3<<21 | 1<<16 | 0xFFFC
        let i = d(0x3061_FFFC);
        assert_eq!(i.mnemonic, "addik");
        assert_eq!(i.operands, "r3, r1, -4");
        // add r3, r4, r5: 0<<26 | 3<<21 | 4<<16 | 5<<11
        let i = d(0x0064_2800);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "r3, r4, r5");
        // andi r3, r4, 0xFF: 41<<26 | 3<<21 | 4<<16 | 0xFF
        let i = d(0xA464_00FF);
        assert_eq!(i.mnemonic, "andi");
        // cmp r3, r4, r5: 5<<26 | ... | low11=1
        let i = d(0x1464_2801);
        assert_eq!(i.mnemonic, "cmp");
        // mulh r3, r4, r5: 16<<26 | ... | low11=1
        assert_eq!(d(0x4064_2801).mnemonic, "mulh");
        // fadd r3, r4, r5: 22<<26 | ... | low11=0
        assert_eq!(d(0x5864_2800).mnemonic, "fadd");
        // lwi r3, r4, 8: 58<<26 | 3<<21 | 4<<16 | 8
        let i = d(0xE864_0008);
        assert_eq!(i.mnemonic, "lwi");
        assert_eq!(i.operands, "r3, r4, 8");
        // swi r15, r1, -4: 62<<26 | 15<<21 | 1<<16 | 0xFFFC
        let i = d(0xF9E1_FFFC);
        assert_eq!(i.mnemonic, "swi");
        assert_eq!(i.operands, "r15, r1, -4");
        // bslli r3, r4, 5: 25<<26 | ... | (2<<9)|5
        let i = d(0x6464_0405);
        assert_eq!(i.mnemonic, "bslli");
        assert!(i.operands.contains(", 5"), "{}", i.operands);
        // srl r3, r4: 36<<26 | 3<<21 | 4<<16 | low16=0x41
        assert_eq!(d(0x9064_0041).mnemonic, "srl");
        // imm prefix word.
        let i = d(0xB000_1234);
        assert_eq!(i.mnemonic, "imm");
        assert_eq!(i.operands, "0x1234");
    }

    #[test]
    fn branches_and_returns() {
        // beqi r4, +16 at 0x1000: 47<<26 | 4<<16 | 16 -> 0x1010
        let i = d(0xBC04_0010);
        assert_eq!(i.mnemonic, "beqi");
        assert_eq!(i.kind, InstrKind::CondJump);
        assert_eq!(i.target, Some(0x1010));
        // bnei r4, -8: 47<<26 | 1<<21 | 4<<16 | 0xFFF8 -> 0xFF8
        let i = d(0xBC24_FFF8);
        assert_eq!(i.mnemonic, "bnei");
        assert_eq!(i.target, Some(0x0FF8));
        // beq r4, r5 (register form, delay bit 25 set adds 'd'):
        // 39<<26 | 4<<16 | 5<<11; delay variant sets bit 25.
        let i = d(0x9C04_2800);
        assert_eq!(i.mnemonic, "beq");
        assert_eq!(i.target, None); // target comes from Rb at runtime
        assert_eq!(d(0x9E04_2800).mnemonic, "beqd");
        // bri +32: 46<<26 | 32 -> 0x1020
        let i = d(0xB800_0020);
        assert_eq!(i.mnemonic, "bri");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, Some(0x1020));
        // brai 0x1234 (absolute): 46<<26 | 8<<16 | 0x1234
        let i = d(0xB808_1234);
        assert_eq!(i.mnemonic, "brai");
        assert_eq!(i.target, Some(0x1234));
        // brlid r15, +64 at 0x1000: 46<<26 | 15<<21 | 20<<16 | 64
        let i = d(0xB9F4_0040);
        assert_eq!(i.mnemonic, "brlid");
        assert_eq!(i.kind, InstrKind::Call);
        assert_eq!(i.target, Some(0x1040));
        // brad r5: 38<<26 | 24<<16 | 5<<11 (no static target)
        let i = d(0x9818_2800);
        assert_eq!(i.mnemonic, "brad");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
        // rtsd r15, 8: 45<<26 | 16<<21 | 15<<16 | 8
        let i = d(0xB60F_0008);
        assert_eq!(i.mnemonic, "rtsd");
        assert_eq!(i.kind, InstrKind::Ret);
        assert_eq!(i.operands, "r15, 8");
        // rtid r14, 0: 45<<26 | 17<<21 | 14<<16
        assert_eq!(d(0xB62E_0000).mnemonic, "rtid");
        assert_eq!(d(0xB62E_0000).kind, InstrKind::Ret);
    }

    #[test]
    fn sweep_endianness_and_inst() {
        // addik r3, r1, -4 in BE and LE byte order.
        let be = [0x30u8, 0x61, 0xFF, 0xFC];
        let le_bytes = 0x3061_FFFCu32.to_le_bytes();
        assert_eq!(sweep(&be, 0x1000, false)[0].mnemonic, "addik");
        assert_eq!(sweep(&le_bytes, 0x1000, true)[0].mnemonic, "addik");
        assert_eq!(sweep(&le_bytes, 0x1000, true)[0].operands, "r3, r1, -4");
        // FSL get (prim 27) is outside the subset: .inst, width 4.
        let out = sweep(&0x6C00_0000u32.to_be_bytes(), 0x1000, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
    }
}
