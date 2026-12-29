//! Unit tests moved from `src/isa/{mips,mips16,micromips,mdmx,mips_dsp}.rs`.
//!
//! Everything goes through the public `sweep` functions
//! (`decompilation_craft::isa::<module>::sweep`, plus the public
//! `mips16::looks_like_micromips`). The only private helper the
//! originals used was `decode_word` in `mips` and `mips_dsp`; its
//! public equivalent is `sweep` in little-endian mode at the same
//! base, which returns the same instruction for decodable words and
//! a `.inst` instruction where `decode_word` returned `None`, so the
//! former `is_none()` assertions become `.inst` mnemonic assertions
//! and no item had to be widened to `pub`.

mod mips {
    use decompilation_craft::isa::mips::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Sweep equivalent of the private decode_word helper.
    fn d(word: u32) -> Instruction {
        sweep(&word.to_le_bytes(), 0x401000, true)
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn common_mips() {
        assert_eq!(d(0x00000000).mnemonic, "nop"); // sll zero,zero,0
        let i = d(0x24020001); // addiu v0, zero, 1
        assert_eq!(i.mnemonic, "addiu");
        assert!(i.operands.contains("v0"), "{}", i.operands);
        let i = d(0x03e00008); // jr ra
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.kind, InstrKind::Jump);
        // jal 0x401040: target = ((PC+4) & 0xFFFF_F000_0000) | index<<2;
        // PC+4 = 0x401004 contributes 0 above bit 28, so index must be
        // 0x401040>>2 = 0x100410: word = 3<<26 | 0x100410 = 0x0C100410.
        // (0x0C000010 would be index 0x10, i.e. jal 0x40.)
        let i = d(0x0c100410);
        assert_eq!(i.mnemonic, "jal");
        assert_eq!(i.target, Some(0x401040));
        let i = d(0x8fbf0014); // lw ra, 20(sp)
        assert_eq!(i.mnemonic, "lw");
        assert!(i.operands.contains("ra"), "{}", i.operands);
    }
}

mod mips16 {
    use decompilation_craft::isa::mips16::{looks_like_micromips, sweep};
    use decompilation_craft::model::{InstrKind, Instruction};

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

    fn one(word: u16) -> Instruction {
        sweep_words(&[word], true).into_iter().next().unwrap()
    }

    #[test]
    fn jr_ra_li_move() {
        // jr $ra: RR 11101, rx=000, ry-subop=001, funct=00000 -> 0xE820
        let i = one(0xE820);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.operands, "ra");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.bytes.len(), 2);

        // li $a0, 1: LI 01101, rx=100 ($a0), imm8=1 -> 0x6C01
        let i = one(0x6C01);
        assert_eq!(i.mnemonic, "li");
        assert_eq!(i.operands, "a0, 1");

        // move $a0, $v0, MOV32R form: dest field 16 at bits 7-3
        // (scrambled -> physical 4 = $a0), rz=010 ($v0) -> 0x6582
        let i = one(0x6582);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "a0, v0");
        // move $a0, $v0, MOVR32 form: ry=100 ($a0), r32=00010 ($v0)
        let i = one(0x6782);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "a0, v0");
        // move to $zero is the assembler's nop encoding
        let i = one(0x6500);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
    }

    #[test]
    fn shifts_and_rr() {
        // sll $a0, $v0, 2: SHIFT 00110, rx=100, ry=010, sa=010, f=00
        let i = one(0x3448);
        assert_eq!(i.mnemonic, "sll");
        assert_eq!(i.operands, "a0, v0, 2");
        // sa field 0 encodes a shift of 8
        let i = one(0x3440);
        assert_eq!(i.operands, "a0, v0, 8");
        // addu $a0, $v0, $v1: RRR 11100, rx=100, ry=010, rz=011, f=01
        let i = one(0xE44D);
        assert_eq!(i.mnemonic, "addu");
        assert_eq!(i.operands, "a0, v0, v1");
        // and $a0, $v0: RR funct 01100 (rx=100 at bits 10-8)
        let i = one(0xEC4C);
        assert_eq!(i.mnemonic, "and");
        assert_eq!(i.operands, "a0, v0");
        // sllv $v0, $a0: RR funct 00100, ry is dest/value, rx is amount
        let i = one(0xEC44);
        assert_eq!(i.mnemonic, "sllv");
        assert_eq!(i.operands, "v0, a0");
    }

    #[test]
    fn loads_stores() {
        // lw $a0, 16($s0): LW 10011, rx=000 ($s0), ry=100, imm5=4<<2
        let i = one(0x9884);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "a0, 16(s0)");
        // sb $a0, 3($s0)
        let i = one(0xC083);
        assert_eq!(i.mnemonic, "sb");
        assert_eq!(i.operands, "a0, 3(s0)");
        // sw $v0, 4($sp): SWSP 11010, rx=010, imm8=1<<2
        let i = one(0xD201);
        assert_eq!(i.mnemonic, "sw");
        assert_eq!(i.operands, "v0, 4(sp)");
        // sw $ra, 8($sp) via I8 SWRASP: funct=010, imm8=2<<2
        let i = one(0x6202);
        assert_eq!(i.mnemonic, "sw");
        assert_eq!(i.operands, "ra, 8(sp)");
    }

    #[test]
    fn branches_and_jal() {
        // beqz $a0, +4 at 0x1000: BEQZ 00100, rx=100, imm8=2
        let i = one(0x2402);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.operands, "a0, 0x1006");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::CondJump);
        // jal 0x40: hw1=00011,x=0,tgt25-21=0,tgt20-16=0; hw2=tgt15-0=0x10
        let out = sweep_words(&[0x1800, 0x0010], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "jal");
        assert_eq!(out[0].target, Some(0x40));
        assert_eq!(out[0].kind, InstrKind::Call);
        assert_eq!(out[0].bytes.len(), 4);
        // jalx: x bit (hw1 bit 10) set
        let out = sweep_words(&[0x1C00, 0x0010], true);
        assert_eq!(out[0].mnemonic, "jalx");
        assert_eq!(out[0].target, Some(0x40));
    }

    #[test]
    fn extended_forms() {
        // lui $a0, 0x1234: EXTEND prefix + LI with sub-op 001 at bits 7-5
        let out = sweep_words(&[0xF222, 0x6C34], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "lui");
        assert_eq!(out[0].operands, "a0, 0x1234");
        assert_eq!(out[0].bytes.len(), 4);
        // extended sll $a0, $v0, 16: sa5=16 at prefix bits 10-6
        let out = sweep_words(&[0xF400, 0x3440], true);
        assert_eq!(out[0].mnemonic, "sll");
        assert_eq!(out[0].operands, "a0, v0, 16");
        // extended RRI-A addiu $a0, $v0, -1 (imm15 all ones)
        let out = sweep_words(&[0xF7FF, 0x428F], true);
        assert_eq!(out[0].mnemonic, "addiu");
        assert_eq!(out[0].operands, "a0, v0, -1");
        // extended li $a0, 0x1234 (sub-op 000)
        let out = sweep_words(&[0xF222, 0x6C14], true);
        assert_eq!(out[0].mnemonic, "li");
        assert_eq!(out[0].operands, "a0, 0x1234");
    }

    #[test]
    fn entry_exit() {
        // ENTRY/EXIT: RR 11101, funct 01001; bits 10-8 = a/f count,
        // bits 7-6 = s count, bit 5 = ra. Vectors are binutils gas
        // testsuite mips16.d (mips16.s entry/exit forms), which
        // renders ranges ("a0-a2,s0") where this file lists registers.
        let i = one(0xE809); // rx=0, ry=000: no list
        assert_eq!(i.mnemonic, "entry");
        assert_eq!(i.operands, "");
        assert_eq!(i.kind, InstrKind::Normal);
        // entry $31: ry=001 (ra bit only)
        let i = one(0xE829);
        assert_eq!(i.mnemonic, "entry");
        assert_eq!(i.operands, "ra");
        // entry $16-$17,$31: ry=101 (s count 2, ra)
        let i = one(0xE8A9);
        assert_eq!(i.operands, "s0, s1, ra");
        // entry $4: rx=001 (one a-reg)
        let i = one(0xE909);
        assert_eq!(i.operands, "a0");
        // entry $4-$6,$16: rx=011 (a0-a2), ry=010 (s0 only)
        let i = one(0xEB49);
        assert_eq!(i.operands, "a0, a1, a2, s0");
        // entry $4-$7: rx=100 (a0-a3, the assembler maximum)
        let i = one(0xEC09);
        assert_eq!(i.operands, "a0, a1, a2, a3");
        // exit with no list: rx=111
        let i = one(0xEF09);
        assert_eq!(i.mnemonic, "exit");
        assert_eq!(i.operands, "");
        // exit $16-$17,$31: rx=111, ry=101
        let i = one(0xEFA9);
        assert_eq!(i.operands, "s0, s1, ra");
        // exit $f0 / $f0-$f1: rx=101 / 110 (binutils 0xed09/0xee09)
        let i = one(0xED09);
        assert_eq!(i.mnemonic, "exit");
        assert_eq!(i.operands, "f0");
        let i = one(0xEE09);
        assert_eq!(i.operands, "f0, f1");
    }

    #[test]
    fn mips16e2_logicals_gp_and_reserved() {
        // Shared prefix 0xF222 + low imm5 0x14 packs imm16 = 0x1234
        // (as in extended_forms); the sub-opcode is hw2 bits 7-5.
        // ori $a0, 0x1234: sub-op 010 -> hw2 0x6C54
        let out = sweep_words(&[0xF222, 0x6C54], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "ori");
        assert_eq!(out[0].operands, "a0, 0x1234");
        assert_eq!(out[0].bytes.len(), 4);
        // andi: sub-op 011 -> 0x6C74; xori: sub-op 100 -> 0x6C94
        let out = sweep_words(&[0xF222, 0x6C74], true);
        assert_eq!(out[0].mnemonic, "andi");
        assert_eq!(out[0].operands, "a0, 0x1234");
        let out = sweep_words(&[0xF222, 0x6C94], true);
        assert_eq!(out[0].mnemonic, "xori");
        assert_eq!(out[0].operands, "a0, 0x1234");
        // addiu $a0, $gp, 0x1234: op 00000, ri_z=001 -> hw2 0x0434
        let out = sweep_words(&[0xF222, 0x0434], true);
        assert_eq!(out[0].mnemonic, "addiu");
        assert_eq!(out[0].operands, "a0, gp, 4660");
        // ri_z=010 on that op is reserved: 4-byte .inst, length kept
        let out = sweep_words(&[0xF222, 0x0454], true);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
        // SEW/ZEW (CNVT ry=110/010) are beta-reserved in MD00076
        // Table 3.27 (MIPS64-only in binutils): they stay .inst, as
        // does the SHIFT f=01 slot a ROTR would need (see header).
        let i = one(0xE8D1); // sew pattern: 11101 rx=000 ry=110 funct=10001
        assert_eq!(i.mnemonic, ".inst");
        let i = one(0xE851); // zew pattern: ry=010
        assert_eq!(i.mnemonic, ".inst");
        let i = one(0x3441); // SHIFT rx=100 ry=010 sa=000 f=01
        assert_eq!(i.mnemonic, ".inst");
    }

    #[test]
    fn extended_branch_base_is_addr_plus_len() {
        // Extended BEQZ $a0, +2 halfwords at 0x1000: MD00076 p.69
        // target = PC+4+tgt_offset = 0x1000+4+2*2 = 0x1008. imm16=2
        // packs as prefix 0xF000, hw2 = 00100 rx=100 low5=00010.
        let out = sweep_words(&[0xF000, 0x2402], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "beqz");
        assert_eq!(out[0].operands, "a0, 0x1008");
        assert_eq!(out[0].target, Some(0x1008));
        assert_eq!(out[0].kind, InstrKind::CondJump);
        assert_eq!(out[0].bytes.len(), 4);
    }

    #[test]
    fn save_restore_and_sp_imm() {
        // save 64, ra, s0-s1: I8 SVRS, s=1, ra/s0/s1 set, frame=8*8
        let i = one(0x64F8);
        assert_eq!(i.mnemonic, "save");
        assert_eq!(i.operands, "64, ra, s0, s1");
        // restore 128, ra, s0-s1: s=0, frame field 0 means 128
        let i = one(0x6470);
        assert_eq!(i.mnemonic, "restore");
        assert_eq!(i.operands, "128, ra, s0, s1");
        // addiu $sp, -8 via ADJSP: imm8=0xFF sign-extended <<3
        let i = one(0x63FF);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "sp, -8");
        // extended save 136 (frame8=17): prefix xsregs=0, frame7-4=1,
        // aregs=0; low halfword frame3-0=1
        let out = sweep_words(&[0xF010, 0x6481], true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "save");
        assert_eq!(out[0].operands, "136");
        assert_eq!(out[0].bytes.len(), 4);
    }

    #[test]
    fn endians_truncation_and_unknown() {
        // big-endian jr $ra
        let out = sweep_words(&[0xE820], false);
        assert_eq!(out[0].mnemonic, "jr");
        assert_eq!(out[0].operands, "ra");
        // two instructions advance by two bytes each
        let out = sweep_words(&[0x6C01, 0xE820], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].addr, 0x1002);
        // truncated EXTEND and JAL(X) prefixes become 2-byte .inst
        let out = sweep(&[0x00, 0xF0], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 2);
        let out = sweep(&[0x00, 0x18], 0x1000, true);
        assert_eq!(out[0].mnemonic, ".inst");
        // reserved primary opcode and reserved SHIFT funct
        let i = one(0xFFFF);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.operands, "FFFF");
        let i = one(0x3001);
        assert_eq!(i.mnemonic, ".inst");
        // lone trailing byte: one .inst byte, no panic, sweep ends
        let out = sweep(&[0x01], 0x1000, true);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].bytes.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
    }

    #[test]
    fn micromips_hint() {
        // halfwords by major opcode: POOL32A (000000), MOVE16 (011000),
        // LI16 (011111), POOL16B (001001)
        let words = [0x0000u16, 0x6000, 0x7C01, 0x4800];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        assert!(looks_like_micromips(&bytes));
        // pure MIPS16e jr stream: no 16-bit microMIPS majors at all
        let words = [0xE820u16, 0xE820, 0xE820, 0xE820];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        assert!(!looks_like_micromips(&bytes));
        // too short to judge
        assert!(!looks_like_micromips(&[0x00, 0x60]));
    }
}

mod micromips {
    use decompilation_craft::isa::micromips::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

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
    fn move16_li16() {
        // move $a0,$v0: MOVE16 major 000011, rd5=4, rs5=2
        //   000011 <<10 | 4<<5 | 2 = 0x0C82
        let i = one16(0x0C82);
        assert_eq!(i.mnemonic, "move");
        assert_eq!(i.operands, "a0, v0");
        assert_eq!(i.bytes.len(), 2);

        // li $a0,1: LI16 major 111011, rd3=4 (m16 4 -> $a0; field 6
        //   would be $a2), imm7=1
        //   111011 <<10 | 4<<7 | 1 = 0xEE01
        let i = one16(0xEE01);
        assert_eq!(i.mnemonic, "li");
        assert_eq!(i.operands, "a0, 1");
        // li $a0,-1: imm7=127 is the -1 encoding -> 0xEE7F
        let i = one16(0xEE7F);
        assert_eq!(i.operands, "a0, -1");
    }

    #[test]
    fn addiu16_family() {
        // addiu sp,-16: POOL16D major 010011, bit0=1, imm9=508
        //   (decoded -4, <<2) -> 010011<<10 | 508<<1 | 1 = 0x4FF9
        let i = one16(0x4FF9);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "sp, -0x10");

        // addiu $a0,-1: POOL16D bit0=0, rd5=4, imm4=15 (sext -1)
        //   010011<<10 | 4<<5 | 15<<1 = 0x4C9E
        let i = one16(0x4C9E);
        assert_eq!(i.operands, "a0, -1");

        // addiu $a0,$v0,-1: POOL16E major 011011 bit0=0, rd3=4, rs3=2,
        //   imm3=7 (decoded -1) -> 011011<<10|4<<7|2<<4|7<<1 = 0x6E2E
        let i = one16(0x6E2E);
        assert_eq!(i.operands, "a0, v0, -1");
    }

    #[test]
    fn alu16() {
        // addu $a0,$v0,$v1: POOL16A major 000001, rs3=2, rt3=3, rd3=4
        //   (m16 4 -> $a0), bit0=0
        //   000001<<10 | 2<<7 | 3<<4 | 4<<1 = 0x0538
        let i = one16(0x0538);
        assert_eq!(i.mnemonic, "addu");
        assert_eq!(i.operands, "a0, v0, v1");
        // subu16: same with bit0=1 -> 0x0539
        let i = one16(0x0539);
        assert_eq!(i.mnemonic, "subu");

        // sll $a0,$v0,2: POOL16B major 001001, rd3=4, rt3=2, sa3=2, bit0=0
        //   001001<<10 | 4<<7 | 2<<4 | 2<<1 = 0x2624
        let i = one16(0x2624);
        assert_eq!(i.mnemonic, "sll");
        assert_eq!(i.operands, "a0, v0, 2");
    }

    #[test]
    fn branches16() {
        // beqz $a0,+6 at 0x1000: BEQZC16 major 100011, rs3=4, off7=2
        //   100011<<10 | 4<<7 | 2 = 0x8E02; target 0x1002 + 2<<1 = 0x1006
        let i = one16(0x8E02);
        assert_eq!(i.mnemonic, "beqz");
        assert_eq!(i.operands, "a0, 0x1006");
        assert_eq!(i.target, Some(0x1006));
        assert_eq!(i.kind, InstrKind::CondJump);

        // b +6: BC16 major 110011, off10=3 -> 110011<<10 | 3 = 0xCC03;
        //   target 0x1002 + 3<<1 = 0x1008
        let i = one16(0xCC03);
        assert_eq!(i.mnemonic, "b");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::Jump);
    }

    #[test]
    fn loads_stores16() {
        // lw $ra,4(sp): LWSP16 major 010010, rt5=31, off5=1
        //   010010<<10 | 31<<5 | 1 = 0x4BE1
        let i = one16(0x4BE1);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "ra, 4(sp)");

        // sw $v0,8(sp): SWSP16 major 110010, rt5=2, off5=2
        //   110010<<10 | 2<<5 | 2 = 0xC842
        let i = one16(0xC842);
        assert_eq!(i.mnemonic, "sw");
        assert_eq!(i.operands, "v0, 8(sp)");

        // lw $a0,16($s0): LW16 major 011010, rt3=4, base3=0, off4=4
        //   011010<<10 | 4<<7 | 4 = 0x6A04 (off 4<<2=16, printed by
        //   fmt_imm as 0x10, as in lw32_imm below)
        let i = one16(0x6A04);
        assert_eq!(i.operands, "a0, 0x10(s0)");

        // lbu $a0,-1($s0): LBU16 major 000010, rt3=4, base3=0, off4=15
        //   000010<<10 | 4<<7 | 15 = 0x0A0F
        let i = one16(0x0A0F);
        assert_eq!(i.mnemonic, "lbu");
        assert_eq!(i.operands, "a0, -1(s0)");

        // sb $v0,3($s0): SB16 major 100010, rt3=2 (QMAP -> $v0),
        //   base3=0, off4=3 -> 100010<<10 | 2<<7 | 3 = 0x8903
        let i = one16(0x8903);
        assert_eq!(i.mnemonic, "sb");
        assert_eq!(i.operands, "v0, 3(s0)");
    }

    #[test]
    fn jrc16_variants() {
        // jrc $ra: POOL16C major 010001, rs5=31, minor5=00011
        //   010001<<10 | 31<<5 | 3 = 0x47E3
        let i = one16(0x47E3);
        assert_eq!(i.mnemonic, "jrc");
        assert_eq!(i.operands, "ra");
        assert_eq!(i.kind, InstrKind::Jump);

        // jalrc $ra: minor5=01011 -> 0x47EB
        let i = one16(0x47EB);
        assert_eq!(i.mnemonic, "jalrc");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn pool32a_reg() {
        // add $a0,$v0,$v1: POOL32A major 0, rt3=3 (bits25-21),
        //   rs2 (20-16), rd4 (15-11), bit10=0, funct10=0100010000
        //   3<<21 | 2<<16 | 4<<11 | 0x110 = 0x00622110
        let i = one32(0x00622110);
        assert_eq!(i.mnemonic, "add");
        assert_eq!(i.operands, "a0, v0, v1");
        assert_eq!(i.bytes.len(), 4);

        // sll $a0,$v0,3 (imm): dest4 (25-21), src2 (20-16), sa3 (15-11),
        //   funct10=0 -> 0x00821800
        let i = one32(0x00821800);
        assert_eq!(i.mnemonic, "sll");
        assert_eq!(i.operands, "a0, v0, 3");

        // mul/modu-family functs share the add layout:
        //   mul funct10=0000011000 (0x018) -> 0x00622018
        //   mod funct10=0101011000 (0x158) -> 0x00622158
        //   seleqz funct10=0101000000 (0x140) -> 0x00622140
        assert_eq!(one32(0x00622018).mnemonic, "mul");
        assert_eq!(one32(0x00622158).mnemonic, "mod");
        let i = one32(0x00622140);
        assert_eq!(i.mnemonic, "seleqz");
        assert_eq!(i.operands, "a0, v0, v1");

        // nop: sll $zero,$zero,0 is the all-zero word
        let i = one32(0x00000000);
        assert_eq!(i.mnemonic, "nop");
        assert_eq!(i.kind, InstrKind::Nop);
    }

    #[test]
    fn jr_jalr32() {
        // jr $ra: POOL32A, link rt field (25-21)=0, rs=31, low16=0x0F3C
        //   31<<16 | 0x0F3C = 0x001F0F3C
        let i = one32(0x001F0F3C);
        assert_eq!(i.mnemonic, "jr");
        assert_eq!(i.operands, "ra");
        assert_eq!(i.kind, InstrKind::Jump);

        // jalr $ra: link field=31 -> 31<<21 | 31<<16 | 0x0F3C
        //   = 0x03FF0F3C
        let i = one32(0x03FF0F3C);
        assert_eq!(i.mnemonic, "jalr");
        assert_eq!(i.operands, "ra");
        assert_eq!(i.kind, InstrKind::Call);
    }

    #[test]
    fn imm32_and_lui() {
        // addiu $a0,$zero,1: ADDIU32 major 001100, rt4 (25-21), rs0, imm1
        //   12<<26 | 4<<21 | 1 = 0x30800001
        let i = one32(0x30800001);
        assert_eq!(i.mnemonic, "addiu");
        assert_eq!(i.operands, "a0, zero, 1");

        // lui $a0,0x1234: AUI32 major 000100, rt4, rs0, imm16=0x1234
        //   4<<26 | 4<<21 | 0x1234 = 0x10801234
        let i = one32(0x10801234);
        assert_eq!(i.mnemonic, "lui");
        assert_eq!(i.operands, "a0, 0x1234");
    }

    #[test]
    fn lw32_imm() {
        // lw $ra,20($sp): LW32 major 111111, rt31 (25-21), base29
        //   (20-16), imm16=20 -> 63<<26|31<<21|29<<16|20 = 0xFFFD0014
        // (fmt_imm prints 20 as 0x14, as in mips.rs)
        let i = one32(0xFFFD0014);
        assert_eq!(i.mnemonic, "lw");
        assert_eq!(i.operands, "ra, 0x14(sp)");
    }

    #[test]
    fn compact_branches32() {
        // beqc $v0,$v1,+4 at 0x1000: major 011101, rt field3 (25-21),
        //   rs field2 (20-16), imm16=2 -> 29<<26|3<<21|2<<16|2
        //   = 0x74620002; rs<rt and rs!=0 picks BEQC;
        //   target 0x1004 + 2<<1 = 0x1008
        let i = one32(0x74620002);
        assert_eq!(i.mnemonic, "beqc");
        assert_eq!(i.operands, "v0, v1, 0x1008");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::CondJump);

        // blezc $a0,+2: major 111101, rt field4, rs field0, imm16=1
        //   61<<26 | 4<<21 | 1 = 0xF4800001; target 0x1004 + 1<<1
        let i = one32(0xF4800001);
        assert_eq!(i.mnemonic, "blezc");
        assert_eq!(i.operands, "a0, 0x1006");
        assert_eq!(i.target, Some(0x1006));

        // bc +4: major 100101, off26=2 -> 37<<26 | 2 = 0x94000002;
        //   target 0x1004 + 2<<1 = 0x1008 (unconditional: Jump)
        let i = one32(0x94000002);
        assert_eq!(i.mnemonic, "bc");
        assert_eq!(i.target, Some(0x1008));
        assert_eq!(i.kind, InstrKind::Jump);

        // beqzc $a0,+4: major 100000, reg field4 (25-21 nonzero),
        //   off21=2 (bits20-0) -> 32<<26 | 4<<21 | 2 = 0x80800002;
        //   target 0x1004 + 2<<1 = 0x1008
        let i = one32(0x80800002);
        assert_eq!(i.mnemonic, "beqzc");
        assert_eq!(i.target, Some(0x1008));

        // jic $ra,0x40: major 100000, bits25-21=0, reg31 (20-16),
        //   imm16=0x40 unshifted -> 32<<26 | 31<<16 | 0x40 = 0x801F0040
        let i = one32(0x801F0040);
        assert_eq!(i.mnemonic, "jic");
        assert_eq!(i.operands, "ra, 0x40");
        assert_eq!(i.kind, InstrKind::Jump);
        assert_eq!(i.target, None);
    }

    #[test]
    fn unknown_truncation_and_resync() {
        // COP1 pool (POOL32F major 010101=21): unknown here, but it
        // is a 32-bit major (row 101), so the sweep consumes 4 bytes
        // as .inst and the following MOVE16 stays aligned.
        // word = 21<<26 = 0x54000000, then move16 halfword 0x0C82.
        let out = sweep_words(&[0x5400, 0x0000, 0x0C82], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, ".inst");
        assert_eq!(out[0].bytes.len(), 4);
        assert_eq!(out[1].mnemonic, "move");
        assert_eq!(out[1].addr, 0x1004);

        // Reserved 16-bit major 100001 (row 001): 33<<10 = 0x8400
        let i = one16(0x8400);
        assert_eq!(i.mnemonic, ".inst");
        assert_eq!(i.bytes.len(), 2);

        // Truncated 32-bit LW32 (major 111111) at end of buffer:
        // first halfword only, as .inst, no panic.
        let out = sweep_words(&[0xFFFD], true);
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
        // Big-endian jr $ra: halfwords 0x001F, 0x0F3C stored BE.
        let out = sweep_words(&[0x001F, 0x0F3C], false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "jr");
        assert_eq!(out[0].operands, "ra");
        assert_eq!(out[0].bytes.len(), 4);

        // Mixed stream: move16 (2 bytes) then add32 (4 bytes);
        // second instruction lands at +2.
        // add word 0x00622110 -> halfwords 0x0062, 0x2110.
        let out = sweep_words(&[0x0C82, 0x0062, 0x2110], true);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].mnemonic, "move");
        assert_eq!(out[1].mnemonic, "add");
        assert_eq!(out[1].addr, 0x1002);
    }
}

mod mdmx {
    use decompilation_craft::isa::mdmx::sweep;
    use decompilation_craft::model::Instruction;

    fn d(word: u32) -> Instruction {
        // LE bytes so sweep() sees the same word value.
        let v = sweep(&word.to_le_bytes(), 0x1000, true);
        assert_eq!(v.len(), 1);
        v[0].clone()
    }

    #[test]
    fn maddf_s_and_d() {
        // maddf.s $f2,$f4,$f6 = 010001 10000 00110 00100 00010 011000
        //   = 0x11<<26 | 16<<21 | 6<<16 | 4<<11 | 2<<6 | 0x18 = 0x46062098
        let i = d(0x4606_2098);
        assert_eq!(i.mnemonic, "maddf.s");
        assert_eq!(i.operands, "$f2, $f4, $f6");
        // .d form only changes fmt 16 -> 17 (bit 21): 0x46262098.
        let i = d(0x4626_2098);
        assert_eq!(i.mnemonic, "maddf.d");
        assert_eq!(i.operands, "$f2, $f4, $f6");
    }

    #[test]
    fn cop1_arith_and_cvt() {
        // mul.s: same fields as maddf.s but func 000010.
        let i = d(0x4606_2082);
        assert_eq!(i.text(), "mul.s $f2, $f4, $f6");
        // max.s: func 011110.
        assert_eq!(d(0x4606_209e).text(), "max.s $f2, $f4, $f6");
        // abs.d $f2,$f4: 0x11<<26|17<<21|0<<16|4<<11|2<<6|5 = 0x46202085.
        assert_eq!(d(0x4620_2085).text(), "abs.d $f2, $f4");
        // cvt.s.d $f2,$f4: fmt 17 (source .d), func 100000.
        assert_eq!(d(0x4620_20a0).text(), "cvt.s.d $f2, $f4");
        // cvt.ps.s $f2,$f4,$f6: fmt 16, func 100110.
        assert_eq!(d(0x4606_20a6).text(), "cvt.ps.s $f2, $f4, $f6");
    }

    #[test]
    fn cop1x_madd() {
        // madd.s $f8,$f2,$f4,$f6 = 0x13<<26|2<<21|6<<16|4<<11|8<<6|100000
        //   (func bits2-0 = 000 for .s) = 0x4C462220
        let i = d(0x4c46_2220);
        assert_eq!(i.text(), "madd.s $f8, $f2, $f4, $f6");
    }

    #[test]
    fn ldc2_and_ldc1() {
        // ldc2 $f12,24($sp) = 0x36<<26|29<<21|12<<16|24 = 0xDBAC0018
        // (offsets go through fmt_imm, so 24 prints as 0x18, 16 as 0x10).
        let i = d(0xdbac_0018);
        assert_eq!(i.text(), "ldc2 $f12, 0x18($sp)");
        // ldc1 is opcode 0x35 (the pair the task guessed for ldc2):
        // 0x35<<26|29<<21|12<<16|24 = 0xD7AC0018.
        assert_eq!(d(0xd7ac_0018).text(), "ldc1 $f12, 0x18($sp)");
        // lwc2 $f3,16($a0) = 0x32<<26|4<<21|3<<16|16 = 0xC8830010.
        assert_eq!(d(0xc883_0010).text(), "lwc2 $f3, 0x10($a0)");
        // sdc2 $f12,-8($sp) = 0x3E<<26|29<<21|12<<16|0xFFF8 = 0xFBACFFF8.
        assert_eq!(d(0xfbac_fff8).text(), "sdc2 $f12, -8($sp)");
        // Big-endian bytes decode the same word.
        let v = sweep(&[0xDB, 0xAC, 0x00, 0x18], 0x1000, false);
        assert_eq!(v[0].text(), "ldc2 $f12, 0x18($sp)");
    }

    #[test]
    fn mdmx_vector_select_forms() {
        // add.qh $f2,$f4,$f6 (vector select, fmtsel 10101):
        //   0x1E<<26|0x15<<21|6<<16|4<<11|2<<6|001011 = 0x7AA6208B
        let i = d(0x7aa6_208b);
        assert_eq!(i.text(), "add.qh $f2, $f4, $f6");
        // Same fields under COP2 0x12 (spec diagram form): 0x4AA6208B.
        assert_eq!(d(0x4aa6_208b).text(), "add.qh $f2, $f4, $f6");
        // add.ob element select 5 (fmtsel 01010 = 5<<1 = 0x0A):
        //   0x1E<<26|0x0A<<21|6<<16|4<<11|2<<6|0x0B = 0x7946208B
        assert_eq!(d(0x7946_208b).text(), "add.ob $f2, $f4, $f6[5]");
        // add.ob immediate 25 (fmtsel 11000, vt field = 25):
        //   0x1E<<26|0x18<<21|25<<16|4<<11|2<<6|0x0B = 0x7B19208B
        assert_eq!(d(0x7b19_208b).text(), "add.ob $f2, $f4, 25");
        // mul.qh vector: func 110000 instead of 001011: 0x7AA620B0.
        assert_eq!(d(0x7aa6_20b0).text(), "mul.qh $f2, $f4, $f6");
        // max.ob vector (fmtsel 10110): 0x1E<<26|0x16<<21|6<<16|4<<11|2<<6|7.
        assert_eq!(d(0x7ac6_2087).text(), "max.ob $f2, $f4, $f6");
    }

    #[test]
    fn mdmx_accumulator_and_misc() {
        // adda.qh $f4,$f6: vd field 0, func 110111: 0x7AA62037.
        assert_eq!(d(0x7aa6_2037).text(), "adda.qh $f4, $f6");
        // addl.qh: L bit (bit 10) set: 0x7AA62037 | 0x400 = 0x7AA62437.
        assert_eq!(d(0x7aa6_2437).text(), "addl.qh $f4, $f6");
        // c.eq.qh $f4,$f6: vd field 0, func 000001.
        assert_eq!(d(0x7aa6_2001).text(), "c.eq.qh $f4, $f6");
        // rzu.qh $f2,$f6: vs field 0, func 100000: 0x7AA600A0.
        assert_eq!(d(0x7aa6_00a0).text(), "rzu.qh $f2, $f6");
        // shfl.mixh.ob $f2,$f4,$f6: shop 01100, func 011111: 0x7986209F.
        assert_eq!(d(0x7986_209f).text(), "shfl.mixh.ob $f2, $f4, $f6");
        // alni.ob $f2,$f4,$f6,3: bits25-24=00, imm bits23-21=3, func 011000.
        assert_eq!(d(0x7866_2098).text(), "alni.ob $f2, $f4, $f6, 3");
        // rach.qh $f2: bits25-22=1000, bit21=1, vt=vs=0, func 111111.
        assert_eq!(d(0x7a20_00bf).text(), "rach.qh $f2");
    }

    #[test]
    fn unknown_and_bounds() {
        assert_eq!(d(0xffff_ffff).mnemonic, ".inst");
        // Reserved fmtsel low bits 11 (BW/L forms) stay .inst:
        // 0x1E<<26|0x13<<21|6<<16|4<<11|2<<6|0x0B = 0x7A66208B.
        assert_eq!(d(0x7a66_208b).mnemonic, ".inst");
        // Trailing partial words are dropped, never read out of bounds.
        assert!(sweep(&[], 0, true).is_empty());
        assert!(sweep(&[0x00, 0x01, 0x02], 0, true).is_empty());
        let v = sweep(&[0x98, 0x20, 0x06, 0x46, 0xFF], 0x1000, true);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].mnemonic, "maddf.s");
        assert_eq!(v[0].addr, 0x1000);
    }
}

mod mips_dsp {
    use decompilation_craft::isa::mips_dsp::sweep;
    use decompilation_craft::model::{InstrKind, Instruction};

    // Sweep equivalent of the private decode_word helper:
    // None there is a `.inst` instruction here.
    fn d(word: u32) -> Instruction {
        sweep(&word.to_le_bytes(), 0x1000, true)
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn indexed_loads() {
        // lbux $10, $20($26) (LLVM valid.s 0x7F54518A):
        // 011111 | base 26<<21 | index 20<<16 | rd 10<<11
        //       | LX op 00110<<6 | funct 001010
        let i = d(0x7f54_518a);
        assert_eq!(i.mnemonic, "lbux");
        assert_eq!(i.operands, "$t2, $s4($k0)");
        // lwx $12, $22($gp) (LLVM 0x7F96600A): LX op 00000
        let i = d(0x7f96_600a);
        assert_eq!(i.mnemonic, "lwx");
        assert_eq!(i.operands, "$t4, $s6($gp)");
        // lhx $11, $21($27) (LLVM 0x7F75590A): LX op 00100.
        // There is no DSP lhux; LX op 00101 is reserved.
        let i = d(0x7f75_590a);
        assert_eq!(i.mnemonic, "lhx");
        assert_eq!(i.operands, "$t3, $s5($k1)");
        assert_eq!(d(0x7f75_594a).mnemonic, ".inst");
    }

    #[test]
    fn addq_sc_addsc_mult() {
        // addq_s.ph $t2, $t3, $t4 (LLVM 0x7D6C5390):
        // 011111 | 11<<21 | 12<<16 | 10<<11 | op 01110<<6
        //       | funct 010000. (The brief's "addq_sc" is
        // this saturating fractional add; there is no ADDQ_SC.)
        let i = d(0x7d6c_5390);
        assert_eq!(i.mnemonic, "addq_s.ph");
        assert_eq!(i.operands, "$t2, $t3, $t4");
        // addsc $gp, $sp, $fp (LLVM 0x7FBEE410): ADDU.QB op 10000
        let i = d(0x7fbe_e410);
        assert_eq!(i.mnemonic, "addsc");
        assert_eq!(i.operands, "$gp, $sp, $fp");
        // mult $ac3, $v0, $v1 (LLVM 0x00431818):
        // SPECIAL | 2<<21 | 3<<16 | ac 3<<11 | funct 011000
        let i = d(0x0043_1818);
        assert_eq!(i.mnemonic, "mult");
        assert_eq!(i.operands, "$ac3, $v0, $v1");
        // multu $ac2, $a0, $a1 (LLVM 0x00851019): funct 011001
        let i = d(0x0085_1019);
        assert_eq!(i.mnemonic, "multu");
        assert_eq!(i.operands, "$ac2, $a0, $a1");
        // mul.ph $at, $v0, $v1: SPECIAL3 | 2<<21 | 3<<16
        //   | 1<<11 | ADDUH op 01100<<6 | funct 011000
        let i = d(0x7c43_0b18);
        assert_eq!(i.mnemonic, "mul.ph");
        assert_eq!(i.operands, "$at, $v0, $v1");
        // madd $ac1, $a2, $a3 (LLVM 0x70C70800):
        // SPECIAL2 011100 | 6<<21 | 7<<16 | ac 1<<11 | funct 0
        let i = d(0x70c7_0800);
        assert_eq!(i.mnemonic, "madd");
        assert_eq!(i.operands, "$ac1, $a2, $a3");
        // mulsa.w.ph $ac0, $v0, $v1: DPA subclass op 00010,
        // funct 110000, ac field 0: 0x7C4300B0
        let i = d(0x7c43_00b0);
        assert_eq!(i.mnemonic, "mulsa.w.ph");
        assert_eq!(i.operands, "$ac0, $v0, $v1");
    }

    #[test]
    fn shifts_bitrev_extp_balign() {
        // absq_s.ph $at, $v0 (LLVM 0x7C020A52):
        // rs field 0 | rt 2 | rd 1 | op 01001<<6 | funct 010010
        let i = d(0x7c02_0a52);
        assert_eq!(i.mnemonic, "absq_s.ph");
        assert_eq!(i.operands, "$at, $v0");
        // bitrev $t9, $k0 (LLVM 0x7C1ACED2): op 11011
        let i = d(0x7c1a_ced2);
        assert_eq!(i.mnemonic, "bitrev");
        assert_eq!(i.operands, "$t9, $k0");
        // shll.ph $at, $v0, 3 (LLVM 0x7C620A13): sa4 in
        // bits 24-21, bit 25 = 0; op 01000, funct 010011
        let i = d(0x7c62_0a13);
        assert_eq!(i.mnemonic, "shll.ph");
        assert_eq!(i.operands, "$at, $v0, 3");
        // shllv.ph $at, $v0, $v1 (LLVM 0x7C620A93): op 01010
        let i = d(0x7c62_0a93);
        assert_eq!(i.mnemonic, "shllv.ph");
        assert_eq!(i.operands, "$at, $v0, $v1");
        // extp $at, $ac0, 31 (LLVM 0x7FE100B8):
        // size 31<<21 | rt 1 | ac 0 | op 00010 | funct 111000
        let i = d(0x7fe1_00b8);
        assert_eq!(i.mnemonic, "extp");
        assert_eq!(i.operands, "$at, $ac0, 31");
        // extpdp $v0, $ac1, 0 (LLVM 0x7C020AB8): op 01010
        let i = d(0x7c02_0ab8);
        assert_eq!(i.mnemonic, "extpdp");
        assert_eq!(i.operands, "$v0, $ac1, 0");
        // balign $t0, $t1, 1: SPECIAL3 | rs 9<<21 | rt 8<<16
        //   | bp 1<<11 | APPEND op 10000<<6 | funct 110001
        //   = 0x7D280C31
        let i = d(0x7d28_0c31);
        assert_eq!(i.mnemonic, "balign");
        assert_eq!(i.operands, "$t0, $t1, 1");
    }

    #[test]
    fn acc_moves_and_branch() {
        // mfhi $t6, $ac1 (LLVM 0x00207010):
        // SPECIAL | ac 1<<21 | rd 14<<11 | funct 010000
        let i = d(0x0020_7010);
        assert_eq!(i.mnemonic, "mfhi");
        assert_eq!(i.operands, "$t6, $ac1");
        // mthi $s0, $ac3 (LLVM 0x02001811):
        // SPECIAL | rs 16<<21 | ac 3<<11 | funct 010001
        let i = d(0x0200_1811);
        assert_eq!(i.mnemonic, "mthi");
        assert_eq!(i.operands, "$s0, $ac3");
        // bposge32 +21100 at 0x1000 (LLVM 0x041C149B):
        // REGIMM | rt 11100 | offset 0x149B; target =
        // 0x1004 + 0x149B*4 = 0x6270
        let i = d(0x041c_149b);
        assert_eq!(i.mnemonic, "bposge32");
        assert_eq!(i.operands, "0x6270");
        assert_eq!(i.target, Some(0x6270));
        assert_eq!(i.kind, InstrKind::CondJump);
    }

    #[test]
    fn endians_truncation_and_unknown() {
        // big-endian lbux word, little-endian bytes
        let be: [u8; 4] = 0x7f54_518a_u32.to_be_bytes();
        let out = sweep(&be, 0x1000, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].mnemonic, "lbux");
        assert_eq!(out[0].bytes, be);
        let le: [u8; 4] = 0x7f54_518a_u32.to_le_bytes();
        let out = sweep(&le, 0x1000, true);
        assert_eq!(out[0].mnemonic, "lbux");
        assert_eq!(out[0].bytes, le);
        // COP2 (0x11) holds no DSP instruction: falls to .inst,
        // as do SPECIAL2 funct 2 (G1 mul, not DSP) and a
        // reserved ADDU.QB op slot (op 00010).
        assert_eq!(d(0x4000_0000).mnemonic, ".inst");
        assert_eq!(d(0x7000_0002).mnemonic, ".inst");
        assert_eq!(d(0x7c00_0090).mnemonic, ".inst");
        // trailing partial word is dropped, sweep stays aligned
        let mut bytes = le.to_vec();
        bytes.extend_from_slice(&[0xff, 0xff]);
        let out = sweep(&bytes, 0x1000, true);
        assert_eq!(out.len(), 1);
        assert!(sweep(&[], 0x1000, true).is_empty());
        assert!(sweep(&[0x00, 0x01], 0x1000, true).is_empty());
    }
}
