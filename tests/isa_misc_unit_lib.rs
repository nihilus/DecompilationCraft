//! Library tests moved from the per-ISA unit tests in
//! `src/isa/{ppc,sh4,avr8,m68k,pdp11,alpha,vax}.rs`.
//!
//! Each decoder is exercised through its public `sweep` entry point
//! (`decompilation_craft::isa::<mod>::sweep`); the single-word helpers
//! feed the same hand-encoded words the private `decode` helpers took,
//! via that sweep, at the same base addresses.

use decompilation_craft::isa::{alpha, avr8, m68k, pdp11, ppc, sh4, vax};
use decompilation_craft::model::{InstrKind, Instruction};

// --- ppc ---

fn ppc_d(word: u32) -> Instruction {
    ppc::sweep(&word.to_be_bytes(), 0x10000, false)[0].clone()
}

#[test]
fn common_ppc() {
    // li r3, 1: addi 3,0,1 = 0x38600001
    let i = ppc_d(0x3860_0001);
    assert_eq!(i.mnemonic, "li");
    // blr: bclr 20,0,0 = 0x4e800020 (XL-form op 19, XO 16, LK 0)
    let i = ppc_d(0x4e80_0020);
    assert_eq!(i.mnemonic, "blr");
    assert_eq!(i.kind, InstrKind::Ret);
    // bclrl: same XO 16 with LK 1 = 0x4e800021
    let i = ppc_d(0x4e80_0021);
    assert_eq!(i.mnemonic, "bclrl");
    assert_eq!(i.kind, InstrKind::Call);
    // bcctr 20,0: XL XO 528 = 0x4e800420
    let i = ppc_d(0x4e80_0420);
    assert_eq!(i.mnemonic, "bcctr");
    assert_eq!(i.kind, InstrKind::Jump);
    // cror 1,2,3: XL XO 449, bt/ba/bb fields = 0x4c221b82
    let i = ppc_d(0x4c22_1b82);
    assert_eq!(i.mnemonic, "cror");
    assert_eq!(i.operands, "1, 2, 3");
    // b +0: 0x48000000 (LI field bits 2-25, AA/LK bits 1/0)
    let i = ppc_d(0x4800_0000);
    assert_eq!(i.mnemonic, "b");
    assert_eq!(i.target, Some(0x10000));
    // b +8: LI = 2 (word units) = word 0x48000008
    let i = ppc_d(0x4800_0008);
    assert_eq!(i.mnemonic, "b");
    assert_eq!(i.target, Some(0x10008));
    // stw r0, 0(r1): 0x90010000 -> opcode 36
    let i = ppc_d(0x9001_0000);
    assert_eq!(i.mnemonic, "stw");
}

// --- sh4 ---

fn sh4_d(word: u16) -> Instruction {
    sh4::sweep(&word.to_le_bytes(), 0x1000)[0].clone()
}

#[test]
fn common_sh4() {
    assert_eq!(sh4_d(0x0009).mnemonic, "nop");
    assert_eq!(sh4_d(0x000b).mnemonic, "rts");
    let i = sh4_d(0xe10a); // mov #10, r1
    assert_eq!(i.mnemonic, "mov");
    assert!(i.operands.contains("r1"), "{}", i.operands);
    let i = sh4_d(0xa001); // bra +2 -> 0x1006
    assert_eq!(i.mnemonic, "bra");
    assert_eq!(i.target, Some(0x1006));
    assert_eq!(sh4_d(0x6003).mnemonic, "mov");
}

// --- avr8 ---

fn avr_d(word: u16) -> Instruction {
    avr8::sweep(&word.to_le_bytes(), 0x100)[0].clone()
}

#[test]
fn common_avr() {
    assert_eq!(avr_d(0x0000).mnemonic, "nop");
    assert_eq!(avr_d(0xe0a0).mnemonic, "ldi"); // ldi r16, 0: 1110 0000 1010 0000
    assert_eq!(avr_d(0x9508).mnemonic, "ret");
    // mov r0, r0: 0010 11rd dddd rrrr = 0010 1100 0000 0000
    // (rd = bits8-4 = 0, rr = bit9|bits3-0 = 0; not NOP, which is 0x0000).
    assert_eq!(avr_d(0x2c00).mnemonic, "mov");
    assert_eq!(avr_d(0x940a).mnemonic, "dec");
    let i = avr_d(0xc001); // rjmp +1 -> target 0x104
    assert_eq!(i.mnemonic, "rjmp");
    assert_eq!(i.target, Some(0x104));
}

// --- m68k ---

fn m68k_d(words: &[u16]) -> Instruction {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    m68k::sweep(&bytes, 0x1000, false)[0].clone()
}

#[test]
fn common_68000() {
    assert_eq!(m68k_d(&[0x4e71]).mnemonic, "nop");
    assert_eq!(m68k_d(&[0x4e75]).mnemonic, "rts");
    // moveq #1, d0 = 0x7001
    let i = m68k_d(&[0x7001]);
    assert_eq!(i.mnemonic, "moveq");
    assert!(i.operands.contains("d0"), "{}", i.operands);
    // link a6, #-8: 0100 1110 0101 0rrr (rrr=110=a6), imm16 0xfff8
    let i = m68k_d(&[0x4e56, 0xfff8]);
    assert_eq!(i.mnemonic, "link");
    assert!(i.operands.contains("a6"), "{}", i.operands);
    assert!(i.operands.contains("#-8"), "{}", i.operands);
    // unlk a6: same pattern with bit3=1 -> 0x4e5e
    assert_eq!(m68k_d(&[0x4e5e]).mnemonic, "unlk");
    // bra +2 (disp byte 2): 0x6002; target = addr(0x1000)+2+2 = 0x1004
    let i = m68k_d(&[0x6002]);
    assert_eq!(i.mnemonic, "bra");
    assert_eq!(i.target, Some(0x1004));
}

// --- pdp11 ---

fn pdp11_enc(words: &[u16]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn common_pdp11() {
    // mov #1, r0 : 012r0? mov imm: 01 27 00 01? encoding: mov #imm, r0 = 012700 octal? Build via words: 0x15C0? Use: mov r0,r1 = 0101 octal? mov opcode 0001 src mode0 reg0 dst mode0 reg1 -> 0001 000 000 000 001 = 0x1001
    let ins = pdp11::sweep(&pdp11_enc(&[0x1001]), 0x1000);
    assert_eq!(ins[0].mnemonic, "mov");
    assert_eq!(ins[0].operands, "r0, r1");
    // halt / nop / rts pc
    let ins = pdp11::sweep(&pdp11_enc(&[0x00a0, 0x0087, 0x0000]), 0x1000);
    assert_eq!(ins[0].mnemonic, "nop");
    assert_eq!(ins[1].mnemonic, "rts");
    assert_eq!(ins[2].mnemonic, "halt");
    // clr r0: opcode 0x028<<6 = 0x0A00 (single-operand, sop bits15-6)
    let ins = pdp11::sweep(&pdp11_enc(&[0x0a00]), 0x1000);
    assert_eq!(ins[0].mnemonic, "clr");
    // bic r0,r1: top nibble 0100 is BIC (double-operand), not JSR.
    let ins = pdp11::sweep(&pdp11_enc(&[0x4001]), 0x1000);
    assert_eq!(ins[0].mnemonic, "bic");
    assert_eq!(ins[0].operands, "r0, r1");
    // Branches: bge = octal 002000 = 0x0400 + offset 0;
    // beq = octal 001400 = 0x0300 + offset 1 (target = pc+2+2*off).
    let ins = pdp11::sweep(&pdp11_enc(&[0x0400]), 0x1000);
    assert_eq!(ins[0].mnemonic, "bge");
    assert_eq!(ins[0].target, Some(0x1002));
    assert_eq!(ins[0].kind, InstrKind::CondJump);
    let ins = pdp11::sweep(&pdp11_enc(&[0x0301]), 0x1000);
    assert_eq!(ins[0].mnemonic, "beq");
    assert_eq!(ins[0].target, Some(0x1004));
    // jsr r7, 16(r7): octal 004767 = 0x09F7 (bits15-9=004, link
    // bits8-6=7, mode 6 reg 7), displacement word follows.
    let ins = pdp11::sweep(&pdp11_enc(&[0x09f7, 0x0010]), 0x1000);
    assert_eq!(ins[0].mnemonic, "jsr");
    assert_eq!(ins[0].operands, "r7, 16(r7)");
    assert_eq!(ins[0].bytes.len(), 4);
    // jmp @#0x1000: octal 000137 = 0x005F (bits15-6=1, mode 3 reg 7
    // is absolute), address word follows.
    let ins = pdp11::sweep(&pdp11_enc(&[0x005f, 0x1000]), 0x1000);
    assert_eq!(ins[0].mnemonic, "jmp");
    assert_eq!(ins[0].operands, "@#4096");
    assert_eq!(ins[0].bytes.len(), 4);
}

// --- alpha ---

fn alpha_d(word: u32) -> Instruction {
    alpha::sweep(&word.to_le_bytes(), 0x1000, true)[0].clone()
}

#[test]
fn memory_format() {
    // lda $sp,-16($sp): opcode 0x08, Ra=Rb=30 ($sp), disp16=-16.
    let i = alpha_d(0x23de_fff0);
    assert_eq!(i.mnemonic, "lda");
    assert_eq!(i.operands, "$sp, -0x10($sp)");
    // ldah $gp,0($t12): opcode 0x09, Ra=29 ($gp), Rb=27 ($t12).
    let i = alpha_d(0x27bb_0000);
    assert_eq!(i.mnemonic, "ldah");
    assert_eq!(i.operands, "$gp, 0($t12)");
    let i = alpha_d(0xb75e_0018); // stq $ra,0x18($sp)
    assert_eq!(i.mnemonic, "stq");
    assert_eq!(i.operands, "$ra, 0x18($sp)");
    assert_eq!(alpha_d(0xa81e_0000).mnemonic, "ldl_l");
    assert_eq!(alpha_d(0xac1e_0000).mnemonic, "ldq_l");
    assert_eq!(alpha_d(0xb810_0000).mnemonic, "stl_c");
    assert_eq!(alpha_d(0xbc10_0000).mnemonic, "stq_c");
    assert_eq!(alpha_d(0xa81e_0000).operands, "$v0, 0($sp)");
    assert_eq!(alpha_d(0x281e_0001).mnemonic, "ldbu");
    assert_eq!(alpha_d(0x301e_0002).mnemonic, "ldwu");
    assert_eq!(alpha_d(0x381e_0001).mnemonic, "stb");
    assert_eq!(alpha_d(0x341e_0002).mnemonic, "stw");
    assert_eq!(alpha_d(0x2c1e_0000).mnemonic, "ldq_u");
    let i = alpha_d(0x801e_0000); // FP memory bonus: ldf $f0,0($sp)
    assert_eq!(i.mnemonic, "ldf");
    assert_eq!(i.operands, "$f0, 0($sp)");
}

#[test]
fn operate_integer() {
    let i = alpha_d(0x4211_0000); // addl $a0,$a1,$v0
    assert_eq!(i.mnemonic, "addl");
    assert_eq!(i.operands, "$a0, $a1, $v0");
    let i = alpha_d(0x43c2_141e); // addq $sp,0x10,$sp (s=1 literal form)
    assert_eq!(i.mnemonic, "addq");
    assert_eq!(i.operands, "$sp, 0x10, $sp");
    assert_eq!(alpha_d(0x4211_0120).mnemonic, "subl");
    let i = alpha_d(0x4201_1520); // subq $a0,8,$v0 (literal)
    assert_eq!(i.mnemonic, "subq");
    assert_eq!(i.operands, "$a0, 8, $v0");
    // No divl/divq exist on Alpha (see header); multiplies only.
    assert_eq!(alpha_d(0x4e11_0000).mnemonic, "mull");
    assert_eq!(alpha_d(0x4e11_0400).mnemonic, "mulq");
    assert_eq!(alpha_d(0x4211_05a0).mnemonic, "cmpeq");
    assert_eq!(alpha_d(0x4200_33a0).mnemonic, "cmpult");
    assert_eq!(alpha_d(0x4211_09a0).mnemonic, "cmplt");
    assert_eq!(alpha_d(0x4211_07a0).mnemonic, "cmpule");
    assert_eq!(alpha_d(0x4211_0da0).mnemonic, "cmple");
    assert_eq!(alpha_d(0x4611_0000).mnemonic, "and");
    assert_eq!(alpha_d(0x4611_0100).mnemonic, "bic");
    let i = alpha_d(0x47de_040f); // bis $sp,$sp,$fp (mov pseudo not folded)
    assert_eq!(i.mnemonic, "bis");
    assert_eq!(i.operands, "$sp, $sp, $fp");
    let i = alpha_d(0x461f_f800); // xor $a0,0xff,$v0 (literal)
    assert_eq!(i.mnemonic, "xor");
    assert_eq!(i.operands, "$a0, 0xFF, $v0");
    assert_eq!(alpha_d(0x4611_0900).mnemonic, "eqv");
}

#[test]
fn shifts() {
    let i = alpha_d(0x4800_7721); // sll $v0,3,$t0 (literal shift)
    assert_eq!(i.mnemonic, "sll");
    assert_eq!(i.operands, "$v0, 3, $t0");
    let i = alpha_d(0x4810_0681); // srl $v0,$a0,$t0 (register shift)
    assert_eq!(i.mnemonic, "srl");
    assert_eq!(i.operands, "$v0, $a0, $t0");
    let i = alpha_d(0x4807_f781); // sra $v0,0x3f,$t0 (literal shift)
    assert_eq!(i.mnemonic, "sra");
    assert_eq!(i.operands, "$v0, 0x3F, $t0");
}

#[test]
fn alpha_branches() {
    let i = alpha_d(0xc3e0_0002); // br $zero,+8 at 0x1000
    assert_eq!(i.mnemonic, "br");
    assert_eq!(i.kind, InstrKind::Jump);
    assert_eq!(i.target, Some(0x1008));
    assert_eq!(i.operands, "$zero, 0x1008");
    let i = alpha_d(0xd340_0001); // bsr $ra,+4 (opcode 0x34, not 0x31)
    assert_eq!(i.mnemonic, "bsr");
    assert_eq!(i.kind, InstrKind::Call);
    assert_eq!(i.target, Some(0x1004));
    let i = alpha_d(0xe41f_ffff); // beq $v0,-4
    assert_eq!(i.mnemonic, "beq");
    assert_eq!(i.kind, InstrKind::CondJump);
    assert_eq!(i.target, Some(0xffc));
    assert_eq!(alpha_d(0xf400_0004).mnemonic, "bne"); // 0x3d
    assert_eq!(alpha_d(0xf400_0004).target, Some(0x1010));
    assert_eq!(alpha_d(0xe200_0001).mnemonic, "blbc"); // 0x38
    assert_eq!(alpha_d(0xf200_0001).mnemonic, "blbs"); // 0x3c
    let i = alpha_d(0xc420_0001); // fbeq $f1,+4 (opcode 0x31)
    assert_eq!(i.mnemonic, "fbeq");
    assert_eq!(i.operands, "$f1, 0x1004");
    assert_eq!(i.target, Some(0x1004));
    assert_eq!(alpha_d(0xd420_0001).mnemonic, "fbne"); // 0x35
    assert_eq!(alpha_d(0xcc20_0001).mnemonic, "fble"); // 0x33
    assert_eq!(alpha_d(0xd820_0001).mnemonic, "fbge"); // 0x36
}

#[test]
fn jumps() {
    let i = alpha_d(0x6bfa_0000); // jmp $zero,($ra)
    assert_eq!(i.mnemonic, "jmp");
    assert_eq!(i.kind, InstrKind::Jump);
    assert_eq!(i.operands, "$zero, ($ra)");
    let i = alpha_d(0x6b5b_4001); // jsr $ra,($t12),4 (hint 1 unit x4)
    assert_eq!(i.mnemonic, "jsr");
    assert_eq!(i.kind, InstrKind::Call);
    assert_eq!(i.operands, "$ra, ($t12), 4");
    let i = alpha_d(0x6b5b_c000); // jsr_coroutine $ra,($t12),0
    assert_eq!(i.mnemonic, "jsr_coroutine");
    assert_eq!(i.kind, InstrKind::Call);
    assert_eq!(i.operands, "$ra, ($t12)");
    let i = alpha_d(0x6bfa_8001); // ret $zero,($ra),1 (canonical form)
    assert_eq!(i.mnemonic, "ret");
    assert_eq!(i.kind, InstrKind::Ret);
    assert_eq!(i.operands, "$zero, ($ra), 1");
}

#[test]
fn nop_unop_ecop_pal_and_conversions() {
    let i = alpha_d(0x47ff_041f); // nop: bis $zero,$zero,$zero
    assert_eq!(i.mnemonic, "nop");
    assert_eq!(i.kind, InstrKind::Nop);
    let i = alpha_d(0x2ffe_0000); // unop: ldq_u $zero,0($sp)
    assert_eq!(i.mnemonic, "unop");
    assert_eq!(i.kind, InstrKind::Nop);
    let i = alpha_d(0x0000_0086); // call_pal 0x86
    assert_eq!(i.mnemonic, "call_pal");
    assert_eq!(i.operands, "0x86");
    assert_eq!(alpha_d(0x0000_0000).mnemonic, "call_pal");
    assert_eq!(alpha_d(0x63ff_4000).mnemonic, "mb"); // ECOP group 0x18
    let i = alpha_d(0x63fe_8000); // fetch ($sp)
    assert_eq!(i.mnemonic, "fetch");
    assert_eq!(i.operands, "($sp)");
    let i = alpha_d(0x5fe1_0602); // cvtql $f1,$f2
    assert_eq!(i.mnemonic, "cvtql");
    assert_eq!(i.operands, "$f1, $f2");
    assert_eq!(alpha_d(0x5fe1_0202).mnemonic, "cvtlq");
    let i = alpha_d(0x521f_0081); // itofs $a0,$f1
    assert_eq!(i.mnemonic, "itofs");
    assert_eq!(i.operands, "$a0, $f1");
    let i = alpha_d(0x703f_0f10); // ftois $f1,$a0
    assert_eq!(i.mnemonic, "ftois");
    assert_eq!(i.operands, "$f1, $a0");
    assert_eq!(alpha_d(0x703f_0e10).mnemonic, "ftoit");
}

#[test]
fn sweep_endian_unknown_and_bounds() {
    let le = 0x23de_fff0u32.to_le_bytes();
    let ins = alpha::sweep(&le, 0x1000, true);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, "lda");
    assert_eq!(ins[0].operands, "$sp, -0x10($sp)");
    assert_eq!(ins[0].bytes, le.to_vec());
    let be = 0x23de_fff0u32.to_be_bytes();
    let ins = alpha::sweep(&be, 0x1000, false);
    assert_eq!(ins[0].mnemonic, "lda");
    assert_eq!(ins[0].operands, "$sp, -0x10($sp)");
    assert_eq!(ins[0].bytes, be.to_vec());
    // Unknown/reserved words and out-of-subset operate funcs: .inst.
    let mut bytes = 0x0400_0000u32.to_le_bytes().to_vec(); // opcode 0x01
    bytes.extend(0x4211_0040u32.to_le_bytes()); // INTA func 0x02 (s4addl)
    let ins = alpha::sweep(&bytes, 0x1000, true);
    assert_eq!(ins.len(), 2);
    assert_eq!(ins[0].mnemonic, ".inst");
    assert_eq!(ins[1].mnemonic, ".inst");
    // Bounds-safe: empty and partial trailing words do not panic
    // and emit no partial instruction (as in the MIPS decoder).
    assert!(alpha::sweep(&[], 0x1000, true).is_empty());
    assert!(alpha::sweep(&[0xf0, 0xff, 0xde], 0x1000, true).is_empty());
    let mut partial = le.to_vec();
    partial.push(0xff);
    assert_eq!(alpha::sweep(&partial, 0x1000, true).len(), 1);
}

// --- vax ---

fn total_len(ins: &[Instruction]) -> usize {
    ins.iter().map(|i| i.bytes.len()).sum()
}

#[test]
fn ret_nop_halt() {
    let ins = vax::sweep(&[0x04, 0x01, 0x00], 0x1000);
    assert_eq!(ins.len(), 3);
    assert_eq!(ins[0].mnemonic, "ret");
    assert_eq!(ins[0].kind, InstrKind::Ret);
    assert_eq!(ins[1].mnemonic, "nop");
    assert_eq!(ins[1].kind, InstrKind::Nop);
    assert_eq!(ins[2].mnemonic, "halt");
    assert!(ins.iter().all(|i| i.bytes.len() == 1));
}

#[test]
fn movl_short_literal_register() {
    // MOVL D0; src 0x01 = short literal 1 (modes 0-3: low 6 bits);
    // dst 0x50 = mode 5 (register), r0. Order is src, dst.
    let ins = vax::sweep(&[0xD0, 0x01, 0x50], 0x1000);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, "movl");
    assert_eq!(ins[0].operands, "$1, r0");
    assert_eq!(ins[0].bytes.len(), 3);
    // Short literal tops out at 63: specifier 0x3F.
    let ins = vax::sweep(&[0xD0, 0x3F, 0x50], 0x1000);
    assert_eq!(ins[0].operands, "$63, r0");
}

#[test]
fn movl_immediate_and_sizes() {
    // Long immediate is mode 8/reg pc (0x8F) + 4 bytes, not 0xC1.
    let ins = vax::sweep(&[0xD0, 0x8F, 0x78, 0x56, 0x34, 0x12, 0x50], 0x1000);
    assert_eq!(ins[0].operands, "$0x12345678, r0");
    assert_eq!(ins[0].bytes.len(), 7);
    // Immediate length follows operand size: word=2, byte=1.
    let ins = vax::sweep(&[0xB0, 0x8F, 0x2C, 0x01, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "movw");
    assert_eq!(ins[0].operands, "$0x12C, r0");
    assert_eq!(ins[0].bytes.len(), 5);
    let ins = vax::sweep(&[0x90, 0x8F, 0xFF, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "movb");
    assert_eq!(ins[0].operands, "$-1, r0");
}

#[test]
fn pushl_is_dd_not_fb() {
    // PUSHL = 0xDD (Table D-2); 0xFB is CALLS (tested below).
    let ins = vax::sweep(&[0xDD, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "pushl");
    assert_eq!(ins[0].operands, "r0");
    assert_eq!(ins[0].bytes.len(), 2);
    let ins = vax::sweep(&[0xDF, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "pushal");
    let ins = vax::sweep(&[0x9F, 0x50, 0x3F, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "pushab");
    assert_eq!(ins[1].mnemonic, "pushaw");
}

#[test]
fn addressing_modes() {
    // Byte displacement off sp (r14): movl r0, 8(sp)
    let ins = vax::sweep(&[0xD0, 0x50, 0xAE, 0x08], 0x1000);
    assert_eq!(ins[0].operands, "r0, 8(sp)");
    assert_eq!(ins[0].bytes.len(), 4);
    // Autoincrement deferred and autodecrement: movl @(r1)+, -(sp)
    let ins = vax::sweep(&[0xD0, 0x91, 0x7E], 0x1000);
    assert_eq!(ins[0].operands, "@(r1)+, -(sp)");
    // Displacement deferred: movl @8(r2), r0
    let ins = vax::sweep(&[0xD0, 0xB2, 0x08, 0x50], 0x1000);
    assert_eq!(ins[0].operands, "@8(r2), r0");
    // Absolute as moval source: moval @#0x2000, r0
    let ins = vax::sweep(&[0xDE, 0x9F, 0x00, 0x20, 0x00, 0x00, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "moval");
    assert_eq!(ins[0].operands, "@#0x2000, r0");
    assert_eq!(ins[0].bytes.len(), 7);
}

#[test]
fn indexed_mode() {
    // incb 8(r2)[r3] (Levy, Programming and Architecture: The VAX):
    // 96 = INCB, 43 = index r3, A2 = byte displacement r2, 08 disp.
    let ins = vax::sweep(&[0x96, 0x43, 0xA2, 0x08], 0x1000);
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].mnemonic, "incb");
    assert_eq!(ins[0].operands, "8(r2)[r3]");
    assert_eq!(ins[0].bytes.len(), 4);
}

#[test]
fn arithmetic_and_movz() {
    // addl3 C1: src1, src2, dst. mull2 is C4 (0x9C is rotl).
    let ins = vax::sweep(&[0xC1, 0x01, 0x02, 0x50], 0x1000);
    assert_eq!(ins[0].mnemonic, "addl3");
    assert_eq!(ins[0].operands, "$1, $2, r0");
    let ins = vax::sweep(&[0xC4, 0x50, 0x51], 0x1000);
    assert_eq!(ins[0].mnemonic, "mull2");
    assert_eq!(ins[0].operands, "r0, r1");
    let ins = vax::sweep(&[0x9C, 0x01, 0x50, 0x51], 0x1000);
    assert_eq!(ins[0].mnemonic, "rotl");
    assert_eq!(ins[0].operands, "$1, r0, r1");
    // movzbl 9A, movzwl 3C: source size 1/2, destination longword.
    let ins = vax::sweep(&[0x9A, 0x08, 0x51], 0x1000);
    assert_eq!(ins[0].mnemonic, "movzbl");
    assert_eq!(ins[0].operands, "$8, r1");
    let ins = vax::sweep(&[0x3C, 0x52, 0x51], 0x1000);
    assert_eq!(ins[0].mnemonic, "movzwl");
    assert_eq!(ins[0].operands, "r2, r1");
    // Single-operand longword group.
    let ins = vax::sweep(
        &[0xD2, 0x50, 0x51, 0xCE, 0x50, 0x51, 0xD5, 0x50, 0xD4, 0x50],
        0x1000,
    );
    let names: Vec<&str> = ins.iter().map(|i| i.mnemonic.as_str()).collect();
    assert_eq!(names, ["mcoml", "mnegl", "tstl", "clrl"]);
}

#[test]
fn vax_branches() {
    // brb +2 at 0x1000: target = 0x1000+2+2.
    let ins = vax::sweep(&[0x11, 0x02], 0x1000);
    assert_eq!(ins[0].mnemonic, "brb");
    assert_eq!(ins[0].target, Some(0x1004));
    assert_eq!(ins[0].kind, InstrKind::Jump);
    // beql -2 branches to itself; blss/bgeq/bneq/blssu/bgequ spot check.
    let ins = vax::sweep(&[0x13, 0xFE, 0x19, 0x00, 0x1F, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "beql");
    assert_eq!(ins[0].target, Some(0x1000));
    assert_eq!(ins[0].kind, InstrKind::CondJump);
    assert_eq!(ins[1].mnemonic, "blss");
    assert_eq!(ins[2].mnemonic, "blssu");
    let ins = vax::sweep(&[0x12, 0x00, 0x18, 0x00, 0x1E, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "bneq");
    assert_eq!(ins[1].mnemonic, "bgeq");
    assert_eq!(ins[2].mnemonic, "bgequ");
    // brw with word displacement +2.
    let ins = vax::sweep(&[0x31, 0x02, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "brw");
    assert_eq!(ins[0].target, Some(0x1005));
    assert_eq!(ins[0].bytes.len(), 3);
}

#[test]
fn bit_branches() {
    // blbc r0, +0
    let ins = vax::sweep(&[0xE9, 0x50, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "blbc");
    assert_eq!(ins[0].operands, "r0, 0x1003");
    assert_eq!(ins[0].target, Some(0x1003));
    assert_eq!(ins[0].kind, InstrKind::CondJump);
    // bbs $1, 5(sp), +0
    let ins = vax::sweep(&[0xE0, 0x01, 0xAE, 0x05, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "bbs");
    assert_eq!(ins[0].operands, "$1, 5(sp), 0x1005");
    assert_eq!(ins[0].target, Some(0x1005));
    assert_eq!(ins[0].bytes.len(), 5);
}

#[test]
fn jmp_and_calls() {
    // jmp with longword relative displacement 0.
    let ins = vax::sweep(&[0x17, 0xEF, 0x00, 0x00, 0x00, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "jmp");
    assert_eq!(ins[0].operands, "0x1006");
    assert_eq!(ins[0].target, Some(0x1006));
    assert_eq!(ins[0].kind, InstrKind::Jump);
    // calls $2, label: FB = CALLS, dst is longword relative.
    let ins = vax::sweep(&[0xFB, 0x02, 0xEF, 0x00, 0x00, 0x00, 0x00], 0x1000);
    assert_eq!(ins[0].mnemonic, "calls");
    assert_eq!(ins[0].operands, "$2, 0x1007");
    assert_eq!(ins[0].target, Some(0x1007));
    assert_eq!(ins[0].kind, InstrKind::Call);
    assert_eq!(ins[0].bytes.len(), 7);
    // callg: FA, arglist.ab then dst.ab, both relative here.
    let bytes = [0xFA, 0xEF, 0, 0, 0, 0, 0xEF, 0, 0, 0, 0];
    let ins = vax::sweep(&bytes, 0x1000);
    assert_eq!(ins[0].mnemonic, "callg");
    assert_eq!(ins[0].kind, InstrKind::Call);
    assert_eq!(ins[0].bytes.len(), 11);
}

#[test]
fn unknown_and_truncated_resync() {
    // 0xFF is the two-byte-opcode escape, unknown to this subset:
    // one `.db` byte, then the ret decodes again.
    let ins = vax::sweep(&[0xFF, 0x04], 0x1000);
    assert_eq!(ins.len(), 2);
    assert_eq!(ins[0].mnemonic, ".db");
    assert_eq!(ins[0].operands, "0xFF");
    assert_eq!(ins[0].text(), ".db 0xFF");
    assert_eq!(ins[0].bytes.len(), 1);
    assert_eq!(ins[1].mnemonic, "ret");
    // Truncated longword immediate: movl must not read past the end.
    let bytes = [0xD0, 0x8F, 0x01];
    let ins = vax::sweep(&bytes, 0x1000);
    assert_eq!(total_len(&ins), bytes.len());
    assert_eq!(ins[0].mnemonic, ".db");
    assert_eq!(ins[0].operands, "0xD0");
    // Empty input sweeps to nothing.
    assert!(vax::sweep(&[], 0x1000).is_empty());
}

#[test]
fn sweep_covers_every_byte() {
    let bytes = [
        0xD0, 0x01, 0x50, // movl $1, r0
        0xDD, 0x50, // pushl r0
        0x13, 0xFE, // beql .-2
        0x04, // ret
    ];
    let ins = vax::sweep(&bytes, 0x2000);
    assert_eq!(total_len(&ins), bytes.len());
    assert_eq!(ins[2].target, Some(0x2005));
}
