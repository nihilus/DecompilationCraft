//! Library-level EVEX (AVX-512) and VEX decoding tests for x86-64.
//!
//! Encodings are hand-written from the documented EVEX fields (0x62,
//! P0 = ~R ~X ~B ~R' 0 mmm, P1 = W ~vvvv 1 pp, P2 = z L'L b ~V' aaa) and
//! cross-checked byte-for-byte against GNU as/objdump (binutils
//! `opcodes/i386-dis.c` spellings, disp8*N scaling and lengths).
//!
//! Rendering follows the existing SSE paths in `src/isa/x86_64.rs`:
//! vector registers by L'L (`xmm`/`ymm`/`zmm`), bare `[mem]` operands,
//! mask suffix `{kN}` plus `{z}` on the destination (memory operand for
//! stores), broadcast suffix `{1toN}`, rounding `{rn-sae}` etc.

use decompilation_craft::isa::x86_64::{decode, linear_sweep};

fn d(hex: &str) -> Option<(String, String, usize)> {
    let bytes: Vec<u8> = hex
        .split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).unwrap())
        .collect();
    decode(&bytes, 0x401000).map(|x| (x.mnemonic, x.operands, x.len))
}

fn one(hex: &str) -> (String, String, usize) {
    d(hex).unwrap_or_else(|| panic!("decode {hex}"))
}

#[test]
fn evex_movdqu_family() {
    // EVEX.F2.0F6F.W1 {k1}{z} load, and the matching 0F7F store.
    assert_eq!(
        one("62 f1 fe c9 6f 00"),
        ("vmovdqu64".into(), "zmm0{k1}{z}, [rax]".into(), 6)
    );
    assert_eq!(
        one("62 f1 fe 48 7f 00"),
        ("vmovdqu64".into(), "[rax], zmm0".into(), 6)
    );
    // disp8 = 1 scales by the full 64-byte vector operand.
    assert_eq!(
        one("62 f1 7f 48 6f 48 01"),
        ("vmovdqu8".into(), "zmm1, [rax+64]".into(), 7)
    );
    assert_eq!(
        one("62 f1 ff 48 6f 10"),
        ("vmovdqu16".into(), "zmm2, [rax]".into(), 6)
    );
    assert_eq!(
        one("62 f1 7e 48 6f 18"),
        ("vmovdqu32".into(), "zmm3, [rax]".into(), 6)
    );
    assert_eq!(
        one("62 f1 fd 48 6f 20"),
        ("vmovdqa64".into(), "zmm4, [rax]".into(), 6)
    );
    assert_eq!(
        one("62 f1 7e 48 6f 08"),
        ("vmovdqu32".into(), "zmm1, [rax]".into(), 6)
    );
    // Store disp8 scaling, negative scaled displacement.
    assert_eq!(
        one("62 f1 fe 48 7f 40 02"),
        ("vmovdqu64".into(), "[rax+128], zmm0".into(), 7)
    );
}

#[test]
fn evex_movaps_ups_and_masked_store() {
    assert_eq!(
        one("62 f1 7c 48 28 28"),
        ("vmovaps".into(), "zmm5, [rax]".into(), 6)
    );
    assert_eq!(
        one("62 f1 fd 48 28 30"),
        ("vmovapd".into(), "zmm6, [rax]".into(), 6)
    );
    // Mask suffix rides on the memory operand for stores.
    assert_eq!(
        one("62 f1 7c 4b 11 38"),
        ("vmovups".into(), "[rax]{k3}, zmm7".into(), 6)
    );
    assert_eq!(
        one("62 f1 74 48 10 00").0,
        ".inst",
        "nonzero vvvv field on a two-operand form is not a vmovups"
    );
    // ymm by L'L = 01.
    assert_eq!(
        one("62 f1 7c 2d 10 40 01"),
        ("vmovups".into(), "ymm0{k5}, [rax+32]".into(), 7)
    );
}

#[test]
fn evex_fp_arith_and_disp8_scaling() {
    assert_eq!(
        one("62 f1 74 48 58 c2"),
        ("vaddps".into(), "zmm0, zmm1, zmm2".into(), 6)
    );
    assert_eq!(
        one("62 f1 74 c9 58 40 01"),
        ("vaddps".into(), "zmm0{k1}{z}, zmm1, [rax+64]".into(), 7)
    );
    // Broadcast: disp8*N with N = element size (8 here, not 64).
    assert_eq!(
        one("62 f1 f5 58 58 40 01"),
        ("vaddpd".into(), "zmm0, zmm1, [rax+8]{1to8}".into(), 7)
    );
    assert_eq!(
        one("62 f1 74 58 58 00"),
        ("vaddps".into(), "zmm0, zmm1, [rax]{1to16}".into(), 6)
    );
    // 0F59 is mul, 0F5C is sub (checked against objdump).
    assert_eq!(one("62 f1 fd 48 59 c1").0, "vmulpd");
    assert_eq!(one("62 f1 7c 48 5c c1").0, "vsubps");
    assert_eq!(one("62 f1 7c 48 5e c2").0, "vdivps");
    assert_eq!(one("62 f1 fd 48 5f c2").0, "vmaxpd");
    // Negative disp8 scales too: -1 * 64.
    assert_eq!(one("62 f1 74 48 58 40 ff").1, "zmm0, zmm1, [rax-0x40]");
    // Scalar forms scale by element size and render xmm registers.
    assert_eq!(
        one("62 f1 76 09 58 40 01"),
        ("vaddss".into(), "xmm0{k1}, xmm1, [rax+4]".into(), 7)
    );
    assert_eq!(
        one("62 f1 f7 09 58 40 01"),
        ("vaddsd".into(), "xmm0{k1}, xmm1, [rax+8]".into(), 7)
    );
    // Rounding: mod=3, b=1, L'L is the rounding mode, vector is 512-bit.
    assert_eq!(
        one("62 f1 74 78 58 c2"),
        ("vaddps".into(), "zmm0, zmm1, zmm2{rz-sae}".into(), 6)
    );
    assert_eq!(one("62 f1 74 18 58 c2").1, "zmm0, zmm1, zmm2{rn-sae}");
}

#[test]
fn evex_int_arith() {
    // Full-vector mem operand: disp8=1 -> +64 at L'L=10.
    assert_eq!(
        one("62 f1 7d 48 fe 40 01"),
        ("vpaddd".into(), "zmm0, zmm0, [rax+64]".into(), 7)
    );
    assert_eq!(one("62 f1 7d 48 fc 40 01").0, "vpaddb");
    assert_eq!(one("62 f1 fd 48 d4 c1").0, "vpaddq");
    assert_eq!(
        one("62 f1 7d 48 ef c1"),
        ("vpxord".into(), "zmm0, zmm0, zmm1".into(), 6)
    );
    assert_eq!(
        one("62 f1 fd 4a ef 00"),
        ("vpxorq".into(), "zmm0{k2}, zmm0, [rax]".into(), 6)
    );
    assert_eq!(one("62 f1 7d 48 db 40 01").0, "vpandd");
    assert_eq!(one("62 f1 7d 48 eb 40 01").0, "vpord");
    assert_eq!(one("62 f1 7d 48 df c1").0, "vpandnd");
}

#[test]
fn evex_registers_16_to_31_and_maps() {
    // R'/V'/X' bits reach zmm16..zmm31.
    assert_eq!(
        one("62 a1 74 43 58 c2"),
        ("vaddps".into(), "zmm16{k3}, zmm17, zmm18".into(), 6)
    );
    assert_eq!(one("62 f1 7c 40 58 c2").1, "zmm0, zmm16, zmm2");
    assert_eq!(
        one("62 61 7f 48 6f 38"),
        ("vmovdqu8".into(), "zmm31, [rax]".into(), 6)
    );
    // 0F38 map: no imm8.
    assert_eq!(
        one("62 f2 75 48 00 40 01"),
        ("vpshufb".into(), "zmm0, zmm1, [rax+64]".into(), 7)
    );
    assert_eq!(
        one("62 f2 7d 48 18 40 01"),
        ("vbroadcastss".into(), "zmm0, [rax+4]".into(), 7)
    );
    assert_eq!(
        one("62 f2 fd 48 19 40 01"),
        ("vbroadcastsd".into(), "zmm0, [rax+8]".into(), 7)
    );
    assert_eq!(
        one("62 f2 7d 48 18 c1"),
        ("vbroadcastss".into(), "zmm0, xmm1".into(), 6)
    );
    // 0F3A map: imm8 present.
    assert_eq!(
        one("62 f1 74 48 c6 c2 1b"),
        ("vshufps".into(), "zmm0, zmm1, zmm2, 0x1B".into(), 7)
    );
    assert_eq!(
        one("62 f3 75 49 03 c2 07"),
        ("valignd".into(), "zmm0{k1}, zmm1, zmm2, 7".into(), 7)
    );
    assert_eq!(
        one("62 f2 75 49 36 c2"),
        ("vpermd".into(), "zmm0{k1}, zmm1, zmm2".into(), 6)
    );
    assert_eq!(
        one("62 f3 7d 49 08 c1 03"),
        ("vrndscaleps".into(), "zmm0{k1}, zmm1, 3".into(), 7)
    );
    assert_eq!(
        one("62 f3 fd 49 09 40 01 03"),
        ("vrndscalepd".into(), "zmm0{k1}, [rax+64], 3".into(), 8)
    );
}

#[test]
fn evex_unknown_forms_keep_length() {
    // Valid-but-unnamed EVEX (vucomiss): walker length 6, `.inst` + hex.
    let u = one("62 f1 7c 48 2e c1");
    assert_eq!(u, (".inst".into(), "62F17C482EC1".into(), 6));
    // 0F3A unknown opcode still carries imm8 (len 7 incl. imm).
    let v = one("62 f3 75 49 38 c2 01");
    assert_eq!((v.0.as_str(), v.2), (".inst", 7));
    // 0F map imm8 opcode (shift group 71) keeps its imm8 in the walk.
    let s = one("62 f1 74 48 71 c2 03");
    assert_eq!((s.0.as_str(), s.2), (".inst", 7));
    // L'L=3 without rounding is reserved: fall back, keep length.
    let r = one("62 f1 7c 68 58 c2");
    assert_eq!((r.0.as_str(), r.2), (".inst", 6));
    // SIB and disp32 forms walk correctly.
    assert_eq!(one("62 f1 7c 48 28 04 20").2, 7);
    assert_eq!(one("62 f1 7c 48 58 84 24 00 00 00 00").2, 11);
    assert_eq!(one("62 f1 7c 48 58 05 00 10 00 00").2, 10);
}

#[test]
fn evex_truncated_is_none() {
    assert_eq!(d("62"), None);
    assert_eq!(d("62 f1"), None);
    assert_eq!(d("62 f1 7c 48 58"), None);
    assert_eq!(d("c5 f8"), None);
}

#[test]
fn vex_paths() {
    // VEX 0F77 has no ModRM byte.
    assert_eq!(one("c5 f8 77"), ("vzeroupper".into(), "".into(), 3));
    assert_eq!(one("c5 fc 77"), ("vzeroall".into(), "".into(), 3));
    // VEX disp8 is unscaled: 0x10 stays 16 (no EVEX compression).
    assert_eq!(
        one("c5 f1 fe 40 10"),
        ("vpaddd".into(), "xmm0, xmm1, [rax+16]".into(), 5)
    );
    assert_eq!(
        one("c5 f5 fd 43 20"),
        ("vpaddw".into(), "ymm0, ymm1, [rbx+32]".into(), 5)
    );
    // 3-byte VEX: vpermd is 0F38 36 W0, vpermq imm form is 0F3A 00 W1.
    assert_eq!(
        one("c4 e2 75 36 c2"),
        ("vpermd".into(), "ymm0, ymm1, ymm2".into(), 5)
    );
    // VPERMQ ymm1, ymm2/m256, imm8: vvvv is reserved (must encode as
    // 1111 -> decoded 0); operands are dst, src, imm8 (three operands).
    assert_eq!(
        one("c4 e3 fd 00 c1 1b"),
        ("vpermq".into(), "ymm0, ymm1, 0x1B".into(), 6)
    );
}

#[test]
fn sweep_stays_in_sync() {
    let bytes: Vec<u8> = "62 f1 fe c9 6f 00 c5 f8 77 c3"
        .split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).unwrap())
        .collect();
    let ins = linear_sweep(&bytes, 0x401000);
    assert_eq!(ins.len(), 3);
    assert_eq!(ins[0].mnemonic, "vmovdqu64");
    assert_eq!(ins[0].operands, "zmm0{k1}{z}, [rax]");
    assert_eq!(ins[1].mnemonic, "vzeroupper");
    assert_eq!(ins[2].mnemonic, "ret");
}
