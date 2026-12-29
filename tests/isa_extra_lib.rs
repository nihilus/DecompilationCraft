//! Extra ISA coverage tests: VEX/AVX/AVX2, FMA3, BMI1/BMI2, AES-NI/PCLMUL
//! and SSE4.1/4.2 for x86-64; Advanced SIMD/NEON and crypto for AArch64;
//! NEON load/store structures, arithmetic and shifts for ARM A32;
//! compressed RVC, A/F/D, Zbb/Zbs/Zba for RISC-V.
//!
//! Standalone harness like tests/riscv_rvv_lib.rs: the four decoder
//! modules are pulled in with `#[path]` against a local `model`, so this
//! builds with a bare `rustc --test tests/isa_extra_lib.rs` as well as
//! through cargo. Encodings were produced on this machine by GNU as and
//! objdump (gas/gcc x86-64, aarch64-linux-gnu-as, arm-none-eabi-as,
//! riscv64-linux-gnu-as with -march=rv64gc or rv64g_zbb_zbs_zba) and
//! are quoted as the objdump byte sequence.

include!("support/standalone_model_shim.rs");

#[path = "../src/model.rs"]
mod model;

#[path = "../src/isa/x86_64.rs"]
mod x86_64;

#[path = "../src/isa/aarch64.rs"]
mod aarch64;

#[path = "../src/isa/arm32.rs"]
mod arm32;

#[path = "../src/isa/riscv.rs"]
mod riscv;

use model::Instruction;

fn hex_bytes(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).unwrap())
        .collect()
}

fn check_ins(ins: &Instruction, mnemonic: &str, operands: &str, len: usize) {
    assert_eq!(
        (
            ins.mnemonic.as_str(),
            ins.operands.as_str(),
            ins.bytes.len()
        ),
        (mnemonic, operands, len)
    );
}

// ---------------------------------------------------------------- x86-64

fn x86(hex: &str) -> x86_64::Decoded {
    let bytes = hex_bytes(hex);
    x86_64::decode(&bytes, 0x401000).unwrap_or_else(|| panic!("decode {hex}"))
}

fn x86_check(hex: &str, mnemonic: &str, operands: &str, len: usize) {
    let d = x86(hex);
    assert_eq!(d.mnemonic, mnemonic, "{hex}");
    assert_eq!(d.operands, operands, "{hex}");
    assert_eq!(d.len, len, "{hex}");
}

#[test]
fn x86_avx2_vector_groups() {
    x86_check("c5 f5 fe c2", "vpaddd", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 fb c2", "vpsubq", "ymm0, ymm1, ymm2", 4);
    x86_check("c4 e2 75 40 c2", "vpmulld", "ymm0, ymm1, ymm2", 5);
    x86_check("c5 f5 d5 c2", "vpmullw", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 ec c2", "vpaddsb", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 d9 c2", "vpsubusw", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 74 c2", "vpcmpeqb", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 65 c2", "vpcmpgtw", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 6c c2", "vpunpcklqdq", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 63 c2", "vpacksswb", "ymm0, ymm1, ymm2", 4);
    x86_check("c4 e2 75 2b c2", "vpackusdw", "ymm0, ymm1, ymm2", 5);
    x86_check("c5 fd 70 c1 1b", "vpshufd", "ymm0, ymm1, 0x1B", 5);
    x86_check("c5 fe 70 c1 1b", "vpshufhw", "ymm0, ymm1, 0x1B", 5);
    x86_check("c5 ff 70 c1 1b", "vpshuflw", "ymm0, ymm1, 0x1B", 5);
    // Immediate shift group: VEX.vvvv is the destination, ModRM.reg the
    // group selector.
    x86_check("c5 d5 72 f1 03", "vpslld", "ymm5, ymm1, 3", 5);
    x86_check("c5 d5 73 d9 03", "vpsrldq", "ymm5, ymm1, 3", 5);
    x86_check("c5 d5 73 f9 03", "vpslldq", "ymm5, ymm1, 3", 5);
    x86_check("c5 d5 71 e1 03", "vpsraw", "ymm5, ymm1, 3", 5);
    x86_check("c5 d5 73 d1 03", "vpsrlq", "ymm5, ymm1, 3", 5);
    // Variable shifts are three-operand VEX.66.0F38 forms.
    x86_check("c4 e2 75 45 c2", "vpsrlvd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 f5 45 c2", "vpsrlvq", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 46 c2", "vpsravd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 47 c2", "vpsllvd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 f5 47 c2", "vpsllvq", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 0c c2", "vpermilps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 0d c2", "vpermilpd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 3b c2", "vpminud", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 3d c2", "vpmaxsd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 79 1e c1", "vpabsd", "xmm0, xmm1", 5);
    x86_check("c4 e2 7d 78 c1", "vpbroadcastb", "ymm0, xmm1", 5);
    x86_check("c4 e2 7d 59 c1", "vpbroadcastq", "ymm0, xmm1", 5);
    x86_check("c4 e2 7d 19 c1", "vbroadcastsd", "ymm0, xmm1", 5);
    x86_check("c4 e2 7d 5a 00", "vbroadcasti128", "ymm0, [rax]", 5);
    x86_check("c5 fd d7 c0", "vpmovmskb", "eax, ymm0", 4);
    x86_check("c5 fc 50 c0", "vmovmskps", "eax, ymm0", 4);
    x86_check("c5 fd 50 c0", "vmovmskpd", "eax, ymm0", 4);
    x86_check("c5 ff 12 c1", "vmovddup", "ymm0, ymm1", 4);
    x86_check("c5 fe 12 c1", "vmovsldup", "ymm0, ymm1", 4);
    x86_check("c5 fe 16 c1", "vmovshdup", "ymm0, ymm1", 4);
    // Lane insert/extract and cross-lane permutes.
    x86_check("c4 e3 75 38 c2 01", "vinserti128", "ymm0, ymm1, xmm2, 1", 6);
    x86_check("c4 e3 7d 39 c8 01", "vextracti128", "xmm0, ymm1, 1", 6);
    x86_check("c4 e3 75 46 c2 01", "vperm2i128", "ymm0, ymm1, ymm2, 1", 6);
    x86_check("c4 e3 fd 00 c1 1b", "vpermq", "ymm0, ymm1, 0x1B", 6);
    x86_check("c4 e3 fd 01 c1 1b", "vpermpd", "ymm0, ymm1, 0x1B", 6);
    x86_check("c4 e3 7d 04 c1 1b", "vpermilps", "ymm0, ymm1, 0x1B", 6);
    x86_check("c4 e3 7d 05 c1 1b", "vpermilpd", "ymm0, ymm1, 0x1B", 6);
    x86_check("c4 e3 7d 08 c1 01", "vroundps", "ymm0, ymm1, 1", 6);
    x86_check("c4 e3 7d 09 c1 01", "vroundpd", "ymm0, ymm1, 1", 6);
    x86_check("c4 e3 71 0a c2 01", "vroundss", "xmm0, xmm1, xmm2, 1", 6);
}

#[test]
fn x86_avx_scalar_fp_and_moves() {
    x86_check("c5 f2 10 c2", "vmovss", "xmm0, xmm1, xmm2", 4);
    x86_check("c5 fa 10 00", "vmovss", "xmm0, [rax]", 4);
    x86_check("c5 fa 11 00", "vmovss", "[rax], xmm0", 4);
    x86_check("c5 fb 10 00", "vmovsd", "xmm0, [rax]", 4);
    x86_check("c5 f9 6e c0", "vmovd", "xmm0, eax", 4);
    x86_check("c5 f9 7e c0", "vmovd", "eax, xmm0", 4);
    x86_check("c4 e1 f9 6e c0", "vmovq", "xmm0, rax", 5);
    x86_check("c4 e1 f9 7e c0", "vmovq", "rax, xmm0", 5);
    x86_check("c5 fa 7e c1", "vmovq", "xmm0, xmm1", 4);
    x86_check("c5 f9 d6 00", "vmovq", "[rax], xmm0", 4);
    x86_check("c5 f4 58 c2", "vaddps", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 f5 5d c2", "vminpd", "ymm0, ymm1, ymm2", 4);
    x86_check("c5 fc 51 c1", "vsqrtps", "ymm0, ymm1", 4);
    x86_check("c5 f2 51 c2", "vsqrtss", "xmm0, xmm1, xmm2", 4);
    x86_check("c5 f4 c2 c2 01", "vcmpps", "ymm0, ymm1, ymm2, 1", 5);
    x86_check("c5 f3 c2 c2 01", "vcmpsd", "xmm0, xmm1, xmm2, 1", 5);
    x86_check("c5 fc 5b c1", "vcvtdq2ps", "ymm0, ymm1", 4);
    x86_check("c5 fd 5b c1", "vcvtps2dq", "ymm0, ymm1", 4);
    x86_check("c5 fe 5b c1", "vcvttps2dq", "ymm0, ymm1", 4);
    x86_check("c5 fc 5a c1", "vcvtps2pd", "ymm0, xmm1", 4);
    x86_check("c5 fe e6 c1", "vcvtdq2pd", "ymm0, xmm1", 4);
    x86_check("c5 f2 5a c2", "vcvtss2sd", "xmm0, xmm1, xmm2", 4);
    x86_check("c5 f2 2a c0", "vcvtsi2ss", "xmm0, xmm1, eax", 4);
    x86_check("c4 e1 f3 2a c0", "vcvtsi2sd", "xmm0, xmm1, rax", 5);
    x86_check("c5 fa 2c c1", "vcvttss2si", "eax, xmm1", 4);
    x86_check("c4 e1 fb 2d c1", "vcvtsd2si", "rax, xmm1", 5);
}

#[test]
fn x86_fma3() {
    x86_check("c4 e2 75 98 c2", "vfmadd132ps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 f5 98 c2", "vfmadd132pd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 71 99 c2", "vfmadd132ss", "xmm0, xmm1, xmm2", 5);
    x86_check("c4 e2 f1 99 c2", "vfmadd132sd", "xmm0, xmm1, xmm2", 5);
    x86_check("c4 e2 75 a8 c2", "vfmadd213ps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 b8 c2", "vfmadd231ps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 f5 b8 c2", "vfmadd231pd", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 9a c2", "vfmsub132ps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 75 9c c2", "vfnmadd132ps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 f1 bf c2", "vfnmsub231sd", "xmm0, xmm1, xmm2", 5);
    x86_check("c4 e2 75 96 c2", "vfmaddsub132ps", "ymm0, ymm1, ymm2", 5);
    x86_check("c4 e2 f5 97 c2", "vfmsubadd132pd", "ymm0, ymm1, ymm2", 5);
}

#[test]
fn x86_bmi1_bmi2() {
    x86_check("c4 e2 e0 f2 c1", "andn", "rax, rbx, rcx", 5);
    x86_check("c4 e2 f0 f7 c3", "bextr", "rax, rbx, rcx", 5);
    x86_check("c4 e2 f0 f5 c3", "bzhi", "rax, rbx, rcx", 5);
    x86_check("c4 e2 e3 f6 c1", "mulx", "rax, rbx, rcx", 5);
    x86_check("c4 e2 f1 f7 c3", "shlx", "rax, rbx, rcx", 5);
    x86_check("c4 e2 f3 f7 c3", "shrx", "rax, rbx, rcx", 5);
    x86_check("c4 e2 f2 f7 c3", "sarx", "rax, rbx, rcx", 5);
    x86_check("c4 e3 fb f0 c3 07", "rorx", "rax, rbx, 7", 6);
    x86_check("c4 e2 e3 f5 c1", "pdep", "rax, rbx, rcx", 5);
    x86_check("c4 e2 e2 f5 c1", "pext", "rax, rbx, rcx", 5);
    x86_check("c4 e2 f8 f3 db", "blsi", "rax, rbx", 5);
    x86_check("c4 e2 f8 f3 d3", "blsmsk", "rax, rbx", 5);
    x86_check("c4 e2 f8 f3 cb", "blsr", "rax, rbx", 5);
    // 32-bit W0 forms and extended registers.
    x86_check("c4 e2 60 f2 c1", "andn", "eax, ebx, ecx", 5);
    x86_check("c4 42 b0 f2 c2", "andn", "r8, r9, r10", 5);
    x86_check("c4 e3 fb f0 43 08 03", "rorx", "rax, [rbx+8], 3", 7);
}

#[test]
fn x86_legacy_aes_sse4() {
    x86_check("66 0f 38 dc c1", "aesenc", "xmm0, xmm1", 5);
    x86_check("66 0f 38 dd c1", "aesenclast", "xmm0, xmm1", 5);
    x86_check("66 0f 38 de c1", "aesdec", "xmm0, xmm1", 5);
    x86_check("66 0f 38 df c1", "aesdeclast", "xmm0, xmm1", 5);
    x86_check("66 0f 38 db c1", "aesimc", "xmm0, xmm1", 5);
    x86_check("66 0f 3a df c1 01", "aeskeygenassist", "xmm0, xmm1, 1", 6);
    x86_check("66 0f 3a 44 c1 11", "pclmulqdq", "xmm0, xmm1, 0x11", 6);
    x86_check("66 0f 38 17 c1", "ptest", "xmm0, xmm1", 5);
    x86_check("66 0f 38 29 c1", "pcmpeqq", "xmm0, xmm1", 5);
    x86_check("66 0f 38 37 c1", "pcmpgtq", "xmm0, xmm1", 5);
    x86_check("66 0f 38 40 c1", "pmulld", "xmm0, xmm1", 5);
    x86_check("66 0f 38 38 c1", "pminsb", "xmm0, xmm1", 5);
    x86_check("66 0f 38 3d c1", "pmaxsd", "xmm0, xmm1", 5);
    x86_check("66 0f 38 30 c1", "pmovzxbw", "xmm0, xmm1", 5);
    x86_check("66 0f 38 25 c1", "pmovsxdq", "xmm0, xmm1", 5);
    x86_check("66 0f 38 10 c1", "pblendvb", "xmm0, xmm1, xmm0", 5);
    x86_check("66 0f 38 14 c1", "blendvps", "xmm0, xmm1, xmm0", 5);
    x86_check("66 0f 3a 08 c1 01", "roundps", "xmm0, xmm1, 1", 6);
    x86_check("66 0f 3a 0a c1 01", "roundss", "xmm0, xmm1, 1", 6);
    x86_check("66 0f 3a 0c c1 03", "blendps", "xmm0, xmm1, 3", 6);
    x86_check("66 0f 3a 0e c1 03", "pblendw", "xmm0, xmm1, 3", 6);
    x86_check("66 0f 3a 0f c1 04", "palignr", "xmm0, xmm1, 4", 6);
    x86_check("66 0f 3a 14 c0 01", "pextrb", "eax, xmm0, 1", 6);
    x86_check("66 0f 3a 16 c0 01", "pextrd", "eax, xmm0, 1", 6);
    x86_check("66 0f 3a 17 c0 01", "extractps", "eax, xmm0, 1", 6);
    x86_check("66 0f 3a 20 c0 01", "pinsrb", "xmm0, eax, 1", 6);
    x86_check("66 0f 3a 21 c1 01", "insertps", "xmm0, xmm1, 1", 6);
    x86_check("66 0f 3a 22 c0 01", "pinsrd", "xmm0, eax, 1", 6);
    x86_check("66 0f 3a 40 c1 ff", "dpps", "xmm0, xmm1, 0xFF", 6);
    x86_check("f2 0f 38 f0 00", "crc32", "eax, byte ptr [rax]", 5);
    x86_check("f2 48 0f 38 f0 00", "crc32", "rax, byte ptr [rax]", 6);
    x86_check("f2 48 0f 38 f1 00", "crc32", "rax, [rax]", 6);
}

#[test]
fn x86_legacy_misc_and_high_regs() {
    x86_check("48 0f 38 f0 00", "movbe", "rax, [rax]", 5);
    x86_check("48 0f 38 f1 18", "movbe", "[rax], rbx", 5);
    x86_check("f3 48 0f b8 c3", "popcnt", "rax, rbx", 5);
    x86_check("66 48 0f 38 f6 c3", "adcx", "rax, rbx", 6);
    x86_check("f3 48 0f 38 f6 c3", "adox", "rax, rbx", 6);
    x86_check(
        "66 45 0f 38 dc 85 00 01 00 00",
        "aesenc",
        "xmm8, [r13+256]",
        10,
    );
    x86_check("66 0f 3a 17 08 02", "extractps", "[rax], xmm1, 2", 6);
    x86_check("f2 0f 38 f1 43 04", "crc32", "eax, [rbx+4]", 6);
}

#[test]
fn x86_boundaries_and_invalid() {
    // SIB + disp8, SIB + disp32 and RIP-relative walk lengths.
    x86_check(
        "c5 f5 fe 44 88 20",
        "vpaddd",
        "ymm0, ymm1, [rcx*4+rax+32]",
        6,
    );
    x86_check(
        "c4 e2 e0 f2 44 d1 10",
        "andn",
        "rax, rbx, [rdx*8+rcx+16]",
        7,
    );
    let rip = x86("c5 f5 fe 05 10 00 00 00");
    assert_eq!(
        (rip.mnemonic.as_str(), rip.operands.as_str(), rip.len),
        ("vpaddd", "ymm0, ymm1, [rip+16]", 8)
    );
    assert_eq!(rip.rip_target, Some(0x401018));
    // High vector registers via inverted VEX R/X/B bits.
    x86_check("c4 41 0d fe fd", "vpaddd", "ymm15, ymm14, ymm13", 5);
    x86_check("c4 c1 05 72 f6 05", "vpslld", "ymm15, ymm14, 5", 6);

    // Invalid VEX forms stay `.inst` and keep the walked length.
    let bad_ss = x86("c5 f2 10 00"); // vmovss mem load with non-zero vvvv
    assert_eq!((bad_ss.mnemonic.as_str(), bad_ss.len), (".inst", 4));
    let bad_len = x86("c4 e2 65 58 04 25 78 56 34 12");
    assert_eq!((bad_len.mnemonic.as_str(), bad_len.len), (".inst", 10));
}

// -------------------------------------------------------------- AArch64

fn aa(word: u32) -> Instruction {
    let mut ins = aarch64::sweep(&word.to_le_bytes(), 0x400000, true);
    assert_eq!(ins.len(), 1, "{word:#010x}");
    ins.pop().unwrap()
}

fn aa_check(word: u32, mnemonic: &str, operands: &str) {
    let i = aa(word);
    check_ins(&i, mnemonic, operands, 4);
}

#[test]
fn aarch64_neon_vector_load_store() {
    aa_check(0x3dc0_0000, "ldr", "q0, [x0]");
    aa_check(0x3d80_0421, "str", "q1, [x1, #0x10]");
    aa_check(0xfd40_0462, "ldr", "d2, [x3, #8]");
    aa_check(0xbd40_04a4, "ldr", "s4, [x5, #4]");
    aa_check(0x3dff_fc20, "ldr", "q0, [x1, #0xFFF0]");
    aa_check(0x3cc1_04e6, "ldr", "q6, [x7], #0x10");
    aa_check(0x3c9f_0d28, "str", "q8, [x9, #-0x10]!");
    aa_check(0x3cdf_0020, "ldur", "q0, [x1, #-0x10]");
    aa_check(0x3c9f_0020, "stur", "q0, [x1, #-0x10]");
    aa_check(0x3ce2_6820, "ldr", "q0, [x1, x2]");
    aa_check(0x3ce2_7820, "ldr", "q0, [x1, x2, lsl #4]");
    aa_check(0xfc62_7820, "ldr", "d0, [x1, x2, lsl #3]");
    aa_check(0xbc62_5820, "ldr", "s0, [x1, w2, uxtw #2]");
    aa_check(0xad40_0440, "ldp", "q0, q1, [x2]");
    aa_check(0xadbf_0fe2, "stp", "q2, q3, [sp, #-0x20]!");
    aa_check(0x6d41_0440, "ldp", "d0, d1, [x2, #0x10]");
    aa_check(0x2d41_0440, "ldp", "s0, s1, [x2, #8]");
    aa_check(0xacc1_07e0, "ldp", "q0, q1, [sp], #0x20");
}

#[test]
fn aarch64_neon_ld1_structures() {
    aa_check(0x4c40_7000, "ld1", "{v0.16b}, [x0]");
    aa_check(0x4c00_7021, "st1", "{v1.16b}, [x1]");
    aa_check(0x4cdf_a000, "ld1", "{v0.16b-v1.16b}, [x0], #0x20");
    aa_check(0x0cc2_7020, "ld1", "{v0.8b}, [x1], x2");
    aa_check(0x4c82_7820, "st1", "{v0.4s}, [x1], x2");
    aa_check(0x4c40_6000, "ld1", "{v0.16b-v2.16b}, [x0]");
    aa_check(0x4c40_2000, "ld1", "{v0.16b-v3.16b}, [x0]");
    aa_check(0x4c40_8000, "ld2", "{v0.16b-v1.16b}, [x0]");
    aa_check(0x4c00_8040, "st2", "{v0.16b-v1.16b}, [x2]");
    aa_check(0x4c40_4000, "ld3", "{v0.16b-v2.16b}, [x0]");
    aa_check(0x4c40_0c00, "ld4", "{v0.2d-v3.2d}, [x0]");
    aa_check(0x4c40_0d5c, "ld4", "{v28.2d-v31.2d}, [x10]");
    aa_check(0x4d40_c000, "ld1r", "{v0.16b}, [x0]");
    aa_check(0x4ddf_c800, "ld1r", "{v0.4s}, [x0], #4");
    aa_check(0x4d60_c400, "ld2r", "{v0.8h-v1.8h}, [x0]");
    aa_check(0x4d40_e800, "ld3r", "{v0.4s-v2.4s}, [x0]");
    aa_check(0x4d60_ec00, "ld4r", "{v0.2d-v3.2d}, [x0]");
    aa_check(0x4cde_73ff, "ld1", "{v31.16b}, [sp], x30");
    aa_check(0x0c9f_73e7, "st1", "{v7.8b}, [sp], #8");
}

#[test]
fn aarch64_neon_mov_dup_movi() {
    aa_check(0x4f02_e740, "movi", "v0.16b, #0x5A");
    aa_check(0x4f00_0421, "movi", "v1.4s, #0x1");
    aa_check(0x4f05_a562, "movi", "v2.8h, #0xAB, lsl #8");
    aa_check(0x6f05_e543, "movi", "v3.2d, #0xFF00FF00FF00FF00");
    aa_check(0x6f07_07e1, "mvni", "v1.4s, #0xFF");
    aa_check(0x2f05_e544, "movi", "d4, #0xFF00FF00FF00FF00");
    aa_check(0x6f05_e55f, "movi", "v31.2d, #0xFF00FF00FF00FF00");
    aa_check(0x4e01_0c20, "dup", "v0.16b, w1");
    aa_check(0x4e14_0462, "dup", "v2.4s, v3.s[2]");
    aa_check(0x4e08_0cc5, "dup", "v5.2d, x6");
    aa_check(0x0e0b_0507, "dup", "v7.8b, v8.b[5]");
    aa_check(0x4ea1_1c20, "mov", "v0.16b, v1.16b");
    aa_check(0x4e0c_1c40, "mov", "v0.s[1], w2");
    aa_check(0x6e14_6420, "mov", "v0.s[2], v1.s[3]");
    aa_check(0x0e0c_3c20, "mov", "w0, v1.s[1]");
    aa_check(0x4e18_3c20, "mov", "x0, v1.d[1]");
    aa_check(0x0e0f_3ca4, "umov", "w4, v5.b[7]");
}

#[test]
fn aarch64_neon_integer_arithmetic_and_logic() {
    aa_check(0x4e22_8420, "add", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4ea2_8420, "add", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6e62_8420, "sub", "v0.8h, v1.8h, v2.8h");
    aa_check(0x4eee_8420, "add", "v0.2d, v1.2d, v14.2d");
    aa_check(0x4ea2_9c20, "mul", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e62_9420, "mla", "v0.8h, v1.8h, v2.8h");
    aa_check(0x6ea2_9420, "mls", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e22_6420, "smax", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4e62_6c20, "smin", "v0.8h, v1.8h, v2.8h");
    aa_check(0x6ea2_6420, "umax", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6ea2_6c20, "umin", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e20_b820, "abs", "v0.16b, v1.16b");
    aa_check(0x6ea0_b820, "neg", "v0.4s, v1.4s");
    aa_check(0x4ea2_bc20, "addp", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e71_b820, "addv", "h0, v1.8h");
    aa_check(0x4eb1_b820, "addv", "s0, v1.4s");
    aa_check(0x4e31_b820, "addv", "b0, v1.16b");
    aa_check(0x4e30_3820, "saddlv", "h0, v1.16b");
    aa_check(0x6eb0_3820, "uaddlv", "d0, v1.4s");
    aa_check(0x6e22_8c20, "cmeq", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4ea0_9820, "cmeq", "v0.4s, v1.4s, #0");
    aa_check(0x4e62_3420, "cmgt", "v0.8h, v1.8h, v2.8h");
    aa_check(0x4ea2_3c20, "cmge", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6e22_3420, "cmhi", "v0.16b, v1.16b, v2.16b");
    aa_check(0x6e62_3c20, "cmhs", "v0.8h, v1.8h, v2.8h");
    aa_check(0x4ee2_8c20, "cmtst", "v0.2d, v1.2d, v2.2d");
    aa_check(0x4e22_1c20, "and", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4e62_1c20, "bic", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4ea2_1c20, "orr", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4ee2_1c20, "orn", "v0.16b, v1.16b, v2.16b");
    aa_check(0x6e22_1c20, "eor", "v0.16b, v1.16b, v2.16b");
    aa_check(0x6e62_1c20, "bsl", "v0.16b, v1.16b, v2.16b");
    aa_check(0x6ea2_1c20, "bit", "v0.16b, v1.16b, v2.16b");
    aa_check(0x6ee2_1c20, "bif", "v0.16b, v1.16b, v2.16b");
    aa_check(0x6e20_5820, "mvn", "v0.16b, v1.16b");
    aa_check(0x4e20_5820, "cnt", "v0.16b, v1.16b");
    aa_check(0x6e60_5820, "rbit", "v0.16b, v1.16b");
}

#[test]
fn aarch64_neon_shifts_permutes_widening() {
    aa_check(0x4f0b_5420, "shl", "v0.16b, v1.16b, #3");
    aa_check(0x4f25_5420, "shl", "v0.4s, v1.4s, #5");
    aa_check(0x4f1e_0420, "sshr", "v0.8h, v1.8h, #2");
    aa_check(0x6f39_0420, "ushr", "v0.4s, v1.4s, #7");
    aa_check(0x4f3f_1420, "ssra", "v0.4s, v1.4s, #1");
    aa_check(0x6f1e_4420, "sri", "v0.8h, v1.8h, #2");
    aa_check(0x6f22_5420, "sli", "v0.4s, v1.4s, #2");
    aa_check(0x6f39_0420, "ushr", "v0.4s, v1.4s, #7");
    aa_check(0x6ea2_4420, "ushl", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4ea2_4420, "sshl", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e02_3820, "zip1", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4e82_7820, "zip2", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e42_1820, "uzp1", "v0.8h, v1.8h, v2.8h");
    aa_check(0x4ec2_5820, "uzp2", "v0.2d, v1.2d, v2.2d");
    aa_check(0x4e02_2820, "trn1", "v0.16b, v1.16b, v2.16b");
    aa_check(0x4e82_6820, "trn2", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6e02_2020, "ext", "v0.16b, v1.16b, v2.16b, #4");
    aa_check(0x6e1d_7bdf, "ext", "v31.16b, v30.16b, v29.16b, #0xF");
    aa_check(0x4e02_0020, "tbl", "v0.16b, {v1.16b}, v2.16b");
    aa_check(0x4e03_2020, "tbl", "v0.16b, {v1.16b, v2.16b}, v3.16b");
    aa_check(
        0x4e05_6020,
        "tbl",
        "v0.16b, {v1.16b, v2.16b, v3.16b, v4.16b}, v5.16b",
    );
    aa_check(0x4e02_1020, "tbx", "v0.16b, {v1.16b}, v2.16b");
    aa_check(0x4ea0_0820, "rev64", "v0.4s, v1.4s");
    aa_check(0x6e20_0820, "rev32", "v0.16b, v1.16b");
    aa_check(0x4e20_1820, "rev16", "v0.16b, v1.16b");
    aa_check(0x0e21_2820, "xtn", "v0.8b, v1.8h");
    aa_check(0x4e21_2820, "xtn2", "v0.16b, v1.8h");
    aa_check(0x0e21_4820, "sqxtn", "v0.8b, v1.8h");
    aa_check(0x0f08_a420, "sxtl", "v0.8h, v1.8b");
    aa_check(0x2f10_a420, "uxtl", "v0.4s, v1.4h");
    aa_check(0x0f09_a420, "sshll", "v0.8h, v1.8b, #1");
    aa_check(0x4f0b_a420, "sshll2", "v0.8h, v1.16b, #3");
    aa_check(0x0e22_0020, "saddl", "v0.8h, v1.8b, v2.8b");
    aa_check(0x4e22_0020, "saddl2", "v0.8h, v1.16b, v2.16b");
    aa_check(0x4e22_1020, "saddw2", "v0.8h, v1.8h, v2.16b");
    aa_check(0x6e62_c020, "umull2", "v0.4s, v1.8h, v2.8h");
    aa_check(0x4e30_a820, "smaxv", "b0, v1.16b");
    aa_check(0x4e70_a820, "smaxv", "h0, v1.8h");
    aa_check(0x6e31_a880, "uminv", "b0, v4.16b");
}

#[test]
fn aarch64_neon_fp_and_crypto() {
    aa_check(0x4e22_d420, "fadd", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e62_d420, "fadd", "v0.2d, v1.2d, v2.2d");
    aa_check(0x4e71_d60f, "fadd", "v15.2d, v16.2d, v17.2d");
    aa_check(0x4ea2_d420, "fsub", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6e22_dc20, "fmul", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6e22_fc20, "fdiv", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4e22_f420, "fmax", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4ee2_f420, "fmin", "v0.2d, v1.2d, v2.2d");
    aa_check(0x4e22_cc20, "fmla", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4ea2_cc20, "fmls", "v0.4s, v1.4s, v2.4s");
    aa_check(0x6e22_d420, "faddp", "v0.4s, v1.4s, v2.4s");
    aa_check(0x4ea0_f820, "fabs", "v0.4s, v1.4s");
    aa_check(0x4ee0_f820, "fabs", "v0.2d, v1.2d");
    aa_check(0x6ea0_f820, "fneg", "v0.4s, v1.4s");
    aa_check(0x4e28_4820, "aese", "v0.16b, v1.16b");
    aa_check(0x4e28_5820, "aesd", "v0.16b, v1.16b");
    aa_check(0x4e28_6820, "aesmc", "v0.16b, v1.16b");
    aa_check(0x4e28_7820, "aesimc", "v0.16b, v1.16b");
    aa_check(0x5e02_0020, "sha1c", "q0, s1, v2.4s");
    aa_check(0x5e02_1020, "sha1p", "q0, s1, v2.4s");
    aa_check(0x5e02_2020, "sha1m", "q0, s1, v2.4s");
    aa_check(0x5e02_3020, "sha1su0", "v0.4s, v1.4s, v2.4s");
    aa_check(0x5e28_0820, "sha1h", "s0, s1");
    aa_check(0x5e28_18a4, "sha1su1", "v4.4s, v5.4s");
    aa_check(0x5e02_4020, "sha256h", "q0, q1, v2.4s");
    aa_check(0x5e02_5020, "sha256h2", "q0, q1, v2.4s");
    aa_check(0x5e28_28a4, "sha256su0", "v4.4s, v5.4s");
    aa_check(0x5e06_60a4, "sha256su1", "v4.4s, v5.4s, v6.4s");
}

#[test]
fn aarch64_invalid_stays_inst() {
    let i = aa(0xdead_beef);
    check_ins(&i, ".inst", "EFBEADDE", 4);
}

// ---------------------------------------------------------------- ARM32

fn arm(word: u32) -> Instruction {
    let mut ins = arm32::sweep(&word.to_le_bytes(), 0x1000, true);
    assert_eq!(ins.len(), 1, "{word:#010x}");
    ins.pop().unwrap()
}

fn arm_check(word: u32, mnemonic: &str, operands: &str) {
    let i = arm(word);
    check_ins(&i, mnemonic, operands, 4);
}

#[test]
fn arm32_neon_load_store_structures() {
    arm_check(0xf422_070f, "vld1.8", "{d0}, [r2]");
    arm_check(0xf423_070f, "vld1.8", "{d0}, [r3]");
    arm_check(0xf422_074f, "vld1.16", "{d0}, [r2]");
    arm_check(0xf422_078f, "vld1.32", "{d0}, [r2]");
    arm_check(0xf422_07cf, "vld1.64", "{d0}, [r2]");
    arm_check(0xf422_070d, "vld1.8", "{d0}, [r2]!");
    arm_check(0xf422_0703, "vld1.8", "{d0}, [r2], r3");
    arm_check(0xf422_0a0f, "vld1.8", "{d0-d1}, [r2]");
    arm_check(0xf422_060f, "vld1.8", "{d0-d2}, [r2]");
    arm_check(0xf422_020f, "vld1.8", "{d0-d3}, [r2]");
    arm_check(0xf422_080f, "vld2.8", "{d0-d1}, [r2]");
    arm_check(0xf422_030f, "vld2.8", "{d0-d3}, [r2]");
    arm_check(0xf422_288f, "vld2.32", "{d2-d3}, [r2]");
    arm_check(0xf422_040f, "vld3.8", "{d0-d2}, [r2]");
    arm_check(0xf422_000f, "vld4.8", "{d0-d3}, [r2]");
    arm_check(0xf422_008f, "vld4.32", "{d0-d3}, [r2]");
    arm_check(0xf402_070d, "vst1.8", "{d0}, [r2]!");
    arm_check(0xf402_080f, "vst2.8", "{d0-d1}, [r2]");
    arm_check(0xf402_040f, "vst3.8", "{d0-d2}, [r2]");
    arm_check(0xf402_000f, "vst4.8", "{d0-d3}, [r2]");
    arm_check(0xf422_071f, "vld1.8", "{d0}, [r2 :64]");
    arm_check(0xf46c_f70f, "vld1.8", "{d31}, [r12]");
    arm_check(0xf44d_084d, "vst2.16", "{d16-d17}, [sp]!");
    arm_check(0xf46c_c083, "vld4.32", "{d28-d31}, [r12], r3");
}

#[test]
fn arm32_neon_three_register_ops() {
    arm_check(0xf222_0844, "vadd.i32", "q0, q1, q2");
    arm_check(0xf202_0844, "vadd.i8", "q0, q1, q2");
    arm_check(0xf322_0844, "vsub.i32", "q0, q1, q2");
    arm_check(0xf231_0802, "vadd.i64", "d0, d1, d2");
    arm_check(0xf222_0954, "vmul.i32", "q0, q1, q2");
    arm_check(0xf212_0944, "vmla.i16", "q0, q1, q2");
    arm_check(0xf322_0944, "vmls.i32", "q0, q1, q2");
    arm_check(0xf202_0654, "vmin.s8", "q0, q1, q2");
    arm_check(0xf302_0654, "vmin.u8", "q0, q1, q2");
    arm_check(0xf212_0644, "vmax.s16", "q0, q1, q2");
    arm_check(0xf312_0644, "vmax.u16", "q0, q1, q2");
    arm_check(0xf322_0854, "vceq.i32", "q0, q1, q2");
    arm_check(0xf212_0344, "vcgt.s16", "q0, q1, q2");
    arm_check(0xf301_0312, "vcge.u8", "d0, d1, d2");
    arm_check(0xf202_0154, "vand", "q0, q1, q2");
    arm_check(0xf212_0154, "vbic", "q0, q1, q2");
    arm_check(0xf222_0154, "vorr", "q0, q1, q2");
    arm_check(0xf231_0112, "vorn", "d0, d1, d2");
    arm_check(0xf301_0112, "veor", "d0, d1, d2");
    arm_check(0xf312_0154, "vbsl", "q0, q1, q2");
    arm_check(0xf322_0154, "vbit", "q0, q1, q2");
    arm_check(0xf331_0112, "vbif", "d0, d1, d2");
    arm_check(0xf212_0054, "vqadd.s16", "q0, q1, q2");
    arm_check(0xf302_0054, "vqadd.u8", "q0, q1, q2");
    arm_check(0xf202_0254, "vqsub.s8", "q0, q1, q2");
    arm_check(0xf202_0044, "vhadd.s8", "q0, q1, q2");
    arm_check(0xf212_0244, "vhsub.s16", "q0, q1, q2");
    arm_check(0xf202_0744, "vabd.s8", "q0, q1, q2");
    arm_check(0xf202_0754, "vaba.s8", "q0, q1, q2");
    arm_check(0xf224_0442, "vshl.s32", "q0, q1, q2");
    arm_check(0xf324_0442, "vshl.u32", "q0, q1, q2");
    arm_check(0xf224_0452, "vqshl.s32", "q0, q1, q2");
    arm_check(0xf224_0542, "vrshl.s32", "q0, q1, q2");
    arm_check(0xf212_0b44, "vqdmulh.i16", "q0, q1, q2");
    arm_check(0xf312_0b44, "vqrdmulh.i16", "q0, q1, q2");
    arm_check(0xf201_0b12, "vpadd.i8", "d0, d1, d2");
}

#[test]
fn arm32_neon_fp_long_misc_shift() {
    arm_check(0xf202_0d44, "vadd.f32", "q0, q1, q2");
    arm_check(0xf222_0d44, "vsub.f32", "q0, q1, q2");
    arm_check(0xf302_0d54, "vmul.f32", "q0, q1, q2");
    arm_check(0xf202_0d54, "vmla.f32", "q0, q1, q2");
    arm_check(0xf222_0d54, "vmls.f32", "q0, q1, q2");
    arm_check(0xf202_0c54, "vfma.f32", "q0, q1, q2");
    arm_check(0xf222_0f44, "vmin.f32", "q0, q1, q2");
    arm_check(0xf202_0f44, "vmax.f32", "q0, q1, q2");
    arm_check(0xf202_0e44, "vceq.f32", "q0, q1, q2");
    arm_check(0xf322_0e44, "vcgt.f32", "q0, q1, q2");
    arm_check(0xf291_0002, "vaddl.s16", "q0, d1, d2");
    arm_check(0xf391_0002, "vaddl.u16", "q0, d1, d2");
    arm_check(0xf292_0102, "vaddw.s16", "q0, q1, d2");
    arm_check(0xf291_0202, "vsubl.s16", "q0, d1, d2");
    arm_check(0xf392_0302, "vsubw.u16", "q0, q1, d2");
    arm_check(0xf291_0c02, "vmull.s16", "q0, d1, d2");
    arm_check(0xf381_0c02, "vmull.u8", "q0, d1, d2");
    arm_check(0xf291_0802, "vmlal.s16", "q0, d1, d2");
    arm_check(0xf381_0a02, "vmlsl.u8", "q0, d1, d2");
    arm_check(0xf291_0d02, "vqdmull.s16", "q0, d1, d2");
    arm_check(0xf2a1_0002, "vaddl.s32", "q0, d1, d2");
    arm_check(0xf3b9_0342, "vabs.s32", "q0, q1");
    arm_check(0xf3b5_0381, "vneg.s16", "d0, d1");
    arm_check(0xf3b0_00c2, "vrev32.8", "q0, q1");
    arm_check(0xf3b0_0101, "vrev16.8", "d0, d1");
    arm_check(0xf3b4_0042, "vrev64.16", "q0, q1");
    arm_check(0xf3b2_01c2, "vzip.8", "q0, q1");
    arm_check(0xf3b6_0181, "vzip.16", "d0, d1");
    arm_check(0xf3b2_0142, "vuzp.8", "q0, q1");
    arm_check(0xf3b6_00c2, "vtrn.16", "q0, q1");
    arm_check(0xf3b2_0001, "vswp", "d0, d1");
    arm_check(0xf3b2_2044, "vswp", "q1, q2");
    arm_check(0xf3b2_0202, "vmovn.i16", "d0, q1");
    arm_check(0xf2a3_0552, "vshl.i32", "q0, q1, #3");
    arm_check(0xf28b_0552, "vshl.i8", "q0, q1, #3");
    arm_check(0xf2bf_0552, "vshl.i32", "q0, q1, #31");
    arm_check(0xf2bd_0052, "vshr.s32", "q0, q1, #3");
    arm_check(0xf3b9_0052, "vshr.u32", "q0, q1, #7");
    arm_check(0xf38d_0052, "vshr.u8", "q0, q1, #3");
    arm_check(0xf390_0011, "vshr.u16", "d0, d1, #16");
    arm_check(0xf2bd_0152, "vsra.s32", "q0, q1, #3");
    arm_check(0xf39d_0152, "vsra.u16", "q0, q1, #3");
}

#[test]
fn arm32_invalid_stays_inst() {
    let i = arm(0xf000_0000);
    check_ins(&i, ".inst", "000000F0", 4);
    let i = arm(0xf402_0f0f);
    check_ins(&i, ".inst", "0F0F02F4", 4);
}

// --------------------------------------------------------------- RISC-V

fn rv_sweep(bytes: &[u8], is64: bool) -> Vec<Instruction> {
    riscv::sweep(bytes, 0x1000, is64)
}

fn rv32(word: u32) -> Instruction {
    let mut ins = rv_sweep(&word.to_le_bytes(), true);
    assert_eq!(ins.len(), 1, "{word:#010x}");
    ins.pop().unwrap()
}

fn rv32_check(word: u32, mnemonic: &str, operands: &str) {
    let i = rv32(word);
    check_ins(&i, mnemonic, operands, 4);
}

fn rvc(bytes: &[u8], is64: bool) -> Instruction {
    let mut ins = rv_sweep(bytes, is64);
    assert_eq!(ins.len(), 1, "{bytes:02X?}");
    ins.pop().unwrap()
}

fn rvc_check(bytes: &[u8], mnemonic: &str, operands: &str, is64: bool) {
    let i = rvc(bytes, is64);
    check_ins(&i, mnemonic, operands, 2);
}

#[test]
fn riscv_compressed_base() {
    rvc_check(&[0x01, 0x00], "c.nop", "", true);
    rvc_check(&[0x05, 0x05], "c.addi", "a0, 1", true);
    rvc_check(&[0x15, 0x45], "c.li", "a0, 5", true);
    rvc_check(&[0x05, 0x65], "c.lui", "a0, 1", true);
    rvc_check(&[0x01, 0x75], "c.lui", "a0, -0x20", true);
    rvc_check(&[0x2e, 0x95], "c.add", "a0, a1", true);
    rvc_check(&[0x2e, 0x85], "c.mv", "a0, a1", true);
    rvc_check(&[0x82, 0x80], "c.jr", "ra", true);
    rvc_check(&[0x82, 0x92], "c.jalr", "t0", true);
    rvc_check(&[0x02, 0x90], "c.ebreak", "", true);
    rvc_check(&[0x0d, 0x8d], "c.sub", "a0, a1", true);
    rvc_check(&[0x2d, 0x8d], "c.xor", "a0, a1", true);
    rvc_check(&[0x4d, 0x8d], "c.or", "a0, a1", true);
    rvc_check(&[0x6d, 0x8d], "c.and", "a0, a1", true);
    rvc_check(&[0x0e, 0x05], "c.slli", "a0, 3", true);
    rvc_check(&[0x0d, 0x81], "c.srli", "a0, 3", true);
    rvc_check(&[0x0d, 0x85], "c.srai", "a0, 3", true);
    rvc_check(&[0x3d, 0x89], "c.andi", "a0, 0xF", true);
    rvc_check(&[0x7d, 0x99], "c.andi", "a0, -1", true);
    rvc_check(&[0x41, 0x61], "c.addi16sp", "sp, 0x10", true);
    rvc_check(&[0x7d, 0x71], "c.addi16sp", "sp, -0x10", true);
    rvc_check(&[0x48, 0x00], "c.addi4spn", "a0, sp, 4", true);
    rvc_check(&[0xec, 0x1f], "c.addi4spn", "a1, sp, 0x3FC", true);
    // Relative control flow: base 0x1000, offset +8.
    rvc_check(&[0x21, 0xa0], "c.j", "0x1008", true);
    rvc_check(&[0x01, 0xc5], "c.beqz", "a0, 0x1008", true);
    rvc_check(&[0x01, 0xe5], "c.bnez", "a0, 0x1008", true);
    rvc_check(&[0x21, 0x20], "c.jal", "0x1008", false);
    // RV64 word ops.
    rvc_check(&[0x05, 0x25], "c.addiw", "a0, 1", true);
    rvc_check(&[0x2d, 0x9d], "c.addw", "a0, a1", true);
    rvc_check(&[0x0d, 0x9d], "c.subw", "a0, a1", true);
}

#[test]
fn riscv_compressed_loads_stores() {
    rvc_check(&[0xc8, 0x41], "c.lw", "a0, 4(a1)", true);
    rvc_check(&[0xe8, 0x5d], "c.lw", "a0, 0x7C(a1)", true);
    rvc_check(&[0xc8, 0xc1], "c.sw", "a0, 4(a1)", true);
    rvc_check(&[0x88, 0x65], "c.ld", "a0, 8(a1)", true);
    rvc_check(&[0x88, 0x69], "c.ld", "a0, 0x10(a1)", true);
    rvc_check(&[0x88, 0xe5], "c.sd", "a0, 8(a1)", true);
    rvc_check(&[0x12, 0x45], "c.lwsp", "a0, 4(sp)", true);
    rvc_check(&[0x7e, 0x55], "c.lwsp", "a0, 0xFC(sp)", true);
    rvc_check(&[0x2a, 0xc2], "c.swsp", "a0, 4(sp)", true);
    rvc_check(&[0xaa, 0xdf], "c.swsp", "a0, 0xFC(sp)", true);
    rvc_check(&[0x22, 0x65], "c.ldsp", "a0, 8(sp)", true);
    rvc_check(&[0x7e, 0x75], "c.ldsp", "a0, 0x1F8(sp)", true);
    rvc_check(&[0x2a, 0xe4], "c.sdsp", "a0, 8(sp)", true);
    rvc_check(&[0xaa, 0xff], "c.sdsp", "a0, 0x1F8(sp)", true);
    // RV32 compressed FP uses the RV32 width for C.FLW/C.FSW/C.FLWSP/C.FSWSP.
    rvc_check(&[0xc8, 0x61], "c.flw", "f10, 4(a1)", false);
    rvc_check(&[0xc8, 0xe1], "c.fsw", "f10, 4(a1)", false);
    rvc_check(&[0x12, 0x65], "c.flwsp", "f10, 4(sp)", false);
    rvc_check(&[0x2a, 0xe2], "c.fswsp", "f10, 4(sp)", false);
    rvc_check(&[0x88, 0x25], "c.fld", "f10, 8(a1)", true);
    rvc_check(&[0x88, 0xa5], "c.fsd", "f10, 8(a1)", true);
    rvc_check(&[0x22, 0x25], "c.fldsp", "f10, 8(sp)", true);
    rvc_check(&[0x7e, 0x36], "c.fldsp", "f12, 0x1F8(sp)", true);
    rvc_check(&[0x2a, 0xa4], "c.fsdsp", "f10, 8(sp)", true);
    rvc_check(&[0xb2, 0xbf], "c.fsdsp", "f12, 0x1F8(sp)", true);
}

#[test]
fn riscv_scalar_fp() {
    rv32_check(0x0045_a507, "flw", "f10, 4(a1)");
    rv32_check(0x00a5_a227, "fsw", "f10, 4(a1)");
    rv32_check(0x0085_b507, "fld", "f10, 8(a1)");
    rv32_check(0xfea5_bc27, "fsd", "f10, -8(a1)");
    rv32_check(0x80a5_a027, "fsw", "f10, -0x800(a1)");
    rv32_check(0x7ff5_a507, "flw", "f10, 0x7FF(a1)");
    rv32_check(0x00c5_f553, "fadd.s", "f10, f11, f12");
    rv32_check(0x02c5_f553, "fadd.d", "f10, f11, f12");
    rv32_check(0x08c5_f553, "fsub.s", "f10, f11, f12");
    rv32_check(0x10c5_f553, "fmul.s", "f10, f11, f12");
    rv32_check(0x18c5_f553, "fdiv.s", "f10, f11, f12");
    rv32_check(0x5805_f553, "fsqrt.s", "f10, f11");
    rv32_check(0x20c5_8553, "fsgnj.s", "f10, f11, f12");
    rv32_check(0x28c5_8553, "fmin.s", "f10, f11, f12");
    rv32_check(0x28c5_9553, "fmax.s", "f10, f11, f12");
    rv32_check(0x4015_f553, "fcvt.s.d", "f10, f11");
    rv32_check(0x4205_8553, "fcvt.d.s", "f10, f11");
    rv32_check(0xc005_f553, "fcvt.w.s", "a0, f11");
    rv32_check(0xd005_7553, "fcvt.s.w", "f10, a0");
    rv32_check(0xe005_8553, "fmv.x.w", "a0, f11");
    rv32_check(0xf005_0553, "fmv.w.x", "f10, a0");
    rv32_check(0xa0c5_a553, "feq.s", "a0, f11, f12");
    rv32_check(0xa0c5_9553, "flt.s", "a0, f11, f12");
    rv32_check(0xa0c5_8553, "fle.s", "a0, f11, f12");
    rv32_check(0xe005_9553, "fclass.s", "a0, f11");
    rv32_check(0x68c5_f543, "fmadd.s", "f10, f11, f12, f13");
    rv32_check(0x68c5_f547, "fmsub.s", "f10, f11, f12, f13");
    rv32_check(0x68c5_f54b, "fnmsub.s", "f10, f11, f12, f13");
    rv32_check(0x68c5_f54f, "fnmadd.s", "f10, f11, f12, f13");
}

#[test]
fn riscv_atomic_extension() {
    rv32_check(0x1405_a52f, "lr.w.aq", "a0, (a1)");
    rv32_check(0x1ac5_a52f, "sc.w.rl", "a0, a2, (a1)");
    rv32_check(0x0ec5_a52f, "amoswap.w.aqrl", "a0, a2, (a1)");
    rv32_check(0x00c5_a52f, "amoadd.w", "a0, a2, (a1)");
    rv32_check(0x20c5_a52f, "amoxor.w", "a0, a2, (a1)");
    rv32_check(0x60c5_a52f, "amoand.w", "a0, a2, (a1)");
    rv32_check(0x40c5_a52f, "amoor.w", "a0, a2, (a1)");
    rv32_check(0x80c5_a52f, "amomin.w", "a0, a2, (a1)");
    rv32_check(0xa0c5_a52f, "amomax.w", "a0, a2, (a1)");
    rv32_check(0xc0c5_a52f, "amominu.w", "a0, a2, (a1)");
    rv32_check(0xe0c5_a52f, "amomaxu.w", "a0, a2, (a1)");
    rv32_check(0x1005_b52f, "lr.d", "a0, (a1)");
    rv32_check(0x18c5_b52f, "sc.d", "a0, a2, (a1)");
    rv32_check(0x00c5_b52f, "amoadd.d", "a0, a2, (a1)");
    rv32_check(0x20c5_b52f, "amoxor.d", "a0, a2, (a1)");
    // LR with width funct3=1 (reserved) stays `.inst`.
    let bad = rv32((0x1405_a52f & !(7 << 12)) | (1 << 12));
    assert_eq!((bad.mnemonic.as_str(), bad.bytes.len()), (".inst", 4));
}

#[test]
fn riscv_zbb_zbs_zba() {
    rv32_check(0x6005_9513, "clz", "a0, a1");
    rv32_check(0x6015_9513, "ctz", "a0, a1");
    rv32_check(0x6025_9513, "cpop", "a0, a1");
    rv32_check(0x6005_951b, "clzw", "a0, a1");
    rv32_check(0x6015_951b, "ctzw", "a0, a1");
    rv32_check(0x6025_951b, "cpopw", "a0, a1");
    rv32_check(0x2875_d513, "orc.b", "a0, a1");
    rv32_check(0x6b85_d513, "rev8", "a0, a1");
    rv32_check(0x6045_9513, "sext.b", "a0, a1");
    rv32_check(0x6055_9513, "sext.h", "a0, a1");
    rv32_check(0x0805_c53b, "zext.h", "a0, a1");
    rv32_check(0x28c5_9533, "bset", "a0, a1, a2");
    rv32_check(0x48c5_9533, "bclr", "a0, a1, a2");
    rv32_check(0x68c5_9533, "binv", "a0, a1, a2");
    rv32_check(0x48c5_d533, "bext", "a0, a1, a2");
    rv32_check(0x60c5_9533, "rol", "a0, a1, a2");
    rv32_check(0x60c5_d533, "ror", "a0, a1, a2");
    rv32_check(0x6035_d513, "rori", "a0, a1, 3");
    rv32_check(0x6035_d51b, "roriw", "a0, a1, 3");
    rv32_check(0x2835_9513, "bseti", "a0, a1, 3");
    rv32_check(0x4835_9513, "bclri", "a0, a1, 3");
    rv32_check(0x6835_9513, "binvi", "a0, a1, 3");
    rv32_check(0x4835_d513, "bexti", "a0, a1, 3");
    rv32_check(0x20c5_a533, "sh1add", "a0, a1, a2");
    rv32_check(0x20c5_c533, "sh2add", "a0, a1, a2");
    rv32_check(0x20c5_e533, "sh3add", "a0, a1, a2");
}

#[test]
fn riscv_invalid_stays_inst() {
    // Reserved C.ADDI4SPN nzuimm=0, 2-byte length preserved.
    let i = rvc(&[0x00, 0x00], true);
    check_ins(&i, ".inst", "0000", 2);
    // Scalar FP format H (unsupported) stays a 4-byte .inst.
    let i = rv32(0x00c5_f553 | (2 << 25));
    assert_eq!((i.mnemonic.as_str(), i.bytes.len()), (".inst", 4));
    // Unknown AMO funct5 stays .inst at 4 bytes.
    let i = rv32(0xf8c5_a52f);
    assert_eq!((i.mnemonic.as_str(), i.bytes.len()), (".inst", 4));
}
