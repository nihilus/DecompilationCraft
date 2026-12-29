//! Wire tests for [`Abi`] loader-detection strings and register tables,
//! exercised through the public library API in `src/abi.rs`.

use decompilation_craft::abi::Abi;

#[test]
fn from_str_loader_detection_strings() {
    let cases: [(&str, Abi); 9] = [
        ("System V AMD64 ABI", Abi::SysV64),
        ("Microsoft x64", Abi::Win64),
        ("cdecl (i386 SysV)", Abi::I386Cdecl),
        ("Win64", Abi::Win64),
        ("AAPCS64", Abi::Aarch64Aapcs64),
        ("MIPS o32", Abi::MipsO32),
        ("System V PPC64", Abi::Ppc64SysV),
        ("RISC-V LP64D", Abi::RiscvLp64d),
        ("garbage", Abi::Unknown),
    ];
    for (input, want) in cases {
        assert_eq!(Abi::from_str(input), want, "{input:?}");
    }
}

#[test]
fn arg_regs_lengths() {
    assert_eq!(Abi::SysV64.arg_regs().len(), 6);
    assert_eq!(Abi::Win64.arg_regs().len(), 4);
    assert_eq!(Abi::I386Cdecl.arg_regs().len(), 0);
    assert_eq!(Abi::Aarch64Aapcs64.arg_regs().len(), 8);
    assert_eq!(Abi::ArmAapcs.arg_regs().len(), 4);
    assert_eq!(Abi::RiscvLp64d.arg_regs().len(), 8);
    assert_eq!(Abi::MipsO32.arg_regs().len(), 4);
    assert_eq!(Abi::Ppc64SysV.arg_regs().len(), 8);
    assert_eq!(Abi::Unknown.arg_regs().len(), 0);
}

#[test]
fn canonicalize_reg_wire_cases() {
    assert_eq!(Abi::SysV64.canonicalize_reg("eax"), "rax");
    assert_eq!(Abi::MipsO32.canonicalize_reg("$A0"), "$a0");
}
