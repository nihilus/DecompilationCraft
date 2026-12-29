//! Library tests for [`Abi`] detection and argument-layout helpers,
//! exercised through the public loader-string API in `src/abi.rs`.

use decompilation_craft::abi::Abi;

#[test]
fn from_str_detection_strings() {
    let cases: [(&str, Abi); 7] = [
        ("System V AMD64 ABI", Abi::SysV64),
        ("Microsoft x64", Abi::Win64),
        ("cdecl (i386 SysV)", Abi::I386Cdecl),
        ("AAPCS64", Abi::Aarch64Aapcs64),
        ("MIPS o32", Abi::MipsO32),
        ("System V PPC64", Abi::Ppc64SysV),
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
fn shadow_space_win64_is_32() {
    assert_eq!(Abi::Win64.shadow_space(), 32);
    assert_eq!(Abi::SysV64.shadow_space(), 0);
}

#[test]
fn stack_arg_offset_win64_arg4_is_32() {
    // The fifth explicit argument (index 4) is the first stack argument,
    // after rcx/rdx/r8/r9 and the 32-byte shadow space.
    assert_eq!(Abi::Win64.stack_arg_offset(4, false), Some(32));
    assert_eq!(Abi::Win64.stack_arg_offset(3, false), None);
    assert_eq!(Abi::Win64.stack_arg_offset(5, false), Some(40));
}
