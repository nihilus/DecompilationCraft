//! Library tests for the cputype -> registry-id table in
//! `src/formats/macho.rs`. Synthetic thin Mach-O headers (magic +
//! cputype + filetype, no load commands) are loaded through
//! `MachoLoader` and `db.isa` is checked against the `isa::by_id`
//! registry. cputype values are <mach/machine.h> CPU_TYPE_*:
//! CPU_ARCH_ABI64 is 0x0100_0000, CPU_ARCH_ABI64_32 is 0x0200_0000.

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::macho::MachoLoader;
use decompilation_craft::isa;

fn put32(b: &mut [u8], off: usize, v: u32, little_endian: bool) {
    b[off..off + 4].copy_from_slice(
        &(if little_endian {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        }),
    );
}

/// Minimal Mach-O header: magic for the given byte order/width,
/// `cputype` at offset 4, MH_EXECUTE at 12, ncmds = 0 at 16.
fn thin_mach_o(cputype: u32, little_endian: bool, is64: bool) -> Vec<u8> {
    let mut b = vec![0u8; if is64 { 32 } else { 28 }];
    let magic: [u8; 4] = match (little_endian, is64) {
        (true, true) => [0xcf, 0xfa, 0xed, 0xfe],
        (true, false) => [0xce, 0xfa, 0xed, 0xfe],
        (false, true) => [0xfe, 0xed, 0xfa, 0xcf],
        (false, false) => [0xfe, 0xed, 0xfa, 0xce],
    };
    b[0..4].copy_from_slice(&magic);
    put32(&mut b, 4, cputype, little_endian);
    put32(&mut b, 12, 2, little_endian);
    b
}

fn isa_for(cputype: u32, little_endian: bool, is64: bool) -> String {
    MachoLoader
        .load(&thin_mach_o(cputype, little_endian, is64), None)
        .expect("thin Mach-O header loads")
        .isa
}

#[test]
fn cputype_maps_to_registered_isa() {
    // (name, cputype, little-endian, 64-bit header, expected db.isa)
    let cases: &[(&str, u32, bool, bool, &str)] = &[
        ("CPU_TYPE_X86_64", 0x0100_0007, true, true, "x86_64"),
        ("CPU_TYPE_X86", 7, true, false, "i386"),
        ("CPU_TYPE_ARM64", 0x0100_000c, true, true, "aarch64"),
        ("CPU_TYPE_ARM64 BE", 0x0100_000c, false, true, "aarch64be"),
        // ARM64_32: LP32 ABI on AArch64 hardware (32-bit header), but
        // AArch64 encodings, so it maps to the AArch64 decoder, not
        // aarch32. See the comment in macho.rs.
        ("CPU_TYPE_ARM64_32", 0x0200_000c, true, false, "aarch64"),
        ("CPU_TYPE_ARM", 12, true, false, "aarch32"),
        ("CPU_TYPE_ARM BE", 12, false, false, "aarch32be"),
        ("CPU_TYPE_POWERPC BE", 18, false, false, "ppc32"),
        ("CPU_TYPE_POWERPC LE", 18, true, false, "ppc32le"),
        ("CPU_TYPE_POWERPC64 BE", 0x0100_0012, false, true, "ppc64"),
        ("CPU_TYPE_POWERPC64 LE", 0x0100_0012, true, true, "ppc64le"),
        ("CPU_TYPE_SPARC", 14, false, false, "sparc"),
        ("CPU_TYPE_HPPA", 11, false, false, "hppa"),
        ("CPU_TYPE_MC680x0", 6, false, false, "mc68k"),
        ("CPU_TYPE_VAX", 1, true, false, "vax"),
    ];
    for &(name, cputype, le, is64, expected) in cases {
        let got = isa_for(cputype, le, is64);
        assert_eq!(got, expected, "{name} (cputype {cputype:#x})");
        assert!(
            isa::by_id(expected).is_some(),
            "{name}: '{expected}' must be a registered ISA id"
        );
    }
}

#[test]
fn unmapped_cputypes_keep_existing_fallback() {
    // Verified <mach/machine.h> values with no registry ISA id:
    // CPU_TYPE_MC88000 is 13 (11 is CPU_TYPE_HPPA) and CPU_TYPE_I860
    // is 15. The loader's pre-existing fallback applies to both.
    assert_eq!(isa_for(13, false, false), "x86_64", "CPU_TYPE_MC88000");
    assert_eq!(isa_for(15, true, false), "x86_64", "CPU_TYPE_I860");
}
