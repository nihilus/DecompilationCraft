//! Evidence-driven assembler-ID fixtures: the shared signature table in
//! `formats::assembler` plus ELF `.comment`, PE Rich/`.sxdata` and COFF
//! loader paths. Positive evidence for every label, and negative cases
//! proving priority discipline (`-masm=att`, bare Borland/TForm, paths).

use decompilation_craft::formats;
use decompilation_craft::formats::assembler::{
    AssemblerEvidence, assembler_from_producer, identify_assembler,
};

fn id(
    banners: &[&str],
    sections: &[&str],
    rich: &[u16],
    compiler: Option<&str>,
    isa: &str,
    msvc_link: bool,
) -> Option<String> {
    let banners: Vec<String> = banners.iter().map(|s| (*s).to_string()).collect();
    let sections: Vec<String> = sections.iter().map(|s| (*s).to_string()).collect();
    identify_assembler(&AssemblerEvidence {
        banners: &banners,
        sections: &sections,
        rich_products: rich,
        compiler,
        isa,
        msvc_link,
    })
}

// --- Shared table: GNU AS / LLVM integrated assembler -------------------

#[test]
fn gnu_as_explicit_banners_and_fno_integrated_as() {
    for banner in [
        "GNU AS 2.42",
        "GNU assembler (GNU Binutils) 2.42",
        "GAS 2.42",
        "clang version 18.1.3 -fno-integrated-as",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false).as_deref(),
            Some("GNU AS"),
            "{banner}"
        );
    }
    assert_eq!(
        id(
            &[],
            &[".note.GNU-stack"],
            &[],
            Some("GCC 13.2.0"),
            "x86_64",
            false
        )
        .as_deref(),
        Some("GNU AS (inferred)")
    );
    assert_eq!(
        id(&[], &[], &[], Some("GCC 13.2.0"), "x86_64", false).as_deref(),
        Some("GNU AS (inferred)")
    );
    // `-fno-integrated-as` is explicit external-assembler evidence even
    // when the compiler is clang.
    assert_eq!(
        id(
            &["clang version 18.1.3 -fno-integrated-as"],
            &[],
            &[],
            Some("clang version 18.1.3"),
            "x86_64",
            false
        )
        .as_deref(),
        Some("GNU AS")
    );
}

#[test]
fn llvm_integrated_assembler_explicit_and_inferred() {
    for banner in [
        "clang version 18.1.3 (Linux) \"-integrated-as\"",
        "clang -cc1as -triple x86_64",
        "llvm-mc -filetype=obj",
        "LLVM integrated assembler",
        "clang version 18.1.3 LLVM",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false).as_deref(),
            Some("LLVM / Clang 'as'"),
            "{banner}"
        );
    }
    // Bare clang version names no assembler: compiler correlation only.
    assert_eq!(
        id(
            &["clang version 18.1.3"],
            &[],
            &[],
            Some("clang version 18.1.3"),
            "x86_64",
            false
        )
        .as_deref(),
        Some("LLVM / Clang 'as' (inferred)")
    );
    // A github.com/llvm/llvm-project URL in a clang version banner is not
    // an integrated-assembly marker.
    assert_eq!(
        id(
            &["clang version 18.1.3 (https://github.com/llvm/llvm-project.git abc)"],
            &[],
            &[],
            Some("clang version 18.1.3"),
            "x86_64",
            false
        )
        .as_deref(),
        Some("LLVM / Clang 'as' (inferred)")
    );
    assert_eq!(
        id(&[], &[], &[], Some("rustc version 1.76.0"), "x86_64", false).as_deref(),
        Some("LLVM / Clang 'as' (inferred)")
    );
    assert_eq!(
        assembler_from_producer("clang version 18.1.3 \"-integrated-as\" -mllvm").as_deref(),
        Some("LLVM / Clang 'as'")
    );
    assert_eq!(
        assembler_from_producer("GNU C17 13.3.0 -mtune=generic"),
        None
    );
}

// --- Shared table: MASM, TASM, NASM, FASM -------------------------------

#[test]
fn masm_banners_rich_and_sxdata() {
    for banner in [
        "Microsoft (R) Macro Assembler Version 14.38.33130",
        "Microsoft (R) MASM 6.14",
        "MASM version 6.14",
        "MASM32 SDK 11.0",
        "ml64 /c foo.asm",
        "ml /c foo.asm",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false).as_deref(),
            Some("MASM"),
            "{banner}"
        );
    }
    assert_eq!(
        id(&[], &[], &[0x0103], None, "x86_64", false).as_deref(),
        Some("MASM")
    );
    assert_eq!(
        id(&[], &[], &[0x00f1], None, "x86_64", false).as_deref(),
        Some("MASM")
    );
    assert_eq!(
        id(&[], &[".sxdata"], &[], Some("MSVC"), "x86_64", true).as_deref(),
        Some("MASM")
    );
    assert_eq!(
        id(&[], &[], &[], Some("MSVC"), "x86_64", false).as_deref(),
        Some("MASM (inferred)")
    );
    // Negative: GCC's `-masm=att`/`-masm=intel` syntax flags, and path-like
    // tokens, are never Microsoft's MASM.
    for banner in ["-masm=att", "-masm=intel", "C:\\VS\\bin\\ml64.exe"] {
        assert_eq!(
            id(&[banner], &[], &[], Some("GCC 13-win32"), "x86_64", false).as_deref(),
            Some("GNU AS (inferred)"),
            "{banner}"
        );
    }
}

#[test]
fn tasm_positive_and_borland_delphi_negative() {
    for banner in [
        "Borland Turbo Assembler Version 4.1",
        "Turbo Assembler Version 5.0",
        "TASM version 5.0",
        "Borland TASM",
        "TASM",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "i386", false).as_deref(),
            Some("TASM"),
            "{banner}"
        );
    }
    for banner in [
        "Borland Delphi 7",
        "Borland",
        "TForm1",
        "C:\\TASM\\BIN\\TASM.EXE",
    ] {
        assert_eq!(
            id(
                &[banner],
                &[],
                &[],
                Some("Borland Delphi (inferred)"),
                "i386",
                false
            ),
            None,
            "{banner}"
        );
    }
}

#[test]
fn nasm_positive_and_path_negative() {
    for banner in [
        "Netwide Assembler 2.16.01",
        "NASM - The Netwide Assembler",
        "NASM version 2.16.01",
        "NASM",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false).as_deref(),
            Some("NASM"),
            "{banner}"
        );
    }
    for banner in [
        "C:\\Program Files\\NASM\\nasm.exe",
        "/usr/bin/nasm -f elf64",
        "nasm.dll",
        "see the nasm docs here",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false),
            None,
            "{banner}"
        );
    }
}

#[test]
fn fasm_positive_and_path_negative() {
    for banner in ["flat assembler version 1.73", "FASM 1.73", "FASM"] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false).as_deref(),
            Some("FASM"),
            "{banner}"
        );
    }
    for banner in ["/usr/bin/fasm", "C:\\FASM\\FASM.EXE", "fasm.dll"] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false),
            None,
            "{banner}"
        );
    }
}

// --- Shared table: MIPSPro as, ARMASM, Go asm ---------------------------

#[test]
fn mipspro_armasm_and_go_asm_signatures() {
    for banner in [
        "MIPSpro Assembly Language Compiler",
        "SGI MIPSpro Assembler 7.4",
        "as: MIPS 7.4",
    ] {
        assert_eq!(
            id(&[banner], &[], &[], None, "mips", false).as_deref(),
            Some("MIPSPro as"),
            "{banner}"
        );
    }
    // SGI/MIPS `.comment` `toolname:vendor:revision:object` form.
    assert_eq!(
        id(&["as:mips:7.4:crt.s"], &[], &[], None, "mipsbe", false).as_deref(),
        Some("MIPSPro as")
    );
    assert_eq!(
        id(&["as:mips:7.4:crt.s"], &[], &[], None, "x86_64", false),
        None
    );
    // A MIPSpro C compiler banner is not the assembler.
    assert_eq!(
        id(
            &["MIPSpro Compilers: Version 7.4"],
            &[],
            &[],
            None,
            "mips",
            false
        ),
        None
    );
    for banner in ["ARM assembler (armasm) 6.14", "armasm 6.14", "ARMASM 5.06"] {
        assert_eq!(
            id(&[banner], &[], &[], None, "arm32", false).as_deref(),
            Some("ARMASM"),
            "{banner}"
        );
    }
    // armclang uses LLVM's integrated assembler by default.
    assert_eq!(
        id(
            &["ARM C/C++ Compiler, 6.14, Build 1074 (armclang)"],
            &[],
            &[],
            Some("armclang version 6.14"),
            "arm32",
            false
        )
        .as_deref(),
        Some("LLVM / Clang 'as' (inferred)")
    );
    for banner in ["Go asm (plan9)", "Go assembler", "plan9 asm"] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false).as_deref(),
            Some("Go asm"),
            "{banner}"
        );
    }
    assert_eq!(
        id(&["plan9"], &[], &[], None, "x86_64", false).as_deref(),
        Some("Go asm"),
        "standalone plan9 assembler banner"
    );
    for banner in ["/usr/share/plan9/man", "plan9 syscall table"] {
        assert_eq!(
            id(&[banner], &[], &[], None, "x86_64", false),
            None,
            "{banner}"
        );
    }
}

#[test]
fn explicit_evidence_beats_compiler_inference() {
    assert_eq!(
        id(
            &["GNU AS 2.42"],
            &[],
            &[],
            Some("clang version 18.1.3"),
            "x86_64",
            false
        )
        .as_deref(),
        Some("GNU AS")
    );
    assert_eq!(
        id(
            &["-integrated-as"],
            &[],
            &[],
            Some("GCC 13.2.0"),
            "x86_64",
            false
        )
        .as_deref(),
        Some("LLVM / Clang 'as'")
    );
    assert_eq!(id(&[], &[], &[], None, "x86_64", false), None);
}

// --- Loader-level fixtures ---------------------------------------------

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_section(b: &mut [u8], idx: usize, name: u32, shtype: u32, offset: u64, size: u64) {
    let base = 0x800 + idx * 64;
    put32(b, base, name);
    put32(b, base + 4, shtype);
    put64(b, base + 24, offset);
    put64(b, base + 32, size);
    put64(b, base + 56, 1);
}

/// Minimal ELF64 with `.comment`, `.note.GNU-stack` and `.shstrtab`.
fn elf_with_comment(comment: &[u8], machine: u16) -> Vec<u8> {
    assert!(comment.len() <= 0x200);
    let mut b = vec![0u8; 0x1000];
    b[0x200..0x200 + comment.len()].copy_from_slice(comment);
    let shstr = b"\0.comment\0.note.GNU-stack\0.shstrtab\0";
    b[0x400..0x400 + shstr.len()].copy_from_slice(shstr);
    put_section(&mut b, 1, 1, 1, 0x200, comment.len() as u64);
    put_section(&mut b, 2, 10, 1, 0x400, 0);
    put_section(&mut b, 3, 26, 3, 0x400, shstr.len() as u64);
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put16(&mut b, 16, 1); // ET_REL
    put16(&mut b, 18, machine);
    put32(&mut b, 20, 1);
    put64(&mut b, 40, 0x800);
    put16(&mut b, 52, 64); // e_ehsize
    put16(&mut b, 54, 56); // e_phentsize
    put16(&mut b, 56, 0); // e_phnum
    put16(&mut b, 58, 64); // e_shentsize
    put16(&mut b, 60, 4); // e_shnum
    put16(&mut b, 62, 3); // e_shstrndx
    b
}

#[test]
fn elf_comment_signatures_drive_assembler() {
    let cases: &[(&[u8], u16, &str)] = &[
        (b"GNU AS 2.42\0", 62, "GNU AS"),
        (b"GCC: (GNU) 13.2.0\0", 62, "GNU AS (inferred)"),
        (
            b"clang version 18.1.3\0",
            62,
            "LLVM / Clang 'as' (inferred)",
        ),
        (
            b"clang version 18.1.3 \"-integrated-as\"\0",
            62,
            "LLVM / Clang 'as'",
        ),
        (b"NASM - The Netwide Assembler\0", 62, "NASM"),
        (b"flat assembler version 1.73\0", 62, "FASM"),
        (b"Borland Turbo Assembler Version 4.1\0", 62, "TASM"),
        (b"MIPSpro Assembly Language Compiler\0", 8, "MIPSPro as"),
        (b"ARM assembler (armasm) 6.14\0", 40, "ARMASM"),
        (b"go asm (plan9)\0", 62, "Go asm"),
        (b"TForm1\0Borland Delphi\0", 62, ""),
    ];
    for &(comment, machine, expected) in cases {
        let db = formats::load(&elf_with_comment(comment, machine), None)
            .expect("synthetic ELF should load");
        if expected.is_empty() {
            assert_eq!(db.assembler, None, "{:?}", String::from_utf8_lossy(comment));
        } else {
            assert_eq!(
                db.assembler.as_deref(),
                Some(expected),
                "{:?} load_messages={:?}",
                String::from_utf8_lossy(comment),
                db.load_messages
            );
        }
    }
}

/// Minimal PE32+ with an optional Rich block (the entries named by
/// `rich_products`), a `.rdata` section holding `data`, and an optional
/// empty `.sxdata` section.
fn pe_with_evidence(data: &[u8], rich_products: &[u16], sxdata: bool) -> Vec<u8> {
    const PE_OFF: usize = 0xc0;
    const COFF_OFF: usize = PE_OFF + 4;
    const OPT_OFF: usize = COFF_OFF + 20;
    const OPT_SIZE: u16 = 240;
    const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
    const KEY: u32 = 0xb4f3_d2a3;
    let nsec: u16 = if sxdata { 2 } else { 1 };
    let mut b = vec![0u8; 0x400];
    if !rich_products.is_empty() {
        put32(&mut b, 0x80, 0x536e_6144u32 ^ KEY);
        for i in 1..4 {
            put32(&mut b, 0x80 + 4 * i, KEY);
        }
        let mut off = 0x90;
        for &p in rich_products {
            put32(&mut b, off, ((u32::from(p) << 16) | 28729) ^ KEY);
            put32(&mut b, off + 4, 5 ^ KEY);
            off += 8;
        }
        b[off..off + 4].copy_from_slice(b"Rich");
        put32(&mut b, off + 4, KEY);
    }
    b[0..2].copy_from_slice(b"MZ");
    put32(&mut b, 0x3c, PE_OFF as u32);
    b[PE_OFF..PE_OFF + 4].copy_from_slice(b"PE\0\0");
    put16(&mut b, COFF_OFF, 0x8664);
    put16(&mut b, COFF_OFF + 2, nsec);
    put16(&mut b, COFF_OFF + 16, OPT_SIZE);
    put16(&mut b, OPT_OFF, 0x20b);
    put64(&mut b, OPT_OFF + 24, 0x1_4000_0000);
    put32(&mut b, OPT_OFF + 108, 16);
    b[SEC_OFF..SEC_OFF + 8].copy_from_slice(b".rdata\0\0");
    put32(&mut b, SEC_OFF + 8, 0x100);
    put32(&mut b, SEC_OFF + 12, 0x1000);
    put32(&mut b, SEC_OFF + 16, 0x100);
    put32(&mut b, SEC_OFF + 20, 0x200);
    put32(&mut b, SEC_OFF + 36, 0x4000_0040);
    if sxdata {
        let s = SEC_OFF + 40;
        b[s..s + 8].copy_from_slice(b".sxdata\0");
        put32(&mut b, s + 8, 0x100);
        put32(&mut b, s + 12, 0x2000);
        put32(&mut b, s + 16, 0x100);
        put32(&mut b, s + 20, 0x300);
        put32(&mut b, s + 36, 0x4000_0040);
    }
    b[0x240..0x240 + data.len()].copy_from_slice(data);
    b
}

#[test]
fn pe_rich_and_sxdata_name_masm_and_masm_att_does_not() {
    let db = formats::load(
        &pe_with_evidence(b"", &[0x0103, 0x0102, 0x0105], false),
        None,
    )
    .expect("PE with Masm1400 Rich entry should load");
    assert_eq!(
        db.assembler.as_deref(),
        Some("MASM"),
        "{:?}",
        db.load_messages
    );

    let db = formats::load(
        &pe_with_evidence(b"Microsoft (R) C/C++ Optimizer\0", &[0x0102, 0x0105], true),
        None,
    )
    .expect("PE with .sxdata + MSVC should load");
    assert_eq!(
        db.assembler.as_deref(),
        Some("MASM"),
        "{:?}",
        db.load_messages
    );

    let db = formats::load(
        &pe_with_evidence(b"GCC: (GNU) 13-win32\0-masm=att\0", &[], false),
        None,
    )
    .expect("MinGW-style PE should load");
    assert_eq!(
        db.assembler.as_deref(),
        Some("GNU AS (inferred)"),
        "{:?}",
        db.load_messages
    );

    let db = formats::load(
        &pe_with_evidence(b"clang version 18.1.3 \"-integrated-as\"\0", &[], false),
        None,
    )
    .expect("clang PE should load");
    assert_eq!(
        db.assembler.as_deref(),
        Some("LLVM / Clang 'as'"),
        "{:?}",
        db.load_messages
    );
}

/// Minimal COFF object with one section carrying `data`.
fn coff_with_data(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    put16(&mut b, 0, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    put16(&mut b, 2, 1); // NumberOfSections
    put32(&mut b, 16, 0); // PointerToSymbolTable
    put32(&mut b, 20, 0); // NumberOfSymbols
    put16(&mut b, 22, 40); // SizeOfOptionalHeader
    b[20..28].copy_from_slice(b".rdata\0\0");
    put32(&mut b, 20 + 8, 0); // VirtualSize
    put32(&mut b, 20 + 16, data.len() as u32);
    put32(&mut b, 20 + 20, 0x80); // PointerToRawData
    put32(&mut b, 20 + 36, 0x4000_0040);
    b[0x80..0x80 + data.len()].copy_from_slice(data);
    b
}

#[test]
fn coff_banners_drive_assembler() {
    for (banner, expected) in [
        ("GNU AS 2.42\0".as_bytes(), Some("GNU AS")),
        (
            "Microsoft (R) Macro Assembler Version 14.38\0".as_bytes(),
            Some("MASM"),
        ),
        ("NASM - The Netwide Assembler\0".as_bytes(), Some("NASM")),
        ("flat assembler version 1.73\0".as_bytes(), Some("FASM")),
        (
            "Borland Turbo Assembler Version 4.1\0".as_bytes(),
            Some("TASM"),
        ),
        ("TForm1\0Borland Delphi\0".as_bytes(), None),
    ] {
        let db = formats::load(&coff_with_data(banner), Some("obj.o".into()))
            .expect("synthetic COFF should load");
        assert_eq!(
            db.assembler.as_deref(),
            expected,
            "{:?} load_messages={:?}",
            String::from_utf8_lossy(banner),
            db.load_messages
        );
    }
}
