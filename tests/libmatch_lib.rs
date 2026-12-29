//! LibMatch prototype recovery: `.siglist` `proto=`/`decl=`/`header=`,
//! debug/header priority, call-site evidence, and CLI smoke test.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use decompilation_craft::decompiler::abi::{
    EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT, EF_ARM_EABI_VER5, EF_MIPS_ABI_EABI32,
    EF_MIPS_ABI_EABI64, EF_MIPS_ABI_O32,
};
use decompilation_craft::model::{Database, Function, Instruction};
use decompilation_craft::signatures::{libmatch, prototypes, sigbin, to_libmatch_signatures};
use decompilation_craft::symbols::dwarf::DwarfFrameInfo;

fn func(addr: u64, name: &str, bytes: &[u8]) -> Function {
    Function {
        addr,
        end: addr + bytes.len() as u64,
        name: name.to_string(),
        instructions: vec![Instruction::new(addr, bytes.to_vec(), "nop", "")],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn db() -> Database {
    let mut db = Database::new("t", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.calling_convention = Some("System V AMD64 ABI".to_string());
    db
}

fn with_target(mut ins: Instruction, target: u64) -> Instruction {
    ins.target = Some(target);
    ins
}

fn elf_db(isa: &str, flags: Option<u32>) -> Database {
    let mut db = Database::new("t", isa);
    db.isa = isa.to_string();
    db.format = "elf".to_string();
    db.elf_abi_flags = flags;
    db
}

fn caller_with(addr: u64, name: &str, seq: &[(&str, &str, Option<u64>)]) -> Function {
    let mut caller = Function {
        addr,
        end: addr + seq.len() as u64 * 4,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    for (i, (m, o, target)) in seq.iter().enumerate() {
        let ins = Instruction::new(addr + i as u64 * 4, vec![0x90], m, o);
        caller
            .instructions
            .push(with_target(ins, target.unwrap_or(0)));
    }
    caller
}

fn caller_owned(addr: u64, name: &str, seq: &[(&str, String, Option<u64>)]) -> Function {
    let mut caller = Function {
        addr,
        end: addr + seq.len() as u64 * 4,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    for (i, (m, o, target)) in seq.iter().enumerate() {
        let ins = Instruction::new(addr + i as u64 * 4, vec![0x90], m, o);
        caller
            .instructions
            .push(with_target(ins, target.unwrap_or(0)));
    }
    caller
}

#[test]
fn siglist_proto_parses_and_applies_to_sub_only() {
    let text = r#"
# annotation syntax
pattern=55 48 89 E5 C3 name=strlen module=glibc proto="size_t strlen(const char *s)" header=<string.h>
pattern=90 90 90 90 name=helper module=test decl="int helper(int a)"
"#;
    let sigs = libmatch::parse_db(text).expect("parse siglist");
    assert_eq!(sigs.len(), 2);
    assert_eq!(
        sigs[0].prototype.as_deref(),
        Some("size_t strlen(const char *s)")
    );
    assert_eq!(sigs[0].header.as_deref(), Some("<string.h>"));
    assert_eq!(sigs[1].prototype.as_deref(), Some("int helper(int a)"));
    assert_eq!(sigs[1].header, None);

    let mut db = db();
    db.functions.push(func(
        0x401000,
        "sub_401000",
        &[0x55, 0x48, 0x89, 0xE5, 0xC3],
    ));
    db.functions.push(func(
        0x401020,
        "real_strlen",
        &[0x55, 0x48, 0x89, 0xE5, 0xC3],
    ));
    let msgs = libmatch::apply(&mut db, &sigs);
    assert_eq!(db.functions[0].name, "strlen");
    assert_eq!(
        db.functions[0].library,
        Some(("strlen".to_string(), "glibc".to_string()))
    );
    assert_eq!(db.functions[0].prototype, "size_t strlen(const char *s)");
    assert_eq!(
        db.recovered_prototypes.get(&0x401000).map(String::as_str),
        Some("size_t strlen(const char *s)")
    );
    assert!(
        msgs.iter()
            .any(|m| m == "[LibMatch] 401000: strlen (size_t strlen(const char *s)) <string.h>")
    );

    // Real symbol: renamed never, library set as before, prototype untouched.
    assert_eq!(db.functions[1].name, "real_strlen");
    assert_eq!(
        db.functions[1].library,
        Some(("strlen".to_string(), "glibc".to_string()))
    );
    assert!(db.functions[1].prototype.is_empty());
    assert!(!db.recovered_prototypes.contains_key(&0x401020));
}

#[test]
fn siglist_parser_edge_cases_line_numbers_comments_and_defaults() {
    let text = r#"
# full-line comment
pattern=90 name=one # trailing comment
pattern=90 90 name=two proto="int two(int a, int b) /* # */" header=<two.h> # tail
pattern=90 90 90 name=three # module omitted
pattern=90 90 90 90 name=four lang=swift conv=vectorcall proto="void four(void)"
"#;
    let sigs = libmatch::parse_db(text).expect("parse siglist");
    assert_eq!(sigs.len(), 4);
    assert_eq!(sigs[0].module, "unknown");
    assert_eq!(sigs[0].prototype, None);
    assert_eq!(
        sigs[1].prototype.as_deref(),
        Some("int two(int a, int b) /* # */")
    );
    assert_eq!(sigs[1].header.as_deref(), Some("<two.h>"));
    assert_eq!(sigs[1].module, "unknown");
    assert_eq!(sigs[2].module, "unknown");
    assert_eq!(sigs[3].lang, libmatch::SignatureLang::Swift);
    assert_eq!(
        sigs[3].calling_convention,
        libmatch::SignatureConv::Vectorcall
    );

    let err = libmatch::parse_db("pattern=90 name=ok\npattern=GG name=bad\n").unwrap_err();
    assert!(err.contains("siglist line 2"), "{err}");
    assert!(err.contains("GG"), "{err}");
    let err = libmatch::parse_db("\n\npattern= name=bad\n").unwrap_err();
    assert!(err.contains("siglist line 3"), "{err}");
    assert!(err.contains("empty pattern"), "{err}");
    let err =
        libmatch::parse_db("pattern=90 name=ok\npattern=90 name=\"unterminated\n").unwrap_err();
    assert!(err.contains("siglist line 2"), "{err}");
    assert!(err.contains("unterminated quote"), "{err}");
}

#[test]
fn libmatch_apply_reaches_aliases_and_prefers_exact_names() {
    let sigs = libmatch::parse_db(
        "pattern=90 90 name=primary module=lib\npattern=90 90 name=alias module=lib\n",
    )
    .unwrap();
    let mut db1 = db();
    db1.functions
        .push(func(0x401000, "sub_401000", &[0x90, 0x90]));
    db1.functions
        .push(func(0x402000, "sub_402000", &[0x90, 0x90]));
    let msgs = libmatch::apply(&mut db1, &sigs);
    assert_eq!(db1.functions[0].name, "primary");
    assert_eq!(db1.functions[1].name, "alias");
    assert_eq!(
        db1.functions[1].library,
        Some(("alias".to_string(), "lib".to_string()))
    );
    assert_eq!(msgs.len(), 2, "{msgs:?}");

    let mut db2 = db();
    db2.functions
        .push(func(0x401000, "sub_401000", &[0x90, 0x90]));
    db2.functions.push(func(0x402000, "primary", &[0x90, 0x90]));
    let msgs = libmatch::apply(&mut db2, &sigs);
    // `primary` is already taken, so the sub falls through to the alias.
    assert_eq!(db2.functions[0].name, "alias");
    assert_eq!(db2.functions[1].name, "primary");
    assert_eq!(
        db2.functions[1].library,
        Some(("primary".to_string(), "lib".to_string()))
    );
    assert_eq!(msgs.len(), 1, "{msgs:?}");

    let mut db3 = db();
    db3.functions
        .push(func(0x401000, "sub_401000", &[0x90, 0x90]));
    db3.functions.push(func(0x402000, "alias", &[0x90, 0x90]));
    libmatch::apply(&mut db3, &sigs);
    // The named function prefers its exact-name (alias) signature over
    // the earlier primary signature with the same pattern.
    assert_eq!(db3.functions[0].name, "primary");
    assert_eq!(db3.functions[1].name, "alias");
    assert_eq!(
        db3.functions[1].library,
        Some(("alias".to_string(), "lib".to_string()))
    );
}

#[test]
fn debug_prototype_beats_libmatch_prototype() {
    let sigs = libmatch::parse_db(
        "pattern=55 48 89 E5 C3 name=strlen module=glibc proto=\"size_t strlen(const char *s)\"\n",
    )
    .unwrap();
    let mut db = db();
    let mut f = func(0x401000, "my_strlen", &[0x55, 0x48, 0x89, 0xE5, 0xC3]);
    f.prototype = "size_t my_strlen(const char *debug_s)".to_string();
    f.debug_locals
        .push("[STABS] size_t my_strlen(const char *debug_s)".to_string());
    db.dwarf_frame.insert(
        0x401000,
        DwarfFrameInfo {
            params: vec![("debug_s".to_string(), "reg:rdi".to_string())],
            locals: Vec::new(),
            var_types: Vec::new(),
            frame_base: None,
        },
    );
    db.functions.push(f);

    let msgs = libmatch::apply(&mut db, &sigs);
    assert_eq!(db.functions[0].name, "my_strlen");
    assert_eq!(
        db.functions[0].prototype,
        "size_t my_strlen(const char *debug_s)"
    );
    assert!(!db.recovered_prototypes.contains_key(&0x401000));
    assert!(msgs.iter().all(|m| !m.contains("size_t strlen")));
    assert!(prototypes::apply(&mut db).is_empty());
    assert_eq!(
        db.functions[0].prototype,
        "size_t my_strlen(const char *debug_s)"
    );
}

#[test]
fn call_sites_infer_two_args_and_reject_conflicts() {
    let mut db = db();
    // Callee called twice with consistent rdi/rsi setup and RAX used.
    db.functions.push(func(0x401200, "sub_401200", &[0xC3]));
    // Unnamed callee with conflicting arg counts (1 vs 2).
    db.functions.push(func(0x401300, "sub_401300", &[0xC3]));
    // Named import stub: builtin catalogue wins over call-site types.
    db.functions.push(func(0x401400, "strlen", &[0xC3]));

    let mut caller = Function {
        addr: 0x401000,
        end: 0x401100,
        name: "caller".to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: "int caller()".to_string(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut push = |addr: u64, m: &str, o: &str, target: Option<u64>| {
        caller.instructions.push(with_target(
            Instruction::new(addr, vec![0x90], m, o),
            target.unwrap_or(0),
        ));
    };
    push(0x401000, "mov", "[rbp-8], rdi", None);
    push(0x401004, "mov", "rax, [rbp-8]", None);
    push(0x401008, "mov", "rdi, rax", None);
    push(0x40100B, "mov", "rsi, rcx", None);
    push(0x40100E, "call", "sub_401200", Some(0x401200));
    push(0x401013, "mov", "[rbp-0x10], rax", None);

    push(0x401020, "mov", "rdi, rax", None);
    push(0x401023, "mov", "rsi, rdx", None);
    push(0x401026, "call", "sub_401200", Some(0x401200));
    push(0x40102B, "mov", "[rbp-0x18], rax", None);

    push(0x401040, "mov", "rdi, rax", None);
    push(0x401043, "call", "sub_401300", Some(0x401300));
    push(0x401048, "mov", "[rbp-0x20], rax", None);

    push(0x401050, "mov", "rdi, rax", None);
    push(0x401053, "mov", "rsi, rdx", None);
    push(0x401056, "call", "sub_401300", Some(0x401300));
    push(0x40105B, "mov", "[rbp-0x28], rax", None);

    push(0x401060, "mov", "rdi, rax", None);
    push(0x401063, "call", "strlen", Some(0x401400));
    push(0x401068, "mov", "[rbp-0x30], rax", None);
    db.functions.push(caller);

    let msgs = prototypes::apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(
        db.functions[0].prototype,
        "int sub_401200(__int64 arg1, __int64 arg2)"
    );
    assert_eq!(
        db.recovered_prototypes.get(&0x401200).map(String::as_str),
        Some("int sub_401200(__int64 arg1, __int64 arg2)")
    );
    // Conflicting call sites stay generic.
    assert!(db.functions[1].prototype.is_empty());
    assert!(!db.recovered_prototypes.contains_key(&0x401300));
    // Catalogue declaration for library name.
    assert_eq!(db.functions[2].prototype, "size_t strlen(const char *s)");
}

fn bin_path() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent()
        && let Some(profile) = deps.parent()
    {
        return profile.join("decompilation-craft");
    }
    exe
}

fn run(args: &[&str]) -> Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("run binary")
}

const SAMPLE_C: &str = r#"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    const char *s = argc > 1 ? argv[1] : "hello";
    size_t n = strlen(s);
    char *buf = malloc(n + 1);
    memcpy(buf, s, n + 1);
    puts(buf);
    printf("%zu %d\n", n, strcmp(s, "hello"));
    free(buf);
    return 0;
}
"#;

#[test]
fn cli_libmatch_shows_typed_calls_without_overriding_dwarf() {
    if !Command::new("gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let bin = common::unique_temp_path_named("libmatch_sample");
    let src = PathBuf::from(format!("{}.c", bin.display()));
    fs::write(&src, SAMPLE_C).unwrap();
    let built = Command::new("gcc")
        .args(["-O0", "-g", "-no-pie", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("gcc");
    let _ = fs::remove_file(&src);
    assert!(built.status.success(), "gcc failed: {:?}", built.stderr);

    let siglist = common::unique_temp_path_with_extension("sample.siglist");
    fs::write(
        &siglist,
        r#"
# main's prologue: must not override its DWARF prototype.
pattern=F30F1EFA554889E54883EC?? name=main module=glibc proto="int main(void)"
"#,
    )
    .unwrap();

    let out = run(&[
        "--dump-pseudocode",
        bin.to_str().unwrap(),
        "--libmatch",
        siglist.to_str().unwrap(),
    ]);
    let s = String::from_utf8_lossy(&out.stdout);
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "CLI failed:\n{e}");
    assert!(e.contains("[PROTOTYPE]"), "missing prototype summary:\n{e}");
    assert!(
        s.contains("size_t strlen(const char *s)"),
        "missing strlen prototype:\n{s}"
    );
    assert!(
        s.contains("int printf(const char *format, ...)"),
        "missing printf prototype:\n{s}"
    );
    assert!(
        !s.contains("__fastcall strlen") && !s.contains("__fastcall printf"),
        "SysV ELF prototypes kept the lifter's __fastcall:\n{s}"
    );
    assert!(
        s.contains("int __cdecl main(int argc, char **argv, char **envp)"),
        "DWARF main prototype was overridden:\n{s}"
    );
    assert!(
        s.contains("strlen(") && s.contains("printf("),
        "missing typed calls:\n{s}"
    );

    let _ = fs::remove_file(&bin);
    let _ = fs::remove_file(&siglist);
}

#[test]
fn lang_and_conv_parsing_is_case_insensitive_and_validated() {
    let text = r#"
pattern=90 name=old_style module=libc
pattern=90 name=cpp_fn module=stdc++ lang=CPP conv=SysV64
pattern=90 name=win_fn module=user32 lang=DELPHI conv=STDCALL
pattern=90 name=go_fn module=runtime lang=Go conv=Unknown
"#;
    let sigs = libmatch::parse_db(text).unwrap();
    assert_eq!(sigs[0].lang, libmatch::SignatureLang::C);
    assert_eq!(sigs[0].calling_convention, libmatch::SignatureConv::Unknown);
    assert_eq!(sigs[1].lang, libmatch::SignatureLang::Cpp);
    assert_eq!(sigs[1].calling_convention, libmatch::SignatureConv::Sysv64);
    assert_eq!(sigs[2].lang, libmatch::SignatureLang::Delphi);
    assert_eq!(sigs[2].calling_convention, libmatch::SignatureConv::Stdcall);
    assert_eq!(sigs[3].lang, libmatch::SignatureLang::Go);

    for lang in [
        "c", "cpp", "pascal", "delphi", "rust", "go", "objc", "swift", "csharp", "java", "unknown",
    ] {
        assert!(libmatch::SignatureLang::parse(lang).is_some(), "{lang}");
        let line = format!("pattern=90 name=f module=m lang={}\n", lang.to_uppercase());
        assert_eq!(libmatch::parse_db(&line).unwrap()[0].lang.as_str(), lang);
    }
    for conv in [
        "cdecl",
        "stdcall",
        "fastcall",
        "thiscall",
        "sysv",
        "sysv64",
        "ms64",
        "pascal",
        "vectorcall",
        "unknown",
    ] {
        let line = format!("pattern=90 name=f module=m conv={}\n", conv.to_uppercase());
        assert_eq!(
            libmatch::parse_db(&line).unwrap()[0]
                .calling_convention
                .as_str(),
            conv
        );
    }
    let err = libmatch::parse_db("pattern=90 name=f module=m lang=klingon").unwrap_err();
    assert!(err.contains("invalid lang=klingon"), "{err}");
    let err = libmatch::parse_db("pattern=90 name=f module=m conv=registerx").unwrap_err();
    assert!(err.contains("invalid conv=registerx"), "{err}");
}

#[test]
fn sigbin_conversion_tags_from_name_and_dedupes_aliases() {
    let header = sigbin::SigHeader {
        version: 8,
        arch: 0,
        file_types: 0x800,
        os_types: 0,
        app_types: 0,
        features: 0,
        old_n_functions: 0,
        crc16: 0,
        ctype: [0; 12],
        ctypes_crc16: 0,
        n_functions: Some(1),
        pattern_size: 32,
        unknown_v10: None,
        library_name: "libc".to_string(),
    };
    let pattern = sigbin::SigPattern {
        name: "?f@C@@QAEXXZ".to_string(),
        bytes: vec![0x90],
        mask: vec![0],
        crc_len: 0,
        crc16: 0,
        function_len: 1,
        name_offset: 0,
        name_flags: 0,
        is_local: false,
        aliases: vec![
            "?f@C@@QAEXXZ".to_string(),
            "@fast@4".to_string(),
            "-[Widget draw:]".to_string(),
        ],
        tail_bytes: Vec::new(),
        references: Vec::new(),
    };
    let file = sigbin::SigFile {
        header,
        patterns: vec![pattern],
        trailing_bytes: 0,
    };
    let sigs = to_libmatch_signatures(&file);
    assert_eq!(sigs.len(), 3, "{sigs:?}");
    assert_eq!(sigs[0].lang, libmatch::SignatureLang::Cpp);
    assert_eq!(
        sigs[0].calling_convention,
        libmatch::SignatureConv::Thiscall
    );
    assert_eq!(sigs[1].name, "@fast@4");
    assert_eq!(
        sigs[1].calling_convention,
        libmatch::SignatureConv::Fastcall
    );
    assert_eq!(sigs[2].name, "-[Widget draw:]");
    assert_eq!(sigs[2].lang, libmatch::SignatureLang::Objc);
    assert_eq!(sigs[2].calling_convention, libmatch::SignatureConv::Unknown);
    assert!(sigs.iter().all(|s| s.module == "libc"));
}

#[test]
fn builtin_lang_tagging_and_context_conventions() {
    assert_eq!(
        libmatch::lang_for_name("_Z6strlenPKc"),
        libmatch::SignatureLang::Cpp
    );
    assert_eq!(
        libmatch::lang_for_name("?foo@@YAHH@Z"),
        libmatch::SignatureLang::Cpp
    );
    assert_eq!(
        libmatch::lang_for_name("System.TObject.Free"),
        libmatch::SignatureLang::Delphi
    );
    assert_eq!(
        libmatch::lang_for_name("TForm1@ButtonClick"),
        libmatch::SignatureLang::Delphi
    );
    assert_eq!(
        libmatch::lang_for_name("_go_build_main"),
        libmatch::SignatureLang::Go
    );
    assert_eq!(
        libmatch::lang_for_name("runtime.printlock"),
        libmatch::SignatureLang::Go
    );
    assert_eq!(
        libmatch::lang_for_name("rust_begin_unwind"),
        libmatch::SignatureLang::Rust
    );
    assert_eq!(
        libmatch::lang_for_name("core::fmt::write"),
        libmatch::SignatureLang::Rust
    );
    assert_eq!(
        libmatch::lang_for_name("strlen"),
        libmatch::SignatureLang::C
    );
    assert_eq!(
        libmatch::lang_for_name("-[Widget draw:]"),
        libmatch::SignatureLang::Objc
    );
    assert_eq!(
        libmatch::lang_for_name("$s4main3runyyF"),
        libmatch::SignatureLang::Swift
    );
    assert_eq!(
        libmatch::lang_for_name("Java_pkg_Foo_bar"),
        libmatch::SignatureLang::Java
    );
    assert_eq!(
        libmatch::lang_for_name("_RNvNtCs1234_foo"),
        libmatch::SignatureLang::Rust
    );
    for (tag, lang) in [
        ("c++", libmatch::SignatureLang::Cpp),
        ("cxx", libmatch::SignatureLang::Cpp),
        ("golang", libmatch::SignatureLang::Go),
        ("objective-c", libmatch::SignatureLang::Objc),
        ("obj-c", libmatch::SignatureLang::Objc),
        ("c#", libmatch::SignatureLang::Csharp),
        ("cs", libmatch::SignatureLang::Csharp),
    ] {
        assert_eq!(libmatch::SignatureLang::parse(tag), Some(lang), "{tag}");
    }
    for (tag, conv) in [
        ("register", libmatch::SignatureConv::Pascal),
        ("win64", libmatch::SignatureConv::Ms64),
        ("sysv_amd64", libmatch::SignatureConv::Sysv64),
    ] {
        assert_eq!(libmatch::SignatureConv::parse(tag), Some(conv), "{tag}");
    }

    assert_eq!(
        libmatch::conv_for_name("_Helper@8"),
        libmatch::SignatureConv::Stdcall
    );
    assert_eq!(
        libmatch::conv_for_name("@Helper@8"),
        libmatch::SignatureConv::Fastcall
    );
    assert_eq!(
        libmatch::conv_for_name("?f@C@@QAEXXZ"),
        libmatch::SignatureConv::Thiscall
    );

    let builtins = libmatch::builtin_signatures();
    assert!(builtins.iter().any(|s| s.name == "strlen"
        && s.prototype.as_deref() == Some("size_t strlen(const char *s)")
        && s.lang == libmatch::SignatureLang::C
        && s.calling_convention == libmatch::SignatureConv::Unknown));
    assert_eq!(
        prototypes::conv_for_db(&db()),
        libmatch::SignatureConv::Sysv64
    );
    let mut pe = db();
    pe.format = "pe".to_string();
    pe.calling_convention = Some("Microsoft x64".to_string());
    assert_eq!(prototypes::conv_for_db(&pe), libmatch::SignatureConv::Ms64);
    let mut arm_elf = elf_db("aarch64", None);
    arm_elf.calling_convention = Some("AAPCS64".to_string());
    assert_eq!(
        prototypes::conv_for_db(&arm_elf),
        libmatch::SignatureConv::Unknown
    );
    let mut arm_pe = elf_db("aarch64", None);
    arm_pe.format = "pe".to_string();
    arm_pe.calling_convention = Some("AAPCS64".to_string());
    assert_eq!(
        prototypes::conv_for_db(&arm_pe),
        libmatch::SignatureConv::Unknown
    );
}

#[test]
fn aarch64_call_sites_infer_x_and_w_registers_and_void() {
    let mut db = elf_db("aarch64", None);
    db.functions
        .push(func(0x411000, "sub_a64", &[0xC0, 0x03, 0x5F, 0xD6]));
    db.functions
        .push(func(0x412000, "sub_a64_void", &[0xC0, 0x03, 0x5F, 0xD6]));
    db.functions
        .push(func(0x413000, "sub_a64_w", &[0xC0, 0x03, 0x5F, 0xD6]));
    let caller = caller_with(
        0x401000,
        "caller",
        &[
            ("mov", "x0, x20", None),
            ("mov", "x1, x21", None),
            ("call", "sub_a64", Some(0x411000)),
            ("str", "x0, [sp, #8]", None),
            ("mov", "x0, x22", None),
            ("mov", "x1, x23", None),
            ("call", "sub_a64", Some(0x411000)),
            ("str", "x0, [sp, #16]", None),
            ("mov", "x0, #42", None),
            ("mov", "x1, #43", None),
            ("call", "sub_a64_void", Some(0x412000)),
            ("mov", "x0, #0", None),
            ("mov", "x0, #44", None),
            ("mov", "x1, #45", None),
            ("call", "sub_a64_void", Some(0x412000)),
            ("mov", "x0, #0", None),
            ("mov", "w0, #1", None),
            ("mov", "w1, #2", None),
            ("call", "sub_a64_w", Some(0x413000)),
            ("mov", "w0, #3", None),
            ("mov", "w0, #4", None),
            ("mov", "w1, #5", None),
            ("call", "sub_a64_w", Some(0x413000)),
            ("mov", "w0, #6", None),
        ],
    );
    db.functions.push(caller);

    let msgs = prototypes::apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(
        db.functions[0].prototype,
        "int sub_a64(__int64 arg1, __int64 arg2)"
    );
    assert_eq!(
        db.functions[1].prototype,
        "void sub_a64_void(__int64 arg1, __int64 arg2)"
    );
    assert_eq!(
        db.functions[2].prototype,
        "void sub_a64_w(int arg1, int arg2)"
    );
    assert_eq!(
        db.recovered_signature_meta.get(&0x411000),
        Some(&("c".to_string(), "unknown".to_string()))
    );
}

#[test]
fn arm_hard_and_soft_call_sites_infer_r0_to_r3() {
    for flags in [
        EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD,
        EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT,
    ] {
        let mut db = elf_db("aarch32", Some(flags));
        db.functions
            .push(func(0x414000, "sub_arm", &[0x1E, 0xFF, 0x2F, 0xE1]));
        db.functions
            .push(func(0x414100, "sub_arm_void", &[0x1E, 0xFF, 0x2F, 0xE1]));
        let caller = caller_with(
            0x401000,
            "caller",
            &[
                ("mov", "r0, r4", None),
                ("mov", "r1, r5", None),
                ("call", "sub_arm", Some(0x414000)),
                ("str", "r0, [sp]", None),
                ("mov", "r0, r6", None),
                ("mov", "r1, r7", None),
                ("call", "sub_arm", Some(0x414000)),
                ("str", "r0, [sp, #4]", None),
                ("mov", "r0, #1", None),
                ("mov", "r1, #2", None),
                ("call", "sub_arm_void", Some(0x414100)),
                ("mov", "r0, #0", None),
                ("mov", "r0, #3", None),
                ("mov", "r1, #4", None),
                ("call", "sub_arm_void", Some(0x414100)),
                ("mov", "r0, #0", None),
            ],
        );
        db.functions.push(caller);
        prototypes::apply(&mut db);
        assert_eq!(
            db.functions[0].prototype, "int sub_arm(int arg1, int arg2)",
            "flags {flags:#x}"
        );
        assert_eq!(
            db.functions[1].prototype, "void sub_arm_void(int arg1, int arg2)",
            "flags {flags:#x}"
        );
    }
}

#[test]
fn mips_o32_n32_n64_call_sites_infer_a_registers_and_void() {
    let mut o32 = elf_db("mips", Some(EF_MIPS_ABI_O32));
    o32.functions
        .push(func(0x415000, "sub_mips", &[0x08, 0x00, 0xE0, 0x03]));
    o32.functions
        .push(func(0x415100, "sub_mips_void", &[0x08, 0x00, 0xE0, 0x03]));
    let caller = caller_with(
        0x401000,
        "caller",
        &[
            ("move", "$a0, $s0", None),
            ("move", "$a1, $s1", None),
            ("call", "sub_mips", Some(0x415000)),
            ("sw", "$v0, 0($sp)", None),
            ("move", "$a0, $s2", None),
            ("move", "$a1, $s3", None),
            ("call", "sub_mips", Some(0x415000)),
            ("sw", "$v0, 4($sp)", None),
            ("move", "$a0, $s0", None),
            ("move", "$a1, $s1", None),
            ("call", "sub_mips_void", Some(0x415100)),
            ("move", "$v0, $zero", None),
            ("move", "$a0, $s2", None),
            ("move", "$a1, $s3", None),
            ("call", "sub_mips_void", Some(0x415100)),
            ("move", "$v0, $zero", None),
        ],
    );
    o32.functions.push(caller);
    prototypes::apply(&mut o32);
    assert_eq!(
        o32.functions[0].prototype,
        "int sub_mips(int arg1, int arg2)"
    );
    assert_eq!(
        o32.functions[1].prototype,
        "void sub_mips_void(int arg1, int arg2)"
    );

    let mut n32 = elf_db("mips", Some(EF_MIPS_ABI_EABI32));
    n32.functions
        .push(func(0x416000, "sub_n32", &[0x08, 0x00, 0xE0, 0x03]));
    let mut seq = vec![
        ("move", "$a0, $s0".to_string(), None),
        ("move", "$a1, $s1".to_string(), None),
        ("move", "$a2, $s2".to_string(), None),
        ("move", "$a3, $s3".to_string(), None),
        ("move", "$a4, $s4".to_string(), None),
        ("call", "sub_n32".to_string(), Some(0x416000)),
        ("sw", "$v0, 0($sp)".to_string(), None),
    ];
    seq.extend([
        ("move", "$a0, $s5".to_string(), None),
        ("move", "$a1, $s6".to_string(), None),
        ("move", "$a2, $s7".to_string(), None),
        ("move", "$a3, $t0".to_string(), None),
        ("move", "$a4, $t1".to_string(), None),
        ("call", "sub_n32".to_string(), Some(0x416000)),
        ("sw", "$v0, 4($sp)".to_string(), None),
    ]);
    n32.functions.push(caller_owned(0x401000, "caller", &seq));
    prototypes::apply(&mut n32);
    assert_eq!(
        n32.functions[0].prototype,
        "int sub_n32(int arg1, int arg2, int arg3, int arg4, int arg5)"
    );

    let mut n64 = elf_db("mips", Some(EF_MIPS_ABI_EABI64));
    n64.functions
        .push(func(0x417000, "sub_n64", &[0x08, 0x00, 0xE0, 0x03]));
    let mut seq = Vec::new();
    for i in 0..8 {
        seq.push(("move", format!("$a{i}, $s{i}"), None));
    }
    seq.push(("call", "sub_n64".to_string(), Some(0x417000)));
    seq.push(("sw", "$v0, 0($sp)".to_string(), None));
    for i in 0..8 {
        seq.push(("move", format!("$a{i}, $s{i}"), None));
    }
    seq.push(("call", "sub_n64".to_string(), Some(0x417000)));
    seq.push(("sw", "$v0, 4($sp)".to_string(), None));
    n64.functions.push(caller_owned(0x401000, "caller", &seq));
    prototypes::apply(&mut n64);
    assert_eq!(
        n64.functions[0].prototype,
        "int sub_n64(__int64 arg1, __int64 arg2, __int64 arg3, __int64 arg4, __int64 arg5, __int64 arg6, __int64 arg7, __int64 arg8)"
    );
}

#[test]
fn riscv_and_ppc_call_sites_follow_abi_rules() {
    let mut rv = elf_db("rv64", None);
    rv.functions
        .push(func(0x418000, "sub_rv", &[0x67, 0x80, 0x00, 0x00]));
    rv.functions
        .push(func(0x419000, "sub_rv_void", &[0x67, 0x80, 0x00, 0x00]));
    let caller = caller_with(
        0x401000,
        "caller",
        &[
            ("mv", "a0, s0", None),
            ("mv", "a1, s1", None),
            ("call", "sub_rv", Some(0x418000)),
            ("sd", "a0, 0(sp)", None),
            ("mv", "a0, s2", None),
            ("mv", "a1, s3", None),
            ("call", "sub_rv", Some(0x418000)),
            ("sd", "a0, 8(sp)", None),
            ("mv", "a0, zero", None),
            ("mv", "a1, zero", None),
            ("call", "sub_rv_void", Some(0x419000)),
            ("mv", "a0, zero", None),
            ("mv", "a0, zero", None),
            ("mv", "a1, zero", None),
            ("call", "sub_rv_void", Some(0x419000)),
            ("mv", "a0, zero", None),
        ],
    );
    rv.functions.push(caller);
    prototypes::apply(&mut rv);
    assert_eq!(
        rv.functions[0].prototype,
        "int sub_rv(__int64 arg1, __int64 arg2)"
    );
    assert_eq!(
        rv.functions[1].prototype,
        "void sub_rv_void(__int64 arg1, __int64 arg2)"
    );

    let mut rv32 = elf_db("rv32", None);
    rv32.functions
        .push(func(0x41A000, "sub_rv32", &[0x67, 0x80, 0x00, 0x00]));
    let caller = caller_with(
        0x401000,
        "caller",
        &[
            ("mv", "a0, s0", None),
            ("mv", "a1, s1", None),
            ("call", "sub_rv32", Some(0x41A000)),
            ("sw", "a0, 0(sp)", None),
            ("mv", "a0, s2", None),
            ("mv", "a1, s3", None),
            ("call", "sub_rv32", Some(0x41A000)),
            ("sw", "a0, 4(sp)", None),
        ],
    );
    rv32.functions.push(caller);
    prototypes::apply(&mut rv32);
    assert_eq!(
        rv32.functions[0].prototype,
        "int sub_rv32(int arg1, int arg2)"
    );

    let mut ppc = elf_db("ppc64le", None);
    ppc.functions
        .push(func(0x41B000, "sub_ppc", &[0x20, 0x00, 0x80, 0x4E]));
    let caller = caller_with(
        0x401000,
        "caller",
        &[
            ("mr", "r3, r4", None),
            ("mr", "r4, r5", None),
            ("call", "sub_ppc", Some(0x41B000)),
            ("std", "r3, 0(r1)", None),
            ("mr", "r3, r6", None),
            ("mr", "r4, r7", None),
            ("call", "sub_ppc", Some(0x41B000)),
            ("std", "r3, 8(r1)", None),
        ],
    );
    ppc.functions.push(caller);
    prototypes::apply(&mut ppc);
    assert_eq!(
        ppc.functions[0].prototype,
        "int sub_ppc(__int64 arg1, __int64 arg2)"
    );
}

#[test]
fn pe_ms64_call_sites_infer_two_args() {
    let mut db = Database::new("pe", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "pe".to_string();
    db.calling_convention = Some("Microsoft x64".to_string());
    db.functions.push(func(0x402000, "sub_402000", &[0xC3]));

    let mut caller = Function {
        addr: 0x401000,
        end: 0x401080,
        name: "win_main".to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: "int win_main()".to_string(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut push = |addr: u64, m: &str, o: &str, target: Option<u64>| {
        caller.instructions.push(with_target(
            Instruction::new(addr, vec![0x90], m, o),
            target.unwrap_or(0),
        ));
    };
    push(0x401000, "mov", "ecx, [rbp-8]", None);
    push(0x401004, "mov", "edx, 1", None);
    push(0x401007, "call", "sub_402000", Some(0x402000));
    push(0x40100C, "mov", "[rbp-0x10], eax", None);
    push(0x401010, "mov", "ecx, eax", None);
    push(0x401012, "mov", "edx, 2", None);
    push(0x401015, "call", "sub_402000", Some(0x402000));
    push(0x40101A, "mov", "[rbp-0x18], eax", None);
    db.functions.push(caller);

    let msgs = prototypes::apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(
        db.functions[0].prototype,
        "int sub_402000(int arg1, int arg2)"
    );
    assert_eq!(
        db.recovered_signature_meta.get(&0x402000),
        Some(&("c".to_string(), "ms64".to_string()))
    );
}

#[test]
fn i386_stdcall_stack_call_sites_with_ret_imm() {
    let mut db = Database::new("pe32", "i386");
    db.isa = "i386".to_string();
    db.format = "pe".to_string();
    db.calling_convention = Some("x86 cdecl/fastcall (Windows)".to_string());
    let mut callee = func(0x403000, "_Helper@8", &[0xC2, 0x08, 0x00]);
    callee.instructions = vec![Instruction::new(
        0x403000,
        vec![0xC2, 0x08, 0x00],
        "ret",
        "8",
    )];
    db.functions.push(callee);

    let mut caller = Function {
        addr: 0x401000,
        end: 0x401080,
        name: "win_main".to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: "int win_main()".to_string(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut push = |addr: u64, m: &str, o: &str, target: Option<u64>| {
        caller.instructions.push(with_target(
            Instruction::new(addr, vec![0x90], m, o),
            target.unwrap_or(0),
        ));
    };
    push(0x401000, "push", "eax", None);
    push(0x401001, "push", "ecx", None);
    push(0x401002, "call", "_Helper@8", Some(0x403000));
    push(0x401007, "add", "esp, 8", None);
    push(0x40100A, "push", "edx", None);
    push(0x40100B, "push", "ebx", None);
    push(0x40100C, "call", "_Helper@8", Some(0x403000));
    push(0x401011, "add", "esp, 8", None);
    db.functions.push(caller);

    let msgs = prototypes::apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(
        db.functions[0].prototype,
        "void _Helper@8(int arg1, int arg2)"
    );
    assert_eq!(
        db.recovered_signature_meta.get(&0x403000),
        Some(&("c".to_string(), "stdcall".to_string()))
    );
}

#[test]
fn i386_fastcall_thiscall_pascal_call_site_inference() {
    let mut db = Database::new("pe32", "i386");
    db.isa = "i386".to_string();
    db.format = "pe".to_string();
    db.calling_convention = Some("x86 cdecl/fastcall (Windows)".to_string());
    db.functions.push(func(0x405000, "@Fast@8", &[0xC3]));
    db.functions.push(func(0x406000, "?f@C@@QAEXXZ", &[0xC3]));
    db.functions
        .push(func(0x407000, "System.TObject.Free", &[0xC3]));
    let caller = caller_with(
        0x401000,
        "win_caller",
        &[
            ("mov", "ecx, eax", None),
            ("mov", "edx, 1", None),
            ("call", "@Fast@8", Some(0x405000)),
            ("mov", "[ebp-0x10], eax", None),
            ("mov", "ecx, ebx", None),
            ("mov", "edx, 2", None),
            ("call", "@Fast@8", Some(0x405000)),
            ("mov", "[ebp-0x18], eax", None),
            ("push", "eax", None),
            ("mov", "ecx, ebx", None),
            ("call", "?f@C@@QAEXXZ", Some(0x406000)),
            ("mov", "[ebp-0x20], eax", None),
            ("push", "ebx", None),
            ("mov", "ecx, edx", None),
            ("call", "?f@C@@QAEXXZ", Some(0x406000)),
            ("mov", "[ebp-0x28], eax", None),
            ("mov", "eax, 1", None),
            ("mov", "edx, 2", None),
            ("call", "System.TObject.Free", Some(0x407000)),
            ("mov", "[ebp-0x30], eax", None),
            ("mov", "eax, 3", None),
            ("mov", "edx, 4", None),
            ("call", "System.TObject.Free", Some(0x407000)),
            ("mov", "[ebp-0x38], eax", None),
        ],
    );
    db.functions.push(caller);

    let msgs = prototypes::apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(db.functions[0].prototype, "int @Fast@8(int arg1, int arg2)");
    assert_eq!(
        db.recovered_signature_meta.get(&0x405000),
        Some(&("c".to_string(), "fastcall".to_string()))
    );
    assert_eq!(
        db.functions[1].prototype,
        "int ?f@C@@QAEXXZ(int arg1, int arg2)"
    );
    assert_eq!(
        db.recovered_signature_meta.get(&0x406000),
        Some(&("cpp".to_string(), "thiscall".to_string()))
    );
    assert_eq!(
        db.functions[2].prototype,
        "int System.TObject.Free(int arg1, int arg2)"
    );
    assert_eq!(
        db.recovered_signature_meta.get(&0x407000),
        Some(&("delphi".to_string(), "pascal".to_string()))
    );
}

#[test]
fn i386_stdcall_without_ret_imm_requires_three_sites() {
    let make_db = |sites: usize| -> Database {
        let mut db = Database::new("pe32", "i386");
        db.isa = "i386".to_string();
        db.format = "pe".to_string();
        db.calling_convention = Some("x86 cdecl/fastcall (Windows)".to_string());
        db.functions.push(func(0x404000, "_NoRet@8", &[0xC3]));
        let mut caller = caller_with(0x401000, "win_caller", &[]);
        let mut addr = 0x401000u64;
        for _ in 0..sites {
            for (m, o) in [("push", "eax"), ("push", "ecx")] {
                caller
                    .instructions
                    .push(Instruction::new(addr, vec![0x90], m, o));
                addr += 4;
            }
            let mut call = Instruction::new(addr, vec![0x90], "call", "_NoRet@8");
            call.target = Some(0x404000);
            caller.instructions.push(call);
            addr += 4;
            caller
                .instructions
                .push(Instruction::new(addr, vec![0x90], "add", "esp, 8"));
            addr += 4;
            caller
                .instructions
                .push(Instruction::new(addr, vec![0x90], "mov", "[ebp-0x10], eax"));
            addr += 4;
        }
        caller.end = addr;
        db.functions.push(caller);
        db
    };

    let mut two = make_db(2);
    let msgs = prototypes::apply(&mut two);
    assert!(msgs.is_empty(), "{msgs:?}");
    assert!(two.functions[0].prototype.is_empty());
    assert!(!two.recovered_prototypes.contains_key(&0x404000));

    let mut three = make_db(3);
    let msgs = prototypes::apply(&mut three);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(
        three.functions[0].prototype,
        "int _NoRet@8(int arg1, int arg2)"
    );
    assert_eq!(
        three.recovered_signature_meta.get(&0x404000),
        Some(&("c".to_string(), "stdcall".to_string()))
    );
}

#[test]
fn explicit_siglist_conv_overrides_name_decoration() {
    let sigs = libmatch::parse_db("pattern=90 name=@Explicit@8 module=m conv=cdecl\n").unwrap();
    let mut db = Database::new("pe32", "i386");
    db.isa = "i386".to_string();
    db.format = "pe".to_string();
    db.calling_convention = Some("x86 cdecl/fastcall (Windows)".to_string());
    db.functions.push(func(0x408000, "sub_408000", &[0x90]));
    libmatch::apply(&mut db, &sigs);
    assert_eq!(db.functions[0].name, "@Explicit@8");
    assert_eq!(
        db.recovered_signature_meta.get(&0x408000),
        Some(&("c".to_string(), "cdecl".to_string()))
    );
    let caller = caller_with(
        0x401000,
        "win_caller",
        &[
            ("push", "eax", None),
            ("push", "ecx", None),
            ("call", "@Explicit@8", Some(0x408000)),
            ("mov", "[ebp-0x10], eax", None),
            ("push", "edx", None),
            ("push", "ebx", None),
            ("call", "@Explicit@8", Some(0x408000)),
            ("mov", "[ebp-0x18], eax", None),
        ],
    );
    db.functions.push(caller);
    let msgs = prototypes::apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("[PROTOTYPE]")), "{msgs:?}");
    assert_eq!(
        db.functions[0].prototype,
        "int @Explicit@8(int arg1, int arg2)"
    );
    assert_eq!(
        db.recovered_signature_meta.get(&0x408000),
        Some(&("c".to_string(), "cdecl".to_string()))
    );
}

#[test]
fn convention_qualifiers_and_adoption_remove_stale_fastcall() {
    use libmatch::SignatureConv;
    assert_eq!(
        SignatureConv::Vectorcall.prototype_qualifier(),
        Some("__vectorcall")
    );
    for conv in [
        SignatureConv::Sysv,
        SignatureConv::Sysv64,
        SignatureConv::Ms64,
        SignatureConv::Pascal,
        SignatureConv::Unknown,
    ] {
        assert_eq!(conv.prototype_qualifier(), None, "{conv:?}");
    }
    let mut db = db();
    db.functions.push(func(0x401000, "foo", &[0xC3]));
    db.functions[0].prototype = "int foo(int a)".to_string();
    db.recovered_prototypes
        .insert(0x401000, "int foo(int a)".to_string());
    for (conv, expected) in [
        ("vectorcall", "int __vectorcall foo(int a1)"),
        ("sysv64", "int foo(int a1)"),
        ("sysv", "int foo(int a1)"),
        ("ms64", "int foo(int a1)"),
        ("pascal", "int foo(int a1)"),
        ("unknown", "int foo(int a1)"),
        ("cdecl", "int __cdecl foo(int a1)"),
        ("stdcall", "int __stdcall foo(int a1)"),
        ("fastcall", "int __fastcall foo(int a1)"),
        ("thiscall", "int __thiscall foo(int a1)"),
    ] {
        db.recovered_signature_meta
            .insert(0x401000, ("c".to_string(), conv.to_string()));
        let mut lines = vec![decompilation_craft::model::PseudoLine::new(
            0,
            "int __fastcall foo(int a1)",
            None,
        )];
        decompilation_craft::decompiler::adopt_recovered_prototype(
            &db,
            &db.functions[0],
            &mut lines,
        );
        assert_eq!(lines[0].text, expected, "{conv}");
    }
}

#[test]
fn delphi_language_tagging_and_c_like_prototype_rendering() {
    let sigs = libmatch::parse_db(
        "pattern=55 48 89 E5 name=Calc module=rtl lang=delphi conv=stdcall proto=\"int Calc(int a, char *b)\"\n",
    )
    .unwrap();
    let mut db = db();
    db.functions
        .push(func(0x401000, "sub_401000", &[0x55, 0x48, 0x89, 0xE5]));
    let msgs = libmatch::apply(&mut db, &sigs);
    assert!(
        msgs[0].contains("Calc (int Calc(int a, char *b))"),
        "{msgs:?}"
    );
    assert_eq!(db.functions[0].name, "Calc");
    // Frontends parse C-like declarations from func.prototype; Pascal
    // syntax is rendered by the Pascal frontend itself.
    assert_eq!(db.functions[0].prototype, "int Calc(int a, char *b)");
    assert_eq!(
        db.recovered_signature_meta.get(&0x401000),
        Some(&("delphi".to_string(), "stdcall".to_string()))
    );

    let mut lines = vec![decompilation_craft::model::PseudoLine::new(
        0,
        "int __fastcall Calc(int a1, int a2)",
        None,
    )];
    decompilation_craft::decompiler::adopt_recovered_prototype(&db, &db.functions[0], &mut lines);
    assert_eq!(lines[0].text, "int __stdcall Calc(int a1, int a2)");
    assert_eq!(db.functions[0].prototype, "int Calc(int a, char *b)");
}
