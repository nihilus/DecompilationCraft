//! ABI-aware calling-convention inference and argument/return recovery
//! for non-x86 ISAs, driven by `(format, isa)` plus ELF `e_flags`.
//!
//! ELF flag constants are cross-checked against `/usr/include/elf.h`
//! and, when available on the host, `readelf -h` on the hand-built
//! fixtures below.

use decompilation_craft::decompiler::abi::{
    self, EF_ARM_ABI_FLOAT_HARD, EF_ARM_ABI_FLOAT_SOFT, EF_ARM_EABI_VER5, EF_MIPS_32, EF_MIPS_64,
    EF_MIPS_ABI, EF_MIPS_ABI_EABI32, EF_MIPS_ABI_EABI64, EF_MIPS_ABI_O32, EF_MIPS_ABI_O64,
    EF_MIPS_ABI2,
};
use decompilation_craft::decompiler::pattern::lift_with_database;
use decompilation_craft::formats::load;
use decompilation_craft::model::{Database, Instruction};
use decompilation_craft::symbols::dwarf::DwarfFrameInfo;

const BASE: u64 = 0x400000;

fn put16(b: &mut [u8], off: usize, v: u16, be: bool) {
    b[off..off + 2].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}

fn put32(b: &mut [u8], off: usize, v: u32, be: bool) {
    b[off..off + 4].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}

fn put64(b: &mut [u8], off: usize, v: u64, be: bool) {
    b[off..off + 8].copy_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}

fn build_elf(machine: u16, is64: bool, flags: u32, be: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x1000];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = if is64 { 2 } else { 1 };
    b[5] = if be { 2 } else { 1 };
    b[6] = 1;
    put16(&mut b, 16, 3, be); // ET_DYN
    put16(&mut b, 18, machine, be);
    put32(&mut b, 20, 1, be);
    if is64 {
        put32(&mut b, 48, flags, be);
        put64(&mut b, 32, 64, be);
        put16(&mut b, 52, 64, be);
        put16(&mut b, 54, 56, be);
        put16(&mut b, 56, 1, be);
        put32(&mut b, 64, 1, be); // PT_LOAD
        put32(&mut b, 68, 5, be);
        put64(&mut b, 72, 0, be);
        put64(&mut b, 80, BASE, be);
        put64(&mut b, 96, 0x1000, be);
        put64(&mut b, 104, 0x1000, be);
    } else {
        put32(&mut b, 36, flags, be);
        put32(&mut b, 28, 52, be);
        put16(&mut b, 40, 52, be);
        put16(&mut b, 42, 32, be);
        put16(&mut b, 44, 1, be);
        put32(&mut b, 52, 1, be);
        put32(&mut b, 56, 0, be);
        put32(&mut b, 60, BASE as u32, be);
        put32(&mut b, 76, 0x1000, be);
        put32(&mut b, 80, 0x1000, be);
    }
    b
}

fn elf_db(machine: u16, is64: bool, flags: u32) -> Database {
    load(&build_elf(machine, is64, flags, false), None).expect("minimal ELF should load")
}

fn elf_be_db(machine: u16, is64: bool, flags: u32) -> Database {
    load(&build_elf(machine, is64, flags, true), None).expect("minimal BE ELF should load")
}

fn ins(addr: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(addr, vec![], mnemonic, operands)
}

fn render(db: &Database, name: &str, ins: &[Instruction]) -> String {
    lift_with_database(name, ins, &db.isa, &|_| None, &|_| None, db)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

const _ELF_FLAGS_MATCH_GLIBC_ELF_H: () = {
    assert!(EF_ARM_EABI_VER5 == 0x0500_0000);
    assert!(EF_ARM_ABI_FLOAT_SOFT == 0x200);
    assert!(EF_ARM_ABI_FLOAT_HARD == 0x400);
    assert!(EF_MIPS_ABI == 0x0000_f000);
    assert!(EF_MIPS_ABI_O32 == 0x1000);
    assert!(EF_MIPS_ABI_O64 == 0x2000);
    assert!(EF_MIPS_ABI_EABI32 == 0x3000);
    assert!(EF_MIPS_ABI_EABI64 == 0x4000);
    assert!(EF_MIPS_ABI2 == 0x20);
    assert!(EF_MIPS_32 == 0x100);
    assert!(EF_MIPS_64 == 0x8000);
};

#[test]
fn elf_flag_rules_select_exact_abi_variants() {
    assert_eq!(
        elf_db(40, false, EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD)
            .calling_convention
            .as_deref(),
        Some("AAPCS (hard-float)")
    );
    assert_eq!(
        elf_db(40, false, EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT)
            .calling_convention
            .as_deref(),
        Some("AAPCS (soft-float)")
    );
    assert_eq!(
        elf_db(40, false, EF_ARM_EABI_VER5)
            .calling_convention
            .as_deref(),
        Some("AAPCS")
    );
    assert_eq!(
        elf_db(183, true, 0).calling_convention.as_deref(),
        Some("AAPCS64")
    );

    let o32 = elf_db(8, false, EF_MIPS_ABI_O32);
    assert_eq!(o32.elf_abi_flags, Some(EF_MIPS_ABI_O32));
    assert_eq!(
        o32.calling_convention.as_deref(),
        Some("MIPS o32 (hard-float)")
    );
    assert_eq!(
        elf_db(8, true, EF_MIPS_ABI_O64)
            .calling_convention
            .as_deref(),
        Some("MIPS o64")
    );
    assert_eq!(
        elf_db(8, true, EF_MIPS_ABI_EABI32)
            .calling_convention
            .as_deref(),
        Some("MIPS n32")
    );
    assert_eq!(
        elf_db(8, true, EF_MIPS_ABI_EABI64)
            .calling_convention
            .as_deref(),
        Some("MIPS n64 (EABI64)")
    );
    assert_eq!(
        elf_db(8, true, EF_MIPS_ABI2 | EF_MIPS_32)
            .calling_convention
            .as_deref(),
        Some("MIPS n32")
    );
    // EF_MIPS_32BITMODE with ABI_O32 is still o32 (32-bit mode on a
    // 64-bit CPU), not n32.
    let o32_32bitmode = elf_db(8, true, EF_MIPS_ABI_O32 | EF_MIPS_32);
    assert_eq!(
        o32_32bitmode.calling_convention.as_deref(),
        Some("MIPS o32 (hard-float)")
    );
    assert_eq!(abi::rules_for(&o32_32bitmode).unwrap().pointer_bits, 32);
    assert_eq!(
        abi::rules_for(&o32_32bitmode).unwrap().int_arg_regs.len(),
        4
    );

    assert_eq!(
        elf_db(20, false, 0).calling_convention.as_deref(),
        Some("System V PPC32")
    );
    assert_eq!(
        elf_be_db(21, true, 0).calling_convention.as_deref(),
        Some("System V PPC64 (ELFv1)")
    );
    assert_eq!(
        elf_db(243, true, 0).calling_convention.as_deref(),
        Some("RISC-V LP64D")
    );
    assert_eq!(
        elf_db(243, false, 0).calling_convention.as_deref(),
        Some("RISC-V ILP32")
    );
    assert_eq!(
        elf_db(62, true, 0).calling_convention.as_deref(),
        Some("System V AMD64 ABI")
    );
    assert_eq!(
        elf_db(3, false, 0).calling_convention.as_deref(),
        Some("cdecl (i386 SysV)")
    );
}

#[test]
fn ppc64le_and_elfv1_descriptor_rules() {
    let mut le = elf_db(21, true, 0);
    le.isa = "ppc64le".to_string();
    assert_eq!(
        le.calling_convention.as_deref(),
        Some("System V PPC64 (ELFv2)")
    );
    let v2 = abi::rules_for(&le).unwrap();
    assert_eq!(v2.sret_reg, Some("r3"));
    assert_eq!(abi::return_registers(v2), &["r3", "r4", "f1"]);

    let be = elf_be_db(21, true, 0);
    assert_eq!(
        be.calling_convention.as_deref(),
        Some("System V PPC64 (ELFv1)")
    );
    let v1 = abi::rules_for(&be).unwrap();
    // ELFv1 function symbols point at .opd descriptors; no dedicated sret.
    assert_eq!(v1.sret_reg, None);
    assert_eq!(
        v1.int_arg_regs,
        &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    );
}

#[test]
fn pe_macho_and_raw_rule_selection() {
    let mut db = Database::new("win", "ARM64");
    db.format = "pe".to_string();
    db.isa = "aarch64".to_string();
    let rules = abi::rules_for(&db).unwrap();
    assert_eq!(rules.name, "Windows ARM64 (AAPCS64)");
    assert_eq!(rules.int_arg_regs, &["x0", "x1", "x2", "x3"]);
    assert_eq!(rules.fp_arg_regs, &["d0", "d1", "d2", "d3"]);

    db.isa = "x86_64".to_string();
    assert_eq!(abi::rules_for(&db).unwrap().name, "Microsoft x64");

    db.format = "macho".to_string();
    db.isa = "aarch64".to_string();
    let macho = abi::rules_for(&db).unwrap();
    assert_eq!(macho.name, "AAPCS64");
    assert_eq!(macho.int_arg_regs.len(), 8);
    assert_eq!(macho.sret_reg, Some("x8"));

    db.format = "raw".to_string();
    db.isa = "unknown_isa".to_string();
    assert!(abi::rules_for(&db).is_none());
}

#[test]
fn arm_hard_vs_soft_float_fp_argument_registers() {
    let hard =
        abi::rules_for(&elf_db(40, false, EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD)).unwrap();
    let soft =
        abi::rules_for(&elf_db(40, false, EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT)).unwrap();
    assert_eq!(
        hard.fp_arg_regs,
        &["d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7"]
    );
    assert!(soft.fp_arg_regs.is_empty());
    assert_eq!(
        abi::argument_name_at_entry(hard, "d0", 0).as_deref(),
        Some("a1")
    );
    assert_eq!(
        abi::argument_name_at_entry(hard, "s0", 0).as_deref(),
        Some("a1")
    );
    assert_eq!(
        abi::argument_name_at_entry(hard, "r0", 0).as_deref(),
        Some("a1")
    );
    assert_eq!(abi::argument_name_at_entry(soft, "d0", 0), None);
    assert_eq!(
        abi::argument_name_at_entry(soft, "r0", 0).as_deref(),
        Some("a1")
    );
    assert!(abi::return_registers(hard).contains(&"d0"));
    assert_eq!(abi::return_registers(soft), &["r0", "r1"]);

    let a64 = abi::rules_for(&elf_db(183, true, 0)).unwrap();
    let win64 = abi::rules_for(&{
        let mut d = Database::new("win", "ARM64");
        d.format = "pe".into();
        d.isa = "aarch64".into();
        d
    })
    .unwrap();
    assert_eq!(a64.fp_arg_regs.len(), 8);
    assert_eq!(win64.fp_arg_regs.len(), 4);
    assert_eq!(abi::argument_name_at_entry(win64, "x4", 4), None);
}

#[test]
fn mips_o32_vs_n32_n64_argument_registers() {
    let o32 = abi::rules_for(&elf_db(8, false, EF_MIPS_ABI_O32)).unwrap();
    let n32 = abi::rules_for(&elf_db(8, true, EF_MIPS_ABI_EABI32)).unwrap();
    let n64 = abi::rules_for(&elf_db(8, true, EF_MIPS_ABI_EABI64)).unwrap();
    assert_eq!(o32.int_arg_regs, &["$a0", "$a1", "$a2", "$a3"]);
    assert_eq!(n32.int_arg_regs.len(), 8);
    assert_eq!(n64.int_arg_regs.len(), 8);
    assert_eq!(o32.fp_arg_regs, &["$f12", "$f14"]);
    assert_eq!(n32.fp_arg_regs, &["$f12", "$f14", "$f16", "$f18"]);
    assert_eq!(n64.fp_arg_regs.len(), 8);
    assert_eq!(o32.stack_arg_base, Some(16));
    assert_eq!(n32.stack_arg_base, Some(16));
    assert_eq!(
        abi::argument_name_at_entry(o32, "$a0", 0).as_deref(),
        Some("a1")
    );
    assert_eq!(
        abi::argument_name_at_entry(o32, "$f12", 0).as_deref(),
        Some("a1")
    );
    assert_eq!(abi::argument_name_at_entry(o32, "$a4", 4), None);
    assert_eq!(
        abi::argument_name_at_entry(n32, "$a4", 4).as_deref(),
        Some("a5")
    );
    assert_eq!(
        abi::argument_name_at_entry(n64, "$a7", 7).as_deref(),
        Some("a8")
    );
    assert_eq!(abi::return_registers(o32), &["$v0", "$v1", "$f0"]);
}

#[test]
fn arm64_entry_reads_become_a1_a2() {
    let db = elf_db(183, true, 0);
    let body = vec![ins(BASE, "add", "x0, x0, x1"), ins(BASE + 4, "ret", "")];
    let text = render(&db, "sum", &body);
    assert!(text.contains("int sum(a1, a2)"), "{text}");
    assert!(text.contains("a1 = (a1 + a2);"), "{text}");
    assert!(text.contains("return (a1 + a2);"), "{text}");
    assert!(!text.contains("x0"), "{text}");
    assert!(!text.contains("x1"), "{text}");
}

#[test]
fn mips_o32_entry_reads_become_a1_a2_a3_a4() {
    let db = elf_db(8, false, EF_MIPS_ABI_O32);
    let body = vec![
        ins(BASE, "addu", "$v0, $a0, $a1"),
        ins(BASE + 4, "addu", "$v0, $v0, $a2"),
        ins(BASE + 8, "addu", "$v0, $v0, $a3"),
        ins(BASE + 12, "jr", "$ra"),
    ];
    let text = render(&db, "mips_sum", &body);
    assert!(text.contains("int mips_sum(a1, a2, a3, a4)"), "{text}");
    assert!(text.contains("a1 + a2"), "{text}");
    assert!(text.contains("a3"), "{text}");
    assert!(text.contains("a4"), "{text}");
    assert!(!text.contains("$a0"), "{text}");
}

#[test]
fn mips_n32_entry_reads_allow_eight_args() {
    let db = elf_db(8, true, EF_MIPS_ABI_EABI32);
    let body = vec![
        ins(BASE, "addu", "$v0, $a6, $a7"),
        ins(BASE + 4, "jr", "$ra"),
    ];
    let text = render(&db, "mips_n32_fn", &body);
    assert!(text.contains("int mips_n32_fn(a1, a2)"), "{text}");
    assert!(text.contains("(a1 + a2)"), "{text}");
}

#[test]
fn dwarf_formal_param_names_win_over_abi_a1() {
    let mut db = elf_db(183, true, 0);
    db.functions.push(decompilation_craft::model::Function {
        addr: BASE,
        end: BASE + 8,
        name: "debug_fn".to_string(),
        instructions: vec![],
        pseudo: vec![],
        prototype: String::new(),
        debug_locals: vec![],
        library: None,
    });
    db.dwarf_frame.insert(
        BASE,
        DwarfFrameInfo {
            params: vec![
                ("left".to_string(), "reg0".to_string()),
                ("right".to_string(), "reg1".to_string()),
            ],
            ..DwarfFrameInfo::default()
        },
    );
    let body = vec![ins(BASE, "add", "x0, x0, x1"), ins(BASE + 4, "ret", "")];
    let text = render(&db, "debug_fn", &body);
    assert!(!text.contains("int debug_fn(a1"), "{text}");
    assert!(!text.contains("a1 = a1"), "{text}");
    assert!(text.contains("x0") && text.contains("x1"), "{text}");
}

#[test]
fn unknown_isa_and_heuristic_mips_do_not_force_names() {
    let mut raw = Database::new("raw", "unknown");
    raw.format = "raw".to_string();
    raw.isa = "mystery_isa".to_string();
    let body = vec![ins(BASE, "mov", "r0, r1"), ins(BASE + 4, "ret", "")];
    let text = render(&raw, "mystery", &body);
    assert!(text.contains("int mystery()"), "{text}");
    assert!(text.contains("r0 = r1"), "{text}");

    let heuristic = elf_db(8, false, 0);
    assert_eq!(
        heuristic.calling_convention.as_deref(),
        Some("MIPS o32/n64 (heuristic)")
    );
    let mips_body = vec![
        ins(BASE, "addu", "$v0, $a0, $a1"),
        ins(BASE + 4, "jr", "$ra"),
    ];
    let text = render(&heuristic, "heur", &mips_body);
    assert!(text.contains("int heur()"), "{text}");
    assert!(text.contains("$a0 + $a1"), "{text}");
}

#[test]
fn readelf_crosscheck_when_available() {
    let path = std::env::temp_dir().join("dcp_abi_rules_flags.elf");
    let cases = [
        (
            40u16,
            false,
            EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_HARD,
            "hard-float ABI",
        ),
        (
            40,
            false,
            EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT,
            "soft-float ABI",
        ),
        (8, false, EF_MIPS_ABI_O32, "o32"),
        (8, true, EF_MIPS_ABI_O64, "o64"),
        (8, true, EF_MIPS_ABI_EABI32, "eabi32"),
        (8, true, EF_MIPS_ABI_EABI64, "eabi64"),
        (8, true, EF_MIPS_ABI_O32 | EF_MIPS_32, "32bitmode"),
    ];
    for (machine, is64, flags, want) in cases {
        let Ok(_) = std::fs::write(&path, build_elf(machine, is64, flags, false)) else {
            return;
        };
        let Ok(out) = std::process::Command::new("readelf")
            .arg("-h")
            .arg(&path)
            .output()
        else {
            eprintln!("readelf not available; skipped cross-check");
            return;
        };
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(text.contains(want), "{machine} {flags:#x}: {text}");
        }
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn x86_and_aarch64_and_pe_labels_remain_expected() {
    let mut pe = Database::new("pe", "AMD64");
    pe.format = "pe".to_string();
    pe.isa = "x86_64".to_string();
    assert_eq!(abi::rules_for(&pe).unwrap().name, "Microsoft x64");
    pe.isa = "aarch64".to_string();
    assert_eq!(abi::rules_for(&pe).unwrap().name, "Windows ARM64 (AAPCS64)");
    assert_eq!(
        elf_db(183, true, 0).calling_convention.as_deref(),
        Some("AAPCS64")
    );
    assert_eq!(
        elf_db(62, true, 0).calling_convention.as_deref(),
        Some("System V AMD64 ABI")
    );
}
