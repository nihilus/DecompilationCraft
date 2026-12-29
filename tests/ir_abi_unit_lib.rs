//! Unit tests moved from `src/decompilers/ir.rs` (public `crate::ir`),
//! `src/pseudocode.rs`, and `src/abi.rs`, exercised through the public API
//! (`decompilation_craft::ir::*`, `::pseudocode::*`, `::abi::*`).

use decompilation_craft::{
    abi::Abi,
    ir::{BinOp, IrBlock, IrExpr, IrFunction, IrStmt, IrType, IrValue},
    model::PseudoLine,
    pseudocode::{TokKind, code_and_comment, tokenize},
};

fn assign(dst: &str, src: &str) -> IrStmt {
    IrStmt::Assign {
        dst: IrValue::Reg(dst.to_string()),
        src: IrValue::Expr(src.to_string()),
    }
}

fn label(name: &str) -> IrStmt {
    IrStmt::Label(name.to_string())
}

fn branch(cond: Option<&str>, target: &str) -> IrStmt {
    IrStmt::Branch {
        cond: cond.map(|c| c.to_string()),
        target: target.to_string(),
    }
}

fn ret() -> IrStmt {
    IrStmt::Return(Some(IrValue::Imm(0)))
}

fn func(stmts: Vec<IrStmt>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x1000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(0x1000),
            stmts,
        }],
    }
}

fn rendered(f: &IrFunction) -> String {
    f.render_pseudo()
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn while_loop_renders_structured() {
    let f = func(vec![
        assign("i", "0"),
        label("header"),
        assign("c", "1"),
        branch(Some("i < 10"), "exit"),
        label("body"),
        assign("i", "i + 1"),
        branch(None, "header"),
        label("exit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("while (i < 10)"), "{text}");
    assert!(text.contains("c = 1;"), "{text}");
    assert!(text.contains("i = i + 1;"), "{text}");
    assert!(!text.contains("goto header"), "{text}");
    assert!(!text.contains("header:"), "{text}");
}

#[test]
fn while_loop_with_interleaved_exit_renders_structured() {
    let f = func(vec![
        assign("i", "0"),
        label("header"),
        branch(Some("i < 10"), "body"),
        label("exit"),
        ret(),
        label("body"),
        assign("i", "i + 1"),
        branch(None, "header"),
    ]);
    let text = rendered(&f);
    assert!(text.contains("while (i < 10)"), "{text}");
    assert!(!text.contains("goto header"), "{text}");
    let while_at = text.find("while (").expect("while");
    let return_at = text.find("return").expect("return");
    assert!(while_at < return_at, "{text}");
}

#[test]
fn unconditional_header_renders_while_one() {
    let f = func(vec![
        assign("i", "0"),
        label("header"),
        branch(None, "body"),
        label("body"),
        assign("i", "i + 1"),
        branch(Some("done"), "exit"),
        label("latch"),
        assign("j", "1"),
        branch(None, "header"),
        label("exit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("while (1)"), "{text}");
    assert!(!text.contains("goto header"), "{text}");
}

#[test]
fn do_while_loop_renders_structured() {
    let f = func(vec![
        assign("i", "0"),
        label("top"),
        assign("x", "1"),
        label("body"),
        assign("i", "i + 1"),
        branch(Some("i < 10"), "top"),
        label("exit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while (i < 10);"), "{text}");
    assert!(text.contains("x = 1;"), "{text}");
    assert!(!text.contains("goto top"), "{text}");
}

#[test]
fn multi_entry_loop_keeps_goto() {
    let f = func(vec![
        branch(Some("a"), "header"),
        label("pre"),
        assign("j", "1"),
        branch(None, "header"),
        label("header"),
        branch(Some("i < 10"), "exit"),
        label("body"),
        assign("i", "i + 1"),
        branch(None, "header"),
        label("exit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("goto header;"), "{text}");
    assert!(!text.contains("while ("), "{text}");
}

#[test]
fn raw_generic_loop_renders_structured() {
    let raw = |s: &str| IrStmt::Raw(s.to_string());
    let f = IrFunction {
        name: "f".to_string(),
        addr: 0x1000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(0x1000),
            stmts: vec![
                raw("a0 = 0;"),
                raw("LABEL_1:"),
                raw("if (a0 < 10) goto LABEL_2;"),
                raw("a0 = (a0 + 1);"),
                raw("goto LABEL_1;"),
                raw("LABEL_2:"),
                raw("return a0;"),
            ],
        }],
    };
    let text = rendered(&f);
    assert!(text.contains("while (a0 < 10)"), "{text}");
    assert!(text.contains("a0 = (a0 + 1);"), "{text}");
    assert!(text.contains("return a0;"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
}

#[test]
fn binop_display() {
    let v = IrValue::binop(BinOp::Add, IrValue::reg("a"), IrValue::reg("b"));
    assert_eq!(v.text(), "(a + b)");
    assert!(BinOp::Add.symbol() == "+");
    assert!(!BinOp::Add.is_comparison());
    // A nested binop stays parenthesised inside its parent.
    let nested = IrValue::binop(BinOp::Mul, v, IrValue::reg("c"));
    assert_eq!(nested.text(), "((a + b) * c)");
    let expr = IrExpr::BinOp {
        op: BinOp::Ult,
        lhs: Box::new(IrExpr::val(IrValue::reg("a"))),
        rhs: Box::new(IrExpr::val(IrValue::imm(1))),
    };
    assert_eq!(expr.display(), "(a <u 1)");
    assert!(BinOp::Ult.is_comparison());
    assert!(BinOp::Eq.is_comparison());
}

#[test]
fn cast_and_load_display() {
    assert_eq!(
        IrValue::cast(IrType::Ptr, IrValue::reg("x")).text(),
        "(void*)x"
    );
    assert_eq!(
        IrValue::load(IrValue::reg("p"), IrType::I32).text(),
        "*(int*)p"
    );
    assert_eq!(
        IrValue::load(IrValue::reg("p"), IrType::Unknown).text(),
        "*p"
    );
    let cast_load = IrExpr::Cast {
        ty: IrType::I64,
        expr: Box::new(IrExpr::load(IrValue::reg("p"), IrType::I32)),
    };
    assert_eq!(cast_load.display(), "(long long)*(int*)p");
}

#[test]
fn select_display() {
    let expr = IrExpr::Select {
        cond: Box::new(IrExpr::val(IrValue::reg("cond"))),
        then: Box::new(IrExpr::val(IrValue::reg("a"))),
        els: Box::new(IrExpr::val(IrValue::reg("b"))),
    };
    assert_eq!(expr.display(), "cond ? a : b");
    assert_eq!(IrValue::Tree(Box::new(expr)).text(), "cond ? a : b");
}

#[test]
fn typed_mem_and_type_helpers_display() {
    let mem = IrValue::Mem {
        base: Some(Box::new(IrValue::reg("p"))),
        offset: 0,
        size: 4,
    };
    let typed = IrValue::Typed {
        ty: IrType::I32,
        inner: Box::new(mem),
    };
    assert_eq!(typed.text(), "(int)*(dword p)");
    assert_eq!(IrType::U64.bytes(), 8);
    assert_eq!(IrType::U64.c_name(), "unsigned long long");
    assert_eq!(IrType::Ptr.bytes(), 8);
    assert_eq!(IrType::Ptr.c_name(), "void*");
    assert_eq!(IrType::from_size(2, false), IrType::U16);
    assert_eq!(IrType::from_size(3, true), IrType::Unknown);
}

#[test]
fn phi_stmt_renders_and_is_not_a_terminator() {
    let phi = IrStmt::Phi {
        dst: IrValue::reg("x"),
        args: vec![IrValue::reg("a"), IrValue::reg("b")],
    };
    assert!(!phi.is_terminator());
    assert!(
        IrStmt::Branch {
            cond: None,
            target: "L".to_string()
        }
        .is_terminator()
    );
    assert!(IrStmt::Return(None).is_terminator());
    let f = func(vec![phi]);
    let lines = f.render_pseudo();
    assert!(
        lines.iter().any(|l| l.text == "x = phi(a, b);"),
        "{lines:?}"
    );
    // The constructor helper builds the same shape.
    let helper = IrStmt::phi(IrValue::reg("x"), vec![IrValue::imm(1)]);
    assert!(matches!(helper, IrStmt::Phi { .. }));
}

#[test]
fn from_pseudo_still_works() {
    let pseudo = vec![
        PseudoLine::new(0, "int f()", Some(0x1000)),
        PseudoLine::new(0, "{", Some(0x1000)),
        PseudoLine::new(1, "return 1;", Some(0x1000)),
        PseudoLine::new(0, "}", None),
    ];
    let f = IrFunction::from_pseudo("f", 0x1000, &pseudo);
    assert_eq!(f.name, "f");
    let lines = f.render_pseudo();
    assert!(
        lines.iter().any(|l| l.text.contains("int f()")),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l.text == "return 1;"), "{lines:?}");
}

#[test]
fn render_pseudo_renders_tree_values() {
    let f = func(vec![
        IrStmt::Assign {
            dst: IrValue::reg("v"),
            src: IrValue::binop(BinOp::Add, IrValue::reg("a"), IrValue::reg("b")),
        },
        IrStmt::Assign {
            dst: IrValue::reg("v2"),
            src: IrValue::load(IrValue::reg("p"), IrType::I32),
        },
        IrStmt::call_ret(
            IrValue::sym("g"),
            vec![IrValue::reg("v")],
            IrValue::reg("rax"),
        ),
    ]);
    let lines = f.render_pseudo();
    let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
    assert!(texts.contains(&"v = (a + b);"), "{texts:?}");
    assert!(texts.contains(&"v2 = *(int*)p;"), "{texts:?}");
    assert!(texts.contains(&"rax = g(v);"), "{texts:?}");
}

#[test]
fn cmp_chain_renders_switch_with_cases_and_default() {
    let f = func(vec![
        branch(Some("x == 1"), "L1"),
        branch(Some("x == 2"), "L2"),
        branch(None, "Ldef"),
        label("L1"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("L2"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (x)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(text.contains("break;"), "{text}");
    assert!(text.contains("y = 1;"), "{text}");
    assert!(text.contains("y = 2;"), "{text}");
    assert!(text.contains("y = 9;"), "{text}");
    assert!(text.contains("return 0;"), "{text}");
    assert!(!text.contains("goto L1"), "{text}");
    assert!(!text.contains("goto L2"), "{text}");
    assert!(!text.contains("goto Ldef"), "{text}");
    assert!(!text.contains("goto Lexit"), "{text}");
}

#[test]
fn hex_constants_and_fallthrough_case_render_without_break() {
    let f = func(vec![
        branch(Some("x == 0x1"), "L1"),
        branch(Some("x == 0x2"), "L2"),
        branch(None, "Ldef"),
        label("L1"),
        assign("y", "1"),
        // No branch: L1 falls through into L2 in layout.
        label("L2"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (x)"), "{text}");
    assert!(text.contains("case 0x1:"), "{text}");
    assert!(text.contains("case 0x2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    let case1 = text.find("case 0x1:").expect("case 1");
    let case2 = text.find("case 0x2:").expect("case 2");
    assert!(case1 < case2, "{text}");
    assert!(!text[case1..case2].contains("break;"), "{text}");
    assert!(text[case2..].contains("break;"), "{text}");
}

#[test]
fn single_test_chain_keeps_goto() {
    let f = func(vec![
        branch(Some("x == 1"), "L1"),
        branch(None, "Ldef"),
        label("L1"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(!text.contains("switch (x)"), "{text}");
    assert!(text.contains("goto L1;"), "{text}");
}

#[test]
fn mismatched_chain_var_keeps_goto() {
    let f = func(vec![
        branch(Some("x == 1"), "L1"),
        branch(Some("y == 2"), "L2"),
        branch(None, "Ldef"),
        label("L1"),
        assign("a", "1"),
        branch(None, "Lexit"),
        label("L2"),
        assign("a", "2"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("a", "9"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(!text.contains("switch (x)"), "{text}");
    assert!(text.contains("goto L1;"), "{text}");
}

#[test]
fn case_referenced_from_outside_chain_keeps_goto() {
    let f = func(vec![
        branch(Some("x == 1"), "L1"),
        branch(Some("x == 2"), "L2"),
        branch(None, "Ldef"),
        label("L1"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("L2"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("Lother"),
        branch(Some("z"), "L1"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(!text.contains("switch (x)"), "{text}");
    assert!(text.contains("goto L1;"), "{text}");
}

#[test]
fn jump_table_branch_renders_switch_comment() {
    let f = func(vec![
        branch(None, "jump_table[idx]"),
        label("L1"),
        assign("y", "1"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (idx) { /* jump table */ }"), "{text}");
    assert!(!text.contains("goto jump_table"), "{text}");
}

#[test]
fn colours_call_and_string() {
    let toks = tokenize("  puts(\"hi\\n\", x + 0x2A); // done");
    let kinds: Vec<TokKind> = toks.iter().map(|t| t.kind).collect();
    assert!(kinds.contains(&TokKind::Call));
    assert!(kinds.contains(&TokKind::StringLit));
    assert!(kinds.contains(&TokKind::Number));
    assert_eq!(*kinds.last().unwrap(), TokKind::Comment);
    assert_eq!(
        toks.iter().find(|t| t.kind == TokKind::Call).unwrap().text,
        "puts"
    );
}

#[test]
fn keywords_types_labels() {
    let toks = tokenize("unsigned __int64 __fastcall f(int a1)");
    assert_eq!(toks[0].text, "unsigned");
    assert_eq!(toks[0].kind, TokKind::Type);
    assert_eq!(toks[2].text, "__int64");
    assert_eq!(toks[2].kind, TokKind::Type);
    assert_eq!(toks[6].text, "f");
    assert_eq!(toks[6].kind, TokKind::Call);
    let t2 = tokenize("if ( v2 ) goto LABEL_4;");
    assert!(
        t2.iter()
            .any(|t| t.kind == TokKind::Label && t.text == "LABEL_4")
    );
    assert!(
        t2.iter()
            .any(|t| t.kind == TokKind::Keyword && t.text == "goto")
    );
}

#[test]
fn comment_split_keeps_string_slashes() {
    let (code, comment) = code_and_comment("x = \"a//b\"; // real");
    assert_eq!(code, "x = \"a//b\";");
    assert_eq!(comment.as_deref(), Some("// real"));
}

#[test]
fn arg_regs_per_abi() {
    let cases: [(Abi, &[&str]); 9] = [
        (Abi::SysV64, &["rdi", "rsi", "rdx", "rcx", "r8", "r9"]),
        (Abi::Win64, &["rcx", "rdx", "r8", "r9"]),
        (Abi::I386Cdecl, &[]),
        (
            Abi::Aarch64Aapcs64,
            &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        ),
        (Abi::ArmAapcs, &["r0", "r1", "r2", "r3"]),
        (
            Abi::RiscvLp64d,
            &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        ),
        (Abi::MipsO32, &["$a0", "$a1", "$a2", "$a3"]),
        (
            Abi::Ppc64SysV,
            &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"],
        ),
        (Abi::Unknown, &[]),
    ];
    for (abi, want) in cases {
        assert_eq!(abi.arg_regs(), want, "{abi:?}");
    }
    assert_eq!(Abi::SysV64.arg_regs().len(), 6);
    assert_eq!(Abi::Win64.arg_regs().len(), 4);
    assert_eq!(Abi::Aarch64Aapcs64.arg_regs().len(), 8);
    assert_eq!(Abi::RiscvLp64d.arg_regs().len(), 8);
    assert_eq!(Abi::Ppc64SysV.arg_regs().len(), 8);
}

#[test]
fn return_reg_per_abi() {
    assert_eq!(Abi::SysV64.return_reg(), "rax");
    assert_eq!(Abi::Win64.return_reg(), "rax");
    assert_eq!(Abi::I386Cdecl.return_reg(), "eax");
    assert_eq!(Abi::Aarch64Aapcs64.return_reg(), "x0");
    assert_eq!(Abi::ArmAapcs.return_reg(), "r0");
    assert_eq!(Abi::RiscvLp64d.return_reg(), "a0");
    assert_eq!(Abi::MipsO32.return_reg(), "$v0");
    assert_eq!(Abi::Ppc64SysV.return_reg(), "r3");
    assert_eq!(Abi::Unknown.return_reg(), "");
}

#[test]
fn from_str_detection_strings() {
    let cases: [(&str, Abi); 21] = [
        ("System V AMD64 ABI", Abi::SysV64),
        ("System V AMD64 ABI (assumed)", Abi::SysV64),
        ("sysv", Abi::SysV64),
        ("SysV64", Abi::SysV64),
        ("Microsoft x64", Abi::Win64),
        ("win64", Abi::Win64),
        ("cdecl", Abi::I386Cdecl),
        ("cdecl (i386 SysV)", Abi::I386Cdecl),
        ("cdecl (assumed)", Abi::I386Cdecl),
        ("x86 cdecl/fastcall (Windows)", Abi::I386Cdecl),
        ("AAPCS64", Abi::Aarch64Aapcs64),
        ("Windows ARM64 (AAPCS64)", Abi::Aarch64Aapcs64),
        ("AAPCS", Abi::ArmAapcs),
        ("Windows ARM (AAPCS)", Abi::ArmAapcs),
        ("System V RISC-V psABI", Abi::RiscvLp64d),
        ("riscv", Abi::RiscvLp64d),
        ("MIPS o32", Abi::MipsO32),
        ("MIPS o32/n64 (heuristic)", Abi::MipsO32),
        ("MIPS n64/n32 (heuristic)", Abi::MipsO32),
        ("System V PPC64", Abi::Ppc64SysV),
        ("ppc64", Abi::Ppc64SysV),
    ];
    for (s, want) in cases {
        assert_eq!(Abi::from_str(s), want, "{s:?}");
    }
}

#[test]
fn from_str_unknown_and_mixed_case() {
    assert_eq!(Abi::from_str(""), Abi::Unknown);
    assert_eq!(Abi::from_str("unknown"), Abi::Unknown);
    assert_eq!(Abi::from_str("System V PPC32"), Abi::Unknown);
    assert_eq!(Abi::from_str("System V s390x"), Abi::Unknown);
    assert_eq!(Abi::from_str("MASM (inferred)"), Abi::Unknown);
    assert_eq!(Abi::from_str("SYSTEM V AMD64 ABI"), Abi::SysV64);
    assert_eq!(Abi::from_str("microsoft X64"), Abi::Win64);
}

#[test]
fn name_round_trips_through_from_str() {
    for abi in [
        Abi::SysV64,
        Abi::Win64,
        Abi::I386Cdecl,
        Abi::Aarch64Aapcs64,
        Abi::ArmAapcs,
        Abi::RiscvLp64d,
        Abi::MipsO32,
        Abi::Ppc64SysV,
        Abi::Unknown,
    ] {
        assert_eq!(Abi::from_str(abi.name()), abi, "{abi:?}");
    }
}

#[test]
fn shadow_space_only_win64() {
    assert_eq!(Abi::Win64.shadow_space(), 32);
    for abi in [
        Abi::SysV64,
        Abi::I386Cdecl,
        Abi::Aarch64Aapcs64,
        Abi::ArmAapcs,
        Abi::RiscvLp64d,
        Abi::MipsO32,
        Abi::Ppc64SysV,
        Abi::Unknown,
    ] {
        assert_eq!(abi.shadow_space(), 0, "{abi:?}");
    }
}

#[test]
fn callee_saved_per_abi() {
    assert_eq!(
        Abi::SysV64.callee_saved(),
        ["rbx", "rbp", "r12", "r13", "r14", "r15"]
    );
    assert_eq!(
        Abi::Win64.callee_saved(),
        ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"]
    );
    assert_eq!(Abi::I386Cdecl.callee_saved(), ["ebx", "ebp", "esi", "edi"]);
    assert_eq!(Abi::Aarch64Aapcs64.callee_saved().len(), 11);
    assert_eq!(Abi::Aarch64Aapcs64.callee_saved()[0], "x19");
    assert_eq!(Abi::Aarch64Aapcs64.callee_saved()[10], "x29");
    assert_eq!(Abi::ArmAapcs.callee_saved()[0], "r4");
    assert_eq!(Abi::ArmAapcs.callee_saved()[7], "r11");
    assert_eq!(Abi::RiscvLp64d.callee_saved().len(), 12);
    assert_eq!(Abi::RiscvLp64d.callee_saved()[0], "s0");
    assert_eq!(Abi::RiscvLp64d.callee_saved()[11], "s11");
    assert!(Abi::MipsO32.callee_saved().contains(&"$s0"));
    assert!(Abi::MipsO32.callee_saved().contains(&"$ra"));
    assert_eq!(Abi::Ppc64SysV.callee_saved().len(), 18);
    assert_eq!(Abi::Ppc64SysV.callee_saved()[0], "r14");
    assert_eq!(Abi::Ppc64SysV.callee_saved()[17], "r31");
    assert!(Abi::Unknown.callee_saved().is_empty());
}

#[test]
fn stack_arg_offset_register_args_have_none() {
    assert_eq!(Abi::SysV64.stack_arg_offset(0, false), None);
    assert_eq!(Abi::SysV64.stack_arg_offset(5, false), None);
    assert_eq!(Abi::Win64.stack_arg_offset(3, false), None);
    assert_eq!(Abi::Aarch64Aapcs64.stack_arg_offset(7, false), None);
    assert_eq!(Abi::ArmAapcs.stack_arg_offset(3, false), None);
    assert_eq!(Abi::RiscvLp64d.stack_arg_offset(7, false), None);
    assert_eq!(Abi::MipsO32.stack_arg_offset(3, false), None);
    assert_eq!(Abi::Ppc64SysV.stack_arg_offset(7, false), None);
    assert_eq!(Abi::Unknown.stack_arg_offset(0, false), None);
    assert_eq!(Abi::Unknown.stack_arg_offset(9, true), None);
}

#[test]
fn stack_arg_offset_first_stack_slots() {
    assert_eq!(Abi::SysV64.stack_arg_offset(6, false), Some(0));
    assert_eq!(Abi::SysV64.stack_arg_offset(7, false), Some(8));
    assert_eq!(Abi::Win64.stack_arg_offset(4, false), Some(32));
    assert_eq!(Abi::Win64.stack_arg_offset(5, false), Some(40));
    assert_eq!(Abi::I386Cdecl.stack_arg_offset(0, false), Some(4));
    assert_eq!(Abi::I386Cdecl.stack_arg_offset(1, false), Some(8));
    assert_eq!(Abi::Aarch64Aapcs64.stack_arg_offset(8, false), Some(0));
    assert_eq!(Abi::Aarch64Aapcs64.stack_arg_offset(9, false), Some(8));
    assert_eq!(Abi::ArmAapcs.stack_arg_offset(4, false), Some(0));
    assert_eq!(Abi::RiscvLp64d.stack_arg_offset(8, false), Some(0));
    assert_eq!(Abi::MipsO32.stack_arg_offset(4, false), Some(16));
    assert_eq!(Abi::MipsO32.stack_arg_offset(5, false), Some(20));
    assert_eq!(Abi::Ppc64SysV.stack_arg_offset(8, false), Some(48));
    assert_eq!(Abi::Ppc64SysV.stack_arg_offset(9, false), Some(56));
}

#[test]
fn stack_arg_offset_hidden_return_ptr_shifts_one_slot() {
    assert_eq!(Abi::SysV64.stack_arg_offset(5, true), Some(0));
    assert_eq!(Abi::SysV64.stack_arg_offset(6, true), Some(8));
    assert_eq!(Abi::Win64.stack_arg_offset(3, true), Some(32));
    assert_eq!(Abi::Win64.stack_arg_offset(4, true), Some(40));
    assert_eq!(Abi::I386Cdecl.stack_arg_offset(0, true), Some(8));
    assert_eq!(Abi::Aarch64Aapcs64.stack_arg_offset(7, true), Some(0));
    assert_eq!(Abi::MipsO32.stack_arg_offset(3, true), Some(16));
}

#[test]
fn canonicalize_reg_per_abi() {
    assert_eq!(Abi::SysV64.canonicalize_reg("eax"), "rax");
    assert_eq!(Abi::SysV64.canonicalize_reg("sil"), "rsi");
    assert_eq!(Abi::SysV64.canonicalize_reg("r8d"), "r8");
    assert_eq!(Abi::SysV64.canonicalize_reg("ah"), "rax");
    assert_eq!(Abi::SysV64.canonicalize_reg(" EAX "), "rax");
    assert_eq!(Abi::Win64.canonicalize_reg("ecx"), "rcx");
    assert_eq!(Abi::I386Cdecl.canonicalize_reg("dil"), "rdi");
    assert_eq!(Abi::Aarch64Aapcs64.canonicalize_reg("X0"), "x0");
    assert_eq!(Abi::Aarch64Aapcs64.canonicalize_reg("w0"), "w0");
    assert_eq!(Abi::ArmAapcs.canonicalize_reg("R3"), "r3");
    assert_eq!(Abi::RiscvLp64d.canonicalize_reg("A0"), "a0");
    assert_eq!(Abi::MipsO32.canonicalize_reg("$A0"), "$a0");
    assert_eq!(Abi::MipsO32.canonicalize_reg("$V0"), "$v0");
    assert_eq!(Abi::Ppc64SysV.canonicalize_reg("R10"), "r10");
    assert_eq!(Abi::Unknown.canonicalize_reg(" RAX "), "rax");
}
