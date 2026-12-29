//! Library-level unit tests for the decompiler backends, moved from the
//! `#[cfg(test)]` modules in `src/decompilers/mod.rs`,
//! `src/decompilers/pattern.rs` and `src/decompilers/passes.rs` and
//! exercised through the public `decompilation_craft` API.

use decompilation_craft::decompilers::passes::{
    const_fold, copy_prop, dead_assign_elim, expr_prop, run_default_passes, run_to_fixpoint,
    simplify_algebra,
};
use decompilation_craft::decompilers::pattern::lift;
use decompilation_craft::decompilers::{
    ghidra_style, retype_prototype_pointer_args, structure_loops,
};
use decompilation_craft::ir::{BinOp, IrBlock, IrFunction, IrStmt, IrValue};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::PseudoLine;

// Tests from src/decompilers/mod.rs

#[test]
fn ghidra_restyles_tokens() {
    let lines = vec![PseudoLine::new(
        0,
        "unsigned __int64 __fastcall sub_401100(__int64 a1)",
        None,
    )];
    let out = ghidra_style(lines);
    assert_eq!(
        out[0].text, "undefined8 FUN_401100(undefined8 param_1)",
        "{}",
        out[0].text
    );
    let lines = vec![PseudoLine::new(
        1,
        "  v2 = f(a1); // keep \"v9\" as-is",
        None,
    )];
    let out = ghidra_style(lines);
    assert!(out[0].text.contains("iVar2"), "{}", out[0].text);
    assert!(out[0].text.contains("/* keep"), "{}", out[0].text);
    assert!(out[0].text.contains("\"v9\""), "{}", out[0].text);
}

fn pl(indent: u8, text: &str) -> PseudoLine {
    PseudoLine::new(indent, text, None)
}

fn joined(lines: &[PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn loop_bottom_tested_becomes_do_while() {
    // No preheader guard: the body runs at least once.
    let lines = vec![
        pl(1, "v1 = 0;"),
        pl(1, "LABEL_1:"),
        pl(1, "v2 = v2 + a1;"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
        pl(1, "return v2;"),
    ];
    let out = structure_loops(lines);
    let text = joined(&out);
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while (v1 < 5);"), "{text}");
    assert!(!text.contains("while (v1 < 5) {"), "{text}");
    assert!(text.contains("  v2 = v2 + a1;"), "{text}");
    assert!(!text.contains("LABEL_1"), "{text}");
    assert_eq!(out[2].indent, 2, "{text}");
    assert_eq!(out[4].text, "} while (v1 < 5);", "{text}");
    assert!(text.contains("  return v2;"), "{text}");
}

#[test]
fn loop_preheader_guard_is_kept() {
    // The guard within the lines before the label stays; the
    // back-edge condition becomes the `while` condition.
    let lines = vec![
        pl(1, "v1 = 0;"),
        pl(1, "if ( v1 >= 5 ) goto LABEL_2;"),
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if (v1 < 5) goto LABEL_1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
    ];
    let out = structure_loops(lines);
    let text = joined(&out);
    assert!(text.contains("if ( v1 >= 5 ) goto LABEL_2;"), "{text}");
    assert!(text.contains("while (v1 < 5) {"), "{text}");
    assert!(text.contains("LABEL_2:"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
}

#[test]
fn loop_top_tested_becomes_while() {
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "if ( i >= 10 ) goto LABEL_2;"),
        pl(1, "i = i + 1;"),
        pl(1, "goto LABEL_1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return i;"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(text.contains("while (i < 10) {"), "{text}");
    assert!(text.contains("i = i + 1;"), "{text}");
    assert!(text.contains("LABEL_2:"), "{text}");
    assert!(!text.contains("LABEL_1"), "{text}");
    assert!(!text.contains("goto LABEL_2"), "{text}");
}

#[test]
fn loop_two_back_edges_unchanged() {
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
    ];
    let out = structure_loops(lines);
    assert_eq!(out.len(), 4);
    let text = joined(&out);
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(!text.contains("while ("), "{text}");
}

#[test]
fn loop_external_goto_into_body_unchanged() {
    // A goto from before the header into the middle of the body:
    // folding would strand it inside the loop, so leave it.
    let lines = vec![
        pl(1, "if ( v2 ) goto LABEL_2;"),
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "LABEL_2:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(!text.contains("while ("), "{text}");
    assert!(!text.contains("do {"), "{text}");
}

#[test]
fn loop_internal_goto_stays_inside_do_while() {
    // A forward goto between body lines keeps its label and still
    // folds with the loop around it.
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "if ( v2 ) goto LABEL_2;"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "LABEL_2:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while (v1 < 5);"), "{text}");
    assert!(text.contains("goto LABEL_2;"), "{text}");
    assert!(text.contains("LABEL_2:"), "{text}");
    assert!(!text.contains("LABEL_1"), "{text}");
}

#[test]
fn loop_while1_exit_guard_becomes_break() {
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 >= 10 ) goto LABEL_2;"),
        pl(1, "goto LABEL_1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(text.contains("while (1) {"), "{text}");
    assert!(text.contains("if (v1 >= 10) break;"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
    assert!(!text.contains("goto LABEL_2"), "{text}");
    assert!(text.contains("LABEL_2:"), "{text}");
}

#[test]
fn loop_do_while_exit_guard_becomes_break() {
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 >= 10 ) goto LABEL_2;"),
        pl(1, "if (v1 < 100) goto LABEL_1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("if (v1 >= 10) break;"), "{text}");
    assert!(text.contains("} while (v1 < 100);"), "{text}");
    assert!(!text.contains("goto"), "{text}");
}

#[test]
fn loop_duplicate_label_unchanged() {
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "v1 = v1 + 1;"),
        pl(1, "if ( v1 < 5 ) goto LABEL_1;"),
        pl(1, "LABEL_1:"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(!text.contains("while ("), "{text}");
}

#[test]
fn nested_loops_become_do_whiles() {
    let lines = vec![
        pl(1, "LABEL_1:"),
        pl(1, "LABEL_2:"),
        pl(1, "j = j + 1;"),
        pl(1, "if ( j < 3 ) goto LABEL_2;"),
        pl(1, "i = i + 1;"),
        pl(1, "if ( i < 3 ) goto LABEL_1;"),
    ];
    let text = joined(&structure_loops(lines));
    assert!(text.contains("do {"), "{text}");
    assert!(text.contains("} while (i < 3);"), "{text}");
    assert!(text.contains("} while (j < 3);"), "{text}");
    assert!(!text.contains("LABEL_"), "{text}");
    assert!(!text.contains("goto"), "{text}");
}

#[test]
fn prototype_pointer_args_retyped() {
    let mut types = std::collections::HashMap::new();
    types.insert("a1".to_string(), "char*".to_string());
    types.insert("a2".to_string(), "int".to_string());
    let out = retype_prototype_pointer_args(
        "unsigned __int64 __fastcall f(__int64 a1, __int64 a2)",
        &types,
    );
    assert_eq!(out, "unsigned __int64 __fastcall f(char *a1, __int64 a2)");

    types.insert("a2".to_string(), "void*".to_string());
    let out = retype_prototype_pointer_args(
        "unsigned __int64 __fastcall f(__int64 a1, __int64 *a2)",
        &types,
    );
    assert_eq!(out, "unsigned __int64 __fastcall f(char *a1, void *a2)");

    let types2 = std::collections::HashMap::new();
    assert_eq!(
        retype_prototype_pointer_args("int f(int a1)", &types2),
        "int f(int a1)"
    );
}
// Tests from src/decompilers/pattern.rs

fn lift_hex(hex: &str, name: &str) -> String {
    let bytes: Vec<u8> = hex
        .split_whitespace()
        .map(|h| u8::from_str_radix(h, 16).unwrap())
        .collect();
    let ins = linear_sweep(&bytes, 0x401100);
    let lines = lift(name, &ins, "x86_64", &|_| None, &|_| None);
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn simple_return_function() {
    // push rbp; mov rbp,rsp; mov [rbp-8], edi; mov eax,[rbp-8]; add eax,1; pop rbp; ret
    let text = lift_hex("55 48 89 e5 89 7d f8 8b 45 f8 83 c0 01 5d c3", "f");
    assert!(text.contains("a1"), "{text}");
    assert!(text.contains("a1 + 1"), "{text}");
    assert!(text.contains("return"), "{text}");
}

#[test]
fn call_statement_and_string_arg() {
    // lea rdi,[rip+0x10]; call rel32; xor eax,eax; ret
    let bytes_text = lift_hex("48 8d 3d 10 00 00 00 e8 00 00 00 00 31 c0 c3", "g");
    // lea is 7 bytes at 0x401100, call is 5 bytes at 0x401107 with
    // rel32 0, so the target is 0x40110C (the next instruction).
    assert!(bytes_text.contains("sub_40110C"), "{bytes_text}");
    assert!(bytes_text.contains("return 0;"), "{bytes_text}");
}

#[test]
fn div_idiv_imul_and_shift_expressions() {
    // mov eax,edi; cqo; idiv ebx; mov eax,edx; pop rbp; ret -> remainder
    let text = lift_hex("55 48 89 e5 89 f8 99 f7 fb 89 d0 5d c3", "d");
    assert!(text.contains("return (a1 % v1);"), "{text}");
    assert!(!text.contains("/*"), "{text}");
    // imul eax, edi, 3 -> (a1 * 3)
    let text = lift_hex("55 48 89 e5 69 c7 03 00 00 00 5d c3", "m");
    assert!(text.contains("return (a1 * 3);"), "{text}");
    // mov ebx,edi; imul ebx,ecx; shl ebx,2; mov eax,ebx; ret
    let text = lift_hex("55 48 89 e5 89 fb 0f af d9 c1 e3 02 89 d8 5d c3", "s");
    assert!(text.contains("v1 = v1 * a4;"), "{text}");
    assert!(text.contains("v1 = v1 << 2;"), "{text}");
    assert!(!text.contains("/*"), "{text}");
}

#[test]
fn movsx_movzx_casts_and_neg() {
    // movsx eax, byte ptr [rdi]; pop rbp; ret
    let text = lift_hex("55 48 89 e5 0f be 07 5d c3", "x");
    assert!(text.contains("return (__int8)*a1;"), "{text}");
    // movzx eax, byte ptr [rdi]
    let text = lift_hex("55 48 89 e5 0f b6 07 5d c3", "z");
    assert!(text.contains("return (unsigned __int8)*a1;"), "{text}");
    // mov eax,edi; add eax,1; neg eax; ret -> deferred negation
    let text = lift_hex("55 48 89 e5 89 f8 83 c0 01 f7 d8 5d c3", "n");
    assert!(text.contains("return (-(a1 + 1));"), "{text}");
}

#[test]
fn struct_field_arrow_and_lea_arithmetic() {
    // mov eax, [rdi+8]
    let text = lift_hex("55 48 89 e5 8b 47 08 5d c3", "f8");
    assert!(text.contains("return a1->field_8;"), "{text}");
    // mov eax, [rdi+0x200] -> too far for a field, subscript form stays
    let text = lift_hex("55 48 89 e5 8b 87 00 02 00 00 5d c3", "f9");
    assert!(text.contains("a1[512]"), "{text}");
    assert!(!text.contains("field_512"), "{text}");
    // lea rsi, [rdi+8]; mov eax, esi
    let text = lift_hex("55 48 89 e5 48 8d 77 08 89 f0 5d c3", "la");
    assert!(text.contains("&a1->field_8"), "{text}");
    // lea rax, [rbx+rcx*4+8]
    let text = lift_hex("55 48 89 e5 48 8d 44 8b 08 5d c3", "lb");
    assert!(text.contains("a4 * 4 + 8"), "{text}");
    // lea rax, [rbx+rcx+8] (unscaled second register is the index)
    let text = lift_hex("55 48 89 e5 48 8d 44 0b 08 5d c3", "lc");
    assert!(text.contains("a4 + v1 + 8"), "{text}");
}

#[test]
fn setcc_materialises_condition() {
    // test edi,edi; sete al; movzx eax,al; pop rbp; ret
    let text = lift_hex("55 48 89 e5 85 ff 0f 94 c0 0f b6 c0 5d c3", "c");
    assert!(text.contains("(a1 == 0) ? 1 : 0"), "{text}");
    assert!(!text.contains("/*"), "{text}");
    // cmp edi,5; sete [rbp-8]; pop rbp; ret (memory destination)
    let text = lift_hex("55 48 89 e5 83 ff 05 0f 94 45 f8 5d c3", "cm");
    assert!(text.contains(" = (a1 == 5) ? 1 : 0;"), "{text}");
    assert!(!text.contains("/*"), "{text}");
}

#[test]
fn call_args_are_regs_written_since_previous_call() {
    // mov [rbp-8],edi; mov edi,1; mov esi,2; mov edx,3; call;
    // mov eax,[rbp-8]; mov edi,eax; lea rdi,[rip+0x10]; mov esi,5; call
    // The edx setup belongs to the first call only: the second call
    // takes exactly the two registers written after it.
    let text = lift_hex(
        "55 48 89 e5 89 7d f8 bf 01 00 00 00 be 02 00 00 00 ba 03 00 00 00 \
         e8 00 00 00 00 8b 45 f8 89 c7 48 8d 3d 10 00 00 00 be 05 00 00 00 \
         e8 00 00 00 00 31 c0 5d c3",
        "ca",
    );
    assert!(text.contains("sub_40111B(1, 2, 3)"), "{text}");
    assert!(text.contains("sub_401131(&unk_401137, 5);"), "{text}");
}

#[test]
fn call_arg_loaded_from_arg_slot_is_passed() {
    // mov [rbp-8],edi; mov rdi,[rbp-8]; mov esi,5; call
    // The loaded value is written to rdi, so it is an argument even
    // though its text is the bare incoming `a1`.
    let text = lift_hex(
        "55 48 89 e5 89 7d f8 8b 7d f8 be 05 00 00 00 e8 00 00 00 00 31 c0 5d c3",
        "cb",
    );
    assert!(text.contains("sub_401114(a1, 5)"), "{text}");
}

#[test]
fn dead_lines_after_ret_are_skipped_until_jump_target() {
    // cmp edi,5; jl target; ret; nop*50; mov ebx,99; add ebx,1;
    // target: xor eax,eax; ret
    // The 50 nops keep jl's target over 48 instructions away, so the
    // jump stays a `goto` instead of becoming a structured `if`.
    let mut bytes = vec![
        0x83, 0xff, 0x05, // cmp edi, 5
        0x7c, 0x3b, // jl +0x3b -> target below
        0xc3, // ret
    ];
    bytes.extend([0x90; 50]); // nop (dead)
    bytes.extend([
        0xbb, 0x63, 0x00, 0x00, 0x00, // mov ebx, 99 (dead)
        0x83, 0xc3, 0x01, // add ebx, 1 (dead)
        0x31, 0xc0, // target: xor eax, eax
        0xc3, // ret
    ]);
    let ins = linear_sweep(&bytes, 0x401100);
    let text = lift("dead", &ins, "x86_64", &|_| None, &|_| None)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("goto LABEL_1;"), "{text}");
    assert!(!text.contains("= 99"), "{text}");
    assert!(!text.contains("+= 1"), "{text}");
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(text.contains("return 0;"), "{text}");
    assert!(text.trim_end().ends_with('}'), "{text}");

    // jmp target; mov ebx,99; add ebx,1; target: xor eax,eax; ret
    let text = lift_hex("eb 08 bb 63 00 00 00 83 c3 01 31 c0 c3", "dead2");
    assert!(text.contains("goto LABEL_1;"), "{text}");
    assert!(!text.contains("= 99"), "{text}");
    assert!(!text.contains("+= 1"), "{text}");
    assert!(text.contains("LABEL_1:"), "{text}");
    assert!(text.contains("return 0;"), "{text}");
}

// Tests from src/decompilers/passes.rs

fn reg(name: &str) -> IrValue {
    IrValue::Reg(name.to_string())
}

fn expr(s: &str) -> IrValue {
    IrValue::Expr(s.to_string())
}

fn assign(dst: &str, src: IrValue) -> IrStmt {
    IrStmt::Assign { dst: reg(dst), src }
}

fn func(blocks: Vec<IrBlock>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x1000,
        blocks,
    }
}

fn block(name: &str, stmts: Vec<IrStmt>) -> IrBlock {
    IrBlock {
        name: name.to_string(),
        addr: None,
        stmts,
    }
}

fn assign_src(ir: &IrFunction, block_idx: usize, stmt_idx: usize) -> IrValue {
    match &ir.blocks[block_idx].stmts[stmt_idx] {
        IrStmt::Assign { src, .. } => src.clone(),
        other => panic!("expected assign, got {other:?}"),
    }
}

fn return_value(ir: &IrFunction, block_idx: usize, stmt_idx: usize) -> IrValue {
    match &ir.blocks[block_idx].stmts[stmt_idx] {
        IrStmt::Return(Some(v)) => v.clone(),
        other => panic!("expected return value, got {other:?}"),
    }
}

#[test]
fn folds_reg_into_expr_and_return() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("x", IrValue::Imm(5)),
            assign("y", expr("x + 3")),
            IrStmt::Return(Some(reg("y"))),
        ],
    )]);
    const_fold(&mut ir);
    assert_eq!(assign_src(&ir, 0, 1), IrValue::Imm(8));
    assert_eq!(return_value(&ir, 0, 2), IrValue::Imm(8));
}

#[test]
fn folds_int_exprs_and_leaves_unknowns() {
    let cases: Vec<(&str, IrValue)> = vec![
        ("0x10 << 2", IrValue::Imm(64)),
        ("5 * -3", IrValue::Imm(-15)),
        ("-0x5 + 1", IrValue::Imm(-4)),
        ("(5 + 3)", IrValue::Imm(8)),
        ("5 == 5", IrValue::Imm(1)),
        ("x == x", expr("x == x")),
        ("6 / 2", expr("6 / 2")),
        ("5 << 64", expr("5 << 64")),
        ("rax + 3", expr("rax + 3")),
    ];
    for (text, expected) in cases {
        let mut ir = func(vec![block("entry", vec![assign("y", expr(text))])]);
        const_fold(&mut ir);
        assert_eq!(assign_src(&ir, 0, 0), expected, "{text}");
    }
}

#[test]
fn call_clobbers_known_regs() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("x", IrValue::Imm(5)),
            IrStmt::Call {
                target: IrValue::Sym("foo".to_string()),
                args: vec![reg("x")],
                ret: Some(reg("rax")),
            },
            assign("y", reg("x")),
            IrStmt::Return(Some(reg("x"))),
        ],
    )]);
    const_fold(&mut ir);
    match &ir.blocks[0].stmts[1] {
        IrStmt::Call { args, .. } => assert_eq!(args[0], IrValue::Imm(5)),
        other => panic!("expected call, got {other:?}"),
    }
    assert_eq!(assign_src(&ir, 0, 2), reg("x"));
    assert_eq!(return_value(&ir, 0, 3), reg("x"));
}

#[test]
fn nonconst_assign_invalidates() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("x", IrValue::Imm(5)),
            assign("x", expr("rax + 1")),
            assign("y", reg("x")),
            IrStmt::Return(Some(reg("y"))),
        ],
    )]);
    const_fold(&mut ir);
    assert_eq!(assign_src(&ir, 0, 2), reg("x"));
    assert_eq!(return_value(&ir, 0, 3), reg("y"));
}

#[test]
fn cross_block_not_propagated() {
    let mut ir = func(vec![
        block("entry", vec![assign("x", IrValue::Imm(5))]),
        block(
            "next",
            vec![assign("y", reg("x")), IrStmt::Return(Some(reg("y")))],
        ),
    ]);
    const_fold(&mut ir);
    assert_eq!(assign_src(&ir, 1, 0), reg("x"));
    assert_eq!(return_value(&ir, 1, 1), reg("y"));
}

#[test]
fn dead_assign_removed() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("dead", IrValue::Imm(5)),
            assign("tmp", reg("dead")),
            assign("live", IrValue::Imm(6)),
            IrStmt::Return(Some(reg("live"))),
        ],
    )]);
    dead_assign_elim(&mut ir);
    assert_eq!(ir.blocks[0].stmts.len(), 2);
    assert_eq!(assign_src(&ir, 0, 0), IrValue::Imm(6));
    assert_eq!(return_value(&ir, 0, 1), reg("live"));
}

#[test]
fn dead_assign_shadowed_by_reassignment() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("x", IrValue::Imm(1)),
            assign("x", IrValue::Imm(2)),
            IrStmt::Return(Some(reg("x"))),
        ],
    )]);
    dead_assign_elim(&mut ir);
    assert_eq!(ir.blocks[0].stmts.len(), 2);
    assert_eq!(assign_src(&ir, 0, 0), IrValue::Imm(2));
}

#[test]
fn dead_assign_keeps_cross_block_use() {
    let mut ir = func(vec![
        block("entry", vec![assign("x", IrValue::Imm(5))]),
        block("next", vec![IrStmt::Return(Some(reg("x")))]),
    ]);
    dead_assign_elim(&mut ir);
    assert_eq!(ir.blocks[0].stmts.len(), 1);
    assert_eq!(assign_src(&ir, 0, 0), IrValue::Imm(5));
}

#[test]
fn run_default_passes_folds_then_eliminates() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("x", IrValue::Imm(5)),
            assign("y", expr("x + 2")),
            assign("dead", IrValue::Imm(9)),
            IrStmt::Return(Some(reg("y"))),
        ],
    )]);
    run_default_passes(&mut ir);
    assert_eq!(ir.blocks[0].stmts.len(), 1);
    assert_eq!(return_value(&ir, 0, 0), IrValue::Imm(7));
}

#[test]
fn fixpoint_chain_collapses_to_const() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("x", IrValue::Imm(5)),
            assign("y", expr("x + 3")),
            assign("z", expr("y + 1")),
            assign("w", reg("z")),
            IrStmt::Return(Some(reg("z"))),
        ],
    )]);
    let iters = run_to_fixpoint(&mut ir, 10);
    assert!(
        iters > 1,
        "expected a confirming pass after the collapse, ran {iters}"
    );
    assert_eq!(ir.blocks[0].stmts.len(), 1);
    assert_eq!(return_value(&ir, 0, 0), IrValue::Imm(9));
}

#[test]
fn copy_prop_substitutes_and_invalidates_on_redefinition() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("tmp", reg("rax")),         // 0: tmp -> rax
            assign("y", reg("tmp")),           // 1: -> rax
            assign("z", expr("tmpfoo + tmp")), // 2: whole-word token only
            IrStmt::Store {
                dst: reg("tmp"),
                src: reg("tmp"),
            }, // 3: both sides -> rax
            assign("rax", reg("rcx")),         // 4: redefines the source
            assign("w", reg("tmp")),           // 5: copy gone, stays tmp
            assign("tmp", reg("rdx")),         // 6: tmp -> rdx
            assign("q", reg("tmp")),           // 7: -> rdx
            assign("tmp", expr("rsi + 1")),    // 8: redefines the destination
            assign("r", reg("tmp")),           // 9: copy gone, stays tmp
            IrStmt::Return(Some(reg("tmp"))),  // 10: stays tmp
        ],
    )]);
    copy_prop(&mut ir);
    assert_eq!(assign_src(&ir, 0, 1), reg("rax"));
    assert_eq!(assign_src(&ir, 0, 2), expr("tmpfoo + rax"));
    match &ir.blocks[0].stmts[3] {
        IrStmt::Store { dst, src } => {
            assert_eq!(*dst, reg("rax"));
            assert_eq!(*src, reg("rax"));
        }
        other => panic!("expected store, got {other:?}"),
    }
    assert_eq!(assign_src(&ir, 0, 5), reg("tmp"));
    assert_eq!(assign_src(&ir, 0, 7), reg("rdx"));
    assert_eq!(assign_src(&ir, 0, 9), reg("tmp"));
    assert_eq!(return_value(&ir, 0, 10), reg("tmp"));
}

#[test]
fn copy_prop_rewrites_branch_cond_and_call_args() {
    let mut ir = func(vec![
        block(
            "entry",
            vec![
                assign("tmp", reg("rax")),
                IrStmt::Branch {
                    cond: Some("tmp != 0".to_string()),
                    target: "next".to_string(),
                },
            ],
        ),
        block(
            "next",
            vec![
                assign("tmp", reg("rax")),
                IrStmt::Call {
                    target: IrValue::Sym("foo".to_string()),
                    args: vec![reg("tmp"), expr("tmp + 1")],
                    ret: Some(reg("rcx")),
                },
                assign("y", reg("tmp")),
                IrStmt::Return(Some(reg("y"))),
            ],
        ),
    ]);
    copy_prop(&mut ir);
    match &ir.blocks[0].stmts[1] {
        IrStmt::Branch { cond, .. } => {
            assert_eq!(cond.as_deref(), Some("rax != 0"));
        }
        other => panic!("expected branch, got {other:?}"),
    }
    match &ir.blocks[1].stmts[1] {
        IrStmt::Call { args, .. } => {
            assert_eq!(args[0], reg("rax"));
            assert_eq!(args[1], expr("rax + 1"));
        }
        other => panic!("expected call, got {other:?}"),
    }
    // Neither tmp nor rax is callee-saved, so the copy dies at the call.
    assert_eq!(assign_src(&ir, 1, 2), reg("tmp"));
}

#[test]
fn copy_prop_call_keeps_only_callee_saved_copies() {
    let mut ir = func(vec![
        block(
            "entry",
            vec![
                assign("rbx", reg("r12")),
                IrStmt::Call {
                    target: IrValue::Sym("foo".to_string()),
                    args: vec![reg("rbx")],
                    ret: Some(reg("rax")),
                },
                assign("y", reg("rbx")),
                IrStmt::Return(Some(reg("y"))),
            ],
        ),
        block(
            "mixed",
            vec![
                assign("rbx", reg("rax")),
                IrStmt::Call {
                    target: IrValue::Sym("foo".to_string()),
                    args: vec![reg("rbx")],
                    ret: Some(reg("rcx")),
                },
                assign("y", reg("rbx")),
                IrStmt::Return(Some(reg("y"))),
            ],
        ),
    ]);
    copy_prop(&mut ir);
    // Both rbx and r12 survive a call, so the copy still holds.
    assert_eq!(assign_src(&ir, 0, 2), reg("r12"));
    // rax does not survive a call, so rbx = rax no longer holds after it.
    assert_eq!(assign_src(&ir, 1, 2), reg("rbx"));
}

#[test]
fn simplify_algebra_applies_identities_and_leaves_rest() {
    let cases: Vec<(&str, &str)> = vec![
        ("x + 0", "x"),
        ("0 + x", "x"),
        ("x - 0", "x"),
        ("x * 1", "x"),
        ("1 * x", "x"),
        ("x * 0", "0"),
        ("0 * x", "0"),
        ("x & 0", "0"),
        ("0 & x", "0"),
        ("x | 0", "x"),
        ("0 | x", "x"),
        ("x ^ 0", "x"),
        ("0 ^ x", "x"),
        ("x << 0", "x"),
        ("x >> 0", "x"),
        ("x - x", "0"),
        ("x ^ x", "0"),
        ("(x)", "x"),
        ("((x))", "x"),
        ("(x + y)", "x + y"),
        ("(x + 0)", "x"),
        ("x+0", "x"),
        ("rax + 0x0", "rax"),
        ("x * 0x1", "x"),
        ("5 + 0", "5"),
        ("0x10 << 0", "0x10"),
        // Not whole-expression single-operand identities: unchanged.
        ("x + 1", "x + 1"),
        ("x * 2", "x * 2"),
        ("x - y", "x - y"),
        ("0 - x", "0 - x"),
        ("0 << x", "0 << x"),
        ("x & 1", "x & 1"),
        ("x << 1", "x << 1"),
        ("x / 1", "x / 1"),
        ("x == x", "x == x"),
        ("x + 0 + y", "x + 0 + y"),
        ("x + y + 0", "x + y + 0"),
        ("(x + y) + 0", "(x + y) + 0"),
        ("(x, y)", "(x, y)"),
    ];
    for (text, expected) in cases {
        let mut ir = func(vec![block("entry", vec![assign("y", expr(text))])]);
        simplify_algebra(&mut ir);
        assert_eq!(assign_src(&ir, 0, 0), expr(expected), "{text}");
    }
}

#[test]
fn simplify_algebra_rewrites_store_call_and_return_exprs() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            IrStmt::Store {
                dst: expr("p + 0"),
                src: expr("x * 1"),
            },
            IrStmt::Call {
                target: IrValue::Sym("foo".to_string()),
                args: vec![expr("x ^ 0")],
                ret: None,
            },
            IrStmt::Return(Some(expr("x - x"))),
        ],
    )]);
    simplify_algebra(&mut ir);
    match &ir.blocks[0].stmts[0] {
        IrStmt::Store { dst, src } => {
            assert_eq!(*dst, expr("p"));
            assert_eq!(*src, expr("x"));
        }
        other => panic!("expected store, got {other:?}"),
    }
    match &ir.blocks[0].stmts[1] {
        IrStmt::Call { args, .. } => assert_eq!(args[0], expr("x")),
        other => panic!("expected call, got {other:?}"),
    }
    assert_eq!(return_value(&ir, 0, 2), expr("0"));
}

#[test]
fn fixpoint_with_copy_prop_and_algebra_terminates() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("tmp", reg("rax")),
            assign("y", expr("tmp + 0")),
            assign("z", reg("y")),
            IrStmt::Return(Some(reg("z"))),
        ],
    )]);
    let iters = run_to_fixpoint(&mut ir, 10);
    assert!(
        iters < 10,
        "did not stabilize within 10 iterations: {iters}"
    );
    // expr_prop also propagates the simplified `y` expression
    // through `z` to the return, so every assign is dead now.
    assert_eq!(ir.blocks[0].stmts.len(), 1);
    assert_eq!(return_value(&ir, 0, 0), expr("rax"));
}

#[test]
fn expr_prop_frame_store_uses_rsp_minus_4() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("rsp", expr("rsp - 4")),
            IrStmt::Store {
                dst: expr("[rsp]"),
                src: reg("rax"),
            },
            IrStmt::Return(None),
        ],
    )]);
    expr_prop(&mut ir);
    // The defining assignment itself is kept; dead_assign_elim in
    // the fixpoint loop is responsible for removing assigns.
    assert_eq!(assign_src(&ir, 0, 0), expr("rsp - 4"));
    match &ir.blocks[0].stmts[1] {
        IrStmt::Store { dst, .. } => {
            assert_eq!(*dst, expr("[rsp - 4]"));
            let text = match dst {
                IrValue::Expr(s) => s.clone(),
                other => panic!("expected expr store dst, got {other:?}"),
            };
            assert!(text.contains("rsp - 4"), "{text}");
            assert!(!text.contains("[rsp]"), "{text}");
        }
        other => panic!("expected store, got {other:?}"),
    }
}

#[test]
fn expr_prop_limits_big_expr_to_single_use() {
    // Three top-level operators and two uses: too costly to
    // propagate to both.
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("tmp", expr("a + b + c + d")),
            assign("x", reg("tmp")),
            assign("y", reg("tmp")),
            IrStmt::Return(Some(reg("x"))),
        ],
    )]);
    expr_prop(&mut ir);
    assert_eq!(assign_src(&ir, 0, 1), reg("tmp"));
    assert_eq!(assign_src(&ir, 0, 2), reg("tmp"));

    // The same expression with a single use propagates.
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("tmp", expr("a + b + c + d")),
            assign("x", reg("tmp")),
            IrStmt::Return(Some(reg("x"))),
        ],
    )]);
    expr_prop(&mut ir);
    assert_eq!(assign_src(&ir, 0, 1), expr("a + b + c + d"));

    // A cheap expression (one operator) propagates to both uses.
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("tmp", expr("a + b")),
            assign("x", reg("tmp")),
            assign("y", reg("tmp")),
            IrStmt::Return(Some(reg("x"))),
        ],
    )]);
    expr_prop(&mut ir);
    assert_eq!(assign_src(&ir, 0, 1), expr("a + b"));
    assert_eq!(assign_src(&ir, 0, 2), expr("a + b"));
}

#[test]
fn expr_prop_call_clobbers_caller_saved_exprs() {
    // The call returns nothing, so only the caller-saved rule can
    // drop the tracked expression.
    let call = || IrStmt::Call {
        target: IrValue::Sym("foo".to_string()),
        args: vec![],
        ret: None,
    };
    let mut ir = func(vec![
        block(
            "rax_case",
            vec![
                assign("t", expr("rax + 1")),
                call(),
                assign("y", reg("t")),
                IrStmt::Return(Some(reg("y"))),
            ],
        ),
        block(
            "rbx_case",
            vec![
                assign("t", expr("rbx + 1")),
                call(),
                assign("y", reg("t")),
                IrStmt::Return(Some(reg("y"))),
            ],
        ),
    ]);
    expr_prop(&mut ir);
    // rax is caller-saved: the expression does not survive the call.
    assert_eq!(assign_src(&ir, 0, 2), reg("t"));
    // rbx is callee-saved: the expression still propagates.
    assert_eq!(assign_src(&ir, 1, 2), expr("rbx + 1"));
}

#[test]
fn expr_prop_tree_def_and_mem_base() {
    let mut ir = func(vec![
        block(
            "tree_case",
            vec![
                assign("t", IrValue::binop(BinOp::Sub, reg("rsp"), IrValue::Imm(4))),
                assign("y", reg("t")),
                IrStmt::Return(Some(reg("y"))),
            ],
        ),
        block(
            "mem_case",
            vec![
                assign("rsp", expr("rsp - 4")),
                IrStmt::Store {
                    dst: IrValue::Mem {
                        base: Some(Box::new(reg("rsp"))),
                        offset: 0,
                        size: 8,
                    },
                    src: IrValue::Imm(1),
                },
                IrStmt::Return(None),
            ],
        ),
    ]);
    expr_prop(&mut ir);
    // A Tree definition is rendered with display() when propagated
    // into a structured Reg operand.
    assert_eq!(assign_src(&ir, 0, 1), expr("(rsp - 4)"));
    match &ir.blocks[1].stmts[1] {
        IrStmt::Store { dst, .. } => match dst {
            IrValue::Mem { base, .. } => {
                assert_eq!(base.as_deref(), Some(&expr("rsp - 4")));
            }
            other => panic!("expected mem store dst, got {other:?}"),
        },
        other => panic!("expected store, got {other:?}"),
    }
}

#[test]
fn expr_prop_fixpoint_terminates_on_frame_example() {
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("rsp", expr("rsp - 4")),
            IrStmt::Store {
                dst: expr("[rsp]"),
                src: reg("rax"),
            },
            IrStmt::Return(None),
        ],
    )]);
    let iters = run_to_fixpoint(&mut ir, 10);
    assert!(
        iters < 10,
        "did not stabilize within 10 iterations: {iters}"
    );
    match &ir.blocks[0].stmts[1] {
        IrStmt::Store { dst, .. } => assert_eq!(*dst, expr("[rsp - 4]")),
        other => panic!("expected store, got {other:?}"),
    }
}
