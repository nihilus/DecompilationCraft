//! Floating-point type inference coverage for `src/decompiler/types.rs`
//! and the x86/AArch64/RISC-V lifters that feed it, exercised through
//! the public library API.

use decompilation_craft::decompilers::pattern::lift_ir;
use decompilation_craft::decompilers::types::{infer_signature, infer_types};
use decompilation_craft::decompilers::{decompile_ir, decompile_via_ir};
use decompilation_craft::ir::{IrBlock, IrExpr, IrFunction, IrStmt, IrType, IrValue};
use decompilation_craft::model::{Database, Function, Instruction};
use std::collections::HashMap;

fn var(name: &str) -> IrValue {
    IrValue::reg(name)
}

fn func(stmts: Vec<IrStmt>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x401000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(0x401000),
            stmts,
        }],
    }
}

fn assign(dst: &str, src: IrValue) -> IrStmt {
    IrStmt::Assign { dst: var(dst), src }
}

fn ins(addr: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(addr, Vec::new(), mnemonic, operands)
}

fn raw_db(isa: &str, instructions: Vec<Instruction>) -> Database {
    let end = instructions.last().map(|i| i.addr + 1).unwrap_or(0x401000);
    let func = Function {
        addr: 0x401000,
        end,
        name: "f".to_string(),
        instructions,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let mut db = Database::new("types-fp", isa);
    db.format = "raw".to_string();
    db.isa = isa.to_string();
    db.functions = vec![func];
    db
}

fn ty<'a>(types: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    types.get(name).map(String::as_str)
}

fn assert_not_float(types: &HashMap<String, String>, name: &str) {
    let t = ty(types, name);
    assert!(
        !matches!(t, Some("float" | "double")),
        "{name} must stay integer, got {t:?}"
    );
}

#[test]
fn typed_ir_f32_f64_inference_and_signedness_independence() {
    let ir = func(vec![
        assign("x", IrValue::typed(IrType::F32, var("a"))),
        assign("y", IrValue::typed(IrType::F64, var("b"))),
        assign(
            "i",
            IrValue::Tree(Box::new(IrExpr::Cast {
                ty: IrType::I32,
                expr: Box::new(IrExpr::Val(IrValue::typed(IrType::F64, var("y")))),
            })),
        ),
        assign("f_from_i", IrValue::cast(IrType::F32, var("i"))),
        IrStmt::Return(Some(var("x"))),
    ]);
    let types = infer_types(&ir);
    assert_eq!(ty(&types, "x"), Some("float"));
    assert_eq!(ty(&types, "a"), Some("float"));
    assert_eq!(ty(&types, "y"), Some("double"));
    assert_eq!(ty(&types, "b"), Some("double"));
    assert_eq!(ty(&types, "f_from_i"), Some("float"));
    // The source of a cast stays integer (`(float)i`, `(int)y`).
    assert_not_float(&types, "i");
    let sig = infer_signature(&ir, &types);
    assert_eq!(sig.ret, "float");
}

#[test]
fn typed_binop_tree_marks_operands_and_result_double() {
    let f64_val = |name: &str| IrValue::typed(IrType::F64, var(name)).into_expr();
    let ir = func(vec![
        assign(
            "z",
            IrValue::typed(
                IrType::F64,
                IrValue::Tree(Box::new(IrExpr::BinOp {
                    op: decompilation_craft::ir::BinOp::Add,
                    lhs: Box::new(f64_val("p")),
                    rhs: Box::new(f64_val("q")),
                })),
            ),
        ),
        IrStmt::Return(Some(var("z"))),
    ]);
    let types = infer_types(&ir);
    assert_eq!(ty(&types, "z"), Some("double"));
    assert_eq!(ty(&types, "p"), Some("double"));
    assert_eq!(ty(&types, "q"), Some("double"));
    assert_eq!(infer_signature(&ir, &types).ret, "double");
}

#[test]
fn raw_x86_sse_scalar_ops_infer_f32_f64() {
    let ir = func(vec![
        IrStmt::Raw("movss xmm0, xmm1;".to_string()),
        IrStmt::Raw("addss xmm2, xmm0;".to_string()),
        IrStmt::Raw("subsd xmm7, xmm8;".to_string()),
        IrStmt::Raw("cvtss2sd xmm3, xmm2;".to_string()),
        IrStmt::Raw("cvtsi2sd xmm4, eax;".to_string()),
        IrStmt::Raw("cvttsd2si eax, xmm4;".to_string()),
        IrStmt::Raw("ucomisd xmm5, xmm6;".to_string()),
    ]);
    let types = infer_types(&ir);
    for name in ["xmm0", "xmm1", "xmm2"] {
        assert_eq!(ty(&types, name), Some("float"), "{types:?}");
    }
    assert_eq!(ty(&types, "xmm3"), Some("double"), "{types:?}");
    assert_eq!(ty(&types, "xmm4"), Some("double"), "{types:?}");
    for name in ["xmm5", "xmm6", "xmm7", "xmm8"] {
        assert_eq!(ty(&types, name), Some("double"), "{types:?}");
    }
    // Conversion sources/destinations stay integer where the op says so.
    assert_not_float(&types, "eax");
}

#[test]
fn x86_sse_scalar_instruction_stream_lifts_to_fp_types() {
    let ins = vec![
        ins(0x1000, "movss", "xmm1, xmm2"),
        ins(0x1004, "addss", "xmm1, xmm2"),
        ins(0x1008, "cvtss2sd", "xmm3, xmm1"),
        ins(0x100c, "cvtsi2sd", "xmm4, eax"),
        ins(0x1010, "ucomisd", "xmm5, xmm6"),
        ins(0x1014, "ret", ""),
    ];
    let ir = lift_ir("f", &ins, "x86_64", &|_| None, &|_| None);
    let types = infer_types(&ir);
    assert!(
        types.values().any(|t| t == "float"),
        "expected a float-typed local: {types:?}"
    );
    assert!(
        types.values().any(|t| t == "double"),
        "expected a double-typed local: {types:?}"
    );
    // cvtsi2sd's integer source must not be retyped as double.
    let mut checked_int_conversion = false;
    for stmt in &ir.blocks[0].stmts {
        let IrStmt::Assign {
            dst: IrValue::Reg(dst),
            src: IrValue::Tree(expr),
        } = stmt
        else {
            continue;
        };
        let IrExpr::Cast {
            ty: IrType::F64,
            expr,
        } = expr.as_ref()
        else {
            continue;
        };
        let IrExpr::Val(IrValue::Expr(rhs)) = expr.as_ref() else {
            continue;
        };
        let src_name = rhs.trim();
        assert_eq!(ty(&types, dst), Some("double"), "{types:?}");
        assert_not_float(&types, src_name);
        checked_int_conversion = true;
    }
    assert!(
        checked_int_conversion,
        "expected a typed cvtsi2sd assignment in {ir:?}"
    );
    // The ucomisd hint carries the resolved variable names as Raw IR.
    assert!(
        ir.blocks[0]
            .stmts
            .iter()
            .any(|s| matches!(s, IrStmt::Raw(t) if t.contains("ucomisd"))),
        "{ir:?}"
    );
}

#[test]
fn raw_aarch64_scalar_fp_inference() {
    let ir = func(vec![
        IrStmt::Raw("fadd s0, s1, s2;".to_string()),
        IrStmt::Raw("fdiv d0, d1, d2;".to_string()),
        IrStmt::Raw("fcvt s3, d1;".to_string()),
        IrStmt::Raw("fcvt w0, s0;".to_string()),
        IrStmt::Raw("scvtf s4, w1;".to_string()),
        IrStmt::Raw("fcmp d3, d4;".to_string()),
        IrStmt::Raw("ldr s5, [x1];".to_string()),
        IrStmt::Raw("str d5, [x1];".to_string()),
    ]);
    let types = infer_types(&ir);
    for name in ["s0", "s1", "s2", "s3", "s4", "s5"] {
        assert_eq!(ty(&types, name), Some("float"), "{types:?}");
    }
    for name in ["d0", "d1", "d2", "d3", "d4", "d5"] {
        assert_eq!(ty(&types, name), Some("double"), "{types:?}");
    }
    assert_not_float(&types, "w0");
    assert_not_float(&types, "w1");
    assert_not_float(&types, "x1");
}

#[test]
fn aarch64_scalar_fp_instruction_stream_lifts_to_fp_types() {
    let ins = vec![
        ins(0x1000, "fadd", "s0, s1, s2"),
        ins(0x1004, "fmov", "d0, d1"),
        ins(0x1008, "fcvt", "s3, d1"),
        ins(0x100c, "fcvtzs", "w0, s0"),
        ins(0x1010, "scvtf", "s4, w1"),
        ins(0x1014, "fcmp", "d2, d3"),
        ins(0x1018, "ret", ""),
    ];
    let ir = lift_ir("f", &ins, "aarch64", &|_| None, &|_| None);
    let types = infer_types(&ir);
    for name in ["s0", "s1", "s2", "s3", "s4"] {
        assert_eq!(ty(&types, name), Some("float"), "{types:?}");
    }
    for name in ["d0", "d1", "d2", "d3"] {
        assert_eq!(ty(&types, name), Some("double"), "{types:?}");
    }
    assert_not_float(&types, "w0");
    assert_not_float(&types, "w1");
}

#[test]
fn raw_riscv_f_extension_inference() {
    let ir = func(vec![
        IrStmt::Raw("flw f0, 0(a0)".to_string()),
        IrStmt::Raw("fadd.s f1, f0, f2".to_string()),
        IrStmt::Raw("fsw f1, 0(a0)".to_string()),
        IrStmt::Raw("fld f3, 0(a1)".to_string()),
        IrStmt::Raw("fadd.d f4, f3, f5".to_string()),
        IrStmt::Raw("fsd f4, 0(a1)".to_string()),
        IrStmt::Raw("fcvt.s.d f6, f3".to_string()),
        IrStmt::Raw("fcvt.w.s a2, f1".to_string()),
        IrStmt::Raw("flt.d a3, f3, f5".to_string()),
        IrStmt::Raw("fmv.x.d a4, f5".to_string()),
    ]);
    let types = infer_types(&ir);
    for name in ["f0", "f1", "f2", "f6"] {
        assert_eq!(ty(&types, name), Some("float"), "{types:?}");
    }
    for name in ["f3", "f4", "f5"] {
        assert_eq!(ty(&types, name), Some("double"), "{types:?}");
    }
    for name in ["a2", "a3", "a4"] {
        assert_not_float(&types, name);
    }
}

#[test]
fn riscv_f_extension_instruction_stream_lifts_to_fp_types() {
    let ins = vec![
        ins(0x1000, "flw", "f0, 0(a0)"),
        ins(0x1004, "fadd.s", "f1, f0, f2"),
        ins(0x1008, "fsw", "f1, 0(a0)"),
        ins(0x100c, "fld", "f3, 0(a1)"),
        ins(0x1010, "fadd.d", "f4, f3, f5"),
        ins(0x1014, "fsd", "f4, 0(a1)"),
        ins(0x1018, "fcvt.s.d", "f6, f3"),
        ins(0x101c, "fcvt.w.s", "a2, f1"),
        ins(0x1020, "flt.d", "a3, f3, f5"),
        ins(0x1024, "fmv.x.d", "a4, f5"),
        ins(0x1028, "ret", ""),
    ];
    let ir = lift_ir("f", &ins, "riscv64", &|_| None, &|_| None);
    let types = infer_types(&ir);
    for name in ["f0", "f1", "f2", "f6"] {
        assert_eq!(ty(&types, name), Some("float"), "{types:?}");
    }
    for name in ["f3", "f4", "f5"] {
        assert_eq!(ty(&types, name), Some("double"), "{types:?}");
    }
    for name in ["a2", "a3", "a4"] {
        assert_not_float(&types, name);
    }
}

#[test]
fn decompile_ir_preserves_fp_types_across_passes() {
    let cases: [(&str, Vec<Instruction>); 3] = [
        (
            "x86_64",
            vec![
                ins(0x401000, "movss", "xmm0, xmm1"),
                ins(0x401004, "addss", "xmm0, xmm1"),
                ins(0x401008, "cvtss2sd", "xmm2, xmm0"),
                ins(0x40100c, "ret", ""),
            ],
        ),
        (
            "aarch64",
            vec![
                ins(0x401000, "fadd", "s0, s1, s2"),
                ins(0x401004, "fdiv", "d0, d1, d2"),
                ins(0x401008, "ret", ""),
            ],
        ),
        (
            "riscv64",
            vec![
                ins(0x401000, "flw", "f0, 0(a0)"),
                ins(0x401004, "fadd.s", "f1, f0, f2"),
                ins(0x401008, "fsw", "f1, 0(a0)"),
                ins(0x40100c, "fld", "f3, 0(a1)"),
                ins(0x401010, "fadd.d", "f4, f3, f5"),
                ins(0x401014, "fsd", "f4, 0(a1)"),
                ins(0x401018, "ret", ""),
            ],
        ),
    ];
    for (isa, ins) in cases {
        let db = raw_db(isa, ins);
        let ir = decompile_ir(&db, &db.functions[0]);
        let types = infer_types(&ir);
        assert!(
            types.values().any(|t| t == "float"),
            "{isa}: missing float type after passes: {types:?}"
        );
        assert!(
            types.values().any(|t| t == "double"),
            "{isa}: missing double type after passes: {types:?}"
        );
    }
}

#[test]
fn decompile_via_ir_retypes_x86_fp_declaration() {
    let ins = vec![
        ins(0x401000, "movss", "xmm1, xmm2"),
        ins(0x401004, "addss", "xmm1, xmm2"),
        ins(0x401008, "cvtss2sd", "xmm3, xmm1"),
        ins(0x40100c, "ret", ""),
    ];
    let db = raw_db("x86_64", ins);
    let (_ir, lines) = decompile_via_ir(&db, &db.functions[0]);
    let text = lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("float "), "{text}");
    assert!(text.contains("double "), "{text}");
}

#[test]
fn integer_only_code_stays_integer() {
    let ir = func(vec![
        assign("x", IrValue::Expr("y + 1".to_string())),
        assign("y", IrValue::imm(5)),
        IrStmt::Branch {
            cond: Some("x > 0".to_string()),
            target: "L1".to_string(),
        },
        IrStmt::Return(Some(var("x"))),
    ]);
    let types = infer_types(&ir);
    assert_eq!(ty(&types, "x"), Some("int"));
    assert_eq!(ty(&types, "y"), Some("int"));
    for t in types.values() {
        assert!(t != "float" && t != "double", "{types:?}");
    }

    let ins = vec![
        ins(0x1000, "mov", "eax, 1"),
        ins(0x1005, "add", "eax, ecx"),
        ins(0x1007, "ret", ""),
    ];
    let ir = lift_ir("g", &ins, "x86_64", &|_| None, &|_| None);
    let types = infer_types(&ir);
    for t in types.values() {
        assert!(t != "float" && t != "double", "{types:?}");
    }
}
