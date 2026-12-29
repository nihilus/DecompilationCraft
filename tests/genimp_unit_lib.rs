//! Unit tests for generic decompiler improvements from the
//! RetDec/Snowman/Boomerang adoption roadmap (§10 ranks #4, #5, #8):
//! compiler-gated magic-division and algebraic idioms, semantic library
//! parameter/result naming, and CFG-wide liveness dead-code elimination.

use decompilation_craft::decompilers::{passes, semantics};
use decompilation_craft::ir::{BinOp, IrBlock, IrExpr, IrFunction, IrStmt, IrType, IrValue, UnOp};
use decompilation_craft::model::PseudoLine;

fn func(blocks: Vec<IrBlock>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x401000,
        blocks,
    }
}

fn block(name: &str, stmts: Vec<IrStmt>) -> IrBlock {
    IrBlock {
        name: name.to_string(),
        addr: Some(0x401000),
        stmts,
    }
}

fn reg(name: &str) -> IrValue {
    IrValue::Reg(name.to_string())
}

fn imm(v: i64) -> IrValue {
    IrValue::Imm(v)
}

fn sym(name: &str) -> IrValue {
    IrValue::Sym(name.to_string())
}

fn text(s: &str) -> IrValue {
    IrValue::Expr(s.to_string())
}

fn tree(e: IrExpr) -> IrValue {
    IrValue::Tree(Box::new(e))
}

fn val(v: IrValue) -> IrExpr {
    IrExpr::Val(v)
}

fn ebin(op: BinOp, lhs: IrExpr, rhs: IrExpr) -> IrExpr {
    IrExpr::BinOp {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

fn mulhi(signed: bool, width: u32, x: &str, m: i64) -> IrExpr {
    let name = match (signed, width) {
        (false, 32) => "__mulhi_u32",
        (true, 32) => "__mulhi_s32",
        (false, _) => "__mulhi_u64",
        (true, _) => "__mulhi_s64",
    };
    IrExpr::Call {
        func: Box::new(val(sym(name))),
        args: vec![val(reg(x)), val(imm(m))],
    }
}

fn assign(dst: &str, src: IrValue) -> IrStmt {
    IrStmt::Assign { dst: reg(dst), src }
}

#[test]
fn unsigned_magic_div_folds_only_for_valid_pair() {
    let m64 = 0xAAAAAAAAAAAAAAABu64 as i64; // ceil(2^65 / 3)
    let valid = tree(ebin(BinOp::Shr, mulhi(false, 64, "x", m64), val(imm(1))));
    let mut ir = func(vec![block("entry", vec![assign("q", valid.clone())])]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
    assert_eq!(
        ir.blocks[0].stmts[0],
        assign("q", tree(ebin(BinOp::Div, val(reg("x")), val(imm(3))))),
        "valid 64-bit unsigned magic pair for /3"
    );

    // Near-miss multiplier and shift must NOT fold.
    for (m, s) in [(m64 + 1, 1), (m64 - 1, 1), (m64, 2), (m64, 0)] {
        let near = tree(ebin(BinOp::Shr, mulhi(false, 64, "x", m), val(imm(s))));
        let mut ir = func(vec![block("entry", vec![assign("q", near.clone())])]);
        semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
        assert_eq!(
            ir.blocks[0].stmts[0],
            assign("q", near),
            "near-miss {m:#x}, {s}"
        );
    }

    // Compiler gate: without a GCC/Clang toolchain no new idiom fires.
    let mut ir = func(vec![block("entry", vec![assign("q", valid.clone())])]);
    semantics::recognize_idioms_with_compiler(&mut ir, None);
    assert_eq!(ir.blocks[0].stmts[0], assign("q", valid.clone()));
    let mut ir = func(vec![block("entry", vec![assign("q", valid.clone())])]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("MSVC 19.0"));
    assert_eq!(ir.blocks[0].stmts[0], assign("q", valid));

    // 32-bit magic for C `unsigned` on x86-64: ceil(2^67 / 10) = 0xCCCCCCCD, s = 35.
    let mut ir = func(vec![block(
        "entry",
        vec![assign(
            "q",
            tree(ebin(
                BinOp::Shr,
                mulhi(false, 32, "x", 0xCCCCCCCD),
                val(imm(35)),
            )),
        )],
    )]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("clang version 17.0.6"));
    assert_eq!(
        ir.blocks[0].stmts[0],
        assign("q", tree(ebin(BinOp::Div, val(reg("x")), val(imm(10)))))
    );

    // Granlund-Montgomery add form for 32-bit unsigned /7:
    // m = 0x24924925, s = 3 -> ((x - mulhi(x, m)) >> 1) + mulhi(x, m) >> 2.
    let m = mulhi(false, 32, "x", 0x24924925);
    let add_expr = tree(ebin(
        BinOp::Shr,
        ebin(
            BinOp::Add,
            ebin(
                BinOp::Shr,
                ebin(BinOp::Sub, val(reg("x")), m.clone()),
                val(imm(1)),
            ),
            m.clone(),
        ),
        val(imm(2)),
    ));
    let mut ir = func(vec![block("entry", vec![assign("q", add_expr.clone())])]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
    assert_eq!(
        ir.blocks[0].stmts[0],
        assign("q", tree(ebin(BinOp::Div, val(reg("x")), val(imm(7)))))
    );
    // Near-miss multiplier must NOT fold.
    let near = tree(ebin(
        BinOp::Shr,
        ebin(
            BinOp::Add,
            ebin(
                BinOp::Shr,
                ebin(BinOp::Sub, val(reg("x")), mulhi(false, 32, "x", 0x24924926)),
                val(imm(1)),
            ),
            mulhi(false, 32, "x", 0x24924926),
        ),
        val(imm(2)),
    ));
    let mut ir = func(vec![block("entry", vec![assign("q", near.clone())])]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
    assert_eq!(ir.blocks[0].stmts[0], assign("q", near));
}

#[test]
fn signed_magic_div_and_modulo_sequences() {
    // 64-bit signed /3: M = 0x5555555555555556, s = 0, add = false,
    // post-shift sign fix `q + (q >>u 63)`.
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("t1", tree(mulhi(true, 64, "x", 0x5555555555555556))),
            assign("t3", tree(ebin(BinOp::AShr, val(reg("t1")), val(imm(0))))),
            assign(
                "q",
                tree(ebin(
                    BinOp::Add,
                    val(reg("t3")),
                    ebin(BinOp::Shr, val(reg("t3")), val(imm(63))),
                )),
            ),
            assign(
                "r",
                tree(ebin(
                    BinOp::Sub,
                    val(reg("x")),
                    ebin(BinOp::Mul, val(imm(3)), val(reg("q"))),
                )),
            ),
            IrStmt::Return(Some(reg("r"))),
        ],
    )]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
    let stmts = &ir.blocks[0].stmts;
    assert_eq!(stmts.len(), 3, "4-statement chain folds to div + rem + ret");
    assert_eq!(
        stmts[0],
        assign("q", tree(ebin(BinOp::Div, val(reg("x")), val(imm(3)))))
    );
    assert_eq!(
        stmts[1],
        assign("r", tree(ebin(BinOp::Rem, val(reg("x")), val(imm(3)))))
    );

    // GCC 32-bit signed /7: M = 0x92492493 (negative), s = 2, add = true,
    // pre-shift sign fix `q - (x >>a 31)`.
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("t1", tree(mulhi(true, 32, "x", 0x92492493))),
            assign("t2", tree(ebin(BinOp::Add, val(reg("t1")), val(reg("x"))))),
            assign("t3", tree(ebin(BinOp::AShr, val(reg("t2")), val(imm(2))))),
            assign(
                "q",
                tree(ebin(
                    BinOp::Sub,
                    val(reg("t3")),
                    ebin(BinOp::AShr, val(reg("x")), val(imm(31))),
                )),
            ),
            IrStmt::Return(Some(reg("q"))),
        ],
    )]);
    semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
    let stmts = &ir.blocks[0].stmts;
    assert_eq!(stmts.len(), 2);
    assert_eq!(
        stmts[0],
        assign("q", tree(ebin(BinOp::Div, val(reg("x")), val(imm(7)))))
    );

    // Near-miss shift must NOT fold.
    let mut near = func(vec![block(
        "entry",
        vec![
            assign("t1", tree(mulhi(true, 32, "x", 0x92492493))),
            assign("t2", tree(ebin(BinOp::Add, val(reg("t1")), val(reg("x"))))),
            assign("t3", tree(ebin(BinOp::AShr, val(reg("t2")), val(imm(3))))),
            assign(
                "q",
                tree(ebin(
                    BinOp::Sub,
                    val(reg("t3")),
                    ebin(BinOp::AShr, val(reg("x")), val(imm(31))),
                )),
            ),
        ],
    )]);
    let before = format!("{:?}", near.blocks);
    semantics::recognize_idioms_with_compiler(&mut near, Some("GCC 13.2.0"));
    assert_eq!(format!("{:?}", near.blocks), before);
}

#[test]
fn bitwise_and_sign_extension_idioms() {
    let cases: Vec<(IrValue, IrValue)> = vec![
        (
            tree(ebin(BinOp::Xor, val(reg("x")), val(imm(-1)))),
            tree(IrExpr::UnOp {
                op: UnOp::BNot,
                expr: Box::new(val(reg("x"))),
            }),
        ),
        (
            text("(v3 ^ 0xFFFFFFFFFFFFFFFF)"),
            tree(IrExpr::UnOp {
                op: UnOp::BNot,
                expr: Box::new(val(IrValue::Expr("v3".to_string()))),
            }),
        ),
        (
            tree(ebin(BinOp::Sub, val(imm(0)), val(reg("x")))),
            tree(IrExpr::UnOp {
                op: UnOp::Neg,
                expr: Box::new(val(reg("x"))),
            }),
        ),
        (
            tree(ebin(
                BinOp::AShr,
                ebin(BinOp::Shl, val(reg("x")), val(imm(32))),
                val(imm(32)),
            )),
            tree(IrExpr::Cast {
                ty: IrType::I32,
                expr: Box::new(val(reg("x"))),
            }),
        ),
    ];
    for (src, expected) in cases {
        let mut ir = func(vec![block("entry", vec![assign("y", src.clone())])]);
        semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
        assert_eq!(ir.blocks[0].stmts[0], assign("y", expected), "{src:?}");
    }
    // Negative cases: non-all-ones xor, logical shift pair, no compiler.
    let unchanged = vec![
        tree(ebin(BinOp::Xor, val(reg("x")), val(imm(-2)))),
        tree(ebin(
            BinOp::Shr,
            ebin(BinOp::Shl, val(reg("x")), val(imm(32))),
            val(imm(32)),
        )),
    ];
    for src in unchanged {
        let mut ir = func(vec![block("entry", vec![assign("y", src.clone())])]);
        semantics::recognize_idioms_with_compiler(&mut ir, Some("GCC 13.2.0"));
        assert_eq!(ir.blocks[0].stmts[0], assign("y", src));
    }
    let mut ir = func(vec![block(
        "entry",
        vec![assign(
            "y",
            tree(ebin(BinOp::Xor, val(reg("x")), val(imm(-1)))),
        )],
    )]);
    semantics::recognize_idioms_with_compiler(&mut ir, None);
    assert!(matches!(
        ir.blocks[0].stmts[0],
        IrStmt::Assign {
            src: IrValue::Tree(_),
            ..
        }
    ));
}

#[test]
fn semantic_naming_ir_respects_debug_names_and_conflicts() {
    // Protected DWARF name `v1` wins over malloc's `ptr` and strlen's `str`;
    // generic `a1` gets malloc's `size`.
    let mut ir = func(vec![block(
        "entry",
        vec![
            IrStmt::call_ret(sym("malloc"), vec![reg("a1")], reg("v1")),
            IrStmt::call_ret(sym("strlen"), vec![reg("v1")], reg("v2")),
            IrStmt::call(sym("free"), vec![reg("v1")]),
            IrStmt::Return(Some(reg("v2"))),
        ],
    )]);
    semantics::apply_semantic_names(&mut ir, "scout", &["v1".to_string()]);
    assert_eq!(
        ir.blocks[0].stmts[0],
        IrStmt::call_ret(sym("malloc"), vec![reg("size")], reg("v1"))
    );
    assert_eq!(
        ir.blocks[0].stmts[1],
        IrStmt::call_ret(sym("strlen"), vec![reg("v1")], reg("len"))
    );
    assert_eq!(
        ir.blocks[0].stmts[2],
        IrStmt::call(sym("free"), vec![reg("v1")])
    );

    // Unprotected generic result and argument both get semantic names.
    let mut ir = func(vec![block(
        "entry",
        vec![
            IrStmt::call_ret(sym("malloc"), vec![text("a2 + 8")], reg("v9")),
            IrStmt::Return(Some(reg("v9"))),
        ],
    )]);
    semantics::apply_semantic_names(&mut ir, "f", &[]);
    assert_eq!(
        ir.blocks[0].stmts[0],
        IrStmt::call_ret(sym("malloc"), vec![text("a2 + 8")], reg("ptr"))
    );

    // Conflicting semantics for one generic name: no rename for `a1`.
    let mut ir = func(vec![block(
        "entry",
        vec![
            IrStmt::call(sym("memcpy"), vec![reg("a1"), reg("a2"), reg("a3")]),
            IrStmt::call_ret(sym("strlen"), vec![reg("a1")], reg("v3")),
        ],
    )]);
    semantics::apply_semantic_names(&mut ir, "f", &[]);
    assert_eq!(
        ir.blocks[0].stmts[0],
        IrStmt::call(sym("memcpy"), vec![reg("a1"), reg("src"), reg("n")])
    );
    assert_eq!(
        ir.blocks[0].stmts[1],
        IrStmt::call_ret(sym("strlen"), vec![reg("a1")], reg("len"))
    );
}

#[test]
fn semantic_naming_lines_keeps_debug_and_string_literals() {
    let mut lines = vec![
        PseudoLine::new(0, "int __fastcall scout(__int64 a1)".to_string(), None),
        PseudoLine::new(1, "v1 = malloc(a1);".to_string(), None),
        PseudoLine::new(1, "v2 = strlen(v1);".to_string(), None),
        PseudoLine::new(1, "printf(\"v1 = %d\\n\", v2);".to_string(), None),
        PseudoLine::new(1, "free(v1);".to_string(), None),
    ];
    semantics::semantic_rename_lines(&mut lines, "scout", &["v1".to_string()]);
    assert_eq!(lines[0].text, "int __fastcall scout(__int64 size)");
    assert_eq!(lines[1].text, "v1 = malloc(size);");
    assert_eq!(lines[2].text, "v2 = strlen(v1);");
    assert_eq!(lines[3].text, "printf(\"v1 = %d\\n\", len);");
    assert_eq!(lines[4].text, "free(v1);");
}

#[test]
fn liveness_dce_removes_dead_chains_keeps_calls_and_stores() {
    let mut ir = func(vec![
        block(
            "entry",
            vec![
                assign("t1", reg("a1")),
                assign("t2", reg("t1")),
                assign("t3", text("t2 + 1")),
                assign("live_copy", reg("a1")),
                IrStmt::call(sym("side_effect"), vec![reg("live_copy")]),
                IrStmt::Store {
                    dst: reg("a1"),
                    src: imm(5),
                },
                IrStmt::Branch {
                    cond: None,
                    target: "exit".to_string(),
                },
            ],
        ),
        block("exit", vec![IrStmt::Return(Some(reg("a1")))]),
    ]);
    passes::liveness_dce(&mut ir);
    let stmts = &ir.blocks[0].stmts;
    assert_eq!(stmts.len(), 3, "dead copy chain removed");
    assert_eq!(
        stmts[0],
        IrStmt::call(sym("side_effect"), vec![reg("live_copy")])
    );
    assert_eq!(
        stmts[1],
        IrStmt::Store {
            dst: reg("a1"),
            src: imm(5),
        }
    );
    assert!(matches!(stmts[2], IrStmt::Branch { .. }));

    // Cross-block dead copy chain: both assignments die when the exit
    // block does not use them.
    let mut ir = func(vec![
        block(
            "entry",
            vec![
                assign("t1", reg("a1")),
                assign("t2", reg("t1")),
                IrStmt::Branch {
                    cond: None,
                    target: "exit".to_string(),
                },
            ],
        ),
        block("exit", vec![IrStmt::Return(Some(imm(0)))]),
    ]);
    passes::liveness_dce(&mut ir);
    assert_eq!(ir.blocks[0].stmts.len(), 1);

    // Calls and loads are never removed even when their results are dead.
    let mut ir = func(vec![block(
        "entry",
        vec![
            assign("t1", IrValue::load(reg("p"), IrType::U64)),
            IrStmt::call_ret(sym("ext"), vec![], reg("t2")),
            IrStmt::Return(Some(imm(0))),
        ],
    )]);
    passes::liveness_dce(&mut ir);
    assert_eq!(
        ir.blocks[0].stmts.len(),
        3,
        "side-effecting call and load preserved"
    );
}
