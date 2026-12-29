//! Tests for the Hex-Rays-inspired typed microcode engine and its Wine shim
//! wire bridge. Uses hand-built `IrFunction`s with real CFG branches, typed
//! expression trees, calls and stores, plus the demo database for real stats.

use decompilation_craft::decompilers::microcode::encode_microcode_engine;
use decompilation_craft::decompilers::microcode::{
    self, Mba, Mblock, Mcode, Minst, Mop, MopKind, SHIM_MAX_BLOCKS, SHIM_MAX_INSNS, back_edges,
    find_loops, jtbl_from_switch, liveness, optimize, reaching_definitions, sized_operands,
    wire_encode,
};
use decompilation_craft::ir::{BinOp, IrBlock, IrExpr, IrFunction, IrStmt, IrType, IrValue, UnOp};
use decompilation_craft::plugins::encode_microcode_ir;
use decompilation_craft::sample::demo_database;
use std::collections::HashMap;

fn branchy_ir() -> IrFunction {
    // entry(401000): rax = 7; rbx = rax; rcx = rbx + 0; rdx = rcx + 3;
    //                if (rdx == 10) goto left else fallthrough right
    // left (401010): *0x6000 = 5; rsi = 42; goto join
    // right(401020): rsi = 99; goto join
    // join (401030): rdi = rsi; r15 = 123; return rsi
    IrFunction {
        name: "branchy".into(),
        addr: 0x401000,
        blocks: vec![
            IrBlock {
                name: "entry".into(),
                addr: Some(0x401000),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rax".into()),
                        src: IrValue::Imm(7),
                    },
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".into()),
                        src: IrValue::Reg("rax".into()),
                    },
                    IrStmt::Assign {
                        dst: IrValue::Reg("rcx".into()),
                        src: IrValue::Tree(Box::new(IrExpr::BinOp {
                            op: BinOp::Add,
                            lhs: Box::new(IrValue::Reg("rbx".into()).into_expr()),
                            rhs: Box::new(IrValue::Imm(0).into_expr()),
                        })),
                    },
                    IrStmt::Assign {
                        dst: IrValue::Reg("rdx".into()),
                        src: IrValue::Tree(Box::new(IrExpr::BinOp {
                            op: BinOp::Add,
                            lhs: Box::new(IrValue::Reg("rcx".into()).into_expr()),
                            rhs: Box::new(IrValue::Imm(3).into_expr()),
                        })),
                    },
                    IrStmt::Branch {
                        cond: Some("rdx == 10".into()),
                        target: "left".into(),
                    },
                ],
            },
            IrBlock {
                name: "right".into(),
                addr: Some(0x401020),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rsi".into()),
                        src: IrValue::Imm(99),
                    },
                    IrStmt::Branch {
                        cond: None,
                        target: "join".into(),
                    },
                ],
            },
            IrBlock {
                name: "left".into(),
                addr: Some(0x401010),
                stmts: vec![
                    IrStmt::Store {
                        dst: IrValue::Mem {
                            base: None,
                            offset: 0x6000,
                            size: 4,
                        },
                        src: IrValue::Imm(5),
                    },
                    IrStmt::Assign {
                        dst: IrValue::Reg("rsi".into()),
                        src: IrValue::Imm(42),
                    },
                    IrStmt::Branch {
                        cond: None,
                        target: "join".into(),
                    },
                ],
            },
            IrBlock {
                name: "join".into(),
                addr: Some(0x401030),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rdi".into()),
                        src: IrValue::Reg("rsi".into()),
                    },
                    IrStmt::Assign {
                        dst: IrValue::Reg("r15".into()),
                        src: IrValue::Imm(123),
                    },
                    IrStmt::Return(Some(IrValue::Reg("rsi".into()))),
                ],
            },
        ],
    }
}

fn all_insns(mba: &Mba) -> Vec<(Mcode, Vec<Mop>, u64)> {
    mba.blocks
        .iter()
        .flat_map(|b| b.insns.iter().map(|i| (i.op, i.operands.clone(), i.ea)))
        .collect()
}

#[test]
fn every_mop_is_explicitly_sized_and_cfg_edges_consistent() {
    let ir = branchy_ir();
    let mba = microcode::lift_ir(&ir);
    assert!(sized_operands(&mba), "every Mop needs size + signedness");
    assert_eq!(mba.entry, 0);
    assert_eq!(mba.blocks.len(), 4, "{mba:?}");
    for (i, b) in mba.blocks.iter().enumerate() {
        assert_eq!(b.id, i);
        assert!(b.ea != 0);
        for &s in &b.succs {
            assert!(
                mba.blocks[s].preds.contains(&i),
                "succ {s} of {i} missing pred"
            );
        }
        for &p in &b.preds {
            assert!(
                mba.blocks[p].succs.contains(&i),
                "pred {p} of {i} missing succ"
            );
        }
        for ins in &b.insns {
            assert!(
                ins.ea >= 0x401000 && ins.ea <= 0x401030,
                "bad EA {:x}",
                ins.ea
            );
            assert!(ins.op.mcode_t().is_some() || ins.op == Mcode::Cmp || ins.op == Mcode::Phi);
        }
    }
    // CFG: entry -> left, right; left/right -> join; join has no succs.
    let succs: Vec<Vec<usize>> = mba.blocks.iter().map(|b| b.succs.clone()).collect();
    assert_eq!(succs[0].len(), 2);
    assert_eq!(succs[1], vec![3]);
    assert_eq!(succs[2], vec![3]);
    assert!(succs[3].is_empty());
    // Analyses run and are bounded/deterministic.
    let rd = reaching_definitions(&mba);
    assert_eq!(rd.len(), 4);
    let lv = liveness(&mba);
    assert_eq!(lv.live_in.len(), 4);
    // Sub-register identity: eax aliases rax, al overlaps eax.
    let rax = microcode::reg_location("rax", 8);
    let eax = microcode::reg_location("eax", 4);
    let al = microcode::reg_location("al", 1);
    assert!(rax.overlaps(eax) && eax.overlaps(al));
    assert_eq!(rax.id, eax.id);
    assert_eq!(eax.id, al.id);
    assert!(rax.domain == microcode::LocDomain::Reg);
}

#[test]
fn optimizer_propagates_constants_simplifies_algebra_and_removes_dead_copies() {
    let ir = branchy_ir();
    let mut mba = microcode::lift_ir(&ir);
    let before = microcode::mba_stats(&mba);
    optimize(&mut mba);
    let after = microcode::mba_stats(&mba);
    assert!(sized_operands(&mba));
    assert!(
        after.removed_insns > 0,
        "optimizer should remove dead insns"
    );
    assert!(
        after.insns < before.insns,
        "before={before:?} after={after:?}"
    );

    let insns = all_insns(&mba);
    // Constant propagated into the Add (rcx = 7 + 3 -> 10), so the branch
    // condition `rdx == 10` folds to a constant-true Jcnd.
    assert!(
        insns
            .iter()
            .any(|(op, ops, _)| *op == Mcode::Jcnd && ops[0].const_value() == Some(1)),
        "constant-folded condition should be a literal true: {insns:?}"
    );
    // No x+0, x*1, or dead `r15 = 123` remains.
    assert!(
        !insns.iter().any(|(op, ops, _)| *op == Mcode::Add
            && (ops[1].const_value() == Some(0) || ops[0].const_value() == Some(0))),
        "x+0 should be simplified away: {insns:?}"
    );
    assert!(
        !insns.iter().any(|(op, ops, _)| *op == Mcode::Mov
            && ops[1].kind == MopKind::Loc(microcode::reg_location("r15", 8))
            && ops[0].const_value() == Some(123)),
        "dead r15=123 should be eliminated: {insns:?}"
    );
    // Store side effect and return value are preserved.
    assert!(insns.iter().any(|(op, _, _)| *op == Mcode::Stx));
    assert!(insns.iter().any(|(op, _, _)| *op == Mcode::Ret));
    // Fixpoint: a second optimize() pass changes nothing.
    let snapshot = all_insns(&mba);
    let stats = microcode::mba_stats(&mba);
    optimize(&mut mba);
    assert_eq!(all_insns(&mba), snapshot);
    assert_eq!(microcode::mba_stats(&mba).blocks, stats.blocks);
    assert_eq!(microcode::mba_stats(&mba).insns, stats.insns);
    assert_eq!(
        microcode::mba_stats(&mba).removed_insns,
        stats.removed_insns
    );
}

#[test]
fn optimizer_preserves_call_side_effects_and_conservative_memory() {
    let ir = IrFunction {
        name: "calls".into(),
        addr: 0x402000,
        blocks: vec![IrBlock {
            name: "entry".into(),
            addr: Some(0x402000),
            stmts: vec![
                IrStmt::Assign {
                    dst: IrValue::Reg("rdi".into()),
                    src: IrValue::Imm(7),
                },
                IrStmt::Call {
                    target: IrValue::Sym("puts".into()),
                    args: vec![IrValue::Reg("rdi".into())],
                    ret: Some(IrValue::Reg("rax".into())),
                },
                IrStmt::Store {
                    dst: IrValue::Mem {
                        base: Some(Box::new(IrValue::Reg("rbx".into()))),
                        offset: 8,
                        size: 8,
                    },
                    src: IrValue::Reg("rax".into()),
                },
                IrStmt::Return(Some(IrValue::Reg("rax".into()))),
            ],
        }],
    };
    let mut mba = microcode::lift_ir(&ir);
    optimize(&mut mba);
    let insns = all_insns(&mba);
    assert!(
        insns.iter().any(|(op, _, _)| *op == Mcode::Call),
        "call must survive DCE: {insns:?}"
    );
    assert!(
        insns.iter().any(|(op, _, _)| *op == Mcode::Stx),
        "store must survive DCE: {insns:?}"
    );
    // Call clobbers rdi, so the pre-call constant must not be propagated past it.
    assert!(
        insns.iter().any(|(op, ops, _)| *op == Mcode::Call
            && ops.len() >= 3
            && ops[1].const_value() == Some(7)),
        "call argument must stay 7: {insns:?}"
    );
}

#[test]
fn wire_encoder_matches_mba_stats_and_shim_grammar() {
    let ir = branchy_ir();
    let mut mba = microcode::lift_ir(&ir);
    optimize(&mut mba);
    let stats = microcode::mba_stats(&mba);
    let wire = wire_encode(&mba);
    let blocks: Vec<&str> = wire.lines().filter(|l| l.starts_with("BLOCK ")).collect();
    let insns: Vec<&str> = wire.lines().filter(|l| l.starts_with("INSN ")).collect();
    assert_eq!(blocks.len(), stats.blocks);
    assert_eq!(insns.len(), stats.insns, "{wire}");
    assert!(insns.len() <= SHIM_MAX_INSNS && blocks.len() <= SHIM_MAX_BLOCKS);
    for (i, blk) in mba.blocks.iter().enumerate() {
        assert!(
            blocks[i].contains(&format!(" {:x} ", blk.ea))
                || blocks[i].ends_with(&format!(" {:x}", blk.ea)),
            "block {i} EA missing: {}",
            blocks[i]
        );
    }
    for line in &insns {
        let toks: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(toks[0], "INSN");
        assert_eq!(
            toks.len(),
            7,
            "6 shim fields + additive size/sign token: {line}"
        );
        let ea = u64::from_str_radix(toks[1], 16).unwrap();
        assert!((0x401000..=0x401030).contains(&ea), "bad EA in {line}");
        let op: u32 = toks[2].parse().unwrap();
        assert!((0..=0x48).contains(&op), "not an SDK mcode_t: {line}");
        for tok in &toks[3..6] {
            assert!(
                *tok == "z" || tok.starts_with("r") || tok.starts_with("n") || tok.starts_with("m"),
                "shim mop parser rejects {tok} in {line}"
            );
        }
        assert!(
            toks[6].starts_with(";S"),
            "size/sign metadata missing: {line}"
        );
    }
}

#[test]
fn opt_in_wire_export_keeps_default_single_block_output() {
    let ir = IrFunction {
        name: "tiny".into(),
        addr: 0x3000,
        blocks: vec![IrBlock {
            name: "entry".into(),
            addr: Some(0x3000),
            stmts: vec![
                IrStmt::Assign {
                    dst: IrValue::Reg("rax".into()),
                    src: IrValue::Imm(7),
                },
                IrStmt::Return(Some(IrValue::Reg("rax".into()))),
            ],
        }],
    };
    let syms: HashMap<String, u64> = HashMap::new();
    assert_eq!(
        encode_microcode_ir(&ir, 0x3000, &syms),
        "BLOCK 0 3000\nINSN 3000 3 r0.8 n7 z\nINSN 3000 58 z r0.8 z\n"
    );
    let engine_wire = microcode::encode_microcode_ir_engine(&ir);
    assert!(engine_wire.starts_with("BLOCK 0 3000\n"), "{engine_wire}");
    // The optimizer propagates `rax = 7` into the return, so the optimized
    // wire is `m_ret z, n7, z` (no m_ldc needed).
    assert!(engine_wire.contains("INSN 3000 58 z n7 z"), "{engine_wire}");
    assert!(
        engine_wire
            .lines()
            .all(|l| l.starts_with("BLOCK ") || l.starts_with("INSN "))
    );

    let db = demo_database();
    let f = &db.functions[db.function_by_name("check_license").unwrap()];
    let db_wire = encode_microcode_engine(&db, f);
    assert!(
        db_wire.starts_with(&format!("BLOCK 0 {:x}\n", f.addr)),
        "{db_wire}"
    );
    assert!(db_wire.lines().any(|l| l.starts_with("INSN ")));
}

#[test]
fn real_function_before_after_stats() {
    let db = demo_database();
    let idx = db.function_by_name("check_license").unwrap();
    let f = &db.functions[idx];
    let ir = decompilation_craft::decompilers::decompile_ir(&db, f);
    let mut mba = microcode::lift_ir(&ir);
    let before = microcode::mba_stats(&mba);
    optimize(&mut mba);
    let after = microcode::mba_stats(&mba);
    eprintln!("demo check_license before={before:?} after={after:?}");
    assert_eq!(before.insns, after.insns + after.removed_insns);
    assert!(sized_operands(&mba));
}

#[test]
fn plugin_context_seeds_engine_wire_and_can_dump_for_e2e() {
    let db = demo_database();
    let ctx = decompilation_craft::plugins::PluginContext::from_db(&db);
    assert!(!ctx.microcode.is_empty());
    let (_, demo_wire) = &ctx.microcode[0];
    assert!(demo_wire.starts_with("BLOCK 0 "), "{demo_wire}");
    eprintln!("demo first function engine wire={demo_wire}");
    // Branchy engine wire, dumped for the Wine shim stepwise proof when asked.
    let mut mba = microcode::lift_ir(&branchy_ir());
    optimize(&mut mba);
    let wire = wire_encode(&mba);
    let stats = microcode::mba_stats(&mba);
    eprintln!("branchy engine stats={stats:?}");
    assert!(
        wire.lines()
            .any(|l| l.starts_with("INSN ") && l.contains(";S"))
    );
    if let Ok(path) = std::env::var("MC_WIRE_DUMP") {
        std::fs::write(&path, &wire).expect("dump engine wire");
    }
}

#[test]
fn sdk_mcode_numbers_cover_new_variants() {
    let expected: &[(Mcode, u32)] = &[
        (Mcode::Xds, 0x08),
        (Mcode::Xdu, 0x09),
        (Mcode::Low, 0x0A),
        (Mcode::High, 0x0B),
        (Mcode::Cfadd, 0x19),
        (Mcode::Ofadd, 0x1A),
        (Mcode::Cfshl, 0x1B),
        (Mcode::Cfshr, 0x1C),
        (Mcode::Sets, 0x1D),
        (Mcode::Seto, 0x1E),
        (Mcode::Setp, 0x1F),
        (Mcode::Jtbl, 0x35),
        (Mcode::Ijmp, 0x36),
        (Mcode::Icall, 0x39),
        (Mcode::Push, 0x3B),
        (Mcode::Pop, 0x3C),
        (Mcode::Und, 0x3D),
        (Mcode::Ext, 0x3E),
        (Mcode::F2i, 0x3F),
        (Mcode::F2u, 0x40),
        (Mcode::I2f, 0x41),
        (Mcode::U2f, 0x42),
        (Mcode::F2f, 0x43),
        (Mcode::Fneg, 0x44),
        (Mcode::Fadd, 0x45),
        (Mcode::Fsub, 0x46),
        (Mcode::Fmul, 0x47),
        (Mcode::Fdiv, 0x48),
    ];
    for &(op, code) in expected {
        assert_eq!(op.mcode_t(), Some(code), "{op:?}");
    }
    assert_eq!(Mcode::Cmp.mcode_t(), None);
    assert_eq!(Mcode::Phi.mcode_t(), None);
    // The ten SDK m_jnz..m_jle slots are covered by Cmp+Jcnd rather than
    // duplicated as Mcode variants (hexrays.hpp:670-679).
    for pred_code in [Mcode::Cmp.mcode_t()] {
        assert!(pred_code.is_none());
    }
}

#[test]
fn lowering_casts_emits_xds_xdu_low_and_same_width_reinterpret() {
    let typed = |ty, inner| IrValue::Typed {
        ty,
        inner: Box::new(inner),
    };
    let cast = |ty, inner: IrValue| {
        IrValue::Tree(Box::new(IrExpr::Cast {
            ty,
            expr: Box::new(IrExpr::Val(inner)),
        }))
    };
    let ir = IrFunction {
        name: "casts".into(),
        addr: 0x430000,
        blocks: vec![IrBlock {
            name: "entry".into(),
            addr: Some(0x430000),
            stmts: vec![
                IrStmt::Assign {
                    dst: IrValue::Reg("rax".into()),
                    src: cast(IrType::I64, typed(IrType::I32, IrValue::Reg("ebx".into()))),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rcx".into()),
                    src: cast(IrType::U64, typed(IrType::U32, IrValue::Reg("edx".into()))),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("edx".into()),
                    src: cast(IrType::I32, typed(IrType::I64, IrValue::Reg("rsi".into()))),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("r8".into()),
                    src: cast(IrType::U64, typed(IrType::I64, IrValue::Reg("r9".into()))),
                },
                IrStmt::Return(None),
            ],
        }],
    };
    let mba = microcode::lift_ir(&ir);
    assert!(sized_operands(&mba));
    let insns = all_insns(&mba);
    for (op, code) in [
        (Mcode::Xds, 0x08),
        (Mcode::Xdu, 0x09),
        (Mcode::Low, 0x0A),
        (Mcode::Mov, 0x04),
    ] {
        assert!(
            insns
                .iter()
                .any(|(o, ops, _)| *o == op && ops.iter().any(|x| x.sized())),
            "missing {op:?} in {insns:?}"
        );
        assert_eq!(op.mcode_t(), Some(code));
    }
    let wire = wire_encode(&mba);
    for code in [8u32, 9, 10] {
        assert!(
            wire.lines().any(|l| {
                l.starts_with("INSN ")
                    && l.split_whitespace().nth(2) == Some(code.to_string().as_str())
            }),
            "wire missing mcode {code}:\n{wire}"
        );
    }
}

#[test]
fn lowering_float_ops_and_casts_emits_fp_opcode_group() {
    let f64_val = |reg: &str| {
        IrValue::Typed {
            ty: IrType::F64,
            inner: Box::new(IrValue::Reg(reg.into())),
        }
        .into_expr()
    };
    let f32_val = |reg: &str| {
        IrValue::Typed {
            ty: IrType::F32,
            inner: Box::new(IrValue::Reg(reg.into())),
        }
        .into_expr()
    };
    let int_val = |ty, reg: &str| {
        IrValue::Typed {
            ty,
            inner: Box::new(IrValue::Reg(reg.into())),
        }
        .into_expr()
    };
    let bin = |op, ty, lhs: IrExpr, rhs: IrExpr| {
        IrValue::Tree(Box::new(IrExpr::Cast {
            ty,
            expr: Box::new(IrExpr::BinOp {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            }),
        }))
    };
    let un = |ty, op, inner: IrExpr| {
        IrValue::Tree(Box::new(IrExpr::Cast {
            ty,
            expr: Box::new(IrExpr::UnOp {
                op,
                expr: Box::new(inner),
            }),
        }))
    };
    let cast = |ty, inner: IrExpr| {
        IrValue::Tree(Box::new(IrExpr::Cast {
            ty,
            expr: Box::new(inner),
        }))
    };
    let ir = IrFunction {
        name: "fp".into(),
        addr: 0x440000,
        blocks: vec![IrBlock {
            name: "entry".into(),
            addr: Some(0x440000),
            stmts: vec![
                IrStmt::Assign {
                    dst: IrValue::Reg("rax".into()),
                    src: bin(BinOp::Add, IrType::F64, f64_val("xmm0"), f64_val("xmm1")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rbx".into()),
                    src: bin(BinOp::Sub, IrType::F64, f64_val("xmm2"), f64_val("xmm3")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rcx".into()),
                    src: bin(BinOp::Mul, IrType::F32, f32_val("xmm4"), f32_val("xmm5")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rdx".into()),
                    src: bin(BinOp::Div, IrType::F64, f64_val("xmm6"), f64_val("xmm7")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rsi".into()),
                    src: un(IrType::F64, UnOp::Neg, f64_val("xmm8")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rdi".into()),
                    src: cast(IrType::I32, f64_val("xmm9")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("r8".into()),
                    src: cast(IrType::U32, f32_val("xmm10")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("r9".into()),
                    src: cast(IrType::F64, int_val(IrType::I32, "eax")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("r10".into()),
                    src: cast(IrType::F32, int_val(IrType::U32, "ecx")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("r11".into()),
                    src: cast(IrType::F32, f64_val("xmm11")),
                },
                IrStmt::Return(None),
            ],
        }],
    };
    let mba = microcode::lift_ir(&ir);
    assert!(sized_operands(&mba));
    let insns = all_insns(&mba);
    for op in [
        Mcode::Fadd,
        Mcode::Fsub,
        Mcode::Fmul,
        Mcode::Fdiv,
        Mcode::Fneg,
        Mcode::F2i,
        Mcode::F2u,
        Mcode::I2f,
        Mcode::U2f,
        Mcode::F2f,
    ] {
        assert!(
            insns.iter().any(|(o, _, _)| *o == op),
            "missing {op:?} in {insns:?}"
        );
    }
    let wire = wire_encode(&mba);
    for code in 0x3F..=0x48u32 {
        assert!(
            wire.lines().any(|l| {
                l.starts_with("INSN ")
                    && l.split_whitespace().nth(2) == Some(code.to_string().as_str())
            }),
            "wire missing FP mcode {code}:\n{wire}"
        );
    }
}

#[test]
fn wire_encoder_emits_new_mcodes_and_mop_kinds() {
    let reg = Mop::loc(microcode::reg_location("rax", 8), false);
    let tmp64 = Mop::temp(1000, 64, false);
    let tmp32 = Mop::temp(1001, 32, true);
    let byte = Mop::temp(1002, 8, false);
    let stack = Mop::stack(1, 64, false);
    let local = Mop::local(2, 32, true);
    let string = Mop::string("hi");
    let addr = Mop::addr(reg.clone());
    let cases = Mop::cases(vec![(1, 0x4010), (2, 0x4020)]);
    assert!(stack.sized() && local.sized() && string.sized() && addr.sized() && cases.sized());
    assert_eq!(string.bits(), 24);
    assert_eq!(local.size, 4);
    assert!(string.bits() > 0 && !string.is_const());
    let mut insns = vec![
        Minst {
            op: Mcode::Sets,
            operands: vec![reg.clone(), byte.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Seto,
            operands: vec![reg.clone(), Mop::const_val(1, 64, false), byte.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Setp,
            operands: vec![reg.clone(), Mop::const_val(2, 64, false), byte.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::High,
            operands: vec![reg.clone(), tmp32.clone()],
            ea: 0x5000,
        },
        jtbl_from_switch(
            reg.clone(),
            &[(1, 0x4010), (2, 0x4020)],
            Some(0x4020),
            0x5000,
        ),
        Minst {
            op: Mcode::Ijmp,
            operands: vec![reg.clone(), Mop::const_val(8, 64, false)],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Push,
            operands: vec![string.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Pop,
            operands: vec![local.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Und,
            operands: vec![tmp64.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Ext,
            operands: vec![reg.clone(), stack.clone(), tmp64.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Icall,
            operands: vec![reg.clone(), tmp64.clone()],
            ea: 0x5000,
        },
        Minst {
            op: Mcode::Mov,
            operands: vec![addr.clone(), tmp32.clone()],
            ea: 0x5000,
        },
    ];
    for op in [
        Mcode::Cfadd,
        Mcode::Ofadd,
        Mcode::Cfshl,
        Mcode::Cfshr,
        Mcode::Xds,
        Mcode::Xdu,
        Mcode::Low,
    ] {
        let is_unary = matches!(op, Mcode::Xds | Mcode::Xdu | Mcode::Low);
        insns.push(Minst {
            op,
            operands: if is_unary {
                vec![reg.clone(), byte.clone()]
            } else {
                vec![reg.clone(), Mop::const_val(3, 64, false), byte.clone()]
            },
            ea: 0x5000,
        });
    }
    let mba = Mba {
        blocks: vec![Mblock {
            id: 0,
            ea: 0x5000,
            insns,
            succs: Vec::new(),
            preds: Vec::new(),
        }],
        entry: 0,
        removed_insns: 0,
    };
    assert!(sized_operands(&mba));
    let wire = wire_encode(&mba);
    let emitted: Vec<u32> = wire
        .lines()
        .filter(|l| l.starts_with("INSN "))
        .filter_map(|l| l.split_whitespace().nth(2)?.parse().ok())
        .collect();
    for (op, code) in [
        (Mcode::Xds, 8u32),
        (Mcode::Xdu, 9),
        (Mcode::Low, 10),
        (Mcode::High, 11),
        (Mcode::Cfadd, 25),
        (Mcode::Ofadd, 26),
        (Mcode::Cfshl, 27),
        (Mcode::Cfshr, 28),
        (Mcode::Sets, 29),
        (Mcode::Seto, 30),
        (Mcode::Setp, 31),
        (Mcode::Jtbl, 53),
        (Mcode::Ijmp, 54),
        (Mcode::Icall, 57),
        (Mcode::Push, 59),
        (Mcode::Pop, 60),
        (Mcode::Und, 61),
        (Mcode::Ext, 62),
    ] {
        assert!(
            emitted.contains(&code),
            "wire omitted {op:?} ({code}):\n{wire}"
        );
    }
    assert!(wire.contains("s6869"), "mop_str token missing:\n{wire}");
    assert!(wire.contains("ar0.8"), "mop_a token missing:\n{wire}");
    assert!(wire.contains("l2.4"), "mop_l token missing:\n{wire}");
    assert!(wire.contains("c1:4010"), "mop_c token missing:\n{wire}");
    assert!(wire.contains("r801.8"), "mop_S token missing:\n{wire}");
    // Every emitted line stays in the shim's six-field grammar; unknown
    // operand tags (s/a/l/c) are additive and old shims map them to mop_z.
    for line in wire.lines().filter(|l| l.starts_with("INSN ")) {
        assert_eq!(line.split_whitespace().count(), 7, "{line}");
    }
}

#[test]
fn loop_analysis_finds_natural_loop_and_optimizer_keeps_loop_phi_value() {
    let ir = IrFunction {
        name: "loop".into(),
        addr: 0x420000,
        blocks: vec![
            IrBlock {
                name: "entry".into(),
                addr: Some(0x420000),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".into()),
                        src: IrValue::Imm(7),
                    },
                    IrStmt::Branch {
                        cond: None,
                        target: "head".into(),
                    },
                ],
            },
            IrBlock {
                name: "head".into(),
                addr: Some(0x420010),
                stmts: vec![
                    IrStmt::Phi {
                        dst: IrValue::Reg("rax".into()),
                        args: vec![IrValue::Imm(1), IrValue::Imm(2)],
                    },
                    IrStmt::Branch {
                        cond: Some("rbx != 0".into()),
                        target: "body".into(),
                    },
                ],
            },
            IrBlock {
                name: "exit".into(),
                addr: Some(0x420020),
                stmts: vec![IrStmt::Return(Some(IrValue::Reg("rax".into())))],
            },
            IrBlock {
                name: "body".into(),
                addr: Some(0x420030),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".into()),
                        src: IrValue::Reg("rax".into()),
                    },
                    IrStmt::Branch {
                        cond: None,
                        target: "head".into(),
                    },
                ],
            },
        ],
    };
    let mut mba = microcode::lift_ir(&ir);
    assert!(sized_operands(&mba));
    let edges = back_edges(&mba);
    assert_eq!(edges, vec![(3, 1)], "back edge body->head");
    let loops = find_loops(&mba);
    assert_eq!(loops.len(), 1, "{loops:?}");
    assert_eq!(loops[0].header, 1);
    assert_eq!(loops[0].latch, 3);
    assert_eq!(loops[0].body, vec![1, 3]);
    assert!(find_loops(&microcode::lift_ir(&branchy_ir())).is_empty());

    optimize(&mut mba);
    assert!(sized_operands(&mba));
    let insns = all_insns(&mba);
    // The multi-arm loop phi must not be folded to its first constant arm.
    assert!(
        insns.iter().any(|(op, _, _)| *op == Mcode::Phi),
        "loop phi disappeared: {insns:?}"
    );
    assert!(
        insns.iter().any(|(op, ops, _)| *op == Mcode::Mov
            && ops
                .first()
                .is_some_and(|o| { o.kind == MopKind::Loc(microcode::reg_location("rax", 8)) })),
        "loop-carried rax read was rewritten: {insns:?}"
    );
    assert!(
        !insns.iter().any(|(op, ops, _)| *op == Mcode::Mov
            && ops
                .first()
                .and_then(|o| o.const_value())
                .is_some_and(|v| v == 1 || v == 2)
            && ops.get(1).is_some_and(|o| {
                o.kind == MopKind::Loc(microcode::reg_location("rbx", 8))
                    || o.kind == MopKind::Loc(microcode::reg_location("rax", 8))
            })),
        "phi constant leaked into the loop: {insns:?}"
    );
}
