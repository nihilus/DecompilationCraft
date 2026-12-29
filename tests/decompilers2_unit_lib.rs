//! Unit tests moved from the in-source `#[cfg(test)]` modules of
//! `decompilers::cfg`, `decompilers::ssa`, `decompilers::semantics`,
//! `decompilers::types` and `decompilers::frontends::pascal`, rewritten
//! against the public API. Each submodule keeps its original helpers
//! and test bodies verbatim (only the `use` lines changed).

mod cfg_tests {
    use decompilation_craft::decompilers::cfg::*;
    use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};

    fn assign(dst: &str) -> IrStmt {
        IrStmt::Assign {
            dst: IrValue::Reg(dst.to_string()),
            src: IrValue::Imm(1),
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

    fn call(target: &str) -> IrStmt {
        IrStmt::Call {
            target: IrValue::Sym(target.to_string()),
            args: Vec::new(),
            ret: None,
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

    fn block_idx(cfg: &Cfg, label: &str) -> usize {
        cfg.blocks
            .iter()
            .position(|b| b.label == label)
            .expect("block label")
    }

    #[test]
    fn straight_line_cfg_and_dominators() {
        let ir = func(vec![
            assign("x"),
            call("g"), // falls through: must not split the block
            label("next"),
            assign("y"),
            ret(),
        ]);
        let cfg = build_cfg(&ir);
        assert_eq!(cfg.blocks.len(), 2);
        assert_eq!(cfg.blocks[0].label, "entry");
        assert_eq!(cfg.blocks[1].label, "next");
        assert_eq!(cfg.succs, vec![vec![1], vec![]]);
        assert_eq!(cfg.preds, vec![vec![], vec![0]]);
        let idom = dominators(&cfg);
        assert_eq!(idom, vec![Some(0), Some(0)]);
        assert!(back_edges(&cfg, &idom).is_empty());
        assert!(find_loops(&cfg, &idom).is_empty());
    }

    #[test]
    fn diamond_cfg_dominators_and_no_back_edges() {
        let ir = func(vec![
            branch(Some("c"), "else"),
            label("then"),
            assign("x"),
            branch(None, "join"),
            label("else"),
            assign("y"),
            branch(None, "join"),
            label("join"),
            ret(),
        ]);
        let cfg = build_cfg(&ir);
        assert_eq!(cfg.blocks.len(), 4);
        let then = block_idx(&cfg, "then");
        let els = block_idx(&cfg, "else");
        let join = block_idx(&cfg, "join");
        assert_eq!(cfg.succs[0], vec![els, then]);
        assert_eq!(cfg.succs[then], vec![join]);
        assert_eq!(cfg.succs[els], vec![join]);
        assert!(cfg.succs[join].is_empty());
        assert_eq!(cfg.preds[join], vec![then, els]);
        let idom = dominators(&cfg);
        assert_eq!(idom, vec![Some(0), Some(0), Some(0), Some(0)]);
        assert!(back_edges(&cfg, &idom).is_empty());
        assert!(find_loops(&cfg, &idom).is_empty());
    }

    #[test]
    fn while_loop_back_edge_and_natural_loop() {
        let ir = func(vec![
            assign("i"),
            label("header"),
            assign("c"),
            branch(Some("i < 10"), "exit"),
            label("body"),
            assign("i"),
            branch(None, "header"),
            label("exit"),
            ret(),
        ]);
        let cfg = build_cfg(&ir);
        assert_eq!(cfg.blocks.len(), 4);
        let header = block_idx(&cfg, "header");
        let body = block_idx(&cfg, "body");
        let exit = block_idx(&cfg, "exit");
        assert_eq!(cfg.succs[0], vec![header]);
        assert_eq!(cfg.succs[header], vec![exit, body]);
        assert_eq!(cfg.succs[body], vec![header]);
        assert!(cfg.succs[exit].is_empty());
        assert_eq!(cfg.preds[header], vec![0, body]);
        let idom = dominators(&cfg);
        assert_eq!(idom[header], Some(0));
        assert_eq!(idom[body], Some(header));
        assert_eq!(idom[exit], Some(header));
        assert_eq!(back_edges(&cfg, &idom), vec![(body, header)]);
        let loops = find_loops(&cfg, &idom);
        assert_eq!(loops.len(), 1);
        assert_eq!(loops[0].header, header);
        assert_eq!(loops[0].latch, body);
        assert!(loops[0].body.contains(&header));
        assert!(loops[0].body.contains(&body));
        assert_eq!(loops[0].body, vec![header, body]);
    }

    #[test]
    fn ir_block_names_are_branch_targets() {
        let ir = IrFunction {
            name: "f".to_string(),
            addr: 0x1000,
            blocks: vec![
                IrBlock {
                    name: "entry".to_string(),
                    addr: Some(0x1000),
                    stmts: vec![branch(Some("c"), "else")],
                },
                IrBlock {
                    name: "then".to_string(),
                    addr: Some(0x1010),
                    stmts: vec![assign("x"), branch(None, "join")],
                },
                IrBlock {
                    name: "else".to_string(),
                    addr: Some(0x1020),
                    stmts: vec![assign("y"), branch(None, "join")],
                },
                IrBlock {
                    name: "join".to_string(),
                    addr: Some(0x1030),
                    stmts: vec![ret()],
                },
            ],
        };
        let cfg = build_cfg(&ir);
        assert_eq!(
            cfg.blocks
                .iter()
                .map(|b| b.label.clone())
                .collect::<Vec<_>>(),
            vec!["entry", "then", "else", "join"]
        );
        assert_eq!(cfg.succs, vec![vec![2, 1], vec![3], vec![3], vec![]]);
        let idom = dominators(&cfg);
        assert_eq!(idom, vec![Some(0), Some(0), Some(0), Some(0)]);
        assert!(find_loops(&cfg, &idom).is_empty());
    }

    #[test]
    fn self_loop_is_a_natural_loop() {
        // The leading Label renames the entry block; "loop" resolves
        // via the Label statement itself.
        let ir = func(vec![
            label("loop"),
            branch(Some("c"), "loop"),
            label("exit"),
            ret(),
        ]);
        let cfg = build_cfg(&ir);
        assert_eq!(cfg.blocks.len(), 2);
        assert_eq!(cfg.blocks[0].label, "loop");
        assert_eq!(cfg.succs, vec![vec![0, 1], vec![]]);
        let idom = dominators(&cfg);
        assert_eq!(idom, vec![Some(0), Some(0)]);
        assert_eq!(back_edges(&cfg, &idom), vec![(0, 0)]);
        let loops = find_loops(&cfg, &idom);
        assert_eq!(loops.len(), 1);
        assert_eq!(loops[0].header, 0);
        assert_eq!(loops[0].latch, 0);
        assert_eq!(loops[0].body, vec![0]);
    }

    #[test]
    fn missing_branch_target_is_ignored() {
        let ir = func(vec![
            branch(None, "missing"),
            label("after"),
            assign("x"),
            ret(),
        ]);
        let cfg = build_cfg(&ir);
        // Unconditional branch to nowhere: no edge, no fallthrough,
        // and the following block is unreachable.
        assert_eq!(cfg.succs, vec![vec![], vec![]]);
        let idom = dominators(&cfg);
        assert_eq!(idom, vec![Some(0), None]);
        assert!(back_edges(&cfg, &idom).is_empty());
        assert!(find_loops(&cfg, &idom).is_empty());
    }

    #[test]
    fn conditional_branch_to_missing_target_falls_through() {
        let ir = func(vec![branch(Some("c"), "missing"), label("after"), ret()]);
        let cfg = build_cfg(&ir);
        assert_eq!(cfg.succs, vec![vec![1], vec![]]);
        assert_eq!(dominators(&cfg), vec![Some(0), Some(0)]);
    }

    #[test]
    fn empty_function_yields_empty_cfg() {
        let ir = IrFunction {
            name: "empty".to_string(),
            addr: 0,
            blocks: Vec::new(),
        };
        let cfg = build_cfg(&ir);
        assert!(cfg.blocks.is_empty());
        assert!(cfg.succs.is_empty());
        assert!(cfg.preds.is_empty());
        assert!(dominators(&cfg).is_empty());
        assert!(back_edges(&cfg, &[]).is_empty());
        assert!(find_loops(&cfg, &[]).is_empty());
    }
}

mod ssa_tests {
    use decompilation_craft::decompilers::ssa::*;
    use decompilation_craft::model::{Function, Instruction};

    #[test]
    fn versions_defs() {
        let f = Function {
            addr: 0x1000,
            end: 0x1010,
            name: "f".into(),
            instructions: vec![
                Instruction::new(0x1000, vec![0x48, 0x89, 0xf8], "mov", "rax, rdi"),
                Instruction::new(0x1003, vec![0x48, 0x83, 0xc0, 0x01], "add", "rax, 1"),
            ],
            pseudo: vec![],
            prototype: String::new(),
            debug_locals: vec![],
            library: None,
        };
        let ssa = lift_to_ssa(&f);
        let lines = format_ssa(&ssa);
        assert!(lines.iter().any(|l| l.contains("rax1 = rdi0")));
        assert!(lines.iter().any(|l| l.contains("rax2 = (rax1 + 1)")));
    }

    fn ins(addr: u64, mnemonic: &str, operands: &str, target: Option<u64>) -> Instruction {
        let mut i = Instruction::new(addr, Vec::new(), mnemonic, operands);
        i.target = target;
        i
    }

    fn func_with(instructions: Vec<Instruction>) -> Function {
        let addr = instructions.first().map(|i| i.addr).unwrap_or(0);
        Function {
            addr,
            end: addr,
            name: "t".into(),
            instructions,
            pseudo: vec![],
            prototype: String::new(),
            debug_locals: vec![],
            library: None,
        }
    }

    fn phis(ssa: &SsaFunction) -> Vec<(usize, SsaVar, Vec<SsaVar>)> {
        let mut out = Vec::new();
        for (bi, b) in ssa.blocks.iter().enumerate() {
            for s in &b.stmts {
                if let SsaStmt::Phi(phi) = s {
                    out.push((bi, phi.dst.clone(), phi.args.clone()));
                }
            }
        }
        out
    }

    fn dominators_of(succs: &[Vec<usize>]) -> Vec<Option<usize>> {
        let n = succs.len();
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, ss) in succs.iter().enumerate() {
            for &s in ss {
                preds[s].push(i);
            }
        }
        let reachable = reachable_blocks(succs);
        let (_rpo, idom) = compute_dominators(succs, &preds, &reachable);
        idom
    }

    #[test]
    fn dominators_diamond_and_loop() {
        // Diamond: 0 -> {1, 2} -> 3.
        let idom = dominators_of(&[vec![1, 2], vec![3], vec![3], vec![]]);
        assert_eq!(
            idom,
            vec![Some(0), Some(0), Some(0), Some(0)],
            "join is dominated only by the entry"
        );
        // Loop: 0 -> 1 (header) -> {2 (body), 3 (exit)}, 2 -> 1.
        let idom = dominators_of(&[vec![1], vec![2, 3], vec![1], vec![]]);
        assert_eq!(
            idom,
            vec![Some(0), Some(0), Some(1), Some(1)],
            "header dominated by entry, body and exit by the header"
        );
    }

    #[test]
    fn diamond_join_gets_phi() {
        // entry: rax = rdi; if rax == 0 goto else
        // then:  rax += 1; goto join
        // else:  rax -= 2
        // join:  rbx = rax; ret
        let f = func_with(vec![
            ins(0x1000, "mov", "rax, rdi", None),
            ins(0x1003, "cmp", "rax, 0", None),
            ins(0x1007, "je", "loc_100E", Some(0x100E)),
            ins(0x1009, "add", "rax, 1", None),
            ins(0x100C, "jmp", "loc_1011", Some(0x1011)),
            ins(0x100E, "sub", "rax, 2", None),
            ins(0x1011, "mov", "rbx, rax", None),
            ins(0x1014, "ret", "", None),
        ]);
        let ssa = lift_to_ssa(&f);
        assert_eq!(ssa.blocks.len(), 4, "entry/then/else/join blocks");
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        // Hand trace: renaming gives rax4 = phi(rax2, rax3) in
        // the join. Neither argument coalesces here: the lift
        // materializes flags for the flag-setting add/sub, so
        // rax2 is also used by cc2 = flags(rax2) and rax3 by
        // cc3 = flags(rax3) -- two uses each, failing the
        // single-use qualification of coalesce_phis. (The
        // single-use diamond, where both slots qualify and the
        // phi is removed, is coalesce_phis_diamond_direct.)
        let all_phis = phis(&ssa);
        assert_eq!(all_phis.len(), 1, "exactly one phi:\n{}", joined);
        let (bi, dst, args) = &all_phis[0];
        assert_eq!(ssa.blocks[*bi].addr, Some(0x1011), "phi sits in the join");
        assert_eq!(
            dst,
            &SsaVar::new("rax", 4),
            "fresh phi version:\n{}",
            joined
        );
        assert_eq!(
            args,
            &vec![SsaVar::new("rax", 2), SsaVar::new("rax", 3)],
            "phi args are the then- and else-branch versions:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rbx1 = rax4")),
            "join use reads the phi:\n{}",
            joined
        );
    }

    #[test]
    fn loop_header_gets_phi() {
        // entry:  rax = 0
        // header: if rax == 10 goto exit
        // body:   rax += 1; goto header
        // exit:   rbx = rax; ret
        let f = func_with(vec![
            ins(0x2000, "mov", "rax, 0", None),
            ins(0x2003, "cmp", "rax, 10", None),
            ins(0x2007, "je", "loc_2010", Some(0x2010)),
            ins(0x2009, "add", "rax, 1", None),
            ins(0x200C, "jmp", "loc_2003", Some(0x2003)),
            ins(0x2010, "mov", "rbx, rax", None),
            ins(0x2013, "ret", "", None),
        ]);
        let ssa = lift_to_ssa(&f);
        assert_eq!(ssa.blocks.len(), 4, "entry/header/body/exit blocks");
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        // Hand trace: the header is cyclic (header -> body ->
        // header), so phi coalescing skips this phi outright
        // even though rax1 and rax3 are each used only by its
        // slots. Renaming the back-edge definition rax3 (born
        // under the phi, from rax2) to rax2 and dropping both
        // slots would pull the loop-carried value into a cycle.
        let all_phis = phis(&ssa);
        assert_eq!(all_phis.len(), 1, "exactly one phi:\n{}", joined);
        let (bi, dst, args) = &all_phis[0];
        assert_eq!(ssa.blocks[*bi].addr, Some(0x2003), "phi sits in the header");
        assert_eq!(
            dst,
            &SsaVar::new("rax", 2),
            "header phi version:\n{}",
            joined
        );
        assert_eq!(
            args,
            &vec![SsaVar::new("rax", 1), SsaVar::new("rax", 3)],
            "phi args are the entry and back-edge versions:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rbx1 = rax2")),
            "exit use reads the header phi:\n{}",
            joined
        );
    }

    #[test]
    fn coalesce_phis_diamond_direct() {
        // Hand trace: then defines rax2 and else defines rax3,
        // each used only by the join slot rax4 = phi(rax2, rax3).
        // Both qualify: their defs are renamed to rax4, both
        // slots become self-referential and drop to zero, and
        // the phi is removed (rax4 is defined on both paths).
        let mut ssa = SsaFunction {
            name: "t".into(),
            addr: 0x6000,
            blocks: vec![
                SsaBlock {
                    label: "entry".into(),
                    addr: Some(0x6000),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 1),
                            expr: SsaExpr::Imm("0".into()),
                        },
                        SsaStmt::Branch {
                            cond: Some(SsaExpr::Unknown("cc".into())),
                            target: Some(0x600E),
                            fallthrough: Some(0x6009),
                        },
                    ],
                },
                SsaBlock {
                    label: "then".into(),
                    addr: Some(0x6009),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 2),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 1)),
                                    SsaExpr::Imm("1".into()),
                                ],
                            },
                        },
                        SsaStmt::Branch {
                            cond: None,
                            target: Some(0x6011),
                            fallthrough: None,
                        },
                    ],
                },
                SsaBlock {
                    label: "else".into(),
                    addr: Some(0x600E),
                    stmts: vec![SsaStmt::Assign {
                        dst: SsaVar::new("rax", 3),
                        expr: SsaExpr::Op {
                            op: "-".into(),
                            args: vec![
                                SsaExpr::Var(SsaVar::new("rax", 1)),
                                SsaExpr::Imm("2".into()),
                            ],
                        },
                    }],
                },
                SsaBlock {
                    label: "join".into(),
                    addr: Some(0x6011),
                    stmts: vec![
                        SsaStmt::Phi(Phi {
                            dst: SsaVar::new("rax", 4),
                            args: vec![SsaVar::new("rax", 2), SsaVar::new("rax", 3)],
                        }),
                        SsaStmt::Assign {
                            dst: SsaVar::new("rbx", 1),
                            expr: SsaExpr::Var(SsaVar::new("rax", 4)),
                        },
                        SsaStmt::Return {
                            value: Some(SsaExpr::Var(SsaVar::new("rax", 4))),
                        },
                    ],
                },
            ],
        };
        coalesce_phis(&mut ssa);
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        assert!(
            phis(&ssa).is_empty(),
            "phi removed at zero args:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax4 = (rax1 + 1)")),
            "then def renamed to rax4:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax4 = (rax1 - 2)")),
            "else def renamed to rax4:\n{}",
            joined
        );
        assert!(
            !joined.contains("rax2") && !joined.contains("rax3"),
            "fewer distinct rax versions (no rax2/rax3):\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rbx1 = rax4")),
            "join use reads rax4:\n{}",
            joined
        );
    }

    #[test]
    fn coalesce_phis_one_arg_remaining_becomes_assign() {
        // Same diamond, but rax3 has a second use in the else
        // block, so only rax2 qualifies. It is renamed to rax4
        // and its slot dropped, leaving one argument: the phi
        // becomes the copy rax4 = rax3 in the join.
        let mut ssa = SsaFunction {
            name: "t".into(),
            addr: 0x6000,
            blocks: vec![
                SsaBlock {
                    label: "entry".into(),
                    addr: Some(0x6000),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 1),
                            expr: SsaExpr::Imm("0".into()),
                        },
                        SsaStmt::Branch {
                            cond: Some(SsaExpr::Unknown("cc".into())),
                            target: Some(0x600E),
                            fallthrough: Some(0x6009),
                        },
                    ],
                },
                SsaBlock {
                    label: "then".into(),
                    addr: Some(0x6009),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 2),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 1)),
                                    SsaExpr::Imm("1".into()),
                                ],
                            },
                        },
                        SsaStmt::Branch {
                            cond: None,
                            target: Some(0x6011),
                            fallthrough: None,
                        },
                    ],
                },
                SsaBlock {
                    label: "else".into(),
                    addr: Some(0x600E),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 3),
                            expr: SsaExpr::Op {
                                op: "-".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 1)),
                                    SsaExpr::Imm("2".into()),
                                ],
                            },
                        },
                        SsaStmt::Assign {
                            dst: SsaVar::new("rcx", 1),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 3)),
                                    SsaExpr::Imm("1".into()),
                                ],
                            },
                        },
                    ],
                },
                SsaBlock {
                    label: "join".into(),
                    addr: Some(0x6011),
                    stmts: vec![
                        SsaStmt::Phi(Phi {
                            dst: SsaVar::new("rax", 4),
                            args: vec![SsaVar::new("rax", 2), SsaVar::new("rax", 3)],
                        }),
                        SsaStmt::Assign {
                            dst: SsaVar::new("rbx", 1),
                            expr: SsaExpr::Var(SsaVar::new("rax", 4)),
                        },
                        SsaStmt::Return {
                            value: Some(SsaExpr::Var(SsaVar::new("rax", 4))),
                        },
                    ],
                },
            ],
        };
        coalesce_phis(&mut ssa);
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        assert!(
            phis(&ssa).is_empty(),
            "one-arg phi became a copy:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax4 = (rax1 + 1)")),
            "qualifying then def renamed to rax4:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax3 = (rax1 - 2)")),
            "multi-use else def kept:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax4 = rax3")),
            "phi replaced by copy of remaining arg:\n{}",
            joined
        );
    }

    #[test]
    fn coalesce_phis_phi_produced_and_multi_use_args_kept() {
        // Join phi rax5 = phi(rax2, rax3, rax4) over preds
        // B, C, D. Only rax2 qualifies: rax3 is phi-produced
        // (defined by the phi in C) and rax4 has a second use
        // in D. rax2's def becomes rax5, its slot drops, and
        // the phi survives with the two remaining arguments.
        let mut ssa = SsaFunction {
            name: "t".into(),
            addr: 0x7000,
            blocks: vec![
                SsaBlock {
                    label: "entry".into(),
                    addr: Some(0x7000),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 1),
                            expr: SsaExpr::Imm("0".into()),
                        },
                        SsaStmt::Branch {
                            cond: Some(SsaExpr::Unknown("cc".into())),
                            target: Some(0x7010),
                            fallthrough: Some(0x7004),
                        },
                    ],
                },
                SsaBlock {
                    label: "a".into(),
                    addr: Some(0x7004),
                    stmts: vec![SsaStmt::Branch {
                        cond: Some(SsaExpr::Unknown("cc".into())),
                        target: Some(0x7028),
                        fallthrough: Some(0x7020),
                    }],
                },
                SsaBlock {
                    label: "b".into(),
                    addr: Some(0x7010),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 2),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 1)),
                                    SsaExpr::Imm("1".into()),
                                ],
                            },
                        },
                        SsaStmt::Branch {
                            cond: None,
                            target: Some(0x7030),
                            fallthrough: None,
                        },
                    ],
                },
                SsaBlock {
                    label: "c".into(),
                    addr: Some(0x7020),
                    stmts: vec![
                        SsaStmt::Phi(Phi {
                            dst: SsaVar::new("rax", 3),
                            args: vec![SsaVar::new("rax", 1), SsaVar::new("rax", 1)],
                        }),
                        SsaStmt::Branch {
                            cond: None,
                            target: Some(0x7030),
                            fallthrough: None,
                        },
                    ],
                },
                SsaBlock {
                    label: "d".into(),
                    addr: Some(0x7028),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 4),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 1)),
                                    SsaExpr::Imm("3".into()),
                                ],
                            },
                        },
                        SsaStmt::Assign {
                            dst: SsaVar::new("rcx", 1),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rax", 4)),
                                    SsaExpr::Imm("1".into()),
                                ],
                            },
                        },
                        SsaStmt::Branch {
                            cond: None,
                            target: Some(0x7030),
                            fallthrough: None,
                        },
                    ],
                },
                SsaBlock {
                    label: "join".into(),
                    addr: Some(0x7030),
                    stmts: vec![
                        SsaStmt::Phi(Phi {
                            dst: SsaVar::new("rax", 5),
                            args: vec![
                                SsaVar::new("rax", 2),
                                SsaVar::new("rax", 3),
                                SsaVar::new("rax", 4),
                            ],
                        }),
                        SsaStmt::Assign {
                            dst: SsaVar::new("rbx", 1),
                            expr: SsaExpr::Var(SsaVar::new("rax", 5)),
                        },
                        SsaStmt::Return {
                            value: Some(SsaExpr::Var(SsaVar::new("rax", 5))),
                        },
                    ],
                },
            ],
        };
        coalesce_phis(&mut ssa);
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        let join_phi = phis(&ssa)
            .into_iter()
            .find(|(_, dst, _)| dst == &SsaVar::new("rax", 5))
            .expect("join phi survives with two args");
        assert_eq!(
            join_phi.2,
            vec![SsaVar::new("rax", 3), SsaVar::new("rax", 4)],
            "only the qualifying slot dropped:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax5 = (rax1 + 1)")),
            "qualifying def renamed to rax5:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax3 = phi(rax1, rax1)")),
            "phi-produced arg's phi unchanged:\n{}",
            joined
        );
    }

    #[test]
    fn coalesce_phis_skips_unreachable_block() {
        // rax2 is used only by the phi in the unreachable last
        // block and defined in a different unreachable block, so
        // only the reachability guard protects it.
        let mut ssa = SsaFunction {
            name: "t".into(),
            addr: 0x8000,
            blocks: vec![
                SsaBlock {
                    label: "entry".into(),
                    addr: Some(0x8000),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 1),
                            expr: SsaExpr::Imm("0".into()),
                        },
                        SsaStmt::Return {
                            value: Some(SsaExpr::Var(SsaVar::new("rax", 1))),
                        },
                    ],
                },
                SsaBlock {
                    label: "dead1".into(),
                    addr: Some(0x8010),
                    stmts: vec![SsaStmt::Assign {
                        dst: SsaVar::new("rax", 2),
                        expr: SsaExpr::Op {
                            op: "+".into(),
                            args: vec![
                                SsaExpr::Var(SsaVar::new("rax", 1)),
                                SsaExpr::Imm("1".into()),
                            ],
                        },
                    }],
                },
                SsaBlock {
                    label: "dead2".into(),
                    addr: Some(0x8020),
                    stmts: vec![
                        SsaStmt::Phi(Phi {
                            dst: SsaVar::new("rax", 3),
                            args: vec![SsaVar::new("rax", 2)],
                        }),
                        SsaStmt::Assign {
                            dst: SsaVar::new("rbx", 1),
                            expr: SsaExpr::Var(SsaVar::new("rax", 3)),
                        },
                    ],
                },
            ],
        };
        coalesce_phis(&mut ssa);
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        assert!(
            lines.iter().any(|l| l.contains("rax2 = (rax1 + 1)")),
            "unreachable def untouched:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rax3 = phi(rax2)")),
            "unreachable phi untouched:\n{}",
            joined
        );
    }

    #[test]
    fn coalesce_single_use_chain_via_lift() {
        // rbx1 = rdi0; rcx1 = rbx1; rdx1 = rcx1; rdx2 = (rdx1 + 1)
        // (on rax the `ret` would be a second use of the src).
        // The two defined, single-use copies fold away; the
        // undefined-src naming copy rbx1 = rdi0 stays.
        let f = func_with(vec![
            ins(0x3000, "mov", "rbx, rdi", None),
            ins(0x3003, "mov", "rcx, rbx", None),
            ins(0x3006, "mov", "rdx, rcx", None),
            ins(0x3009, "add", "rdx, 1", None),
            ins(0x300D, "ret", "", None),
        ]);
        let ssa = lift_to_ssa(&f);
        let lines = format_ssa(&ssa);
        let joined = lines.join("\n");
        assert!(
            lines.iter().any(|l| l.contains("rdx2 = (rbx1 + 1)")),
            "chain folded to the original src:\n{}",
            joined
        );
        assert!(
            lines.iter().any(|l| l.contains("rbx1 = rdi0")),
            "undefined-src copy kept:\n{}",
            joined
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("rcx1 =") || l.contains("rdx1 =")),
            "copy statements removed:\n{}",
            joined
        );
    }

    #[test]
    fn coalesce_copies_direct_and_phi_src_guard() {
        let mut ssa = SsaFunction {
            name: "t".into(),
            addr: 0x4000,
            blocks: vec![SsaBlock {
                label: "entry".into(),
                addr: Some(0x4000),
                stmts: vec![
                    SsaStmt::Assign {
                        dst: SsaVar::new("rax", 1),
                        expr: SsaExpr::Imm("0".into()),
                    },
                    SsaStmt::Assign {
                        dst: SsaVar::new("rbx", 1),
                        expr: SsaExpr::Var(SsaVar::new("rax", 1)),
                    },
                    SsaStmt::Assign {
                        dst: SsaVar::new("rcx", 1),
                        expr: SsaExpr::Op {
                            op: "+".into(),
                            args: vec![
                                SsaExpr::Var(SsaVar::new("rbx", 1)),
                                SsaExpr::Imm("1".into()),
                            ],
                        },
                    },
                ],
            }],
        };
        coalesce_copies(&mut ssa);
        let lines = format_ssa(&ssa);
        assert!(
            lines.iter().any(|l| l.contains("rcx1 = (rax1 + 1)")),
            "single-use copy folded:\n{}",
            lines.join("\n")
        );

        // A phi-produced src is never folded, even when the copy
        // is its only use.
        let mut ssa = SsaFunction {
            name: "t".into(),
            addr: 0x4000,
            blocks: vec![SsaBlock {
                label: "entry".into(),
                addr: Some(0x4000),
                stmts: vec![
                    SsaStmt::Phi(Phi {
                        dst: SsaVar::new("rax", 2),
                        args: vec![SsaVar::new("rax", 1)],
                    }),
                    SsaStmt::Assign {
                        dst: SsaVar::new("rbx", 1),
                        expr: SsaExpr::Var(SsaVar::new("rax", 2)),
                    },
                    SsaStmt::Assign {
                        dst: SsaVar::new("rcx", 1),
                        expr: SsaExpr::Op {
                            op: "+".into(),
                            args: vec![
                                SsaExpr::Var(SsaVar::new("rbx", 1)),
                                SsaExpr::Imm("1".into()),
                            ],
                        },
                    },
                ],
            }],
        };
        coalesce_copies(&mut ssa);
        let lines = format_ssa(&ssa);
        assert!(
            lines.iter().any(|l| l.contains("rbx1 = rax2")),
            "phi-src copy kept:\n{}",
            lines.join("\n")
        );
    }

    #[test]
    fn live_ranges_first_def_last_use() {
        // 0: rax1 = rdi0   1: rbx1 = rax1   2: rcx1 = (rbx1 + rax1)
        // 3: rax2 = (rcx1 + 1)   4: ret rcx1
        let ssa = SsaFunction {
            name: "t".into(),
            addr: 0x5000,
            blocks: vec![
                SsaBlock {
                    label: "entry".into(),
                    addr: Some(0x5000),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 1),
                            expr: SsaExpr::Var(SsaVar::new("rdi", 0)),
                        },
                        SsaStmt::Assign {
                            dst: SsaVar::new("rbx", 1),
                            expr: SsaExpr::Var(SsaVar::new("rax", 1)),
                        },
                        SsaStmt::Assign {
                            dst: SsaVar::new("rcx", 1),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rbx", 1)),
                                    SsaExpr::Var(SsaVar::new("rax", 1)),
                                ],
                            },
                        },
                    ],
                },
                SsaBlock {
                    label: "next".into(),
                    addr: Some(0x5010),
                    stmts: vec![
                        SsaStmt::Assign {
                            dst: SsaVar::new("rax", 2),
                            expr: SsaExpr::Op {
                                op: "+".into(),
                                args: vec![
                                    SsaExpr::Var(SsaVar::new("rcx", 1)),
                                    SsaExpr::Imm("1".into()),
                                ],
                            },
                        },
                        SsaStmt::Return {
                            value: Some(SsaExpr::Var(SsaVar::new("rcx", 1))),
                        },
                    ],
                },
            ],
        };
        let ranges = live_ranges(&ssa);
        assert_eq!(ranges.get("rax1"), Some(&(0, 2)));
        assert_eq!(ranges.get("rbx1"), Some(&(1, 2)));
        assert_eq!(ranges.get("rcx1"), Some(&(2, 4)));
        assert_eq!(ranges.get("rax2"), Some(&(3, 3)));
        assert!(!ranges.contains_key("rdi0"), "undefined src omitted");
    }
}

mod semantics_tests {
    use decompilation_craft::decompilers::semantics::*;
    use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};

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

    fn call_parts(stmt: &IrStmt) -> (IrValue, Vec<IrValue>, Option<IrValue>) {
        match stmt {
            IrStmt::Call { target, args, ret } => (target.clone(), args.clone(), ret.clone()),
            other => panic!("expected call, got {other:?}"),
        }
    }

    fn assign_src(ir: &IrFunction, block_idx: usize, stmt_idx: usize) -> IrValue {
        match &ir.blocks[block_idx].stmts[stmt_idx] {
            IrStmt::Assign { src, .. } => src.clone(),
            other => panic!("expected assign, got {other:?}"),
        }
    }

    #[test]
    fn rep_movs_becomes_memcpy() {
        let mut ir = func(vec![block(
            "entry",
            vec![
                assign("rdi", expr("dst")),
                assign("rsi", expr("src")),
                assign("rcx", IrValue::Imm(16)),
                IrStmt::Raw("rep movsb;".to_string()),
                IrStmt::Return(None),
            ],
        )]);
        recognize_idioms(&mut ir);
        assert_eq!(ir.blocks[0].stmts.len(), 5);
        let (target, args, ret) = call_parts(&ir.blocks[0].stmts[3]);
        assert_eq!(target, IrValue::Sym("memcpy".to_string()));
        assert_eq!(args, vec![expr("dst"), expr("src"), IrValue::Imm(16)]);
        assert_eq!(ret, None);

        // Idempotent, and untracked registers fall back to their names.
        recognize_idioms(&mut ir);
        let (target, args, _) = call_parts(&ir.blocks[0].stmts[3]);
        assert_eq!(target, IrValue::Sym("memcpy".to_string()));
        assert_eq!(args, vec![expr("dst"), expr("src"), IrValue::Imm(16)]);

        let mut ir = func(vec![block("entry", vec![assign("tmp", expr("rep movsq"))])]);
        recognize_idioms(&mut ir);
        let (target, args, _) = call_parts(&ir.blocks[0].stmts[0]);
        assert_eq!(target, IrValue::Sym("memcpy".to_string()));
        assert_eq!(args, vec![expr("rdi"), expr("rsi"), expr("rcx")]);
    }

    #[test]
    fn rep_stos_becomes_memset() {
        let mut ir = func(vec![block(
            "entry",
            vec![
                assign("rdi", expr("dst")),
                assign("eax", IrValue::Imm(0)),
                assign("rcx", IrValue::Imm(32)),
                IrStmt::Raw("rep stosb;".to_string()),
            ],
        )]);
        recognize_idioms(&mut ir);
        let (target, args, ret) = call_parts(&ir.blocks[0].stmts[3]);
        assert_eq!(target, IrValue::Sym("memset".to_string()));
        assert_eq!(args, vec![expr("dst"), IrValue::Imm(0), IrValue::Imm(32)]);
        assert_eq!(ret, None);
    }

    #[test]
    fn strlen_byte_loop_becomes_call() {
        let mut ir = func(vec![block(
            "entry",
            vec![
                assign("rdi", expr("s")),
                IrStmt::Raw("LABEL_1:".to_string()),
                IrStmt::Raw("cmp byte ptr [rsi], 0;".to_string()),
                IrStmt::Raw("inc rsi;".to_string()),
                IrStmt::Raw("goto LABEL_1;".to_string()),
                IrStmt::Return(Some(reg("rax"))),
            ],
        )]);
        recognize_idioms(&mut ir);
        assert_eq!(ir.blocks[0].stmts.len(), 3);
        let (target, args, ret) = call_parts(&ir.blocks[0].stmts[1]);
        assert_eq!(target, IrValue::Sym("strlen".to_string()));
        assert_eq!(args, vec![expr("s")]);
        assert_eq!(ret, Some(reg("rax")));

        // Typed label/branch form, with the fallback argument.
        let mut ir = func(vec![block(
            "entry",
            vec![
                IrStmt::Label("L1".to_string()),
                IrStmt::Raw("cmpb byte [rdi], 0".to_string()),
                IrStmt::Raw("inc rdi".to_string()),
                IrStmt::Branch {
                    cond: None,
                    target: "L1".to_string(),
                },
            ],
        )]);
        recognize_idioms(&mut ir);
        assert_eq!(ir.blocks[0].stmts.len(), 1);
        let (target, args, _) = call_parts(&ir.blocks[0].stmts[0]);
        assert_eq!(target, IrValue::Sym("strlen".to_string()));
        assert_eq!(args, vec![expr("rdi")]);
    }

    #[test]
    fn div_by_pow2_becomes_shift() {
        let cases: Vec<(&str, IrValue)> = vec![
            ("x / 8", expr("x >> 3")),
            ("x / 0x10", expr("x >> 4")),
            ("(x / 8)", expr("(x >> 3)")),
            ("x / 8u", expr("x >> 3")),
            ("x / 3", expr("x / 3")),
            ("x / 1", expr("x / 1")),
            // Signed-looking text is vetoed wholesale.
            ("x - 1 / 8", expr("x - 1 / 8")),
            // A following operator would change meaning at shift precedence.
            ("x / 8 + y", expr("x / 8 + y")),
            ("f(x / 8, y)", expr("f(x >> 3, y)")),
        ];
        for (text, expected) in cases {
            let mut ir = func(vec![block("entry", vec![assign("y", expr(text))])]);
            recognize_idioms(&mut ir);
            assert_eq!(assign_src(&ir, 0, 0), expected, "{text}");
        }
    }

    #[test]
    fn non_matching_block_unchanged() {
        let mut ir = func(vec![
            block(
                "entry",
                vec![
                    assign("y", expr("x + 1")),
                    // Bare string ops and a non-byte loop are not idioms.
                    IrStmt::Raw("movsb;".to_string()),
                    IrStmt::Raw("nop;".to_string()),
                    IrStmt::Return(Some(reg("y"))),
                ],
            ),
            block(
                "loop",
                vec![
                    IrStmt::Raw("LABEL_1:".to_string()),
                    IrStmt::Raw("cmp eax, 5;".to_string()),
                    IrStmt::Raw("inc eax;".to_string()),
                    IrStmt::Raw("goto LABEL_1;".to_string()),
                ],
            ),
        ]);
        let before = format!("{:?}", ir.blocks);
        recognize_idioms(&mut ir);
        assert_eq!(format!("{:?}", ir.blocks), before);
    }
}

mod types_tests {
    use decompilation_craft::decompilers::types::*;
    use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};

    fn var(name: &str) -> IrValue {
        IrValue::reg(name)
    }

    fn mem(base: &str, size: u8) -> IrValue {
        IrValue::Mem {
            base: Some(Box::new(var(base))),
            offset: 0,
            size,
        }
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

    fn ty<'a>(types: &'a std::collections::HashMap<String, String>, name: &str) -> Option<&'a str> {
        types.get(name).map(String::as_str)
    }

    #[test]
    fn deref_makes_pointer() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("val"),
                src: mem("p", 8),
            },
            IrStmt::Assign {
                dst: var("other"),
                src: IrValue::Expr("*q + 1".to_string()),
            },
        ]);
        let types = infer_types(&ir);
        assert_eq!(ty(&types, "p"), Some("void*"));
        assert_eq!(ty(&types, "q"), Some("void*"));
        assert_eq!(ty(&types, "val"), Some("long"));
    }

    #[test]
    fn byte_op_makes_unsigned_char() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("b"),
                src: IrValue::Expr("byte ptr [p]".to_string()),
            },
            IrStmt::Assign {
                dst: var("c"),
                src: IrValue::Expr("al + 1".to_string()),
            },
        ]);
        let types = infer_types(&ir);
        assert_eq!(ty(&types, "b"), Some("unsigned char"));
        assert_eq!(ty(&types, "c"), Some("unsigned char"));
        assert_eq!(ty(&types, "p"), Some("char*"));
    }

    #[test]
    fn chain_propagation() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("s"),
                src: IrValue::sym("\"hello\""),
            },
            IrStmt::Assign {
                dst: var("t"),
                src: var("s"),
            },
            IrStmt::Assign {
                dst: var("u"),
                src: var("t"),
            },
            IrStmt::Assign {
                dst: var("alias"),
                src: var("r"),
            },
            IrStmt::Assign {
                dst: var("val"),
                src: IrValue::Expr("*r".to_string()),
            },
        ]);
        let types = infer_types(&ir);
        assert_eq!(ty(&types, "s"), Some("char*"));
        assert_eq!(ty(&types, "t"), Some("char*"));
        assert_eq!(ty(&types, "u"), Some("char*"));
        assert_eq!(ty(&types, "r"), Some("void*"));
        assert_eq!(ty(&types, "alias"), Some("void*"));
    }

    #[test]
    fn pointer_wins_over_int() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("val"),
                src: mem("q", 4),
            },
            IrStmt::Assign {
                dst: var("q"),
                src: IrValue::imm(0x12345),
            },
            IrStmt::Branch {
                cond: Some("q > 0x10".to_string()),
                target: "L1".to_string(),
            },
        ]);
        let types = infer_types(&ir);
        assert_eq!(ty(&types, "q"), Some("int*"));
        assert_eq!(ty(&types, "val"), Some("int"));
    }

    #[test]
    fn large_imm_makes_long() {
        let ir = func(vec![IrStmt::Assign {
            dst: var("n"),
            src: IrValue::Expr("m + 0x10000".to_string()),
        }]);
        let types = infer_types(&ir);
        assert_eq!(ty(&types, "n"), Some("long"));
        assert_eq!(ty(&types, "m"), Some("long"));
    }

    #[test]
    fn signature_deref_arg_and_stack_arg() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("v1"),
                src: mem("a1", 8),
            },
            IrStmt::Assign {
                dst: var("v2"),
                src: IrValue::Mem {
                    base: Some(Box::new(var("rbp"))),
                    offset: 16,
                    size: 8,
                },
            },
            IrStmt::Return(Some(var("v1"))),
        ]);
        let types = infer_types(&ir);
        let sig = infer_signature(&ir, &types);
        assert_eq!(sig.args.len(), 2, "{sig:?}");
        assert_eq!(sig.args[0].0, "a1");
        assert!(sig.args[0].1.contains('*'), "{sig:?}");
        assert!(
            sig.args.iter().any(|a| a.0 == "a7" && a.1 == "long"),
            "{sig:?}"
        );
        assert_eq!(sig.ret, "long");
    }

    #[test]
    fn signature_stack_args_offset_order_and_size() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("hi"),
                src: IrValue::Expr("dword ptr [rbp+24]".to_string()),
            },
            IrStmt::Raw("z = qword ptr [rbp+32];".to_string()),
            IrStmt::Assign {
                dst: var("lo"),
                src: IrValue::Mem {
                    base: Some(Box::new(var("rbp"))),
                    offset: 16,
                    size: 8,
                },
            },
            IrStmt::Assign {
                dst: var("retaddr"),
                src: mem("rbp", 8),
            },
            IrStmt::Assign {
                dst: var("local"),
                src: IrValue::Mem {
                    base: Some(Box::new(var("rbp"))),
                    offset: -8,
                    size: 8,
                },
            },
            IrStmt::Return(None),
        ]);
        let sig = infer_signature(&ir, &infer_types(&ir));
        assert_eq!(
            sig.args,
            vec![
                ("a7".to_string(), "long".to_string()),
                ("a8".to_string(), "int".to_string()),
                ("a9".to_string(), "long".to_string()),
            ]
        );
        assert_eq!(sig.ret, "int");
    }

    #[test]
    fn signature_fallback_widths_and_return_map() {
        let ir = func(vec![
            IrStmt::Assign {
                dst: var("x"),
                src: IrValue::Expr("a1 + 0x10000".to_string()),
            },
            IrStmt::Assign {
                dst: var("y"),
                src: var("a2"),
            },
            IrStmt::Return(Some(var("x"))),
        ]);
        let sig = infer_signature(&ir, &std::collections::HashMap::new());
        assert_eq!(
            sig.args,
            vec![
                ("a1".to_string(), "long".to_string()),
                ("a2".to_string(), "int".to_string()),
            ]
        );

        let ir = func(vec![IrStmt::Return(Some(var("v")))]);
        let mut types = std::collections::HashMap::new();
        types.insert("v".to_string(), "char*".to_string());
        assert_eq!(infer_signature(&ir, &types).ret, "char*");
    }
}

mod pascal_tests {
    use decompilation_craft::decompilers::frontends::pascal::pascal_style;
    use decompilation_craft::model::{Function, PseudoLine};

    fn stub_func(name: &str) -> Function {
        Function {
            addr: 0x401000,
            end: 0x401100,
            name: name.to_string(),
            instructions: Vec::new(),
            pseudo: Vec::new(),
            prototype: String::new(),
            debug_locals: Vec::new(),
            library: None,
        }
    }

    #[test]
    fn pascal_restyles_hexrays_sample() {
        let func = stub_func("compute_sum");
        let lines = vec![
            PseudoLine::new(0, "int __fastcall compute_sum(int a1, int a2)", None),
            PseudoLine::new(0, "{", None),
            PseudoLine::new(1, "int v3; // accumulator", None),
            PseudoLine::new(1, "if ( a1 > a2 )", None),
            PseudoLine::new(2, "return a1;", None),
            PseudoLine::new(1, "v3 = a1 + a2;", None),
            PseudoLine::new(1, "return v3;", None),
            PseudoLine::new(0, "}", None),
        ];
        let out = pascal_style(lines, &func);
        let joined = out.iter().map(|l| l.plain()).collect::<Vec<_>>().join("\n");
        assert!(
            joined.contains("function compute_sum(a1: Integer, a2: Integer): Integer;"),
            "{joined}"
        );
        assert!(joined.contains("var"), "{joined}");
        assert!(joined.contains("  v3: Integer;"), "{joined}");
        assert!(joined.contains("begin"), "{joined}");
        assert!(joined.contains("if a1 > a2 then"), "{joined}");
        assert!(joined.contains("Result := a1;"), "{joined}");
        assert!(joined.contains("Result := v3;"), "{joined}");
        assert!(joined.contains("end;"), "{joined}");
    }

    #[test]
    fn pascal_procedure_bare_return_and_goto() {
        let func = stub_func("do_it");
        let lines = vec![
            PseudoLine::new(0, "void __fastcall do_it(int a1)", None),
            PseudoLine::new(0, "{", None),
            PseudoLine::new(1, "if ( a1 )", None),
            PseudoLine::new(2, "goto LABEL_1;", None),
            PseudoLine::new(0, "LABEL_1:", None),
            PseudoLine::new(1, "return;", None),
            PseudoLine::new(0, "}", None),
        ];
        let out = pascal_style(lines, &func);
        let joined = out.iter().map(|l| l.plain()).collect::<Vec<_>>().join("\n");
        assert!(joined.contains("procedure do_it(a1: Integer);"), "{joined}");
        assert!(joined.contains("goto LABEL_1;"), "{joined}");
        assert!(joined.contains("Exit;"), "{joined}");
        assert!(!joined.contains("Result :="), "{joined}");
    }
}
