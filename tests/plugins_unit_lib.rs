use decompilation_craft::ir::{BinOp, IrBlock, IrExpr, IrFunction, IrStmt, IrType, IrValue};
use decompilation_craft::model::PseudoLine;
use decompilation_craft::plugins::native::NativePlugin;
use decompilation_craft::plugins::wine::{
    kind_from_import_names, kind_from_shim_path, shim_kind_for_bytes, ShimKind, WinePlugin,
};
use decompilation_craft::plugins::{encode_microcode, encode_microcode_ir};
use decompilation_craft::plugins::{parse_manifest, PluginContext, PluginHost};
use decompilation_craft::sample::demo_database;
use decompilation_craft::signatures::libmatch::{
    builtin_signatures, matches_at, parse_db, parse_pattern,
};

#[test]
fn manifest_parses() {
    let m = parse_manifest("name=demo\nkind=native\nentry=demo.so\nenabled=false\n");
    assert_eq!(m.get("name").unwrap(), "demo");
    assert_eq!(m.get("enabled").unwrap(), "false");
}

#[test]
fn builtin_hooks_run() {
    let host = PluginHost::new();
    let db = demo_database();
    let ctx = PluginContext::from_db(&db);
    let mut lines = vec![PseudoLine::new(1, "x = 0x9E3779B9;", None)];
    host.run_hooks(&ctx, "f", &mut lines);
    assert!(lines[0].text.contains("magic"), "{}", lines[0].text);
}

#[test]
fn missing_file_errors() {
    assert!(NativePlugin::load(std::path::Path::new("/nonexistent/nope.so")).is_err());
}

#[test]
fn non_pe_rejected() {
    assert!(WinePlugin::load(std::path::Path::new("/etc/hosts")).is_err());
}

#[test]
fn shim_kind_from_import_names_first_match() {
    let ea32 = vec!["KERNEL32.dll".to_string(), "ida.exe".to_string()];
    let ea64 = vec!["ida64.exe".to_string(), "ida.exe".to_string()];
    let neither = vec!["KERNEL32.dll".to_string()];
    assert_eq!(kind_from_import_names(&ea32), Some(ShimKind::Ea32));
    // Descriptor order wins when both host names appear.
    assert_eq!(kind_from_import_names(&ea64), Some(ShimKind::Ea64));
    assert_eq!(kind_from_import_names(&neither), None);
    // PE import names are case-insensitive.
    assert_eq!(
        kind_from_import_names(&["IDA.EXE".to_string()]),
        Some(ShimKind::Ea32)
    );
}

#[test]
fn shim_kind_byte_search_fallback_and_default() {
    // No parseable PE descriptors: the byte search selects, and
    // absent both markers the historical EA64 default applies.
    assert_eq!(shim_kind_for_bytes(b"junk ida.exe\0 junk"), ShimKind::Ea32);
    assert_eq!(
        shim_kind_for_bytes(b"junk ida64.exe\0 junk"),
        ShimKind::Ea64
    );
    assert_eq!(shim_kind_for_bytes(b"MZ but no markers"), ShimKind::Ea64);
    assert_eq!(shim_kind_for_bytes(b""), ShimKind::Ea64);
}

#[test]
fn kind_from_shim_path_names() {
    assert_eq!(
        kind_from_shim_path(std::path::Path::new("/tmp/build/ida.exe")),
        ShimKind::Ea32
    );
    assert_eq!(
        kind_from_shim_path(std::path::Path::new("/tmp/build/ida64.exe")),
        ShimKind::Ea64
    );
    assert_eq!(
        kind_from_shim_path(std::path::Path::new("/tmp/build/custom.exe")),
        ShimKind::Ea64
    );
}

#[test]
fn pattern_and_matcher() {
    let pat = parse_pattern("55 48 89 E5 ?? ?F 4?").unwrap();
    assert!(matches_at(
        &pat,
        &[0x55, 0x48, 0x89, 0xe5, 0x99, 0x1f, 0x42]
    ));
    assert!(!matches_at(
        &pat,
        &[0x55, 0x48, 0x89, 0xe5, 0x99, 0x1e, 0x42]
    ));
    assert!(!matches_at(&pat, &[0x55]));
    let db = parse_db("pattern=DEAD name=known module=m\n").unwrap();
    assert_eq!(db[0].name, "known");
    assert!(parse_db("nonsense line\n").is_err());
}

#[test]
fn builtin_db_parses() {
    assert!(!builtin_signatures().is_empty());
}

#[test]
fn demo_database_shape() {
    let db = demo_database();
    assert_eq!(db.functions.len(), 5);
    let check = db.function_by_name("check_license").unwrap();
    assert!(db.functions[check]
        .pseudo
        .iter()
        .any(|l| l.text.contains("LABEL_4")));
    assert!(db.functions[check]
        .pseudo
        .iter()
        .any(|l| l.text.contains("for ( i = 0")));
    // Every pseudo line that carries an instruction maps inside the function.
    for f in &db.functions {
        for line in &f.pseudo {
            if let Some(addr) = line.addr {
                assert!(addr >= f.addr && addr < f.end, "{addr:X} in {}", f.name);
            }
        }
    }
    // STR_GRANTED in sample.rs.
    assert_eq!(
        db.cstr_at(0x403030, 64).unwrap(),
        "Access granted. Well played."
    );
}

#[test]
fn microcode_multi_block_ir_emits_blocks_in_order_with_jcnd_and_goto() {
    let ir = IrFunction {
        name: "branchy".to_string(),
        addr: 0x1000,
        blocks: vec![
            IrBlock {
                name: "entry".to_string(),
                addr: Some(0x1000),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rax".to_string()),
                        src: IrValue::Imm(41),
                    },
                    IrStmt::Branch {
                        cond: Some("rax == 0".to_string()),
                        target: "else_b".to_string(),
                    },
                ],
            },
            IrBlock {
                name: "then_b".to_string(),
                addr: Some(0x1010),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".to_string()),
                        src: IrValue::Reg("rax".to_string()),
                    },
                    IrStmt::Branch {
                        cond: None,
                        target: "join_b".to_string(),
                    },
                ],
            },
            IrBlock {
                name: "else_b".to_string(),
                addr: Some(0x1020),
                stmts: vec![IrStmt::Assign {
                    dst: IrValue::Reg("rbx".to_string()),
                    src: IrValue::Imm(0),
                }],
            },
            IrBlock {
                name: "join_b".to_string(),
                addr: Some(0x1030),
                stmts: vec![IrStmt::Return(Some(IrValue::Reg("rbx".to_string())))],
            },
        ],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    let blocks: Vec<&str> = text.lines().filter(|l| l.starts_with("BLOCK ")).collect();
    assert_eq!(
        blocks,
        [
            "BLOCK 0 1000 P- S1,2",
            "BLOCK 1 1010 P0 S3",
            "BLOCK 2 1020 P0 S3",
            "BLOCK 3 1030 P1,2 S-"
        ],
        "{text}"
    );
    // m_jcnd (0x2A = 42) in the entry block, dst = else block ea (mop_v),
    // lhs = condition tmp (hexrays.hpp:669 `jcnd l, d`).
    let jcnd = text
        .lines()
        .find(|l| l.starts_with("INSN 1000 42 "))
        .unwrap_or_else(|| panic!("no jcnd in entry block:\n{text}"));
    assert_eq!(jcnd, "INSN 1000 42 m1020.8 r200.1 z", "{jcnd}");
    // The matching m_setz (0x21 = 33) insn precedes the jcnd.
    let setz_pos = text.find("INSN 1000 33 ").expect("setz insn");
    assert!(setz_pos < text.find(jcnd).unwrap(), "{text}");
    // m_goto (0x37 = 55) in the then block, lhs = join block ea.
    let goto = text
        .lines()
        .find(|l| l.starts_with("INSN 1010 55 "))
        .unwrap_or_else(|| panic!("no goto in then block:\n{text}"));
    assert!(goto.ends_with(" m1030.8 z"), "{goto}");
    // m_ret (0x3A = 58) lands in the join block.
    assert!(text.contains("INSN 1030 58 z r1.8 z"), "{text}");
}

#[test]
fn microcode_label_inside_block_splits_and_is_branch_target() {
    let ir = IrFunction {
        name: "labelled".to_string(),
        addr: 0x2000,
        blocks: vec![
            IrBlock {
                name: "entry".to_string(),
                addr: Some(0x2000),
                stmts: vec![IrStmt::Branch {
                    cond: Some("rax != 0".to_string()),
                    target: "inner".to_string(),
                }],
            },
            IrBlock {
                name: "body".to_string(),
                addr: Some(0x2010),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".to_string()),
                        src: IrValue::Imm(3),
                    },
                    IrStmt::Label("inner".to_string()),
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".to_string()),
                        src: IrValue::Imm(4),
                    },
                    IrStmt::Return(Some(IrValue::Reg("rbx".to_string()))),
                ],
            },
        ],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    let blocks: Vec<&str> = text.lines().filter(|l| l.starts_with("BLOCK ")).collect();
    // The in-block label opens a third wire block at its IrBlock's ea.
    assert_eq!(
        blocks,
        [
            "BLOCK 0 2000 P- S1,2",
            "BLOCK 1 2010 P0 S2",
            "BLOCK 2 2010 P0,1 S-"
        ],
        "{text}"
    );
    let jcnd = text
        .lines()
        .find(|l| l.starts_with("INSN 2000 42 "))
        .unwrap_or_else(|| panic!("no jcnd:\n{text}"));
    assert!(jcnd.contains(" m2010.8"), "{jcnd}");
}

#[test]
fn microcode_switch_emits_compare_chain_and_goto_default() {
    let ir = IrFunction {
        name: "switchy".to_string(),
        addr: 0x4000,
        blocks: vec![
            IrBlock {
                name: "entry".to_string(),
                addr: Some(0x4000),
                stmts: vec![IrStmt::Switch {
                    scrutinee: "rax".to_string(),
                    cases: vec![(1, "case1".to_string()), (2, "case2".to_string())],
                    default: Some("dflt".to_string()),
                }],
            },
            IrBlock {
                name: "case1".to_string(),
                addr: Some(0x4010),
                stmts: vec![IrStmt::Return(Some(IrValue::Imm(1)))],
            },
            IrBlock {
                name: "case2".to_string(),
                addr: Some(0x4020),
                stmts: vec![IrStmt::Return(Some(IrValue::Imm(2)))],
            },
            IrBlock {
                name: "dflt".to_string(),
                addr: Some(0x4030),
                stmts: vec![IrStmt::Return(Some(IrValue::Imm(0)))],
            },
        ],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    let blocks: Vec<&str> = text.lines().filter(|l| l.starts_with("BLOCK ")).collect();
    assert_eq!(
        blocks,
        [
            "BLOCK 0 4000 P- S1,2,3",
            "BLOCK 1 4010 P0 S-",
            "BLOCK 2 4020 P0 S-",
            "BLOCK 3 4030 P0 S-"
        ],
        "{text}"
    );
    // m_setz (33) + m_jcnd (42) pairs in the entry block, in case order.
    let jcnds: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("INSN 4000 42 "))
        .collect();
    assert_eq!(jcnds.len(), 2, "{text}");
    assert!(jcnds[0].contains(" m4010.8"), "{}", jcnds[0]);
    assert!(jcnds[1].contains(" m4020.8"), "{}", jcnds[1]);
    // m_goto (55) to the default ea closes the entry block.
    let goto = text
        .lines()
        .find(|l| l.starts_with("INSN 4000 55 "))
        .unwrap_or_else(|| panic!("no goto to default:\n{text}"));
    assert!(goto.ends_with(" m4030.8 z"), "{goto}");
}

#[test]
fn microcode_single_block_output_unchanged() {
    let ir = IrFunction {
        name: "straight".to_string(),
        addr: 0x3000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(0x3000),
            stmts: vec![
                IrStmt::Assign {
                    dst: IrValue::Reg("rax".to_string()),
                    src: IrValue::Imm(7),
                },
                IrStmt::Return(Some(IrValue::Reg("rax".to_string()))),
            ],
        }],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    // m_ldc = 3, m_ret = 0x3A = 58: exactly the pre-multi-block text.
    assert_eq!(
        text,
        "BLOCK 0 3000\nINSN 3000 3 r0.8 n7 z\nINSN 3000 58 z r0.8 z\n"
    );
}

#[test]
fn microcode_demo_function_stays_single_block() {
    let db = demo_database();
    let idx = db.function_by_name("check_license").unwrap();
    let text = encode_microcode(&db, &db.functions[idx]);
    let blocks: Vec<&str> = text.lines().filter(|l| l.starts_with("BLOCK ")).collect();
    assert_eq!(blocks.len(), 1, "{text}");
    assert_eq!(blocks[0], format!("BLOCK 0 {:x}", db.functions[idx].addr));
}

#[test]
fn microcode_loop_backedge_is_pred_and_succ() {
    let ir = IrFunction {
        name: "loop".to_string(),
        addr: 0x5000,
        blocks: vec![
            IrBlock {
                name: "head".to_string(),
                addr: Some(0x5000),
                stmts: vec![IrStmt::Branch {
                    cond: Some("rax < 10".to_string()),
                    target: "body".to_string(),
                }],
            },
            IrBlock {
                name: "body".to_string(),
                addr: Some(0x5010),
                stmts: vec![
                    IrStmt::Assign {
                        dst: IrValue::Reg("rax".to_string()),
                        src: IrValue::Imm(1),
                    },
                    IrStmt::Branch {
                        cond: None,
                        target: "head".to_string(),
                    },
                ],
            },
            IrBlock {
                name: "exit".to_string(),
                addr: Some(0x5020),
                stmts: vec![IrStmt::Return(None)],
            },
        ],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    let blocks: Vec<&str> = text.lines().filter(|l| l.starts_with("BLOCK ")).collect();
    // Fallthrough is the next wire block in layout order: head's false
    // edge lands on body (serial 1), the same target as its m_jcnd;
    // exit is unreachable because IR conditional branches carry no
    // explicit false target.
    assert_eq!(
        blocks,
        [
            "BLOCK 0 5000 P1 S1",
            "BLOCK 1 5010 P0 S0",
            "BLOCK 2 5020 P- S-"
        ],
        "{text}"
    );
}

#[test]
fn microcode_pred_succ_lists_capped_at_eight() {
    let cases: Vec<(i64, String)> = (1..=12).map(|i| (i, format!("c{i}"))).collect();
    let mut blocks = vec![IrBlock {
        name: "entry".to_string(),
        addr: Some(0x6000),
        stmts: vec![IrStmt::Switch {
            scrutinee: "rax".to_string(),
            cases,
            default: None,
        }],
    }];
    for i in 1..=12 {
        blocks.push(IrBlock {
            name: format!("c{i}"),
            addr: Some(0x6010 + (i as u64) * 0x10),
            stmts: vec![IrStmt::Return(Some(IrValue::Imm(i)))],
        });
    }
    let ir = IrFunction {
        name: "wide".to_string(),
        addr: 0x6000,
        blocks,
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    let first = text.lines().find(|l| l.starts_with("BLOCK 0 ")).unwrap();
    assert_eq!(first, "BLOCK 0 6000 P- S1,2,3,4,5,6,7,8", "{text}");
}

/// Mirror of `shim_mba_build_from_wire` (tools/wine-ida-shim/shim.c):
/// counts BLOCK/INSN lines its `sscanf` and `shim_mop_parse` accept,
/// plus the OPROP_ABI operands the shim sets on call-arg moves and
/// non-empty call returns. Returns (blocks, insns, operands, abi).
fn shim_wire_decode_counts(text: &str) -> (usize, usize, usize, usize) {
    fn valid_mop(tok: &str) -> bool {
        if tok == "z" {
            return true;
        }
        let (tag, rest) = tok.split_at(1);
        let (body, size) = match rest.rsplit_once('.') {
            Some((b, s)) => (b, Some(s)),
            None => (rest, None),
        };
        let size_ok = match size {
            None => true,
            Some(s) => s.parse::<i64>().is_ok_and(|v| v > 0),
        };
        if !size_ok {
            return false;
        }
        match tag {
            "r" => body.parse::<i32>().is_ok(),
            "n" | "m" => u64::from_str_radix(body, 16).is_ok(),
            _ => false,
        }
    }
    let (mut blocks, mut insns, mut operands, mut abi) = (0, 0, 0, 0);
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() >= 3 && t[0] == "BLOCK" {
            blocks += 1;
        } else if t.len() >= 6 && t[0] == "INSN" {
            insns += 1;
            let opcode: u32 = t[2].parse().unwrap();
            for tok in &t[3..6] {
                assert!(valid_mop(tok), "shim mop parse rejected {tok} in {line}");
                operands += 1;
            }
            let d = t[3];
            let arg_reg = d
                .strip_prefix('r')
                .and_then(|s| s.split('.').next())
                .and_then(|s| s.parse::<u32>().ok())
                .map_or(false, |r| (300..316).contains(&r));
            if (opcode == 4 && arg_reg) || (opcode == 0x38 && d != "z") {
                abi += 1;
            }
        }
    }
    (blocks, insns, operands, abi)
}

#[test]
fn microcode_raw_operators_call_and_mem_emit_exact_wire_and_decode() {
    let mut syms = std::collections::HashMap::new();
    syms.insert("puts".to_string(), 0x9000u64);
    let ir = IrFunction {
        name: "ops".to_string(),
        addr: 0x7000,
        blocks: vec![
            IrBlock {
                name: "entry".to_string(),
                addr: Some(0x7000),
                stmts: vec![
                    IrStmt::Raw("rax = -rbx;".to_string()),
                    IrStmt::Raw("rcx = !rdx;".to_string()),
                    IrStmt::Raw("rsi = ~rdi;".to_string()),
                    IrStmt::Raw("rax = rbx << 3;".to_string()),
                    IrStmt::Raw("rax = rbx >> 1;".to_string()),
                    IrStmt::Raw("rax = rbx / rcx;".to_string()),
                    IrStmt::Raw("rax = rbx % rcx;".to_string()),
                    IrStmt::Raw("rax = rbx * 7;".to_string()),
                    IrStmt::Raw("rax = -1;".to_string()),
                    IrStmt::Store {
                        dst: IrValue::Mem {
                            base: None,
                            offset: 0x8040,
                            size: 4,
                        },
                        src: IrValue::Reg("rax".to_string()),
                    },
                    IrStmt::Assign {
                        dst: IrValue::Reg("rbx".to_string()),
                        src: IrValue::Mem {
                            base: None,
                            offset: 0x8040,
                            size: 4,
                        },
                    },
                    IrStmt::Call {
                        target: IrValue::Sym("puts".to_string()),
                        args: vec![IrValue::Imm(1), IrValue::Reg("rax".to_string())],
                        ret: Some(IrValue::Reg("rax".to_string())),
                    },
                    IrStmt::Branch {
                        cond: Some("rax == 0".to_string()),
                        target: "exit".to_string(),
                    },
                ],
            },
            IrBlock {
                name: "exit".to_string(),
                addr: Some(0x7010),
                stmts: vec![IrStmt::Return(Some(IrValue::Reg("rax".to_string())))],
            },
        ],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &syms);
    assert_eq!(
        text,
        concat!(
            "BLOCK 0 7000 P- S1\n",
            "INSN 7000 5 r0.8 r1.8 z\n",       // m_neg
            "INSN 7000 6 r2.8 r3.8 z\n",       // m_lnot
            "INSN 7000 7 r4.8 r5.8 z\n",       // m_bnot
            "INSN 7000 22 r0.8 r1.8 n3\n",     // m_shl
            "INSN 7000 23 r0.8 r1.8 n1\n",     // m_shr
            "INSN 7000 16 r0.8 r1.8 r2.8\n",   // m_sdiv
            "INSN 7000 18 r0.8 r1.8 r2.8\n",   // m_smod
            "INSN 7000 14 r0.8 r1.8 n7\n",     // m_mul
            "INSN 7000 13 r0.8 n0 n1\n",       // negative constant -> m_sub 0, 1, not m_neg
            "INSN 7000 1 z r0.4 m8040.4\n",    // m_stx base-less
            "INSN 7000 2 r1.8 m8040.4 z\n",    // m_ldx base-less
            "INSN 7000 4 r300.8 n1 z\n",       // m_call arg 0
            "INSN 7000 4 r301.8 r0.8 z\n",     // m_call arg 1
            "INSN 7000 56 r0.8 m9000.8 z\n",   // m_call
            "INSN 7000 33 r200.1 r0.8 n0\n",   // m_setz
            "INSN 7000 42 m7010.8 r200.1 z\n", // m_jcnd: dst=target, lhs=cond
            "BLOCK 1 7010 P0 S-\n",
            "INSN 7010 58 z r0.8 z\n", // m_ret
        ),
        "{text}"
    );
    assert_eq!(shim_wire_decode_counts(&text), (2, 17, 51, 3));
    // The shim derives MBL_GOTO on block 1 from m_jcnd dst=m7010.8,
    // BLT_1WAY on block 0 (S1) and BLT_STOP on block 1 (last, S-).
    assert!(text.lines().any(|l| l == "INSN 7000 42 m7010.8 r200.1 z"));
    assert!(text.lines().any(|l| l == "BLOCK 1 7010 P0 S-"));
}

#[test]
fn microcode_casts_float_ops_and_indirect_call_emit_sdk_numbers() {
    let typed_val = |ty, reg: &str| {
        IrValue::Typed {
            ty,
            inner: Box::new(IrValue::Reg(reg.to_string())),
        }
        .into_expr()
    };
    let cast = |ty, inner: IrExpr| {
        IrValue::Tree(Box::new(IrExpr::Cast {
            ty,
            expr: Box::new(inner),
        }))
    };
    let float_add = IrValue::Typed {
        ty: IrType::F64,
        inner: Box::new(IrValue::Tree(Box::new(IrExpr::BinOp {
            op: BinOp::Add,
            lhs: Box::new(typed_val(IrType::F64, "xmm0")),
            rhs: Box::new(typed_val(IrType::F64, "xmm1")),
        }))),
    };
    let ir = IrFunction {
        name: "newops".to_string(),
        addr: 0x8000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: Some(0x8000),
            stmts: vec![
                IrStmt::Assign {
                    dst: IrValue::Reg("rax".to_string()),
                    src: cast(IrType::I64, typed_val(IrType::I32, "ebx")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rcx".to_string()),
                    src: cast(IrType::I32, typed_val(IrType::I64, "rsi")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("rdx".to_string()),
                    src: cast(IrType::I32, typed_val(IrType::F64, "xmm2")),
                },
                IrStmt::Assign {
                    dst: IrValue::Reg("r8".to_string()),
                    src: float_add,
                },
                IrStmt::Call {
                    target: IrValue::Reg("r9".to_string()),
                    args: Vec::new(),
                    ret: Some(IrValue::Reg("r10".to_string())),
                },
                IrStmt::Return(None),
            ],
        }],
    };
    let text = encode_microcode_ir(&ir, ir.addr, &std::collections::HashMap::new());
    let ops: Vec<u32> = text
        .lines()
        .filter(|l| l.starts_with("INSN "))
        .filter_map(|l| l.split_whitespace().nth(2)?.parse().ok())
        .collect();
    for code in [0x08u32, 0x0A, 0x39, 0x3F, 0x45] {
        assert!(ops.contains(&code), "missing opcode {code:#x}:\n{text}");
    }
    // Existing operand tokens stay shim-parseable.
    let (blocks, insns, _, _) = shim_wire_decode_counts(&text);
    assert_eq!(blocks, 1);
    assert!(insns >= 6, "{text}");
}

fn shim_state_fixture() -> decompilation_craft::plugins::wine::ShimState {
    use decompilation_craft::plugins::wine::ShimState;
    let mut s = ShimState::default();
    s.is64 = true;
    s.is_be = false;
    s.min_ea = 0x1000;
    s.max_ea = 0x3000;
    s.entry_ea = 0x1000;
    s.segments = vec![
        (0x1000, 0x1800, 7, ".text".to_string()),
        (0x2000, 0x2400, 3, ".data".to_string()),
    ];
    s.func_ranges = vec![
        (0x1000, 0x1100, "main".to_string()),
        (0x2000, 0x2100, "helper".to_string()),
    ];
    s.names.insert(0x1000, "main".to_string());
    s.names.insert(0x2000, "helper".to_string());
    s.names.insert(0x2100, "greeting".to_string());
    s.heads
        .insert(0x1000, (4, "mov".to_string(), "eax, 1".to_string()));
    s.heads
        .insert(0x1004, (2, "ret".to_string(), String::new()));
    s.heads
        .insert(0x2000, (4, "push".to_string(), "rbp".to_string()));
    s.heads
        .insert(0x2300, (1, "nop".to_string(), String::new()));
    s.head_addrs = vec![0x1000, 0x1004, 0x2000, 0x2300];
    s.pseudocode
        .insert(0x1000, "int main() { return 1; }".to_string());
    s.pseudo_addrs = vec![0x1000];
    s.comments.insert(0x1000, "entry comment".to_string());
    s.comments.insert(0x1004, "second".to_string());
    s.xrefs = vec![
        (0x1000, 0x2000, 1),
        (0x1000, 0x2100, 0),
        (0x2000, 0x2004, 1),
        (0x1004, 0x1000, 1),
    ];
    s.memory = vec![(0x2100, b"Hello\0".to_vec())];
    s
}

#[test]
fn wine_generic_answers_seeded_state() {
    use decompilation_craft::plugins::wine::{generic_reply, ShimState};
    let _ = ShimState::default();
    let s = shim_state_fixture();
    assert_eq!(generic_reply(&s, "getinf", 3, 0), "ok 6");
    assert_eq!(generic_reply(&s, "getinf", 19, 0), "ok 4096");
    assert_eq!(generic_reply(&s, "getinf", 20, 0), "ok 12288");
    assert_eq!(generic_reply(&s, "getinf", 15, 0), "ok 4096");
    assert_eq!(generic_reply(&s, "getinf_flag", 3, 0x4), "ok 1");
    assert_eq!(generic_reply(&s, "getinf_flag", 3, 0x20), "ok 0");
    assert_eq!(generic_reply(&s, "getinf_flag", 2, 1), "ok 0");
    assert_eq!(generic_reply(&s, "is_64bit", 0, 0), "ok 1");
    assert_eq!(generic_reply(&s, "is_32bit", 0, 0), "ok 0");
    assert_eq!(generic_reply(&s, "is_be", 0, 0), "ok 0");
    assert_eq!(generic_reply(&s, "is_floating_dtype", 3, 0), "ok 1");
    assert_eq!(generic_reply(&s, "is_same_func_ea", 0x1004, 0x1050), "ok 1");
    assert_eq!(generic_reply(&s, "is_same_func_ea", 0x1004, 0x2000), "ok 0");
    assert_eq!(generic_reply(&s, "is_same_segment", 0x1004, 0x17ff), "ok 1");
    assert_eq!(generic_reply(&s, "is_same_segment", 0x1004, 0x2000), "ok 0");
    assert_eq!(generic_reply(&s, "is_loaded_ea", 0x1500, 0), "ok 1");
    assert_eq!(generic_reply(&s, "is_loaded_ea", 0x1900, 0), "ok 0");
    assert_eq!(generic_reply(&s, "is_hexrays_func", 0x1004, 0), "ok 1");
    assert_eq!(generic_reply(&s, "is_hexrays_func", 0x2004, 0), "ok 0");
    assert_eq!(
        generic_reply(&s, "has_jump_or_flow_xref", 0x1000, 0),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_func_num", 0x1004, 0), "ok 0");
    assert_eq!(generic_reply(&s, "get_func_num", 0x2004, 0), "ok 1");
    assert_eq!(generic_reply(&s, "get_func_num", 0x2200, 0), "ok -1");
    assert_eq!(generic_reply(&s, "get_fchunk_qty", 0, 0), "ok 2");
    assert_eq!(generic_reply(&s, "get_fchunk_num", 0x2004, 0), "ok 1");
    assert_eq!(generic_reply(&s, "get_cref_qty", 0x1000, 0), "ok 1");
    assert_eq!(generic_reply(&s, "get_dref_qty", 0x1000, 0), "ok 1");
    assert_eq!(generic_reply(&s, "get_cref_qty", 0x2000, 0), "ok 1");
    assert_eq!(generic_reply(&s, "get_entry_qty", 0, 0), "ok 2");
    assert_eq!(generic_reply(&s, "get_entry_ordinal", 1, 0), "ok 8192");
    assert_eq!(generic_reply(&s, "get_entry", 0x2000, 0), "ok 8192");
    assert_eq!(generic_reply(&s, "get_entry", 1, 0), "ok 8192");
    assert_eq!(
        generic_reply(&s, "get_entry_name", 0x2000, 64),
        "ok 0 helper"
    );
    assert_eq!(generic_reply(&s, "get_entry", 0x9999, 0), "ok -1");
    assert_eq!(generic_reply(&s, "get_dtype_size", 0, 0), "ok 1");
    assert_eq!(generic_reply(&s, "get_dtype_size", 1, 0), "ok 2");
    assert_eq!(generic_reply(&s, "get_dtype_size", 17, 0), "ok 64");
    assert_eq!(generic_reply(&s, "get_dtype_size", 18, 0), "ok 2");
    assert_eq!(generic_reply(&s, "get_dtype_size", 10, 0), "ok 0");
    assert_eq!(generic_reply(&s, "get_dtype_flag", 0, 0), "ok 1024");
    assert_eq!(generic_reply(&s, "get_dtype_by_size", 8, 0), "ok 7");
    assert_eq!(generic_reply(&s, "get_flags_by_size", 4, 0), "ok 536871936");
    assert_eq!(
        generic_reply(&s, "get_strlit_contents_utf8", 0x2100, 0),
        "ok 5 Hello"
    );
    assert_eq!(
        generic_reply(&s, "get_max_strlit_length", 0x2100, 0),
        "ok 5"
    );
    assert_eq!(
        generic_reply(&s, "get_func_cmt_rpt", 0x1000, 0),
        "ok 13 entry comment"
    );
    assert_eq!(generic_reply(&s, "get_segm_para", 0x1000, 0), "ok 256");
    assert_eq!(
        generic_reply(&s, "get_segm_name_buf", 0x1000, 0),
        "ok 0 .text"
    );
    assert_eq!(generic_reply(&s, "find_code", 0x1000, 1), "ok 4100");
    assert_eq!(generic_reply(&s, "find_code", 0x1004, 0), "ok 4096");
    assert_eq!(generic_reply(&s, "find_not_func", 0x1000, 1), "ok 8960");
    assert_eq!(generic_reply(&s, "get_scalar_bt", 4, 0), "ok 4");
    assert_eq!(generic_reply(&s, "get_scalar_bt", 3, 0), "ok 0");
    assert_eq!(generic_reply(&s, "a_ui_function", 0, 0), "ok 0");
}

#[test]
fn wine_mutate_reply_applies_session_state() {
    use decompilation_craft::plugins::wine::{generic_reply, mutate_reply};
    let mut s = shim_state_fixture();
    assert_eq!(
        mutate_reply(&mut s, "force_name", 0x2300, 0, 0, "renamed"),
        "ok 1"
    );
    assert_eq!(s.names.get(&0x2300).map(String::as_str), Some("renamed"));
    assert_eq!(
        generic_reply(&s, "get_name_value", 0x2300, 0),
        "ok 0 renamed"
    );
    assert_eq!(
        s.pending_renames.last().map(|(ea, n)| (*ea, n.as_str())),
        Some((0x2300, "renamed"))
    );
    // Type/enum/debug name setters must not touch the seeded address names.
    assert_eq!(
        mutate_reply(&mut s, "set_named_type", 0x1000, 0, 0, "Type"),
        "ok 1"
    );
    assert_eq!(s.names.get(&0x1000).map(String::as_str), Some("main"));
    assert_eq!(
        mutate_reply(&mut s, "set_debug_name", 0x1000, 0, 0, "dbg"),
        "ok 1"
    );
    assert_eq!(s.names.get(&0x1000).map(String::as_str), Some("main"));
    // Segment rename updates the segment table, not the address name table.
    assert_eq!(
        mutate_reply(&mut s, "set_segm_name", 0x1010, 0, 0, ".code"),
        "ok 1"
    );
    assert_eq!(
        generic_reply(&s, "get_segm_name_buf", 0x1000, 0),
        "ok 0 .code"
    );
    assert!(!s.names.contains_key(&0x1010));
    assert_eq!(
        mutate_reply(&mut s, "set_segm_start_ea", 0x1000, 0x1200, 0, ""),
        "ok 1"
    );
    assert_eq!(
        generic_reply(&s, "get_segm_name_buf", 0x1300, 0),
        "ok 0 .code"
    );
    assert_eq!(
        mutate_reply(&mut s, "set_func_end_ea", 0x1000, 0x1080, 0, ""),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_func_end", 0x1004, 0), "ok 4224");
    assert_eq!(
        mutate_reply(&mut s, "set_func_cmt_ea", 0x1000, 0, 0, "func cmt"),
        "ok 1"
    );
    assert_eq!(
        generic_reply(&s, "get_func_cmt_rpt", 0x1000, 0),
        "ok 8 func cmt"
    );
    assert_eq!(
        mutate_reply(&mut s, "append_cmt", 0x1000, 0, 0, "more"),
        "ok 1"
    );
    assert_eq!(
        s.comments.get(&0x1000).map(String::as_str),
        Some("func cmt more")
    );
    assert_eq!(
        mutate_reply(&mut s, "del_func_cmt", 0x1000, 0, 0, ""),
        "ok 1"
    );
    assert_eq!(
        mutate_reply(&mut s, "del_func_cmt", 0x1000, 0, 0, ""),
        "ok 0"
    );
    assert_eq!(
        mutate_reply(&mut s, "add_cref", 0x2000, 0x1000, 5, ""),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_cref_qty", 0x2000, 0), "ok 2");
    assert_eq!(
        mutate_reply(&mut s, "del_cref", 0x2000, 0x1000, 0, ""),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_cref_qty", 0x2000, 0), "ok 1");
    assert_eq!(
        mutate_reply(&mut s, "add_dref", 0x2000, 0x2200, 0, ""),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_dref_qty", 0x2000, 0), "ok 1");
    assert_eq!(
        mutate_reply(&mut s, "add_func", 0x2300, 0x2400, 0, "newfn"),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_fchunk_qty", 0, 0), "ok 3");
    assert_eq!(generic_reply(&s, "get_func_num", 0x2350, 0), "ok 2");
    assert_eq!(mutate_reply(&mut s, "del_func", 0x2350, 0, 0, ""), "ok 1");
    assert_eq!(generic_reply(&s, "get_fchunk_qty", 0, 0), "ok 2");
    // Unknown write-shaped API: recorded, host verdict ok 1, no state change.
    assert_eq!(
        mutate_reply(&mut s, "some_unknown_mutator", 0x1000, 0, 0, "x"),
        "ok 1"
    );
    assert_eq!(
        s.pending_mutations
            .last()
            .map(|(n, a1, _, _, t)| (n.as_str(), *a1, t.as_str())),
        Some(("some_unknown_mutator", 0x1000, "x"))
    );
    assert_eq!(mutate_reply(&mut s, "setinf", 19, 0x1500, 0, ""), "ok 1");
    assert_eq!(generic_reply(&s, "getinf", 19, 0), "ok 5376");
    assert_eq!(mutate_reply(&mut s, "setinf", 3, 0x24, 0, ""), "ok 1");
    assert_eq!(generic_reply(&s, "is_be", 0, 0), "ok 1");
    assert_eq!(generic_reply(&s, "getinf_flag", 3, 0x20), "ok 1");
    assert_eq!(
        mutate_reply(&mut s, "set_screen_ea", 0x2000, 0, 0, ""),
        "ok 1"
    );
    assert_eq!(s.cursor_ea, 0x2000);
    assert_eq!(generic_reply(&s, "get_default_radix", 0, 0), "ok 0");
    assert_eq!(
        mutate_reply(&mut s, "set_default_radix", 16, 0, 0, ""),
        "ok 1"
    );
    assert_eq!(generic_reply(&s, "get_default_radix", 0, 0), "ok 16");
}
