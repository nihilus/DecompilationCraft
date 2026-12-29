//! Switch reconstruction in `src/decompilers/ir.rs` through the
//! public library surface, for the shapes the CFG planner must
//! recognise beyond the trampoline form in `tests/switch_lib.rs`:
//!
//! - a case test peeled off as a structured `if (x != C)` header by
//!   `pattern::lift_ir` (its label reference is consumed, leaving a
//!   single remaining equality case plus an unreachable case body),
//! - a default body reached by fallthrough after the last test
//!   (no trampoline branch),
//! - several cases dispatching to one block (stacked labels over a
//!   single body, fallthrough included),
//! - jump-table branches with a scaled index operand.

use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};

fn assign(dst: &str, src: &str) -> IrStmt {
    IrStmt::Assign {
        dst: IrValue::Reg(dst.to_string()),
        src: IrValue::Expr(src.to_string()),
    }
}

fn raw(s: &str) -> IrStmt {
    IrStmt::Raw(s.to_string())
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

fn ret() -> IrStmt {
    IrStmt::Return(Some(IrValue::Imm(0)))
}

fn rendered(f: &IrFunction) -> String {
    f.render_pseudo()
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn peeled_structured_if_plus_one_remaining_case_renders_switch() {
    // The exact statement shape `pattern::lift_ir` leaves for the
    // bytes in `tests/switch_lift_lib.rs`: the first `je` became a
    // structured `if ( a4 != 1 )` (braces dropped), the second test
    // stayed a goto branch, the default falls through, and the
    // case-1 body is the unlabeled block after the default's goto.
    let f = func(vec![
        raw("a4 = a0;"),
        raw("if ( a4 != 1 )"),
        raw("if ( a4 == 2 ) goto LABEL_2;"),
        raw("a4 = 3;"),
        branch(None, "LABEL_3"),
        raw("a4 = 10;"),
        branch(None, "LABEL_3"),
        label("LABEL_2"),
        raw("a4 = 20;"),
        label("LABEL_3"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (a4)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(text.contains("a4 = 10;"), "{text}");
    assert!(text.contains("a4 = 20;"), "{text}");
    assert!(text.contains("a4 = 3;"), "{text}");
    assert!(text.contains("break;"), "{text}");
    assert!(!text.contains("goto LABEL_2"), "{text}");
    assert!(!text.contains("a4 != 1"), "{text}");
    let case1 = text.find("case 1:").expect("case 1");
    let case2 = text.find("case 2:").expect("case 2");
    assert!(case1 < case2, "{text}");
}

#[test]
fn peeled_structured_if_plus_two_remaining_cases_renders_switch() {
    let f = func(vec![
        assign("x", "a0"),
        raw("if ( x != 1 )"),
        branch(Some("x == 2"), "L2"),
        branch(Some("x == 3"), "L3"),
        assign("y", "9"),
        branch(None, "Lexit"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("L2"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("L3"),
        assign("y", "3"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (x)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("case 3:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert_eq!(text.matches("y = 1;").count(), 1, "{text}");
    assert!(!text.contains("goto L2"), "{text}");
    assert!(!text.contains("goto L3"), "{text}");
}

#[test]
fn default_fallthrough_without_trampoline_renders_switch() {
    let f = func(vec![
        branch(Some("x == 1"), "L1"),
        branch(Some("x == 2"), "L2"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("L1"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("L2"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (x)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(text.contains("y = 9;"), "{text}");
    assert!(!text.contains("goto L1"), "{text}");
    assert!(!text.contains("goto L2"), "{text}");
    assert!(!text.contains("goto Lexit"), "{text}");
}

#[test]
fn duplicate_case_targets_stack_labels_over_one_body() {
    let f = func(vec![
        branch(Some("x == 1"), "Lshared"),
        branch(Some("x == 2"), "Lshared"),
        branch(Some("x == 3"), "Lother"),
        branch(None, "Ldef"),
        label("Lshared"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("Lother"),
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
    assert_eq!(text.matches("y = 1;").count(), 1, "{text}");
    let case1 = text.find("case 1:").expect("case 1");
    let case2 = text.find("case 2:").expect("case 2");
    let body = text.find("y = 1;").expect("shared body");
    assert!(case1 < case2 && case2 < body, "{text}");
    assert!(text.contains("case 3:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(!text.contains("goto Lshared"), "{text}");
}

#[test]
fn duplicate_case_target_with_fallthrough_keeps_fallthrough() {
    // Cases 1 and 3 share a block that falls through into case 2's
    // block; grouping by first appearance keeps that adjacency.
    let f = func(vec![
        branch(Some("x == 1"), "Lshared"),
        branch(Some("x == 2"), "Lnext"),
        branch(Some("x == 3"), "Lshared"),
        branch(None, "Ldef"),
        label("Lshared"),
        assign("y", "1"),
        label("Lnext"),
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
    assert_eq!(text.matches("y = 1;").count(), 1, "{text}");
    let body = text.find("y = 1;").expect("shared body");
    let case2 = text.find("case 2:").expect("case 2");
    assert!(body < case2, "{text}");
    assert!(
        !text[body..case2].contains("break;"),
        "shared body must fall through into case 2:\n{text}"
    );
    assert!(text[case2..].contains("break;"), "{text}");
}

#[test]
fn peeled_with_empty_default_and_case_bodies_renders_switch() {
    // The literal statement list `pattern::lift_ir` leaves for its
    // own switch bytes: assignments to the symbolically tracked
    // return register are elided, so the default and case bodies
    // are empty and only their gotos remain. The empty fallthrough
    // block after the last test must not be read as a trampoline
    // to the exit block.
    let f = func(vec![
        raw("int __fastcall cmp_chain(__int64 a1, __int64 a2, __int64 a3, __int64 a4)"),
        raw("if ( a4 != 1 )"),
        raw("if ( a4 == 2 ) goto LABEL_2;"),
        raw("goto LABEL_3;"),
        raw("goto LABEL_3;"),
        label("LABEL_2"),
        label("LABEL_3"),
        raw("return 0x14;"),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (a4)"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(text.contains("return 0x14;"), "{text}");
    assert!(!text.contains("goto LABEL_2"), "{text}");
    assert!(!text.contains("goto LABEL_3"), "{text}");
}

#[test]
fn mismatched_peeled_var_keeps_goto() {
    // A structured-if on a different variable in front of a chain is
    // not a peeled case of that chain; the plan must not claim it.
    let f = func(vec![
        raw("if ( y != 9 )"),
        branch(Some("x == 1"), "L1"),
        branch(Some("x == 2"), "L2"),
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
fn jump_table_scaled_index_renders_switch_comment() {
    let f = func(vec![
        assign("rax", "(movsxd idx)"),
        branch(None, "qword [table + idx*8]"),
        label("L1"),
        assign("y", "1"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (idx) { /* jump table */ }"), "{text}");
    assert!(!text.contains("goto"), "{text}");

    let f = func(vec![
        branch(None, "*(table + rcx*8)"),
        label("L1"),
        assign("y", "1"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (rcx) { /* jump table */ }"), "{text}");
    assert!(!text.contains("goto"), "{text}");

    // The plain bracket form keeps its existing rendering.
    let f = func(vec![
        branch(None, "jump_table[idx]"),
        label("L1"),
        assign("y", "1"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (idx) { /* jump table */ }"), "{text}");
}

#[test]
fn switch_stmt_renders_cases_grouped_by_target_block() {
    let f = func(vec![
        IrStmt::Switch {
            scrutinee: "idx".to_string(),
            cases: vec![(10, "L10".to_string()), (20, "L20".to_string())],
            default: Some("Ldef".to_string()),
        },
        label("L10"),
        assign("y", "1"),
        branch(None, "Lexit"),
        label("L20"),
        assign("y", "2"),
        branch(None, "Lexit"),
        label("Ldef"),
        assign("y", "9"),
        branch(None, "Lexit"),
        label("Lexit"),
        ret(),
    ]);
    let text = rendered(&f);
    assert!(text.contains("switch (idx) {"), "{text}");
    assert!(!text.contains("/* jump table */"), "{text}");
    let case10 = text.find("case 10:").expect("case 10");
    let body1 = text.find("y = 1;").expect("case 10 body");
    let case20 = text.find("case 20:").expect("case 20");
    let body2 = text.find("y = 2;").expect("case 20 body");
    let default = text.find("default:").expect("default");
    let body9 = text.find("y = 9;").expect("default body");
    assert!(
        case10 < body1 && body1 < case20 && case20 < body2 && body2 < default && default < body9,
        "{text}"
    );
    assert!(text.contains("break;"), "{text}");
    assert!(!text.contains("goto L10"), "{text}");
    assert!(!text.contains("goto L20"), "{text}");
    assert!(!text.contains("goto Ldef"), "{text}");
    assert!(!text.contains("goto Lexit"), "{text}");
}

fn hand_ins(addr: u64, mn: &str, ops: &str) -> decompilation_craft::model::Instruction {
    decompilation_craft::model::Instruction::new(addr, vec![0x90, 0x90], mn, ops)
}

fn hand_ins_t(
    addr: u64,
    mn: &str,
    ops: &str,
    target: u64,
) -> decompilation_craft::model::Instruction {
    let mut i = hand_ins(addr, mn, ops);
    i.target = Some(target);
    i
}

fn hand_ins_rip(
    addr: u64,
    mn: &str,
    ops: &str,
    rip_target: u64,
) -> decompilation_craft::model::Instruction {
    let mut i = hand_ins(addr, mn, ops);
    i.rip_target = Some(rip_target);
    i
}

#[test]
fn lift_ir_with_database_threads_jump_table_cases_into_switch_stmt() {
    // The hand-encoded GCC rel32 shape from `tests/jump_table_lib.rs`:
    // bounds check `cmp rax, 2; ja default`, then the table load and
    // indirect `jmp rax` over a rel32 table at 0x2000.
    const TEXT: u64 = 0x1000;
    const RODATA: u64 = 0x2000;
    const DEFAULT: u64 = 0x1100;
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let mut table = Vec::new();
    for &t in &targets {
        table.extend_from_slice(&((t as i64 - RODATA as i64) as i32).to_le_bytes());
    }
    let mut db = decompilation_craft::model::Database::new("hand", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.segments = vec![
        decompilation_craft::model::Segment {
            name: ".text".to_string(),
            addr: TEXT,
            data: vec![0u8; 0x200],
            file_offset: 0,
            executable: true,
            writable: false,
        },
        decompilation_craft::model::Segment {
            name: ".rodata".to_string(),
            addr: RODATA,
            data: table,
            file_offset: 0,
            executable: false,
            writable: true,
        },
    ];
    let mut insns = vec![
        hand_ins(0x1000, "mov", "eax, edi"),
        hand_ins(0x1002, "movslq", "rax, eax"),
        hand_ins(0x1005, "cmp", "rax, 2"),
        hand_ins_t(0x1008, "ja", "0x1100", DEFAULT),
        hand_ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        hand_ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        hand_ins(0x1016, "add", "rax, rdx"),
        hand_ins(0x1019, "jmp", "rax"),
    ];
    for &t in &targets {
        insns.push(hand_ins(t, "mov", "eax, 10"));
        insns.push(hand_ins(t + 5, "ret", ""));
    }
    insns.push(hand_ins(DEFAULT, "mov", "eax, -1"));
    insns.push(hand_ins(DEFAULT + 5, "ret", ""));
    db.functions = vec![decompilation_craft::model::Function {
        addr: TEXT,
        end: 0x1200,
        name: "hand_sw".to_string(),
        instructions: insns.clone(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    let f = decompilation_craft::decompilers::pattern::lift_ir_with_database(
        "hand_sw",
        &insns,
        "x86_64",
        &|_| None,
        &|_| None,
        &db,
    );
    let switch = f
        .blocks
        .iter()
        .flat_map(|b| b.stmts.iter())
        .find_map(|s| match s {
            IrStmt::Switch {
                scrutinee,
                cases,
                default,
            } => Some((scrutinee.clone(), cases.clone(), default.clone())),
            _ => None,
        });
    let (scrutinee, cases, default) = switch.expect("lift_ir_with_database emits an IR Switch");
    assert_eq!(
        cases,
        vec![
            (0, "LABEL_1".to_string()),
            (1, "LABEL_2".to_string()),
            (2, "LABEL_3".to_string()),
        ]
    );
    assert_eq!(default, Some("LABEL_4".to_string()));
    // The scrutinee is the index as valued at the bounds `cmp`:
    // `mov eax, edi; movslq rax, eax` makes it the first argument
    // (`a1`, i.e. edi), not the table-load expression the register
    // holds by the time the indirect jump is reached.
    assert_eq!(scrutinee, "a1");
    let text = rendered(&f);
    assert!(text.contains("switch (a1)"), "{text}");
    assert!(!text.contains("rax*4"), "{text}");
    assert!(text.contains("case 0:"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
    assert!(!text.contains("goto LABEL_4"), "{text}");
}

fn arm_ins(
    addr: u64,
    mn: &str,
    ops: &str,
    kind: decompilation_craft::model::InstrKind,
    len: usize,
) -> decompilation_craft::model::Instruction {
    let mut i = decompilation_craft::model::Instruction::new(addr, vec![0u8; len], mn, ops);
    i.kind = kind;
    i
}

fn arm_ins_t(
    addr: u64,
    mn: &str,
    ops: &str,
    kind: decompilation_craft::model::InstrKind,
    len: usize,
    target: u64,
) -> decompilation_craft::model::Instruction {
    let mut i = arm_ins(addr, mn, ops, kind, len);
    i.target = Some(target);
    i
}

fn arm_body(addr: u64, src: &str) -> Vec<decompilation_craft::model::Instruction> {
    use decompilation_craft::model::InstrKind;
    vec![
        arm_ins(addr, "mov", &format!("r1, {src}"), InstrKind::Normal, 2),
        arm_ins(addr + 2, "bx", "lr", InstrKind::Ret, 2),
    ]
}

fn arm_body_default(addr: u64) -> Vec<decompilation_craft::model::Instruction> {
    use decompilation_craft::model::InstrKind;
    vec![
        arm_ins(addr, "mov", "r1, #0xFF", InstrKind::Normal, 2),
        arm_ins(addr + 2, "bx", "lr", InstrKind::Ret, 2),
    ]
}

/// Database whose `.text` segment holds `table` at `table_ea`
/// (inline TBB/TBH tables live inside `.text`), plus the owning
/// function record the resolver range-checks against.
fn arm_db(
    name: &str,
    insns: &[decompilation_craft::model::Instruction],
    table_ea: u64,
    table: &[u8],
) -> decompilation_craft::model::Database {
    const TEXT: u64 = 0x1000;
    let mut text = vec![0u8; 0x200];
    let off = (table_ea - TEXT) as usize;
    text[off..off + table.len()].copy_from_slice(table);
    let mut db = decompilation_craft::model::Database::new("hand_arm", "arm32");
    db.isa = "arm32".to_string();
    db.format = "elf".to_string();
    db.segments = vec![decompilation_craft::model::Segment {
        name: ".text".to_string(),
        addr: TEXT,
        data: text,
        file_offset: 0,
        executable: true,
        writable: false,
    }];
    db.functions = vec![decompilation_craft::model::Function {
        addr: TEXT,
        end: 0x1200,
        name: name.to_string(),
        instructions: insns.to_vec(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    db
}

fn switch_stmt(f: &IrFunction) -> Option<(String, Vec<(i64, String)>, Option<String>)> {
    f.blocks
        .iter()
        .flat_map(|b| b.stmts.iter())
        .find_map(|s| match s {
            IrStmt::Switch {
                scrutinee,
                cases,
                default,
            } => Some((scrutinee.clone(), cases.clone(), default.clone())),
            _ => None,
        })
}

#[test]
fn arm_tbb_pc_table_lifts_to_switch_stmt() {
    // Thumb shape as `src/isa/arm32.rs` renders it:
    // `cmp r0, #2; bhi default; tbb [pc, r0]` with a byte table
    // inline at `tbb + 4`; entries are `target - (tbb + 4)`.
    use decompilation_craft::model::InstrKind;
    const DEFAULT: u64 = 0x1100;
    const TBB: u64 = 0x1004;
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let table: Vec<u8> = targets.iter().map(|&t| (t - (TBB + 4)) as u8).collect();
    let mut insns = vec![
        arm_ins(0x1000, "cmp", "r0, #0x2", InstrKind::Normal, 2),
        arm_ins_t(0x1002, "bhi", "0x1100", InstrKind::CondJump, 2, DEFAULT),
        arm_ins(TBB, "tbb", "[pc, r0]", InstrKind::Jump, 4),
    ];
    insns.extend(arm_body(targets[0], "r2"));
    insns.extend(arm_body(targets[1], "r3"));
    insns.extend(arm_body(targets[2], "r4"));
    insns.extend(arm_body_default(DEFAULT));
    let db = arm_db("hand_arm_tbb", &insns, TBB + 4, &table);
    let f = decompilation_craft::decompilers::pattern::lift_ir_with_database(
        "hand_arm_tbb",
        &insns,
        "arm32",
        &|_| None,
        &|_| None,
        &db,
    );
    let (scrutinee, cases, default) =
        switch_stmt(&f).expect("generic lifter emits an IR Switch for TBB");
    assert_eq!(scrutinee, "r0");
    assert_eq!(
        cases,
        vec![
            (0, "LABEL_1".to_string()),
            (1, "LABEL_2".to_string()),
            (2, "LABEL_3".to_string()),
        ]
    );
    assert_eq!(default, Some("LABEL_4".to_string()));
    let text = rendered(&f);
    assert!(text.contains("switch (r0) {"), "{text}");
    assert!(text.contains("case 0:"), "{text}");
    assert!(text.contains("case 1:"), "{text}");
    assert!(text.contains("case 2:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(text.contains("r1 = r2;"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
    assert!(!text.contains("goto LABEL_4"), "{text}");
    assert!(!text.contains("/* indirect */"), "{text}");
}

#[test]
fn arm_tbh_pc_table_with_min_offset_lifts_to_switch_stmt() {
    // `subs.w r0, r0, #10; cmp.w r0, #2; bhi.w default;
    // tbh [pc, r0, lsl #1]`: halfword entries are
    // `(target - (tbh + 4)) / 2`, and the `(idx - min)` adjust
    // folds into case values 10, 11, 12.
    use decompilation_craft::model::InstrKind;
    const DEFAULT: u64 = 0x1100;
    const TBH: u64 = 0x100c;
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let mut table = Vec::new();
    for &t in &targets {
        table.extend_from_slice(&(((t - (TBH + 4)) / 2) as u16).to_le_bytes());
    }
    let mut insns = vec![
        arm_ins(0x1000, "subs.w", "r0, r0, #0xA", InstrKind::Normal, 4),
        arm_ins(0x1004, "cmp.w", "r0, #0x2", InstrKind::Normal, 4),
        arm_ins_t(0x1008, "bhi.w", "0x1100", InstrKind::CondJump, 4, DEFAULT),
        arm_ins(TBH, "tbh", "[pc, r0, lsl #1]", InstrKind::Jump, 4),
    ];
    insns.extend(arm_body(targets[0], "r2"));
    insns.extend(arm_body(targets[1], "r3"));
    insns.extend(arm_body(targets[2], "r4"));
    insns.extend(arm_body_default(DEFAULT));
    let db = arm_db("hand_arm_tbh", &insns, TBH + 4, &table);
    let f = decompilation_craft::decompilers::pattern::lift_ir_with_database(
        "hand_arm_tbh",
        &insns,
        "arm32",
        &|_| None,
        &|_| None,
        &db,
    );
    let (scrutinee, cases, default) =
        switch_stmt(&f).expect("generic lifter emits an IR Switch for TBH");
    assert_eq!(scrutinee, "r0");
    assert_eq!(
        cases,
        vec![
            (10, "LABEL_1".to_string()),
            (11, "LABEL_2".to_string()),
            (12, "LABEL_3".to_string()),
        ]
    );
    assert_eq!(default, Some("LABEL_4".to_string()));
    let text = rendered(&f);
    assert!(text.contains("switch (r0) {"), "{text}");
    assert!(text.contains("case 10:"), "{text}");
    assert!(text.contains("case 11:"), "{text}");
    assert!(text.contains("case 12:"), "{text}");
    assert!(text.contains("default:"), "{text}");
    assert!(!text.contains("goto LABEL_1"), "{text}");
    assert!(!text.contains("goto LABEL_4"), "{text}");
}

#[test]
fn arm_tbb_off_boundary_entry_stays_indirect() {
    // First entry lands at 0x1081, inside the function and its
    // executable segment but not on any instruction boundary:
    // the generic lifter's gate rejects the whole table instead
    // of inventing a switch over a non-table TBB.
    use decompilation_craft::model::InstrKind;
    const DEFAULT: u64 = 0x1100;
    const TBB: u64 = 0x1004;
    let table = vec![
        (0x1081u64 - (TBB + 4)) as u8,
        (0x1090u64 - (TBB + 4)) as u8,
        (0x10a0u64 - (TBB + 4)) as u8,
    ];
    let mut insns = vec![
        arm_ins(0x1000, "cmp", "r0, #0x2", InstrKind::Normal, 2),
        arm_ins_t(0x1002, "bhi", "0x1100", InstrKind::CondJump, 2, DEFAULT),
        arm_ins(TBB, "tbb", "[pc, r0]", InstrKind::Jump, 4),
    ];
    insns.extend(arm_body(0x1080, "r2"));
    insns.extend(arm_body(0x1090, "r3"));
    insns.extend(arm_body(0x10a0, "r4"));
    insns.extend(arm_body_default(DEFAULT));
    let db = arm_db("hand_arm_off", &insns, TBB + 4, &table);
    let f = decompilation_craft::decompilers::pattern::lift_ir_with_database(
        "hand_arm_off",
        &insns,
        "arm32",
        &|_| None,
        &|_| None,
        &db,
    );
    assert!(
        switch_stmt(&f).is_none(),
        "off-boundary TBB table must not become a Switch: {:?}",
        f.blocks.iter().flat_map(|b| &b.stmts).collect::<Vec<_>>()
    );
    let lines = decompilation_craft::decompilers::pattern::lift_with_database(
        "hand_arm_off",
        &insns,
        "arm32",
        &|_| None,
        &|_| None,
        &db,
    );
    let text = lines
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("goto [pc, r0]; /* indirect */"), "{text}");
    assert!(!text.contains("switch ("), "{text}");
}
