//! Decompiler options end-to-end (Ghidra-shaped `DecompilerOptions`):
//! each wired option changes decompiled output, at defaults matching
//! the pre-options behaviour. Fixtures mirror `dwarf_fidelity_lib`
//! (macro/DWARF names), `jump_table_lib` (hand rel32 switch) and
//! `backend_parity_lib` (synthetic lifter inputs).

mod common;

use std::process::Command;

use decompilation_craft::decompilers::options::{
    BraceStyle, CommentStyle, DecompilerOptions, IntegerFormat, scoped,
};
use decompilation_craft::decompilers::passes::run_default_passes;
use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrValue};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, PseudoLine};

fn with_opts<R>(opts: DecompilerOptions, f: impl FnOnce() -> R) -> R {
    let _guard = scoped(opts);
    f()
}

fn opts(mut f: impl FnMut(&mut DecompilerOptions)) -> DecompilerOptions {
    let mut o = DecompilerOptions::defaults();
    f(&mut o);
    o
}

fn make_func(name: &str, addr: u64, bytes: &[u8], debug_locals: &[&str]) -> Function {
    Function {
        addr,
        end: addr + bytes.len() as u64,
        name: name.to_string(),
        instructions: linear_sweep(bytes, addr),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: debug_locals.iter().map(|s| s.to_string()).collect(),
        library: None,
    }
}

fn db_with(func: Function) -> Database {
    let mut db = Database::new("deopt", "x86-64");
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.functions = vec![func];
    db
}

fn hexrays_lines(db: &Database) -> Vec<PseudoLine> {
    let f = &db.functions[0];
    decompilation_craft::decompilers::by_id("hexrays").decompile(db, f)
}

fn hexrays_text(db: &Database) -> String {
    hexrays_lines(db)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

/// push rbp; mov rbp,rsp; sub rsp,0x20; mov [rbp-8],rdi;
/// mov [rbp-16],rsi; mov eax,[rbp-8]; add eax,[rbp-16];
/// mov [rbp-24],eax; mov eax,[rbp-24]; pop rbp; ret
fn spill_params_bytes() -> Vec<u8> {
    vec![
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x89, 0x7D, 0xF8, 0x48, 0x89, 0x75,
        0xF0, 0x8B, 0x45, 0xF8, 0x03, 0x45, 0xF0, 0x89, 0x45, 0xE8, 0x8B, 0x45, 0xE8, 0x5D, 0xC3,
    ]
}

#[test]
fn dwarf_locals_as_params_off_restores_generic_names() {
    let f = make_func(
        "f",
        0x1000,
        &spill_params_bytes(),
        &[
            "p",
            "delta",
            "total",
            "p@reg5",
            "delta@reg4",
            "total@fbreg-24",
        ],
    );
    let db = db_with(f);
    let on = with_opts(opts(|o| o.dwarf_locals_as_params = true), || {
        hexrays_text(&db)
    });
    assert!(
        on.contains("delta") && on.contains("total"),
        "legacy debug_locals seeding:\n{on}"
    );
    let default = hexrays_text(&db);
    assert!(
        default.contains("a1") && default.contains("a2"),
        "option default is false:\n{default}"
    );
    let off = with_opts(opts(|o| o.dwarf_locals_as_params = false), || {
        hexrays_text(&db)
    });
    assert!(
        off.contains("a1") && off.contains("a2"),
        "generic params:\n{off}"
    );
    assert!(!off.contains("delta"), "DWARF param name leaked:\n{off}");
    assert!(!off.contains("total"), "DWARF local name leaked:\n{off}");
}

/// mov eax,100; cmp eax,42; jne +5; mov eax,1;
/// mov eax,[rbx+rcx+100]; ret
fn const_bytes() -> Vec<u8> {
    vec![
        0xB8, 0x64, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x2A, 0x75, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00,
        0x8B, 0x44, 0x0B, 0x64, 0xC3,
    ]
}

#[test]
fn dwarf_macro_names_off_keeps_raw_literals() {
    let f = make_func("c", 0x1000, &const_bytes(), &[]);
    let mut db = db_with(f);
    db.load_messages = vec![
        "[DWARF] macro LIMIT=100".to_string(),
        "[DWARF] macro MAGIC=42".to_string(),
    ];
    let on = hexrays_text(&db);
    assert!(
        on.contains("LIMIT") && on.contains("MAGIC"),
        "default:\n{on}"
    );
    let off = with_opts(opts(|o| o.dwarf_macro_names = false), || hexrays_text(&db));
    assert!(!off.contains("LIMIT"), "macro name leaked:\n{off}");
    assert!(!off.contains("MAGIC"), "macro name leaked:\n{off}");
    assert!(off.contains("0x64"), "raw literal expected:\n{off}");
}

fn ir_func(stmts: Vec<IrStmt>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x1000,
        blocks: vec![IrBlock {
            name: "entry".to_string(),
            addr: None,
            stmts,
        }],
    }
}

fn foldable_ir() -> IrFunction {
    ir_func(vec![
        IrStmt::Assign {
            dst: IrValue::reg("x"),
            src: IrValue::Imm(5),
        },
        IrStmt::Assign {
            dst: IrValue::reg("y"),
            src: IrValue::Expr("x + 3".to_string()),
        },
        IrStmt::Return(Some(IrValue::reg("y"))),
    ])
}

#[test]
fn simplify_passes_off_skips_const_fold_pipeline() {
    let mut on = foldable_ir();
    run_default_passes(&mut on);
    let ret_on = on.blocks[0].stmts.iter().find_map(|s| match s {
        IrStmt::Return(Some(v)) => Some(v.clone()),
        _ => None,
    });
    assert_eq!(ret_on, Some(IrValue::Imm(8)), "default pipeline folds");

    let mut off = foldable_ir();
    with_opts(opts(|o| o.simplify_passes = false), || {
        run_default_passes(&mut off)
    });
    let stmts = &off.blocks[0].stmts;
    assert_eq!(stmts.len(), 3, "IR untouched with passes off");
    assert!(
        matches!(&stmts[2], IrStmt::Return(Some(v)) if *v == IrValue::reg("y")),
        "return not folded: {stmts:?}"
    );
}

#[test]
fn goto_folds_off_keep_goto_shape() {
    let lines = vec![
        PseudoLine::new(0, "int f()", None),
        PseudoLine::new(0, "{", None),
        PseudoLine::new(0, "LABEL_1:", Some(0x1000)),
        PseudoLine::new(1, "v1 = v1 + 1;", Some(0x1001)),
        PseudoLine::new(1, "if (v1 < 10) goto LABEL_1;", Some(0x1002)),
        PseudoLine::new(1, "return v1;", Some(0x1003)),
        PseudoLine::new(0, "}", None),
    ];
    let folded: Vec<String> = decompilation_craft::decompilers::structure_loops(lines.clone())
        .iter()
        .map(|l| l.text.clone())
        .collect();
    assert!(
        folded.iter().any(|t| t.contains("do {")),
        "default folds the loop:\n{folded:?}"
    );
    let raw = with_opts(opts(|o| o.goto_folds = false), || {
        decompilation_craft::decompilers::structure_loops(lines.clone())
    });
    let raw_text: Vec<String> = raw.iter().map(|l| l.text.clone()).collect();
    assert_eq!(raw_text.len(), lines.len(), "no fold rewrote lines");
    assert!(
        raw_text.iter().any(|t| t.contains("goto LABEL_1")),
        "goto survives:\n{raw_text:?}"
    );
    let raw2 = with_opts(opts(|o| o.goto_folds = false), || {
        decompilation_craft::decompilers::improve_originality(lines)
    });
    assert_eq!(raw2.len(), 7, "originality folds also gated");
}

#[test]
fn max_instructions_truncates_lifter_body() {
    let f = make_func("f", 0x1000, &spill_params_bytes(), &[]);
    let db = db_with(f);
    let full = hexrays_text(&db);
    assert!(full.contains("return"), "default:\n{full}");
    let capped_lines = with_opts(opts(|o| o.max_instructions_per_function = 1), || {
        hexrays_lines(&db)
    });
    let capped: String = capped_lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        capped_lines.len() < full.lines().count(),
        "capped output shorter:\n{capped}"
    );
    assert!(
        !capped.contains("return"),
        "budget spent before ret:\n{capped}"
    );
}

#[test]
fn unreachable_code_option_controls_dead_stripping() {
    // mov eax, edi; ret; mov eax, 1; ret
    let f = make_func(
        "u",
        0x1000,
        &[0x89, 0xF8, 0xC3, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3],
        &[],
    );
    let db = db_with(f);
    let on = hexrays_text(&db);
    assert!(!on.contains("return 1"), "dead return dropped:\n{on}");
    let off = with_opts(opts(|o| o.eliminate_unreachable_code = false), || {
        hexrays_text(&db)
    });
    assert!(
        off.contains("return 1"),
        "dead return shown when off:\n{off}"
    );
}

#[test]
fn file_line_comments_append_source_locations() {
    let f = make_func("f", 0x1000, &spill_params_bytes(), &[]);
    let mut db = db_with(f);
    // Every instruction maps to the same source line; the first
    // emitted body line carrying an addr gets the comment.
    for ins in &db.functions[0].instructions {
        db.line_info.insert(ins.addr, "src/demo.c:42".to_string());
    }
    let off = hexrays_text(&db);
    assert!(!off.contains("src/demo.c:42"), "default off:\n{off}");
    let on = with_opts(opts(|o| o.file_line_comments = true), || hexrays_text(&db));
    assert!(on.contains("// src/demo.c:42"), "file:line appended:\n{on}");
}

#[test]
fn indent_width_changes_plain_rendering() {
    let line = PseudoLine::new(2, "x;", None);
    assert_eq!(line.plain(), "    x;");
    let wide = with_opts(opts(|o| o.indent_width = 4), || line.plain());
    assert_eq!(wide, "        x;");
    let narrow = with_opts(opts(|o| o.indent_width = 1), || line.plain());
    assert_eq!(narrow, "  x;");
}

#[test]
fn integer_format_decimal_and_hex_rewrite_literals() {
    // mov ebx, edi; add ebx, 42; mov eax, ebx; ret
    let f = make_func(
        "r",
        0x1000,
        &[0x89, 0xFB, 0x83, 0xC3, 0x2A, 0x89, 0xD8, 0xC3],
        &[],
    );
    let db = db_with(f);
    let best = hexrays_text(&db);
    assert!(best.contains("0x2A"), "best-fit hex:\n{best}");
    let dec = with_opts(opts(|o| o.integer_format = IntegerFormat::Decimal), || {
        hexrays_text(&db)
    });
    assert!(
        dec.contains("42") && !dec.contains("0x2A"),
        "decimal:\n{dec}"
    );
    let hex = with_opts(opts(|o| o.integer_format = IntegerFormat::Hex), || {
        hexrays_text(&db)
    });
    assert!(hex.contains("0x2A") && !hex.contains(" 42"), "hex:\n{hex}");
}

#[test]
fn brace_style_same_line_merges_opening_braces() {
    let f = make_func("f", 0x1000, &spill_params_bytes(), &[]);
    let db = db_with(f);
    let own = hexrays_lines(&db);
    assert!(own.iter().any(|l| l.text.trim() == "{"), "default own-line");
    let merged = with_opts(opts(|o| o.brace_style = BraceStyle::SameLine), || {
        hexrays_lines(&db)
    });
    assert!(
        !merged.iter().any(|l| l.text.trim() == "{"),
        "no lone brace left:\n{:?}",
        merged.iter().map(|l| &l.text).collect::<Vec<_>>()
    );
    assert!(
        merged.first().is_some_and(|l| l.text.ends_with('{')),
        "prototype carries the brace:\n{:?}",
        merged.iter().map(|l| &l.text).collect::<Vec<_>>()
    );
}

#[test]
fn comment_style_c_converts_line_comments() {
    let f = make_func("f", 0x1000, &spill_params_bytes(), &[]);
    let db = db_with(f);
    let cpp = hexrays_text(&db);
    assert!(cpp.contains("// [rbp-18h]"), "default cpp comment:\n{cpp}");
    let c = with_opts(opts(|o| o.comment_style = CommentStyle::C), || {
        hexrays_text(&db)
    });
    assert!(c.contains("/* [rbp-18h] */"), "C comment:\n{c}");
    assert!(!c.contains("// [rbp"), "cpp comment leaked:\n{c}");
}

// --- jump tables (hand rel32 fixture, after jump_table_lib) ---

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

fn hand_db() -> Database {
    const TEXT: u64 = 0x1000;
    const RODATA: u64 = 0x2000;
    const DEFAULT: u64 = 0x1100;
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let mut table = Vec::new();
    for &t in &targets {
        table.extend_from_slice(&((t as i64 - RODATA as i64) as i32).to_le_bytes());
    }
    let mut db = Database::new("hand", "x86_64");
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
    insns.push(hand_ins(DEFAULT, "mov", "eax, 10"));
    insns.push(hand_ins(DEFAULT + 5, "ret", ""));
    db.functions = vec![Function {
        addr: TEXT,
        end: 0x1200,
        name: "hand_sw".to_string(),
        instructions: insns,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    db
}

#[test]
fn jumptable_recovery_off_and_entry_cap_suppress_switch() {
    let db = hand_db();
    let text = hexrays_text(&db);
    assert!(
        text.contains("switch (") && text.contains("case 0:"),
        "default:\n{text}"
    );

    let off = with_opts(opts(|o| o.jumptable_recovery = false), || hexrays_text(&db));
    assert!(!off.contains("switch ("), "recovery off:\n{off}");

    let capped = with_opts(opts(|o| o.max_jump_table_entries = 2), || hexrays_text(&db));
    assert!(
        !capped.contains("switch ("),
        "3-entry table over cap 2:\n{capped}"
    );
}

// --- CLI flag ---

fn bin_path() -> std::path::PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return std::path::PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent() {
        if let Some(profile) = deps.parent() {
            return profile.join("decompilation-craft");
        }
    }
    exe
}

#[test]
fn cli_decompiler_option_flag_applies_and_validates() {
    // mov ebx, edi; add ebx, 42; mov eax, ebx; ret
    let path = common::unique_temp_path_named("deopt-cli");
    std::fs::write(&path, [0x89, 0xFB, 0x83, 0xC3, 0x2A, 0x89, 0xD8, 0xC3])
        .expect("write raw fixture");
    let path_s = path.to_str().expect("utf8 path");

    let dec = Command::new(bin_path())
        .args([
            "--dump-pseudocode",
            path_s,
            "--decompiler-option",
            "integer_format=dec",
        ])
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&dec.stdout).into_owned();
    assert!(dec.status.success(), "dec run: {stdout}");
    // The dump appends a listing section (still hex); only the
    // pseudocode part before it is rewritten.
    let pseudo = stdout.split("; listing").next().unwrap_or(&stdout);
    assert!(
        pseudo.contains("42") && !pseudo.contains("0x2A"),
        "dec:\n{stdout}"
    );

    let bad = Command::new(bin_path())
        .args([
            "--dump-pseudocode",
            path_s,
            "--decompiler-option",
            "nonsense_key=1",
        ])
        .output()
        .expect("run binary");
    assert_eq!(bad.status.code(), Some(2), "unknown key exits 2");
    let stderr = String::from_utf8_lossy(&bad.stderr).into_owned();
    assert!(
        stderr.contains("unknown decompiler option"),
        "stderr:\n{stderr}"
    );

    let _ = std::fs::remove_file(&path);
}

#[test]
fn apply_key_value_validates_before_assigning() {
    let mut o = DecompilerOptions::defaults();
    assert!(o.apply_key_value("indent_width", "99").is_err());
    assert_eq!(o.indent_width, 2, "bad value keeps previous");
    assert!(o.apply_key_value("goto_folds", "maybe").is_err());
    assert!(o.goto_folds);
    o.apply_key_value("goto_folds", "0").expect("valid bool");
    assert!(!o.goto_folds);
    assert!(o.apply_key_value("nope", "1").is_err());
}
