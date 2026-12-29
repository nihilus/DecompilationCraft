//! Dataflow-driven type recovery: signedness voting, value-range shrinking,
//! struct-offset candidates, and debug-type priority.
//!
//! Mirrors `docs/RETDEC_SNOWMAN.md` §2.5 and §8 ranks #3, #10 and #11.

use decompilation_craft::decompilers::types::{
    Polarity, SignednessVotes, ValueRange, collect_signedness_votes, collect_value_ranges,
    infer_signature, infer_types, infer_types_with_priors,
};
use decompilation_craft::decompilers::{HexRaysBackend, by_id, type_recovery};
use decompilation_craft::ir::{BinOp, IrBlock, IrExpr, IrFunction, IrStmt, IrType, IrValue};
use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function, LocalType, PseudoLine};
use std::collections::HashMap;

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
    IrStmt::Assign {
        dst: IrValue::reg(dst),
        src,
    }
}

fn text_of(lines: &[PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn signedness_votes_from_sign_and_zero_extension() {
    // movsx eax, byte ptr [rdi] -> (__int8)*a1; movzx -> (unsigned __int8)*a1
    let ir = func(vec![
        assign(
            "s",
            IrValue::Tree(Box::new(IrExpr::Cast {
                ty: IrType::I8,
                expr: Box::new(IrExpr::Val(IrValue::Expr("*a1".to_string()))),
            })),
        ),
        assign(
            "u",
            IrValue::Tree(Box::new(IrExpr::Cast {
                ty: IrType::U8,
                expr: Box::new(IrExpr::Val(IrValue::Expr("*a2".to_string()))),
            })),
        ),
        IrStmt::Raw("v1 = (__int8)*p;".to_string()),
        IrStmt::Raw("v2 = (unsigned __int8)*q;".to_string()),
    ]);

    let votes = collect_signedness_votes(&ir);
    assert_eq!(votes.get("a1").map(|v| v.resolve()), Some(Polarity::Signed));
    assert_eq!(
        votes.get("a2").map(|v| v.resolve()),
        Some(Polarity::Unsigned)
    );
    assert_eq!(votes.get("p").map(|v| v.resolve()), Some(Polarity::Signed));
    assert_eq!(
        votes.get("q").map(|v| v.resolve()),
        Some(Polarity::Unsigned)
    );

    let types = infer_types(&ir);
    assert_eq!(types.get("s").map(String::as_str), Some("signed char"));
    assert_eq!(types.get("u").map(String::as_str), Some("unsigned char"));
    assert_eq!(types.get("v1").map(String::as_str), Some("signed char"));
    assert_eq!(types.get("v2").map(String::as_str), Some("unsigned char"));
}

#[test]
fn signedness_votes_from_cmp_div_shift_and_fp_tags() {
    let ir = func(vec![
        IrStmt::Raw("if (jl eax, 0) goto L1;".to_string()),
        IrStmt::Raw("if (ecx >u 0x10) goto L2;".to_string()),
        IrStmt::Raw("v1 = idiv v2;".to_string()),
        IrStmt::Raw("v3 = shr v4, 2;".to_string()),
        IrStmt::Raw("d = cvtsi2sd v5;".to_string()),
        IrStmt::Raw("fl = cvtsi2ss v6;".to_string()),
        assign(
            "q",
            IrValue::Tree(Box::new(IrExpr::binop(
                BinOp::Div,
                IrValue::reg("n"),
                IrValue::reg("d"),
            ))),
        ),
        assign(
            "sh",
            IrValue::Tree(Box::new(IrExpr::binop(
                BinOp::AShr,
                IrValue::reg("neg"),
                IrValue::imm(1),
            ))),
        ),
    ]);

    let votes = collect_signedness_votes(&ir);
    assert_eq!(
        votes.get("eax").map(|v| v.resolve()),
        Some(Polarity::Signed)
    );
    assert_eq!(
        votes.get("ecx").map(|v| v.resolve()),
        Some(Polarity::Unsigned)
    );
    assert_eq!(votes.get("v1").map(|v| v.resolve()), Some(Polarity::Signed));
    assert_eq!(
        votes.get("v3").map(|v| v.resolve()),
        Some(Polarity::Unsigned)
    );
    assert_eq!(votes.get("v5").map(|v| v.resolve()), Some(Polarity::Signed));
    assert_eq!(
        votes.get("v6").map(|v| v.resolve()),
        Some(Polarity::Unsigned)
    );
    assert_eq!(votes.get("n").map(|v| v.resolve()), Some(Polarity::Signed));
    assert_eq!(
        votes.get("neg").map(|v| v.resolve()),
        Some(Polarity::Signed)
    );
}

#[test]
fn conflicting_signedness_votes_stay_unknown() {
    let ir = func(vec![
        IrStmt::Raw("if (jl eax, 0) goto L1;".to_string()),
        IrStmt::Raw("if (eax >u 0x10) goto L2;".to_string()),
    ]);
    let votes = collect_signedness_votes(&ir);
    assert_eq!(
        votes.get("eax"),
        Some(&SignednessVotes {
            signed: 1,
            unsigned: 1,
        })
    );
    assert_eq!(
        votes.get("eax").map(|v| v.resolve()),
        Some(Polarity::Unknown)
    );
    assert_eq!(infer_types(&ir).get("eax").map(String::as_str), Some("int"));
}

#[test]
fn value_range_shrinking_from_mask_and_bounds_guard() {
    let ir = func(vec![
        assign(
            "byte_val",
            IrValue::Tree(Box::new(IrExpr::binop(
                BinOp::And,
                IrValue::reg("eax"),
                IrValue::imm(0xFF),
            ))),
        ),
        IrStmt::Branch {
            cond: Some("ecx <=u 0x7F".to_string()),
            target: "default".to_string(),
        },
    ]);

    let ranges = collect_value_ranges(&ir);
    assert_eq!(
        ranges.get("byte_val"),
        Some(&ValueRange { min: 0, max: 0xFF })
    );
    assert_eq!(ranges.get("ecx"), Some(&ValueRange { min: 0, max: 0x7F }));
    assert_eq!(
        type_recovery::shrink_type(
            "int",
            Some(ValueRange { min: 0, max: 0x7F }),
            Polarity::Unknown
        ),
        Some("unsigned char".to_string())
    );
    let types = infer_types(&ir);
    assert_eq!(
        types.get("byte_val").map(String::as_str),
        Some("unsigned char")
    );
    assert_eq!(types.get("ecx").map(String::as_str), Some("unsigned char"));
    // A pointer is never shrunk even if a range is proven for it.
    assert_eq!(
        type_recovery::shrink_type(
            "char*",
            Some(ValueRange { min: 0, max: 0xFF }),
            Polarity::Unknown
        ),
        None
    );
}

#[test]
fn debug_prior_overrides_votes_and_ranges() {
    let ir = func(vec![
        assign(
            "v1",
            IrValue::Tree(Box::new(IrExpr::binop(
                BinOp::And,
                IrValue::reg("v1"),
                IrValue::imm(0xFF),
            ))),
        ),
        IrStmt::Raw("if (jl v1, 0) goto L1;".to_string()),
    ]);
    let priors = HashMap::from([("v1".to_string(), "unsigned short".to_string())]);
    assert_eq!(
        collect_signedness_votes(&ir).get("v1").map(|v| v.resolve()),
        Some(Polarity::Signed)
    );
    assert_eq!(
        infer_types(&ir).get("v1").map(String::as_str),
        Some("unsigned char")
    );
    assert_eq!(
        infer_types_with_priors(&ir, &priors)
            .get("v1")
            .map(String::as_str),
        Some("unsigned short")
    );
}

fn make_func(name: &str, addr: u64, bytes: &[u8], prototype: &str) -> Function {
    Function {
        addr,
        end: addr + bytes.len() as u64,
        name: name.to_string(),
        instructions: linear_sweep(bytes, addr),
        pseudo: Vec::new(),
        prototype: prototype.to_string(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn raw_db(func: Function, local_types: Vec<LocalType>) -> Database {
    let mut db = Database::new("type-recovery", "x86-64");
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.local_types = local_types;
    db.functions = vec![func];
    db
}

#[test]
fn struct_offset_candidate_materialises_and_renders_fields() {
    // mov eax,[rdi]; add eax,[rdi+4]; ret -> two distinct offset accesses
    let bytes = [0x8B, 0x07, 0x03, 0x47, 0x04, 0xC3];
    let db = raw_db(make_func("f", 0x1000, &bytes, ""), Vec::new());
    let ir = decompilation_craft::decompilers::decompile_ir(&db, &db.functions[0]);
    let candidates = type_recovery::recover_struct_candidates(
        &ir,
        &infer_types(&ir),
        &HashMap::new(),
        &db.local_types,
    );
    assert!(
        candidates.iter().any(|c| c.base == "a1"
            && c.fields.iter().any(|f| f.2 == 0)
            && c.fields.iter().any(|f| f.2 == 4)),
        "expected offsets 0 and 4 for a1, got {candidates:?}"
    );

    let mut db = db;
    HexRaysBackend::decompile_all_pub(&mut db);
    assert!(
        db.local_types
            .iter()
            .any(|t| t.name == "s_a1" && t.fields.len() >= 2),
        "candidate struct missing: {:?}",
        db.local_types
    );
    let text = text_of(&by_id("hexrays").decompile(&db, &db.functions[0]));
    assert!(
        text.contains("a1->field_0") && text.contains("a1->field_4"),
        "recovered field names missing:\n{text}"
    );
}

#[test]
fn struct_candidate_merges_into_debug_type_without_overwriting() {
    let bytes = [0x8B, 0x07, 0x03, 0x47, 0x04, 0xC3];
    let point = LocalType {
        name: "Point".to_string(),
        size: 4,
        fields: vec![("int".to_string(), "x".to_string(), 0)],
    };
    let mut db = raw_db(
        make_func("f", 0x1000, &bytes, "int f(Point *p)"),
        vec![point],
    );
    HexRaysBackend::decompile_all_pub(&mut db);

    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "Point")
        .expect("debug struct survives");
    assert!(
        point
            .fields
            .contains(&("int".to_string(), "x".to_string(), 0))
    );
    assert!(point.fields.iter().any(|f| f.1 == "field_4" && f.2 == 4));
    assert!(point.size >= 8);
    let text = text_of(&by_id("hexrays").decompile(&db, &db.functions[0]));
    assert!(text.contains("p->x"), "debug field name lost:\n{text}");
    assert!(
        text.contains("p->field_4"),
        "recovered field name missing:\n{text}"
    );
}

#[test]
fn debug_type_priority_survives_backend_rendering() {
    // mov eax,[rdi]; ... with a debug/header prototype saying `unsigned long`
    // for the returned value: the signedness/range votes must not override it.
    let bytes = [0x8B, 0x07, 0x83, 0xE0, 0xFF, 0xC3];
    let mut db = raw_db(
        make_func("f", 0x1000, &bytes, "unsigned long f(unsigned long p)"),
        Vec::new(),
    );
    HexRaysBackend::decompile_all_pub(&mut db);
    let text = text_of(&by_id("hexrays").decompile(&db, &db.functions[0]));
    assert!(text.contains("unsigned long f("), "prototype lost:\n{text}");
}

fn foo_type() -> LocalType {
    LocalType {
        name: "Foo".to_string(),
        size: 16,
        fields: vec![
            ("void**".to_string(), "_vptr".to_string(), 0),
            ("int".to_string(), "field_8".to_string(), 8),
        ],
    }
}

#[test]
fn rtti_method_marker_types_this_in_prototype_and_body() {
    let bytes = [0x48, 0x89, 0xF8, 0xC3]; // mov rax, rdi; ret
    let mut f = make_func("Foo::method_0", 0x1000, &bytes, "");
    f.debug_locals.push("vtable:Foo+0x10".to_string());
    let db = raw_db(f, vec![foo_type()]);
    let text = text_of(&by_id("hexrays").decompile(&db, &db.functions[0]));
    assert!(text.contains("Foo *this"), "this not typed:\n{text}");
    assert!(text.contains("return this;"), "body not renamed:\n{text}");
    let cpp = text_of(&decompilation_craft::decompiler::frontends::cpp::decompile(
        &db,
        &db.functions[0],
    ));
    assert!(cpp.contains("Foo *this"), "cpp this:\n{cpp}");
    assert!(cpp.contains("__thiscall"), "cpp convention:\n{cpp}");
}

#[test]
fn rtti_method_call_types_direct_argument_and_skips_ambiguous_slot() {
    let mut method = Function {
        addr: 0x2000,
        end: 0x2010,
        name: "Foo::method_0".to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: vec!["vtable:Foo+0x10".to_string()],
        library: None,
    };
    method.name = "Foo::method_0".to_string();
    let mut db = Database::new("rtti-calls", "x86-64");
    db.format = "raw".to_string();
    db.isa = "x86_64".to_string();
    db.local_types = vec![foo_type()];
    db.functions = vec![method];

    let ir = func(vec![IrStmt::Call {
        target: IrValue::Sym("Foo::method_0".to_string()),
        args: vec![IrValue::reg("a1")],
        ret: None,
    }]);
    let calls = type_recovery::rtti_call_arg_types(&db, &db.functions[0], &ir);
    assert_eq!(calls.get("a1").map(String::as_str), Some("Foo *"));

    // Ambiguous slot 0x18 in two classes: no receiver type is forced.
    use decompilation_craft::model::InstrKind;
    use decompilation_craft::rtti::dispatch::{DispatchKind, DispatchSite};
    db.dispatch_sites.push(DispatchSite::new(
        "Foo".to_string(),
        "Foo::method_0".to_string(),
        0x18,
        0x2000,
        DispatchKind::ItaniumVtable,
        false,
    ));
    db.dispatch_sites.push(DispatchSite::new(
        "Bar".to_string(),
        "Bar::method_0".to_string(),
        0x18,
        0x3000,
        DispatchKind::ItaniumVtable,
        false,
    ));
    let mut call_ins = decompilation_craft::model::Instruction::new(
        0x1004,
        vec![0xFF],
        "call",
        "qword ptr [rax+0x18]",
    );
    call_ins.kind = InstrKind::Call;
    let mut caller = make_func("caller", 0x1000, &[0xC3], "");
    caller.end = 0x1010;
    caller.instructions = vec![call_ins];
    let lines = vec![
        PseudoLine::new(0, "int caller(__int64 a1)", Some(0x1000)),
        PseudoLine::new(1, "a1[24](a1);", Some(0x1004)),
    ];
    let ambiguous = type_recovery::rtti_call_arg_types_from_lines(&db, &caller, &lines);
    assert!(ambiguous.is_empty(), "{ambiguous:?}");

    // Same call narrowed by an enclosing RTTI method marker resolves.
    caller.debug_locals.push("vtable:Foo+0x10".to_string());
    let narrowed = type_recovery::rtti_call_arg_types_from_lines(&db, &caller, &lines);
    assert_eq!(narrowed.get("a1").map(String::as_str), Some("Foo *"));
}

fn mem(base: &str, offset: i64, size: u8) -> IrValue {
    IrValue::Mem {
        base: Some(Box::new(IrValue::reg(base))),
        offset,
        size,
    }
}

fn block(name: &str, stmts: Vec<IrStmt>) -> IrBlock {
    IrBlock {
        name: name.to_string(),
        addr: None,
        stmts,
    }
}

fn blocks_func(blocks: Vec<IrBlock>) -> IrFunction {
    IrFunction {
        name: "f".to_string(),
        addr: 0x401000,
        blocks,
    }
}

#[test]
fn array_member_recovered_from_strided_offsets_and_indexed_access() {
    let ir = func(vec![
        assign("v0", mem("p", 8, 4)),
        assign("v1", mem("p", 12, 4)),
        assign("v2", mem("p", 16, 4)),
        IrStmt::Raw("v3 = *(int *)(p + i * 4 + 8);".to_string()),
    ]);
    let inferred = infer_types(&ir);
    let candidates = type_recovery::recover_struct_candidates(&ir, &inferred, &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "p")
        .unwrap_or_else(|| panic!("missing array candidate: {candidates:?}"));
    assert!(!cand.is_union);
    assert_eq!(
        cand.arrays,
        vec![type_recovery::ArrayMember {
            offset: 8,
            stride: 4,
            count: 3,
            elem_type: "int".to_string(),
        }]
    );
    assert!(
        cand.fields
            .contains(&("int[3]".to_string(), "field_8".to_string(), 8)),
        "array member field missing: {:?}",
        cand.fields
    );
    assert_eq!(cand.size, 20);
    let types = type_recovery::recover_struct_pointer_types(&ir, &inferred, &candidates);
    assert_eq!(types.get("p").map(String::as_str), Some("struct s_p *"));
}

#[test]
fn array_member_needs_three_offsets_or_indexed_evidence() {
    let ir = func(vec![
        assign("v0", mem("p", 4, 4)),
        assign("v1", mem("p", 8, 4)),
    ]);
    let inferred = infer_types(&ir);
    let candidates = type_recovery::recover_struct_candidates(&ir, &inferred, &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "p")
        .expect("two scalar fields still form a struct candidate");
    assert!(
        cand.arrays.is_empty(),
        "two ints are not array evidence: {cand:?}"
    );
    assert!(
        cand.fields.iter().any(|f| f.0 == "int" && f.2 == 4)
            && cand.fields.iter().any(|f| f.0 == "int" && f.2 == 8)
    );

    // A bracketed constant index on a placeholder is indexed evidence: the
    // observed index 2 implies at least three elements.
    let ir = func(vec![IrStmt::Raw("x = p->field_8[2];".to_string())]);
    let candidates =
        type_recovery::recover_struct_candidates(&ir, &infer_types(&ir), &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "p")
        .unwrap_or_else(|| panic!("bracketed array candidate missing: {candidates:?}"));
    assert_eq!(cand.arrays.len(), 1);
    assert_eq!(cand.arrays[0].offset, 8);
    assert_eq!(cand.arrays[0].stride, 4);
    assert_eq!(cand.arrays[0].count, 3);
}

#[test]
fn recovered_array_member_renders_indices_and_struct_prototype() {
    // mov eax,[rdi+8]; add eax,[rdi+12]; add eax,[rdi+16]; ret
    let bytes = [0x8B, 0x47, 0x08, 0x03, 0x47, 0x0C, 0x03, 0x47, 0x10, 0xC3];
    let mut db = raw_db(make_func("f", 0x1000, &bytes, ""), Vec::new());
    HexRaysBackend::decompile_all_pub(&mut db);
    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "s_a1")
        .unwrap_or_else(|| panic!("array struct missing: {:?}", db.local_types));
    assert!(
        ty.fields
            .iter()
            .any(|f| f.0 == "int[3]" && f.1 == "field_8" && f.2 == 8),
        "array field missing: {:?}",
        ty.fields
    );
    let text = text_of(&by_id("hexrays").decompile(&db, &db.functions[0]));
    assert!(
        text.contains("struct s_a1 *a1"),
        "prototype not typed:\n{text}"
    );
    assert!(
        text.contains("a1->field_8[0]")
            && text.contains("a1->field_8[1]")
            && text.contains("a1->field_8[2]"),
        "array elements not indexed:\n{text}"
    );
}

#[test]
fn union_candidate_from_incompatible_arms() {
    let ir = blocks_func(vec![
        block(
            "entry",
            vec![IrStmt::Branch {
                cond: Some("flag != 0".to_string()),
                target: "variant_long".to_string(),
            }],
        ),
        block("variant_int", vec![assign("r", mem("p", 0, 4))]),
        block("variant_long", vec![assign("l", mem("p", 0, 8))]),
    ]);
    let inferred = infer_types(&ir);
    let candidates = type_recovery::recover_struct_candidates(&ir, &inferred, &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "p")
        .unwrap_or_else(|| panic!("union candidate missing: {candidates:?}"));
    assert!(cand.is_union, "{cand:?}");
    assert_eq!(cand.name, "u_p");
    assert_eq!(
        cand.fields.iter().filter(|f| f.2 == 0).count(),
        2,
        "union variants missing: {:?}",
        cand.fields
    );
    assert!(cand.fields.iter().any(|f| f.0 == "int" && f.2 == 0));
    assert!(cand.fields.iter().any(|f| f.0 == "long" && f.2 == 0));
    assert_eq!(cand.size, 8);
    assert!(cand.arrays.is_empty());
    assert_eq!(type_recovery::pointer_type_text(cand), "union u_p *");

    let mut db = raw_db(make_func("f", 0x1000, &[0xC3], ""), Vec::new());
    let dummy = db.functions[0].clone();
    assert!(type_recovery::merge_struct_candidates(
        &mut db,
        &dummy,
        &ir,
        &HashMap::new()
    ));
    let lt = db
        .local_types
        .iter()
        .find(|t| t.name == "u_p")
        .expect("union LocalType stored");
    assert_eq!(lt.fields.iter().filter(|f| f.2 == 0).count(), 2);
}

#[test]
fn overlapping_accesses_without_exclusive_arms_are_not_a_union() {
    // Both widths at offset 0 are accessed sequentially in the same block:
    // conflicting evidence, not a variant union.
    let ir = func(vec![
        assign("r", mem("p", 0, 4)),
        assign("l", mem("p", 0, 8)),
        assign("x", mem("p", 4, 4)),
    ]);
    let inferred = infer_types(&ir);
    let candidates = type_recovery::recover_struct_candidates(&ir, &inferred, &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "p")
        .expect("candidate");
    assert!(!cand.is_union, "{cand:?}");
    let at0: Vec<_> = cand.fields.iter().filter(|f| f.2 == 0).collect();
    assert_eq!(at0.len(), 1, "one field kept: {at0:?}");
    assert_eq!(at0[0].0, "long");

    // Same-width signedness ambiguity in exclusive arms is not union evidence.
    let ir = blocks_func(vec![
        block(
            "entry",
            vec![
                IrStmt::Branch {
                    cond: Some("flag != 0".to_string()),
                    target: "u32_arm".to_string(),
                },
                assign("z", mem("p", 4, 4)),
            ],
        ),
        block(
            "i32_arm",
            vec![assign(
                "a",
                IrValue::Tree(Box::new(IrExpr::load(IrValue::reg("p"), IrType::I32))),
            )],
        ),
        block(
            "u32_arm",
            vec![assign(
                "b",
                IrValue::Tree(Box::new(IrExpr::load(IrValue::reg("p"), IrType::U32))),
            )],
        ),
    ]);
    let candidates =
        type_recovery::recover_struct_candidates(&ir, &infer_types(&ir), &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "p")
        .expect("candidate");
    assert!(
        !cand.is_union,
        "signedness conflict must not form a union: {cand:?}"
    );
    assert_eq!(cand.fields.iter().filter(|f| f.2 == 0).count(), 1);
}

#[test]
fn enum_candidates_from_small_bounded_comparison_and_switch_sets() {
    let ir = func(vec![
        IrStmt::Branch {
            cond: Some("state == 0".to_string()),
            target: "L0".to_string(),
        },
        IrStmt::Raw("if (state == 1) goto L1;".to_string()),
        IrStmt::Raw("if (2 == state) goto L2;".to_string()),
        IrStmt::Switch {
            scrutinee: "state".to_string(),
            cases: vec![(3, "L3".to_string())],
            default: None,
        },
    ]);
    let enums = type_recovery::recover_enum_candidates(&ir);
    assert_eq!(
        enums,
        vec![type_recovery::EnumCandidate {
            var: "state".to_string(),
            name: "e_state".to_string(),
            values: vec![0, 1, 2, 3],
        }]
    );

    // Structured equality comparisons inside an assignment expression.
    let ir = func(vec![
        assign(
            "eq",
            IrValue::Tree(Box::new(IrExpr::binop(
                BinOp::Eq,
                IrValue::reg("mode"),
                IrValue::imm(5),
            ))),
        ),
        assign(
            "ne",
            IrValue::Tree(Box::new(IrExpr::binop(
                BinOp::Ne,
                IrValue::imm(6),
                IrValue::reg("mode"),
            ))),
        ),
    ]);
    let enums = type_recovery::recover_enum_candidates(&ir);
    assert_eq!(enums.len(), 1, "{enums:?}");
    assert_eq!(enums[0].var, "mode");
    assert_eq!(enums[0].values, vec![5, 6]);
}

#[test]
fn enum_candidates_stay_bounded_and_ignore_weak_evidence() {
    let ir = func(vec![
        IrStmt::Raw("if (one == 1) goto L1;".to_string()),
        IrStmt::Branch {
            cond: Some("ineq < 4".to_string()),
            target: "L2".to_string(),
        },
    ]);
    assert!(type_recovery::recover_enum_candidates(&ir).is_empty());

    let many: Vec<IrStmt> = (0..17)
        .map(|v| IrStmt::Raw(format!("if (big == {v}) goto L{v};")))
        .collect();
    assert!(
        type_recovery::recover_enum_candidates(&func(many)).is_empty(),
        "more than 16 values is not a bounded enum"
    );

    let out_of_range = func(vec![
        IrStmt::Raw("if (huge == 0x10000) goto L1;".to_string()),
        IrStmt::Raw("if (huge == 0x10001) goto L2;".to_string()),
    ]);
    assert!(type_recovery::recover_enum_candidates(&out_of_range).is_empty());
}

#[test]
fn struct_pointer_type_propagates_to_prototype_parameter_and_local_copies() {
    let ir = func(vec![
        assign("v2", IrValue::reg("a1")),
        assign("v3", IrValue::reg("v2")),
        assign("v0", mem("a1", 0, 4)),
        assign("v1", mem("a1", 4, 4)),
    ]);
    let inferred = infer_types(&ir);
    let candidates = type_recovery::recover_struct_candidates(&ir, &inferred, &HashMap::new(), &[]);
    let cand = candidates
        .iter()
        .find(|c| c.base == "a1")
        .expect("struct candidate for a1");
    assert_eq!(type_recovery::pointer_type_text(cand), "struct s_a1 *");
    let propagated = type_recovery::recover_struct_pointer_types(&ir, &inferred, &candidates);
    for name in ["a1", "v2", "v3"] {
        assert_eq!(
            propagated.get(name).map(String::as_str),
            Some("struct s_a1 *"),
            "{name} not typed as struct pointer"
        );
    }
    let sig = infer_signature(&ir, &propagated);
    assert_eq!(
        sig.args,
        vec![("a1".to_string(), "struct s_a1 *".to_string())],
        "{sig:?}"
    );
    // Existing named debug/header pointer type is preserved.
    let prior = HashMap::from([("a1".to_string(), "Point *".to_string())]);
    let preserved = type_recovery::recover_struct_pointer_types(&ir, &prior, &candidates);
    assert_eq!(preserved.get("a1").map(String::as_str), Some("Point *"));
}

#[test]
fn local_pointer_assigned_recovered_struct_is_typed_and_propagates() {
    // mov rbx,rdi; mov eax,[rdi]; add eax,[rdi+4]; add eax,[rbx+16];
    // add eax,[rbx+20]; ret -- two uses keep the copied local alive.
    let bytes = [
        0x48, 0x89, 0xFB, 0x8B, 0x07, 0x03, 0x47, 0x04, 0x03, 0x43, 0x10, 0x03, 0x43, 0x14, 0xC3,
    ];
    let mut db = raw_db(make_func("f", 0x1000, &bytes, ""), Vec::new());
    HexRaysBackend::decompile_all_pub(&mut db);
    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "s_a1")
        .unwrap_or_else(|| panic!("alias struct missing: {:?}", db.local_types));
    assert!(
        ty.fields.iter().any(|f| f.2 == 16) && ty.fields.iter().any(|f| f.2 == 20),
        "accesses through copied local not folded into struct: {:?}",
        ty.fields
    );
    let text = text_of(&by_id("hexrays").decompile(&db, &db.functions[0]));
    assert!(
        text.contains("struct s_a1 *a1"),
        "prototype not typed:\n{text}"
    );
    assert!(
        text.contains("struct s_a1 * v1") || text.contains("struct s_a1 *v1"),
        "copied local declaration not typed:\n{text}"
    );
    assert!(
        text.contains("v1->field_16") && text.contains("v1->field_20"),
        "local member access lost:\n{text}"
    );
}
