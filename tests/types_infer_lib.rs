//! Library tests for usage-based type recovery and call-prototype
//! inference in `src/decompilers/types.rs`, exercised through the
//! public API (`infer_types`, `infer_signature`, `infer_call_sites`).

use decompilation_craft::decompilers::types::{infer_call_sites, infer_signature, infer_types};
use decompilation_craft::ir::{IrBlock, IrFunction, IrStmt, IrType, IrValue};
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

fn call(target: &str, args: Vec<IrValue>) -> IrStmt {
    IrStmt::Call {
        target: IrValue::sym(target),
        args,
        ret: None,
    }
}

fn assign(dst: &str, src: IrValue) -> IrStmt {
    IrStmt::Assign { dst: var(dst), src }
}

fn ty_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn arg_names(args: &[(String, String)]) -> Vec<&str> {
    args.iter().map(|(n, _)| n.as_str()).collect()
}

#[test]
fn two_arg_int_call_from_assignments() {
    // Caller-side: edi/esi assignments before the call fix arity 2.
    let ir = func(vec![
        assign("edi", var("x")),
        assign("esi", var("y")),
        call("add2", vec![]),
    ]);
    let types = ty_map(&[("x", "int"), ("y", "int")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert_eq!(sites[0].target, "add2");
    assert!(!sites[0].variadic, "{sites:?}");
    assert_eq!(
        sites[0].args,
        vec![
            ("rdi".to_string(), "int".to_string()),
            ("rsi".to_string(), "int".to_string()),
        ]
    );
}

#[test]
fn reassigned_arg_register_not_duplicated() {
    // The second rsi assignment replaces the value; arity stays 2
    // (a callee reading a2 twice must not render it twice).
    let ir = func(vec![
        assign("rdi", var("x")),
        assign("rsi", var("y")),
        assign("rsi", var("z")),
        call("f", vec![]),
    ]);
    let types = ty_map(&[("x", "int"), ("y", "int"), ("z", "long")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(
        sites[0].args,
        vec![
            ("rdi".to_string(), "int".to_string()),
            ("rsi".to_string(), "long".to_string()),
        ],
        "{sites:?}"
    );
}

#[test]
fn gp_gap_filled_to_max_assigned_register() {
    let ir = func(vec![assign("rsi", var("y")), call("f", vec![])]);
    let types = ty_map(&[("y", "int")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(
        sites[0].args,
        vec![
            ("rdi".to_string(), "long".to_string()),
            ("rsi".to_string(), "int".to_string()),
        ],
        "{sites:?}"
    );
}

#[test]
fn fixed_call_register_size_is_default_type() {
    // No types entry: a 32-bit write is int, a 64-bit write is long.
    // Assignments reset at each call, so the second site re-derives.
    let ir = func(vec![
        assign("edx", IrValue::imm(3)),
        call("f", vec![]),
        assign("edx", IrValue::imm(4)),
        assign("rdx", IrValue::imm(5)),
        call("g", vec![]),
    ]);
    let sites = infer_call_sites(&ir, &HashMap::new());
    assert_eq!(sites.len(), 2, "{sites:?}");
    assert_eq!(
        sites[0].args,
        vec![
            ("rdi".to_string(), "long".to_string()),
            ("rsi".to_string(), "long".to_string()),
            ("rdx".to_string(), "int".to_string()),
        ],
        "{sites:?}"
    );
    assert_eq!(
        sites[1].args,
        vec![
            ("rdi".to_string(), "long".to_string()),
            ("rsi".to_string(), "long".to_string()),
            ("rdx".to_string(), "long".to_string()),
        ],
        "{sites:?}"
    );
}

#[test]
fn float_args_from_xmm_registers() {
    // GP and FP sequences are independent: xmm0 counts as an
    // argument, typed from the caller's map / F32 typing.
    let ir = func(vec![
        assign("xmm0", var("d")),
        assign("edi", var("n")),
        call("mix", vec![]),
    ]);
    let types = ty_map(&[("d", "double"), ("n", "int")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(
        sites[0].args,
        vec![
            ("xmm0".to_string(), "double".to_string()),
            ("rdi".to_string(), "int".to_string()),
        ],
        "{sites:?}"
    );

    let ir = func(vec![
        assign("xmm0", IrValue::typed(IrType::F32, var("f"))),
        call("one", vec![]),
    ]);
    let sites = infer_call_sites(&ir, &HashMap::new());
    assert_eq!(
        sites[0].args,
        vec![("xmm0".to_string(), "float".to_string())],
        "{sites:?}"
    );
}

#[test]
fn printf_chk_is_variadic_without_coercion() {
    // __printf_chk: no gap filling, no register-size promotion of
    // the variadic tail (rdx stays int without a types entry).
    let ir = func(vec![
        assign("rdi", var("fmt")),
        assign("rsi", var("n")),
        assign("rdx", var("mystery")),
        call("__printf_chk", vec![]),
    ]);
    let types = ty_map(&[("fmt", "char*"), ("n", "long")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(sites.len(), 1, "{sites:?}");
    assert!(sites[0].variadic, "{sites:?}");
    assert_eq!(
        sites[0].args,
        vec![
            ("rdi".to_string(), "char*".to_string()),
            ("rsi".to_string(), "long".to_string()),
            ("rdx".to_string(), "int".to_string()),
        ],
        "{sites:?}"
    );
}

#[test]
fn stmt_args_fallback_when_no_assignments_seen() {
    let ir = func(vec![call("g", vec![var("x"), var("y")])]);
    let types = ty_map(&[("x", "int"), ("y", "char*")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(
        sites[0].args,
        vec![
            ("x".to_string(), "int".to_string()),
            ("y".to_string(), "char*".to_string()),
        ],
        "{sites:?}"
    );
}

#[test]
fn raw_register_assignment_counts() {
    let ir = func(vec![
        IrStmt::Raw("rsi = y;".to_string()),
        assign("edi", var("x")),
        call("f", vec![]),
    ]);
    let types = ty_map(&[("x", "int"), ("y", "int")]);
    let sites = infer_call_sites(&ir, &types);
    assert_eq!(sites[0].args.len(), 2, "{sites:?}");
    assert!(
        sites[0]
            .args
            .contains(&("rsi".to_string(), "int".to_string())),
        "{sites:?}"
    );
    assert!(
        sites[0]
            .args
            .contains(&("rdi".to_string(), "int".to_string())),
        "{sites:?}"
    );
}

#[test]
fn signature_counts_branch_only_arg_and_fills_gaps() {
    // a2 appears only in a branch condition, a3 only in an
    // assignment: both count, and a1 is filled so positions hold.
    let ir = func(vec![
        assign("v", IrValue::Expr("a3 + 1".to_string())),
        IrStmt::Branch {
            cond: Some("a2 > 0".to_string()),
            target: "L1".to_string(),
        },
        IrStmt::Return(Some(var("v"))),
    ]);
    let sig = infer_signature(&ir, &HashMap::new());
    assert_eq!(arg_names(&sig.args), vec!["a1", "a2", "a3"], "{sig:?}");
    assert!(!sig.sret, "{sig:?}");
}

#[test]
fn signature_counts_arg_forwarded_to_inner_call() {
    // a2 is only passed on to another call; it is still an argument.
    let ir = func(vec![
        assign("v", var("a1")),
        call("g", vec![var("a2")]),
        IrStmt::Return(Some(var("v"))),
    ]);
    let sig = infer_signature(&ir, &HashMap::new());
    assert_eq!(arg_names(&sig.args), vec!["a1", "a2"], "{sig:?}");
}

#[test]
fn sret_hidden_pointer_excluded_and_flagged() {
    // Writes through a1, reads a2 as a value, returns a1: SysV sret.
    let ir = func(vec![
        IrStmt::Store {
            dst: IrValue::Mem {
                base: Some(Box::new(var("a1"))),
                offset: 0,
                size: 8,
            },
            src: IrValue::imm(5),
        },
        assign("v", IrValue::Expr("a2 + 1".to_string())),
        IrStmt::Return(Some(var("a1"))),
    ]);
    let types = infer_types(&ir);
    let sig = infer_signature(&ir, &types);
    assert!(sig.sret, "{sig:?}");
    assert_eq!(arg_names(&sig.args), vec!["a2"], "{sig:?}");
    assert_eq!(sig.ret, "void*", "{sig:?}");

    // Same write-through without returning a1: a plain out-pointer.
    let ir = func(vec![
        IrStmt::Store {
            dst: IrValue::Mem {
                base: Some(Box::new(var("a1"))),
                offset: 0,
                size: 8,
            },
            src: IrValue::imm(5),
        },
        assign("v", IrValue::Expr("a2 + 1".to_string())),
        IrStmt::Return(Some(var("v"))),
    ]);
    let sig = infer_signature(&ir, &infer_types(&ir));
    assert!(!sig.sret, "{sig:?}");
    assert_eq!(arg_names(&sig.args), vec!["a1", "a2"], "{sig:?}");
}

#[test]
fn xmm_callee_arg_in_signature() {
    // FP args keep register names (the lifter renames only GP
    // argument registers to a1..a6); an F32 use types it float.
    let ir = func(vec![
        assign("v", IrValue::typed(IrType::F32, var("xmm0"))),
        IrStmt::Return(Some(var("v"))),
    ]);
    let sig = infer_signature(&ir, &HashMap::new());
    assert_eq!(
        sig.args,
        vec![("xmm0".to_string(), "float".to_string())],
        "{sig:?}"
    );

    let ir = func(vec![
        assign("v", var("xmm1")),
        IrStmt::Return(Some(var("v"))),
    ]);
    let sig = infer_signature(&ir, &HashMap::new());
    assert_eq!(
        sig.args,
        vec![("xmm1".to_string(), "double".to_string())],
        "{sig:?}"
    );
}
