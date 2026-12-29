//! Canonical-C originality folds (`improve_originality` in
//! `decompilers/mod.rs`): forward jump over an else block and
//! single-exit ifs become structured `if`/`else`, a lone goto to a
//! function-exit `return` becomes a direct return, and a temp with
//! exactly one later use (no call/label/goto/return or RHS write in
//! between) is inlined at that use.
//!
//! The inputs are synthetic canonical lines in the pattern lifter's
//! shapes (`if ( c ) goto LABEL_N;`, `LABEL_N:`, `vN = expr;`).
//! Label numbers are ours to choose; negative cases pin the
//! conservative refusals (multi-source non-return label, call
//! between temp definition and use, exit label that is not a
//! bare return tail, backward goto to a return tail). Every
//! forward goto to a bare return tail folds, however many
//! sources it has.

use decompilation_craft::decompilers::idioms::recover_memory_idioms;
use decompilation_craft::decompilers::{improve_originality, structure_loops};
use decompilation_craft::model::PseudoLine;

fn pl(indent: u8, text: &str) -> PseudoLine {
    PseudoLine::new(indent, text, None)
}

fn text(lines: Vec<PseudoLine>) -> String {
    improve_originality(lines)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn goto_count(s: &str) -> usize {
    s.matches("goto LABEL").count()
}

#[test]
fn goto_over_else_becomes_if_else() {
    let before = goto_count(
        "if ( v1 == 0 ) goto LABEL_2;\nv2 = 1;\ngoto LABEL_3;\nLABEL_2:\nv2 = 2;\nLABEL_3:\nreturn v2;",
    );
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "v2 = 1;"),
        pl(1, "goto LABEL_3;"),
        pl(1, "LABEL_2:"),
        pl(1, "v2 = 2;"),
        pl(1, "LABEL_3:"),
        pl(1, "return v2;"),
    ]);
    assert_eq!(before, 2);
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(out.contains("if (v1 == 0) {"), "{out}");
    assert!(out.contains("v2 = 2;"), "{out}");
    assert!(out.contains("} else {"), "{out}");
    assert!(out.contains("v2 = 1;"), "{out}");
    assert!(out.contains("return v2;"), "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn single_exit_if_becomes_if_not() {
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "v2 = v1 + 1;"),
        pl(1, "v3 = v2;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v3;"),
    ]);
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(out.contains("if (v1 != 0) {"), "{out}");
    // v2 and v3 then inline into the return in turn.
    assert!(out.contains("return ((v1 + 1));"), "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn multi_source_return_tail_becomes_returns() {
    // LABEL_2 heads a bare return tail with two conditional goto
    // sources (the early-return shape): every source becomes a
    // conditional return, and the fall-through path keeps the
    // now-unlabelled tail return.
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "v2 = 1;"),
        pl(1, "if ( v1 == 1 ) goto LABEL_2;"),
        pl(1, "v2 = 2;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v2;"),
    ]);
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(out.contains("if (v1 == 0) return v2;"), "{out}");
    assert!(out.contains("if (v1 == 1) return v2;"), "{out}");
    assert!(out.contains("v2 = 2;"), "{out}");
    assert_eq!(out.matches("return v2;").count(), 3, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn multi_source_non_return_label_stays_goto() {
    // LABEL_2 has two goto sources but heads real code, not a bare
    // return tail: nothing may fold.
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "v2 = 1;"),
        pl(1, "if ( v1 == 1 ) goto LABEL_2;"),
        pl(1, "v2 = 2;"),
        pl(1, "LABEL_2:"),
        pl(1, "v2 = 3;"),
        pl(1, "return v2;"),
    ]);
    assert_eq!(goto_count(&out), 2, "{out}");
    assert!(out.contains("LABEL_2:"), "{out}");
}

#[test]
fn goto_into_branch_stays_goto() {
    // A goto from before the if jumps into the body: not laminar.
    let out = text(vec![
        pl(1, "goto LABEL_3;"),
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "LABEL_3:"),
        pl(1, "v2 = 1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v2;"),
    ]);
    assert!(out.contains("goto LABEL_3;"), "{out}");
    assert!(out.contains("LABEL_3:"), "{out}");
    assert!(!out.contains("if (v1 != 0) {"), "{out}");
}

#[test]
fn exit_trampoline_unconditional_becomes_return() {
    let out = text(vec![
        pl(1, "v1 = foo(a1);"),
        pl(1, "goto LABEL_2;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
        pl(0, "}"),
    ]);
    assert_eq!(goto_count(&out), 0, "{out}");
    assert_eq!(out.matches("return v1;").count(), 1, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn exit_trampoline_conditional_becomes_return() {
    // Fall-through path still reaches the (now unlabelled) return.
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "v1 = 1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
        pl(0, "}"),
    ]);
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(out.contains("if (v1 == 0) return v1;"), "{out}");
    assert!(out.contains("v1 = 1;"), "{out}");
    assert_eq!(out.matches("return v1;").count(), 2, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn exit_label_with_more_code_stays_goto() {
    // The label does not head a bare return tail: untouched.
    let out = text(vec![
        pl(1, "goto LABEL_2;"),
        pl(1, "LABEL_2:"),
        pl(1, "v1 = 1;"),
        pl(1, "return v1;"),
    ]);
    assert_eq!(goto_count(&out), 1, "{out}");
    assert!(out.contains("LABEL_2:"), "{out}");
}

#[test]
fn exit_trampoline_multi_source_becomes_returns() {
    // The unconditional goto is a terminator, so nothing falls
    // through into LABEL_2 and the tail return is dropped; the
    // conditional source keeps its own return.
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
        pl(1, "goto LABEL_2;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
    ]);
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(out.contains("if (v1 == 0) return v1;"), "{out}");
    assert_eq!(out.matches("return v1;").count(), 2, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn trampoline_chain_collapses_to_target() {
    // LABEL_7 is a bare trampoline to the cleanup block LABEL_10
    // (the goto-cleanup shape): its conditional source is
    // retargeted and the trampoline block disappears.
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_7;"),
        pl(1, "v2 = 1;"),
        pl(1, "goto LABEL_10;"),
        pl(1, "LABEL_7:"),
        pl(1, "goto LABEL_10;"),
        pl(1, "LABEL_10:"),
        pl(1, "free(v2);"),
        pl(1, "return v2;"),
    ]);
    assert!(!out.contains("LABEL_7"), "{out}");
    assert!(out.contains("if (v1 == 0) goto LABEL_10;"), "{out}");
    assert_eq!(goto_count(&out), 2, "{out}");
    assert!(out.contains("free(v2);"), "{out}");
}

#[test]
fn trampoline_chain_with_fallthrough_stays() {
    // Execution falls through `v2 = 1;` into LABEL_7, so the chain
    // fold must not delete the trampoline block: the `v2 = 1;`
    // path still has to reach the LABEL_10 block (`v2 = 2;`). The
    // single-exit fold may first restructure the conditional goto
    // (`if (v1 != 0) { v2 = 1; }`), after which the trampoline is
    // straight-line; either way LABEL_10 and both assignments
    // survive in fall-through order.
    let out = text(vec![
        pl(1, "if ( v1 == 0 ) goto LABEL_7;"),
        pl(1, "v2 = 1;"),
        pl(1, "LABEL_7:"),
        pl(1, "goto LABEL_10;"),
        pl(1, "LABEL_10:"),
        pl(1, "v2 = 2;"),
        pl(1, "return v2;"),
    ]);
    assert!(out.contains("v2 = 1;"), "{out}");
    assert!(out.contains("v2 = 2;"), "{out}");
    assert!(out.contains("LABEL_10:"), "{out}");
    assert!(
        out.contains("goto LABEL_10;") || out.contains("LABEL_7:"),
        "{out}"
    );
    let p1 = out.find("v2 = 1;").unwrap();
    let p2 = out.find("v2 = 2;").unwrap();
    assert!(p1 < p2, "{out}");
}

#[test]
fn backward_goto_to_return_tail_stays() {
    // The only source sits after the return-tail label (a loop
    // latch shape): the exit fold rewrites forward sources only.
    let out = text(vec![
        pl(1, "LABEL_2:"),
        pl(1, "return v1;"),
        pl(1, "if ( v1 == 0 ) goto LABEL_2;"),
    ]);
    assert_eq!(goto_count(&out), 1, "{out}");
    assert!(out.contains("LABEL_2:"), "{out}");
}

#[test]
fn single_use_temp_inlined_at_return() {
    let out = text(vec![
        pl(1, "__int64 v3;"),
        pl(1, "v3 = a1 + 0x10;"),
        pl(1, "return v3;"),
    ]);
    assert!(out.contains("return (a1 + 0x10);"), "{out}");
    assert!(!out.contains("v3 ="), "{out}");
    assert!(!out.contains("v3;"), "{out}");
}

#[test]
fn single_use_temp_inlined_in_expr() {
    let out = text(vec![
        pl(1, "v2 = a1 * 3;"),
        pl(1, "v4 = v2 + a2;"),
        pl(1, "return v4;"),
    ]);
    // v2 inlines into v4's definition first (parenthesised, so the
    // precedence survives), then v4 into the return.
    assert!(out.contains("return ((a1 * 3) + a2);"), "{out}");
    assert!(!out.contains("v2"), "{out}");
    assert!(!out.contains("v4"), "{out}");
}

#[test]
fn temp_used_twice_stays() {
    let out = text(vec![
        pl(1, "v3 = a1 + 1;"),
        pl(1, "v4 = v3 + v3;"),
        pl(1, "return v4;"),
    ]);
    assert!(out.contains("v3 = a1 + 1;"), "{out}");
    assert!(out.contains("v4 = v3 + v3;"), "{out}");
}

#[test]
fn temp_across_call_stays() {
    // A call between definition and use may change the RHS inputs.
    let out = text(vec![
        pl(1, "v3 = a1 + 1;"),
        pl(1, "foo(a2);"),
        pl(1, "return v3;"),
    ]);
    assert!(out.contains("v3 = a1 + 1;"), "{out}");
    assert!(out.contains("return v3;"), "{out}");
}

#[test]
fn temp_rewritten_input_between_stays() {
    let out = text(vec![
        pl(1, "v3 = a1 + 1;"),
        pl(1, "a1 = a2;"),
        pl(1, "return v3;"),
    ]);
    assert!(out.contains("v3 = a1 + 1;"), "{out}");
    assert!(out.contains("return v3;"), "{out}");
}

#[test]
fn temp_across_label_stays() {
    let out = text(vec![
        pl(1, "v3 = a1 + 1;"),
        pl(1, "LABEL_2:"),
        pl(1, "return v3;"),
    ]);
    assert!(out.contains("v3 = a1 + 1;"), "{out}");
    assert!(out.contains("return v3;"), "{out}");
}

#[test]
fn goto_and_temp_metrics_on_combined_fixture() {
    // One else-fold (2 gotos), one exit trampoline (1 goto) and one
    // temp inline in a single synthetic function.
    let input = vec![
        pl(1, "v9 = a1 + 2;"),
        pl(1, "if ( v9 == 0 ) goto LABEL_2;"),
        pl(1, "v2 = 1;"),
        pl(1, "goto LABEL_3;"),
        pl(1, "LABEL_2:"),
        pl(1, "v2 = 2;"),
        pl(1, "LABEL_3:"),
        pl(1, "v3 = v2 + v9;"),
        pl(1, "goto LABEL_4;"),
        pl(1, "LABEL_4:"),
        pl(1, "return v3;"),
    ];
    let before = input
        .iter()
        .map(|l| l.text.clone())
        .collect::<Vec<_>>()
        .join("\n");
    let out = text(input);
    assert_eq!(goto_count(&before), 3, "{before}");
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(out.contains("} else {"), "{out}");
    // v3 inlines into the trampoline's return; v9 stays (it is
    // used by both the if condition and the v3 definition) and
    // v2 stays (assigned in both branches).
    assert!(out.contains("return (v2 + v9);"), "{out}");
    assert!(out.contains("v9 = a1 + 2;"), "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn rotated_loop_and_memset_fold_in_canonical_chain() {
    // The canonical fold chain (structure_loops -> improve_originality ->
    // structure_loops -> recover_memory_idioms) turns a GCC -O0 fill loop
    // into one library call, with zero gotos.
    let mut lines = vec![
        pl(1, "v1 = 0;"),
        pl(1, "goto LABEL_7;"),
        pl(1, "LABEL_4:"),
        pl(1, "*(a1 + v1) = 0;"),
        pl(1, "v1 += 1;"),
        pl(1, "LABEL_7:"),
        pl(1, "if ( v1 < a2 ) goto LABEL_4;"),
        pl(1, "return a1;"),
    ];
    lines = structure_loops(improve_originality(structure_loops(lines)));
    recover_memory_idioms(&mut lines, Some("GCC 13.2.0"));
    let out = lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(out.contains("memset(a1, 0x00, a2);"), "{out}");
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}
