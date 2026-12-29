//! Loop re-rolling and library idiom recovery on canonical pseudocode.
//!
//! `structure_loops` folds rotated GCC/Clang loops (`init; goto TEST; BODY:
//! ...; TEST: if (cond) goto BODY;`) into `for`/`while` only when the CFG
//! edge set matches a single-entry/single-latch loop. `idioms::recover_memory_idioms`
//! replaces provable contiguous store loops with `memset`/`memcpy`/`memmove`
//! (docs/RETDEC_SNOWMAN.md §2.7, §10 ranks #4 and #7). Negative cases pin
//! the conservative refusals.

use decompilation_craft::decompilers::idioms::recover_memory_idioms;
use decompilation_craft::decompilers::{improve_originality, structure_loops};
use decompilation_craft::model::PseudoLine;

fn pls(lines: &[&str]) -> Vec<PseudoLine> {
    lines
        .iter()
        .map(|s| PseudoLine::new(1, s.to_string(), None))
        .collect()
}

fn text(lines: Vec<PseudoLine>) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn loop_text(lines: &[&str]) -> String {
    text(structure_loops(pls(lines)))
}

fn idiom_text(lines: &[&str], compiler: Option<&str>) -> String {
    let mut lines = pls(lines);
    recover_memory_idioms(&mut lines, compiler);
    text(lines)
}

fn full_text(lines: &[&str], compiler: Option<&str>) -> String {
    let mut lines = structure_loops(improve_originality(structure_loops(pls(lines))));
    recover_memory_idioms(&mut lines, compiler);
    text(lines)
}

fn goto_count(s: &str) -> usize {
    s.matches("goto LABEL").count()
}

#[test]
fn rotated_loop_becomes_for() {
    let out = loop_text(&[
        "v1 = 0;",
        "v2 = 0;",
        "goto LABEL_7;",
        "LABEL_4:",
        "v1 += *(a1 + (v2 * 4));",
        "v2 += 1;",
        "LABEL_7:",
        "if ( v2 < a2 ) goto LABEL_4;",
        "return v1;",
    ]);
    assert!(out.contains("for (v2 = 0; v2 < a2; v2 += 1) {"), "{out}");
    assert!(out.contains("v1 += *(a1 + (v2 * 4));"), "{out}");
    assert!(out.contains("return v1;"), "{out}");
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}

#[test]
fn rotated_loop_without_for_init_step_becomes_while() {
    let out = loop_text(&[
        "goto LABEL_5;",
        "LABEL_3:",
        "v1 = v1 + a2;",
        "v3 = v3 + 1;",
        "LABEL_5:",
        "if ( v1 < 0x100 ) goto LABEL_3;",
        "return v1;",
    ]);
    assert!(out.contains("while (v1 < 0x100) {"), "{out}");
    assert!(out.contains("v3 = v3 + 1;"), "{out}");
    assert_eq!(goto_count(&out), 0, "{out}");
}

#[test]
fn rotated_loop_with_adjacent_exit_becomes_for_with_break() {
    let out = loop_text(&[
        "v2 = 0;",
        "goto LABEL_7;",
        "LABEL_4:",
        "if ( v2 == 3 ) goto LABEL_9;",
        "v1 += v2;",
        "v2 += 1;",
        "LABEL_7:",
        "if ( v2 < a2 ) goto LABEL_4;",
        "LABEL_9:",
        "return v1;",
    ]);
    assert!(out.contains("for (v2 = 0; v2 < a2; v2 += 1) {"), "{out}");
    assert!(out.contains("if (v2 == 3) break;"), "{out}");
    assert_eq!(goto_count(&out), 0, "{out}");
}

#[test]
fn rotated_loop_jump_into_body_stays_goto() {
    let out = loop_text(&[
        "v2 = 0;",
        "goto LABEL_7;",
        "LABEL_4:",
        "if ( v2 == 3 ) goto LABEL_5;",
        "v1 += v2;",
        "LABEL_5:",
        "v2 += 1;",
        "LABEL_7:",
        "if ( v2 < a2 ) goto LABEL_4;",
        "return v1;",
    ]);
    assert!(out.contains("LABEL_4:"), "{out}");
    assert!(out.contains("goto LABEL_5;"), "{out}");
    assert!(!out.contains("for ("), "{out}");
    assert!(!out.contains("while ("), "{out}");
}

#[test]
fn rotated_loop_two_distinct_exits_stays_goto() {
    let out = loop_text(&[
        "v2 = 0;",
        "goto LABEL_7;",
        "LABEL_4:",
        "if ( v2 == 3 ) goto LABEL_9;",
        "if ( v2 == 4 ) goto LABEL_10;",
        "v2 += 1;",
        "LABEL_7:",
        "if ( v2 < a2 ) goto LABEL_4;",
        "LABEL_9:",
        "goto LABEL_10;",
        "LABEL_10:",
        "return v2;",
    ]);
    assert!(out.contains("goto LABEL_7;"), "{out}");
    assert!(out.contains("if ( v2 < a2 ) goto LABEL_4;"), "{out}");
}

#[test]
fn bottom_tested_loop_stays_do_while() {
    let out = loop_text(&[
        "v1 = 0;",
        "LABEL_1:",
        "v1 += 1;",
        "if ( v1 < 10 ) goto LABEL_1;",
        "return v1;",
    ]);
    assert!(out.contains("do {"), "{out}");
    assert!(out.contains("} while (v1 < 10);"), "{out}");
    assert_eq!(goto_count(&out), 0, "{out}");
}

#[test]
fn memset_byte_store_loop() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) {",
            "*(a1 + v1) = 0;",
            "}",
            "return a1;",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memset(a1, 0x00, a2);"), "{out}");
    assert!(!out.contains("*(a1 + v1)"), "{out}");
    assert!(out.contains("return a1;"), "{out}");
}

#[test]
fn memset_word_store_loop_recovers_byte_count() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) {",
            "*(a1 + (v1 * 8)) = 0;",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memset(a1, 0x00, (a2 * 8));"), "{out}");
}

#[test]
fn memcpy_disjoint_byte_loop() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a3; v1 += 1) {",
            "*(a1 + v1) = (unsigned __int8)*(a2 + v1);",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memcpy(a1, a2, a3);"), "{out}");
}

#[test]
fn memcpy_disjoint_qword_loop() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a3; v1 += 1) {",
            "*(a1 + (v1 * 8)) = *(a2 + (v1 * 8));",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memcpy(a1, a2, (a3 * 8));"), "{out}");
}

#[test]
fn memmove_when_forward_copy_overlaps() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) {",
            "*(a1 + (v1 + 4)) = (unsigned __int8)*(a1 + v1);",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memmove(a1 + 4, a1, a2);"), "{out}");
}

#[test]
fn memcpy_when_forward_copy_does_not_clobber_source() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) {",
            "*(a1 + v1) = (unsigned __int8)*(a1 + (v1 + 4));",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memcpy(a1, a1 + 4, a2);"), "{out}");
}

#[test]
fn store_loop_with_side_effecting_call_is_not_folded() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) {",
            "*(a1 + v1) = 0;",
            "log_event(a1, v1);",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(!out.contains("memset("), "{out}");
    assert!(out.contains("*(a1 + v1) = 0;"), "{out}");
    assert!(out.contains("log_event(a1, v1);"), "{out}");
}

#[test]
fn wide_store_of_non_replicated_constant_is_not_memset() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) {",
            "*(a1 + (v1 * 8)) = 0x1234;",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(!out.contains("memset("), "{out}");
    assert!(out.contains("*(a1 + (v1 * 8)) = 0x1234;"), "{out}");
}

#[test]
fn trailing_comment_survives_memset_recovery() {
    let out = idiom_text(
        &[
            "for (v1 = 0; v1 < a2; v1 += 1) { // clear buffer",
            "*(a1 + v1) = 0;",
            "}",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memset(a1, 0x00, a2);"), "{out}");
    assert!(out.contains("// clear buffer"), "{out}");
}

#[test]
fn rep_builtins_become_memset_and_memcpy_under_gcc() {
    let out = idiom_text(
        &["__rep_stosq(a1, 0, v1);", "__rep_movsb(a1, a2, a3);"],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memset(a1, 0x00, (v1 * 8));"), "{out}");
    assert!(out.contains("memcpy(a1, a2, a3);"), "{out}");
}

#[test]
fn rotated_for_plus_store_loop_becomes_single_memset() {
    let out = full_text(
        &[
            "v1 = 0;",
            "goto LABEL_7;",
            "LABEL_4:",
            "*(a1 + v1) = 0;",
            "v1 += 1;",
            "LABEL_7:",
            "if ( v1 < a2 ) goto LABEL_4;",
            "return a1;",
        ],
        Some("GCC 13.2.0"),
    );
    assert!(out.contains("memset(a1, 0x00, a2);"), "{out}");
    assert_eq!(goto_count(&out), 0, "{out}");
    assert!(!out.contains("LABEL_"), "{out}");
}
