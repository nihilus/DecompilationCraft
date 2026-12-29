//! Extra pattern-lifter coverage through the public `lift` API:
//! argument-register staging transfers at calls, and statements for
//! instructions that used to fall back to `/* addr: mnemonic */`.

use decompilation_craft::{
    decompilers::pattern::lift,
    model::{InstrKind, Instruction},
};

fn ins(addr: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(addr, Vec::new(), mnemonic, operands)
}

fn called(addr: u64, target: u64) -> Instruction {
    let mut i = ins(addr, "call", "");
    i.target = Some(target);
    i
}

fn lift_text(
    ins: &[Instruction],
    resolve_name: &dyn Fn(u64) -> Option<String>,
    resolve_string: &dyn Fn(u64) -> Option<String>,
) -> String {
    lift("f", ins, "x86_64", resolve_name, resolve_string)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn named(target: u64, name: &str) -> impl Fn(u64) -> Option<String> {
    move |t| (t == target).then(|| name.to_string())
}

/// The gcc -O0 staging shape from `helper` in the sample binary:
/// `mov rdx, [rbp-0x10]; mov rax, [rbp-8]; mov rsi, rdx; mov rdi, rax;
/// call strcmp`. rdx was only a staging temporary for rsi, so the call
/// takes two arguments, not `(a1, a2, a2)`.
#[test]
fn staged_arg_register_is_not_passed_twice() {
    let ins = vec![
        ins(0x1000, "push", "rbp"),
        ins(0x1001, "mov", "rbp, rsp"),
        ins(0x1004, "sub", "rsp, 0x10"),
        ins(0x1008, "mov", "[rbp-8], rdi"),
        ins(0x100C, "mov", "[rbp-0x10], rsi"),
        ins(0x1010, "mov", "rdx, [rbp-0x10]"),
        ins(0x1014, "mov", "rax, [rbp-8]"),
        ins(0x1017, "mov", "rsi, rdx"),
        ins(0x101A, "mov", "rdi, rax"),
        called(0x101D, 0x1090),
        ins(0x1022, "leave", ""),
        ins(0x1023, "ret", ""),
    ];
    let text = lift_text(&ins, &named(0x1090, "sub_1090"), &|_| None);
    assert!(text.contains("sub_1090(a1, a2)"), "{text}");
    assert!(!text.contains("a2, a2"), "{text}");
}

/// `lea rdx, [rip+str]; mov rsi, rdx; mov rdi, rax; call helper`:
/// the string literal is the second argument only.
#[test]
fn lea_staged_string_arg_is_not_duplicated() {
    let mut lea = ins(0x1108, "lea", "rdx, [rip+3682]");
    lea.rip_target = Some(0x2000);
    let ins = vec![
        ins(0x1100, "mov", "[rbp-8], rdi"),
        ins(0x1104, "mov", "rax, [rbp-8]"),
        lea,
        ins(0x110B, "mov", "rsi, rdx"),
        ins(0x110E, "mov", "rdi, rax"),
        called(0x1111, 0x1189),
        ins(0x1116, "ret", ""),
    ];
    let text = lift_text(&ins, &named(0x1189, "helper"), &|t| {
        (t == 0x2000).then(|| "K7-9F2-QX41-8Z-22".to_string())
    });
    assert!(text.contains("helper(a1, \"K7-9F2-QX41-8Z-22\")"), "{text}");
    assert_eq!(text.matches("K7-9F2-QX41-8Z-22").count(), 1, "{text}");
}

/// `call strlen; mov rdx, rax; ...; mov rsi, rdx; mov rdi, rax;
/// call check_license`: the strlen result moved through rdx is the
/// second argument only, not the second and third.
#[test]
fn call_result_staged_through_rdx_is_passed_once() {
    let ins = vec![
        ins(0x1200, "mov", "[rbp-0x10], rsi"),
        ins(0x1204, "mov", "rdi, [rbp-0x10]"),
        called(0x1208, 0x1080),
        ins(0x120D, "mov", "rdx, rax"),
        ins(0x1210, "mov", "rax, [rbp-0x10]"),
        ins(0x1214, "mov", "rsi, rdx"),
        ins(0x1217, "mov", "rdi, rax"),
        called(0x121A, 0x11BA),
        ins(0x121F, "ret", ""),
    ];
    let resolve = |t: u64| match t {
        0x1080 => Some("strlen_like".to_string()),
        0x11BA => Some("check_license".to_string()),
        _ => None,
    };
    let text = lift_text(&ins, &resolve, &|_| None);
    let call_line = text
        .lines()
        .find(|l| l.contains("check_license("))
        .unwrap_or_else(|| panic!("{text}"));
    assert_eq!(call_line.matches("strlen_like(").count(), 1, "{text}");
    assert_eq!(call_line.matches(',').count(), 1, "{text}");
}

/// A genuine three-argument setup keeps all three arguments.
#[test]
fn genuine_three_arg_setup_is_kept() {
    let ins = vec![
        ins(0x1300, "mov", "edi, 1"),
        ins(0x1305, "mov", "esi, 2"),
        ins(0x130A, "mov", "edx, 3"),
        called(0x130F, 0x1400),
        ins(0x1314, "ret", ""),
    ];
    let text = lift_text(&ins, &named(0x1400, "callee"), &|_| None);
    assert!(text.contains("callee(1, 2, 3)"), "{text}");
}

/// The generic (non-x86) lifter has the same staging shape:
/// `mov x2, x9; mov x1, x2; mov x0, x9; call` passes two arguments.
#[test]
fn generic_lifter_staged_arg_is_not_passed_twice() {
    let mut call = ins(0x3009, "bl", "");
    call.kind = InstrKind::Call;
    call.target = Some(0x9999);
    let ins = vec![
        ins(0x3000, "mov", "x2, x9"),
        ins(0x3003, "mov", "x1, x2"),
        ins(0x3006, "mov", "x0, x9"),
        call,
        ins(0x300D, "ret", ""),
    ];
    let text = lift("g", &ins, "aarch64", &|_| None, &|_| None)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    // The generic lifter keeps register tokens verbatim: the staged
    // copy renders as its token, but x2 is no longer a third argument.
    assert!(text.contains("(x9, x2)"), "{text}");
    assert!(!text.contains("(x9, x2, x9)"), "{text}");
}

fn single(mnemonic: &str, operands: &str) -> String {
    let ins = vec![ins(0x4000, mnemonic, operands), ins(0x4010, "ret", "")];
    lift_text(&ins, &|_| None, &|_| None)
}

#[test]
fn hlt_and_db_have_no_fallback_comment() {
    let text = single("hlt", "");
    assert!(text.contains("__halt();"), "{text}");
    assert!(!text.contains("/*"), "{text}");

    let ins = vec![
        ins(0x4000, "db", "F2"),
        ins(0x4001, "db", "0F"),
        ins(0x4002, "ret", ""),
    ];
    let text = lift_text(&ins, &|_| None, &|_| None);
    assert!(!text.contains("db"), "{text}");
    assert!(!text.contains("/*"), "{text}");
}

#[test]
fn bit_scan_instructions_become_builtins() {
    let text = single("tzcnt", "eax, ecx");
    assert!(text.contains("__builtin_ctz(a4)"), "{text}");
    assert!(!text.contains("/*"), "{text}");

    let ins = vec![
        ins(0x4000, "bsr", "ecx, r9d"),
        ins(0x4003, "mov", "rax, rcx"),
        ins(0x4006, "ret", ""),
    ];
    let text = lift_text(&ins, &|_| None, &|_| None);
    assert!(text.contains("31 - __builtin_clz(a5)"), "{text}");
    assert!(!text.contains("/*"), "{text}");

    let text = single("lzcnt", "eax, ecx");
    assert!(text.contains("__builtin_clz(a4)"), "{text}");
}

#[test]
fn string_ops_become_rep_block_statements() {
    let text = single("rep movsb", "");
    assert!(text.contains("__rep_movsb(a1, a2, a4);"), "{text}");
    assert!(!text.contains("/*"), "{text}");

    let text = single("movsb", "");
    assert!(text.contains("__movsb(a1, a2, a4);"), "{text}");

    let text = single("rep cmpsb", "");
    assert!(text.contains("__rep_cmpsb(a2, a1, a4);"), "{text}");
}

#[test]
fn exchange_and_privileged_ops_become_statements() {
    let text = single("xchg", "rax, rcx");
    assert!(text.contains("__xchg("), "{text}");
    assert!(!text.contains("/*"), "{text}");

    let text = single("cmpxchg", "[rax], rcx");
    assert!(text.contains("__cmpxchg("), "{text}");

    let text = single("in", "eax, 0xFE");
    assert!(text.contains("__in("), "{text}");

    let text = single("out", "dx, eax");
    assert!(text.contains("__out(a3,"), "{text}");

    let text = single("enter", "0x870F, 0xA6");
    assert!(text.contains("__enter_frame(0x870F, 0xA6);"), "{text}");

    let text = single("jmpf", "ebx");
    assert!(text.contains("__far_jump("), "{text}");
}

/// Pre-lift ABI classification: `helper` writes rdx before reading it, so
/// rdx is not an incoming argument and the prototype has two arguments
/// (the staging fix in `emit_mov` handles the call site; classification
/// handles the prototype end of the same defect).
#[test]
fn prototype_counts_only_incoming_arguments() {
    let ins = vec![
        ins(0x1000, "push", "rbp"),
        ins(0x1001, "mov", "rbp, rsp"),
        ins(0x1004, "sub", "rsp, 0x10"),
        ins(0x1008, "mov", "[rbp-8], rdi"),
        ins(0x100C, "mov", "[rbp-0x10], rsi"),
        ins(0x1010, "mov", "rdx, [rbp-0x10]"),
        ins(0x1014, "mov", "rax, [rbp-8]"),
        ins(0x1017, "mov", "rsi, rdx"),
        ins(0x101A, "mov", "rdi, rax"),
        called(0x101D, 0x1090),
        ins(0x1022, "leave", ""),
        ins(0x1023, "ret", ""),
    ];
    let text = lift_text(&ins, &named(0x1090, "sub_1090"), &|_| None);
    let proto = text.lines().next().unwrap_or("");
    assert!(proto.contains("a1"), "{text}");
    assert!(proto.contains("a2"), "{text}");
    assert!(!proto.contains("a3"), "{proto}");
}

/// MSVC x64 order: rcx incoming, rdi/rsi untouched, shadow space reserved.
/// rcx/rdx become a1/a2 in that order (not the SysV a4/a3 holes).
#[test]
fn msvc_order_is_classified_before_lifting() {
    let ins = vec![
        ins(0x5000, "sub", "rsp, 0x28"),
        ins(0x5004, "mov", "[rsp+8], rcx"),
        ins(0x5009, "mov", "rax, [rsp+8]"),
        ins(0x500D, "add", "rax, rdx"),
        ins(0x5010, "add", "rsp, 0x28"),
        ins(0x5014, "ret", ""),
    ];
    let text = lift_text(&ins, &|_| None, &|_| None);
    let proto = text.lines().next().unwrap_or("");
    assert_eq!(proto.matches(',').count(), 1, "{proto}");
    assert!(proto.contains("a1"), "{proto}");
    assert!(proto.contains("a2"), "{proto}");
    assert!(!proto.contains("a3"), "{proto}");
}

/// Frame layout: two rbp locals keep stable slots and frame comments.
#[test]
fn frame_slots_are_stable_locals() {
    let ins = vec![
        ins(0x6000, "mov", "rbp, rsp"),
        ins(0x6003, "sub", "rsp, 0x10"),
        ins(0x6007, "mov", "[rbp-8], rax"),
        ins(0x600B, "mov", "[rbp-0x10], rax"),
        ins(0x600F, "mov", "rcx, [rbp-0x10]"),
        ins(0x6013, "mov", "rdx, [rbp-8]"),
        ins(0x6016, "ret", ""),
    ];
    let text = lift_text(&ins, &|_| None, &|_| None);
    assert!(text.contains("[rbp-8h]"), "{text}");
    assert!(text.contains("[rbp-10h]"), "{text}");
}

#[test]
fn rotate_through_carry_becomes_a_call() {
    let ins = vec![
        ins(0x4000, "rcr", "eax, 3"),
        ins(0x4003, "mov", "rax, rax"),
        ins(0x4006, "ret", ""),
    ];
    let text = lift_text(&ins, &|_| None, &|_| None);
    assert!(text.contains("_rcr("), "{text}");
    assert!(!text.contains("/*"), "{text}");
}
