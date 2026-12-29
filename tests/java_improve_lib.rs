//! Exception-table try/catch region reconstruction in the Java frontend
//! (CFR/JADX/Vineflower-style grouping of `[start, end) -> handler`
//! entries from the JVM Code attribute).

mod common;

use common::classfile::{ClassBuilder, push_attr, push_u2, push_u4};
use decompilation_craft::decompiler::{DecompilerBackend, JavaBackend};
use decompilation_craft::formats::load;

fn class_with_exceptions(
    cp: &mut ClassBuilder,
    class_name: &str,
    method_name: &str,
    code: &[u8],
    exceptions: &[(u16, u16, u16, u16)],
    max_locals: u16,
) -> Vec<u8> {
    let this_class = cp.class(class_name);
    let super_class = cp.class("java/lang/Object");
    let name_idx = cp.utf8(method_name);
    let desc_idx = cp.utf8("(I)I");
    let code_idx = cp.utf8("Code");

    let mut attr = Vec::new();
    push_u2(&mut attr, 2); // max_stack
    push_u2(&mut attr, max_locals);
    push_u4(&mut attr, code.len() as u32);
    attr.extend_from_slice(code);
    push_u2(&mut attr, exceptions.len() as u16);
    for (s, e, h, c) in exceptions {
        push_u2(&mut attr, *s);
        push_u2(&mut attr, *e);
        push_u2(&mut attr, *h);
        push_u2(&mut attr, *c);
    }
    push_u2(&mut attr, 0); // code attributes_count

    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 52); // major (Java 8)
    push_u2(&mut out, cp.count());
    out.extend_from_slice(&cp.bytes);
    push_u2(&mut out, 0x0021);
    push_u2(&mut out, this_class);
    push_u2(&mut out, super_class);
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, 1); // methods
    push_u2(&mut out, 0x0009); // public static
    push_u2(&mut out, name_idx);
    push_u2(&mut out, desc_idx);
    push_u2(&mut out, 1); // one attribute: Code
    push_attr(&mut out, code_idx, &attr);
    push_u2(&mut out, 0); // class attributes
    out
}

fn pseudo_of(bytes: &[u8], name: &str) -> String {
    let db = load(bytes, None).expect("class should load");
    let func = db
        .functions
        .iter()
        .find(|f| f.name.contains(name))
        .unwrap_or_else(|| panic!("method {name} not found"));
    JavaBackend
        .decompile(&db, func)
        .iter()
        .map(|l| format!("{}{}", "    ".repeat(usize::from(l.indent)), l.text))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `try { return 10 / x; } catch (ArithmeticException e) { return -1; }`
#[test]
fn simple_catch_renders_structured_region() {
    let mut cp = ClassBuilder::new();
    let exc = cp.class("java/lang/ArithmeticException");
    let code = [
        0x10, 0x0a, // bipush 10      (0..2)
        0x1a, // iload_0          (2)
        0x6c, // idiv             (3)
        0xac, // ireturn          (4)
        0x4c, // astore_1         (5)
        0x02, // iconst_m1        (6)
        0xac, // ireturn          (7)
    ];
    let bytes = class_with_exceptions(&mut cp, "TryImprove", "simple", &code, &[(0, 4, 5, exc)], 2);
    let pseudo = pseudo_of(&bytes, "simple");
    assert!(pseudo.contains("try {"), "no try block:\n{pseudo}");
    assert!(
        pseudo.contains("} catch (java.lang.ArithmeticException local1) {"),
        "no structured catch clause:\n{pseudo}"
    );
    assert!(
        pseudo.contains("return-1;"),
        "catch body missing:\n{pseudo}"
    );
    assert!(
        !pseudo.contains("// try [0x0..0x4)"),
        "raw exception comment still present:\n{pseudo}"
    );
}

/// Two entries sharing one handler pc become `catch (A | B e)`.
#[test]
fn multi_catch_merges_handler_types() {
    let mut cp = ClassBuilder::new();
    let arith = cp.class("java/lang/ArithmeticException");
    let bounds = cp.class("java/lang/ArrayIndexOutOfBoundsException");
    let code = [
        0x10, 0x0a, // bipush 10
        0x1a, // iload_0
        0x6c, // idiv
        0xac, // ireturn
        0x4c, // astore_1
        0x02, // iconst_m1
        0xac, // ireturn
    ];
    let bytes = class_with_exceptions(
        &mut cp,
        "TryImprove",
        "multi",
        &code,
        &[(0, 4, 5, arith), (0, 4, 5, bounds)],
        2,
    );
    let pseudo = pseudo_of(&bytes, "multi");
    assert!(
        pseudo.contains(
            "} catch (java.lang.ArithmeticException | java.lang.ArrayIndexOutOfBoundsException local1) {"
        ),
        "multi-catch not merged:\n{pseudo}"
    );
}

/// Catch body ending in `goto JOIN` becomes a fallthrough out of the catch.
#[test]
fn catch_with_join_keeps_join_label() {
    let mut cp = ClassBuilder::new();
    let exc = cp.class("java/lang/ArithmeticException");
    let code = [
        0x10, 0x0a, // 0: bipush 10
        0x1a, // 2: iload_0
        0x6c, // 3: idiv
        0x3c, // 4: istore_1
        0xa7, 0x00, 0x0a, // 5: goto 15
        0x4c, // 8: astore_1
        0x02, // 9: iconst_m1
        0x3c, // 10: istore_1
        0xa7, 0x00, 0x04, // 11: goto 15
        0x1b, // 15: iload_1
        0xac, // 16: ireturn
    ];
    let bytes = class_with_exceptions(&mut cp, "TryImprove", "joined", &code, &[(0, 5, 8, exc)], 2);
    let pseudo = pseudo_of(&bytes, "joined");
    assert!(pseudo.contains("try {"), "no try block:\n{pseudo}");
    assert!(
        pseudo.contains("} catch (java.lang.ArithmeticException local1) {"),
        "no structured catch:\n{pseudo}"
    );
    assert!(pseudo.contains("label_"), "join label dropped:\n{pseudo}");
}

/// `catch_type == 0` is a `finally` handler.
#[test]
fn finally_handler_renders_finally_block() {
    let mut cp = ClassBuilder::new();
    let code = [
        0x10, 0x0a, // 0: bipush 10
        0x1a, // 2: iload_0
        0x6c, // 3: idiv
        0xac, // 4: ireturn
        0x4c, // 5: astore_1
        0x2b, // 6: aload_1
        0xbf, // 7: athrow
    ];
    let bytes = class_with_exceptions(&mut cp, "TryImprove", "fin", &code, &[(0, 4, 5, 0)], 2);
    let pseudo = pseudo_of(&bytes, "fin");
    assert!(pseudo.contains("try {"), "no try block:\n{pseudo}");
    assert!(
        pseudo.contains("} finally {"),
        "no finally clause:\n{pseudo}"
    );
}

/// Overlapping exception ranges (e.g. nested try) keep the lifter's
/// comment listing instead of emitting a misleading region.
#[test]
fn overlapping_ranges_keep_exception_comments() {
    let mut cp = ClassBuilder::new();
    let exc = cp.class("java/lang/ArithmeticException");
    let code = [
        0x10, 0x0a, // 0: bipush 10
        0x1a, // 2: iload_0
        0x6c, // 3: idiv
        0xac, // 4: ireturn
        0x4c, // 5: astore_1
        0x02, // 6: iconst_m1
        0xac, // 7: ireturn
    ];
    let bytes = class_with_exceptions(
        &mut cp,
        "TryImprove",
        "overlap",
        &code,
        &[(0, 4, 5, exc), (2, 4, 5, exc)],
        2,
    );
    let pseudo = pseudo_of(&bytes, "overlap");
    assert!(
        !pseudo.contains("try {"),
        "unexpected structured try for overlapping ranges:\n{pseudo}"
    );
    assert!(
        pseudo.contains("// try [0x0..0x4)"),
        "exception-table comments lost:\n{pseudo}"
    );
}
