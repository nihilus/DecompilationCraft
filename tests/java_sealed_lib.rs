//! Java sealed classes (JVMS §4.7.31 `PermittedSubclasses`): a hand-built
//! sealed class `Shape` permitting `Circle` and `Square`, loaded through
//! `formats::load`.
//!
//! JVMS Table 4.1-B has no `ACC_SEALED` flag (0x0200 is `ACC_INTERFACE`,
//! 0x0400 is `ACC_ABSTRACT`); a sealed class is indicated solely by the
//! presence of the `PermittedSubclasses` attribute. The synthetic class
//! therefore carries `public|super|abstract` (0x0421) and no sealed bit.

mod common;

use common::classfile::{ClassBuilder, push_attr, push_u2, push_u4};
use decompilation_craft::formats::load;

/// CP: 1 "Shape", 2 Class(1), 3 "java/lang/Object", 4 Class(3), then per
/// permitted name a Utf8+Class pair, then "PermittedSubclasses", "ping",
/// "()V", "Code". One method `public static void ping()` whose Code is a
/// bare `return`. With `malformed`, the PermittedSubclasses body declares
/// `names.len()` classes but carries only the first index.
fn build_class(permitted_names: &[&str], malformed: bool) -> Vec<u8> {
    let mut cp = ClassBuilder::new();
    let this_class = cp.class_("Shape");
    let super_class = cp.class_("java/lang/Object");
    let mut permitted_idx = Vec::new();
    for name in permitted_names {
        permitted_idx.push(cp.class_(name));
    }
    let perm_attr_idx = cp.utf8("PermittedSubclasses");
    let ping_idx = cp.utf8("ping");
    let desc_idx = cp.utf8("()V");
    let code_idx = cp.utf8("Code");

    let mut permitted_body = Vec::new();
    push_u2(&mut permitted_body, permitted_names.len() as u16);
    let carried = permitted_idx
        .iter()
        .take(if malformed { 1 } else { usize::MAX });
    for idx in carried {
        push_u2(&mut permitted_body, *idx);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 61); // major: Java 17, PermittedSubclasses since 61.0
    push_u2(&mut out, cp.count());
    out.extend_from_slice(&cp.bytes);
    push_u2(&mut out, 0x0421); // public|super|abstract; sealed is the attribute
    push_u2(&mut out, this_class); // this_class Shape
    push_u2(&mut out, super_class); // super_class java.lang.Object
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, 1); // methods
    push_u2(&mut out, 0x0009); // public static
    push_u2(&mut out, ping_idx);
    push_u2(&mut out, desc_idx);
    push_u2(&mut out, 1); // one attribute: Code
    let mut attr = Vec::new();
    push_u2(&mut attr, 1); // max_stack
    push_u2(&mut attr, 1); // max_locals
    push_u4(&mut attr, 1); // code_length
    attr.push(0xb1); // return
    push_u2(&mut attr, 0); // exception_table_length
    push_u2(&mut attr, 0); // nested attributes
    push_attr(&mut out, code_idx, &attr);

    push_u2(&mut out, 1); // class attributes: PermittedSubclasses
    push_attr(&mut out, perm_attr_idx, &permitted_body);
    out
}

#[test]
fn sealed_class_permits_surface_in_load_message() {
    let db = load(&build_class(&["Circle", "Square"], false), None)
        .expect("synthetic sealed class should load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);
    assert_eq!(
        db.functions.len(),
        1,
        "load messages: {:?}",
        db.load_messages
    );

    let messages = db.load_messages.join("\n");
    assert!(
        messages.contains("[java] sealed Shape permits [Circle, Square]"),
        "load messages missing sealed permits list:\n{messages}"
    );
    assert!(
        !messages.contains("skipped malformed PermittedSubclasses"),
        "well-formed PermittedSubclasses must not be reported malformed:\n{messages}"
    );
}

#[test]
fn malformed_permitted_subclasses_is_skipped_with_message() {
    let db = load(&build_class(&["Circle", "Square"], true), None)
        .expect("class with malformed PermittedSubclasses should still load");
    assert_eq!(
        db.functions.len(),
        1,
        "load messages: {:?}",
        db.load_messages
    );

    let messages = db.load_messages.join("\n");
    assert!(
        messages.contains("skipped malformed PermittedSubclasses"),
        "load messages missing malformed note:\n{messages}"
    );
    assert!(
        !messages.contains("sealed Shape permits"),
        "malformed PermittedSubclasses must not emit a permits list:\n{messages}"
    );
}

#[test]
fn permitted_subclasses_display_is_capped_at_32_with_total_count() {
    let names: Vec<String> = (0..40).map(|i| format!("Sub{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let db = load(&build_class(&refs, false), None).expect("synthetic sealed class should load");

    let messages = db.load_messages.join("\n");
    assert!(
        messages.contains("[java] sealed Shape permits [Sub0, Sub1,"),
        "load messages missing permit list head:\n{messages}"
    );
    assert!(
        messages.contains("Sub31"),
        "32nd permitted subclass should be shown:\n{messages}"
    );
    assert!(
        !messages.contains("Sub32"),
        "permit list must cap at 32 names:\n{messages}"
    );
    assert!(
        messages.contains("+8 more, 40 total"),
        "load messages missing truncation count:\n{messages}"
    );
}
