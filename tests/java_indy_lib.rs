//! Java `invokedynamic` / BootstrapMethods (JVMS §4.4.10, §4.7.21):
//! a `CONSTANT_InvokeDynamic` whose bootstrap is a `CONSTANT_MethodHandle`
//! to `StringConcatFactory.makeConcatWithConstants`, with static args
//! exercising the JVMS bootstrap-argument cp types (String, Integer,
//! Class, MethodType, Dynamic), on a hand-built `.class` loaded through
//! `formats::load`.
//!
//! The synthetic method `static String greet(String)` is
//! `aload_0; invokedynamic #20; areturn` (pcs 0..7).

use decompilation_craft::formats::load;

fn push_u2(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_u4(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn cp_utf8(out: &mut Vec<u8>, s: &str) {
    out.push(1);
    push_u2(out, s.len() as u16);
    out.extend_from_slice(s.as_bytes());
}

fn cp_int(out: &mut Vec<u8>, v: i32) {
    out.push(3);
    out.extend_from_slice(&v.to_be_bytes());
}

fn cp_class(out: &mut Vec<u8>, name_idx: u16) {
    out.push(7);
    push_u2(out, name_idx);
}

fn cp_string(out: &mut Vec<u8>, utf8_idx: u16) {
    out.push(8);
    push_u2(out, utf8_idx);
}

fn cp_name_and_type(out: &mut Vec<u8>, name_idx: u16, desc_idx: u16) {
    out.push(12);
    push_u2(out, name_idx);
    push_u2(out, desc_idx);
}

fn cp_method_ref(out: &mut Vec<u8>, class_idx: u16, nt_idx: u16) {
    out.push(10);
    push_u2(out, class_idx);
    push_u2(out, nt_idx);
}

fn cp_method_handle(out: &mut Vec<u8>, kind: u8, ref_idx: u16) {
    out.push(15);
    out.push(kind);
    push_u2(out, ref_idx);
}

fn cp_method_type(out: &mut Vec<u8>, desc_idx: u16) {
    out.push(16);
    push_u2(out, desc_idx);
}

fn cp_dynamic(out: &mut Vec<u8>, nt_idx: u16, bootstrap_idx: u16) {
    out.push(17);
    push_u2(out, bootstrap_idx);
    push_u2(out, nt_idx);
}

fn cp_invoke_dynamic(out: &mut Vec<u8>, nt_idx: u16, bootstrap_idx: u16) {
    out.push(18);
    push_u2(out, bootstrap_idx);
    push_u2(out, nt_idx);
}

const BOOTSTRAP_HANDLE_DESC: &str = "(Ljava/lang/invoke/MethodHandles$Lookup;\
    Ljava/lang/String;Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;";
const INDY_DESC: &str = "(Ljava/lang/String;)Ljava/lang/String;";

/// Well-formed BootstrapMethods body: one entry, bootstrap cp #15
/// `REF_invokeStatic StringConcatFactory.makeConcatWithConstants`,
/// static args `#17 "Hello"`, `#23 42`, `#22 java/lang/String`,
/// `#25 (I)Ljava/lang/String;`, `#26` the Dynamic sharing NameAndType #19.
fn good_bootstrap_methods() -> Vec<u8> {
    let mut body = Vec::new();
    push_u2(&mut body, 1); // num_bootstrap_methods
    push_u2(&mut body, 15); // bootstrap_method_ref: MethodHandle #15
    push_u2(&mut body, 5); // num_bootstrap_method_arguments
    for arg in [17u16, 23, 22, 25, 26] {
        push_u2(&mut body, arg);
    }
    body
}

/// Truncated BootstrapMethods body: declares five arguments but carries
/// only one before the attribute ends.
fn malformed_bootstrap_methods() -> Vec<u8> {
    let mut body = Vec::new();
    push_u2(&mut body, 1);
    push_u2(&mut body, 15);
    push_u2(&mut body, 5); // num_bootstrap_method_arguments, but only one follows
    push_u2(&mut body, 17);
    body
}

/// CP indices 1..27: "IndyTest", Class(1), "java/lang/Object", Class(3),
/// "greet", "(Ljava/lang/String;)Ljava/lang/String;", "Code",
/// "BootstrapMethods", "java/lang/invoke/StringConcatFactory", Class(9),
/// "makeConcatWithConstants", the bootstrap handle descriptor,
/// NameAndType(11,12), MethodRef(10,13), MethodHandle(6,14), "Hello",
/// String(16), "(Ljava/lang/String;)Ljava/lang/String;",
/// NameAndType(11,18), InvokeDynamic(19,0), "java/lang/String",
/// Class(21), 42, "(I)Ljava/lang/String;", MethodType(24), Dynamic(19,0).
fn build_class(bootstrap_methods: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 52); // major
    push_u2(&mut out, 27); // constant_pool_count
    cp_utf8(&mut out, "IndyTest"); // 1
    cp_class(&mut out, 1); // 2
    cp_utf8(&mut out, "java/lang/Object"); // 3
    cp_class(&mut out, 3); // 4
    cp_utf8(&mut out, "greet"); // 5
    cp_utf8(&mut out, INDY_DESC); // 6
    cp_utf8(&mut out, "Code"); // 7
    cp_utf8(&mut out, "BootstrapMethods"); // 8
    cp_utf8(&mut out, "java/lang/invoke/StringConcatFactory"); // 9
    cp_class(&mut out, 9); // 10
    cp_utf8(&mut out, "makeConcatWithConstants"); // 11
    cp_utf8(&mut out, BOOTSTRAP_HANDLE_DESC); // 12
    cp_name_and_type(&mut out, 11, 12); // 13
    cp_method_ref(&mut out, 10, 13); // 14
    cp_method_handle(&mut out, 6, 14); // 15: REF_invokeStatic
    cp_utf8(&mut out, "Hello"); // 16
    cp_string(&mut out, 16); // 17
    cp_utf8(&mut out, INDY_DESC); // 18
    cp_name_and_type(&mut out, 11, 18); // 19
    cp_invoke_dynamic(&mut out, 19, 0); // 20
    cp_utf8(&mut out, "java/lang/String"); // 21
    cp_class(&mut out, 21); // 22
    cp_int(&mut out, 42); // 23
    cp_utf8(&mut out, "(I)Ljava/lang/String;"); // 24
    cp_method_type(&mut out, 24); // 25
    cp_dynamic(&mut out, 19, 0); // 26
    push_u2(&mut out, 0x0021); // access: public, super
    push_u2(&mut out, 2); // this_class
    push_u2(&mut out, 4); // super_class
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, 1); // methods
    push_u2(&mut out, 0x0009); // public static
    push_u2(&mut out, 5); // "greet"
    push_u2(&mut out, 6); // "(Ljava/lang/String;)Ljava/lang/String;"
    push_u2(&mut out, 1); // one attribute: Code

    // aload_0; invokedynamic #20; areturn
    let code = [0x2au8, 0xba, 0, 20, 0, 0, 0xb0];
    let mut attr = Vec::new();
    push_u2(&mut attr, 1); // max_stack
    push_u2(&mut attr, 1); // max_locals
    push_u4(&mut attr, code.len() as u32);
    attr.extend_from_slice(&code);
    push_u2(&mut attr, 0); // exception_table_length
    push_u2(&mut attr, 0); // nested attributes

    push_u2(&mut out, 7); // "Code"
    push_u4(&mut out, attr.len() as u32);
    out.extend_from_slice(&attr);

    push_u2(&mut out, 1); // class attributes: BootstrapMethods
    push_u2(&mut out, 8); // "BootstrapMethods"
    push_u4(&mut out, bootstrap_methods.len() as u32);
    out.extend_from_slice(bootstrap_methods);
    out
}

fn indy_at<'a>(
    db: &'a decompilation_craft::model::Database,
) -> &'a decompilation_craft::model::Instruction {
    let func = db
        .functions
        .iter()
        .find(|f| f.name.contains("greet"))
        .expect("greet method loaded");
    func.instructions
        .iter()
        .find(|i| i.mnemonic == "invokedynamic")
        .unwrap_or_else(|| panic!("no invokedynamic in greet"))
}

const HANDLE: &str = "REF_invokeStatic java.lang.invoke.StringConcatFactory.\
    makeConcatWithConstants(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;\
    Ljava/lang/invoke/MethodType;)Ljava/lang/invoke/MethodHandle;";
const ARGS: &str = "args=[\"Hello\", 42, java.lang.String, (I)Ljava/lang/String;, \
    makeConcatWithConstants:(Ljava/lang/String;)Ljava/lang/String;]";

#[test]
fn invokedynamic_bootstrap_surfaces_in_comment_pseudo_and_message() {
    let db =
        load(&build_class(&good_bootstrap_methods()), None).expect("synthetic class should load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);

    // Instruction comment (post-lift channel) and operands text.
    let ins = indy_at(&db);
    let comment = ins.comment.clone().unwrap_or_default();
    for needle in [
        &format!("invokedynamic makeConcatWithConstants{INDY_DESC}"),
        &format!("bootstrap={HANDLE}"),
        &ARGS.to_string(),
    ] {
        assert!(
            comment.contains(needle.as_str()),
            "invokedynamic comment {comment:?} missing {needle:?}"
        );
    }
    assert!(
        ins.operands
            .contains(&format!("makeConcatWithConstants:{INDY_DESC}")),
        "operands {:?} missing resolved name:descriptor",
        ins.operands
    );

    // Pseudocode line carries the call plus the bootstrap suffix.
    let func = db
        .functions
        .iter()
        .find(|f| f.name.contains("greet"))
        .expect("greet method loaded");
    let pseudo = func
        .pseudo
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "makeConcatWithConstants(arg0);",
        &format!("bootstrap={HANDLE}"),
        &ARGS.to_string(),
    ] {
        assert!(
            pseudo.contains(needle),
            "pseudo missing {needle:?}:\n{pseudo}"
        );
    }

    // Load-message summary per bootstrap entry.
    let messages = db.load_messages.join("\n");
    for needle in [
        &format!("[java] IndyTest: BootstrapMethods[0] {HANDLE}"),
        &ARGS.to_string(),
    ] {
        assert!(
            messages.contains(needle.as_str()),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
}

#[test]
fn malformed_bootstrap_methods_is_skipped_with_message() {
    let db = load(&build_class(&malformed_bootstrap_methods()), None)
        .expect("class with malformed BootstrapMethods should still load");
    assert_eq!(
        db.functions.len(),
        1,
        "load messages: {:?}",
        db.load_messages
    );

    let messages = db.load_messages.join("\n");
    assert!(
        messages.contains("skipped malformed BootstrapMethods"),
        "load messages missing malformed note:\n{messages}"
    );

    // The instruction still resolves its NameAndType, but reports the
    // missing bootstrap entry instead of a handle.
    let comment = indy_at(&db).comment.clone().unwrap_or_default();
    assert!(
        comment.contains(&format!(
            "invokedynamic makeConcatWithConstants{INDY_DESC} bootstrap=#0 (missing BootstrapMethods entry)"
        )),
        "invokedynamic comment {comment:?} missing missing-bootstrap note"
    );
    assert!(
        !comment.contains("StringConcatFactory"),
        "malformed BootstrapMethods must not resolve a handle: {comment:?}"
    );
}
