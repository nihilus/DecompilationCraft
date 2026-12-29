//! Java Code-attribute detail (JVMS §4.7.3/§4.7.4/§4.7.12): exception
//! table, StackMapTable and LineNumberTable on a hand-built `.class`
//! loaded through `formats::load`.
//!
//! The synthetic method `static void tryCatch()` is
//! `iconst_0; istore_1; return; astore_1; return` (pcs 0..5), with two
//! exception entries covering pcs 0..2 (catch `java.lang.Exception`
//! and a `finally` handler, both at pc3), line entries 0->7, 2->8,
//! 3->9, and (in the well-formed case) one full_frame at pc3 with
//! locals `[int, java.lang.String]`.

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

fn cp_class(out: &mut Vec<u8>, name_idx: u16) {
    out.push(7);
    push_u2(out, name_idx);
}

/// Well-formed StackMapTable body: one full_frame, offset_delta 3
/// (first frame: pc = delta), locals = [ITEM_Integer, ITEM_Object(#8)],
/// no stack items.
fn good_stack_map_table() -> Vec<u8> {
    let mut sm = Vec::new();
    push_u2(&mut sm, 1); // number_of_entries
    sm.push(255); // full_frame
    push_u2(&mut sm, 3); // offset_delta -> pc3
    push_u2(&mut sm, 2); // number_of_locals
    sm.push(1); // ITEM_Integer
    sm.push(7); // ITEM_Object
    push_u2(&mut sm, 8); // CP #8 = java/lang/String
    push_u2(&mut sm, 0); // number_of_stack
    sm
}

/// Truncated full_frame: declares 2 locals but carries only one
/// verification_type_info before the attribute ends.
fn malformed_stack_map_table() -> Vec<u8> {
    let mut sm = Vec::new();
    push_u2(&mut sm, 1);
    sm.push(255);
    push_u2(&mut sm, 3);
    push_u2(&mut sm, 2); // number_of_locals, but only one follows
    sm.push(1);
    sm
}

/// CP indices 1..14: "CodeAttrTest", Class(1), "java/lang/Object",
/// Class(3), "java/lang/Exception", Class(5), "java/lang/String",
/// Class(7), "tryCatch", "()V", "Code", "LineNumberTable",
/// "StackMapTable".
fn build_class(stack_map_table: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    push_u2(&mut out, 0); // minor
    push_u2(&mut out, 52); // major
    push_u2(&mut out, 14); // constant_pool_count
    cp_utf8(&mut out, "CodeAttrTest"); // 1
    cp_class(&mut out, 1); // 2
    cp_utf8(&mut out, "java/lang/Object"); // 3
    cp_class(&mut out, 3); // 4
    cp_utf8(&mut out, "java/lang/Exception"); // 5
    cp_class(&mut out, 5); // 6
    cp_utf8(&mut out, "java/lang/String"); // 7
    cp_class(&mut out, 7); // 8
    cp_utf8(&mut out, "tryCatch"); // 9
    cp_utf8(&mut out, "()V"); // 10
    cp_utf8(&mut out, "Code"); // 11
    cp_utf8(&mut out, "LineNumberTable"); // 12
    cp_utf8(&mut out, "StackMapTable"); // 13
    push_u2(&mut out, 0x0021); // access: public, super
    push_u2(&mut out, 2); // this_class
    push_u2(&mut out, 4); // super_class
    push_u2(&mut out, 0); // interfaces
    push_u2(&mut out, 0); // fields
    push_u2(&mut out, 1); // methods
    push_u2(&mut out, 0x0009); // public static
    push_u2(&mut out, 9); // "tryCatch"
    push_u2(&mut out, 10); // "()V"
    push_u2(&mut out, 1); // one attribute: Code

    let code = [0x03u8, 0x3c, 0xb1, 0x4c, 0xb1]; // iconst_0; istore_1; return; astore_1; return
    let mut attr = Vec::new();
    push_u2(&mut attr, 1); // max_stack
    push_u2(&mut attr, 2); // max_locals
    push_u4(&mut attr, code.len() as u32);
    attr.extend_from_slice(&code);
    push_u2(&mut attr, 2); // exception_table_length
    for catch_type in [6u16, 0] {
        push_u2(&mut attr, 0); // start_pc
        push_u2(&mut attr, 2); // end_pc
        push_u2(&mut attr, 3); // handler_pc
        push_u2(&mut attr, catch_type); // catch_type: #6 Exception, 0 = finally
    }
    push_u2(&mut attr, 2); // nested attributes

    let mut lines = Vec::new();
    push_u2(&mut lines, 3); // table_length
    for (pc, line) in [(0u16, 7u16), (2, 8), (3, 9)] {
        push_u2(&mut lines, pc);
        push_u2(&mut lines, line);
    }
    push_u2(&mut attr, 12); // "LineNumberTable"
    push_u4(&mut attr, lines.len() as u32);
    attr.extend_from_slice(&lines);

    push_u2(&mut attr, 13); // "StackMapTable"
    push_u4(&mut attr, stack_map_table.len() as u32);
    attr.extend_from_slice(stack_map_table);

    push_u2(&mut out, 11); // "Code"
    push_u4(&mut out, attr.len() as u32);
    out.extend_from_slice(&attr);

    push_u2(&mut out, 0); // class attributes
    out
}

fn comment_at<'a>(db: &'a decompilation_craft::model::Database, pc: u64) -> String {
    let func = db
        .functions
        .iter()
        .find(|f| f.name.contains("tryCatch"))
        .expect("tryCatch method loaded");
    func.instructions
        .iter()
        .find(|i| i.addr == func.addr + pc)
        .unwrap_or_else(|| panic!("no instruction at pc {pc}"))
        .comment
        .clone()
        .unwrap_or_default()
}

#[test]
fn code_attribute_details_surface_as_comments_and_messages() {
    let db =
        load(&build_class(&good_stack_map_table()), None).expect("synthetic class should load");
    assert_eq!(db.format, "java", "load messages: {:?}", db.load_messages);

    // Handler pc3 carries catch type, line and stackmap comments.
    let handler = comment_at(&db, 3);
    for needle in [
        "catch: java.lang.Exception",
        "catch: finally",
        "try 0x0..0x2",
        "line 9",
        "stackmap(full_frame)",
        "locals=[I,java.lang.String]",
    ] {
        assert!(
            handler.contains(needle),
            "handler comment {handler:?} missing {needle:?}"
        );
    }
    // LineNumberTable pcs.
    assert!(
        comment_at(&db, 0).contains("line 7"),
        "{:?}",
        comment_at(&db, 0)
    );
    assert!(
        comment_at(&db, 2).contains("line 8"),
        "{:?}",
        comment_at(&db, 2)
    );
    // The same pc->line mapping is in the model's line_info channel.
    let func = db
        .functions
        .iter()
        .find(|f| f.name.contains("tryCatch"))
        .expect("tryCatch method loaded");
    assert_eq!(
        db.line_info.get(&(func.addr + 3)).map(String::as_str),
        Some("line 9")
    );

    // Pseudocode keeps the try summary, with 0 rendered as finally.
    let pseudo = func
        .pseudo
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "// try [0x0..0x2) catch(java.lang.Exception) -> 0x3",
        "// try [0x0..0x2) catch(finally) -> 0x3",
    ] {
        assert!(
            pseudo.contains(needle),
            "pseudo missing {needle:?}:\n{pseudo}"
        );
    }

    // Load-message summary per class/method.
    let messages = db.load_messages.join("\n");
    for needle in [
        "[java] CodeAttrTest.tryCatch: try [0x0..0x2) catch(java.lang.Exception) -> handler 0x3",
        "StackMapTable 1 frame(s), LineNumberTable 3 entries",
    ] {
        assert!(
            messages.contains(needle),
            "load messages missing {needle:?}:\n{messages}"
        );
    }
}

#[test]
fn malformed_stack_map_table_is_skipped_with_message() {
    let db = load(&build_class(&malformed_stack_map_table()), None)
        .expect("class with malformed StackMapTable should still load");
    assert_eq!(
        db.functions.len(),
        1,
        "load messages: {:?}",
        db.load_messages
    );

    let messages = db.load_messages.join("\n");
    assert!(
        messages.contains("skipped malformed StackMapTable"),
        "load messages missing malformed note:\n{messages}"
    );

    // No stackmap comment anywhere, but exception/line detail survives.
    let func = &db.functions[0];
    assert!(
        func.instructions
            .iter()
            .all(|i| !i.comment.as_deref().unwrap_or("").contains("stackmap")),
        "malformed StackMapTable must not produce comments: {:?}",
        func.instructions
            .iter()
            .map(|i| &i.comment)
            .collect::<Vec<_>>()
    );
    let handler = comment_at(&db, 3);
    assert!(
        handler.contains("catch: java.lang.Exception") && handler.contains("line 9"),
        "handler comment lost sibling detail: {handler:?}"
    );
}
