//! `#US` user-string resolution for `ldstr`, exercised through the public
//! loader API in `src/formats/dotnet.rs` and the CIL frontend in
//! `src/decompilers/cil.rs`.
//!
//! The heaps are built by hand (ECMA-335 II.24.2.4): a reserved zero byte,
//! then per entry a compressed byte length, the UTF-16LE text, and one
//! trailing byte counted in the length. No synthetic PE/CLR metadata
//! stream is assembled, so the loader's stream walk itself is not covered
//! here; the parser, token resolution, quoting, and the frontend wiring
//! (heap carried in `Database::debug_sections`) are.

use decompilation_craft::decompilers::cil::decompile_cil;
use decompilation_craft::formats::dotnet::{
    US_HEAP_SECTION, parse_user_string, quote_user_string, user_string, user_strings,
};
use decompilation_craft::model::{Database, Function, Instruction};

/// Append one well-formed entry; returns its heap offset.
fn push_entry(heap: &mut Vec<u8>, text: &str) -> u32 {
    let off = heap.len() as u32;
    let mut payload: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    payload.push(0); // trailing byte, counted in the length
    let len = payload.len();
    if len < 0x80 {
        heap.push(len as u8);
    } else {
        assert!(len < 0x4000, "test entry too long for 2-byte length");
        heap.push(0x80 | (len >> 8) as u8);
        heap.push((len & 0xFF) as u8);
    }
    heap.extend(payload);
    off
}

fn heap_with(texts: &[&str]) -> (Vec<u8>, Vec<u32>) {
    let mut heap = vec![0u8];
    let offs = texts.iter().map(|t| push_entry(&mut heap, t)).collect();
    (heap, offs)
}

#[test]
fn parse_user_string_round_trips_entries() {
    let (heap, offs) = heap_with(&["hello", "héllo wörld", "", "🦀"]);
    assert_eq!(parse_user_string(&heap, offs[0]), Some("hello".to_string()));
    assert_eq!(
        parse_user_string(&heap, offs[1]),
        Some("héllo wörld".to_string())
    );
    assert_eq!(parse_user_string(&heap, offs[2]), Some(String::new()));
    assert_eq!(parse_user_string(&heap, offs[3]), Some("🦀".to_string()));
}

#[test]
fn parse_user_string_two_byte_length() {
    let text = "x".repeat(70); // 141 payload bytes: needs the 2-byte form
    let (heap, offs) = heap_with(&[text.as_str()]);
    assert_eq!(
        parse_user_string(&heap, offs[0]),
        Some(text),
        "2-byte compressed length must decode"
    );
}

#[test]
fn parse_user_string_tolerates_missing_trailing_byte() {
    // Even length, no terminator byte: whole payload is UTF-16LE.
    let mut heap = vec![0u8, 4u8];
    heap.extend("hi".encode_utf16().flat_map(u16::to_le_bytes));
    assert_eq!(parse_user_string(&heap, 1), Some("hi".to_string()));
}

#[test]
fn parse_user_string_rejects_bad_offsets() {
    let (heap, _) = heap_with(&["hello"]);
    assert_eq!(parse_user_string(&heap, 0), None, "offset 0 is reserved");
    assert_eq!(
        parse_user_string(&heap, heap.len() as u32),
        None,
        "offset at heap end"
    );
    // Length claims 11 bytes but only 2 are present.
    let truncated = vec![0u8, 11u8, b'h', 0];
    assert_eq!(parse_user_string(&truncated, 1), None);
    assert!(user_strings(&truncated).is_empty());
}

#[test]
fn user_string_resolves_only_ldstr_tokens() {
    let (heap, offs) = heap_with(&["hello"]);
    let token = 0x7000_0000 | offs[0];
    assert_eq!(user_string(&heap, token), Some("hello".to_string()));
    assert_eq!(user_string(&heap, 0x7000_0000), None, "reserved offset 0");
    assert_eq!(
        user_string(&heap, 0x0600_0001),
        None,
        "MethodDef token is not a user string"
    );
    assert_eq!(user_string(&heap, 0x7000_00FF), None, "offset past heap");
}

#[test]
fn user_strings_walks_the_heap_in_order() {
    let (heap, offs) = heap_with(&["one", "", "three"]);
    assert_eq!(
        user_strings(&heap),
        vec![
            (offs[0], "one".to_string()),
            (offs[1], String::new()),
            (offs[2], "three".to_string()),
        ]
    );
}

#[test]
fn quote_user_string_escapes_literal_breakers() {
    assert_eq!(
        quote_user_string("a\"b\\c\nd\te\u{0}f"),
        "\"a\\\"b\\\\c\\nd\\te\\0f\""
    );
    assert_eq!(quote_user_string("plain"), "\"plain\"");
}

fn db_with_heap(heap: Vec<u8>) -> Database {
    let mut db = Database::new("t", "cil");
    db.isa = "cil".to_string();
    db.format = "dotnet".to_string();
    db.debug_sections.push((US_HEAP_SECTION.to_string(), heap));
    db
}

fn decompile_ldstr(db: &Database, operands: &str) -> String {
    let func = Function {
        addr: 0x1000,
        end: 0x1010,
        name: "M".to_string(),
        instructions: vec![
            Instruction::new(0x1000, vec![0x72, 1, 0, 0, 0x70], "ldstr", operands),
            Instruction::new(0x1005, vec![0x2A], "ret", ""),
        ],
        pseudo: Vec::new(),
        prototype: "void M()".to_string(),
        debug_locals: Vec::new(),
        library: None,
    };
    decompile_cil(db, &func)
        .iter()
        .map(|l| l.text.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn frontend_resolves_ldstr_token_against_stored_heap() {
    let (heap, offs) = heap_with(&["hello", "héllo"]);
    let db = db_with_heap(heap);
    let text = decompile_ldstr(&db, &format!("0x{:08X}", 0x7000_0000 | offs[0]));
    assert!(text.contains("return \"hello\";"), "{text}");
    let text = decompile_ldstr(&db, &format!("0x{:08X}", 0x7000_0000 | offs[1]));
    assert!(text.contains("return \"héllo\";"), "{text}");
}

#[test]
fn frontend_keeps_token_rendering_when_unresolved() {
    let (heap, _) = heap_with(&["hello"]);
    let db = db_with_heap(heap);
    let text = decompile_ldstr(&db, "0x70000063");
    assert!(text.contains("return 0x70000063;"), "{text}");

    let bare = Database::new("t", "cil"); // no heap stored at all
    let text = decompile_ldstr(&bare, "0x70000001");
    assert!(text.contains("return 0x70000001;"), "{text}");
}

#[test]
fn frontend_passes_resolved_literals_through_untouched() {
    // The loader pre-resolves operands to quoted literals; `::` inside a
    // literal is text, not a qualified name, and must not be rewritten.
    let text = decompile_ldstr(&Database::new("t", "cil"), "\"a::b\"");
    assert!(text.contains("return \"a::b\";"), "{text}");
}
