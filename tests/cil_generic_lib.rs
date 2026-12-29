//! Generic instantiation rendering for CIL tokens (MethodSpec `0x2B`
//! and TypeSpec `0x1B`), exercised through the public signature
//! parsers in `src/formats/dotnet.rs` and the CIL frontend in
//! `src/decompilers/cil.rs`.
//!
//! Signature blobs are built by hand following ECMA-335: a MethodSpec
//! blob is `0x0A` (`IMAGE_CEE_CS_CALLCONV_GENERICINST`, II.23.2.15), a
//! compressed argument count, then that many element types; a type
//! signature's generic instantiation is `0x15` (`ELEMENT_TYPE_GENERICINST`,
//! II.23.2.12) followed by `CLASS`/`VALUETYPE`, a TypeDefOrRefOrSpec
//! coded index (tag in the low 2 bits), a compressed count and the
//! argument types. The coded-index resolver is synthetic because the
//! metadata tables themselves are private to the loader; the frontend
//! tests carry rendered names in the `#GEN` debug section, the same
//! channel `ldstr` uses for `#US` and EH lifting uses for `#EH`.

use decompilation_craft::decompilers::cil::decompile_cil;
use decompilation_craft::formats::dotnet::{
    GENERIC_TOKENS_SECTION, encode_generic_record, generic_name_for_token,
    parse_methodspec_signature, parse_type_signature,
};
use decompilation_craft::model::{Database, Function, Instruction};

/// TypeDefOrRefOrSpec coded index for (`tag`, `row`), compressed.
fn coded(tag: u32, row: u32) -> u8 {
    let value = (row << 2) | tag;
    assert!(value < 0x80, "test coded index needs the 1-byte form");
    value as u8
}

/// Synthetic coded-index resolver: TypeRef rows carry the `` `N ``
/// arity suffix real metadata carries for generic definitions.
fn resolve_coded(value: u32) -> Option<String> {
    match (value & 0x3, value >> 2) {
        (1, 5) => Some("System.Collections.Generic.List`1".to_string()),
        (1, 6) => Some("System.Collections.Generic.Dictionary`2".to_string()),
        (0, 3) => Some("App.Widget".to_string()),
        (2, 9) => Some("System.Nullable`1".to_string()),
        _ => None,
    }
}

#[test]
fn methodspec_signature_parses_generic_arguments() {
    // 0x0A, count 2, I4, STRING (the ECMA II.23.2.15 header).
    let sig = [0x0A, 2, 0x08, 0x0E];
    assert_eq!(
        parse_methodspec_signature(&sig, &resolve_coded),
        Some(vec![
            "System.Int32".to_string(),
            "System.String".to_string()
        ])
    );
    // The element-type GENERICINST marker is tolerated as the header.
    let sig = [0x15, 1, 0x08];
    assert_eq!(
        parse_methodspec_signature(&sig, &resolve_coded),
        Some(vec!["System.Int32".to_string()])
    );
}

#[test]
fn methodspec_signature_parses_generic_type_arguments() {
    // One argument: List<int> = GENERICINST CLASS <List coded> 1 I4.
    // The arity suffix on the base name is dropped.
    let sig = [0x0A, 1, 0x15, 0x12, coded(1, 5), 1, 0x08];
    assert_eq!(
        parse_methodspec_signature(&sig, &resolve_coded),
        Some(vec![
            "System.Collections.Generic.List<System.Int32>".to_string()
        ])
    );
}

#[test]
fn methodspec_signature_rejects_malformed_blobs() {
    // Count claims two arguments, one is present.
    assert_eq!(
        parse_methodspec_signature(&[0x0A, 2, 0x08], &resolve_coded),
        None
    );
    // Not a generic-instantiation header.
    assert_eq!(
        parse_methodspec_signature(&[0x08, 1, 0x08], &resolve_coded),
        None
    );
    // Zero arguments is not an instantiation.
    assert_eq!(parse_methodspec_signature(&[0x0A, 0], &resolve_coded), None);
    assert_eq!(parse_methodspec_signature(&[], &resolve_coded), None);
}

#[test]
fn type_signature_parses_nested_generic_instantiation() {
    // Dictionary<string, List<int>>.
    let sig = [
        0x15,
        0x12,
        coded(1, 6),
        2,
        0x0E, // Dictionary<`2> string, ...
        0x15,
        0x12,
        coded(1, 5),
        1,
        0x08, // ... List<int>
    ];
    assert_eq!(
        parse_type_signature(&sig, &resolve_coded),
        Some(
            "System.Collections.Generic.Dictionary<System.String, \
             System.Collections.Generic.List<System.Int32>>"
                .replace("             ", " ")
        )
    );
}

#[test]
fn type_signature_parses_class_array_and_parameter_types() {
    // CLASS TypeDef row 3.
    assert_eq!(
        parse_type_signature(&[0x12, coded(0, 3)], &resolve_coded),
        Some("App.Widget".to_string())
    );
    // VALUETYPE TypeSpec row 9, resolved through the coded index.
    assert_eq!(
        parse_type_signature(&[0x11, coded(2, 9)], &resolve_coded),
        Some("System.Nullable`1".to_string())
    );
    assert_eq!(
        parse_type_signature(&[0x1D, 0x08], &resolve_coded),
        Some("System.Int32[]".to_string())
    );
    assert_eq!(
        parse_type_signature(&[0x14, 0x08, 2, 0, 0], &resolve_coded),
        Some("System.Int32[,]".to_string())
    );
    assert_eq!(
        parse_type_signature(&[0x13, 1], &resolve_coded),
        Some("!1".to_string())
    );
    assert_eq!(
        parse_type_signature(&[0x1E, 0], &resolve_coded),
        Some("!!0".to_string())
    );
    assert_eq!(
        parse_type_signature(&[0x10, 0x08], &resolve_coded),
        Some("System.Int32&".to_string())
    );
    assert_eq!(
        parse_type_signature(&[0x0F, 0x12, coded(0, 3)], &resolve_coded),
        Some("App.Widget*".to_string())
    );
}

#[test]
fn type_signature_rejects_truncated_blobs() {
    // GENERICINST without its coded index.
    assert_eq!(parse_type_signature(&[0x15, 0x12], &resolve_coded), None);
    // GENERICINST with a non-type kind byte.
    assert_eq!(
        parse_type_signature(&[0x15, 0x08, coded(1, 5), 1, 0x08], &resolve_coded),
        None
    );
    // Unknown element type.
    assert_eq!(parse_type_signature(&[0x7F], &resolve_coded), None);
    assert_eq!(parse_type_signature(&[], &resolve_coded), None);
}

#[test]
fn generic_section_round_trips_records() {
    let mut section = Vec::new();
    encode_generic_record(&mut section, 0x2B00_0001, "App.M<int>");
    encode_generic_record(&mut section, 0x1B00_0002, "App.T<int>");
    assert_eq!(
        generic_name_for_token(&section, 0x2B00_0001),
        Some("App.M<int>".to_string())
    );
    assert_eq!(
        generic_name_for_token(&section, 0x1B00_0002),
        Some("App.T<int>".to_string())
    );
    assert_eq!(generic_name_for_token(&section, 0x2B00_0003), None);
    assert_eq!(generic_name_for_token(&section[..4], 0x2B00_0001), None);
}

const BASE: u64 = 0x1000;
const METHOD_SPEC: &str = "0x2B000001";
const TYPE_SPEC: &str = "0x1B000001";
const SELECT_INT_STRING: &str = "System.Linq.Enumerable::Select<System.Int32, System.String>";
const LIST_INT: &str = "System.Collections.Generic.List<System.Int32>";

fn db_with_generic(entries: &[(u32, &str)]) -> Database {
    let mut db = Database::new("t", "cil");
    db.isa = "cil".to_string();
    db.format = "dotnet".to_string();
    let mut section = Vec::new();
    for &(token, name) in entries {
        encode_generic_record(&mut section, token, name);
    }
    db.debug_sections
        .push((GENERIC_TOKENS_SECTION.to_string(), section));
    db
}

fn generic_db() -> Database {
    db_with_generic(&[
        (0x2B00_0001, SELECT_INT_STRING),
        (0x2B00_0002, "App.Widget::.ctor<System.Int32>"),
        (0x1B00_0001, LIST_INT),
    ])
}

fn ins(off: u64, mnemonic: &str, operands: &str) -> Instruction {
    Instruction::new(BASE + off, vec![0], mnemonic, operands)
}

fn decompile_text(db: &Database, instructions: Vec<Instruction>) -> String {
    let end = BASE + instructions.len() as u64 * 5;
    let func = Function {
        addr: BASE,
        end,
        name: "M".to_string(),
        instructions,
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

fn ret_with(prefix: Vec<Instruction>) -> Vec<Instruction> {
    let mut insns = prefix;
    let off = insns.len() as u64 * 5;
    insns.push(ins(off, "ret", ""));
    insns
}

#[test]
fn frontend_renders_generic_method_calls() {
    let text = decompile_text(&generic_db(), ret_with(vec![ins(0, "call", METHOD_SPEC)]));
    assert!(
        text.contains(
            "return System.Linq.Enumerable.Select<System.Int32, System.String>(/* ... */);"
        ),
        "{text}"
    );

    let text = decompile_text(
        &generic_db(),
        ret_with(vec![ins(0, "callvirt", METHOD_SPEC)]),
    );
    assert!(
        text.contains("System.Linq.Enumerable.Select<System.Int32, System.String>("),
        "{text}"
    );
}

#[test]
fn frontend_renders_generic_ctor_call_as_statement() {
    // A `.ctor<...>` target keeps the constructor statement shape.
    let text = decompile_text(
        &generic_db(),
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "call", "0x2B000002")]),
    );
    assert!(
        text.contains("App.Widget..ctor<System.Int32>(/* ... */);"),
        "{text}"
    );
    assert!(!text.contains("return App.Widget"), "{text}");
}

#[test]
fn frontend_renders_newobj_and_ldftn_generic_targets() {
    let text = decompile_text(
        &generic_db(),
        ret_with(vec![ins(0, "newobj", "0x2B000002")]),
    );
    assert!(
        text.contains("return new App.Widget..ctor<System.Int32>(/* ... */);"),
        "{text}"
    );

    let text = decompile_text(&generic_db(), ret_with(vec![ins(0, "ldftn", METHOD_SPEC)]));
    assert!(
        text.contains("return &System.Linq.Enumerable.Select<System.Int32, System.String>;"),
        "{text}"
    );

    let text = decompile_text(
        &generic_db(),
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "ldvirtftn", METHOD_SPEC),
        ]),
    );
    assert!(
        text.contains("return &System.Linq.Enumerable.Select<System.Int32, System.String>;"),
        "{text}"
    );
}

#[test]
fn frontend_renders_generic_type_operands() {
    let cases: Vec<(&str, Vec<Instruction>, &str)> = vec![
        (
            "castclass",
            vec![ins(0, "ldarg.0", ""), ins(5, "castclass", TYPE_SPEC)],
            "return (System.Collections.Generic.List<System.Int32>)arg_0;",
        ),
        (
            "isinst",
            vec![ins(0, "ldarg.0", ""), ins(5, "isinst", TYPE_SPEC)],
            "return (arg_0 as System.Collections.Generic.List<System.Int32>);",
        ),
        (
            "box",
            vec![ins(0, "ldc.i4.0", ""), ins(5, "box", TYPE_SPEC)],
            "return (object)(System.Collections.Generic.List<System.Int32>)0;",
        ),
        (
            "unbox.any",
            vec![ins(0, "ldarg.0", ""), ins(5, "unbox.any", TYPE_SPEC)],
            "return (System.Collections.Generic.List<System.Int32>)arg_0;",
        ),
        (
            "unbox",
            vec![ins(0, "ldarg.0", ""), ins(5, "unbox", TYPE_SPEC)],
            "return (System.Collections.Generic.List<System.Int32>)arg_0;",
        ),
        (
            "ldtoken",
            vec![ins(0, "ldtoken", TYPE_SPEC)],
            "return typeof(System.Collections.Generic.List<System.Int32>);",
        ),
        (
            "newarr",
            vec![ins(0, "ldc.i4.3", ""), ins(5, "newarr", TYPE_SPEC)],
            "return new System.Collections.Generic.List<System.Int32>[3];",
        ),
    ];
    for (op, prefix, expected) in cases {
        let text = decompile_text(&generic_db(), ret_with(prefix));
        assert!(text.contains(expected), "{op}: {text}");
    }
}

#[test]
fn frontend_keeps_raw_token_rendering_without_generic_section() {
    // No #GEN section stored at all: the pre-existing rendering stands.
    let bare = Database::new("t", "cil");
    let text = decompile_text(&bare, ret_with(vec![ins(0, "call", METHOD_SPEC)]));
    assert!(text.contains("return 0x2B000001(/* ... */);"), "{text}");

    let text = decompile_text(
        &bare,
        ret_with(vec![ins(0, "ldarg.0", ""), ins(5, "castclass", TYPE_SPEC)]),
    );
    assert!(text.contains("return (0x1B000001)arg_0;"), "{text}");

    // A section that does not carry the token changes nothing.
    let other = db_with_generic(&[(0x2B00_0009, "App.Other<int>")]);
    let text = decompile_text(&other, ret_with(vec![ins(0, "call", METHOD_SPEC)]));
    assert!(text.contains("return 0x2B000001(/* ... */);"), "{text}");
}

#[test]
fn frontend_passes_resolved_generic_names_through() {
    // The loader pre-resolves operands; a name already carrying its
    // generic arguments renders exactly as before.
    let bare = Database::new("t", "cil");
    let text = decompile_text(
        &bare,
        ret_with(vec![ins(0, "call", "System.Console.WriteLine")]),
    );
    assert!(
        text.contains("return System.Console.WriteLine(/* ... */);"),
        "{text}"
    );

    let text = decompile_text(
        &bare,
        ret_with(vec![
            ins(0, "ldarg.0", ""),
            ins(5, "castclass", "System.Func<System.Int32>"),
        ]),
    );
    assert!(
        text.contains("return (System.Func<System.Int32>)arg_0;"),
        "{text}"
    );
}
