//! ECMA-335 method-local signatures: signature-blob parser tests
//! (`parse_local_sig`, the `0x07` `LOCAL_SIG` header of II.23.2.13)
//! and CIL frontend declaration tests through the `#LOCALS` debug
//! section, the same channel EH lifting uses for `#EH`. The loader
//! side (`StandAloneSig` table `0x11` rows, keyed by function
//! address) is exercised via the section round-trip; the coded-index
//! resolver is synthetic because the metadata tables themselves are
//! private to the loader.

use decompilation_craft::decompilers::cil::decompile_cil;
use decompilation_craft::formats::dotnet::{
    LOCAL_TYPES_SECTION, encode_local_record, local_types_for_section, local_var_sig_token,
    parse_local_sig,
};
use decompilation_craft::model::{Database, Function, Instruction};

/// TypeDefOrRefOrSpec coded index for (`tag`, `row`), compressed.
fn coded(tag: u32, row: u32) -> u8 {
    let value = (row << 2) | tag;
    assert!(value < 0x80, "test coded index needs the 1-byte form");
    value as u8
}

/// Synthetic coded-index resolver (see `parse_local_sig`).
fn resolve_coded(value: u32) -> Option<String> {
    match (value & 0x3, value >> 2) {
        (1, 5) => Some("App.Widget".to_string()), // CLASS TypeRef row 5
        (0, 3) => Some("App.Gadget".to_string()), // VALUETYPE TypeDef row 3
        (1, 6) => Some("System.Collections.Generic.List`1".to_string()),
        _ => None,
    }
}

#[test]
fn local_sig_parses_hand_built_blob() {
    // LOCAL_SIG, count 3, I4, STRING, CLASS TypeRef row 5.
    let sig = [0x07, 3, 0x08, 0x0E, 0x12, coded(1, 5)];
    assert_eq!(
        parse_local_sig(&sig, &resolve_coded),
        vec![
            "System.Int32".to_string(),
            "System.String".to_string(),
            "App.Widget".to_string(),
        ]
    );
}

#[test]
fn local_sig_parses_compound_types() {
    // Count 4: VALUETYPE TypeDef row 3, SZARRAY I4, GENERICINST
    // CLASS List`1 <I4>, PINNED Double (the modifier is skipped).
    let sig = [
        0x07,
        4,
        0x11,
        coded(0, 3),
        0x1D,
        0x08,
        0x15,
        0x12,
        coded(1, 6),
        1,
        0x08,
        0x45,
        0x0D,
    ];
    assert_eq!(
        parse_local_sig(&sig, &resolve_coded),
        vec![
            "App.Gadget".to_string(),
            "System.Int32[]".to_string(),
            "System.Collections.Generic.List<System.Int32>".to_string(),
            "System.Double".to_string(),
        ]
    );
}

#[test]
fn local_sig_count_uses_compressed_encoding() {
    // Count 130 in the two-byte compressed form, then 130 I4s.
    let mut sig = vec![0x07, 0x80, 0x82];
    sig.extend_from_slice(&[0x08; 130]);
    let types = parse_local_sig(&sig, &resolve_coded);
    assert_eq!(types.len(), 130);
    assert!(types.iter().all(|t| t == "System.Int32"), "{types:?}");
}

#[test]
fn local_sig_rejects_malformed_blobs() {
    // Empty blob, and a blob whose header is I4 rather than LOCAL_SIG.
    assert!(parse_local_sig(&[], &resolve_coded).is_empty());
    assert!(parse_local_sig(&[0x08, 1, 0x08], &resolve_coded).is_empty());
    // Header with no count, and a count of two with one type present.
    assert!(parse_local_sig(&[0x07], &resolve_coded).is_empty());
    assert!(parse_local_sig(&[0x07, 2, 0x08], &resolve_coded).is_empty());
    // Unknown element type, and a coded index the resolver rejects.
    assert!(parse_local_sig(&[0x07, 1, 0x7F], &resolve_coded).is_empty());
    assert!(parse_local_sig(&[0x07, 1, 0x12, coded(1, 9)], &resolve_coded).is_empty());
    // A well-formed zero count parses to no locals.
    assert!(parse_local_sig(&[0x07, 0], &resolve_coded).is_empty());
}

#[test]
fn local_var_sig_token_comes_from_the_fat_header_only() {
    // Tiny header (code size 1, ret): no localVarSigTok field.
    assert_eq!(local_var_sig_token(&[0x06, 0x2A]), 0);
    assert_eq!(local_var_sig_token(&[]), 0);

    // Fat header: flags, MaxStack, CodeSize, LocalVarSigTok, code.
    let mut fat = Vec::new();
    fat.extend_from_slice(&(3u16 | (3 << 12)).to_le_bytes());
    fat.extend_from_slice(&8u16.to_le_bytes());
    fat.extend_from_slice(&1u32.to_le_bytes());
    fat.extend_from_slice(&0x1100_0001u32.to_le_bytes()); // StandAloneSig row 1
    fat.push(0x2A);
    assert_eq!(local_var_sig_token(&fat), 0x1100_0001);
    // Truncated before the token field: no token.
    assert_eq!(local_var_sig_token(&fat[..6]), 0);
}

const BASE: u64 = 0x1400_2000;

#[test]
fn locals_section_round_trips_records() {
    let mut section = Vec::new();
    encode_local_record(
        &mut section,
        BASE,
        &["System.Int32".to_string(), "System.String".to_string()],
    );
    encode_local_record(&mut section, BASE + 0x100, &["System.Boolean".to_string()]);
    assert_eq!(
        local_types_for_section(&section, BASE),
        vec!["System.Int32".to_string(), "System.String".to_string()]
    );
    assert_eq!(
        local_types_for_section(&section, BASE + 0x100),
        vec!["System.Boolean".to_string()]
    );
    assert!(local_types_for_section(&section, BASE + 0x200).is_empty());
    assert!(local_types_for_section(&section[..4], BASE).is_empty());
    // Empty type lists store nothing.
    let mut empty = Vec::new();
    encode_local_record(&mut empty, BASE, &[]);
    assert!(empty.is_empty());
}

fn ins(off: u64, mnemonic: &str, operands: &str, bytes: &[u8]) -> Instruction {
    Instruction::new(BASE + off, bytes.to_vec(), mnemonic, operands)
}

fn db_with_locals(func_addr: u64, types: &[&str]) -> Database {
    let mut db = Database::new("t", "cil");
    let mut section = Vec::new();
    encode_local_record(
        &mut section,
        func_addr,
        &types.iter().map(|t| t.to_string()).collect::<Vec<_>>(),
    );
    db.debug_sections
        .push((LOCAL_TYPES_SECTION.to_string(), section));
    db
}

/// ldc.i4.0; stloc.0; ldloc.1; stloc.1; ret — touches V_0 and V_1.
fn locals_func() -> Function {
    Function {
        addr: BASE,
        end: BASE + 5,
        name: "M".to_string(),
        instructions: vec![
            ins(0, "ldc.i4.0", "", &[0x16]),
            ins(1, "stloc.0", "", &[0x1A]),
            ins(2, "ldloc.1", "", &[0x18]),
            ins(3, "stloc.1", "", &[0x1B]),
            ins(4, "ret", "", &[0x2A]),
        ],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn joined(lines: &[decompilation_craft::model::PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn frontend_types_local_declarations_from_the_signature() {
    // The signature declares a third local the instructions never
    // touch; like the swept locals it keeps its `V_<n>` name and
    // gains its signed type instead of the plain `object` default.
    let db = db_with_locals(BASE, &["System.Int32", "System.String", "App.Widget"]);
    let text = joined(&decompile_cil(&db, &locals_func()));
    assert!(text.contains("System.Int32 V_0;"), "{text}");
    assert!(text.contains("System.String V_1;"), "{text}");
    assert!(text.contains("App.Widget V_2;"), "{text}");
    assert!(text.contains("V_0 = 0;"), "{text}");
    assert!(!text.contains("object V_"), "{text}");
}

#[test]
fn frontend_keeps_object_declarations_without_a_signature() {
    // No #LOCALS section (the tiny-header case): the pre-existing
    // declarations stand, with no signature-only locals added.
    let db = Database::new("t", "cil");
    let text = joined(&decompile_cil(&db, &locals_func()));
    assert!(text.contains("object V_0 = null;"), "{text}");
    assert!(text.contains("object V_1 = null;"), "{text}");
    assert!(!text.contains("V_2"), "{text}");
}

#[test]
fn frontend_ignores_locals_signed_for_another_function() {
    let db = db_with_locals(BASE + 0x100, &["System.Int32", "System.String"]);
    let text = joined(&decompile_cil(&db, &locals_func()));
    assert!(text.contains("object V_0 = null;"), "{text}");
    assert!(!text.contains("System.Int32 V_0"), "{text}");
}
