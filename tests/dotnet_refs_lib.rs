//! AssemblyRef surfacing in `src/formats/dotnet.rs`, exercised through
//! the public row parser and the resolved-reference summary.
//!
//! Row layout verified against ECMA-335 II.22.21 (table 0x23) and the
//! loader's own `table_row_size(0x23)`: `MajorVersion`, `MinorVersion`,
//! `BuildNumber`, `RevisionNumber` (u16 each), `Flags` (u32),
//! `PublicKeyOrToken` (blob index), `Name`, `Culture` (string indexes),
//! `HashValue` (blob index) — `2+2+2+2+4+b+s+s+b`, i.e. 20 bytes with
//! narrow heap indexes and 28 with both heaps wide. The row has no
//! coded or simple table index, so only the heap widths matter.
//!
//! `PublicKeyOrToken` normally stores the already-derived 8-byte
//! public key token, so token hex is surfaced only for an 8-byte blob;
//! a longer blob is a full public key (its token derives from its
//! SHA-1 hash, not from a slice of the key) and is reported by size.
//! Assembly names are identities, not symbols: the loader surfaces
//! them only in the `[dotnet] references:` message, with no
//! `Database::imports` entries (see `assembly_reference_summary`).

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::dotnet::{
    AssemblyRefRow, AssemblyReference, DotNetLoader, MAX_ASSEMBLYREF_SUMMARY,
    assembly_reference_summary, heap_string, parse_assemblyref_row,
};

fn heap_with(texts: &[&str]) -> (Vec<u8>, Vec<u32>) {
    let mut heap = vec![0u8];
    let mut offs = Vec::new();
    for text in texts {
        offs.push(heap.len() as u32);
        heap.extend(text.as_bytes());
        heap.push(0);
    }
    (heap, offs)
}

fn push_idx(row: &mut Vec<u8>, value: u32, wide: bool) {
    if wide {
        row.extend(value.to_le_bytes());
    } else {
        row.extend((value as u16).to_le_bytes());
    }
}

/// Versions 8.0.0.0, flags 1, then (pubkey, name, culture, hash) with
/// per-column widths (`blob_wide`, `strings_wide`, `blob_wide` again).
fn build_row(
    pubkey: u32,
    name_idx: u32,
    culture_idx: u32,
    hash: u32,
    strings_wide: bool,
    blob_wide: bool,
) -> Vec<u8> {
    let mut row = Vec::new();
    for part in [8u16, 0, 0, 0] {
        row.extend(part.to_le_bytes());
    }
    row.extend(1u32.to_le_bytes());
    push_idx(&mut row, pubkey, blob_wide);
    push_idx(&mut row, name_idx, strings_wide);
    push_idx(&mut row, culture_idx, strings_wide);
    push_idx(&mut row, hash, blob_wide);
    row
}

#[test]
fn parse_assemblyref_row_narrow_columns() {
    let (heap, offs) = heap_with(&["System.Private.CoreLib", "en-US"]);
    let row_bytes = build_row(5, offs[0], offs[1], 9, false, false);
    // 12 fixed bytes + four narrow heap indexes.
    assert_eq!(row_bytes.len(), 20);
    let row = parse_assemblyref_row(&row_bytes, false, false).expect("narrow row parses");
    assert_eq!(
        row,
        AssemblyRefRow {
            major_version: 8,
            minor_version: 0,
            build_number: 0,
            revision_number: 0,
            flags: 1,
            public_key_or_token: 5,
            name: offs[0],
            culture: offs[1],
            hash_value: 9,
        }
    );
    assert_eq!(heap_string(&heap, row.name), "System.Private.CoreLib");
    assert_eq!(heap_string(&heap, row.culture), "en-US");
}

#[test]
fn parse_assemblyref_row_wide_columns() {
    let (heap, offs) = heap_with(&["System.Runtime", ""]);
    // Wide indexes carry values past u16 range in the blob columns.
    let row_bytes = build_row(70_000, offs[0], 0, 80_001, true, true);
    assert_eq!(row_bytes.len(), 28);
    let row = parse_assemblyref_row(&row_bytes, true, true).expect("wide row parses");
    assert_eq!(row.public_key_or_token, 70_000);
    assert_eq!(row.name, offs[0]);
    assert_eq!(row.culture, 0);
    assert_eq!(row.hash_value, 80_001);
    assert_eq!(heap_string(&heap, row.name), "System.Runtime");
    assert_eq!(heap_string(&heap, row.culture), "");
}

#[test]
fn parse_assemblyref_row_mixed_heap_widths() {
    let (_heap, offs) = heap_with(&["A", "B"]);
    // Strings wide, blob narrow: 12 + 2 + 4 + 4 + 2.
    let row_bytes = build_row(5, offs[0], offs[1], 9, true, false);
    assert_eq!(row_bytes.len(), 24);
    let row = parse_assemblyref_row(&row_bytes, true, false).expect("mixed row parses");
    assert_eq!(row.public_key_or_token, 5);
    assert_eq!(row.name, offs[0]);
    assert_eq!(row.culture, offs[1]);
    assert_eq!(row.hash_value, 9);
    // Blob wide, strings narrow: the u32 pubkey index shifts the rest.
    let row_bytes = build_row(70_000, offs[0], offs[1], 9, false, true);
    assert_eq!(row_bytes.len(), 24);
    let row = parse_assemblyref_row(&row_bytes, false, true).expect("mixed row parses");
    assert_eq!(row.public_key_or_token, 70_000);
    assert_eq!(row.name, offs[0]);
    assert_eq!(row.culture, offs[1]);
    assert_eq!(row.hash_value, 9);
}

#[test]
fn parse_assemblyref_row_rejects_truncated_rows() {
    assert_eq!(parse_assemblyref_row(&[], false, false), None);
    // Versions and flags present, index columns missing.
    assert_eq!(parse_assemblyref_row(&[0u8; 12], false, false), None);
    let mut row = build_row(5, 1, 0, 9, false, false);
    row.truncate(row.len() - 1);
    assert_eq!(parse_assemblyref_row(&row, false, false), None);
    // A wide hash column cut short.
    let mut row = build_row(5, 1, 0, 9, true, true);
    row.truncate(row.len() - 2);
    assert_eq!(parse_assemblyref_row(&row, true, true), None);
}

fn reference(name: &str) -> AssemblyReference {
    AssemblyReference {
        row: 1,
        name: name.to_string(),
        ..AssemblyReference::default()
    }
}

#[test]
fn describe_shows_version_culture_and_stored_token() {
    let mut corelib = reference("System.Private.CoreLib");
    corelib.major_version = 8;
    // The stored 8-byte token of the .NET reference assemblies.
    corelib.public_key_or_token = vec![0xb7, 0x7a, 0x5c, 0x56, 0x19, 0x34, 0xe0, 0x89];
    assert_eq!(
        corelib.public_key_token_hex().as_deref(),
        Some("b77a5c561934e089")
    );
    assert_eq!(corelib.version(), "8.0.0.0");
    assert_eq!(
        corelib.describe(),
        "System.Private.CoreLib 8.0.0.0 (token b77a5c561934e089)"
    );

    // All-zero version is omitted; a non-empty culture is shown.
    let mut localized = reference("System.Runtime");
    localized.culture = "en-US".to_string();
    assert_eq!(localized.describe(), "System.Runtime [en-US]");
}

#[test]
fn describe_does_not_slice_a_token_from_a_full_public_key() {
    let mut keyed = reference("FullKey.Lib");
    keyed.public_key_or_token = vec![0xAA; 160];
    assert_eq!(keyed.public_key_token_hex(), None);
    assert_eq!(keyed.describe(), "FullKey.Lib (pubkey 160B)");

    // Short blobs are not tokens either; an unresolved name falls
    // back to its row number.
    let mut short = AssemblyReference::default();
    short.row = 3;
    short.public_key_or_token = vec![1, 2, 3, 4, 5];
    assert_eq!(short.public_key_token_hex(), None);
    assert_eq!(short.describe(), "assemblyref_3 (pubkey 5B)");
}

#[test]
fn summary_names_at_most_32_and_counts_the_rest() {
    assert_eq!(assembly_reference_summary(&[]), None);
    assert_eq!(
        assembly_reference_summary(&[reference("A"), reference("B")]).as_deref(),
        Some("[dotnet] references: A, B")
    );

    assert_eq!(MAX_ASSEMBLYREF_SUMMARY, 32);
    let refs: Vec<AssemblyReference> = (1..=35).map(|i| reference(&format!("Ref{i:02}"))).collect();
    let summary = assembly_reference_summary(&refs).expect("summary present");
    assert!(
        summary.starts_with("[dotnet] references: Ref01, Ref02"),
        "{summary}"
    );
    assert!(summary.contains("Ref32"), "{summary}");
    assert!(!summary.contains("Ref33"), "{summary}");
    assert!(summary.ends_with(" (+3 more)"), "{summary}");
}

#[test]
fn fixture_without_assemblyref_yields_no_references_message() {
    // Integration check against the synthetic fixture in /tmp/opencode
    // (built by make_dotnet_fixture.py): its #~ stream declares only
    // the MethodDef table, so loading must succeed with no references
    // summary. Skips (no crash either way) when the fixture is absent.
    let Ok(bytes) = std::fs::read("/tmp/opencode/minimal-dotnet.exe") else {
        return;
    };
    let db = DotNetLoader
        .load(&bytes, None)
        .expect("fixture loads through DotNetLoader");
    assert!(
        !db.functions.is_empty(),
        "fixture sanity: its one method is present"
    );
    assert!(
        db.load_messages
            .iter()
            .all(|m| !m.contains("[dotnet] references:")),
        "{:?}",
        db.load_messages
    );
    assert!(db.imports.is_empty(), "{:?}", db.imports);
}
