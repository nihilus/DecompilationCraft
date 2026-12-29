//! ImplMap (P/Invoke) surfacing in `src/formats/dotnet.rs`, exercised
//! through the public row parser and flag decoder.
//!
//! Coded-index facts verified against ECMA-335 II.24.2.6 and
//! dotnet/runtime `CodedIndex.cs` (not the guesses one might make):
//! `MemberForwarded` has 1 tag bit — Field = 0, MethodDef = 1 (there
//! is no MethodSpec in it) — and `ImportScope` is not coded at all but
//! a simple index into the ModuleRef table (0x1A). The row is
//! `MappingFlags` u16, `MemberForwarded`, `ImportName` (#Strings),
//! `ImportScope` (II.22.22); `MappingFlags` bits are `PInvokeAttributes`
//! (II.23.1.8).
//!
//! No synthetic PE/CLR stream is assembled here (as in
//! `dotnet_ldstr_lib.rs`): rows are hand-built with narrow and wide
//! index columns, resolution against a `#Strings` heap is checked via
//! `heap_string`, and the loader end of the contract is covered by the
//! `/tmp/opencode/minimal-dotnet.exe` fixture, which has no ImplMap
//! table and must therefore yield no P/Invoke messages or imports.

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::dotnet::{
    DotNetLoader, ImplMapRow, PinvokeImport, heap_string, parse_implmap_row,
    pinvoke_flags_description,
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

fn build_row(
    flags: u16,
    member: u32,
    name_idx: u32,
    scope: u32,
    wide: (bool, bool, bool),
) -> Vec<u8> {
    let mut row = flags.to_le_bytes().to_vec();
    push_idx(&mut row, member, wide.0);
    push_idx(&mut row, name_idx, wide.1);
    push_idx(&mut row, scope, wide.2);
    row
}

#[test]
fn parse_implmap_row_narrow_columns() {
    let (heap, offs) = heap_with(&["CreateFileW", "kernel32.dll"]);
    // NoMangle | CharSetUnicode | SupportsLastError | CallConvStdcall.
    let flags = 0x0001 | 0x0004 | 0x0040 | 0x0300;
    // MemberForwarded: MethodDef row 3, tag 1 -> (3 << 1) | 1.
    let row_bytes = build_row(flags, (3 << 1) | 1, offs[0], 1, (false, false, false));
    let row = parse_implmap_row(&row_bytes, false, false, false).expect("narrow row parses");
    assert_eq!(
        row,
        ImplMapRow {
            mapping_flags: flags,
            member_forwarded: 7,
            import_name: offs[0],
            import_scope: 1,
        }
    );
    assert_eq!(row.member_row(), 3);
    assert!(row.member_is_method());
    assert_eq!(heap_string(&heap, row.import_name), "CreateFileW");
    assert_eq!(
        pinvoke_flags_description(row.mapping_flags),
        "NoMangle, CharSetUnicode, SupportsLastError, CallConvStdcall"
    );
}

#[test]
fn parse_implmap_row_wide_columns() {
    let (heap, offs) = heap_with(&["CreateFileW", "kernel32.dll"]);
    // Wide MemberForwarded can carry a row past u16 range; the other
    // two columns are encoded wide here as well.
    let member = (70_000 << 1) | 1;
    let row_bytes = build_row(0x0200, member, offs[0], 2, (true, true, true));
    let row = parse_implmap_row(&row_bytes, true, true, true).expect("wide row parses");
    assert_eq!(row.member_forwarded, member);
    assert_eq!(row.member_row(), 70_000);
    assert!(row.member_is_method());
    assert_eq!(heap_string(&heap, row.import_name), "CreateFileW");
    assert_eq!(row.import_scope, 2);
}

#[test]
fn parse_implmap_row_rejects_truncated_rows() {
    assert_eq!(parse_implmap_row(&[], false, false, false), None);
    assert_eq!(
        parse_implmap_row(&[0x01, 0x00, 0x07], false, false, false),
        None,
        "flags plus a partial coded index is not a row"
    );
    // A wide scope column cut short after the name column.
    let mut row = build_row(0, 1, 1, 1, (false, false, true));
    row.truncate(row.len() - 2);
    assert_eq!(parse_implmap_row(&row, false, false, true), None);
}

#[test]
fn member_forwarded_field_tag_is_not_a_method() {
    // Field tag 0: (5 << 1) | 0 names Field row 5.
    let row_bytes = build_row(0, 5 << 1, 0, 0, (false, false, false));
    let row = parse_implmap_row(&row_bytes, false, false, false).expect("field row parses");
    assert_eq!(row.member_row(), 5);
    assert!(!row.member_is_method());
}

#[test]
fn pinvoke_flags_description_names_each_field() {
    assert_eq!(pinvoke_flags_description(0), "CharSetNotSpec");
    let flags = 0x0002 // CharSetAnsi
        | 0x0010 // BestFitEnabled
        | 0x0200 // CallConvCdecl
        | 0x1000; // ThrowOnUnmappableCharEnabled
    assert_eq!(
        pinvoke_flags_description(flags),
        "CharSetAnsi, BestFitEnabled, CallConvCdecl, ThrowOnUnmappableCharEnabled"
    );
    assert_eq!(
        pinvoke_flags_description(0x0006 | 0x0400 | 0x0020 | 0x2000),
        "CharSetAuto, BestFitDisabled, CallConvThiscall, ThrowOnUnmappableCharDisabled"
    );
    // Calling-convention value with no ECMA name renders as hex.
    assert!(pinvoke_flags_description(0x0600).contains("CallConv0x0600"));
}

fn resolved() -> PinvokeImport {
    PinvokeImport {
        mapping_flags: 0x0001 | 0x0004 | 0x0040 | 0x0300,
        member_row: 3,
        member_is_method: true,
        method_name: "Native.File.CreateFileW".to_string(),
        import_name: "CreateFileW".to_string(),
        module_name: "kernel32.dll".to_string(),
        module_ref_row: 1,
    }
}

#[test]
fn pinvoke_line_and_import_name_include_module() {
    let imp = resolved();
    assert_eq!(imp.effective_import_name(), "CreateFileW");
    assert_eq!(imp.import_display_name(), "kernel32.dll!CreateFileW");
    assert_eq!(
        imp.line(),
        "[dotnet] P/Invoke: Native.File.CreateFileW -> kernel32.dll!CreateFileW \
         (NoMangle, CharSetUnicode, SupportsLastError, CallConvStdcall)"
    );
}

#[test]
fn pinvoke_falls_back_to_method_name_when_import_name_empty() {
    let mut imp = resolved();
    imp.import_name = String::new();
    assert_eq!(imp.effective_import_name(), "CreateFileW");

    imp.module_name = String::new();
    assert_eq!(imp.import_display_name(), "CreateFileW");

    imp.method_name = String::new();
    // Nothing resolved at all: the member row is the last resort.
    assert_eq!(imp.effective_import_name(), "member_3");
    assert!(imp.line().contains("member_3 -> member_3"));
}

#[test]
fn fixture_without_implmap_yields_no_pinvokes() {
    // Integration check against the synthetic fixture in /tmp/opencode
    // (built by make_dotnet_fixture.py): its #~ stream declares only
    // the MethodDef table, so no P/Invoke may surface. Skips when the
    // fixture is absent.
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
        db.load_messages.iter().all(|m| !m.contains("P/Invoke")),
        "{:?}",
        db.load_messages
    );
    assert!(db.imports.is_empty(), "{:?}", db.imports);
}
