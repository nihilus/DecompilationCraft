//! ECMA-335 exception-handling clauses: synthetic method-body parser
//! tests (`parse_eh_clauses`) and CIL frontend lifting tests through
//! the `#EH` debug section, the same channel `ldstr` uses for `#US`.
//!
//! Byte layouts below follow ECMA-335 II.25.4.5/II.25.4.6 as written by
//! System.Reflection.Metadata: the section header is always 4 bytes —
//! kind byte (bit0 EH table, bit6 fat format, bit7 more sections),
//! then the data size counting the header (1 byte small, 24-bit
//! little-endian fat). Small clauses are 12 bytes, fat clauses 24.

use decompilation_craft::decompilers::cil::decompile_cil;
use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::dotnet::{
    DotNetLoader, EH_CLAUSES_SECTION, EhClause, eh_clauses_for_section, encode_eh_record,
    parse_eh_clauses,
};
use decompilation_craft::model::{Database, Function, Instruction};

/// Fat method header (12 bytes, 3 dwords, MoreSects optional per flag)
/// + code + zero padding to the next 4-byte boundary + EH section.
fn fat_method(more_sects: bool, code: &[u8], eh_section: &[u8]) -> Vec<u8> {
    let mut flags: u16 = 3 | (3 << 12);
    if more_sects {
        flags |= 0x08;
    }
    let mut b = Vec::new();
    b.extend_from_slice(&flags.to_le_bytes()); // 0x0B 0x30 with MoreSects
    b.extend_from_slice(&8u16.to_le_bytes()); // MaxStack
    b.extend_from_slice(&(code.len() as u32).to_le_bytes()); // CodeSize
    b.extend_from_slice(&0u32.to_le_bytes()); // LocalVarSigTok
    b.extend_from_slice(code);
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    b.extend_from_slice(eh_section);
    b
}

/// (flags, try_offset, try_length, handler_offset, handler_length, token)
fn small_eh_section(clauses: &[(u16, u16, u8, u16, u8, u32)]) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(0x01); // EHTable, small format
    s.push((4 + 12 * clauses.len()) as u8); // DataSize, header included
    s.extend_from_slice(&0u16.to_le_bytes()); // reserved
    for &(flags, try_off, try_len, h_off, h_len, tok) in clauses {
        s.extend_from_slice(&flags.to_le_bytes());
        s.extend_from_slice(&try_off.to_le_bytes());
        s.push(try_len);
        s.extend_from_slice(&h_off.to_le_bytes());
        s.push(h_len);
        s.extend_from_slice(&tok.to_le_bytes());
    }
    s
}

fn fat_eh_section(clauses: &[(u32, u32, u32, u32, u32, u32)]) -> Vec<u8> {
    let mut s = Vec::new();
    s.push(0x41); // EHTable | FatFormat
    let size = 4 + 24 * clauses.len() as u32;
    s.push((size & 0xFF) as u8);
    s.extend_from_slice(&((size >> 8) as u16).to_le_bytes());
    for &(flags, try_off, try_len, h_off, h_len, tok) in clauses {
        for v in [flags, try_off, try_len, h_off, h_len, tok] {
            s.extend_from_slice(&v.to_le_bytes());
        }
    }
    s
}

// Code layout for the parser tests (contents are irrelevant there):
//   0 nop, 1 ldc.i4.0, 2 pop, 3 leave, 4 pop, 5 ldc.i4.1, 6 pop, 7 ret
const CODE8: [u8; 8] = [0x00, 0x16, 0x26, 0xDD, 0x26, 0x17, 0x26, 0x2A];

#[test]
fn small_eh_section_one_catch_clause() {
    // Header 12 B + code 8 B = 20 B (already 4-aligned, no padding);
    // section @20: kind @20, DataSize=16 @21, reserved @22..24,
    // clause @24..36: try 0..4, handler 4..7, TypeRef token 0x01000005.
    let section = small_eh_section(&[(0, 0, 4, 4, 3, 0x0100_0005)]);
    let method = fat_method(true, &CODE8, &section);
    assert_eq!(method.len(), 36);
    let clauses = parse_eh_clauses(&method);
    assert_eq!(clauses.len(), 1);
    let c = &clauses[0];
    assert!(c.is_catch());
    assert_eq!(c.try_offset, 0);
    assert_eq!(c.try_length, 4);
    assert_eq!(c.try_end(), 4);
    assert_eq!(c.handler_offset, 4);
    assert_eq!(c.handler_length, 3);
    assert_eq!(c.handler_end(), 7);
    assert_eq!(c.token_or_filter_offset, 0x0100_0005);
    assert_eq!(c.catch_type, None); // the parser has no metadata
}

#[test]
fn fat_eh_section_one_finally_clause() {
    // Same layout, fat section: DataSize = 4 + 24 = 28, clause @24..48.
    let section = fat_eh_section(&[(2, 0, 4, 4, 4, 0)]);
    let method = fat_method(true, &CODE8, &section);
    assert_eq!(method.len(), 48);
    let clauses = parse_eh_clauses(&method);
    assert_eq!(clauses.len(), 1);
    let c = &clauses[0];
    assert!(c.is_finally());
    assert_eq!((c.try_offset, c.try_length), (0, 4));
    assert_eq!((c.handler_offset, c.handler_length), (4, 4));
}

#[test]
fn eh_parser_rejects_tiny_no_moresects_and_bad_clauses() {
    // Tiny header (code_size 1, ret): cannot carry sections.
    assert!(parse_eh_clauses(&[0x06, 0x2A]).is_empty());
    // Fat header with MoreSects clear: the section bytes are ignored.
    let section = small_eh_section(&[(0, 0, 4, 4, 3, 0x0100_0005)]);
    assert!(parse_eh_clauses(&fat_method(false, &CODE8, &section)).is_empty());
    // Unknown clause flag (3 is not Exception/Filter/Finally/Fault).
    let bad_flags = small_eh_section(&[(3, 0, 4, 4, 3, 0)]);
    assert!(parse_eh_clauses(&fat_method(true, &CODE8, &bad_flags)).is_empty());
    // Handler range runs past the 8-byte code (6 + 3 > 8).
    let bad_range = small_eh_section(&[(0, 0, 4, 6, 3, 0)]);
    assert!(parse_eh_clauses(&fat_method(true, &CODE8, &bad_range)).is_empty());
    // Truncated section: DataSize reaches past the supplied bytes.
    let mut truncated = fat_method(true, &CODE8, &section);
    truncated.truncate(truncated.len() - 4);
    assert!(parse_eh_clauses(&truncated).is_empty());
}

const BASE: u64 = 0x1400_1000;

fn ins(off: u64, mnemonic: &str, operands: &str, bytes: &[u8]) -> Instruction {
    Instruction::new(BASE + off, bytes.to_vec(), mnemonic, operands)
}

fn db_with_clauses(clauses: &[EhClause]) -> Database {
    let mut db = Database::new("t", "cil");
    let mut section = Vec::new();
    encode_eh_record(&mut section, BASE, clauses);
    db.debug_sections
        .push((EH_CLAUSES_SECTION.to_string(), section));
    db
}

fn joined(lines: &[decompilation_craft::model::PseudoLine]) -> String {
    lines
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn eh_section_roundtrip() {
    let clause = EhClause {
        flags: 0,
        try_offset: 0,
        try_length: 4,
        handler_offset: 4,
        handler_length: 3,
        token_or_filter_offset: 0x0100_0005,
        catch_type: Some("System.InvalidOperationException".to_string()),
    };
    let mut section = Vec::new();
    encode_eh_record(&mut section, BASE, std::slice::from_ref(&clause));
    encode_eh_record(&mut section, BASE + 0x100, &[]);
    assert_eq!(eh_clauses_for_section(&section, BASE), vec![clause]);
    assert!(eh_clauses_for_section(&section, BASE + 0x200).is_empty());
    assert!(eh_clauses_for_section(&section[..4], BASE).is_empty());
}

#[test]
fn frontend_lifts_try_catch() {
    // 0 nop, 1 ldc.i4.0, 2 pop, 3 leave ->after, 4 pop (handler),
    // 5 ldc.i4.1, 6 pop, 7 ret. Try 0..4, handler 4..7.
    let func = Function {
        addr: BASE,
        end: BASE + 8,
        name: "M".to_string(),
        instructions: vec![
            ins(0, "nop", "", &[0x00]),
            ins(1, "ldc.i4.0", "", &[0x16]),
            ins(2, "pop", "", &[0x26]),
            ins(3, "leave", "IL_14001007", &[0xDD]),
            ins(4, "pop", "", &[0x26]),
            ins(5, "ldc.i4.1", "", &[0x17]),
            ins(6, "pop", "", &[0x26]),
            ins(7, "ret", "", &[0x2A]),
        ],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let clause = EhClause {
        flags: 0,
        try_offset: 0,
        try_length: 4,
        handler_offset: 4,
        handler_length: 3,
        token_or_filter_offset: 0x0100_0005,
        catch_type: Some("System.InvalidOperationException".to_string()),
    };
    let db = db_with_clauses(std::slice::from_ref(&clause));
    let text = joined(&decompile_cil(&db, &func));
    assert!(text.contains("  try {"), "{text}");
    assert!(
        text.contains("} catch (System.InvalidOperationException) {"),
        "{text}"
    );
    assert!(
        text.find("try {").unwrap() < text.find("catch (").unwrap(),
        "{text}"
    );
    // Body lines inside the try gain one indent level (2 -> 4 spaces).
    assert!(text.contains("    /* pop */ 0;"), "{text}");
    assert!(!text.contains("EH not structured"), "{text}");
}

#[test]
fn frontend_lifts_try_finally_and_drops_endfinally() {
    // Handler: 4 pop, 5 endfinally, 6 nop; ret at 7. Try 0..4, handler 4..7.
    let func = Function {
        addr: BASE,
        end: BASE + 8,
        name: "M".to_string(),
        instructions: vec![
            ins(0, "nop", "", &[0x00]),
            ins(1, "ldc.i4.0", "", &[0x16]),
            ins(2, "pop", "", &[0x26]),
            ins(3, "leave", "IL_14001007", &[0xDD]),
            ins(4, "pop", "", &[0x26]),
            ins(5, "endfinally", "", &[0xDC]),
            ins(6, "nop", "", &[0x00]),
            ins(7, "ret", "", &[0x2A]),
        ],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let clause = EhClause {
        flags: 2,
        try_offset: 0,
        try_length: 4,
        handler_offset: 4,
        handler_length: 3,
        token_or_filter_offset: 0,
        catch_type: None,
    };
    let db = db_with_clauses(std::slice::from_ref(&clause));
    let text = joined(&decompile_cil(&db, &func));
    assert!(text.contains("try {"), "{text}");
    assert!(text.contains("} finally {"), "{text}");
    assert!(!text.contains("endfinally"), "{text}");
}

#[test]
fn frontend_unaligned_clause_falls_back_to_goto() {
    // A 2-byte ldc.i4.s at 4..6; the clause handler starts at 5, mid-
    // instruction, so no structured lift: comment + existing goto.
    let func = Function {
        addr: BASE,
        end: BASE + 8,
        name: "M".to_string(),
        instructions: vec![
            ins(0, "nop", "", &[0x00]),
            ins(1, "ldc.i4.0", "", &[0x16]),
            ins(2, "pop", "", &[0x26]),
            ins(3, "leave", "IL_14001007", &[0xDD]),
            ins(4, "ldc.i4.s", "42", &[0x1F, 0x2A]),
            ins(6, "pop", "", &[0x26]),
            ins(7, "ret", "", &[0x2A]),
        ],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    let clause = EhClause {
        flags: 0,
        try_offset: 0,
        try_length: 4,
        handler_offset: 5,
        handler_length: 2,
        token_or_filter_offset: 0x0100_0005,
        catch_type: Some("System.Exception".to_string()),
    };
    let db = db_with_clauses(std::slice::from_ref(&clause));
    let text = joined(&decompile_cil(&db, &func));
    assert!(!text.contains("try {"), "{text}");
    assert!(
        text.contains("/* EH not structured: catch (System.Exception)"),
        "{text}"
    );
    assert!(text.contains("goto IL_14001007;"), "{text}");
}

#[test]
fn minimal_dotnet_fixture_has_no_eh_section() {
    // Integration check against the synthetic fixture in /tmp/opencode
    // (built by make_dotnet_fixture.py): its only method is a tiny
    // header + ret at file offset 0x200, so nothing lifts. Skips when
    // the fixture is absent.
    let Ok(bytes) = std::fs::read("/tmp/opencode/minimal-dotnet.exe") else {
        return;
    };
    if bytes.len() < 0x202 {
        return;
    }
    assert_eq!(bytes[0x200], 0x06);
    assert_eq!(bytes[0x201], 0x2A);
    assert!(parse_eh_clauses(&bytes[0x200..]).is_empty());
    let db = DotNetLoader
        .load(&bytes, None)
        .expect("fixture loads through DotNetLoader");
    assert!(!db.functions.is_empty());
    for f in &db.functions {
        assert!(
            f.pseudo.iter().all(|l| !l.text.contains("try {")),
            "{}",
            f.name
        );
    }
}
