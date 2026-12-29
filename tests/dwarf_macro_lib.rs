//! Library tests for the `.debug_macro` parser in
//! `src/symbols/dwarf.rs`, exercised through the public
//! `decompilation_craft::symbols::dwarf` API on synthetic section
//! bytes (no ELF needed: the parser takes section slices).
//!
//! Synthetic units follow DWARF5 6.3.1 (version u16, flags *u8*:
//! bit 0 offset size, bit 1 debug_line_offset present, bit 2
//! opcode-operands table present) and Table 7.28 opcodes. The GNU
//! variant is header version 4 with the same layout.

use decompilation_craft::symbols::dwarf::{MacroDef, macro_load_messages, parse_debug_macro};

fn unit(version: u16, flags: u8, header_extra: &[u8], body: &[u8]) -> Vec<u8> {
    let mut sec = Vec::new();
    sec.extend_from_slice(&version.to_le_bytes());
    sec.push(flags);
    sec.extend_from_slice(header_extra);
    sec.extend_from_slice(body);
    sec
}

fn define(line: u8, text: &str) -> Vec<u8> {
    let mut v = vec![0x01, line];
    v.extend_from_slice(text.as_bytes());
    v.push(0);
    v
}

#[test]
fn parses_dwarf5_define_undef_and_file_tracking() {
    let mut strtab = vec![0u8];
    let baz_off = strtab.len() as u32;
    strtab.extend_from_slice(b"BAZ 42\0");

    let mut body = Vec::new();
    body.extend([0x03, 0, 1]); // DW_MACRO_start_file: line 0, file 1
    body.extend(define(12, "FOO 5"));
    body.extend(define(13, "BAR(x) (x+1)"));
    body.push(0x05); // DW_MACRO_define_strp
    body.push(14);
    body.extend_from_slice(&baz_off.to_le_bytes());
    body.extend([0x02, 15]); // DW_MACRO_undef
    body.extend_from_slice(b"FOO\0");
    body.extend(define(16, "FOO 7"));
    body.push(0x04); // DW_MACRO_end_file
    body.extend(define(17, "OUT 1"));
    body.push(0);
    let sec = unit(5, 0x02, &0u32.to_le_bytes(), &body);

    assert_eq!(
        parse_debug_macro(&sec, &strtab, false),
        vec![
            MacroDef {
                name: "BAR".to_string(),
                value: "(x) (x+1)".to_string(),
                line: 13,
                file: 1,
            },
            MacroDef {
                name: "BAZ".to_string(),
                value: "42".to_string(),
                line: 14,
                file: 1,
            },
            MacroDef {
                name: "FOO".to_string(),
                value: "7".to_string(),
                line: 16,
                file: 1,
            },
            MacroDef {
                name: "OUT".to_string(),
                value: "1".to_string(),
                line: 17,
                file: 0,
            },
        ]
    );
}

#[test]
fn gnu_v4_imports_replay_and_self_import_is_guarded() {
    let mut strtab = vec![0u8];
    let b_off = strtab.len() as u32;
    strtab.extend_from_slice(b"B 2\0");
    let a_off = strtab.len() as u32;
    strtab.extend_from_slice(b"A\0");

    // Imported unit: define_strp "B 2", undef_strp "A".
    let mut imported_body = Vec::new();
    imported_body.push(0x05);
    imported_body.push(0);
    imported_body.extend_from_slice(&b_off.to_le_bytes());
    imported_body.push(0x06);
    imported_body.push(0);
    imported_body.extend_from_slice(&a_off.to_le_bytes());
    imported_body.push(0);
    let imported = unit(4, 0, &[], &imported_body);

    // The main unit is a fixed size: its import operand is a 4-byte
    // offset whose value is the main unit's own length.
    let mut body = Vec::new();
    body.extend([0x03, 0, 2]); // start_file: line 0, file 2
    body.extend(define(1, "A 1"));
    body.push(0x07); // DW_MACRO_import (GNU transparent_include)
    body.extend_from_slice(&0u32.to_le_bytes()); // patched below
    body.push(0x07); // import of offset 0: this unit itself
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend(define(2, "B 99"));
    body.extend(define(3, "C 3"));
    body.push(0x04);
    body.push(0);
    let mut sec = unit(4, 0, &[], &body);
    let imported_off = sec.len() as u32;
    sec[3 + 3 + 6 + 1..3 + 3 + 6 + 5].copy_from_slice(&imported_off.to_le_bytes());
    sec.extend_from_slice(&imported);

    // "B 99" (after the import) must win: the sequential scan skips
    // the already-imported unit instead of re-applying "B 2".
    assert_eq!(
        parse_debug_macro(&sec, &strtab, false),
        vec![
            MacroDef {
                name: "B".to_string(),
                value: "99".to_string(),
                line: 2,
                file: 2,
            },
            MacroDef {
                name: "C".to_string(),
                value: "3".to_string(),
                line: 3,
                file: 2,
            },
        ]
    );
}

#[test]
fn dwarf64_header_flag_selects_8_byte_offsets() {
    let mut strtab = vec![0u8];
    let wide_off = strtab.len() as u64;
    strtab.extend_from_slice(b"WIDE 1\0");

    let mut body = Vec::new();
    body.push(0x05); // DW_MACRO_define_strp, 8-byte offset
    body.push(3);
    body.extend_from_slice(&wide_off.to_le_bytes());
    body.extend(define(4, "NARROW"));
    body.push(0);
    let sec = unit(5, 0x01, &[], &body);

    assert_eq!(
        parse_debug_macro(&sec, &strtab, true),
        vec![
            MacroDef {
                name: "WIDE".to_string(),
                value: "1".to_string(),
                line: 3,
                file: 0,
            },
            MacroDef {
                name: "NARROW".to_string(),
                value: String::new(),
                line: 4,
                file: 0,
            },
        ]
    );
}

#[test]
fn vendor_opcode_is_skipped_via_operands_table() {
    // flags 0x06: debug_line_offset present (bit 1) and
    // opcode-operands table present (bit 2): opcode 0xe0 with
    // operands (DW_FORM_data1, DW_FORM_udata).
    let mut header_extra = 0u32.to_le_bytes().to_vec();
    header_extra.extend([1, 0xe0, 2, 0x0b, 0x0f]);

    let mut body = Vec::new();
    body.extend(define(1, "A 1"));
    body.extend([0xe0, 0xaa, 0xac, 0x02]); // vendor op: data1 + uleb 300
    body.extend(define(2, "B 2"));
    body.push(0);
    let sec = unit(5, 0x06, &header_extra, &body);

    let got = parse_debug_macro(&sec, &[], false);
    assert_eq!(
        got.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
        ["A", "B"]
    );

    // An opcode with no table entry ends the unit; definitions
    // collected before it survive.
    let mut body = Vec::new();
    body.extend(define(1, "A 1"));
    body.push(0x40);
    body.extend(define(2, "B 2"));
    body.push(0);
    let sec = unit(5, 0, &[], &body);
    let got = parse_debug_macro(&sec, &[], false);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].name, "A");
}

#[test]
fn malformed_sections_yield_short_results_not_panics() {
    assert!(parse_debug_macro(&[], &[], false).is_empty());
    assert!(parse_debug_macro(&unit(99, 0, &[], &[0]), &[], false).is_empty());

    // Truncated strp offset after a good define.
    let mut body = define(1, "OK 1");
    body.extend([0x05, 1, 0]);
    let sec = unit(5, 0, &[], &body);
    let got = parse_debug_macro(&sec, &[], false);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].name, "OK");

    // Unterminated define string: the define is not applied.
    let mut body = vec![0x01, 1];
    body.extend_from_slice(b"NOPE");
    let sec = unit(5, 0, &[], &body);
    assert!(parse_debug_macro(&sec, &[], false).is_empty());
}

#[test]
fn load_messages_are_capped_at_64_definitions() {
    let macros: Vec<MacroDef> = (0..70)
        .map(|i| MacroDef {
            name: format!("M{i}"),
            value: i.to_string(),
            line: 0,
            file: 0,
        })
        .collect();
    let msgs = macro_load_messages(&macros);
    assert_eq!(msgs.len(), 65);
    assert!(msgs[0].contains("70 macro"));
    assert_eq!(msgs[1], "[DWARF] macro M0=0");
    assert_eq!(msgs[64], "[DWARF] macro M63=63");
    assert!(!msgs.iter().any(|m| m.contains("M64")));

    assert_eq!(
        macro_load_messages(&[]),
        vec!["[DWARF] debug_macro: 0 macro(s)".to_string()]
    );
}
