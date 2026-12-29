//! Library tests for `.debug_pubnames`/`.debug_pubtypes` parsing and
//! `DW_AT_producer` identification in `src/symbols/dwarf.rs`, on
//! synthetic section bytes through the public
//! `decompilation_craft::symbols::dwarf` API (no ELF needed).

use decompilation_craft::symbols::dwarf::{
    apply_dwarf_producer, dwarf_producer, parse, parse_pubnames,
};

/// One `.debug_pubnames` unit: version 2, `info_offset` (the CU's
/// offset in `.debug_info`), info_length, `(die_offset, name)` entries
/// with CU-relative offsets, zero terminator.
fn pub_unit(dwarf64: bool, info_offset: u64, entries: &[(u64, &str)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&2u16.to_le_bytes());
    let write_off = |body: &mut Vec<u8>, v: u64| {
        if dwarf64 {
            body.extend_from_slice(&v.to_le_bytes());
        } else {
            body.extend_from_slice(&(v as u32).to_le_bytes());
        }
    };
    write_off(&mut body, info_offset);
    write_off(&mut body, 0x7b); // debug_info_length (value unused)
    for (off, name) in entries {
        write_off(&mut body, *off);
        body.extend_from_slice(name.as_bytes());
        body.push(0);
    }
    write_off(&mut body, 0); // terminator
    let mut unit = Vec::new();
    if dwarf64 {
        unit.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        unit.extend_from_slice(&(body.len() as u64).to_le_bytes());
    } else {
        unit.extend_from_slice(&(body.len() as u32).to_le_bytes());
    }
    unit.extend_from_slice(&body);
    unit
}

#[test]
fn parses_synthetic_pubnames_32_and_64() {
    let entries = [(0x2d, "main"), (0x52, "helper")];
    let expect: Vec<(String, u64)> = vec![("main".to_string(), 0x2d), ("helper".to_string(), 0x52)];
    let sec32 = pub_unit(false, 0, &entries);
    assert_eq!(parse_pubnames(&sec32, false), expect);
    let sec64 = pub_unit(true, 0, &entries);
    assert_eq!(parse_pubnames(&sec64, true), expect);
    // The 0xffffffff initial-length escape forces DWARF64 for its
    // unit even when the caller passes dwarf64=false.
    assert_eq!(parse_pubnames(&sec64, false), expect);
}

#[test]
fn pubnames_offsets_are_cu_relative_and_made_absolute() {
    // Mirrors a real two-CU linked pubnames section (gcc -gpubnames):
    // second CU at .debug_info offset 0x53, its DIEs at
    // 0x80/0x99/0xbb/0xca absolute = 0x2d/0x46/0x68/0x77 CU-relative.
    let mut sec = pub_unit(false, 0, &[(0x2d, "a_fn")]);
    sec.extend(pub_unit(
        false,
        0x53,
        &[
            (0x2d, "a_fn"),
            (0x46, "main"),
            (0x68, "a_fn"),
            (0x77, "b_fn"),
        ],
    ));
    assert_eq!(
        parse_pubnames(&sec, false),
        vec![
            ("a_fn".to_string(), 0x2d),
            ("a_fn".to_string(), 0x80),
            ("main".to_string(), 0x99),
            ("a_fn".to_string(), 0xbb),
            ("b_fn".to_string(), 0xca),
        ]
    );
}

#[test]
fn truncated_and_bad_version_pubnames_do_not_panic() {
    assert!(parse_pubnames(&[], false).is_empty());
    let sec = pub_unit(false, 0, &[(0x2d, "main")]);
    for cut in [1usize, 3, 5, 9, 13] {
        assert!(
            parse_pubnames(&sec[..cut], false).is_empty(),
            "cut at {cut} must yield nothing"
        );
    }
    // Whole-unit truncation (terminator byte missing) drops the unit.
    assert!(parse_pubnames(&sec[..sec.len() - 1], false).is_empty());
    // A non-version-2 unit is skipped; following units still parse.
    let mut bad = pub_unit(false, 0, &[(0x2d, "main")]);
    bad[4] = 3; // version field, little-endian low byte
    let mut mixed = bad;
    mixed.extend(pub_unit(false, 0x10, &[(0x20, "next")]));
    assert_eq!(
        parse_pubnames(&mixed, false),
        vec![("next".to_string(), 0x30)]
    );
}

const PRODUCER: &str = "GNU C17 13.3.0 -mtune=generic -march=x86-64 -gdwarf-4 -gpubnames";

/// Two DWARF4 CUs whose producer is a DW_FORM_strp into .debug_str;
/// the first CU's producer must win.
fn db_with_strp_producer() -> decompilation_craft::model::Database {
    // Abbrev: 1 = compile_unit (children), producer strp, low_pc addr.
    let abbrev: &[u8] = &[1, 0x11, 1, 0x25, 0x0e, 0x11, 0x01, 0, 0, 0];
    let mut strtab = b"/tmp/producer_test.c\0".to_vec();
    let first_off = strtab.len() as u32;
    strtab.extend_from_slice(PRODUCER.as_bytes());
    strtab.push(0);
    let later_off = strtab.len() as u32;
    strtab.extend_from_slice(b"GNU C++ 9.9.9 (later CU producer)\0");
    let make_cu = |strp_off: u32| -> Vec<u8> {
        let mut dies = vec![1u8];
        dies.extend_from_slice(&strp_off.to_le_bytes());
        dies.extend_from_slice(&0x401000u64.to_le_bytes());
        dies.push(0);
        let mut info = Vec::new();
        info.extend_from_slice(&((2 + 4 + 1 + dies.len()) as u32).to_le_bytes());
        info.extend_from_slice(&4u16.to_le_bytes()); // version 4
        info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
        info.push(8); // address size
        info.extend_from_slice(&dies);
        info
    };
    let mut info = make_cu(first_off);
    info.extend(make_cu(later_off));
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    db.debug_sections.push(("debug_info".to_string(), info));
    db.debug_sections
        .push(("debug_abbrev".to_string(), abbrev.to_vec()));
    db.debug_sections.push(("debug_str".to_string(), strtab));
    db
}

#[test]
fn producer_first_non_empty_wins_verbatim_via_strp() {
    let db = db_with_strp_producer();
    assert_eq!(dwarf_producer(&db).as_deref(), Some(PRODUCER));
    // The original 3-tuple parse API is unchanged by the capture.
    assert!(parse(&db).is_ok());
}

#[test]
fn producer_inline_string_form_is_captured() {
    // Abbrev: producer as DW_FORM_string (inline), no .debug_str use.
    let abbrev: &[u8] = &[1, 0x11, 1, 0x25, 0x08, 0x11, 0x01, 0, 0, 0];
    let mut dies = vec![1u8];
    dies.extend_from_slice(b"clang version 17.0.6\0");
    dies.extend_from_slice(&0x401000u64.to_le_bytes());
    dies.push(0);
    let mut info = Vec::new();
    info.extend_from_slice(&((2 + 4 + 1 + dies.len()) as u32).to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes());
    info.push(8);
    info.extend_from_slice(&dies);
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    db.debug_sections.push(("debug_info".to_string(), info));
    db.debug_sections
        .push(("debug_abbrev".to_string(), abbrev.to_vec()));
    assert_eq!(dwarf_producer(&db).as_deref(), Some("clang version 17.0.6"));
}

#[test]
fn apply_producer_sets_compiler_only_when_none_or_generic() {
    let msg = format!("[DWARF] producer: {PRODUCER}");
    // None: compiler becomes the verbatim producer, message logged.
    let mut db = db_with_strp_producer();
    assert_eq!(apply_dwarf_producer(&mut db), vec![msg.clone()]);
    assert_eq!(db.compiler.as_deref(), Some(PRODUCER));
    assert!(db.load_messages.contains(&msg));
    // Specific loader-set compiler wins; producer still logged.
    let mut db = db_with_strp_producer();
    db.compiler = Some("GCC 13.3.0 (from .comment)".to_string());
    apply_dwarf_producer(&mut db);
    assert_eq!(db.compiler.as_deref(), Some("GCC 13.3.0 (from .comment)"));
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.starts_with("[DWARF] producer: GNU C17"))
    );
    // Generic inferred guess is replaced by the verbatim producer.
    let mut db = db_with_strp_producer();
    db.compiler = Some("GCC/MinGW (inferred)".to_string());
    apply_dwarf_producer(&mut db);
    assert_eq!(db.compiler.as_deref(), Some(PRODUCER));
    // Generic C++ annotation (language only, no compiler) is replaced.
    let mut db = db_with_strp_producer();
    db.compiler = Some("C++ (libstdc++/EH symbols detected)".to_string());
    apply_dwarf_producer(&mut db);
    assert_eq!(db.compiler.as_deref(), Some(PRODUCER));
    // Loader string-signature guess (weak `(inferred)` signal, here
    // carrying the ELF C++ annotation suffix) yields to the producer.
    let mut db = db_with_strp_producer();
    db.compiler = Some("GCC 13.2.0 (inferred) — C++ (libstdc++/EH symbols detected)".to_string());
    apply_dwarf_producer(&mut db);
    assert_eq!(db.compiler.as_deref(), Some(PRODUCER));
}

#[test]
fn symbols_apply_wires_dwarf_producer() {
    let mut db = db_with_strp_producer();
    let msgs = decompilation_craft::symbols::apply(&mut db);
    assert_eq!(db.compiler.as_deref(), Some(PRODUCER));
    assert!(
        msgs.iter()
            .any(|m| m == &format!("[DWARF] producer: {PRODUCER}")),
        "expected producer line from symbols::apply, got {msgs:?}"
    );
}
