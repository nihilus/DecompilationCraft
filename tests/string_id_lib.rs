//! Pascal ShortString and Delphi/FPC string identification, C string bleed
//! guards, and listing annotation for typed string literals.

use decompilation_craft::databases::project::{self, ProjectState};
use decompilation_craft::formats::{annotate, scan_pascal_strings, scan_strings};
use decompilation_craft::model::{
    DataString, Database, Function, Instruction, Segment, StringKind,
};

const BASE: u64 = 0x403000;

fn db_with_segment(data: Vec<u8>, executable: bool) -> Database {
    let mut db = Database::new("strid", "x86-64");
    db.segments.push(Segment {
        name: if executable {
            ".text".to_string()
        } else {
            ".rodata".to_string()
        },
        addr: BASE,
        data,
        file_offset: 0,
        executable,
        writable: false,
    });
    db
}

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

#[test]
fn pascal_short_string_decodes_length_and_consumption() {
    let mut data = vec![0u8; 0x80];
    data[0] = 0x0b;
    data[1..12].copy_from_slice(b"Hello World");
    let db = db_with_segment(data, false);
    let s = db.pascal_string_at(BASE).expect("ShortString");
    assert_eq!(s.text, "Hello World");
    assert_eq!(s.consumed, 12);
    assert_eq!(s.kind, StringKind::PascalShort);
    assert_eq!(s.encoding, None);
}

#[test]
fn pascal_short_string_rejects_bogus_length_and_code() {
    let mut data = vec![0u8; 0x40];
    data[0] = 0xff;
    data[1..6].copy_from_slice(b"short");
    let db = db_with_segment(data, false);
    assert!(db.pascal_string_at(BASE).is_none());

    let mut code = vec![0u8; 0x40];
    code[0] = 0x0b;
    code[1..12].copy_from_slice(b"Hello World");
    let db = db_with_segment(code, true);
    assert!(db.pascal_string_at(BASE).is_none());
}

#[test]
fn delphi_ansi_string_decodes_header_and_rejects_huge_length() {
    let payload = b"Delphi text";
    let mut data = vec![0u8; 0x80];
    let start = 0x20;
    data[start - 8..start - 4].copy_from_slice(&le32(1252));
    data[start - 4..start].copy_from_slice(&le32(payload.len() as u32));
    data[start..start + payload.len()].copy_from_slice(payload);
    data[start + payload.len()] = 0;
    let db = db_with_segment(data, false);
    let s = db
        .pascal_string_at(BASE + start as u64)
        .expect("AnsiString");
    assert_eq!(s.text, "Delphi text");
    assert_eq!(s.consumed, payload.len());
    assert_eq!(s.kind, StringKind::DelphiAnsi);
    assert_eq!(s.encoding, Some(1252));

    // Sane codepage, absurd length: refused.
    let mut huge = vec![0u8; 0x40];
    huge[0x18..0x1c].copy_from_slice(&le32(1252));
    huge[0x1c..0x20].copy_from_slice(&le32(0x0010_0000));
    huge[0x20..0x25].copy_from_slice(b"small");
    huge[0x25] = 0;
    let db = db_with_segment(huge, false);
    assert!(db.pascal_string_at(BASE + 0x20).is_none());

    // Unknown codepage: refused.
    let mut bogus_cp = vec![0u8; 0x40];
    bogus_cp[0x18..0x1c].copy_from_slice(&le32(0xdead_beef));
    bogus_cp[0x1c..0x20].copy_from_slice(&le32(5));
    bogus_cp[0x20..0x25].copy_from_slice(b"hello");
    bogus_cp[0x25] = 0;
    let db = db_with_segment(bogus_cp, false);
    assert!(db.pascal_string_at(BASE + 0x20).is_none());
}

#[test]
fn delphi_wide_string_decodes_utf16le_headers() {
    let chars = utf16le("Wide!");
    // UnicodeString: [cp=1200][element count] at addr-8.
    let mut uni = vec![0u8; 0x80];
    let start = 0x20;
    uni[start - 8..start - 4].copy_from_slice(&le32(1200));
    uni[start - 4..start].copy_from_slice(&le32(5));
    uni[start..start + chars.len()].copy_from_slice(&chars);
    uni[start + chars.len()..start + chars.len() + 2].copy_from_slice(&[0, 0]);
    let db = db_with_segment(uni, false);
    let s = db
        .pascal_string_at(BASE + start as u64)
        .expect("UnicodeString");
    assert_eq!(s.text, "Wide!");
    assert_eq!(s.consumed, chars.len());
    assert_eq!(s.kind, StringKind::DelphiWide);
    assert_eq!(s.encoding, Some(1200));

    // WideString (BSTR): [byte length] at addr-4.
    let mut wide = vec![0u8; 0x80];
    wide[start - 4..start].copy_from_slice(&le32(chars.len() as u32));
    wide[start..start + chars.len()].copy_from_slice(&chars);
    wide[start + chars.len()..start + chars.len() + 2].copy_from_slice(&[0, 0]);
    let db = db_with_segment(wide, false);
    let s = db
        .pascal_string_at(BASE + start as u64)
        .expect("WideString");
    assert_eq!(s.text, "Wide!");
    assert_eq!(s.consumed, chars.len());
    assert_eq!(s.kind, StringKind::DelphiWide);
}

#[test]
fn cstr_at_does_not_bleed_into_adjacent_strings_or_binary() {
    let mut data = vec![0u8; 0x100];
    data[0..6].copy_from_slice(b"first\0");
    data[6..0x40].fill(b'X');
    data[0x40..0x47].copy_from_slice(b"second\0");
    data[0x60..0x6c].copy_from_slice(b"abcdefghijkl");
    data[0x70..0x79].copy_from_slice(b"abc\x01\x02XYZ\0");
    data[0x80..0x86].copy_from_slice(b"caf\xc3\xa9\0");

    let mut db = db_with_segment(data, false);
    db.strings = vec![
        DataString {
            addr: BASE,
            text: "first".to_string(),
            ..Default::default()
        },
        DataString {
            addr: BASE + 0x40,
            text: "second".to_string(),
            ..Default::default()
        },
        DataString {
            addr: BASE + 0x60,
            text: "abcdefghijkl".to_string(),
            ..Default::default()
        },
    ];
    assert_eq!(db.cstr_at(BASE, 80).as_deref(), Some("first"));
    assert_eq!(db.cstr_at(BASE + 0x40, 80).as_deref(), Some("second"));
    assert_eq!(db.cstr_at(BASE + 0x70, 80).as_deref(), Some("abc"));
    assert_eq!(db.cstr_at(BASE + 0x80, 80).as_deref(), Some("café"));
}

#[test]
fn scan_strings_finds_pascal_ansi_wide_and_c_with_kinds() {
    let mut data = vec![0u8; 0x200];
    let short = 0x00;
    data[short] = 0x0b;
    data[short + 1..short + 12].copy_from_slice(b"Hello World");
    let ansi = 0x40;
    data[ansi - 8..ansi - 4].copy_from_slice(&le32(65001));
    data[ansi - 4..ansi].copy_from_slice(&le32(11));
    data[ansi..ansi + 11].copy_from_slice(b"Delphi text");
    data[ansi + 11] = 0;
    let c = 0x80;
    data[c..c + 13].copy_from_slice(b"C string too\0");
    let wide = 0xc0;
    let chars = utf16le("Wide chars");
    data[wide..wide + chars.len()].copy_from_slice(&chars);
    data[wide + chars.len()..wide + chars.len() + 2].copy_from_slice(&[0, 0]);

    let mut db = db_with_segment(data, false);
    scan_strings(&mut db);

    let find = |addr: usize, kind| {
        db.strings
            .iter()
            .find(|s| s.addr == BASE + addr as u64 && s.kind == kind)
            .map(|s| s.text.clone())
    };
    assert_eq!(
        find(short, StringKind::PascalShort).as_deref(),
        Some("Hello World")
    );
    assert_eq!(
        find(ansi, StringKind::DelphiAnsi).as_deref(),
        Some("Delphi text")
    );
    assert_eq!(find(c, StringKind::C).as_deref(), Some("C string too"));
    assert_eq!(
        find(wide, StringKind::Utf16Le).as_deref(),
        Some("Wide chars")
    );
    assert_eq!(
        db.strings
            .iter()
            .filter(|s| s.addr == BASE + ansi as u64)
            .count(),
        1
    );
    // Direct Pascal scanner honours max_count.
    let limited = scan_pascal_strings(&db.segments[0].data, BASE, 0x200, 1);
    assert_eq!(limited.len(), 1);
}

#[test]
fn scan_strings_preserves_loader_supplied_kind() {
    let mut db = db_with_segment(vec![0u8; 0x40], false);
    db.strings.push(DataString {
        addr: BASE,
        text: "keep me".to_string(),
        kind: StringKind::Raw,
        encoding: Some(65001),
    });
    scan_strings(&mut db);
    let s = db.string_at(BASE).expect("loader string");
    assert_eq!(s.kind, StringKind::Raw);
    assert_eq!(s.encoding, Some(65001));
    assert_eq!(s.text, "keep me");
}

#[test]
fn annotate_marks_pascal_short_string_literal() {
    let mut data = vec![0u8; 0x40];
    data[0] = 0x0b;
    data[1..12].copy_from_slice(b"Hello World");
    let mut db = db_with_segment(data, false);
    db.segments.push(Segment {
        name: ".text".to_string(),
        addr: 0x401000,
        data: vec![0x90; 0x10],
        file_offset: 0,
        executable: true,
        writable: false,
    });
    let mut ins = Instruction::new(0x401000, vec![0x48, 0x8d], "lea", "rax, [rip]");
    ins.rip_target = Some(BASE);
    db.functions.push(Function {
        addr: 0x401000,
        end: 0x401010,
        name: "f".to_string(),
        instructions: vec![ins],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    annotate(&mut db);
    assert_eq!(
        db.functions[0].instructions[0].comment.as_deref(),
        Some("; \"Hello World\"")
    );
    assert_eq!(
        db.typed_string_at(BASE).unwrap().kind,
        StringKind::PascalShort
    );
}

#[test]
fn project_roundtrip_preserves_string_kinds_and_loads_legacy() {
    let mut db = db_with_segment(vec![0u8; 0x10], false);
    db.strings.push(DataString {
        addr: BASE,
        text: "Hello World".to_string(),
        kind: StringKind::PascalShort,
        encoding: None,
    });
    db.strings.push(DataString {
        addr: BASE + 0x20,
        text: "Delphi text".to_string(),
        kind: StringKind::DelphiAnsi,
        encoding: Some(1252),
    });
    let saved = project::save(&db, &ProjectState::default());
    let (loaded, _) = project::load(&saved).expect("roundtrip");
    assert_eq!(loaded.strings[0].kind, StringKind::PascalShort);
    assert_eq!(loaded.strings[0].encoding, None);
    assert_eq!(loaded.strings[1].kind, StringKind::DelphiAnsi);
    assert_eq!(loaded.strings[1].encoding, Some(1252));

    let legacy: String = saved
        .lines()
        .map(|l| match l.strip_prefix("string\t") {
            Some(rest) => {
                let mut p = rest.split('\t');
                format!(
                    "string\t{}\t{}\n",
                    p.next().unwrap_or("0"),
                    p.next().unwrap_or("")
                )
            }
            None => format!("{l}\n"),
        })
        .collect();
    let (old, _) = project::load(&legacy).expect("legacy");
    assert_eq!(old.strings.len(), 2);
    assert!(old.strings.iter().all(|s| s.kind == StringKind::C));
    assert_eq!(old.strings[0].text, "Hello World");
}
