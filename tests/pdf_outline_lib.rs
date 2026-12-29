//! Library tests for PDF outline (bookmark) generation in `pdf.rs`.
//!
//! A `Database` with three functions is rendered through the same
//! decompiled-text export the PDF exporters use, so the
//! `/* === name @ 0xADDR === */` headers become outline entries.
//! With 30 pseudocode lines for the first two functions the headers
//! fall on lines 2, 34 and 66: 54 lines per page puts the first two
//! on page 1 (object 4) and the third on page 2 (object 6).

use decompilation_craft::app::export_db_decompiled_text;
use decompilation_craft::model::{Database, Function, PseudoLine};
use decompilation_craft::pdf::{
    OUTLINE_TITLE_MAX_CHARS, OutlineEntry, pdf_bytes, pdf_bytes_with_outline,
};

fn function(addr: u64, name: &str, body_lines: usize) -> Function {
    Function {
        addr,
        end: addr + 0x100,
        name: name.to_string(),
        instructions: vec![],
        pseudo: (0..body_lines)
            .map(|i| PseudoLine::new(1, format!("x{i} = {i};"), Some(addr)))
            .collect(),
        prototype: format!("void {name}(void)"),
        debug_locals: vec![],
        library: None,
    }
}

fn three_function_db() -> Database {
    let mut db = Database::new("outline_db", "x86-64");
    db.format = "elf".to_string();
    db.isa = "x86_64".to_string();
    db.functions = vec![
        function(0x401_000, "alpha_fn", 30),
        function(0x402_000, "beta_fn", 30),
        function(0x403_000, "gamma_fn", 3),
    ];
    db
}

/// Walk the xref table reached through `startxref` and check every
/// entry offset lands exactly on its `"<n> 0 obj"` header.
fn assert_xref_offsets_point_at_objects(bytes: &[u8]) {
    let text = std::str::from_utf8(bytes).expect("PDF output is ASCII");
    let startxref: usize = text
        .rsplit("startxref\n")
        .next()
        .expect("startxref")
        .lines()
        .next()
        .expect("startxref value line")
        .trim()
        .parse()
        .expect("startxref value");
    assert!(
        bytes[startxref..].starts_with(b"xref\n"),
        "startxref must point at the xref table"
    );

    let mut iter = text[startxref..].lines();
    assert_eq!(iter.next(), Some("xref"));
    let mut header = iter.next().expect("xref header").split_whitespace();
    assert_eq!(header.next(), Some("0"));
    let count: usize = header.next().expect("xref count").parse().unwrap();
    assert!(iter.next().expect("free entry").contains('f'));

    for object in 1..count {
        let entry = iter.next().expect("xref entry");
        let offset: usize = entry[..10].parse().expect("xref offset");
        let expected = format!("{object} 0 obj");
        assert!(
            bytes[offset..].starts_with(expected.as_bytes()),
            "xref entry for object {object} points at {:?}",
            String::from_utf8_lossy(&bytes[offset..offset + 12])
        );
    }
}

#[test]
fn database_pdf_has_one_outline_entry_per_function() {
    let db = three_function_db();
    let text = export_db_decompiled_text(&db, "pattern");
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();

    let bytes = pdf_bytes("outline_db - all functions", &lines);
    let pdf = String::from_utf8_lossy(&bytes);

    assert!(bytes.starts_with(b"%PDF-1.4\n"), "{pdf}");
    // 2 pages: catalog/pages/font + 2 page/content pairs end at object 7,
    // so the outline root is 8 and its three items are 9, 10, 11.
    assert!(
        pdf.contains("<< /Type /Catalog /Pages 2 0 R /Outlines 8 0 R >>"),
        "{pdf}"
    );
    assert!(
        pdf.contains("<< /Type /Outlines /First 9 0 R /Last 11 0 R /Count 3 >>"),
        "{pdf}"
    );
    assert!(pdf.contains("trailer\n<< /Size 12 /Root 1 0 R >>"), "{pdf}");

    for name in ["alpha_fn", "beta_fn", "gamma_fn"] {
        assert!(pdf.contains(&format!("/Title ({name})")), "{pdf}");
    }
    assert_eq!(pdf.matches("/Dest [").count(), db.functions.len(), "{pdf}");

    // Full item objects: parent chain, sibling links, GoTo destinations.
    assert!(
        pdf.contains(
            "9 0 obj\n<< /Title (alpha_fn) /Parent 8 0 R /Next 10 0 R \
         /Dest [4 0 R /XYZ 36 712 0] >>"
        ),
        "{pdf}"
    );
    assert!(
        pdf.contains(
            "10 0 obj\n<< /Title (beta_fn) /Parent 8 0 R /Prev 9 0 R /Next 11 0 R \
         /Dest [4 0 R /XYZ 36 296 0] >>"
        ),
        "{pdf}"
    );
    assert!(
        pdf.contains(
            "11 0 obj\n<< /Title (gamma_fn) /Parent 8 0 R /Prev 10 0 R \
         /Dest [6 0 R /XYZ 36 582 0] >>"
        ),
        "{pdf}"
    );

    assert_xref_offsets_point_at_objects(&bytes);
}

#[test]
fn explicit_outline_escapes_parens_and_backslash_and_caps_title() {
    let lines = vec!["body".to_string()];
    let outline = vec![
        OutlineEntry {
            title: "(weird) \\name".to_string(),
            line_index: 0,
        },
        OutlineEntry {
            title: "f".repeat(OUTLINE_TITLE_MAX_CHARS + 50),
            line_index: 0,
        },
    ];

    let bytes = pdf_bytes_with_outline("T", &lines, &outline);
    let pdf = String::from_utf8_lossy(&bytes);

    assert!(pdf.contains(r"/Title (\(weird\) \\name)"), "{pdf}");
    assert!(
        pdf.contains(&format!("/Title ({})", "f".repeat(OUTLINE_TITLE_MAX_CHARS))),
        "{pdf}"
    );
    assert!(
        !pdf.contains(&"f".repeat(OUTLINE_TITLE_MAX_CHARS + 1)),
        "{pdf}"
    );
    assert_eq!(pdf.matches("/Dest [").count(), 2, "{pdf}");
    assert_xref_offsets_point_at_objects(&bytes);
}

#[test]
fn plain_lines_have_no_outline_objects() {
    let bytes = pdf_bytes("Title", &["hello".to_string()]);
    let pdf = String::from_utf8_lossy(&bytes);

    assert!(!pdf.contains("/Outlines"), "{pdf}");
    assert!(!pdf.contains("/Dest ["), "{pdf}");
    // Previous layout preserved: free entry + 5 objects for one page.
    assert!(pdf.contains("trailer\n<< /Size 6 /Root 1 0 R >>"), "{pdf}");
    assert_xref_offsets_point_at_objects(&bytes);
}

#[test]
fn outline_is_deterministic() {
    let db = three_function_db();
    let text = export_db_decompiled_text(&db, "pattern");
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    assert_eq!(
        pdf_bytes("outline_db - all functions", &lines),
        pdf_bytes("outline_db - all functions", &lines)
    );
}
