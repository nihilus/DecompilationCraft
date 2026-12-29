//! Library tests for the PDF writer and the print-text renderer.
//!
//! `pdf.rs` packs 54 lines per page (`LINES_PER_PAGE`), so 200 lines span
//! ceil(200 / 54) = 4 pages. `print.rs` renders a title, a blank line, then
//! the lines joined by `\n` with a trailing newline.

use decompilation_craft::{pdf::pdf_bytes, print::render_print_text};

#[test]
fn pdf_bytes_200_lines_spans_four_pages_and_escapes() {
    let mut lines: Vec<String> = (1..=200).map(|i| format!("line {i}")).collect();
    lines[0] = "(test) \\".to_string();

    let bytes = pdf_bytes("T", &lines);
    let text = String::from_utf8_lossy(&bytes);

    assert!(bytes.starts_with(b"%PDF-1.4"));
    assert!(text.contains("%%EOF"));
    // "/Type /Pages" also contains "/Type /Page"; subtract that one object.
    assert_eq!(text.matches("/Type /Page").count() - 1, 4);
    assert!(text.contains(r"(\(test\) \\)"), "{text}");
}

#[test]
fn render_print_text_renders_title_blank_line_and_lines() {
    assert_eq!(
        render_print_text("Title", &["a".to_string(), "b".into()]),
        "Title\n\na\nb\n"
    );
}
