//! Minimal dependency-free PDF 1.4 writer for plain-text documents.
//!
//! All text is rendered in Courier, uncompressed, so the output can be
//! inspected and tested byte-for-byte. When `lines` carry function
//! headers (`/* === name @ 0xADDR === */`, as the decompiled-text
//! exporters emit), the document gains a flat outline: one GoTo
//! bookmark per function, pointing at the page and line where that
//! function's header falls.

use std::path::Path;

const PAGE_WIDTH_PT: usize = 612;
const PAGE_HEIGHT_PT: usize = 792;
const MARGIN_PT: usize = 36;
const FONT_SIZE_PT: usize = 9;
const LEADING_PT: usize = 13;
const LINES_PER_PAGE: usize = 54;
const HEADER_Y_PT: usize = PAGE_HEIGHT_PT - MARGIN_PT; // 756
const BODY_Y_PT: usize = HEADER_Y_PT - 18; // 738, one gap below the header
const FOOTER_Y_PT: usize = 18;
// Courier at 9pt advances 5.4pt per character: (612 - 2*36) / 5.4 = 100.
pub const MAX_CHARS_PER_LINE: usize = 100;
/// Maximum characters kept in an outline (bookmark) title.
pub const OUTLINE_TITLE_MAX_CHARS: usize = MAX_CHARS_PER_LINE;

/// One outline (bookmark) entry: `title` shown in the reader's outline
/// pane, linking to the body line at `line_index` (0-based into `lines`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineEntry {
    pub title: String,
    pub line_index: usize,
}

/// Write `lines` under `title` to `path` as a PDF 1.4 document.
pub fn write_pdf(path: &Path, title: &str, lines: &[String]) -> Result<(), String> {
    std::fs::write(path, pdf_bytes(title, lines))
        .map_err(|e| format!("failed to write PDF to {}: {e}", path.display()))
}

/// Write `lines` under `title` to `path`, with outline `entries`.
pub fn write_pdf_with_outline(
    path: &Path,
    title: &str,
    lines: &[String],
    outline: &[OutlineEntry],
) -> Result<(), String> {
    std::fs::write(path, pdf_bytes_with_outline(title, lines, outline))
        .map_err(|e| format!("failed to write PDF to {}: {e}", path.display()))
}

/// Render `lines` under `title` as PDF 1.4 bytes. Pure and testable.
///
/// Function headers in `lines` (see [`function_outline_entries`]) become
/// outline bookmarks; lines without any header produce no outline objects,
/// so plain-text output keeps its previous object layout byte-for-byte.
pub fn pdf_bytes(title: &str, lines: &[String]) -> Vec<u8> {
    pdf_bytes_with_outline(title, lines, &function_outline_entries(lines))
}

/// Render `lines` under `title` as PDF 1.4 bytes with outline `entries`.
/// Entries keep the caller's order; each title is capped at
/// [`OUTLINE_TITLE_MAX_CHARS`] characters and escaped like body text.
pub fn pdf_bytes_with_outline(title: &str, lines: &[String], outline: &[OutlineEntry]) -> Vec<u8> {
    build_pdf(title, lines, outline)
}

/// Outline entries for the function headers in `lines`, in line order.
///
/// A header is a whole line of the form `/* === name @ 0xADDR === */`,
/// the marker the decompiled-text exporters (`app.rs`) emit per function.
pub fn function_outline_entries(lines: &[String]) -> Vec<OutlineEntry> {
    lines
        .iter()
        .enumerate()
        .filter_map(|(line_index, line)| {
            parse_function_header(line).map(|title| OutlineEntry { title, line_index })
        })
        .collect()
}

fn parse_function_header(line: &str) -> Option<String> {
    let header = line
        .trim()
        .strip_prefix("/* ===")?
        .strip_suffix("=== */")?
        .trim();
    let (name, addr) = header.rsplit_once(" @ ")?;
    let addr = addr.trim();
    let hex = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))?;
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

/// A resolved outline entry: where its destination page and line fall.
struct OutlineSpec {
    title: String,
    page_obj: usize,
    y_pt: usize,
}

fn outline_specs(
    outline: &[OutlineEntry],
    line_count: usize,
    page_count: usize,
    page_objects: &[usize],
) -> Vec<OutlineSpec> {
    outline
        .iter()
        .filter(|entry| !entry.title.trim().is_empty())
        .map(|entry| {
            let line_index = if line_count == 0 {
                0
            } else {
                entry.line_index.min(line_count - 1)
            };
            let page_index = (line_index / LINES_PER_PAGE).min(page_count - 1);
            OutlineSpec {
                title: escape_pdf_string(
                    &entry
                        .title
                        .chars()
                        .take(OUTLINE_TITLE_MAX_CHARS)
                        .collect::<String>(),
                ),
                page_obj: page_objects[page_index],
                y_pt: BODY_Y_PT - (line_index % LINES_PER_PAGE) * LEADING_PT,
            }
        })
        .collect()
}

fn build_pdf(title: &str, lines: &[String], outline: &[OutlineEntry]) -> Vec<u8> {
    let page_count = if lines.is_empty() {
        1
    } else {
        lines.chunks(LINES_PER_PAGE).count()
    };
    let page_objects: Vec<usize> = (0..page_count).map(|i| 4 + i * 2).collect();
    let kids = page_objects
        .iter()
        .map(|obj| format!("{obj} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");

    // Object numbers are 1-based positions in this vector.
    let mut objects: Vec<String> = Vec::with_capacity(3 + page_count * 2);
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
    objects.push(format!(
        "<< /Type /Pages /Kids [{kids}] /Count {page_count} >>"
    ));
    objects.push(
        "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"
            .to_string(),
    );
    for (page_index, page_obj) in page_objects.iter().enumerate() {
        let contents_obj = page_obj + 1;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH_PT} {PAGE_HEIGHT_PT}] \
             /Resources << /Font << /F1 3 0 R >> >> /Contents {contents_obj} 0 R >>"
        ));
        let start = (page_index * LINES_PER_PAGE).min(lines.len());
        let end = (start + LINES_PER_PAGE).min(lines.len());
        let chunk: &[String] = &lines[start..end];
        let stream = content_stream(title, chunk, page_index + 1, page_count);
        objects.push(format!(
            "<< /Length {} >>\nstream\n{stream}endstream",
            stream.len()
        ));
    }

    // Outline objects go after every page/content object. Object numbers
    // are 1-based positions in `objects`, so the next number is known
    // here; the catalog (object 1, pushed first) is patched in place to
    // reference the root once it exists.
    let specs = outline_specs(outline, lines.len(), page_count, &page_objects);
    if !specs.is_empty() {
        let root_obj = objects.len() + 1;
        let first_obj = root_obj + 1;
        let last_obj = root_obj + specs.len();
        objects.push(format!(
            "<< /Type /Outlines /First {first_obj} 0 R /Last {last_obj} 0 R /Count {} >>",
            specs.len()
        ));
        for (index, spec) in specs.iter().enumerate() {
            let obj = first_obj + index;
            let mut item = format!("<< /Title ({}) /Parent {root_obj} 0 R", spec.title);
            if index > 0 {
                item.push_str(&format!(" /Prev {} 0 R", obj - 1));
            }
            if index + 1 < specs.len() {
                item.push_str(&format!(" /Next {} 0 R", obj + 1));
            }
            item.push_str(&format!(
                " /Dest [{} 0 R /XYZ {MARGIN_PT} {} 0] >>",
                spec.page_obj, spec.y_pt
            ));
            objects.push(item);
        }
        objects[0] = format!("<< /Type /Catalog /Pages 2 0 R /Outlines {root_obj} 0 R >>");
    }

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets: Vec<usize> = Vec::with_capacity(objects.len());
    for (index, object) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", index + 1).as_bytes());
    }

    let xref_offset = out.len();
    let mut xref = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for offset in &offsets {
        xref.push_str(&format!("{offset:010} 00000 n \n"));
    }
    xref.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        objects.len() + 1
    ));
    out.extend_from_slice(xref.as_bytes());
    out
}

fn content_stream(title: &str, lines: &[String], page_number: usize, page_count: usize) -> String {
    let mut stream = String::new();
    stream.push_str(&format!(
        "BT /F1 {FONT_SIZE_PT} Tf {MARGIN_PT} {HEADER_Y_PT} Td ({}) Tj ET\n",
        fit_line(title)
    ));
    stream.push_str(&format!(
        "BT /F1 {FONT_SIZE_PT} Tf {MARGIN_PT} {BODY_Y_PT} Td {LEADING_PT} TL\n"
    ));
    for line in lines {
        stream.push_str(&format!("({}) Tj T*\n", fit_line(line)));
    }
    stream.push_str("ET\n");
    stream.push_str(&format!(
        "BT /F1 {FONT_SIZE_PT} Tf {MARGIN_PT} {FOOTER_Y_PT} Td ({}) Tj ET\n",
        escape_pdf_string(&format!("Page {page_number} of {page_count}"))
    ));
    stream
}

fn fit_line(text: &str) -> String {
    escape_pdf_string(&text.chars().take(MAX_CHARS_PER_LINE).collect::<String>())
}

/// Escape a PDF literal string; non-ASCII and control characters become `?`
/// (tabs and newlines become a space).
fn escape_pdf_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\t' | '\n' | '\r' => out.push(' '),
            ' '..='~' => out.push(ch),
            _ => out.push('?'),
        }
    }
    out
}
