//! Library test: the Hex view inspector formatting helper
//! (`gui::app::inspect_bytes`) renders integers, floats and the
//! printable ASCII prefix from the bytes at the cursor, using "—"
//! for fields whose bytes are not all present.

use decompilation_craft::gui::app::inspect_bytes;

fn value<'a>(rows: &'a [(String, String)], label: &str) -> &'a str {
    rows.iter()
        .find(|(k, _)| k == label)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {label} row in {rows:?}"))
}

#[test]
fn known_bytes_give_expected_integers() {
    let rows = inspect_bytes(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    let labels: Vec<&str> = rows.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        labels,
        [
            "u8", "u16le", "u16be", "u32le", "u32be", "u64le", "u64be", "f32le", "f64le", "ascii"
        ]
    );
    assert_eq!(value(&rows, "u8"), "0x11");
    assert_eq!(value(&rows, "u16le"), "0x2211");
    assert_eq!(value(&rows, "u16be"), "0x1122");
    assert_eq!(value(&rows, "u32le"), "0x44332211");
    assert_eq!(value(&rows, "u32be"), "0x11223344");
    assert_eq!(value(&rows, "u64le"), "0x8877665544332211");
    assert_eq!(value(&rows, "u64be"), "0x1122334455667788");
    // 0x11 is not printable, so the ascii prefix is empty (but present).
    assert_eq!(value(&rows, "ascii"), "\"\"");
}

#[test]
fn float_bits_give_one() {
    // 1.0f32 little-endian bits 0x3F800000; 1.0f64 little-endian 0x3FF0000000000000.
    let f32_rows = inspect_bytes(&[0x00, 0x00, 0x80, 0x3F]);
    assert_eq!(value(&f32_rows, "f32le"), "1.0");
    assert_eq!(value(&f32_rows, "u32le"), "0x3F800000");

    let f64_rows = inspect_bytes(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F]);
    assert_eq!(value(&f64_rows, "f64le"), "1.0");
    assert_eq!(value(&f64_rows, "u64le"), "0x3FF0000000000000");
}

#[test]
fn ascii_stops_at_non_printable_and_at_16_chars() {
    let rows = inspect_bytes(b"Hello\0World");
    assert_eq!(value(&rows, "ascii"), "\"Hello\"");

    let rows = inspect_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    assert_eq!(value(&rows, "ascii"), "\"ABCDEFGHIJKLMNOP\"");
}

#[test]
fn missing_bytes_are_dashes_not_partial_values() {
    let rows = inspect_bytes(&[0x11]);
    assert_eq!(value(&rows, "u8"), "0x11");
    for label in [
        "u16le", "u16be", "u32le", "u32be", "u64le", "u64be", "f32le", "f64le",
    ] {
        assert_eq!(value(&rows, label), "—", "{label}");
    }

    let rows = inspect_bytes(&[]);
    assert!(
        rows.iter().all(|(_, v)| v == "—"),
        "empty input should be all dashes: {rows:?}"
    );
}
