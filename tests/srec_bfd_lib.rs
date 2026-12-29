//! BFD-derived cases for the Motorola S-record loader, from
//! binutils `bfd/srec.c` (`srec_scan`, HEAD): strict `parse_srec`
//! stays strict, the lenient parser/loader mirrors libbfd's
//! tolerances and reports each one as a warning.

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::srec::{SrecLoader, parse_srec, parse_srec_lenient};

/// Build one record with a correct checksum:
/// `S<kind><count><addr:addr_len BE><data><ones'-complement cksum>`.
fn rec(kind: u8, addr: u64, addr_len: usize, data: &[u8]) -> String {
    let count = (addr_len + data.len() + 1) as u8;
    let mut body: Vec<u8> = vec![count];
    body.extend_from_slice(&addr.to_be_bytes()[8 - addr_len..]);
    body.extend_from_slice(data);
    let sum: u8 = body.iter().fold(0u8, |acc, b| acc.wrapping_add(*b));
    let mut out = format!("S{}{count:02X}", kind as char);
    for b in &body[1..] {
        out.push_str(&format!("{b:02X}"));
    }
    out.push_str(&format!("{:02X}", !sum));
    out
}

fn s1(addr: u64, data: &[u8]) -> String {
    rec(b'1', addr, 2, data)
}

fn term9(addr: u64) -> String {
    rec(b'9', addr, 2, &[])
}

#[test]
fn bad_checksum_on_data_errors_strict_and_lenient() {
    // bfd/srec.c:576-584: bad checksum on S1 -> error_return.
    // Correct S1 checksum here is D7; 00 is wrong.
    let text = b"S10B0100554889E531C05DC300\nS9030100FB\n";
    let err = parse_srec(text).unwrap_err();
    assert!(err.contains("bad checksum"), "{err}");
    let err = parse_srec_lenient(text).unwrap_err();
    assert!(err.contains("bad checksum"), "{err}");
    assert!(SrecLoader.load(text, None).is_err());
}

#[test]
fn bad_checksum_on_termination_errors_strict_and_lenient() {
    // bfd/srec.c:610-618: bad checksum on S9 -> error_return.
    let text = format!("{}\nS903010000\n", s1(0x100, &[0x90]));
    let err = parse_srec_lenient(text.as_bytes()).unwrap_err();
    assert!(err.contains("bad checksum"), "{err}");
    assert!(parse_srec(text.as_bytes()).is_err());
}

#[test]
fn s5_count_mismatch_strict_err_lenient_and_loader_ok() {
    // bfd/srec.c:513-518: S5 shares the S0 case and is ignored;
    // its count is never read, let alone validated.
    let text = format!(
        "{}\n{}\n{}\n",
        s1(0x100, &[0x90]),
        rec(b'5', 7, 2, &[]),
        term9(0x100)
    );
    let err = parse_srec(text.as_bytes()).unwrap_err();
    assert!(err.contains("S5 count mismatch"), "{err}");
    assert!(err.contains("declared 7"), "{err}");
    let (regions, entry, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert_eq!(entry, Some(0x100));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("S5 count mismatch"), "{warnings:?}");
    let db = SrecLoader.load(text.as_bytes(), None).unwrap();
    assert_eq!(db.entry, 0x100);
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[SREC]") && m.contains("S5 count mismatch")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("1 BFD-tolerated issue(s)")),
        "{:?}",
        db.load_messages
    );
}

#[test]
fn s5_count_matching_is_warning_free_in_lenient_mode() {
    let text = format!(
        "{}\n{}\n{}\n",
        s1(0x100, &[0x90]),
        rec(b'5', 1, 2, &[]),
        term9(0x100)
    );
    let (_, _, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn bad_checksum_on_s0_and_s5_tolerated_in_lenient_mode() {
    // bfd/srec.c:513-518: no checksum is computed for S0/S5 at all.
    // Both records below carry checksum 00 where the correct
    // values are 38 (S0) and FB (S5 declaring the 1 data record
    // present, so no count-mismatch warning muddies the count).
    let text = format!(
        "S00700007465737400\n{}\nS503000100\n{}\n",
        s1(0x100, &[0x90]),
        term9(0x100)
    );
    assert!(parse_srec(text.as_bytes()).is_err());
    let (regions, entry, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert_eq!(entry, Some(0x100));
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].contains("S0"), "{warnings:?}");
    assert!(warnings[1].contains("S5"), "{warnings:?}");
    assert!(SrecLoader.load(text.as_bytes(), None).is_ok());
}

#[test]
fn unknown_type_s4_skipped_in_lenient_mode() {
    // bfd/srec.c:511-622: the type switch has no default, so an
    // S4 record (even with a bogus checksum) is consumed by its
    // byte count and skipped.
    let text = format!("{}\nS403010000\n{}\n", s1(0x100, &[0x90]), term9(0x100));
    assert!(parse_srec(text.as_bytes()).is_err());
    let (regions, entry, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert_eq!(entry, Some(0x100));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("S4"), "{warnings:?}");
    // The loader path detects and loads such a file.
    assert!(SrecLoader.detect(text.as_bytes()));
    assert!(SrecLoader.load(text.as_bytes(), None).is_ok());
}

#[test]
fn s0_data_is_never_loaded() {
    // bfd/srec.c:513-518: S0 is a prologue; its data is ignored.
    let text = format!(
        "{}\n{}\n{}\n",
        rec(b'0', 0, 2, b"test"),
        s1(0x100, &[0x90]),
        term9(0x100)
    );
    assert_eq!(
        parse_srec(text.as_bytes()).unwrap().0,
        vec![(0x100u64, vec![0x90])]
    );
    let (regions, _, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn missing_termination_tolerated_by_both_parsers() {
    // bfd/srec.c:628-632: EOF ends the scan with success.
    let text = format!("{}\n", s1(0x100, &[0x90, 0xC3]));
    let (regions, entry) = parse_srec(text.as_bytes()).unwrap();
    assert_eq!(entry, None);
    assert_eq!(regions, vec![(0x100u64, vec![0x90, 0xC3])]);
    let (regions, entry, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(entry, None);
    assert_eq!(regions, vec![(0x100u64, vec![0x90, 0xC3])]);
    assert!(warnings.is_empty(), "{warnings:?}");
    // The loader defaults the entry to the first region.
    let db = SrecLoader.load(text.as_bytes(), None).unwrap();
    assert_eq!(db.entry, 0x100);
}

#[test]
fn records_after_termination_ignored_in_lenient_mode() {
    // bfd/srec.c:620-621: the first termination record returns
    // from srec_scan; anything after it is never read.
    let text = format!(
        "{}\n{}\n{}\ngarbage line\n",
        s1(0x100, &[0x90]),
        term9(0x100),
        s1(0x200, &[0xCC])
    );
    assert!(parse_srec(text.as_bytes()).is_err());
    let (regions, entry, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert_eq!(entry, Some(0x100));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("after termination"), "{warnings:?}");
}

#[test]
fn lowercase_hex_accepted_by_both_parsers() {
    // libiberty hex.c maps a-f to 10-15 exactly like A-F
    // (ISHEX/NIBBLE in bfd/srec.c:115-121). A lowercase `s` is
    // accepted here as well, where bfd rejects it (srec.c:453);
    // that superset is kept deliberately.
    let text = b"s10b0100554889e531c05dc3d7\ns9030100fb\n";
    let (regions, entry) = parse_srec(text).unwrap();
    assert_eq!(entry, Some(0x100));
    assert_eq!(
        regions,
        vec![(
            0x100u64,
            vec![0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]
        )]
    );
    assert!(parse_srec_lenient(text).unwrap().2.is_empty());
}

#[test]
fn module_and_symbol_lines_skipped_in_lenient_mode() {
    // bfd/srec.c:329-341 ($$ module lines) and 343-451
    // (space-led symbol definitions).
    let text = format!(
        "$$ flash.x\n  _start $100\n{}\n{}\n",
        s1(0x100, &[0x90]),
        term9(0x100)
    );
    assert!(parse_srec(text.as_bytes()).is_err());
    let (regions, entry, warnings) = parse_srec_lenient(text.as_bytes()).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert_eq!(entry, Some(0x100));
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(SrecLoader.detect(text.as_bytes()));
    assert!(SrecLoader.load(text.as_bytes(), None).is_ok());
}

#[test]
fn max_size_record_loads_without_a_smaller_cap() {
    // The one-byte count caps a record at 0xFF following bytes
    // (252 data bytes on S1); bfd mallocs bytes*2 on the fly
    // (srec.c:494-504) and has no 32-byte-style read limit
    // (MAXCHUNK, srec.c:123, constrains writing only).
    let data = vec![0x90u8; 252];
    let text = format!("{}\n{}\n", s1(0x1000, &data), term9(0x1000));
    let (regions, entry) = parse_srec(text.as_bytes()).unwrap();
    assert_eq!(entry, Some(0x1000));
    assert_eq!(regions, vec![(0x1000u64, data.clone())]);
    assert_eq!(parse_srec_lenient(text.as_bytes()).unwrap().0, regions);
}

#[test]
fn gaps_split_regions_and_out_of_order_records_merge_by_address() {
    // bfd builds a new section per non-contiguous run in file
    // order (srec.c:541-567); the merge-by-address result has the
    // same bytes and regions here.
    let text = format!(
        "{}\n{}\n{}\n{}\n",
        s1(0x110, &[0xCC]),
        s1(0x100, &[0x90]),
        s1(0x101, &[0x91]),
        term9(0x100)
    );
    let (regions, entry) = parse_srec(text.as_bytes()).unwrap();
    assert_eq!(entry, Some(0x100));
    assert_eq!(
        regions,
        vec![(0x100u64, vec![0x90, 0x91]), (0x110, vec![0xCC])]
    );
}
