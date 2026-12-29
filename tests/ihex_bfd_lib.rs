//! Intel HEX behaviours derived from libbfd's `bfd/ihex.c`
//! (<https://sourceware.org/git/?p=binutils-gdb.git;a=blob_plain;f=bfd/ihex.c;hb=HEAD>,
//! line refs to that copy), exercised through
//! `decompilation_craft::formats::load` unless noted.
//!
//! BFD verdicts these vectors encode: a bad checksum is fatal,
//! not warn-and-skip (ihex.c:330-343) -- so `parse_ihex` and the
//! loader both stay strict and there is no lenient mode; a file
//! ending at a record boundary without EOF loads (ihex.c:473-477);
//! EOF stops the scan and its address field is the transfer
//! address (ihex.c:380-385); type 05 with a 2-byte count adds
//! `value << 16` to the start address (ihex.c:441-456); a
//! zero-length data record makes no section (ihex.c:347-378);
//! hex letters stop at `f` (ihex.c:295-302,321-328, libiberty
//! `hex_p`). Where this loader deliberately diverges from BFD
//! (sorting/merging out-of-order and overlapping records instead
//! of BFD's per-run sections, ihex.c:347-378), the test says so.

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::ihex::{IhexLoader, parse_ihex};
use decompilation_craft::formats::load;

/// Build one record with a correct checksum.
fn rec(addr: u16, ty: u8, data: &[u8]) -> String {
    let mut bytes = vec![data.len() as u8, (addr >> 8) as u8, addr as u8, ty];
    bytes.extend_from_slice(data);
    let sum: u8 = bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    bytes.push(sum.wrapping_neg());
    let mut s = String::from(":");
    for b in &bytes {
        s.push_str(&format!("{b:02X}"));
    }
    s
}

fn text(records: &[String]) -> Vec<u8> {
    let mut s = records.join("\n");
    s.push('\n');
    s.into_bytes()
}

fn seg_addrs(db: &decompilation_craft::model::Database) -> Vec<(u64, Vec<u8>)> {
    db.segments
        .iter()
        .map(|s| (s.addr, s.data.clone()))
        .collect()
}

#[test]
fn bad_checksum_is_fatal_like_bfd() {
    // Correct checksum for this record ends DB; 00 is wrong.
    // BFD reports "bad checksum" and fails the whole scan
    // (ihex.c:334-343), so the strict public parser and the
    // loader both refuse the file: no lenient skip mode.
    let bytes = b":08010000554889E531C05DC300\n:00000001FF\n";
    let err = load(bytes, None).unwrap_err();
    assert!(err.contains("bad checksum"), "{err}");
    assert!(err.contains("line 1"), "{err}");
    let err = parse_ihex(bytes).unwrap_err();
    assert!(err.contains("bad checksum"), "{err}");
}

#[test]
fn missing_eof_record_is_tolerated() {
    // Clean end of file without type 01: BFD returns success
    // (ihex.c:473-477). Entry defaults to the lowest region.
    let bytes = text(&[rec(0x100, 0, &[0x90])]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(db.format, "ihex");
    assert_eq!(seg_addrs(&db), vec![(0x100u64, vec![0x90])]);
    assert_eq!(db.entry, 0x100);
}

#[test]
fn out_of_order_records_are_sorted_and_gaps_split() {
    // Later-address record first in the file. BFD would create
    // its sections in file order (ihex.c:363-376); this loader
    // sorts by address and still splits at the gap.
    let bytes = text(&[rec(0x10, 0, &[0xC3]), rec(0x00, 0, &[0x90]), rec(0, 1, &[])]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(
        seg_addrs(&db),
        vec![(0u64, vec![0x90]), (0x10u64, vec![0xC3])]
    );
    assert_eq!(db.entry, 0);
}

#[test]
fn out_of_order_contiguous_records_merge() {
    // 0xC3 at 0 recorded after 0x90 at 1: one merged region in
    // address order.
    let bytes = text(&[rec(0x01, 0, &[0x90]), rec(0x00, 0, &[0xC3]), rec(0, 1, &[])]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(seg_addrs(&db), vec![(0u64, vec![0xC3, 0x90])]);
}

#[test]
fn overlap_later_file_record_wins_even_when_it_starts_lower() {
    // Divergence from BFD documented at the top: AAx4 at 2 first,
    // BBx4 at 0 second. File-order-last wins the overlap at 2..4.
    let bytes = text(&[
        rec(2, 0, &[0xAA, 0xAA, 0xAA, 0xAA]),
        rec(0, 0, &[0xBB, 0xBB, 0xBB, 0xBB]),
        rec(0, 1, &[]),
    ]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(
        seg_addrs(&db),
        vec![(0u64, vec![0xBB, 0xBB, 0xBB, 0xBB, 0xAA, 0xAA])]
    );
}

#[test]
fn record_filling_gap_bridges_regions() {
    // Two disjoint records, then one recorded last that fills
    // the gap between them: a single contiguous region.
    let bytes = text(&[
        rec(0, 0, &[0x11, 0x22]),
        rec(4, 0, &[0x33, 0x44]),
        rec(2, 0, &[0x55, 0x66]),
        rec(0, 1, &[]),
    ]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(
        seg_addrs(&db),
        vec![(0u64, vec![0x11, 0x22, 0x55, 0x66, 0x33, 0x44])]
    );
}

#[test]
fn start_linear_two_byte_form_sets_entry_without_following_data() {
    // Type 05 with byte count 2 (libbfd ihex.c:443-454): the
    // upper half 0x0001 gives entry 0x10000 with no data after it.
    let bytes = text(&[
        rec(0, 4, &[0x00, 0x01]),
        rec(0, 0, &[0x90]),
        rec(0, 5, &[0x00, 0x01]),
        rec(0, 1, &[]),
    ]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(seg_addrs(&db), vec![(0x10000u64, vec![0x90])]);
    assert_eq!(db.entry, 0x10000);
    assert_eq!(db.functions[0].addr, 0x10000);
}

#[test]
fn start_linear_entry_need_not_point_into_data() {
    // Type 05 (4-byte) with no data after it, entry outside every
    // region: still the entry, with an instruction-less start func.
    let bytes = text(&[
        rec(0, 0, &[0x90]),
        rec(0, 5, &[0x00, 0x01, 0x01, 0x00]),
        rec(0, 1, &[]),
    ]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(db.entry, 0x10100);
    assert_eq!(db.functions[0].addr, 0x10100);
}

#[test]
fn lowercase_hex_loads_and_zero_eof_address_keeps_lowest_entry() {
    // libiberty `hex_p` accepts a-f (ihex.c:137,295-302). The EOF
    // address field is 0, which BFD treats as "no start"
    // (ihex.c:254,382-383); the loader defaults to the lowest
    // region rather than entry 0.
    let bytes = b":08010000554889e531c05dc3db\n:00000001ff\n";
    let db = load(bytes, None).unwrap();
    assert_eq!(
        seg_addrs(&db),
        vec![(
            0x100u64,
            vec![0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]
        )]
    );
    assert_eq!(db.entry, 0x100);
}

#[test]
fn long_record_255_bytes_loads() {
    // Byte count is one byte, so 255 data bytes is the longest
    // record; BFD grows its buffer to fit (ihex.c:309-316).
    let bytes = text(&[rec(0, 0, &[0x90; 255]), rec(0, 1, &[])]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(seg_addrs(&db), vec![(0u64, vec![0x90; 255])]);
}

#[test]
fn zero_length_data_record_creates_no_region() {
    // Type 00 with len 0 at a disjoint address: BFD only creates
    // a section when len > 0 (ihex.c:356-377).
    let bytes = text(&[rec(0, 0, &[0x90]), rec(0x50, 0, &[]), rec(0, 1, &[])]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(seg_addrs(&db), vec![(0u64, vec![0x90])]);
}

#[test]
fn eof_address_is_transfer_address_and_scan_stops() {
    // EOF with a 2-byte count at addr 0x0200 (accepted here as in
    // libbfd ihex.c:380-385; its data is ignored): entry 0x200,
    // and the data record after EOF is never loaded.
    let bytes = text(&[
        rec(0x100, 0, &[0x90]),
        rec(0x200, 1, &[0xAA, 0xBB]),
        rec(0x300, 0, &[0xC3]),
    ]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(seg_addrs(&db), vec![(0x100u64, vec![0x90])]);
    assert_eq!(db.entry, 0x200);
}

#[test]
fn record_crossing_64k_boundary_stays_one_region() {
    // On read, BFD extends the current section by len without
    // splitting at 0x10000 (ihex.c:349-355); only its writer
    // splits records there (ihex.c:857-859).
    let bytes = text(&[rec(0xFFF0, 0, &[0x90; 0x20]), rec(0, 1, &[])]);
    let db = load(&bytes, None).unwrap();
    assert_eq!(seg_addrs(&db), vec![(0xFFF0u64, vec![0x90; 0x20])]);
}

#[test]
fn far_apart_records_do_not_materialise_the_gap() {
    // Hostile sparse gap: 1 byte at 0, 1 byte at 0x7FFF0000 (via a
    // type 04 base). The ~2 GiB gap must not be zero-filled into a
    // segment (the uncapped `resize` class capped in pe.rs/coff.rs/
    // dotnet.rs at 16 MiB past the raw data): both bytes load at
    // their own addresses, in segments no larger than legit + 16 MiB.
    let bytes = text(&[
        rec(0, 0, &[0x90]),
        rec(0, 4, &[0x7F, 0xFF]),
        rec(0, 0, &[0xC3]),
        rec(0, 1, &[]),
    ]);
    let regions = parse_ihex(&bytes).unwrap();
    assert_eq!(
        regions,
        vec![(0u64, vec![0x90]), (0x7FFF_0000u64, vec![0xC3])]
    );
    let db = load(&bytes, None).unwrap();
    assert_eq!(
        seg_addrs(&db),
        vec![(0u64, vec![0x90]), (0x7FFF_0000u64, vec![0xC3])]
    );
    for seg in &db.segments {
        assert!(
            seg.data.len() <= 1 + 16 * 1024 * 1024,
            "segment {} materialised {} bytes for a 1-byte record",
            seg.name,
            seg.data.len()
        );
    }
}

#[test]
fn hex_letters_beyond_f_are_rejected_by_loader() {
    // `formats::load` would mask this (no loader detects the
    // file, so it falls through to raw), so call the ihex loader
    // directly: BFD's ISHEX checks reject g-z (ihex.c:295-302).
    for bytes in [&b":01000000G06F\n"[..], b":01000000g06f\n"] {
        let err = IhexLoader.load(bytes, None).unwrap_err();
        assert!(err.contains("non-hex"), "{err}");
        let err = parse_ihex(bytes).unwrap_err();
        assert!(err.contains("non-hex"), "{err}");
    }
}
