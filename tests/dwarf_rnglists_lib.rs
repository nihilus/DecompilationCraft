//! Library tests for the DWARF5 `.debug_rnglists` parser and the
//! DWARF4 `.debug_ranges` parser in `src/symbols/dwarf.rs`, exercised
//! through the public `decompilation_craft::symbols::dwarf` API on
//! synthetic section bytes (no ELF needed: the parsers take section
//! slices), plus one end-to-end DIE-wiring test through `parse()`.
//!
//! Entry encodings follow DWARF5 Table 7.25: end_of_list 0x00,
//! base_addressx 0x01, startx_endx 0x02, startx_length 0x03,
//! offset_pair 0x04, base_address 0x05, start_end 0x06,
//! start_length 0x07. Header: unit_length, version (uhalf),
//! address_size, segment_selector_size, offsets_count (uword), then
//! the offsets table (entries relative to the table's first byte).

use decompilation_craft::symbols::dwarf::{
    RngList, parse, parse_debug_ranges, parse_rnglists, parse_rnglists_resolved,
};

fn uleb(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    out
}

fn addr_bytes(v: u64, size: u8) -> Vec<u8> {
    v.to_le_bytes()[..size as usize].to_vec()
}

fn base_address(v: u64, size: u8) -> Vec<u8> {
    let mut o = vec![0x05];
    o.extend(addr_bytes(v, size));
    o
}

fn offset_pair(b: u64, e: u64) -> Vec<u8> {
    let mut o = vec![0x04];
    o.extend(uleb(b));
    o.extend(uleb(e));
    o
}

fn start_end(s: u64, e: u64, size: u8) -> Vec<u8> {
    let mut o = vec![0x06];
    o.extend(addr_bytes(s, size));
    o.extend(addr_bytes(e, size));
    o
}

fn start_length(s: u64, len: u64, size: u8) -> Vec<u8> {
    let mut o = vec![0x07];
    o.extend(addr_bytes(s, size));
    o.extend(uleb(len));
    o
}

fn list(parts: &[&[u8]]) -> Vec<u8> {
    let mut o = Vec::new();
    for p in parts {
        o.extend_from_slice(p);
    }
    o.push(0x00);
    o
}

/// One `.debug_rnglists` contribution holding `lists` (end_of_list
/// included in each), with an offsets-table entry per list when
/// `with_table`. Returns the section and each list's section offset.
fn rnglists_unit(
    dwarf64: bool,
    addr_size: u8,
    lists: &[Vec<u8>],
    with_table: bool,
) -> (Vec<u8>, Vec<u64>) {
    let word: u32 = if dwarf64 { 8 } else { 4 };
    let header_len = (if dwarf64 { 12 } else { 4 } + 8) as u64;
    let table_len = if with_table {
        lists.len() as u64 * word as u64
    } else {
        0
    };
    let lists_start = header_len + table_len;
    let mut rel_offsets = Vec::new();
    let mut acc = table_len;
    for l in lists {
        rel_offsets.push(acc);
        acc += l.len() as u64;
    }
    let body_len = 8 + table_len as usize + lists.iter().map(|l| l.len()).sum::<usize>();
    let mut sec = Vec::new();
    if dwarf64 {
        sec.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        sec.extend_from_slice(&(body_len as u64).to_le_bytes());
    } else {
        sec.extend_from_slice(&(body_len as u32).to_le_bytes());
    }
    sec.extend_from_slice(&5u16.to_le_bytes());
    sec.push(addr_size);
    sec.push(0);
    sec.extend_from_slice(&(if with_table { lists.len() as u32 } else { 0 }).to_le_bytes());
    if with_table {
        for rel in &rel_offsets {
            if dwarf64 {
                sec.extend_from_slice(&rel.to_le_bytes());
            } else {
                sec.extend_from_slice(&(*rel as u32).to_le_bytes());
            }
        }
    }
    let mut offs = Vec::new();
    let mut cur = lists_start;
    for l in lists {
        offs.push(cur);
        sec.extend_from_slice(l);
        cur += l.len() as u64;
    }
    (sec, offs)
}

#[test]
fn offset_pair_with_base_address_resolves_absolute() {
    let l = list(&[
        &base_address(0x401000, 8),
        &offset_pair(0x00, 0x40),
        &offset_pair(0x100, 0x180),
    ]);
    let (sec, offs) = rnglists_unit(false, 8, &[l], true);
    assert_eq!(offs, vec![16]);
    assert_eq!(
        parse_rnglists(&sec, false, 8),
        vec![RngList {
            offset: 16,
            entries: vec![(0x401000, 0x401040), (0x401100, 0x401180)],
        }]
    );
}

#[test]
fn offset_pair_uses_supplied_cu_base_in_resolved_parse() {
    let l = list(&[&offset_pair(0x10, 0x20)]);
    let (sec, _) = rnglists_unit(false, 8, &[l], false);
    // Without a CU base the pair stays a raw offset from 0.
    assert_eq!(
        parse_rnglists(&sec, false, 8)[0].entries,
        vec![(0x10, 0x20)]
    );
    // With the CU low_pc as base it resolves absolute.
    assert_eq!(
        parse_rnglists_resolved(&sec, false, 8, &[], 0, 0x400000)[0].entries,
        vec![(0x400010, 0x400020)]
    );
}

#[test]
fn start_end_and_start_length_entries() {
    let l = list(&[
        &start_end(0x500000, 0x500080, 8),
        &start_length(0x600000, 0x30, 8),
    ]);
    let (sec, offs) = rnglists_unit(false, 8, &[l], true);
    let got = parse_rnglists(&sec, false, 8);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].offset, offs[0]);
    assert_eq!(
        got[0].entries,
        vec![(0x500000, 0x500080), (0x600000, 0x600030)]
    );
}

#[test]
fn addrx_entries_resolve_with_debug_addr_and_skip_without() {
    // .debug_addr: 8-byte dummy contribution header, then 3 entries.
    let mut addr_tab = vec![0u8; 8];
    for a in [0x500000u64, 0x500100, 0x600000] {
        addr_tab.extend_from_slice(&a.to_le_bytes());
    }
    let mut l = vec![0x01];
    l.extend(uleb(2)); // base_addressx 2 -> 0x600000
    l.extend(offset_pair(0x00, 0x10));
    l.push(0x02);
    l.extend(uleb(0));
    l.extend(uleb(1)); // startx_endx 0,1
    l.push(0x03);
    l.extend(uleb(1));
    l.extend(uleb(0x20)); // startx_length 1, 0x20
    l.push(0x00);
    let (sec, _) = rnglists_unit(false, 8, &[l], true);

    let got = parse_rnglists_resolved(&sec, false, 8, &addr_tab, 8, 0);
    assert_eq!(
        got[0].entries,
        vec![
            (0x600000, 0x600010),
            (0x500000, 0x500100),
            (0x500100, 0x500120)
        ]
    );
    // Documented limit of the 3-arg parser: every *_x entry and the
    // base_addressx are dropped, leaving only the offset_pair at
    // base 0.
    assert_eq!(parse_rnglists(&sec, false, 8)[0].entries, vec![(0, 0x10)]);
}

#[test]
fn dwarf64_header_selects_wide_lengths_and_offsets() {
    let l = list(&[&start_end(0x1000, 0x1040, 4)]);
    let (sec, offs) = rnglists_unit(true, 4, &[l], true);
    assert_eq!(offs, vec![28]);
    assert_eq!(
        parse_rnglists(&sec, true, 8),
        vec![RngList {
            offset: 28,
            entries: vec![(0x1000, 0x1040)],
        }]
    );
}

#[test]
fn multiple_lists_sorted_and_deduplicated() {
    let a = list(&[&start_length(0x1000, 0x10, 8)]);
    let b = list(&[&start_length(0x2000, 0x20, 8)]);
    let (sec, offs) = rnglists_unit(false, 8, &[a, b], true);
    let got = parse_rnglists(&sec, false, 8);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].offset, offs[0]);
    assert_eq!(got[1].offset, offs[1]);
    assert_eq!(got[1].entries, vec![(0x2000, 0x2020)]);
}

#[test]
fn malformed_sections_yield_short_results_not_panics() {
    assert!(parse_rnglists(&[], false, 8).is_empty());
    assert!(parse_rnglists(&[0xff, 0xff], false, 8).is_empty());
    // Unknown RLE kind (0x08) in an otherwise valid unit: list dropped.
    let (sec, _) = rnglists_unit(false, 8, &[vec![0x08, 0x00]], true);
    assert!(parse_rnglists(&sec, false, 8).is_empty());
    // Truncated list (no end_of_list before the unit ends).
    let (sec, _) = rnglists_unit(false, 8, &[offset_pair(0, 0x10)], true);
    assert!(parse_rnglists(&sec, false, 8).is_empty());
    // Header claims an offsets table that does not fit the unit.
    let mut bad = Vec::new();
    bad.extend_from_slice(&12u32.to_le_bytes());
    bad.extend_from_slice(&5u16.to_le_bytes());
    bad.push(8);
    bad.push(0);
    bad.extend_from_slice(&99u32.to_le_bytes());
    assert!(parse_rnglists(&bad, false, 8).is_empty());
}

#[test]
fn debug_ranges_v4_pairs_are_offsets_from_base() {
    let mut sec = Vec::new();
    let pair = |b: u64, e: u64| {
        let mut v = b.to_le_bytes().to_vec();
        v.extend_from_slice(&e.to_le_bytes());
        v
    };
    // List 0: plain offset pairs from the CU base, then terminator.
    sec.extend(pair(0x10, 0x20));
    sec.extend(pair(0x30, 0x40));
    sec.extend(pair(0, 0));
    // List 1: base-selection entry (all-ones begin), then a pair.
    sec.extend(pair(u64::MAX, 0x5000));
    sec.extend(pair(1, 2));
    sec.extend(pair(0, 0));

    assert_eq!(
        parse_debug_ranges(&sec, 8, 0x400000),
        vec![
            RngList {
                offset: 0,
                entries: vec![(0x400010, 0x400020), (0x400030, 0x400040)],
            },
            RngList {
                offset: 48,
                entries: vec![(0x5001, 0x5002)],
            },
        ]
    );
    // Truncated tail: the good lists survive, the partial one is cut.
    let mut trunc = sec.clone();
    trunc.extend(pair(0x99, 0x88));
    assert!(parse_debug_ranges(&trunc, 8, 0).len() >= 2);
    assert!(parse_debug_ranges(&[0x01, 0x02], 8, 0).is_empty());
}

fn db_with_sections(sections: Vec<(&str, Vec<u8>)>) -> decompilation_craft::model::Database {
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    for (name, data) in sections {
        db.debug_sections.push((name.to_string(), data));
    }
    db
}

#[test]
fn die_ranges_wire_subprogram_bounds_v5() {
    // Abbrev: 1 = CU (low_pc addr, rnglists_base sec_offset, children),
    // 2 = subprogram (name string, ranges sec_offset),
    // 3 = subprogram (name string, ranges rnglistx).
    let abbrev: &[u8] = &[
        1, 0x11, 1, 0x11, 0x01, 0x74, 0x17, 0, 0, //
        2, 0x2e, 0, 0x03, 0x08, 0x55, 0x17, 0, 0, //
        3, 0x2e, 0, 0x03, 0x08, 0x55, 0x23, 0, 0, //
        0,
    ];
    // DIEs: CU(low_pc=0x400000, rnglists_base=12),
    // "hot" ranges sec_offset 4 (relative to rnglists_base -> list at
    // 16), "cold" ranges rnglistx 0 (table[0]=4 -> list at 16).
    let mut dies = vec![1u8];
    dies.extend(addr_bytes(0x400000, 8));
    dies.extend_from_slice(&12u32.to_le_bytes());
    dies.push(2);
    dies.extend_from_slice(b"hot\0");
    dies.extend_from_slice(&4u32.to_le_bytes());
    dies.push(3);
    dies.extend_from_slice(b"cold\0");
    dies.push(0x00);
    dies.push(0x00);
    let mut info = Vec::new();
    let unit_len = (2 + 1 + 1 + 4 + dies.len()) as u32;
    info.extend_from_slice(&unit_len.to_le_bytes());
    info.extend_from_slice(&5u16.to_le_bytes());
    info.push(1); // DW_UT_compile
    info.push(8); // address size
    info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset

    info.extend_from_slice(&dies);

    let l = list(&[&offset_pair(0x10, 0x50)]);
    let (rnglists, _) = rnglists_unit(false, 8, &[l], true);
    let db = db_with_sections(vec![
        ("debug_info", info),
        ("debug_abbrev", abbrev.to_vec()),
        ("debug_rnglists", rnglists),
    ]);
    let (funcs, _, _) = parse(&db).expect("synthetic CU parses");
    let by_name = |n: &str| funcs.iter().find(|f| f.name == n).expect(n);
    for name in ["hot", "cold"] {
        let f = by_name(name);
        assert_eq!((f.addr, f.size), (0x400010, 0x40), "{name}");
        assert_eq!(f.ranges, vec![(0x400010, 0x400050)], "{name}");
    }
}

#[test]
fn die_ranges_wire_subprogram_bounds_v4() {
    // DWARF4 CU header (abbrev_off, then address_size), CU low_pc,
    // subprogram with DW_AT_ranges sec_offset into .debug_ranges.
    let abbrev: &[u8] = &[
        1, 0x11, 1, 0x11, 0x01, 0, 0, //
        2, 0x2e, 0, 0x03, 0x08, 0x55, 0x17, 0, 0, //
        0,
    ];
    let mut dies = vec![1u8];
    dies.extend(addr_bytes(0x400000, 8));
    dies.push(2);
    dies.extend_from_slice(b"warm\0");
    dies.extend_from_slice(&0u32.to_le_bytes()); // ranges offset 0
    dies.push(0x00);
    let mut info = Vec::new();
    let unit_len = (2 + 4 + 1 + dies.len()) as u32;
    info.extend_from_slice(&unit_len.to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
    info.push(8); // address size
    info.extend_from_slice(&dies);

    let mut ranges = Vec::new();
    ranges.extend(addr_bytes(0x20, 8));
    ranges.extend(addr_bytes(0x60, 8));
    ranges.extend(addr_bytes(0, 8));
    ranges.extend(addr_bytes(0, 8));
    let db = db_with_sections(vec![
        ("debug_info", info),
        ("debug_abbrev", abbrev.to_vec()),
        ("debug_ranges", ranges),
    ]);
    let (funcs, _, _) = parse(&db).expect("synthetic v4 CU parses");
    let f = funcs.iter().find(|f| f.name == "warm").expect("warm");
    assert_eq!((f.addr, f.size), (0x400020, 0x40));
    assert_eq!(f.ranges, vec![(0x400020, 0x400060)]);
}
