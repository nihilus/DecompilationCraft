//! Library tests for the DWARF5 `.debug_loclists` parser and the
//! DWARF4 `.debug_loc` parser in `src/symbols/dwarf.rs`, exercised
//! through the public `decompilation_craft::symbols::dwarf` API on
//! synthetic section bytes (no ELF needed: the parsers take section
//! slices), plus end-to-end DIE-wiring tests through `parse()`.
//!
//! Entry encodings follow DWARF5 Table 7.10: end_of_list 0x00,
//! base_addressx 0x01, startx_endx 0x02, startx_length 0x03,
//! offset_pair 0x04, default_location 0x05, base_address 0x06,
//! start_end 0x07, start_length 0x08. Header: unit_length, version
//! (uhalf, 5), address_size, segment_selector_size,
//! offsets_count (uword), then the offsets table (entries relative
//! to the table's first byte).

use decompilation_craft::symbols::dwarf::{
    LocEntry, LocList, parse, parse_debug_loc, parse_loclists, parse_loclists_resolved,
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

fn counted(expr: &[u8]) -> Vec<u8> {
    let mut o = uleb(expr.len() as u64);
    o.extend_from_slice(expr);
    o
}

/// DW_OP_fbreg -24 / DW_OP_fbreg +16 / DW_OP_breg6 +8 / DW_OP_reg3.
const FBREG_NEG24: &[u8] = &[0x91, 0x68];
const FBREG_POS16: &[u8] = &[0x91, 0x10];
const BREG6_POS8: &[u8] = &[0x76, 0x08];
const REG3: &[u8] = &[0x53];

fn base_address(v: u64, size: u8) -> Vec<u8> {
    let mut o = vec![0x06];
    o.extend(addr_bytes(v, size));
    o
}

fn offset_pair(b: u64, e: u64, expr: &[u8]) -> Vec<u8> {
    let mut o = vec![0x04];
    o.extend(uleb(b));
    o.extend(uleb(e));
    o.extend(counted(expr));
    o
}

fn start_end(s: u64, e: u64, size: u8, expr: &[u8]) -> Vec<u8> {
    let mut o = vec![0x07];
    o.extend(addr_bytes(s, size));
    o.extend(addr_bytes(e, size));
    o.extend(counted(expr));
    o
}

fn start_length(s: u64, len: u64, size: u8, expr: &[u8]) -> Vec<u8> {
    let mut o = vec![0x08];
    o.extend(addr_bytes(s, size));
    o.extend(uleb(len));
    o.extend(counted(expr));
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

/// One `.debug_loclists` contribution holding `lists` (end_of_list
/// included in each), with an offsets-table entry per list when
/// `with_table`. Returns the section and each list's section offset.
fn loclists_unit(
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
        &offset_pair(0x00, 0x40, FBREG_NEG24),
        &offset_pair(0x100, 0x180, BREG6_POS8),
    ]);
    let (sec, offs) = loclists_unit(false, 8, &[l], true);
    assert_eq!(offs, vec![16]);
    assert_eq!(
        parse_loclists(&sec, false, 8),
        vec![LocList {
            offset: 16,
            entries: vec![
                LocEntry {
                    begin: 0x401000,
                    end: 0x401040,
                    location: FBREG_NEG24.to_vec(),
                },
                LocEntry {
                    begin: 0x401100,
                    end: 0x401180,
                    location: BREG6_POS8.to_vec(),
                },
            ],
            default_location: None,
        }]
    );
}

#[test]
fn offset_pair_uses_supplied_cu_base_in_resolved_parse() {
    let l = list(&[&offset_pair(0x10, 0x20, REG3)]);
    let (sec, _) = loclists_unit(false, 8, &[l], false);
    // Without a CU base the pair stays a raw offset from 0.
    assert_eq!(
        parse_loclists(&sec, false, 8)[0].entries,
        vec![LocEntry {
            begin: 0x10,
            end: 0x20,
            location: REG3.to_vec(),
        }]
    );
    // With the CU low_pc as base it resolves absolute.
    assert_eq!(
        parse_loclists_resolved(&sec, false, 8, &[], 0, 0x400000)[0].entries,
        vec![LocEntry {
            begin: 0x400010,
            end: 0x400020,
            location: REG3.to_vec(),
        }]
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
    l.extend(offset_pair(0x00, 0x10, REG3));
    l.push(0x02);
    l.extend(uleb(0));
    l.extend(uleb(1)); // startx_endx 0,1
    l.extend(counted(FBREG_POS16));
    l.push(0x03);
    l.extend(uleb(1));
    l.extend(uleb(0x20)); // startx_length 1, 0x20
    l.extend(counted(BREG6_POS8));
    l.push(0x00);
    let (sec, _) = loclists_unit(false, 8, &[l], true);

    let got = parse_loclists_resolved(&sec, false, 8, &addr_tab, 8, 0);
    assert_eq!(
        got[0].entries,
        vec![
            LocEntry {
                begin: 0x600000,
                end: 0x600010,
                location: REG3.to_vec(),
            },
            LocEntry {
                begin: 0x500000,
                end: 0x500100,
                location: FBREG_POS16.to_vec(),
            },
            LocEntry {
                begin: 0x500100,
                end: 0x500120,
                location: BREG6_POS8.to_vec(),
            },
        ]
    );
    // Documented limit of the 3-arg parser: every *_x entry and the
    // base_addressx are dropped, leaving only the offset_pair at
    // base 0.
    assert_eq!(
        parse_loclists(&sec, false, 8)[0].entries,
        vec![LocEntry {
            begin: 0,
            end: 0x10,
            location: REG3.to_vec(),
        }]
    );
}

#[test]
fn start_end_start_length_and_default_location_entries() {
    let mut default = vec![0x05];
    default.extend(counted(REG3));
    let l = list(&[
        &start_end(0x500000, 0x500080, 8, FBREG_POS16),
        &start_length(0x600000, 0x30, 8, BREG6_POS8),
        &default,
    ]);
    let (sec, offs) = loclists_unit(false, 8, &[l], true);
    let got = parse_loclists(&sec, false, 8);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].offset, offs[0]);
    assert_eq!(
        got[0].entries,
        vec![
            LocEntry {
                begin: 0x500000,
                end: 0x500080,
                location: FBREG_POS16.to_vec(),
            },
            LocEntry {
                begin: 0x600000,
                end: 0x600030,
                location: BREG6_POS8.to_vec(),
            },
        ]
    );
    assert_eq!(got[0].default_location.as_deref(), Some(REG3));
}

#[test]
fn dwarf64_header_selects_wide_lengths_and_offsets() {
    let l = list(&[&start_end(0x1000, 0x1040, 4, REG3)]);
    let (sec, offs) = loclists_unit(true, 4, &[l], true);
    assert_eq!(offs, vec![28]);
    assert_eq!(
        parse_loclists(&sec, true, 8),
        vec![LocList {
            offset: 28,
            entries: vec![LocEntry {
                begin: 0x1000,
                end: 0x1040,
                location: REG3.to_vec(),
            }],
            default_location: None,
        }]
    );
}

#[test]
fn multiple_lists_sorted_and_deduplicated() {
    let a = list(&[&start_length(0x1000, 0x10, 8, REG3)]);
    let b = list(&[&start_length(0x2000, 0x20, 8, FBREG_POS16)]);
    let (sec, offs) = loclists_unit(false, 8, &[a, b], true);
    let got = parse_loclists(&sec, false, 8);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].offset, offs[0]);
    assert_eq!(got[1].offset, offs[1]);
    assert_eq!(got[1].entries[0].begin, 0x2000);
    assert_eq!(got[1].entries[0].end, 0x2020);
}

#[test]
fn malformed_sections_yield_short_results_not_panics() {
    assert!(parse_loclists(&[], false, 8).is_empty());
    assert!(parse_loclists(&[0xff, 0xff], false, 8).is_empty());
    // Unknown LLE kind (0x09) in an otherwise valid unit: list dropped.
    let (sec, _) = loclists_unit(false, 8, &[vec![0x09, 0x00]], true);
    assert!(parse_loclists(&sec, false, 8).is_empty());
    // Truncated list (no end_of_list before the unit ends).
    let (sec, _) = loclists_unit(false, 8, &[offset_pair(0, 0x10, REG3)], true);
    assert!(parse_loclists(&sec, false, 8).is_empty());
    // Inverted offset_pair: strict parse rejects the list.
    let (sec, _) = loclists_unit(false, 8, &[list(&[&offset_pair(0x20, 0x10, REG3)])], true);
    assert!(parse_loclists(&sec, false, 8).is_empty());
    // Header claims an offsets table that does not fit the unit.
    let mut bad = Vec::new();
    bad.extend_from_slice(&12u32.to_le_bytes());
    bad.extend_from_slice(&5u16.to_le_bytes());
    bad.push(8);
    bad.push(0);
    bad.extend_from_slice(&99u32.to_le_bytes());
    assert!(parse_loclists(&bad, false, 8).is_empty());
}

#[test]
fn debug_loc_v4_entries_are_offsets_from_base_with_base_selection() {
    let mut sec = Vec::new();
    let entry = |b: u64, e: u64, expr: &[u8]| {
        let mut v = b.to_le_bytes().to_vec();
        v.extend_from_slice(&e.to_le_bytes());
        v.extend_from_slice(&(expr.len() as u16).to_le_bytes());
        v.extend_from_slice(expr);
        v
    };
    let pair = |b: u64, e: u64| {
        let mut v = b.to_le_bytes().to_vec();
        v.extend_from_slice(&e.to_le_bytes());
        v
    };
    // List 0: plain offset entries from the CU base, then terminator.
    sec.extend(entry(0x10, 0x20, FBREG_NEG24));
    sec.extend(entry(0x30, 0x40, REG3));
    sec.extend(pair(0, 0));
    // List 1: base-selection entry (all-ones begin), then an entry.
    sec.extend(pair(u64::MAX, 0x5000));
    sec.extend(entry(1, 2, BREG6_POS8));
    sec.extend(pair(0, 0));

    assert_eq!(
        parse_debug_loc(&sec, 8, 0x400000),
        vec![
            LocList {
                offset: 0,
                entries: vec![
                    LocEntry {
                        begin: 0x400010,
                        end: 0x400020,
                        location: FBREG_NEG24.to_vec(),
                    },
                    LocEntry {
                        begin: 0x400030,
                        end: 0x400040,
                        location: REG3.to_vec(),
                    },
                ],
                default_location: None,
            },
            LocList {
                offset: 55,
                entries: vec![LocEntry {
                    begin: 0x5001,
                    end: 0x5002,
                    location: BREG6_POS8.to_vec(),
                }],
                default_location: None,
            },
        ]
    );
    assert!(parse_debug_loc(&[], 8, 0).is_empty());
    assert!(parse_debug_loc(&[0x01, 0x02], 8, 0).is_empty());
}

fn db_with_sections(sections: Vec<(&str, Vec<u8>)>) -> decompilation_craft::model::Database {
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    for (name, data) in sections {
        db.debug_sections.push((name.to_string(), data));
    }
    db
}

#[test]
fn die_location_wires_loclistx_and_sec_offset_v5() {
    // Abbrev: 1 = CU (low_pc addr, loclists_base sec_offset, children),
    // 2 = subprogram (name string, low_pc addr, children),
    // 3 = variable (name string, location loclistx),
    // 4 = variable (name string, location sec_offset).
    let abbrev: &[u8] = &[
        1, 0x11, 1, 0x11, 0x01, 0x8c, 0x01, 0x17, 0, 0, // (0x8c,0x01)=ULEB 0x8c
        2, 0x2e, 1, 0x03, 0x08, 0x11, 0x01, 0, 0, //
        3, 0x34, 0, 0x03, 0x08, 0x02, 0x22, 0, 0, //
        4, 0x34, 0, 0x03, 0x08, 0x02, 0x17, 0, 0, //
        0,
    ];
    // Lists resolve offset_pairs from the CU base 0x400000. The
    // subprogram sits at 0x401000, inside both lists' ranges.
    let list0 = list(&[
        &offset_pair(0x1000, 0x1040, FBREG_NEG24),
        &offset_pair(0x2000, 0x2040, REG3),
    ]);
    let list1 = list(&[&offset_pair(0x1000, 0x1010, REG3)]);
    let (loclists, list_offs) = loclists_unit(false, 8, &[list0.clone(), list1], true);
    // loclists_base = 12 (first offsets-table byte; dwarf32 header).
    // sec_offset for v2 is relative to that base (the base-first
    // candidate), pointing at the second list.
    let sec_rel = (list_offs[1] - 12) as u32;
    assert_eq!(list_offs[0], 20);

    let mut dies = vec![1u8];
    dies.extend(addr_bytes(0x400000, 8)); // CU low_pc
    dies.extend_from_slice(&12u32.to_le_bytes()); // loclists_base
    dies.push(2);
    dies.extend_from_slice(b"hot\0");
    dies.extend(addr_bytes(0x401000, 8)); // subprogram low_pc
    dies.push(3);
    dies.extend_from_slice(b"v1\0");
    dies.push(0x00); // loclistx 0
    dies.push(4);
    dies.extend_from_slice(b"v2\0");
    dies.extend_from_slice(&sec_rel.to_le_bytes());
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

    let db = db_with_sections(vec![
        ("debug_info", info),
        ("debug_abbrev", abbrev.to_vec()),
        ("debug_loclists", loclists),
    ]);
    let (funcs, _, _) = parse(&db).expect("synthetic CU parses");
    let f = funcs.iter().find(|f| f.name == "hot").expect("hot");
    assert_eq!(f.locals, vec!["v1".to_string(), "v2".to_string()]);
    // v1: loclistx 0, entry covering 0x401000 is fbreg-24.
    // v2: sec_offset to list 1, its covering entry is reg3.
    assert_eq!(
        f.local_locations,
        vec![
            ("v1".to_string(), "fbreg-24".to_string()),
            ("v2".to_string(), "reg3".to_string()),
        ]
    );
}

#[test]
fn die_location_wires_debug_loc_sec_offset_v4() {
    // DWARF4 CU header (abbrev_off, then address_size), CU low_pc,
    // subprogram low_pc, variable with DW_AT_location sec_offset
    // into .debug_loc. Abbrev: 1 = CU, 2 = subprogram, 3 = variable.
    let abbrev: &[u8] = &[
        1, 0x11, 1, 0x11, 0x01, 0, 0, //
        2, 0x2e, 1, 0x03, 0x08, 0x11, 0x01, 0, 0, //
        3, 0x34, 0, 0x03, 0x08, 0x02, 0x17, 0, 0, //
        0,
    ];
    let mut dies = vec![1u8];
    dies.extend(addr_bytes(0x400000, 8)); // CU low_pc (base)
    dies.push(2);
    dies.extend_from_slice(b"warm\0");
    dies.extend(addr_bytes(0x400020, 8)); // subprogram low_pc
    dies.push(3);
    dies.extend_from_slice(b"x\0");
    dies.extend_from_slice(&0u32.to_le_bytes()); // location offset 0
    dies.push(0x00);
    dies.push(0x00);
    let mut info = Vec::new();
    let unit_len = (2 + 4 + 1 + dies.len()) as u32;
    info.extend_from_slice(&unit_len.to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
    info.push(8); // address size
    info.extend_from_slice(&dies);

    // One .debug_loc list: offsets from the CU base 0x400000 cover
    // the subprogram at 0x400020 with fbreg+16.
    let mut loc = Vec::new();
    loc.extend(addr_bytes(0x20, 8));
    loc.extend(addr_bytes(0x60, 8));
    loc.extend_from_slice(&(FBREG_POS16.len() as u16).to_le_bytes());
    loc.extend_from_slice(FBREG_POS16);
    loc.extend(addr_bytes(0, 8));
    loc.extend(addr_bytes(0, 8));

    let db = db_with_sections(vec![
        ("debug_info", info),
        ("debug_abbrev", abbrev.to_vec()),
        ("debug_loc", loc),
    ]);
    let (funcs, _, _) = parse(&db).expect("synthetic v4 CU parses");
    let f = funcs.iter().find(|f| f.name == "warm").expect("warm");
    assert_eq!(f.locals, vec!["x".to_string()]);
    assert_eq!(
        f.local_locations,
        vec![("x".to_string(), "fbreg+16".to_string())]
    );
}
