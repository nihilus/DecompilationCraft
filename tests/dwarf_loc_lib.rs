//! Location-list evaluation (`.debug_loc` DWARF4 and earlier,
//! `.debug_loclists` DWARF5) through the public
//! `decompilation_craft::symbols::dwarf` API: synthetic section
//! bytes in, decoded `name@loc`-ready strings out via
//! `parse_debug_loc`/`parse_loclists` + `eval_loc_list`, plus the
//! extended expression ops (`regx`, `push_object_address`, `deref`,
//! `piece`) in `decode_location`.

use decompilation_craft::symbols::dwarf::{
    decode_location, eval_loc_list, parse_debug_loc, parse_loclists, parse_loclists_resolved,
};

fn addr8(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

#[test]
fn debug_loc_v4_entries_covering_pc() {
    // Base 0x401000 (the CU base): [0x00,0x10) fbreg-24, [0x10,0x20) reg3.
    let mut sec = Vec::new();
    sec.extend(addr8(0x00));
    sec.extend(addr8(0x10));
    sec.extend(2u16.to_le_bytes());
    sec.extend([0x91, 0x68]); // DW_OP_fbreg -24
    sec.extend(addr8(0x10));
    sec.extend(addr8(0x20));
    sec.extend(1u16.to_le_bytes());
    sec.extend([0x53]); // DW_OP_reg3
    sec.extend(addr8(0));
    sec.extend(addr8(0)); // end of list
    let lists = parse_debug_loc(&sec, 8, 0x401000);
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0].entries.len(), 2);
    assert_eq!(
        eval_loc_list(&lists[0], 0x401000, 8).as_deref(),
        Some("fbreg-24")
    );
    assert_eq!(
        eval_loc_list(&lists[0], 0x40100f, 8).as_deref(),
        Some("fbreg-24")
    );
    // End is exclusive, next begin inclusive.
    assert_eq!(
        eval_loc_list(&lists[0], 0x401010, 8).as_deref(),
        Some("reg3")
    );
    assert_eq!(
        eval_loc_list(&lists[0], 0x40101f, 8).as_deref(),
        Some("reg3")
    );
    // No covering entry and no default: the list's first entry still
    // surfaces (documented `eval_loc_list` fallback).
    assert_eq!(
        eval_loc_list(&lists[0], 0x401999, 8).as_deref(),
        Some("fbreg-24")
    );
}

#[test]
fn debug_loc_v4_base_selection_entry() {
    // All-ones begin selects a new base; offsets are relative to it.
    let mut sec = Vec::new();
    sec.extend(addr8(u64::MAX));
    sec.extend(addr8(0x402000));
    sec.extend(addr8(0x00));
    sec.extend(addr8(0x08));
    sec.extend(2u16.to_le_bytes());
    sec.extend([0x91, 0x08]); // DW_OP_fbreg +8
    sec.extend(addr8(0));
    sec.extend(addr8(0));
    let lists = parse_debug_loc(&sec, 8, 0x401000);
    assert_eq!(lists.len(), 1);
    assert_eq!(
        eval_loc_list(&lists[0], 0x402000, 8).as_deref(),
        Some("fbreg+8")
    );
    assert_eq!(
        eval_loc_list(&lists[0], 0x401000, 8).as_deref(),
        Some("fbreg+8")
    );
}

#[test]
fn loclists_v5_dwarf32_offset_pair_and_start_end() {
    // Header: version 5, addr size 8, one offsets-table entry (4).
    // List: base_address 0x401000; offset_pair [0,0x10) fbreg-24;
    // start_end [0x401020,0x401030) regx 35; default object; end.
    let mut body = Vec::new();
    body.extend([5, 0, 8, 0]); // version, address_size, segment_size
    body.extend(1u32.to_le_bytes()); // offsets_count
    body.extend(4u32.to_le_bytes()); // offsets[0], rel. to table start
    body.push(0x06); // DW_LLE_base_address
    body.extend(addr8(0x401000));
    body.push(0x04); // DW_LLE_offset_pair
    body.extend([0x00, 0x10, 0x02, 0x91, 0x68]);
    body.push(0x07); // DW_LLE_start_end
    body.extend(addr8(0x401020));
    body.extend(addr8(0x401030));
    body.extend([0x02, 0x90, 35]); // DW_OP_regx 35
    body.push(0x05); // DW_LLE_default_location
    body.extend([0x01, 0x97]); // DW_OP_push_object_address
    body.push(0x00); // DW_LLE_end_of_list
    let mut sec = (body.len() as u32).to_le_bytes().to_vec();
    sec.extend(body);
    let lists = parse_loclists(&sec, false, 8);
    assert_eq!(lists.len(), 1);
    assert_eq!(
        eval_loc_list(&lists[0], 0x401000, 8).as_deref(),
        Some("fbreg-24")
    );
    assert_eq!(
        eval_loc_list(&lists[0], 0x401020, 8).as_deref(),
        Some("reg35")
    );
    assert_eq!(
        eval_loc_list(&lists[0], 0x401999, 8).as_deref(),
        Some("object")
    );
}

#[test]
fn loclists_v5_dwarf64_start_length_with_deref_and_piece() {
    // DWARF64 header (0xffffffff + u64 length), empty offsets table:
    // start_length [0x401000,+0x10) reg3 deref; same list,
    // start_length [0x401020,+0x10) reg0 piece 4; end.
    let mut body = Vec::new();
    body.extend([5, 0, 8, 0]);
    body.extend(0u32.to_le_bytes()); // offsets_count
    body.push(0x08); // DW_LLE_start_length
    body.extend(addr8(0x401000));
    body.extend([0x10, 0x02, 0x53, 0x06]); // len, DW_OP_reg3, DW_OP_deref
    body.push(0x08);
    body.extend(addr8(0x401020));
    body.extend([0x10, 0x03, 0x50, 0x93, 0x04]); // DW_OP_reg0, DW_OP_piece 4
    body.push(0x00);
    let mut sec = 0xffff_ffffu32.to_le_bytes().to_vec();
    sec.extend((body.len() as u64).to_le_bytes());
    sec.extend(body);
    let lists = parse_loclists(&sec, true, 8);
    assert_eq!(lists.len(), 1);
    assert_eq!(
        eval_loc_list(&lists[0], 0x401000, 8).as_deref(),
        Some("reg3*")
    );
    assert_eq!(
        eval_loc_list(&lists[0], 0x401020, 8).as_deref(),
        Some("reg0|piece4")
    );
}

#[test]
fn loclists_v5_startx_length_resolved_via_debug_addr() {
    // Index 1 in .debug_addr (addr_base 8) is 0x401020.
    let mut addr_tab = vec![0u8; 8];
    addr_tab.extend(addr8(0x401000));
    addr_tab.extend(addr8(0x401020));
    let mut body = Vec::new();
    body.extend([5, 0, 8, 0]);
    body.extend(0u32.to_le_bytes());
    body.push(0x03); // DW_LLE_startx_length
    body.extend([0x01, 0x10, 0x01, 0x53]); // index 1, len 0x10, DW_OP_reg3
    body.push(0x00);
    let mut sec = (body.len() as u32).to_le_bytes().to_vec();
    sec.extend(body);
    let lists = parse_loclists_resolved(&sec, false, 8, &addr_tab, 8, 0);
    assert_eq!(lists.len(), 1);
    assert_eq!(
        eval_loc_list(&lists[0], 0x401020, 8).as_deref(),
        Some("reg3")
    );
}

#[test]
fn extended_location_ops() {
    assert_eq!(decode_location(&[0x90, 35]).as_deref(), Some("reg35")); // regx
    assert_eq!(decode_location(&[0x97]).as_deref(), Some("object"));
    assert_eq!(
        decode_location(&[0x97, 0x23, 0x08]).as_deref(),
        Some("object+8")
    );
    assert_eq!(
        decode_location(&[0x91, 0x68, 0x06]).as_deref(),
        Some("fbreg-24*")
    );
    assert_eq!(
        decode_location(&[0x53, 0x93, 0x04]).as_deref(),
        Some("reg3|piece4")
    );
    // Truncated operands and unimplemented frame calls stay None.
    assert_eq!(decode_location(&[0x90]), None);
    assert_eq!(decode_location(&[0x53, 0x93]), None);
    assert_eq!(decode_location(&[0x9a, 0x00, 0x00]), None); // DW_OP_call2
}

#[test]
fn malformed_lists_yield_no_lists() {
    // .debug_loc without its (0,0) terminator.
    let mut sec = Vec::new();
    sec.extend(addr8(0x00));
    sec.extend(addr8(0x10));
    sec.extend(1u16.to_le_bytes());
    sec.extend([0x53]);
    assert!(parse_debug_loc(&sec, 8, 0x401000).is_empty());
    // .debug_loclists with an unknown entry kind (0xff).
    let mut body = Vec::new();
    body.extend([5, 0, 8, 0]);
    body.extend(0u32.to_le_bytes());
    body.extend([0xff, 0x00]);
    let mut sec = (body.len() as u32).to_le_bytes().to_vec();
    sec.extend(body);
    assert!(parse_loclists(&sec, false, 8).is_empty());
}
