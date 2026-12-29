//! DWARF coverage audit for `src/symbols/dwarf.rs`: every checklist
//! item is implemented+tested below or by the existing dwarf_*
//! suites, or is listed here as unsupported with the reason. Nothing
//! below claims coverage the code does not have.
//!
//! Implemented and tested (this file unless noted):
//! - CU headers v2-v5 incl. DWARF64, v5 unit_type/addr/abbrev fields,
//!   skeleton/split dwo_id, type-unit signature+offset (new).
//! - Abbrev tables incl. DW_FORM_implicit_const inline SLEB128.
//! - Forms: addr, block/block1/2/4, data1/2/4/8/16, flag/flag_present,
//!   sdata/udata, ref1/2/4/8/udata/ref_addr/ref_sig8, ref_sup4/ref_sup8
//!   (ref_sup8 new in DIE reader), strp/string/line_strp/strp_sup
//!   (strp_sup consume-only, see residuals), strx/strx1-4 + strx3,
//!   addrx/addrx1-4, GNU addr/str index (new), sec_offset, exprloc,
//!   loclistx, rnglistx/rnglistx1-4 (incl. .debug_names pool, new),
//!   implicit_const, indirect (depth-capped, new).
//! - ref_addr is address-sized in DWARF2, offset-sized after (fixed).
//! - Bases: DW_AT_str_offsets_base/addr_base/rnglists_base/
//!   loclists_base/GNU_ranges_base/GNU_addr_base (new) on
//!   compile/skeleton/partial/type unit roots (partial/type new).
//! - Tags with semantics: subprogram, inlined_subroutine,
//!   variable/formal_parameter (locals); structure/class/union
//!   (members -> `LocalType` fields), enumeration_type (enumerators
//!   -> enum `LocalType` fields plus the flat enumerator list),
//!   typedef (size/fields copied from the aliased type). Type
//!   references resolve post-walk via the DIE name/type-ref maps,
//!   synthesizing `T *` / `T []` / const/volatile for unnamed
//!   pointer/array/qualified DIEs. All other tags are walked
//!   generically and their names recorded for origin resolution.
//! - Attrs surfaced: name/linkage_name, low_pc/high_pc (high as
//!   offset translated by die_bounds), ranges (rnglists_base),
//!   entry_pc as low_pc fallback, location (loclists_base),
//!   abstract_origin (inlined, post-walk), specification (new,
//!   post-walk), decl_file/decl_line (new), call_file/call_line
//!   (inlined -> resolved call_path via .debug_line file table,
//!   inline_depth/parent chain, simple constant formal-parameter
//!   arguments), producer (first non-empty CU string form -> compiler).
//! - Sections: .debug_names (parse+hash lookup+merge), .gdb_index
//!   v7-9 (parse+probe+re-walk), .debug_pubnames/.debug_pubtypes
//!   (parse+merge), .debug_aranges (parse_aranges v2 sets incl.
//!   DWARF64 and tuple padding; parse-only cross-check, not
//!   consumed by parse()/apply), .debug_macro (+GNU v4; CU
//!   DW_AT_macro_info itself ignored, section scanned whole),
//!   .debug_loc/.debug_loclists (eval at pc, covering > default >
//!   first entry), .debug_ranges/.debug_rnglists, .debug_line
//!   v2-v5 (opcode tables incl. MD5 data16 content, consumed)
//!   via parse().
//! - Outputs: function names/addrs/sizes+ranges, locals +
//!   local_locations (name@loc in symbols::apply), line_info
//!   file:line, inlined records, producer -> compiler id.
//!
//! Residual unsupported (honest list, not faked):
//! - `.debug_aranges` is parsed by `parse_aranges` only: no
//!   parse()/apply consumer maps its ranges to functions or CUs
//!   (the CU walk is authoritative), so range->CU lookup by
//!   address area is unavailable there.
//! - DWARF4 `.debug_types` sections: not read (v5 type units inside
//!   .debug_info are header-skipped and walked generically).
//! - Tags interface/array/subrange/pointer/reference/
//!   unspecified_type/namespace/imported_declaration/
//!   imported_module/imported_unit/module: DIEs are walked and
//!   named in die_names, but no standalone type/import output is
//!   produced (pointer/array DIEs only surface as synthesized
//!   field-type text when referenced); DW_AT_import/sibling are
//!   consumed and ignored (the walk follows DW_CHILDREN + null
//!   terminators). Type residuals: array subrange counts are not
//!   rendered (`T []`), bitfield members keep their byte offset
//!   with no bit_size distinction, a field typed by an anonymous
//!   aggregate gets an empty type string, a member without
//!   DW_AT_data_member_location falls back to a cumulative offset
//!   from referenced byte sizes, type names are unqualified (no
//!   namespace path; same-name collisions are first-wins), and
//!   enumerators are not persisted in project files nor
//!   substituted as named constants in decompiled output.
//! - Attrs consumed but not surfaced: frame_base (fbreg/breg in a
//!   local expression decode syntactically), compilation_dir
//!   (line v2/v3 dir_index 0 yields ""), decl/call column,
//!   language/bit_size and other descriptive attrs,
//!   DW_AT_macro_info (see above). (byte_size is surfaced on the
//!   types above.)
//! - Forms into other files: DW_FORM_strp_sup, DW_FORM_GNU_strp_alt,
//!   DW_FORM_GNU_ref_alt (and DW_AT_GNU_strp_alt bases) are consumed
//!   with unresolved/empty values; data16/ref_sig8/ref_sup4/8 are
//!   consumed as 0. .debug_macro define_strx/*_sup and line-header
//!   strx-family values are consumed but unresolved (no
//!   str_offsets base is handed to those parsers).
//! - Line program: DW_LNE_define_file appends to the file
//!   table (legacy operand pre-v5; v5 entries follow the
//!   header file-entry descriptors when present); header_len
//!   is read and ignored; first row wins for a repeated
//!   address.
//! - decode_location knows fbreg/reg/regx/breg/addr/object heads and
//!   plus_uconst/deref/piece tails; anything else (DW_OP_call*,
//!   GNU_push_tls_address, complex stacks) yields None.
//! - CU versions above 5 take the v5 header branch (no ceiling
//!   check); .gdb_index versions 1-6 are rejected by design.
//! - DW_AT_high_pc given as a constant offset vs an address is
//!   told apart only by the `high > low` heuristic in die_bounds.

use decompilation_craft::isa::x86_64::linear_sweep;
use decompilation_craft::model::{Database, Function};
use decompilation_craft::symbols::dwarf::{
    ArangeSet, decode_location, parse, parse_aranges, parse_debug_macro, parse_debug_names,
    parse_with_types,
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
            return out;
        }
    }
}

fn abbrev_row(code: u64, tag: u64, children: u8, attrs: &[(u64, u64)]) -> Vec<u8> {
    let mut out = uleb(code);
    out.extend(uleb(tag));
    out.push(children);
    for &(attr, form) in attrs {
        out.extend(uleb(attr));
        out.extend(uleb(form));
    }
    out.extend([0, 0]);
    out
}

fn abbrev_table(rows: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rows {
        out.extend_from_slice(r);
    }
    out.push(0);
    out
}

/// DWARF32 v4 CU (abbrev offset 0, address size 8) around `dies`.
fn cu_v4(dies: &[u8]) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&((2 + 4 + 1 + dies.len()) as u32).to_le_bytes());
    info.extend_from_slice(&4u16.to_le_bytes());
    info.extend_from_slice(&0u32.to_le_bytes());
    info.push(8);
    info.extend_from_slice(dies);
    info
}

/// DWARF32 v5 CU of `unit_type` (abbrev offset 0, address size 8);
/// `extra` bytes go between the abbrev offset and the first DIE.
fn cu_v5(unit_type: u8, extra: &[u8], dies: &[u8]) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&((2 + 1 + 1 + 4 + extra.len() + dies.len()) as u32).to_le_bytes());
    info.extend_from_slice(&5u16.to_le_bytes());
    info.push(unit_type);
    info.push(8);
    info.extend_from_slice(&0u32.to_le_bytes());
    info.extend_from_slice(extra);
    info.extend_from_slice(dies);
    info
}

fn db_with_sections(sections: Vec<(&str, Vec<u8>)>) -> Database {
    let mut db = Database::new("t", "x86-64");
    for (name, data) in sections {
        db.debug_sections.push((name.to_string(), data));
    }
    db
}

fn addr8(v: u64) -> [u8; 8] {
    v.to_le_bytes()
}

#[test]
fn deref_trailing_op_decodes() {
    assert_eq!(decode_location(&[0x50, 0x06]).as_deref(), Some("reg0*"));
    assert_eq!(
        decode_location(&[0x91, 0x68, 0x06]).as_deref(),
        Some("fbreg-24*")
    );
    assert_eq!(
        decode_location(&[0x53, 0x06, 0x06]).as_deref(),
        Some("reg3**")
    );
}

#[test]
fn ref_sup8_form_consumed_and_decl_attrs_surfaced() {
    // Subprogram carrying a DW_FORM_ref_sup8 (0x24) attribute plus
    // DW_AT_decl_file/decl_line, followed by a plain subprogram:
    // both must parse (the ref_sup8 operand is 8 bytes).
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(
            2,
            0x2e,
            0,
            &[
                (0x03, 0x08),   // name, string
                (0x2135, 0x24), // DW_AT_GNU_ref_alt attr, ref_sup8 form
                (0x3a, 0x0f),   // decl_file, udata
                (0x3b, 0x0f),   // decl_line, udata
                (0x11, 0x01),   // low_pc, addr
                (0x12, 0x01),   // high_pc, addr
            ],
        ),
        abbrev_row(2 + 1, 0x2e, 0, &[(0x03, 0x08), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    let mut dies = vec![1u8];
    dies.push(2);
    dies.extend_from_slice(b"withsup\0");
    dies.extend_from_slice(&[0xaa; 8]); // ref_sup8 operand
    dies.extend(uleb(2)); // decl_file
    dies.extend(uleb(42)); // decl_line
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401040));
    dies.push(3);
    dies.extend_from_slice(b"plain\0");
    dies.extend(addr8(0x402000));
    dies.extend(addr8(0x402010));
    dies.extend([0, 0]);
    let db = db_with_sections(vec![("debug_info", cu_v4(&dies)), ("debug_abbrev", abbrev)]);
    let (funcs, _, _) = parse(&db).expect("ref_sup8 CU parses");
    let f = funcs.iter().find(|f| f.name == "withsup").expect("withsup");
    assert_eq!((f.addr, f.size), (0x401000, 0x40));
    assert_eq!(f.decl_file, Some(2));
    assert_eq!(f.decl_line, Some(42));
    assert!(
        funcs.iter().any(|f| f.name == "plain"),
        "stream stayed in sync"
    );
}

#[test]
fn gnu_index_forms_and_gnu_addr_base() {
    // CU bases via DW_AT_GNU_addr_base (0x2132) = 16 and
    // DW_AT_str_offsets_base (0x72) = 8; the subprogram name is a
    // DW_FORM_GNU_str_index and low_pc a DW_FORM_GNU_addr_index.
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[(0x2132, 0x17), (0x72, 0x17)]),
        abbrev_row(2, 0x2e, 0, &[(0x03, 0x1f02), (0x11, 0x1f01), (0x12, 0x01)]),
    ]);
    let mut dies = vec![1u8];
    dies.extend_from_slice(&16u32.to_le_bytes()); // GNU_addr_base
    dies.extend_from_slice(&8u32.to_le_bytes()); // str_offsets_base
    dies.push(2);
    dies.extend(uleb(0)); // GNU_str_index 0
    dies.extend(uleb(0)); // GNU_addr_index 0
    dies.extend(addr8(0x401030)); // high_pc
    dies.extend([0, 0]);

    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"widget\0"); // offset 1
    let mut str_offsets = vec![4, 0, 0, 0, 5, 0, 0, 0]; // DWARF5 header
    str_offsets.extend_from_slice(&1u32.to_le_bytes()); // entry 0 -> "widget"
    let mut addr_tab = vec![0u8; 8]; // header
    addr_tab.extend(addr8(0xdead_0000)); // entry 0 at offset 8 (decoy)
    addr_tab.extend(addr8(0x401000)); // entry 0 at offset 16 via GNU base

    let db = db_with_sections(vec![
        ("debug_info", cu_v5(1, &[], &dies)),
        ("debug_abbrev", abbrev),
        ("debug_str", strtab),
        ("debug_str_offsets", str_offsets),
        ("debug_addr", addr_tab),
    ]);
    let (funcs, _, _) = parse(&db).expect("GNU index CU parses");
    let f = funcs.iter().find(|f| f.name == "widget").expect("widget");
    assert_eq!((f.addr, f.size), (0x401000, 0x30));
}

#[test]
fn ref_addr_is_address_sized_in_dwarf2() {
    // DWARF2, address size 8: DW_FORM_ref_addr carries an 8-byte
    // value; reading 4 would desync low_pc and the next DIE.
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(
            2,
            0x2e,
            0,
            &[(0x03, 0x08), (0x31, 0x10), (0x11, 0x01), (0x12, 0x01)],
        ),
        abbrev_row(3, 0x2e, 0, &[(0x03, 0x08), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    let mut dies = vec![1u8];
    dies.push(2);
    dies.extend_from_slice(b"v2fn\0");
    dies.extend(addr8(0x1122_3344_5566_7788)); // ref_addr, 8 bytes in v2
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401020));
    dies.push(3);
    dies.extend_from_slice(b"next\0");
    dies.extend(addr8(0x402000));
    dies.extend(addr8(0x402010));
    dies.extend([0, 0]);

    let mut info = Vec::new();
    info.extend_from_slice(&((2 + 4 + 1 + dies.len()) as u32).to_le_bytes());
    info.extend_from_slice(&2u16.to_le_bytes()); // version 2
    info.extend_from_slice(&0u32.to_le_bytes()); // abbrev offset
    info.push(8); // address size
    info.extend_from_slice(&dies);

    let db = db_with_sections(vec![("debug_info", info), ("debug_abbrev", abbrev)]);
    let (funcs, _, _) = parse(&db).expect("v2 CU parses");
    let f = funcs.iter().find(|f| f.name == "v2fn").expect("v2fn");
    assert_eq!((f.addr, f.size), (0x401000, 0x20));
    assert!(funcs.iter().any(|f| f.name == "next"));
}

#[test]
fn v5_type_unit_extra_header_fields_skipped() {
    // DW_UT_type (2): 8-byte signature + 4-byte type offset follow
    // the abbrev offset before the first DIE.
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x2e, 0, &[(0x03, 0x08), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    let mut dies = vec![1u8];
    dies.push(2);
    dies.extend_from_slice(b"in_type_unit\0");
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401008));
    dies.extend([0, 0]);
    let mut extra = vec![0xaau8; 8];
    extra.extend_from_slice(&0x1234u32.to_le_bytes());
    let db = db_with_sections(vec![
        ("debug_info", cu_v5(2, &extra, &dies)),
        ("debug_abbrev", abbrev),
    ]);
    let (funcs, _, _) = parse(&db).expect("type unit parses");
    assert!(funcs.iter().any(|f| f.name == "in_type_unit"));
}

#[test]
fn partial_unit_bases_apply_to_children_strx() {
    // Root is DW_TAG_partial_unit (0x3c) carrying
    // DW_AT_str_offsets_base = 16; the child name is DW_FORM_strx 0,
    // resolved at 16 ("widget"), not at the default base 8 ("").
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x3c, 1, &[(0x72, 0x17)]),
        abbrev_row(2, 0x2e, 0, &[(0x03, 0x1a), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    let mut dies = vec![1u8];
    dies.extend_from_slice(&16u32.to_le_bytes());
    dies.push(2);
    dies.extend(uleb(0)); // strx 0
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401010));
    dies.extend([0, 0]);

    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"widget\0");
    // Entries pack from offset 8: @8 and @12 are "" (so the default
    // base 8 would yield an empty name); only base 16 lands on the
    // "widget" entry at @16 for index 0.
    let mut str_offsets = vec![0u8; 8];
    str_offsets.extend_from_slice(&0u32.to_le_bytes()); // @8 -> ""
    str_offsets.extend_from_slice(&0u32.to_le_bytes()); // @12 -> ""
    str_offsets.extend_from_slice(&1u32.to_le_bytes()); // @16 -> "widget"

    let db = db_with_sections(vec![
        ("debug_info", cu_v5(1, &[], &dies)),
        ("debug_abbrev", abbrev),
        ("debug_str", strtab),
        ("debug_str_offsets", str_offsets),
    ]);
    let (funcs, _, _) = parse(&db).expect("partial unit parses");
    let f = funcs.iter().find(|f| f.name == "widget").expect("widget");
    assert_eq!(f.addr, 0x401000);
}

#[test]
fn specification_resolves_definition_name_and_drops_unresolved() {
    // Declaration DIE (name only, no bounds) then a definition DIE
    // with DW_AT_specification (ref4) + bounds, then a definition
    // whose specification dangles (must drop out, not surface "").
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x2e, 0, &[(0x03, 0x08)]),
        abbrev_row(3, 0x2e, 0, &[(0x47, 0x13), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    // v4 header is 11 bytes; the declaration DIE code lands at
    // 11 + 1 (CU code byte) = 12 within .debug_info.
    let mut dies = vec![1u8];
    let decl_off = (11 + dies.len()) as u32;
    dies.push(2);
    dies.extend_from_slice(b"specfn\0");
    dies.push(3);
    dies.extend_from_slice(&decl_off.to_le_bytes());
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401030));
    dies.push(3);
    dies.extend_from_slice(&9999u32.to_le_bytes()); // dangling specification
    dies.extend(addr8(0x402000));
    dies.extend(addr8(0x402010));
    dies.push(0);

    let db = db_with_sections(vec![("debug_info", cu_v4(&dies)), ("debug_abbrev", abbrev)]);
    let (funcs, _, _) = parse(&db).expect("specification CU parses");
    assert_eq!(funcs.len(), 1);
    assert_eq!(funcs[0].name, "specfn");
    assert_eq!((funcs[0].addr, funcs[0].size), (0x401000, 0x30));
}

#[test]
fn implicit_const_strx3_and_flag_present() {
    // Subprogram: name via DW_FORM_strx3, DW_AT_external via
    // flag_present (no DIE bytes), decl_line via implicit_const 42
    // (SLEB128 in the abbrev row, no DIE bytes).
    let mut abbrev = abbrev_row(1, 0x11, 1, &[(0x72, 0x17)]);
    abbrev.extend(uleb(2));
    abbrev.extend(uleb(0x2e));
    abbrev.push(0); // children = no
    // The implicit_const SLEB128 sits immediately after its
    // (attr, form) pair in the abbrev row, before the next pair.
    for (a, f) in [(0x03u64, 0x27u64), (0x3f, 0x19)] {
        abbrev.extend(uleb(a));
        abbrev.extend(uleb(f));
    }
    abbrev.extend(uleb(0x3b));
    abbrev.extend(uleb(0x21));
    abbrev.push(42); // implicit SLEB128 for decl_line
    for (a, f) in [(0x11u64, 0x01u64), (0x12, 0x01)] {
        abbrev.extend(uleb(a));
        abbrev.extend(uleb(f));
    }
    abbrev.extend([0, 0]);
    abbrev.push(0); // end of table

    let mut dies = vec![1u8];
    dies.extend_from_slice(&8u32.to_le_bytes()); // str_offsets_base
    dies.push(2);
    dies.extend([0, 0, 0]); // strx3 index 0
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401010));
    dies.extend([0, 0]);

    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"implfn\0");
    let mut str_offsets = vec![0u8; 8];
    str_offsets.extend_from_slice(&1u32.to_le_bytes());

    let db = db_with_sections(vec![
        ("debug_info", cu_v5(1, &[], &dies)),
        ("debug_abbrev", abbrev),
        ("debug_str", strtab),
        ("debug_str_offsets", str_offsets),
    ]);
    let (funcs, _, _) = parse(&db).expect("implicit_const CU parses");
    let f = funcs.iter().find(|f| f.name == "implfn").expect("implfn");
    assert_eq!(f.decl_line, Some(42));
    assert_eq!(f.decl_file, None);
    assert_eq!((f.addr, f.size), (0x401000, 0x10));
}

#[test]
fn dwarf64_v5_cu_header_and_strp() {
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x2e, 0, &[(0x03, 0x0e), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    let mut dies = vec![1u8];
    dies.push(2);
    dies.extend(addr8(1)); // strp offset (8 bytes in DWARF64)
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401018));
    dies.extend([0, 0]);

    let mut body = Vec::new();
    body.extend_from_slice(&5u16.to_le_bytes());
    body.push(1); // DW_UT_compile
    body.push(8); // address size
    body.extend(addr8(0)); // abbrev offset, 8 bytes
    body.extend_from_slice(&dies);
    let mut info = 0xffff_ffffu32.to_le_bytes().to_vec();
    info.extend_from_slice(&(body.len() as u64).to_le_bytes());
    info.extend_from_slice(&body);

    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"wide\0");
    let db = db_with_sections(vec![
        ("debug_info", info),
        ("debug_abbrev", abbrev),
        ("debug_str", strtab),
    ]);
    let (funcs, _, _) = parse(&db).expect("DWARF64 v5 CU parses");
    let f = funcs.iter().find(|f| f.name == "wide").expect("wide");
    assert_eq!((f.addr, f.size), (0x401000, 0x18));
}

#[test]
fn exprloc_local_location_end_to_end() {
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x2e, 1, &[(0x03, 0x08), (0x11, 0x01), (0x12, 0x01)]),
        abbrev_row(3, 0x34, 0, &[(0x03, 0x08), (0x02, 0x18)]), // variable: name, location exprloc
    ]);
    let mut dies = vec![1u8];
    dies.push(2);
    dies.extend_from_slice(b"host\0");
    dies.extend(addr8(0x401000));
    dies.extend(addr8(0x401040));
    dies.push(3);
    dies.extend_from_slice(b"slot\0");
    dies.extend(uleb(2)); // exprloc length
    dies.extend([0x91, 0x68]); // DW_OP_fbreg -24
    dies.extend([0, 0, 0]); // end variable list, end CU children

    let db = db_with_sections(vec![("debug_info", cu_v4(&dies)), ("debug_abbrev", abbrev)]);
    let (funcs, _, _) = parse(&db).expect("exprloc CU parses");
    let f = funcs.iter().find(|f| f.name == "host").expect("host");
    assert_eq!(f.locals, vec!["slot".to_string()]);
    assert_eq!(
        f.local_locations,
        vec![("slot".to_string(), "fbreg-24".to_string())]
    );
}

#[test]
fn indirect_form_shallow_ok_and_deep_rejected() {
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x2e, 0, &[(0x03, 0x16), (0x11, 0x01), (0x12, 0x01)]),
    ]);
    let make = |name_value: &[u8]| -> Database {
        let mut dies = vec![1u8, 2];
        dies.extend_from_slice(name_value);
        dies.extend(addr8(0x401000));
        dies.extend(addr8(0x401008));
        dies.extend([0, 0]);
        db_with_sections(vec![
            ("debug_info", cu_v4(&dies)),
            ("debug_abbrev", abbrev.clone()),
        ])
    };
    // indirect -> indirect -> string.
    let mut shallow = vec![0x16, 0x08];
    shallow.extend_from_slice(b"indfn\0");
    let (funcs, _, _) = parse(&make(&shallow)).expect("shallow indirect parses");
    assert!(funcs.iter().any(|f| f.name == "indfn"));

    // 100 nested indirects exceed the depth cap: clean error.
    let mut deep = vec![0x16u8; 100];
    deep.push(0x08);
    deep.extend_from_slice(b"deep\0");
    assert!(parse(&make(&deep)).is_err());
}

#[test]
fn line_v5_vendor_strx1_md5_timestamp_consumed() {
    // File entries carry a vendor content type (9) with a strx1
    // operand before path/dir_index, an MD5 data16 and a timestamp:
    // all must be consumed for the row to resolve. The minimal
    // CU satisfies parse()'s .debug_info requirement.
    let abbrev = abbrev_table(&[abbrev_row(1, 0x11, 1, &[])]);
    let mut tail: Vec<u8> = Vec::new();
    tail.extend([1, 1, 1, 0xfb, 14, 13]); // min, maxops, is_stmt, base, range, opcode_base
    tail.extend([0u8; 12]); // standard opcode operand counts
    tail.push(1); // directory format count
    tail.extend(uleb(1));
    tail.extend(uleb(0x08)); // LNCT_path, DW_FORM_string
    tail.extend(uleb(1)); // directory count
    tail.extend_from_slice(b"/src\0");
    tail.push(5); // file format count
    for (c, f) in [(9u64, 0x25u64), (1, 0x08), (2, 0x0f), (5, 0x1e), (3, 0x0f)] {
        tail.extend(uleb(c));
        tail.extend(uleb(f));
    }
    tail.extend(uleb(1)); // file count
    tail.push(0xaa); // vendor strx1 operand
    tail.extend_from_slice(b"main.c\0");
    tail.extend(uleb(1)); // dir_index
    tail.extend([0xabu8; 16]); // MD5
    tail.extend(uleb(123)); // timestamp

    let mut prog = vec![0x00, 0x09, 0x02]; // extended, len 9, set_address
    prog.extend(addr8(0x401000));
    prog.push(0x01); // DW_LNS_copy
    prog.extend([0x00, 0x01, 0x01]); // end_sequence

    let mut body = Vec::new();
    body.extend_from_slice(&5u16.to_le_bytes());
    body.push(8); // address size
    body.push(0); // segment selector size
    body.extend_from_slice(&(tail.len() as u32).to_le_bytes()); // header length
    body.extend_from_slice(&tail);
    body.extend_from_slice(&prog);
    let mut line = (body.len() as u32).to_le_bytes().to_vec();
    line.extend_from_slice(&body);

    let db = db_with_sections(vec![
        ("debug_info", cu_v4(&[1, 0])),
        ("debug_abbrev", abbrev),
        ("debug_line", line),
    ]);
    let (_, _, line_info) = parse(&db).expect("line CU parses");
    assert_eq!(
        line_info.get(&0x401000).map(String::as_str),
        Some("/src/main.c:1")
    );
}

/// DWARF32 v4 `.debug_line` unit: no include directories, one
/// header file entry per name in `header_files` (dir/mtime/size
/// 0), followed by the line-program bytes in `prog`.
fn line_v4(header_files: &[&str], prog: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&4u16.to_le_bytes()); // version
    let mut header = Vec::new();
    header.push(1); // minimum_instruction_length
    header.push(1); // maximum_operations_per_instruction (v4)
    header.push(1); // default_is_stmt
    header.push(0xfb); // line_base -5
    header.push(14); // line_range
    header.push(13); // opcode_base
    header.extend([0u8; 12]); // standard opcode operand counts
    header.push(0); // include_directories terminator
    for name in header_files {
        header.extend_from_slice(name.as_bytes());
        header.push(0);
        header.extend(uleb(0)); // dir index
        header.extend(uleb(0)); // mtime
        header.extend(uleb(0)); // size
    }
    header.push(0); // file table terminator
    body.extend_from_slice(&(header.len() as u32).to_le_bytes()); // header_length
    body.extend_from_slice(&header);
    body.extend_from_slice(prog);
    let mut line = (body.len() as u32).to_le_bytes().to_vec();
    line.extend_from_slice(&body);
    line
}

#[test]
fn line_define_file_appends_file_table_entry() {
    // Header file 1 ("header.c") is emitted at 0x401000;
    // DW_LNE_define_file then appends file 2 ("defined.c"),
    // referenced by DW_LNS_set_file 2 at 0x401010.
    let abbrev = abbrev_table(&[abbrev_row(1, 0x11, 1, &[])]);
    // Pre-v5 set_address carries a 4-byte address in this parser.
    let mut prog = vec![0x00, 0x05, 0x02]; // set_address, len 5
    prog.extend_from_slice(&0x401000u32.to_le_bytes());
    prog.push(0x01); // DW_LNS_copy -> header.c:1
    let mut define = vec![0x03]; // DW_LNE_define_file
    define.extend_from_slice(b"defined.c\0");
    define.extend(uleb(0)); // dir index
    define.extend(uleb(123)); // mtime
    define.extend(uleb(42)); // size
    prog.push(0x00);
    prog.extend(uleb(define.len() as u64));
    prog.extend_from_slice(&define);
    prog.push(0x02); // DW_LNS_advance_pc
    prog.extend(uleb(16));
    prog.push(0x04); // DW_LNS_set_file
    prog.extend(uleb(2));
    prog.push(0x03); // DW_LNS_advance_line, SLEB128 +5
    prog.push(0x05);
    prog.push(0x01); // DW_LNS_copy -> defined.c:6
    prog.extend([0x00, 0x01, 0x01]); // end_sequence

    let db = db_with_sections(vec![
        ("debug_info", cu_v4(&[1, 0])),
        ("debug_abbrev", abbrev),
        ("debug_line", line_v4(&["header.c"], &prog)),
    ]);
    let (_, _, line_info) = parse(&db).expect("define_file CU parses");
    assert_eq!(
        line_info.get(&0x401000).map(String::as_str),
        Some("header.c:1")
    );
    assert_eq!(
        line_info.get(&0x401010).map(String::as_str),
        Some("defined.c:6")
    );
}

#[test]
fn line_define_file_truncated_operand_aborts_program() {
    // define_file whose declared extended length ends after
    // "xy" (no NUL, no dir/mtime/size ULEBs): the operand
    // overruns the instruction, so no file is appended and
    // the program aborts before the copy can emit a row.
    let abbrev = abbrev_table(&[abbrev_row(1, 0x11, 1, &[])]);
    // Pre-v5 set_address carries a 4-byte address in this parser.
    let mut prog = vec![0x00, 0x05, 0x02]; // set_address, len 5
    prog.extend_from_slice(&0x401000u32.to_le_bytes());
    prog.extend([0x00, 0x03, 0x03]); // extended, len 3, define_file
    prog.extend_from_slice(b"xy");
    prog.push(0x04); // DW_LNS_set_file (bytes an overrun would swallow)
    prog.extend(uleb(1));
    prog.push(0x01); // DW_LNS_copy
    prog.extend([0x00, 0x01, 0x01]); // end_sequence (its 0 terminates the scan)

    let db = db_with_sections(vec![
        ("debug_info", cu_v4(&[1, 0])),
        ("debug_abbrev", abbrev),
        ("debug_line", line_v4(&["header.c"], &prog)),
    ]);
    let (_, _, line_info) = parse(&db).expect("truncated define_file CU parses");
    assert!(
        line_info.is_empty(),
        "truncated define_file emits no row: {line_info:?}"
    );
}

#[test]
fn debug_names_pool_rnglistx1_form() {
    // Entry abbrev carries DW_IDX_parent as DW_FORM_rnglistx1 (0xa5)
    // after DW_IDX_die_offset (ref4); the pool must stay aligned.
    let mut strtab = vec![0u8];
    strtab.extend_from_slice(b"helper\0"); // offset 1
    let mut abbrev = vec![1u8, 0x2e];
    abbrev.extend(uleb(3));
    abbrev.extend(uleb(0x13)); // DW_IDX_die_offset, ref4
    abbrev.extend(uleb(4));
    abbrev.extend(uleb(0xa5)); // DW_IDX_parent, rnglistx1
    abbrev.extend([0, 0, 0]);
    let mut pool = vec![1u8];
    pool.extend_from_slice(&0x23u32.to_le_bytes());
    pool.push(7); // rnglistx1 operand
    pool.push(0);

    let mut body = Vec::new();
    body.extend_from_slice(&5u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // padding
    for v in [1u32, 0, 0, 0, 1] {
        body.extend_from_slice(&v.to_le_bytes()); // CU/local/foreign/buckets/names
    }
    body.extend_from_slice(&(abbrev.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // augmentation size
    body.extend_from_slice(&0u32.to_le_bytes()); // CU list [0]
    body.extend_from_slice(&1u32.to_le_bytes()); // string offset
    body.extend_from_slice(&0u32.to_le_bytes()); // entry offset
    body.extend_from_slice(&abbrev);
    body.extend_from_slice(&pool);
    let mut section = (body.len() as u32).to_le_bytes().to_vec();
    section.extend_from_slice(&body);

    assert_eq!(
        parse_debug_names(&section, &strtab).expect("names parse"),
        vec![("helper".to_string(), 0x23)]
    );
}

#[test]
fn macro_vendor_opcode_ref4_operand_skipped() {
    // Header flag 0x04: opcode-operands table with vendor opcode
    // 0xe0 taking one DW_FORM_ref4 operand between two defines.
    let mut sec = Vec::new();
    sec.extend_from_slice(&5u16.to_le_bytes());
    sec.push(0x04);
    sec.extend([1, 0xe0, 1, 0x13]); // count, opcode, nops, ref4
    sec.extend([0x01, 1]);
    sec.extend_from_slice(b"A 1\0");
    sec.push(0xe0);
    sec.extend_from_slice(&[1, 2, 3, 4]); // ref4 operand
    sec.extend([0x01, 2]);
    sec.extend_from_slice(b"B 2\0");
    sec.push(0);

    let defs = parse_debug_macro(&sec, &[], false);
    let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["A", "B"]);
}

/// One `.debug_aranges` v2 set: version 2, `cu_offset`,
/// `addr_size`, `segment_size`, header padded to a multiple of
/// the tuple size, then `(0-segment, addr, len)` tuples and the
/// all-zero terminator. `dwarf64` selects the 12-byte initial
/// length and the 8-byte CU offset.
fn arange_set(
    dwarf64: bool,
    cu_offset: u64,
    addr_size: u8,
    segment_size: u8,
    tuples: &[(u64, u64)],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&2u16.to_le_bytes()); // version
    if dwarf64 {
        body.extend_from_slice(&cu_offset.to_le_bytes());
    } else {
        body.extend_from_slice(&(cu_offset as u32).to_le_bytes());
    }
    body.push(addr_size);
    body.push(segment_size);
    let header_len = (if dwarf64 { 12 } else { 4 }) + body.len();
    let tuple_size = segment_size as usize + 2 * addr_size as usize;
    let padding = (tuple_size - header_len % tuple_size) % tuple_size;
    body.extend(vec![0u8; padding]);
    for &(addr, len) in tuples {
        body.extend(vec![0u8; segment_size as usize]);
        body.extend_from_slice(&addr.to_le_bytes()[..addr_size as usize]);
        body.extend_from_slice(&len.to_le_bytes()[..addr_size as usize]);
    }
    body.extend(vec![0u8; tuple_size]); // terminating tuple
    let mut out = Vec::new();
    if dwarf64 {
        out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    } else {
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(&body);
    out
}

#[test]
fn aranges_v2_32bit_two_tuples_and_terminator() {
    // DWARF32, address size 8: header is 12 bytes, tuple 16, so
    // 4 padding bytes precede the tuples.
    let mut sec = arange_set(false, 0x20, 8, 0, &[(0x401000, 0x40), (0x401100, 0x18)]);
    // A second DWARF32 set (address size 4, segment size 2: the
    // segment bytes of each tuple are consumed and ignored).
    sec.extend(arange_set(false, 0x800, 4, 2, &[(0x500000, 0x2000)]));
    let db = db_with_sections(vec![("debug_aranges", sec.clone())]);
    let data = db
        .debug_sections
        .iter()
        .find(|(n, _)| n == "debug_aranges")
        .map(|(_, d)| d.as_slice())
        .unwrap();
    assert_eq!(
        parse_aranges(data).expect("aranges parse"),
        vec![
            ArangeSet {
                cu_offset: 0x20,
                ranges: vec![(0x401000, 0x40), (0x401100, 0x18)],
            },
            ArangeSet {
                cu_offset: 0x800,
                ranges: vec![(0x500000, 0x2000)],
            },
        ]
    );
}

#[test]
fn aranges_dwarf64_set() {
    // DWARF64: 12-byte initial length + 8-byte CU offset make a
    // 24-byte header; tuple 16 pads it to 32.
    let sec = arange_set(true, 0x1_0000_0020, 8, 0, &[(0x501000, 0x80)]);
    assert_eq!(
        parse_aranges(&sec).expect("DWARF64 aranges parse"),
        vec![ArangeSet {
            cu_offset: 0x1_0000_0020,
            ranges: vec![(0x501000, 0x80)],
        }]
    );
}

#[test]
fn aranges_truncated_header_is_error() {
    assert!(parse_aranges(&[0x10, 0x00]).is_err());
    // DWARF64 escape with a truncated 8-byte length.
    assert!(parse_aranges(&[0xff, 0xff, 0xff, 0xff, 0x01]).is_err());
    // Valid length field, header fields cut short.
    let mut short = 8u32.to_le_bytes().to_vec();
    short.extend_from_slice(&2u16.to_le_bytes());
    assert!(parse_aranges(&short).is_err());
}

#[test]
fn aranges_empty_section_is_empty() {
    assert_eq!(parse_aranges(&[]), Ok(vec![]));
}

/// v4 CU fixture: `int` base type, `struct Point { int x@0; int y@4;
/// int z@8 }` (byte_size 12), a pointer DIE to it, typedefs
/// `PointPtr` (-> pointer) and `PointAlias` (-> struct), and
/// `enum Color { RED=0, GREEN=3, BLUE=-2 }` (byte_size 4). Offsets
/// are absolute in `.debug_info`; CU-relative refs equal them
/// because the CU starts at 0 (header is 11 bytes).
fn types_fixture_db() -> Database {
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x24, 0, &[(0x03, 0x08), (0x0b, 0x0b)]), // base_type: name, byte_size data1
        abbrev_row(3, 0x13, 1, &[(0x03, 0x08), (0x0b, 0x0b)]), // structure: name, byte_size
        abbrev_row(
            4,
            0x0d, // member: name, type ref4, data_member_location udata
            0,
            &[(0x03, 0x08), (0x49, 0x13), (0x38, 0x0f)],
        ),
        abbrev_row(5, 0x0f, 0, &[(0x49, 0x13), (0x0b, 0x0b)]), // pointer: type ref4, byte_size
        abbrev_row(6, 0x16, 0, &[(0x03, 0x08), (0x49, 0x13)]), // typedef: name, type
        abbrev_row(7, 0x04, 1, &[(0x03, 0x08), (0x0b, 0x0b)]), // enumeration: name, byte_size
        abbrev_row(8, 0x28, 0, &[(0x03, 0x08), (0x1c, 0x0d)]), // enumerator: name, const_value sdata
    ]);
    let mut dies = vec![1u8];
    let int_off = (11 + dies.len()) as u32;
    dies.push(2);
    dies.extend_from_slice(b"int\0");
    dies.push(4);
    let struct_off = (11 + dies.len()) as u32;
    dies.push(3);
    dies.extend_from_slice(b"Point\0");
    dies.push(12);
    for (name, off) in [("x", 0u64), ("y", 4), ("z", 8)] {
        dies.push(4);
        dies.extend_from_slice(format!("{name}\0").as_bytes());
        dies.extend_from_slice(&int_off.to_le_bytes());
        dies.extend(uleb(off));
    }
    dies.push(0); // end struct children
    let ptr_off = (11 + dies.len()) as u32;
    dies.push(5);
    dies.extend_from_slice(&struct_off.to_le_bytes());
    dies.push(8);
    dies.push(6);
    dies.extend_from_slice(b"PointPtr\0");
    dies.extend_from_slice(&ptr_off.to_le_bytes());
    dies.push(6);
    dies.extend_from_slice(b"PointAlias\0");
    dies.extend_from_slice(&struct_off.to_le_bytes());
    dies.push(7);
    dies.extend_from_slice(b"Color\0");
    dies.push(4);
    dies.push(8);
    dies.extend_from_slice(b"RED\0");
    dies.push(0x00); // sdata 0
    dies.push(8);
    dies.extend_from_slice(b"GREEN\0");
    dies.push(0x03); // sdata 3
    dies.push(8);
    dies.extend_from_slice(b"BLUE\0");
    dies.push(0x7e); // sdata -2 (single-byte SLEB128)
    dies.push(0); // end enum children
    dies.push(0); // end CU children
    db_with_sections(vec![("debug_info", cu_v4(&dies)), ("debug_abbrev", abbrev)])
}

#[test]
fn type_dies_resolve_to_local_types_and_enumerators() {
    let db = types_fixture_db();
    let (_, _, _, _, types, enumerators) = parse_with_types(&db).expect("types CU parses");
    let point = types
        .iter()
        .find(|t| t.name == "Point")
        .expect("Point type");
    assert_eq!(point.size, 12);
    assert_eq!(
        point.fields,
        vec![
            ("int".to_string(), "x".to_string(), 0usize),
            ("int".to_string(), "y".to_string(), 4),
            ("int".to_string(), "z".to_string(), 8),
        ]
    );
    // Typedef of a struct copies size and fields; typedef of a
    // pointer takes the pointer DIE's byte_size and no fields.
    let alias = types
        .iter()
        .find(|t| t.name == "PointAlias")
        .expect("PointAlias typedef");
    assert_eq!(alias.size, 12);
    assert_eq!(alias.fields, point.fields);
    let ptr = types
        .iter()
        .find(|t| t.name == "PointPtr")
        .expect("PointPtr typedef");
    assert_eq!(ptr.size, 8);
    assert!(ptr.fields.is_empty());
    let color = types
        .iter()
        .find(|t| t.name == "Color")
        .expect("Color enum");
    assert_eq!(color.size, 4);
    assert_eq!(
        color.fields,
        vec![
            ("Color".to_string(), "RED".to_string(), 0usize),
            ("Color".to_string(), "GREEN".to_string(), 0),
            ("Color".to_string(), "BLUE".to_string(), 0),
        ]
    );
    assert_eq!(
        enumerators,
        vec![
            ("RED".to_string(), 0i64),
            ("GREEN".to_string(), 3),
            ("BLUE".to_string(), -2),
        ]
    );
}

#[test]
fn dwarf_types_apply_into_database_and_drive_field_access() {
    let mut db = types_fixture_db();
    let msgs = decompilation_craft::symbols::apply(&mut db);
    assert!(
        msgs.iter()
            .any(|m| m.contains("[DWARF]") && m.contains("4 types") && m.contains("3 enumerators")),
        "apply message counts types: {msgs:?}"
    );
    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "Point")
        .expect("Point in local_types after apply");
    assert_eq!(point.size, 12);
    assert_eq!(point.fields.len(), 3);
    assert!(db.local_types.iter().any(|t| t.name == "PointPtr"));
    assert_eq!(
        db.enumerators,
        vec![
            ("RED".to_string(), 0i64),
            ("GREEN".to_string(), 3),
            ("BLUE".to_string(), -2),
        ]
    );
    // A second apply must not duplicate the merged entries.
    let types_before = db.local_types.len();
    let _ = decompilation_craft::symbols::apply(&mut db);
    assert_eq!(db.local_types.len(), types_before);
    assert_eq!(db.enumerators.len(), 3);

    // The DWARF-sourced Point fields render real field names.
    let bytes = [0x8B, 0x47, 0x04, 0x03, 0x07, 0xC3]; // mov eax,[rdi+4]; add eax,[rdi]; ret
    db.functions = vec![Function {
        addr: 0x1000,
        end: 0x1000 + bytes.len() as u64,
        name: "f".to_string(),
        instructions: linear_sweep(&bytes, 0x1000),
        pseudo: Vec::new(),
        prototype: "int f(Point *p)".to_string(),
        debug_locals: vec!["p".to_string(), "p@reg5".to_string()],
        library: None,
    }];
    let f = &db.functions[0];
    let text = decompilation_craft::decompilers::by_id("hexrays")
        .decompile(&db, f)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(text.contains("p->y"), "exact-offset field:\n{text}");
    assert!(text.contains("p->x"), "exact-offset field:\n{text}");
    assert!(
        !text.contains("field_4"),
        "placeholder field remains:\n{text}"
    );
}

#[test]
fn class_union_and_offset_fallback_and_pointer_member_type() {
    // class Widget { int v@0 } (size 8); union U { int a@0; int b@0 }
    // (size 8); struct Bag { Widget w@0; int n (no
    // DW_AT_data_member_location); Widget *p@... } where `p`'s type
    // DIE (a pointer to Widget) is defined after Bag, so the member
    // reference is patched once its offset is known and resolution
    // must still synthesize "Widget *".
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[]),
        abbrev_row(2, 0x24, 0, &[(0x03, 0x08), (0x0b, 0x0b)]), // base_type int
        abbrev_row(3, 0x02, 1, &[(0x03, 0x08), (0x0b, 0x0b)]), // class
        abbrev_row(4, 0x17, 1, &[(0x03, 0x08), (0x0b, 0x0b)]), // union
        abbrev_row(
            5,
            0x0d, // member with offset
            0,
            &[(0x03, 0x08), (0x49, 0x13), (0x38, 0x0f)],
        ),
        abbrev_row(6, 0x13, 1, &[(0x03, 0x08), (0x0b, 0x0b)]), // struct Bag
        abbrev_row(7, 0x0d, 0, &[(0x03, 0x08), (0x49, 0x13)]), // member without offset
        abbrev_row(8, 0x0f, 0, &[(0x49, 0x13), (0x0b, 0x0b)]), // pointer
    ]);
    let mut dies = vec![1u8];
    let int_off = (11 + dies.len()) as u32;
    dies.push(2);
    dies.extend_from_slice(b"int\0");
    dies.push(4);
    let widget_off = (11 + dies.len()) as u32;
    dies.push(3);
    dies.extend_from_slice(b"Widget\0");
    dies.push(8);
    dies.push(5);
    dies.extend_from_slice(b"v\0");
    dies.extend_from_slice(&int_off.to_le_bytes());
    dies.extend(uleb(0));
    dies.push(0);
    dies.push(4);
    dies.extend_from_slice(b"U\0");
    dies.push(8);
    for name in ["a", "b"] {
        dies.push(5);
        dies.extend_from_slice(format!("{name}\0").as_bytes());
        dies.extend_from_slice(&int_off.to_le_bytes());
        dies.extend(uleb(0));
    }
    dies.push(0);
    dies.push(6);
    dies.extend_from_slice(b"Bag\0");
    dies.push(16);
    dies.push(5); // w: Widget @0
    dies.extend_from_slice(b"w\0");
    dies.extend_from_slice(&widget_off.to_le_bytes());
    dies.extend(uleb(0));
    dies.push(7); // n: int, offset falls back to 0 + sizeof(Widget)
    dies.extend_from_slice(b"n\0");
    dies.extend_from_slice(&int_off.to_le_bytes());
    dies.push(5); // p: pointer DIE patched below, @12
    dies.extend_from_slice(b"p\0");
    let patch_at = dies.len();
    dies.extend_from_slice(&[0u8; 4]);
    dies.extend(uleb(12));
    dies.push(0); // end Bag children
    let ptr_off = (11 + dies.len()) as u32;
    dies[patch_at..patch_at + 4].copy_from_slice(&ptr_off.to_le_bytes());
    dies.push(8);
    dies.extend_from_slice(&widget_off.to_le_bytes());
    dies.push(8);
    dies.push(0); // end CU children

    let db = db_with_sections(vec![("debug_info", cu_v4(&dies)), ("debug_abbrev", abbrev)]);
    let (_, _, _, _, types, enumerators) = parse_with_types(&db).expect("class/union CU parses");
    assert!(enumerators.is_empty());
    let widget = types
        .iter()
        .find(|t| t.name == "Widget")
        .expect("Widget class");
    assert_eq!(widget.size, 8);
    assert_eq!(
        widget.fields,
        vec![("int".to_string(), "v".to_string(), 0usize)]
    );
    let u = types.iter().find(|t| t.name == "U").expect("U union");
    assert_eq!(u.size, 8);
    assert_eq!(
        u.fields,
        vec![
            ("int".to_string(), "a".to_string(), 0usize),
            ("int".to_string(), "b".to_string(), 0),
        ]
    );
    let bag = types.iter().find(|t| t.name == "Bag").expect("Bag struct");
    assert_eq!(bag.size, 16);
    assert_eq!(
        bag.fields,
        vec![
            ("Widget".to_string(), "w".to_string(), 0usize),
            ("int".to_string(), "n".to_string(), 8),
            ("Widget *".to_string(), "p".to_string(), 12),
        ]
    );
}

#[test]
fn nested_inlines_resolve_call_sites_chains_and_const_args() {
    use std::collections::HashMap;

    // Abbrev table: CU (stmt_list), real subprogram, abstract subprogram,
    // abstract formal parameter, inlined_subroutine (origin + call site),
    // concrete inlined formal parameter (origin + constant location).
    let abbrev = abbrev_table(&[
        abbrev_row(1, 0x11, 1, &[(0x10, 0x17)]),
        abbrev_row(2, 0x2e, 1, &[(0x03, 0x08), (0x11, 0x01), (0x12, 0x01)]),
        abbrev_row(3, 0x2e, 1, &[(0x03, 0x08)]),
        abbrev_row(4, 0x05, 0, &[(0x03, 0x08)]),
        abbrev_row(
            5,
            0x1d,
            1,
            &[
                (0x11, 0x01),
                (0x12, 0x01),
                (0x31, 0x13),
                (0x58, 0x0f),
                (0x59, 0x0f),
            ],
        ),
        abbrev_row(6, 0x05, 0, &[(0x31, 0x13), (0x02, 0x18)]),
    ]);
    fn add(
        dies: &mut Vec<u8>,
        off: &mut HashMap<&'static str, u64>,
        label: &'static str,
        bytes: &[u8],
    ) {
        off.insert(label, 11 + dies.len() as u64);
        dies.extend_from_slice(bytes);
    }
    let mut dies: Vec<u8> = Vec::new();
    let mut off: HashMap<&'static str, u64> = HashMap::new();
    add(&mut dies, &mut off, "cu", &[1, 0, 0, 0, 0]);
    let mut main = vec![2];
    main.extend_from_slice(b"main\0");
    main.extend(addr8(0x401000));
    main.extend(addr8(0x401080));
    add(&mut dies, &mut off, "main", &main);
    add(
        &mut dies,
        &mut off,
        "ab_bar",
        &[3].iter().chain(b"bar\0").copied().collect::<Vec<_>>(),
    );
    add(
        &mut dies,
        &mut off,
        "ab_bar_x",
        &[4].iter().chain(b"x\0").copied().collect::<Vec<_>>(),
    );
    dies.push(0); // end abstract bar
    add(
        &mut dies,
        &mut off,
        "ab_foo",
        &[3].iter().chain(b"foo\0").copied().collect::<Vec<_>>(),
    );
    for (label, name) in [
        ("ab_foo_a", "a\0"),
        ("ab_foo_b", "b\0"),
        ("ab_foo_c", "c\0"),
    ] {
        add(
            &mut dies,
            &mut off,
            label,
            &[4].iter()
                .chain(name.as_bytes())
                .copied()
                .collect::<Vec<_>>(),
        );
    }
    dies.push(0); // end abstract foo

    let mut bar = vec![5];
    bar.extend(addr8(0x401010));
    bar.extend(addr8(0x401060));
    bar.extend_from_slice(&(off["ab_bar"] as u32).to_le_bytes());
    bar.extend(uleb(1)); // DW_AT_call_file: caller.c
    bar.extend(uleb(20)); // DW_AT_call_line
    add(&mut dies, &mut off, "bar", &bar);
    let mut px = vec![6];
    px.extend_from_slice(&(off["ab_bar_x"] as u32).to_le_bytes());
    px.extend(uleb(2));
    px.extend([0x08, 7]); // DW_OP_const1u 7
    add(&mut dies, &mut off, "bar_x", &px);

    let mut foo = vec![5];
    foo.extend(addr8(0x401020));
    foo.extend(addr8(0x401040));
    foo.extend_from_slice(&(off["ab_foo"] as u32).to_le_bytes());
    foo.extend(uleb(2)); // DW_AT_call_file: helpers.c
    foo.extend(uleb(42)); // DW_AT_call_line
    add(&mut dies, &mut off, "foo", &foo);
    let mut pa = vec![6];
    pa.extend_from_slice(&(off["ab_foo_a"] as u32).to_le_bytes());
    pa.extend(uleb(2));
    pa.extend([0x08, 7]); // DW_OP_const1u 7
    add(&mut dies, &mut off, "foo_a", &pa);
    let mut pb = vec![6];
    pb.extend_from_slice(&(off["ab_foo_b"] as u32).to_le_bytes());
    pb.extend(uleb(1));
    pb.push(0x32); // DW_OP_lit2
    add(&mut dies, &mut off, "foo_b", &pb);
    let mut pc = vec![6];
    pc.extend_from_slice(&(off["ab_foo_c"] as u32).to_le_bytes());
    pc.extend(uleb(2));
    pc.extend([0x91, 0x78]); // DW_OP_fbreg -8: no constant value
    add(&mut dies, &mut off, "foo_c", &pc);
    dies.extend([0, 0, 0, 0]); // foo, bar, main, CU terminators

    let prog = [0x00, 0x01, 0x01]; // end_sequence
    let mut db = db_with_sections(vec![
        ("debug_info", cu_v4(&dies)),
        ("debug_abbrev", abbrev),
        ("debug_line", line_v4(&["caller.c", "helpers.c"], &prog)),
    ]);
    let (_, inlined, _) = parse(&db).expect("nested inline CU parses");
    let bar_inl = inlined
        .iter()
        .find(|i| i.name == "bar")
        .expect("bar inline");
    assert_eq!(bar_inl.call_path.as_deref(), Some("caller.c"));
    assert_eq!(bar_inl.call_line, Some(20));
    assert_eq!(bar_inl.inline_depth, 1);
    assert_eq!(bar_inl.parent_chain, vec!["main"]);
    assert_eq!(bar_inl.parent_name.as_deref(), Some("main"));
    assert_eq!(bar_inl.arguments, vec![("x".to_string(), "7".to_string())]);

    let foo_inl = inlined
        .iter()
        .find(|i| i.name == "foo")
        .expect("foo inline");
    assert_eq!(foo_inl.addr, 0x401020);
    assert_eq!(foo_inl.size, 0x20);
    assert_eq!(foo_inl.call_path.as_deref(), Some("helpers.c"));
    assert_eq!(foo_inl.call_line, Some(42));
    assert_eq!(foo_inl.inline_depth, 2);
    assert_eq!(foo_inl.parent_chain, vec!["main", "bar"]);
    assert_eq!(foo_inl.parent_name.as_deref(), Some("bar"));
    assert_eq!(
        foo_inl.arguments,
        vec![
            ("a".to_string(), "7".to_string()),
            ("b".to_string(), "2".to_string())
        ]
    );

    let bytes = [
        0x55, 0x48, 0x89, 0xe5, 0xb8, 0x07, 0x00, 0x00, 0x00, 0x5d, 0xc3,
    ];
    db.functions = vec![Function {
        addr: 0x401000,
        end: 0x401000 + bytes.len() as u64,
        name: "main".to_string(),
        instructions: linear_sweep(&bytes, 0x401000),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }];
    decompilation_craft::symbols::apply(&mut db);
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[DWARF] inlined main -> bar -> foo @ 0x401020 called from helpers.c:42")
    );
    assert_eq!(db.functions.len(), 1, "no empty synthetic stubs");
    decompilation_craft::decompilers::HexRaysBackend::decompile_all_pub(&mut db);
    let pseudo = db.functions[0]
        .pseudo
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        pseudo.contains("/* inlined main -> bar -> foo(a=7, b=2) at helpers.c:42 */"),
        "nested inline comment:\n{pseudo}"
    );
    assert!(
        pseudo.contains("/* inlined main -> bar(x=7) at caller.c:20 */"),
        "outer inline comment:\n{pseudo}"
    );
}
