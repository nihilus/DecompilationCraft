//! Library tests for the DWARF5 `.debug_names` accelerator and the
//! `.gdb_index` parser in `src/symbols/dwarf.rs`, exercised through
//! the public `decompilation_craft::symbols::dwarf` API on synthetic
//! section bytes (no ELF needed: the parsers take section slices).

use decompilation_craft::symbols::dwarf::{
    lookup_debug_names, lookup_gdb_index, parse_debug_names, parse_gdb_index,
};

fn djb(name: &str) -> u32 {
    let mut h: u32 = 5381;
    for c in name.chars() {
        let f = c.to_lowercase().next().unwrap_or(c);
        h = h.wrapping_mul(33).wrapping_add(f as u32);
    }
    h
}

struct BuiltNames {
    section: Vec<u8>,
    strtab: Vec<u8>,
    expected: Vec<(String, u64)>,
}

/// One DWARF32 Name Index unit: 1 CU at `cu_offset`, 3 buckets,
/// "helper" (subprogram DIE 0x23) and "int" (base-type DIE 0x4d),
/// names grouped by bucket as the spec requires. Abbreviations:
/// code 1 = subprogram, code 2 = base type, each carrying
/// DW_IDX_die_offset (DW_FORM_ref4) + DW_IDX_parent (flag_present).
fn build_debug_names(cu_offset: u64, aug: &[u8]) -> BuiltNames {
    let raw = [("helper", 0x23u64, 1u8), ("int", 0x4du64, 2u8)];
    let mut strtab = vec![0u8];
    let mut str_offsets = Vec::new();
    for (name, _, _) in &raw {
        str_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    const BUCKETS: u32 = 3;
    let mut order: Vec<usize> = (0..raw.len()).collect();
    order.sort_by_key(|&i| djb(raw[i].0) % BUCKETS);
    let mut buckets = vec![0u32; BUCKETS as usize];
    let mut hashes = Vec::new();
    for (i, &src) in order.iter().enumerate() {
        let b = (djb(raw[src].0) % BUCKETS) as usize;
        if buckets[b] == 0 {
            buckets[b] = (i + 1) as u32;
        }
        hashes.push(djb(raw[src].0));
    }
    let mut abbrev = Vec::new();
    for (code, tag) in [(1u8, 0x2eu8), (2u8, 0x24u8)] {
        abbrev.push(code);
        abbrev.push(tag);
        abbrev.extend([3, 0x13, 4, 0x19, 0, 0]);
    }
    abbrev.push(0);
    let mut pool = Vec::new();
    let mut entry_offsets = Vec::new();
    for &src in &order {
        entry_offsets.push(pool.len() as u32);
        pool.push(raw[src].2);
        pool.extend_from_slice(&(raw[src].1 as u32).to_le_bytes());
        pool.push(0);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&5u16.to_le_bytes()); // version
    body.extend_from_slice(&0u16.to_le_bytes()); // padding
    body.extend_from_slice(&1u32.to_le_bytes()); // CU count
    body.extend_from_slice(&0u32.to_le_bytes()); // local TU count
    body.extend_from_slice(&0u32.to_le_bytes()); // foreign TU count
    body.extend_from_slice(&BUCKETS.to_le_bytes());
    body.extend_from_slice(&(raw.len() as u32).to_le_bytes()); // name count
    body.extend_from_slice(&(abbrev.len() as u32).to_le_bytes()); // abbrev table size
    body.extend_from_slice(&(aug.len() as u32).to_le_bytes());
    body.extend_from_slice(aug);
    body.extend(vec![0u8; (4 - (aug.len() & 3)) & 3]); // augmentation padding
    body.extend_from_slice(&(cu_offset as u32).to_le_bytes()); // CU list
    for b in &buckets {
        body.extend_from_slice(&b.to_le_bytes());
    }
    for h in &hashes {
        body.extend_from_slice(&h.to_le_bytes());
    }
    for &src in &order {
        body.extend_from_slice(&str_offsets[src].to_le_bytes());
    }
    for off in &entry_offsets {
        body.extend_from_slice(&off.to_le_bytes());
    }
    body.extend_from_slice(&abbrev);
    body.extend_from_slice(&pool);
    let mut section = Vec::new();
    section.extend_from_slice(&(body.len() as u32).to_le_bytes()); // unit length
    section.extend_from_slice(&body);
    let expected = order
        .iter()
        .map(|&src| (raw[src].0.to_string(), cu_offset + raw[src].1))
        .collect();
    BuiltNames {
        section,
        strtab,
        expected,
    }
}

#[test]
fn parses_and_looks_up_synthetic_debug_names() {
    let built = build_debug_names(0, b"LLVM0700");
    let mut got = parse_debug_names(&built.section, &built.strtab).expect("parse");
    got.sort();
    let mut want = built.expected.clone();
    want.sort();
    assert_eq!(got, want);
    assert_eq!(
        lookup_debug_names(&built.section, &built.strtab, "helper").expect("lookup"),
        vec![("helper".to_string(), 0x23)]
    );
    assert_eq!(
        lookup_debug_names(&built.section, &built.strtab, "int").expect("lookup"),
        vec![("int".to_string(), 0x4d)]
    );
    // Case-folded hash + folded compare.
    assert_eq!(
        lookup_debug_names(&built.section, &built.strtab, "HELPER").expect("lookup"),
        vec![("helper".to_string(), 0x23)]
    );
    assert!(
        lookup_debug_names(&built.section, &built.strtab, "missing")
            .expect("lookup")
            .is_empty()
    );
}

#[test]
fn debug_names_die_offsets_are_cu_relative_and_aug_padded() {
    // Sole CU at 0x1000, 5-byte augmentation (3 pad bytes): DIE
    // offsets resolve against the CU base.
    let built = build_debug_names(0x1000, b"TEST!");
    let mut got = parse_debug_names(&built.section, &built.strtab).expect("parse");
    got.sort();
    let mut want = built.expected.clone();
    want.sort();
    assert_eq!(got, want);
    assert!(got.contains(&("helper".to_string(), 0x1023)));
}

#[test]
fn debug_names_rejects_truncated_and_bad_headers() {
    let built = build_debug_names(0, b"LLVM0700");
    assert!(
        parse_debug_names(&[], &built.strtab)
            .expect("empty section")
            .is_empty()
    );
    for cut in [1usize, 5, 10, 20, built.section.len() - 1] {
        assert!(
            parse_debug_names(&built.section[..cut], &built.strtab).is_err(),
            "cut at {cut} must fail"
        );
        assert!(lookup_debug_names(&built.section[..cut], &built.strtab, "helper").is_err());
    }
    let mut bad_version = built.section.clone();
    bad_version[4] = 4; // version field, little-endian low byte
    assert!(parse_debug_names(&bad_version, &built.strtab).is_err());
    let mut huge_buckets = built.section.clone();
    huge_buckets[20..24].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    assert!(parse_debug_names(&huge_buckets, &built.strtab).is_err());
}

fn gdb_hash(name: &str) -> u32 {
    let mut h: u32 = 0;
    for b in name.bytes() {
        h = h
            .wrapping_mul(67)
            .wrapping_add(b.to_ascii_lowercase() as u32)
            .wrapping_sub(113);
    }
    h
}

/// Minimal v7 `.gdb_index`: header (24 B), one CU (offset 0,
/// length 0x7f), empty TU list, one address entry, a 4-slot
/// symbol table holding "helper", constant pool (CU vector
/// then the string).
fn build_gdb_index() -> Vec<u8> {
    let mut const_pool = Vec::new();
    const_pool.extend_from_slice(&1u32.to_le_bytes()); // CU vector: 1 entry
    const_pool.extend_from_slice(&0x3000_0000u32.to_le_bytes()); // kind=function, CU 0
    let name_off = const_pool.len() as u32;
    const_pool.extend_from_slice(b"helper\0");
    const SLOTS: usize = 4;
    let sym_off = 24 + 16 + 20;
    let const_off = sym_off + SLOTS * 8;
    let mut symtab = vec![0u8; SLOTS * 8];
    let slot = (gdb_hash("helper") as usize & (SLOTS - 1)) * 8;
    symtab[slot..slot + 4].copy_from_slice(&name_off.to_le_bytes());
    let mut out = Vec::new();
    for v in [7u32, 24, 40, 40, sym_off as u32, const_off as u32] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&0u64.to_le_bytes()); // CU offset 0
    out.extend_from_slice(&0x7fu64.to_le_bytes()); // CU length
    out.extend_from_slice(&0x401140u64.to_le_bytes()); // address low
    out.extend_from_slice(&0x401167u64.to_le_bytes()); // address high
    out.extend_from_slice(&0u32.to_le_bytes()); // address CU index
    out.extend_from_slice(&symtab);
    out.extend_from_slice(&const_pool);
    out
}

#[test]
fn parses_and_probes_synthetic_gdb_index() {
    let bytes = build_gdb_index();
    let index = parse_gdb_index(&bytes).expect("parse gdb_index");
    assert_eq!(index.version, 7);
    assert_eq!(index.cu_list, vec![(0, 0x7f)]);
    assert_eq!(index.address_area, vec![(0x401140, 0x401167, 0)]);
    assert_eq!(index.symbols.len(), 1);
    assert_eq!(index.symbols[0].name, "helper");
    assert_eq!(index.symbols[0].cu_offsets, vec![0]);
    assert_eq!(lookup_gdb_index(&bytes, "helper").expect("probe"), vec![0]);
    assert!(
        lookup_gdb_index(&bytes, "missing")
            .expect("probe")
            .is_empty()
    );
    assert!(parse_gdb_index(&bytes[..10]).is_err());
    let mut bad_version = bytes.clone();
    bad_version[0] = 6; // pre-v7 layout is rejected, not misread
    assert!(parse_gdb_index(&bad_version).is_err());
}
