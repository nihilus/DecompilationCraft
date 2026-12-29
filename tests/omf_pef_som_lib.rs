//! Synthetic-fixture tests for the OMF, PEF and SOM loaders:
//! detection, structural parsing, entry points, truncation/malformed
//! input rejection and registry dispatch. Fixtures are built in memory
//! from the format layouts documented in the loader modules.

use decompilation_craft::formats::omf::OmfLoader;
use decompilation_craft::formats::pef::PefLoader;
use decompilation_craft::formats::som::SomLoader;
use decompilation_craft::formats::{BinaryFormat, format_ids, load, load_with, loaders};

fn put16_be(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_be_bytes());
}

fn put32_be(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_be_bytes());
}

// ---- OMF ----

fn omf_record(record_type: u8, content: &[u8]) -> Vec<u8> {
    let length = (content.len() + 1) as u16;
    let mut record = vec![record_type];
    record.extend_from_slice(&length.to_le_bytes());
    record.extend_from_slice(content);
    let sum = record.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    record.push(sum.wrapping_neg());
    record
}

fn omf_name(name: &str) -> Vec<u8> {
    let mut out = vec![name.len() as u8];
    out.extend_from_slice(name.as_bytes());
    out
}

fn omf_names(names: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for name in names {
        out.extend(omf_name(name));
    }
    out
}

fn omf_segdef16(acbp: u8, length: u16, name: u8, class: u8, overlay: u8) -> Vec<u8> {
    let mut out = vec![acbp];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&[name, class, overlay]);
    out
}

fn omf_segdef32(acbp: u8, length: u32, name: u8, class: u8, overlay: u8) -> Vec<u8> {
    let mut out = vec![acbp];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&[name, class, overlay]);
    out
}

fn build_omf16() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(omf_record(0x80, &omf_name("hello.c")));
    out.extend(omf_record(
        0x96,
        &omf_names(&["", "CODE", "_TEXT", "DATA", "_DATA", "DGROUP"]),
    ));
    out.extend(omf_record(0x88, &[0x00, 0x00, b'M', b'S', b' ', b'C']));
    out.extend(omf_record(0x98, &omf_segdef16(0x68, 4, 3, 2, 1)));
    out.extend(omf_record(0x98, &omf_segdef16(0x68, 4, 5, 4, 1)));
    out.extend(omf_record(0x9a, &[6, 0xff, 2]));
    let mut code_ledata = vec![1, 0, 0];
    code_ledata.extend([0x90, 0x90, 0x90, 0xc3]);
    out.extend(omf_record(0xa0, &code_ledata));
    let mut data_ledata = vec![2, 0, 0];
    data_ledata.extend([1, 2, 3, 4]);
    out.extend(omf_record(0xa0, &data_ledata));
    out.extend(omf_record(0x8a, &[0xc1, 0x00, 0x01, 0x01, 0x00, 0x00]));
    out
}

fn build_omf32() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(omf_record(0x80, &omf_name("hello32.c")));
    out.extend(omf_record(0x96, &omf_names(&["", "CODE", "_TEXT"])));
    out.extend(omf_record(0x99, &omf_segdef32(0x69, 8, 3, 2, 1)));
    let mut ledata = vec![1];
    ledata.extend_from_slice(&4u32.to_le_bytes());
    ledata.extend([0x11, 0x22, 0x33, 0x44]);
    out.extend(omf_record(0xa1, &ledata));
    out.extend(omf_record(
        0x8b,
        &[0xc1, 0x00, 0x01, 0x01, 0x04, 0x00, 0x00, 0x00],
    ));
    out
}

fn build_omf_lidata() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(omf_record(0x80, &omf_name("lidata.c")));
    out.extend(omf_record(0x96, &omf_names(&["", "CODE", "_TEXT"])));
    out.extend(omf_record(0x98, &omf_segdef16(0x68, 20, 3, 2, 1)));
    let mut lidata = vec![1, 0, 0];
    lidata.extend_from_slice(&2u16.to_le_bytes()); // outer repeat
    lidata.extend_from_slice(&2u16.to_le_bytes()); // two nested blocks
    lidata.extend_from_slice(&3u16.to_le_bytes()); // inner repeat 3
    lidata.extend_from_slice(&0u16.to_le_bytes()); // literal data
    lidata.push(2); // literal count
    lidata.extend_from_slice(b"AB");
    lidata.extend_from_slice(&2u16.to_le_bytes()); // inner repeat 2
    lidata.extend_from_slice(&0u16.to_le_bytes());
    lidata.push(2);
    lidata.extend_from_slice(b"CD");
    out.extend(omf_record(0xa2, &lidata));
    out.extend(omf_record(0x8a, &[0x00]));
    out
}

#[test]
fn omf16_loads_segments_names_classes_and_entry() {
    let bytes = build_omf16();
    assert!(OmfLoader.detect(&bytes));
    let db = load(&bytes, None).expect("synthetic OMF16 should load through registry");
    assert_eq!(db.format, "omf");
    assert_eq!(db.isa, "i8086");
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, "_TEXT");
    assert_eq!(db.segments[0].addr, 0x400000);
    assert_eq!(db.segments[0].data, vec![0x90, 0x90, 0x90, 0xc3]);
    assert!(db.segments[0].executable);
    assert!(!db.segments[0].writable);
    assert_eq!(db.segments[1].name, "_DATA");
    assert_eq!(db.segments[1].addr, 0x400010);
    assert_eq!(db.segments[1].data, vec![1, 2, 3, 4]);
    assert!(!db.segments[1].executable);
    assert!(db.segments[1].writable);
    assert_eq!(db.entry, 0x400000);
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("class=\"CODE\"") && m.contains("declared=4"))
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("group 1: \"DGROUP\""))
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("translator: MS C"))
    );
}

#[test]
fn omf32_records_offsets_and_entry() {
    let bytes = build_omf32();
    assert!(OmfLoader.detect(&bytes));
    let db = load(&bytes, None).expect("synthetic OMF32 should load");
    assert_eq!(db.format, "omf");
    assert_eq!(db.isa, "i386");
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].name, "_TEXT");
    assert_eq!(db.segments[0].addr, 0x400000);
    assert_eq!(
        db.segments[0].data,
        vec![0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44]
    );
    assert_eq!(db.entry, 0x400004);
    assert!(db.load_messages.iter().any(|m| m.contains("use32=true")));
}

#[test]
fn omf_lidata_expands_nested_repeats() {
    let bytes = build_omf_lidata();
    assert!(OmfLoader.detect(&bytes));
    let db = load(&bytes, None).expect("synthetic LIDATA should load");
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0x400000);
    assert_eq!(db.segments[0].data, b"ABABABCDCDABABABCDCD".to_vec());
    assert_eq!(db.entry, 0);
}

#[test]
fn omf_zero_checksum_is_accepted_and_bad_checksum_rejected() {
    let mut zero = Vec::new();
    for (record_type, content) in [(0x80u8, omf_name("zero.c")), (0x8au8, vec![0x00u8])] {
        let length = (content.len() + 1) as u16;
        let mut record = vec![record_type];
        record.extend_from_slice(&length.to_le_bytes());
        record.extend_from_slice(&content);
        record.push(0);
        zero.extend(record);
    }
    assert!(OmfLoader.detect(&zero));
    assert!(OmfLoader.load(&zero, None).is_ok());

    let mut bad = build_omf16();
    bad[11] ^= 0xff;
    assert!(!OmfLoader.detect(&bad));
    let err = OmfLoader.load(&bad, None).unwrap_err();
    assert!(err.contains("checksum"), "unexpected error: {err}");
}

#[test]
fn omf_truncated_and_malformed_records_error_cleanly() {
    let mut truncated = build_omf16();
    truncated.truncate(truncated.len() - 3);
    assert!(!OmfLoader.detect(&truncated));
    let err = OmfLoader.load(&truncated, None).unwrap_err();
    assert!(err.contains("truncated"), "unexpected error: {err}");

    let mut missing = Vec::new();
    missing.extend(omf_record(0x80, &omf_name("x.c")));
    assert!(!OmfLoader.detect(&missing));
    let err = OmfLoader.load(&missing, None).unwrap_err();
    assert!(err.contains("MODEND"), "unexpected error: {err}");

    let mut bad_index = Vec::new();
    bad_index.extend(omf_record(0x80, &omf_name("x.c")));
    bad_index.extend(omf_record(0x96, &omf_names(&["", "CODE"])));
    bad_index.extend(omf_record(0x98, &omf_segdef16(0x68, 4, 7, 2, 1)));
    bad_index.extend(omf_record(0x8a, &[0x00]));
    let err = OmfLoader.load(&bad_index, None).unwrap_err();
    assert!(err.contains("index 7"), "unexpected error: {err}");
}

#[test]
fn omf_detect_rejects_common_formats_and_text() {
    for bytes in [
        b"hello world\n".as_slice(),
        b"\x7fELF\x02\x01\x01\x00".as_slice(),
        b"MZ\x90\x00\x03\x00\x00\x00".as_slice(),
        b"PK\x03\x04not-an-omf".as_slice(),
        b"Joy!peffpwpc\x00\x00\x00\x01".as_slice(),
        &[0x80, 0x00, 0x00, 0x00],
        &[],
    ] {
        assert!(!OmfLoader.detect(bytes));
    }
}

// ---- PEF ----

const PEF_CODE_OFF: usize = 0x100;
const PEF_DATA_OFF: usize = 0x110;
const PEF_LOADER_OFF: usize = 0x120;

fn pef_section_header(
    out: &mut [u8],
    index: usize,
    name_offset: i32,
    address: u32,
    total: u32,
    unpacked: u32,
    packed: u32,
    container_offset: u32,
    kind: u8,
    share: u8,
) {
    let base = 40 + index * 28;
    put32_be(out, base, name_offset as u32);
    put32_be(out, base + 4, address);
    put32_be(out, base + 8, total);
    put32_be(out, base + 12, unpacked);
    put32_be(out, base + 16, packed);
    put32_be(out, base + 20, container_offset);
    out[base + 24] = kind;
    out[base + 25] = share;
    out[base + 26] = 2;
    out[base + 27] = 0;
}

fn build_pef(arch: &[u8; 4]) -> Vec<u8> {
    let loader_strings: &[u8] = b"Lib\0ImpFunc\0exported_func\0data_sym\0";
    let strings_offset: usize = 84;
    let strings_end = strings_offset + loader_strings.len();
    let export_hash_offset = (strings_end + 3) & !3;
    let loader_len = export_hash_offset + 2 * 4 + 2 * 4 + 2 * 10;
    let mut loader = vec![0u8; loader_len];
    put32_be(&mut loader, 0, 0); // main section
    put32_be(&mut loader, 4, 0); // main offset
    put32_be(&mut loader, 8, u32::MAX); // init section = -1
    put32_be(&mut loader, 12, 0);
    put32_be(&mut loader, 16, u32::MAX); // term section = -1
    put32_be(&mut loader, 20, 0);
    put32_be(&mut loader, 24, 1); // imported libraries
    put32_be(&mut loader, 28, 1); // imported symbols
    put32_be(&mut loader, 32, 0); // relocation sections
    put32_be(&mut loader, 36, 0);
    put32_be(&mut loader, 40, strings_offset as u32);
    put32_be(&mut loader, 44, export_hash_offset as u32);
    put32_be(&mut loader, 48, 1); // hash table power (2 slots)
    put32_be(&mut loader, 52, 2); // exported symbols
    // imported library at 56
    put32_be(&mut loader, 56, 0); // name offset "Lib"
    put32_be(&mut loader, 60, 0);
    put32_be(&mut loader, 64, 0);
    put32_be(&mut loader, 68, 1); // symbol count
    put32_be(&mut loader, 72, 0); // first symbol
    // imported symbol at 80
    put32_be(&mut loader, 80, 4); // class 0, name offset 4 ("ImpFunc")
    loader[strings_offset..strings_offset + loader_strings.len()].copy_from_slice(loader_strings);
    put32_be(&mut loader, export_hash_offset, (1 << 18) | 0);
    put32_be(&mut loader, export_hash_offset + 4, (1 << 18) | 1);
    let keys = export_hash_offset + 8;
    put32_be(&mut loader, keys, (13u32 << 16) | 0);
    put32_be(&mut loader, keys + 4, (8u32 << 16) | 0);
    let syms = keys + 8;
    put32_be(&mut loader, syms, 12); // class 0, name offset 12
    put32_be(&mut loader, syms + 4, 0);
    put16_be(&mut loader, syms + 8, 0);
    put32_be(&mut loader, syms + 10, (1u32 << 24) | 26); // class 1, name offset 26
    put32_be(&mut loader, syms + 14, 0);
    put16_be(&mut loader, syms + 18, 1);

    let mut out = vec![0u8; PEF_LOADER_OFF + loader_len];
    out[0..8].copy_from_slice(b"Joy!peff");
    out[8..12].copy_from_slice(arch);
    put32_be(&mut out, 12, 1);
    put32_be(&mut out, 16, 0x1236_789a);
    put32_be(&mut out, 28, 0x0100_0000);
    put16_be(&mut out, 32, 3);
    put16_be(&mut out, 34, 2);
    let names: &[u8] = b".text\0.data\0loader\0";
    out[124..124 + names.len()].copy_from_slice(names);
    pef_section_header(&mut out, 0, 0, 0x1000, 4, 4, 4, PEF_CODE_OFF as u32, 0, 1);
    pef_section_header(&mut out, 1, 6, 0x2000, 6, 4, 4, PEF_DATA_OFF as u32, 1, 4);
    pef_section_header(
        &mut out,
        2,
        12,
        0x3000,
        loader_len as u32,
        loader_len as u32,
        loader_len as u32,
        PEF_LOADER_OFF as u32,
        4,
        1,
    );
    out[PEF_CODE_OFF..PEF_CODE_OFF + 4].copy_from_slice(&[0x4e, 0x80, 0x00, 0x20]);
    out[PEF_DATA_OFF..PEF_DATA_OFF + 4].copy_from_slice(&[1, 2, 3, 4]);
    out[PEF_LOADER_OFF..PEF_LOADER_OFF + loader_len].copy_from_slice(&loader);
    out
}

#[test]
fn pef_loads_sections_imports_exports_and_entry() {
    let bytes = build_pef(b"pwpc");
    assert!(PefLoader.detect(&bytes));
    let db = load(&bytes, None).expect("synthetic PEF should load through registry");
    assert_eq!(db.format, "pef");
    assert_eq!(db.isa, "ppc32");
    assert_eq!(db.segments.len(), 3);
    assert_eq!(db.segments[0].name, ".text");
    assert_eq!(db.segments[0].addr, 0x1000);
    assert_eq!(db.segments[0].data, vec![0x4e, 0x80, 0x00, 0x20]);
    assert!(db.segments[0].executable);
    assert_eq!(db.segments[1].name, ".data");
    assert_eq!(db.segments[1].addr, 0x2000);
    assert_eq!(db.segments[1].data, vec![1, 2, 3, 4, 0, 0]);
    assert!(db.segments[1].writable);
    assert_eq!(db.segments[2].name, "loader");
    assert_eq!(db.entry, 0x1000);
    assert_eq!(db.imports.len(), 1);
    assert_eq!(db.imports[0].name, "ImpFunc");
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "exported_func" && f.addr == 0x1000)
    );
    assert!(
        db.data_symbols
            .iter()
            .any(|(a, n)| *a == 0x2000 && n == "data_sym")
    );
    assert!(db.load_messages.iter().any(|m| m.starts_with("[PEF]")));
}

#[test]
fn pef_m68k_arch_is_recognised() {
    let bytes = build_pef(b"m68k");
    assert!(PefLoader.detect(&bytes));
    let db = PefLoader.load(&bytes, None).expect("m68k PEF should load");
    assert_eq!(db.isa, "m68k");
    assert_eq!(db.arch.contains("68000"), true);
}

#[test]
fn pef_truncated_and_bad_header_error_cleanly() {
    let bytes = build_pef(b"pwpc");
    let err = PefLoader.load(&bytes[..20], None).unwrap_err();
    assert!(err.contains("truncated"), "unexpected error: {err}");
    let err = PefLoader.load(&bytes[..100], None).unwrap_err();
    assert!(err.contains("truncated"), "unexpected error: {err}");
    let mut truncated = bytes.clone();
    truncated.truncate(bytes.len() - 4);
    let err = PefLoader.load(&truncated, None).unwrap_err();
    assert!(
        err.contains("exceed") || err.contains("out of"),
        "unexpected error: {err}"
    );
    assert!(!PefLoader.detect(&bytes[..20]));

    let mut bad_arch = bytes.clone();
    bad_arch[8..12].copy_from_slice(b"xxxx");
    assert!(!PefLoader.detect(&bad_arch));
    assert!(PefLoader.load(&bad_arch, None).is_err());

    let mut bad_version = bytes.clone();
    put32_be(&mut bad_version, 12, 2);
    assert!(!PefLoader.detect(&bad_version));
    assert!(PefLoader.load(&bad_version, None).is_err());
}

#[test]
fn pef_detect_rejects_common_formats_and_text() {
    for bytes in [
        b"hello world\n".as_slice(),
        b"\x7fELF\x02\x01\x01\x00".as_slice(),
        b"MZ\x90\x00\x03\x00\x00\x00".as_slice(),
        b"PK\x03\x04not-a-pef".as_slice(),
        b"Joy!peffxxxx\x00\x00\x00\x01".as_slice(),
        &[],
    ] {
        assert!(!PefLoader.detect(bytes));
    }
}

// ---- SOM ----

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn build_som() -> Vec<u8> {
    let code: [u8; 8] = [0x08, 0x00, 0x02, 0x40, 0x08, 0x00, 0x02, 0x40];
    let data: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
    let space_strings: &[u8] = b"$TEXT$\0$CODE$\0$DATA$\0";
    let symbol_strings: &[u8] = b"main\0global\0importfn\0";
    let aux_off = 128usize;
    let aux_len = 48usize;
    let space_off = aux_off + aux_len;
    let subspace_off = space_off + 36;
    let space_strings_off = subspace_off + 2 * 40;
    let code_off = align4(space_strings_off + space_strings.len());
    let data_off = code_off + code.len();
    let symbol_off = data_off + data.len();
    let symbol_strings_off = symbol_off + 3 * 20;
    let total_len = symbol_strings_off + symbol_strings.len();
    let mut buf = vec![0u8; total_len];
    put16_be(&mut buf, 0, 0x0214);
    put16_be(&mut buf, 2, 0x0107);
    put32_be(&mut buf, 4, 87_102_412);
    put32_be(&mut buf, 28, aux_off as u32);
    put32_be(&mut buf, 32, aux_len as u32);
    put32_be(&mut buf, 36, total_len as u32);
    put32_be(&mut buf, 44, space_off as u32);
    put32_be(&mut buf, 48, 1);
    put32_be(&mut buf, 52, subspace_off as u32);
    put32_be(&mut buf, 56, 2);
    put32_be(&mut buf, 68, space_strings_off as u32);
    put32_be(&mut buf, 72, space_strings.len() as u32);
    put32_be(&mut buf, 92, symbol_off as u32);
    put32_be(&mut buf, 96, 3);
    put32_be(&mut buf, 108, symbol_strings_off as u32);
    put32_be(&mut buf, 112, symbol_strings.len() as u32);

    // Exec auxiliary header (type 4, 40 payload bytes).
    put32_be(&mut buf, aux_off, 4);
    put32_be(&mut buf, aux_off + 4, 40);
    let fields: [u32; 10] = [
        8,
        0x1000,
        code_off as u32,
        4,
        0x2000,
        data_off as u32,
        0,
        0,
        0,
        0,
    ];
    for (i, value) in fields.iter().enumerate() {
        put32_be(&mut buf, aux_off + 8 + i * 4, *value);
    }
    // Space dictionary: "$TEXT$", two subspaces.
    put32_be(&mut buf, space_off, 0);
    put32_be(&mut buf, space_off + 4, 0xc000_0000);
    put32_be(&mut buf, space_off + 8, 0);
    put32_be(&mut buf, space_off + 12, 0);
    put32_be(&mut buf, space_off + 16, 2);
    // Subspace 0: loadable read/execute "$CODE$" at 0x1000.
    put32_be(&mut buf, subspace_off, 0);
    put32_be(&mut buf, subspace_off + 4, 0x4020_0000);
    put32_be(&mut buf, subspace_off + 8, code_off as u32);
    put32_be(&mut buf, subspace_off + 12, 8);
    put32_be(&mut buf, subspace_off + 16, 0x1000);
    put32_be(&mut buf, subspace_off + 20, 8);
    put32_be(&mut buf, subspace_off + 24, 4);
    put32_be(&mut buf, subspace_off + 28, 7);
    // Subspace 1: loadable read/write "$DATA$" at 0x2000.
    let sub1 = subspace_off + 40;
    put32_be(&mut buf, sub1, 0);
    put32_be(&mut buf, sub1 + 4, 0x2020_0000);
    put32_be(&mut buf, sub1 + 8, data_off as u32);
    put32_be(&mut buf, sub1 + 12, 4);
    put32_be(&mut buf, sub1 + 16, 0x2000);
    put32_be(&mut buf, sub1 + 20, 4);
    put32_be(&mut buf, sub1 + 24, 4);
    put32_be(&mut buf, sub1 + 28, 14);
    buf[space_strings_off..space_strings_off + space_strings.len()].copy_from_slice(space_strings);
    buf[code_off..code_off + code.len()].copy_from_slice(&code);
    buf[data_off..data_off + data.len()].copy_from_slice(&data);
    // Symbols: code main, data global, stub importfn.
    put32_be(&mut buf, symbol_off, (3 << 24) | (2 << 20));
    put32_be(&mut buf, symbol_off + 4, 0);
    put32_be(&mut buf, symbol_off + 16, 0x1000);
    let sym1 = symbol_off + 20;
    put32_be(&mut buf, sym1, (2 << 24) | (1 << 20));
    put32_be(&mut buf, sym1 + 4, 5);
    put32_be(&mut buf, sym1 + 16, 0x2000);
    let sym2 = symbol_off + 40;
    put32_be(&mut buf, sym2, (8 << 24) | (1 << 20));
    put32_be(&mut buf, sym2 + 4, 12);
    put32_be(&mut buf, sym2 + 16, 0);
    buf[symbol_strings_off..symbol_strings_off + symbol_strings.len()]
        .copy_from_slice(symbol_strings);
    buf
}

#[test]
fn som_loads_header_aux_spaces_subspaces_and_symbols() {
    let bytes = build_som();
    assert!(SomLoader.detect(&bytes));
    let db = load(&bytes, None).expect("synthetic SOM should load through registry");
    assert_eq!(db.format, "som");
    assert_eq!(db.isa, "hppa");
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, "$CODE$");
    assert_eq!(db.segments[0].addr, 0x1000);
    assert_eq!(
        db.segments[0].data,
        vec![0x08, 0x00, 0x02, 0x40, 0x08, 0x00, 0x02, 0x40]
    );
    assert!(db.segments[0].executable);
    assert!(!db.segments[0].writable);
    assert_eq!(db.segments[1].name, "$DATA$");
    assert_eq!(db.segments[1].addr, 0x2000);
    assert_eq!(db.segments[1].data, vec![0xde, 0xad, 0xbe, 0xef]);
    assert!(!db.segments[1].executable);
    assert!(db.segments[1].writable);
    assert_eq!(db.entry, 0x1000);
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "main" && f.addr == 0x1000)
    );
    assert!(
        db.data_symbols
            .iter()
            .any(|(a, n)| *a == 0x2000 && n == "global")
    );
    assert!(db.imports.iter().any(|i| i.name == "importfn"));
    assert!(db.load_messages.iter().any(|m| m.starts_with("[SOM]")));
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("space 0: \"$TEXT$\""))
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("exec aux") && m.contains("entry=0x0"))
    );
}

#[test]
fn som_truncated_and_bad_magic_error_cleanly() {
    let bytes = build_som();
    assert!(!SomLoader.detect(&bytes[..127]));
    let err = SomLoader.load(&bytes[..127], None).unwrap_err();
    assert!(err.contains("truncated"), "unexpected error: {err}");

    let mut mid = bytes.clone();
    mid.truncate(200);
    let err = SomLoader.load(&mid, None).unwrap_err();
    assert!(
        err.contains("out of") || err.contains("exceed"),
        "unexpected error: {err}"
    );

    let mut bad_system = bytes.clone();
    put16_be(&mut bad_system, 0, 0x0200);
    assert!(!SomLoader.detect(&bad_system));
    assert!(SomLoader.load(&bad_system, None).is_err());

    let mut bad_magic = bytes.clone();
    put16_be(&mut bad_magic, 2, 0x0105);
    assert!(!SomLoader.detect(&bad_magic));
    assert!(SomLoader.load(&bad_magic, None).is_err());

    let mut bad_version = bytes.clone();
    put32_be(&mut bad_version, 4, 1234);
    assert!(!SomLoader.detect(&bad_version));
    assert!(SomLoader.load(&bad_version, None).is_err());
}

#[test]
fn som_detect_rejects_common_formats_and_text() {
    for bytes in [
        b"hello world\n".as_slice(),
        b"\x7fELF\x02\x01\x01\x00".as_slice(),
        b"MZ\x90\x00\x03\x00\x00\x00".as_slice(),
        b"PK\x03\x04not-a-som".as_slice(),
        b"Joy!peffpwpc\x00\x00\x00\x01".as_slice(),
        &[],
    ] {
        assert!(!SomLoader.detect(bytes));
    }
}

// ---- registry ----

#[test]
fn registry_registers_all_three_and_does_not_steal_other_formats() {
    let loaders = loaders();
    let ids = format_ids();
    for id in ["omf", "pef", "som"] {
        assert!(ids.contains(&id), "missing format id {id}");
        assert!(loaders.iter().any(|l| l.id() == id), "missing loader {id}");
    }
    assert_eq!(
        load(&build_omf16(), None).unwrap().format,
        "omf",
        "OMF fixture must dispatch to the OMF loader"
    );
    assert_eq!(
        load(&build_pef(b"pwpc"), None).unwrap().format,
        "pef",
        "PEF fixture must dispatch to the PEF loader"
    );
    assert_eq!(
        load(&build_som(), None).unwrap().format,
        "som",
        "SOM fixture must dispatch to the SOM loader"
    );
    assert_eq!(
        load_with(&build_omf16(), None, None, Some("omf"))
            .unwrap()
            .format,
        "omf"
    );
    assert_eq!(
        load_with(&build_pef(b"pwpc"), None, None, Some("pef"))
            .unwrap()
            .format,
        "pef"
    );
    assert_eq!(
        load_with(&build_som(), None, None, Some("som"))
            .unwrap()
            .format,
        "som"
    );
    let omf = build_omf16();
    let pef = build_pef(b"pwpc");
    let som = build_som();
    assert!(!OmfLoader.detect(&pef) && !OmfLoader.detect(&som));
    assert!(!PefLoader.detect(&omf) && !PefLoader.detect(&som));
    assert!(!SomLoader.detect(&omf) && !SomLoader.detect(&pef));
}
