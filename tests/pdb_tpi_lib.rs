//! TPI type-name recovery (`src/symbols/pdb.rs`), exercised through
//! the public `decompilation_craft::symbols::pdb` API on a synthetic
//! MSF file carrying a fake TPI stream (stream 2) and IPI stream
//! (stream 4). Leaf kinds and layouts are LLVM's CodeView type
//! records / microsoft-pdb `cvinfo.h`: there is no `LF_UDT` leaf
//! (`0x1208` is `LF_DIMCONLU`) - the "UDT" records here are the
//! `LF_STRUCTURE`/`LF_CLASS`/`LF_UNION`/`LF_ENUM` records.

use decompilation_craft::symbols::pdb;

const LF_MODIFIER: u16 = 0x1001;
const LF_POINTER: u16 = 0x1002;
const LF_PROCEDURE: u16 = 0x1008;
const LF_MFUNCTION: u16 = 0x1009;
const LF_ARGLIST: u16 = 0x1201;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BITFIELD: u16 = 0x1205;
const LF_INDEX: u16 = 0x1404;
const LF_VFUNCTAB: u16 = 0x1409;
const LF_VFUNCOFF: u16 = 0x140c;
const LF_ENUMERATE: u16 = 0x1502;
const LF_ARRAY: u16 = 0x1503;
const LF_CLASS: u16 = 0x1504;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_ALIAS: u16 = 0x150a;
const LF_FRIENDFCN: u16 = 0x150c;
const LF_METHOD: u16 = 0x150f;
const LF_ONEMETHOD: u16 = 0x1511;
const LF_STRING_ID: u16 = 0x1605;

/// One CodeView record: `RecordLen` (excluding itself), kind, body,
/// padded with `LF_PAD0` bytes to a multiple of 4, as in a PDB.
fn record(kind: u16, body: &[u8]) -> Vec<u8> {
    let pad = (4 - (4 + body.len()) % 4) % 4;
    let reclen = (2 + body.len() + pad) as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&reclen.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&vec![0xf0u8; pad]);
    out
}

fn u16s(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn u32s(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// 56-byte TPI/IPI header (Version V80, TypeIndexBegin, ...),
/// `HashStreamIndex`/`HashAuxStreamIndex` = none, then the records.
fn tpi_stream(begin: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let record_bytes: usize = records.iter().map(Vec::len).sum();
    let mut out = vec![0u8; 56];
    out[0..4].copy_from_slice(&20040203u32.to_le_bytes());
    out[4..8].copy_from_slice(&56u32.to_le_bytes());
    out[8..12].copy_from_slice(&begin.to_le_bytes());
    out[12..16].copy_from_slice(&(begin + records.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(record_bytes as u32).to_le_bytes());
    out[20..22].copy_from_slice(&0xffffu16.to_le_bytes());
    out[22..24].copy_from_slice(&0xffffu16.to_le_bytes());
    out[24..28].copy_from_slice(&4u32.to_le_bytes());
    for r in records {
        out.extend_from_slice(r);
    }
    out
}

/// The fake TPI records, in index order from 0x1000:
/// Point (structure), pointer (unnamed), Widget (class, LF_ULONG
/// size leaf), Value (union), Color (enum), a field list with two
/// enumerators, a string ID, an empty arg list (unnamed), and a
/// typedef alias. The pointer/fieldlist/arglist slots prove the
/// unnamed records still advance the type index.
fn fake_tpi_records() -> Vec<Vec<u8>> {
    let mut point = u16s(&[2, 0]); // count, property
    point.extend(u32s(&[0x1005, 0, 0])); // field, derived, vshape
    point.extend_from_slice(&8u16.to_le_bytes()); // size, inline numeric
    point.extend_from_slice(b"Point\0");
    let mut widget = u16s(&[3, 0]);
    widget.extend(u32s(&[0x1005, 0, 0]));
    widget.extend_from_slice(&0x8004u16.to_le_bytes()); // LF_ULONG size leaf
    widget.extend_from_slice(&64u32.to_le_bytes());
    widget.extend_from_slice(b"Widget\0");
    let mut value = u16s(&[1, 0]);
    value.extend(u32s(&[0x1005])); // field
    value.extend_from_slice(&4u16.to_le_bytes());
    value.extend_from_slice(b"Value\0");
    let mut color = u16s(&[3, 0]);
    color.extend(u32s(&[0x12, 0x1005])); // utype, field (no size leaf)
    color.extend_from_slice(b"Color\0");
    let mut fieldlist = Vec::new();
    for (attr_value, name) in [(0u16, &b"Red\0"[..]), (1, &b"Green\0"[..])] {
        fieldlist.extend_from_slice(&LF_ENUMERATE.to_le_bytes());
        fieldlist.extend_from_slice(&0u16.to_le_bytes()); // attr
        fieldlist.extend_from_slice(&attr_value.to_le_bytes()); // value, inline
        fieldlist.extend_from_slice(name);
        fieldlist.extend_from_slice(&[0xf0, 0xf0]); // LF_PAD2
    }
    vec![
        record(LF_STRUCTURE, &point),
        record(LF_POINTER, &u32s(&[0x1000, 0x020a])),
        record(LF_CLASS, &widget),
        record(LF_UNION, &value),
        record(LF_ENUM, &color),
        record(LF_FIELDLIST, &fieldlist),
        record(
            LF_STRING_ID,
            &[&u32s(&[0x1006])[..], b"C:\\src\\widgets.cpp\0"].concat(),
        ),
        record(LF_ARGLIST, &u32s(&[0])),
        record(LF_ALIAS, &[&u32s(&[0x1001])[..], b"WidgetPtr\0"].concat()),
        record(
            LF_ARRAY,
            &[
                &u32s(&[0x12, 0x12])[..],
                &32u16.to_le_bytes()[..],
                b"PixelRow\0",
            ]
            .concat(),
        ),
    ]
}

/// Minimal MSF (page size 512) around the given streams, following
/// the builder pattern of the `pdb` unit tests.
fn build_msf(streams: &[Vec<u8>]) -> Vec<u8> {
    let page_size = 512usize;
    let mut dir: Vec<u8> = Vec::new();
    dir.extend_from_slice(&(streams.len() as u32).to_le_bytes());
    for s in streams {
        dir.extend_from_slice(&(s.len() as u32).to_le_bytes());
    }
    let mut stream_pages: Vec<Vec<usize>> = Vec::new();
    let mut next_page = 2usize;
    for s in streams {
        let mut pages = Vec::new();
        for _ in 0..s.len().div_ceil(page_size) {
            pages.push(next_page);
            next_page += 1;
        }
        stream_pages.push(pages);
    }
    for pages in &stream_pages {
        for p in pages {
            dir.extend_from_slice(&(*p as u32).to_le_bytes());
        }
    }
    let mut dir_pages: Vec<usize> = Vec::new();
    for _ in 0..dir.len().div_ceil(page_size) {
        dir_pages.push(next_page);
        next_page += 1;
    }
    let mut file = vec![0u8; next_page * page_size];
    file[..pdb::MSF_MAGIC.len()].copy_from_slice(pdb::MSF_MAGIC);
    file[32..36].copy_from_slice(&(page_size as u32).to_le_bytes());
    file[44..48].copy_from_slice(&(dir.len() as u32).to_le_bytes());
    file[52..56].copy_from_slice(&1u32.to_le_bytes());
    for (i, pageno) in dir_pages.iter().enumerate() {
        file[page_size + i * 4..page_size + i * 4 + 4]
            .copy_from_slice(&(*pageno as u32).to_le_bytes());
        let chunk_start = i * page_size;
        let chunk_end = (chunk_start + page_size).min(dir.len());
        if chunk_end > chunk_start {
            file[pageno * page_size..pageno * page_size + (chunk_end - chunk_start)]
                .copy_from_slice(&dir[chunk_start..chunk_end]);
        }
    }
    for (i, s) in streams.iter().enumerate() {
        for (j, pageno) in stream_pages[i].iter().enumerate() {
            let start = pageno * page_size;
            let chunk_start = j * page_size;
            let chunk_end = (chunk_start + page_size).min(s.len());
            if chunk_end > chunk_start {
                file[start..start + (chunk_end - chunk_start)]
                    .copy_from_slice(&s[chunk_start..chunk_end]);
            }
        }
    }
    file
}

fn expected_tpi_names() -> Vec<(u32, String)> {
    [
        (0x1000, "Point"),
        (0x1002, "Widget"),
        (0x1003, "Value"),
        (0x1004, "Color"),
        (0x1006, "C:\\src\\widgets.cpp"),
        (0x1008, "WidgetPtr"),
        (0x1009, "PixelRow"),
    ]
    .iter()
    .map(|(i, n)| (*i, n.to_string()))
    .collect()
}

fn synthetic_pdb() -> Vec<u8> {
    let tpi = tpi_stream(0x1000, &fake_tpi_records());
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 5];
    streams[0] = vec![0u8; 32];
    streams[2] = tpi;
    let mut dbi = vec![0u8; 64];
    dbi[16..18].copy_from_slice(&0xffffu16.to_le_bytes()); // no publics stream
    streams[3] = dbi;
    streams[4] = tpi_stream(
        0x1000,
        &[record(
            LF_STRING_ID,
            &[&u32s(&[0])[..], b"ipi_only.cpp\0"].concat(),
        )],
    );
    build_msf(&streams)
}

#[test]
fn recovers_tpi_type_names() {
    let info = pdb::parse(&synthetic_pdb()).expect("parse msf");
    for (index, name) in expected_tpi_names() {
        assert!(
            info.types.contains(&(index, name.clone())),
            "missing ({index:#x}, {name}); got {:?}",
            info.types
        );
    }
    // Unnamed records (pointer, field list, arg list) keep their
    // indices but contribute no name.
    for index in [0x1001u32, 0x1005, 0x1007] {
        assert!(
            !info.types.iter().any(|(i, _)| *i == index),
            "unexpected name at {index:#x}: {:?}",
            info.types
        );
    }
    // IPI string ID, keyed with the high bit set.
    assert!(
        info.types
            .contains(&(0x8000_1000, "ipi_only.cpp".to_string())),
        "{:?}",
        info.types
    );
    assert_eq!(
        info.enumerators,
        vec!["Red".to_string(), "Green".to_string()],
        "{:?}",
        info.enumerators
    );
}

#[test]
fn parse_tpi_stream_direct() {
    let tpi = tpi_stream(0x1000, &fake_tpi_records());
    assert_eq!(pdb::parse_tpi_stream(&tpi), expected_tpi_names());
}

#[test]
fn apply_types_populates_local_types() {
    let info = pdb::parse(&synthetic_pdb()).expect("parse msf");
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    let msgs = pdb::apply_types(&mut db, &info);
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    let names: Vec<&str> = db.local_types.iter().map(|t| t.name.as_str()).collect();
    for name in ["Point", "Widget", "Value", "Color", "WidgetPtr", "PixelRow"] {
        assert!(names.contains(&name), "{name} missing from {names:?}");
    }
    // IPI string IDs and enumerators are not types.
    assert!(!names.contains(&"ipi_only.cpp"));
    assert!(!names.contains(&"Red"));
    // Reapplying adds nothing new.
    let count_before = db.local_types.len();
    let _ = pdb::apply_types(&mut db, &info);
    assert_eq!(db.local_types.len(), count_before);
}

#[test]
fn malformed_tpi_yields_what_it_can() {
    assert!(pdb::parse_tpi_stream(b"junk").is_empty());
    let mut bad = tpi_stream(0x1000, &fake_tpi_records());
    bad[0..4].copy_from_slice(&42u32.to_le_bytes()); // unknown version
    assert!(pdb::parse_tpi_stream(&bad).is_empty());
    // A record claiming more than the stream holds stops the walk
    // but keeps the names already collected.
    let mut cut = tpi_stream(0x1000, &fake_tpi_records()[..1]);
    cut.extend_from_slice(&[0xff, 0xff, 0x05, 0x15]);
    assert_eq!(
        pdb::parse_tpi_stream(&cut),
        vec![(0x1000, "Point".to_string())]
    );
}

/// Records in index order from 0x1000 exercising the unnamed
/// derivable kinds and the newer field-list member kinds:
/// Point (structure), pointer to Point, const Point (modifier),
/// lvalue reference to const Point, an arg list, a procedure and
/// a member function over it, an unnamed array, a bitfield type,
/// a pointer to a primitive, a pointer-to-member (not rendered),
/// and a field list whose members follow every newly walked kind.
fn derived_tpi_records() -> Vec<Vec<u8>> {
    let mut point = u16s(&[2, 0]);
    point.extend(u32s(&[0x100b, 0, 0]));
    point.extend_from_slice(&8u16.to_le_bytes());
    point.extend_from_slice(b"Point\0");
    let mut array = u32s(&[0x74, 0x74]); // int elem, int index
    array.extend_from_slice(&16u16.to_le_bytes()); // length, inline
    array.extend_from_slice(b"\0"); // empty name, as writers emit
    let mut fieldlist = Vec::new();
    // LF_ONEMETHOD, plain: attr, type, name.
    fieldlist.extend_from_slice(&LF_ONEMETHOD.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[3]));
    fieldlist.extend_from_slice(&u32s(&[0x1005]));
    fieldlist.extend_from_slice(b"draw\0");
    // LF_ONEMETHOD, introducing virtual (attr kind bits 2-4 = 4):
    // a vtable offset u32 precedes the name.
    fieldlist.extend_from_slice(&LF_ONEMETHOD.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[3 | (4 << 2)]));
    fieldlist.extend_from_slice(&u32s(&[0x1005, 0]));
    fieldlist.extend_from_slice(b"reset\0");
    // LF_METHOD: overload count, method-list index, name.
    fieldlist.extend_from_slice(&LF_METHOD.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[2]));
    fieldlist.extend_from_slice(&u32s(&[0x1005]));
    fieldlist.extend_from_slice(b"load\0");
    // LF_FRIENDFCN: padding, type, name.
    fieldlist.extend_from_slice(&LF_FRIENDFCN.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x1005]));
    fieldlist.extend_from_slice(b"sort\0");
    // LF_VFUNCTAB / LF_VFUNCOFF / LF_INDEX: padding, type
    // (+ u32 offset), no name; the walk continues past them.
    fieldlist.extend_from_slice(&LF_VFUNCTAB.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x1000]));
    fieldlist.extend_from_slice(&LF_VFUNCOFF.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x1000, 8]));
    fieldlist.extend_from_slice(&LF_INDEX.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x100b]));
    // LF_MEMBER after all of the above: proves they were skipped
    // by width, not treated as the end of the list.
    fieldlist.extend_from_slice(&0x150du16.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x74]));
    fieldlist.extend_from_slice(&0u16.to_le_bytes());
    fieldlist.extend_from_slice(b"after\0");
    // LF_BINTERFACE at the end: attr, type, numeric offset, no name.
    fieldlist.extend_from_slice(&0x151au16.to_le_bytes());
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x1000]));
    fieldlist.extend_from_slice(&0u16.to_le_bytes());
    vec![
        record(LF_STRUCTURE, &point),
        record(LF_POINTER, &u32s(&[0x1000, 0x0c])),
        record(
            LF_MODIFIER,
            &[&u32s(&[0x1000])[..], &1u16.to_le_bytes()[..]].concat(),
        ),
        record(LF_POINTER, &u32s(&[0x1002, (1 << 5) | 0x0c])),
        record(LF_ARGLIST, &u32s(&[2, 0x1001, 0x74])),
        record(
            LF_PROCEDURE,
            &[
                &u32s(&[0x74])[..],
                &[0u8, 0u8][..],
                &2u16.to_le_bytes()[..],
                &u32s(&[0x1004])[..],
            ]
            .concat(),
        ),
        record(
            LF_MFUNCTION,
            &[
                &u32s(&[0x74, 0x1000, 0x1001])[..],
                &[0u8, 0u8][..],
                &2u16.to_le_bytes()[..],
                &u32s(&[0x1004])[..],
            ]
            .concat(),
        ),
        record(LF_ARRAY, &array),
        record(LF_BITFIELD, &[&u32s(&[0x75])[..], &[3u8, 0u8][..]].concat()),
        record(LF_POINTER, &u32s(&[0x74, 0x0c])),
        record(LF_POINTER, &u32s(&[0x1000, (2 << 5) | 0x0c])),
        record(LF_FIELDLIST, &fieldlist),
    ]
}

fn pdb_with_tpi(records: &[Vec<u8>]) -> Vec<u8> {
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 5];
    streams[0] = vec![0u8; 32];
    streams[2] = tpi_stream(0x1000, records);
    let mut dbi = vec![0u8; 64];
    dbi[16..18].copy_from_slice(&0xffffu16.to_le_bytes());
    streams[3] = dbi;
    build_msf(&streams)
}

#[test]
fn derives_unnamed_type_names_and_walks_new_fieldlist_kinds() {
    let records = derived_tpi_records();
    // Only named records carry names; derivable unnamed kinds do
    // not leak into the name list.
    assert_eq!(
        pdb::parse_tpi_stream(&tpi_stream(0x1000, &records)),
        vec![(0x1000, "Point".to_string())]
    );
    let info = pdb::parse(&pdb_with_tpi(&records)).expect("parse msf");
    let expected_derived: Vec<(u32, String)> = [
        (0x1001, "Point*"),
        (0x1002, "const Point"),
        (0x1003, "const Point&"),
        (0x1005, "int (Point*, int)"),
        (0x1006, "Point::int (Point*, int)"),
        (0x1007, "int[16]"),
        (0x1008, "unsigned int:3"),
        (0x1009, "int*"),
    ]
    .iter()
    .map(|(i, n)| (*i, n.to_string()))
    .collect();
    assert_eq!(
        info.derived_types, expected_derived,
        "{:?}",
        info.derived_types
    );
    // Pointer-to-member (0x100a) and the arg list (0x1004) render
    // no entry of their own.
    for index in [0x1004u32, 0x100a] {
        assert!(
            !info.derived_types.iter().any(|(i, _)| *i == index),
            "unexpected derived name at {index:#x}: {:?}",
            info.derived_types
        );
    }
    assert_eq!(
        info.members,
        vec![
            "draw".to_string(),
            "reset".to_string(),
            "load".to_string(),
            "sort".to_string(),
            "after".to_string(),
        ],
        "{:?}",
        info.members
    );
    // Derived names are not local types, like enumerators/members.
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    let _ = pdb::apply_types(&mut db, &info);
    let names: Vec<&str> = db.local_types.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["Point"], "{names:?}");
}
