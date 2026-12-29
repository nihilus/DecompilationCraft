//! TPI type reconstruction (`src/symbols/pdb.rs`): aggregate/enum/alias
//! layouts, member fields and offsets, bitfields, forward-reference
//! merging, and enum values applied to `Database::local_types` /
//! `Database::enumerators`. Synthetic MSF/TPI fixture in the style of
//! `pdb_tpi_lib`.

use decompilation_craft::symbols::pdb;

const LF_POINTER: u16 = 0x1002;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BITFIELD: u16 = 0x1205;
const LF_ENUMERATE: u16 = 0x1502;
const LF_ARRAY: u16 = 0x1503;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_ALIAS: u16 = 0x150a;
const LF_MEMBER: u16 = 0x150d;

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

fn member(attr: u16, ty: u32, offset: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&LF_MEMBER.to_le_bytes());
    out.extend_from_slice(&attr.to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    let pad = (4 - out.len() % 4) % 4;
    out.extend_from_slice(&vec![0xf0u8; pad]);
    out
}

/// TPI records from index 0x1000:
/// Point structure (field list forward at 0x1003), Color enum
/// (enumerators at 0x1004), Row named array, Point field list with
/// two ordinary members, pointer/bitfield/alias records, a union, and
/// a forward declaration upgraded by its definition.
fn type_tpi_records() -> Vec<Vec<u8>> {
    let mut point = u16s(&[4, 0]);
    point.extend(u32s(&[0x1003, 0, 0]));
    point.extend_from_slice(&24u16.to_le_bytes());
    point.extend_from_slice(b"Point\0");

    let mut color = u16s(&[3, 0]);
    color.extend(u32s(&[0x74, 0x1004])); // int underlying, field list
    color.extend_from_slice(b"Color\0");

    let mut row = u32s(&[0x74, 0x74]);
    row.extend_from_slice(&16u16.to_le_bytes());
    row.extend_from_slice(b"Row\0");

    let mut point_fields = Vec::new();
    point_fields.extend_from_slice(&member(0, 0x74, 0, "x"));
    point_fields.extend_from_slice(&member(0, 0x1002, 4, "row"));
    point_fields.extend_from_slice(&member(0, 0x1005, 8, "next"));
    point_fields.extend_from_slice(&member(0, 0x1006, 12, "flags"));

    let mut color_fields = Vec::new();
    for (value, name) in [(0u16, "Red"), (1, "Green"), (2, "Blue")] {
        color_fields.extend_from_slice(&LF_ENUMERATE.to_le_bytes());
        color_fields.extend_from_slice(&0u16.to_le_bytes());
        color_fields.extend_from_slice(&value.to_le_bytes());
        color_fields.extend_from_slice(name.as_bytes());
        color_fields.push(0);
        let pad = (4 - color_fields.len() % 4) % 4;
        color_fields.extend_from_slice(&vec![0xf0u8; pad]);
    }

    // 0x1005: pointer to Point (64-bit-ish attrs with mode 0).
    let pointer = u32s(&[0x1000, (8 << 13) | 0x0c]);
    // 0x1006: 3-bit field at bit position 5 of unsigned int.
    let bitfield = [&u32s(&[0x75])[..], &[3u8, 5u8][..]].concat();
    // 0x1007: alias of Point.
    let alias = [&u32s(&[0x1000])[..], b"PointAlias\0"].concat();

    // 0x1008: forward declaration, 0x1009: definition, 0x100a:
    // field list referenced by the definition.
    let mut forward_decl = u16s(&[1, 0x80]); // property bit 7: forward ref
    forward_decl.extend(u32s(&[0, 0, 0]));
    forward_decl.extend_from_slice(&0u16.to_le_bytes());
    forward_decl.extend_from_slice(b"Forward\0");
    let mut forward_def = u16s(&[1, 0]);
    forward_def.extend(u32s(&[0x100a, 0, 0]));
    forward_def.extend_from_slice(&8u16.to_le_bytes());
    forward_def.extend_from_slice(b"Forward\0");
    let forward_fields = member(0, 0x12, 0, "only"); // long (4 bytes)

    // 0x100b: union Value, 0x100c: field list with overlapping offsets.
    let mut value = u16s(&[2, 0]);
    value.extend(u32s(&[0x100c]));
    value.extend_from_slice(&4u16.to_le_bytes());
    value.extend_from_slice(b"Value\0");
    let mut union_fields = Vec::new();
    union_fields.extend_from_slice(&member(0, 0x74, 0, "i"));
    union_fields.extend_from_slice(&member(0, 0x40, 0, "f")); // float

    vec![
        record(LF_STRUCTURE, &point),
        record(LF_ENUM, &color),
        record(LF_ARRAY, &row),
        record(LF_FIELDLIST, &point_fields),
        record(LF_FIELDLIST, &color_fields),
        record(LF_POINTER, &pointer),
        record(LF_BITFIELD, &bitfield),
        record(LF_ALIAS, &alias),
        record(LF_STRUCTURE, &forward_decl),
        record(LF_STRUCTURE, &forward_def),
        record(LF_FIELDLIST, &forward_fields),
        record(LF_UNION, &value),
        record(LF_FIELDLIST, &union_fields),
    ]
}

fn type_pdb() -> Vec<u8> {
    let tpi = tpi_stream(0x1000, &type_tpi_records());
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 5];
    streams[0] = vec![0u8; 32];
    streams[2] = tpi;
    let mut dbi = vec![0u8; 64];
    dbi[16..18].copy_from_slice(&0xffffu16.to_le_bytes());
    streams[3] = dbi;
    build_msf(&streams)
}

#[test]
fn reconstructs_struct_union_enum_alias_and_forward_refs() {
    let info = pdb::parse(&type_pdb()).expect("parse msf");

    let point = info
        .type_layouts
        .iter()
        .find(|t| t.name == "Point")
        .expect("Point layout");
    assert_eq!(point.size, 24);
    assert_eq!(
        point.fields,
        vec![
            ("int".to_string(), "x".to_string(), 0),
            ("Row".to_string(), "row".to_string(), 4),
            ("Point*".to_string(), "next".to_string(), 8),
            ("unsigned int".to_string(), "flags:3".to_string(), 12),
        ],
        "{:?}",
        point.fields
    );

    let row = info
        .type_layouts
        .iter()
        .find(|t| t.name == "Row")
        .expect("Row layout");
    assert_eq!(row.size, 16);

    let color = info
        .type_layouts
        .iter()
        .find(|t| t.name == "Color")
        .expect("Color layout");
    assert_eq!(color.size, 4);
    assert_eq!(
        color.enumerators,
        vec![
            ("Red".to_string(), 0),
            ("Green".to_string(), 1),
            ("Blue".to_string(), 2)
        ]
    );
    assert_eq!(
        color.fields,
        vec![
            ("Color".to_string(), "Red".to_string(), 0),
            ("Color".to_string(), "Green".to_string(), 0),
            ("Color".to_string(), "Blue".to_string(), 0),
        ]
    );

    let alias = info
        .type_layouts
        .iter()
        .find(|t| t.name == "PointAlias")
        .expect("PointAlias layout");
    assert_eq!(alias.size, 24);
    assert_eq!(alias.fields, point.fields);

    let forward = info
        .type_layouts
        .iter()
        .find(|t| t.name == "Forward")
        .expect("Forward layout");
    assert_eq!(forward.size, 8);
    assert_eq!(
        forward.fields,
        vec![("long".to_string(), "only".to_string(), 0)]
    );

    let value = info
        .type_layouts
        .iter()
        .find(|t| t.name == "Value")
        .expect("Value layout");
    assert_eq!(value.size, 4);
    assert_eq!(
        value.fields,
        vec![
            ("int".to_string(), "i".to_string(), 0),
            ("float".to_string(), "f".to_string(), 0),
        ]
    );

    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    let msgs = pdb::apply_types(&mut db, &info);
    assert_eq!(msgs.len(), 1, "{msgs:?}");

    let db_point = db
        .local_types
        .iter()
        .find(|t| t.name == "Point")
        .expect("Point in local_types");
    assert_eq!(db_point.size, 24);
    assert_eq!(db_point.fields, point.fields);

    let db_color = db
        .local_types
        .iter()
        .find(|t| t.name == "Color")
        .expect("Color in local_types");
    assert_eq!(db_color.size, 4);
    assert_eq!(db_color.fields.len(), 3);
    assert!(
        db.enumerators.contains(&("Red".to_string(), 0)),
        "{:?}",
        db.enumerators
    );
    assert!(
        db.enumerators.contains(&("Green".to_string(), 1)),
        "{:?}",
        db.enumerators
    );
    assert!(
        db.enumerators.contains(&("Blue".to_string(), 2)),
        "{:?}",
        db.enumerators
    );
    let db_forward = db
        .local_types
        .iter()
        .find(|t| t.name == "Forward")
        .expect("Forward in local_types");
    assert_eq!(db_forward.size, 8);
    assert_eq!(db_forward.fields.len(), 1);

    // Reapplying is idempotent and preserves existing richer entries.
    let count_before = db.local_types.len();
    let _ = pdb::apply_types(&mut db, &info);
    assert_eq!(db.local_types.len(), count_before);
    assert_eq!(db.enumerators.len(), 3);
}

#[test]
fn msf_stream_size_cap_rejects_4gib_before_allocation() {
    let mut bytes = build_msf(&[Vec::new()]);
    // Directory stream is on page 2 in the minimal builder; its first
    // two u32s are stream count and stream 0 size.
    let dir_at = 2 * 512;
    bytes[dir_at + 4..dir_at + 8].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
    let err = pdb::parse(&bytes).expect_err("4GiB stream size must be rejected");
    assert!(
        err.contains("implausible stream size"),
        "unexpected error: {err}"
    );
}
