//! Synthetic Delphi VMT and DFM resource fixtures for
//! `decompilation_craft::rtti_delphi`, exercised through the public API.
//!
//! No Delphi compiler is present on the host, so these are hand-built
//! binary fixtures following the documented VMT layouts (Embarcadero
//! "Internal Data Formats (Delphi)", `Deltics.VMT.pas`, `undelphi`).

use decompilation_craft::model::{Database, Function, Segment};
use decompilation_craft::rtti_delphi::{apply, dfm_message, parse_dfm};

const TEXT: u64 = 0x140001000;
const SEG: u64 = 0x140002000;

fn put_u16(data: &mut [u8], off: usize, val: u16) {
    data[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn put_u32(data: &mut [u8], off: usize, val: u32) {
    data[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn put_u64(data: &mut [u8], off: usize, val: u64) {
    data[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn put_short_string(data: &mut [u8], off: usize, s: &str) {
    data[off] = s.len() as u8;
    data[off + 1..off + 1 + s.len()].copy_from_slice(s.as_bytes());
}

fn func(addr: u64) -> Function {
    Function {
        addr,
        end: addr + 0x10,
        name: format!("sub_{addr:X}"),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

fn seg(addr: u64, data: Vec<u8>, executable: bool) -> Segment {
    Segment {
        name: if executable {
            ".text".to_string()
        } else {
            ".rdata".to_string()
        },
        addr,
        data,
        file_offset: 0,
        executable,
        writable: !executable,
    }
}

/// Write the 11-slot Win64 2009+ VMT header at `anchor` (`SEG + off`),
/// then 2 user virtuals at the anchor.
fn write_vmt64(
    data: &mut [u8],
    anchor_off: usize,
    name: &str,
    name_off: usize,
    size: u32,
    parent_word: u64,
    methods: &[u64],
) {
    put_u64(data, anchor_off - 176, SEG + anchor_off as u64); // SelfPtr
    put_u64(data, anchor_off - 112, SEG + name_off as u64); // ClassName
    put_u32(data, anchor_off - 104, size); // InstanceSize
    put_u64(data, anchor_off - 96, parent_word); // Parent
    for (i, &m) in methods.iter().enumerate() {
        put_u64(data, anchor_off + i * 8, m);
    }
    put_short_string(data, name_off, name);
}

/// Field table: `u16 Count; ptr ClassTab; Count * (u32 Offset; u16 TypeIndex; ShortString Name)`.
fn write_field_table(data: &mut [u8], off: usize, ptr_size: usize, fields: &[(u32, &str)]) {
    put_u16(data, off, fields.len() as u16);
    if ptr_size == 8 {
        put_u64(data, off + 2, 0); // ClassTab (unused here)
    } else {
        put_u32(data, off + 2, 0);
    }
    let mut cur = off + 2 + ptr_size;
    for (i, (foff, name)) in fields.iter().enumerate() {
        put_u32(data, cur, *foff);
        put_u16(data, cur + 4, i as u16);
        put_short_string(data, cur + 6, name);
        cur += 7 + name.len();
    }
}

/// Method table: `u16 Count; Count * (u16 Size; ptr CodeAddr; ShortString Name)`.
fn write_method_table(data: &mut [u8], off: usize, methods: &[(u64, &str)]) {
    put_u16(data, off, methods.len() as u16);
    let mut cur = off + 2;
    for &(addr, name) in methods {
        let size = 2 + 8 + 1 + name.len();
        put_u16(data, cur, size as u16);
        put_u64(data, cur + 2, addr);
        put_short_string(data, cur + 10, name);
        cur += size;
    }
}

fn base_db() -> Database {
    let mut db = Database::new("delphi-vmt-fixture", "x86_64");
    db.isa = "x86_64".to_string();
    db.compiler = Some("Borland Delphi (inferred)".to_string());
    db.segments.push(seg(TEXT, vec![0xC3; 0x200], true));
    db
}

/// Win64 2009+ parent + child classes with published field, method and
/// dynamic tables, TypeInfo and InitTable.
fn db_with_full_vmt() -> Database {
    let mut data = vec![0u8; 0x1000];
    let parent = SEG + 0x100;

    write_vmt64(
        &mut data,
        0x100,
        "TParentForm",
        0x600,
        0x18,
        0,
        &[TEXT + 0x70, TEXT + 0x80, TEXT + 0x90],
    );
    // Indirect parent reference (real Delphi encoding).
    put_u64(&mut data, 0x500, parent);
    write_vmt64(
        &mut data,
        0x300,
        "TChildForm",
        0x620,
        0x20,
        SEG + 0x500,
        &[TEXT + 0x10, TEXT + 0x20],
    );

    let field_table = SEG + 0x700;
    write_field_table(&mut data, 0x700, 8, &[(0, "FField0"), (4, "FField4")]);
    put_u64(&mut data, 0x300 - 136, field_table); // vmtFieldTable

    let method_table = SEG + 0x800;
    write_method_table(
        &mut data,
        0x800,
        &[(TEXT + 0x40, "BtnClick"), (TEXT + 0x50, "FormCreate")],
    );
    put_u64(&mut data, 0x300 - 128, method_table); // vmtMethodTable

    put_u16(&mut data, 0x900, 1); // vmtDynamicTable: count 1
    put_u16(&mut data, 0x902, 1); // index
    put_u64(&mut data, 0x904, TEXT + 0x60); // code addr
    put_u64(&mut data, 0x300 - 120, SEG + 0x900);

    data[0x940] = 0x0C; // TTypeInfo.Kind (tkClass)
    put_short_string(&mut data, 0x941, "TChildForm");
    put_u64(&mut data, 0x300 - 144, SEG + 0x940); // vmtTypeInfo

    put_u64(&mut data, 0x300 - 152, SEG + 0x980); // vmtInitTable
    put_u64(&mut data, 0x300 - 168, 0); // vmtIntfTable (present, nil)

    let mut db = base_db();
    db.segments.push(seg(SEG, data, false));
    for off in [0x10, 0x20, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90] {
        db.functions.push(func(TEXT + off));
    }
    db
}

#[test]
fn recovers_full_vmt_tables_and_annotations() {
    let mut db = db_with_full_vmt();
    let child = SEG + 0x300;

    let msgs = apply(&mut db);

    assert!(
        msgs.iter().any(|m| {
            m == "[RTTI-Delphi] recovered class TChildForm (VMT @0x140002300, parent TParentForm, 2 methods)"
        }),
        "{msgs:?}"
    );
    assert!(
        msgs.iter().any(
            |m| m.contains("class TChildForm: field table @0x140002700 (2 fields)")
                && m.contains("method table @0x140002800 (2 methods)")
                && m.contains("dynamic table @0x140002900 (1 methods)")
                && m.contains("typeinfo TChildForm @0x140002940")
                && m.contains("init table @0x140002980")
        ),
        "{msgs:?}"
    );

    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm")
        .expect("TChildForm LocalType");
    assert_eq!(ty.size, 0x20);
    assert_eq!(ty.fields[0], ("Pointer".into(), "_vmt".into(), 0));
    assert!(ty.fields.contains(&("Pointer".into(), "FField0".into(), 0)));
    assert!(ty.fields.contains(&("Pointer".into(), "FField4".into(), 4)));
    assert!(
        ty.fields
            .contains(&("Pointer".into(), "method_BtnClick".into(), 24))
    );
    assert!(
        ty.fields
            .contains(&("Pointer".into(), "method_FormCreate".into(), 32))
    );
    assert!(
        ty.fields
            .iter()
            .any(|f| f.1 == format!("method_{:X}", TEXT + 0x10)),
        "{:?}",
        ty.fields
    );

    let btn = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x40)
        .expect("BtnClick function");
    assert_eq!(btn.name, "TChildForm.BtnClick");
    assert!(
        btn.debug_locals
            .contains(&"delphi-method:TChildForm".into())
    );
    assert!(
        btn.debug_locals
            .contains(&"delphi-method:TChildForm.BtnClick".into())
    );

    let create = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x50)
        .expect("FormCreate function");
    assert_eq!(create.name, "TChildForm.FormCreate");
    assert!(
        create
            .debug_locals
            .contains(&"delphi-method:TChildForm.FormCreate".into())
    );

    assert!(db.data_symbols.contains(&(child, "vmt__TChildForm".into())));
    assert!(
        db.data_symbols
            .contains(&(SEG + 0x100, "vmt__TParentForm".into()))
    );

    // Idempotency: no duplicate types, symbols, markers or renames.
    let before = (db.local_types.len(), db.data_symbols.len());
    let _ = apply(&mut db);
    assert_eq!((db.local_types.len(), db.data_symbols.len()), before);
    assert_eq!(
        db.local_types
            .iter()
            .filter(|t| t.name == "TChildForm")
            .count(),
        1
    );
    assert_eq!(
        db.functions
            .iter()
            .find(|f| f.addr == TEXT + 0x40)
            .unwrap()
            .debug_locals
            .iter()
            .filter(|s| *s == "delphi-method:TChildForm.BtnClick")
            .count(),
        1
    );
}

#[test]
fn propagate_names_virtuals_and_types_vmt() {
    let mut db = db_with_full_vmt();
    let _ = apply(&mut db);

    let msgs = decompilation_craft::rtti::propagate::apply(&mut db);
    assert!(
        msgs.iter()
            .any(|m| m.contains("named method TChildForm::method_0")),
        "{msgs:?}"
    );
    let child0 = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x10)
        .expect("child virtual 0");
    assert_eq!(child0.name, "TChildForm::method_0");
    let child1 = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x20)
        .expect("child virtual 1");
    assert_eq!(child1.name, "TChildForm::method_1");
    let parent = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x70)
        .expect("parent virtual 0");
    assert_eq!(parent.name, "TParentForm::method_0");
    let btn = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x40)
        .expect("BtnClick");
    assert_eq!(btn.name, "TChildForm.BtnClick");

    let child_ty = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm")
        .expect("TChildForm LocalType");
    assert_eq!(child_ty.fields[0].0, "TChildForm_vtable *");
    let vmt = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm_vtable")
        .expect("TChildForm_vtable LocalType");
    assert!(
        vmt.fields
            .contains(&("void (*)(TChildForm *)".into(), "method_0".into(), 0))
    );
    assert!(
        vmt.fields
            .contains(&("void (*)(TChildForm *)".into(), "method_1".into(), 8))
    );
    assert!(
        db.data_types
            .contains(&(SEG + 0x300, "TChildForm_vtable".to_string()))
    );
    assert!(
        db.data_types
            .contains(&(SEG + 0x100, "TParentForm_vtable".to_string()))
    );
    let before = (db.local_types.len(), db.data_types.len());
    assert!(decompilation_craft::rtti::propagate::apply(&mut db).is_empty());
    assert_eq!((db.local_types.len(), db.data_types.len()), before);
}

#[test]
fn existing_named_function_is_not_clobbered() {
    let mut db = db_with_full_vmt();
    let idx = db.function_index_exact(TEXT + 0x40).unwrap();
    db.functions[idx].name = "UserBtnClick".into();

    let _ = apply(&mut db);

    assert_eq!(db.functions[idx].name, "UserBtnClick");
    assert!(
        db.functions[idx]
            .debug_locals
            .contains(&"delphi-method:TChildForm.BtnClick".into())
    );
}

#[test]
fn legacy_32bit_field_and_method_tables() {
    // Delphi 7 Win32 (ptr=4): SelfPtr -76, ClassName -44, InstanceSize -40,
    // Parent -36, FieldTable -56, MethodTable -52, TypeInfo -60,
    // InitTable -64, DynamicTable -48.
    let seg32 = 0x401000u64;
    let text32 = 0x402000u64;
    let mut data = vec![0u8; 0x400];
    let anchor = 0x100usize;
    put_u32(&mut data, anchor - 76, (seg32 + anchor as u64) as u32); // SelfPtr
    put_u32(&mut data, anchor - 44, (seg32 + 0x200) as u32); // ClassName
    put_u32(&mut data, anchor - 40, 0x10); // InstanceSize
    put_u32(&mut data, anchor, text32 as u32);
    put_u32(&mut data, anchor + 4, (text32 + 0x10) as u32);
    put_u32(&mut data, anchor + 8, (text32 + 0x20) as u32);

    write_field_table(&mut data, 0x260, 4, &[(0, "FLeft"), (4, "FTop")]);
    put_u32(&mut data, anchor - 56, (seg32 + 0x260) as u32); // FieldTable

    put_u16(&mut data, 0x2A0, 1);
    let size = 2 + 4 + 1 + "Click".len();
    put_u16(&mut data, 0x2A2, size as u16);
    put_u32(&mut data, 0x2A4, (text32 + 0x30) as u32);
    put_short_string(&mut data, 0x2A8, "Click");
    put_u32(&mut data, anchor - 52, (seg32 + 0x2A0) as u32); // MethodTable
    put_u32(&mut data, anchor - 64, (seg32 + 0x2E0) as u32); // InitTable
    put_short_string(&mut data, 0x200, "TLegacyForm");

    let mut db = Database::new("delphi-32", "x86");
    db.isa = "x86".to_string();
    db.compiler = Some("Borland Delphi 7".to_string());
    db.segments.push(seg(text32, vec![0xC3; 0x100], true));
    db.segments.push(seg(seg32, data, false));
    for off in [0, 0x10, 0x20, 0x30] {
        db.functions.push(func(text32 + off));
    }

    let msgs = apply(&mut db);

    assert!(
        msgs.iter()
            .any(|m| m.contains("recovered class TLegacyForm")),
        "{msgs:?}"
    );
    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "TLegacyForm")
        .expect("TLegacyForm LocalType");
    assert!(ty.fields.contains(&("Pointer".into(), "FLeft".into(), 0)));
    assert!(ty.fields.contains(&("Pointer".into(), "FTop".into(), 4)));
    assert!(
        ty.fields
            .contains(&("Pointer".into(), "method_Click".into(), 16))
    );
    assert_eq!(db.functions[3].name, "TLegacyForm.Click");
    assert!(msgs.iter().any(|m| m.contains("init table @0x4012E0")));
}

#[test]
fn truncated_vmt_is_graceful() {
    let mut db = db_with_full_vmt();
    // Segment ends before any VMT header is complete.
    db.segments[1].data.truncate(0x30);
    let before = db.local_types.len();

    let msgs = apply(&mut db);

    assert_eq!(db.local_types.len(), before, "{msgs:?}");
    assert!(msgs.is_empty(), "{msgs:?}");

    // Cut after both VMT headers but inside the published tables:
    // classes recover, malformed tables are skipped without a panic.
    let mut db = db_with_full_vmt();
    db.segments[1].data.truncate(0x705);
    let msgs = apply(&mut db);
    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm")
        .expect("TChildForm still recovered");
    assert!(!ty.fields.iter().any(|f| f.1 == "FField0"));
    assert!(!ty.fields.iter().any(|f| f.1 == "method_BtnClick"));
    assert!(
        msgs.iter()
            .any(|m| m.contains("recovered class TChildForm"))
    );
}

#[test]
fn bogus_table_counts_do_not_panic_or_allocate_unbounded() {
    let mut db = db_with_full_vmt();
    let data = &mut db.segments[1].data;
    // Bogus 0xFFFF counts in both metadata tables; valid VMT header stays.
    put_u16(data, 0x700, 0xFFFF);
    put_u16(data, 0x800, 0xFFFF);
    let msgs = apply(&mut db);

    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm")
        .expect("TChildForm still recovered");
    assert!(!ty.fields.iter().any(|f| f.1.starts_with("method_Btn")));
    assert_eq!(
        db.functions
            .iter()
            .find(|f| f.addr == TEXT + 0x40)
            .unwrap()
            .name,
        "sub_140001040"
    );
    assert!(
        msgs.iter()
            .any(|m| m.contains("field table @0x140002700 (0 fields)")),
        "{msgs:?}"
    );
}

#[test]
fn bogus_method_entry_size_is_rejected() {
    let mut db = db_with_full_vmt();
    let data = &mut db.segments[1].data;
    put_u16(data, 0x802, 0); // entry Size = 0
    let _ = apply(&mut db);
    let ty = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm")
        .unwrap();
    assert!(!ty.fields.iter().any(|f| f.1 == "method_BtnClick"));
}

const SAMPLE_DFM: &str = "\
object Form1: TForm1
  Left = 0
  Top = 0
  Caption = 'Hello Delphi'
  object BtnClick: TButton
    Left = 8
    Caption = 'OK'
  end
end
";

#[test]
fn parses_text_dfm_resource() {
    let objs = parse_dfm(SAMPLE_DFM.as_bytes());
    assert_eq!(objs.len(), 2);
    assert_eq!(objs[0].kind, "object");
    assert_eq!(objs[0].name, "Form1");
    assert_eq!(objs[0].class, "TForm1");
    assert_eq!(objs[0].children, 1);
    assert!(
        objs[0]
            .properties
            .contains(&("Caption".into(), "'Hello Delphi'".into()))
    );
    assert!(objs[0].properties.contains(&("Left".into(), "0".into())));
    assert_eq!(objs[1].name, "BtnClick");
    assert_eq!(objs[1].class, "TButton");

    let msg = dfm_message("TFORM1", SAMPLE_DFM.as_bytes()).expect("DFM message");
    assert!(
        msg.starts_with("[DFM] TFORM1: object Form1 of TForm1"),
        "{msg}"
    );
    assert!(msg.contains("3 properties, 1 components"), "{msg}");
    assert!(msg.contains("Caption='Hello Delphi'"), "{msg}");
}

#[test]
fn dfm_handles_inherited_binary_and_hostile_input() {
    let inherited = b"inherited Frame2: TFrame2\r\n  Left = 10\r\nend\r\n";
    let msg = dfm_message("TFORM2", inherited).expect("inherited DFM");
    assert!(msg.contains("inherited Frame2 of TFrame2"), "{msg}");

    let binary = b"\xffTPF0\x07TForm1\x05Form1";
    assert!(
        dfm_message("TFORM3", binary)
            .unwrap()
            .contains("binary TPF0 form")
    );

    assert!(dfm_message("RCDATA_1", b"\x00\x01\x02not a form").is_none());

    // Deep nesting + long lines stay bounded.
    let mut hostile = String::new();
    for i in 0..5000 {
        hostile.push_str(&format!("object O{i}: TClass\n"));
    }
    hostile.push_str(&format!("Caption = '{}'\n", "x".repeat(9000)));
    let objs = parse_dfm(hostile.as_bytes());
    assert!(objs.len() <= 256, "{}", objs.len());
}
