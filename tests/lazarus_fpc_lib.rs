//! Synthetic Free Pascal / Lazarus fixtures for `decompilation_craft::rtti_fpc`.
//!
//! No FPC/Lazarus installation is present on the host, so these are
//! hand-built VMT and `.lfm` fixtures following the cited FPC RTL layout
//! (`rtl/inc/objpash.inc`, `rtl/inc/objpas.inc`, `rtl/objpas/typinfo.pp`)
//! and Lazarus text form syntax.

mod common;

use std::path::Path;
use std::process::Command;

use decompilation_craft::decompilers::frontends::pascal::pascal_style;
use decompilation_craft::formats::{compiler_from_string_signatures, scan_pascal_strings};
use decompilation_craft::model::{DataString, Database, Function, PseudoLine, Segment, StringKind};
use decompilation_craft::rtti_delphi::dfm_message;
use decompilation_craft::rtti_fpc::{apply, apply_lfm_header, has_fpc_marker, lfm_message};

const TEXT: u64 = 0x140001000;
const SEG: u64 = 0x140002000;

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

fn seg(addr: u64, data: Vec<u8>, executable: bool) -> Segment {
    Segment {
        name: if executable { ".text" } else { ".data" }.to_string(),
        addr,
        data,
        file_offset: 0,
        executable,
        writable: !executable,
    }
}

fn func(addr: u64, name: &str) -> Function {
    Function {
        addr,
        end: addr + 0x10,
        name: name.to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

/// Write one FPC `TVmt` at `base_off` (`objpash.inc` slots 0..11), with
/// `fixed + user` code pointers starting at slot 12 (`vmtMethodStart`).
fn write_vmt(
    data: &mut [u8],
    base_off: usize,
    size: u64,
    size2: u64,
    parent_ref: u64,
    name_off: usize,
    method_table: u64,
    code: &[u64],
) {
    put_u64(data, base_off, size); // 0: vInstanceSize
    put_u64(data, base_off + 8, size2); // 1: vInstanceSize2
    put_u64(data, base_off + 16, parent_ref); // 2: vParentRef (PPVmt)
    put_u64(data, base_off + 24, SEG + name_off as u64); // 3: vClassName
    put_u64(data, base_off + 40, method_table); // 5: vMethodTable
    for (i, &addr) in code.iter().enumerate() {
        put_u64(data, base_off + 12 * 8 + i * 8, addr);
    }
}

/// FPC `TVmtMethodTable`: `u32 Count; Count * { PShortString Name; ptr Code }`.
fn write_method_table(data: &mut [u8], off: usize, entries: &[(usize, u64)]) {
    put_u32(data, off, entries.len() as u32);
    let mut cur = off + 4;
    for &(name_off, code) in entries {
        put_u64(data, cur, SEG + name_off as u64);
        put_u64(data, cur + 8, code);
        cur += 16;
    }
}

fn code_slots(extra: u64) -> Vec<u64> {
    // 13 fixed TObject virtuals (vDestroy .. vToString), plus user virtuals.
    (0..(13 + extra)).map(|i| TEXT + i * 0x10).collect()
}

/// Two-level FPC class hierarchy with one published method table.
fn fpc_db() -> Database {
    let mut data = vec![0u8; 0x1000];
    let parent_vmt = SEG + 0x100;
    let child_vmt = SEG + 0x300;

    write_vmt(
        &mut data,
        0x100,
        0x18,
        0x18u64.wrapping_neg(),
        0,
        0x600,
        0,
        &code_slots(2),
    );
    // vParentRef points at a variable holding the parent VMT base.
    put_u64(&mut data, 0x500, parent_vmt);
    write_method_table(
        &mut data,
        0x700,
        &[(0x640, TEXT + 0x40), (0x650, TEXT + 0x50)],
    );
    write_vmt(
        &mut data,
        0x300,
        0x20,
        0x20u64.wrapping_neg(),
        SEG + 0x500,
        0x620,
        SEG + 0x700,
        &code_slots(1),
    );

    put_short_string(&mut data, 0x600, "TParentForm");
    put_short_string(&mut data, 0x620, "TChildForm");
    put_short_string(&mut data, 0x640, "BtnClick");
    put_short_string(&mut data, 0x650, "FormCreate");
    // Pascal ShortString literal at 0x680 for the string-kind check.
    put_short_string(&mut data, 0x680, "Hello FPC");

    let mut db = Database::new("fpc-vmt-fixture", "x86_64");
    db.isa = "x86_64".to_string();
    db.compiler = Some("Free Pascal 3.2.2 (inferred)".to_string());
    db.strings.push(DataString {
        addr: SEG + 0x680,
        text: "Hello FPC".to_string(),
        kind: StringKind::PascalShort,
        encoding: None,
    });
    db.segments.push(seg(TEXT, vec![0xC3; 0x200], true));
    db.segments.push(seg(SEG, data, false));
    for i in 0..16u64 {
        let addr = TEXT + i * 0x10;
        let name = if addr == TEXT + 0x50 {
            "RealUserSymbol".to_string()
        } else {
            db.name_for_addr(addr)
                .map_or_else(|| format!("sub_{addr:X}"), |n| n.to_string())
        };
        db.functions.push(func(addr, &name));
    }
    let _ = child_vmt;
    db
}

#[test]
fn compiler_id_and_marker_interplay() {
    let strings = vec!["Free Pascal Compiler version 3.2.2".to_string()];
    assert_eq!(
        compiler_from_string_signatures(&strings).as_deref(),
        Some("Free Pascal 3.2.2 (inferred)")
    );
    let mut db = fpc_db();
    assert!(has_fpc_marker(&db));
    // A non-FPC marker gate suppresses the pass on the same bytes.
    db.compiler = Some("GCC (Debian 13.2.0)".to_string());
    db.strings.clear();
    assert!(!has_fpc_marker(&db));
    assert!(apply(&mut db).is_empty());
    assert!(db.local_types.is_empty());
}

#[test]
fn recovers_fpc_vmt_classes_parent_methods_and_annotations() {
    let mut db = fpc_db();
    let msgs = apply(&mut db);

    assert!(
        msgs.iter().any(|m| {
            m == "[RTTI-FPC] recovered class TParentForm (VMT @0x140002100, parent -, 2 virtuals, 0 published methods)"
        }),
        "{msgs:?}"
    );
    assert!(
        msgs.iter().any(|m| {
            m == "[RTTI-FPC] recovered class TChildForm (VMT @0x140002300, parent TParentForm, 1 virtuals, 2 published methods)"
        }),
        "{msgs:?}"
    );
    assert!(
        msgs.iter()
            .any(|m| m.contains("class TChildForm method table @0x140002700"))
    );

    let parent = db
        .local_types
        .iter()
        .find(|t| t.name == "TParentForm")
        .expect("TParentForm LocalType");
    assert_eq!(parent.size, 0x18);
    assert_eq!(parent.fields[0], ("Pointer".into(), "_vmt".into(), 0));
    // Two user virtuals beyond the 13 fixed slots.
    assert_eq!(parent.fields.len(), 3);
    assert_eq!(parent.fields[1].1, format!("method_{:X}", TEXT + 0xD0));
    assert_eq!(parent.fields[2].2, 16);

    let child = db
        .local_types
        .iter()
        .find(|t| t.name == "TChildForm")
        .expect("TChildForm LocalType");
    assert_eq!(child.size, 0x20);
    assert_eq!(child.fields[1].1, format!("method_{:X}", TEXT + 0xD0));
    assert_eq!(child.fields[2].1, "method_BtnClick");
    assert_eq!(child.fields[3].1, "method_FormCreate");

    let btn = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x40)
        .expect("BtnClick function");
    assert_eq!(btn.name, "TChildForm.BtnClick");
    assert!(
        btn.debug_locals
            .iter()
            .any(|s| s == "fpc-method:TChildForm")
    );
    assert!(
        btn.debug_locals
            .iter()
            .any(|s| s == "fpc-method:TChildForm.BtnClick")
    );

    // Real/debug/LibMatch names are never overridden.
    let real = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0x50)
        .expect("FormCreate function");
    assert_eq!(real.name, "RealUserSymbol");
    assert!(
        real.debug_locals
            .iter()
            .any(|s| s == "fpc-method:TChildForm.FormCreate")
    );

    assert!(
        db.data_symbols
            .iter()
            .any(|(a, n)| *a == SEG + 0x100 && n == "vmt__TParentForm")
    );
    assert!(
        db.data_symbols
            .iter()
            .any(|(a, n)| *a == SEG + 0x300 && n == "vmt__TChildForm")
    );

    // Idempotence.
    let count = db.local_types.len();
    let _ = apply(&mut db);
    assert_eq!(db.local_types.len(), count);
}

#[test]
fn propagate_names_virtuals_and_types_fpc_vmt() {
    let mut db = fpc_db();
    let _ = apply(&mut db);

    let msgs = decompilation_craft::rtti::propagate::apply(&mut db);
    assert!(
        msgs.iter()
            .any(|m| m.contains("named method TChildForm::method_0")),
        "{msgs:?}"
    );
    let shared = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0xD0)
        .expect("shared user virtual");
    assert_eq!(shared.name, "TChildForm::method_0");
    let parent1 = db
        .functions
        .iter()
        .find(|f| f.addr == TEXT + 0xE0)
        .expect("parent second virtual");
    assert_eq!(parent1.name, "TParentForm::method_1");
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
    let user_offset = (12 + 13) * 8;
    assert!(vmt.fields.contains(&(
        "void (*)(TChildForm *)".into(),
        "method_0".into(),
        user_offset
    )));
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
fn bogus_counts_and_truncated_tables_are_contained() {
    // Bogus vmtInstanceSize2 (not the negative of vInstanceSize) kills the
    // VMT shape check.
    let mut db = fpc_db();
    let seg = db.segments.iter_mut().find(|s| s.addr == SEG).unwrap();
    put_u64(&mut seg.data, 0x308, 0x20); // should be -0x20
    assert!(apply(&mut db).is_empty());
    assert!(db.local_types.is_empty());

    // Bogus u32 published-method count: the class is still recovered from
    // its virtuals, but the over-large method table is rejected whole.
    let mut db = fpc_db();
    let seg = db.segments.iter_mut().find(|s| s.addr == SEG).unwrap();
    put_u32(&mut seg.data, 0x700, u32::MAX);
    let msgs = apply(&mut db);
    assert!(
        msgs.iter()
            .any(|m| m.contains("TChildForm") && m.contains("0 published methods"))
    );
    assert!(!db.functions.iter().any(|f| f.name == "TChildForm.BtnClick"));

    // Out-of-range instance size and a 255-byte class-name length.
    let mut db = fpc_db();
    let seg = db.segments.iter_mut().find(|s| s.addr == SEG).unwrap();
    put_u64(&mut seg.data, 0x300, 0x200_0000);
    put_u64(&mut seg.data, 0x308, 0x200_0000u64.wrapping_neg());
    seg.data[0x620] = 255;
    let msgs = apply(&mut db);
    assert!(msgs.iter().any(|m| m.contains("TParentForm")));
    assert!(!msgs.iter().any(|m| m.contains("TChildForm")), "{msgs:?}");
}

const LFM_FORM: &str = r#"
object Form1: TMainForm
  Left = 0
  Caption = 'Hello Lazarus'
  LCLVersion = '3.2.0.0'
  object BtnOK: TButton
    Caption = 'OK'
  end
  object Panel1: TPanel
    object Label1: TLabel
      Caption = 'Status'
    end
  end
end
"#;

const DFM_FORM: &str = r#"
object Form1: TDelphiForm
  Caption = 'Hello Delphi'
  object Button1: TButton
    Caption = 'OK'
  end
end
"#;

#[test]
fn lfm_form_resource_and_dfm_compatibility() {
    let msg = lfm_message("unit1.lfm", LFM_FORM.as_bytes()).expect("LFM message");
    assert!(
        msg.starts_with(
            "[Lazarus] unit1.lfm: object Form1 of TMainForm (4 components, 4 properties"
        ),
        "{msg}"
    );
    assert!(msg.contains("Caption='Hello Lazarus'"));
    assert!(msg.contains("LCLVersion='3.2.0.0'"));
    assert!(lfm_message("junk", b"not a form").is_none());

    let dfm = dfm_message("unit1.dfm", DFM_FORM.as_bytes()).expect("DFM message");
    assert!(
        dfm.starts_with("[DFM] unit1.dfm: object Form1 of TDelphiForm"),
        "{dfm}"
    );
    // Unnamed RCDATA carrying LCLVersion is recognised as a Lazarus form.
    let rcdata = dfm_message("RCDATA(10)", LFM_FORM.as_bytes()).expect("RCDATA message");
    assert!(rcdata.starts_with("[Lazarus] RCDATA(10):"), "{rcdata}");
}

#[test]
fn lfm_header_populates_types_and_message() {
    let path = common::unique_temp_path_with_extension("form.lfm");
    std::fs::write(&path, LFM_FORM).expect("write lfm");
    let mut db = Database::new("lfm-header", "x86_64");
    let msgs = apply_lfm_header(&mut db, Path::new(&path)).expect("apply_lfm_header");
    assert_eq!(msgs.len(), 1);
    assert!(msgs[0].contains("[Lazarus]"));
    assert!(db.load_messages.contains(&msgs[0]));
    for class in ["TMainForm", "TButton", "TPanel", "TLabel"] {
        assert!(
            db.local_types.iter().any(|t| t.name == class),
            "{class} missing"
        );
    }
    let _ = std::fs::remove_file(path);
}

#[test]
fn pascal_backend_renders_fpc_names_and_short_strings_without_special_cases() {
    let mut db = fpc_db();
    let _ = apply(&mut db);
    // scan_pascal_strings preserves StringKind::PascalShort for FPC strings.
    let data_seg = db
        .segments
        .iter()
        .find(|s| s.addr == SEG)
        .expect("data segment");
    db.strings.extend(scan_pascal_strings(
        &data_seg.data,
        data_seg.addr,
        data_seg.data.len(),
        usize::MAX / 2,
    ));
    assert!(
        db.strings
            .iter()
            .any(|s| s.text == "Hello FPC" && s.kind == StringKind::PascalShort)
    );
    let recovered = db
        .functions
        .iter()
        .find(|f| f.name == "TChildForm.BtnClick")
        .expect("recovered method name");
    let lines = vec![
        PseudoLine::new(0, "int __fastcall TChildForm.BtnClick(int a1)", None),
        PseudoLine::new(0, "{", None),
        PseudoLine::new(1, "int v3;", None),
        PseudoLine::new(1, "v3 = a1 + 8;", None),
        PseudoLine::new(1, "return v3;", None),
        PseudoLine::new(0, "}", None),
    ];
    let out = pascal_style(lines, recovered);
    let joined = out.iter().map(|l| l.plain()).collect::<Vec<_>>().join("\n");
    // The Pascal frontend renders Pascal identifiers (no '.'), so the
    // recovered method contributes its leaf name without any FPC special case.
    assert!(
        joined.contains("function BtnClick(a1: Integer): Integer;"),
        "{joined}"
    );
    assert!(joined.contains("Result := v3;"), "{joined}");
}

fn bin_path() -> std::path::PathBuf {
    option_env!("CARGO_BIN_EXE_decompilation-craft")
        .or(option_env!("CARGO_BIN_EXE_decompilation_craft"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            let exe = std::env::current_exe().expect("test exe path");
            exe.parent()
                .and_then(|p| p.parent())
                .expect("target dir")
                .join("decompilation-craft")
        })
}

#[test]
fn header_cli_accepts_lfm_and_lpr() {
    let lfm = common::unique_temp_path_with_extension("unit1.lfm");
    let lpr = common::unique_temp_path_with_extension("project1.lpr");
    std::fs::write(&lfm, LFM_FORM).expect("write lfm");
    std::fs::write(
        &lpr,
        "program Project1;\n\ntype\n  TAppConfig = record\n    Version: Integer;\n  end;\n\nbegin\nend.\n",
    )
    .expect("write lpr");

    let c_src = common::unique_temp_path_with_extension("fpc_sample.c");
    let exe = common::unique_temp_path_named("fpc_sample");
    std::fs::write(&c_src, "int main(void) { return 0; }\n").expect("write sample c");
    if !Command::new("gcc")
        .args(["-O0", "-o"])
        .arg(&exe)
        .arg(&c_src)
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let _ = std::fs::remove_file(&c_src);
        let _ = std::fs::remove_file(&lfm);
        let _ = std::fs::remove_file(&lpr);
        return;
    }
    let out = Command::new(bin_path())
        .args([
            "--dump-pseudocode",
            exe.to_str().unwrap(),
            "--header",
            lfm.to_str().unwrap(),
            "--header",
            lpr.to_str().unwrap(),
        ])
        .output()
        .expect("run decompilation-craft");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "cli failed: {err}");
    assert!(err.contains("[Lazarus]"), "missing [Lazarus]: {err}");
    assert!(
        err.contains("[PAS] type TAppConfig = record"),
        "missing [PAS]: {err}"
    );
    let _ = std::fs::remove_file(&c_src);
    let _ = std::fs::remove_file(&exe);
    let _ = std::fs::remove_file(&lfm);
    let _ = std::fs::remove_file(&lpr);
}
