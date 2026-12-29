//! Library tests for the struct, `Make*`, file-I/O and `form` host
//! functions on `DatabaseIdcHost`, driven through
//! `run_script_capturing`.

use decompilation_craft::idc::{IdcValue, run_script_capturing};
use decompilation_craft::idc_host::DatabaseIdcHost;
use decompilation_craft::model::{Database, Segment};

fn fixture_db() -> Database {
    let mut db = Database::new("hostapis-test", "x86-64");
    db.entry = 0x1000;
    db.segments.push(Segment {
        name: ".text".to_string(),
        addr: 0x1000,
        data: vec![
            0x90, 0x48, 0x8B, 0xC7, 0x48, 0x83, 0xC0, 0x01, 0x31, 0xC0, 0xC3,
        ],
        file_offset: 0,
        executable: true,
        writable: false,
    });
    db.segments.push(Segment {
        name: ".rdata".to_string(),
        addr: 0x2000,
        data: b"hello\0world\0\x01\x02\x03\x04".to_vec(),
        file_offset: 0x100,
        executable: false,
        writable: false,
    });
    db
}

fn run_on_db(script: &str) -> (IdcValue, Database) {
    let mut db = fixture_db();
    let (value, rest) = {
        let mut host = DatabaseIdcHost::new(&mut db);
        let (result, _) = run_script_capturing(script, &mut host);
        let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{script}"));
        (value, ())
    };
    let _ = rest;
    (value, db)
}

fn run_str(script: &str) -> String {
    let (value, _) = run_on_db(script);
    value.as_str()
}

#[test]
fn struc_create_members_and_queries() {
    let script = r#"
        auto id = AddStruc("Point");
        AddStrucMember(id, "x", 0, 0x20000400, -1, 4);
        AddStrucMember(id, "y", 4, 0x20000400, -1, 4);
        AddStrucMember(id, "tag", 8, 0x00000400, -1, 1);
        auto rc = AddStrucMember(id, "x", 0, 0x20000400, -1, 4);
        auto simple = AddStrucMember(id, "z", 12);
        return sprintf("%d|%d|%d|%s|%d|%d|%d|%d|%d",
            id, GetStrucIdByName("Point"), GetStrucSize(id),
            GetStrucMemberName(id, 4), GetStrucMemberOffset(id, "tag"),
            GetStrucMemberSize(id, 0), GetStrucId("Nope"), rc, simple);
    "#;
    let (value, db) = run_on_db(script);
    assert_eq!(value.as_str(), "1|1|13|y|8|4|-1|-2|0");
    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "Point")
        .expect("Point LocalType stored in db.local_types");
    assert_eq!(point.size, 13);
    assert_eq!(
        point.fields,
        vec![
            ("u32".to_string(), "x".to_string(), 0),
            ("u32".to_string(), "y".to_string(), 4),
            ("u8".to_string(), "tag".to_string(), 8),
            ("u8".to_string(), "z".to_string(), 12),
        ]
    );
}

#[test]
fn struc_ex_and_del_struc() {
    let script = r#"
        auto id = AddStrucEx(-1, "Tmp", 0);
        AddStrucMember(id, "a", 0, 0x10000400, -1, 2);
        auto size = GetStrucSize(id);
        DelStruc(id);
        return sprintf("%d|%d", size, GetStrucIdByName("Tmp"));
    "#;
    let (value, db) = run_on_db(script);
    assert_eq!(value.as_str(), "2|-1");
    assert!(db.local_types.iter().all(|t| t.name != "Tmp"));
}

#[test]
fn make_items_check_segment_and_keep_bytes() {
    let script = r#"
        auto total = MakeDword(0x1000) * 1000 + MakeByte(0x2000) * 100
            + MakeStr(0x2000, -1) * 10 + MakeDword(0x9999)
            + MakeQword(0x1009);
        return sprintf("%d|%d|%d", total, Byte(0x1000), Dword(0x1000));
    "#;
    // 1000 + 100 + 10 + 0 (outside) + 0 (crosses .text end 0x100B);
    // bytes unchanged: Byte = 0x90, Dword(0x1000) little-endian.
    assert_eq!(run_str(script), "1110|144|3347794064");
}

#[test]
fn file_io_roundtrip() {
    let path = std::env::temp_dir().join(format!("dc-idc-hostapis-{}.txt", std::process::id()));
    let path_s = path.to_string_lossy().into_owned();
    let script = format!(
        r#"
        auto h = fopen("{path_s}", "w");
        fprintf(h, "line1\n");
        fprintf(h, "%d\n", 42);
        fputc(65, h);
        auto c = fclose(h);
        auto r = fopen("{path_s}", "r");
        auto a = fgets(r);
        auto b = readstr(r);
        auto ch = fgetc(r);
        auto e = feof(r);
        fclose(r);
        auto bad = fopen("/nonexistent-dc-dir-xyz/nope.txt", "r");
        return sprintf("%d|%d|%s|%s|%d|%d|%d", h > 0, c, a, b, ch, e, bad);
        "#,
        path_s = path_s
    );
    let result = run_str(&script);
    let _ = std::fs::remove_file(&path);
    assert_eq!(result, "1|1|line1\n|42\n|65|1|0");
}

#[test]
fn form_dialog_default_and_format_use() {
    assert_eq!(
        run_str(r#"return sprintf("%d|%s", form("Proceed?"), form("%d-%s", 7, "x"));"#),
        "-1|7-x"
    );
}
