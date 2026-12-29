//! Library tests for the function iteration / `add_func` /
//! `del_func`, `MakeData` / `DelItems`, and `PatchByte` /
//! `PatchWord` / `PatchDword` / `PatchQword` host functions on
//! `DatabaseIdcHost`, driven through
//! `run_script_capturing` (same harness style as
//! `idc_hostapis_lib.rs`).

use decompilation_craft::idc::{IdcValue, run_script_capturing};
use decompilation_craft::idc_host::{DatabaseIdcHost, IdcRetainedState};
use decompilation_craft::model::{Database, Function, Import, Instruction, PseudoLine, Segment};
use decompilation_craft::project::{ProjectState, load as project_load, save as project_save};

fn func(addr: u64, end: u64, name: &str, insns: Vec<Instruction>) -> Function {
    Function {
        addr,
        end,
        name: name.to_string(),
        instructions: insns,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    }
}

/// `.text` at 0x1000 (0x30 bytes) with functions at 0x1000, 0x1010
/// and 0x1020 inserted out of order, an undecodable gap between
/// them, and a data symbol over `.rdata` at 0x2000.
fn fixture_db() -> Database {
    let mut db = Database::new("idc-coverage-test", "x86-64");
    db.entry = 0x1000;
    let mut text = vec![0u8; 0x30];
    text[0x00] = 0x48;
    text[0x01] = 0x8B;
    text[0x02] = 0xC7;
    text[0x03] = 0xC3;
    text[0x10] = 0x90;
    text[0x11] = 0xC3;
    text[0x20] = 0xC3;
    db.segments.push(Segment {
        name: ".text".to_string(),
        addr: 0x1000,
        data: text,
        file_offset: 0,
        executable: true,
        writable: false,
    });
    let mut rdata = b"hello\0world\0\x01\x02\x03\x04".to_vec();
    // IEEE floats at 0x2010 (1.5f) and 0x2014 (2.25d).
    rdata.extend_from_slice(&1.5f32.to_le_bytes());
    rdata.extend_from_slice(&2.25f64.to_le_bytes());
    db.segments.push(Segment {
        name: ".rdata".to_string(),
        addr: 0x2000,
        data: rdata,
        file_offset: 0x100,
        executable: false,
        writable: false,
    });
    db.functions.push(func(
        0x1010,
        0x1012,
        "f2",
        vec![
            Instruction::new(0x1010, vec![0x90], "nop", ""),
            Instruction::new(0x1011, vec![0xC3], "ret", ""),
        ],
    ));
    db.functions.push(func(
        0x1000,
        0x1004,
        "f1",
        vec![
            Instruction::new(0x1000, vec![0x48, 0x8B, 0xC7], "mov", "rax, rdi"),
            Instruction::new(0x1003, vec![0xC3], "ret", ""),
        ],
    ));
    db.functions.push(func(
        0x1020,
        0x1021,
        "f3",
        vec![Instruction::new(0x1020, vec![0xC3], "ret", "")],
    ));
    db.data_symbols.push((0x2000, "existing_data".to_string()));
    db
}

fn run_on(mut db: Database, script: &str) -> (IdcValue, Database) {
    let value = {
        let mut host = DatabaseIdcHost::new(&mut db);
        let (result, _) = run_script_capturing(script, &mut host);
        result.unwrap_or_else(|e| panic!("script failed: {e}\n{script}"))
    };
    (value, db)
}

fn run_str(script: &str) -> String {
    run_on(fixture_db(), script).0.as_str()
}

fn sorted_addrs(db: &Database) -> Vec<u64> {
    let mut addrs: Vec<u64> = db.functions.iter().map(|f| f.addr).collect();
    addrs.sort_unstable();
    addrs
}

#[test]
fn func_iteration_sorted_badaddr_ends_and_is_func() {
    let script = r#"
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            get_first_func(), get_next_func(0x1000), get_next_func(0x1005),
            get_prev_func(0x1020), get_prev_func(0x1000), get_next_func(0x1020),
            FirstFunction(), NextFunction(0x1000), PrevFunction(0x1010),
            get_next_func_ea(0x1010), get_prev_func_ea(0x1010),
            is_func(0x1010), is_func(0x1011) + is_func_ea(0x1020) * 10);
    "#;
    // 0x1000|0x1010|0x1010 (next after the gap)|0x1010|-1|-1 at the
    // ends, the legacy/SDK spellings agree, and is_func is exact-start.
    assert_eq!(
        run_str(script),
        "4096|4112|4112|4112|-1|-1|4096|4112|4096|4128|4096|1|10"
    );
    // Walking first->next visits every function once, then BADADDR.
    let count = run_on(
        fixture_db(),
        "auto ea = get_first_func(); auto n = 0;\n\
         while (ea != BADADDR) { n++; ea = get_next_func(ea); }\n\
         return n;",
    )
    .0;
    assert_eq!(count, IdcValue::Int(3));
    // No functions: every step is BADADDR.
    let mut empty = fixture_db();
    empty.functions.clear();
    let (value, _) = run_on(
        empty,
        r#"return sprintf("%d|%d|%d", get_first_func(), get_next_func(0), get_prev_func(0x9999));"#,
    );
    assert_eq!(value.as_str(), "-1|-1|-1");
}

#[test]
fn add_func_orphan_dedup_resize_and_persistence() {
    let script = r#"
        auto a1 = add_func(0x1004);
        auto end1 = FindFuncEnd(0x1004);
        auto nxt = get_next_func(0x1000);
        auto a2 = add_func(0x1004);
        auto a3 = add_func(0x9999);
        auto a4 = add_func(0x1004, 0x1008);
        auto end2 = FindFuncEnd(0x1004);
        auto bad = add_func(0x1004, 0x1004);
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d",
            a1, end1, nxt, a2, a3, a4, end2, bad);
    "#;
    let (value, db) = run_on(fixture_db(), script);
    // Orphan at 0x1004 ends at the next function (0x1010=4112),
    // dedup keeps one entry, outside-segment and end<=ea fail,
    // explicit end resizes to 0x1008=4104.
    assert_eq!(value.as_str(), "1|4112|4100|1|0|1|4104|0");
    assert_eq!(sorted_addrs(&db), vec![0x1000, 0x1004, 0x1010, 0x1020]);
    let added = db
        .functions
        .iter()
        .find(|f| f.addr == 0x1004)
        .expect("add_func created a Function at 0x1004");
    assert_eq!(added.end, 0x1008);
    assert_eq!(added.name, "sub_1004");
    assert!(added.instructions.is_empty(), "no instruction is invented");
    // Functions persist through --save-project (project records).
    let text = project_save(&db, &ProjectState::default());
    let (loaded, _) = project_load(&text).expect("project round-trip");
    let persisted = loaded
        .functions
        .iter()
        .find(|f| f.addr == 0x1004)
        .expect("0x1004 function saved");
    assert_eq!(persisted.end, 0x1008);
}

#[test]
fn add_func_splits_donor_function() {
    let script = r#"
        auto a = add_func(0x1011);
        return sprintf("%d|%d|%d|%d|%d", a, get_func(0x1010), get_func(0x1011),
            FindFuncEnd(0x1010), FindFuncEnd(0x1011));
    "#;
    let (value, db) = run_on(fixture_db(), script);
    assert_eq!(value.as_str(), "1|4112|4113|4113|4114");
    let head = db
        .functions
        .iter()
        .find(|f| f.addr == 0x1010)
        .expect("donor head kept");
    assert_eq!(head.end, 0x1011);
    assert_eq!(head.instructions.len(), 1);
    assert_eq!(head.instructions[0].mnemonic, "nop");
    let tail = db
        .functions
        .iter()
        .find(|f| f.addr == 0x1011)
        .expect("split tail created");
    assert_eq!(tail.end, 0x1012);
    assert_eq!(tail.instructions.len(), 1);
    assert_eq!(tail.instructions[0].mnemonic, "ret");
}

#[test]
fn del_func_removes_by_start_and_interior() {
    let script = r#"
        auto d1 = del_func(0x1010);
        auto d2 = del_func(0x1010);
        auto d3 = del_func(0x1003);
        return sprintf("%d|%d|%d|%d|%d", d1, d2, d3,
            get_first_func(), get_next_func(0x1000));
    "#;
    let (value, db) = run_on(fixture_db(), script);
    // SDK del_func: interior addresses work too (0x1003 is in f1).
    assert_eq!(value.as_str(), "1|0|1|4128|4128");
    assert_eq!(sorted_addrs(&db), vec![0x1020]);
}

#[test]
fn make_data_and_del_items_touch_data_symbols_only() {
    let script = r#"
        auto m1 = MakeData(0x2006);
        auto m2 = MakeData(0x2006);
        auto msize = MakeData(0x2006, FF_DWORD, 256);
        auto mcode = MakeData(0x1000);
        auto mout = MakeData(0x9999);
        auto m3 = MakeData(0x200C, "dw");
        auto nm = get_name(0x2006);
        auto loc = LocByName("dw_200C");
        auto d1 = DelItems(0x2006);
        auto d2 = DelItems(0x2006);
        auto dcode = DelItems(0x1000);
        auto keep = get_name(0x2000);
        return sprintf("%d|%d|%d|%d|%d|%d|%s|%d|%d|%d|%d|%s|%d",
            m1, m2, msize, mcode, mout, m3, nm, loc, d1, d2, dcode, keep,
            is_func(0x1000));
    "#;
    let (value, db) = run_on(fixture_db(), script);
    // Dedup ok, oversize/code/outside fail, auto names db_2006 /
    // dw_200C, DelItems removes only the data-symbol entry.
    assert_eq!(
        value.as_str(),
        "1|1|0|0|0|1|db_2006|8204|1|0|0|existing_data|1"
    );
    assert_eq!(
        db.data_symbols,
        vec![
            (0x2000, "existing_data".to_string()),
            (0x200C, "dw_200C".to_string()),
        ]
    );
    assert_eq!(sorted_addrs(&db), vec![0x1000, 0x1010, 0x1020]);
}

#[test]
fn patch_byte_persists_through_project_roundtrip() {
    let script = r#"
        auto p1 = PatchByte(0x1000, 0x55);
        auto b1 = Byte(0x1000);
        auto p2 = PatchByte(0x1000, 0x55);
        auto p3 = PatchByte(0x9999, 0x1);
        auto p4 = PatchByte(0x1003, 0xC3);
        return sprintf("%d|%d|%d|%d|%d", p1, b1, p2, p3, p4);
    "#;
    let (value, db) = run_on(fixture_db(), script);
    // SDK patch_byte: 1 only when the byte changes (p2/p4 already
    // hold the value); Byte() reads the patched segment byte.
    assert_eq!(value.as_str(), "1|85|0|0|0");
    assert_eq!(db.bytes_at(0x1000, 1), vec![0x55]);
    // Segment bytes serialize in .dcproj (`segment` records), so
    // the patch survives the same save/load --save-project uses.
    let text = project_save(&db, &ProjectState::default());
    let (loaded, _) = project_load(&text).expect("project round-trip");
    assert_eq!(loaded.bytes_at(0x1000, 1), vec![0x55]);
    // Known limitation, shared with the Python patch_bytes verb:
    // the decoded instruction's copied bytes are not rewritten.
    let ins = &loaded
        .functions
        .iter()
        .find(|f| f.addr == 0x1000)
        .expect("f1 loaded")
        .instructions[0];
    assert_eq!(ins.bytes, vec![0x48, 0x8B, 0xC7]);
}

#[test]
fn patch_word_dword_qword_roundtrip_and_persistence() {
    // Patches land in the zero gaps of the fixture `.text`
    // (0x1000..0x1030): word at 0x1004, dword at 0x1008, qword at
    // 0x1014, plus a qword that would run past the segment end.
    let script = r#"
        auto pw1 = PatchWord(0x1004, 0xBEEF);
        auto w = Word(0x1004);
        auto bw_lo = Byte(0x1004);
        auto bw_hi = Byte(0x1005);
        auto pw2 = patch_word(0x1004, 0xBEEF);
        auto pw3 = PatchWord(0x1004, 0x1BEEF);
        auto pd1 = PatchDword(0x1008, 0xDEADBEEF);
        auto d = Dword(0x1008);
        auto bd = Byte(0x1008) + Byte(0x1009) * 256 + Byte(0x100A) * 65536
            + Byte(0x100B) * 16777216;
        auto pd2 = patch_dword(0x1008, 0xDEADBEEF);
        auto pq1 = PatchQword(0x1014, 0x1122334455667788);
        auto q = Qword(0x1014);
        auto bq_lo = Byte(0x1014);
        auto bq_hi = Byte(0x101B);
        auto pq2 = patch_qword(0x1014, 0x1122334455667788);
        auto out = PatchWord(0x9999, 0x1) + PatchDword(0x9999, 0x1)
            + PatchQword(0x9999, 0x1);
        auto cross = PatchQword(0x102E, -1);
        auto tail = Word(0x102E);
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            pw1, w, bw_lo, bw_hi, pw2, pw3, pd1, d, bd, pd2,
            pq1, q, bq_lo, bq_hi, pq2, out, cross, tail);
    "#;
    let (value, db) = run_on(fixture_db(), script);
    // Little-endian like the Word/Dword/Qword getters: the low
    // byte sits at the address (0xEF|0xBE.. for the word,
    // 0x88..0x11 for the qword). 1 only when a byte changes
    // (re-patching the same value, lowercase spelling included,
    // and a value truncated to the width already stored are 0);
    // outside-segment and segment-end-crossing patches are 0.
    assert_eq!(
        value.as_str(),
        "1|48879|239|190|0|0|1|3735928559|3735928559|0|\
         1|1234605616436508552|136|17|0|0|0|0"
    );
    assert_eq!(db.bytes_at(0x1004, 2), vec![0xEF, 0xBE]);
    assert_eq!(db.bytes_at(0x1008, 4), vec![0xEF, 0xBE, 0xAD, 0xDE]);
    assert_eq!(
        db.bytes_at(0x1014, 8),
        vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
    );
    // The crossing qword wrote nothing (atomic fit check).
    assert_eq!(db.bytes_at(0x102E, 2), vec![0, 0]);
    // Segment bytes serialize in .dcproj (`segment` records), so
    // the patches survive the same save/load --save-project uses.
    let text = project_save(&db, &ProjectState::default());
    let (loaded, _) = project_load(&text).expect("project round-trip");
    assert_eq!(loaded.bytes_at(0x1004, 2), vec![0xEF, 0xBE]);
    assert_eq!(loaded.bytes_at(0x1008, 4), vec![0xEF, 0xBE, 0xAD, 0xDE]);
    assert_eq!(
        loaded.bytes_at(0x1014, 8),
        vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]
    );
    assert_eq!(loaded.bytes_at(0x102E, 2), vec![0, 0]);
}

#[test]
fn get_pseudocode_returns_stored_lines_and_empty_when_absent() {
    let mut db = fixture_db();
    let f1 = db.functions.iter_mut().find(|f| f.addr == 0x1000).unwrap();
    f1.pseudo = vec![
        PseudoLine::new(0, "int64 __fastcall f1(int64 a)", Some(0x1000)),
        PseudoLine::new(1, "return a;", Some(0x1000)),
        PseudoLine::new(0, "}", None),
    ];
    let script = r#"
        auto text = GetPseudocode(0x1000);
        auto interior = GetFunctionPseudocode(0x1003);
        auto lower = get_pseudocode(0x1000);
        auto decomp = decompile(0x1000);
        auto no_pseudo = GetPseudocode(0x1010);
        auto unknown = GetPseudocode(0x9999);
        return sprintf("%s|%s|%s|%s|%s|%s",
            text, interior, lower, decomp, no_pseudo, unknown);
    "#;
    let (value, db) = run_on(db, script);
    let expected = "int64 __fastcall f1(int64 a)\n  return a;\n}";
    assert_eq!(
        value.as_str(),
        format!("{expected}|{expected}|{expected}|{expected}||")
    );
    // Stored pseudocode survives --save-project (`pseudo` records).
    let text = project_save(&db, &ProjectState::default());
    let (loaded, _) = project_load(&text).expect("project round-trip");
    assert_eq!(
        loaded
            .functions
            .iter()
            .find(|f| f.addr == 0x1000)
            .unwrap()
            .pseudo
            .len(),
        3
    );
}

#[test]
fn breakpoints_and_bookmarks_are_host_state_not_project_state() {
    let script = r#"
        auto a1 = AddBpt(0x1010);
        auto a2 = AddBpt(0x1000);
        auto a3 = AddBpt(0x1000);
        auto q1 = GetBptQty();
        auto e0 = GetBptEA(0);
        auto e1 = GetBptEA(1);
        auto e2 = GetBptEA(2);
        auto eneg = GetBptEA(-1);
        auto d1 = DelBpt(0x1000);
        auto d2 = DelBpt(0x1000);
        auto q2 = GetBptQty();
        auto b1 = ToggleBookmark(0x1020);
        auto b2 = ToggleBookmark(0x1000);
        auto b3 = ToggleBookmark(0x1020);
        auto bq = GetBookmarkQty();
        auto be0 = GetBookmarkEA(0);
        auto be1 = GetBookmarkEA(1);
        auto be2 = GetBookmarkEA(2);
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            a1, a2, a3, q1, e0, e1, e2, eneg, d1, d2, q2,
            b1, b2, b3, bq, be0, be1, be2);
    "#;
    let (value, db) = run_on(fixture_db(), script);
    assert_eq!(
        value.as_str(),
        "1|1|0|2|4096|4112|-1|-1|1|0|1|1|1|0|1|4096|-1|-1"
    );
    // Host-side only, like Batch: --save-project writes ProjectState's
    // breakpoints/bookmarks, which the IDC host never receives.
    let text = project_save(&db, &ProjectState::default());
    let (_, state) = project_load(&text).expect("project round-trip");
    assert!(state.breakpoints.is_empty());
    assert!(state.bookmarks.is_empty());
}

#[test]
fn breakpoints_and_bookmarks_survive_retained_state_handoff() {
    let mut db = fixture_db();
    let state: IdcRetainedState = {
        let mut host = DatabaseIdcHost::new(&mut db);
        let (result, _) = run_script_capturing(
            "AddBpt(0x1010); ToggleBookmark(0x1020); return GetBptQty() + GetBookmarkQty();",
            &mut host,
        );
        assert_eq!(result, Ok(IdcValue::Int(2)));
        host.take_retained_state()
    };
    let mut host = DatabaseIdcHost::new_with_retained_state(&mut db, state);
    let (result, _) = run_script_capturing(
        "return sprintf(\"%d|%d|%d|%d\", GetBptQty(), GetBptEA(0), GetBookmarkQty(), GetBookmarkEA(0));",
        &mut host,
    );
    assert_eq!(result.unwrap().as_str(), "1|4112|1|4128");
}

#[test]
fn enum_member_lookup_and_scalar_getters() {
    let script = r#"
        auto eid = AddEnum(0, "Color", 4660);
        auto add_red = add_enum_member(eid, "RED", 1, -1);
        auto dup_red = add_enum_member(eid, "RED", 2, -1);
        auto add_green = add_enum_member(eid, "GREEN", 2, -1);
        auto add_blue = add_enum_member(eid, "BLUE", 4, -1);
        auto mid = get_enum_member_by_name("GREEN");
        auto by_val = get_enum_member(eid, 2, 0, -1);
        auto miss = get_enum_member_by_name("NOPE");
        auto miss_val = get_enum_member(eid, 99, 0, -1);
        auto mname = get_enum_member_name(mid);
        auto mval = get_enum_member_value(mid);
        auto parent = get_enum_member_enum(mid);
        auto find = get_enum("Color");
        auto find_old = GetEnum("Color");
        auto size = get_enum_size(eid);
        auto width = get_enum_width(eid);
        auto flag = get_enum_flag(eid);
        auto name = get_enum_name(eid);
        auto qty = get_enum_qty();
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%s|%d|%d|%d|%d|%d|%d|%d|%s|%d",
            add_red, dup_red, add_green, add_blue, mid, by_val, miss, miss_val,
            parent, mname, mval, find, find_old, size, width, flag, qty, name,
            get_enum_idx(eid));
    "#;
    assert_eq!(
        run_str(script),
        "0|-2|0|0|2|2|-1|-1|1|GREEN|2|1|1|3|4|4660|1|Color|0"
    );
}

#[test]
fn enum_comments_width_flags_and_value_walk() {
    let script = r#"
        auto eid = AddEnum(0, "Color", 4660);
        add_enum_member(eid, "RED", 1, -1);
        add_enum_member(eid, "GREEN", 2, -1);
        add_enum_member(eid, "BLUE", 4, -1);
        auto mid = get_enum_member_by_name("GREEN");
        auto sc = set_enum_member_cmt(mid, "green note");
        auto mc = get_enum_member_cmt(mid);
        auto rn = set_enum_member_name(mid, "LUMA");
        auto mn = get_enum_member_name(mid);
        auto se = set_enum_cmt(eid, "colors");
        auto ec = get_enum_cmt(eid);
        auto sw = set_enum_width(eid, 8);
        auto bw = set_enum_width(eid, 3);
        auto w = get_enum_width(eid);
        auto sf = set_enum_flag(eid, 131072);
        auto f = get_enum_flag(eid);
        auto first = get_first_enum_member(eid, -1);
        auto last = get_last_enum_member(eid, -1);
        auto next = get_next_enum_member(eid, 2, -1);
        auto prev = get_prev_enum_member(eid, 2, -1);
        auto miss = get_enum_member(eid, 99, 0, -1);
        return sprintf("%d|%s|%d|%s|%d|%s|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            sc, mc, rn, mn, se, ec, sw, bw, w, sf, f, first, last, next, prev, miss);
    "#;
    assert_eq!(
        run_str(script),
        "1|green note|1|LUMA|1|colors|1|0|8|1|131072|1|4|4|1|-1"
    );
}

#[test]
fn enum_bitmask_apis_and_delete() {
    let script = r#"
        auto fid = AddEnum(0, "Flags", 0);
        auto b1 = set_enum_bf(fid, 1);
        auto isbf = is_bf(fid);
        auto a1 = add_enum_member(fid, "READ", 1, 1);
        auto a2 = add_enum_member(fid, "WRITE", 2, 2);
        auto mid = get_enum_member_by_name("READ");
        auto bmask = get_enum_member_bmask(mid);
        auto nm = get_bmask_name(fid, 1);
        auto sc = set_bmask_cmt(fid, 1, "read bit");
        auto cm = get_bmask_cmt(fid, 1);
        auto sn = set_bmask_name(fid, 2, "WR");
        auto nm2 = get_bmask_name(fid, 2);
        auto first = get_first_bmask(fid);
        auto next = get_next_bmask(fid, 1);
        auto last = get_last_bmask(fid);
        auto prev = get_prev_bmask(fid, 2);
        auto delm = del_enum_member(fid, 2, 0, 2);
        auto sz = get_enum_size(fid);
        auto re = set_enum_name(fid, "Bits");
        auto old = get_enum("Flags");
        auto new_id = get_enum("Bits");
        auto de = del_enum(fid);
        auto qty = get_enum_qty();
        auto gone = get_enum("Bits");
        auto mid_after = get_enum_member(fid, 1, 0, -1);
        auto eid2 = AddEnum(0, "Other", 0);
        auto idx = get_enum_idx(eid2);
        return sprintf("%d|%d|%d|%d|%d|%s|%d|%s|%d|%s|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            b1, isbf, a1, a2, bmask, nm, sc, cm, sn, nm2, first, next, last, prev,
            delm, sz, re, old, new_id, de, qty, gone, mid_after, idx);
    "#;
    assert_eq!(
        run_str(script),
        "1|1|0|0|1|READ|1|read bit|1|WR|1|2|2|1|1|1|1|-1|1|1|0|-1|-1|0"
    );
}

#[test]
fn enum_state_survives_retained_state_handoff() {
    let mut db = fixture_db();
    let state: IdcRetainedState = {
        let mut host = DatabaseIdcHost::new(&mut db);
        let (result, _) = run_script_capturing(
            r#"
                auto eid = AddEnum(0, "Mode", 0);
                add_enum_member(eid, "ON", 1, -1);
                set_enum_cmt(eid, "mode enum");
                set_enum_width(eid, 2);
                return get_enum_member_by_name("ON");
            "#,
            &mut host,
        );
        assert_eq!(result, Ok(IdcValue::Int(1)));
        host.take_retained_state()
    };
    let mut host = DatabaseIdcHost::new_with_retained_state(&mut db, state);
    let (result, _) = run_script_capturing(
        r#"
            auto mid = get_enum_member_by_name("ON");
            return sprintf("%d|%s|%d|%d|%d",
                get_enum("Mode"), get_enum_cmt(1), get_enum_width(1),
                get_enum_size(1), get_enum_member_value(mid));
        "#,
        &mut host,
    );
    assert_eq!(result.unwrap().as_str(), "1|mode enum|2|1|1");
}

#[test]
fn struct_getters_comment_union_and_member_type() {
    let script = r#"
        auto sid = AddStrucEx(-1, "Rec", 0);
        AddStrucMember(sid, "a", 0, 0x20000400, -1, 4);
        AddStrucMember(sid, "b", 4, 0x10000400, -1, 2);
        auto uid = AddStrucEx(-1, "U", 1);
        AddStrucMember(uid, "lo", 0, 0x20000400, -1, 4);
        auto sc = set_struc_cmt(sid, "record struct");
        auto cmt = get_struc_cmt(sid);
        auto name = get_struc_name(sid);
        auto qty = get_struc_qty();
        auto idx = get_struc_idx(sid);
        auto mq = get_member_qty(sid);
        auto m0 = get_member_by_idx(sid, 0);
        auto m1 = get_member_by_idx(sid, 1);
        auto m2 = get_member_by_idx(sid, 2);
        auto isu0 = is_union(sid);
        auto isu1 = is_union(uid);
        auto smt = set_member_type(sid, 4, FF_DWORD, -1, 2);
        auto msize = get_member_size(sid, 4);
        auto size = GetStrucSize(sid);
        auto smc = set_member_cmt(sid, 0, "first field", 1);
        auto gmc = get_member_cmt(sid, 0);
        auto moff = get_member_offset(sid, "b");
        return sprintf("%d|%s|%s|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%s|%d",
            sc, cmt, name, qty, idx, mq, m0, m1, m2, isu0, isu1, smt,
            msize, size, smc, gmc, moff);
    "#;
    assert_eq!(
        run_str(script),
        "1|record struct|Rec|2|0|2|0|4|-1|0|1|1|8|12|1|first field|4"
    );
}

#[test]
fn struct_state_survives_retained_state_handoff() {
    let mut db = fixture_db();
    let state: IdcRetainedState = {
        let mut host = DatabaseIdcHost::new(&mut db);
        let (result, _) = run_script_capturing(
            r#"
                auto sid = AddStrucEx(-1, "Keep", 1);
                AddStrucMember(sid, "x", 0, 0x20000400, -1, 4);
                set_struc_cmt(sid, "kept struct");
                set_member_cmt(sid, 0, "kept member", 0);
                set_member_type(sid, 0, FF_DWORD, -1, 2);
                return 1;
            "#,
            &mut host,
        );
        assert_eq!(result, Ok(IdcValue::Int(1)));
        host.take_retained_state()
    };
    let mut host = DatabaseIdcHost::new_with_retained_state(&mut db, state);
    let (result, _) = run_script_capturing(
        r#"
            auto sid = GetStrucIdByName("Keep");
            return sprintf("%s|%d|%s|%d|%d|%s",
                get_struc_name(sid), is_union(sid), get_struc_cmt(sid),
                get_member_size(sid, 0), get_member_qty(sid),
                get_member_cmt(sid, 0));
        "#,
        &mut host,
    );
    assert_eq!(
        result.unwrap().as_str(),
        "Keep|1|kept struct|8|1|kept member"
    );
}

#[test]
fn xref_add_delete_and_dref_to_walk() {
    let mut db = fixture_db();
    {
        let f1 = db
            .functions
            .iter_mut()
            .find(|f| f.addr == 0x1000)
            .expect("f1 in fixture");
        f1.instructions[0].target = Some(0x1020);
        f1.instructions[1].rip_target = Some(0x2000);
    }
    let script = r#"
        auto d_cref = add_cref(0x1000, 0x1020, 17);
        auto d_del = del_cref(0x1000, 0x1020, 17);
        auto d_first = get_first_cref_from(0x1000);
        auto a1 = add_cref(0x1020, 0x1000, 17);
        auto a2 = add_cref(0x1020, 0x1000, 17);
        auto a3 = add_cref(0x1020, 0x1010, 19);
        auto a4 = add_cref(0x1010, 0x1000, 17);
        auto first_from = get_first_cref_from(0x1020);
        auto next_from = next_cref_from(0x1020, 0x1000);
        auto first_to = get_first_cref_to(0x1000);
        auto next_to = next_cref_to(0x1000, 0x1010);
        auto del1 = del_cref(0x1020, 0x1000, 17);
        auto del2 = del_cref(0x1020, 0x1000, 17);
        auto bad_del = del_cref(0x9999, 0x8888, 17);
        auto dder = add_dref(0x1003, 0x2000, 3);
        auto dder_del = del_dref(0x1003, 0x2000, 3);
        auto dadd = add_dref(0x1004, 0x2000, 1);
        auto dfirst = get_first_dref_from(0x1004);
        auto dto = get_first_dref_to(0x2000);
        auto dnext_to = next_dref_to(0x2000, 0x1003);
        auto ddel = del_dref(0x1004, 0x2000, 1);
        auto dafter = get_first_dref_to(0x2000);
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            d_cref, d_del, d_first, a1, a2, a3, a4, first_from, next_from,
            first_to, next_to, del1, del2, bad_del, dder, dder_del, dadd, dfirst,
            dto, dnext_to, ddel, dafter);
    "#;
    let (value, _) = run_on(db, script);
    assert_eq!(
        value.as_str(),
        "1|0|4128|1|1|1|1|4096|4112|4112|4128|1|0|0|1|0|1|8192|4099|4100|1|4099"
    );
}

#[test]
fn comment_append_and_make_rpt_cmt() {
    let script = r#"
        auto a = append_cmt(0x1000, "first");
        auto b = get_cmt(0x1000);
        auto c = append_cmt(0x1000, "second");
        auto d = get_cmt(0x1000);
        auto e = MakeRptCmt(0x1010, "repeat");
        auto f = get_cmt(0x1010);
        return sprintf("%d|%s|%d|%s|%d|%s", a, b, c, d, e, f);
    "#;
    assert_eq!(run_str(script), "1|first|1|first\nsecond|1|repeat");
}

#[test]
fn flag_predicates_full_flags_and_item_bounds() {
    let script = r#"
        return sprintf("%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d|%d",
            is_byte(FF_DATA | FF_BYTE),
            is_word(FF_DATA | FF_WORD),
            is_dword(FF_DATA | FF_DWORD),
            is_qword(FF_DATA | FF_QWORD),
            is_float(FF_DATA | FF_FLOAT),
            is_double(FF_DATA | FF_DOUBLE),
            is_byte(FF_DATA | FF_WORD),
            is_word(FF_CODE),
            get_full_flags(0x1000),
            get_full_flags(0x1001),
            get_item_head(0x1002),
            get_item_end(0x1000),
            get_item_end(0x1002),
            get_item_head(0x1010),
            next_not_tail(0x1000),
            prev_not_tail(0x1010));
    "#;
    assert_eq!(
        run_str(script),
        "1|1|1|1|1|1|0|0|1536|512|4096|4099|4099|4112|4099|4099"
    );
    assert_eq!(
        run_on(fixture_db(), "return get_item_end(0x1004);").0,
        IdcValue::Int(0x1005)
    );
}

#[test]
fn getfloat_getdouble_read_ieee_values() {
    assert_eq!(
        run_on(fixture_db(), "return GetFloat(0x2010);").0,
        IdcValue::Float(1.5)
    );
    assert_eq!(
        run_on(fixture_db(), "return GetDouble(0x2014);").0,
        IdcValue::Float(2.25)
    );
    assert_eq!(
        run_on(fixture_db(), "return GetFloat(0x2010) + GetDouble(0x2014);").0,
        IdcValue::Float(3.75)
    );
    assert_eq!(
        run_on(fixture_db(), "return GetFloat(0x9999);").0,
        IdcValue::Float(0.0)
    );
}

#[test]
fn import_module_enumeration_and_callback() {
    let mut db = fixture_db();
    db.imports.push(Import {
        name: "malloc".to_string(),
        addr: Some(0x3000),
    });
    db.imports.push(Import {
        name: "free".to_string(),
        addr: None,
    });
    let script = r#"
        seen = "";
        static collect(m, o, ea, nm) {
            seen = seen + m + ":" + sprintf("%d", o) + ":" + sprintf("%d", ea) + ":" + nm + "|";
            return 1;
        }
        static stop(m, o, ea, nm) {
            seen = seen + "stop:" + nm + "|";
            return 0;
        }
        auto qty = get_import_module_qty();
        auto m0 = get_import_module_name(0);
        auto ok = enum_import_names(0, collect);
        auto after_collect = seen;
        seen = "";
        auto ok_stop = enum_import_names(0, "stop");
        auto after_stop = seen;
        auto bad_index = enum_import_names(1, collect);
        return sprintf("%d|%s|%d|%s|%d|%s|%d",
            qty, m0, ok, after_collect, ok_stop, after_stop, bad_index);
    "#;
    let mut host = DatabaseIdcHost::new(&mut db);
    let (result, _) = run_script_capturing(script, &mut host);
    let value = result.unwrap_or_else(|e| panic!("script failed: {e}\n{script}"));
    assert_eq!(
        value.as_str(),
        "1||1|:1:12288:malloc|:2:-1:free||1|stop:malloc||0"
    );
    assert_eq!(
        run_on(
            fixture_db(),
            r#"return sprintf("%d|%d", get_import_module_qty(), enum_import_names(0, "nope"));"#
        )
        .0
        .as_str(),
        "0|0"
    );
}
