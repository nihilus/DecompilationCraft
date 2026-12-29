//! Jump-table reconstruction primitives over synthetic databases:
//! a `.rodata` segment holding the table bytes plus hand-written
//! x86 instruction sequences in the GCC (`lea` + `movslq` + `cmp` +
//! `ja` + Rel32), Clang (`sub` min trick + `cmp` + `ja` + Rel32) and
//! MSVC (unsigned `cmp`/`ja` + RVA32) shapes.

use decompilation_craft::decompilers::jumptables::{
    BoundsIdiom, SwitchCompiler, TableEntryKind, find_bounds_check, identify_switch_compiler,
    read_table_entries, resolve_jump_table,
};
use decompilation_craft::model::{Database, Instruction, Segment};

const TEXT: u64 = 0x1000;
const TEXT_END: u64 = 0x1200;
const RODATA: u64 = 0x2000;
const DEFAULT: u64 = 0x1100;

fn ins(addr: u64, mn: &str, ops: &str) -> Instruction {
    Instruction::new(addr, vec![], mn, ops)
}

fn ins_t(addr: u64, mn: &str, ops: &str, target: u64) -> Instruction {
    let mut i = Instruction::new(addr, vec![], mn, ops);
    i.target = Some(target);
    i
}

fn ins_rip(addr: u64, mn: &str, ops: &str, rip_target: u64) -> Instruction {
    let mut i = Instruction::new(addr, vec![], mn, ops);
    i.rip_target = Some(rip_target);
    i
}

fn seg(name: &str, addr: u64, data: Vec<u8>, exec: bool) -> Segment {
    Segment {
        name: name.to_string(),
        addr,
        data,
        file_offset: 0,
        executable: exec,
        writable: !exec,
    }
}

fn rel32_table(targets: &[u64]) -> Vec<u8> {
    let mut v = Vec::new();
    for &t in targets {
        v.extend_from_slice(&((t as i64 - RODATA as i64) as i32).to_le_bytes());
    }
    v
}

fn db_with_table(table: Vec<u8>) -> Database {
    let mut db = Database::new("jt", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "elf".to_string();
    db.segments = vec![
        seg(".text", TEXT, vec![0u8; (TEXT_END - TEXT) as usize], true),
        seg(".rodata", RODATA, table, false),
    ];
    db
}

#[test]
fn gcc_movslq_rel32_resolves() {
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let db = db_with_table(rel32_table(&targets));
    let insns = vec![
        ins(0x1000, "mov", "eax, edi"),
        ins(0x1002, "movslq", "rax, eax"),
        ins(0x1005, "cmp", "rax, 2"),
        ins_t(0x1008, "ja", "0x1100", DEFAULT),
        ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        ins(0x1016, "add", "rax, rdx"),
        ins(0x1019, "jmp", "rax"),
    ];
    let b = find_bounds_check(&insns, 7).expect("bounds");
    assert_eq!(
        b,
        BoundsIdiom {
            min: 0,
            count: 3,
            default_target: Some(DEFAULT),
            signed: false,
        }
    );
    let info = resolve_jump_table(&db, &insns, 7, (TEXT, TEXT_END)).expect("resolve");
    assert_eq!(info.table_ea, RODATA);
    assert_eq!(info.kind, TableEntryKind::Rel32ToTable);
    assert_eq!(info.compiler, SwitchCompiler::Gcc);
    assert_eq!(info.min_case, 0);
    assert_eq!(info.entries, vec![(0, 0x1080), (1, 0x1090), (2, 0x10a0)]);
    assert_eq!(info.default_target, Some(DEFAULT));
}

#[test]
fn clang_sub_min_rel32_resolves() {
    let targets = [0x1080u64, 0x1090, 0x10a0];
    let db = db_with_table(rel32_table(&targets));
    let insns = vec![
        ins(0x1000, "mov", "eax, edi"),
        ins(0x1002, "sub", "eax, 10"),
        ins(0x1005, "cmp", "eax, 2"),
        ins_t(0x1008, "ja", "0x1100", DEFAULT),
        ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        ins(0x1016, "add", "rax, rdx"),
        ins(0x1019, "jmp", "rax"),
    ];
    let info = resolve_jump_table(&db, &insns, 7, (TEXT, TEXT_END)).expect("resolve");
    assert_eq!(info.kind, TableEntryKind::Rel32ToTable);
    assert_eq!(info.compiler, SwitchCompiler::Clang);
    assert_eq!(info.min_case, 10);
    assert_eq!(info.entries, vec![(10, 0x1080), (11, 0x1090), (12, 0x10a0)]);
}

#[test]
fn msvc_rva32_resolves() {
    const BASE: u64 = 0x140001000;
    const RT: u64 = 0x140002000;
    let mut table = Vec::new();
    for t in [0x140001080u64, 0x140001090, 0x1400010a0] {
        table.extend_from_slice(&((t - BASE) as u32).to_le_bytes());
    }
    let mut db = Database::new("jtpe", "x86_64");
    db.isa = "x86_64".to_string();
    db.format = "pe".to_string();
    db.compiler = Some("MSVC 19.39".to_string());
    db.segments = vec![
        seg(".text", BASE, vec![0u8; 0x400], true),
        seg(".rdata", RT, table, false),
    ];
    let insns = vec![
        ins(BASE, "mov", "eax, ecx"),
        ins(BASE + 2, "movzx", "eax, ax"),
        ins(BASE + 5, "cmp", "eax, 2"),
        ins_t(BASE + 8, "ja", "0x140001100", BASE + 0x100),
        ins_rip(BASE + 10, "lea", "rdx, [rip+0x100]", RT),
        ins(BASE + 17, "mov", "eax, dword [rdx+rax*4]"),
        ins(BASE + 22, "add", "rax, rdx"),
        ins(BASE + 25, "jmp", "rax"),
    ];
    let info = resolve_jump_table(&db, &insns, 7, (BASE, BASE + 0x200)).expect("resolve");
    assert_eq!(info.table_ea, RT);
    assert_eq!(info.kind, TableEntryKind::Rva32ImageBase);
    assert_eq!(info.compiler, SwitchCompiler::Msvc);
    assert_eq!(info.min_case, 0);
    assert_eq!(
        info.entries,
        vec![(0, 0x140001080), (1, 0x140001090), (2, 0x1400010a0)]
    );
    assert_eq!(
        identify_switch_compiler(
            &find_bounds_check(&insns, 7).unwrap(),
            TableEntryKind::Rva32ImageBase,
            &db
        ),
        SwitchCompiler::Msvc
    );
}

#[test]
fn read_table_entries_all_kinds() {
    // TBB: u8 offsets from pc.
    let db = db_with_table(vec![0x10, 0x20, 0x30]);
    assert_eq!(
        read_table_entries(&db, RODATA, TableEntryKind::TbbU8, 3, 0, TEXT).unwrap(),
        vec![0x1010, 0x1020, 0x1030]
    );
    // TBH: u16 << 1 offsets from pc.
    let mut tbh = Vec::new();
    for v in [8u16, 16, 24] {
        tbh.extend_from_slice(&v.to_le_bytes());
    }
    let db = db_with_table(tbh);
    assert_eq!(
        read_table_entries(&db, RODATA, TableEntryKind::TbhU16, 3, 0, TEXT).unwrap(),
        vec![0x1010, 0x1020, 0x1030]
    );
    // Abs64 little-endian.
    let mut abs = Vec::new();
    for t in [0x1080u64, 0x1090] {
        abs.extend_from_slice(&t.to_le_bytes());
    }
    let db = db_with_table(abs);
    assert_eq!(
        read_table_entries(&db, RODATA, TableEntryKind::Abs64, 2, 0, 0).unwrap(),
        vec![0x1080, 0x1090]
    );
    // Truncated: segment holds 3 bytes, 4 requested.
    let db = db_with_table(vec![0x10, 0x20, 0x30]);
    assert_eq!(
        read_table_entries(&db, RODATA, TableEntryKind::Abs64, 4, 0, 0),
        None
    );
}

#[test]
fn outside_function_targets_rejected() {
    // One entry leaves the function (vtable-shaped): must not resolve.
    let targets = [0x1080u64, 0x1090, 0x6000];
    let db = db_with_table(rel32_table(&targets));
    let insns = vec![
        ins(0x1000, "mov", "eax, edi"),
        ins(0x1002, "movslq", "rax, eax"),
        ins(0x1005, "cmp", "rax, 2"),
        ins_t(0x1008, "ja", "0x1100", DEFAULT),
        ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        ins(0x1016, "add", "rax, rdx"),
        ins(0x1019, "jmp", "rax"),
    ];
    assert_eq!(resolve_jump_table(&db, &insns, 7, (TEXT, TEXT_END)), None);
}

#[test]
fn truncated_table_rejected() {
    // Table segment holds only two Rel32 entries but bounds say 3.
    let db = db_with_table(rel32_table(&[0x1080, 0x1090]));
    let insns = vec![
        ins(0x1000, "mov", "eax, edi"),
        ins(0x1002, "movslq", "rax, eax"),
        ins(0x1005, "cmp", "rax, 2"),
        ins_t(0x1008, "ja", "0x1100", DEFAULT),
        ins_rip(0x100a, "lea", "rdx, [rip+0x100]", RODATA),
        ins(0x1011, "movsxd", "rax, dword [rdx+rax*4]"),
        ins(0x1016, "add", "rax, rdx"),
        ins(0x1019, "jmp", "rax"),
    ];
    assert_eq!(resolve_jump_table(&db, &insns, 7, (TEXT, TEXT_END)), None);
}

#[test]
fn signed_two_sided_bounds() {
    let insns = vec![
        ins(0x1000, "mov", "eax, edi"),
        ins(0x1002, "cmp", "eax, 12"),
        ins_t(0x1005, "jg", "0x1100", DEFAULT),
        ins(0x1007, "cmp", "eax, 10"),
        ins_t(0x100a, "jl", "0x1100", DEFAULT),
        ins_rip(0x100c, "lea", "rdx, [rip+0x100]", RODATA),
        ins(0x1013, "movsxd", "rax, dword [rdx+rax*4]"),
        ins(0x1018, "jmp", "rax"),
    ];
    let b = find_bounds_check(&insns, 7).expect("bounds");
    assert_eq!(b.min, 10);
    assert_eq!(b.count, 3);
    assert!(b.signed);
    assert_eq!(b.default_target, Some(DEFAULT));
}

#[test]
fn no_bounds_no_resolve() {
    // Indirect jmp with no preceding cmp/ja pair.
    let insns = vec![
        ins(0x1000, "mov", "rax, qword [rip+0x0]"),
        ins(0x1007, "jmp", "rax"),
    ];
    assert_eq!(find_bounds_check(&insns, 1), None);
    let db = db_with_table(vec![0u8; 64]);
    assert_eq!(resolve_jump_table(&db, &insns, 1, (TEXT, TEXT_END)), None);
}
