//! Library test: a minimal hand-built ELF64 with two FUNC symbols and
//! `.stab`/`.stabstr` sections loads through
//! `decompilation_craft::formats::load`, and the type-carrying STABS
//! (GNU numeric types plus a C-like textual signature) reach the
//! database: prototypes as debug-local markers, typed params/locals in
//! `debug_locals`, and struct/enum/typedef entries in `local_types`.
//!
//! The stab stream encodes, for `check_ptr`:
//!   int:t1=r1;-2147483648;2147483647;   char:t2=r2;0;127;   void:t15=15
//!   Point:T16=s8x:1,0,32;y:2,32,32;;    Color:T22=ered:0,green:3,blue:4,;
//!   PointPtr:t20=*16
//!   check_ptr:F1  ptr:p17=*1  name:p18=*2  cb:p25=*26=f1,1;2,1;;
//!   count:1  fd:r1 (reg 3)  buf:19=ar2;0;15;2  p:16  col:22  label:21=*k2
//! and for `handler` a C-like signature plus C-like locals.

use decompilation_craft::formats::load;

const BASE: u64 = 0x400000;
const FN1: u64 = BASE + 0x1000;
const FN2: u64 = BASE + 0x1010;
const SHOFF: usize = 0x1800;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_section(
    b: &mut [u8],
    idx: usize,
    name: u32,
    shtype: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
) {
    let base = SHOFF + idx * 64;
    put32(b, base, name);
    put32(b, base + 4, shtype);
    put64(b, base + 8, flags);
    put64(b, base + 16, addr);
    put64(b, base + 24, offset);
    put64(b, base + 32, size);
    put32(b, base + 40, link);
    put64(b, base + 48, 8);
    put64(b, base + 56, entsize);
}

const CODE: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

fn build_stab_elf() -> Vec<u8> {
    // (name, n_type, n_desc, n_value)
    let entries: &[(&str, u8, u16, u64)] = &[
        ("test.c", 0x64, 0, 0),
        ("int:t1=r1;-2147483648;2147483647;", 0x80, 0, 0),
        ("char:t2=r2;0;127;", 0x80, 0, 0),
        ("void:t15=15", 0x80, 0, 0),
        ("Point:T16=s8x:1,0,32;y:2,32,32;;", 0x80, 0, 0),
        ("Color:T22=ered:0,green:3,blue:4,;", 0x80, 0, 0),
        ("PointPtr:t20=*16", 0x80, 0, 0),
        ("int:t(0,40)=bs4;0;32", 0x80, 0, 0),
        ("uint:t(1,7)=bu4;0;32;", 0x80, 0, 0),
        ("Shade:T60=ered:0,green:5;", 0x80, 0, 0),
        ("Plain:T61=eALPHA,BETA:7,GAMMA;", 0x80, 0, 0),
        ("Spaced:T63=s8sp:b1;4,0,32;;", 0x80, 0, 0),
        ("Disp:T64=s8fl:bsb1;0;8,0,8;uc:buc1;0;8;;", 0x80, 0, 0),
        ("Coll:T66=s16arr:M2;4;,0,32;txt:n2;6;,32,32;;", 0x80, 0, 0),
        ("check_ptr:F1", 0x24, 0, FN1),
        ("ptr:p17=*1", 0xa0, 0, 8),
        ("name:p18=*2", 0xa0, 0, 16),
        ("cb:p25=*26=f1,1;2,1;;", 0xa0, 0, 24),
        ("count:1", 0x80, 0, u32::MAX as u64 - 11), // -12 as u32
        ("fd:r1", 0x40, 3, 3),
        ("buf:19=ar2;0;15;2", 0x80, 0, 0),
        ("p:16", 0x80, 0, 0),
        ("col:22", 0x80, 0, 0),
        ("label:21=*k2", 0x80, 0, 0),
        ("", 0x24, 0, FN2),
        ("MyInt=int", 0x80, 0, 0),
        ("handler:F1,2;*2,1;1,1;;", 0x24, 0, FN2),
        ("handler2:f1,1;2,1;;", 0x24, 0, FN2),
        (
            "handler:int(int code, char *name, void (*cb)(int))",
            0x24,
            0,
            FN2,
        ),
        ("state:unsigned long", 0x80, 0, 0),
        ("total:MyInt", 0x80, 0, 0),
        ("grid:char [4][5]", 0x80, 0, 0),
        ("pairv:(0,40)", 0x80, 0, 0),
        ("filev:(1,7)", 0x80, 0, 0),
        ("nestedp:*(0,41)=(0,42)=*1", 0x80, 0, 0),
        ("fwdp:(0,43)", 0x80, 0, 0),
        ("Fwd:T(0,43)=s8val:(0,40),0,32;;", 0x80, 0, 0),
        ("ll:-31", 0x80, 0, 0),
        ("ull:-32", 0x80, 0, 0),
        ("sr:-17", 0x80, 0, 0),
        ("wc:-30", 0x80, 0, 0),
        ("dc:-26", 0x80, 0, 0),
        ("i8:-34", 0x80, 0, 0),
        ("Amap:T50=s8val:1,0,32;;", 0x80, 0, 0),
        ("refp:&1", 0x80, 0, 0),
        ("mp:51=*52=@50,1", 0x80, 0, 0),
        ("rmp:&@50,2", 0x80, 0, 0),
        ("Widget:T53=s4val:1,0,32;Draw::54=##1;:ic;2A.;;", 0x80, 0, 0),
        ("methv:55=#53,1,2;", 0x80, 0, 0),
        ("sh:60", 0x80, 0, 0),
        ("pl:61", 0x80, 0, 0),
        ("dyn:E2;2", 0x80, 0, 0),
        ("dyn2:D3;1", 0x80, 0, 0),
        ("noidx:a;0;010;2", 0x80, 0, 0),
        ("hexb:ar1;0;0x1f;2", 0x80, 0, 0),
        ("setv:*S2", 0x80, 0, 0),
        ("strv:n2;6;", 0x80, 0, 0),
        ("rp:int *restrict", 0x80, 0, 0),
        ("rp2:restrict char *", 0x80, 0, 0),
        ("tref:int &", 0x80, 0, 0),
        ("fret:*f1,1;2,1;;", 0x80, 0, 0),
        ("frp:56=f*1,1;2,1;;", 0x80, 0, 0),
        ("parr:*27=ar2;0;3;2", 0x80, 0, 0),
        ("farr:28=ar2;0;2;*26=f1,1;2,1;;", 0x80, 0, 0),
        ("nodep:*44=xsNode:", 0x80, 0, 0),
        ("Node:T45=s8next:*44,0,32;val:1,32,32;;", 0x80, 0, 0),
        ("tv:xsVec<int>::", 0x80, 0, 0),
        ("Seq:T46=s9a:2;b:1;c:47=ar2;0;3;2;;", 0x80, 0, 0),
    ];
    let mut stabstr: Vec<u8> = vec![0];
    let mut stab: Vec<u8> = Vec::new();
    for (name, n_type, n_desc, n_value) in entries {
        let off = if name.is_empty() {
            0
        } else {
            let o = stabstr.len() as u32;
            stabstr.extend_from_slice(name.as_bytes());
            stabstr.push(0);
            o
        };
        stab.extend_from_slice(&off.to_le_bytes());
        stab.push(*n_type);
        stab.push(0);
        stab.extend_from_slice(&n_desc.to_le_bytes());
        stab.extend_from_slice(&(*n_value as u32).to_le_bytes());
    }

    let mut b = vec![0u8; 0x2000];
    // .text at 0x1000: the same 8-byte prologue+ret for both functions.
    b[0x1000..0x1008].copy_from_slice(&CODE);
    b[0x1010..0x1018].copy_from_slice(&CODE);
    // .strtab at 0x300: check_ptr at 1, handler at 11.
    let strs: &[u8] = b"\0check_ptr\0handler\0";
    b[0x300..0x300 + strs.len()].copy_from_slice(strs);
    // .symtab at 0x200: [null, check_ptr (FN1), handler (FN2)].
    for (i, (name_off, value)) in [(1u32, FN1), (11u32, FN2)].iter().enumerate() {
        let base = 0x200 + (i + 1) * 24;
        put32(&mut b, base, *name_off);
        b[base + 4] = 0x12; // GLOBAL FUNC
        put16(&mut b, base + 6, 1); // .text
        put64(&mut b, base + 8, *value);
        put64(&mut b, base + 16, 16);
    }
    // .stabstr at 0x400; .stab follows it (256-byte aligned) so the
    // string table cannot grow into the stab records.
    let stabstr_off = 0x400usize;
    let stab_off = (stabstr_off + stabstr.len() + 0xff) & !0xff;
    b[stabstr_off..stabstr_off + stabstr.len()].copy_from_slice(&stabstr);
    b[stab_off..stab_off + stab.len()].copy_from_slice(&stab);
    // .shstrtab at 0x1100.
    let mut shstr: Vec<u8> = vec![0];
    let mut offs = std::collections::HashMap::new();
    for name in [
        ".text",
        ".symtab",
        ".strtab",
        ".stab",
        ".stabstr",
        ".shstrtab",
    ] {
        offs.insert(name, shstr.len() as u32);
        shstr.extend_from_slice(name.as_bytes());
        shstr.push(0);
    }
    b[0x1100..0x1100 + shstr.len()].copy_from_slice(&shstr);
    put_section(&mut b, 1, offs[".text"], 1, 0x6, FN1, 0x1000, 0x20, 0, 0);
    put_section(&mut b, 2, offs[".symtab"], 2, 0, 0, 0x200, 72, 3, 24);
    put_section(
        &mut b,
        3,
        offs[".strtab"],
        3,
        0,
        0,
        0x300,
        strs.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        4,
        offs[".stab"],
        1,
        0,
        0,
        stab_off as u64,
        stab.len() as u64,
        0,
        12,
    );
    put_section(
        &mut b,
        5,
        offs[".stabstr"],
        3,
        0,
        0,
        stabstr_off as u64,
        stabstr.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        6,
        offs[".shstrtab"],
        3,
        0,
        0,
        0x1100,
        shstr.len() as u64,
        0,
        0,
    );
    // ELF header: ELF64, little-endian, ET_DYN, EM_X86_64, no entry.
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put16(&mut b, 16, 3);
    put16(&mut b, 18, 62);
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64);
    put64(&mut b, 40, SHOFF as u64);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 56, 1);
    put16(&mut b, 58, 64);
    put16(&mut b, 60, 7);
    put16(&mut b, 62, 6);
    // Program header at 64: one PT_LOAD (R+X) mapping the whole file.
    put32(&mut b, 64, 1);
    put32(&mut b, 68, 4 | 1);
    put64(&mut b, 72, 0);
    put64(&mut b, 80, BASE);
    put64(&mut b, 88, BASE);
    put64(&mut b, 96, 0x2000);
    put64(&mut b, 104, 0x2000);
    put64(&mut b, 112, 0x1000);
    b
}

fn joined_locals(db: &decompilation_craft::model::Database, addr: u64) -> String {
    let f = db
        .functions
        .iter()
        .find(|f| f.addr == addr)
        .unwrap_or_else(|| {
            panic!(
                "function at {addr:#x} missing: {:?}",
                db.functions
                    .iter()
                    .map(|f| (f.addr, &f.name))
                    .collect::<Vec<_>>()
            )
        });
    f.debug_locals.join("\n")
}

#[test]
fn stab_types_reach_database() {
    let bytes = build_stab_elf();
    let db = load(&bytes, None).expect("minimal ELF64 should load via formats::load");
    assert_eq!(db.format, "elf");

    let check = joined_locals(&db, FN1);
    for needle in [
        "int check_ptr(int *ptr, char *name",
        "int *ptr",
        "char *name",
        "int (*cb)(char)",
        "int count",
        "int fd@reg3",
        "char buf[16]",
        "struct Point p",
        "enum Color col",
        "const char *label",
    ] {
        assert!(
            check.contains(needle),
            "check_ptr debug_locals missing {needle:?}:\n{check}"
        );
    }

    let handler = joined_locals(&db, FN2);
    for needle in [
        "int handler(int code, char *name, void (*cb)(int))",
        "unsigned long state",
        "MyInt total",
        "char grid[4][5]",
        "int handler(char *, int)",
        "int handler2(char)",
        "int pairv",
        "uint filev",
        "int **nestedp",
        "struct Fwd fwdp",
        "long long ll",
        "unsigned long long ull",
        "short real sr",
        "wchar wc",
        "double complex dc",
        "integer*8 i8",
        "int *refp",
        "int struct Amap::*mp",
        "char struct Amap::*rmp",
        "int methv(char)",
        "enum Shade sh",
        "enum Plain pl",
        "char dyn[]",
        "int dyn2[]",
        "char noidx[11]",
        "char hexb[32]",
        "set of char *setv",
        "char strv[6]",
        "int *restrict rp",
        "restrict char *rp2",
        "int *tref",
        "int (*fret)(char)",
        "int *frp(char)",
        "char (*parr)[4]",
        "int (*farr[3])(char)",
        "struct Node *nodep",
        "struct Vec<int> tv",
    ] {
        assert!(
            handler.contains(needle),
            "handler debug_locals missing {needle:?}:\n{handler}"
        );
    }

    let point = db
        .local_types
        .iter()
        .find(|t| t.name == "struct Point")
        .expect("struct Point LocalType missing");
    assert_eq!(point.size, 8);
    assert_eq!(
        point.fields,
        vec![
            ("int".to_string(), "x".to_string(), 0usize),
            ("char".to_string(), "y".to_string(), 4usize),
        ]
    );
    let color = db
        .local_types
        .iter()
        .find(|t| t.name == "enum Color")
        .expect("enum Color LocalType missing");
    assert!(
        color.fields.iter().any(|(_, n, _)| n == "green=3"),
        "enum Color fields: {:?}",
        color.fields
    );
    let find_type = |name: &str| {
        db.local_types
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| panic!("LocalType {name} missing"))
    };
    let fwd = find_type("struct Fwd").clone();
    assert_eq!(
        fwd.fields,
        vec![("int".to_string(), "val".to_string(), 0usize)]
    );
    let node = find_type("struct Node").clone();
    assert_eq!(
        node.fields[0],
        ("struct Node *".to_string(), "next".to_string(), 0usize)
    );
    let seq = find_type("struct Seq").clone();
    assert_eq!(
        seq.fields.iter().map(|f| f.2).collect::<Vec<_>>(),
        vec![0usize, 1usize, 5usize]
    );
    assert_eq!(find_type("struct Spaced").fields[0].0, "int");
    let disp = find_type("struct Disp").clone();
    assert_eq!(disp.fields[0].0, "bool");
    assert_eq!(disp.fields[1].0, "unsigned char");
    let coll = find_type("struct Coll").clone();
    assert_eq!(coll.fields[0].0, "char [4]");
    assert_eq!(coll.fields[1].0, "char [6]");
    assert_eq!(coll.fields[1].2, 4usize);
    let shade = find_type("enum Shade").clone();
    assert!(
        shade.fields.iter().any(|(_, n, _)| n == "green=5"),
        "enum Shade fields: {:?}",
        shade.fields
    );
    let plain = find_type("enum Plain").clone();
    assert!(
        plain.fields.iter().any(|(_, n, _)| n == "GAMMA=8"),
        "enum Plain fields: {:?}",
        plain.fields
    );
    let widget = find_type("struct Widget").clone();
    for field_name in ["val", "Draw"] {
        assert!(
            widget.fields.iter().any(|(_, n, _)| n == field_name),
            "struct Widget missing field {field_name}: {:?}",
            widget.fields
        );
    }
    for name in ["PointPtr", "MyInt"] {
        assert!(
            db.local_types.iter().any(|t| t.name == name),
            "typedef LocalType {name} missing: {:?}",
            db.local_types.iter().map(|t| &t.name).collect::<Vec<_>>()
        );
    }

    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[STABS]") && m.contains("test.c")),
        "load_messages missing [STABS] summary: {:?}",
        db.load_messages
    );
}
