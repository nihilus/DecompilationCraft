//! Synthetic Pascal/Fortran-ish STABS corpus. No g77, GNU Pascal (GPC) or
//! gfortran is installed here, and gcc 13.3 warns that `-gstabs+` is no longer
//! supported, so these strings are hand-authored against GDB's STABS grammar
//! and GNU Pascal/Fortran negative builtin type numbers, then encoded into a
//! real ELF64 with `.stab`/`.stabstr`. They pin exact stab strings rather than
//! mirroring the parser's own expectations.
//!
//! Proven regressions covered:
//!   - `T<num>=<non-aggregate>` (e.g. `Vec:T7=a5;-15`, `SetOfIdx:T6=S5`,
//!     `NestedPtr:T10=*9`) must not be replaced by `struct <name>`.
//!   - array bounds and set base types referencing a later-defined subrange
//!     (`FwdArr:T20=a21;-15`, `FwdSet:T22=S21` before `Idx2:T21=r1;0;7;`)
//!     must resolve after the whole stab table is read.

use decompilation_craft::formats::load;
use decompilation_craft::symbols::stabs::{self, StabSymbol};

const BASE: u64 = 0x400000;
const FN_MAIN: u64 = BASE + 0x1000;
const FN_OUTER: u64 = BASE + 0x1010;
const FN_INNER: u64 = BASE + 0x1020;
const SHOFF: usize = 0x1800;
const N_SO: u8 = 0x64;
const N_SOL: u8 = 0x84;
const N_FUN: u8 = 0x24;
const N_LSYM: u8 = 0x80;
const N_PSYM: u8 = 0xa0;

#[rustfmt::skip]
const ENTRIES: &[(&str, u8, u16, u64)] = &[
    ("prog.pas", N_SO, 0, 0),
    ("integer:t1=r1;-2147483648;2147483647;", N_LSYM, 0, 0),
    ("real:t2=-18", N_LSYM, 0, 0),
    ("character:t3=-20", N_LSYM, 0, 0),
    ("boolean:t4=-16", N_LSYM, 0, 0),
    ("Idx:T5=r1;1;10;", N_LSYM, 0, 0),
    ("SetOfIdx:T6=S5", N_LSYM, 0, 0),
    ("Vec:T7=a5;-15", N_LSYM, 0, 0),
    ("Grid:T8=a5;7", N_LSYM, 0, 0),
    ("Rec:T9=s16fld1:1,0,32;fld2:2,32,64;fld3:20,96,32;;", N_LSYM, 0, 0),
    ("NestedPtr:T10=*9", N_LSYM, 0, 0),
    ("ShortStr:T12=n2;256;", N_LSYM, 0, 0),
    ("FuncPtr:T13=f1,1;-15,1;;", N_LSYM, 0, 0),
    ("FwdArr:T20=a21;-15", N_LSYM, 0, 0),
    ("FwdSet:T22=S21", N_LSYM, 0, 0),
    ("Idx2:T21=r1;0;7;", N_LSYM, 0, 0),
    ("main:F1", N_FUN, 0, FN_MAIN),
    ("prog.pas", N_SOL, 1, FN_MAIN),
    ("n:1", N_PSYM, 0, 8),
    ("x:2", N_LSYM, 0, 0),
    ("v:7", N_LSYM, 0, 0),
    ("s:6", N_LSYM, 0, 0),
    ("r:9", N_LSYM, 0, 0),
    ("p:10", N_LSYM, 0, 0),
    ("g:8", N_LSYM, 0, 0),
    ("st:12", N_LSYM, 0, 0),
    ("fp:13", N_LSYM, 0, 0),
    ("c:3", N_LSYM, 0, 0),
    ("b:4", N_LSYM, 0, 0),
    ("fa:20", N_LSYM, 0, 0),
    ("fs:22", N_LSYM, 0, 0),
    ("", N_FUN, 0, FN_MAIN + 0x10),
    ("outer:F1", N_FUN, 0, FN_OUTER),
    ("a:-15", N_PSYM, 0, 8),
    ("loc:r1;1;10;", N_LSYM, 0, 0),
    ("slice:ar1;0;9;-18", N_LSYM, 0, 0),
    ("", N_FUN, 0, FN_OUTER + 0x10),
    ("inner:F2", N_FUN, 0x2, FN_INNER),
    ("x:-18", N_PSYM, 0, 8),
    ("count:-15", N_LSYM, 0, 0),
    ("", N_FUN, 0, FN_INNER + 0x10),
    ("", N_SO, 0, 0),
];

fn raw_stabs() -> (Vec<u8>, Vec<u8>) {
    let mut stabstr: Vec<u8> = vec![0];
    let mut stab: Vec<u8> = Vec::new();
    for (name, n_type, n_desc, n_value) in ENTRIES {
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
    (stab, stabstr)
}

fn stab_syms() -> Vec<StabSymbol> {
    let (stab, stabstr) = raw_stabs();
    stabs::parse(&stab, &stabstr)
}

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn build_elf() -> Vec<u8> {
    let (stab, stabstr) = raw_stabs();
    let mut b = vec![0u8; 0x2000];
    let code: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    for addr in [FN_MAIN, FN_OUTER, FN_INNER] {
        let off = (addr - BASE) as usize;
        b[off..off + 8].copy_from_slice(&code);
    }
    let strs: &[u8] = b"\0main\0outer\0inner\0";
    b[0x300..0x300 + strs.len()].copy_from_slice(strs);
    for (i, (name_off, value, size)) in
        [(1u32, FN_MAIN, 10u64), (6, FN_OUTER, 5), (12, FN_INNER, 5)]
            .iter()
            .enumerate()
    {
        let base = 0x200 + (i + 1) * 24;
        put32(&mut b, base, *name_off);
        b[base + 4] = 0x12;
        put16(&mut b, base + 6, 1);
        put64(&mut b, base + 8, *value);
        put64(&mut b, base + 16, *size);
    }
    let stabstr_off = 0x400usize;
    let stab_off = (stabstr_off + stabstr.len() + 0xff) & !0xff;
    b[stabstr_off..stabstr_off + stabstr.len()].copy_from_slice(&stabstr);
    b[stab_off..stab_off + stab.len()].copy_from_slice(&stab);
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
    let mut sh = |idx: usize,
                  name: &str,
                  shtype: u32,
                  flags: u64,
                  addr: u64,
                  offset: u64,
                  size: u64,
                  link: u32,
                  entsize: u64| {
        let base = SHOFF + idx * 64;
        put32(&mut b, base, offs[name]);
        put32(&mut b, base + 4, shtype);
        put64(&mut b, base + 8, flags);
        put64(&mut b, base + 16, addr);
        put64(&mut b, base + 24, offset);
        put64(&mut b, base + 32, size);
        put32(&mut b, base + 40, link);
        put64(&mut b, base + 48, 8);
        put64(&mut b, base + 56, entsize);
    };
    sh(1, ".text", 1, 0x6, FN_MAIN, 0x1000, 0x30, 0, 0);
    sh(2, ".symtab", 2, 0, 0, 0x200, 96, 3, 24);
    sh(3, ".strtab", 3, 0, 0, 0x300, strs.len() as u64, 0, 0);
    sh(
        4,
        ".stab",
        1,
        0,
        0,
        stab_off as u64,
        stab.len() as u64,
        0,
        12,
    );
    sh(
        5,
        ".stabstr",
        3,
        0,
        0,
        stabstr_off as u64,
        stabstr.len() as u64,
        0,
        0,
    );
    sh(6, ".shstrtab", 3, 0, 0, 0x1100, shstr.len() as u64, 0, 0);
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
    put32(&mut b, 64, 1);
    put32(&mut b, 68, 5);
    put64(&mut b, 72, 0);
    put64(&mut b, 80, BASE);
    put64(&mut b, 88, BASE);
    put64(&mut b, 96, 0x2000);
    put64(&mut b, 104, 0x2000);
    put64(&mut b, 112, 0x1000);
    b
}

#[test]
fn pascal_stabs_types_and_forward_refs() {
    let a = stabs::analyze(&stab_syms());
    assert_eq!(a.type_count, 15);
    assert_eq!(a.source_files, vec!["prog.pas"]);
    assert_eq!(a.functions.len(), 3);

    let func = |addr: u64| {
        a.functions
            .iter()
            .find(|f| f.addr == addr)
            .unwrap_or_else(|| panic!("function at {addr:#x} missing"))
    };
    let main = func(FN_MAIN);
    assert_eq!(main.name, "main");
    assert_eq!(main.prototype, "integer main(integer n)");
    for needle in [
        "integer n",
        "real x",
        "integer v[10]",
        "set of integer s",
        "struct Rec r",
        "struct Rec *p",
        "integer g[10][10]",
        "real st[256]",
        "integer fp(integer)",
        "character c",
        "boolean b",
        "integer fa[8]",
        "set of integer fs",
    ] {
        assert!(
            main.locals.iter().any(|l| l == needle),
            "main locals missing {needle:?}: {:?}",
            main.locals
        );
    }
    let outer = func(FN_OUTER);
    assert_eq!(outer.name, "outer");
    assert_eq!(outer.prototype, "integer outer(integer a)");
    assert!(outer.locals.iter().any(|l| l == "integer loc"));
    assert!(outer.locals.iter().any(|l| l == "real slice[10]"));
    let inner = func(FN_INNER);
    assert_eq!(inner.name, "inner");
    assert_eq!(inner.prototype, "real inner(real x)");
    assert!(inner.locals.iter().any(|l| l == "integer count"));

    let rec = a
        .aggregates
        .iter()
        .find(|t| t.name == "struct Rec")
        .expect("struct Rec missing");
    assert_eq!(rec.size, 16);
    assert_eq!(
        rec.fields,
        vec![
            ("integer".to_string(), "fld1".to_string(), 0usize),
            ("real".to_string(), "fld2".to_string(), 4usize),
            ("integer [8]".to_string(), "fld3".to_string(), 12usize),
        ]
    );
}

#[test]
fn pascal_stabs_reach_database() {
    let db = load(&build_elf(), None).expect("ELF64 with .stab/.stabstr loads");
    assert_eq!(db.functions.len(), 3);
    assert!(
        db.load_messages.iter().any(|m| {
            m.contains("[STABS] 42 symbols, 3 functions")
                && m.contains("3 prototypes, 18 typed locals")
                && m.contains("prog.pas")
        }),
        "load_messages missing [STABS] summary: {:?}",
        db.load_messages
    );
    let main = db
        .functions
        .iter()
        .find(|f| f.addr == FN_MAIN)
        .expect("main missing");
    for needle in [
        "[STABS] integer main(integer n)",
        "integer v[10]",
        "set of integer s",
        "struct Rec *p",
        "integer fa[8]",
        "set of integer fs",
    ] {
        assert!(
            main.debug_locals.iter().any(|l| l == needle),
            "main debug_locals missing {needle:?}: {:?}",
            main.debug_locals
        );
    }
    let rec = db
        .local_types
        .iter()
        .find(|t| t.name == "struct Rec")
        .expect("struct Rec LocalType missing");
    assert_eq!(rec.size, 16);
    assert_eq!(
        rec.fields[2],
        ("integer [8]".to_string(), "fld3".to_string(), 12)
    );
}
