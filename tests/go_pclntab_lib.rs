//! Synthetic `runtime.pclntab` tests for `src/formats/go_pclntab.rs`.
//!
//! The module is pulled in with `#[path]` instead of
//! `decompilation_craft::formats::go_pclntab` on purpose: the
//! parser is std-only and self-contained, and this keeps the
//! test compiling (and runnable with a bare
//! `rustc --test` on a copy with an absolute path) before the
//! module is registered in `src/formats/mod.rs`. Once it is
//! registered, this import can become the usual crate path.
//!
//! Builders hand-lay-out the tables (offsets in the comments),
//! mirroring `debug/gosym/pclntab.go`'s `parsePclnTab`:
//! `(2*nfunc+1)` functab fields, the last functab PC ending the
//! final function.

#[path = "../src/formats/go_pclntab.rs"]
mod go_pclntab;

use go_pclntab::{find_pclntab, parse_pclntab};

fn put_u32(buf: &mut [u8], off: usize, v: u32, be: bool) {
    let bytes = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    buf[off..off + 4].copy_from_slice(&bytes);
}

fn put_u64(buf: &mut [u8], off: usize, v: u64, be: bool) {
    let bytes = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    buf[off..off + 8].copy_from_slice(&bytes);
}

fn put_word(buf: &mut [u8], off: usize, v: u64, ptr_size: usize, be: bool) {
    if ptr_size == 4 {
        put_u32(buf, off, v as u32, be);
    } else {
        put_u64(buf, off, v, be);
    }
}

/// Go 1.20+ (magic 0xFFFFFFF1), 64-bit, three functions.
/// Layout:
///
/// ```text
/// [0,72)     pcHeader: magic, pad, minLC=1, ptrSize=8,
///            words: nfunc=3, nfiles=1, textStart=0x401000,
///            funcnameOffset, cuOffset, filetabOffset,
///            pctabOffset, pclnOffset
/// [72,112)   funcnametab: "main.main\0" (nameOff 0),
///            "runtime.printlock\0" (nameOff 10),
///            "main.helper\0" (nameOff 28)
/// [112,116)  cutab (one u32, unused by the parser)
/// [116,124)  filetab (unused)
/// [124,128)  pctab (unused)
/// [128,156)  functab at pclnOffset=128: (2*3+1) u32 fields
///            (entryoff, funcoff) x3, then the end PC 0x90:
///            (0x00,28) (0x20,72) (0x50,116) (0x90,0)
/// [156,288)  three 44-byte _func records at pclnOffset+funcoff:
///            entryOff u32, nameOff i32, 36 zero bytes
/// ```
fn build_go120(be: bool) -> Vec<u8> {
    let mut b = vec![0u8; 72];
    let funcname_off = b.len();
    b.extend_from_slice(b"main.main\0runtime.printlock\0main.helper\0");
    let cu_off = b.len();
    b.extend_from_slice(&[0u8; 4]);
    let file_off = b.len();
    b.extend_from_slice(&[0u8; 8]);
    let pctab_off = b.len();
    b.extend_from_slice(&[0u8; 4]);
    let pcln_off = b.len();
    assert_eq!(
        (funcname_off, cu_off, file_off, pctab_off, pcln_off),
        (72, 112, 116, 124, 128)
    );

    let entryoffs = [0u32, 0x20, 0x50];
    let nameoffs = [0i32, 10, 28];
    // functab: 7 u32 fields at pcln_off.
    b.extend_from_slice(&[0u8; 28]);
    for (i, &entryoff) in entryoffs.iter().enumerate() {
        put_u32(&mut b, pcln_off + 8 * i, entryoff, be);
        put_u32(&mut b, pcln_off + 8 * i + 4, (28 + 44 * i) as u32, be);
    }
    put_u32(&mut b, pcln_off + 24, 0x90, be); // trailing end PC (no funcoff follows)
    // _func records (44 bytes each; only entryOff/nameOff set).
    for i in 0..3 {
        let at = pcln_off + 28 + 44 * i;
        b.extend_from_slice(&[0u8; 44]);
        put_u32(&mut b, at, entryoffs[i], be);
        put_u32(&mut b, at + 4, nameoffs[i] as u32, be);
    }
    assert_eq!(b.len(), 288);

    if be {
        b[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xF1]);
    } else {
        b[0..4].copy_from_slice(&[0xF1, 0xFF, 0xFF, 0xFF]);
    }
    b[6] = 1; // minLC
    b[7] = 8; // ptrSize
    let words = [
        3u64,
        1,
        0x401000,
        funcname_off as u64,
        cu_off as u64,
        file_off as u64,
        pctab_off as u64,
        pcln_off as u64,
    ];
    for (i, &w) in words.iter().enumerate() {
        put_word(&mut b, 8 + 8 * i, w, 8, be);
    }
    b
}

/// Go 1.16/1.17 (magic 0xFFFFFFFA), 64-bit, two functions.
/// Header is 64 bytes (no textStart); functab fields and
/// `_func.entry` are pointer-sized absolute PCs:
///
/// ```text
/// [0,64)     pcHeader words: nfunc=2, nfiles=1, funcname=64,
///            cu=86, file=90, pctab=98, pcln=102
/// [64,86)    funcnametab: "main.main\0" (0), "main.helper\0" (10)
/// [86,102)   cutab/filetab/pctab (unused)
/// [102,142)  functab at pclnOffset=102: (2*2+1) u64 fields:
///            (0x401000,40) (0x401040,88) (0x401080,0 trailing)
/// [142,238)  two 48-byte _func records (entry u64 at +0,
///            nameOff i32 at +8, rest zero), funcoff relative
///            to pclnOffset
/// ```
fn build_go116() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    let funcname_off = b.len();
    b.extend_from_slice(b"main.main\0main.helper\0");
    let cu_off = b.len();
    b.extend_from_slice(&[0u8; 4]);
    let file_off = b.len();
    b.extend_from_slice(&[0u8; 8]);
    let pctab_off = b.len();
    b.extend_from_slice(&[0u8; 4]);
    let pcln_off = b.len();
    assert_eq!(
        (funcname_off, cu_off, file_off, pctab_off, pcln_off),
        (64, 86, 90, 98, 102)
    );

    let entries = [0x401000u64, 0x401040];
    let nameoffs = [0i32, 10];
    b.extend_from_slice(&[0u8; 40]);
    for (i, &entry) in entries.iter().enumerate() {
        put_u64(&mut b, pcln_off + 16 * i, entry, false);
        put_u64(&mut b, pcln_off + 16 * i + 8, (40 + 48 * i) as u64, false);
    }
    put_u64(&mut b, pcln_off + 32, 0x401080, false); // trailing end PC
    for i in 0..2 {
        let at = pcln_off + 40 + 48 * i;
        b.extend_from_slice(&[0u8; 48]);
        put_u64(&mut b, at, entries[i], false);
        put_u32(&mut b, at + 8, nameoffs[i] as u32, false);
    }
    assert_eq!(b.len(), 238);

    b[0..4].copy_from_slice(&[0xFA, 0xFF, 0xFF, 0xFF]);
    b[6] = 1;
    b[7] = 8;
    let words = [
        2u64,
        1,
        funcname_off as u64,
        cu_off as u64,
        file_off as u64,
        pctab_off as u64,
        pcln_off as u64,
    ];
    for (i, &w) in words.iter().enumerate() {
        put_word(&mut b, 8 + 8 * i, w, 8, false);
    }
    b
}

/// Go 1.2 (magic 0xFFFFFFFB), 64-bit, two functions. No
/// sub-table offsets in the header: the functab follows it
/// immediately, funcoffs and name offsets are relative to the
/// start of the whole table.
///
/// ```text
/// [0,16)     pcHeader: magic, minLC=1, ptrSize=8, nfunc=2
/// [16,56)    functab: (2*2+1) u64 fields:
///            (0x401000,56) (0x401030,104) (0x401070,0 trailing)
/// [56,152)   two 48-byte _func records (entry u64, nameOff@+8)
/// [152,174)  names: "main.main\0" (nameOff 152),
///            "main.helper\0" (nameOff 162)
/// ```
fn build_go12() -> Vec<u8> {
    let mut b = vec![0u8; 16];
    b[0..4].copy_from_slice(&[0xFB, 0xFF, 0xFF, 0xFF]);
    b[6] = 1;
    b[7] = 8;
    put_word(&mut b, 8, 2, 8, false);

    let entries = [0x401000u64, 0x401030];
    let nameoffs = [152i32, 162];
    b.extend_from_slice(&[0u8; 40]);
    for (i, &entry) in entries.iter().enumerate() {
        put_u64(&mut b, 16 + 16 * i, entry, false);
        put_u64(&mut b, 16 + 16 * i + 8, (56 + 48 * i) as u64, false);
    }
    put_u64(&mut b, 48, 0x401070, false); // trailing end PC

    for i in 0..2 {
        let at = 56 + 48 * i;
        b.extend_from_slice(&[0u8; 48]);
        put_u64(&mut b, at, entries[i], false);
        put_u32(&mut b, at + 8, nameoffs[i] as u32, false);
    }
    assert_eq!(b.len(), 152);
    b.extend_from_slice(b"main.main\0main.helper\0");
    assert_eq!(b.len(), 174);
    b
}

#[test]
fn parses_go120_three_functions() {
    let funcs = parse_pclntab(&build_go120(false)).unwrap();
    assert_eq!(funcs.len(), 3);
    assert_eq!(funcs[0].name, "main.main");
    assert_eq!((funcs[0].start, funcs[0].end), (0x401000, 0x401020));
    assert_eq!(funcs[1].name, "runtime.printlock");
    assert_eq!((funcs[1].start, funcs[1].end), (0x401020, 0x401050));
    assert_eq!(funcs[2].name, "main.helper");
    assert_eq!((funcs[2].start, funcs[2].end), (0x401050, 0x401090));
}

#[test]
fn parses_go120_big_endian() {
    let funcs = parse_pclntab(&build_go120(true)).unwrap();
    assert_eq!(funcs.len(), 3);
    assert_eq!(funcs[1].name, "runtime.printlock");
    assert_eq!((funcs[0].start, funcs[2].end), (0x401000, 0x401090));
}

#[test]
fn parses_go116_legacy_functab() {
    let funcs = parse_pclntab(&build_go116()).unwrap();
    assert_eq!(funcs.len(), 2);
    assert_eq!(funcs[0].name, "main.main");
    assert_eq!((funcs[0].start, funcs[0].end), (0x401000, 0x401040));
    assert_eq!(funcs[1].name, "main.helper");
    assert_eq!((funcs[1].start, funcs[1].end), (0x401040, 0x401080));
}

#[test]
fn parses_go12_legacy_functab() {
    let funcs = parse_pclntab(&build_go12()).unwrap();
    assert_eq!(funcs.len(), 2);
    assert_eq!(funcs[0].name, "main.main");
    assert_eq!((funcs[0].start, funcs[0].end), (0x401000, 0x401030));
    assert_eq!(funcs[1].name, "main.helper");
    assert_eq!((funcs[1].start, funcs[1].end), (0x401030, 0x401070));
}

#[test]
fn rejects_bad_magic_and_header_bytes() {
    let mut b = build_go120(false);
    b[0] = 0xF2; // not a known magic
    let err = parse_pclntab(&b).unwrap_err();
    assert!(err.contains("magic"), "{err}");

    let mut b = build_go120(false);
    b[6] = 3; // minLC must be 1, 2 or 4
    let err = parse_pclntab(&b).unwrap_err();
    assert!(err.contains("minLC"), "{err}");

    let mut b = build_go120(false);
    b[7] = 2; // ptrSize must be 4 or 8
    let err = parse_pclntab(&b).unwrap_err();
    assert!(err.contains("ptrSize"), "{err}");
}

#[test]
fn rejects_truncated_tables() {
    let full = build_go120(false);
    // Header truncated.
    assert!(parse_pclntab(&full[..20]).is_err());
    // Functab truncated (needs up to offset 156).
    assert!(parse_pclntab(&full[..140]).is_err());
    // Last _func / name area truncated.
    assert!(parse_pclntab(&full[..200]).is_err());
    // Empty input.
    assert!(parse_pclntab(&[]).is_err());
}

#[test]
fn scanner_finds_table_at_16_byte_alignment() {
    let table = build_go120(false);
    let mut image = vec![0u8; 4096 + table.len()];
    image[4096..4096 + table.len()].copy_from_slice(&table);

    let funcs = find_pclntab(&image, true).unwrap();
    assert_eq!(funcs.len(), 3);
    assert_eq!(funcs[0].name, "main.main");

    // Wrong pointer size requested: the candidate is skipped.
    assert!(find_pclntab(&image, false).is_err());

    // No pcHeader anywhere.
    assert!(find_pclntab(&[0u8; 1024], true).is_err());
}

#[test]
fn scanner_skips_false_magic_candidate() {
    // A 16-aligned magic whose header then fails validation
    // (minLC=9) must not stop the scan reaching the real table.
    let table = build_go120(false);
    let mut image = vec![0u8; 4096 + table.len()];
    image[0..4].copy_from_slice(&[0xF1, 0xFF, 0xFF, 0xFF]);
    image[6] = 9;
    image[7] = 8;
    image[4096..4096 + table.len()].copy_from_slice(&table);

    let funcs = find_pclntab(&image, true).unwrap();
    assert_eq!(funcs.len(), 3);
    assert_eq!(funcs[2].name, "main.helper");
}
