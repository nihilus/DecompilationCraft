//! Library tests for the symbol parsers in `src/symbols/`, exercised
//! through the public `decompilation_craft::symbols::*` API.

use decompilation_craft::symbols::demangle::{ada, demangle, swift_type_name};
use decompilation_craft::symbols::dwarf::{decode_location, decode_location_sized};
use decompilation_craft::symbols::{dwarf, pdb};

// DWARF (`src/symbols/dwarf.rs`).

#[test]
fn empty_sections_error_cleanly() {
    let db = decompilation_craft::model::Database::new("t", "x86-64");
    assert!(dwarf::parse(&db).is_err());
}

#[test]
fn decode_location_simple_expressions() {
    // DW_OP_fbreg (0x91) + SLEB128 offsets.
    assert_eq!(decode_location(&[0x91, 0x68]).as_deref(), Some("fbreg-24"));
    assert_eq!(decode_location(&[0x91, 0x10]).as_deref(), Some("fbreg+16"));
    assert_eq!(
        decode_location(&[0x91, 0x9c, 0x7f]).as_deref(),
        Some("fbreg-100")
    );
    // DW_OP_reg0..31 (0x50..=0x6f).
    assert_eq!(decode_location(&[0x50]).as_deref(), Some("reg0"));
    assert_eq!(decode_location(&[0x53]).as_deref(), Some("reg3"));
    assert_eq!(decode_location(&[0x6f]).as_deref(), Some("reg31"));
    // DW_OP_plus_uconst (0x23) chain after a register.
    assert_eq!(
        decode_location(&[0x53, 0x23, 0x08]).as_deref(),
        Some("reg3+8")
    );
    assert_eq!(
        decode_location(&[0x53, 0x23, 0x08, 0x23, 0x04]).as_deref(),
        Some("reg3+8+4")
    );
    // DW_OP_breg0..31 (0x70..=0x8f) + SLEB128 offsets.
    assert_eq!(decode_location(&[0x76, 0x08]).as_deref(), Some("breg6+8"));
    assert_eq!(decode_location(&[0x76, 0x78]).as_deref(), Some("breg6-8"));
    assert_eq!(decode_location(&[0x70, 0x00]).as_deref(), Some("breg0+0"));
    // DW_OP_addr (0x03), 8-byte and 4-byte (trailing) operands.
    assert_eq!(
        decode_location(&[0x03, 0x00, 0x10, 0x40, 0, 0, 0, 0, 0]).as_deref(),
        Some("addr 0x401000")
    );
    assert_eq!(
        decode_location(&[0x03, 0x00, 0x10, 0x40, 0]).as_deref(),
        Some("addr 0x401000")
    );
    // The parser's CU-sized form: 4-byte addr then a plus_uconst.
    assert_eq!(
        decode_location_sized(&[0x03, 0x00, 0x10, 0x40, 0x00, 0x23, 0x08], 4).as_deref(),
        Some("addr 0x401000+8")
    );
}

#[test]
fn decode_location_rejects_unsupported() {
    assert_eq!(decode_location(&[]), None);
    assert_eq!(decode_location(&[0x91]), None); // truncated SLEB128
    assert_eq!(decode_location(&[0x76]), None); // truncated breg offset
    assert_eq!(decode_location(&[0x03]), None); // truncated addr
    assert_eq!(decode_location(&[0x23, 0x08]), None); // plus_uconst first
    assert_eq!(decode_location(&[0x50, 0x06]).as_deref(), Some("reg0*")); // DW_OP_deref
    assert_eq!(decode_location(&[0x53, 0x23]), None); // truncated ULEB128
}

fn debuglink_section(name: &str, crc: u32) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.push(0);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v.extend_from_slice(&crc.to_le_bytes());
    v
}

#[test]
fn crc32_ieee_known_vectors() {
    assert_eq!(dwarf::crc32_ieee(b""), 0);
    assert_eq!(dwarf::crc32_ieee(b"123456789"), 0xcbf4_3926);
    assert_eq!(dwarf::crc32_ieee(b"hello.debug"), 0x6192_2611);
}

#[test]
fn parse_debuglink_synthetic_and_truncated() {
    // "hello.debug\0" is 12 bytes: already 4-aligned, no padding.
    assert_eq!(
        dwarf::parse_debuglink(&debuglink_section("hello.debug", 0xa793_03ed)).unwrap(),
        ("hello.debug".to_string(), 0xa793_03ed)
    );
    // "ab\0" is 3 bytes: one padding byte before the CRC.
    assert_eq!(
        dwarf::parse_debuglink(&debuglink_section("ab", 0x0102_0304)).unwrap(),
        ("ab".to_string(), 0x0102_0304)
    );
    assert!(dwarf::parse_debuglink(b"no-nul-here").is_err());
    assert!(dwarf::parse_debuglink(&[0]).is_err()); // empty file name
    assert!(dwarf::parse_debuglink(b"ab\0\x00\x01").is_err()); // truncated CRC
    assert!(dwarf::parse_debuglink(&[]).is_err());
}

fn debugaltlink_section(name: &str, build_id: &[u8]) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(build_id);
    v
}

#[test]
fn parse_debugaltlink_synthetic_and_truncated() {
    let id: Vec<u8> = (0u8..20).collect();
    assert_eq!(
        dwarf::parse_debugaltlink(&debugaltlink_section("alt.debug", &id)).unwrap(),
        ("alt.debug".to_string(), id.clone())
    );
    // No padding: a short name is followed immediately by the build-id.
    assert_eq!(
        dwarf::parse_debugaltlink(&debugaltlink_section("ab", &id)).unwrap(),
        ("ab".to_string(), id)
    );
    assert!(dwarf::parse_debugaltlink(b"no-nul-here").is_err());
    assert!(dwarf::parse_debugaltlink(&[0]).is_err()); // empty file name
    assert!(dwarf::parse_debugaltlink(b"alt.debug\0").is_err()); // no build-id
    // 19 bytes is below the 20-byte (SHA-1) build-id floor.
    assert!(dwarf::parse_debugaltlink(&debugaltlink_section("alt.debug", &[0u8; 19])).is_err());
}

#[test]
fn crc32_debug_bytes_zeroes_the_field() {
    let mut bytes = b"some debug file bytes".to_vec();
    let pos = 10usize;
    bytes[pos..pos + 4].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    let mut zeroed = bytes.clone();
    zeroed[pos..pos + 4].copy_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        dwarf::crc32_debug_bytes(&bytes, Some(pos)),
        dwarf::crc32_ieee(&zeroed)
    );
    assert_eq!(
        dwarf::crc32_debug_bytes(&bytes, None),
        dwarf::crc32_ieee(&bytes)
    );
    // Out-of-range positions fall back to the plain CRC.
    assert_eq!(
        dwarf::crc32_debug_bytes(&bytes, Some(bytes.len() - 2)),
        dwarf::crc32_ieee(&bytes)
    );
}

#[test]
fn debug_file_candidates_search_order() {
    let main = std::path::Path::new("/tmp/main/hello");
    let got = dwarf::debug_file_candidates(main, "hello.debug", Some("66C67AE935C3"));
    let expected = vec![
        std::path::PathBuf::from("/tmp/main/hello.debug"),
        std::path::PathBuf::from("/tmp/main/.debug/hello.debug"),
        std::path::PathBuf::from("/usr/lib/debug/tmp/main/hello.debug"),
        std::path::PathBuf::from("/usr/lib/debug/.build-id/66/c67ae935c3.debug"),
    ];
    assert_eq!(got, expected);
    // No build-id: no .build-id candidate.
    assert_eq!(
        dwarf::debug_file_candidates(main, "hello.debug", None).len(),
        3
    );
    // An absolute link name is only itself (build-id aside).
    let got = dwarf::debug_file_candidates(main, "/elsewhere/x.debug", None);
    assert_eq!(got, vec![std::path::PathBuf::from("/elsewhere/x.debug")]);
}

#[test]
fn build_id_from_db_reads_loader_message() {
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    assert_eq!(dwarf::build_id_from_db(&db), None);
    db.load_messages.push("[build-id] not-hex!".to_string());
    db.load_messages.push("[build-id] 66C67AE935".to_string());
    assert_eq!(dwarf::build_id_from_db(&db).as_deref(), Some("66c67ae935"));
}

// PDB (`src/symbols/pdb.rs`).

/// Build a minimal MSF: page0 superblock, page1 directory block
/// (page numbers of the directory stream), then stream pages and
/// the directory stream pages. Page size 512.
fn build_msf() -> Vec<u8> {
    let page_size = 512usize;
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 5];
    // Stream 0: PDB info placeholder.
    streams[0] = vec![0u8; 32];
    // Stream 3: DBI. Header 64 + one ModInfo (name "main.obj").
    let mut dbi = vec![0u8; 64];
    dbi[0..4].copy_from_slice(&7u32.to_le_bytes()); // version-ish
    dbi[16..18].copy_from_slice(&4u16.to_le_bytes()); // PublicStreamIndex = 4
    let mut modinfo = vec![0u8; 64];
    modinfo[36..40].copy_from_slice(&4u32.to_le_bytes()); // SymByteSize
    modinfo.extend_from_slice(b"main.obj\0");
    modinfo.extend_from_slice(b"main.obj\0");
    while modinfo.len() % 4 != 0 {
        modinfo.push(0);
    }
    dbi[24..28].copy_from_slice(&(modinfo.len() as u32).to_le_bytes());
    dbi.extend_from_slice(&modinfo);
    streams[3] = dbi;
    // Stream 4: GSI with one S_PUB32 "helper" at offset 0x1234 seg 1.
    let mut gsi = Vec::new();
    gsi.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    gsi.extend_from_slice(&0xeffe_0000u32.to_le_bytes());
    gsi.extend_from_slice(&8u32.to_le_bytes()); // hr_size: one record
    gsi.extend_from_slice(&0x1000u32.to_le_bytes()); // num_buckets-ish
    gsi.extend_from_slice(&0u32.to_le_bytes()); // hash record offset
    gsi.extend_from_slice(&1u32.to_le_bytes()); // hash record cref
    gsi.extend_from_slice(&vec![0u8; 128 * 4]); // bitmap, all clear
    // no heads (bitmap empty)
    let mut rec = Vec::new();
    rec.extend_from_slice(&0x110eu16.to_le_bytes()); // S_PUB32
    rec.extend_from_slice(&0u32.to_le_bytes()); // flags
    rec.extend_from_slice(&0x1234u32.to_le_bytes()); // offset
    rec.extend_from_slice(&1u16.to_le_bytes()); // segment
    rec.extend_from_slice(b"helper\0");
    gsi.extend_from_slice(&(rec.len() as u16).to_le_bytes());
    gsi.extend_from_slice(&rec);
    streams[4] = gsi;

    // Directory: stream count, sizes, page numbers.
    let mut dir: Vec<u8> = Vec::new();
    dir.extend_from_slice(&(streams.len() as u32).to_le_bytes());
    for s in &streams {
        dir.extend_from_slice(&(s.len() as u32).to_le_bytes());
    }
    let mut stream_pages: Vec<Vec<usize>> = Vec::new();
    let mut next_page = 2usize;
    for s in &streams {
        let npages = s.len().div_ceil(page_size);
        let mut pages = Vec::new();
        for _ in 0..npages {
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
    // Directory-stream pages follow the stream pages; the directory
    // block at page 1 lists their page numbers.
    let mut dir_pages: Vec<usize> = Vec::new();
    for _ in 0..dir.len().div_ceil(page_size) {
        dir_pages.push(next_page);
        next_page += 1;
    }
    let npages_total = next_page;
    let mut file = vec![0u8; npages_total * page_size];
    file[..pdb::MSF_MAGIC.len()].copy_from_slice(pdb::MSF_MAGIC);
    file[32..36].copy_from_slice(&(page_size as u32).to_le_bytes());
    file[40..44].copy_from_slice(&(npages_total as u32).to_le_bytes());
    file[44..48].copy_from_slice(&(dir.len() as u32).to_le_bytes());
    file[52..56].copy_from_slice(&1u32.to_le_bytes()); // dir_page = 1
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

#[test]
fn parses_synthetic_msf() {
    let bytes = build_msf();
    let info = pdb::parse(&bytes).expect("parse msf");
    assert_eq!(info.streams.len(), 5);
    assert!(
        info.modules.contains(&"main.obj".to_string()),
        "{:?}",
        info.modules
    );
    assert!(
        info.publics
            .iter()
            .any(|(n, a)| n == "helper" && *a == 0x1234),
        "{:?}",
        info.publics
    );
}

#[test]
fn rejects_garbage() {
    assert!(pdb::parse(b"nope").is_err());
}

// Demangle (`src/symbols/demangle/`).

#[test]
fn itanium_basics() {
    assert_eq!(demangle("_Z3foov"), "foo()");
    assert_eq!(demangle("_Z3fooic"), "foo(int, char)");
    assert_eq!(demangle("_ZN3Foo3barEi"), "Foo::bar(int)");
    assert_eq!(demangle("_Z3fooPc"), "foo(char*)");
    assert_eq!(demangle("plain_name"), "plain_name");
}

#[test]
fn msvc_basics() {
    assert_eq!(demangle("?foo@@YAXH@Z"), "void __cdecl foo(int)");
    assert_eq!(
        demangle("?bar@@YAHPEAH@Z"),
        "int __cdecl bar(int * __ptr64)"
    );
}

#[test]
fn rust_v0_basic() {
    // _RNvC6mycrate4main => mycrate::main
    let d = demangle("_RNvC6mycrate4main");
    assert!(d.contains("mycrate") && d.contains("main"), "{d}");
    // _RNvNtCs... crate path is harder; but basic nested value should work
    let d = demangle("_RNvNtC3std2io5write");
    assert!(
        d.contains("std") && d.contains("io") && d.contains("write"),
        "{d}"
    );
}

#[test]
fn swift_minimal_identifier_path() {
    assert_eq!(demangle("$s6Module7MyClassC3fooyyF"), "Module.MyClass.foo");
    assert_eq!(demangle("_$s6Module7MyClassC3fooyyF"), "Module.MyClass.foo");
    assert_eq!(
        demangle("$s4main5OuterV5InnerC3runyyF"),
        "main.Outer.Inner.run"
    );
    assert_eq!(demangle("$s6Module7MyClassC"), "Module.MyClass");
    assert_eq!(swift_type_name("Si"), Some("Int".to_string()));
    assert_eq!(swift_type_name("SS"), Some("String".to_string()));
    assert_eq!(
        swift_type_name("6Module7MyClassC"),
        Some("Module.MyClass".to_string())
    );
    assert_eq!(swift_type_name("SqySiG"), None);
    for bad in [
        "$s",
        "$s0",
        "$s99Foo",
        "$s6Module7",
        "$s6Module7MyClassC3foo",
        "$s6Module7MyClassC3fooyy",
        "$s6Module7MyClassC3fooyyFX",
        "$s6Module7MyClassC3foo$$F",
        "$s6Module7MyClassC3fooyyFextra",
    ] {
        assert_eq!(demangle(bad), bad, "{bad}");
    }
}

#[test]
fn ada_gnat_basics() {
    assert_eq!(
        ada("ada__text_io__put__2"),
        Some("Ada.Text_IO.Put".to_string())
    );
    assert_eq!(demangle("ada__text_io__put__2"), "Ada.Text_IO.Put");
    assert_eq!(demangle("_ada__text_io__put__2"), "Ada.Text_IO.Put");
    assert_eq!(
        demangle("system__os_constants__path_max__0"),
        "System.OS_Constants.Path_Max"
    );
    assert_eq!(demangle("ada__foo"), "Ada.Foo");
    assert_eq!(demangle("my_pkg__sub__proc__2"), "My_Pkg.Sub.Proc");
    // ada() is the explicit converter; demangle() is stricter.
    assert_eq!(ada("foo__bar"), Some("Foo.Bar".to_string()));
    assert_eq!(demangle("foo__bar"), "foo__bar");
    assert_eq!(demangle("__libc_start_main"), "__libc_start_main");
    assert_eq!(ada("__libc_start_main"), None);
    assert_eq!(ada("ada__2"), None);
    assert_eq!(ada("Ada__Text_IO__Put"), None);
    assert_eq!(demangle("plain_name"), "plain_name");
}

#[test]
fn go_symbol_basic() {
    assert_eq!(demangle("main.main"), "main.main");
    assert_eq!(demangle("runtime.mallocgc"), "runtime.mallocgc");
    let d = demangle("type..eq.[2]string");
    assert!(!d.contains(".."), "{d}");
    assert!(d.contains("type"), "{d}");
}

// STABS (`src/symbols/stabs.rs`).

fn stab_sym(
    name: &str,
    n_type: u8,
    n_desc: u16,
    n_value: u64,
) -> decompilation_craft::symbols::stabs::StabSymbol {
    decompilation_craft::symbols::stabs::StabSymbol {
        name: name.to_string(),
        n_type,
        n_other: 0,
        n_desc,
        n_value,
    }
}

#[test]
fn gnu_types_render_prototype_and_locals() {
    let stabs = vec![
        stab_sym("f.c", 0x64, 0, 0),
        stab_sym("int:t1=r1;-2147483648;2147483647;", 0x80, 0, 0),
        stab_sym("char:t2=r2;0;127;", 0x80, 0, 0),
        stab_sym("foo:F1", 0x24, 0, 0x1000),
        stab_sym("ptr:p3=*1", 0xa0, 0, 8),
        stab_sym("buf:4=ar2;0;15;2", 0x80, 0, 0),
        stab_sym("fd:r1", 0x40, 3, 3),
    ];
    let a = decompilation_craft::symbols::stabs::analyze(&stabs);
    assert_eq!(a.functions.len(), 1);
    let f = &a.functions[0];
    assert_eq!(f.prototype, "int foo(int *ptr)");
    assert!(
        f.locals.iter().any(|l| l == "char buf[16]"),
        "{:?}",
        f.locals
    );
    assert!(
        f.locals.iter().any(|l| l == "int fd@reg3"),
        "{:?}",
        f.locals
    );
    assert_eq!(a.source_files, vec!["f.c".to_string()]);
}

#[test]
fn c_like_function_signature() {
    let stabs = vec![stab_sym(
        "handler:int(int code, char *name, void (*cb)(int))",
        0x24,
        0,
        0x2000,
    )];
    let a = decompilation_craft::symbols::stabs::analyze(&stabs);
    assert_eq!(
        a.functions[0].prototype,
        "int handler(int code, char *name, void (*cb)(int))"
    );
}
