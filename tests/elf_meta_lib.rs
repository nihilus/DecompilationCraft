//! Library tests for ELF metadata loading through
//! `decompilation_craft::formats::load`:
//!
//! * `.note.gnu.property` (NT_GNU_PROPERTY_TYPE_0 x86 feature_1_and
//!   IBT|SHSTK), `.note.ABI-tag` (Linux 6.1.0) and
//!   `.note.gnu.build-id` surface as load messages.
//! * `.gnu.version` + `.gnu.version_r` (GLIBC_2.34 for `printf` from
//!   libc.so.6) and `.gnu.version_d` annotate the import. `Import` has
//!   no version field and imports are matched by plain name, so the
//!   versioned `printf@@GLIBC_2.34` is recorded in `data_symbols` at
//!   the PLT stub and summarised in load messages.
//! * `.init_array` plus `DT_INIT_ARRAY`/`DT_INIT` dynamic entries
//!   create functions at addresses no symbol names.

use decompilation_craft::formats::load;

const BASE: u64 = 0x400000;
const SHOFF: usize = 0x1800;
const PLT_ADDR: u64 = 0x401100;
const CTOR_ADDR: u64 = 0x401000;
const DT_INIT_ADDR: u64 = 0x401020;
const HELPER_ADDR: u64 = 0x401040;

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

/// One ELF64 note entry: 8-byte name/desc padding, as on x86-64.
fn note_bytes(name: &[u8], note_type: u32, desc: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&(name.len() as u32).to_le_bytes());
    v.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    v.extend_from_slice(&note_type.to_le_bytes());
    v.extend_from_slice(name);
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v.extend_from_slice(desc);
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v
}

#[derive(Clone, Copy, Default)]
struct Opts {
    notes: bool,
    versions: bool,
    init_array: bool,
    comment: &'static str,
    rodata: &'static str,
}

fn build_elf(opts: Opts) -> Vec<u8> {
    let mut b = vec![0u8; 0x2200];
    // .dynstr at 0x100.
    let strs: &[u8] = b"\0printf\0helper\0libc.so.6\0GLIBC_2.34\0TEST_1.0\0";
    b[0x100..0x100 + strs.len()].copy_from_slice(strs);
    let printf_off: u32 = 1;
    let helper_off = printf_off + 7;
    let libc_off = helper_off + 7;
    let glibc_off = libc_off + 10;
    let test_off = glibc_off + 11;
    // .dynsym at 0x200: [null, printf UND FUNC, helper defined FUNC].
    put32(&mut b, 0x200 + 24, printf_off);
    b[0x200 + 24 + 4] = 0x12;
    put16(&mut b, 0x200 + 24 + 6, 0);
    put32(&mut b, 0x200 + 48, helper_off);
    b[0x200 + 48 + 4] = 0x12;
    put16(&mut b, 0x200 + 48 + 6, 13); // .text
    put64(&mut b, 0x200 + 48 + 8, HELPER_ADDR);
    put64(&mut b, 0x200 + 48 + 16, 8); // st_size
    // .rela.plt at 0x300: JUMP_SLOT printf (sym 1) -> GOT slot 0x404018.
    put64(&mut b, 0x300, 0x404018);
    put64(&mut b, 0x300 + 8, (1u64 << 32) | 7);
    // .gnu.version at 0x340: versym per dynsym entry.
    if opts.versions {
        put16(&mut b, 0x340 + 2, 2); // printf -> verneed index 2
        put16(&mut b, 0x340 + 4, 3); // helper -> verdef index 3
        // .gnu.version_r at 0x360: Verneed(libc.so.6) + Vernaux(GLIBC_2.34).
        put16(&mut b, 0x360, 1);
        put16(&mut b, 0x360 + 2, 1);
        put32(&mut b, 0x360 + 4, libc_off);
        put32(&mut b, 0x360 + 8, 16);
        put32(&mut b, 0x370, 0x1234_5678);
        put16(&mut b, 0x370 + 6, 2);
        put32(&mut b, 0x370 + 8, glibc_off);
        // .gnu.version_d at 0x380: Verdef(TEST_1.0, ndx 3) + Verdaux.
        put16(&mut b, 0x380, 1);
        put16(&mut b, 0x380 + 4, 3);
        put16(&mut b, 0x380 + 6, 1);
        put32(&mut b, 0x380 + 12, 20);
        put32(&mut b, 0x394, test_off);
    }
    // Notes.
    let mut property: Vec<u8> = Vec::new();
    let mut abi_tag: Vec<u8> = Vec::new();
    let mut build_id: Vec<u8> = Vec::new();
    if opts.notes {
        // Property desc: FEATURE_1_AND (IBT|SHSTK) then STACK_SIZE.
        let mut desc: Vec<u8> = Vec::new();
        desc.extend_from_slice(&0xc000_0002u32.to_le_bytes());
        desc.extend_from_slice(&4u32.to_le_bytes());
        desc.extend_from_slice(&3u32.to_le_bytes());
        desc.extend_from_slice(&[0, 0, 0, 0]);
        desc.extend_from_slice(&1u32.to_le_bytes());
        desc.extend_from_slice(&8u32.to_le_bytes());
        desc.extend_from_slice(&0x20_0000u64.to_le_bytes());
        property = note_bytes(b"GNU\0", 5, &desc);
        let mut abi_desc: Vec<u8> = Vec::new();
        for word in [0u32, 6, 1, 0] {
            abi_desc.extend_from_slice(&word.to_le_bytes());
        }
        abi_tag = note_bytes(b"GNU\0", 1, &abi_desc);
        build_id = note_bytes(b"GNU\0", 3, &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4]);
    }
    b[0x400..0x400 + property.len()].copy_from_slice(&property);
    b[0x460..0x460 + abi_tag.len()].copy_from_slice(&abi_tag);
    b[0x4a0..0x4a0 + build_id.len()].copy_from_slice(&build_id);
    // .init_array + .dynamic (DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_NULL).
    if opts.init_array {
        put64(&mut b, 0x500, CTOR_ADDR);
        let dyn_entries: [(i64, u64); 4] =
            [(12, DT_INIT_ADDR), (25, BASE + 0x500), (27, 8), (0, 0)];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            put64(&mut b, 0x520 + i * 16, *tag as u64);
            put64(&mut b, 0x520 + i * 16 + 8, *val);
        }
    }
    // .comment at 0x600, .rodata at 0x640 (empty unless requested).
    b[0x600..0x600 + opts.comment.len()].copy_from_slice(opts.comment.as_bytes());
    b[0x640..0x640 + opts.rodata.len()].copy_from_slice(opts.rodata.as_bytes());
    // Code at 0x1000/0x1020/0x1040: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    for off in [0x1000usize, 0x1020, 0x1040] {
        b[off..off + 8].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
    }
    // .plt at file offset 0x1100 stays zero.
    // .shstrtab at 0x1200; section indices are fixed below (1..=16).
    let names = [
        ".dynsym",
        ".dynstr",
        ".rela.plt",
        ".plt",
        ".gnu.version",
        ".gnu.version_r",
        ".gnu.version_d",
        ".note.gnu.property",
        ".note.ABI-tag",
        ".note.gnu.build-id",
        ".init_array",
        ".dynamic",
        ".text",
        ".shstrtab",
        ".comment",
        ".rodata",
    ];
    let mut shstr: Vec<u8> = vec![0];
    let mut name_offs: Vec<u32> = Vec::new();
    for name in names {
        name_offs.push(shstr.len() as u32);
        shstr.extend_from_slice(name.as_bytes());
        shstr.push(0);
    }
    b[0x1200..0x1200 + shstr.len()].copy_from_slice(&shstr);
    let sec = |idx: usize| name_offs[idx - 1];
    put_section(&mut b, 1, sec(1), 11, 0x2, BASE + 0x200, 0x200, 72, 2, 24);
    put_section(
        &mut b,
        2,
        sec(2),
        3,
        0x2,
        BASE + 0x100,
        0x100,
        strs.len() as u64,
        0,
        0,
    );
    put_section(&mut b, 3, sec(3), 4, 0x2, BASE + 0x300, 0x300, 24, 1, 24);
    put_section(&mut b, 4, sec(4), 1, 0x6, PLT_ADDR, 0x1100, 0x20, 0, 0);
    put_section(
        &mut b,
        5,
        sec(5),
        0x6fff_ffff,
        0,
        BASE + 0x340,
        0x340,
        if opts.versions { 6 } else { 0 },
        1,
        2,
    );
    put_section(
        &mut b,
        6,
        sec(6),
        0x6fff_fffe,
        0,
        BASE + 0x360,
        0x360,
        if opts.versions { 32 } else { 0 },
        2,
        0,
    );
    put_section(
        &mut b,
        7,
        sec(7),
        0x6fff_fffd,
        0,
        BASE + 0x380,
        0x380,
        if opts.versions { 28 } else { 0 },
        2,
        0,
    );
    put_section(
        &mut b,
        8,
        sec(8),
        7,
        0,
        BASE + 0x400,
        0x400,
        property.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        9,
        sec(9),
        7,
        0,
        BASE + 0x460,
        0x460,
        abi_tag.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        10,
        sec(10),
        7,
        0,
        BASE + 0x4a0,
        0x4a0,
        build_id.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        11,
        sec(11),
        14,
        0x3,
        BASE + 0x500,
        0x500,
        if opts.init_array { 8 } else { 0 },
        0,
        8,
    );
    put_section(
        &mut b,
        12,
        sec(12),
        6,
        0x3,
        BASE + 0x520,
        0x520,
        if opts.init_array { 64 } else { 0 },
        2,
        16,
    );
    put_section(
        &mut b,
        13,
        sec(13),
        1,
        0x6,
        BASE + 0x1000,
        0x1000,
        0x60,
        0,
        0,
    );
    put_section(
        &mut b,
        14,
        sec(14),
        3,
        0,
        0,
        0x1200,
        shstr.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        15,
        sec(15),
        1,
        0,
        0,
        0x600,
        opts.comment.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        16,
        sec(16),
        1,
        0x2,
        BASE + 0x640,
        0x640,
        opts.rodata.len() as u64,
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
    put16(&mut b, 56, 2);
    put16(&mut b, 58, 64);
    put16(&mut b, 60, 17);
    put16(&mut b, 62, 14);
    // Program headers: PT_LOAD (whole file, R+X) and PT_DYNAMIC.
    put32(&mut b, 64, 1);
    put32(&mut b, 68, 4 | 1);
    put64(&mut b, 72, 0);
    put64(&mut b, 80, BASE);
    put64(&mut b, 88, BASE);
    put64(&mut b, 96, 0x2200);
    put64(&mut b, 104, 0x2200);
    put64(&mut b, 112, 0x1000);
    let dyn_ph = 64 + 56;
    put32(&mut b, dyn_ph, 2);
    put32(&mut b, dyn_ph + 4, 4);
    put64(&mut b, dyn_ph + 8, 0x520);
    put64(&mut b, dyn_ph + 16, BASE + 0x520);
    put64(&mut b, dyn_ph + 24, BASE + 0x520);
    put64(&mut b, dyn_ph + 32, 64);
    put64(&mut b, dyn_ph + 40, 64);
    put64(&mut b, dyn_ph + 48, 8);
    b
}

fn messages_contain(db: &decompilation_craft::model::Database, needle: &str) -> bool {
    db.load_messages.iter().any(|m| m.contains(needle))
}

#[test]
fn gnu_property_abi_tag_and_build_id_notes() {
    let bytes = build_elf(Opts {
        notes: true,
        ..Default::default()
    });
    let db = load(&bytes, None).expect("synthetic ELF should load");
    assert!(
        messages_contain(&db, "IBT") && messages_contain(&db, "SHSTK"),
        "expected IBT/SHSTK property message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "[ABI-tag] Linux 6.1.0"),
        "expected ABI-tag message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "[build-id] deadbeef01020304"),
        "expected build-id message, got {:?}",
        db.load_messages
    );
}

#[test]
fn verneed_annotates_printf_import() {
    let bytes = build_elf(Opts {
        versions: true,
        ..Default::default()
    });
    let db = load(&bytes, None).expect("synthetic ELF should load");
    // The import name itself stays plain: Import has no version field.
    let printf = db
        .imports
        .iter()
        .find(|i| i.name == "printf")
        .expect("printf import");
    assert_eq!(printf.addr, Some(PLT_ADDR + 16));
    assert!(
        messages_contain(&db, "printf@@GLIBC_2.34") && messages_contain(&db, "libc.so.6"),
        "expected version summary, got {:?}",
        db.load_messages
    );
    assert!(
        db.data_symbols
            .contains(&(PLT_ADDR + 16, "printf@@GLIBC_2.34".to_string())),
        "expected versioned data symbol at the PLT stub, got {:?}",
        db.data_symbols
    );
    // The verdef'd defined symbol still loads as a plain function.
    assert!(
        db.functions
            .iter()
            .any(|f| f.addr == HELPER_ADDR && f.name == "helper"),
        "expected helper function, got {:?}",
        db.functions
            .iter()
            .map(|f| (f.addr, &f.name))
            .collect::<Vec<_>>()
    );
}

#[test]
fn init_array_and_dt_init_create_functions() {
    let bytes = build_elf(Opts {
        init_array: true,
        ..Default::default()
    });
    let db = load(&bytes, None).expect("synthetic ELF should load");
    let ctor = db
        .functions
        .iter()
        .find(|f| f.addr == CTOR_ADDR)
        .expect("function at the .init_array target");
    assert_eq!(ctor.name, "_init_array[0]");
    assert!(!ctor.instructions.is_empty());
    let dt_init = db
        .functions
        .iter()
        .find(|f| f.addr == DT_INIT_ADDR)
        .expect("function at DT_INIT");
    assert_eq!(dt_init.name, "_init");
    assert!(
        db.functions
            .iter()
            .any(|f| f.addr == HELPER_ADDR && f.name == "helper"),
        "symtab function must be kept, got {:?}",
        db.functions
            .iter()
            .map(|f| (f.addr, &f.name))
            .collect::<Vec<_>>()
    );
}

#[test]
fn gcc_banner_in_rodata_names_compiler_when_comment_stripped() {
    let bytes = build_elf(Opts {
        rodata: "GCC: (GNU) 13.2.0\0",
        ..Default::default()
    });
    let db = load(&bytes, None).expect("synthetic ELF should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("GCC 13.2.0 (inferred)"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(
            &db,
            "[ELF] compiler from string signature: GCC 13.2.0 (inferred)"
        ),
        "expected string-signature message, got {:?}",
        db.load_messages
    );
}

#[test]
fn comment_clang_beats_contradictory_rodata_gcc_banner() {
    // Strong signal wins: the `.comment` clang banner is kept and
    // the contradictory weak GCC banner string never runs.
    let bytes = build_elf(Opts {
        comment: "clang version 17.0.6\0",
        rodata: "GCC: (GNU) 13.2.0\0",
        ..Default::default()
    });
    let db = load(&bytes, None).expect("synthetic ELF should load");
    assert_eq!(
        db.compiler.as_deref(),
        Some("clang version 17.0.6"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        !messages_contain(&db, "compiler from string signature"),
        "string signature must not run under a .comment compiler, got {:?}",
        db.load_messages
    );
}

#[test]
fn generic_rodata_string_sets_no_compiler() {
    let bytes = build_elf(Opts {
        rodata: "TForm1\0",
        ..Default::default()
    });
    let db = load(&bytes, None).expect("synthetic ELF should load");
    assert_eq!(
        db.compiler, None,
        "a bare TForm string is too generic, load_messages: {:?}",
        db.load_messages
    );
}
