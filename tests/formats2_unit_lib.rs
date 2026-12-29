//! Unit tests moved from `src/formats/{archive,bout,vxd,ida_db,ghidra_db,mod}.rs`:
//! every former inline `#[cfg(test)]` test/assertion, rewritten against the
//! public API (`decompilation_craft::formats::*`). Test-local builders moved
//! with their tests (`synthetic` split into `bout_synthetic`/`vxd_synthetic`
//! to avoid a name clash; `OFF` renamed `VXD_OFF`).

use decompilation_craft::formats::archive::ArchiveLoader;
use decompilation_craft::formats::bout::{BMAGIC, BoutLoader};
use decompilation_craft::formats::ghidra_db::GhidraDbLoader;
use decompilation_craft::formats::ida_db::IdaDbLoader;
use decompilation_craft::formats::vxd::VxdLoader;
use decompilation_craft::formats::{BinaryFormat, annotate, discover, load};
use decompilation_craft::model::{Database, Function, Segment};

// --- from src/formats/archive.rs ---
fn member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut name_field = name.as_bytes().to_vec();
    name_field.resize(16, b' ');
    let mut out = name_field;
    out.extend(format!("{:<12}{:<6}{:<6}{:<8}{:<10}", 0, 0, 0, "100644", data.len()).as_bytes());
    out.extend(b"`\n");
    out.extend(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        out.extend(member(name, data));
    }
    out
}

fn fake_coff() -> Vec<u8> {
    let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let mut b = vec![0u8; 90];
    b[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[2..4].copy_from_slice(&1u16.to_le_bytes());
    b[8..12].copy_from_slice(&68u32.to_le_bytes());
    b[12..16].copy_from_slice(&1u32.to_le_bytes());
    b[20..28].copy_from_slice(b".text\0\0\0");
    b[28..32].copy_from_slice(&8u32.to_le_bytes());
    b[36..40].copy_from_slice(&8u32.to_le_bytes());
    b[40..44].copy_from_slice(&60u32.to_le_bytes());
    b[56..60].copy_from_slice(&0x20u32.to_le_bytes());
    b[60..68].copy_from_slice(&code);
    b[68..76].copy_from_slice(b"myfunc\0\0");
    b[80..82].copy_from_slice(&1i16.to_le_bytes());
    b[82..84].copy_from_slice(&0x20u16.to_le_bytes());
    b[84] = 2;
    b[86..90].copy_from_slice(&4u32.to_le_bytes());
    b
}

#[test]
fn detect_requires_arch_magic() {
    assert!(ArchiveLoader.detect(b"!<arch>\n"));
    assert!(ArchiveLoader.detect(b"!<thin>\n"));
    assert!(!ArchiveLoader.detect(b"\x7fELFxxxx"));
    assert!(!ArchiveLoader.detect(b""));
}

#[test]
fn loads_text_member_without_functions() {
    let bytes = archive(&[("hello.txt", b"hello world, this is stored text\n")]);
    let db = ArchiveLoader
        .load(&bytes, Some(std::path::PathBuf::from("libtest.a")))
        .unwrap();
    assert_eq!(db.format, "archive");
    assert_eq!(db.title, "libtest.a");
    assert!(db.functions.is_empty());
    assert!(db.load_messages.iter().any(|m| m.contains("hello.txt")));
}

#[test]
fn merges_coff_member_with_prefixed_names() {
    let obj = fake_coff();
    let bytes = archive(&[("fake.o", &obj)]);
    let db = ArchiveLoader.load(&bytes, None).unwrap();
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "fake.o::myfunc");
    assert!(
        db.segments
            .iter()
            .any(|s| s.name == "fake.o:.text" && s.addr == 0x400000)
    );
    assert!(db.load_messages.iter().any(|m| m.contains("fake.o")));
}

#[test]
fn gnu_long_names_and_symbol_table() {
    let bytes = archive(&[
        ("/", &[0, 0, 0, 0]),
        ("//", b"longmembername.o/\n"),
        ("/0", b"stored text payload here\n"),
    ]);
    let db = ArchiveLoader.load(&bytes, None).unwrap();
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("longmembername.o"))
    );
    assert!(db.load_messages.iter().any(|m| m.contains("symbol table")));
}

#[test]
fn bsd_long_name() {
    let mut payload = b"bsdlongname.o".to_vec();
    payload.extend(b"stored text payload here\n");
    let bytes = archive(&[("#1/13", &payload)]);
    let db = ArchiveLoader.load(&bytes, None).unwrap();
    assert!(db.load_messages.iter().any(|m| m.contains("bsdlongname.o")));
}

#[test]
fn truncated_member_is_error() {
    let mut bytes = archive(&[("hello.txt", b"hello world, this is stored text\n")]);
    bytes.truncate(bytes.len() - 5);
    assert!(ArchiveLoader.load(&bytes, None).is_err());
}

// --- from src/formats/bout.rs ---
fn bout_synthetic() -> Vec<u8> {
    let mut b = vec![0u8; 44 + 8];
    b[0..4].copy_from_slice(&BMAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&4u32.to_le_bytes()); // a_text
    b[8..12].copy_from_slice(&2u32.to_le_bytes()); // a_data
    b[20..24].copy_from_slice(&0x1000u32.to_le_bytes()); // a_entry
    b[32..36].copy_from_slice(&0x1000u32.to_le_bytes()); // a_tload
    b[36..40].copy_from_slice(&0x2000u32.to_le_bytes()); // a_dload
    b[44..48].copy_from_slice(&[0x90, 0x90, 0x90, 0xc3]);
    b[48..50].copy_from_slice(&[1, 2]);
    b
}

#[test]
fn detects_bmagic_only() {
    assert!(BoutLoader.detect(&bout_synthetic()));
    assert!(BoutLoader.detect(&BMAGIC.to_be_bytes()));
    // Classic a.out magics stay with the a.out loader.
    assert!(!BoutLoader.detect(&0x107u32.to_le_bytes()));
    assert!(!BoutLoader.detect(&0x108u32.to_le_bytes()));
    assert!(!BoutLoader.detect(&0x10bu32.to_le_bytes()));
}

#[test]
fn loads_header_segments_and_entry() {
    let db = BoutLoader.load(&bout_synthetic(), None).unwrap();
    assert_eq!(db.format, "bout");
    assert_eq!(db.entry, 0x1000);
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, ".text");
    assert_eq!(db.segments[0].addr, 0x1000);
    assert_eq!(db.segments[0].data, vec![0x90, 0x90, 0x90, 0xc3]);
    assert_eq!(db.segments[1].name, ".data");
    assert_eq!(db.segments[1].addr, 0x2000);
    assert_eq!(db.segments[1].data, vec![1, 2]);
}

// --- from src/formats/vxd.rs ---
const VXD_OFF: usize = 0x80;

fn vxd_synthetic() -> Vec<u8> {
    let mut b = vec![0u8; 0x400];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&(VXD_OFF as u32).to_le_bytes());
    b[VXD_OFF..VXD_OFF + 2].copy_from_slice(b"LE");
    b[VXD_OFF + 0x08..VXD_OFF + 0x0a].copy_from_slice(&2u16.to_le_bytes()); // CPU 386
    b[VXD_OFF + 0x0a..VXD_OFF + 0x0c].copy_from_slice(&4u16.to_le_bytes()); // OS Windows 386
    b[VXD_OFF + 0x10..VXD_OFF + 0x14].copy_from_slice(&0x38000u32.to_le_bytes()); // module flags
    b[VXD_OFF + 0x18..VXD_OFF + 0x1c].copy_from_slice(&1u32.to_le_bytes()); // entry object
    b[VXD_OFF + 0x1c..VXD_OFF + 0x20].copy_from_slice(&0x10u32.to_le_bytes()); // entry EIP
    b[VXD_OFF + 0x28..VXD_OFF + 0x2c].copy_from_slice(&0x1000u32.to_le_bytes()); // page size
    b[VXD_OFF + 0x40..VXD_OFF + 0x44].copy_from_slice(&0xd0u32.to_le_bytes()); // object table
    b[VXD_OFF + 0x44..VXD_OFF + 0x48].copy_from_slice(&1u32.to_le_bytes()); // object count
    b[VXD_OFF + 0x80..VXD_OFF + 0x84].copy_from_slice(&0x200u32.to_le_bytes()); // data pages
    b[VXD_OFF + 0xc0..VXD_OFF + 0xc2].copy_from_slice(&0x1234u16.to_le_bytes()); // VxD ID
    b[VXD_OFF + 0xc2..VXD_OFF + 0xc4].copy_from_slice(&0x0400u16.to_le_bytes()); // DDK SDK
    let obj = VXD_OFF + 0xd0;
    b[obj..obj + 4].copy_from_slice(&4u32.to_le_bytes()); // virtual size
    b[obj + 4..obj + 8].copy_from_slice(&0x1000u32.to_le_bytes()); // base
    b[obj + 12..obj + 16].copy_from_slice(&1u32.to_le_bytes()); // page map
    b[obj + 16..obj + 20].copy_from_slice(&1u32.to_le_bytes()); // page count
    b[0x200..0x204].copy_from_slice(&[0x90, 0xc3, 0, 0]);
    b
}

#[test]
fn detects_vxd_not_generic_le() {
    assert!(VxdLoader.detect(&vxd_synthetic()));
    let mut dos_extender = vxd_synthetic();
    dos_extender[VXD_OFF + 0x0a] = 1; // target OS/2: a DOS extender, not a VxD
    assert!(!VxdLoader.detect(&dos_extender));
    assert!(!VxdLoader.detect(b"MZ"));
}

#[test]
fn loads_objects_entry_and_isa() {
    let db = VxdLoader.load(&vxd_synthetic(), None).unwrap();
    assert_eq!(db.format, "vxd");
    assert_eq!(db.isa, "i386");
    assert_eq!(db.entry, 0x10);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0x1000);
    assert_eq!(db.segments[0].data, vec![0x90, 0xc3, 0, 0]);
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.starts_with("[VxD] Windows virtual device driver"))
    );
}

// --- from src/formats/ida_db.rs ---
#[test]
fn detects_ida_magics() {
    for m in [b"IDA0", b"IDA1", b"IDA2"] {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(m);
        assert!(
            IdaDbLoader.detect(&bytes),
            "should detect {:?}",
            std::str::from_utf8(m)
        );
    }
}

#[test]
fn rejects_non_ida() {
    assert!(!IdaDbLoader.detect(b"PK\x03\x04rest-of-zip"));
    assert!(!IdaDbLoader.detect(b"\x7fELF"));
    assert!(!IdaDbLoader.detect(b"IDA2"));
    assert!(!IdaDbLoader.detect(b""));
}

#[test]
fn load_is_honest() {
    let mut bytes = vec![0u8; 128];
    bytes[0..4].copy_from_slice(b"IDA1");
    bytes[16..28].copy_from_slice(b"hello world\0");
    let db = IdaDbLoader
        .load(&bytes, Some(std::path::PathBuf::from("sample.i64")))
        .unwrap();
    assert_eq!(db.format, "ida-db");
    assert_eq!(db.arch, "MetaPC (x86-64)");
    assert_eq!(db.entry, 0);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].name, "IDB");
    assert!(!db.segments[0].executable);
    assert_eq!(db.functions.len(), 0);
    assert!(db.load_messages[0].contains("IDA database detected"));
    assert!(db.load_messages[0].contains("128 bytes"));
    assert!(db.strings.iter().any(|s| s.text == "hello world"));
}

// --- from src/formats/ghidra_db.rs ---
#[test]
fn detects_gzf_magic() {
    let bytes = b"GZF\x03\x00\x00\x00more";
    assert!(GhidraDbLoader.detect(bytes));
    let db = GhidraDbLoader
        .load(bytes, Some(std::path::PathBuf::from("prog.gzf")))
        .unwrap();
    assert_eq!(db.format, "ghidra-db");
    assert_eq!(db.arch, "unknown (Ghidra DB)");
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].name, "GZF");
    assert!(!db.segments[0].executable);
    assert!(db.load_messages[0].contains("Ghidra serialized program database detected"));
}

#[test]
fn rejects_non_gzf() {
    assert!(!GhidraDbLoader.detect(b"IDA1xxxx"));
    assert!(!GhidraDbLoader.detect(b"PK\x03\x04rest"));
    assert!(!GhidraDbLoader.detect(b"GZF")); // too short
    assert!(!GhidraDbLoader.detect(b""));
}

#[test]
fn load_extracts_strings() {
    let mut bytes = b"GZF\x03".to_vec();
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend_from_slice(b"some ghidra string\0");
    let db = GhidraDbLoader
        .load(&bytes, Some(std::path::PathBuf::from("prog.gzf")))
        .unwrap();
    assert_eq!(db.functions.len(), 0);
    assert!(db.strings.iter().any(|s| s.text == "some ghidra string"));
    assert!(db.load_messages[0].contains(&format!("File size {} bytes.", bytes.len())));
}

// --- from src/formats/mod ---
#[test]
fn annotate_rip_got_beats_empty_cstr_and_string() {
    let mut db = Database::new("t", "x86-64");
    let mut data = vec![0u8; 0x100];
    data[0x30..0x30 + 12].copy_from_slice(b"hello world\0");
    db.segments.push(Segment {
        name: ".got".to_string(),
        addr: 0x404000,
        data,
        file_offset: 0,
        executable: false,
        writable: true,
    });
    db.got_names.push((0x404018, "printf".to_string()));
    db.data_symbols.push((0x404020, "my_object".to_string()));
    db.strings.push(decompilation_craft::model::DataString {
        addr: 0x404018,
        text: "should_not_win".to_string(),
        ..Default::default()
    });
    let mk = |addr: u64, rt: u64| {
        let mut ins = decompilation_craft::model::Instruction::new(
            addr,
            vec![0x48, 0x8b],
            "mov",
            "rax, [rip]",
        );
        ins.rip_target = Some(rt);
        ins
    };
    db.functions.push(Function {
        addr: 0x401000,
        end: 0x401010,
        name: "f".to_string(),
        instructions: vec![
            mk(0x401000, 0x404018),
            mk(0x401003, 0x404020),
            mk(0x401006, 0x404030),
        ],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    annotate(&mut db);
    let ins = &db.functions[0].instructions;
    // GOT name wins over string_at and the empty cstr at the slot.
    assert_eq!(ins[0].comment.as_deref(), Some("; printf"));
    // Data symbol (via name_for_addr) wins over the empty cstr.
    assert_eq!(ins[1].comment.as_deref(), Some("; my_object"));
    // Plain cstr still annotates when nothing else names the address.
    assert_eq!(ins[2].comment.as_deref(), Some("; \"hello world\""));
}

#[test]
fn annotate_rip_call_names_import_over_string_at_slot() {
    // PE: `call [rip+disp]` whose rip_target is the IAT slot VA in
    // Import.addr. The import name wins over a string registered at
    // the same address for call/jmp; mov keeps string-first order.
    let mut db = Database::new("t", "x86-64");
    db.segments.push(Segment {
        name: ".plt.sec".to_string(),
        addr: 0x402000,
        data: vec![0xc3; 0x20],
        file_offset: 0,
        executable: true,
        writable: false,
    });
    db.imports.push(decompilation_craft::model::Import {
        name: "printf".to_string(),
        addr: Some(0x401200),
    });
    db.strings.push(decompilation_craft::model::DataString {
        addr: 0x401200,
        text: "should_not_win".to_string(),
        ..Default::default()
    });
    let mut call = decompilation_craft::model::Instruction::new(
        0x401000,
        vec![0xff, 0x15],
        "call",
        "[rip+0x1f4]",
    );
    call.rip_target = Some(0x401200);
    let mut mov = decompilation_craft::model::Instruction::new(
        0x401003,
        vec![0x48, 0x8b],
        "mov",
        "rax, [rip]",
    );
    mov.rip_target = Some(0x401200);
    let mut plt =
        decompilation_craft::model::Instruction::new(0x401006, vec![0xe8], "call", "0x402010");
    plt.target = Some(0x402010);
    db.functions.push(Function {
        addr: 0x401000,
        end: 0x401010,
        name: "f".to_string(),
        instructions: vec![call, mov, plt],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    annotate(&mut db);
    let ins = &db.functions[0].instructions;
    let call_comment = ins[0].comment.as_deref().unwrap_or("");
    assert!(call_comment.contains("printf"));
    assert!(!call_comment.contains("should_not_win"));
    // Non-call RIP operands keep string-first order.
    assert_eq!(ins[1].comment.as_deref(), Some("; \"should_not_win\""));
    // Unnamed direct call into a .plt.sec segment: hex operands, PLT comment.
    assert_eq!(ins[2].operands, "0x402010");
    assert_eq!(ins[2].comment.as_deref(), Some("; PLT"));
}

#[test]
fn discover_skips_internal_jump_and_plt_targets() {
    let mut db = Database::new("t", "x86-64");
    db.segments.push(Segment {
        name: ".text".to_string(),
        addr: 0x401000,
        data: vec![0xc3; 0x300],
        file_offset: 0,
        executable: true,
        writable: false,
    });
    db.imports.push(decompilation_craft::model::Import {
        name: "puts".to_string(),
        addr: Some(0x401200),
    });
    let mk = |addr: u64, mnemonic: &str, target: u64| {
        let mut ins = decompilation_craft::model::Instruction::new(addr, vec![0x90], mnemonic, "");
        ins.target = Some(target);
        ins
    };
    db.functions.push(Function {
        addr: 0x401000,
        end: 0x401020,
        name: "checker".to_string(),
        instructions: vec![
            // Internal conditional branch: must not become a function.
            mk(0x401000, "jl", 0x401010),
            // External call: becomes a discovered function.
            mk(0x401006, "call", 0x401100),
            // PLT stub already covered by an import: no new function.
            mk(0x40100b, "call", 0x401200),
            decompilation_craft::model::Instruction::new(0x401010, vec![0xc3], "ret", ""),
        ],
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    discover(&mut db);
    let addrs: Vec<u64> = db.functions.iter().map(|f| f.addr).collect();
    assert_eq!(addrs, vec![0x401000, 0x401100]);
    assert!(!addrs.contains(&0x401010));
    assert!(!addrs.contains(&0x401200));
}

#[test]
fn raw_loads_and_finalizes() {
    // push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    let bytes = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let db = load(&bytes, None).unwrap();
    assert_eq!(db.format, "raw");
    assert_eq!(db.functions.len(), 1);
    assert!(
        db.functions[0]
            .pseudo
            .iter()
            .any(|l| l.text.contains("return 0"))
    );
}
