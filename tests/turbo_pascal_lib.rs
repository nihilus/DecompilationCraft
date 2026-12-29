//! Synthetic Turbo Pascal EXE / TPU fixtures (no real TPC/BPC compiler or
//! sample binary is available on this host). Header layouts are cited in
//! `src/formats/tp_exe.rs` and `src/formats/tpu.rs`.

use decompilation_craft::formats::tp_exe::TpExeLoader;
use decompilation_craft::formats::tpu::TpuLoader;
use decompilation_craft::formats::{BinaryFormat, format_ids, load, load_with, loaders};

fn u16(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}

fn put16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&u16(v));
}

fn short_string(buf: &mut [u8], off: usize, s: &str) {
    buf[off] = s.len() as u8;
    buf[off + 1..off + 1 + s.len()].copy_from_slice(s.as_bytes());
}

/// Hand-built TP 7-style MZ image: 0x200-byte header, 0x30 bytes of code
/// (three 9A far calls for the unit init chain + ret), 0x10 bytes of typed
/// constants, SS at 0x28 paragraphs (0x40 bytes of BSS), SP 0x400.
fn tp_exe() -> Vec<u8> {
    let mut b = vec![0u8; 0x240];
    let header_paras = 0x20u16;
    let code_paras = 3u16;
    let data_paras = 1u16;
    let total_paras = header_paras + code_paras + data_paras; // 36
    b[0..2].copy_from_slice(b"MZ");
    put16(&mut b, 0x02, (total_paras & 0x1f) * 16);
    put16(&mut b, 0x04, (total_paras + 0x1f) >> 5);
    put16(&mut b, 0x06, 2); // relocations
    put16(&mut b, 0x08, header_paras);
    put16(&mut b, 0x0a, 0x40); // MinAlloc
    put16(&mut b, 0x0c, 0xffff); // MaxAlloc
    put16(&mut b, 0x0e, 0x28); // InitSS (FirstFreeSegment)
    put16(&mut b, 0x10, 0x0400); // InitSP (stack bytes)
    put16(&mut b, 0x14, 0x0005); // InitIP (second init call)
    put16(&mut b, 0x16, 0x0000); // InitCS := 0
    put16(&mut b, 0x18, 0x001e); // RelocationTableOffset
    // relocation entries: (offset, segment=DataSegment=3)
    put16(&mut b, 0x1e, 0x0010);
    put16(&mut b, 0x20, 0x0003);
    put16(&mut b, 0x22, 0x0014);
    put16(&mut b, 0x24, 0x0003);
    // code at 0x200..0x230: 9A 0005 0002 three times, then ret
    for i in 0..3 {
        let o = 0x200 + i * 5;
        b[o] = 0x9a;
        put16(&mut b, o + 1, 0x0005);
        put16(&mut b, o + 3, 0x0002);
    }
    b[0x20f] = 0xc3;
    // typed constants at 0x230: OverlayCodeList=0, OverlayHeapSize=0
    b
}

/// TPUQ (BP 7.0) fixture: 0x60-byte header, unit record at 0x60,
/// interface hash table at 0x80 with 4 slots, 0x200-byte file.
fn tpuq() -> Vec<u8> {
    let mut b = vec![0u8; 0x200];
    b[0..4].copy_from_slice(b"TPUQ");
    put16(&mut b, 0x08, 0x60); // ofs_this_unit
    put16(&mut b, 0x0a, 0x90); // ofs_hashtable
    put16(&mut b, 0x1e, 0x100); // sym_size
    put16(&mut b, 0x22, 0x20); // code_size
    put16(&mut b, 0x24, 0x10); // const_size
    put16(&mut b, 0x26, 0x08); // reloc_size
    put16(&mut b, 0x2a, 0x04); // var_size
    // obj_rec at 0x60: next=0, category 'S', ShortString "MYUNIT" (0x60..0x6A)
    b[0x62] = b'S';
    short_string(&mut b, 0x63, "MYUNIT");
    // obj_rec at 0x6C: next=0, category 'R', ShortString "MYPROC" (0x6C..0x76)
    b[0x6e] = b'R';
    short_string(&mut b, 0x6f, "MYPROC");
    // obj_rec at 0x78: next=0, category 'Q', ShortString "MYVAR" (0x78..0x7E)
    b[0x7a] = b'Q';
    short_string(&mut b, 0x7b, "MYVAR");
    // hash table at 0x90: byte_len = 6 (4 slots: 6/2 + 1)
    put16(&mut b, 0x90, 6);
    put16(&mut b, 0x92, 0x60);
    put16(&mut b, 0x94, 0x6c);
    put16(&mut b, 0x96, 0x78);
    put16(&mut b, 0x98, 0x0000);
    b
}

/// TPU6 (TP 5.5) fixture per Peavy §3.1: 0x40-byte header, UndNC at +0x1A,
/// code at align16(UndNC).
fn tpu6() -> Vec<u8> {
    let mut b = vec![0u8; 0x140];
    b[0..4].copy_from_slice(b"TPU6");
    put16(&mut b, 0x08, 0x40); // UDirE
    put16(&mut b, 0x0a, 0x60); // UGHsh
    put16(&mut b, 0x1a, 0x80); // UndNC (end non-code part)
    put16(&mut b, 0x1c, 0x20); // ULCod
    put16(&mut b, 0x1e, 0x10); // ULTCon
    put16(&mut b, 0x20, 0x08); // ULPtch
    put16(&mut b, 0x24, 0x04); // ULVars
    b[0x42] = b'Y';
    short_string(&mut b, 0x43, "CRT");
    put16(&mut b, 0x60, 2); // 2 slots
    put16(&mut b, 0x62, 0x40);
    put16(&mut b, 0x64, 0);
    // code stub at 0x80
    b[0x80..0x84].copy_from_slice(&[0x55, 0x89, 0xe5, 0xc3]);
    b
}

#[test]
fn registry_order_and_ids() {
    let ids = format_ids();
    assert!(ids.contains(&"tp_exe"));
    assert!(ids.contains(&"tpu"));
    assert!(ids.contains(&"com"));
    let order = loaders().iter().map(|l| l.id()).collect::<Vec<_>>();
    let tpu = order.iter().position(|&id| id == "tpu").unwrap();
    let tp = order.iter().position(|&id| id == "tp_exe").unwrap();
    let ne = order.iter().position(|&id| id == "ne").unwrap();
    assert!(tpu < ne && tp < ne, "TP loaders must precede NE: {order:?}");
}

#[test]
fn detects_and_loads_tp_exe() {
    let exe = tp_exe();
    assert!(TpExeLoader.detect(&exe));
    let db = load(&exe, Some(std::path::PathBuf::from("HELLO.EXE"))).unwrap();
    assert_eq!(db.format, "tp_exe");
    assert_eq!(db.title, "HELLO.EXE");
    assert_eq!(db.isa, "i8086");
    assert_eq!(db.entry, 0x205);
    assert_eq!(
        db.compiler.as_deref(),
        Some("Borland Turbo Pascal (16-bit)")
    );
    let code = db.segments.iter().find(|s| s.name == "CODE").unwrap();
    assert_eq!(code.addr, 0x200);
    assert_eq!(code.data.len(), 0x30);
    assert_eq!(code.executable, true);
    let data = db.segments.iter().find(|s| s.name == "DATA").unwrap();
    assert_eq!(data.addr, 0x230);
    assert_eq!(data.data.len(), 0x10);
    assert!(
        db.segments
            .iter()
            .any(|s| s.name == "STACK" && s.data.len() == 0x400)
    );
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "start" && f.addr == 0x205)
    );
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("[Turbo Pascal]"));
    assert!(msgs.contains("entry CS:IP=0000:0005"));
    assert!(msgs.contains("code 48 bytes"));
    assert!(msgs.contains("initialized data 16 bytes"));
    assert!(msgs.contains("BSS 64 bytes"));
    assert!(msgs.contains("SS:SP=0028:0400"));
    // forced format override uses the same loader
    let forced = load_with(&exe, None, None, Some("tp_exe")).unwrap();
    assert_eq!(forced.format, "tp_exe");
}

#[test]
fn tp_exe_negative_cases() {
    assert!(!TpExeLoader.detect(b""));
    assert!(!TpExeLoader.detect(&tp_exe()[..0x20]));
    let mut bad_paras = tp_exe();
    put16(&mut bad_paras, 0x08, 0xfff0);
    assert!(!TpExeLoader.detect(&bad_paras));
    assert!(TpExeLoader.load(&bad_paras, None).is_err());
    let mut bad_relocs = tp_exe();
    put16(&mut bad_relocs, 0x06, 0x7fff);
    assert!(!TpExeLoader.detect(&bad_relocs));
    // No far-call chain and no Borland banner: plain MZ is not claimed.
    let mut no_marker = tp_exe();
    no_marker[0x200..0x210].fill(0x90);
    assert!(!TpExeLoader.detect(&no_marker));
    let mut tiny = tp_exe();
    put16(&mut tiny, 0x04, 0x200); // bogus page count
    let db = TpExeLoader.load(&tiny, None).unwrap();
    // Only file-backed segments stay within the file; STACK/BSS are in-memory.
    assert!(
        db.segments
            .iter()
            .filter(|s| s.name != "STACK" && s.name != "BSS")
            .all(|s| s.data.len() <= tiny.len())
    );
}

#[test]
fn detects_and_loads_tpuq_unit() {
    let tpu = tpuq();
    assert!(TpuLoader.detect(&tpu));
    let db = load(&tpu, Some(std::path::PathBuf::from("MYUNIT.TPU"))).unwrap();
    assert_eq!(db.format, "tpu");
    assert_eq!(db.title, "MYUNIT");
    assert_eq!(db.isa, "i8086");
    assert!(db.functions.is_empty());
    let syms: Vec<&str> = db.data_symbols.iter().map(|(_, n)| n.as_str()).collect();
    assert!(syms.contains(&"MYUNIT"));
    assert!(syms.contains(&"MYPROC"));
    assert!(syms.contains(&"MYVAR"));
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("TPUQ"));
    assert!(msgs.contains("symbol table 256 bytes"));
    assert!(msgs.contains("code 32 bytes"));
    assert!(msgs.contains("interface symbols: MYUNIT, MYPROC, MYVAR"));
    assert!(msgs.contains("type descriptors and routine bodies not decoded"));
    let forced = load_with(&tpu, None, None, Some("tpu")).unwrap();
    assert_eq!(forced.format, "tpu");
}

#[test]
fn detects_and_loads_tpu6_unit() {
    let tpu = tpu6();
    assert!(TpuLoader.detect(&tpu));
    let db = TpuLoader.load(&tpu, None).unwrap();
    assert_eq!(db.format, "tpu");
    assert_eq!(db.title, "CRT");
    assert_eq!(
        db.data_symbols
            .iter()
            .map(|(_, n)| n.as_str())
            .collect::<Vec<_>>(),
        vec!["CRT"]
    );
    let code = db.segments.iter().find(|s| s.name == "CODE").unwrap();
    assert_eq!(code.addr, 0x80);
    assert_eq!(code.data.len(), 0x20);
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("TPU6"));
    assert!(msgs.contains("symbol table 128 bytes"));
}

#[test]
fn tpu_negative_and_fallback_cases() {
    assert!(!TpuLoader.detect(b"TPU"));
    assert!(!TpuLoader.detect(b"TPU!abcdef"));
    assert!(!TpuLoader.detect(b"\xba\xab\x01\x02"));
    // truncated header -> graceful error
    let mut short = vec![0u8; 0x10];
    short[0..4].copy_from_slice(b"TPUQ");
    assert!(TpuLoader.detect(&short));
    assert!(TpuLoader.load(&short, None).is_err());
    // unknown version -> signature-only with honest note
    let mut v5 = tpuq();
    v5[3] = b'5';
    let db = TpuLoader.load(&v5, None).unwrap();
    assert_eq!(db.format, "tpu");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("symbol table not parsed"))
    );
    // bogus sizes -> clamped with warning, no panic
    let mut bogus = tpuq();
    put16(&mut bogus, 0x1e, 0xffff);
    put16(&mut bogus, 0x22, 0xffff);
    let db = TpuLoader.load(&bogus, None).unwrap();
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("warning") && m.contains("clamped"))
    );
    assert!(db.segments.iter().all(|s| s.data.len() <= bogus.len()));
}

#[test]
fn ne_mz_not_stolen_by_tp_exe() {
    let mut ne = tp_exe();
    put16(&mut ne, 0x3c, 0x80);
    ne[0x80..0x82].copy_from_slice(b"NE");
    assert!(!TpExeLoader.detect(&ne));
    let db = load(&ne, None).unwrap();
    assert_eq!(db.format, "ne");
}
