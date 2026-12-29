//! Library tests moved from the `#[cfg(test)]` modules of
//! `src/formats/elf.rs`, `src/formats/pe.rs`, `src/formats/macho.rs`,
//! `src/formats/coff.rs` and `src/formats/aout.rs`.
//! Newer loaders (`amiga`, `bitcode`, `gb`, `ihex`, `inflate`, `nes`,
//! `srec`, `te`, `tekhex`, `wasm`, `xcoff`) append below with the same
//! treatment; their spec constants/builders are section-prefixed.
//!
//! The synthetic-binary builders that lived inside those test modules
//! moved with the tests. Positive loads go through the public
//! `decompilation_craft::formats::load`; rejection/detection tests use
//! the public per-format loaders (`ElfLoader`, `PeLoader`, ...) via the
//! public `BinaryFormat` trait, because `formats::load` falls back to
//! the raw loader and would mask a rejection (or a `detect` miss).

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::amiga::{
    AmigaLoader, HUNK_BSS, HUNK_CODE, HUNK_DATA, HUNK_DEBUG, HUNK_DREL32, HUNK_END, HUNK_HEADER,
    HUNK_RELOC32, HUNK_SYMBOL, MAX_BSS_BYTES,
};
use decompilation_craft::formats::aout::AoutLoader;
use decompilation_craft::formats::bitcode::{
    ABBREV_DEFINE_ABBREV, ABBREV_END_BLOCK, ABBREV_ENTER_SUBBLOCK, ABBREV_UNABBREV_RECORD,
    BLOCKINFO_BLOCK_ID, BLOCKINFO_CODE_SETBID, BitcodeLoader, FUNCTION_BLOCK_ID,
    IDENTIFICATION_BLOCK_ID, IDENTIFICATION_CODE_STRING, MODULE_BLOCK_ID, MODULE_CODE_FUNCTION,
    MODULE_CODE_SOURCE_FILENAME, MODULE_CODE_TRIPLE, MODULE_CODE_VERSION, STRTAB_BLOB,
    STRTAB_BLOCK_ID, TYPE_BLOCK_ID, TYPE_CODE_NUMENTRY, WRAPPER_MAGIC, parse_bitcode,
};
use decompilation_craft::formats::coff::{CoffLoader, EcoffLoader};
use decompilation_craft::formats::elf::ElfLoader;
use decompilation_craft::formats::gb::{
    GbLoader, NINTENDO_LOGO, cartridge_type, ram_size_bytes, rom_size_bytes,
};
use decompilation_craft::formats::ihex::{IhexLoader, parse_ihex, parse_ihex_with_entry};
use decompilation_craft::formats::inflate::{inflate, inflate_zlib};
use decompilation_craft::formats::load;
use decompilation_craft::formats::macho::MachoLoader;
use decompilation_craft::formats::nes::{
    BANK_BASE, CHR_UNIT, HEADER_SIZE, InesLoader, MAGIC, PRG_UNIT, TRAINER_SIZE, parse_header,
};
use decompilation_craft::formats::pe::PeLoader;
use decompilation_craft::formats::srec::{SrecLoader, parse_srec};
use decompilation_craft::formats::te::{TE_HEADER_SIZE, TeLoader};
use decompilation_craft::formats::tekhex::{TekhexLoader, parse_tekhex};
use decompilation_craft::formats::wasm::WasmLoader;
use decompilation_craft::formats::xcoff::{
    AUX_CSECT, C_EXT, C_HIDEXT, MAGIC_XCOFF32, MAGIC_XCOFF64, STYP_DATA, STYP_TEXT, SYM_DT_FCN,
    SYM_SIZE, XMC_PR, XTY_LD, XTY_SD, Xcoff32Loader, Xcoff64Loader,
};
use decompilation_craft::model::InstrKind;
use std::path::PathBuf;

// ---- from src/formats/elf.rs ----
#[test]
fn rejects_non_elf() {
    assert!(ElfLoader.load(b"MZxxxx", None).is_err());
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
    let base = 0x1000 + idx * 64;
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

/// Minimal ELF64 x86-64 with a leading null dynsym entry, a
/// JUMP_SLOT (printf) and a GLOB_DAT (my_object) relocation, and a
/// duplicate defined OBJECT symbol in .symtab.
fn build_got_test_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // "\0printf\0my_object\0": printf at name offset 1, my_object at 8.
    let strs: &[u8] = b"\0printf\0my_object\0";
    b[0x100..0x100 + strs.len()].copy_from_slice(strs); // .dynstr
    b[0x120..0x120 + strs.len()].copy_from_slice(strs); // .strtab
    // .dynsym at 0x200: [null, printf (UND FUNC), my_object (OBJECT def)]
    put32(&mut b, 0x200 + 24, 1);
    b[0x200 + 24 + 4] = 0x12; // GLOBAL FUNC
    put16(&mut b, 0x200 + 24 + 6, 0); // SHN_UNDEF
    put32(&mut b, 0x200 + 48, 8);
    b[0x200 + 48 + 4] = 0x11; // GLOBAL OBJECT
    put16(&mut b, 0x200 + 48 + 6, 1); // defined
    put64(&mut b, 0x200 + 48 + 8, 0x404020);
    // .symtab at 0x300: [null, my_object duplicate]
    put32(&mut b, 0x300 + 24, 8);
    b[0x300 + 24 + 4] = 0x11;
    put16(&mut b, 0x300 + 24 + 6, 1);
    put64(&mut b, 0x300 + 24 + 8, 0x404020);
    // .rela.plt at 0x400: JUMP_SLOT printf (sym 1) -> GOT slot 0x404018
    put64(&mut b, 0x400, 0x404018);
    put64(&mut b, 0x400 + 8, (1u64 << 32) | 7);
    // .rela.dyn at 0x500: GLOB_DAT my_object (sym 2) -> GOT 0x404020
    put64(&mut b, 0x500, 0x404020);
    put64(&mut b, 0x500 + 8, (2u64 << 32) | 6);
    // .shstrtab at 0x700
    let mut shstr: Vec<u8> = vec![0];
    let mut dynsym_off: u32;
    let mut dynstr_off: u32;
    let mut relaplt_off: u32;
    let mut reladyn_off: u32;
    let mut symtab_off: u32;
    let mut strtab_off: u32;
    let mut plt_off: u32;
    let mut shstrtab_off: u32;
    dynsym_off = shstr.len() as u32;
    shstr.extend_from_slice(b".dynsym\0");
    dynstr_off = shstr.len() as u32;
    shstr.extend_from_slice(b".dynstr\0");
    relaplt_off = shstr.len() as u32;
    shstr.extend_from_slice(b".rela.plt\0");
    reladyn_off = shstr.len() as u32;
    shstr.extend_from_slice(b".rela.dyn\0");
    symtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".symtab\0");
    strtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".strtab\0");
    plt_off = shstr.len() as u32;
    shstr.extend_from_slice(b".plt\0");
    shstrtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    b[0x700..0x700 + shstr.len()].copy_from_slice(&shstr);
    put_section(&mut b, 1, dynsym_off, 11, 0, 0, 0x200, 72, 2, 24);
    put_section(
        &mut b,
        2,
        dynstr_off,
        3,
        0,
        0,
        0x100,
        strs.len() as u64,
        0,
        0,
    );
    put_section(&mut b, 3, relaplt_off, 4, 0, 0, 0x400, 24, 1, 24);
    put_section(&mut b, 4, reladyn_off, 4, 0, 0, 0x500, 24, 1, 24);
    put_section(&mut b, 5, symtab_off, 2, 0, 0, 0x300, 48, 6, 24);
    put_section(
        &mut b,
        6,
        strtab_off,
        3,
        0,
        0,
        0x120,
        strs.len() as u64,
        0,
        0,
    );
    put_section(&mut b, 7, plt_off, 1, 0x6, 0x401000, 0x600, 0x20, 0, 0);
    put_section(
        &mut b,
        8,
        shstrtab_off,
        3,
        0,
        0,
        0x700,
        shstr.len() as u64,
        0,
        0,
    );
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELF64
    b[5] = 1; // little-endian
    b[6] = 1;
    put16(&mut b, 16, 2);
    put16(&mut b, 18, 62); // EM_X86_64
    put32(&mut b, 20, 1);
    put64(&mut b, 40, 0x1000); // e_shoff
    put16(&mut b, 52, 64);
    put16(&mut b, 58, 64); // e_shentsize
    put16(&mut b, 60, 9); // e_shnum
    put16(&mut b, 62, 8); // e_shstrndx
    b
}

#[test]
fn got_and_data_symbols_from_relocations() {
    let bytes = build_got_test_elf();
    let db = load(&bytes, None).unwrap();
    // Duplicate .symtab/.dynsym OBJECT symbol is kept once (first wins).
    assert_eq!(db.data_symbols, vec![(0x404020, "my_object".to_string())]);
    assert!(
        db.got_names.contains(&(0x404018, "printf".to_string())),
        "{:?}",
        db.got_names
    );
    assert!(
        db.got_names.contains(&(0x404020, "my_object".to_string())),
        "{:?}",
        db.got_names
    );
    // Relocation sym 1, behind the leading null dynsym entry, must
    // resolve to printf's PLT stub, not to the next symbol.
    let printf = db
        .imports
        .iter()
        .find(|i| i.name == "printf")
        .expect("printf import");
    assert_eq!(printf.addr, Some(0x401010));
    // Data symbols resolve by address; GOT slots deliberately do not.
    assert_eq!(db.name_for_addr(0x404020).as_deref(), Some("my_object"));
    assert_eq!(db.name_for_addr(0x404018), None);
}

// ---- from src/formats/pe.rs ----
#[test]
fn rejects_non_pe() {
    assert!(!PeLoader.detect(b"MZxxxx"));
    assert!(PeLoader.load(b"MZxxxx", None).is_err());
}

/// Minimal PE header carrying one COFF machine type: MZ + `PE\0\0` +
/// the COFF machine field, no sections and no directories.
fn pe_with_machine(machine: u16) -> Vec<u8> {
    let mut b = vec![0u8; 0x100];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    b
}

/// `(isa, arch)` the public loader reports for a COFF machine type;
/// replaces the private `isa_for_machine` mapping this test used to
/// call directly. The unknown-machine arch surfaces as
/// `unknown machine 0x…` in `Database::arch`.
fn isa_and_arch(machine: u16) -> (String, String) {
    let db = load(&pe_with_machine(machine), None).expect("synthetic PE loads");
    (db.isa, db.arch)
}

#[test]
fn machine_mapping() {
    assert_eq!(
        isa_and_arch(0x8664),
        ("x86_64".to_string(), "MetaPC (x86-64)".to_string())
    );
    assert_eq!(
        isa_and_arch(0x014c),
        ("i386".to_string(), "Intel 80386".to_string())
    );
    for m in [0x01c0, 0x01c2, 0x01c4] {
        assert_eq!(
            isa_and_arch(m),
            ("aarch32".to_string(), "ARM (Windows)".to_string())
        );
    }
    assert_eq!(
        isa_and_arch(0xaa64),
        ("aarch64".to_string(), "ARM AArch64".to_string())
    );
    assert_eq!(
        isa_and_arch(0x5032),
        ("rv32".to_string(), "RISC-V 32".to_string())
    );
    assert_eq!(
        isa_and_arch(0x5064),
        ("rv64".to_string(), "RISC-V 64".to_string())
    );
    assert_eq!(isa_and_arch(0x5128).0, "rv64");
    assert_eq!(
        isa_and_arch(0x01f0),
        ("ppc32".to_string(), "PowerPC 32".to_string())
    );
    assert_eq!(isa_and_arch(0x01f1).0, "ppc32");
    assert_eq!(
        isa_and_arch(0x9999),
        ("x86_64".to_string(), "unknown machine 0x9999".to_string())
    );
}

#[test]
fn entry_point_function_from_text_section() {
    // Minimal PE32+: MZ + PE + COFF + optional header + one .text section.
    let mut b = vec![0u8; 0x210];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
    b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
    b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // PE32+ opt hdr
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    b[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // image base
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // dirs, all zero
    let sec = opt + 240;
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&16u32.to_le_bytes()); // vsize
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA (RVA)
    b[sec + 16..sec + 20].copy_from_slice(&16u32.to_le_bytes()); // raw size
    b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
    b[0x200..0x204].copy_from_slice(&[0xc3, 0xc3, 0xc3, 0xc3]); // ret bytes at entry
    let db = load(&b, None).expect("synthetic PE loads");
    assert_eq!(db.entry, 0x1_4000_0000 + 0x1000);
    let f = db
        .functions
        .iter()
        .find(|f| f.addr == db.entry)
        .expect("function at entry");
    assert_eq!(f.name, "start");
}

#[test]
fn coff_symtab_populates_data_symbols() {
    // Minimal PE32+ with .text + .rdata and a COFF symbol table at
    // 0x220 holding `_ZTI3Foo` (name in the string table, followed
    // by one auxiliary entry) and `_ZTV3Foo` (inline name).
    let mut b = vec![0u8; 0x400];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
    b[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes()); // sections
    b[coff + 8..coff + 12].copy_from_slice(&0x220u32.to_le_bytes()); // symtab ptr
    b[coff + 12..coff + 16].copy_from_slice(&3u32.to_le_bytes()); // 2 syms + 1 aux
    b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // PE32+ opt hdr
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    b[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // image base
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // dirs, all zero
    let sec = opt + 240;
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&16u32.to_le_bytes()); // vsize
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA (RVA)
    b[sec + 16..sec + 20].copy_from_slice(&16u32.to_le_bytes()); // raw size
    b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
    let sec = sec + 40;
    b[sec..sec + 8].copy_from_slice(b".rdata\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&16u32.to_le_bytes()); // vsize
    b[sec + 12..sec + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VA (RVA)
    b[sec + 16..sec + 20].copy_from_slice(&16u32.to_le_bytes()); // raw size
    b[sec + 20..sec + 24].copy_from_slice(&0x210u32.to_le_bytes()); // raw ptr
    b[sec + 36..sec + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes()); // init data|read
    b[0x200..0x204].copy_from_slice(&[0xc3, 0xc3, 0xc3, 0xc3]); // ret bytes at entry
    // Symbol 0: `_ZTI3Foo` via the string table (offset 4), value is
    // an RVA below `image_base`, defined in section 2, with one aux.
    let s0 = 0x220usize;
    b[s0 + 4..s0 + 8].copy_from_slice(&4u32.to_le_bytes()); // string-table offset
    b[s0 + 8..s0 + 12].copy_from_slice(&0x2000u32.to_le_bytes()); // value
    b[s0 + 12..s0 + 14].copy_from_slice(&2i16.to_le_bytes()); // section .rdata
    b[s0 + 16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
    b[s0 + 17] = 1; // one auxiliary entry follows
    // Auxiliary entry: shaped like a defined symbol so that failing
    // to skip it would leak `AUXJUNK` into `data_symbols`.
    let aux = s0 + 18;
    b[aux..aux + 8].copy_from_slice(b"AUXJUNK\0");
    b[aux + 8..aux + 12].copy_from_slice(&0x2018u32.to_le_bytes());
    b[aux + 12..aux + 14].copy_from_slice(&2i16.to_le_bytes());
    b[aux + 16] = 2;
    // Symbol 1: `_ZTV3Foo` inline (exactly 8 bytes).
    let s1 = s0 + 36;
    b[s1..s1 + 8].copy_from_slice(b"_ZTV3Foo");
    b[s1 + 8..s1 + 12].copy_from_slice(&0x2010u32.to_le_bytes()); // value (RVA)
    b[s1 + 12..s1 + 14].copy_from_slice(&2i16.to_le_bytes()); // section .rdata
    b[s1 + 16] = 2; // IMAGE_SYM_CLASS_EXTERNAL
    // String table at the end of the symbol table.
    let strtab = s0 + 3 * 18;
    b[strtab..strtab + 4].copy_from_slice(&13u32.to_le_bytes()); // 4 + len("_ZTI3Foo\0")
    b[strtab + 4..strtab + 13].copy_from_slice(b"_ZTI3Foo\0");
    let db = load(&b, None).expect("synthetic PE loads");
    assert!(
        db.data_symbols
            .contains(&(0x1_4000_0000u64 + 0x2000, "_ZTI3Foo".to_string())),
        "{:?}",
        db.data_symbols
    );
    assert!(
        db.data_symbols
            .contains(&(0x1_4000_0000u64 + 0x2010, "_ZTV3Foo".to_string())),
        "{:?}",
        db.data_symbols
    );
    assert_eq!(db.data_symbols.len(), 2, "{:?}", db.data_symbols);
}

// ---- from src/formats/macho.rs ----
#[test]
fn rejects_non_macho() {
    assert!(MachoLoader.load(b"\x7fELFxx", None).is_err());
}

// ---- from src/formats/coff.rs ----
#[test]
fn coff_detects_riscv_and_thumb_machines() {
    for machine in [0x5032u16, 0x5064, 0x5128, 0xaa64, 0x01c2] {
        let mut hdr = vec![0u8; 60];
        hdr[0..2].copy_from_slice(&machine.to_le_bytes());
        hdr[2] = 1;
        assert!(CoffLoader.detect(&hdr), "machine 0x{machine:04x}");
    }
}

#[test]
fn ecoff_detects_magics() {
    // 0x0162 is an LE ECOFF magic (was the private `ECOFF_MAGICS_LE`).
    assert!(EcoffLoader.detect(&0x0162u16.to_le_bytes()));
    assert!(EcoffLoader.detect(&[0x62, 0x01, 0, 0]));
    assert!(EcoffLoader.detect(&[0x01, 0x60, 0, 0]));
    assert!(!EcoffLoader.detect(b"\x7fELF"));
}

// ---- from src/formats/aout.rs ----
#[test]
fn detects_magics() {
    assert!(AoutLoader.detect(&0x10bu32.to_le_bytes()));
    assert!(AoutLoader.detect(&0x108u32.to_be_bytes()));
    assert!(!AoutLoader.detect(b"\x7fELFxxxx"));
}
// ---- from src/formats/amiga.rs ----
fn amiga_w32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn amiga_w16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn amiga_padded_name(buf: &mut Vec<u8>, name: &str) {
    let longs = (name.len() + 3) / 4;
    amiga_w32(buf, longs as u32);
    let mut body = name.as_bytes().to_vec();
    body.resize(longs * 4, 0);
    buf.extend_from_slice(&body);
}

/// Header with `sizes` raw size words (longs, plus flag bits)
/// for hunks first..=last, no resident names.
fn amiga_header(buf: &mut Vec<u8>, sizes: &[u32]) {
    amiga_w32(buf, HUNK_HEADER);
    amiga_w32(buf, 0);
    amiga_w32(buf, sizes.len() as u32);
    amiga_w32(buf, 0);
    amiga_w32(buf, (sizes.len() - 1) as u32);
    for &s in sizes {
        amiga_w32(buf, s);
    }
}

fn amiga_code_hunk(buf: &mut Vec<u8>, payload: &[u8]) {
    assert_eq!(payload.len() % 4, 0);
    amiga_w32(buf, HUNK_CODE);
    amiga_w32(buf, (payload.len() / 4) as u32);
    buf.extend_from_slice(payload);
}

fn amiga_data_hunk_open(buf: &mut Vec<u8>, payload: &[u8]) {
    assert_eq!(payload.len() % 4, 0);
    amiga_w32(buf, HUNK_DATA);
    amiga_w32(buf, (payload.len() / 4) as u32);
    buf.extend_from_slice(payload);
}

#[test]
fn code_data_reloc32_and_symbol() {
    // Hunk 0 CODE: rts (0x4E75), nop (0x4E71). Hunk 1 DATA
    // (chip memory, raw size 0x4000_0002): longword 8, then
    // DEADBEEF. Bases (cumulative): code 0, data 4.
    // RELOC32 on the DATA hunk targeting hunk 1 at offset 0:
    // 8 + base(1)=4 -> 12. SYMBOL "_start" = 0 on the CODE hunk.
    let mut b = Vec::new();
    amiga_header(&mut b, &[1, 0x4000_0002]);
    amiga_code_hunk(&mut b, &[0x4E, 0x75, 0x4E, 0x71]);
    amiga_w32(&mut b, HUNK_SYMBOL);
    amiga_padded_name(&mut b, "_start");
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, HUNK_END);
    amiga_data_hunk_open(&mut b, &[0, 0, 0, 8, 0xDE, 0xAD, 0xBE, 0xEF]);
    amiga_w32(&mut b, HUNK_RELOC32);
    amiga_w32(&mut b, 1);
    amiga_w32(&mut b, 1);
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, HUNK_END);

    let loader = AmigaLoader;
    assert!(loader.detect(&b));
    let db = loader.load(&b, Some(PathBuf::from("prog"))).unwrap();
    assert_eq!(db.format, "amiga-hunk");
    assert_eq!(db.isa, "mc68k");
    assert_eq!(db.entry, 0);
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, "HUNK_CODE_0");
    assert_eq!(db.segments[0].addr, 0);
    assert!(db.segments[0].executable);
    assert_eq!(db.segments[0].data, vec![0x4E, 0x75, 0x4E, 0x71]);
    assert_eq!(db.segments[1].name, "HUNK_DATA_1");
    assert_eq!(db.segments[1].addr, 4);
    assert!(!db.segments[1].executable);
    assert!(db.segments[1].writable);
    // 8 + data base (4) = 12 after the applied RELOC32.
    assert_eq!(
        db.segments[1].data,
        vec![0, 0, 0, 12, 0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(db.data_symbols, vec![(0u64, "_start".to_string())]);
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].addr, 0);
    assert_eq!(db.functions[0].end, 4);
    assert_eq!(db.functions[0].name, "_start");
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("2 hunk(s)"), "{msgs}");
    assert!(msgs.contains("1 chip"), "{msgs}");
    assert!(msgs.contains("1 relocation(s) applied"), "{msgs}");
    assert!(msgs.contains("MC68000"), "{msgs}");
}

#[test]
fn detect_only_header_magic() {
    let loader = AmigaLoader;
    assert!(loader.detect(&[0, 0, 0x03, 0xF3, 0, 0, 0, 0]));
    assert!(!loader.detect(&[0x7F, b'E', b'L', b'F']));
    assert!(!loader.detect(&[0, 0, 0x03, 0xE7, 0, 0, 0, 0]));
    assert!(!loader.detect(&[]));
    assert!(!loader.detect(&[0, 0, 3]));
    // HUNK_UNIT (object file) is refused by load, not detected.
    let mut b = Vec::new();
    amiga_w32(&mut b, 0x3E7);
    let err = loader.load(&b, None).unwrap_err();
    assert!(err.contains("HUNK_UNIT"), "{err}");
}

#[test]
fn bss_zero_filled_and_capped() {
    // CODE (1 long) + BSS (2 longs = 8 zero bytes) at base 4.
    let mut b = Vec::new();
    amiga_header(&mut b, &[1, 2]);
    amiga_code_hunk(&mut b, &[0x4E, 0x75, 0x4E, 0x71]);
    amiga_w32(&mut b, HUNK_END);
    amiga_w32(&mut b, HUNK_BSS);
    amiga_w32(&mut b, 2);
    amiga_w32(&mut b, HUNK_END);
    let db = AmigaLoader.load(&b, None).unwrap();
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[1].name, "HUNK_BSS_1");
    assert_eq!(db.segments[1].addr, 4);
    assert_eq!(db.segments[1].data, vec![0u8; 8]);

    // One long past the 16 MiB cap must error, not allocate.
    let mut b = Vec::new();
    amiga_header(&mut b, &[1, (MAX_BSS_BYTES / 4 + 1) as u32]);
    amiga_code_hunk(&mut b, &[0x4E, 0x75, 0x4E, 0x71]);
    amiga_w32(&mut b, HUNK_END);
    amiga_w32(&mut b, HUNK_BSS);
    amiga_w32(&mut b, (MAX_BSS_BYTES / 4 + 1) as u32);
    amiga_w32(&mut b, HUNK_END);
    let err = AmigaLoader.load(&b, None).unwrap_err();
    assert!(err.contains("BSS"), "{err}");
    assert!(err.contains("16 MiB"), "{err}");
}

#[test]
fn resident_names_debug_and_short_reloc() {
    // Resident library "dos.library", CODE with a DEBUG block,
    // DATA with a DREL32 (0x3F7) short relocation targeting
    // itself: word 5 + base(1)=4 -> 9. Short groups here are
    // 4 words (even), so no padding word follows.
    let mut b = Vec::new();
    amiga_w32(&mut b, HUNK_HEADER);
    amiga_padded_name(&mut b, "dos.library");
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, 2);
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, 1);
    amiga_w32(&mut b, 1);
    amiga_w32(&mut b, 2);
    amiga_code_hunk(&mut b, &[0x4E, 0x75, 0x4E, 0x71]);
    amiga_w32(&mut b, HUNK_DEBUG);
    amiga_w32(&mut b, 1);
    amiga_w32(&mut b, 0xDEAD_BEEF);
    amiga_w32(&mut b, HUNK_END);
    amiga_data_hunk_open(&mut b, &[0, 0, 0, 5, 0, 0, 0, 0]);
    amiga_w32(&mut b, HUNK_DREL32);
    amiga_w16(&mut b, 1);
    amiga_w16(&mut b, 1);
    amiga_w16(&mut b, 0);
    amiga_w16(&mut b, 0);
    amiga_w32(&mut b, HUNK_END);

    let db = AmigaLoader.load(&b, None).unwrap();
    assert_eq!(db.segments[1].data[..4], [0, 0, 0, 9]);
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("dos.library"), "{msgs}");
    assert!(msgs.contains("1 HUNK_DEBUG"), "{msgs}");
    assert!(msgs.contains("1 relocation(s) applied"), "{msgs}");
}

#[test]
fn truncated_and_bad_reloc_error() {
    // CODE promises 2 longs, file holds 1.
    let mut b = Vec::new();
    amiga_header(&mut b, &[2]);
    amiga_w32(&mut b, HUNK_CODE);
    amiga_w32(&mut b, 2);
    b.extend_from_slice(&[0x4E, 0x75, 0x4E, 0x71]);
    let err = AmigaLoader.load(&b, None).unwrap_err();
    assert!(err.contains("truncated"), "{err}");

    // RELOC32 offset past the end of its hunk.
    let mut b = Vec::new();
    amiga_header(&mut b, &[1]);
    amiga_code_hunk(&mut b, &[0x4E, 0x75, 0x4E, 0x71]);
    amiga_w32(&mut b, HUNK_RELOC32);
    amiga_w32(&mut b, 1);
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, 0x40);
    amiga_w32(&mut b, 0);
    amiga_w32(&mut b, HUNK_END);
    let err = AmigaLoader.load(&b, None).unwrap_err();
    assert!(err.contains("out of range"), "{err}");
}

// ---- from src/formats/bitcode.rs ----
// Hand-encoded synthetic streams. The writer mirrors the LLVM
// writer (`BitstreamWriter`): bits LSB-first within each field,
// VBR chunks of (width-1) data bits low-first with the high bit
// as continuation, ENTER_SUBBLOCK is
// [id@cur_width, blockid VBR8, newwidth VBR4, align32, len32]
// with len backpatched in 32-bit words after the length word,
// END_BLOCK is [0@cur_width, align32]. Root abbrev width is 2
// after the 4-byte `BC\xc0\xde` magic (nibbles 0, C, E, D).
#[derive(Clone, Copy)]
enum BitcodeSpec {
    Lit(u64),
    Fixed(u32),
    Vbr(u32),
    Array,
    Char6,
    Blob,
}

struct BitcodeBitWriter {
    bytes: Vec<u8>,
    bit_pos: u64,
    size_words: Vec<u64>,
}

impl BitcodeBitWriter {
    fn new() -> Self {
        let mut w = BitcodeBitWriter {
            bytes: Vec::new(),
            bit_pos: 0,
            size_words: Vec::new(),
        };
        w.emit(b'B' as u64, 8);
        w.emit(b'C' as u64, 8);
        w.emit(0x0, 4);
        w.emit(0xC, 4);
        w.emit(0xE, 4);
        w.emit(0xD, 4);
        w
    }

    fn emit(&mut self, value: u64, width: u32) {
        for i in 0..width {
            let idx = (self.bit_pos / 8) as usize;
            if idx >= self.bytes.len() {
                self.bytes.resize(idx + 1, 0);
            }
            if (value >> i) & 1 == 1 {
                self.bytes[idx] |= 1 << (self.bit_pos % 8);
            }
            self.bit_pos += 1;
        }
    }

    fn emit_vbr(&mut self, mut value: u64, chunk: u32) {
        let threshold = 1u64 << (chunk - 1);
        while value >= threshold {
            self.emit((value & (threshold - 1)) | threshold, chunk);
            value >>= chunk - 1;
        }
        self.emit(value, chunk);
    }

    fn align32(&mut self) {
        while self.bit_pos % 32 != 0 {
            self.emit(0, 1);
        }
    }

    fn enter_block(&mut self, cur_width: u32, block_id: u64, new_width: u32) {
        self.emit(ABBREV_ENTER_SUBBLOCK as u64, cur_width);
        self.emit_vbr(block_id, 8);
        self.emit_vbr(new_width as u64, 4);
        self.align32();
        self.size_words.push(self.bit_pos);
        self.emit(0, 32);
    }

    fn exit_block(&mut self, cur_width: u32) {
        self.emit(ABBREV_END_BLOCK as u64, cur_width);
        self.align32();
        let start = self.size_words.pop().expect("balanced blocks");
        let words = (self.bit_pos / 32) - (start / 32) - 1;
        let at = (start / 8) as usize;
        self.bytes[at..at + 4].copy_from_slice(&(words as u32).to_le_bytes());
    }

    fn define_abbrev(&mut self, cur_width: u32, ops: &[BitcodeSpec]) {
        self.emit(ABBREV_DEFINE_ABBREV as u64, cur_width);
        self.emit_vbr(ops.len() as u64, 5);
        for op in ops {
            match *op {
                BitcodeSpec::Lit(v) => {
                    self.emit(1, 1);
                    self.emit_vbr(v, 8);
                }
                BitcodeSpec::Fixed(w) => {
                    self.emit(0, 1);
                    self.emit(1, 3);
                    self.emit_vbr(w as u64, 5);
                }
                BitcodeSpec::Vbr(w) => {
                    self.emit(0, 1);
                    self.emit(2, 3);
                    self.emit_vbr(w as u64, 5);
                }
                BitcodeSpec::Array => {
                    self.emit(0, 1);
                    self.emit(3, 3);
                }
                BitcodeSpec::Char6 => {
                    self.emit(0, 1);
                    self.emit(4, 3);
                }
                BitcodeSpec::Blob => {
                    self.emit(0, 1);
                    self.emit(5, 3);
                }
            }
        }
    }

    fn emit_unabbrev(&mut self, cur_width: u32, code: u64, ops: &[u64]) {
        self.emit(ABBREV_UNABBREV_RECORD as u64, cur_width);
        self.emit_vbr(code, 6);
        self.emit_vbr(ops.len() as u64, 6);
        for op in ops {
            self.emit_vbr(*op, 6);
        }
    }

    fn emit_blob_record(&mut self, cur_width: u32, abbrev_id: u64, data: &[u8]) {
        self.emit(abbrev_id, cur_width);
        self.emit_vbr(data.len() as u64, 6);
        self.align32();
        for b in data {
            self.emit(*b as u64, 8);
        }
        self.align32();
    }

    fn finish(mut self) -> Vec<u8> {
        while self.bit_pos % 8 != 0 {
            self.emit(0, 1);
        }
        while self.bytes.len() % 4 != 0 {
            self.bytes.push(0);
        }
        self.bytes
    }
}

fn bitcode_str_ops(text: &str) -> Vec<u64> {
    text.bytes().map(|b| b as u64).collect()
}

/// BC header + MODULE(width 3) holding VERSION=2, TRIPLE,
/// SOURCE_FILENAME, one v2 FUNCTION (strtab off 0 size 3, type
/// 2), and one FUNCTION_BLOCK with a single empty RET record.
fn bitcode_minimal_module_stream() -> Vec<u8> {
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, MODULE_BLOCK_ID as u64, 3);
    w.emit_unabbrev(3, MODULE_CODE_VERSION, &[2]);
    w.emit_unabbrev(
        3,
        MODULE_CODE_TRIPLE,
        &bitcode_str_ops("x86_64-pc-linux-gnu"),
    );
    w.emit_unabbrev(3, MODULE_CODE_SOURCE_FILENAME, &bitcode_str_ops("tiny.c"));
    w.emit_unabbrev(3, MODULE_CODE_FUNCTION, &[0, 3, 2, 0, 0]);
    w.enter_block(3, FUNCTION_BLOCK_ID as u64, 2);
    w.emit_unabbrev(2, 10, &[]);
    w.exit_block(2);
    w.exit_block(3);
    w.finish()
}

#[test]
fn minimal_module_version_triple_function() {
    let info = parse_bitcode(&bitcode_minimal_module_stream()).unwrap();
    assert_eq!(info.wrapper, None);
    assert_eq!(info.module_version, Some(2));
    assert_eq!(info.triple.as_deref(), Some("x86_64-pc-linux-gnu"));
    assert_eq!(info.source_filename.as_deref(), Some("tiny.c"));
    assert_eq!(info.module_count, 1);
    assert_eq!(info.function_block_count, 1);
    assert_eq!(info.function_count(), 1);
    let func = &info.functions[0];
    assert_eq!(func.strtab_offset, Some(0));
    assert_eq!(func.strtab_size, Some(3));
    assert_eq!(func.type_index, Some(2));
    assert!(!func.is_declaration);
    // No STRTAB in this stream: count-only fallback, no name.
    assert_eq!(func.name, None);
}

#[test]
fn strtab_blob_resolves_function_name() {
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, MODULE_BLOCK_ID as u64, 3);
    w.emit_unabbrev(3, MODULE_CODE_VERSION, &[2]);
    w.emit_unabbrev(3, MODULE_CODE_FUNCTION, &[0, 3, 2, 0, 0]);
    w.exit_block(3);
    // STRTAB_BLOCK (23) at top level: in-block abbrev
    // [literal 1, Blob], then the blob record carrying "add".
    w.enter_block(2, STRTAB_BLOCK_ID as u64, 3);
    w.define_abbrev(3, &[BitcodeSpec::Lit(STRTAB_BLOB), BitcodeSpec::Blob]);
    w.emit_blob_record(3, 4, b"add");
    w.exit_block(3);
    let info = parse_bitcode(&w.finish()).unwrap();
    assert_eq!(info.function_count(), 1);
    assert_eq!(info.functions[0].name.as_deref(), Some("add"));
    assert_eq!(info.named_function_count(), 1);
}

#[test]
fn blockinfo_abbrev_seeds_later_subblock() {
    // BLOCKINFO inside MODULE: SETBID 17, then an abbrev for
    // TYPE_BLOCK [literal 7 (INTEGER), Fixed(6)]. The TYPE
    // block entered afterwards must inherit it as abbrev id 4.
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, MODULE_BLOCK_ID as u64, 2);
    w.emit_unabbrev(2, MODULE_CODE_VERSION, &[2]);
    w.enter_block(2, BLOCKINFO_BLOCK_ID as u64, 2);
    w.emit_unabbrev(2, BLOCKINFO_CODE_SETBID, &[TYPE_BLOCK_ID as u64]);
    w.define_abbrev(2, &[BitcodeSpec::Lit(7), BitcodeSpec::Fixed(6)]);
    w.exit_block(2);
    w.enter_block(2, TYPE_BLOCK_ID as u64, 3);
    w.emit(4, 3);
    w.emit(32, 6);
    w.emit_unabbrev(3, TYPE_CODE_NUMENTRY, &[6]);
    w.exit_block(3);
    w.exit_block(2);
    let info = parse_bitcode(&w.finish()).unwrap();
    // NUMENTRY declares 6 even though one INTEGER record follows.
    assert_eq!(info.type_count, 6);
    assert_eq!(info.abbrev_count, 1);
}

#[test]
fn identification_string_and_array_abbrev() {
    // IDENTIFICATION_BLOCK (13) with an in-block abbrev
    // [literal 1, Array, Fixed(8)] spelling "LLVM".
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, IDENTIFICATION_BLOCK_ID as u64, 3);
    w.define_abbrev(
        3,
        &[
            BitcodeSpec::Lit(IDENTIFICATION_CODE_STRING),
            BitcodeSpec::Array,
            BitcodeSpec::Fixed(8),
        ],
    );
    w.emit(4, 3);
    w.emit_vbr(4, 6);
    for b in b"LLVM" {
        w.emit(*b as u64, 8);
    }
    w.exit_block(3);
    w.enter_block(2, MODULE_BLOCK_ID as u64, 2);
    w.emit_unabbrev(2, MODULE_CODE_VERSION, &[2]);
    w.exit_block(2);
    let info = parse_bitcode(&w.finish()).unwrap();
    assert_eq!(info.identification_string.as_deref(), Some("LLVM"));
}

#[test]
fn abbreviated_module_records_char6_and_vbr() {
    // TRIPLE via [literal 2, Array, Char6] ("x86_64" is all in the
    // Char6 alphabet) and FUNCTION via
    // [literal 8, Vbr(6), Vbr(6), Vbr(6), Fixed(1)].
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, MODULE_BLOCK_ID as u64, 4);
    w.emit_unabbrev(4, MODULE_CODE_VERSION, &[2]);
    w.define_abbrev(
        4,
        &[
            BitcodeSpec::Lit(MODULE_CODE_TRIPLE),
            BitcodeSpec::Array,
            BitcodeSpec::Char6,
        ],
    );
    w.define_abbrev(
        4,
        &[
            BitcodeSpec::Lit(MODULE_CODE_FUNCTION),
            BitcodeSpec::Vbr(6),
            BitcodeSpec::Vbr(6),
            BitcodeSpec::Vbr(6),
            BitcodeSpec::Fixed(1),
        ],
    );
    w.emit(4, 4);
    w.emit_vbr(6, 6);
    for code in [23u64, 60, 58, 63, 58, 56] {
        // x 8 6 _ 6 4 in Char6 (a=0.., A=26.., 0=52.., '.'=62, '_'=63)
        w.emit(code, 6);
    }
    w.emit(5, 4);
    w.emit_vbr(0, 6);
    w.emit_vbr(3, 6);
    w.emit_vbr(2, 6);
    w.emit(0, 1);
    w.exit_block(4);
    let info = parse_bitcode(&w.finish()).unwrap();
    assert_eq!(info.triple.as_deref(), Some("x86_64"));
    assert_eq!(info.function_count(), 1);
    assert_eq!(info.functions[0].strtab_offset, Some(0));
    assert_eq!(info.functions[0].strtab_size, Some(3));
    assert_eq!(info.functions[0].type_index, Some(2));
}

#[test]
fn wrapper_header_points_at_inner_stream() {
    let inner = bitcode_minimal_module_stream();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&WRAPPER_MAGIC.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&20u32.to_le_bytes());
    bytes.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&0x0100_0007u32.to_le_bytes());
    bytes.extend_from_slice(&inner);
    let info = parse_bitcode(&bytes).unwrap();
    let w = info.wrapper.expect("wrapper");
    assert_eq!(w.version, 0);
    assert_eq!(w.offset, 20);
    assert_eq!(w.size as usize, inner.len());
    assert_eq!(w.cpu_type, 0x0100_0007);
    assert_eq!(info.module_version, Some(2));
    assert_eq!(info.function_count(), 1);
    assert!(info.functions[0].file_offset >= 20);
}

#[test]
fn malformed_streams_error() {
    assert!(parse_bitcode(b"not bitcode").is_err());
    assert!(parse_bitcode(&[]).is_err());

    let mut truncated = bitcode_minimal_module_stream();
    truncated.truncate(truncated.len() - 8);
    let err = parse_bitcode(&truncated).unwrap_err();
    assert!(
        err.contains("end of bitstream") || err.contains("past end") || err.contains("block"),
        "{err}"
    );

    // Invalid abbrev id 7 with no abbrevs defined in the block.
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, MODULE_BLOCK_ID as u64, 3);
    w.emit(7, 3);
    w.exit_block(3);
    let err = parse_bitcode(&w.finish()).unwrap_err();
    assert!(err.contains("invalid abbrev id 7"), "{err}");

    // Block length claiming far more words than the stream holds.
    let mut w = BitcodeBitWriter::new();
    w.emit(ABBREV_ENTER_SUBBLOCK as u64, 2);
    w.emit_vbr(MODULE_BLOCK_ID as u64, 8);
    w.emit_vbr(2, 4);
    w.align32();
    w.emit(u32::MAX as u64, 32);
    w.emit_unabbrev(2, MODULE_CODE_VERSION, &[2]);
    let err = parse_bitcode(&w.finish()).unwrap_err();
    assert!(err.contains("past stream end"), "{err}");
}

#[test]
fn detect_and_loader_shape() {
    let loader = BitcodeLoader;
    assert!(loader.detect(&bitcode_minimal_module_stream()));
    assert!(!loader.detect(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!loader.detect(b""));

    // Version-only module: zero FUNCTION records.
    let mut w = BitcodeBitWriter::new();
    w.enter_block(2, MODULE_BLOCK_ID as u64, 2);
    w.emit_unabbrev(2, MODULE_CODE_VERSION, &[2]);
    w.exit_block(2);
    let with_strtab_name = {
        let mut w = BitcodeBitWriter::new();
        w.enter_block(2, MODULE_BLOCK_ID as u64, 3);
        w.emit_unabbrev(3, MODULE_CODE_VERSION, &[2]);
        w.emit_unabbrev(3, MODULE_CODE_FUNCTION, &[0, 3, 2, 0, 0]);
        w.exit_block(3);
        w.enter_block(2, STRTAB_BLOCK_ID as u64, 3);
        w.define_abbrev(3, &[BitcodeSpec::Lit(STRTAB_BLOB), BitcodeSpec::Blob]);
        w.emit_blob_record(3, 4, b"add");
        w.exit_block(3);
        w.finish()
    };
    let db = loader
        .load(&with_strtab_name, Some(PathBuf::from("tiny.bc")))
        .unwrap();
    assert_eq!(db.format, "llvm-bitcode");
    assert_eq!(db.isa, "");
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].data.len(), with_strtab_name.len());
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "add");
    assert!(db.functions[0].instructions.is_empty());
    assert!(
        db.load_messages.iter().any(|m| m.contains("add")),
        "{:?}",
        db.load_messages
    );

    let empty_bytes = w.finish();
    let db = loader.load(&empty_bytes, None).unwrap();
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "llvm_module");
}

// ---- from src/formats/gb.rs ----
/// Recompute and store the header checksum at 0x14D.
fn gb_fix_header_checksum(rom: &mut [u8]) {
    // Pan Docs: x = 0; for byte in 0x134..=0x14C { x = x - byte - 1 }
    let mut x: u8 = 0;
    for &b in &rom[0x134..=0x14C] {
        x = x.wrapping_sub(b).wrapping_sub(1);
    }
    rom[0x14D] = x;
}

/// Recompute and store the big-endian global checksum at 0x14E-0x14F.
fn gb_fix_global_checksum(rom: &mut [u8]) {
    // Pan Docs: sum of all ROM bytes except 0x14E-0x014F themselves.
    let sum: u16 = rom
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != 0x14E && *i != 0x14F)
        .fold(0u16, |s, (_, &b)| s.wrapping_add(b as u16));
    rom[0x14E..0x150].copy_from_slice(&sum.to_be_bytes());
}

/// Synthetic 32 KiB ROM ONLY image: entry `JP $0150`, title
/// "TESTROM", type 0x00, ROM size code 0; code at 0x150 is
/// `LD A,1` (3E 01) `RET` (C9).
fn gb_build_rom() -> Vec<u8> {
    let mut rom = vec![0u8; 0x8000];
    rom[0x100..0x103].copy_from_slice(&[0xC3, 0x50, 0x01]); // JP $0150
    rom[0x104..0x134].copy_from_slice(&NINTENDO_LOGO);
    rom[0x134..0x13B].copy_from_slice(b"TESTROM");
    rom[0x147] = 0x00; // ROM ONLY
    rom[0x148] = 0x00; // 32 KiB
    rom[0x149] = 0x00; // no RAM
    gb_fix_header_checksum(&mut rom);
    rom[0x150..0x153].copy_from_slice(&[0x3E, 0x01, 0xC9]); // LD A,1; RET
    gb_fix_global_checksum(&mut rom);
    rom
}

#[test]
fn synthetic_rom_loads() {
    let rom = gb_build_rom();
    let loader = GbLoader;
    assert!(loader.detect(&rom));
    assert_eq!(loader.id(), "gb");
    let db = loader.load(&rom, None).expect("synthetic ROM loads");
    assert_eq!(db.entry, 0x0100);
    assert_eq!(db.title, "TESTROM");
    assert_eq!(db.format, "gb");
    assert_eq!(db.isa, "sm83");
    // Bank 0 fixed at 0x0000 (includes the header), bank 1 in the
    // switchable window at 0x4000.
    assert_eq!(db.segments.len(), 2);
    assert_eq!(
        (
            db.segments[0].name.as_str(),
            db.segments[0].addr,
            db.segments[0].data.len()
        ),
        ("ROM0", 0x0000, 0x4000)
    );
    assert_eq!(
        (
            db.segments[1].name.as_str(),
            db.segments[1].addr,
            db.segments[1].data.len()
        ),
        ("ROM1", 0x4000, 0x4000)
    );
    assert!(db.segments.iter().all(|s| s.executable && !s.writable));
    assert_eq!(db.strings.first().map(|s| s.text.as_str()), Some("TESTROM"));
    // Entry stub: the JP $0150 at 0x100, then main at 0x150.
    let start = &db.functions[0];
    assert_eq!((start.addr, start.name.as_str()), (0x0100, "start"));
    assert_eq!(start.instructions.len(), 1);
    assert_eq!(start.instructions[0].mnemonic, "jp");
    assert_eq!(start.instructions[0].target, Some(0x0150));
    assert_eq!(start.instructions[0].kind, InstrKind::Jump);
    let main = db
        .functions
        .iter()
        .find(|f| f.addr == 0x0150)
        .expect("main");
    assert_eq!(main.instructions.len(), 2);
    assert_eq!(
        (
            main.instructions[0].mnemonic.as_str(),
            main.instructions[0].operands.as_str()
        ),
        ("ld", "a, 0x01")
    );
    assert_eq!(main.instructions[1].mnemonic, "ret");
    assert_eq!(main.instructions[1].kind, InstrKind::Ret);
    // SM83 sweep of the code at 0x150 directly.
    let swept = decompilation_craft::isa::sm83::sweep(&rom[0x150..0x153], 0x150);
    assert_eq!(swept.len(), 2);
    assert_eq!(
        (swept[0].mnemonic.as_str(), swept[0].operands.as_str()),
        ("ld", "a, 0x01")
    );
    assert_eq!(swept[1].mnemonic, "ret");
    // Cartridge info and checksums are reported, not fatal.
    assert!(
        db.load_messages.iter().any(|m| m.contains("ROM ONLY")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("header checksum")),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("global checksum OK")),
        "{:?}",
        db.load_messages
    );
}

#[test]
fn detect_requires_logo() {
    let loader = GbLoader;
    assert!(!loader.detect(&[]));
    assert!(!loader.detect(&vec![0u8; 0x8000]));
    let mut rom = gb_build_rom();
    rom[0x104] = 0x00; // break the logo
    assert!(!loader.detect(&rom));
    let err = loader.load(&rom, None).unwrap_err();
    assert!(err.contains("logo"), "{err}");
}

#[test]
fn header_checksum_mismatch_is_error() {
    // Logo intact, title changed without fixing the checksum:
    // the boot ROM would lock up, so load() must refuse.
    let mut rom = gb_build_rom();
    rom[0x134] = b'U';
    assert!(GbLoader.detect(&rom));
    let err = GbLoader.load(&rom, None).unwrap_err();
    assert!(err.contains("header checksum"), "{err}");
}

#[test]
fn global_checksum_mismatch_warns_only() {
    // Corrupt a code byte outside the header checksum range and
    // leave the global checksum stale: warn, do not refuse.
    let mut rom = gb_build_rom();
    rom[0x200] = 0xFF;
    let db = GbLoader
        .load(&rom, None)
        .expect("global mismatch is a warning");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("global checksum mismatch")),
        "{:?}",
        db.load_messages
    );
}

#[test]
fn rom_size_mismatch_warns_and_skips_global() {
    // File shorter than the 32 KiB the size code promises.
    let mut rom = gb_build_rom();
    rom.truncate(0x6000);
    let db = GbLoader.load(&rom, None).expect("short file still loads");
    assert!(
        db.load_messages.iter().any(|m| m.contains("ROM size code")),
        "{:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.contains("global checksum OK")),
        "{:?}",
        db.load_messages
    );
    assert_eq!(db.segments[1].data.len(), 0x2000);
}

#[test]
fn cartridge_type_table() {
    assert_eq!(cartridge_type(0x00), Some("ROM ONLY"));
    assert_eq!(cartridge_type(0x01), Some("MBC1"));
    assert_eq!(cartridge_type(0x03), Some("MBC1+RAM+BATTERY"));
    assert_eq!(cartridge_type(0x05), Some("MBC2"));
    assert_eq!(cartridge_type(0x0F), Some("MBC3+TIMER+BATTERY"));
    assert_eq!(cartridge_type(0x10), Some("MBC3+TIMER+RAM+BATTERY"));
    assert_eq!(cartridge_type(0x13), Some("MBC3+RAM+BATTERY"));
    assert_eq!(cartridge_type(0x19), Some("MBC5"));
    assert_eq!(cartridge_type(0x1B), Some("MBC5+RAM+BATTERY"));
    assert_eq!(cartridge_type(0x04), None);
    // ROM / RAM size code tables.
    assert_eq!(rom_size_bytes(0x00), Some(32 * 1024));
    assert_eq!(rom_size_bytes(0x08), Some(8 * 1024 * 1024));
    assert_eq!(rom_size_bytes(0x52), Some(72 * 0x4000));
    assert_eq!(rom_size_bytes(0x09), None);
    assert_eq!(ram_size_bytes(0x00), Some(0));
    assert_eq!(ram_size_bytes(0x03), Some(32 * 1024));
    assert_eq!(ram_size_bytes(0x01), None);
}

#[test]
fn too_small_is_error() {
    assert!(GbLoader.load(&[0u8; 0x100], None).is_err());
}

// ---- from src/formats/ihex.rs ----
// Checksums below were computed with:
//   python3 -c 'def r(ll,a,t,d=b""): \
//     b=[ll,a>>8,a&255,t]+list(d); print(":"+ "".join(f"{x:02X}" \
//     for x in b+[(-sum(b))&255]))'
// e.g. :08010000554889E531C05DC3DB (LL=08 AAAA=0100 T=00
// data=55 48 89 E5 31 C0 5D C3, CC: sum=0x25 -> -sum=0xDB).

#[test]
fn simple_data_and_eof() {
    let text = b":08010000554889E531C05DC3DB\n:00000001FF\n";
    let (regions, entry) = parse_ihex_with_entry(text).unwrap();
    assert_eq!(entry, None);
    assert_eq!(
        regions,
        vec![(0x100, vec![0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3])]
    );
    assert_eq!(parse_ihex(text).unwrap(), regions);
}

#[test]
fn whitespace_crlf_and_gaps_split_regions() {
    // 0x90 at 0x0000, 0xC3 at 0x0010: a gap, so two regions.
    let text = b"  :01000000906F\r\n\t:01001000C32C\r\n\r\n:00000001FF\r\n";
    assert_eq!(
        parse_ihex(text).unwrap(),
        vec![(0u64, vec![0x90]), (0x10, vec![0xC3])]
    );
}

#[test]
fn contiguous_records_merge() {
    // 0x90 at 0x0000 and at 0x0001 are adjacent: one region.
    let text = b":01000000906F\n:01000100906E\n:00000001FF\n";
    assert_eq!(parse_ihex(text).unwrap(), vec![(0u64, vec![0x90, 0x90])]);
}

#[test]
fn extended_linear_above_64k_and_start_linear_entry() {
    let text = b":020000040001F9\n:01000000906F\n:0400000500010100F5\n:00000001FF\n";
    let (regions, entry) = parse_ihex_with_entry(text).unwrap();
    assert_eq!(regions, vec![(0x10000u64, vec![0x90])]);
    assert_eq!(entry, Some(0x0001_0100));
}

#[test]
fn extended_segment_base_shifts_by_four() {
    // Segment 0x1000 -> base 0x10000; data AA BB at offset 0.
    let text = b":020000021000EC\n:02000000AABB99\n:00000001FF\n";
    assert_eq!(
        parse_ihex(text).unwrap(),
        vec![(0x10000u64, vec![0xAA, 0xBB])]
    );
}

#[test]
fn start_segment_entry_is_cs_ip() {
    // CS=0x0001 IP=0x0010 -> entry (1 << 4) + 0x10 = 0x20.
    let text = b":0400000300010010E8\n:00000001FF\n";
    assert_eq!(parse_ihex_with_entry(text).unwrap().1, Some(0x20));
}

#[test]
fn ihex_bad_checksum_names_line() {
    // Correct CC would be DB; 00 is wrong.
    let text = b":08010000554889E531C05DC300\n:00000001FF\n";
    let err = parse_ihex(text).unwrap_err();
    assert!(err.contains("line 1"), "{err}");
    assert!(err.contains("bad checksum"), "{err}");
}

#[test]
fn truncated_line_names_line() {
    // Byte count says 8 data bytes; only 4 are present.
    let text = b":08010000554889E5\n:00000001FF\n";
    let err = parse_ihex(text).unwrap_err();
    assert!(err.contains("line 1"), "{err}");
    assert!(err.contains("truncated"), "{err}");
}

#[test]
fn unknown_record_type_and_missing_colon_error() {
    let err = parse_ihex(b":020000060001F7\n").unwrap_err();
    assert!(err.contains("unsupported record type 0x06"), "{err}");
    let err = parse_ihex(b"hello\n").unwrap_err();
    assert!(err.contains("line 1"), "{err}");
}

#[test]
fn missing_eof_and_zero_length_data_are_tolerated() {
    // libbfd: clean end of file returns success (ihex.c:473-477)
    // and a zero-length data record creates no section
    // (ihex.c:356).
    let text = b":01000000906F\n:00005000B0\n";
    assert_eq!(parse_ihex(text).unwrap(), vec![(0u64, vec![0x90])]);
}

#[test]
fn eof_address_is_entry_and_scan_stops_there() {
    // EOF len 2 at addr 0x0200 (libbfd ihex.c:380-385): entry
    // 0x200, and the data record after EOF is never seen.
    let text = b":01010000906E\n:02020001AABB96\n:01030000C339\n";
    let (regions, entry) = parse_ihex_with_entry(text).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
    assert_eq!(entry, Some(0x200));
}

#[test]
fn start_linear_two_byte_form_adds_upper_half() {
    // Type 03 gives 0x20; 2-byte type 05 adds 1 << 16
    // (libbfd ihex.c:453-454). A 3-byte type 05 is an error.
    let text = b":0400000300010010E8\n:020000050001F8\n:00000001FF\n";
    assert_eq!(parse_ihex_with_entry(text).unwrap().1, Some(0x1_0020));
    let err = parse_ihex(b":03000005000102F5\n").unwrap_err();
    assert!(err.contains("start linear"), "{err}");
}

#[test]
fn out_of_order_overlap_later_file_record_wins() {
    // AAx4 at 2 first, BBx4 at 0 second: bytes 2..4 take BB.
    let text = b":04000200AAAAAAAA52\n:04000000BBBBBBBB10\n:00000001FF\n";
    assert_eq!(
        parse_ihex(text).unwrap(),
        vec![(0u64, vec![0xBB, 0xBB, 0xBB, 0xBB, 0xAA, 0xAA])]
    );
}

#[test]
fn hex_letters_beyond_f_are_rejected() {
    for text in [&b":01000000G06F\n"[..], b":01000000g06f\n"] {
        let err = parse_ihex(text).unwrap_err();
        assert!(err.contains("non-hex"), "{err}");
    }
}

#[test]
fn detect_requires_all_colon_hex_lines() {
    let loader = IhexLoader;
    assert!(loader.detect(b":08010000554889E531C05DC3DB\n:00000001FF\n"));
    assert!(loader.detect(b"  :01000000906F\r\n:00000001FF\r\n"));
    assert!(!loader.detect(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!loader.detect(b"hello\n"));
    assert!(!loader.detect(b""));
    // A later non-record line disqualifies the whole file.
    assert!(!loader.detect(b":01000000906F\nnot hex\n"));
}

#[test]
fn load_defaults_entry_to_lowest_region() {
    let loader = IhexLoader;
    let text = b":08010000554889E531C05DC3DB\n:00000001FF\n";
    let db = loader.load(text, Some(PathBuf::from("fw.hex"))).unwrap();
    assert_eq!(db.format, "ihex");
    assert_eq!(db.isa, "x86_64");
    assert_eq!(db.title, "fw.hex");
    assert_eq!(db.entry, 0x100);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0x100);
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].addr, 0x100);
    assert_eq!(db.functions[0].end, 0x108);
}

#[test]
fn load_uses_start_linear_entry() {
    let loader = IhexLoader;
    let text = b":020000040001F9\n:01000000906F\n:0400000500010100F5\n:00000001FF\n";
    let db = loader.load(text, None).unwrap();
    assert_eq!(db.entry, 0x0001_0100);
    assert_eq!(db.functions[0].addr, 0x0001_0100);
    assert_eq!(db.segments[0].addr, 0x10000);
}

// ---- from src/formats/inflate.rs ----
// Vectors: python3 zlib, embedded as byte strings. Raw streams:
// zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy).
//   EMPTY_RAW:   level 6, b""
//   ONE_RAW:     level 6, b"A"
//   TEXT_RAW:    level 6 (default strategy -> dynamic), TEXT x4
//   TEXT_ZLIB:   zlib.compress(TEXT, 6) (header + Adler-32)
//   EMPTY_ZLIB:  zlib.compress(b"", 6)
//   PATTERNED_RAW: level 9, bytes(i % 251 for i in range(100_000))
//   STORED_RAW:  level 0 (stored blocks only), STORED_PAYLOAD
//   FIXED_RAW:   level 6, strategy=zlib.Z_FIXED, FIXED_PAYLOAD
//   HELLO_RAW:   level 6, b"hello"
//   HELLO_ZLIB:  zlib.compress(b"hello", 6)
//   RANDOM_RAW:  level 6, seeded_random() (LCG seed 42, 1024 bytes)
//   BAD_DISTANCE_RAW: hand-written fixed block: 'A', length code
//     257 (len 3), distance symbol 1 (distance 2 with 1 byte out)
//   OVERSUB_RAW: hand-written dynamic header whose code-length
//     code has three 1-bit codes (oversubscribed)
const EMPTY_RAW: &[u8] = b"\x03\x00";
const ONE_RAW: &[u8] = b"\x73\x04\x00";
const TEXT_RAW: &[u8] = b"\xed\x8d\xc9\x15\x40\x40\x10\x05\xef\xa2\xf8\x12\xf0\xec\x4b\x16\x0e\x12\xb0\x0c\xc6\xd6\x66\x18\x5b\xf4\x3a\x03\x09\x38\x57\xd5\xab\xa2\x17\x50\x46\xd6\x23\x2a\x4d\xe7\x82\x96\x2e\x0c\x66\x5e\x37\xd0\x21\x34\x76\xc6\x53\xf9\xdc\x68\xa8\x73\x90\x97\xec\xcd\x37\x2a\x96\x4e\xb9\xf7\x68\xe5\x21\x18\x3d\x62\xc1\x24\x95\x21\xcd\x6d\xb7\xd9\xf0\xfc\x20\x8c\xe2\x24\xcd\x5c\xab\xf8\x07\x5f\x83\x17";
const TEXT_ZLIB: &[u8] = b"\x78\x9c\xed\x8d\xc9\x15\x40\x40\x10\x05\xef\xa2\xf8\x12\xf0\xec\x4b\x16\x0e\x12\xb0\x0c\xc6\xd6\x66\x18\x5b\xf4\x3a\x03\x09\x38\x57\xd5\xab\xa2\x17\x50\x46\xd6\x23\x2a\x4d\xe7\x82\x96\x2e\x0c\x66\x5e\x37\xd0\x21\x34\x76\xc6\x53\xf9\xdc\x68\xa8\x73\x90\x97\xec\xcd\x37\x2a\x96\x4e\xb9\xf7\x68\xe5\x21\x18\x3d\x62\xc1\x24\x95\x21\xcd\x6d\xb7\xd9\xf0\xfc\x20\x8c\xe2\x24\xcd\x5c\xab\xf8\x07\x5f\x83\x17\x75\x7f\x83\xa1";
const EMPTY_ZLIB: &[u8] = b"\x78\x9c\x03\x00\x00\x00\x00\x01";
const PATTERNED_RAW: &[u8] = b"\xed\xcf\x43\x82\x10\x00\x00\x00\xc0\xcd\xb6\xb9\xd9\xb6\x6d\xdb\xb6\x6d\xd7\x66\xdb\xb6\x6d\xdb\xb6\x6d\x5b\xa7\xbe\xd1\x61\xe6\x07\x13\x10\x2c\x78\x88\x90\xa1\x42\x87\x09\x1b\x2e\x7c\x84\x88\x91\x22\x47\x89\x1a\x2d\x7a\x8c\x98\xb1\x62\xc7\x89\x1b\x2f\x7e\x82\x84\x89\x12\x07\x26\x49\x9a\x2c\x79\x8a\x94\xa9\x52\xa7\x49\x9b\x2e\x7d\x86\x8c\x99\x32\x67\xc9\x9a\x2d\x7b\x8e\x9c\xb9\x72\xe7\xc9\x9b\x2f\x7f\x81\x82\x85\x0a\x17\x29\x5a\xac\x78\x89\x92\xa5\x4a\x97\x29\x5b\xae\x7c\x85\x8a\x95\x2a\x57\xa9\x5a\xad\x7a\x8d\x9a\xb5\x6a\xd7\xa9\x5b\xaf\x7e\x83\x86\x8d\x1a\x37\x69\xda\xac\x79\x8b\x96\xad\x5a\xb7\x69\xdb\xae\x7d\x87\x8e\x9d\x3a\x77\xe9\xda\xad\x7b\x8f\x9e\xbd\x7a\xf7\xe9\xdb\xaf\xff\x80\x81\x83\x06\x0f\x19\x3a\x2c\x68\xf8\x88\x91\xa3\x46\x8f\x19\x3b\x6e\xfc\x84\x89\x93\x26\x4f\x99\x3a\x6d\xfa\x8c\x99\xb3\x66\xcf\x99\x3b\x6f\xfe\x82\x85\x8b\x16\x2f\x59\xba\x6c\xf9\x8a\x95\xab\x56\xaf\x59\xbb\x6e\xfd\x86\x8d\x9b\x36\x6f\xd9\xba\x6d\xfb\x8e\x9d\xbb\x76\xef\xd9\xbb\x6f\xff\x81\x83\x87\x0e\x1f\x39\x7a\xec\xf8\x89\x93\xa7\x4e\x9f\x39\x7b\xee\xfc\x85\x8b\x97\x2e\x5f\xb9\x7a\xed\xfa\x8d\x9b\xb7\x6e\xdf\xb9\x7b\xef\xfe\x83\x87\x8f\x1e\x3f\x79\xfa\xec\xf9\x8b\x97\xaf\x5e\xbf\x79\xfb\xee\xfd\x87\x8f\x9f\x3e\x7f\xf9\xfa\xed\xfb\x8f\x9f\xbf\x7e\xff\xf9\x1b\xa0\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xae\xfe\xbf\xd7\xff\x01";
const STORED_RAW: &[u8] = b"\x01\x2a\x00\xd5\xff\x73\x74\x6f\x72\x65\x64\x2d\x62\x6c\x6f\x63\x6b\x20\x70\x61\x79\x6c\x6f\x61\x64\x3a\x20\x74\x68\x65\x20\x71\x75\x69\x63\x6b\x20\x62\x72\x6f\x77\x6e\x20\x66\x6f\x78\x0a";
const FIXED_RAW: &[u8] = b"\x4b\xcb\xac\x48\x4d\x51\xc8\x28\x4d\x4b\xcb\x4d\xcc\x53\x28\x2e\x29\x4a\x4d\xcc\x55\x48\xc3\x26\x68\x60\x68\x64\x6c\x62\x6a\x66\x6e\x61\xc9\x85\x55\x9e\x90\x26\x00";
const HELLO_RAW: &[u8] = b"\xcb\x48\xcd\xc9\xc9\x07\x00";
const HELLO_ZLIB: &[u8] = b"\x78\x9c\xcb\x48\xcd\xc9\xc9\x07\x00\x06\x2c\x02\x15";
const RANDOM_RAW: &[u8] = b"\x0d\xd3\xc9\x11\x85\x20\x10\x04\xd0\x54\x08\x81\x1d\x09\x87\x5d\x05\x41\x10\x11\x8d\xfe\xff\xeb\xcc\xe5\x55\x75\x37\x7a\x40\x7f\x82\xa5\x9a\x8b\x5a\xa5\x9b\x72\x14\x4f\x76\x42\xfa\x67\xd0\x76\x7a\x88\x18\x9c\x9a\x2e\x92\xb9\xef\xb0\x3c\xd9\xfb\xbb\xb8\x5b\x92\x7b\x0e\xad\x8f\x20\x30\xcc\x03\x08\x47\x3b\xfd\x02\x2d\x75\x10\xfb\x52\x82\x0d\x47\x17\x95\x01\xa4\x0e\x71\x0f\xaf\x2c\x34\xe5\xf0\x7f\xd8\xd6\x23\xb6\x8c\x86\x67\x8a\x36\xf3\x90\x25\x60\xd4\x06\x16\xd3\x0b\x74\x1c\x21\xc1\x1d\xd8\xf6\x6c\x18\x5c\x1b\x33\xbb\x83\x82\xc4\x33\xe3\x1d\x86\x70\xd9\x0a\xe4\x4a\x4d\x93\x08\x4b\x0e\xd0\xf4\x17\x5b\x0e\xcb\x7a\x30\x8b\x7a\x60\xd6\xa5\x42\x45\x64\x35\xcf\x8a\xf8\x3d\x2f\xeb\xcc\xa0\x46\x65\x38\x5e\x34\x03\xad\xf2\x54\xe6\xfd\x12\xbd\xab\xd2\xcb\x84\x35\x81\x10\x37\x7b\xce\xea\x5e\xb3\xc8\x0b\x8d\x31\x27\xc6\x8a\xc1\xbf\xd2\x76\xa0\x9f\x19\x0f\x19\x5d\xcc\xf7\x7a\x9c\x2a\x44\x32\xad\x20\x92\x9e\xdf\xfe\xda\xed\x23\xbb\xb9\x65\x3e\xfb\xe0\xf3\x35\x9a\x9f\x63\x34\x51\xce\x44\x66\x17\xaa\x1e\x6e\xe3\xe0\xe9\xbc\xc7\x3d\xd6\xdd\x20\x88\x35\xf1\x76\x9c\x91\x71\x7e\x70\x0e\x17\x18\xcc\x8d\x1d\x2a\x9c\x77\xc6\x9e\xf5\xc1\xcd\x73\xa8\x37\xa3\x0f\x97\x7b\x6a\x82\x1e\x4c\x2f\xe9\xe5\xa0\xb5\xd3\xae\x40\x57\x73\xdf\x2d\xd9\xe9\x77\x28\x85\x28\x69\x33\xe2\xf0\xb0\xfe\x83\x50\x8d\x7d\x25\x16\x10\x2e\xf6\xe7\x80\x8a\xa4\xcb\x48\x72\x56\x70\x28\x9b\xde\xb3\x1f\x69\xb1\xd1\xa7\xfc\x94\x35\x3b\xfa\x9c\xdb\x52\x33\x3e\xff\xce\x5b\x27\xd8\xd4\x9d\xb9\xc7\x7e\x23\x2b\x5e\xe1\xab\x93\x6e\x58\x73\x52\x20\x9b\x71\x08\x15\x9c\x82\x3c\xba\x24\x56\x45\x76\x0f\x05\xc2\x0e\x93\x5a\xfc\xac\xe4\x98\xfe\xc5\xa3\xe0\x08\x36\xdb\xca\x75\xd2\xc0\x0c\x8d\xdf\x47\x69\x52\x61\x69\x36\xbf\x16\xba\xc3\x98\xec\x16\x5f\xf2\xbb\x06\x8b\x40\x0a\x27\x8b\xc9\x5d\x8e\x9f\xfe\x71\x94\xc1\x33\x92\x6d\xbc\xdd\x0f\xbf\xfa\x1b\xe5\x7d\xbf\x78\x02\x2f\x5b\x16\x6f\x52\x7b\x7a\xde\x46\x24\x52\x65\xf0\x5d\x47\x7f\xe0\x47\x98\x6b\x91\x31\xef\x4b\xf8\x2c\x38\x1e\xd0\x56\x60\x14\x96\x21\x02\xef\x59\x12\x01\x89\xff\x9d\xed\xea\x49\x7f\xc6\x83\x6a\x41\x04\x4f\x3d\x32\xde\xf8\x20\xa8\x4d\xa5\x26\xbe\x41\xf3\xdf\xa6\x80\x16\x18\xdc\x59\x14\x6e\x30\x7d\xab\xbc\x6f\xf3\xf4\x5d\x09\xad\x25\x55\xac\x5f\x36\x96\x13\xea\x8b\x5c\x21\x7e\x73\x0b\xce\x21\x89\xea\x25\x5a\x37\x5f\xed\x06\xd7\x75\xe1\x64\xc9\xd9\x1d\xec\xd6\xee\xc5\x3b\xa3\x22\x2c\x6b\x3e\x70\x59\x67\x39\x28\xe5\x0d\x74\x17\x2f\x6d\x1a\xfa\x47\x70\xb3\x0c\x62\x25\xa1\x00\x0f\x38\xfe\xaa\xda\x5e\xa5\xa4\xd8\x18\x65\xc2\xbd\x5f\x90\xbb\x66\xc4\xf0\xd9\x57\x2a\x0e\xb5\xd5\x10\x78\x0b\x88\x70\xe9\x9a\xf2\x8e\xed\x3b\x3a\x79\x1d\x2a\x23\xcd\x5b\xc6\x9d\x4e\x49\xb3\x8d\x4f\x02\xff\xd6\x9c\x51\x0f\xe8\xb6\xbf\xf7\x2c\x0f\xdc\x9c\x18\xd7\xb1\xfe\xd7\x57\xf3\xba\xef\x79\x0b\xe2\x45\xff\xbe\x2d\x90\xdf\x5b\xb2\x8a\xf4\x8a\xe9\x48\xa7\x24\x67\xbf\x3a\xfe\xaf\xe9\x07";
const BAD_DISTANCE_RAW: &[u8] = b"\x73\x04\x42\x00";
const OVERSUB_RAW: &[u8] = b"\x05\x00\x92\x00";

const TEXT_SENTENCE: &[u8] = b"The quick brown fox jumps over the lazy dog. Pack my box with five dozen liquor jugs! 1234567890\n";
const STORED_PAYLOAD: &[u8] = b"stored-block payload: the quick brown fox\n";
const FIXED_PHRASE: &[u8] = b"fixed huffman stream fixed huffman stream 0123456789\n";

fn inflate_expected_text() -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..4 {
        out.extend_from_slice(TEXT_SENTENCE);
    }
    out
}

fn inflate_patterned() -> Vec<u8> {
    (0..100_000).map(|i| (i % 251) as u8).collect()
}

fn inflate_fixed_payload() -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..2 {
        out.extend_from_slice(FIXED_PHRASE);
    }
    out
}

fn inflate_seeded_random() -> Vec<u8> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789 ";
    let mut state = 42u32;
    (0..1024)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            ALPHABET[((state >> 24) as usize) % ALPHABET.len()]
        })
        .collect()
}

#[test]
fn empty_raw_and_zlib() {
    assert_eq!(inflate(EMPTY_RAW).unwrap(), Vec::<u8>::new());
    assert_eq!(inflate_zlib(EMPTY_ZLIB).unwrap(), Vec::<u8>::new());
}

#[test]
fn one_byte_raw() {
    assert_eq!(inflate(ONE_RAW).unwrap(), b"A".to_vec());
}

#[test]
fn hello_and_seeded_random() {
    assert_eq!(inflate(HELLO_RAW).unwrap(), b"hello".to_vec());
    assert_eq!(inflate_zlib(HELLO_ZLIB).unwrap(), b"hello".to_vec());
    assert_eq!(inflate(RANDOM_RAW).unwrap(), inflate_seeded_random());
}

#[test]
fn dynamic_text_raw_and_zlib() {
    // TEXT_RAW's first block is dynamic (BTYPE=2, python-checked).
    assert_eq!(inflate(TEXT_RAW).unwrap(), inflate_expected_text());
    assert_eq!(inflate_zlib(TEXT_ZLIB).unwrap(), inflate_expected_text());
}

#[test]
fn patterned_100kb() {
    assert_eq!(inflate(PATTERNED_RAW).unwrap(), inflate_patterned());
}

#[test]
fn stored_blocks_only() {
    assert_eq!(inflate(STORED_RAW).unwrap(), STORED_PAYLOAD.to_vec());
}

#[test]
fn fixed_huffman_only() {
    assert_eq!(inflate(FIXED_RAW).unwrap(), inflate_fixed_payload());
}

#[test]
fn zlib_adler_is_ignored() {
    let mut mutated = TEXT_ZLIB.to_vec();
    if let Some(last) = mutated.last_mut() {
        *last ^= 0xff;
    }
    assert_eq!(inflate_zlib(&mutated).unwrap(), inflate_expected_text());
}

#[test]
fn corrupt_cases_are_errors_not_panics() {
    let err = inflate(BAD_DISTANCE_RAW).unwrap_err();
    assert!(err.contains("distance too far"), "{err}");
    let err = inflate(OVERSUB_RAW).unwrap_err();
    assert!(err.contains("oversubscribed"), "{err}");
    let err = inflate(&[0x07]).unwrap_err();
    assert!(err.contains("invalid block type"), "{err}");
    let mut bad_nlen = STORED_RAW.to_vec();
    bad_nlen[4] = 0;
    let err = inflate(&bad_nlen).unwrap_err();
    assert!(err.contains("LEN/NLEN"), "{err}");
    assert!(inflate(&[]).is_err());
    assert!(inflate(&TEXT_RAW[..10]).is_err());
    assert!(inflate_zlib(&[0x78]).is_err());
    assert!(inflate_zlib(&TEXT_ZLIB[..3]).is_err());
    // 0x789d fails the %31 header check (0x789c passes).
    assert!(inflate_zlib(&[0x78, 0x9d, 0x03, 0x00]).is_err());
}

#[test]
fn prefixes_and_mutations_do_not_panic() {
    for end in 0..TEXT_RAW.len() {
        let _ = inflate(&TEXT_RAW[..end]);
    }
    for i in 0..TEXT_RAW.len() {
        let mut mutated = TEXT_RAW.to_vec();
        mutated[i] ^= 0xff;
        let _ = inflate(&mutated);
    }
}

// ---- from src/formats/nes.rs ----
// header + [trainer] + PRG + CHR, CPU code/vector put in by the
// caller. `tail` is header bytes 8..16 (NES 2.0 fields).
fn nes_rom(prg_units: u8, chr_units: u8, flags6: u8, flags7: u8, tail: [u8; 16]) -> Vec<u8> {
    let trainer = if flags6 & 0x04 != 0 { TRAINER_SIZE } else { 0 };
    let mut b = vec![
        0u8;
        HEADER_SIZE
            + trainer
            + prg_units as usize * PRG_UNIT as usize
            + chr_units as usize * CHR_UNIT as usize
    ];
    b[0..4].copy_from_slice(MAGIC);
    b[4] = prg_units;
    b[5] = chr_units;
    b[6] = flags6;
    b[7] = flags7;
    b[8..16].copy_from_slice(&tail[..8]);
    if trainer > 0 {
        for byte in &mut b[HEADER_SIZE..HEADER_SIZE + trainer] {
            *byte = 0xEE;
        }
    }
    b
}

fn nes_prg_offset(flags6: u8) -> usize {
    HEADER_SIZE + if flags6 & 0x04 != 0 { TRAINER_SIZE } else { 0 }
}

// The 32 KiB PRG / 8 KiB CHR nes_synthetic from the task: code at
// $8000, reset vector to $8000, CHR zero page with one marker.
fn nes_synthetic() -> Vec<u8> {
    let mut b = nes_rom(2, 1, 0x01, 0x00, [0; 16]); // mapper 0, vertical
    let prg = HEADER_SIZE;
    b[prg..prg + 5].copy_from_slice(&[0xA9, 0x01, 0x4C, 0x00, 0x80]);
    let v = prg + 2 * PRG_UNIT as usize - 6;
    b[v..v + 6].copy_from_slice(&[0x00, 0x80, 0x00, 0x80, 0x00, 0x80]);
    b[prg + 2 * PRG_UNIT as usize] = 0xAB; // first CHR byte
    b
}

#[test]
fn detect_and_header_classic_ines() {
    let b = nes_synthetic();
    assert!(InesLoader.detect(&b));
    assert!(!InesLoader.detect(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!InesLoader.detect(b"NES"));
    assert!(!InesLoader.detect(b""));
    let h = parse_header(&b).unwrap();
    assert!(!h.nes2);
    assert_eq!(h.prg_units, 2);
    assert_eq!(h.chr_units, 1);
    assert_eq!(h.mapper, 0);
    assert!(h.vertical_mirroring);
    assert!(!h.trainer_present);
    assert!(!h.battery_backed);
}

#[test]
fn loads_32k_prg_entry_segments_and_first_instruction() {
    let b = nes_synthetic();
    let db = InesLoader
        .load(&b, Some(PathBuf::from("game.nes")))
        .unwrap();
    assert_eq!(db.format, "ines");
    assert_eq!(db.isa, "6502");
    assert_eq!(db.title, "game.nes");
    assert_eq!(db.entry, 0x8000);
    assert_eq!(db.segments.len(), 2);
    let prg = &db.segments[0];
    assert_eq!(prg.name, "PRG");
    assert_eq!(prg.addr, 0x8000);
    assert_eq!(prg.data.len(), 32 * 1024);
    assert_eq!(prg.file_offset, HEADER_SIZE as u64);
    assert!(prg.executable);
    assert_eq!(prg.data[0], 0xA9);
    let chr = &db.segments[1];
    assert_eq!(chr.name, "CHR");
    assert_eq!(chr.addr, 0x0000);
    assert_eq!(chr.data.len(), 8 * 1024);
    assert!(!chr.executable);
    assert_eq!(chr.data[0], 0xAB);
    assert_eq!(chr.file_offset, (HEADER_SIZE + 32 * 1024) as u64);

    assert_eq!(db.functions.len(), 1);
    let f = &db.functions[0];
    assert_eq!(f.addr, 0x8000);
    assert_eq!(f.name, "start");
    // LDA #$01 / JMP $8000 via the registered 6502 decoder.
    assert_eq!(f.instructions[0].mnemonic, "lda");
    assert_eq!(f.instructions[0].operands, "#$01");
    assert_eq!(f.instructions[1].mnemonic, "jmp");
    assert_eq!(f.instructions[1].target, Some(0x8000));
    assert!(db.load_messages.iter().any(|m| m.contains("mapper 0")));
}

#[test]
fn trainer_is_skipped() {
    // flags6 bit 2 (trainer) + bit 0 (vertical mirroring).
    let flags6 = 0x05;
    let mut b = nes_rom(2, 0, flags6, 0x00, [0; 16]);
    let prg = nes_prg_offset(flags6);
    b[prg..prg + 5].copy_from_slice(&[0xA9, 0x01, 0x4C, 0x00, 0x80]);
    let v = prg + 2 * PRG_UNIT as usize - 6;
    b[v..v + 6].copy_from_slice(&[0x00, 0x80, 0x00, 0x80, 0x00, 0x80]);
    assert!(parse_header(&b).unwrap().trainer_present);
    let db = InesLoader.load(&b, None).unwrap();
    assert_eq!(db.title, "game.nes");
    assert_eq!(db.entry, 0x8000);
    assert_eq!(db.segments.len(), 1); // no CHR segment
    assert_eq!(
        db.segments[0].file_offset,
        (HEADER_SIZE + TRAINER_SIZE) as u64
    );
    assert_eq!(db.segments[0].data[0], 0xA9); // code, not 0xEE trainer
    assert_eq!(db.functions[0].instructions[0].mnemonic, "lda");
    assert!(db.load_messages.iter().any(|m| m.contains("trainer")));
}

#[test]
fn nes2_header_mapper_submapper_and_ram_sizes() {
    // flags6: byte bits 4-7 = mapper low nibble 3, plus
    // vertical mirroring (bit 0) and battery (bit 1) = 0x33;
    // flags7: NES 2.0 indicator (0x08) + mapper bits 4-7 = 2;
    // byte8: mapper bits 8-11 = 1, submapper 5 (0x51);
    // byte10: PRG RAM shift 4 (1024), PRG NV RAM shift 2 (256);
    // byte11: CHR RAM shift 1 (128), CHR NV RAM 0.
    let mut tail = [0u8; 16];
    tail[0] = 0x51;
    tail[2] = 0x24;
    tail[3] = 0x01;
    let mut b = nes_rom(2, 1, 0x33, 0x28, tail);
    let prg = HEADER_SIZE;
    b[prg..prg + 5].copy_from_slice(&[0xA9, 0x01, 0x4C, 0x00, 0x80]);
    let v = prg + 2 * PRG_UNIT as usize - 6;
    b[v..v + 6].copy_from_slice(&[0x00, 0x80, 0x00, 0x80, 0x00, 0x80]);

    let h = parse_header(&b).unwrap();
    assert!(h.nes2);
    assert_eq!(h.mapper, 0x123);
    assert_eq!(h.submapper, 5);
    assert_eq!(h.prg_units, 2);
    assert_eq!(h.chr_units, 1);
    assert_eq!(h.prg_ram_bytes, 1024);
    assert_eq!(h.prg_nv_ram_bytes, 256);
    assert_eq!(h.chr_ram_bytes, 128);
    assert_eq!(h.chr_nv_ram_bytes, 0);

    let db = InesLoader.load(&b, None).unwrap();
    assert_eq!(db.entry, 0x8000);
    assert!(db.load_messages.iter().any(|m| m.contains("mapper 291")));
    assert!(db.load_messages.iter().any(|m| m.contains("submapper 5")));
    assert!(db.load_messages.iter().any(|m| m.contains("1024")));
    assert!(db.load_messages.iter().any(|m| m.contains("NES 2.0")));
}

#[test]
fn nes2_upper_size_bits_extend_counts() {
    // Header only: byte4/5 are the low 8 bits, byte9 nibbles
    // are bits 8-11. PRG 0x102 units, CHR 0x201 units.
    let mut b = vec![0u8; HEADER_SIZE];
    b[0..4].copy_from_slice(MAGIC);
    b[4] = 2;
    b[5] = 1;
    b[7] = 0x08; // NES 2.0 indicator
    b[9] = 0x21;
    let h = parse_header(&b).unwrap();
    assert!(h.nes2);
    assert_eq!(h.prg_units, 0x102);
    assert_eq!(h.chr_units, 0x201);
    // `load` honestly refuses the short file.
    let err = InesLoader.load(&b, None).unwrap_err();
    assert!(err.contains("truncated"), "{err}");
}

#[test]
fn earlier_banks_get_synthetic_bank_segments() {
    // 48 KiB PRG: bank0 is banked/switched, banks 1-2 are the
    // fixed $8000 window holding the entry code and vectors.
    let mut b = nes_rom(3, 0, 0x00, 0x00, [0; 16]);
    let prg = HEADER_SIZE;
    b[prg] = 0x11; // bank0 marker
    let bank1 = prg + PRG_UNIT as usize;
    b[bank1..bank1 + 5].copy_from_slice(&[0xA9, 0x01, 0x4C, 0x00, 0x80]);
    let v = prg + 3 * PRG_UNIT as usize - 6;
    b[v..v + 6].copy_from_slice(&[0x00, 0x80, 0x00, 0x80, 0x00, 0x80]);

    let db = InesLoader.load(&b, None).unwrap();
    assert_eq!(db.entry, 0x8000);
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, "PRG");
    assert_eq!(db.segments[0].addr, 0x8000);
    assert_eq!(db.segments[0].data.len(), 32 * 1024);
    assert_eq!(db.segments[0].data[0], 0xA9); // bank1 starts the window
    let bank0 = &db.segments[1];
    assert_eq!(bank0.name, "bank0");
    assert_eq!(bank0.addr, BANK_BASE);
    assert_eq!(bank0.data.len(), 16 * 1024);
    assert_eq!(bank0.data[0], 0x11);
    assert_eq!(db.functions[0].instructions[0].mnemonic, "lda");
}

#[test]
fn single_bank_16k_entry_at_c000_mirror_sweeps() {
    // NROM-16: the one bank is mirrored at $C000, and the
    // reset vector points into the mirror.
    let mut b = nes_rom(1, 0, 0x00, 0x00, [0; 16]);
    let prg = HEADER_SIZE;
    b[prg + 5..prg + 8].copy_from_slice(&[0xA9, 0x07, 0x60]); // LDA #$07 / RTS
    let v = prg + PRG_UNIT as usize - 6;
    b[v..v + 6].copy_from_slice(&[0x00, 0x80, 0x05, 0xC0, 0x00, 0x80]);
    let db = InesLoader.load(&b, None).unwrap();
    assert_eq!(db.entry, 0xC005);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0x8000);
    assert_eq!(db.segments[0].data.len(), 16 * 1024);
    assert_eq!(db.functions[0].addr, 0xC005);
    assert_eq!(db.functions[0].instructions[0].mnemonic, "lda");
    assert_eq!(db.functions[0].instructions[0].operands, "#$07");
}

#[test]
fn truncated_and_zero_prg_are_honest_errors() {
    let b = nes_synthetic();
    // Short header.
    let err = InesLoader.load(&b[..8], None).unwrap_err();
    assert!(err.contains("truncated header"), "{err}");
    // PRG cut short.
    let err = InesLoader.load(&b[..100], None).unwrap_err();
    assert!(err.contains("truncated"), "{err}");
    assert!(err.contains("PRG ROM"), "{err}");
    // CHR cut short (PRG complete).
    let cut = HEADER_SIZE + 32 * 1024 + 100;
    let err = InesLoader.load(&b[..cut], None).unwrap_err();
    assert!(err.contains("truncated"), "{err}");
    assert!(err.contains("CHR ROM"), "{err}");
    // Not iNES at all.
    assert!(InesLoader.load(b"hello world, no magic", None).is_err());
    // PRG size zero.
    let mut z = vec![0u8; HEADER_SIZE];
    z[0..4].copy_from_slice(MAGIC);
    let err = InesLoader.load(&z, None).unwrap_err();
    assert!(err.contains("PRG ROM size 0"), "{err}");
    // Trainer declared but missing.
    let mut t = nes_synthetic();
    t[6] |= 0x04;
    let err = InesLoader.load(&t[..100], None).unwrap_err();
    assert!(err.contains("truncated"), "{err}");
}

// ---- from src/formats/srec.rs ----
// Checksums below were computed with:
//   python3 - <<'PY'
//   def rec(kind, addr, n, data=b""):
//       cnt = n + len(data) + 1
//       ab = addr.to_bytes(n, "big")
//       chk = (~(cnt + sum(ab) + sum(data))) & 0xFF
//       return f"S{kind}{cnt:02X}{ab.hex().upper()}{data.hex().upper()}{chk:02X}"
//   PY
// e.g. rec(1, 0x100, 2, bytes([0x55,0x48,0x89,0xE5,0x31,0xC0,0x5D,0xC3]))
// = S10B0100554889E531C05DC3D7 (cnt=0x0B = 2 addr + 8 data + 1
// cksum; sum low byte 0x28 -> ones complement 0xD7), and
// rec(9, 0x100, 2) = S9030100FB (03+01+00 = 0x04 -> 0xFB).

#[test]
fn s0_s1_s9_minimal_program() {
    // rec(0, 0, 2, b"test") and rec(1, 0x100, ...) as above;
    // rec(9, 0x100, 2) = S9030100FB.
    let text = b"S00700007465737438\nS10B0100554889E531C05DC3D7\nS9030100FB\n";
    let (regions, entry) = parse_srec(text).unwrap();
    assert_eq!(entry, Some(0x100));
    assert_eq!(
        regions,
        vec![(
            0x100u64,
            vec![0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]
        )]
    );
}

#[test]
fn s3_32bit_address_and_s7_entry() {
    // rec(3, 0x08000000, 4, bytes([0,1,2,3]))
    // = S3090800000000010203E8; rec(7, 0x08000000, 4)
    // = S70508000000F2.
    let text = b"S3090800000000010203E8\nS70508000000F2\n";
    let (regions, entry) = parse_srec(text).unwrap();
    assert_eq!(
        regions,
        vec![(0x0800_0000u64, vec![0x00, 0x01, 0x02, 0x03])]
    );
    assert_eq!(entry, Some(0x0800_0000));
}

#[test]
fn s2_24bit_address_and_s8_entry() {
    // rec(2, 0x010000, 3, bytes([0xAA,0xBB])) = S206010000AABB93;
    // rec(8, 0x010000, 3) = S804010000FA.
    let text = b"S206010000AABB93\nS804010000FA\n";
    let (regions, entry) = parse_srec(text).unwrap();
    assert_eq!(regions, vec![(0x010000u64, vec![0xAA, 0xBB])]);
    assert_eq!(entry, Some(0x010000));
}

#[test]
fn whitespace_crlf_contiguous_records_merge() {
    // rec(1, 0x100, 2, [0x90]) = S1040100906A and the same at
    // 0x101 = S10401019069 are adjacent: one region.
    let text = b"  S1040100906A\r\n\tS10401019069 \r\n\r\nS9030100FB\r\n";
    let (regions, entry) = parse_srec(text).unwrap();
    assert_eq!(regions, vec![(0x100u64, vec![0x90, 0x90])]);
    assert_eq!(entry, Some(0x100));
}

#[test]
fn gap_splits_regions() {
    // rec(1, 0x110, 2, [0x90]) = S1040110905A: a gap after 0x100.
    let text = b"S1040100906A\nS1040110905A\n";
    assert_eq!(
        parse_srec(text).unwrap().0,
        vec![(0x100u64, vec![0x90]), (0x110, vec![0x90])]
    );
}

#[test]
fn s5_count_matching_passes() {
    // rec(5, 1, 2) = S5030001FB: one S1 record precedes it.
    let text = b"S10B0100554889E531C05DC3D7\nS5030001FB\nS9030100FB\n";
    let (regions, entry) = parse_srec(text).unwrap();
    assert_eq!(regions.len(), 1);
    assert_eq!(entry, Some(0x100));
}

#[test]
fn s5_count_mismatch_names_line() {
    // rec(5, 2, 2) = S5030002FA declares 2 data records, but
    // only one S1 is present.
    let text = b"S10B0100554889E531C05DC3D7\nS5030002FA\nS9030100FB\n";
    let err = parse_srec(text).unwrap_err();
    assert!(err.contains("line 2"), "{err}");
    assert!(err.contains("S5 count mismatch"), "{err}");
}

#[test]
fn srec_bad_checksum_names_line() {
    // Correct checksum would be D7 (see header comment); 00 is wrong.
    let text = b"S10B0100554889E531C05DC300\nS9030100FB\n";
    let err = parse_srec(text).unwrap_err();
    assert!(err.contains("line 1"), "{err}");
    assert!(err.contains("bad checksum"), "{err}");
}

#[test]
fn unsupported_and_truncated_records_error() {
    // rec(4, 0x100, 2) = S4030100FB: checksum is valid, type is not.
    let err = parse_srec(b"S4030100FB\n").unwrap_err();
    assert!(err.contains("unsupported record type S4"), "{err}");
    // Byte count 0x0B promises 8 data bytes; only 2 are present.
    let err = parse_srec(b"S10B01005548\n").unwrap_err();
    assert!(err.contains("line 1"), "{err}");
    assert!(err.contains("truncated"), "{err}");
    assert!(parse_srec(b"").is_err());
    assert!(parse_srec(b"hello\n").is_err());
}

#[test]
fn detect_requires_all_s_hex_lines() {
    let loader = SrecLoader;
    assert!(loader.detect(b"S10B0100554889E531C05DC3D7\nS9030100FB\n"));
    assert!(loader.detect(b"  S1040100906A\r\nS9030100FB\r\n"));
    // Structural only: a bad checksum still detects (load errors).
    assert!(loader.detect(b"S10B0100554889E531C05DC300\n"));
    assert!(!loader.detect(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!loader.detect(b"hello\n"));
    assert!(!loader.detect(b""));
    // A later non-record line disqualifies the whole file.
    assert!(!loader.detect(b"S1040100906A\nnot hex\n"));
}

#[test]
fn srec_load_title_format_entry_and_segment() {
    let loader = SrecLoader;
    let text = b"S00700007465737438\nS10B0100554889E531C05DC3D7\nS9030100FB\n";
    let db = loader.load(text, Some(PathBuf::from("fw.srec"))).unwrap();
    assert_eq!(db.format, "srec");
    assert_eq!(db.title, "fw.srec");
    assert_eq!(db.entry, 0x100);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0x100);
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].addr, 0x100);
    assert_eq!(db.functions[0].end, 0x108);
    // No data records: the parser succeeds, `load` refuses.
    let err = loader
        .load(b"S00700007465737438\nS9030100FB\n", None)
        .unwrap_err();
    assert!(err.contains("no data records"), "{err}");
}

#[test]
fn load_uses_s7_entry_over_first_region() {
    let loader = SrecLoader;
    let text = b"S3090800000000010203E8\nS70508000000F2\n";
    let db = loader.load(text, None).unwrap();
    assert_eq!(db.title, "program.srec");
    assert_eq!(db.entry, 0x0800_0000);
    assert_eq!(db.segments[0].addr, 0x0800_0000);
    assert_eq!(db.functions[0].addr, 0x0800_0000);
}

// ---- from src/formats/te.rs ----
// One-section synthetic TE image. StrippedSize is 0x140: the
// section header sits at TE offset 40 and its data at TE offset
// 0x200, so the verbatim pre-strip PointerToRawData is
// 0x200 + 0x140 - 40 = 0x318. A loader using PointerToRawData
// unadjusted (or minus StrippedSize without adding the header
// back) reads the wrong bytes/file offset.
fn synthetic_te() -> Vec<u8> {
    let mut b = vec![0u8; 0x210];
    b[0..2].copy_from_slice(b"VZ");
    b[2..4].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
    b[4] = 1; // NumberOfSections
    b[5] = 11; // Subsystem: EFI boot service driver
    b[6..8].copy_from_slice(&0x140u16.to_le_bytes()); // StrippedSize
    b[8..12].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    b[12..16].copy_from_slice(&0x1000u32.to_le_bytes()); // BaseOfCode
    b[16..24].copy_from_slice(&0x40_0000u64.to_le_bytes()); // ImageBase
    // DataDirectory[2] at 24..40: all zero.
    let sec = TE_HEADER_SIZE;
    b[sec..sec + 8].copy_from_slice(b".text\0\0\0");
    b[sec + 8..sec + 12].copy_from_slice(&16u32.to_le_bytes()); // VirtualSize
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    b[sec + 16..sec + 20].copy_from_slice(&16u32.to_le_bytes()); // SizeOfRawData
    b[sec + 20..sec + 24].copy_from_slice(&0x318u32.to_le_bytes()); // PointerToRawData
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
    b[0x200..0x204].copy_from_slice(&[0xc3, 0xc3, 0xc3, 0xc3]); // ret bytes at entry
    b
}

#[test]
fn rejects_non_te() {
    assert!(!TeLoader.detect(b"MZxxxx"));
    assert!(!TeLoader.detect(b"VZ"));
    assert!(TeLoader.load(b"MZxxxx", None).is_err());
    // Known signature but unknown machine.
    let mut b = synthetic_te();
    b[2..4].copy_from_slice(&0x9999u16.to_le_bytes());
    assert!(!TeLoader.detect(&b));
    // Section table must fit in the file.
    assert!(!TeLoader.detect(&synthetic_te()[..TE_HEADER_SIZE]));
    // StrippedSize must exceed the TE header (EDK2 check).
    let mut b = synthetic_te();
    b[6..8].copy_from_slice(&(TE_HEADER_SIZE as u16).to_le_bytes());
    assert!(!TeLoader.detect(&b));
    assert!(TeLoader.load(&b, None).is_err());
}

#[test]
fn te_machine_mapping() {
    // Adapted from the private `isa_for_machine` calls: go through
    // the public loader (the unknown machine surfaces as
    // `unknown machine 0x...` in `Database::arch`).
    let isa_arch = |machine: u16| {
        let mut b = synthetic_te();
        b[2..4].copy_from_slice(&machine.to_le_bytes());
        let db = TeLoader.load(&b, None).expect("synthetic TE loads");
        (db.isa, db.arch)
    };
    assert_eq!(
        isa_arch(0x8664),
        ("x86_64".to_string(), "MetaPC (x86-64)".to_string())
    );
    assert_eq!(
        isa_arch(0x014c),
        ("i386".to_string(), "Intel 80386".to_string())
    );
    assert_eq!(
        isa_arch(0xaa64),
        ("aarch64".to_string(), "ARM AArch64".to_string())
    );
    assert_eq!(
        isa_arch(0x0200),
        ("ia64".to_string(), "Intel IA-64".to_string())
    );
    assert_eq!(
        isa_arch(0x9999),
        ("x86_64".to_string(), "unknown machine 0x9999".to_string())
    );
}

#[test]
fn loads_text_section_at_stripped_offset() {
    let b = synthetic_te();
    assert!(TeLoader.detect(&b));
    let db = TeLoader.load(&b, None).expect("synthetic TE loads");
    assert_eq!(db.format, "te");
    assert_eq!(db.isa, "x86_64");
    assert_eq!(db.arch, "MetaPC (x86-64)");
    assert_eq!(db.entry, 0x40_0000 + 0x1000);
    assert_eq!(db.segments.len(), 1);
    let seg = &db.segments[0];
    assert_eq!(seg.name, ".text");
    assert_eq!(seg.addr, 0x40_0000 + 0x1000);
    // 0x318 (pre-strip) - (0x140 - 40) = 0x200 in the TE file.
    assert_eq!(seg.file_offset, 0x200);
    assert!(seg.executable);
    assert_eq!(seg.data.len(), 16);
    assert_eq!(seg.data[0], 0xc3);
    let f = db
        .functions
        .iter()
        .find(|f| f.addr == db.entry)
        .expect("function at entry");
    assert_eq!(f.name, "start");
    assert_eq!(f.instructions[0].mnemonic, "ret");
}

// ---- from src/formats/tekhex.rs ----
// Checksums were computed with the BFD `sum_block` weights
// (tekhex.c:214-226) over the length digits, type char and
// payload, formatted as two hex digits:
//   python3 - <<'PY'
//   def sb(c):
//       if c.isdigit(): return int(c)
//       if 'A' <= c <= 'Z': return ord(c) - ord('A') + 10
//       if 'a' <= c <= 'z': return ord(c) - ord('a') + 40
//       return {'$':36,'%':37,'.':38,'_':39}.get(c, 0)
//   def rec(t, p):
//       ll = len(p) + 5
//       return f"%{ll:02X}{t}{sum(map(sb, f'{ll:02X}' + t + p)) & 0xFF:02X}{p}"
//   def gv(v):
//       d = f"{v:X}" or "0"; return f"{len(d) & 0xF:X}{d}"
//   PY
// e.g. data at 0x100 holding 55 48 89 E5 31 C0 5D C3 is
// payload gv(0x100) + data hex = "3100554889E531C05DC3",
// LL = 5 + 20 = 0x19, weights sum to 0x67F -> & 0xFF = 0x7F,
// giving %1967F3100554889E531C05DC3; termination entry 0x100
// is payload "3100", LL 9, sum 0x15: %098153100.

#[test]
fn simple_data_and_termination_entry() {
    let text = b"%1967F3100554889E531C05DC3\n%098153100\n";
    let (regions, entry) = parse_tekhex(text).unwrap();
    assert_eq!(entry, Some(0x100));
    assert_eq!(
        regions,
        vec![(
            0x100u64,
            vec![0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]
        )]
    );
}

#[test]
fn bfd_comment_example_validates() {
    // Verbatim lines from tekhex.c:99-140. The two type-3 symbol
    // records exercise getsym/'1'/symbol sub-records (incl.
    // lowercase names) and the terminator %0781010 is entry 0 as
    // getvalue("10") -> 0.
    let text = b"%3A6C6480004E56FFFC4E717063B0AEFFFC6D0652AEFFFC60F24E5E4E75\n\
                %1B3709T_SEGMENT1108FFFFFFFF\n\
                %2B3AB9T_SEGMENT7Dgcc_compiled$1087hello$c10\n\
                %0781010\n";
    let (regions, entry) = parse_tekhex(text).unwrap();
    assert_eq!(entry, Some(0));
    assert_eq!(regions.len(), 1);
    assert_eq!(regions[0].0, 0x8000);
    assert_eq!(regions[0].1.len(), 24);
    assert_eq!(&regions[0].1[..4], &[0x4E, 0x56, 0xFF, 0xFC]);
    assert_eq!(&regions[0].1[20..], &[0x4E, 0x5E, 0x4E, 0x75]);
}

#[test]
fn whitespace_crlf_contiguous_merge_and_gap_split() {
    // 0x90 at 0x100 and at 0x101 merge; 0xC3 at 0x110 is a gap.
    let text = b"  %0B61E310090\r\n\t%0B61F310190 \r\n\r\n%0B6253110C3\r\n";
    let (regions, entry) = parse_tekhex(text).unwrap();
    assert_eq!(entry, None);
    assert_eq!(
        regions,
        vec![(0x100u64, vec![0x90, 0x90]), (0x110, vec![0xC3])]
    );
}

#[test]
fn overlap_later_bytes_win() {
    // AA BB at 0x100 overwrites the 90 at 0x100.
    let text = b"%0B61E310090\n%0D6413100AABB\n";
    assert_eq!(
        parse_tekhex(text).unwrap().0,
        vec![(0x100u64, vec![0xAA, 0xBB])]
    );
}

#[test]
fn wide_addresses_33bit_and_count_zero_16_digits() {
    // Address count 9: 0x1_0000_0000 (above 32 bits), byte AA.
    let text = b"%116269100000000AA\n";
    assert_eq!(
        parse_tekhex(text).unwrap().0,
        vec![(0x1_0000_0000u64, vec![0xAA])]
    );
    // Address count 0 means 16 digits: 0x0000_0000_8000_0000.
    let text = b"%186200000000008000000090\n";
    assert_eq!(
        parse_tekhex(text).unwrap().0,
        vec![(0x8000_0000u64, vec![0x90])]
    );
}

#[test]
fn zero_data_bytes_are_kept() {
    // BFD's insert_byte drops zeros; we keep the record extent.
    let text = b"%0D62132000090\n";
    assert_eq!(
        parse_tekhex(text).unwrap().0,
        vec![(0x200u64, vec![0x00, 0x90])]
    );
}

#[test]
fn lowercase_hex_accepted_with_bfd_weights() {
    // Data C3 at 0x100, payload spelled lowercase. The checksum
    // 42 uses sum_block('c') = 42 (tekhex.c:225-226); a
    // nibble-sum reader would expect 24 instead. BFD's reader
    // ignores the checksum entirely; this loader follows the
    // BFD writer's weights on the original case.
    let text = b"%0B6423100c3\n";
    assert_eq!(parse_tekhex(text).unwrap().0, vec![(0x100u64, vec![0xC3])]);
}

#[test]
fn symbol_record_validated_and_discarded() {
    // Section "SEC" range 0x1000..0x1010, then a type-'3' text
    // symbol "main" at 0x1000 (see python header above).
    let text = b"%1F3253SEC1410004101034main41000\n%0B61E310090\n";
    let (regions, entry) = parse_tekhex(text).unwrap();
    assert_eq!(entry, None);
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
}

#[test]
fn tekhex_bad_checksum_names_line() {
    // Correct checksum would be 7F (see header comment); 00 is wrong.
    let text = b"%196003100554889E531C05DC3\n%098153100\n";
    let err = parse_tekhex(text).unwrap_err();
    assert!(err.contains("line 1"), "{err}");
    assert!(err.contains("bad checksum"), "{err}");
}

#[test]
fn length_mismatch_and_truncated_and_unsupported_type_error() {
    // Length field 0x19 promises 25 chars after '%'; 24 present.
    let err = parse_tekhex(b"%1967F3100554889E531C05DC\n").unwrap_err();
    assert!(err.contains("line 1"), "{err}");
    assert!(err.contains("length mismatch"), "{err}");
    // No type '7' or '9' record exists (tekhex.c:60-64); both
    // vectors carry valid checksums, so the type check fires.
    let err = parse_tekhex(b"%097143100\n").unwrap_err();
    assert!(err.contains("unsupported record type '7'"), "{err}");
    let err = parse_tekhex(b"%099163100\n").unwrap_err();
    assert!(err.contains("unsupported record type '9'"), "{err}");
    assert!(parse_tekhex(b"").is_err());
    assert!(parse_tekhex(b"hello\n").is_err());
    assert!(parse_tekhex(b"%06\n").is_err());
}

#[test]
fn empty_termination_payload_leaves_entry_unset() {
    // %05 8 0D with no address field at all.
    let text = b"%0B61E310090\n%0580D\n";
    let (regions, entry) = parse_tekhex(text).unwrap();
    assert_eq!(entry, None);
    assert_eq!(regions, vec![(0x100u64, vec![0x90])]);
}

#[test]
fn detect_requires_percent_structured_lines() {
    let loader = TekhexLoader;
    assert!(loader.detect(b"%1967F3100554889E531C05DC3\n%098153100\n"));
    assert!(loader.detect(b"  %0B61E310090\r\n%0580D\r\n"));
    assert!(loader.detect(b"%1B3709T_SEGMENT1108FFFFFFFF\n"));
    // Structural only: a bad checksum value still detects (load errors).
    assert!(loader.detect(b"%196003100554889E531C05DC3\n"));
    assert!(!loader.detect(b"\x7fELF\x02\x01\x01\x00"));
    assert!(!loader.detect(b"hello\n"));
    assert!(!loader.detect(b""));
    // A later non-record line disqualifies the whole file.
    assert!(!loader.detect(b"%0B61E310090\nnot hex\n"));
    // Type '9' is not a Tektronix record.
    assert!(!loader.detect(b"%099163100\n"));
}

#[test]
fn tekhex_load_title_format_entry_and_segment() {
    let loader = TekhexLoader;
    let text = b"%1967F3100554889E531C05DC3\n%098153100\n";
    let db = loader.load(text, Some(PathBuf::from("fw.tekhex"))).unwrap();
    assert_eq!(db.format, "tekhex");
    assert_eq!(db.title, "fw.tekhex");
    assert_eq!(db.isa, "x86_64");
    assert_eq!(db.entry, 0x100);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0x100);
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].addr, 0x100);
    assert_eq!(db.functions[0].end, 0x108);
    // No data records: the parser succeeds, `load` refuses.
    let err = loader.load(b"%098153100\n", None).unwrap_err();
    assert!(err.contains("no data records"), "{err}");
    let db = loader.load(text, None).unwrap();
    assert_eq!(db.title, "program.tekhex");
}

#[test]
fn load_bfd_terminator_entry_zero_overrides_first_region() {
    // BFD's writer always emits %0781010 (entry 0); we surface
    // it as recorded rather than guessing the first region.
    let loader = TekhexLoader;
    let text = b"%1061241000010203\n%0781010\n";
    let db = loader.load(text, None).unwrap();
    assert_eq!(db.entry, 0);
    assert_eq!(db.segments[0].addr, 0x1000);
    assert_eq!(db.functions[0].addr, 0);
}

// ---- from src/formats/wasm.rs ----
fn wasm_leb_u(mut v: u32) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return out;
        }
    }
}

fn wasm_nm(s: &str) -> Vec<u8> {
    let mut out = wasm_leb_u(s.len() as u32);
    out.extend_from_slice(s.as_bytes());
    out
}

fn wasm_section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    out.extend(wasm_leb_u(payload.len() as u32));
    out.extend_from_slice(payload);
    out
}

/// Hand-built module (comments give the WAT):
///   header \0asm 1
///   type:    (i32) -> i32                       -- type 0
///   import:  env.log : type 0                   -- func 0 (imported)
///   func:    type 0, type 0                     -- funcs 1, 2 (defined)
///   export:  "add42" -> func 1, "memory" -> memory 0
///   start:   func 2
///   code:    func 1: (locals none) i32.const 42, drop, i32.const 7, end
///            func 2: (1 local i32) local.get 0, call 1, end
///   custom "name": function-names { 1: "add42" }  (func 2 keeps func$2)
fn wasm_build_module() -> Vec<u8> {
    let mut m = vec![0, b'a', b's', b'm', 1, 0, 0, 0];
    // type wasm_section: vec(1) of func: params vec(i32), results vec(i32)
    m.extend(wasm_section(1, &[1, 0x60, 1, 0x7F, 1, 0x7F]));
    // import wasm_section: vec(1): "env" "log" kind=func(0) typeidx=0
    let mut imp = wasm_leb_u(1);
    imp.extend(wasm_nm("env"));
    imp.extend(wasm_nm("log"));
    imp.push(0);
    imp.extend(wasm_leb_u(0));
    m.extend(wasm_section(2, &imp));
    // function wasm_section: vec(2) typeidx 0, 0
    m.extend(wasm_section(3, &[2, 0, 0]));
    // export wasm_section: "add42" func 1; "memory" memory 0
    let mut exp = wasm_leb_u(2);
    exp.extend(wasm_nm("add42"));
    exp.push(0);
    exp.extend(wasm_leb_u(1));
    exp.extend(wasm_nm("memory"));
    exp.push(2);
    exp.extend(wasm_leb_u(0));
    m.extend(wasm_section(7, &exp));
    // start wasm_section: funcidx 2
    m.extend(wasm_section(8, &wasm_leb_u(2)));
    // code wasm_section: body = locals vec + expr, prefixed by its size LEB
    let body1: &[u8] = &[0x00, 0x41, 42, 0x1A, 0x41, 7, 0x0B]; // locals=0; i32.const 42; drop; i32.const 7; end
    let body2: &[u8] = &[0x01, 0x01, 0x7F, 0x20, 0x00, 0x10, 0x01, 0x0B]; // locals=(1 x i32); local.get 0; call 1; end
    let mut code = wasm_leb_u(2);
    code.extend(wasm_leb_u(body1.len() as u32));
    code.extend_from_slice(body1);
    code.extend(wasm_leb_u(body2.len() as u32));
    code.extend_from_slice(body2);
    m.extend(wasm_section(10, &code));
    // custom "name" wasm_section: subsection 1 (function names): {1: "add42"}
    let mut sub_payload = wasm_leb_u(1);
    sub_payload.extend(wasm_leb_u(1));
    sub_payload.extend(wasm_nm("add42"));
    let mut custom = wasm_nm("name");
    custom.push(1); // subsection id: function names
    custom.extend(wasm_leb_u(sub_payload.len() as u32));
    custom.extend(sub_payload);
    m.extend(wasm_section(0, &custom));
    m
}

#[test]
fn loads_hand_built_module() {
    let bytes = wasm_build_module();
    assert!(WasmLoader.detect(&bytes));
    let db = WasmLoader.load(&bytes, None).unwrap();
    assert_eq!(db.format, "wasm");
    assert_eq!(db.isa, "wasm");
    // Import: func 0 from env.log, no stub address.
    assert_eq!(db.imports.len(), 1);
    assert_eq!(db.imports[0].name, "env.log");
    assert_eq!(db.imports[0].addr, None);
    // Two defined functions; names from the name wasm_section / fallback.
    assert_eq!(db.functions.len(), 2);
    assert_eq!(db.functions[0].name, "add42");
    assert_eq!(db.functions[1].name, "func$2");
    assert!(db.functions[0].prototype.contains("add42"));
    assert!(db.functions[0].prototype.contains("i32"));
    // One segment per body, addressed by file offset, holding the
    // whole body (locals byte first).
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].addr, db.functions[0].addr);
    assert_eq!(db.segments[0].file_offset, db.functions[0].addr);
    assert_eq!(db.segments[0].data[0], 0x00); // locals vec length
    assert_eq!(db.segments[0].data[1], 0x41); // i32.const
    // Start wasm_section (func 2) is the entry.
    assert_eq!(db.entry, db.functions[1].addr);
    assert_ne!(db.entry, 0);
    // Decoded instructions of func 1.
    let mn: Vec<&str> = db.functions[0]
        .instructions
        .iter()
        .map(|i| i.mnemonic.as_str())
        .collect();
    assert_eq!(mn, ["i32.const", "drop", "i32.const", "end"]);
    assert_eq!(db.functions[0].instructions[0].operands, "42");
    // First instruction sits past the 1-byte locals declaration.
    assert_eq!(
        db.functions[0].instructions[0].addr,
        db.functions[0].addr + 1
    );
    // Func 2: local.get / call with index operands, call kind, no target.
    let f2: Vec<&str> = db.functions[1]
        .instructions
        .iter()
        .map(|i| i.mnemonic.as_str())
        .collect();
    assert_eq!(f2, ["local.get", "call", "end"]);
    let call = &db.functions[1].instructions[1];
    assert_eq!(call.kind, decompilation_craft::model::InstrKind::Call);
    assert_eq!(call.operands, "1");
    assert_eq!(call.target, None);
    // Exports: func export -> data_symbols; memory export -> message.
    assert!(
        db.data_symbols
            .contains(&(db.functions[0].addr, "add42".to_string()))
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("export 'memory'"))
    );
}

#[test]
fn rejects_bad_magic_and_version() {
    assert!(!WasmLoader.detect(b"\x7fELF...."));
    assert!(WasmLoader.load(b"\x7fELF....", None).is_err());
    let mut bad = wasm_build_module();
    bad[4] = 13; // component-model-ish version byte, not 1
    assert!(WasmLoader.load(&bad, None).is_err());
    assert!(WasmLoader.load(&[0, b'a'], None).is_err());
}

// ---- from src/formats/xcoff.rs ----
fn xcoff_put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}
fn xcoff_put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}
fn xcoff_put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}
fn xcoff_put_name(b: &mut [u8], off: usize, name: &[u8]) {
    b[off..off + name.len()].copy_from_slice(name);
}

// PPC32: `li r3, N` (0x3860000N) then `blr` (0x4E800020), twice.
const XCOFF_TEXT32: u32 = 0x0001_0000;
const XCOFF_DATA32: u32 = 0x0002_0000;
const XCOFF_TEXT_CODE: [u32; 4] = [0x3860_0001, 0x4E80_0020, 0x3860_0002, 0x4E80_0020];

fn xcoff_synthetic32() -> Vec<u8> {
    let aux = 20usize;
    let secs = aux + 72;
    let text_data = secs + 2 * 40; // 172
    let data_data = text_data + 16; // 188
    let syms = data_data + 8; // 196
    let strtab = syms + 4 * SYM_SIZE; // 268
    let mut b = vec![0u8; strtab + 23];
    // File header (20 bytes).
    xcoff_put16(&mut b, 0, MAGIC_XCOFF32);
    xcoff_put16(&mut b, 2, 2); // f_nscns
    xcoff_put32(&mut b, 8, syms as u32); // f_symptr
    xcoff_put32(&mut b, 12, 4); // f_nsyms (2 symbols + 2 aux)
    xcoff_put16(&mut b, 16, 72); // f_opthdr
    xcoff_put16(&mut b, 18, 0x0002); // F_EXEC
    // Auxiliary header (72 bytes) at 20.
    xcoff_put16(&mut b, aux + 2, 1); // o_vstamp
    xcoff_put32(&mut b, aux + 4, 16); // o_tsize
    xcoff_put32(&mut b, aux + 8, 8); // o_dsize
    xcoff_put32(&mut b, aux + 12, 0); // o_bsize
    xcoff_put32(&mut b, aux + 16, XCOFF_TEXT32); // o_entry
    xcoff_put32(&mut b, aux + 20, XCOFF_TEXT32); // o_text_start
    xcoff_put32(&mut b, aux + 24, XCOFF_DATA32); // o_data_start
    xcoff_put32(&mut b, aux + 28, XCOFF_DATA32); // o_toc
    xcoff_put16(&mut b, aux + 32, 1); // o_snentry
    xcoff_put16(&mut b, aux + 34, 1); // o_sntext
    xcoff_put16(&mut b, aux + 36, 2); // o_sndata
    xcoff_put16(&mut b, aux + 38, 2); // o_sntoc
    // Section headers (40 bytes each) at 92.
    for (i, (name, addr, ptr)) in [
        (b".text".as_slice(), XCOFF_TEXT32, text_data as u32),
        (b".data".as_slice(), XCOFF_DATA32, data_data as u32),
    ]
    .iter()
    .enumerate()
    {
        let s = secs + i * 40;
        xcoff_put_name(&mut b, s, name);
        xcoff_put32(&mut b, s + 8, *addr); // s_paddr
        xcoff_put32(&mut b, s + 12, *addr); // s_vaddr
        xcoff_put32(&mut b, s + 16, if i == 0 { 16 } else { 8 }); // s_size
        xcoff_put32(&mut b, s + 20, *ptr); // s_scnptr
        let styp: u32 = if i == 0 { STYP_TEXT } else { STYP_DATA };
        xcoff_put32(&mut b, s + 36, styp); // s_flags
    }
    for (i, w) in XCOFF_TEXT_CODE.iter().enumerate() {
        xcoff_put32(&mut b, text_data + i * 4, *w);
    }
    b[data_data..data_data + 8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    // Symbol 0: inline name, C_EXT + csect aux (XTY_LD entry point).
    let s0 = syms;
    xcoff_put_name(&mut b, s0, b"func_a");
    xcoff_put32(&mut b, s0 + 8, XCOFF_TEXT32);
    xcoff_put16(&mut b, s0 + 12, 1); // n_scnum = .text
    xcoff_put16(&mut b, s0 + 14, SYM_DT_FCN);
    b[s0 + 16] = C_EXT;
    b[s0 + 17] = 1;
    let a0 = s0 + SYM_SIZE;
    xcoff_put32(&mut b, a0, 8); // x_scnlen
    b[a0 + 10] = XTY_LD; // x_smtyp
    b[a0 + 11] = XMC_PR; // x_smclas
    // Symbol 1: string-table name, C_HIDEXT + csect aux (XTY_SD/XMC_PR).
    let s1 = syms + 2 * SYM_SIZE;
    xcoff_put32(&mut b, s1 + 4, 4); // zero word, then string offset 4
    xcoff_put32(&mut b, s1 + 8, XCOFF_TEXT32 + 8);
    xcoff_put16(&mut b, s1 + 12, 1);
    xcoff_put16(&mut b, s1 + 14, SYM_DT_FCN);
    b[s1 + 16] = C_HIDEXT;
    b[s1 + 17] = 1;
    let a1 = s1 + SYM_SIZE;
    xcoff_put32(&mut b, a1, 8);
    b[a1 + 10] = XTY_SD;
    b[a1 + 11] = XMC_PR;
    // String table: length word, then the long name at offset 4.
    xcoff_put32(&mut b, strtab, 23);
    xcoff_put_name(&mut b, strtab + 4, b"func_b_longer_name\0");
    b
}

const XCOFF_TEXT64: u64 = 0x1_0000_0000;
const XCOFF_DATA64: u64 = 0x1_0001_0000;

fn xcoff_synthetic64() -> Vec<u8> {
    let aux = 24usize;
    let secs = aux + 120;
    let text_data = secs + 2 * 72; // 288
    let data_data = text_data + 16; // 304
    let syms = data_data + 8; // 312
    let strtab = syms + 4 * SYM_SIZE; // 384
    let mut b = vec![0u8; strtab + 30];
    // File header (24 bytes): nsyms trails opthdr/flags.
    xcoff_put16(&mut b, 0, MAGIC_XCOFF64);
    xcoff_put16(&mut b, 2, 2);
    xcoff_put64(&mut b, 8, syms as u64); // f_symptr
    xcoff_put16(&mut b, 16, 120); // f_opthdr
    xcoff_put16(&mut b, 18, 0x0002); // F_EXEC
    xcoff_put32(&mut b, 20, 4); // f_nsyms
    // Auxiliary header (120 bytes) at 24.
    xcoff_put16(&mut b, aux + 2, 1); // o_vstamp
    xcoff_put64(&mut b, aux + 8, XCOFF_TEXT64); // o_text_start
    xcoff_put64(&mut b, aux + 16, XCOFF_DATA64); // o_data_start
    xcoff_put64(&mut b, aux + 24, XCOFF_DATA64); // o_toc
    xcoff_put16(&mut b, aux + 32, 1); // o_snentry
    xcoff_put16(&mut b, aux + 34, 1); // o_sntext
    xcoff_put16(&mut b, aux + 36, 2); // o_sndata
    xcoff_put16(&mut b, aux + 38, 2); // o_sntoc
    xcoff_put64(&mut b, aux + 56, 16); // o_tsize
    xcoff_put64(&mut b, aux + 64, 8); // o_dsize
    xcoff_put64(&mut b, aux + 72, 0); // o_bsize
    xcoff_put64(&mut b, aux + 80, XCOFF_TEXT64); // o_entry
    // Section headers (72 bytes each) at 144.
    for (i, (name, addr, ptr)) in [
        (b".text".as_slice(), XCOFF_TEXT64, text_data as u64),
        (b".data".as_slice(), XCOFF_DATA64, data_data as u64),
    ]
    .iter()
    .enumerate()
    {
        let s = secs + i * 72;
        xcoff_put_name(&mut b, s, name);
        xcoff_put64(&mut b, s + 8, *addr); // s_paddr
        xcoff_put64(&mut b, s + 16, *addr); // s_vaddr
        xcoff_put64(&mut b, s + 24, if i == 0 { 16 } else { 8 }); // s_size
        xcoff_put64(&mut b, s + 32, *ptr); // s_scnptr
        let styp: u32 = if i == 0 { STYP_TEXT } else { STYP_DATA };
        xcoff_put32(&mut b, s + 64, styp); // s_flags
    }
    for (i, w) in XCOFF_TEXT_CODE.iter().enumerate() {
        xcoff_put32(&mut b, text_data + i * 4, *w);
    }
    b[data_data..data_data + 8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    // Symbol 0: C_EXT, name always by string offset in XCOFF64.
    let s0 = syms;
    xcoff_put64(&mut b, s0, XCOFF_TEXT64); // n_value
    xcoff_put32(&mut b, s0 + 8, 4); // n_offset -> "func_a"
    xcoff_put16(&mut b, s0 + 12, 1);
    b[s0 + 16] = C_EXT;
    b[s0 + 17] = 1;
    let a0 = s0 + SYM_SIZE; // csect aux64 (XTY_LD)
    xcoff_put32(&mut b, a0, 8); // x_scnlen_lo
    b[a0 + 10] = XTY_LD;
    b[a0 + 11] = XMC_PR;
    b[a0 + 17] = AUX_CSECT;
    // Symbol 1: C_HIDEXT, XTY_SD/XMC_PR text csect.
    let s1 = syms + 2 * SYM_SIZE;
    xcoff_put64(&mut b, s1, XCOFF_TEXT64 + 8);
    xcoff_put32(&mut b, s1 + 8, 11); // n_offset -> "func_b_longer_name"
    xcoff_put16(&mut b, s1 + 12, 1);
    b[s1 + 16] = C_HIDEXT;
    b[s1 + 17] = 1;
    let a1 = s1 + SYM_SIZE;
    xcoff_put32(&mut b, a1, 8);
    b[a1 + 10] = XTY_SD;
    b[a1 + 11] = XMC_PR;
    b[a1 + 17] = AUX_CSECT;
    // String table: "func_a\0" at 4, long name at 11.
    xcoff_put32(&mut b, strtab, 30);
    xcoff_put_name(&mut b, strtab + 4, b"func_a\0");
    xcoff_put_name(&mut b, strtab + 11, b"func_b_longer_name\0");
    b
}

#[test]
fn xcoff32_loads_sections_entry_and_functions() {
    let bytes = xcoff_synthetic32();
    assert!(Xcoff32Loader.detect(&bytes));
    assert!(!Xcoff64Loader.detect(&bytes));
    let db = Xcoff32Loader.load(&bytes, None).unwrap();
    assert_eq!(db.format, "xcoff32");
    assert_eq!(db.isa, "ppc32");
    assert_eq!(db.entry, XCOFF_TEXT32 as u64);
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, ".text");
    assert_eq!(db.segments[0].addr, XCOFF_TEXT32 as u64);
    assert!(db.segments[0].executable);
    assert_eq!(db.segments[0].data.len(), 16);
    assert_eq!(db.segments[1].name, ".data");
    assert_eq!(db.segments[1].addr, XCOFF_DATA32 as u64);
    assert!(db.segments[1].writable);
    let names: Vec<&str> = db.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["func_a", "func_b_longer_name"]);
    assert_eq!(db.functions[0].addr, XCOFF_TEXT32 as u64);
    assert_eq!(db.functions[1].addr, XCOFF_TEXT32 as u64 + 8);
    assert_eq!(db.functions[0].instructions.len(), 2);
    assert_eq!(db.functions[0].instructions[0].mnemonic, "li");
    assert_eq!(db.functions[0].instructions[1].mnemonic, "blr");
    assert!(db.imports.is_empty());
}

#[test]
fn xcoff64_loads_sections_entry_and_functions() {
    let bytes = xcoff_synthetic64();
    assert!(Xcoff64Loader.detect(&bytes));
    assert!(!Xcoff32Loader.detect(&bytes));
    let db = Xcoff64Loader.load(&bytes, None).unwrap();
    assert_eq!(db.format, "xcoff64");
    assert_eq!(db.isa, "ppc64");
    assert_eq!(db.entry, XCOFF_TEXT64);
    assert_eq!(db.segments.len(), 2);
    assert_eq!(db.segments[0].name, ".text");
    assert_eq!(db.segments[0].addr, XCOFF_TEXT64);
    assert_eq!(db.segments[1].addr, XCOFF_DATA64);
    let names: Vec<&str> = db.functions.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["func_a", "func_b_longer_name"]);
    assert_eq!(db.functions[0].addr, XCOFF_TEXT64);
    assert_eq!(db.functions[1].addr, XCOFF_TEXT64 + 8);
    assert_eq!(db.functions[1].instructions.len(), 2);
    assert_eq!(db.functions[1].instructions[1].mnemonic, "blr");
    assert!(db.imports.is_empty());
}

#[test]
fn rejects_bad_magic_and_truncation() {
    assert!(!Xcoff32Loader.detect(b"\x01\xdf\x00"));
    assert!(!Xcoff64Loader.detect(b"\x7fELF\x02\x01"));
    let mut truncated = xcoff_synthetic32();
    truncated.truncate(30);
    assert!(!Xcoff32Loader.detect(&truncated));
    assert!(Xcoff32Loader.load(b"not xcoff at all", None).is_err());
}
