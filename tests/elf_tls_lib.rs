//! Library test: a minimal hand-built ELF64 ET_DYN with a PT_LOAD, a
//! PT_TLS segment (p_filesz 8, p_memsz 16, so an 8-byte zero-filled
//! TLS tail) and a `.symtab` holding a defined STT_TLS symbol
//! `errno_tls` (size 4, at the TLS vaddr) plus an undefined STT_TLS
//! `ext_tls`, loads through `decompilation_craft::formats::load`.
//!
//! Expected surfacing (src/formats/elf.rs): a "[ELF] TLS template: …"
//! load message; `errno_tls` recorded as a data symbol at its TLS
//! address (data_symbols carries no size) and never as a function;
//! `ext_tls` recorded as an import.

use decompilation_craft::formats::load;

/// Load base: the single PT_LOAD maps file offset 0 at this vaddr, so
/// each alloc section's sh_addr is BASE + its file offset.
const BASE: u64 = 0x400000;
const TLS_OFF: u64 = 0x500;
const TLS_ADDR: u64 = BASE + TLS_OFF;
const TLS_FILESZ: u64 = 8;
const TLS_MEMSZ: u64 = 16;
const TLS_ALIGN: u64 = 8;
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

/// Minimal ELF64 x86-64 ET_DYN: one PT_LOAD mapping the whole file,
/// one PT_TLS segment over .tdata, and a .symtab with three entries
/// (null, defined TLS `errno_tls`, undefined TLS `ext_tls`).
fn build_tls_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // "\0errno_tls\0ext_tls\0": errno_tls at name offset 1, ext_tls at 11.
    let strs: &[u8] = b"\0errno_tls\0ext_tls\0";
    b[0x100..0x100 + strs.len()].copy_from_slice(strs); // .strtab
    // .symtab at 0x200: [null, errno_tls (GLOBAL TLS, defined, size 4
    // at TLS_ADDR in section 1), ext_tls (GLOBAL TLS, undefined)].
    let sym1 = 0x200 + 24;
    put32(&mut b, sym1, 1);
    b[sym1 + 4] = 0x16; // GLOBAL (1 << 4) | STT_TLS (6)
    put16(&mut b, sym1 + 6, 1); // shndx = .tdata
    put64(&mut b, sym1 + 8, TLS_ADDR);
    put64(&mut b, sym1 + 16, 4); // st_size
    let sym2 = sym1 + 24;
    put32(&mut b, sym2, 11);
    b[sym2 + 4] = 0x16; // GLOBAL TLS
    put16(&mut b, sym2 + 6, 0); // SHN_UNDEF
    // .tdata template bytes at file offset 0x500 (initial values only;
    // names come from the symbols above).
    b[TLS_OFF as usize..TLS_OFF as usize + TLS_FILESZ as usize]
        .copy_from_slice(&[42, 0, 0, 0, 1, 2, 3, 4]);
    // .shstrtab at 0x300
    let mut shstr: Vec<u8> = vec![0];
    let mut tdata_off: u32;
    let mut symtab_off: u32;
    let mut strtab_off: u32;
    let mut shstrtab_off: u32;
    tdata_off = shstr.len() as u32;
    shstr.extend_from_slice(b".tdata\0");
    symtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".symtab\0");
    strtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".strtab\0");
    shstrtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    b[0x300..0x300 + shstr.len()].copy_from_slice(&shstr);
    // 1: .tdata (PROGBITS, SHF_ALLOC|SHF_WRITE|SHF_TLS = 0x403).
    put_section(
        &mut b, 1, tdata_off, 1, 0x403, TLS_ADDR, TLS_OFF, TLS_MEMSZ, 0, 0,
    );
    put_section(&mut b, 2, symtab_off, 2, 0, 0, 0x200, 72, 3, 24);
    put_section(
        &mut b,
        3,
        strtab_off,
        3,
        0,
        0,
        0x100,
        strs.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        4,
        shstrtab_off,
        3,
        0,
        0,
        0x300,
        shstr.len() as u64,
        0,
        0,
    );
    // ELF header: ELF64, little-endian, ET_DYN, EM_X86_64, no entry.
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1;
    put16(&mut b, 16, 3); // ET_DYN
    put16(&mut b, 18, 62); // EM_X86_64
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64); // e_phoff
    put64(&mut b, 40, SHOFF as u64); // e_shoff
    put16(&mut b, 52, 64); // e_ehsize
    put16(&mut b, 54, 56); // e_phentsize
    put16(&mut b, 56, 2); // e_phnum: PT_LOAD + PT_TLS
    put16(&mut b, 58, 64); // e_shentsize
    put16(&mut b, 60, 5); // e_shnum
    put16(&mut b, 62, 4); // e_shstrndx
    // Program header 0 at 64: one PT_LOAD (R+X) mapping the whole file.
    put32(&mut b, 64, 1); // p_type = PT_LOAD
    put32(&mut b, 68, 4 | 1); // p_flags = PF_R | PF_X
    put64(&mut b, 72, 0); // p_offset
    put64(&mut b, 80, BASE); // p_vaddr
    put64(&mut b, 88, BASE); // p_paddr
    put64(&mut b, 96, 0x2000); // p_filesz
    put64(&mut b, 104, 0x2000); // p_memsz
    put64(&mut b, 112, 0x1000); // p_align
    // Program header 1 at 120: PT_TLS over .tdata.
    put32(&mut b, 120, 7); // p_type = PT_TLS
    put32(&mut b, 124, 4 | 2); // p_flags = PF_R | PF_W
    put64(&mut b, 128, TLS_OFF); // p_offset
    put64(&mut b, 136, TLS_ADDR); // p_vaddr
    put64(&mut b, 144, TLS_ADDR); // p_paddr
    put64(&mut b, 152, TLS_FILESZ); // p_filesz
    put64(&mut b, 160, TLS_MEMSZ); // p_memsz
    put64(&mut b, 168, TLS_ALIGN); // p_align
    b
}

#[test]
fn tls_template_surfaced_and_tls_symbol_is_data_not_function() {
    let bytes = build_tls_elf();
    let db = load(&bytes, None).expect("minimal ELF64 should load via formats::load");
    assert_eq!(db.format, "elf");
    let tls_msg = format!("[ELF] TLS template: {TLS_FILESZ} bytes at {TLS_ADDR:#x}");
    assert!(
        db.load_messages.iter().any(|m| m.contains(&tls_msg)
            && m.contains(&format!("(align {TLS_ALIGN})"))
            && m.contains("8 bytes zero-filled TLS tail")),
        "expected TLS template message {tls_msg:?} with align and tail note, got {:?}",
        db.load_messages
    );
    assert!(
        db.data_symbols
            .contains(&(TLS_ADDR, "errno_tls".to_string())),
        "errno_tls should be a data symbol at {TLS_ADDR:#X}, got {:?}",
        db.data_symbols
    );
    assert!(
        !db.functions
            .iter()
            .any(|f| f.name == "errno_tls" || f.addr == TLS_ADDR),
        "errno_tls must not become a function, got {:?}",
        db.functions.iter().map(|f| &f.name).collect::<Vec<_>>()
    );
    assert!(
        !db.imports.iter().any(|i| i.name == "errno_tls"),
        "defined errno_tls must not become an import, got {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
    assert!(
        db.imports.iter().any(|i| i.name == "ext_tls"),
        "undefined TLS ext_tls should become an import, got {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
}
