//! Integration tests for the ELF loader's PowerPC64 handling.
//!
//! The ELF files are built byte-by-byte below (no fixtures). The single
//! PT_LOAD covers only the code; the ELFv1 `.opd` section header points at
//! file bytes outside that segment, which is where the loader reads the
//! function descriptor from.

use decompilation_craft::formats::load;

const CODE_ADDR: u64 = 0x1001_0000;
const OPD_ADDR: u64 = 0x1002_0000;
const TOC_ADDR: u64 = 0x1003_0000;

/// `li r3, 1`, `addi r3, r3, 1`, `blr`.
const CODE_WORDS: [u32; 3] = [0x3860_0001, 0x3863_0001, 0x4e80_0020];
const EM_PPC64: u16 = 21;
const TEXT_SHNDX: u16 = 1;

fn put_u16(buf: &mut [u8], off: usize, val: u16, le: bool) {
    let bytes = if le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    buf[off..off + 2].copy_from_slice(&bytes);
}

fn put_u32(buf: &mut [u8], off: usize, val: u32, le: bool) {
    let bytes = if le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    buf[off..off + 4].copy_from_slice(&bytes);
}

fn put_u64(buf: &mut [u8], off: usize, val: u64, le: bool) {
    let bytes = if le {
        val.to_le_bytes()
    } else {
        val.to_be_bytes()
    };
    buf[off..off + 8].copy_from_slice(&bytes);
}

fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) / align * align
}

/// Build a `.shstrtab` starting with a NUL byte; returns its bytes and the
/// offset of each name in `names` (index 0, the null section, maps to 0).
fn build_shstrtab(names: &[&str]) -> (Vec<u8>, Vec<u32>) {
    let mut tab = vec![0u8];
    let mut offsets = vec![0u32];
    for name in &names[1..] {
        offsets.push(tab.len() as u32);
        tab.extend_from_slice(name.as_bytes());
        tab.push(0);
    }
    (tab, offsets)
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(
    buf: &mut [u8],
    shoff: usize,
    idx: usize,
    name_off: u32,
    shtype: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    addralign: u64,
    entsize: u64,
    le: bool,
) {
    let base = shoff + idx * 64;
    put_u32(buf, base, name_off, le);
    put_u32(buf, base + 4, shtype, le);
    put_u64(buf, base + 8, flags, le);
    put_u64(buf, base + 16, addr, le);
    put_u64(buf, base + 24, offset, le);
    put_u64(buf, base + 32, size, le);
    put_u32(buf, base + 40, link, le);
    put_u32(buf, base + 44, info, le);
    put_u64(buf, base + 48, addralign, le);
    put_u64(buf, base + 56, entsize, le);
}

struct BuiltElf {
    bytes: Vec<u8>,
    code_addr: u64,
    /// Value stored in the `my_func` symbol: the `.opd` descriptor address
    /// for ELFv1, the code address itself for ELFv2.
    sym_value: u64,
}

/// Build a minimal ELF64 PowerPC64 file with one PT_LOAD (R+X) holding
/// `CODE_WORDS`. With `use_opd`, `my_func` points at a 24-byte `.opd`
/// descriptor whose first word is the code address (ELFv1 style);
/// otherwise the symbol holds the code address directly (ELFv2 style).
fn build_ppc64_elf(le: bool, use_opd: bool) -> BuiltElf {
    let code: Vec<u8> = CODE_WORDS
        .iter()
        .flat_map(|w| if le { w.to_le_bytes() } else { w.to_be_bytes() })
        .collect();
    let sym_value = if use_opd { OPD_ADDR } else { CODE_ADDR };

    let opd: Vec<u8> = if use_opd {
        [CODE_ADDR, TOC_ADDR, 0]
            .iter()
            .flat_map(|w| if le { w.to_le_bytes() } else { w.to_be_bytes() })
            .collect()
    } else {
        Vec::new()
    };

    // .strtab: "\0my_func\0" -- the name offset is 1.
    let strtab: &[u8] = b"\0my_func\0";

    // .symtab: a null symbol, then one STB_GLOBAL/STT_FUNC `my_func`.
    let mut symtab = vec![0u8; 48];
    put_u32(&mut symtab, 24, 1, le); // st_name -> "my_func"
    symtab[24 + 4] = 0x12; // st_info: bind 1 (GLOBAL), type 2 (FUNC)
    put_u16(&mut symtab, 24 + 6, TEXT_SHNDX, le);
    put_u64(&mut symtab, 24 + 8, sym_value, le);
    put_u64(&mut symtab, 24 + 16, code.len() as u64, le);

    let section_names: Vec<&str> = if use_opd {
        vec!["", ".text", ".opd", ".symtab", ".strtab", ".shstrtab"]
    } else {
        vec!["", ".text", ".symtab", ".strtab", ".shstrtab"]
    };
    let shnum = section_names.len();
    let symtab_idx = if use_opd { 3 } else { 2 };
    let strtab_idx = symtab_idx + 1;
    let shstrtab_idx = strtab_idx + 1;
    let (shstrtab, name_offs) = build_shstrtab(&section_names);

    // File layout: ehdr (64) + one phdr (56), then section contents,
    // then the section header table.
    let code_off = 0x100usize;
    let opd_off = align_up(code_off + code.len(), 8);
    let symtab_off = align_up(opd_off + opd.len(), 8);
    let strtab_off = symtab_off + symtab.len();
    let shstrtab_off = strtab_off + strtab.len();
    let shoff = align_up(shstrtab_off + shstrtab.len(), 8);
    let mut buf = vec![0u8; shoff + shnum * 64];

    buf[code_off..code_off + code.len()].copy_from_slice(&code);
    if use_opd {
        buf[opd_off..opd_off + opd.len()].copy_from_slice(&opd);
    }
    buf[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
    buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);
    buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    // ELF header.
    buf[0] = 0x7f;
    buf[1] = b'E';
    buf[2] = b'L';
    buf[3] = b'F';
    buf[4] = 2; // ELFCLASS64
    buf[5] = if le { 1 } else { 2 }; // EI_DATA: 1 = little, 2 = big
    buf[6] = 1; // EI_VERSION
    put_u16(&mut buf, 16, 2, le); // e_type = ET_EXEC
    put_u16(&mut buf, 18, EM_PPC64, le);
    put_u32(&mut buf, 20, 1, le); // e_version
    put_u64(&mut buf, 24, CODE_ADDR, le); // e_entry
    put_u64(&mut buf, 32, 64, le); // e_phoff
    put_u64(&mut buf, 40, shoff as u64, le);
    put_u32(&mut buf, 48, 0, le); // e_flags
    put_u16(&mut buf, 52, 64, le); // e_ehsize
    put_u16(&mut buf, 54, 56, le); // e_phentsize
    put_u16(&mut buf, 56, 1, le); // e_phnum
    put_u16(&mut buf, 58, 64, le); // e_shentsize
    put_u16(&mut buf, 60, shnum as u16, le);
    put_u16(&mut buf, 62, shstrtab_idx as u16, le);

    // Program header: one PT_LOAD, R+X, covering just the code.
    put_u32(&mut buf, 64, 1, le); // p_type = PT_LOAD
    put_u32(&mut buf, 68, 4 | 1, le); // p_flags = PF_R | PF_X
    put_u64(&mut buf, 72, code_off as u64, le);
    put_u64(&mut buf, 80, CODE_ADDR, le);
    put_u64(&mut buf, 88, CODE_ADDR, le); // p_paddr
    put_u64(&mut buf, 96, code.len() as u64, le); // p_filesz
    put_u64(&mut buf, 104, code.len() as u64, le); // p_memsz
    put_u64(&mut buf, 112, 0x1000, le); // p_align

    // Section headers.
    for (idx, name) in section_names.iter().enumerate() {
        let name_off = name_offs[idx];
        match *name {
            "" => {} // null section: all zero
            ".text" => write_shdr(
                &mut buf,
                shoff,
                idx,
                name_off,
                1,     // SHT_PROGBITS
                2 | 4, // SHF_ALLOC | SHF_EXECINSTR
                CODE_ADDR,
                code_off as u64,
                code.len() as u64,
                0,
                0,
                4,
                0,
                le,
            ),
            ".opd" => write_shdr(
                &mut buf,
                shoff,
                idx,
                name_off,
                1,     // SHT_PROGBITS
                2 | 1, // SHF_ALLOC | SHF_WRITE
                OPD_ADDR,
                opd_off as u64,
                opd.len() as u64,
                0,
                0,
                8,
                24,
                le,
            ),
            ".symtab" => write_shdr(
                &mut buf,
                shoff,
                idx,
                name_off,
                2, // SHT_SYMTAB
                0,
                0,
                symtab_off as u64,
                symtab.len() as u64,
                strtab_idx as u32,
                1,
                8,
                24,
                le,
            ),
            ".strtab" => write_shdr(
                &mut buf,
                shoff,
                idx,
                name_off,
                3, // SHT_STRTAB
                0,
                0,
                strtab_off as u64,
                strtab.len() as u64,
                0,
                0,
                1,
                0,
                le,
            ),
            ".shstrtab" => write_shdr(
                &mut buf,
                shoff,
                idx,
                name_off,
                3, // SHT_STRTAB
                0,
                0,
                shstrtab_off as u64,
                shstrtab.len() as u64,
                0,
                0,
                1,
                0,
                le,
            ),
            other => panic!("unexpected section {other}"),
        }
    }

    BuiltElf {
        bytes: buf,
        code_addr: CODE_ADDR,
        sym_value,
    }
}

#[test]
fn ppc64_elfv1_big_endian_opd_descriptor_resolves_to_code() {
    let built = build_ppc64_elf(false, true);
    // The symbol must point at the descriptor, not at the code, so a
    // passing load proves the .opd indirection was resolved.
    assert_eq!(built.sym_value, OPD_ADDR);
    assert_ne!(built.sym_value, built.code_addr);

    let db = load(&built.bytes, None).expect("ELFv1 file should load");
    assert_eq!(db.arch, "PowerPC64 (ELFv1)");
    assert_eq!(db.format, "elf");
    assert!(
        db.segments
            .iter()
            .any(|s| s.executable && s.addr == CODE_ADDR),
        "expected an executable segment at {CODE_ADDR:#X}, got {:?}",
        db.segments.iter().map(|s| s.addr).collect::<Vec<_>>()
    );

    let func = db
        .functions
        .iter()
        .find(|f| f.name == "my_func")
        .expect("my_func should be present");
    assert_eq!(func.addr, built.code_addr);
    assert!(
        !func.instructions.is_empty(),
        "my_func should have at least one instruction"
    );
    assert!(
        func.instructions
            .iter()
            .any(|i| i.mnemonic == "li" || i.mnemonic == "blr"),
        "expected the code to decode as PowerPC, got {:?}",
        func.instructions
            .iter()
            .map(|i| i.mnemonic.as_str())
            .collect::<Vec<_>>()
    );
}

#[test]
fn ppc64_elfv2_little_endian_direct_symbol() {
    let built = build_ppc64_elf(true, false);
    assert_eq!(built.sym_value, built.code_addr);

    let db = load(&built.bytes, None).expect("ELFv2 file should load");
    assert_eq!(db.arch, "PowerPC64 (ELFv2)");
    assert_eq!(db.format, "elf");
    assert!(
        db.segments
            .iter()
            .any(|s| s.executable && s.addr == CODE_ADDR),
        "expected an executable segment at {CODE_ADDR:#X}, got {:?}",
        db.segments.iter().map(|s| s.addr).collect::<Vec<_>>()
    );

    let func = db
        .functions
        .iter()
        .find(|f| f.name == "my_func")
        .expect("my_func should be present");
    assert_eq!(func.addr, built.code_addr);
    assert!(
        !func.instructions.is_empty(),
        "my_func should have at least one instruction"
    );
    assert!(
        func.instructions
            .iter()
            .any(|i| i.mnemonic == "li" || i.mnemonic == "blr"),
        "expected the code to decode as PowerPC, got {:?}",
        func.instructions
            .iter()
            .map(|i| i.mnemonic.as_str())
            .collect::<Vec<_>>()
    );
}
