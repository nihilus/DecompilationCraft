//! Library test: a minimal hand-built ELF64 ET_REL with `.text`,
//! `.symtab`/`.strtab` (undefined `extfunc` plus a `.text` section
//! symbol) and `.rela.text` loads through
//! `decompilation_craft::formats::load`, and both relocations surface
//! as data symbols at their 0-based ET_REL site addresses (`.text`
//! has `sh_addr == 0`, so the site is just `r_offset`), with
//! `extfunc` also becoming an import at its site.
//!
//! Relocation types are the x86-64 numberings (2 = PC32-ish site for
//! `extfunc`, 1 = 64-bit-ish site for the section symbol) used as
//! opaque constants: the loader is arch-generic and resolves the
//! symbol only, never the type name.

use decompilation_craft::formats::load;

const SHOFF: usize = 0x1000;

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
    info: u32,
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
    put32(b, base + 44, info);
    put64(b, base + 48, 8);
    put64(b, base + 56, entsize);
}

/// Minimal ELF64 x86-64 ET_REL: `.text` (two u32 words at 0x180),
/// `.symtab` at 0x200 ([null, undefined `extfunc` GLOBAL FUNC, LOCAL
/// SECTION symbol for `.text`]), and `.rela.text` at 0x300 with two
/// entries: `extfunc` at site offset 1 (addend -4, PC32-style) and
/// the `.text` section symbol at site offset 4 (addend 4).
fn build_rel_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // .strtab at 0x100: "\0extfunc\0", extfunc at name offset 1.
    let strs: &[u8] = b"\0extfunc\0";
    b[0x100..0x100 + strs.len()].copy_from_slice(strs);
    // .text at 0x180: two words; contents are never decoded (no
    // defined function symbols here).
    put32(&mut b, 0x180, 0x1111_1111);
    put32(&mut b, 0x184, 0x2222_2222);
    // .symtab at 0x200, index 1: extfunc, GLOBAL FUNC, SHN_UNDEF.
    put32(&mut b, 0x200 + 24, 1);
    b[0x200 + 24 + 4] = 0x12;
    put16(&mut b, 0x200 + 24 + 6, 0);
    // .symtab index 2: LOCAL SECTION for .text (section 1), no name,
    // as real section symbols have.
    b[0x200 + 48 + 4] = 0x03;
    put16(&mut b, 0x200 + 48 + 6, 1);
    // .rela.text at 0x300: [extfunc @1 type 2 addend -4,
    //                       .text section @4 type 1 addend 4].
    put64(&mut b, 0x300, 1);
    put64(&mut b, 0x300 + 8, (1u64 << 32) | 2);
    put64(&mut b, 0x300 + 16, (-4i64) as u64);
    put64(&mut b, 0x300 + 24, 4);
    put64(&mut b, 0x300 + 32, (2u64 << 32) | 1);
    put64(&mut b, 0x300 + 40, 4);
    // .shstrtab at 0x400.
    let mut shstr: Vec<u8> = vec![0];
    let text_off = shstr.len() as u32;
    shstr.extend_from_slice(b".text\0");
    let symtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".symtab\0");
    let strtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".strtab\0");
    let relatext_off = shstr.len() as u32;
    shstr.extend_from_slice(b".rela.text\0");
    let shstrtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    b[0x400..0x400 + shstr.len()].copy_from_slice(&shstr);
    // 1: .text (PROGBITS, AX), 2: .symtab -> .strtab (3),
    // 3: .strtab, 4: .rela.text -> .symtab (2), targets .text (1),
    // 5: .shstrtab.
    put_section(&mut b, 1, text_off, 1, 0x6, 0, 0x180, 8, 0, 0, 0);
    put_section(&mut b, 2, symtab_off, 2, 0, 0, 0x200, 72, 3, 1, 24);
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
        0,
    );
    put_section(&mut b, 4, relatext_off, 4, 0, 0, 0x300, 48, 2, 1, 24);
    put_section(
        &mut b,
        5,
        shstrtab_off,
        3,
        0,
        0,
        0x400,
        shstr.len() as u64,
        0,
        0,
        0,
    );
    // ELF header: ELF64, little-endian, ET_REL, EM_X86_64, no
    // program headers (ET_REL files have none).
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1;
    put16(&mut b, 16, 1); // ET_REL
    put16(&mut b, 18, 62); // EM_X86_64
    put32(&mut b, 20, 1);
    put64(&mut b, 40, SHOFF as u64); // e_shoff
    put16(&mut b, 52, 64); // e_ehsize
    put16(&mut b, 58, 64); // e_shentsize
    put16(&mut b, 60, 6); // e_shnum
    put16(&mut b, 62, 5); // e_shstrndx
    b
}

#[test]
fn et_rel_relocations_surface_sites_symbols_and_import() {
    let bytes = build_rel_elf();
    let db = load(&bytes, None).expect("minimal ELF64 ET_REL should load via formats::load");
    assert_eq!(db.format, "elf");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[ELF] 2 relocations (1 undefined: extfunc)"),
        "summary message missing; load_messages: {:?}",
        db.load_messages
    );
    // Site addresses are the 0-based ET_REL offsets (.text sh_addr 0):
    // extfunc at 1, the .text section symbol at 4 with its +4 addend.
    assert!(
        db.data_symbols.contains(&(1, "extfunc".to_string())),
        "extfunc site missing; data_symbols: {:?}",
        db.data_symbols
    );
    assert!(
        db.data_symbols.contains(&(4, ".text+0x4".to_string())),
        "section-symbol site missing; data_symbols: {:?}",
        db.data_symbols
    );
    let extfunc = db
        .imports
        .iter()
        .find(|i| i.name == "extfunc")
        .unwrap_or_else(|| {
            panic!(
                "extfunc import missing; imports: {:?}",
                db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
            )
        });
    assert_eq!(extfunc.addr, Some(1));
    assert!(
        !db.imports.iter().any(|i| i.name == ".text"),
        "section symbol must not become an import; imports: {:?}",
        db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
    );
}
