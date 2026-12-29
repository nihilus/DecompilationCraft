//! Library test: a minimal hand-built ELF64 ET_DYN with one PT_LOAD and
//! `.dynsym`/`.dynstr`/`.rela.plt`/`.plt` sections loads through
//! `decompilation_craft::formats::load`, and its single JUMP_SLOT
//! relocation for `printf` maps to a PLT stub.
//!
//! The stub mapping under test (src/formats/elf.rs): for relocation `i`
//! in `.rela.plt`, stub = `.plt` sh_addr + 16 * (i + 1). Slot 0 is PLT0,
//! so the first (only) relocation's stub is the second 16-byte slot.

use decompilation_craft::formats::load;

/// Load base: the single PT_LOAD maps file offset 0 at this vaddr, so
/// each alloc section's sh_addr is BASE + its file offset.
const BASE: u64 = 0x400000;
const PLT_ADDR: u64 = 0x401000;
const PLT_SIZE: u64 = 0x20;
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

/// Minimal ELF64 x86-64 ET_DYN: one PT_LOAD mapping the whole file, a
/// leading null dynsym entry plus an undefined `printf` FUNC, and one
/// JUMP_SLOT relocation for it in `.rela.plt`.
fn build_plt_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // "\0printf\0": printf at name offset 1.
    let strs: &[u8] = b"\0printf\0";
    b[0x100..0x100 + strs.len()].copy_from_slice(strs); // .dynstr
    // .dynsym at 0x200: [null (zero), printf (UND FUNC)].
    put32(&mut b, 0x200 + 24, 1);
    b[0x200 + 24 + 4] = 0x12; // GLOBAL FUNC
    put16(&mut b, 0x200 + 24 + 6, 0); // SHN_UNDEF
    // .rela.plt at 0x300: JUMP_SLOT printf (sym 1) -> GOT slot 0x404018.
    put64(&mut b, 0x300, 0x404018);
    put64(&mut b, 0x300 + 8, (1u64 << 32) | 7);
    // .plt at file offset 0x1000 stays zero (PLT0 + one stub slot); the
    // loader maps addresses from the section header, not the stub code.
    // .shstrtab at 0x1100
    let mut shstr: Vec<u8> = vec![0];
    let mut dynsym_off: u32;
    let mut dynstr_off: u32;
    let mut relaplt_off: u32;
    let mut plt_off: u32;
    let mut shstrtab_off: u32;
    dynsym_off = shstr.len() as u32;
    shstr.extend_from_slice(b".dynsym\0");
    dynstr_off = shstr.len() as u32;
    shstr.extend_from_slice(b".dynstr\0");
    relaplt_off = shstr.len() as u32;
    shstr.extend_from_slice(b".rela.plt\0");
    plt_off = shstr.len() as u32;
    shstr.extend_from_slice(b".plt\0");
    shstrtab_off = shstr.len() as u32;
    shstr.extend_from_slice(b".shstrtab\0");
    b[0x1100..0x1100 + shstr.len()].copy_from_slice(&shstr);
    put_section(
        &mut b,
        1,
        dynsym_off,
        11,
        0x2,
        BASE + 0x200,
        0x200,
        48,
        2,
        24,
    );
    put_section(
        &mut b,
        2,
        dynstr_off,
        3,
        0x2,
        BASE + 0x100,
        0x100,
        strs.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        3,
        relaplt_off,
        4,
        0x2,
        BASE + 0x300,
        0x300,
        24,
        1,
        24,
    );
    put_section(&mut b, 4, plt_off, 1, 0x6, PLT_ADDR, 0x1000, PLT_SIZE, 0, 0);
    put_section(
        &mut b,
        5,
        shstrtab_off,
        3,
        0,
        0,
        0x1100,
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
    put16(&mut b, 56, 1); // e_phnum
    put16(&mut b, 58, 64); // e_shentsize
    put16(&mut b, 60, 6); // e_shnum
    put16(&mut b, 62, 5); // e_shstrndx
    // Program header at 64: one PT_LOAD (R+X) mapping the whole file.
    put32(&mut b, 64, 1); // p_type = PT_LOAD
    put32(&mut b, 68, 4 | 1); // p_flags = PF_R | PF_X
    put64(&mut b, 72, 0); // p_offset
    put64(&mut b, 80, BASE); // p_vaddr
    put64(&mut b, 88, BASE); // p_paddr
    put64(&mut b, 96, 0x2000); // p_filesz
    put64(&mut b, 104, 0x2000); // p_memsz
    put64(&mut b, 112, 0x1000); // p_align
    b
}

#[test]
fn printf_jump_slot_maps_to_plt_stub() {
    let bytes = build_plt_elf();
    let db = load(&bytes, None).expect("minimal ELF64 should load via formats::load");
    assert_eq!(db.format, "elf");
    assert!(
        db.segments.iter().any(|s| s.addr == BASE && s.executable),
        "expected an executable PT_LOAD segment at {BASE:#X}, got {:?}",
        db.segments.iter().map(|s| s.addr).collect::<Vec<_>>()
    );
    let printf = db
        .imports
        .iter()
        .find(|i| i.name == "printf")
        .unwrap_or_else(|| {
            panic!(
                "printf import missing; imports: {:?}",
                db.imports.iter().map(|i| &i.name).collect::<Vec<_>>()
            )
        });
    let addr = printf
        .addr
        .expect("printf import should carry its PLT stub addr");
    // First .rela.plt entry (i = 0): stub = PLT_ADDR + 16 * (0 + 1).
    assert_eq!(addr, PLT_ADDR + 16);
    assert!(
        (PLT_ADDR..PLT_ADDR + PLT_SIZE).contains(&addr),
        "printf stub {addr:#X} outside .plt {PLT_ADDR:#X}..{:#X}",
        PLT_ADDR + PLT_SIZE
    );
}
