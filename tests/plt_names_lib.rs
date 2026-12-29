//! Library test: PLT stub functions take their import's name.
//!
//! Synthetic ELF64 x86-64 (builder style of tests/elf_plt_lib.rs) with
//! one JUMP_SLOT relocation for `printf`, a jmp stub in `.plt`, and a
//! second stub in `.plt.sec` (the shape modern linkers emit: the import
//! records the `.plt` resolver address while callers target the
//! `.plt.sec` stub, which indirect-jmps through the GOT slot). After
//! `formats::load`, both stub functions must be named `printf` instead
//! of the auto-generated `sub_XXXX`, and a caller of the `.plt.sec`
//! stub must render it as `printf(...)` in pseudocode.

use decompilation_craft::formats::load;

const BASE: u64 = 0x400000;
const PLT_ADDR: u64 = 0x401000;
const PLT_STUB: u64 = PLT_ADDR + 16; // first .rela.plt entry: .plt + 16 * (0 + 1)
const PLT_SEC_STUB: u64 = 0x401020;
const GOT_SLOT: u64 = 0x404018;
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

fn put_dynsym(b: &mut [u8], idx: usize, name: u32, info: u8, shndx: u16, value: u64, size: u64) {
    let base = 0x200 + idx * 24;
    put32(b, base, name);
    b[base + 4] = info; // GLOBAL FUNC = 0x12
    put16(b, base + 6, shndx);
    put64(b, base + 8, value);
    put64(b, base + 16, size);
}

/// Minimal ELF64 x86-64 ET_DYN: one PT_LOAD (R+X) mapping the whole
/// file, `.dynsym` with an undefined `printf` plus defined `_start`
/// and `main`, one JUMP_SLOT for `printf` in `.rela.plt`, a jmp stub
/// at `.plt`+16, an endbr64+jmp stub in `.plt.sec`, `main` calling the
/// `.plt.sec` stub, and e_entry at the `.plt` stub (the loader sweeps
/// it as the entry function, auto-named `sub_401010` because a defined
/// `_start` symbol already exists).
fn build_plt_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // "\0printf\0_start\0main\0": printf=1, _start=8, main=15.
    let strs: &[u8] = b"\0printf\0_start\0main\0";
    b[0x100..0x100 + strs.len()].copy_from_slice(strs); // .dynstr
    // .dynsym at 0x200: [null, printf (UND), _start, main].
    put_dynsym(&mut b, 1, 1, 0x12, 0, 0, 0);
    put_dynsym(&mut b, 2, 8, 0x12, 1, 0x401200, 16);
    put_dynsym(&mut b, 3, 15, 0x12, 1, 0x401300, 6);
    // .rela.plt at 0x300: JUMP_SLOT printf (sym 1) -> GOT slot 0x404018.
    put64(&mut b, 0x300, GOT_SLOT);
    put64(&mut b, 0x300 + 8, (1u64 << 32) | 7);
    // .plt stub at file offset 0x1010: jmp *0x404018(%rip).
    // disp = GOT_SLOT - (PLT_STUB + 6) = 0x3002.
    b[0x1010..0x1016].copy_from_slice(&[0xff, 0x25, 0x02, 0x30, 0x00, 0x00]);
    for x in &mut b[0x1016..0x1020] {
        *x = 0xcc;
    }
    // .plt.sec stub at file offset 0x1020: endbr64; jmp *0x404018(%rip).
    // disp = GOT_SLOT - (PLT_SEC_STUB + 4 + 6) = 0x2fee.
    b[0x1020..0x1030].copy_from_slice(&[
        0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, 0xee, 0x2f, 0x00, 0x00, 0x66, 0x90, 0xcc, 0xcc, 0xcc,
        0xcc,
    ]);
    // _start bytes at file offset 0x1200: xor eax, eax; ret.
    b[0x1200..0x1203].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    // main bytes at file offset 0x1300: call PLT_SEC_STUB; ret.
    // disp = PLT_SEC_STUB - (0x401300 + 5) = -0x2e5.
    b[0x1300..0x1306].copy_from_slice(&[0xe8, 0x1b, 0xfe, 0xff, 0xff, 0xc3]);
    // .shstrtab at 0x1100
    let mut shstr: Vec<u8> = vec![0];
    let mut dynsym_off: u32;
    let mut dynstr_off: u32;
    let mut relaplt_off: u32;
    let mut plt_off: u32;
    let mut pltsec_off: u32;
    let mut shstrtab_off: u32;
    dynsym_off = shstr.len() as u32;
    shstr.extend_from_slice(b".dynsym\0");
    dynstr_off = shstr.len() as u32;
    shstr.extend_from_slice(b".dynstr\0");
    relaplt_off = shstr.len() as u32;
    shstr.extend_from_slice(b".rela.plt\0");
    plt_off = shstr.len() as u32;
    shstr.extend_from_slice(b".plt\0");
    pltsec_off = shstr.len() as u32;
    shstr.extend_from_slice(b".plt.sec\0");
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
        96,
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
    put_section(&mut b, 4, plt_off, 1, 0x6, PLT_ADDR, 0x1000, 0x20, 0, 0);
    put_section(
        &mut b,
        5,
        pltsec_off,
        1,
        0x6,
        PLT_SEC_STUB,
        0x1020,
        0x10,
        0,
        0,
    );
    put_section(
        &mut b,
        6,
        shstrtab_off,
        3,
        0,
        0,
        0x1100,
        shstr.len() as u64,
        0,
        0,
    );
    // ELF header: ELF64, little-endian, ET_DYN, EM_X86_64, entry at the
    // .plt stub.
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1;
    put16(&mut b, 16, 3); // ET_DYN
    put16(&mut b, 18, 62); // EM_X86_64
    put32(&mut b, 20, 1);
    put64(&mut b, 24, PLT_STUB); // e_entry
    put64(&mut b, 32, 64); // e_phoff
    put64(&mut b, 40, SHOFF as u64); // e_shoff
    put16(&mut b, 52, 64); // e_ehsize
    put16(&mut b, 54, 56); // e_phentsize
    put16(&mut b, 56, 1); // e_phnum
    put16(&mut b, 58, 64); // e_shentsize
    put16(&mut b, 60, 7); // e_shnum
    put16(&mut b, 62, 6); // e_shstrndx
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
fn plt_stub_at_import_addr_named_printf() {
    let bytes = build_plt_elf();
    let db = load(&bytes, None).expect("synthetic ELF64 should load via formats::load");
    assert_eq!(db.format, "elf");
    let printf = db
        .imports
        .iter()
        .find(|i| i.name == "printf")
        .expect("printf import missing");
    assert_eq!(printf.addr, Some(PLT_STUB));

    // The entry sweep created the stub function as sub_401010; finalize
    // must rename it from the import at the same address.
    let stub = db
        .functions
        .iter()
        .find(|f| f.addr == PLT_STUB)
        .unwrap_or_else(|| {
            panic!(
                "no function at PLT stub {PLT_STUB:#X}; functions: {:?}",
                db.functions
                    .iter()
                    .map(|f| (f.addr, &f.name))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(stub.name, "printf");
    let first_comment = stub
        .instructions
        .first()
        .and_then(|i| i.comment.as_deref())
        .unwrap_or("");
    assert!(
        first_comment.contains("printf"),
        "first stub instruction comment should name the import, got {first_comment:?}"
    );
    // A non-auto name is preserved.
    assert!(
        db.functions.iter().any(|f| f.name == "_start"),
        "_start function should keep its symbol name"
    );
}

#[test]
fn plt_sec_stub_named_from_got_slot() {
    let bytes = build_plt_elf();
    let db = load(&bytes, None).expect("synthetic ELF64 should load via formats::load");

    // Callers target the .plt.sec stub, whose address differs from the
    // import's .plt address; discover creates it as sub_401020 and the
    // stub's jmp through printf's GOT slot names it.
    let stub = db
        .functions
        .iter()
        .find(|f| f.addr == PLT_SEC_STUB)
        .unwrap_or_else(|| {
            panic!(
                "no function at .plt.sec stub {PLT_SEC_STUB:#X}; functions: {:?}",
                db.functions
                    .iter()
                    .map(|f| (f.addr, &f.name))
                    .collect::<Vec<_>>()
            )
        });
    assert_eq!(stub.name, "printf");
    let first_comment = stub
        .instructions
        .first()
        .and_then(|i| i.comment.as_deref())
        .unwrap_or("");
    assert!(
        first_comment.contains("printf"),
        "first stub instruction comment should name the import, got {first_comment:?}"
    );

    // The caller's pseudocode resolves the PLT call to printf.
    let main = db
        .functions
        .iter()
        .find(|f| f.name == "main")
        .expect("main function missing");
    let pseudo = main
        .pseudo
        .iter()
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        pseudo.contains("printf("),
        "main pseudocode should call printf, got:\n{pseudo}"
    );
}
