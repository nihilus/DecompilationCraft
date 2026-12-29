//! Library tests: security-hardening program headers in a synthetic
//! ELF64 ET_DYN surface in `load_messages` through
//! `decompilation_craft::formats::load`:
//!
//! * PT_GNU_RELRO (0x6474e552) present, with the first segment's
//!   p_vaddr..p_memsz end aligned up to its p_align.
//! * PT_GNU_STACK (0x6474e551) with PF_X set: executable stack.
//! * PT_INTERP (3): the interpreter path.
//! * PT_GNU_EH_FRAME (0x6474e550): present count.
//! * A variant with only PT_LOAD: "[ELF] no GNU_RELRO" (ET_DYN) and
//!   the no-GNU_STACK note.
use decompilation_craft::formats::load;

const BASE: u64 = 0x400000;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_GNU_EH_FRAME: u32 = 0x6474_e550;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const INTERP: &[u8] = b"/lib64/ld-linux-x86-64.so.2\0";
const INTERP_OFF: usize = 0x400;
const RELRO_VADDR: u64 = BASE + 0xe00;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// One ELF64 program header at 64 + idx * 56.
fn put_phdr(
    b: &mut [u8],
    idx: usize,
    ptype: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    let base = 64 + idx * 56;
    put32(b, base, ptype);
    put32(b, base + 4, flags);
    put64(b, base + 8, off);
    put64(b, base + 16, vaddr);
    put64(b, base + 24, vaddr);
    put64(b, base + 32, filesz);
    put64(b, base + 40, memsz);
    put64(b, base + 48, align);
}

/// ELF64 x86-64 ET_DYN, no sections. With `with_hardening`, phdrs are
/// PT_LOAD + PT_GNU_RELRO + PT_GNU_STACK (RWE) + PT_GNU_EH_FRAME +
/// PT_INTERP; without, PT_LOAD alone.
fn build_hardening_elf(with_hardening: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    put_phdr(&mut b, 0, PT_LOAD, 4 | 1, 0, BASE, 0x2000, 0x2000, 0x1000);
    let phnum: u16 = if with_hardening { 5 } else { 1 };
    if with_hardening {
        b[INTERP_OFF..INTERP_OFF + INTERP.len()].copy_from_slice(INTERP);
        // RELRO end 0x400e00 + 0x201 = 0x401001, aligned up to 0x402000.
        put_phdr(
            &mut b,
            1,
            PT_GNU_RELRO,
            4,
            0xe00,
            RELRO_VADDR,
            0,
            0x201,
            0x1000,
        );
        put_phdr(&mut b, 2, PT_GNU_STACK, 4 | 2 | 1, 0, 0, 0, 0, 0);
        put_phdr(&mut b, 3, PT_GNU_EH_FRAME, 4, 0x500, BASE + 0x500, 0, 0, 4);
        put_phdr(
            &mut b,
            4,
            PT_INTERP,
            4,
            INTERP_OFF as u64,
            BASE + INTERP_OFF as u64,
            INTERP.len() as u64,
            INTERP.len() as u64,
            1,
        );
    }
    // ELF header: ELF64, little-endian, ET_DYN, EM_X86_64, no entry,
    // no sections (e_shoff/e_shnum stay zero).
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // little-endian
    b[6] = 1;
    put16(&mut b, 16, 3); // ET_DYN
    put16(&mut b, 18, 62); // EM_X86_64
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64); // e_phoff
    put16(&mut b, 52, 64); // e_ehsize
    put16(&mut b, 54, 56); // e_phentsize
    put16(&mut b, 56, phnum);
    put16(&mut b, 58, 64); // e_shentsize
    b
}

fn messages_contain(db: &decompilation_craft::model::Database, needle: &str) -> bool {
    db.load_messages.iter().any(|m| m.contains(needle))
}

#[test]
fn hardening_segments_surface_in_load_messages() {
    let bytes = build_hardening_elf(true);
    let db = load(&bytes, None).expect("synthetic ELF64 should load via formats::load");
    assert_eq!(db.format, "elf");
    assert!(
        messages_contain(&db, "[ELF] GNU_RELRO present (1 segments"),
        "expected GNU_RELRO present message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "0x400e00..0x402000"),
        "expected aligned RELRO range 0x400e00..0x402000, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "[ELF] GNU_STACK executable"),
        "expected executable GNU_STACK message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "[ELF] interpreter: /lib64/ld-linux-x86-64.so.2"),
        "expected interpreter message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "[ELF] GNU_EH_FRAME present (1 segments)"),
        "expected GNU_EH_FRAME message, got {:?}",
        db.load_messages
    );
}

#[test]
fn missing_hardening_segments_are_noted() {
    let bytes = build_hardening_elf(false);
    let db = load(&bytes, None).expect("synthetic ELF64 should load via formats::load");
    assert!(
        messages_contain(&db, "[ELF] no GNU_RELRO"),
        "expected no-GNU_RELRO message for ET_DYN, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "[ELF] no GNU_STACK segment"),
        "expected no-GNU_STACK note, got {:?}",
        db.load_messages
    );
    assert!(
        !messages_contain(&db, "GNU_RELRO present")
            && !messages_contain(&db, "GNU_STACK executable")
            && !messages_contain(&db, "interpreter:")
            && !messages_contain(&db, "GNU_EH_FRAME present"),
        "unexpected hardening-present message, got {:?}",
        db.load_messages
    );
}
