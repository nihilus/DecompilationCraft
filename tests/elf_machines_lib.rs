//! Library test: `e_machine`-to-ISA mapping in `src/formats/elf.rs`.
//!
//! Each case is a minimal hand-built ELF (one PT_LOAD, no sections, no
//! entry point) differing only in ELF class and `e_machine`, loaded
//! through `decompilation_craft::formats::load`; the assertion is on
//! `db.isa`, which the loader sets from `e_machine` before any symbol
//! or entry-point handling. Machine numbers are the ones assigned in
//! glibc `elf.h` / binutils-gdb `include/elf/common.h`:
//! EM_CRIS 76, EM_MICROBLAZE 189, EM_LOONGARCH 258, and the ad-hoc
//! EM_XSTORMY16 0xad45 (101 is EM_IP2K, not XStormy16).

use decompilation_craft::formats::load;

const BASE: u64 = 0x400000;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Minimal little-endian ELF with one PT_LOAD mapping the whole file
/// and no sections or entry point, for the given `e_machine`.
fn build_elf(machine: u16, is64: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = if is64 { 2 } else { 1 }; // ELFCLASS64 / ELFCLASS32
    b[5] = 1; // little-endian
    b[6] = 1;
    put16(&mut b, 16, 3); // ET_DYN
    put16(&mut b, 18, machine);
    put32(&mut b, 20, 1);
    if is64 {
        put64(&mut b, 32, 64); // e_phoff
        put16(&mut b, 52, 64); // e_ehsize
        put16(&mut b, 54, 56); // e_phentsize
        put16(&mut b, 56, 1); // e_phnum
        // Program header at 64: one PT_LOAD (R+X) mapping the whole file.
        put32(&mut b, 64, 1); // p_type = PT_LOAD
        put32(&mut b, 68, 4 | 1); // p_flags = PF_R | PF_X
        put64(&mut b, 72, 0); // p_offset
        put64(&mut b, 80, BASE); // p_vaddr
        put64(&mut b, 88, BASE); // p_paddr
        put64(&mut b, 96, 0x2000); // p_filesz
        put64(&mut b, 104, 0x2000); // p_memsz
        put64(&mut b, 112, 0x1000); // p_align
    } else {
        put32(&mut b, 28, 52); // e_phoff
        put16(&mut b, 40, 52); // e_ehsize
        put16(&mut b, 42, 32); // e_phentsize
        put16(&mut b, 44, 1); // e_phnum
        // Program header at 52: one PT_LOAD (R+X) mapping the whole file.
        put32(&mut b, 52, 1); // p_type = PT_LOAD
        put32(&mut b, 56, 0); // p_offset
        put32(&mut b, 60, BASE as u32); // p_vaddr
        put32(&mut b, 64, BASE as u32); // p_paddr
        put32(&mut b, 68, 0x2000); // p_filesz
        put32(&mut b, 72, 0x2000); // p_memsz
        put32(&mut b, 76, 4 | 1); // p_flags = PF_R | PF_X
        put32(&mut b, 80, 0x1000); // p_align
    }
    b
}

fn isa_of(machine: u16, is64: bool) -> String {
    let db = load(&build_elf(machine, is64), None).expect("minimal ELF should load");
    assert_eq!(db.format, "elf");
    db.isa.clone()
}

#[test]
fn cris_machine_maps_to_cris() {
    // EM_CRIS = 76, ELF32.
    assert_eq!(isa_of(76, false), "cris");
}

#[test]
fn xstormy16_machine_maps_to_xstormy16() {
    // EM_XSTORMY16 = 0xad45 (binutils ad-hoc number), ELF32.
    assert_eq!(isa_of(0xad45, false), "xstormy16");
}

#[test]
fn microblaze_machine_maps_to_microblaze() {
    // EM_MICROBLAZE = 189, ELF32.
    assert_eq!(isa_of(189, false), "microblaze");
}

#[test]
fn loongarch_machine_splits_on_elf_class() {
    // EM_LOONGARCH = 258 for both classes.
    assert_eq!(isa_of(258, true), "loongarch64");
    assert_eq!(isa_of(258, false), "loongarch32");
}

#[test]
fn alpha_machine_is_0x9026_not_rh32() {
    // EM_ALPHA = 0x9026 and EM_FAKE_ALPHA = 41; 38 is EM_RH32 and must
    // not be claimed as Alpha (it falls back to the default).
    assert_eq!(isa_of(0x9026, true), "alpha");
    assert_eq!(isa_of(41, true), "alpha");
    assert_eq!(isa_of(38, true), "x86_64");
}
