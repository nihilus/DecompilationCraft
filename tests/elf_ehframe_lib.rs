//! Library test: a minimal hand-built ELF64 ET_DYN with no symtab at
//! all, `.eh_frame` (one CIE + two FDEs) and code at the FDE ranges
//! loads through `decompilation_craft::formats::load`, and the loader
//! seeds a function at each FDE `initial_location`.
//!
//! Encoding choice: the CIE augmentation is `"zR"` with
//! `R = DW_EH_PE_absptr (0x00)`, so `initial_location` and
//! `address_range` are plain 8-byte absolute values (ELF64 address
//! size). The common GCC form `DW_EH_PE_pcrel|sdata4 (0x1b)` would
//! need `target - field_address` per FDE (the field's loaded address
//! depends on the section VA); absptr keeps the builder arithmetic
//! independent of where `.eh_frame` is placed, at the cost of 8-byte
//! FDE fields. The loader still feeds the section VA to
//! `seh::parse_eh_frame_at`, so pcrel FDEs in real images resolve.

use decompilation_craft::formats::load;

/// Load base: the single PT_LOAD maps file offset 0 at this vaddr, so
/// each alloc section's sh_addr is BASE + its file offset.
const BASE: u64 = 0x400000;
const SHOFF: usize = 0x1800;
const EH_OFF: usize = 0x600;
const FUNC1_ADDR: u64 = 0x401000;
const FUNC2_ADDR: u64 = 0x401020;
/// FDE `address_range` for both functions: exactly the 8 code bytes.
const FUNC_RANGE: u64 = 8;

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

/// Hand-encoded `.eh_frame`: one CIE, then one FDE per function.
///
/// CIE record (`length` counts everything after the length field):
/// CIE_id=0 (an `.eh_frame` CIE), version 1, augmentation `"zR"`,
/// code_align=1 (ULEB128), data_align=-8 (SLEB128 single byte 0x78:
/// low 7 bits 0x78 with the sign bit set give 0x78 - 0x80 = -8),
/// return register 16 (u8 in version 1), then because the
/// augmentation contains `z`: augmentation-data length 1 followed by
/// the `R` field byte 0x00 (DW_EH_PE_absptr). Three illustrative CFI
/// bytes follow; the parser skips them via the record length.
///
/// Each FDE: `length`, CIE_pointer, initial_location (u64 absptr),
/// address_range (u64; only the format nibble of `R` applies, so also
/// absptr, never pcrel), augmentation length 0 (the CIE has `z` but
/// no `L`, so no LSDA pointer follows). CIE_pointer counts back from
/// its own field to the CIE at section offset 0: the field sits at
/// `fde_offset + 4` (just past the length field), so the value is
/// `fde_offset + 4` — per FDE, not a constant (first FDE: 20 + 4 = 24
/// for the 20-byte CIE record; second FDE: 45 + 4 = 49).
fn build_eh_frame() -> Vec<u8> {
    let mut cie_body = Vec::new();
    cie_body.extend_from_slice(&0u32.to_le_bytes()); // CIE_id = 0
    cie_body.push(1); // version 1
    cie_body.extend_from_slice(b"zR\0");
    cie_body.push(1); // code_align_factor (ULEB128)
    cie_body.push(0x78); // data_align_factor (SLEB128: -8)
    cie_body.push(16); // return_address_register (u8, version 1)
    cie_body.push(1); // augmentation-data length: one byte (R) follows
    cie_body.push(0x00); // R = DW_EH_PE_absptr
    cie_body.extend_from_slice(&[0x0c, 0x07, 0x08]); // illustrative CFI
    let mut out = Vec::new();
    out.extend_from_slice(&(cie_body.len() as u32).to_le_bytes());
    out.extend_from_slice(&cie_body);
    for start in [FUNC1_ADDR, FUNC2_ADDR] {
        // CIE_pointer field offset (length field is 4 bytes) back to
        // the CIE at section offset 0.
        let cie_pointer = (out.len() + 4) as u32;
        let mut fde_body = Vec::new();
        fde_body.extend_from_slice(&cie_pointer.to_le_bytes());
        fde_body.extend_from_slice(&start.to_le_bytes());
        fde_body.extend_from_slice(&FUNC_RANGE.to_le_bytes());
        fde_body.push(0); // augmentation length (CIE has z, no L)
        out.extend_from_slice(&(fde_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&fde_body);
    }
    out
}

/// Minimal ELF64 x86-64 ET_DYN: one PT_LOAD (R+X) mapping the whole
/// file, `.eh_frame` + `.text` + `.shstrtab` sections, and no symbol
/// table of any kind.
fn build_ehframe_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    let eh_frame = build_eh_frame();
    b[EH_OFF..EH_OFF + eh_frame.len()].copy_from_slice(&eh_frame);
    // push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret at both FDEs.
    for off in [0x1000usize, 0x1020] {
        b[off..off + FUNC_RANGE as usize]
            .copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
    }
    // .shstrtab at 0x700.
    let names = [".eh_frame", ".text", ".shstrtab"];
    let mut shstr: Vec<u8> = vec![0];
    let mut name_offs: Vec<u32> = Vec::new();
    for name in names {
        name_offs.push(shstr.len() as u32);
        shstr.extend_from_slice(name.as_bytes());
        shstr.push(0);
    }
    b[0x700..0x700 + shstr.len()].copy_from_slice(&shstr);
    put_section(
        &mut b,
        1,
        name_offs[0],
        1,   // SHT_PROGBITS
        0x2, // SHF_ALLOC
        BASE + EH_OFF as u64,
        EH_OFF as u64,
        eh_frame.len() as u64,
        0,
        0,
    );
    put_section(
        &mut b,
        2,
        name_offs[1],
        1,   // SHT_PROGBITS
        0x6, // SHF_ALLOC | SHF_EXECINSTR
        BASE + 0x1000,
        0x1000,
        0x28,
        0,
        0,
    );
    put_section(
        &mut b,
        3,
        name_offs[2],
        3, // SHT_STRTAB
        0,
        0,
        0x700,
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
    put16(&mut b, 60, 4); // e_shnum
    put16(&mut b, 62, 3); // e_shstrndx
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
fn eh_frame_fdes_seed_functions_without_symtab() {
    let bytes = build_ehframe_elf();
    let db = load(&bytes, None).expect("synthetic ELF should load via formats::load");
    assert_eq!(db.format, "elf");
    for addr in [FUNC1_ADDR, FUNC2_ADDR] {
        let f = db
            .functions
            .iter()
            .find(|f| f.addr == addr)
            .unwrap_or_else(|| {
                panic!(
                    "no function seeded at FDE start {addr:#X}; functions: {:?}",
                    db.functions
                        .iter()
                        .map(|f| (f.addr, &f.name))
                        .collect::<Vec<_>>()
                )
            });
        assert!(
            !f.instructions.is_empty(),
            "function at {addr:#X} has no instructions"
        );
        // The sweep is bounded by the FDE address_range (FUNC_RANGE).
        assert_eq!(
            f.end,
            addr + FUNC_RANGE,
            "function at {addr:#X} should end at its FDE range end"
        );
    }
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[ELF] 2 function(s) seeded from .eh_frame FDEs"),
        "expected eh_frame seed message, got {:?}",
        db.load_messages
    );
}
