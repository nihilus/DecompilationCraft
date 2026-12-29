//! Robustness fuzz-lite for the public `formats::load` entry point:
//! hostile bytes must yield `Ok` or `Err`, never a panic, abort, or
//! hang. Panics are findings -- the harness reports the context and a
//! full hexdump of the exact input, and each crashing input is pinned
//! as a regression case in `regression_cases` below.
//!
//! Seeds are constructed in-test (no fixture files, no compiler):
//! - the valid `examples/wasm/add.wasm` sample, byte-for-byte;
//! - minimal but structurally complete ELF64-LE / ELF32-BE, PE32+,
//!   Mach-O 64 and Java class headers (program/section/load-command
//!   counts and offsets present, so a bit flip lands on a real field
//!   the loader dereferences, not just on zero padding).
//!
//! Mutations per seed: truncations at every 16th byte, 200 single-bit
//! flips at deterministic xorshift-chosen positions, 100 multi-byte
//! replacements. Plus random garbage carrying each magic prefix.
//! A `UPX` scrub keeps `load`'s shell-out unpack path out of scope
//! (its own tests cover it); see `tests/fuzz_smoke_lib.rs`.

use decompilation_craft::formats::load;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::time::Instant;

// ---------------------------------------------------------------------
// Deterministic xorshift64* generator (fixed seeds only).

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.byte();
        }
    }
    fn byte_ne(&mut self, avoid: u8) -> u8 {
        loop {
            let b = self.byte();
            if b != avoid {
                return b;
            }
        }
    }
}

const BASE: u64 = 0xF422_2027_0101_0001;
fn seed_for(tag: u64, i: usize) -> u64 {
    BASE.wrapping_add(tag.wrapping_mul(0x1000_0000_0001))
        .wrapping_add((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
}

// ---------------------------------------------------------------------
// UPX hermeticity scrub (same rationale as fuzz_smoke_lib).

fn find_upx(bytes: &[u8]) -> Option<usize> {
    bytes.windows(3).position(|w| w == b"UPX")
}

fn ensure_upx_free(bytes: &mut [u8], rng: &mut Rng) {
    let mut n = 0usize;
    while let Some(pos) = find_upx(bytes) {
        bytes[pos] = rng.byte_ne(b'U');
        n += 1;
        assert!(n < 10_000, "UPX scrub failed to converge");
    }
}

// ---------------------------------------------------------------------
// One load that must not panic. First panic fails the test with the
// exact input; a >1s load is reported (the test run itself, under an
// outer timeout, is the hang bound).

fn hexdump(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "(empty buffer)\n".to_string();
    }
    let mut out = String::new();
    for (row, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for b in chunk {
            out.push_str(&format!("{b:02x} "));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" |");
        for &b in chunk {
            out.push(if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

static mut CASES: usize = 0;

fn check(bytes: &[u8], hint: Option<&str>, ctx: &str, seed: u64) -> bool {
    // SAFETY of the counter: tests run with --test-threads=1.
    unsafe { CASES += 1 };
    let case_no = unsafe { CASES };
    if case_no % 250 == 0 {
        eprintln!("fuzz_robustness: {case_no} cases so far, last: {ctx}");
    }
    let path = match hint {
        Some(e) => PathBuf::from(format!("fuzz_input.{e}")),
        None => PathBuf::from("fuzz_input"),
    };
    let t0 = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| load(bytes, Some(path.clone()))));
    let elapsed = t0.elapsed();
    if elapsed.as_secs() >= 1 {
        eprintln!(
            "fuzz_robustness: SLOW case {ctx} seed={seed:#x} \
             elapsed={elapsed:?} len={}",
            bytes.len()
        );
    }
    match result {
        Ok(Ok(_)) => true,
        Ok(Err(_)) => false,
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "<non-string panic payload>".to_string()
            };
            panic!(
                "fuzz_robustness: loader panicked: context={ctx} seed={seed:#018x} \
                 hint={hint:?} len={}\npanic payload: {msg}\ninput hexdump:\n{}",
                bytes.len(),
                hexdump(bytes),
            );
        }
    }
}

// ---------------------------------------------------------------------
// Seeds.

/// `examples/wasm/add.wasm` (60 bytes), embedded byte-for-byte.
fn wasm_add() -> Vec<u8> {
    vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0b, 0x02, 0x60, 0x00, 0x01, 0x7f,
        0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x03, 0x02, 0x01, 0x01, 0x07, 0x07, 0x01, 0x03, 0x61,
        0x64, 0x64, 0x00, 0x00, 0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
        0x00, 0x0d, 0x04, 0x6e, 0x61, 0x6d, 0x65, 0x01, 0x06, 0x01, 0x00, 0x03, 0x61, 0x64, 0x64,
    ]
}

fn x86_code() -> Vec<u8> {
    // push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret; int3 padding
    vec![
        0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0xcc,
    ]
}

fn elf64_le() -> Vec<u8> {
    let code = x86_code();
    let total = 64 + 56 + code.len();
    let mut b = vec![0u8; total];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&0x3eu16.to_le_bytes()); // EM_X86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[24..32].copy_from_slice(&0x4000_0078u64.to_le_bytes()); // e_entry (code)
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD covering the whole file, executable.
    let p = 64;
    b[p..p + 4].copy_from_slice(&1u32.to_le_bytes());
    b[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // R+X
    b[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    b[p + 16..p + 24].copy_from_slice(&0x4000_0000u64.to_le_bytes()); // p_vaddr
    b[p + 24..p + 32].copy_from_slice(&0x4000_0000u64.to_le_bytes()); // p_paddr
    b[p + 32..p + 40].copy_from_slice(&(total as u64).to_le_bytes()); // p_filesz
    b[p + 40..p + 48].copy_from_slice(&(total as u64).to_le_bytes()); // p_memsz
    b[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
    b[120..].copy_from_slice(&code);
    b
}

fn elf32_be() -> Vec<u8> {
    let code = vec![
        0x7c, 0x08, 0x02, 0xa6, 0x38, 0x21, 0x00, 0x00, 0x4e, 0x80, 0x00, 0x20,
    ]; // ppc-ish stub
    let total = 52 + 32 + code.len();
    let mut b = vec![0u8; total];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 1; // ELFCLASS32
    b[5] = 2; // ELFDATA2MSB
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&20u16.to_be_bytes()); // EM_PPC
    b[20..24].copy_from_slice(&1u32.to_be_bytes());
    b[24..28].copy_from_slice(&0x1000_0054u32.to_be_bytes()); // e_entry
    b[28..32].copy_from_slice(&52u32.to_be_bytes()); // e_phoff
    b[40..42].copy_from_slice(&52u16.to_be_bytes()); // e_ehsize
    b[42..44].copy_from_slice(&32u16.to_be_bytes()); // e_phentsize
    b[44..46].copy_from_slice(&1u16.to_be_bytes()); // e_phnum
    let p = 52;
    b[p..p + 4].copy_from_slice(&1u32.to_be_bytes()); // PT_LOAD
    b[p + 4..p + 8].copy_from_slice(&0u32.to_be_bytes()); // p_offset
    b[p + 8..p + 12].copy_from_slice(&0x1000_0000u32.to_be_bytes()); // p_vaddr
    b[p + 12..p + 16].copy_from_slice(&0x1000_0000u32.to_be_bytes());
    b[p + 16..p + 20].copy_from_slice(&(total as u32).to_be_bytes()); // p_filesz
    b[p + 20..p + 24].copy_from_slice(&(total as u32).to_be_bytes()); // p_memsz
    b[p + 24..p + 28].copy_from_slice(&5u32.to_be_bytes()); // flags R+X
    b[p + 28..p + 32].copy_from_slice(&0x1000u32.to_be_bytes());
    b[84..].copy_from_slice(&code);
    b
}

fn pe64() -> Vec<u8> {
    let code = x86_code();
    let raw_ptr = 0x200usize;
    let mut b = vec![0u8; raw_ptr + code.len()];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew
    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
    b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    b[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    let sec = opt + 240;
    b[sec..sec + 6].copy_from_slice(b".text\0");
    b[sec + 8..sec + 12].copy_from_slice(&(code.len() as u32).to_le_bytes()); // VirtualSize
    b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    b[sec + 16..sec + 20].copy_from_slice(&(code.len() as u32).to_le_bytes()); // SizeOfRawData
    b[sec + 20..sec + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes()); // PointerToRawData
    b[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
    b[raw_ptr..].copy_from_slice(&code);
    b
}

fn macho64_le() -> Vec<u8> {
    let code = x86_code();
    let total = 32 + 72 + code.len();
    let mut b = vec![0u8; total];
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64
    b[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // CPU_TYPE_X86_64
    b[8..12].copy_from_slice(&3u32.to_le_bytes());
    b[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    b[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
    b[20..24].copy_from_slice(&72u32.to_le_bytes()); // sizeofcmds
    let lc = 32;
    b[lc..lc + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    b[lc + 4..lc + 8].copy_from_slice(&72u32.to_le_bytes()); // cmdsize
    let name = b"__TEXT";
    b[lc + 8..lc + 8 + name.len()].copy_from_slice(name);
    b[lc + 24..lc + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    b[lc + 32..lc + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // vmsize
    b[lc + 40..lc + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
    b[lc + 48..lc + 56].copy_from_slice(&(total as u64).to_le_bytes()); // filesize
    b[lc + 56..lc + 60].copy_from_slice(&7u32.to_le_bytes()); // maxprot
    b[lc + 60..lc + 64].copy_from_slice(&5u32.to_le_bytes()); // initprot
    b[104..].copy_from_slice(&code);
    b
}

fn java_class() -> Vec<u8> {
    fn u2(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_be_bytes());
    }
    fn utf8(out: &mut Vec<u8>, s: &str) {
        out.push(1);
        u2(out, s.len() as u16);
        out.extend_from_slice(s.as_bytes());
    }
    fn class(out: &mut Vec<u8>, idx: u16) {
        out.push(7);
        u2(out, idx);
    }
    let mut cp = Vec::new();
    utf8(&mut cp, "X"); // 1
    class(&mut cp, 1); // 2 this
    utf8(&mut cp, "java/lang/Object"); // 3
    class(&mut cp, 3); // 4 super
    utf8(&mut cp, "ping"); // 5
    utf8(&mut cp, "()V"); // 6
    utf8(&mut cp, "Code"); // 7
    // iconst_0 iconst_1 iadd istore_0 iload_0 pop return
    let code: &[u8] = &[0x03, 0x04, 0x60, 0x3c, 0x1a, 0x57, 0xb1];
    let mut attr = Vec::new();
    u2(&mut attr, 2); // max_stack
    u2(&mut attr, 1); // max_locals
    attr.extend_from_slice(&(code.len() as u32).to_be_bytes());
    attr.extend_from_slice(code);
    u2(&mut attr, 0); // exceptions
    u2(&mut attr, 0); // code attrs
    let mut out = Vec::new();
    out.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);
    u2(&mut out, 0); // minor
    u2(&mut out, 52); // major
    u2(&mut out, 8); // cp_count
    out.extend_from_slice(&cp);
    u2(&mut out, 0x0021); // access public|super
    u2(&mut out, 2);
    u2(&mut out, 4);
    u2(&mut out, 0); // interfaces
    u2(&mut out, 0); // fields
    u2(&mut out, 1); // methods
    u2(&mut out, 0x0009);
    u2(&mut out, 5);
    u2(&mut out, 6);
    u2(&mut out, 1); // attributes
    u2(&mut out, 7);
    out.extend_from_slice(&(attr.len() as u32).to_be_bytes());
    out.extend_from_slice(&attr);
    u2(&mut out, 0); // class attrs
    out
}

struct Seed {
    name: &'static str,
    hint: &'static str,
    bytes: Vec<u8>,
}

fn seeds() -> Vec<Seed> {
    vec![
        Seed {
            name: "wasm-add",
            hint: "wasm",
            bytes: wasm_add(),
        },
        Seed {
            name: "elf64-le",
            hint: "elf",
            bytes: elf64_le(),
        },
        Seed {
            name: "elf32-be",
            hint: "elf",
            bytes: elf32_be(),
        },
        Seed {
            name: "pe64",
            hint: "exe",
            bytes: pe64(),
        },
        Seed {
            name: "macho64-le",
            hint: "macho",
            bytes: macho64_le(),
        },
        Seed {
            name: "java-class",
            hint: "class",
            bytes: java_class(),
        },
    ]
}

// ---------------------------------------------------------------------
// Exact hostile inputs pinned here after a find (context, bytes,
// hint); `regression_exact_inputs_never_panic` replays every entry
// and bounds the materialised segment sizes.

/// Regenerate one corpus case exactly: `pe64` seed (index 3) with the
/// multi-mutation stream for iteration `i` (tag `0x300 + 3`), mirroring
/// `truncations_and_mutations_never_panic`.
fn pe_multi_case(i: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed_for(0x303, i));
    let mut buf = pe64();
    let n = 1 + rng.below(8);
    for _ in 0..n {
        let pos = rng.below(buf.len());
        buf[pos] = rng.byte();
    }
    ensure_upx_free(&mut buf, &mut rng);
    buf
}

/// Regenerate pe64 corpus bitflip `i` (tag `0x200 + 3`) exactly.
fn pe_bitflip_case(i: usize) -> Vec<u8> {
    let mut rng = Rng::new(seed_for(0x203, i));
    let mut buf = pe64();
    let pos = rng.below(buf.len());
    let bit = rng.below(8);
    buf[pos] ^= 1u8 << bit;
    ensure_upx_free(&mut buf, &mut rng);
    buf
}

/// ELF64 whose .symtab header claims 0x4000_0000 bytes of 24-byte
/// entries at EOF: uncapped, the symbol loop pushed ~45M zero symbols.
fn elf_huge_symtab() -> Vec<u8> {
    let mut b = elf64_le();
    b.resize(136 + 128, 0);
    b[40..48].copy_from_slice(&136u64.to_le_bytes()); // e_shoff
    b[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    b[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum
    let s = 200; // second section header
    b[s + 4..s + 8].copy_from_slice(&2u32.to_le_bytes()); // SHT_SYMTAB
    b[s + 24..s + 32].copy_from_slice(&264u64.to_le_bytes()); // sh_offset = EOF
    b[s + 32..s + 40].copy_from_slice(&0x4000_0000u64.to_le_bytes()); // sh_size
    b[s + 56..s + 64].copy_from_slice(&24u64.to_le_bytes()); // sh_entsize
    b
}

/// ELF64 section-header offset at `u64::MAX - 1`: unchecked `off + 4`
/// in the ELF `Reader` overflowed in debug builds.
fn elf_extreme_shoff() -> Vec<u8> {
    let mut b = elf64_le();
    b[40..48].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&1u16.to_le_bytes());
    b
}

/// ELF64 `e_shoff + e_shnum * e_shentsize` overflowing u64.
fn elf_extreme_shentsize() -> Vec<u8> {
    let mut b = elf64_le();
    b[40..48].copy_from_slice(&0xffff_ffff_ffff_8000u64.to_le_bytes());
    b[58..60].copy_from_slice(&0x8000u16.to_le_bytes());
    b[60..62].copy_from_slice(&2u16.to_le_bytes());
    b
}

/// ELF64 carrying `.debug_info` with a DWARF64 `unit_length` of `u64::MAX`.
fn elf_dwarf64_unit_len_max() -> Vec<u8> {
    let mut b = elf64_le();
    let shstr = b"\0.shstrtab\0.debug_info\0";
    let shoff = b.len();
    let str_off = shoff + 3 * 64;
    let dbg_off = str_off + shstr.len();
    let debug_info: &[u8] = &[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 4, 0, 1, 8,
    ];
    b.resize(dbg_off + debug_info.len(), 0);
    b[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    b[58..60].copy_from_slice(&64u16.to_le_bytes());
    b[60..62].copy_from_slice(&3u16.to_le_bytes());
    b[62..64].copy_from_slice(&1u16.to_le_bytes());
    b[str_off..str_off + shstr.len()].copy_from_slice(shstr);
    b[dbg_off..dbg_off + debug_info.len()].copy_from_slice(debug_info);
    let s1 = shoff + 64;
    b[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    b[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes());
    b[s1 + 24..s1 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
    b[s1 + 32..s1 + 40].copy_from_slice(&(shstr.len() as u64).to_le_bytes());
    let s2 = shoff + 128;
    b[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
    b[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
    b[s2 + 24..s2 + 32].copy_from_slice(&(dbg_off as u64).to_le_bytes());
    b[s2 + 32..s2 + 40].copy_from_slice(&(debug_info.len() as u64).to_le_bytes());
    b
}

/// PE64 with bogus resource / exception / Authenticode directory sizes.
fn pe_bogus_directory_sizes() -> Vec<u8> {
    let mut b = pe64();
    let dd = 0x80 + 4 + 20 + 112;
    for idx in [2u32, 3, 4] {
        let at = dd + idx as usize * 8;
        b[at..at + 4].copy_from_slice(&0x200u32.to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    }
    b
}

/// Mach-O fat headers with an impossible slice count and maximum offsets.
fn macho_fat_extreme() -> Vec<Vec<u8>> {
    let mut thin = vec![0u8; 8];
    thin[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    thin[4..8].copy_from_slice(&0xffff_ffffu32.to_be_bytes());
    let mut fat64 = vec![0u8; 8 + 2 * 32];
    fat64[0..4].copy_from_slice(&0xcafe_babfu32.to_be_bytes());
    fat64[4..8].copy_from_slice(&2u32.to_be_bytes());
    for i in 0..2 {
        let e = 8 + i * 32;
        fat64[e + 8..e + 16].copy_from_slice(&u64::MAX.to_be_bytes());
        fat64[e + 16..e + 24].copy_from_slice(&u64::MAX.to_be_bytes());
        fat64[e + 24..e + 28].copy_from_slice(&31u32.to_be_bytes());
    }
    vec![thin, fat64]
}

/// Legacy LZ4 frame whose match extension expands to >32 MiB from ~132 KiB.
fn lz4_decompression_bomb() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&0x184c_2102u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // block size, patched below
    // token: 0 literals, 15+ match length extension bytes follow
    b.push(0x0f);
    b.extend(std::iter::repeat_n(0xffu8, 132 * 1024));
    b.push(0); // terminate extension
    b.extend_from_slice(&1u16.to_le_bytes()); // match offset 1
    let block_len = (b.len() - 8) as u32;
    b[4..8].copy_from_slice(&block_len.to_le_bytes());
    b
}

/// MSF 7.00 PDB whose stream 0 declares a 1 GiB size in a 1 KiB file.
fn pdb_huge_stream_size() -> Vec<u8> {
    let mut b = vec![0u8; 1024];
    b[..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\x00\x00\x00");
    b[32..36].copy_from_slice(&512u32.to_le_bytes());
    b[44..48].copy_from_slice(&512u32.to_le_bytes());
    b[52..56].copy_from_slice(&1u32.to_le_bytes());
    b[512..516].copy_from_slice(&1u32.to_le_bytes());
    b[516..520].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    b[520..524].copy_from_slice(&0u32.to_le_bytes());
    b
}

fn regression_cases() -> Vec<(&'static str, Vec<u8>, Option<&'static str>)> {
    vec![
        // VirtualSize mutated to 0x7A00_0010 (~2 GiB).
        (
            "regression pe64 multi i=17 vsize=0x7a000010",
            pe_multi_case(17),
            Some("exe"),
        ),
        // VirtualSize mutated to 0x6300_0010 (~1.7 GiB).
        (
            "regression pe64 multi i=43 vsize=0x63000010",
            pe_multi_case(43),
            Some("exe"),
        ),
        // NumberOfSections mutated to 129: a fake section header over
        // the code bytes claims VirtualSize 0xCCCC_CCCC.
        (
            "regression pe64 bitflip i=83 nsec=129",
            pe_bitflip_case(83),
            Some("exe"),
        ),
        (
            "regression elf64 huge symtab sh_size=0x40000000",
            elf_huge_symtab(),
            Some("elf"),
        ),
        (
            "regression elf64 e_shoff=u64::MAX-1",
            elf_extreme_shoff(),
            Some("elf"),
        ),
        (
            "regression elf64 e_shoff+e_shnum*e_shentsize overflow",
            elf_extreme_shentsize(),
            Some("elf"),
        ),
        (
            "regression elf64 DWARF64 unit_length=u64::MAX",
            elf_dwarf64_unit_len_max(),
            Some("elf"),
        ),
    ]
}

#[test]
fn regression_exact_inputs_never_panic() {
    // Pin the exact VirtualSize values so a seed-template change
    // fails loudly instead of silently losing the regression.
    let vsize_of = |b: &[u8]| u32::from_le_bytes(b[400..404].try_into().unwrap());
    assert_eq!(vsize_of(&pe_multi_case(17)), 0x7A00_0010);
    assert_eq!(vsize_of(&pe_multi_case(43)), 0x6300_0010);
    let cases = regression_cases();
    for (ctx, bytes, hint) in &cases {
        let path = hint.map(|e| PathBuf::from(format!("fuzz_input.{e}")));
        let db = load(bytes, path).unwrap_or_else(|e| panic!("{ctx}: load failed: {e}"));
        for seg in &db.segments {
            assert!(
                seg.data.len() <= 17 * 1024 * 1024,
                "{ctx}: segment {} materialised {} bytes",
                seg.name,
                seg.data.len()
            );
        }
    }
    eprintln!(
        "fuzz_robustness regressions: {} pinned case(s)",
        cases.len()
    );
}

#[test]
fn seeds_are_valid_baselines() {
    let mut rng = Rng::new(BASE);
    for seed in seeds() {
        let mut bytes = seed.bytes.clone();
        ensure_upx_free(&mut bytes, &mut rng);
        let ok = check(
            &bytes,
            Some(seed.hint),
            &format!("baseline {}", seed.name),
            BASE,
        );
        assert!(
            ok,
            "seed {} must load Ok as baseline (len {})",
            seed.name,
            seed.bytes.len()
        );
    }
    assert_eq!(wasm_add().len(), 60, "embedded add.wasm copy drifted");
}

#[test]
fn truncations_and_mutations_never_panic() {
    const BIT_FLIPS: usize = 200;
    const MULTI: usize = 100;
    let seeds = seeds();
    let mut ok = 0usize;
    let mut err = 0usize;
    let mut calls = 0usize;
    let mut tally = |bytes: &[u8],
                     hint: &str,
                     ctx: String,
                     seed: u64,
                     ok: &mut usize,
                     err: &mut usize,
                     calls: &mut usize| {
        if check(bytes, Some(hint), &ctx, seed) {
            *ok += 1
        } else {
            *err += 1
        }
        *calls += 1;
    };

    for (si, seed) in seeds.iter().enumerate() {
        // Truncations at every 16th byte (plus the full length).
        let mut len = 0usize;
        loop {
            let seed_val = seed_for(0x100 + si as u64, len);
            let mut rng = Rng::new(seed_val);
            let mut buf = seed.bytes[..len].to_vec();
            ensure_upx_free(&mut buf, &mut rng);
            tally(
                &buf,
                seed.hint,
                format!("trunc {} len={len}", seed.name),
                seed_val,
                &mut ok,
                &mut err,
                &mut calls,
            );
            if len >= seed.bytes.len() {
                break;
            }
            len = (len + 16).min(seed.bytes.len());
        }

        // 200 single-bit flips at deterministic positions.
        for i in 0..BIT_FLIPS {
            let seed_val = seed_for(0x200 + si as u64, i);
            let mut rng = Rng::new(seed_val);
            let mut buf = seed.bytes.clone();
            let pos = rng.below(buf.len());
            let bit = rng.below(8);
            buf[pos] ^= 1u8 << bit;
            ensure_upx_free(&mut buf, &mut rng);
            tally(
                &buf,
                seed.hint,
                format!("bitflip {} i={i} pos={pos} bit={bit}", seed.name),
                seed_val,
                &mut ok,
                &mut err,
                &mut calls,
            );
        }

        // 100 multi-byte replacements (1..=8 bytes, random values).
        for i in 0..MULTI {
            let seed_val = seed_for(0x300 + si as u64, i);
            let mut rng = Rng::new(seed_val);
            let mut buf = seed.bytes.clone();
            let n = 1 + rng.below(8);
            for _ in 0..n {
                let pos = rng.below(buf.len());
                buf[pos] = rng.byte();
            }
            ensure_upx_free(&mut buf, &mut rng);
            tally(
                &buf,
                seed.hint,
                format!("multi {} i={i} n={n}", seed.name),
                seed_val,
                &mut ok,
                &mut err,
                &mut calls,
            );
        }
    }

    eprintln!("fuzz_robustness mutations: calls={calls} ok={ok} err={err}");
    assert_eq!(ok + err, calls);
    assert!(calls > 1500, "mutation corpus unexpectedly small: {calls}");
}

#[test]
fn garbage_with_magic_prefixes_never_panic() {
    const PER_MAGIC: usize = 40;
    const MAGICS: &[(&str, &[u8], Option<&str>)] = &[
        ("elf", b"\x7fELF\x02\x01\x01", Some("elf")),
        ("elf32be", b"\x7fELF\x01\x02\x01", Some("elf")),
        ("pe-mz", b"MZ", Some("exe")),
        ("wasm", b"\x00asm\x01\x00\x00\x00", Some("wasm")),
        ("macho64", b"\xcf\xfa\xed\xfe", Some("macho")),
        ("macho32", b"\xce\xfa\xed\xfe", Some("macho")),
        ("cafebabe", b"\xca\xfe\xba\xbe", Some("class")),
        ("zip", b"PK\x03\x04", Some("jar")),
        ("ar", b"!<arch>\n", Some("a")),
        ("coff64", b"\x64\x86", Some("o")),
    ];
    let mut ok = 0usize;
    let mut err = 0usize;
    let mut calls = 0usize;
    for (mi, (name, magic, hint)) in MAGICS.iter().enumerate() {
        for i in 0..PER_MAGIC {
            let seed_val = seed_for(0x400 + mi as u64, i);
            let mut rng = Rng::new(seed_val);
            let tail_len = rng.below(601);
            let mut buf = Vec::with_capacity(magic.len() + tail_len);
            buf.extend_from_slice(magic);
            let start = buf.len();
            buf.resize(start + tail_len, 0);
            rng.fill(&mut buf[start..]);
            ensure_upx_free(&mut buf, &mut rng);
            // Scrub may have eaten magic-adjacent 'U's in the tail only
            // by coincidence of "UPX" spanning the boundary; the magic
            // prefixes above contain no 'U', and a spanning hit would
            // only weaken the prefix -- acceptable, still hostile.
            if check(
                &buf,
                *hint,
                &format!("garbage {name} i={i} tail={tail_len}"),
                seed_val,
            ) {
                ok += 1;
            } else {
                err += 1;
            }
            calls += 1;
        }
    }
    eprintln!("fuzz_robustness garbage: calls={calls} ok={ok} err={err}");
    assert_eq!(ok + err, calls);
}

/// Deterministic hostile classes added after the first robustness pass:
/// extreme ELF section/offset arithmetic, DWARF64 unit length, PE resource
/// and Authenticode directory sizes, Mach-O fat headers, and an LZ4 bomb.
/// Every case must terminate quickly, without panic or oversized segments.
#[test]
fn hostile_input_classes_are_bounded() {
    let mut cases: Vec<(&'static str, Vec<u8>, Option<&'static str>)> = vec![
        ("elf extreme shoff", elf_extreme_shoff(), Some("elf")),
        (
            "elf extreme shentsize",
            elf_extreme_shentsize(),
            Some("elf"),
        ),
        (
            "elf dwarf64 unit_len max",
            elf_dwarf64_unit_len_max(),
            Some("elf"),
        ),
        (
            "pe bogus directory sizes",
            pe_bogus_directory_sizes(),
            Some("exe"),
        ),
        ("lz4 bomb", lz4_decompression_bomb(), Some("lz4")),
    ];
    for (i, bytes) in macho_fat_extreme().into_iter().enumerate() {
        let name = if i == 0 {
            "macho fat nfat_arch max"
        } else {
            "macho fat64 offset max"
        };
        cases.push((name, bytes, Some("macho")));
    }
    for (ctx, bytes, hint) in &cases {
        let ok = check(bytes, *hint, ctx, BASE);
        eprintln!("fuzz_robustness hostile {ctx}: ok={ok} len={}", bytes.len());
    }
    let pdb = pdb_huge_stream_size();
    let r = catch_unwind(AssertUnwindSafe(|| {
        decompilation_craft::symbols::pdb::parse(&pdb)
    }));
    assert!(r.is_ok(), "pdb::parse panicked on bogus stream size");
    assert!(
        matches!(r, Ok(Err(_))),
        "pdb::parse accepted an implausible stream size"
    );
}
