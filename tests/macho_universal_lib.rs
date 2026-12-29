//! Library tests for universal (fat) Mach-O handling in
//! `src/formats/macho.rs`.
//!
//! `detect` accepts FAT_MAGIC/FAT_MAGIC_64 (big-endian on disk, and
//! the byte-swapped spellings); `load` parses the fat header
//! (<mach-o/fat.h>), picks one slice by the deterministic preference
//! implemented in `load_fat` (host arch first, then x86_64, aarch64,
//! aarch64_32, ppc64, ppc, i386, arm, else the first slice), and runs
//! the thin parser on the extracted slice bytes, so `db.format`
//! stays "macho" and every file offset is slice-relative. The chosen
//! slice is recorded as the first load message, e.g.
//! `[macho] fat binary: 2 slices (x86_64, arm64); using x86_64`.
//! A fat file with no valid slice (truncated header, slices beyond
//! EOF) is an `Err`, not an empty database.
//!
//! The thin slices themselves are valid: loaded on their own they
//! produce their `__TEXT` segment, the `vmaddr + 0x100` entry
//! fallback, and code bytes that sweep to `push` (x86_64) / `stp`
//! (aarch64) at the entry.

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::macho::MachoLoader;
use decompilation_craft::isa;

// ----- bounds-safe writers (panic with the offset on builder bugs) -----

fn put32_le(b: &mut [u8], off: usize, v: u32) {
    b.get_mut(off..off + 4)
        .unwrap_or_else(|| panic!("put32_le at {off:#x} out of bounds"))
        .copy_from_slice(&v.to_le_bytes());
}

fn put32_be(b: &mut [u8], off: usize, v: u32) {
    b.get_mut(off..off + 4)
        .unwrap_or_else(|| panic!("put32_be at {off:#x} out of bounds"))
        .copy_from_slice(&v.to_be_bytes());
}

fn put64_le(b: &mut [u8], off: usize, v: u64) {
    b.get_mut(off..off + 8)
        .unwrap_or_else(|| panic!("put64_le at {off:#x} out of bounds"))
        .copy_from_slice(&v.to_le_bytes());
}

fn put64_be(b: &mut [u8], off: usize, v: u64) {
    b.get_mut(off..off + 8)
        .unwrap_or_else(|| panic!("put64_be at {off:#x} out of bounds"))
        .copy_from_slice(&v.to_be_bytes());
}

fn get32_be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(
        b.get(off..off + 4)
            .unwrap_or_else(|| panic!("get32_be at {off:#x} out of bounds"))
            .try_into()
            .expect("4-byte slice"),
    )
}

fn get64_be(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(
        b.get(off..off + 8)
            .unwrap_or_else(|| panic!("get64_be at {off:#x} out of bounds"))
            .try_into()
            .expect("8-byte slice"),
    )
}

// ----- thin slice builder -----
//
// Layout inside one slice (cross-checked against macho.rs):
//   0   mach_header_64 (32 bytes): MH_MAGIC_64 LE at +0 (macho.rs:20),
//       cputype at +4 (macho.rs:49,54-93), cpusubtype at +8,
//       filetype MH_EXECUTE=2 at +12, ncmds=1 at +16 (macho.rs:50),
//       sizeofcmds=152 at +20, flags/reserved zero.
//   32  LC_SEGMENT_64 (0x19, macho.rs:130), cmdsize 152 = 72 + 80:
//       cmd@+0, cmdsize@+4, segname@+8..+24, vmaddr@+24, vmsize@+32,
//       fileoff@+40, filesize@+48, maxprot@+56, initprot@+60,
//       nsects=1@+64, flags@+68 (macho.rs:131-172).
//   104 section_64 (80 bytes, macho.rs:168-197): sectname@+0,
//       segname@+16, addr@+32, size@+40, offset@+48, align@+52,
//       reloff@+56, nreloc@+60, flags@+64, reserved@+68..+80.
//   CODE_OFF..CODE_OFF+code.len(): the code bytes. __TEXT has
//       fileoff 0 and filesize covering the code, so the loader's
//       segment data starts at the slice start and the entry
//       fallback vmaddr+0x100 lands exactly on the code.

const CODE_OFF: usize = 0x100;
const X86_VMADDR: u64 = 0x1_0000_0000;
const ARM_VMADDR: u64 = 0x1_0000_4000;
/// push rbp; mov rbp, rsp; pop rbp; ret
const X86_CODE: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3];
/// stp x29, x30, [sp, #-16]!; ret (LE words 0xa9bf7bfd, 0xd65f03c0)
const ARM_CODE: &[u8] = &[0xfd, 0x7b, 0xbf, 0xa9, 0xc0, 0x03, 0x5f, 0xd6];

fn thin_slice(cputype: u32, cpusubtype: u32, vmaddr: u64, code: &[u8]) -> Vec<u8> {
    const SEGCMD_SIZE: usize = 72;
    const SECTION_SIZE: usize = 80;
    let cmdsize = (SEGCMD_SIZE + SECTION_SIZE) as u32; // 152
    let filesize = (CODE_OFF + code.len()) as u64;
    let mut b = vec![0u8; CODE_OFF + code.len()];

    // mach_header_64 @0.
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64, LE
    put32_le(&mut b, 4, cputype);
    put32_le(&mut b, 8, cpusubtype);
    put32_le(&mut b, 12, 2); // MH_EXECUTE
    put32_le(&mut b, 16, 1); // ncmds
    put32_le(&mut b, 20, cmdsize); // sizeofcmds

    // LC_SEGMENT_64 @32.
    let seg = 32usize;
    put32_le(&mut b, seg, 0x19);
    put32_le(&mut b, seg + 4, cmdsize);
    b[seg + 8..seg + 8 + 6].copy_from_slice(b"__TEXT");
    put64_le(&mut b, seg + 24, vmaddr);
    put64_le(&mut b, seg + 32, 0x1000); // vmsize
    put64_le(&mut b, seg + 40, 0); // fileoff
    put64_le(&mut b, seg + 48, filesize);
    put32_le(&mut b, seg + 56, 7); // maxprot rwx
    put32_le(&mut b, seg + 60, 5); // initprot r-x (exec = &4, macho.rs:165)
    put32_le(&mut b, seg + 64, 1); // nsects

    // section_64 @104.
    let sec = seg + SEGCMD_SIZE;
    b[sec..sec + 6].copy_from_slice(b"__text");
    b[sec + 16..sec + 16 + 6].copy_from_slice(b"__TEXT");
    put64_le(&mut b, sec + 32, vmaddr + CODE_OFF as u64); // addr
    put64_le(&mut b, sec + 40, code.len() as u64); // size
    put32_le(&mut b, sec + 48, CODE_OFF as u32); // offset
    put32_le(&mut b, sec + 52, 4); // align 2^4
    put32_le(&mut b, sec + 64, 0x8000_0400); // S_REGULAR|PURE_INSTRUCTIONS|SOME_INSTRUCTIONS

    b[CODE_OFF..CODE_OFF + code.len()].copy_from_slice(code);
    b
}

fn x86_slice() -> Vec<u8> {
    // CPU_TYPE_X86_64 (macho.rs:55), CPU_SUBTYPE_X86_64_ALL = 3.
    thin_slice(0x0100_0007, 3, X86_VMADDR, X86_CODE)
}

fn arm_slice() -> Vec<u8> {
    // CPU_TYPE_ARM64 (macho.rs:60), CPU_SUBTYPE_ARM64_ALL = 0.
    thin_slice(0x0100_000c, 0, ARM_VMADDR, ARM_CODE)
}

// ----- fat builders (<mach-o/fat.h>; all fat fields big-endian) -----
//
// fat_header (8 bytes): magic@+0, nfat_arch@+4.
// fat_arch (20 bytes) at +8+i*20: cputype@+0, cpusubtype@+4,
// offset@+8, size@+12, align@+16 (2^align file alignment).
// fat_arch_64 (32 bytes): cputype@+0, cpusubtype@+4, offset@+8 (u64),
// size@+16 (u64), align@+24, reserved@+28.

fn align_up(v: usize, align: usize) -> usize {
    v.div_ceil(align) * align
}

/// FAT_MAGIC (0xCAFEBABE) file holding `slices` ((cputype, subtype,
/// bytes) per entry), each slice placed at a 2^3-byte boundary
/// (align field 3) after the 8 + 20*n header.
fn fat32(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let header_len = 8 + 20 * slices.len();
    let mut offsets = Vec::with_capacity(slices.len());
    let mut next = align_up(header_len, 8);
    for &(_, _, bytes) in slices {
        offsets.push(next);
        next = align_up(next + bytes.len(), 8);
    }
    let total = offsets
        .last()
        .copied()
        .unwrap_or(next)
        .checked_add(slices.last().map_or(0, |s| s.2.len()))
        .expect("fat size overflow");
    let mut b = vec![0u8; total];
    put32_be(&mut b, 0, 0xCAFE_BABE);
    put32_be(&mut b, 4, slices.len() as u32);
    for (i, &(cputype, subtype, bytes)) in slices.iter().enumerate() {
        let e = 8 + 20 * i;
        put32_be(&mut b, e, cputype);
        put32_be(&mut b, e + 4, subtype);
        put32_be(&mut b, e + 8, offsets[i] as u32);
        put32_be(&mut b, e + 12, bytes.len() as u32);
        put32_be(&mut b, e + 16, 3); // align = 2^3
        b[offsets[i]..offsets[i] + bytes.len()].copy_from_slice(bytes);
    }
    b
}

/// FAT_MAGIC_64 (0xCAFEBABF) file with a single fat_arch_64 entry.
fn fat64_single(cputype: u32, subtype: u32, bytes: &[u8]) -> Vec<u8> {
    let offset = 8 + 32; // header + one entry, already 8-aligned
    let mut b = vec![0u8; offset + bytes.len()];
    put32_be(&mut b, 0, 0xCAFE_BABF);
    put32_be(&mut b, 4, 1); // nfat_arch
    let e = 8usize;
    put32_be(&mut b, e, cputype);
    put32_be(&mut b, e + 4, subtype);
    put64_be(&mut b, e + 8, offset as u64);
    put64_be(&mut b, e + 16, bytes.len() as u64);
    put32_be(&mut b, e + 24, 3); // align = 2^3
    // reserved @e+24 stays zero.
    b[offset..offset + bytes.len()].copy_from_slice(bytes);
    b
}

fn two_slice_fat() -> Vec<u8> {
    fat32(&[
        (0x0100_0007, 3, &x86_slice()),
        (0x0100_000c, 0, &arm_slice()),
    ])
}

// ----- tests -----

/// The builder is standards-correct regardless of loader support:
/// header fields read back big-endian at their fat.h offsets, every
/// slice starts at its recorded 8-aligned offset, and each embedded
/// slice is byte-identical to the standalone thin builder output.
#[test]
fn fat_builders_layout_is_as_recorded() {
    let x86 = x86_slice();
    let arm = arm_slice();
    let fat = two_slice_fat();

    assert_eq!(get32_be(&fat, 0), 0xCAFE_BABE, "FAT_MAGIC");
    assert_eq!(get32_be(&fat, 4), 2, "nfat_arch");
    // Entry 0 (x86_64) @8, entry 1 (arm64) @28.
    assert_eq!(get32_be(&fat, 8), 0x0100_0007, "slice 0 cputype");
    assert_eq!(get32_be(&fat, 12), 3, "slice 0 cpusubtype");
    let off0 = get32_be(&fat, 16) as usize;
    assert_eq!(off0 % 8, 0, "slice 0 offset 8-aligned");
    assert_eq!(get32_be(&fat, 20) as usize, x86.len(), "slice 0 size");
    assert_eq!(get32_be(&fat, 24), 3, "slice 0 align");
    assert_eq!(get32_be(&fat, 28), 0x0100_000c, "slice 1 cputype");
    assert_eq!(get32_be(&fat, 32), 0, "slice 1 cpusubtype");
    let off1 = get32_be(&fat, 36) as usize;
    assert_eq!(off1 % 8, 0, "slice 1 offset 8-aligned");
    assert_eq!(get32_be(&fat, 40) as usize, arm.len(), "slice 1 size");
    assert_eq!(get32_be(&fat, 44), 3, "slice 1 align");
    assert!(off1 > off0, "slices in entry order");
    assert_eq!(&fat[off0..off0 + x86.len()], x86.as_slice());
    assert_eq!(&fat[off1..off1 + arm.len()], arm.as_slice());

    let fat64 = fat64_single(0x0100_000c, 0, &arm);
    assert_eq!(get32_be(&fat64, 0), 0xCAFE_BABF, "FAT_MAGIC_64");
    assert_eq!(get32_be(&fat64, 4), 1, "nfat_arch");
    assert_eq!(get32_be(&fat64, 8), 0x0100_000c, "cputype");
    assert_eq!(get32_be(&fat64, 12), 0, "cpusubtype");
    let off = get64_be(&fat64, 16) as usize;
    assert_eq!(off % 8, 0, "slice offset 8-aligned");
    assert_eq!(get64_be(&fat64, 24) as usize, arm.len(), "slice size");
    assert_eq!(get32_be(&fat64, 32), 3, "align");
    assert_eq!(&fat64[off..off + arm.len()], arm.as_slice());
}

/// Two-slice FAT_MAGIC file: `detect` accepts the fat magic and
/// `load` selects the preferred slice (host arch first, then
/// x86_64 before aarch64), loads it through the thin parser, and
/// records the choice as the first load message. On an x86_64 host
/// the chosen slice is x86_64 (`push`); on an aarch64 host it is
/// arm64 (`stp`). `db.format` stays "macho": the thin path sets it
/// from `self.id()`.
#[test]
fn fat32_two_slices_selects_preferred_slice() {
    let fat = two_slice_fat();
    assert!(MachoLoader.detect(&fat), "FAT_MAGIC detected");
    let db = MachoLoader.load(&fat, None).expect("valid fat file loads");
    assert_eq!(db.format, "macho");
    let (isa_id, vmaddr, code, mnemonic, chosen_name): (&str, u64, &[u8], &str, &str) =
        if cfg!(target_arch = "aarch64") {
            ("aarch64", ARM_VMADDR, ARM_CODE, "stp", "arm64")
        } else {
            ("x86_64", X86_VMADDR, X86_CODE, "push", "x86_64")
        };
    assert_eq!(db.isa, isa_id, "preferred slice's ISA");
    let expected_msg = format!("[macho] fat binary: 2 slices (x86_64, arm64); using {chosen_name}");
    assert_eq!(db.load_messages.first(), Some(&expected_msg));
    let text = db
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .unwrap_or_else(|| panic!("__TEXT segment missing for {isa_id}"));
    assert_eq!(text.addr, vmaddr, "chosen slice's __TEXT vmaddr");
    assert_eq!(db.entry, vmaddr + CODE_OFF as u64, "entry fallback");
    assert_eq!(
        db.bytes_at(db.entry, code.len()).as_slice(),
        code,
        "entry bytes come from the chosen slice"
    );
    let decoder = isa::by_id(isa_id).unwrap_or_else(|| panic!("{isa_id} unregistered"));
    let swept = decoder.sweep(&db.bytes_at(db.entry, code.len()), db.entry);
    assert_eq!(
        swept.first().map(|i| i.mnemonic.as_str()),
        Some(mnemonic),
        "first swept mnemonic for {isa_id}"
    );
}

/// FAT_MAGIC_64 file with one arm64 slice: the single slice is the
/// only valid one, so it is chosen on any host and loads as
/// aarch64 with its `__TEXT` at the arm slice's vmaddr.
#[test]
fn fat64_single_arm64_slice_loads() {
    let fat = fat64_single(0x0100_000c, 0, &arm_slice());
    assert!(MachoLoader.detect(&fat), "FAT_MAGIC_64 detected");
    let db = MachoLoader
        .load(&fat, None)
        .expect("valid fat64 file loads");
    assert_eq!(db.format, "macho");
    assert_eq!(db.isa, "aarch64");
    assert_eq!(
        db.load_messages.first().map(|m| m.as_str()),
        Some("[macho] fat binary: 1 slices (arm64); using arm64")
    );
    let text = db
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .unwrap_or_else(|| panic!("__TEXT segment missing"));
    assert_eq!(text.addr, ARM_VMADDR);
    assert_eq!(db.entry, ARM_VMADDR + CODE_OFF as u64, "entry fallback");
    assert_eq!(
        db.bytes_at(db.entry, ARM_CODE.len()).as_slice(),
        ARM_CODE,
        "entry bytes for aarch64"
    );
    let decoder = isa::by_id("aarch64").expect("aarch64 unregistered");
    let swept = decoder.sweep(&db.bytes_at(db.entry, ARM_CODE.len()), db.entry);
    assert_eq!(
        swept.first().map(|i| i.mnemonic.as_str()),
        Some("stp"),
        "first swept mnemonic for aarch64"
    );
}

/// Truncated fat files are errors, not empty databases: a header
/// whose slices lie beyond EOF has no valid slice, and a magic-only
/// buffer cannot even hold the fat header.
#[test]
fn truncated_fat_is_an_error() {
    let mut truncated = two_slice_fat()[..48].to_vec(); // header + both entries
    assert_eq!(truncated.len(), 48);
    // Header still claims both slices start at/after offset 48.
    assert!(get32_be(&truncated, 16) as usize >= truncated.len());
    let err = MachoLoader
        .load(&truncated, None)
        .expect_err("slices beyond EOF: no valid slice remains");
    assert!(
        err.contains("no valid slices"),
        "error names the reason: {err}"
    );

    let magic_only = [0xCA, 0xFE, 0xBA, 0xBE];
    assert!(MachoLoader.detect(&magic_only), "fat magic alone detects");
    let err = MachoLoader
        .load(&magic_only, None)
        .expect_err("magic only: no room for the fat header");
    assert!(
        err.contains("truncated fat header"),
        "error names the reason: {err}"
    );
    truncated.clear();
}

/// The embedded slices are valid thin Mach-O on their own: each
/// loads with its own ISA (macho.rs:55 for x86_64, :60-65 for
/// arm64 LE), its `__TEXT` segment at its vmaddr, the
/// vmaddr+0x100 entry fallback landing on the code bytes, and
/// those bytes sweep to push/stp under the matching decoder.
#[test]
fn thin_slices_load_on_their_own() {
    let cases: &[(&[u8], u64, &str, &[u8], &str)] = &[
        (&x86_slice(), X86_VMADDR, "x86_64", X86_CODE, "push"),
        (&arm_slice(), ARM_VMADDR, "aarch64", ARM_CODE, "stp"),
    ];
    for &(slice, vmaddr, isa_id, code, first_mnemonic) in cases {
        let db = MachoLoader.load(slice, None).expect("thin slice loads");
        assert_eq!(db.format, "macho");
        assert_eq!(db.isa, isa_id);
        let text = db
            .segments
            .iter()
            .find(|s| s.name == "__TEXT")
            .unwrap_or_else(|| panic!("__TEXT segment missing for {isa_id}"));
        assert_eq!(text.addr, vmaddr, "__TEXT vmaddr for {isa_id}");
        assert_eq!(
            db.entry,
            vmaddr + CODE_OFF as u64,
            "entry fallback for {isa_id}"
        );
        assert_eq!(
            db.bytes_at(db.entry, code.len()).as_slice(),
            code,
            "entry bytes for {isa_id}"
        );
        let decoder = isa::by_id(isa_id).unwrap_or_else(|| panic!("{isa_id} unregistered"));
        let swept = decoder.sweep(code, db.entry);
        assert_eq!(
            swept.first().map(|i| i.mnemonic.as_str()),
            Some(first_mnemonic),
            "first swept mnemonic for {isa_id}"
        );
    }
}

// ----- audit regressions: byte-swapped FAT64, range overflow, --isa -----

/// FAT_MAGIC_64 with every fat field little-endian (the byte-swapped
/// spelling `BF BA FE CA` on disk): stride 32 with `rd64` read
/// little-endian must land on the same arm64 slice as the BE form.
fn fat64_single_le(cputype: u32, subtype: u32, bytes: &[u8]) -> Vec<u8> {
    let offset = 8 + 32;
    let mut b = vec![0u8; offset + bytes.len()];
    put32_le(&mut b, 0, 0xCAFE_BABF); // bytes BF BA FE CA on disk
    put32_le(&mut b, 4, 1);
    let e = 8usize;
    put32_le(&mut b, e, cputype);
    put32_le(&mut b, e + 4, subtype);
    put64_le(&mut b, e + 8, offset as u64);
    put64_le(&mut b, e + 16, bytes.len() as u64);
    put32_le(&mut b, e + 24, 3);
    b[offset..offset + bytes.len()].copy_from_slice(bytes);
    b
}

#[test]
fn fat64_byte_swapped_loads() {
    let fat = fat64_single_le(0x0100_000c, 0, &arm_slice());
    assert_eq!(&fat[..4], b"\xbf\xba\xfe\xca", "swapped FAT_MAGIC_64");
    assert!(MachoLoader.detect(&fat), "swapped FAT_MAGIC_64 detected");
    let db = MachoLoader
        .load(&fat, None)
        .expect("byte-swapped fat64 file loads");
    assert_eq!(db.isa, "aarch64");
    assert_eq!(
        db.load_messages.first().map(|m| m.as_str()),
        Some("[macho] fat binary: 1 slices (arm64); using arm64")
    );
    let text = db
        .segments
        .iter()
        .find(|s| s.name == "__TEXT")
        .unwrap_or_else(|| panic!("__TEXT segment missing"));
    assert_eq!(text.addr, ARM_VMADDR);
    assert_eq!(
        db.bytes_at(db.entry, ARM_CODE.len()).as_slice(),
        ARM_CODE,
        "entry bytes come from the LE-described slice"
    );
}

/// A FAT64 slice whose `offset + size` wraps past `u64::MAX` is
/// invalid (checked arithmetic), leaving no valid slice: an error
/// naming the reason, never a wrapped-around in-file range.
#[test]
fn fat64_slice_range_overflow_is_no_valid_slice() {
    let mut fat = vec![0u8; 8 + 32];
    put32_be(&mut fat, 0, 0xCAFE_BABF);
    put32_be(&mut fat, 4, 1);
    put32_be(&mut fat, 8, 0x0100_000c);
    put64_be(&mut fat, 16, u64::MAX - 3); // offset
    put64_be(&mut fat, 24, 8); // size: offset + size wraps to 4
    put32_be(&mut fat, 32, 3); // align
    let err = MachoLoader
        .load(&fat, None)
        .expect_err("overflowing slice range: no valid slice remains");
    assert!(
        err.contains("no valid slices"),
        "error names the reason: {err}"
    );
}

/// `--isa` forcing through `formats::load_with` selects the fat
/// slice matching the forced ISA (not merely re-sweeping the
/// host-preferred slice's bytes with the forced decoder): forcing
/// aarch64 loads the arm64 slice, forcing x86_64 the x86_64 slice,
/// on any host, and the generic `[override]` message is recorded.
#[test]
fn load_with_forced_isa_selects_matching_fat_slice() {
    let fat = two_slice_fat();
    let cases: &[(&str, u64, &[u8], &str)] = &[
        ("aarch64", ARM_VMADDR, ARM_CODE, "arm64"),
        ("x86_64", X86_VMADDR, X86_CODE, "x86_64"),
    ];
    for &(forced, vmaddr, code, chosen) in cases {
        let db = decompilation_craft::formats::load_with(&fat, None, Some(forced), None)
            .unwrap_or_else(|e| panic!("load_with --isa {forced}: {e}"));
        assert_eq!(db.isa, forced, "forced ISA {forced}");
        let expected_msg = format!("[macho] fat binary: 2 slices (x86_64, arm64); using {chosen}");
        assert_eq!(
            db.load_messages.first(),
            Some(&expected_msg),
            "forced ISA {forced} picks its slice"
        );
        assert!(
            db.load_messages
                .iter()
                .any(|m| m.contains("[override] ISA forced")),
            "forced ISA {forced}: override recorded: {:?}",
            db.load_messages
        );
        let text = db
            .segments
            .iter()
            .find(|s| s.name == "__TEXT")
            .unwrap_or_else(|| panic!("__TEXT segment missing for {forced}"));
        assert_eq!(text.addr, vmaddr, "forced ISA {forced} slice vmaddr");
        assert_eq!(
            db.bytes_at(db.entry, code.len()).as_slice(),
            code,
            "forced ISA {forced} entry bytes come from its slice"
        );
    }
}

// ----- endian-only forced-ISA pairs -----

const BE_ARM_VMADDR: u64 = 0x2000_0000;
/// `ret` (0xd65f03c0) stored big-endian, as in a BE thin slice.
const BE_ARM_CODE: &[u8] = &[0xd6, 0x5f, 0x03, 0xc0];

/// Big-endian counterpart of `thin_slice`: MH_MAGIC_64 BE, every
/// header/segment field BE, same LC_SEGMENT_64 + section layout.
fn thin_slice_be(cputype: u32, cpusubtype: u32, vmaddr: u64, code: &[u8]) -> Vec<u8> {
    const SEGCMD_SIZE: usize = 72;
    const SECTION_SIZE: usize = 80;
    let cmdsize = (SEGCMD_SIZE + SECTION_SIZE) as u32;
    let filesize = (CODE_OFF + code.len()) as u64;
    let mut b = vec![0u8; CODE_OFF + code.len()];
    b[0..4].copy_from_slice(b"\xfe\xed\xfa\xcf"); // MH_MAGIC_64, BE
    put32_be(&mut b, 4, cputype);
    put32_be(&mut b, 8, cpusubtype);
    put32_be(&mut b, 12, 2);
    put32_be(&mut b, 16, 1);
    put32_be(&mut b, 20, cmdsize);
    let seg = 32usize;
    put32_be(&mut b, seg, 0x19);
    put32_be(&mut b, seg + 4, cmdsize);
    b[seg + 8..seg + 8 + 6].copy_from_slice(b"__TEXT");
    put64_be(&mut b, seg + 24, vmaddr);
    put64_be(&mut b, seg + 32, 0x1000);
    put64_be(&mut b, seg + 40, 0);
    put64_be(&mut b, seg + 48, filesize);
    put32_be(&mut b, seg + 56, 7);
    put32_be(&mut b, seg + 60, 5);
    put32_be(&mut b, seg + 64, 1);
    let sec = seg + SEGCMD_SIZE;
    b[sec..sec + 6].copy_from_slice(b"__text");
    b[sec + 16..sec + 16 + 6].copy_from_slice(b"__TEXT");
    put64_be(&mut b, sec + 32, vmaddr + CODE_OFF as u64);
    put64_be(&mut b, sec + 40, code.len() as u64);
    put32_be(&mut b, sec + 48, CODE_OFF as u32);
    put32_be(&mut b, sec + 52, 4);
    put32_be(&mut b, sec + 64, 0x8000_0400);
    b[CODE_OFF..CODE_OFF + code.len()].copy_from_slice(code);
    b
}

fn be_arm_slice() -> Vec<u8> {
    thin_slice_be(0x0100_000c, 0, BE_ARM_VMADDR, BE_ARM_CODE)
}

/// Endian-only pairs share a cputype: a fat file holding an LE and a
/// BE arm64 slice (LE first) must load the slice whose thin ISA
/// matches the forced id — `aarch64be` the BE slice, `aarch64` the
/// LE slice — not merely the first slice of that cputype.
#[test]
fn load_with_forced_isa_distinguishes_endian_pair_slices() {
    let fat = fat32(&[
        (0x0100_000c, 0, &arm_slice()),
        (0x0100_000c, 0, &be_arm_slice()),
    ]);
    let cases: &[(&str, u64, &[u8])] = &[
        ("aarch64be", BE_ARM_VMADDR, BE_ARM_CODE),
        ("aarch64", ARM_VMADDR, ARM_CODE),
    ];
    for &(forced, vmaddr, code) in cases {
        let db = decompilation_craft::formats::load_with(&fat, None, Some(forced), None)
            .unwrap_or_else(|e| panic!("load_with --isa {forced}: {e}"));
        assert_eq!(db.isa, forced, "forced ISA {forced}");
        let text = db
            .segments
            .iter()
            .find(|s| s.name == "__TEXT")
            .unwrap_or_else(|| panic!("__TEXT segment missing for {forced}"));
        assert_eq!(text.addr, vmaddr, "forced ISA {forced} slice vmaddr");
        assert_eq!(
            db.bytes_at(db.entry, code.len()).as_slice(),
            code,
            "forced ISA {forced} entry bytes come from its endian slice"
        );
    }
}

/// Empty/short thin input is an error (`short Mach-O header` from
/// the checked header read), not a panic on the magic byte.
#[test]
fn empty_thin_is_an_error_not_a_panic() {
    for bytes in [&[][..], &[0xcfu8][..]] {
        let err = MachoLoader
            .load(bytes, None)
            .expect_err("short thin input must error");
        assert!(
            err.contains("short Mach-O header"),
            "error names the reason: {err}"
        );
    }
}
