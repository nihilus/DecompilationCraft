//! Library test: a synthetic thin 64-bit Mach-O (little-endian)
//! whose LC_DYLD_CHAINED_FIXUPS payload (dyld_chained_fixups_header
//! + dyld_chained_starts_in_image/_in_segment + imports/symbols
//! pools, <mach-o/fixup-chains.h>) carries one ARM64E chain in
//! __DATA page 0: a bind of ordinal 0 (`_printf`) at the page start,
//! then a terminating rebase one stride later. LC_SYMTAB already
//! lists `_printf` as an undefined import; the chained-bind merge
//! must upgrade that entry with the slot address, not duplicate it.

use decompilation_craft::formats::load;

const TEXT: u64 = 0x1_0000_0000;
const DATA: u64 = TEXT + 0x1000;
const SYMOFF: usize = 0x300;
const STROFF: usize = 0x340;
// String table: "\0_printf\0" (_printf at 1).
const STRTAB: &[u8] = b"\0_printf\0";
const CHAINED_OFF: usize = 0x600;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn put_segment_64(
    b: &mut [u8],
    off: usize,
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    initprot: u32,
) {
    put32(b, off, 0x19); // LC_SEGMENT_64
    put32(b, off + 4, 72);
    b[off + 8..off + 8 + name.len()].copy_from_slice(name.as_bytes());
    put64(b, off + 24, vmaddr);
    put64(b, off + 32, vmsize);
    put64(b, off + 40, fileoff);
    put64(b, off + 48, filesize);
    put32(b, off + 56, 7); // maxprot rwx
    put32(b, off + 60, initprot);
}

/// Thin Mach-O 64: __TEXT (segment 0), __DATA (segment 1), an
/// LC_SYMTAB with undefined `_printf`, and LC_DYLD_CHAINED_FIXUPS.
/// Chained payload layout (offsets from CHAINED_OFF):
///   header (28 bytes): version 0, starts at +32, imports at +72,
///     symbols at +80, 1 import, imports_format 1, symbols_format 0.
///   starts_in_image at +32: seg_count 2, seg0 offset 0 (no starts),
///     seg1 offset 12 -> starts_in_segment at +44.
///   starts_in_segment at +44: size 24, page_size 0x1000,
///     pointer_format 1 (ARM64E), segment_offset 0x1000,
///     max_valid_pointer 0, page_count 1, page_start[0] = 0.
///   imports at +72: one dyld_chained_import (u32 bitfield
///     lib_ordinal:8 = 1, weak_import:1 = 0, name_offset:23 = 0).
///   symbols at +80: "_printf\0".
/// Chain in __DATA (file offset 0x1000):
///   slot 0 (bind): ordinal 0 (bits 0..15), addend 0 (bits 32..50),
///     next 1 (bits 51..61, stride 8), bind 1 (bit 62), auth 0 (bit 63).
///   slot 1 (rebase, terminator): target DATA+0x40 (bits 0..42),
///     next 0 (bits 51..61), bind 0, auth 0.
fn build_macho() -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];

    // Symtab: one undefined symbol (n_type=N_UNDF, n_sect=0, value=0).
    b[STROFF..STROFF + STRTAB.len()].copy_from_slice(STRTAB);
    put32(&mut b, SYMOFF, 1); // n_strx (_printf)
    b[SYMOFF + 4] = 0; // n_type
    b[SYMOFF + 5] = 0; // n_sect
    put64(&mut b, SYMOFF + 8, 0); // n_value

    // Chained-fixups payload.
    let cf = CHAINED_OFF;
    put32(&mut b, cf, 0); // fixups_version
    put32(&mut b, cf + 4, 32); // starts_offset
    put32(&mut b, cf + 8, 72); // imports_offset
    put32(&mut b, cf + 12, 80); // symbols_offset
    put32(&mut b, cf + 16, 1); // imports_count
    put32(&mut b, cf + 20, 1); // imports_format = DYLD_CHAINED_IMPORT
    put32(&mut b, cf + 24, 0); // symbols_format = uncompressed
    // dyld_chained_starts_in_image at cf+32.
    put32(&mut b, cf + 32, 2); // seg_count
    put32(&mut b, cf + 36, 0); // seg_info_offset[0] (__TEXT: none)
    put32(&mut b, cf + 40, 12); // seg_info_offset[1] (__DATA)
    // dyld_chained_starts_in_segment at cf+44.
    let seg = cf + 44;
    put32(&mut b, seg, 24); // size = 22-byte header + 1 page_start
    put16(&mut b, seg + 4, 0x1000); // page_size
    put16(&mut b, seg + 6, 1); // pointer_format = DYLD_CHAINED_PTR_ARM64E
    put64(&mut b, seg + 8, DATA - TEXT); // segment_offset (from image base)
    put32(&mut b, seg + 16, 0); // max_valid_pointer
    put16(&mut b, seg + 20, 1); // page_count
    put16(&mut b, seg + 22, 0); // page_start[0]: chain at page offset 0
    // Imports pool at cf+72: lib_ordinal 1, weak 0, name_offset 0.
    put32(&mut b, cf + 72, 1);
    // Symbols pool at cf+80.
    b[cf + 80..cf + 88].copy_from_slice(b"_printf\0");

    // ARM64E chain slots in __DATA.
    let bind_slot: u64 = (1u64 << 62) | (1u64 << 51); // bind=1, next=1, ordinal/addend 0
    let rebase_slot: u64 = DATA + 0x40; // target only: next/bind/auth all 0
    put64(&mut b, 0x1000, bind_slot);
    put64(&mut b, 0x1008, rebase_slot);

    // Load commands after the 32-byte mach_header_64.
    let mut off = 32usize;
    put_segment_64(&mut b, off, "__TEXT", TEXT, 0x1000, 0, 0x1000, 5);
    off += 72;
    put_segment_64(&mut b, off, "__DATA", DATA, 0x1000, 0x1000, 0x1000, 3);
    off += 72;
    put32(&mut b, off, 0x2); // LC_SYMTAB
    put32(&mut b, off + 4, 24);
    put32(&mut b, off + 8, SYMOFF as u32);
    put32(&mut b, off + 12, 1); // nsyms
    put32(&mut b, off + 16, STROFF as u32);
    put32(&mut b, off + 20, STRTAB.len() as u32);
    off += 24;
    put32(&mut b, off, 0x8000_0034); // LC_DYLD_CHAINED_FIXUPS
    put32(&mut b, off + 4, 16);
    put32(&mut b, off + 8, CHAINED_OFF as u32);
    put32(&mut b, off + 12, 88); // datasize (through the symbols pool)
    off += 16;

    // mach_header_64.
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 (little-endian)
    put32(&mut b, 4, 0x0100_000c); // CPU_TYPE_ARM64
    put32(&mut b, 8, 0); // CPU_SUBTYPE_ARM64_ALL
    put32(&mut b, 12, 2); // MH_EXECUTE
    put32(&mut b, 16, 4); // ncmds
    put32(&mut b, 20, (off - 32) as u32); // sizeofcmds
    b
}

fn import_addrs(db: &decompilation_craft::model::Database, name: &str) -> Vec<Option<u64>> {
    let mut addrs: Vec<Option<u64>> = db
        .imports
        .iter()
        .filter(|i| i.name == name)
        .map(|i| i.addr)
        .collect();
    addrs.sort();
    addrs
}

#[test]
fn chained_fixups_arm64e_bind() {
    let db = load(&build_macho(), None).expect("synthetic Mach-O should load");
    assert_eq!(db.format, "macho");
    // The symtab `_printf` entry is upgraded with the bind slot
    // address (DATA+0), not duplicated.
    assert_eq!(
        import_addrs(&db, "printf"),
        vec![Some(DATA)],
        "chained printf bind, got {:?}",
        db.imports
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("chained fixups:")
                && m.contains("1 binds decoded")
                && m.contains("1 imports")
                && m.contains("1 rebase")
                && m.contains("1 chained-pointer")),
        "expected a chained-fixups decode message, got {:?}",
        db.load_messages
    );
}
