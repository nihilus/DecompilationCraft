//! Library test: a synthetic thin 64-bit Mach-O (x86_64, little-endian)
//! whose LC_DYLD_INFO(_ONLY) bind/weak/lazy opcode streams bind
//! `_printf` (twice, normal stream), `_free` (weak stream), and
//! `_malloc` (lazy stream) into __DATA. LC_SYMTAB already lists
//! `_printf` and `_puts` as undefined imports; the bind merge must
//! upgrade the symtab `_printf` entry with the first bind address
//! instead of duplicating it (and keep the second bind slot).

use decompilation_craft::formats::load;

const TEXT: u64 = 0x1_0000_0000;
const DATA: u64 = TEXT + 0x1000;
const SYMOFF: usize = 0x300;
const STROFF: usize = 0x340;
const BIND_OFF: usize = 0x400;
const WEAK_OFF: usize = 0x440;
const LAZY_OFF: usize = 0x480;
// String table: "\0_printf\0_puts\0" (_printf at 1, _puts at 9).
const STRTAB: &[u8] = b"\0_printf\0_puts\0";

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

fn bind_stream(symbol: &str, seg_offset: u8, extra: &[u8]) -> Vec<u8> {
    let mut s = vec![0x51u8]; // SET_TYPE_IMM pointer
    s.push(0x40); // SET_SYMBOL_TRAILING_FLAGS_IMM
    s.extend_from_slice(symbol.as_bytes());
    s.push(0x00);
    s.push(0x71); // SET_SEGMENT_AND_OFFSET_ULEB segment 1 (__DATA)
    s.push(seg_offset);
    s.extend_from_slice(extra);
    s
}

/// Thin Mach-O 64: __TEXT (segment 0), __DATA (segment 1), an
/// LC_SYMTAB with undefined `_printf`/`_puts`, and LC_DYLD_INFO or
/// LC_DYLD_INFO_ONLY carrying the three bind streams.
fn build_macho(info_only: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];

    // Symtab: two undefined symbols (n_type=N_UNDF, n_sect=0, value=0).
    b[STROFF..STROFF + STRTAB.len()].copy_from_slice(STRTAB);
    for (i, strx) in [1u32, 9].into_iter().enumerate() {
        let base = SYMOFF + i * 16;
        put32(&mut b, base, strx); // n_strx
        b[base + 4] = 0; // n_type
        b[base + 5] = 0; // n_sect
        put64(&mut b, base + 8, 0); // n_value
    }

    // Normal binds: _printf at __DATA+0x10, then (DO_BIND) at +0x18.
    let bind = {
        let mut s = bind_stream("_printf", 0x10, &[0x90]);
        s.extend_from_slice(&[0xa0, 0x08, 0x00]); // DO_BIND_ADD_ADDR_ULEB 8, DONE
        s
    };
    b[BIND_OFF..BIND_OFF + bind.len()].copy_from_slice(&bind);
    // Weak bind: _free at __DATA+0x30.
    let weak = bind_stream("_free", 0x30, &[0x90, 0x00]);
    b[WEAK_OFF..WEAK_OFF + weak.len()].copy_from_slice(&weak);
    // Lazy bind: _malloc at __DATA+0x20.
    let lazy = bind_stream("_malloc", 0x20, &[0x90, 0x00]);
    b[LAZY_OFF..LAZY_OFF + lazy.len()].copy_from_slice(&lazy);

    // Load commands after the 32-byte mach_header_64.
    let mut off = 32usize;
    put_segment_64(&mut b, off, "__TEXT", TEXT, 0x200, 0, 0x200, 5);
    off += 72;
    put_segment_64(&mut b, off, "__DATA", DATA, 0x100, 0x1000, 0x100, 3);
    off += 72;
    put32(&mut b, off, 0x2); // LC_SYMTAB
    put32(&mut b, off + 4, 24);
    put32(&mut b, off + 8, SYMOFF as u32);
    put32(&mut b, off + 12, 2); // nsyms
    put32(&mut b, off + 16, STROFF as u32);
    put32(&mut b, off + 20, STRTAB.len() as u32);
    off += 24;
    put32(&mut b, off, if info_only { 0x8000_0022 } else { 0x20 });
    put32(&mut b, off + 4, 48); // LC_DYLD_INFO(_ONLY)
    put32(&mut b, off + 16, BIND_OFF as u32); // bind_off
    put32(&mut b, off + 20, bind.len() as u32); // bind_size
    put32(&mut b, off + 24, WEAK_OFF as u32); // weak_bind_off
    put32(&mut b, off + 28, weak.len() as u32); // weak_bind_size
    put32(&mut b, off + 32, LAZY_OFF as u32); // lazy_bind_off
    put32(&mut b, off + 36, lazy.len() as u32); // lazy_bind_size
    // export_off/size stay zero.
    off += 48;

    // mach_header_64.
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 (little-endian)
    put32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut b, 8, 3); // CPU_SUBTYPE_X86_64_ALL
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

fn check_loaded(db: &decompilation_craft::model::Database) {
    assert_eq!(db.format, "macho");
    // The second _printf bind advances from +0x10 by one pointer; the
    // bind itself is followed by DO_BIND_ADD_ADDR_ULEB 8 (+pointer).
    assert_eq!(
        import_addrs(db, "printf"),
        vec![Some(DATA + 0x10), Some(DATA + 0x18)],
        "printf binds, got {:?}",
        db.imports
    );
    assert_eq!(
        import_addrs(db, "malloc"),
        vec![Some(DATA + 0x20)],
        "lazy malloc bind, got {:?}",
        db.imports
    );
    assert_eq!(
        import_addrs(db, "free"),
        vec![Some(DATA + 0x30)],
        "weak free bind, got {:?}",
        db.imports
    );
    // Symtab-only import keeps no address and is not duplicated.
    assert_eq!(import_addrs(db, "puts"), vec![None]);
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("dyld bind") && m.contains("1 lazy")),
        "expected a dyld-bind load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn dyld_info_bind_streams() {
    let db = load(&build_macho(false), None).expect("synthetic Mach-O should load");
    check_loaded(&db);
}

#[test]
fn dyld_info_only_bind_streams() {
    let db = load(&build_macho(true), None).expect("synthetic Mach-O should load");
    check_loaded(&db);
}
