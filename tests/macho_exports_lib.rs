//! Library test: a synthetic thin 64-bit Mach-O (x86_64, little-endian)
//! with no LC_SYMTAB, carrying an export trie for `_main` (a code
//! symbol) and `_mydata` (a data symbol) plus an LC_FUNCTION_STARTS
//! stream, loads through `decompilation_craft::formats::load` with the
//! export named as a function, the data export in `data_symbols`, and a
//! function created at the second function-start address. A
//! LC_DYLD_CHAINED_FIXUPS header with two chain-start pages is listed
//! (not decoded) in `load_messages`.

use decompilation_craft::formats::load;

const TEXT: u64 = 0x1_0000_0000;
const TRIE_OFF: usize = 0x400;
const FUNC_STARTS_OFF: usize = 0x500;
const CHAINED_OFF: usize = 0x600;
const MAIN_OFF: u64 = 0x100;
const SECOND_OFF: u64 = 0x108;
const DATA_OFF: u64 = 0x1020;

// Export trie with a shared `_m` prefix node:
//   root (0):        children=1, "_m" -> node at 6
//   node at 6:       children=2, "ain" -> 20, "ydata" -> 25
//   node at 20:      terminal {flags=0, addr=0x100}   (_main)
//   node at 25:      terminal {flags=0, addr=0x1020}  (_mydata)
const TRIE: &[u8] = build_trie();

const fn build_trie() -> &'static [u8] {
    &[
        0x00, 0x01, b'_', b'm', 0x00, 0x06, // root
        0x00, 0x02, b'a', b'i', b'n', 0x00, 0x14, b'y', b'd', b'a', b't', b'a', 0x00,
        0x19, // node "_m"
        0x03, 0x00, 0x80, 0x02, 0x00, // _main: term size 3, flags 0, addr 0x100
        0x03, 0x00, 0xa0, 0x20, 0x00, // _mydata: term size 3, flags 0, addr 0x1020
    ]
}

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

fn put_linkedit(b: &mut [u8], off: usize, cmd: u32, dataoff: u32, datasize: u32) {
    put32(b, off, cmd);
    put32(b, off + 4, 16);
    put32(b, off + 8, dataoff);
    put32(b, off + 12, datasize);
}

/// Thin Mach-O 64: __TEXT (r-x, covers the header and code at 0x100),
/// __DATA (rw), the export range either as LC_DYLD_EXPORTS_TRIE or as
/// LC_DYLD_INFO_ONLY's export_off/size, LC_FUNCTION_STARTS, and a
/// minimal LC_DYLD_CHAINED_FIXUPS header (one segment, three pages of
/// which two carry a chain start).
fn build_macho(exports_via_dyld_info: bool) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];
    // Code: _main = push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret.
    let main_code: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    b[MAIN_OFF as usize..MAIN_OFF as usize + main_code.len()].copy_from_slice(main_code);
    // Second function: xor eax, eax; ret.
    let second_code: &[u8] = &[0x31, 0xc0, 0xc3];
    b[SECOND_OFF as usize..SECOND_OFF as usize + second_code.len()].copy_from_slice(second_code);
    // _mydata contents in __DATA (file offset 0x1020).
    b[DATA_OFF as usize..DATA_OFF as usize + 4].copy_from_slice(&[1, 2, 3, 4]);
    b[TRIE_OFF..TRIE_OFF + TRIE.len()].copy_from_slice(TRIE);
    // LC_FUNCTION_STARTS: deltas 0x100, then 8.
    b[FUNC_STARTS_OFF..FUNC_STARTS_OFF + 3].copy_from_slice(&[0x80, 0x02, 0x08]);

    // Chained fixups header (32 bytes), then starts-in-image at +32:
    // seg_count=1, seg_info_offset[0]=8 -> starts-in-segment at +40
    // with page_count=3 and page_start = [0, 0xFFFF (none), 0x10].
    let cf = CHAINED_OFF;
    put32(&mut b, cf, 1); // fixups_version
    put32(&mut b, cf + 4, 32); // starts_offset
    put32(&mut b, cf + 24, 1); // starts_count
    put32(&mut b, cf + 32, 1); // seg_count
    put32(&mut b, cf + 36, 8); // seg_info_offset[0]
    let seg = cf + 40;
    put32(&mut b, seg, 28); // size = header 22 + 3 * page_start
    put16(&mut b, seg + 4, 0x1000); // page_size
    put16(&mut b, seg + 6, 1); // pointer_format (not decoded)
    put16(&mut b, seg + 20, 3); // page_count
    put16(&mut b, seg + 22, 0);
    put16(&mut b, seg + 24, 0xFFFF);
    put16(&mut b, seg + 26, 0x10);

    // Load commands after the 32-byte mach_header_64.
    let mut off = 32usize;
    put_segment_64(&mut b, off, "__TEXT", TEXT, 0x200, 0, 0x200, 5);
    off += 72;
    put_segment_64(
        &mut b,
        off,
        "__DATA",
        TEXT + 0x1000,
        0x1000,
        0x1000,
        0x100,
        3,
    );
    off += 72;
    if exports_via_dyld_info {
        put32(&mut b, off, 0x8000_0022); // LC_DYLD_INFO_ONLY
        put32(&mut b, off + 4, 48);
        put32(&mut b, off + 40, TRIE_OFF as u32); // export_off
        put32(&mut b, off + 44, TRIE.len() as u32); // export_size
        off += 48;
    } else {
        put_linkedit(&mut b, off, 0x8000_0033, TRIE_OFF as u32, TRIE.len() as u32);
        off += 16;
    }
    put_linkedit(&mut b, off, 0x26, FUNC_STARTS_OFF as u32, 3);
    off += 16;
    put_linkedit(&mut b, off, 0x8000_0034, CHAINED_OFF as u32, 0x50);
    off += 16;

    // mach_header_64.
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 (little-endian)
    put32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut b, 8, 3); // CPU_SUBTYPE_X86_64_ALL
    put32(&mut b, 12, 2); // MH_EXECUTE
    put32(&mut b, 16, 5); // ncmds
    put32(&mut b, 20, (off - 32) as u32); // sizeofcmds
    b
}

fn check_loaded(db: &decompilation_craft::model::Database) {
    assert_eq!(db.format, "macho");
    let main_addr = TEXT + MAIN_OFF;
    let main = db
        .functions
        .iter()
        .find(|f| f.addr == main_addr)
        .unwrap_or_else(|| {
            panic!(
                "expected function at {main_addr:#X}, got {:?}",
                db.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        main.name, "main",
        "export trie should name the function at {main_addr:#X}"
    );
    let second_addr = TEXT + SECOND_OFF;
    assert!(
        db.functions.iter().any(|f| f.addr == second_addr),
        "expected a function at the LC_FUNCTION_STARTS address {second_addr:#X}, got {:?}",
        db.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
    );
    assert!(
        db.data_symbols.contains(&(main_addr, "main".to_string())),
        "expected _main in data_symbols, got {:?}",
        db.data_symbols
    );
    let data_addr = TEXT + DATA_OFF;
    assert!(
        db.data_symbols.contains(&(data_addr, "mydata".to_string())),
        "expected _mydata in data_symbols, got {:?}",
        db.data_symbols
    );
    assert!(
        !db.functions.iter().any(|f| f.addr == data_addr),
        "_mydata is not in a code segment and must not become a function"
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("LC_FUNCTION_STARTS")),
        "expected an LC_FUNCTION_STARTS load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("export trie")),
        "expected an export-trie load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("LC_DYLD_CHAINED_FIXUPS") && m.contains("2 chained-pointer")),
        "expected the chained-fixups message listing 2 start pages, got {:?}",
        db.load_messages
    );
}

#[test]
fn exports_trie_and_function_starts() {
    let db = load(&build_macho(false), None).expect("synthetic Mach-O should load");
    check_loaded(&db);
}

#[test]
fn dyld_info_export_range() {
    let db = load(&build_macho(true), None).expect("synthetic Mach-O should load");
    check_loaded(&db);
}
