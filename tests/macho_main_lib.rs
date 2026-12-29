//! Library test: entry-point derivation for thin 64-bit Mach-O
//! (x86_64, little-endian) executables.
//!
//! Precedence under test: LC_MAIN (entryoff is the file (__TEXT)
//! offset of main(), so entry = __TEXT.vmaddr + entryoff) >
//! LC_UNIXTHREAD saved RIP > LC_SYMTAB _main/_start >
//! __TEXT.vmaddr + 0x100 fallback. LC_ROUTINES_64 init_address must
//! also become a function via the usual function-seed path.

use decompilation_craft::formats::load;

const TEXT: u64 = 0x1_0000_0000;
const INIT_OFF: u64 = 0x380;
const SYM_OFF: u64 = 0x3a0;
const THREAD_OFF: u64 = 0x3c0;
const ENTRY_OFF: u64 = 0x3f0;
const SYMOFF: usize = 0x800;
const STROFF: usize = 0x840;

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

#[derive(Default)]
struct Opts {
    /// LC_MAIN entryoff, when present.
    lc_main: Option<u64>,
    /// LC_UNIXTHREAD saved RIP (absolute VA), when present.
    thread_pc: Option<u64>,
    /// LC_ROUTINES_64 init_address (absolute VA), when present.
    routines_init: Option<u64>,
    /// Defined LC_SYMTAB symbol (name, absolute VA), when present.
    symtab: Option<(&'static str, u64)>,
}

/// Thin Mach-O 64 with a single executable __TEXT segment (fileoff 0,
/// so file offset == VA - TEXT) and whichever entry commands `opts`
/// enables. LC_MAIN is emitted before __TEXT on purpose: the entry
/// must be resolved after all commands have been seen. The
/// LC_UNIXTHREAD state leads with a decoy flavor triple so the
/// flavor-skipping loop is exercised.
fn build_macho(opts: Opts) -> Vec<u8> {
    let mut b = vec![0u8; 0x2000];

    // `ret` bytes at every candidate code address.
    for off in [INIT_OFF, SYM_OFF, THREAD_OFF, ENTRY_OFF] {
        b[off as usize..off as usize + 4].copy_from_slice(&[0xc3, 0xc3, 0xc3, 0xc3]);
    }

    if let Some((name, value)) = opts.symtab {
        let strtab = format!("\0{name}\0");
        b[STROFF..STROFF + strtab.len()].copy_from_slice(strtab.as_bytes());
        put32(&mut b, SYMOFF, 1); // n_strx
        b[SYMOFF + 4] = 0x0f; // n_type = N_SECT | N_EXT
        b[SYMOFF + 5] = 1; // n_sect
        put64(&mut b, SYMOFF + 8, value); // n_value
    }

    // Load commands after the 32-byte mach_header_64.
    let mut off = 32usize;
    let mut ncmds = 0u32;
    if let Some(entryoff) = opts.lc_main {
        put32(&mut b, off, 0x8000_0028); // LC_MAIN
        put32(&mut b, off + 4, 24);
        put64(&mut b, off + 8, entryoff);
        put64(&mut b, off + 16, 0); // stacksize
        off += 24;
        ncmds += 1;
    }
    put_segment_64(&mut b, off, "__TEXT", TEXT, 0x1000, 0, 0x1000, 5);
    off += 72;
    ncmds += 1;
    if let Some(pc) = opts.thread_pc {
        // LC_UNIXTHREAD: decoy triple (flavor 2, count 2), then
        // x86_THREAD_STATE64 (flavor 4, count 42 words) with RIP at
        // state byte 128. cmdsize = 8 + 16 + 8 + 168 = 200.
        put32(&mut b, off, 0x5); // LC_UNIXTHREAD
        put32(&mut b, off + 4, 200);
        put32(&mut b, off + 8, 2); // decoy flavor
        put32(&mut b, off + 12, 2); // decoy count
        put32(&mut b, off + 24, 4); // x86_THREAD_STATE64
        put32(&mut b, off + 28, 42); // count in u32 words
        put64(&mut b, off + 32 + 128, pc); // rip
        off += 200;
        ncmds += 1;
    }
    if let Some(init) = opts.routines_init {
        put32(&mut b, off, 0x1a); // LC_ROUTINES_64
        put32(&mut b, off + 4, 72);
        put64(&mut b, off + 8, init); // init_address
        off += 72;
        ncmds += 1;
    }
    if let Some((name, _)) = opts.symtab {
        let strsize = name.len() + 2; // leading NUL + trailing NUL
        put32(&mut b, off, 0x2); // LC_SYMTAB
        put32(&mut b, off + 4, 24);
        put32(&mut b, off + 8, SYMOFF as u32);
        put32(&mut b, off + 12, 1); // nsyms
        put32(&mut b, off + 16, STROFF as u32);
        put32(&mut b, off + 20, strsize as u32);
        off += 24;
        ncmds += 1;
    }

    // mach_header_64.
    b[0..4].copy_from_slice(b"\xcf\xfa\xed\xfe"); // MH_MAGIC_64 (little-endian)
    put32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    put32(&mut b, 8, 3); // CPU_SUBTYPE_X86_64_ALL
    put32(&mut b, 12, 2); // MH_EXECUTE
    put32(&mut b, 16, ncmds);
    put32(&mut b, 20, (off - 32) as u32); // sizeofcmds
    b
}

#[test]
fn lc_main_entry_and_routines_init() {
    // No symtab at all: the entry can only come from LC_MAIN and the
    // init function only from LC_ROUTINES_64.
    let db = load(
        &build_macho(Opts {
            lc_main: Some(ENTRY_OFF),
            routines_init: Some(TEXT + INIT_OFF),
            ..Default::default()
        }),
        None,
    )
    .expect("synthetic Mach-O should load");
    assert_eq!(db.format, "macho");
    assert_eq!(db.entry, TEXT + ENTRY_OFF, "LC_MAIN entry");
    assert!(
        db.load_messages.iter().any(|m| m.contains("LC_MAIN")),
        "expected an LC_MAIN load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.functions.iter().any(|f| f.addr == TEXT + INIT_OFF),
        "expected a function at the LC_ROUTINES_64 init_address, got {:?}",
        db.functions.iter().map(|f| f.addr).collect::<Vec<_>>()
    );
}

#[test]
fn lc_unixthread_entry_regression() {
    let db = load(
        &build_macho(Opts {
            thread_pc: Some(TEXT + THREAD_OFF),
            ..Default::default()
        }),
        None,
    )
    .expect("synthetic Mach-O should load");
    assert_eq!(db.entry, TEXT + THREAD_OFF, "LC_UNIXTHREAD RIP entry");
    assert!(
        !db.load_messages.iter().any(|m| m.contains("LC_MAIN")),
        "no LC_MAIN message expected, got {:?}",
        db.load_messages
    );
}

#[test]
fn lc_main_beats_thread_and_symtab() {
    let db = load(
        &build_macho(Opts {
            lc_main: Some(ENTRY_OFF),
            thread_pc: Some(TEXT + THREAD_OFF),
            symtab: Some(("_main", TEXT + SYM_OFF)),
            ..Default::default()
        }),
        None,
    )
    .expect("synthetic Mach-O should load");
    assert_eq!(
        db.entry,
        TEXT + ENTRY_OFF,
        "LC_MAIN wins over thread/symtab"
    );
}

#[test]
fn symtab_entry_fallback() {
    for name in ["_main", "_start"] {
        let db = load(
            &build_macho(Opts {
                symtab: Some((name, TEXT + SYM_OFF)),
                ..Default::default()
            }),
            None,
        )
        .expect("synthetic Mach-O should load");
        assert_eq!(db.entry, TEXT + SYM_OFF, "{name} symtab fallback");
    }
}

#[test]
fn text_fallback_without_entry_commands() {
    let db = load(&build_macho(Opts::default()), None).expect("synthetic Mach-O should load");
    assert_eq!(db.entry, TEXT + 0x100, "__TEXT + 0x100 fallback");
}
