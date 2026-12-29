//! Library tests for ELF core dumps (ET_CORE) through
//! `decompilation_craft::formats::load`:
//!
//! * PT_LOAD segments load as segments (text and stack).
//! * PT_NOTE carries NT_PRPSINFO (fname "myapp", pid 4242),
//!   NT_PRSTATUS (signal 11) and NT_FILE mapping /usr/bin/myapp;
//!   those surface as load messages and the text segment is named
//!   after the mapped file's basename.

use decompilation_craft::formats::load;

const TEXT_ADDR: u64 = 0x400000;
const TEXT_OFF: usize = 0x1000;
const STACK_ADDR: u64 = 0x7fff_e000;
const STACK_OFF: usize = 0x2000;
const NOTE_OFF: usize = 0x200;

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// One ELF64 note entry: 8-byte name/desc padding, as on x86-64.
fn note_bytes(name: &[u8], note_type: u32, desc: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&(name.len() as u32).to_le_bytes());
    v.extend_from_slice(&(desc.len() as u32).to_le_bytes());
    v.extend_from_slice(&note_type.to_le_bytes());
    v.extend_from_slice(name);
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v.extend_from_slice(desc);
    while v.len() % 8 != 0 {
        v.push(0);
    }
    v
}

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

fn build_core() -> Vec<u8> {
    // NT_PRPSINFO (ELF64 linux/elfcore.h): uid/gid at 16/20, pid at 24,
    // pr_fname[16] at 40.
    let mut prpsinfo = vec![0u8; 136];
    put32(&mut prpsinfo, 16, 1000);
    put32(&mut prpsinfo, 20, 1000);
    put32(&mut prpsinfo, 24, 4242);
    prpsinfo[40..40 + 6].copy_from_slice(b"myapp\0");
    // NT_PRSTATUS: elf_siginfo signo at 0, pr_cursig at 12, pr_pid at 32.
    let mut prstatus = vec![0u8; 72];
    put32(&mut prstatus, 0, 11);
    put16(&mut prstatus, 12, 11);
    put32(&mut prstatus, 32, 4242);
    // NT_FILE: count, page size, one (start, end, fileofs) entry, paths.
    let mut file_desc: Vec<u8> = Vec::new();
    file_desc.extend_from_slice(&1u64.to_le_bytes());
    file_desc.extend_from_slice(&4096u64.to_le_bytes());
    file_desc.extend_from_slice(&TEXT_ADDR.to_le_bytes());
    file_desc.extend_from_slice(&(TEXT_ADDR + 0x1000).to_le_bytes());
    file_desc.extend_from_slice(&0u64.to_le_bytes());
    file_desc.extend_from_slice(b"/usr/bin/myapp\0");

    let mut notes: Vec<u8> = Vec::new();
    notes.extend_from_slice(&note_bytes(b"CORE\0", 3, &prpsinfo));
    notes.extend_from_slice(&note_bytes(b"CORE\0", 1, &prstatus));
    notes.extend_from_slice(&note_bytes(b"CORE\0", 0x4649_4c45, &file_desc));

    let mut b = vec![0u8; 0x3000];
    b[NOTE_OFF..NOTE_OFF + notes.len()].copy_from_slice(&notes);
    // Text bytes in the mapped-file PT_LOAD.
    b[TEXT_OFF..TEXT_OFF + 8].copy_from_slice(&[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3]);
    // Stack bytes in the second PT_LOAD.
    b[STACK_OFF..STACK_OFF + 13].copy_from_slice(b"stack-marker\0");

    put_phdr(
        &mut b,
        0,
        1,
        5,
        TEXT_OFF as u64,
        TEXT_ADDR,
        0x1000,
        0x1000,
        0x1000,
    );
    put_phdr(
        &mut b,
        1,
        1,
        6,
        STACK_OFF as u64,
        STACK_ADDR,
        0x100,
        0x100,
        0x1000,
    );
    put_phdr(
        &mut b,
        2,
        4,
        4,
        NOTE_OFF as u64,
        0,
        notes.len() as u64,
        notes.len() as u64,
        8,
    );
    // ELF header: ELF64, little-endian, ET_CORE (4), EM_X86_64, no
    // entry and no sections, as in a kernel core dump.
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    put16(&mut b, 16, 4);
    put16(&mut b, 18, 62);
    put32(&mut b, 20, 1);
    put64(&mut b, 32, 64);
    put16(&mut b, 52, 64);
    put16(&mut b, 54, 56);
    put16(&mut b, 56, 3);
    put16(&mut b, 58, 64);
    b
}

fn messages_contain(db: &decompilation_craft::model::Database, needle: &str) -> bool {
    db.load_messages.iter().any(|m| m.contains(needle))
}

#[test]
fn core_dump_loads_pt_load_and_notes() {
    let bytes = build_core();
    let db = load(&bytes, None).expect("synthetic ET_CORE should load");
    assert!(
        messages_contain(&db, "core from process myapp pid 4242"),
        "expected PRPSINFO message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "uid 1000") && messages_contain(&db, "gid 1000"),
        "expected uid/gid in PRPSINFO message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "signal 11"),
        "expected PRSTATUS signal message, got {:?}",
        db.load_messages
    );
    assert!(
        messages_contain(&db, "/usr/bin/myapp") && messages_contain(&db, "page size 4096"),
        "expected NT_FILE message, got {:?}",
        db.load_messages
    );
    assert_eq!(db.segments.len(), 2, "segments: {:?}", db.segments);
    let text = db
        .segments
        .iter()
        .find(|s| s.addr == TEXT_ADDR)
        .expect("text PT_LOAD segment");
    assert_eq!(text.data.len(), 0x1000);
    assert_eq!(
        text.name, "myapp",
        "text segment should be named from NT_FILE basename"
    );
    let stack = db
        .segments
        .iter()
        .find(|s| s.addr == STACK_ADDR)
        .expect("stack PT_LOAD segment");
    assert!(
        stack.data.starts_with(b"stack-marker\0"),
        "stack segment should keep the dumped stack bytes, got {:?}",
        &stack.data[..stack.data.len().min(16)]
    );
}
