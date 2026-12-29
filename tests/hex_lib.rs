//! Library test: raw bytes load through `formats::load` (the raw
//! fallback) at the default base, with the input bytes intact in a
//! segment and the first instruction disassembled.

use decompilation_craft::formats::load;

const RAW_BASE: u64 = 0x400000;

/// `push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret`
const INPUT: [u8; 8] = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];

#[test]
fn raw_bytes_load_as_raw_at_default_base() {
    let db = load(&INPUT, None).expect("raw bytes should load");
    assert_eq!(db.format, "raw");

    assert!(
        db.segments.iter().any(|s| s.contains(RAW_BASE)),
        "expected a segment containing {RAW_BASE:#X}, got {:?}",
        db.segments.iter().map(|s| s.addr).collect::<Vec<_>>()
    );
    assert_eq!(db.bytes_at(RAW_BASE, 8), INPUT);

    let func = db
        .functions
        .first()
        .expect("raw load should create a function");
    assert_eq!(func.addr, RAW_BASE);

    let first = func
        .instructions
        .first()
        .expect("function should have instructions");
    assert_eq!(first.mnemonic, "push");
}
