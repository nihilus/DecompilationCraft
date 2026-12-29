//! Library tests for the DEX loader (`src/formats/dex.rs`): hand-built
//! synthetic Dalvik Executable (version 035) with a class, code item and
//! constant-pool strings, plus hostile-input and optimized-DEX cases.

mod common;
use common::dex::{adler32, build_dex, put_u32};
use decompilation_craft::formats::{self, BinaryFormat, dex::DexLoader};
use std::path::PathBuf;

#[test]
fn dex_registered_and_detected() {
    assert!(formats::loaders().iter().any(|l| l.id() == "dex"));
    assert!(formats::format_ids().contains(&"dex"));
    let b = build_dex();
    assert!(DexLoader.detect(&b.bytes));
    assert!(
        formats::loaders()
            .iter()
            .any(|l| l.detect(&b.bytes) && l.id() == "dex")
    );
    assert!(DexLoader.detect(b"dex\n042\0")); // version checked by load()
    assert!(!DexLoader.detect(b"not a dex file at all"));
}

#[test]
fn dex_loads_synthetic_class_and_code() {
    let b = build_dex();
    let db = formats::load(&b.bytes, Some(PathBuf::from("classes.dex"))).unwrap();
    assert_eq!(db.format, "dex");
    assert_eq!(db.isa, "dalvik");
    assert_eq!(db.arch, "Dalvik");
    assert_eq!(db.entry, 0);
    assert_eq!(db.segments.len(), 1);
    assert_eq!(db.segments[0].addr, 0);
    assert_eq!(db.segments[0].data, b.bytes);
    assert!(db.segments[0].executable);

    assert!(
        db.strings
            .iter()
            .any(|s| s.addr == b.hello_off as u64 && s.text == "Hello"),
        "string_data_off should be the string address"
    );
    assert!(db.strings.iter().any(|s| s.text == "LTest;"));
    assert!(db.strings.iter().any(|s| s.text == "Ljava/lang/Object;"));

    assert_eq!(db.functions.len(), 1);
    let f = &db.functions[0];
    assert_eq!(f.name, "Test.main(java.lang.String[])");
    assert!(
        f.prototype.contains("Test.main(java.lang.String[]"),
        "prototype: {:?}",
        f.prototype
    );
    assert_eq!(f.addr, b.insns_off as u64);
    assert_eq!(f.end, (b.insns_off + 10) as u64);
    assert!(b.class_data_off as u64 >= f.end);
    let mnemonics: Vec<&str> = f.instructions.iter().map(|i| i.mnemonic.as_str()).collect();
    assert_eq!(mnemonics, ["const/16", "const-string", "return-void"]);
    assert_eq!(f.instructions[0].operands, "v0, #0x2A");
    assert_eq!(f.instructions[0].addr, b.insns_off as u64);
    assert_eq!(f.instructions[1].operands, "v1, #0x7");
    assert_eq!(f.instructions[1].comment.as_deref(), Some("; \"Hello\""));
    assert_eq!(f.instructions[2].addr, (b.insns_off + 8) as u64);

    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[DEX] version 035, 1 classes, 1 methods, 8 strings"),
        "load_messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[DEX] debug_info"))
    );

    // Before finalize, the loader sets the prototype from proto_ids.
    let raw = DexLoader.load(&b.bytes, None).unwrap();
    assert_eq!(
        raw.functions[0].prototype,
        "void Test.main(java.lang.String[])"
    );

    // Forced --format dex path goes through load_with and finalize too.
    let forced = formats::load_with(&b.bytes, None, None, Some("dex")).unwrap();
    assert_eq!(forced.functions.len(), 1);
    assert_eq!(forced.functions[0].name, f.name);
}

#[test]
fn dex_rejects_hostile_headers_and_offsets() {
    let b = build_dex();
    let loader = DexLoader;
    assert!(loader.load(&b.bytes[..32], None).is_err());
    assert!(loader.load(b"bad magic dex file ...", None).is_err());

    let mut bad = b.bytes.clone();
    bad[4..7].copy_from_slice(b"042");
    let err = loader.load(&bad, None).unwrap_err();
    assert!(err.contains("version"), "{err}");

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x28, 0xdead_beef);
    assert!(loader.load(&bad, None).is_err());

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x24, 0x60); // header_size != 0x70
    assert!(loader.load(&bad, None).is_err());

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x20, 0x7fff_0000); // file_size past EOF
    assert!(loader.load(&bad, None).is_err());

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x70, 0x7fff_0000); // string_ids[0] -> string_data_off
    let err = loader.load(&bad, None).unwrap_err();
    assert!(err.contains("string_data"), "{err}");

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x5c, 0x7fff_0000); // method_ids_off
    let err = loader.load(&bad, None).unwrap_err();
    assert!(err.contains("method_ids"), "{err}");

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x68, 0x10); // data_size shrinks, excluding string data
    assert!(loader.load(&bad, None).is_err());

    let mut bad = b.bytes.clone();
    let cd = b.class_data_off as usize;
    bad[cd..cd + 5].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]); // huge static_fields_size
    let db = loader.load(&bad, None).unwrap();
    assert!(db.functions.is_empty());
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("class_data") || m.contains("ULEB128")),
        "load_messages: {:?}",
        db.load_messages
    );

    let mut bad = b.bytes.clone();
    put_u32(&mut bad, 0x38, 0xffff); // string_ids_size > cap
    assert!(loader.load(&bad, None).is_err());

    // Truncation at arbitrary offsets must never panic.
    for len in (0..b.bytes.len()).step_by(7) {
        let _ = loader.load(&b.bytes[..len], None);
    }
}

#[test]
fn dex_checksum_mismatch_is_reported() {
    let mut b = build_dex();
    let idx = b.hello_off as usize;
    b.bytes[idx + 1] = b'H' ^ 0x01;
    let db = DexLoader.load(&b.bytes, None).unwrap();
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("checksum mismatch")),
        "load_messages: {:?}",
        db.load_messages
    );
    assert_eq!(db.functions.len(), 1);
}

#[test]
fn dex_optimized_dey_is_noted_not_parsed() {
    let b = build_dex();
    let mut dey = b.bytes.clone();
    dey[..4].copy_from_slice(b"dey\n");
    dey[4..7].copy_from_slice(b"036");
    let checksum = adler32(&dey[12..]);
    put_u32(&mut dey, 8, checksum);
    assert!(DexLoader.detect(&dey));
    let db = DexLoader.load(&dey, None).unwrap();
    assert_eq!(db.format, "dex");
    assert!(db.functions.is_empty());
    assert!(
        db.load_messages.iter().any(|m| m.contains("optimized DEX")),
        "load_messages: {:?}",
        db.load_messages
    );
}
