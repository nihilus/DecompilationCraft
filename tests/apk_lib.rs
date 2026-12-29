//! Library tests for the Android Package (APK) loader
//! (`src/formats/apk.rs`): hand-built ZIP/APK fixtures with synthetic
//! DEX entries (from `tests/common/dex.rs`) and text or binary AXML
//! manifests, plus detection negatives and hostile/truncated archives.

mod common;
use common::dex::{build_dex, build_dex_named};

use decompilation_craft::formats::apk::{ApkLoader, DEX_ADDR_STRIDE};
use decompilation_craft::formats::{self, BinaryFormat};
use decompilation_craft::symbols::dwarf::crc32_ieee;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// DEFLATE stream made of stored blocks only (BTYPE=0): valid RFC 1951
/// input that exercises the inflate path without an external compressor.
fn deflate_stored_blocks(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if data.is_empty() {
        return vec![0x01, 0x00, 0x00, 0xFF, 0xFF];
    }
    let mut chunks = data.chunks(0xFFFF).peekable();
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        out.push(if last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

struct ZipEntry<'a> {
    name: &'a str,
    plain: &'a [u8],
    method: u16,
}

fn build_zip(entries: &[ZipEntry<'_>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for e in entries {
        let payload = if e.method == 8 {
            deflate_stored_blocks(e.plain)
        } else {
            e.plain.to_vec()
        };
        let crc = crc32_ieee(e.plain);
        let local_off = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.plain.len() as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&payload);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&e.method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(e.plain.len() as u32).to_le_bytes());
        central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&local_off.to_le_bytes());
        central.extend_from_slice(e.name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

const TEXT_MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.demo"
    android:versionCode="7"
    android:versionName="1.2.3">
  <application android:label="Demo"/>
</manifest>
"#;

fn build_apk(manifest: &[u8], dex_entries: &[(&str, &[u8])], dex_method: u16) -> Vec<u8> {
    let mut entries: Vec<ZipEntry<'_>> = Vec::new();
    entries.push(ZipEntry {
        name: "AndroidManifest.xml",
        plain: manifest,
        method: 0,
    });
    // A nested dex-looking name must not be picked up as a root DEX entry.
    entries.push(ZipEntry {
        name: "assets/classes9.dex",
        plain: b"not a dex",
        method: 0,
    });
    for &(name, data) in dex_entries {
        entries.push(ZipEntry {
            name,
            plain: data,
            method: dex_method,
        });
    }
    build_zip(&entries)
}

fn push_attr(out: &mut Vec<u8>, ns: u32, name: u32, raw: u32, dtype: u8, data: u32) {
    push_u32(out, ns);
    push_u32(out, name);
    push_u32(out, raw);
    push_u16(out, 8); // typedValue.size
    out.push(0); // res0
    out.push(dtype);
    push_u32(out, data);
}

/// Minimal binary AXML manifest with a UTF-8 string pool and one
/// `<manifest package="..." android:versionCode="9"
/// android:versionName="2.0">` start element.
fn binary_axml_manifest() -> Vec<u8> {
    let strings = [
        "manifest",
        "package",
        "com.example.axml",
        "versionCode",
        "versionName",
        "http://schemas.android.com/apk/res/android",
        "9",
        "2.0",
    ];
    let header_size = 28usize;
    let strings_start = header_size + strings.len() * 4;
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in strings {
        offsets.push(pool_data.len() as u32);
        pool_data.push(s.chars().count() as u8); // UTF-16 length
        pool_data.push(s.len() as u8); // UTF-8 byte length
        pool_data.extend_from_slice(s.as_bytes());
        pool_data.push(0);
    }
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }
    let pool_size = strings_start + pool_data.len();
    let mut pool = Vec::new();
    push_u16(&mut pool, 0x0001); // RES_STRING_POOL_TYPE
    push_u16(&mut pool, header_size as u16);
    push_u32(&mut pool, pool_size as u32);
    push_u32(&mut pool, strings.len() as u32);
    push_u32(&mut pool, 0); // style count
    push_u32(&mut pool, 0x100); // UTF-8 flag
    push_u32(&mut pool, strings_start as u32);
    push_u32(&mut pool, 0); // styles start
    for off in offsets {
        push_u32(&mut pool, off);
    }
    pool.extend_from_slice(&pool_data);

    let attr_start = 20u16;
    let attr_size = 20u16;
    let attr_count = 3u16;
    let elem_size = 36u32 + u32::from(attr_count) * u32::from(attr_size);
    let mut elem = Vec::new();
    push_u16(&mut elem, 0x0102); // RES_XML_START_ELEMENT_TYPE
    push_u16(&mut elem, 36);
    push_u32(&mut elem, elem_size);
    push_u32(&mut elem, 1); // line number
    push_u32(&mut elem, u32::MAX); // comment
    push_u32(&mut elem, u32::MAX); // namespace
    push_u32(&mut elem, 0); // element name "manifest"
    push_u16(&mut elem, attr_start);
    push_u16(&mut elem, attr_size);
    push_u16(&mut elem, attr_count);
    push_u16(&mut elem, 0); // idIndex
    push_u16(&mut elem, 0); // classIndex
    push_u16(&mut elem, 0); // styleIndex
    // package typed string -> pool[2]
    push_attr(&mut elem, u32::MAX, 1, u32::MAX, 0x03, 2);
    // android:versionCode int dec = 9 (namespace pool[5])
    push_attr(&mut elem, 5, 3, u32::MAX, 0x10, 9);
    // android:versionName typed string -> pool[7]
    push_attr(&mut elem, 5, 4, u32::MAX, 0x03, 7);

    let root_size = 8 + pool.len() + elem.len();
    let mut root = Vec::new();
    push_u16(&mut root, 0x0003); // RES_XML_TYPE
    push_u16(&mut root, 8);
    push_u32(&mut root, root_size as u32);
    root.extend_from_slice(&pool);
    root.extend_from_slice(&elem);
    root
}

#[test]
fn apk_registered_detected_and_loads_multidex_and_text_manifest() {
    assert!(formats::loaders().iter().any(|l| l.id() == "apk"));
    assert!(formats::format_ids().contains(&"apk"));
    let order: Vec<&str> = formats::loaders().iter().map(|l| l.id()).collect();
    let apk_pos = order.iter().position(|&id| id == "apk").unwrap();
    let java_pos = order.iter().position(|&id| id == "java").unwrap();
    assert!(
        apk_pos < java_pos,
        "APK must precede Java ZIP detection: {order:?}"
    );

    let dex1 = build_dex();
    let dex2 = build_dex_named("Other", "work", "Second");
    let apk = build_apk(
        TEXT_MANIFEST.as_bytes(),
        &[("classes2.dex", &dex2.bytes), ("classes.dex", &dex1.bytes)],
        0,
    );
    assert!(ApkLoader.detect(&apk));
    assert!(
        formats::loaders()
            .iter()
            .any(|l| l.detect(&apk) && l.id() == "apk")
    );
    assert!(!ApkLoader.detect(&dex1.bytes));
    assert!(!ApkLoader.detect(b"not a zip"));

    let db = formats::load(&apk, Some(PathBuf::from("demo.apk"))).unwrap();
    assert_eq!(db.format, "apk");
    assert_eq!(db.isa, "dalvik");
    assert_eq!(db.arch, "Dalvik");
    assert_eq!(db.title, "demo.apk");

    let seg_names: Vec<&str> = db.segments.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(seg_names, ["classes.dex:DEX", "classes2.dex:DEX"]);
    assert_eq!(db.segments[0].addr, 0);
    assert_eq!(db.segments[0].data, dex1.bytes);
    assert_eq!(db.segments[1].addr, DEX_ADDR_STRIDE);
    assert_eq!(db.segments[1].data, dex2.bytes);
    assert!(db.segments.iter().all(|s| s.executable));
    assert!(db.segments.iter().all(|s| s.file_offset > 0));

    assert_eq!(db.functions.len(), 2);
    let first = db
        .functions
        .iter()
        .find(|f| f.name == "Test.main(java.lang.String[])")
        .expect("classes.dex method present");
    assert_eq!(first.addr, u64::from(dex1.insns_off));
    let mnemonics: Vec<&str> = first
        .instructions
        .iter()
        .map(|i| i.mnemonic.as_str())
        .collect();
    assert_eq!(mnemonics, ["const/16", "const-string", "return-void"]);
    assert_eq!(
        first.instructions[1].comment.as_deref(),
        Some("; \"Hello\"")
    );

    let second = db
        .functions
        .iter()
        .find(|f| f.name == "Other.work(java.lang.String[])")
        .expect("classes2.dex method present");
    assert_eq!(second.addr, DEX_ADDR_STRIDE + u64::from(dex2.insns_off));
    assert_eq!(
        second.instructions[1].comment.as_deref(),
        Some("; \"Second\"")
    );

    assert!(
        db.strings
            .iter()
            .any(|s| s.text == "Hello" && s.addr == u64::from(dex1.hello_off))
    );
    assert!(
        db.strings.iter().any(|s| {
            s.text == "Second" && s.addr == DEX_ADDR_STRIDE + u64::from(dex2.hello_off)
        })
    );

    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("[APK] manifest: text XML"), "{msgs}");
    assert!(msgs.contains("package=com.example.demo"), "{msgs}");
    assert!(msgs.contains("versionCode=7"), "{msgs}");
    assert!(msgs.contains("versionName=1.2.3"), "{msgs}");
    assert!(msgs.contains("[APK] manifest strings:"), "{msgs}");
    assert!(msgs.contains("Demo"), "{msgs}");
    assert!(
        msgs.contains("[APK:classes.dex] [DEX] version 035, 1 classes, 1 methods, 8 strings"),
        "{msgs}"
    );
    assert!(
        msgs.contains("[APK:classes2.dex] [DEX] version 035, 1 classes, 1 methods, 8 strings"),
        "{msgs}"
    );
    assert!(!msgs.contains("classes9.dex"), "{msgs}");
    assert!(msgs.contains("2/2 DEX"), "{msgs}");

    let forced = formats::load_with(&apk, None, None, Some("apk")).unwrap();
    assert_eq!(forced.format, "apk");
    assert_eq!(forced.functions.len(), 2);
}

#[test]
fn apk_deflated_dex_and_binary_axml_manifest() {
    let dex = build_dex();
    let apk = build_apk(&binary_axml_manifest(), &[("classes.dex", &dex.bytes)], 8);
    assert!(ApkLoader.detect(&apk));
    let db = formats::load(&apk, Some(PathBuf::from("axml.apk"))).unwrap();
    assert_eq!(db.format, "apk");
    assert_eq!(db.functions.len(), 1);
    assert_eq!(db.functions[0].name, "Test.main(java.lang.String[])");
    assert_eq!(db.functions[0].addr, u64::from(dex.insns_off));
    assert_eq!(db.segments[0].name, "classes.dex:DEX");
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("[APK] manifest: binary AXML"), "{msgs}");
    assert!(msgs.contains("package=com.example.axml"), "{msgs}");
    assert!(msgs.contains("versionCode=9"), "{msgs}");
    assert!(msgs.contains("versionName=2.0"), "{msgs}");
    assert!(msgs.contains("[APK] manifest strings:"), "{msgs}");
    assert!(msgs.contains("\"manifest\""), "{msgs}");
    assert!(!msgs.contains("not extracted"), "{msgs}");
}

#[test]
fn non_apk_zips_are_not_misdetected() {
    let plain_zip = build_zip(&[
        ZipEntry {
            name: "hello.txt",
            plain: b"hello",
            method: 0,
        },
        ZipEntry {
            name: "assets/classes.dex",
            plain: &build_dex().bytes,
            method: 0,
        },
    ]);
    assert!(!ApkLoader.detect(&plain_zip));
    let db = formats::load(&plain_zip, Some(PathBuf::from("plain.zip"))).unwrap();
    assert_ne!(db.format, "apk");

    let manifest_only = build_zip(&[ZipEntry {
        name: "AndroidManifest.xml",
        plain: b"<manifest package=\"com.only.manifest\"/>",
        method: 0,
    }]);
    assert!(ApkLoader.detect(&manifest_only));
    let db = formats::load(&manifest_only, None).unwrap();
    assert_eq!(db.format, "apk");
    assert!(db.functions.is_empty());
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("com.only.manifest"))
    );

    // Extension dispatch: a valid ZIP with an .apk name loads as APK even
    // without manifest/dex entries; the same bytes named .zip do not.
    let empty_style_zip = build_zip(&[ZipEntry {
        name: "res/raw/data.bin",
        plain: b"data",
        method: 0,
    }]);
    assert!(!ApkLoader.detect(&empty_style_zip));
    let with_zip = formats::load(&empty_style_zip, Some(PathBuf::from("data.zip"))).unwrap();
    assert_ne!(with_zip.format, "apk");
    let with_apk = formats::load(&empty_style_zip, Some(PathBuf::from("DATA.APK"))).unwrap();
    assert_eq!(with_apk.format, "apk");
}

#[test]
fn apk_hostile_truncated_and_corrupt_zip_never_panics() {
    let dex = build_dex();
    let apk = build_apk(TEXT_MANIFEST.as_bytes(), &[("classes.dex", &dex.bytes)], 0);
    for len in 0..apk.len() {
        let bytes = &apk[..len];
        let _ = ApkLoader.detect(bytes);
        let result = catch_unwind(AssertUnwindSafe(|| {
            formats::load(bytes, Some(PathBuf::from("truncated.apk")))
        }));
        assert!(result.is_ok(), "APK loader panicked on truncation at {len}");
    }

    // Deterministic single-byte corruptions across the archive.
    for i in (0..apk.len()).step_by(3) {
        let mut bad = apk.clone();
        bad[i] ^= 0x5A;
        let _ = ApkLoader.detect(&bad);
        let result = catch_unwind(AssertUnwindSafe(|| {
            formats::load(&bad, Some(PathBuf::from("corrupt.apk")))
        }));
        assert!(result.is_ok(), "APK loader panicked on mutation at {i}");
    }

    // Hostile uncompressed size in the central directory for classes.dex:
    // rejected by the cap without allocating.
    let cd = apk
        .windows(4)
        .position(|w| w == b"PK\x01\x02")
        .expect("central directory");
    let mut dex_cd = None;
    let mut p = cd;
    while p + 46 <= apk.len() && &apk[p..p + 4] == b"PK\x01\x02" {
        let name_len = u16::from_le_bytes(apk[p + 28..p + 30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(apk[p + 30..p + 32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(apk[p + 32..p + 34].try_into().unwrap()) as usize;
        let name = &apk[p + 46..p + 46 + name_len];
        if name == b"classes.dex" {
            dex_cd = Some(p);
            break;
        }
        p += 46 + name_len + extra_len + comment_len;
    }
    let dex_cd = dex_cd.expect("classes.dex central entry");
    let mut huge = apk.clone();
    huge[dex_cd + 24..dex_cd + 28].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    let db = formats::load(&huge, Some(PathBuf::from("huge.apk"))).unwrap();
    assert!(db.functions.is_empty());
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("declared size"), "{msgs}");
    assert!(msgs.contains("classes.dex"), "{msgs}");

    // Bad CRC in the central directory is reported, not silently loaded.
    let mut bad_crc = apk.clone();
    bad_crc[dex_cd + 16..dex_cd + 20].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let db = formats::load(&bad_crc, Some(PathBuf::from("crc.apk"))).unwrap();
    assert!(db.functions.is_empty());
    let msgs = db.load_messages.join("\n");
    assert!(msgs.contains("CRC-32 mismatch"), "{msgs}");
}
