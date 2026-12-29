//! Library test: a hand-built .NET single-file bundle loads through
//! `decompilation_craft::formats::load` as its inner entrypoint PE,
//! with every bundle entry listed in `Database::load_messages`.
//!
//! Format (dotnet/runtime `Microsoft.NET.HostModel.Bundle`): the
//! native apphost carries a 40-byte placeholder — an i64 manifest
//! offset (0 when unbundled) followed by the 32-byte signature
//! (`apphost/bundle_marker.c`) — embedded files follow the host image,
//! and the manifest at the patched offset is: major (`u32`), minor
//! (`u32`), file count (`i32`), bundle id (7-bit-length-prefixed
//! string), then for version 2+ the deps/runtimeconfig locations and
//! flags, then per entry: offset (`i64`), size (`i64`), compressed
//! size (`i64`, version 6+; 0 = stored), type (`u8`), relative path
//! (7-bit-length-prefixed string).
//!
//! Offsets into the synthetic PE follow the walk in
//! `src/formats/pe.rs` (same builder pattern as `tests/pe_imports_lib.rs`):
//! `e_lfanew` at `0x3C` (0x80 here), COFF at `pe + 4`, optional header
//! at `coff + 20`, section headers at `opt + SizeOfOptionalHeader`,
//! 40 bytes each (`VirtualSize +8`, `VirtualAddress +12`,
//! `SizeOfRawData +16`, `PointerToRawData +20`).

use decompilation_craft::formats;
use decompilation_craft::formats::dotnet::{BundleEntry, parse_bundle, parse_bundle_with_header};
use std::path::PathBuf;

/// The signature bytes from `bundle_marker.c` (SHA-256 of
/// ".net core bundle"), written out here independently of the
/// exported constant so the constant itself is pinned by the test
/// below.
const SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// `e_lfanew` value written at `0x3C`; the `PE\0\0` signature lives here.
const PE_OFF: usize = 0x80;
/// COFF header: `pe + 4` (20 bytes).
const COFF_OFF: usize = PE_OFF + 4;
/// Optional header: `coff + 20`.
const OPT_OFF: usize = COFF_OFF + 20;
/// PE32+ optional header size with 16 directories: 112 + 16 * 8.
const OPT_SIZE: u16 = 240;
/// First (only) section header: `opt + OPT_SIZE`.
const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x100;
/// File offset of section raw data; the synthetic apphost body is
/// headers up to here plus the single `.rdata` section.
const HOST_LEN: usize = (SECTION_RAW_PTR + SECTION_SIZE) as usize;
/// Bundle placeholder (offset qword + signature) inside `.rdata` raw
/// data, 16 bytes into the section.
const PLACEHOLDER_OFF: usize = SECTION_RAW_PTR as usize + 0x10;

fn put(b: &mut [u8], off: usize, bytes: &[u8]) {
    let end = off
        .checked_add(bytes.len())
        .expect("builder write overflows usize");
    b.get_mut(off..end)
        .expect("builder write out of bounds")
        .copy_from_slice(bytes);
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    put(b, off, &v.to_le_bytes());
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    put(b, off, &v.to_le_bytes());
}

fn put_u64(b: &mut [u8], off: usize, v: u64) {
    put(b, off, &v.to_le_bytes());
}

/// Minimal PE32+ with one `.rdata` section and no directories set
/// (no CLR header, no imports): neither a .NET assembly nor anything
/// but a plain `pe` load. Used for both the apphost shell and the
/// inner entrypoint assembly.
fn minimal_pe() -> Vec<u8> {
    let mut b = vec![0u8; HOST_LEN];

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF header at `coff`: machine, section count, optional-header size.
    put_u16(&mut b, COFF_OFF, 0x8664); // AMD64
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);

    // Optional header (PE32+) at `opt`; all data directories zero.
    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes

    // Section header at `opt + OPT_SIZE`: `.rdata`, read-only data.
    put(&mut b, SEC_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040); // initialized data | read

    b
}

/// A `.NET BinaryWriter` string: 7-bit-encoded byte length, then bytes.
fn bundle_string(out: &mut Vec<u8>, s: &str) {
    let mut v = s.len() as u32;
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(s.as_bytes());
}

fn bundle_entry(
    out: &mut Vec<u8>,
    offset: u64,
    size: u64,
    compressed_size: u64,
    file_type: u8,
    path: &str,
) {
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&compressed_size.to_le_bytes()); // version 6+
    out.push(file_type);
    bundle_string(out, path);
}

/// Layout of the synthetic bundle built by [`bundle_bytes`].
struct Layout {
    /// File offset of the `MyApp.dll` entrypoint content.
    dll_offset: u64,
    /// File offset and size of the runtimeconfig entry content.
    runtimeconfig: (u64, u64),
    /// File offset of the bundle manifest (patched placeholder value).
    header_offset: u64,
}

/// A version-6 bundle: apphost shell, stored `MyApp.dll` (a minimal
/// PE), stored `MyApp.runtimeconfig.json`, and a DEFLATE-compressed
/// `Lib.dll` entry (filler bytes; listed only, never inflated), then
/// the manifest. The placeholder qword at `PLACEHOLDER_OFF` is patched
/// with the manifest offset, as the bundler does.
fn bundle_bytes() -> (Vec<u8>, Layout) {
    let inner = minimal_pe();
    let runtimeconfig: &[u8] = b"{}\n";
    const COMPRESSED_LEN: u64 = 123;
    const COMPRESSED_SIZE: u64 = 9999;

    let dll_offset = HOST_LEN as u64;
    let runtimeconfig_offset = dll_offset + inner.len() as u64;
    let lib_offset = runtimeconfig_offset + runtimeconfig.len() as u64;
    let header_offset = lib_offset + COMPRESSED_LEN;

    // Manifest: header (v6: id, v2 locations, flags), then entries.
    let mut manifest: Vec<u8> = Vec::new();
    manifest.extend_from_slice(&6u32.to_le_bytes()); // major version
    manifest.extend_from_slice(&0u32.to_le_bytes()); // minor version
    manifest.extend_from_slice(&3i32.to_le_bytes()); // embedded files
    bundle_string(&mut manifest, "testbundle12");
    manifest.extend_from_slice(&0i64.to_le_bytes()); // deps.json offset: none
    manifest.extend_from_slice(&0i64.to_le_bytes()); // deps.json size
    manifest.extend_from_slice(&runtimeconfig_offset.to_le_bytes());
    manifest.extend_from_slice(&(runtimeconfig.len() as u64).to_le_bytes());
    manifest.extend_from_slice(&0u64.to_le_bytes()); // flags
    bundle_entry(
        &mut manifest,
        dll_offset,
        inner.len() as u64,
        0,
        1, // Assembly
        "MyApp.dll",
    );
    bundle_entry(
        &mut manifest,
        lib_offset,
        COMPRESSED_SIZE,
        COMPRESSED_LEN,
        1, // Assembly (deflate-compressed in v6)
        "Lib.dll",
    );
    bundle_entry(
        &mut manifest,
        runtimeconfig_offset,
        runtimeconfig.len() as u64,
        0,
        4, // RuntimeConfigJson
        "MyApp.runtimeconfig.json",
    );

    // Host shell + embedded files + manifest, then patch the placeholder.
    let mut b = minimal_pe();
    b.extend_from_slice(&inner);
    b.extend_from_slice(runtimeconfig);
    b.resize(lib_offset as usize + COMPRESSED_LEN as usize, 0xAB);
    b.extend_from_slice(&manifest);
    put_u64(&mut b, PLACEHOLDER_OFF, header_offset);
    put(&mut b, PLACEHOLDER_OFF + 8, &SIGNATURE);

    (
        b,
        Layout {
            dll_offset,
            runtimeconfig: (runtimeconfig_offset, runtimeconfig.len() as u64),
            header_offset,
        },
    )
}

#[test]
fn exported_signature_matches_runtime_constant() {
    assert_eq!(
        decompilation_craft::formats::dotnet::BUNDLE_SIGNATURE,
        SIGNATURE
    );
}

#[test]
fn bundle_manifest_lists_entries() {
    let (bytes, layout) = bundle_bytes();

    let (header, entries) =
        parse_bundle_with_header(&bytes).expect("synthetic bundle manifest should parse");
    assert_eq!(header.major_version, 6);
    assert_eq!(header.minor_version, 0);
    assert_eq!(header.bundle_id, "testbundle12");
    assert_eq!(header.deps_json, None);
    assert_eq!(header.runtimeconfig_json, Some(layout.runtimeconfig));
    assert_eq!(header.header_offset, layout.header_offset);

    let listed = parse_bundle(&bytes).expect("parse_bundle agrees with the header parse");
    assert_eq!(listed, entries);

    assert_eq!(entries.len(), 3);
    let dll: &BundleEntry = &entries[0];
    assert_eq!(dll.relative_path, "MyApp.dll");
    assert_eq!(dll.file_type, 1);
    assert_eq!(dll.type_name(), "Assembly");
    assert_eq!(dll.offset, layout.dll_offset);
    assert_eq!(dll.size, HOST_LEN as u64);
    assert_eq!(dll.compressed_size, 0);
    assert!(!dll.is_compressed());

    let lib: &BundleEntry = &entries[1];
    assert_eq!(lib.relative_path, "Lib.dll");
    assert_eq!(lib.size, 9999);
    assert_eq!(lib.compressed_size, 123);
    assert!(lib.is_compressed());
    assert_eq!(lib.stored_len(), 123);

    let config: &BundleEntry = &entries[2];
    assert_eq!(config.relative_path, "MyApp.runtimeconfig.json");
    assert_eq!(config.file_type, 4);
    assert_eq!(config.type_name(), "RuntimeConfigJson");
    assert_eq!(config.offset, layout.runtimeconfig.0);
    assert_eq!(config.size, layout.runtimeconfig.1);
}

#[test]
fn bundle_apphost_loads_inner_pe_and_lists_entries() {
    let (bytes, _layout) = bundle_bytes();

    let db = formats::load(&bytes, Some(PathBuf::from("MyApp.exe")))
        .expect("synthetic single-file bundle should load");
    // The entrypoint assembly is the inner minimal PE, loaded through
    // the shared pipeline rather than the apphost shell.
    assert_eq!(db.format, "pe");
    let joined = db.load_messages.join("\n");
    assert!(
        joined.contains("[dotnet-bundle] .NET single-file bundle v6.0"),
        "bundle header line missing from load messages: {joined}"
    );
    assert!(
        joined.contains("MyApp.dll"),
        "entrypoint not listed: {joined}"
    );
    assert!(
        joined.contains("Lib.dll"),
        "compressed entry not listed: {joined}"
    );
    assert!(
        joined.contains("entrypoint assembly 'MyApp.dll'"),
        "entrypoint line missing: {joined}"
    );
    assert!(
        joined.contains("MyApp.runtimeconfig.json"),
        "runtimeconfig entry not listed: {joined}"
    );
}

#[test]
fn unbundled_placeholder_and_truncation_are_not_bundles() {
    let (mut bytes, _layout) = bundle_bytes();

    // Zeroed placeholder offset qword: a plain (unbundled) apphost.
    put_u64(&mut bytes, PLACEHOLDER_OFF, 0);
    assert!(
        parse_bundle(&bytes).is_err(),
        "offset-0 placeholder must not parse"
    );

    // Manifest cut off: the header offset now points past the end.
    let (bytes, layout) = bundle_bytes();
    let cut = &bytes[..layout.header_offset as usize];
    assert!(
        parse_bundle(cut).is_err(),
        "truncated manifest must not parse"
    );
}

#[test]
fn compressed_entrypoint_is_inflated_and_loaded() {
    // Raw DEFLATE stored block (BFINAL=1, BTYPE=00): header byte 0x01,
    // byte-align, LEN/NLEN, then the inner PE verbatim.
    let inner = minimal_pe();
    let len = inner.len() as u16;
    let mut stored: Vec<u8> = vec![0x01];
    stored.extend_from_slice(&len.to_le_bytes());
    stored.extend_from_slice(&(!len).to_le_bytes());
    stored.extend_from_slice(&inner);
    let runtimeconfig: &[u8] = b"{}\n";

    let dll_offset = HOST_LEN as u64;
    let runtimeconfig_offset = dll_offset + stored.len() as u64;
    let header_offset = runtimeconfig_offset + runtimeconfig.len() as u64;

    let mut manifest: Vec<u8> = Vec::new();
    manifest.extend_from_slice(&6u32.to_le_bytes());
    manifest.extend_from_slice(&0u32.to_le_bytes());
    manifest.extend_from_slice(&2i32.to_le_bytes());
    bundle_string(&mut manifest, "testbundle12");
    manifest.extend_from_slice(&0i64.to_le_bytes()); // deps.json: none
    manifest.extend_from_slice(&0i64.to_le_bytes());
    manifest.extend_from_slice(&runtimeconfig_offset.to_le_bytes());
    manifest.extend_from_slice(&(runtimeconfig.len() as u64).to_le_bytes());
    manifest.extend_from_slice(&0u64.to_le_bytes()); // flags
    bundle_entry(
        &mut manifest,
        dll_offset,
        inner.len() as u64,
        stored.len() as u64,
        1, // Assembly, DEFLATE-compressed
        "MyApp.dll",
    );
    bundle_entry(
        &mut manifest,
        runtimeconfig_offset,
        runtimeconfig.len() as u64,
        0,
        4, // RuntimeConfigJson
        "MyApp.runtimeconfig.json",
    );

    let mut b = minimal_pe();
    b.extend_from_slice(&stored);
    b.extend_from_slice(runtimeconfig);
    b.extend_from_slice(&manifest);
    put_u64(&mut b, PLACEHOLDER_OFF, header_offset);
    put(&mut b, PLACEHOLDER_OFF + 8, &SIGNATURE);

    let listed = parse_bundle(&b).expect("compressed-entrypoint manifest should parse");
    assert!(listed[0].is_compressed());

    let db = formats::load(&b, Some(PathBuf::from("MyApp.exe")))
        .expect("bundle with compressed entrypoint should load");
    assert_eq!(db.format, "pe");
    let joined = db.load_messages.join("\n");
    assert!(
        joined.contains("entrypoint assembly 'MyApp.dll'"),
        "entrypoint line missing: {joined}"
    );
    assert!(
        joined.contains("DEFLATE-compressed (") && joined.contains("bytes); inflated"),
        "inflated line missing: {joined}"
    );
}
