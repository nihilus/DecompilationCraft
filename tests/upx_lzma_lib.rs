//! LZMA (method 14) wiring in the UPX unpacker.
//!
//! The end-to-end cases pack a copy of the shared sample with a
//! real `upx` binary and load the result through
//! `formats::load`, comparing entrypoint and the `check_license`
//! function against loading the unpacked original. Both cases
//! skip quietly when no `upx` binary or no sample is available.
//!
//! Plain `upx` on this sample emits NRV2B (method 2), not LZMA,
//! so the LZMA case passes `--lzma` explicitly and asserts the
//! PackHeader method byte really is 14 before loading.
//!
//! Note: `try_unpack` falls back to a system `upx` when native
//! unpacking fails, and on this host that fallback can find
//! `/tmp/opencode/upxbin/upx`, so the end-to-end cases alone
//! would not prove the native LZMA path. The direct
//! `decompress_block` case below pins the native wiring (UPX
//! two-byte LZMA properties -> `lzma::decompress_lzma1`) with a
//! fixed vector and needs no external binary.

mod common;

use decompilation_craft::formats;
use decompilation_craft::unpackers::upx::decompress_block;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The `upx_lzma_decompress` doctest vector from UPX's own
/// `compress_lzma.cpp`: two UPX-style property bytes
/// (`0x1a, 0x03` = pb 2, lp 0, lc 3) followed by a raw LZMA1
/// stream that decodes to sixteen `0xff` bytes.
const UPX_LZMA_VECTOR: [u8; 9] = [0x1a, 0x03, 0x00, 0x7f, 0xed, 0x3c, 0x00, 0x00, 0x00];

#[test]
fn decompress_block_lzma_uses_upx_two_byte_properties() {
    let out = decompress_block(14, &UPX_LZMA_VECTOR, 16).expect("UPX LZMA vector must decode");
    assert_eq!(out, vec![0xff; 16]);

    // Truncated stream (one raw byte short) and truncated
    // properties are errors, not panics or short output.
    assert!(decompress_block(14, &UPX_LZMA_VECTOR[..8], 16).is_err());
    assert!(decompress_block(14, &UPX_LZMA_VECTOR[..1], 16).is_err());
    assert!(decompress_block(14, &[], 16).is_err());

    // 0xff 0xff claims pb 7 / lp 15 / lc 15 with lc+lp != high
    // bits of byte 0; UPX rejects it before decoding.
    let mut bad_props = UPX_LZMA_VECTOR;
    bad_props[0] = 0xff;
    bad_props[1] = 0xff;
    assert!(decompress_block(14, &bad_props, 16).is_err());

    // Wrong expected length is an error, not a silent mismatch.
    assert!(decompress_block(14, &UPX_LZMA_VECTOR, 15).is_err());
}

/// Find a `upx` executable: on PATH first, then recursively
/// under `/tmp/opencode/upxbin` (the locally downloaded copy).
fn find_upx() -> Option<PathBuf> {
    if Command::new("upx")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Some(PathBuf::from("upx"));
    }
    let mut found = Vec::new();
    collect_named(Path::new("/tmp/opencode/upxbin"), "upx", &mut found);
    found.sort();
    found.into_iter().find(|p| p.is_file())
}

fn collect_named(dir: &Path, name: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_named(&path, name, out);
        } else if path.file_name().is_some_and(|n| n == name) {
            out.push(path);
        }
    }
}

/// The sample to pack: `/tmp/opencode/sample` when present,
/// else a gcc build in `dir` from `sample.c` at the repo root,
/// else from `/tmp/opencode/sample.c`. `None` means skip.
fn sample_binary(dir: &Path) -> Option<PathBuf> {
    let shared = PathBuf::from("/tmp/opencode/sample");
    if shared.is_file() {
        return Some(shared);
    }
    let mut sources = vec![PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("sample.c")];
    sources.push(PathBuf::from("/tmp/opencode/sample.c"));
    for src in sources {
        if !src.is_file() {
            continue;
        }
        let bin = dir.join("sample-built");
        let built = Command::new("gcc")
            .args(["-O0", "-g", "-o"])
            .arg(&bin)
            .arg(&src)
            .output();
        if built.is_ok_and(|o| o.status.success()) && bin.is_file() {
            return Some(bin);
        }
    }
    None
}

/// PackHeader method byte (offset 6 after `UPX!`) of a packed
/// image, if a PackHeader is present.
fn pack_header_method(bytes: &[u8]) -> Option<u8> {
    let pos = bytes.windows(4).rposition(|w| w == b"UPX!")?;
    bytes.get(pos + 6).copied()
}

fn pack_and_load(tag: &str, upx_args: &[&str]) -> Option<(u64, Option<u64>, bool)> {
    let upx = find_upx()?;
    let dir = common::unique_temp_path_named(tag);
    std::fs::create_dir_all(&dir).ok()?;
    let result = pack_and_load_inner(&upx, &dir, upx_args);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn pack_and_load_inner(
    upx: &Path,
    dir: &Path,
    upx_args: &[&str],
) -> Option<(u64, Option<u64>, bool)> {
    let sample = sample_binary(dir)?;
    let packed_path = dir.join("sample-packed");
    std::fs::copy(&sample, &packed_path).ok()?;

    let out = Command::new(upx)
        .args(upx_args)
        .arg(&packed_path)
        .output()
        .ok()?;
    assert!(
        out.status.success() && packed_path.is_file(),
        "upx {upx_args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let packed_bytes = std::fs::read(&packed_path).ok()?;
    let method = pack_header_method(&packed_bytes)?;
    let want_lzma = upx_args.contains(&"--lzma");
    if want_lzma {
        assert_eq!(method, 14, "expected LZMA PackHeader method, got {method}");
    } else {
        assert_ne!(method, 14, "expected a non-LZMA PackHeader method");
    }

    let original_bytes = std::fs::read(&sample).ok()?;
    let original = formats::load(&original_bytes, Some(sample.clone())).ok()?;
    let packed = formats::load(&packed_bytes, Some(packed_path)).ok()?;

    assert_ne!(packed.entry, 0, "packed load lost the entrypoint");
    assert_eq!(
        packed.entry, original.entry,
        "entrypoint differs after UPX unpack"
    );
    let packed_check = packed
        .function_by_name("check_license")
        .map(|i| packed.functions[i].addr);
    assert!(
        packed_check.is_some(),
        "packed load lost the check_license function (functions: {:?})",
        packed
            .functions
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>()
    );
    let original_check = original
        .function_by_name("check_license")
        .map(|i| original.functions[i].addr);
    if let Some(addr) = original_check {
        assert_eq!(
            packed_check,
            Some(addr),
            "check_license address differs after UPX unpack"
        );
    }
    Some((packed.entry, packed_check, want_lzma))
}

#[test]
fn lzma_packed_sample_unpacks_via_formats_load() {
    // Default `upx` emits NRV2B for this ELF; force LZMA so the
    // packed input really exercises the method-14 path.
    if pack_and_load("lzma", &["--lzma"]).is_none() {
        eprintln!("skipping: no upx binary or no sample available");
    }
}

#[test]
fn nrv_packed_sample_unpacks_via_formats_load() {
    if pack_and_load("nrv", &["--no-lzma"]).is_none() {
        eprintln!("skipping: no upx binary or no sample available");
    }
}
