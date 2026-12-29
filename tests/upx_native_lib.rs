//! Native UPX unpacker tests: NRV2B/NRV2D/NRV2E decompressor
//! vectors and end-to-end loads of real UPX-packed ELF/PE images
//! through `formats::load`.
//!
//! The embedded vectors were produced by compressing a fixed
//! 889-byte plaintext (literals, short/long matches, zero runs)
//! with the UCL 1.03 NRV compressors (`ucl_nrv2b_99_compress` etc.
//! with `bb_size = 32`, the same compressor code UPX embeds via
//! `compress_ucl.cpp`) and verified to round-trip through UCL's
//! own safe LE32 decompressors before being embedded.
//!
//! The end-to-end tests compile the sample below with gcc /
//! MinGW, pack a copy with the real `upx` binary (`--no-lzma`,
//! i.e. NRV on this host's UPX 5.3.1), and load the packed file
//! through the library. They skip gracefully (early return with
//! an eprintln, like tests/upx_detect.rs) when gcc, the MinGW
//! compiler, or a `upx` binary (PATH or /tmp/opencode/upxbin/upx)
//! is unavailable. An LZMA-packed PE is also exercised: it must
//! load through `try_unpack` (native LZMA via
//! `crate::unpackers::lzma` when present, otherwise the
//! system-`upx` fallback).

mod common;
use common::hex_decode;

use decompilation_craft::formats;
use decompilation_craft::unpackers::upx::{
    decompress_block, decompress_nrv2b, decompress_nrv2d, decompress_nrv2e, try_unpack,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PLAIN_HEX: &str = concat!(
    "68656c6c6fdc776f726c6404555058206574686520717569636b2062726f776e20666f7820aa30313233343536373839",
    "1f61616161616161616161616161616161ad00000000000068656c6c6f1d776f726c645a55505820da74686520717569",
    "636b2062726f776e20666f7820e530313233343536373839ac616161616161616161616161616161611b000000000000",
    "68656c6c6f1e776f726c645f555058201374686520717569636b2062726f776e20666f78207030313233343536373839",
    "79616161616161616161616161616161616c00000000000068656c6c6ffd776f726c641055505820ff74686520717569",
    "636b2062726f776e20666f78201930313233343536373839af6161616161616161616161616161616160000000000000",
    "68656c6c6f1d776f726c640455505820ac00000000000000000000000000000000000000000000000000000000000000",
    "00000000000000000074686520717569636b2062726f776e20666f7820b4303132333435363738391d61616161616161",
    "6161616161616161610200000000000068656c6c6f2b776f726c6446555058207874686520717569636b2062726f776e",
    "20666f782073303132333435363738393a61616161616161616161616161616161f200000000000068656c6c6fdf776f",
    "726c645f55505820ae74686520717569636b2062726f776e20666f7820b7303132333435363738390861616161616161",
    "6161616161616161615900000000000068656c6c6fd1776f726c64ee555058203974686520717569636b2062726f776e",
    "20666f78201030313233343536373839cb616161616161616161616161616161614800000000000068656c6c6f95776f",
    "726c64b555505820cc74686520717569636b2062726f776e20666f782089303132333435363738392961616161616161",
    "616161616161616161110000000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000068656c6c6fff776f726c640655505820b674686520717569636b2062726f776e20666f7820623031",
    "32333435363738392e61616161616161616161616161616161df00000000000068656c6c6f3c776f726c64f955505820",
    "3574686520717569636b2062726f776e20666f7820fd303132333435363738394b616161616161616161616161616161",
    "619400000000000068656c6c6f28776f726c64ca5550582009"
);
const NRV2B_HEX: &str = concat!(
    "ffdbffff68656c6c6fdc776f726c64045550582065741120717569636b20627221fbffff6f776e20666f7820aa303132",
    "333435363738391f61009e91b1c8ad00471d5ada482e3940e5ac794606e41b1e5f1323b9e4007079e41919906cfd10ff",
    "8ee4920319af60023b42cad71fac000072c901166fb41d33322047022b46c92507d87847733a5dc2801cf2df47ae915c",
    "728047b708f28c0cc859d1ee394772c90110cb48c833322095b5cc1ec92507892911008c8c25c2006fff0672c901f2b6",
    "622e33326047df473cf9c92507c835fd4bcfc8801c9428ca090000000000800400ff"
);
const NRV2D_HEX: &str = concat!(
    "ffdfffff68656c6c6fdc776f726c64045550582065742320717569636b2062726f87f6ffff776e20666f7820aa303132",
    "333435363738391f6101ad00f28ccc228f1d5ada4772c901e5ac1bc83332201e5f131cc9250770796c20cfc880fd10ff",
    "7024971c19af6008768654af3fac0001924b0e58dfb41d9e910139022b4678915c72c08f733ad8350cc8f2df8fae8f39",
    "924b0eb70859409e9101d1ee39e4482e3910cb480079460695b5ccd823b9e4892911000179466689dfff06b623b9e400",
    "622ec83332b0df8f3cf9351cc92507fd4b9409cfc88028ca092a499224ff"
);
const NRV2E_HEX: &str = concat!(
    "ffdbffff68656c6c6fdc776f726c64045550582065742220717569636b2062726f2ff6ffff776e20666f7820aa303132",
    "333435363738391f6101ad0048e5f22d8f1d5ada0cc92403e5ac1b80542e971e5f13c9904c3270796c0348e572fd10ff",
    "19140cc924af60af6c01fb613fac0001df0cc92403b41d0280552e972b46788f92219964733af232c0a6e1df8fae8fb7",
    "72c9904c0859d1240348e5ee39102e970cc9cb4895b54c328054cc8929be41ec90110001dfff6400a95c06b662cbb521",
    "992edf8f3c930c2095f935fd4bb95c32249428ca24499250090000a092ff"
);

fn plain() -> Vec<u8> {
    hex_decode(PLAIN_HEX)
}

#[test]
fn nrv2b_vector_roundtrip() {
    let p = plain();
    let c = hex_decode(NRV2B_HEX);
    assert_eq!(decompress_nrv2b(&c, p.len()).expect("nrv2b"), p);
    assert_eq!(
        decompress_block(2, &c, p.len()).expect("nrv2b via method 2"),
        p
    );
}

#[test]
fn nrv2d_vector_roundtrip() {
    let p = plain();
    let c = hex_decode(NRV2D_HEX);
    assert_eq!(decompress_nrv2d(&c, p.len()).expect("nrv2d"), p);
    assert_eq!(
        decompress_block(5, &c, p.len()).expect("nrv2d via method 5"),
        p
    );
}

#[test]
fn nrv2e_vector_roundtrip() {
    let p = plain();
    let c = hex_decode(NRV2E_HEX);
    assert_eq!(decompress_nrv2e(&c, p.len()).expect("nrv2e"), p);
    assert_eq!(
        decompress_block(8, &c, p.len()).expect("nrv2e via method 8"),
        p
    );
}

#[test]
fn nrv_truncated_and_malformed_inputs_err() {
    let p = plain();
    for (name, c) in [
        ("nrv2b", hex_decode(NRV2B_HEX)),
        ("nrv2d", hex_decode(NRV2D_HEX)),
        ("nrv2e", hex_decode(NRV2E_HEX)),
    ] {
        assert!(
            decompress_block(2, &c[..c.len() / 2], p.len()).is_err(),
            "{name} truncated stream must Err"
        );
        assert!(
            decompress_block(2, &[], p.len()).is_err(),
            "{name} empty stream must Err"
        );
        assert!(
            decompress_block(2, &c, p.len() - 1).is_err(),
            "{name} short expected_len must Err"
        );
        assert!(
            decompress_block(2, &c, p.len() + 1).is_err(),
            "{name} long expected_len must Err"
        );
    }
    // Garbage must Err, not panic.
    assert!(decompress_nrv2b(&[0xff; 64], 1000).is_err());
    assert!(decompress_nrv2d(&[0x00; 64], 1000).is_err());
    assert!(decompress_nrv2e(&[0xaa; 64], 1000).is_err());
}

#[test]
fn lzma_method_invalid_properties_err() {
    // Method 14 is handled by the native LZMA decoder
    // (crate::unpackers::lzma via decompress_upx_lzma); a block
    // whose UPX property bytes are inconsistent must Err with an
    // "lzma block" message, not panic or produce garbage.
    let err = decompress_block(14, &[1, 2, 3, 4, 5], 100).expect_err("bad lzma props must Err");
    assert!(err.contains("lzma"), "error must say lzma: {err}");
    let err = decompress_block(99, &[1, 2, 3], 100).expect_err("unknown method must Err");
    assert!(err.contains("method"), "error must say method: {err}");
}

const SAMPLE_C: &str = r#"
#include <stdio.h>
#include <string.h>

int helper(const char *input, const char *expected)
{
    return strcmp(input, expected) == 0;
}

int check_license(const char *input, unsigned long len)
{
    static const char expected[] = "K7-9F2-QX41-8Z-22";
    if (!input || len != 17)
        return 0;
    return helper(input, expected);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        puts("Usage: ./sample <license-key>");
        return 1;
    }
    if (check_license(argv[1], strlen(argv[1]))) {
        puts("Access granted.");
        return 0;
    }
    puts("Access denied.");
    return 1;
}
"#;

fn spawns_ok(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn locate_upx() -> Option<PathBuf> {
    if spawns_ok("upx") {
        return Some(PathBuf::from("upx"));
    }
    let candidate = PathBuf::from("/tmp/opencode/upxbin/upx");
    if candidate.is_file() && spawns_ok(candidate.to_str().unwrap_or_default()) {
        return Some(candidate);
    }
    None
}

fn run_ok(program: &str, args: &[&str], what: &str) -> std::process::Output {
    let out = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("run {what}: {e}"));
    assert!(
        out.status.success(),
        "{what} failed ({:?})\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn compile_sample(dir: &Path, compiler: &str, out_name: &str) -> PathBuf {
    let source = dir.join("sample.c");
    fs::write(&source, SAMPLE_C).expect("write sample.c");
    let output = dir.join(out_name);
    run_ok(
        compiler,
        &[
            "-O0",
            "-g",
            "-o",
            output.to_str().unwrap(),
            source.to_str().unwrap(),
        ],
        compiler,
    );
    output
}

fn pack_copy(upx: &Path, original: &Path, dir: &Path, name: &str, args: &[&str]) -> PathBuf {
    let packed = dir.join(name);
    fs::copy(original, &packed).expect("copy for packing");
    let mut full: Vec<&str> = args.to_vec();
    full.push(packed.to_str().unwrap());
    run_ok(upx.to_str().unwrap(), &full, "upx pack");
    packed
}

fn load_db(path: &Path) -> decompilation_craft::model::Database {
    let bytes = fs::read(path).expect("read packed file");
    formats::load(&bytes, Some(path.to_path_buf())).expect("formats::load on packed file")
}

fn assert_upx_unpacked(db: &decompilation_craft::model::Database) {
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[UPX]") && m.to_lowercase().contains("unpacked")),
        "load must report UPX unpacking; messages: {:?}",
        db.load_messages
    );
}

#[test]
fn upx_packed_elf_loads_with_sample_functions() {
    // Pre-packed fixture from the session that produced the
    // vectors is used only if building fresh is impossible.
    let prepacked = PathBuf::from("/tmp/opencode/upxwork/sample_elf_packed");
    let (dir, packed_path, original_bytes): (Option<PathBuf>, PathBuf, Option<Vec<u8>>) =
        if spawns_ok("gcc") && locate_upx().is_some() {
            let dir = common::unique_temp_dir("elf");
            let upx = locate_upx().unwrap();
            let original = compile_sample(&dir, "gcc", "sample");
            let orig_bytes = fs::read(&original).expect("read compiled sample");
            let packed = pack_copy(&upx, &original, &dir, "sample_packed", &["--no-lzma"]);
            (Some(dir), packed, Some(orig_bytes))
        } else if prepacked.is_file() {
            (None, prepacked, None)
        } else {
            eprintln!("skipping ELF end-to-end: no gcc/upx and no pre-packed fixture");
            return;
        };
    let db = load_db(&packed_path);
    assert_eq!(db.format, "elf");
    assert_upx_unpacked(&db);
    let names: Vec<&str> = db.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(
        names.iter().any(|n| n.contains("main")),
        "unpacked ELF must contain main; functions: {names:?}"
    );
    assert!(
        names.iter().any(|n| n.contains("check_license")),
        "unpacked ELF must contain check_license; functions: {names:?}"
    );
    assert!(
        db.strings
            .iter()
            .any(|s| s.text.contains("K7-9F2-QX41-8Z-22")),
        "unpacked ELF must contain the licence string; strings: {:?}",
        db.strings.iter().take(20).collect::<Vec<_>>()
    );
    if let Some(orig) = original_bytes {
        let unpacked = try_unpack(&fs::read(&packed_path).unwrap(), None)
            .expect("native try_unpack on packed ELF");
        assert_eq!(unpacked, orig, "native ELF unpack must be byte-identical");
    }
    if let Some(d) = dir {
        let _ = fs::remove_dir_all(d);
    }
}

#[test]
fn upx_packed_pe_loads() {
    const MINGW: &str = "x86_64-w64-mingw32-gcc";
    let prepacked = PathBuf::from("/tmp/opencode/upxwork/sample_pe_packed.exe");
    let (dir, packed_path, original_path): (Option<PathBuf>, PathBuf, Option<PathBuf>) =
        if spawns_ok(MINGW) && locate_upx().is_some() {
            let dir = common::unique_temp_dir("pe");
            let upx = locate_upx().unwrap();
            let original = compile_sample(&dir, MINGW, "sample.exe");
            let packed = pack_copy(&upx, &original, &dir, "sample_packed.exe", &["--no-lzma"]);
            (Some(dir), packed, Some(original))
        } else if prepacked.is_file() {
            (None, prepacked, None)
        } else {
            eprintln!("skipping PE end-to-end: no mingw/upx and no pre-packed fixture");
            return;
        };
    let db = load_db(&packed_path);
    assert_eq!(db.format, "pe");
    assert_upx_unpacked(&db);
    assert_ne!(db.entry, 0, "unpacked PE entry must be non-zero");
    assert!(
        db.functions.iter().any(|f| f.addr == db.entry),
        "unpacked PE must contain the entry-point function"
    );
    assert!(
        db.functions.len() > 10,
        "unpacked PE function count {} must exceed 10",
        db.functions.len()
    );
    assert!(
        db.strings
            .iter()
            .any(|s| s.text.contains("K7-9F2-QX41-8Z-22")),
        "unpacked PE must contain the licence string"
    );
    if let Some(original) = original_path {
        let orig_db = load_db(&original);
        assert_eq!(db.entry, orig_db.entry, "PE entry must match the original");
    }
    let unpacked =
        try_unpack(&fs::read(&packed_path).unwrap(), None).expect("native try_unpack on packed PE");
    assert!(
        unpacked.starts_with(b"MZ"),
        "unpacked PE must start with MZ"
    );
    if let Some(d) = dir {
        let _ = fs::remove_dir_all(d);
    }
}

#[test]
fn upx_lzma_pe_unpacks() {
    const MINGW: &str = "x86_64-w64-mingw32-gcc";
    let upx_on_path = spawns_ok("upx");
    let known_local = PathBuf::from("/tmp/opencode/upxbin/upx").is_file();
    if !spawns_ok(MINGW) || !(upx_on_path || known_local) {
        eprintln!("skipping LZMA fallback: need mingw and a system upx");
        return;
    }
    let dir = common::unique_temp_dir("lzma");
    let original = compile_sample(&dir, MINGW, "sample.exe");
    let upx = if upx_on_path {
        PathBuf::from("upx")
    } else {
        PathBuf::from("/tmp/opencode/upxbin/upx")
    };
    let packed = pack_copy(&upx, &original, &dir, "sample_lzma.exe", &["--lzma"]);
    let bytes = fs::read(&packed).unwrap();
    // try_unpack must handle LZMA (natively or via system upx).
    let unpacked = try_unpack(&bytes, None).expect("lzma PE via native LZMA or system fallback");
    assert!(unpacked.starts_with(b"MZ"));
    let db = formats::load(&bytes, Some(packed.clone())).expect("load lzma-packed PE");
    assert_eq!(db.format, "pe");
    assert_upx_unpacked(&db);
    let _ = fs::remove_dir_all(&dir);
}
