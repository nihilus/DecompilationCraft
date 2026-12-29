//! Native UPX unpacking on a real PE: compile a MinGW hello-world
//! (`main` returns 42), pack copies with the `upx` packer (NRV via
//! `--no-lzma`, the default, and explicit `--lzma`), then load the
//! packed files through the library (`formats::load`) and assert they
//! unpack to the original: same entry point, the original's functions.
//!
//! Skips gracefully (early return, like `tests/upx_detect.rs`) when no
//! `upx` binary is found — neither on `PATH` nor at
//! `/tmp/opencode/upxbin/upx` — or when `x86_64-w64-mingw32-gcc` is not
//! installed, so the suite stays green on hosts without either tool.

mod common;

use decompilation_craft::formats;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const COMPILER: &str = "x86_64-w64-mingw32-gcc";

const HELLO_SOURCE: &str = "int main(void) { return 42; }\n";

/// True if `name` can be spawned and exits successfully on `--version`.
/// Probing by spawn (rather than `which`) keeps the test portable,
/// matching `tests/upx_detect.rs`.
fn spawns_ok(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Locate the `upx` packer: `upx` on `PATH`, else the known local
/// download at `/tmp/opencode/upxbin/upx`. `None` means skip.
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

fn compiler_present() -> bool {
    spawns_ok(COMPILER)
}

fn compile_hello(dir: &Path) -> PathBuf {
    let source_path = dir.join("hello.c");
    fs::write(&source_path, HELLO_SOURCE).expect("write hello.c");
    let output = dir.join("hello.exe");
    let compiled = Command::new(COMPILER)
        .arg("-O0")
        .arg("-o")
        .arg(&output)
        .arg(&source_path)
        .output()
        .expect("run compiler");
    assert!(
        compiled.status.success(),
        "{COMPILER} failed ({:?})\nstderr:\n{}",
        compiled.status,
        String::from_utf8_lossy(&compiled.stderr)
    );
    assert!(output.exists(), "{COMPILER} did not produce hello.exe");
    output
}

/// Pack a copy of `original` in `dir` under `packed_name` with the
/// given upx arguments; the original is never modified.
fn pack_copy(upx: &Path, original: &Path, dir: &Path, packed_name: &str, args: &[&str]) -> PathBuf {
    let packed = dir.join(packed_name);
    fs::copy(original, &packed).expect("copy exe for packing");
    let packed_out = Command::new(upx)
        .args(args)
        .arg(&packed)
        .output()
        .expect("run upx");
    assert!(
        packed_out.status.success(),
        "upx {args:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        packed_out.status,
        String::from_utf8_lossy(&packed_out.stdout),
        String::from_utf8_lossy(&packed_out.stderr)
    );
    packed
}

fn load_db(path: &Path) -> decompilation_craft::model::Database {
    let bytes = fs::read(path).expect("read test exe");
    formats::load(&bytes, Some(path.to_path_buf())).expect("formats::load")
}

/// Core assertion shared by every variant: the packed file must load
/// through the native unpacker (an `[UPX] ... unpacked` load message)
/// and come back identical in shape to the unpacked original — same
/// entry point, entry-point function present, function count > 10.
fn assert_packed_loads_like_original(original: &Path, packed: &Path) {
    let orig_db = load_db(original);
    let packed_db = load_db(packed);

    assert!(
        packed_db
            .load_messages
            .iter()
            .any(|m| m.contains("[UPX]") && m.to_lowercase().contains("unpacked")),
        "packed load must report the native [UPX] unpack; messages: {:?}",
        packed_db.load_messages
    );
    assert_ne!(orig_db.entry, 0, "original PE entry must be non-zero");
    assert_eq!(
        packed_db.entry, orig_db.entry,
        "unpacked entry {:#x} must equal original PE entry {:#x}",
        packed_db.entry, orig_db.entry
    );
    assert!(
        packed_db
            .functions
            .iter()
            .any(|f| f.addr == packed_db.entry),
        "unpacked database must contain the entry-point function"
    );
    assert!(
        packed_db.functions.len() > 10,
        "unpacked function count {} must exceed 10 (original: {})",
        packed_db.functions.len(),
        orig_db.functions.len()
    );
}

/// Shared setup: returns `(temp_dir, upx, original_exe)`, or `None`
/// after printing why the test is being skipped.
fn setup(variant: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
    let Some(upx) = locate_upx() else {
        eprintln!("skipping UPX PE test: no `upx` on PATH or at /tmp/opencode/upxbin/upx");
        return None;
    };
    if !compiler_present() {
        eprintln!("skipping UPX PE test: {COMPILER} not found");
        return None;
    }
    let dir = common::unique_temp_dir(variant);
    let original = compile_hello(&dir);
    Some((dir, upx, original))
}

#[test]
fn upx_nrv_packed_pe_loads_like_original() {
    let Some((dir, upx, original)) = setup("nrv") else {
        return;
    };
    let packed = pack_copy(&upx, &original, &dir, "hello_nrv.exe", &["--no-lzma"]);
    assert_packed_loads_like_original(&original, &packed);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upx_default_packed_pe_loads_like_original() {
    let Some((dir, upx, original)) = setup("default") else {
        return;
    };
    let packed = pack_copy(&upx, &original, &dir, "hello_default.exe", &[]);
    assert_packed_loads_like_original(&original, &packed);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upx_lzma_packed_pe_loads_like_original() {
    let Some((dir, upx, original)) = setup("lzma") else {
        return;
    };
    let packed = pack_copy(&upx, &original, &dir, "hello_lzma.exe", &["--lzma"]);
    assert_packed_loads_like_original(&original, &packed);
    let _ = fs::remove_dir_all(&dir);
}
