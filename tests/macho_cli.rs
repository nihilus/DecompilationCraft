//! Mach-O CLI integration test: cross-compile a tiny freestanding
//! C object for `x86_64-apple-darwin` with clang and check that
//! `--dump-pseudocode` succeeds and names `main` or `helper`.
//! Skips gracefully (early return) when clang is missing or cannot
//! compile for the darwin target (e.g. no Mach-O support / SDK).

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin_path() -> std::path::PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return std::path::PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return std::path::PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent() {
        if let Some(profile) = deps.parent() {
            return profile.join("decompilation-craft");
        }
    }
    exe
}

// Freestanding: no headers, so no macOS SDK/sysroot is needed.
const HELLO_SOURCE: &str = "\
int helper(int x) {
    return x + 1;
}

int main(void) {
    return helper(41);
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Try `clang --target=x86_64-apple-darwin -c hello.c -o hello.o` in
/// `dir`. Returns the object path on success, `None` (after logging
/// the reason) if clang is missing or the compile fails.
fn try_compile_macho(dir: &Path) -> Option<PathBuf> {
    let source_path = dir.join("hello.c");
    fs::write(&source_path, HELLO_SOURCE).expect("write source");
    let object_path = dir.join("hello.o");

    let compiled = match Command::new("clang")
        .arg("--target=x86_64-apple-darwin")
        .arg("-c")
        .arg(&source_path)
        .arg("-o")
        .arg(&object_path)
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            eprintln!("skipping Mach-O CLI test: cannot run clang: {e}");
            return None;
        }
    };
    if !compiled.status.success() {
        eprintln!(
            "skipping Mach-O CLI test: clang --target=x86_64-apple-darwin failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            compiled.status,
            stdout(&compiled),
            stderr(&compiled)
        );
        return None;
    }
    if !object_path.exists() {
        eprintln!(
            "skipping Mach-O CLI test: clang did not produce {}",
            object_path.display()
        );
        return None;
    }
    Some(object_path)
}

#[test]
fn clang_darwin_object_dump_pseudocode_contains_main_or_helper() {
    let dir = common::unique_temp_dir("object");
    let Some(object) = try_compile_macho(&dir) else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", object.to_str().expect("utf8 path")])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        object.display(),
        out.status
    );
    assert!(
        s.contains("main") || s.contains("_main") || s.contains("helper"),
        "stdout missing 'main', '_main' or 'helper':\n{s}"
    );
}
