//! COFF CLI integration test: compile a tiny MinGW object file and
//! check that `--dump-pseudocode` succeeds and names `helper`. Skips
//! gracefully when `x86_64-w64-mingw32-gcc` is not installed.

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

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

const COMPILER: &str = "x86_64-w64-mingw32-gcc";

const SOURCE: &str = r#"
int helper(int a, int b) {
    return a + b;
}

int main(void) {
    return helper(20, 22);
}
"#;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// True if `name` can be spawned from PATH and exits successfully on
/// `--version`.
fn compiler_present(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn require_compiler() -> bool {
    if compiler_present(COMPILER) {
        return true;
    }
    eprintln!("skipping COFF CLI test: {COMPILER} not found");
    false
}

#[test]
fn mingw_coff_obj_dump_pseudocode_contains_helper() {
    if !require_compiler() {
        return;
    }

    let dir = common::unique_temp_dir("obj");
    let source_path = dir.join("helper.c");
    fs::write(&source_path, SOURCE).expect("write source");
    let obj = dir.join("helper.o");

    let compiled = Command::new(COMPILER)
        .args(["-O0", "-c"])
        .arg(&source_path)
        .arg("-o")
        .arg(&obj)
        .output()
        .expect("run compiler");
    assert!(
        compiled.status.success(),
        "{COMPILER} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compiled.status,
        stdout(&compiled),
        stderr(&compiled)
    );
    assert!(obj.exists(), "{COMPILER} did not produce {}", obj.display());

    let obj_path: &Path = &obj;
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", obj_path.to_str().expect("utf8 path")])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        obj.display(),
        out.status
    );
    assert!(s.contains("helper"), "stdout missing 'helper':\n{s}");
}
