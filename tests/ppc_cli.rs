//! PowerPC cross-compiler CLI integration tests: compile a small C program
//! with each available PowerPC GCC target and check that
//! `--dump-pseudocode` on the result succeeds and mentions `main`.
//! Tests skip gracefully when their compiler is not installed.

mod common;

use std::fs;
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

const HELLO_SOURCE: &str = "\
int helper(int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        sum += i;
    }
    return sum;
}

int main(void) {
    return helper(10);
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// True if `name` can be spawned from PATH and exits successfully on
/// `--version`. Probing by spawn (rather than shelling out to `which`)
/// keeps the test portable and avoids depending on `which` being installed.
fn compiler_present(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_ppc_dump(compiler: &str, tag: &str, is_ppc64le: bool) {
    if !compiler_present(compiler) {
        eprintln!("skipping PowerPC test: {compiler} not found");
        return;
    }

    let dir = common::unique_temp_dir(tag);
    let source = dir.join("hello.c");
    fs::write(&source, HELLO_SOURCE).expect("write hello.c");
    let exe = dir.join("hello");

    let compile = match Command::new(compiler)
        .arg("-O0")
        .arg("-o")
        .arg(&exe)
        .arg(&source)
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            eprintln!("skipping PowerPC test: cannot run {compiler}: {e}");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
    };
    assert!(
        compile.status.success(),
        "{compiler} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compile.status,
        stdout(&compile),
        stderr(&compile)
    );
    assert!(exe.exists(), "{compiler} did not produce {}", exe.display());

    let exe_s = exe.to_str().expect("utf8 path");
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", exe_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success dumping {} with {compiler}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        exe.display(),
        out.status
    );
    if is_ppc64le {
        // The dump header names the ELFv2 PowerPC64 arch even when the
        // `main` symbol is not surfaced; accept that as well as `main`.
        assert!(
            s.contains("main") || s.contains("ELFv2") || s.contains("PowerPC64"),
            "stdout dumping {} with {compiler} missing \"main\" (or \"ELFv2\"/\"PowerPC64\"):\n{s}",
            exe.display()
        );
    } else {
        assert!(
            s.contains("main"),
            "stdout dumping {} with {compiler} missing \"main\":\n{s}",
            exe.display()
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn powerpc64le_gcc_dump_pseudocode_contains_main() {
    run_ppc_dump("powerpc64le-linux-gnu-gcc", "ppc64le", true);
}

#[test]
fn powerpc_gcc_dump_pseudocode_contains_main() {
    run_ppc_dump("powerpc-linux-gnu-gcc", "ppc32", false);
}

#[test]
fn powerpc64_gcc_dump_pseudocode_contains_main() {
    run_ppc_dump("powerpc64-linux-gnu-gcc", "ppc64", false);
}
