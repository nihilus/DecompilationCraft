mod common;

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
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

const COMPILER: &str = "aarch64-linux-gnu-gcc";

const HELLO_SOURCE: &str = "\
int helper(int a, int b) {
    return a + b;
}

int main(void) {
    return helper(20, 22);
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Resolve `name` via `which`; `None` when `which` cannot be run or fails.
fn which_compiler(name: &str) -> Option<PathBuf> {
    let out = match Command::new("which").arg(name).output() {
        Ok(out) => out,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!("skipping {name}: cannot run which: {e}");
            return None;
        }
    };
    if !out.status.success() {
        return None;
    }
    let s = stdout(&out);
    let first = s.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(PathBuf::from(first))
    }
}

#[test]
fn aarch64_hello_dump_pseudocode() {
    let Some(compiler) = which_compiler(COMPILER) else {
        eprintln!("skipping aarch64 test: {COMPILER} not found via which");
        return;
    };

    let dir = common::unique_temp_dir("hello");
    let source = dir.join("hello.c");
    fs::write(&source, HELLO_SOURCE).expect("write hello.c");
    let binary = dir.join("hello");
    let source_s = source.to_str().expect("utf8 source").to_owned();
    let binary_s = binary.to_str().expect("utf8 binary").to_owned();

    // Prefer a static binary; fall back to a dynamic one when no static
    // libc is available for the cross compiler.
    let compiled = Command::new(&compiler)
        .args(["-O0", "-static", "-o", &binary_s, &source_s])
        .output()
        .expect("run cross compiler");
    let compiled = if compiled.status.success() && binary.exists() {
        compiled
    } else {
        let dynamic = Command::new(&compiler)
            .args(["-O0", "-o", &binary_s, &source_s])
            .output()
            .expect("run cross compiler");
        assert!(
            dynamic.status.success(),
            "{COMPILER} failed with -static ({:?})\nstdout:\n{}\nstderr:\n{}\n\
             and without -static ({:?})\nstdout:\n{}\nstderr:\n{}",
            compiled.status,
            stdout(&compiled),
            stderr(&compiled),
            dynamic.status,
            stdout(&dynamic),
            stderr(&dynamic)
        );
        dynamic
    };
    assert!(
        compiled.status.success() && binary.exists(),
        "{} did not produce {} ({:?})\nstdout:\n{}\nstderr:\n{}",
        compiler.display(),
        binary.display(),
        compiled.status,
        stdout(&compiled),
        stderr(&compiled)
    );

    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", &binary_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    let combined = format!("{s}\n{e}");

    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        binary_s,
        out.status
    );
    assert!(
        s.contains("AArch64")
            || s.contains("aarch64")
            || combined.to_lowercase().contains("aarch64"),
        "stdout/stderr dumping {binary_s} missing AArch64/aarch64 arch mention:\n{s}\n{e}"
    );
    assert!(
        s.contains("main"),
        "stdout dumping {binary_s} missing \"main\":\n{s}"
    );
    assert!(
        s.contains("return"),
        "pseudocode dumping {binary_s} missing \"return\":\n{s}"
    );
}
