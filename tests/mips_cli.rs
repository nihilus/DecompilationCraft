mod common;

use std::fs;
use std::io::ErrorKind;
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

const COMPILERS: [&str; 3] = [
    "mips-linux-gnu-gcc",
    "mipsel-linux-gnu-gcc",
    "mips64-linux-gnuabi64-gcc",
];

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

fn compile_and_dump(compiler: &Path, label: &str) {
    let dir = common::unique_temp_dir(label);
    let source = dir.join("hello.c");
    fs::write(&source, HELLO_SOURCE).expect("write hello.c");
    let elf = dir.join("hello");
    let source_s = source.to_str().expect("utf8 source");
    let elf_s = elf.to_str().expect("utf8 elf path");

    let out = Command::new(compiler)
        .args(["-O0", source_s, "-o", elf_s])
        .output()
        .expect("run cross compiler");
    assert!(
        out.status.success(),
        "{} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compiler.display(),
        out.status,
        stdout(&out),
        stderr(&out)
    );
    assert!(
        elf.exists(),
        "{} did not produce {}",
        compiler.display(),
        elf.display()
    );

    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", elf_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        elf.display(),
        out.status
    );
    assert!(
        s.contains("main"),
        "stdout dumping {} missing \"main\":\n{s}",
        elf.display()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mips_compiler_elfs_dump_pseudocode_contain_main() {
    let mut found = Vec::new();
    for name in COMPILERS {
        if let Some(path) = which_compiler(name) {
            found.push((name, path));
        }
    }
    if found.is_empty() {
        eprintln!(
            "skipping MIPS test: none of {:?} found via which",
            COMPILERS
        );
        return;
    }
    for (name, path) in &found {
        compile_and_dump(path, name);
    }
}
