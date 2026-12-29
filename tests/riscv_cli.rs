//! RISC-V cross-compiler CLI integration tests: compile a small C program
//! with each available RISC-V GCC target and check that
//! `--dump-pseudocode` on the result succeeds and mentions `main`.
//! Tests skip gracefully when their compiler is not installed. RV64 is
//! required where a compiler is present; RV32 is only checked where the
//! compiler can actually build it (a failed RV32 link is a skip).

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

fn path_str(path: &Path) -> String {
    path.to_str().expect("utf8 path").to_owned()
}

/// Link `source` to `exe` with `compiler`, trying a plain hosted link
/// first and a `-nostdlib` link second (the C source needs no libc: it
/// only calls `helper`). The `-nostdlib` attempt is what makes the
/// bare-metal `riscv64-unknown-elf-gcc` and an RV32 link under the
/// RV64 Linux compiler usable. `arch_args` selects RV64 (empty, the
/// compiler default) or RV32. `Err` carries the last attempt's
/// diagnostics.
fn build_executable(
    compiler: &str,
    source: &Path,
    exe: &Path,
    arch_args: &[&str],
) -> Result<(), String> {
    let source_s = path_str(source);
    let exe_s = path_str(exe);
    let mut attempts: Vec<Vec<String>> = Vec::new();
    for nostdlib in [false, true] {
        let mut args: Vec<String> = arch_args.iter().map(|a| (*a).to_owned()).collect();
        args.push("-O0".to_owned());
        if nostdlib {
            args.push("-nostdlib".to_owned());
        }
        args.push(source_s.clone());
        args.push("-o".to_owned());
        args.push(exe_s.clone());
        attempts.push(args);
    }

    let mut last_err = String::new();
    for args in &attempts {
        match Command::new(compiler).args(args).output() {
            Ok(out) => {
                let produced = fs::metadata(exe).map(|m| m.len() > 0).unwrap_or(false);
                if out.status.success() && produced {
                    return Ok(());
                }
                last_err = format!(
                    "{compiler} {args:?} -> {:?}\nstdout:\n{}\nstderr:\n{}",
                    out.status,
                    stdout(&out),
                    stderr(&out)
                );
            }
            Err(e) => {
                last_err = format!("{compiler} {args:?}: cannot run compiler: {e}");
            }
        }
    }
    Err(last_err)
}

fn assert_dump_pseudocode_contains_main(exe: &Path, compiler: &str, label: &str) {
    let exe_s = path_str(exe);
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", &exe_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success dumping {label} {} built with {compiler}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        exe.display(),
        out.status
    );
    assert!(
        s.contains("main"),
        "stdout dumping {label} {} built with {compiler} missing \"main\":\n{s}",
        exe.display()
    );
}

fn run_riscv_dump(compiler: &str, tag: &str) {
    if !compiler_present(compiler) {
        eprintln!("skipping RISC-V test: {compiler} not found");
        return;
    }

    let dir = common::unique_temp_dir(tag);
    let source = dir.join("hello.c");
    fs::write(&source, HELLO_SOURCE).expect("write hello.c");

    // RV64 is the compiler's native target and is required: a present
    // compiler that cannot build it at all is a failure, not a skip.
    let exe64 = dir.join("hello_rv64");
    if let Err(err) = build_executable(compiler, &source, &exe64, &[]) {
        let _ = fs::remove_dir_all(&dir);
        panic!("{compiler} found but failed to compile rv64 program:\n{err}");
    }
    assert_dump_pseudocode_contains_main(&exe64, compiler, "rv64");

    // RV32 only where the compiler supports it: not every riscv64
    // toolchain ships an RV32 multilib/libc, so a failed RV32 link
    // skips this part instead of failing the test.
    let exe32 = dir.join("hello_rv32");
    match build_executable(
        compiler,
        &source,
        &exe32,
        &["-march=rv32imac", "-mabi=ilp32"],
    ) {
        Ok(()) => assert_dump_pseudocode_contains_main(&exe32, compiler, "rv32"),
        Err(err) => {
            eprintln!("skipping rv32 part for {compiler}: rv32 build not supported:\n{err}")
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn riscv64_linux_gnu_gcc_dump_pseudocode_contains_main() {
    run_riscv_dump("riscv64-linux-gnu-gcc", "linux-gnu");
}

#[test]
fn riscv64_unknown_elf_gcc_dump_pseudocode_contains_main() {
    run_riscv_dump("riscv64-unknown-elf-gcc", "unknown-elf");
}
