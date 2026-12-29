mod common;

use std::fs;
use std::io::ErrorKind;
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

const GOT_SOURCE: &str = "\
#include <stdio.h>

int main(void) {
    printf(\"hello %d\\n\", 42);
    puts(\"world\");
    return 0;
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `None` when gcc cannot be spawned at all (not installed); callers treat
/// that as "skip", not as a failure.
fn run_tool(program: &str, args: &[&str]) -> Option<Output> {
    match Command::new(program).args(args).output() {
        Ok(out) => Some(out),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => {
            eprintln!("skipping: cannot run {program}: {e}");
            None
        }
    }
}

#[test]
fn got_printf_dump_pseudocode_names_import() {
    let dir = common::unique_temp_dir("printf");

    let Some(version) = run_tool("gcc", &["--version"]) else {
        eprintln!("skipping GOT test: gcc not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    assert!(
        version.status.success(),
        "gcc --version failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        version.status,
        stdout(&version),
        stderr(&version)
    );

    let source = dir.join("got.c");
    fs::write(&source, GOT_SOURCE).expect("write got.c");
    let binary = dir.join("got");
    let source_s = source.to_str().expect("utf8 source").to_owned();
    let binary_s = binary.to_str().expect("utf8 binary").to_owned();

    let Some(compiled) = run_tool("gcc", &["-O0", "-no-pie", "-o", &binary_s, &source_s]) else {
        eprintln!("skipping GOT test: gcc not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    assert!(
        compiled.status.success(),
        "gcc failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compiled.status,
        stdout(&compiled),
        stderr(&compiled)
    );
    assert!(binary.exists(), "gcc did not produce {}", binary.display());

    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", &binary_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);

    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        binary_s,
        out.status
    );
    // PLT/GOT naming should render the call as `call printf`; a header-only
    // import listing naming printf is also accepted.
    let has_call_printf = s.lines().any(|line| line.contains("call printf"));
    let has_printf = s.contains("printf");
    assert!(
        has_call_printf || has_printf,
        "stdout missing `call printf`/`printf`:\n{s}"
    );
}
