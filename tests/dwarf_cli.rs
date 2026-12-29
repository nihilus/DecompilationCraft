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

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const SAMPLE_SOURCE: &str = "\
int helper(int a, int b) {
    return a + b;
}

int check_license(int code) {
    if (code == 0xC0DE) {
        return 1;
    }
    return 0;
}

int main(void) {
    int sum = helper(20, 22);
    if (!check_license(0xC0DE)) {
        return 1;
    }
    return sum == 42 ? 0 : 1;
}
";

/// `None` when the tool cannot be spawned at all (e.g. gcc is not
/// installed); callers treat that as "skip", not as a failure.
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

/// True when any line carries a `; <file>.c:<line>` listing comment.
fn has_c_line_comment(text: &str) -> bool {
    text.lines().any(|line| {
        line.contains(';')
            && line
                .split(".c:")
                .skip(1)
                .any(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    })
}

#[test]
fn gcc_dwarf_dump_pseudocode() {
    let dir = common::unique_temp_dir("sample");

    let Some(version) = run_tool("gcc", &["--version"]) else {
        eprintln!("skipping DWARF test: gcc not found");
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

    let source = dir.join("sample.c");
    fs::write(&source, SAMPLE_SOURCE).expect("write sample.c");
    let binary = dir.join("sample");
    let source_s = source.to_str().expect("utf8 source").to_owned();
    let binary_s = binary.to_str().expect("utf8 binary").to_owned();

    let Some(compiled) = run_tool("gcc", &["-O0", "-g", "-no-pie", "-o", &binary_s, &source_s])
    else {
        eprintln!("skipping DWARF test: gcc not found");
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
        "expected success dumping {binary_s}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    for needle in ["helper", "check_license", "main"] {
        assert!(s.contains(needle), "stdout missing {needle:?}:\n{s}");
    }
    assert!(e.contains("[DWARF]"), "stderr missing \"[DWARF]\":\n{e}");
    assert!(
        has_c_line_comment(&s),
        "stdout listing missing a '.c:<line>' comment:\n{s}"
    );
}
