mod common;

use std::fs;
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

fn bin() -> Command {
    Command::new(bin_path())
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("run binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const SAMPLE_C: &str = r#"
#include <string.h>
int helper(const char *input, const char *expected) {
    return strcmp(input, expected) == 0;
}
int check_license(const char *input, unsigned long len) {
    static const char expected[] = "K7-9F2-QX41-8Z-22";
    if (!input || len != 17) return 0;
    return helper(input, expected);
}
int main(int argc, char **argv) {
    (void)argc;
    return check_license(argv[0], 17) ? 0 : 1;
}
"#;

/// Build a tiny ELF with gcc when available, else fall back to the
/// shared sample. Returns `None` (skip) when neither is available.
/// Built files are paths under the temp dir; the caller removes them
/// via `cleanup_sample`.
fn sample_binary() -> Option<PathBuf> {
    if let Ok(out) = Command::new("gcc").arg("--version").output()
        && out.status.success()
    {
        let bin_path = common::unique_temp_path_named("sample");
        let src_path = PathBuf::from(format!("{}.c", bin_path.display()));
        if fs::write(&src_path, SAMPLE_C).is_ok() {
            let built = Command::new("gcc")
                .args(["-O0", "-g", "-fno-omit-frame-pointer", "-o"])
                .arg(&bin_path)
                .arg(&src_path)
                .output();
            if let Ok(out) = built
                && out.status.success()
                && bin_path.exists()
            {
                return Some(bin_path);
            }
        }
        let _ = fs::remove_file(&src_path);
        let _ = fs::remove_file(&bin_path);
    }
    let sample = PathBuf::from("/tmp/opencode/sample");
    if sample.exists() {
        return Some(sample);
    }
    None
}

fn cleanup_sample(path: &PathBuf) {
    if path != &PathBuf::from("/tmp/opencode/sample") {
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(PathBuf::from(format!("{}.c", path.display())));
    }
}

fn parse_list_functions(text: &str) -> Vec<(u64, String, u64)> {
    let mut rows = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 3, "bad --list-functions line: {line:?}");
        let addr = u64::from_str_radix(fields[0].trim().trim_start_matches("0x"), 16)
            .expect("addr field is hex");
        let size: u64 = fields[2].trim().parse().expect("size field is decimal");
        rows.push((addr, fields[1].to_string(), size));
    }
    rows
}

#[test]
fn list_functions_contains_main_and_check_license_sorted() {
    let Some(sample) = sample_binary() else {
        return;
    };
    let sample_s = sample.to_str().expect("utf8 path");
    let out = run(&["--list-functions", sample_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    let rows = parse_list_functions(&s);
    assert!(!rows.is_empty(), "no functions listed:\n{s}");
    for needle in ["main", "check_license"] {
        assert!(
            rows.iter().any(|(_, name, _)| name == needle),
            "missing {needle} in:\n{s}"
        );
    }
    let addrs: Vec<u64> = rows.iter().map(|(addr, _, _)| *addr).collect();
    let mut sorted = addrs.clone();
    sorted.sort_unstable();
    assert_eq!(addrs, sorted, "functions not sorted by addr:\n{s}");
    assert!(
        rows.iter().all(|(_, _, size)| *size > 0),
        "non-positive size in:\n{s}"
    );
    cleanup_sample(&sample);
}

#[test]
fn disasm_at_main_contains_mov_and_push_and_respects_count() {
    let Some(sample) = sample_binary() else {
        return;
    };
    let sample_s = sample.to_str().expect("utf8 path");
    let list = run(&["--list-functions", sample_s]);
    assert!(list.status.success(), "list failed: {:?}", list.status);
    let rows = parse_list_functions(&stdout(&list));
    let main_addr = rows
        .iter()
        .find(|(_, name, _)| name == "main")
        .map(|(addr, _, _)| format!("0x{addr:x}"))
        .expect("main in list");

    let out = run(&["--disasm", sample_s, "--addr", &main_addr]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("mov"), "stdout missing 'mov':\n{s}");
    assert!(s.contains("push"), "stdout missing 'push':\n{s}");

    let capped = run(&["--disasm", sample_s, "--addr", &main_addr, "--count", "2"]);
    let s = stdout(&capped);
    assert!(
        capped.status.success(),
        "expected success, got {:?}",
        capped.status
    );
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 2, "expected 2 lines with --count 2:\n{s}");

    // Default (entry) function also disassembles.
    let default_out = run(&["--disasm", sample_s]);
    let s = stdout(&default_out);
    assert!(
        default_out.status.success(),
        "default --disasm failed: {:?}\nstderr:\n{}",
        default_out.status,
        stderr(&default_out)
    );
    assert!(
        s.contains("mov") || s.contains("push"),
        "default --disasm missing mov/push:\n{s}"
    );
    cleanup_sample(&sample);
}

#[test]
fn disasm_bogus_addr_and_count_error_gracefully() {
    let Some(sample) = sample_binary() else {
        return;
    };
    let sample_s = sample.to_str().expect("utf8 path");

    let out = run(&["--disasm", sample_s, "--addr", "0xdeadbeef"]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "stdout:\n{s}\nstderr:\n{e}");
    assert!(s.is_empty(), "expected no stdout on error:\n{s}");
    assert!(e.contains("--disasm"), "stderr missing --disasm:\n{e}");
    assert!(e.contains("USAGE"), "stderr missing usage note:\n{e}");

    let out = run(&["--disasm", sample_s, "--count", "nope"]);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{}", stderr(&out));
    assert!(
        stderr(&out).contains("USAGE"),
        "stderr missing usage note:\n{}",
        stderr(&out)
    );

    let out = run(&["--list-functions"]);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{}", stderr(&out));
    assert!(
        stderr(&out).contains("USAGE"),
        "stderr missing usage note:\n{}",
        stderr(&out)
    );
    cleanup_sample(&sample);
}
