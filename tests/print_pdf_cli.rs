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

fn write_raw(name: &str) -> PathBuf {
    // Raw x86-64: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    let bytes: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let path = common::unique_temp_path_named(name);
    fs::write(&path, bytes).expect("write temp raw");
    path
}

#[test]
fn export_pdf_writes_pdf_header() {
    let raw = write_raw("raw");
    let pdf = common::unique_temp_path_named("out.pdf");
    let raw_s = raw.to_str().expect("utf8 path");
    let pdf_s = pdf.to_str().expect("utf8 path");

    let out = run(&["--export-pdf", raw_s, "--out", pdf_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );

    let bytes = fs::read(&pdf).expect("read exported pdf");
    assert!(
        bytes.starts_with(b"%PDF-1.4"),
        "pdf missing %PDF-1.4 header, starts with {:?}",
        String::from_utf8_lossy(&bytes[..bytes.len().min(16)])
    );

    fs::remove_file(&raw).expect("cleanup temp raw");
    fs::remove_file(&pdf).expect("cleanup temp pdf");
}

#[test]
fn print_decompiled_does_not_panic() {
    let raw = write_raw("raw");
    let raw_s = raw.to_str().expect("utf8 path");

    let out = run(&["--print-decompiled", raw_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    // 0 when a print command (lpr/lp) succeeds, 3 when none is available
    // or all fail; 101 is a Rust panic and is never acceptable.
    assert_ne!(
        out.status.code(),
        Some(101),
        "expected no panic, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );

    fs::remove_file(&raw).expect("cleanup temp raw");
}

#[test]
fn export_json_contains_function() {
    let raw = write_raw("raw");
    let json = common::unique_temp_path_named("decompiled.json");
    let raw_s = raw.to_str().expect("utf8 path");
    let json_s = json.to_str().expect("utf8 path");

    let out = run(&["--export-decompiled", raw_s, "--export-json", json_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );

    let text = fs::read_to_string(&json).expect("read exported json");
    // The raw loader names its sole function "start" (src/formats/raw.rs);
    // accept a generated sub_* name if that ever changes.
    assert!(
        text.contains("start") || text.contains("sub_"),
        "json missing function name 'start'/'sub_*':\n{text}"
    );

    fs::remove_file(&raw).expect("cleanup temp raw");
    fs::remove_file(&json).expect("cleanup temp json");
}
