mod common;

use std::fs;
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

#[test]
fn help_lists_modes() {
    let out = run(&["--help"]);
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}",
        out.status
    );
    let s = stdout(&out);
    for needle in [
        "--dump-pseudocode",
        "--load-plugin",
        "--debug-run",
        "Backends",
    ] {
        assert!(s.contains(needle), "stdout missing {needle:?}:\n{s}");
    }
}

#[test]
fn dump_raw_bytes_pseudocode() {
    // Raw x86-64: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    let bytes: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let path = common::unique_temp_path_named("raw");
    fs::write(&path, bytes).expect("write temp raw");
    let path_s = path.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", path_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(
        s.contains("==="),
        "stdout missing function header '===':\n{s}"
    );
    assert!(s.contains("return 0;"), "stdout missing 'return 0;':\n{s}");

    fs::remove_file(&path).expect("cleanup temp raw");
}

#[test]
fn dump_vb6_backend_marker() {
    // Same raw bytes; vb6 backend restyles lifted pseudocode.
    let bytes: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let path = common::unique_temp_path_named("vb6");
    fs::write(&path, bytes).expect("write temp raw");
    let path_s = path.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", path_s, "--backend", "vb6"]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    // src/decompilers/mod.rs: vb_style emits "End Function" when closing a function block
    // (Some(VbBlock::Function) | None => "End Function") and emits a prototype on the first
    // line via vb_prototype(), formatted as "<ret> Function <name>(...)", so "Function" is
    // present. It may also emit "Dim" for local declarations.
    assert!(
        s.contains("End Function"),
        "stdout missing 'End Function':\n{s}"
    );
    assert!(
        s.contains("Dim") || s.contains("Function"),
        "stdout missing 'Dim' or 'Function':\n{s}"
    );

    fs::remove_file(&path).expect("cleanup temp vb6");
}

#[test]
fn load_plugin_missing_file_fails() {
    let out = run(&["--load-plugin", "/nonexistent/nope.so"]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        !out.status.success(),
        "expected failure, got success\nstdout:\n{s}\nstderr:\n{e}"
    );
    let combined = format!("{s}\n{e}");
    assert!(
        combined.contains("load failed")
            || combined.contains("dlopen")
            || combined.contains("nope"),
        "expected error marker in output, got stdout:\n{s}\nstderr:\n{e}"
    );
}
