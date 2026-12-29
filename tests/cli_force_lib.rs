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

fn write_temp(name: &str, bytes: &[u8]) -> PathBuf {
    let path = common::unique_temp_path_named(name);
    fs::write(&path, bytes).expect("write temp file");
    path
}

#[test]
fn forced_isa_resweeps_raw_aarch64() {
    // AArch64: movz x0, #1; ret. Raw detection defaults to x86-64;
    // --isa aarch64 must re-sweep the listing with the ARM decoder.
    let bytes: &[u8] = &[0x20, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
    let path = write_temp("aarch64", bytes);
    let path_s = path.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", path_s, "--isa", "aarch64"]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("AArch64"), "stdout missing arch:\n{s}");
    assert!(s.contains("movz"), "stdout missing ARM mnemonic:\n{s}");
    assert!(s.contains("ret"), "stdout missing ARM ret:\n{s}");

    fs::remove_file(&path).expect("cleanup temp");
}

#[test]
fn bogus_isa_exits_2_with_known_ids() {
    let path = write_temp("bogus-isa", &[0xc3]);
    let path_s = path.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", path_s, "--isa", "bogusarch"]);
    let e = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{e}");
    assert!(e.contains("bogusarch"), "stderr missing bad id:\n{e}");
    assert!(e.contains("--isa"), "stderr missing flag name:\n{e}");
    assert!(
        e.contains("aarch64") && e.contains("x86_64"),
        "stderr missing known-id hint:\n{e}"
    );

    fs::remove_file(&path).expect("cleanup temp");
}

#[test]
fn bogus_format_exits_2_with_known_ids() {
    let path = write_temp("bogus-format", &[0xc3]);
    let path_s = path.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", path_s, "--format", "bogusfmt"]);
    let e = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{e}");
    assert!(e.contains("bogusfmt"), "stderr missing bad id:\n{e}");
    assert!(
        e.contains("elf") && e.contains("raw"),
        "stderr missing known-id hint:\n{e}"
    );

    fs::remove_file(&path).expect("cleanup temp");
}

#[test]
fn forced_format_tries_named_loader() {
    // Raw x86-64 bytes are not ELF: forcing the ELF loader fails,
    // forcing raw loads them as a raw image.
    let bytes: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let path = write_temp("format", bytes);
    let path_s = path.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", path_s, "--format", "elf"]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        !out.status.success(),
        "expected ELF load failure\nstdout:\n{s}\nstderr:\n{e}"
    );
    assert!(
        e.contains("ELF"),
        "stderr missing loader error:\nstdout:\n{s}\nstderr:\n{e}"
    );

    let out = run(&["--dump-pseudocode", path_s, "--format", "raw"]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("(raw,"), "stdout missing raw format:\n{s}");

    fs::remove_file(&path).expect("cleanup temp");
}
