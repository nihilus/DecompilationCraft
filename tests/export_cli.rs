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

fn assert_success(out: &Output) {
    let s = stdout(out);
    let e = stderr(out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
}

fn write_raw(name: &str) -> PathBuf {
    // Raw x86-64: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    let bytes: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let path = common::unique_temp_path_named(name);
    fs::write(&path, bytes).expect("write temp raw");
    path
}

#[test]
fn export_decompiled_out_file_contains_return_0() {
    let raw = write_raw("out-raw");
    let out_path = common::unique_temp_path_named("out");
    let raw_s = raw.to_str().expect("utf8 raw path");
    let out_s = out_path.to_str().expect("utf8 out path");

    let out = run(&["--export-decompiled", raw_s, "--out", out_s]);
    assert_success(&out);

    let text = fs::read_to_string(&out_path).expect("read --out file");
    fs::remove_file(&raw).expect("cleanup temp raw");
    fs::remove_file(&out_path).expect("cleanup --out file");

    assert!(
        text.contains("return 0"),
        "--out file missing 'return 0':\n{text}"
    );
}

#[test]
fn export_decompiled_export_dir_writes_all_and_per_function() {
    let raw = write_raw("dir-raw");
    let dir = common::unique_temp_path_named("dir");
    let raw_s = raw.to_str().expect("utf8 raw path");
    let dir_s = dir.to_str().expect("utf8 dir path");

    let out = run(&["--export-decompiled", raw_s, "--export-dir", dir_s]);
    assert_success(&out);

    // src/main.rs `run_export_decompiled`: `--export-dir` creates the dir,
    // writes one "{sanitized_name}_{addr:X}.c" per function plus "all.c"
    // holding the full `export_db_decompiled_text` output.
    let mut entries: Vec<(String, String)> = Vec::new();
    for entry in fs::read_dir(&dir).expect("read --export-dir dir") {
        let entry = entry.expect("export-dir entry");
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("c") {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).expect("read exported .c");
        entries.push((name, text));
    }
    fs::remove_file(&raw).expect("cleanup temp raw");
    fs::remove_dir_all(&dir).expect("cleanup export dir");

    let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();

    let all_text = entries
        .iter()
        .find(|(n, _)| n == "all.c")
        .map(|(_, t)| t.as_str())
        .unwrap_or("");
    assert!(
        all_text.contains("return 0"),
        "all.c missing or lacks 'return 0', files: {names:?}:\n{all_text}"
    );

    // Raw loader (src/formats/raw.rs) puts the single function "start" at
    // 0x400000, so the per-function file is "start_400000.c".
    let per_func_text = entries
        .iter()
        .find(|(n, _)| n != "all.c" && n.ends_with("_400000.c"))
        .map(|(_, t)| t.as_str())
        .unwrap_or("");
    assert!(
        per_func_text.contains("return 0"),
        "per-function *_400000.c missing or lacks 'return 0', files: {names:?}:\n{per_func_text}"
    );
}

#[test]
fn export_decompiled_stdout_contains_return_0() {
    let raw = write_raw("stdout-raw");
    let raw_s = raw.to_str().expect("utf8 raw path");

    // No --out/--export-dir/--export-json: `run_export_decompiled` prints
    // the decompiled text to stdout.
    let out = run(&["--export-decompiled", raw_s]);
    assert_success(&out);

    let s = stdout(&out);
    fs::remove_file(&raw).expect("cleanup temp raw");

    assert!(s.contains("return 0"), "stdout missing 'return 0':\n{s}");
}
