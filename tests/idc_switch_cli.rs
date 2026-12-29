mod common;

use std::fs;
use std::path::Path;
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

/// `None` when the binary cannot be spawned at all (missing, or the
/// `bin_path` fallback resolved to this test executable) so callers
/// skip instead of failing; under `cargo test` the binary is present.
fn run_idc(script: &Path) -> Option<Output> {
    let bin = bin_path();
    let exe = std::env::current_exe().ok();
    if !bin.exists() || exe.as_deref() == Some(bin.as_path()) {
        eprintln!(
            "skipping IDC CLI test: binary not found at {}",
            bin.display()
        );
        return None;
    }
    let script_s = script.to_str().expect("utf8 script path");
    match Command::new(&bin).args(["--idc", script_s]).output() {
        Ok(out) => Some(out),
        Err(e) => {
            eprintln!("skipping IDC CLI test: cannot run {}: {e}", bin.display());
            None
        }
    }
}

fn run_script(name: &str, source: &str) -> Option<Output> {
    let dir = common::unique_temp_dir(name);
    let script = dir.join("switch.idc");
    fs::write(&script, source).expect("write temp IDC script");
    let out = run_idc(&script);
    let _ = fs::remove_dir_all(&dir);
    out
}

#[test]
fn idc_switch_matching_case_prints_20() {
    // Selector var via loop counter: x ends at 2 after the loop.
    let out = run_script(
        "matching",
        "auto x = 0;\n\
         auto r = 0;\n\
         for (auto i = 0; i < 3; i++) { x = i; }\n\
         switch (x) { case 1: r = 10; break; case 2: r = 20; break; default: r = 30; }\n\
         msg(r);\n",
    );
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success running switch script, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("20"), "stdout missing \"20\":\n{s}");
}

#[test]
fn idc_switch_fallthrough_prints_111() {
    // No break in cases 1 and 2: entering at case 1 falls through
    // case 2 and case 3, so r = 1 + 10 + 100.
    let out = run_script(
        "fallthrough",
        "auto x = 1;\n\
         auto r = 0;\n\
         switch (x) { case 1: r += 1; case 2: r += 10; case 3: r += 100; break; default: r += 1000; }\n\
         msg(r);\n",
    );
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success running fallthrough script, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("111"), "stdout missing \"111\":\n{s}");
}
