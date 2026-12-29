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

#[test]
fn idc_fib_script_prints_610() {
    let dir = common::unique_temp_dir("fib");
    let script = dir.join("fib.idc");
    let repo_script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/idc/fib.idc");
    fs::copy(&repo_script, &script).unwrap_or_else(|e| {
        panic!(
            "copy {} to {}: {e}",
            repo_script.display(),
            script.display()
        )
    });

    let out = run_idc(&script);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success running fib.idc, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("610"), "stdout missing \"610\" (fib(15)):\n{s}");
}

#[test]
fn idc_askyn_and_get_function_name_on_demo_db() {
    let dir = common::unique_temp_dir("demo-name");
    let script = dir.join("probe.idc");
    fs::write(
        &script,
        "msg(AskYN(1, \"?\"));\nmsg(GetFunctionName(0x401180));\n",
    )
    .expect("write temp IDC script");

    // No --file: the demo database, where 0x401180 is check_license.
    let out = run_idc(&script);
    let _ = fs::remove_dir_all(&dir);
    let Some(out) = out else { return };

    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success running probe.idc, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(
        s.contains("check_license"),
        "stdout missing \"check_license\":\n{s}"
    );
}
