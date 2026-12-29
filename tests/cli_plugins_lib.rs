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

fn write_sample_manifests(dir: &std::path::Path) {
    fs::write(
        dir.join("alpha.dcplugin"),
        "name=alpha\nversion=1.2\nkind=native\nentry=alpha.so\nenabled=true\n",
    )
    .expect("write alpha manifest");
    fs::write(
        dir.join("beta.dcplugin"),
        "name=beta\nversion=0.9\nkind=builtin\nenabled=true\n",
    )
    .expect("write beta manifest");
    fs::write(
        dir.join("junk.txt"),
        "name=junk\nversion=9.9\nentry=junk.so\n",
    )
    .expect("write junk file");
}

#[test]
fn list_plugins_lists_manifests() {
    let dir = common::unique_temp_dir("list");
    write_sample_manifests(&dir);
    let dir_s = dir.to_str().expect("utf8 path");

    let out = run(&["--list-plugins", dir_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    let lines: Vec<&str> = s.lines().collect();
    assert_eq!(lines.len(), 2, "expected one line per manifest:\n{s}");
    assert!(
        s.contains("alpha\t1.2\talpha.so\t"),
        "stdout missing alpha row:\n{s}"
    );
    assert!(s.contains("beta\t0.9\t\t"), "stdout missing beta row:\n{s}");
    assert!(!s.contains("junk"), "junk file must not be listed:\n{s}");

    fs::remove_dir_all(&dir).expect("cleanup temp dir");
}

#[test]
fn list_plugins_defaults_to_current_dir() {
    let dir = common::unique_temp_dir("default");
    write_sample_manifests(&dir);

    let out = bin()
        .arg("--list-plugins")
        .current_dir(&dir)
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(s.contains("alpha\t"), "stdout missing alpha:\n{s}");
    assert!(s.contains("beta\t"), "stdout missing beta:\n{s}");

    fs::remove_dir_all(&dir).expect("cleanup temp dir");
}

#[test]
fn list_plugins_missing_dir_exits_2() {
    let dir = common::unique_temp_dir("missing");
    let missing = dir.join("no-such-dir");
    let missing_s = missing.to_str().expect("utf8 path");

    let out = run(&["--list-plugins", missing_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    assert!(
        e.contains("--list-plugins") && e.contains("directory not found"),
        "stderr missing --list-plugins error:\n{e}"
    );

    fs::remove_dir_all(&dir).expect("cleanup temp dir");
}
