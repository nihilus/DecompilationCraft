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

fn write_temp(name: &str, text: &str) -> PathBuf {
    // Keep e.g. `.h`/`.txt` trailing: `--header` dispatches on the
    // real extension, so `point.h-<counter>` would be rejected.
    let path = common::unique_temp_path_with_extension(name);
    fs::write(&path, text).expect("write temp file");
    path
}

const SAMPLE_C: &str = r#"
struct Point { int x; int y; };
struct Point sum_point(struct Point a, struct Point b) {
    struct Point r;
    r.x = a.x + b.x;
    r.y = a.y + b.y;
    return r;
}
int main(void) {
    struct Point a = {1, 2};
    struct Point b = {3, 4};
    struct Point r = sum_point(a, b);
    return (r.x + r.y == 10) ? 0 : 1;
}
"#;

const HEADER_H: &str = r#"
struct Point { int x; int y; };
struct Point sum_point(struct Point a, struct Point b);
extern int point_count;
#define POINT_DIM 2
"#;

/// Build the sample ELF with gcc (no -g, so the loader leaves
/// prototypes empty), or `None` to skip when gcc is absent.
fn sample_binary() -> Option<PathBuf> {
    if let Ok(out) = Command::new("gcc").arg("--version").output()
        && out.status.success()
    {
        let bin_path = common::unique_temp_path_named("sample");
        let src_path = PathBuf::from(format!("{}.c", bin_path.display()));
        if fs::write(&src_path, SAMPLE_C).is_ok() {
            let built = Command::new("gcc")
                .args(["-O0", "-fno-omit-frame-pointer", "-o"])
                .arg(&bin_path)
                .arg(&src_path)
                .output();
            if let Ok(out) = built
                && out.status.success()
                && bin_path.exists()
            {
                let _ = fs::remove_file(&src_path);
                return Some(bin_path);
            }
        }
        let _ = fs::remove_file(&src_path);
        let _ = fs::remove_file(&bin_path);
    }
    None
}

#[test]
fn header_applies_types_and_prototype_to_dump() {
    let Some(sample) = sample_binary() else {
        return;
    };
    let header = write_temp("point.h", HEADER_H);
    let sample_s = sample.to_str().expect("utf8 path");
    let header_s = header.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", sample_s, "--header", header_s]);
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    // The dump prints load_messages on stderr; the C parser's summary
    // line is merged there by the --header plumbing.
    assert!(
        e.contains("[CHEADER]"),
        "stderr missing [CHEADER] summary:\n{e}"
    );
    assert!(
        e.contains("type(s) parsed (1 added)"),
        "stderr missing Point type count:\n{e}"
    );
    assert!(
        e.contains("1 prototype(s) matched"),
        "stderr missing matched prototype count:\n{e}"
    );
    // The header prototype's parameters replace the generated `aN`
    // parameters in the signature line (the lifter's return type and
    // calling convention prefix are retained by design).
    assert!(
        s.contains("sum_point(struct Point a, struct Point b)"),
        "stdout missing header prototype line:\n{s}"
    );

    let _ = fs::remove_file(&sample);
    let _ = fs::remove_file(&header);
}

#[test]
fn header_unknown_extension_exits_2() {
    let bin_file = write_temp("raw", "not a header target");
    let txt = write_temp("notes.txt", "struct Point { int x; };\n");
    let bin_s = bin_file.to_str().expect("utf8 path");
    let txt_s = txt.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", bin_s, "--header", txt_s]);
    let e = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{e}");
    assert!(e.contains("--header"), "stderr missing --header:\n{e}");
    assert!(
        e.contains("unsupported extension"),
        "stderr missing unsupported note:\n{e}"
    );
    assert!(
        e.contains(".cs") && e.contains(".rs"),
        "stderr missing supported-extension list:\n{e}"
    );

    let _ = fs::remove_file(&bin_file);
    let _ = fs::remove_file(&txt);
}

#[test]
fn header_missing_value_exits_2_and_missing_file_warns_and_continues() {
    let bin_file = write_temp("raw2", "x");
    let bin_s = bin_file.to_str().expect("utf8 path");

    let out = run(&["--dump-pseudocode", bin_s, "--header"]);
    let e = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "stderr:\n{e}");
    assert!(
        e.contains("--header needs a value"),
        "stderr missing needs-a-value:\n{e}"
    );

    // An unreadable header warns and the dump still succeeds.
    let missing = common::unique_temp_path_with_extension("absent.h");
    let missing_s = missing.to_str().expect("utf8 path");
    let out = run(&["--dump-pseudocode", bin_s, "--header", missing_s]);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success despite missing header, got {:?}\nstderr:\n{e}",
        out.status
    );
    assert!(
        e.contains("--header") && e.contains("continuing without it"),
        "stderr missing continue warning:\n{e}"
    );

    let _ = fs::remove_file(&bin_file);
}
