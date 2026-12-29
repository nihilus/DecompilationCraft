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

const HELLO_SOURCE: &str = "\
int helper(int a, int b) {
    return a + b;
}

int main(void) {
    return helper(20, 22);
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `None` when the tool cannot be spawned at all (e.g. the cross compiler
/// is not installed); callers treat that as "skip", not as a failure.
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

#[test]
fn m68k_hello_dump_pseudocode() {
    let dir = common::unique_temp_dir("hello");

    let Some(version) = run_tool("m68k-linux-gnu-gcc", &["--version"]) else {
        eprintln!("skipping m68k test: m68k-linux-gnu-gcc not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    assert!(
        version.status.success(),
        "m68k-linux-gnu-gcc --version failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        version.status,
        stdout(&version),
        stderr(&version)
    );

    let source = dir.join("hello.c");
    fs::write(&source, HELLO_SOURCE).expect("write hello.c");
    let binary = dir.join("hello");
    let source_s = source.to_str().expect("utf8 source").to_owned();
    let binary_s = binary.to_str().expect("utf8 binary").to_owned();

    let Some(compiled) = run_tool("m68k-linux-gnu-gcc", &["-O0", "-o", &binary_s, &source_s])
    else {
        eprintln!("skipping m68k test: m68k-linux-gnu-gcc not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    assert!(
        compiled.status.success(),
        "m68k-linux-gnu-gcc failed ({:?})\nstdout:\n{}\nstderr:\n{}",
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
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        binary_s,
        out.status
    );
    assert!(
        s.contains("main") || s.contains("helper"),
        "stdout dumping {binary_s} missing \"main\"/\"helper\":\n{s}"
    );
}
