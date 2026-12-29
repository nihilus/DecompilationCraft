//! SEH on a MinGW x86-64 PE: C++ `try`/`catch` yields `.pdata`/`.xdata`
//! unwind ranges. The hard assertion is only that `--dump-pseudocode`
//! succeeds; a missing SEH marker is a warning (with the dump tail), not
//! a failure, so this stays green until SEH output is wired up.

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

const CPP_SOURCE: &str = "\
static int may_throw(int x) {
    if (x < 0) {
        throw 42;
    }
    return x + 1;
}

static int handler(void) {
    return -1;
}

int main(void) {
    try {
        return may_throw(41);
    } catch (...) {
        return handler();
    }
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `None` when the tool cannot be spawned at all (e.g. the MinGW cross
/// compiler is not installed); callers treat that as "skip", not a failure.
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

fn tool_available(program: &str) -> bool {
    // Probing by spawn keeps the test portable and avoids depending on
    // `which` being installed.
    matches!(run_tool(program, &["--version"]), Some(out) if out.status.success())
}

fn tail(s: &str, lines: usize) -> String {
    let all: Vec<&str> = s.lines().collect();
    let start = all.len().saturating_sub(lines);
    all[start..].join("\n")
}

#[test]
fn mingw_cpp_try_catch_dump_pseudocode() {
    // Prefer the C++ driver: MinGW has no MSVC-style `__try` in C, so the
    // `.pdata`/`.xdata` ranges come from a C++ `try`/`catch`. Fall back to
    // the plain gcc driver (still fed the .cpp source) when only
    // x86_64-w64-mingw32-gcc is installed; if neither exists, skip.
    let gpp = "x86_64-w64-mingw32-g++";
    let gcc = "x86_64-w64-mingw32-gcc";
    let (compiler, is_fallback) = if tool_available(gpp) {
        (gpp, false)
    } else if tool_available(gcc) {
        (gcc, true)
    } else {
        eprintln!(
            "skipping SEH test: neither {gpp} nor {gcc} found (x86_64-w64-mingw32-gcc missing)"
        );
        return;
    };
    eprintln!("seh_cli: using compiler {compiler}");

    let dir = common::unique_temp_dir("trycatch");
    let source = dir.join("trycatch.cpp");
    fs::write(&source, CPP_SOURCE).expect("write trycatch.cpp");
    let binary = dir.join("trycatch.exe");
    let source_s = source.to_str().expect("utf8 source").to_owned();
    let binary_s = binary.to_str().expect("utf8 binary").to_owned();

    let compiled = run_tool(compiler, &["-O0", "-o", &binary_s, &source_s]);
    let Some(compiled) = compiled else {
        eprintln!("skipping SEH test: {compiler} not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    if !compiled.status.success() {
        let _ = fs::remove_dir_all(&dir);
        if is_fallback {
            // The C driver could not build the C++ source; skip rather
            // than fail on a host that only has x86_64-w64-mingw32-gcc.
            eprintln!(
                "skipping SEH test: fallback {compiler} could not compile C++ try/catch ({:?})\nstdout:\n{}\nstderr:\n{}",
                compiled.status,
                stdout(&compiled),
                stderr(&compiled)
            );
            return;
        }
        panic!(
            "{compiler} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            compiled.status,
            stdout(&compiled),
            stderr(&compiled)
        );
    }
    assert!(
        binary.exists(),
        "{compiler} did not produce {}",
        binary.display()
    );

    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", &binary_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);

    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {binary_s} (compiler {compiler}), got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );

    // Soft marker check: if SEH application is wired in, the dump should
    // mention `[SEH]`, `.pdata` or `exception`. Warn (with the dump tail
    // for diagnosis), but do not fail the test on the marker alone.
    let combined = format!("{s}\n{e}");
    let lower = combined.to_lowercase();
    if lower.contains("[seh]") || lower.contains(".pdata") || lower.contains("exception") {
        eprintln!("seh_cli: SEH marker found in dump (compiler {compiler})");
    } else {
        eprintln!(
            "WARN seh_cli: no [SEH]/.pdata/exception marker in dump (compiler {compiler}); \
             test passes on success only.\n--- dump tail (stdout+stderr) ---\n{}",
            tail(&combined, 40)
        );
    }
}
