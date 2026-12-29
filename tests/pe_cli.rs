//! PE CLI integration tests: compile a tiny MinGW DLL (and exe) and
//! check that `--dump-pseudocode` succeeds and names the exported
//! functions. The PE loader (`src/formats/pe.rs`) surfaces functions
//! only from the export directory, so both fixtures export the
//! asserted symbol (`add`, `main`). Skips gracefully when
//! `x86_64-w64-mingw32-gcc` is not installed.

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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

const COMPILER: &str = "x86_64-w64-mingw32-gcc";

const DLL_SOURCE: &str = r#"
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

__declspec(dllexport) int add(int a, int b) {
    return a + b;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)hModule;
    (void)reason;
    (void)reserved;
    return TRUE;
}
"#;

// `main` is exported so the PE loader surfaces it as a named
// function; a plain exe has no exports and dumps header-only.
const EXE_SOURCE: &str = r#"
__declspec(dllexport) int main(void) {
    return 42;
}
"#;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// True if `name` can be spawned from PATH and exits successfully on
/// `--version`.
fn compiler_present(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn require_compiler() -> bool {
    if compiler_present(COMPILER) {
        return true;
    }
    eprintln!("skipping PE CLI test: {COMPILER} not found");
    false
}

fn compile(
    dir: &Path,
    source_name: &str,
    source: &str,
    output_name: &str,
    shared: bool,
) -> PathBuf {
    let source_path = dir.join(source_name);
    fs::write(&source_path, source).expect("write source");
    let output = dir.join(output_name);

    let mut command = Command::new(COMPILER);
    command.arg("-O0");
    if shared {
        command.arg("-shared");
    }
    command.arg("-o").arg(&output).arg(&source_path);
    let compiled = command.output().expect("run compiler");
    assert!(
        compiled.status.success(),
        "{COMPILER} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compiled.status,
        stdout(&compiled),
        stderr(&compiled)
    );
    assert!(
        output.exists(),
        "{COMPILER} did not produce {}",
        output.display()
    );
    output
}

fn dump_pseudocode(path: &Path) -> Output {
    Command::new(bin_path())
        .args(["--dump-pseudocode", path.to_str().expect("utf8 path")])
        .output()
        .expect("run binary")
}

#[test]
fn mingw_pe_dll_dump_pseudocode_contains_add() {
    if !require_compiler() {
        return;
    }

    let dir = common::unique_temp_dir("dll");
    let dll = compile(&dir, "pe_test.c", DLL_SOURCE, "pe_test.dll", true);
    let out = dump_pseudocode(&dll);
    let s = stdout(&out);
    let e = stderr(&out);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        dll.display(),
        out.status
    );
    assert!(
        s.contains("add"),
        "stdout missing 'add' (export name):\n{s}"
    );
    assert!(
        s.contains("=== add @"),
        "stdout missing '=== add @' function header:\n{s}"
    );
}

#[test]
fn mingw_pe_exe_dump_pseudocode_contains_main() {
    if !require_compiler() {
        return;
    }

    let dir = common::unique_temp_dir("exe");
    let exe = compile(&dir, "pe_main.c", EXE_SOURCE, "pe_main.exe", false);
    let out = dump_pseudocode(&exe);
    let s = stdout(&out);
    let e = stderr(&out);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        exe.display(),
        out.status
    );
    assert!(s.contains("main"), "stdout missing 'main':\n{s}");
    assert!(
        s.contains("=== main @"),
        "stdout missing '=== main @' function header:\n{s}"
    );
}
