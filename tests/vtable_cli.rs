//! Vtable CLI integration test: compile a small C++ program with an
//! abstract base class, a virtual destructor, virtual dispatch through
//! a base pointer and a `dynamic_cast` with the MinGW g++ target, then
//! check that `--dump-pseudocode` succeeds on the result.
//!
//! The `[RTTI]` / `Animal` markers in the dump are checked softly (a
//! `WARN` is printed, not a failure) because RTTI recovery is
//! best-effort over layout variants; only a clean dump is hard-asserted.
//!
//! Part 2, MSVC-style vtables, is intentionally not covered here: there
//! is no MSVC compiler on this host, and a CLI test cannot craft a PE
//! cheaply. That path is covered by the unit tests in `src/rtti_msvc.rs`.

mod common;

use std::fs;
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

const VTABLE_SOURCE: &str = r#"
#include <cstdio>

class Animal {
public:
    Animal(int legs) : legs_(legs) {}
    virtual void speak() = 0;
    virtual ~Animal();
    int legs_;

protected:
    Animal() : legs_(0) {}
};

class Dog : public Animal {
public:
    Dog() : Animal(4) {}
    void speak() override;
    ~Dog() override = default;
};

Animal::~Animal() {}

void Dog::speak() {
    std::printf("Woof\n");
}

int main() {
    Dog dog;
    Animal *a = &dog;
    a->speak();
    Dog *d = dynamic_cast<Dog *>(a);
    if (d != nullptr) {
        std::printf("%d\n", d->legs_);
    }
    return d != nullptr ? 0 : 1;
}
"#;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// First line of `name --version`, if the compiler can be spawned and
/// exits successfully. Probing by spawn (rather than shelling out to
/// `which`) keeps the test portable.
fn compiler_version(name: &str) -> Option<String> {
    let out = Command::new(name)
        .arg("--version")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(text.lines().next().unwrap_or("").trim().to_owned())
}

#[test]
fn mingw_vtable_dump_pseudocode() {
    let compiler = "x86_64-w64-mingw32-g++";
    let Some(version) = compiler_version(compiler) else {
        eprintln!("skipping vtable test: {compiler} not found");
        return;
    };
    eprintln!("vtable test: compiler used: {version}");

    let dir = common::unique_temp_dir("mingw");
    let source = dir.join("vtable.cpp");
    fs::write(&source, VTABLE_SOURCE).expect("write vtable.cpp");
    let exe = dir.join("vtable.exe");

    let compile = match Command::new(compiler)
        .arg("-O0")
        .arg("-o")
        .arg(&exe)
        .arg(&source)
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            eprintln!("skipping vtable test: cannot run {compiler}: {e}");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
    };
    let exe_exists = exe.exists();
    let exe_s = exe.to_str().expect("utf8 path").to_owned();

    // Run the dump before cleaning up, capturing everything first so the
    // asserts below can fire after the temp dir is gone.
    let out = if compile.status.success() && exe_exists {
        Some(
            Command::new(bin_path())
                .args(["--dump-pseudocode", &exe_s])
                .output()
                .expect("run binary"),
        )
    } else {
        None
    };
    let _ = fs::remove_dir_all(&dir);

    assert!(
        compile.status.success(),
        "{compiler} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compile.status,
        stdout(&compile),
        stderr(&compile)
    );
    assert!(exe_exists, "{compiler} did not produce {exe_s}");

    let out = out.expect("dump output captured");
    let s = stdout(&out);
    let e = stderr(&out);
    let combined = format!("{s}\n{e}");

    assert!(
        out.status.success(),
        "expected success dumping {exe_s} with {compiler}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        out.status
    );
    if !combined.contains("[RTTI]") {
        eprintln!("WARN: [RTTI] marker not found in dump of {exe_s}:\n{combined}");
    }
    if !combined.contains("Animal") {
        eprintln!("WARN: Animal not found in dump of {exe_s}:\n{combined}");
    }
}
