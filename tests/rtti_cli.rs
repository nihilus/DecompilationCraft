//! RTTI CLI integration test: compile a small C++ program exercising
//! virtual dispatch and `dynamic_cast` with the MinGW g++ target and
//! check that `--dump-pseudocode` on the result succeeds. The test
//! skips gracefully when the compiler is not installed.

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

const RTTI_SOURCE: &str = r#"
#include <cstdio>

class Animal {
public:
    virtual void speak();
    virtual ~Animal();
    int legs;
};

class Dog : public Animal {
public:
    void speak() override;
};

void Animal::speak() {
    std::printf("Animal\n");
}

void Dog::speak() {
    std::printf("Dog\n");
}

Animal::~Animal() {}

int main() {
    Animal *a = new Dog();
    a->legs = 4;
    Dog *d = dynamic_cast<Dog *>(a);
    if (d != nullptr) {
        d->speak();
        std::printf("%d\n", d->legs);
    }
    delete a;
    return d != nullptr ? 0 : 1;
}
"#;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// True if `name` can be spawned from PATH and exits successfully on
/// `--version`. Probing by spawn (rather than shelling out to `which`)
/// keeps the test portable and avoids depending on `which` being installed.
fn compiler_present(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn mingw_rtti_dump_pseudocode() {
    let compiler = "x86_64-w64-mingw32-g++";
    if !compiler_present(compiler) {
        eprintln!("skipping RTTI test: {compiler} not found");
        return;
    }

    let dir = common::unique_temp_dir("mingw");
    let source = dir.join("rtti.cpp");
    fs::write(&source, RTTI_SOURCE).expect("write rtti.cpp");
    let exe = dir.join("temp.exe");

    let compile = match Command::new(compiler)
        .arg("-O0")
        .arg("-o")
        .arg(&exe)
        .arg(&source)
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            eprintln!("skipping RTTI test: cannot run {compiler}: {e}");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
    };
    assert!(
        compile.status.success(),
        "{compiler} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        compile.status,
        stdout(&compile),
        stderr(&compile)
    );
    assert!(exe.exists(), "{compiler} did not produce {}", exe.display());

    let exe_s = exe.to_str().expect("utf8 path");
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", exe_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    let combined = format!("{s}\n{e}");

    let _ = fs::remove_dir_all(&dir);

    assert!(
        out.status.success(),
        "expected success dumping {} with {compiler}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        exe.display(),
        out.status
    );
    if !(combined.contains("[RTTI]") || combined.contains("Animal") || combined.contains("Dog")) {
        eprintln!(
            "note: RTTI marker ([RTTI]/Animal/Dog) not found in dump of {}:\n{combined}",
            exe.display()
        );
    }
}
