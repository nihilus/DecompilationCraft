mod common;

use std::fs;
use std::path::{Path, PathBuf};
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

const C_SOURCE: &str = "\
int helper(int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        sum += i;
    }
    return sum;
}

int main(void) {
    return helper(10);
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Locate `program` via `which`; `None` when `which` reports no match.
fn which_tool(program: &str) -> Option<PathBuf> {
    let out = Command::new("which").arg(program).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines()
        .map(|line| line.trim())
        .find(|line| !line.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.exists())
}

fn find_compiler<'a>(candidates: &[&'a str]) -> Option<(&'a str, PathBuf)> {
    candidates
        .iter()
        .find_map(|cand| which_tool(cand).map(|path| (*cand, path)))
}

fn path_str(path: &Path) -> String {
    path.to_str().expect("utf8 path").to_owned()
}

fn assert_dump_pseudocode(path: &Path, arch: &str) {
    let path_s = path_str(path);
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", &path_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success dumping {arch} {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        path.display(),
        out.status
    );
    assert!(
        !s.trim().is_empty(),
        "expected non-empty pseudocode dumping {arch} {}:\n{s}\n{e}",
        path.display()
    );
}

/// Compile `C_SOURCE` with the first compiler `which` finds, then assert
/// `--dump-pseudocode` succeeds on the result. Absent compiler: skip.
/// Present compiler that cannot build at all: fail with its diagnostics.
///
/// `attempts` yields (compiler args, expected output) pairs to try in
/// order, so an ELF link is preferred and an object file is the fallback
/// where a cross libc/sysroot is unavailable.
fn compile_and_dump(
    arch: &str,
    candidates: &[&str],
    attempts: impl Fn(&Path, &Path, &Path) -> Vec<(Vec<String>, PathBuf)>,
) {
    let Some((cc_name, cc)) = find_compiler(candidates) else {
        eprintln!("skipping {arch} test: {candidates:?} not found via `which`");
        return;
    };

    let dir = common::unique_temp_dir(arch);
    let src = dir.join("prog.c");
    fs::write(&src, C_SOURCE).expect("write C source");
    let elf = dir.join("prog.elf");
    let obj = dir.join("prog.o");

    let mut built: Option<PathBuf> = None;
    let mut last_err = String::new();
    for (args, output) in attempts(&src, &elf, &obj) {
        let out = Command::new(&cc)
            .args(&args)
            .output()
            .expect("run compiler");
        if out.status.success() && output.exists() {
            built = Some(output);
            break;
        }
        last_err = format!(
            "{cc_name} {args:?} -> {:?}\nstdout:\n{}\nstderr:\n{}",
            out.status,
            stdout(&out),
            stderr(&out)
        );
    }
    let Some(built) = built else {
        panic!("{cc_name} found via `which` but failed to compile {arch} program:\n{last_err}");
    };
    assert!(
        fs::metadata(&built).expect("stat built file").len() > 0,
        "{} produced empty {}",
        cc_name,
        built.display()
    );

    assert_dump_pseudocode(&built, arch);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn avr_dump_pseudocode() {
    compile_and_dump("avr", &["avr-gcc"], |src, elf, obj| {
        let (src_s, elf_s, obj_s) = (path_str(src), path_str(elf), path_str(obj));
        vec![
            (
                vec![
                    "-mmcu=atmega328p".to_owned(),
                    "-O0".to_owned(),
                    "-o".to_owned(),
                    elf_s.clone(),
                    src_s.clone(),
                ],
                elf.to_path_buf(),
            ),
            (
                vec!["-O0".to_owned(), "-o".to_owned(), elf_s, src_s.clone()],
                elf.to_path_buf(),
            ),
            (
                vec![
                    "-mmcu=atmega328p".to_owned(),
                    "-O0".to_owned(),
                    "-c".to_owned(),
                    src_s,
                    "-o".to_owned(),
                    obj_s,
                ],
                obj.to_path_buf(),
            ),
        ]
    });
}

#[test]
fn sh4_dump_pseudocode() {
    compile_and_dump(
        "sh4",
        &["sh4-linux-gnu-gcc", "sh4-unknown-linux-gnu-gcc"],
        |src, elf, obj| {
            let (src_s, elf_s, obj_s) = (path_str(src), path_str(elf), path_str(obj));
            vec![
                (
                    vec!["-O0".to_owned(), "-o".to_owned(), elf_s, src_s.clone()],
                    elf.to_path_buf(),
                ),
                (
                    vec![
                        "-O0".to_owned(),
                        "-c".to_owned(),
                        src_s,
                        "-o".to_owned(),
                        obj_s,
                    ],
                    obj.to_path_buf(),
                ),
            ]
        },
    );
}
