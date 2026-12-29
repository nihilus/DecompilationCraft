mod common;

use std::fs;
use std::io::ErrorKind;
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

const HELLO_SOURCE: &str = "\
public class Hello {
    static int helper(int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) {
            sum += i;
        }
        return sum;
    }

    public static void main(String[] args) {
        int result = helper(10);
        System.out.println(\"Hello\");
        System.out.println(result);
    }
}
";

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `None` when the tool cannot be spawned at all (e.g. javac not installed);
/// callers treat that as "skip", not as a failure.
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

fn assert_dump_pseudocode(path: &Path) {
    let path_s = path.to_str().expect("utf8 path");
    let out = Command::new(bin_path())
        .args(["--dump-pseudocode", path_s])
        .output()
        .expect("run binary");
    let s = stdout(&out);
    let e = stderr(&out);
    assert!(
        out.status.success(),
        "expected success dumping {}, got {:?}\nstdout:\n{s}\nstderr:\n{e}",
        path.display(),
        out.status
    );
    assert!(
        s.contains("Hello"),
        "stdout dumping {} missing \"Hello\":\n{s}",
        path.display()
    );
    assert!(
        s.contains("main") || s.contains("helper"),
        "stdout dumping {} missing \"main\"/\"helper\":\n{s}",
        path.display()
    );
}

enum JarOutcome {
    Created,
    ToolMissing,
    Failed(String),
}

/// The Java loader parses stored ZIP entries only (see README: deflated
/// JAR entries are reported, not inflated), and a plain `jar cf` deflates,
/// so the JAR must be created stored (`jar cf0`, long form as fallback).
fn make_stored_jar(dir: &Path, jar: &Path) -> JarOutcome {
    let dir_s = dir.to_str().expect("utf8 dir");
    let jar_s = jar.to_str().expect("utf8 jar");
    let attempts: [&[&str]; 2] = [
        &["cf0", jar_s, "-C", dir_s, "Hello.class"],
        &[
            "--create",
            "--no-compress",
            "--file",
            jar_s,
            "-C",
            dir_s,
            "Hello.class",
        ],
    ];
    let mut last_err = String::new();
    for args in attempts {
        match Command::new("jar").args(args).output() {
            Ok(out) => {
                if out.status.success() && jar.exists() {
                    return JarOutcome::Created;
                }
                last_err = format!("jar {:?} -> {}\n{}", args, out.status, stderr(&out));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => return JarOutcome::ToolMissing,
            Err(e) => return JarOutcome::Failed(format!("cannot run jar: {e}")),
        }
    }
    JarOutcome::Failed(last_err)
}

#[test]
fn java_class_and_stored_jar_dump_pseudocode() {
    let dir = common::unique_temp_dir("class-and-jar");
    let source = dir.join("Hello.java");
    fs::write(&source, HELLO_SOURCE).expect("write Hello.java");
    let dir_s = dir.to_str().expect("utf8 dir").to_owned();
    let source_s = source.to_str().expect("utf8 source").to_owned();

    let Some(out) = run_tool("javac", &["-d", &dir_s, &source_s]) else {
        eprintln!("skipping Java test: javac not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    assert!(
        out.status.success(),
        "javac failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        out.status,
        stdout(&out),
        stderr(&out)
    );
    let class = dir.join("Hello.class");
    assert!(class.exists(), "javac did not produce {}", class.display());

    assert_dump_pseudocode(&class);

    let jar = dir.join("hello.jar");
    match make_stored_jar(&dir, &jar) {
        JarOutcome::Created => assert_dump_pseudocode(&jar),
        JarOutcome::ToolMissing => eprintln!("skipping JAR part: jar tool not found"),
        JarOutcome::Failed(e) => eprintln!("skipping JAR part: stored jar creation failed: {e}"),
    }

    let _ = fs::remove_dir_all(&dir);
}
