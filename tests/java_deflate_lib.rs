//! DEFLATED JAR entries are inflated: a plain `jar cf` (the JDK
//! default, unlike stored `jar cf0`) compresses `Hello.class` with
//! ZIP method 8, and `formats::load` must recover the `.class` entry
//! instead of only reporting it. Missing `javac`/`jar` skips, as in
//! `tests/java_cli.rs`.

mod common;

use decompilation_craft::formats::load;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Output};

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `None` when the tool cannot be spawned at all (e.g. javac not
/// installed); callers treat that as "skip", not as a failure.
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

/// True when the ZIP central directory holds a `.class` entry with
/// compression method 8 (DEFLATED) -- the precondition that makes
/// this test exercise inflation rather than the stored path.
fn has_deflated_class_entry(bytes: &[u8]) -> bool {
    let mut p = 0usize;
    while p + 46 <= bytes.len() {
        if bytes[p..].starts_with(b"PK\x01\x02") {
            let method = u16::from_le_bytes(bytes[p + 10..p + 12].try_into().unwrap_or([0; 2]));
            let name_len =
                u16::from_le_bytes(bytes[p + 28..p + 30].try_into().unwrap_or([0; 2])) as usize;
            let extra_len =
                u16::from_le_bytes(bytes[p + 30..p + 32].try_into().unwrap_or([0; 2])) as usize;
            let comment_len =
                u16::from_le_bytes(bytes[p + 32..p + 34].try_into().unwrap_or([0; 2])) as usize;
            let name = String::from_utf8_lossy(bytes.get(p + 46..p + 46 + name_len).unwrap_or(&[]))
                .into_owned();
            if method == 8 && name.ends_with(".class") {
                return true;
            }
            p += 46 + name_len + extra_len + comment_len;
        } else {
            p += 1;
        }
    }
    false
}

#[test]
fn deflated_jar_class_entry_is_inflated_and_loaded() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/java/Hello.java");
    if !source.exists() {
        eprintln!("skipping Java deflate test: {} not found", source.display());
        return;
    }

    let dir = common::unique_temp_dir("jar");
    let dir_s = dir.to_str().expect("utf8 dir").to_owned();
    let source_s = source.to_str().expect("utf8 source").to_owned();

    let Some(out) = run_tool("javac", &["-d", &dir_s, &source_s]) else {
        eprintln!("skipping Java deflate test: javac not found");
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

    let jar = dir.join("hello.jar");
    let jar_s = jar.to_str().expect("utf8 jar").to_owned();
    let Some(out) = run_tool("jar", &["cf", &jar_s, "-C", &dir_s, "Hello.class"]) else {
        eprintln!("skipping Java deflate test: jar tool not found");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    if !out.status.success() || !jar.exists() {
        eprintln!(
            "skipping Java deflate test: jar cf failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            out.status,
            stdout(&out),
            stderr(&out)
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let bytes = fs::read(&jar).expect("read jar");
    assert!(
        has_deflated_class_entry(&bytes),
        "jar cf did not produce a DEFLATED (method 8) .class entry; test precondition unmet"
    );

    let db = load(&bytes, Some(jar.clone())).expect("load deflated jar");
    let names: Vec<&str> = db.functions.iter().map(|f| f.name.as_str()).collect();
    assert!(
        names
            .iter()
            .any(|n| n.contains("Hello") && (n.contains("main") || n.contains("helper"))),
        "deflated JAR loaded no Hello methods; functions: {names:?}, messages: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("class Hello") && m.contains("Hello.class")),
        "missing class-loaded message for inflated Hello.class: {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.contains("Hello.class") && m.contains("reported, not inflated")),
        "Hello.class was reported, not inflated: {:?}",
        db.load_messages
    );

    let _ = fs::remove_dir_all(&dir);
}
