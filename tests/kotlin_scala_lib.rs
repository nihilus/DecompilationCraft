//! Kotlin and Scala frontends over the shared JVM/IR canonical lines.
//!
//! Synthetic canonical lines mirror `formats::java` + `canonical_lines` for a
//! javac-compiled method; the CLI smoke test compiles a real class with
//! `javac` (when available) and runs both backends on it.

mod common;

use decompilation_craft::decompiler::{DecompilerBackend, KotlinBackend, ScalaBackend, all, by_id};
use decompilation_craft::model::{Database, Function, Instruction, PseudoLine};
use std::process::Command;

fn line(indent: u8, text: &str, addr: u64) -> PseudoLine {
    PseudoLine::new(indent, text.to_string(), Some(addr))
}

fn sample_lines() -> Vec<PseudoLine> {
    vec![
        line(
            0,
            "public static int calc(int arg0, int arg1, java.lang.String arg2)",
            0x11000,
        ),
        line(0, "{", 0x11000),
        line(1, "// max_stack=2 max_locals=5 code_len=74", 0x11000),
        line(1, "local3 = (arg0 + arg1);", 0x11003),
        line(1, "local4 = 0;", 0x11005),
        line(0, "label_11007:", 0x11007),
        line(1, "if (local4 >= 10) goto label_11019;", 0x1100b),
        line(1, "local3 = (local3 + local4);", 0x11012),
        line(1, "local4 = local4 +1;", 0x11016),
        line(1, "goto label_11007;", 0x11016),
        line(0, "label_11019:", 0x11019),
        line(
            1,
            "java.lang.System.out:Ljava/io/PrintStream;.println(arg2);",
            0x1101d,
        ),
        line(
            1,
            "switch (arg0) { /* low=1 high=3 count=3 default=0x11048, 1:0x1103c, 2:0x11040, 3:0x11044 */ }",
            0x11021,
        ),
        line(0, "label_1103c:", 0x1103c),
        line(1, "return (local3 + 1);", 0x1103f),
        line(0, "label_11040:", 0x11040),
        line(1, "return (local3 + 2);", 0x11043),
        line(0, "label_11044:", 0x11044),
        line(1, "return (local3 + 3);", 0x11047),
        line(0, "label_11048:", 0x11048),
        line(1, "return 0;", 0x11049),
        line(0, "}", 0x11049),
    ]
}

fn sample_db(lines: Vec<PseudoLine>, operands: &str) -> (Database, Function) {
    let mut db = Database::new("Sample.class", "JVM");
    db.isa = "jvm".into();
    db.format = "java".into();
    let mut func = Function {
        addr: 0x11000,
        end: 0x1104a,
        name: "Sample.calc(IILjava/lang/String;)I".into(),
        instructions: vec![Instruction::new(0x11021, vec![], "tableswitch", operands)],
        pseudo: lines,
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    };
    func.prototype = func.pseudo[0].text.clone();
    db.functions.push(func.clone());
    (db, func)
}

fn rendered(backend: &dyn DecompilerBackend, db: &Database, func: &Function) -> String {
    backend
        .decompile(db, func)
        .iter()
        .map(|l| l.plain())
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_no_c_semicolons(text: &str) {
    for l in text.lines() {
        let code = l.trim().split("//").next().unwrap_or("").trim();
        assert!(!code.ends_with(';'), "C semicolon left in: {l}\n{text}");
    }
}

#[test]
fn backend_registry_exposes_kotlin_and_scala() {
    let ids: Vec<&str> = all().iter().map(|b| b.id()).collect();
    assert!(ids.contains(&"kotlin"));
    assert!(ids.contains(&"scala"));
    assert_eq!(by_id("kotlin").name(), "Kotlin (JVM) style");
    assert_eq!(by_id("scala").name(), "Scala (JVM) style");
}

#[test]
fn kotlin_header_val_var_for_and_when() {
    let (db, func) = sample_db(
        sample_lines(),
        "low=1 high=3 count=3 default=0x11048, 1:0x1103c, 2:0x11040, 3:0x11044",
    );
    let text = rendered(&KotlinBackend, &db, &func);
    for needle in [
        "fun calc(arg0: Int, arg1: Int, arg2: String): Int {",
        "val local3 = (arg0 + arg1)",
        "var local4 = 0",
        "for (local4 in 0..9) {",
        "println(arg2)",
        "// max_stack=2",
        "when (arg0) {",
        "1 -> return (local3 + 1)",
        "3 -> return (local3 + 3)",
        "else -> return 0",
        "// goto label_11007;",
    ] {
        assert!(text.contains(needle), "kotlin missing {needle:?}:\n{text}");
    }
    assert_no_c_semicolons(&text);
    assert!(
        !text.contains("T?"),
        "no nullable types may be fabricated:\n{text}"
    );
}

#[test]
fn scala_header_val_var_match_case() {
    let (db, func) = sample_db(
        sample_lines(),
        "low=1 high=3 count=3 default=0x11048, 1:0x1103c, 2:0x11040, 3:0x11044",
    );
    let text = rendered(&ScalaBackend, &db, &func);
    for needle in [
        "def calc(arg0: Int, arg1: Int, arg2: String): Int = {",
        "val local3 = (arg0 + arg1)",
        "var local4 = 0",
        "println(arg2)",
        "// max_stack=2",
        "arg0 match {",
        "case 1 => return (local3 + 1)",
        "case 3 => return (local3 + 3)",
        "case _ => return 0",
        "// goto label_11007;",
    ] {
        assert!(text.contains(needle), "scala missing {needle:?}:\n{text}");
    }
    assert_no_c_semicolons(&text);
    assert!(!text.contains("case class") && !text.contains("given ") && !text.contains("using "));
}

#[test]
fn sparse_switch_falls_back_to_if_else_if() {
    let mut lines = sample_lines();
    lines[11] = line(
        1,
        "switch (arg0) { /* low=1 high=1 count=1 default=0x11048, 1:0x1103c */ }",
        0x11021,
    );
    let (db, func) = sample_db(lines, "low=1 high=1 count=1 default=0x11048, 1:0x1103c");
    let kotlin = rendered(&KotlinBackend, &db, &func);
    let scala = rendered(&ScalaBackend, &db, &func);
    assert!(
        kotlin.contains("if (arg0 == 1) {") && !kotlin.contains("when ("),
        "{kotlin}"
    );
    assert!(
        scala.contains("if (arg0 == 1) {") && !scala.contains(" match {"),
        "{scala}"
    );
    assert_no_c_semicolons(&kotlin);
    assert_no_c_semicolons(&scala);
}

#[test]
fn metadata_hint_is_honest() {
    let (mut db, func) = sample_db(sample_lines(), "default=0x11048");
    db.load_messages
        .push("[java] kotlin_module entry present".into());
    let text = rendered(&KotlinBackend, &db, &func);
    assert!(
        text.contains("// Kotlin loader note: [java] kotlin_module entry present"),
        "{text}"
    );
    assert!(
        !text.contains("when (arg0) {"),
        "no case table here: {text}"
    );
}

#[test]
fn cli_smoke_on_javac_class_with_both_backends() {
    if Command::new("javac").arg("-version").output().is_err() {
        eprintln!("javac unavailable; skipping CLI smoke");
        return;
    }
    let dir = common::unique_temp_dir("kotlin-scala-smoke");
    let src = dir.join("KtSample.java");
    std::fs::write(
        &src,
        "public class KtSample {\n\
         public static int calc(int a, String label) {\n\
           int total = a + 1;\n\
           System.out.println(label);\n\
           return total;\n\
         }\n\
         }\n",
    )
    .unwrap();
    let javac = Command::new("javac")
        .arg("-d")
        .arg(&dir)
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        javac.status.success(),
        "javac: {}",
        String::from_utf8_lossy(&javac.stderr)
    );
    let class = dir.join("KtSample.class");
    let bin = env!("CARGO_BIN_EXE_decompilation-craft");
    for (backend, needle) in [
        ("kotlin", "fun calc(arg0: Int, arg1: String): Int {"),
        ("scala", "def calc(arg0: Int, arg1: String): Int = {"),
    ] {
        let out = Command::new(bin)
            .args([
                "--dump-pseudocode",
                class.to_str().unwrap(),
                "--backend",
                backend,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{backend} rc={:?}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(needle),
            "{backend} missing {needle:?}:\n{text}"
        );
        assert!(
            text.contains("println(arg1)"),
            "{backend} missing println:\n{text}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
