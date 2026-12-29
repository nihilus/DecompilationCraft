//! CLI export spec coverage across decompiler backends and the shared
//! `backend_export_spec` table used by both CLI and GUI.

mod common;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin_path() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return PathBuf::from(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return PathBuf::from(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    if let Some(deps) = exe.parent() {
        if let Some(profile) = deps.parent() {
            return profile.join("decompilation-craft");
        }
    }
    exe
}

fn run(args: &[&str]) -> Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("run binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_success(out: &Output) {
    assert!(
        out.status.success(),
        "expected success, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        stdout(out),
        stderr(out)
    );
}

fn write_raw(name: &str) -> PathBuf {
    // Raw x86-64: push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret
    let bytes: &[u8] = &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let path = common::unique_temp_path_named(name);
    fs::write(&path, bytes).expect("write temp raw");
    path
}

struct Case {
    backend: &'static str,
    ext: &'static str,
    prefix: &'static str,
    suffix: &'static str,
    body_marker: &'static str,
}

const CASES: &[Case] = &[
    Case {
        backend: "cpp",
        ext: "c",
        prefix: "/*",
        suffix: " */",
        body_marker: "return 0",
    },
    Case {
        backend: "rust",
        ext: "rs",
        prefix: "//",
        suffix: "",
        body_marker: "fn start()",
    },
    Case {
        backend: "java",
        ext: "java",
        prefix: "/*",
        suffix: " */",
        body_marker: "int start()",
    },
    Case {
        backend: "kotlin",
        ext: "kt",
        prefix: "//",
        suffix: "",
        body_marker: "fun start",
    },
    Case {
        backend: "go",
        ext: "go",
        prefix: "//",
        suffix: "",
        body_marker: "func start",
    },
    Case {
        backend: "javascript",
        ext: "js",
        prefix: "//",
        suffix: "",
        body_marker: "function start",
    },
    Case {
        backend: "fortran",
        ext: "f90",
        prefix: "!",
        suffix: "",
        body_marker: "end function start",
    },
    Case {
        backend: "cobol",
        ext: "cob",
        prefix: "*>",
        suffix: "",
        body_marker: "PROCEDURE DIVISION.",
    },
    Case {
        backend: "pascal",
        ext: "pas",
        prefix: "{",
        suffix: " }",
        body_marker: "Result := 0;",
    },
    Case {
        backend: "swift",
        ext: "swift",
        prefix: "//",
        suffix: "",
        body_marker: "func start",
    },
];

#[test]
fn backend_export_spec_covers_all_backends() {
    use decompilation_craft::decompilers;
    use decompilation_craft::export::backend_export_spec;

    let expected: &[(&str, &str, &str, &str)] = &[
        ("hexrays", "c", "/*", " */"),
        ("ghidra", "c", "/*", " */"),
        ("cpp", "c", "/*", " */"),
        ("java", "java", "/*", " */"),
        ("kotlin", "kt", "//", ""),
        ("scala", "scala", "//", ""),
        ("csharp", "cs", "//", ""),
        ("vb6", "bas", "'", ""),
        ("rust", "rs", "//", ""),
        ("swift", "swift", "//", ""),
        ("objc", "m", "/*", " */"),
        ("dart", "dart", "//", ""),
        ("go", "go", "//", ""),
        ("pascal", "pas", "{", " }"),
        ("ada", "adb", "--", ""),
        ("basic", "bas", "'", ""),
        ("javascript", "js", "//", ""),
        ("fortran", "f90", "!", ""),
        ("cobol", "cob", "*>", ""),
    ];
    let backends = decompilers::all();
    assert_eq!(backends.len(), 19);
    let mut extensions = HashSet::new();
    let mut filters = HashSet::new();
    let mut comments = HashSet::new();
    for (id, ext, prefix, suffix) in expected {
        assert!(
            backends.iter().any(|b| b.id() == *id),
            "missing backend {id}"
        );
        let spec = backend_export_spec(id);
        assert_eq!(spec.extension, *ext, "extension for {id}");
        assert_eq!(spec.comment_prefix, *prefix, "comment prefix for {id}");
        assert_eq!(spec.comment_suffix, *suffix, "comment suffix for {id}");
        assert!(!spec.language_name.is_empty(), "language name for {id}");
        assert!(
            spec.file_filter.contains(&spec.extension),
            "filter for {id}"
        );
        let header = spec.format_header("title");
        assert!(
            header.starts_with(prefix) && header.trim_end().ends_with(suffix),
            "bad header for {id}: {header:?}"
        );
        if !matches!(*id, "hexrays" | "ghidra" | "cpp") {
            assert_ne!(spec.extension, "c", "non-C backend {id} must not use .c");
            if *id != "objc" {
                assert_eq!(
                    spec.bundle_header_extension, None,
                    "non-C backend {id} must not fabricate a C header"
                );
            }
        }
        extensions.insert(spec.extension);
        filters.insert(spec.file_filter);
        comments.insert((spec.comment_prefix, spec.comment_suffix));
    }
    assert!(
        extensions.len() >= 13,
        "expected diverse extensions, got {extensions:?}"
    );
    assert!(filters.len() >= 13);
    assert!(comments.len() >= 7);
    assert_eq!(backend_export_spec("delphi"), backend_export_spec("pascal"));
    assert_eq!(
        backend_export_spec("objc").bundle_header_extension,
        Some("h")
    );
    assert_eq!(
        backend_export_spec("cpp").bundle_header_extension,
        Some("h")
    );
}

#[test]
fn cli_export_decompiled_respects_backend_per_language() {
    let raw = write_raw("languages-raw");
    let raw_s = raw.to_str().expect("utf8 raw path");
    for case in CASES {
        let dir = common::unique_temp_dir(&format!("dir-{}", case.backend));
        let dir_s = dir.to_str().expect("utf8 dir path");
        let out = run(&[
            "--export-decompiled",
            raw_s,
            "--backend",
            case.backend,
            "--export-dir",
            dir_s,
        ]);
        assert_success(&out);

        let all_name = format!("all.{}", case.ext);
        let all_text = fs::read_to_string(dir.join(&all_name)).unwrap_or_else(|e| {
            panic!(
                "{} missing: {e}; dir: {:?}",
                all_name,
                fs::read_dir(&dir).map(|d| d.map(|x| x.map(|e| e.file_name())).collect::<Vec<_>>())
            )
        });
        assert!(
            all_text.starts_with(case.prefix),
            "{all_name} header missing '{}':\n{}",
            case.prefix,
            all_text.lines().next().unwrap_or("")
        );
        assert!(
            all_text
                .lines()
                .next()
                .unwrap_or("")
                .trim_end()
                .ends_with(case.suffix),
            "{all_name} header missing suffix '{}':\n{}",
            case.suffix,
            all_text.lines().next().unwrap_or("")
        );
        assert!(
            all_text.contains(&format!("backend={}", case.backend)),
            "{all_name} missing backend id:\n{all_text}"
        );
        assert!(
            all_text.contains(case.body_marker),
            "{all_name} ({}) missing body marker '{}':\n{all_text}",
            case.backend,
            case.body_marker
        );

        let per_func: Vec<_> = fs::read_dir(&dir)
            .expect("read export dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n != &all_name && n.ends_with(&format!("_400000.{}", case.ext)))
            .collect();
        assert_eq!(
            per_func.len(),
            1,
            "{} expected one per-function .{} file, got {:?}",
            case.backend,
            case.ext,
            per_func
        );
        let func_text = fs::read_to_string(dir.join(&per_func[0])).expect("read per-function file");
        let head = func_text.lines().next().unwrap_or("");
        assert!(
            head.starts_with(case.prefix) && head.trim_end().ends_with(case.suffix),
            "{} header has wrong comment syntax: {head}",
            per_func[0]
        );
        assert!(
            head.contains("0x400000") && (head.contains("start") || head.contains("sub_")),
            "{} header missing function/address: {head}",
            per_func[0]
        );
        assert!(
            func_text.contains(case.body_marker),
            "{} missing body marker '{}':\n{func_text}",
            per_func[0],
            case.body_marker
        );
        fs::remove_dir_all(&dir).expect("cleanup export dir");
    }
    fs::remove_file(&raw).expect("cleanup raw");
}

#[test]
fn cli_out_honours_explicit_path_and_spec_defines_default_filename() {
    let raw = write_raw("outlang-raw");
    let raw_s = raw.to_str().expect("utf8 raw path");
    let dir = common::unique_temp_dir("outlang");
    for case in CASES {
        // The spec defines the default export filename/extension.
        assert_eq!(
            decompilation_craft::export::backend_export_spec(case.backend)
                .filename("decompiled_all"),
            format!("decompiled_all.{}", case.ext)
        );
        let default_ext = dir.join(format!("default-{}.{}", case.backend, case.ext));
        let default_ext_s = default_ext.to_str().expect("utf8 default ext path");
        let out = run(&[
            "--export-decompiled",
            raw_s,
            "--backend",
            case.backend,
            "--out",
            default_ext_s,
        ]);
        assert_success(&out);
        let text = fs::read_to_string(&default_ext)
            .unwrap_or_else(|e| panic!("{} missing: {e}", default_ext.display()));
        assert!(
            text.starts_with(case.prefix) && text.contains(case.body_marker),
            "{}: {text}",
            default_ext.display()
        );

        // A path without an extension is also written verbatim.
        let noext = dir.join(format!("noext-{}", case.backend));
        let noext_s = noext.to_str().expect("utf8 noext path");
        let out = run(&[
            "--export-decompiled",
            raw_s,
            "--backend",
            case.backend,
            "--out",
            noext_s,
        ]);
        assert_success(&out);
        assert!(
            noext.is_file() && !PathBuf::from(format!("{noext_s}.{}", case.ext)).exists(),
            "extensionless --out was changed for {}",
            case.backend
        );

        // Explicit extension: keep the user's path untouched.
        let custom = dir.join(format!("custom-{}.txt", case.backend));
        let custom_s = custom.to_str().expect("utf8 custom path");
        let out = run(&[
            "--export-decompiled",
            raw_s,
            "--backend",
            case.backend,
            "--out",
            custom_s,
        ]);
        assert_success(&out);
        assert!(
            custom.is_file(),
            "explicit --out {} was not honoured",
            custom.display()
        );
        assert!(
            !Path::new(&format!("{custom_s}.{}", case.ext)).exists(),
            "explicit --out extension was overridden for {}",
            case.backend
        );
        let text = fs::read_to_string(&custom).expect("read explicit --out");
        assert!(
            text.starts_with(case.prefix) && text.contains(&format!("backend={}", case.backend)),
            "{}: {text}",
            custom.display()
        );
    }
    fs::remove_dir_all(&dir).expect("cleanup out dir");
    fs::remove_file(&raw).expect("cleanup raw");
}

#[test]
fn cli_export_json_records_selected_backend() {
    let raw = write_raw("jsonlang-raw");
    let json = common::unique_temp_path_named("lang.json");
    let raw_s = raw.to_str().expect("utf8 raw path");
    let json_s = json.to_str().expect("utf8 json path");
    let out = run(&[
        "--export-decompiled",
        raw_s,
        "--backend",
        "kotlin",
        "--export-json",
        json_s,
    ]);
    assert_success(&out);
    let text = fs::read_to_string(&json).expect("read json");
    assert!(
        text.contains("\"backend\": \"kotlin\""),
        "json missing backend id:\n{text}"
    );
    fs::remove_file(&raw).expect("cleanup raw");
    fs::remove_file(&json).expect("cleanup json");
}
