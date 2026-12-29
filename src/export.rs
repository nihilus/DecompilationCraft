//! Export file formats per decompiler backend.
//!
//! One table drives CLI (`--out`, `--export-dir`) and the GUI export
//! dialogs, so selecting another decompiler backend changes the next
//! export's extension, dialog filter and header comment syntax together.

use crate::model::Database;

/// File-naming and header-comment rules for one backend's exported source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportSpec {
    /// Primary extension without a leading dot (e.g. `"rs"`).
    pub extension: &'static str,
    /// Language label shown in the GUI save dialog.
    pub language_name: &'static str,
    /// Extensions passed to `rfd::FileDialog::add_filter`.
    pub file_filter: &'static [&'static str],
    /// Header comment opener.
    pub comment_prefix: &'static str,
    /// Header comment closer (empty for line comments).
    pub comment_suffix: &'static str,
    /// Extension of a real header file for this language, if any.
    pub bundle_header_extension: Option<&'static str>,
}

impl ExportSpec {
    /// Render a one-line header in this language's comment syntax.
    pub fn format_header(&self, text: &str) -> String {
        format!("{} {}{}\n", self.comment_prefix, text, self.comment_suffix)
    }

    /// Filename for a stem using this backend's primary extension.
    pub fn filename(&self, stem: &str) -> String {
        format!("{stem}.{}", self.extension)
    }
}

/// C and Objective-C comment syntax: `/* text */`.
const C: ExportSpec = ExportSpec {
    extension: "c",
    language_name: "C source",
    file_filter: &["c", "txt"],
    comment_prefix: "/*",
    comment_suffix: " */",
    bundle_header_extension: Some("h"),
};

/// Single-line comment syntax: `// text`.
const SLASH: &str = "//";
/// Visual Basic and BASIC comment syntax: `' text`.
const APOSTROPHE: &str = "'";

/// Export format for a backend id; unknown ids fall back to C.
pub fn backend_export_spec(backend_id: &str) -> ExportSpec {
    match backend_id {
        "hexrays" | "ghidra" | "cpp" => C,
        // Java and Objective-C both accept C block comments.
        "java" => ExportSpec {
            extension: "java",
            language_name: "Java source",
            file_filter: &["java", "txt"],
            comment_prefix: "/*",
            comment_suffix: " */",
            bundle_header_extension: None,
        },
        "kotlin" => ExportSpec {
            extension: "kt",
            language_name: "Kotlin source",
            file_filter: &["kt", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "scala" => ExportSpec {
            extension: "scala",
            language_name: "Scala source",
            file_filter: &["scala", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "csharp" => ExportSpec {
            extension: "cs",
            language_name: "C# source",
            file_filter: &["cs", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "vb6" => ExportSpec {
            extension: "bas",
            language_name: "Visual Basic source",
            file_filter: &["bas", "txt"],
            comment_prefix: APOSTROPHE,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "rust" => ExportSpec {
            extension: "rs",
            language_name: "Rust source",
            file_filter: &["rs", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "swift" => ExportSpec {
            extension: "swift",
            language_name: "Swift source",
            file_filter: &["swift", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        // Objective-C uses `.m` for source and `.h` for headers.
        "objc" => ExportSpec {
            extension: "m",
            language_name: "Objective-C source",
            file_filter: &["m", "txt"],
            comment_prefix: "/*",
            comment_suffix: " */",
            bundle_header_extension: Some("h"),
        },
        "dart" => ExportSpec {
            extension: "dart",
            language_name: "Dart source",
            file_filter: &["dart", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "go" => ExportSpec {
            extension: "go",
            language_name: "Go source",
            file_filter: &["go", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        // ISO Pascal brace comments (also valid in Delphi and Free Pascal).
        "pascal" | "delphi" => ExportSpec {
            extension: "pas",
            language_name: "Pascal source",
            file_filter: &["pas", "txt"],
            comment_prefix: "{",
            comment_suffix: " }",
            bundle_header_extension: None,
        },
        "ada" => ExportSpec {
            extension: "adb",
            language_name: "Ada source",
            file_filter: &["adb", "txt"],
            comment_prefix: "--",
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "basic" => ExportSpec {
            extension: "bas",
            language_name: "BASIC source",
            file_filter: &["bas", "txt"],
            comment_prefix: APOSTROPHE,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "javascript" => ExportSpec {
            extension: "js",
            language_name: "JavaScript source",
            file_filter: &["js", "txt"],
            comment_prefix: SLASH,
            comment_suffix: "",
            bundle_header_extension: None,
        },
        "fortran" => ExportSpec {
            extension: "f90",
            language_name: "Fortran source",
            file_filter: &["f90", "txt"],
            comment_prefix: "!",
            comment_suffix: "",
            bundle_header_extension: None,
        },
        // Free-format COBOL inline comment.
        "cobol" => ExportSpec {
            extension: "cob",
            language_name: "COBOL source",
            file_filter: &["cob", "txt"],
            comment_prefix: "*>",
            comment_suffix: "",
            bundle_header_extension: None,
        },
        _ => C,
    }
}

/// Full multi-function export from pseudocode already stored in `db`
/// (re-decompiled with `backend_id` by the caller), using that backend's
/// comment syntax for the title and function headers.
pub fn export_decompiled_text(db: &Database, backend_id: &str) -> String {
    let spec = backend_export_spec(backend_id);
    let mut out = String::new();
    out.push_str(&spec.format_header(&format!(
        "{} ({}, {}) backend={}",
        db.title, db.format, db.arch, backend_id
    )));
    out.push('\n');
    for func in &db.functions {
        out.push_str(&spec.format_header(&format!("=== {} @ {:#X} ===", func.name, func.addr)));
        for line in &func.pseudo {
            out.push_str(&line.plain());
            out.push('\n');
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_backends_have_valid_export_specs() {
        let expected = [
            ("hexrays", "c"),
            ("ghidra", "c"),
            ("cpp", "c"),
            ("java", "java"),
            ("kotlin", "kt"),
            ("scala", "scala"),
            ("csharp", "cs"),
            ("vb6", "bas"),
            ("rust", "rs"),
            ("swift", "swift"),
            ("objc", "m"),
            ("dart", "dart"),
            ("go", "go"),
            ("pascal", "pas"),
            ("ada", "adb"),
            ("basic", "bas"),
            ("javascript", "js"),
            ("fortran", "f90"),
            ("cobol", "cob"),
        ];
        let backends = crate::decompilers::all();
        assert_eq!(backends.len(), expected.len());
        for (id, ext) in expected {
            assert!(
                backends.iter().any(|b| b.id() == id),
                "missing backend {id}"
            );
            let spec = backend_export_spec(id);
            assert_eq!(spec.extension, ext, "extension for {id}");
            assert!(!spec.language_name.is_empty(), "language name for {id}");
            assert!(
                spec.file_filter.contains(&spec.extension),
                "filter for {id}"
            );
            assert!(!spec.comment_prefix.is_empty(), "comment prefix for {id}");
            let header = spec.format_header("header");
            assert!(header.starts_with(spec.comment_prefix), "header for {id}");
            assert_eq!(spec.filename("proto"), format!("proto.{ext}"));
            if !matches!(id, "hexrays" | "ghidra" | "cpp") {
                assert_ne!(spec.extension, "c", "non-C backend {id} got .c");
                assert_eq!(spec.bundle_header_extension, None, "header for {id}");
            }
        }
        assert_eq!(backend_export_spec("delphi"), backend_export_spec("pascal"));
        assert_eq!(backend_export_spec("unknown"), C);
        for spec in expected.iter().map(|(id, _)| backend_export_spec(id)) {
            assert!(!spec.language_name.is_empty());
            assert!(!spec.file_filter.is_empty());
            assert!(!spec.comment_prefix.is_empty());
        }
    }
}
