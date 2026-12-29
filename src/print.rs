//! System printing via the platform text-print command.
//!
//! Unix (including macOS) tries CUPS `lpr` first, then `lp`; Windows prints
//! through Notepad's `/p` switch to the default printer. Printing is
//! synchronous: the command is waited on before the temporary file is
//! removed, and failures are returned as `Err` strings naming the command.

use std::path::Path;
use std::process::Command;

/// Render `title`, a blank line, then `lines` as plain text for printing.
///
/// An empty title adds no header; an empty `lines` renders just the title
/// block. Non-empty output ends with a trailing newline.
pub fn render_print_text(title: &str, lines: &[String]) -> String {
    let mut out = String::new();
    if !title.is_empty() {
        out.push_str(title);
        out.push_str("\n\n");
    }
    if !lines.is_empty() {
        out.push_str(&lines.join("\n"));
        out.push('\n');
    }
    out
}

/// Print `text` under a `title` header line via the system printer.
///
/// Writes the rendered text to
/// `std::env::temp_dir()/decompilationcraft-print-<pid>.txt`, runs the
/// platform print command on it (blocking), then deletes the temp file
/// best-effort. Returns `Err` naming each command tried if all fail.
pub fn print_text(title: &str, text: &str) -> Result<(), String> {
    let lines: Vec<String> = text.lines().map(|line| line.to_string()).collect();
    let rendered = render_print_text(title, &lines);
    let path = std::env::temp_dir().join(format!(
        "decompilationcraft-print-{}.txt",
        std::process::id()
    ));
    std::fs::write(&path, rendered).map_err(|e| {
        format!(
            "failed to write temporary print file {}: {e}",
            path.display()
        )
    })?;
    // The print command is waited on synchronously (unix `lpr`/`lp` read
    // the file before exiting), so the temp file can be removed now.
    let result = print_temp_file(&path);
    let _ = std::fs::remove_file(&path);
    result
}

fn print_temp_file(path: &Path) -> Result<(), String> {
    let path_arg = path.display().to_string();

    #[cfg(target_os = "windows")]
    let candidates: Vec<(&str, Vec<String>)> = vec![("notepad", vec!["/p".to_string(), path_arg])];
    #[cfg(not(target_os = "windows"))]
    let candidates: Vec<(&str, Vec<String>)> =
        vec![("lpr", vec![path_arg.clone()]), ("lp", vec![path_arg])];

    let mut errors: Vec<String> = Vec::new();
    for (program, args) in &candidates {
        match run_command(program, args) {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(e),
        }
    }
    Err(format!(
        "failed to print {}: {}",
        path.display(),
        errors.join("; ")
    ))
}

fn run_command(program: &str, args: &[String]) -> Result<(), String> {
    let invocation = format!("{program} {}", args.join(" "));
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to start `{invocation}`: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    let detail = if detail.is_empty() {
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    } else {
        detail.to_string()
    };
    let detail = if detail.is_empty() {
        "<no output>".to_string()
    } else {
        detail
    };
    Err(format!(
        "`{invocation}` exited with {}: {detail}",
        output.status
    ))
}
