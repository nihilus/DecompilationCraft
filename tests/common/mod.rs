//! Shared helpers for integration tests.
//!
//! Inclusion: add `mod common;` at the top of a test file, then call
//! e.g. `common::hex_decode(..)` or import a helper directly
//! (`use common::hex_decode;`). This directory is not itself a test
//! target (cargo only treats top-level `tests/*.rs` files as targets).
#![allow(dead_code)]

pub mod classfile;

pub mod dex;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn unique_counter() -> usize {
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Decode an even-length hex string (no separators) into bytes.
/// Panics on odd length or non-hex input, like the per-file helpers
/// this replaces.
pub fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex_decode: odd-length input");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A fresh, not-yet-created file path under the system temp dir,
/// unique per process + call. Parent directories are NOT created;
/// callers that save files through a creating API work as-is.
pub fn unique_temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "dc-test-{}-{name}-{}.txt",
        std::process::id(),
        unique_counter()
    ))
}

/// A fresh, not-yet-created path embedding `name` verbatim (no forced
/// extension, unlike `unique_temp_path`): callers pass e.g. `"out.pdf"`
/// or `"point.h"` and rely on that substring/extension being present
/// exactly as given. Parent directories are NOT created.
pub fn unique_temp_path_named(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "dc-test-{}-{name}-{}",
        std::process::id(),
        unique_counter()
    ))
}

/// Like `unique_temp_path_named`, but the trailing extension of `name`
/// stays trailing: the unique counter goes before it (`"point.h"` ->
/// `dc-test-<pid>-point-<counter>.h`). Use when the path is handed to
/// code that dispatches on `Path::extension` (e.g. `--header`), where
/// `point.h-<counter>` would not be recognised as `.h`. Names without
/// an extension behave like `unique_temp_path_named`.
pub fn unique_temp_path_with_extension(name: &str) -> PathBuf {
    let (stem, ext) = match name.rfind('.') {
        Some(0) | None => (name, None),
        Some(dot) => (&name[..dot], Some(&name[dot + 1..])),
    };
    let base = format!("dc-test-{}-{stem}-{}", std::process::id(), unique_counter());
    let file_name = match ext {
        Some(ext) if !ext.is_empty() => format!("{base}.{ext}"),
        _ => base,
    };
    std::env::temp_dir().join(file_name)
}

/// A fresh temp directory (stale contents removed, then created).
pub fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dc-test-{}-{label}-{}",
        std::process::id(),
        unique_counter()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Write `content` to a fresh unique temp file and return its path.
pub fn write_temp_file(label: &str, ext: &str, content: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "dc-test-{}-{label}-{}.{ext}",
        std::process::id(),
        unique_counter()
    ));
    std::fs::write(&path, content).expect("write temp file");
    path
}

/// Repository root (the crate manifest directory).
pub fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
