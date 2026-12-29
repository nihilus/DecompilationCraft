//! Library test for the Wine IDA shim export surface.
//!
//! `tools/wine-ida-shim/ida64.def` must keep exporting at least 1600
//! symbols. The `STUB_` count in `shim.c` is reported only: stubs are
//! still expected, so the count is not asserted yet.

use std::path::Path;

#[test]
fn shim_exports_at_least_1600() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let def_path = root.join("tools/wine-ida-shim/ida64.def");
    let def = std::fs::read_to_string(&def_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", def_path.display()));
    let non_empty = def.lines().filter(|line| !line.trim().is_empty()).count();
    // Minus the `LIBRARY` and `EXPORTS` header lines.
    let exports = non_empty.saturating_sub(2);

    let shim_path = root.join("tools/wine-ida-shim/shim.c");
    let shim = std::fs::read_to_string(&shim_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", shim_path.display()));
    let stub_count = shim.matches("STUB_").count();
    eprintln!("shim.c STUB_ occurrences: {stub_count} (exports in ida64.def: {exports})");

    assert!(
        exports >= 1600,
        "ida64.def must export at least 1600 symbols, got {exports} \
         ({non_empty} non-empty lines minus 2 headers)"
    );
}
