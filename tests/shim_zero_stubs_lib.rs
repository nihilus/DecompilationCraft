//! Library test for the Wine IDA shim stub elimination.
//!
//! `tools/wine-ida-shim/shim.c` must contain no `STUB_` stubs, and
//! `tools/wine-ida-shim/ida64.def` must keep exporting at least 1700
//! symbols.

use std::path::Path;

#[test]
fn shim_has_zero_stubs_and_exports_at_least_1700() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    let shim_path = root.join("tools/wine-ida-shim/shim.c");
    let shim = std::fs::read_to_string(&shim_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", shim_path.display()));
    let stub_count = shim.matches("STUB_").count();
    assert!(
        !shim.contains("STUB_"),
        "shim.c must contain no STUB_ stubs, found {stub_count} occurrence(s) in {}",
        shim_path.display()
    );

    let def_path = root.join("tools/wine-ida-shim/ida64.def");
    let def = std::fs::read_to_string(&def_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", def_path.display()));
    let non_empty = def.lines().filter(|line| !line.trim().is_empty()).count();
    // Minus the `LIBRARY` and `EXPORTS` header lines.
    let exports = non_empty.saturating_sub(2);
    assert!(
        exports >= 1700,
        "ida64.def must export at least 1700 symbols, got {exports} \
         ({non_empty} non-empty lines minus 2 headers)"
    );
}
