//! Wiring test: demo database -> Hex-Rays backend -> shared IR ->
//! `types::infer_types`, through the public library API only.
//!
//! `decompilers::decompile_ir` is `pub` (in `decompilers/mod.rs`), but
//! for the demo database (`format == "demo"`) it returns
//! `IrFunction::from_pseudo`, which lowers every pseudocode line to an
//! `IrStmt::Raw` statement and nothing else. `infer_types` collects
//! evidence only from `Assign`/`Store`/`Phi`/`Call`/`Return`/`Branch`
//! statements and ignores `Raw`, so its map is expected to be empty on
//! the demo database today. The second test therefore asserts only
//! that `infer_types` returns without panicking (and that any entries
//! it does return are well-formed), rather than asserting the map is
//! non-empty; the map is printed so a future structured demo lowering
//! that starts populating it is visible in test output.

use decompilation_craft::decompilers::types::infer_types;
use decompilation_craft::decompilers::{by_id, decompile_ir};
use decompilation_craft::sample::demo_database;

#[test]
fn hexrays_backend_decompiles_demo_check_license() {
    let db = demo_database();
    let idx = db
        .function_by_name("check_license")
        .expect("demo database has check_license");
    let func = &db.functions[idx];

    let lines = by_id("hexrays").decompile(&db, func);

    assert!(
        !lines.is_empty(),
        "hexrays decompile of check_license returned no lines"
    );
    assert!(
        lines[0].text.contains("check_license"),
        "first decompiled line should name check_license, got {:?}",
        lines[0].text
    );
}

#[test]
fn infer_types_on_demo_ir_returns_without_panic() {
    let db = demo_database();
    let idx = db
        .function_by_name("check_license")
        .expect("demo database has check_license");
    let func = &db.functions[idx];

    let ir = decompile_ir(&db, func);
    assert_eq!(ir.name, "check_license");

    // Empty is expected here (demo IR is Raw-only, see module docs);
    // reaching the assertions below is the no-panic check.
    let types = infer_types(&ir);
    eprintln!("infer_types(demo check_license IR) -> {types:?}");
    assert!(
        types
            .iter()
            .all(|(var, ty)| !var.is_empty() && !ty.is_empty()),
        "infer_types returned a malformed entry: {types:?}"
    );
}
