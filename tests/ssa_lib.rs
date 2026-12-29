use decompilation_craft::decompilers::ssa::SsaFunction;
use decompilation_craft::decompilers::{decompile_ssa, decompile_ssa_lines};
use decompilation_craft::sample::demo_database;

#[test]
fn ssa_lines_and_blocks_for_check_license() {
    let db = demo_database();
    let idx = db
        .function_by_name("check_license")
        .expect("demo database has check_license");
    let func = &db.functions[idx];

    let lines = decompile_ssa_lines(func);
    assert!(!lines.is_empty(), "SSA lines for check_license are empty");
    let joined = lines.join("\n");
    assert!(
        joined.contains("ssa") || joined.contains(&func.name),
        "SSA output lacks an \"ssa\" header or the function name:\n{joined}"
    );

    let ssa: SsaFunction = decompile_ssa(func);
    assert_eq!(ssa.name, func.name);
    assert!(
        !ssa.blocks.is_empty(),
        "SSA function for check_license has no blocks"
    );
}
