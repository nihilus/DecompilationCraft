use decompilation_craft::{plugins::PluginContext, sample::demo_database};

#[test]
fn plugin_context_from_demo_database() {
    let db = demo_database();
    let ctx = PluginContext::from_db(&db);

    // heads: (addr, len, mnemonic, operands) per instruction, in
    // function order, so the first head is the first function's
    // first instruction.
    assert!(!ctx.heads.is_empty(), "heads is empty");
    assert_eq!(ctx.heads[0].0, db.functions[0].addr);

    // pseudocode: (func addr, plain() lines joined with "\n").
    assert!(!ctx.pseudocode.is_empty(), "pseudocode is empty");
    let check_idx = db
        .function_by_name("check_license")
        .expect("demo database has check_license");
    let check = &db.functions[check_idx];
    let check_pseudo = ctx
        .pseudocode
        .iter()
        .find(|(addr, _)| *addr == check.addr)
        .map(|(_, text)| text.as_str())
        .expect("pseudocode has a check_license entry");
    assert!(
        check_pseudo.contains("_start") || check_pseudo.contains("check_license"),
        "check_license pseudocode lacks \"_start\" or \"check_license\":\n{check_pseudo}"
    );

    // dbinfo: (is64, is_be, min_ea, max_ea, entry).
    let (_is64, _is_be, min_ea, max_ea, entry) = ctx.dbinfo;
    assert_eq!(entry, db.entry);
    assert!(
        min_ea <= entry && entry <= max_ea,
        "entry {entry:#x} outside [{min_ea:#x}, {max_ea:#x}]"
    );

    // symbols: (addr, name) per function (plus addressed imports).
    assert!(
        ctx.symbols
            .iter()
            .any(|(addr, name)| *addr == check.addr && name == "check_license"),
        "symbols lacks a check_license entry at {:#x}: {:?}",
        check.addr,
        ctx.symbols
    );
}
