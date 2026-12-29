mod common;
use common::unique_temp_path as temp_settings_path;

use decompilation_craft::decompilers::options::{DecompilerOptions, IntegerFormat};
use decompilation_craft::settings::Settings;
use std::path::PathBuf;

#[test]
fn settings_round_trip_all_non_default_fields() {
    // Nested parent that does not exist yet: save() must create it.
    let path = temp_settings_path("roundtrip").join("nested/settings.txt");
    let mut deopt = DecompilerOptions::defaults();
    deopt
        .apply_key_value("integer_format", "dec")
        .expect("valid");
    deopt.apply_key_value("goto_folds", "0").expect("valid");
    deopt
        .apply_key_value("file_line_comments", "1")
        .expect("valid");
    deopt.apply_key_value("indent_width", "4").expect("valid");
    deopt
        .apply_key_value("max_instructions_per_function", "500")
        .expect("valid");
    let original = Settings {
        theme: "dark".to_string(),
        backend: "ghidra".to_string(),
        syntax: false,
        att_syntax: true,
        assembler_override: Some("LLVM / Clang 'as'".to_string()),
        view: "listing".to_string(),
        show_functions: false,
        show_output: false,
        show_types: false,
        window_w: 1600,
        window_h: 1000,
        bookmarks: vec![0x401000, 0x4020A0],
        decompiler_options: deopt,
    };
    original.save(&path).expect("save should succeed");
    let loaded = Settings::load(&path);
    assert_eq!(loaded, original);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(path.parent().expect("nested parent"));
}

#[test]
fn settings_defaults_when_file_missing() {
    let path = temp_settings_path("missing");
    assert!(!path.exists());
    let loaded = Settings::load(&path);
    assert_eq!(loaded, Settings::defaults());
    assert_eq!(loaded.theme, "system");
    assert_eq!(loaded.backend, "hexrays");
    assert!(loaded.syntax);
    assert!(!loaded.att_syntax);
    assert_eq!(loaded.view, "pseudocode");
    assert!(loaded.show_functions && loaded.show_output && loaded.show_types);
    assert_eq!(loaded.window_w, 0);
    assert_eq!(loaded.window_h, 0);
    assert!(loaded.bookmarks.is_empty(), "bookmarks default to empty");
    assert_eq!(
        loaded.decompiler_options,
        DecompilerOptions::defaults(),
        "missing deopt keys keep option defaults"
    );
}

#[test]
fn settings_deopt_keys_round_trip_and_malformed_fall_back() {
    let path = temp_settings_path("deopt");
    std::fs::write(
        &path,
        concat!(
            "deopt_goto_folds\t0\n",
            "deopt_integer_format\tdec\n",
            "deopt_indent_width\t99\n",
            "deopt_max_instructions_per_function\txyz\n",
            "deopt_brace_style\tbogus\n",
            "deopt_unknown_key\t1\n",
            "deopt_file_line_comments\ton\n",
        ),
    )
    .expect("write fixture");
    let loaded = Settings::load(&path);
    let d = &loaded.decompiler_options;
    assert!(!d.goto_folds, "valid bool applied");
    assert_eq!(d.integer_format, IntegerFormat::Decimal);
    assert_eq!(d.indent_width, 2, "out-of-range indent keeps default");
    assert_eq!(
        d.max_instructions_per_function, 0,
        "malformed int keeps default"
    );
    assert_eq!(
        d.brace_style.as_str(),
        "own",
        "malformed enum keeps default"
    );
    assert!(d.file_line_comments);
    assert!(d.jumptable_recovery, "untouched option keeps default");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn settings_malformed_and_unknown_lines_fall_back_per_field() {
    let path = temp_settings_path("malformed");
    // Valid overrides, malformed values, unknown keys and junk lines.
    std::fs::write(
        &path,
        concat!(
            "theme\tlight\n",
            "backend\tcpp\n",
            "syntax\tmaybe\n",
            "att_syntax\t1\n",
            "view\tbogus-view\n",
            "show_output\t0\n",
            "window_w\tnot-a-number\n",
            "window_h\t720\n",
            "bookmark\t4020A0\n",
            "bookmark\tZZZ-not-hex\n",
            "bookmark\t401000\n",
            "bookmark\t4020A0\n",
            "unknown_key\twhatever\n",
            "no-separator-here\n",
            "\n",
            "# a comment\n",
        ),
    )
    .expect("write fixture");
    let loaded = Settings::load(&path);
    assert_eq!(loaded.theme, "light");
    assert_eq!(loaded.backend, "cpp");
    assert!(loaded.syntax, "malformed bool keeps the default (true)");
    assert!(loaded.att_syntax);
    assert_eq!(loaded.view, "pseudocode", "invalid view keeps default");
    assert!(loaded.show_functions, "untouched pane keeps default");
    assert!(!loaded.show_output);
    assert!(loaded.show_types, "untouched pane keeps default");
    assert_eq!(loaded.window_w, 0, "malformed size keeps 0 (unset)");
    assert_eq!(loaded.window_h, 720);
    assert_eq!(
        loaded.bookmarks,
        vec![0x401000, 0x4020A0],
        "bookmarks parse as hex, malformed ignored, sorted + deduped"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn settings_empty_backend_and_theme_keep_defaults() {
    let path = temp_settings_path("emptyvals");
    std::fs::write(&path, "theme\tneon\nbackend\t\nview\tHEX\n").expect("write fixture");
    let loaded = Settings::load(&path);
    assert_eq!(loaded.theme, "system", "unknown theme keeps default");
    assert_eq!(loaded.backend, "hexrays", "empty backend keeps default");
    assert_eq!(loaded.view, "hex", "view is normalised to lowercase");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn settings_path_from_env_honours_dc_settings() {
    // The only test in this binary that mutates the process env or calls
    // path_from_env; it saves and restores DC_SETTINGS around itself.
    // (Resolution order for XDG/HOME/fallback is unit-tested in
    // src/settings.rs without touching the process env.)
    let saved = std::env::var_os("DC_SETTINGS");
    // SAFETY (edition 2024): set_var/remove_var are unsafe; no other
    // test in this binary reads or mutates the env concurrently
    // (cargo runs tests in threads of one process, and the others
    // only use explicit temp paths).
    unsafe {
        std::env::set_var("DC_SETTINGS", "/tmp/dc-settings-env-test.txt");
    }
    let resolved = Settings::path_from_env();
    unsafe {
        match &saved {
            Some(value) => std::env::set_var("DC_SETTINGS", value),
            None => std::env::remove_var("DC_SETTINGS"),
        }
    }
    assert_eq!(resolved, PathBuf::from("/tmp/dc-settings-env-test.txt"));
}

#[test]
fn settings_assembler_override_round_trip_and_clear() {
    use decompilation_craft::settings::validate_assembler_override;
    let path = temp_settings_path("assembler-override");
    let mut settings = Settings::defaults();
    assert_eq!(settings.assembler_override(), None, "absent = auto-detect");
    assert!(settings.set_assembler_override("  LLVM / Clang 'as'  "));
    assert_eq!(settings.assembler_override(), Some("LLVM / Clang 'as'"));
    assert_eq!(
        validate_assembler_override("  Custom As \t"),
        Some("Custom As".to_string()),
        "leading/trailing whitespace stripped"
    );
    settings.save(&path).expect("save should succeed");
    let text = std::fs::read_to_string(&path).expect("read settings");
    assert!(text.contains("assembler_override\tLLVM / Clang 'as'\n"));
    let mut loaded = Settings::load(&path);
    assert_eq!(loaded, settings);
    assert_eq!(loaded.assembler_override(), Some("LLVM / Clang 'as'"));
    assert!(loaded.set_assembler_override("auto"));
    assert_eq!(loaded.assembler_override(), Some("auto"));
    assert!(loaded.set_assembler_override(""));
    assert_eq!(loaded.assembler_override(), None);
    loaded.save(&path).expect("save cleared override");
    assert_eq!(Settings::load(&path).assembler_override(), None);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn settings_assembler_override_malformed_and_too_long_ignored() {
    let path = temp_settings_path("assembler-bad");
    let too_long = "A".repeat(65);
    std::fs::write(
        &path,
        format!(
            "assembler_override\tGNU AS\n\
             assembler_override\t{too_long}\n\
             assembler_override\tAsm\x01Name\n\
             assembler_override\tCafé As\n"
        ),
    )
    .expect("write fixture");
    let mut loaded = Settings::load(&path);
    assert_eq!(
        loaded.assembler_override(),
        Some("GNU AS"),
        "malformed/too-long lines ignored"
    );
    assert!(!loaded.set_assembler_override(&too_long));
    assert_eq!(loaded.assembler_override(), Some("GNU AS"));
    assert!(!loaded.set_assembler_override("GNU\tAS"));
    assert_eq!(loaded.assembler_override(), Some("GNU AS"));
    assert!(loaded.set_assembler_override(&"A".repeat(64)));
    assert_eq!(loaded.assembler_override().map(str::len), Some(64));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn settings_assembler_override_absent_and_empty_are_none() {
    let path = temp_settings_path("assembler-absent");
    std::fs::write(&path, "theme\tdark\nassembler_override\t   \n").expect("write fixture");
    assert_eq!(Settings::load(&path).assembler_override(), None);
    let _ = std::fs::remove_file(&path);
    let path2 = temp_settings_path("assembler-no-key");
    std::fs::write(&path2, "theme\tdark\n").expect("write fixture");
    assert_eq!(Settings::load(&path2).assembler_override(), None);
    let _ = std::fs::remove_file(&path2);
}

// Migrated from src/settings.rs `mod tests` (path_from_env_vars widened to pub).

#[test]
fn path_resolution_order_without_process_env() {
    let settled = |vars: &[(&str, &str)]| {
        let vars: Vec<(&str, std::ffi::OsString)> = vars
            .iter()
            .map(|(k, v)| (*k, std::ffi::OsString::from(v)))
            .collect();
        decompilation_craft::settings::path_from_env_vars(|name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        })
    };
    assert_eq!(
        settled(&[("DC_SETTINGS", "/tmp/dc.txt"), ("HOME", "/h")]),
        PathBuf::from("/tmp/dc.txt")
    );
    assert_eq!(
        settled(&[("DC_SETTINGS", ""), ("XDG_CONFIG_HOME", "/xdg")]),
        PathBuf::from("/xdg/decompilation-craft/settings.txt")
    );
    assert_eq!(
        settled(&[("HOME", "/home/u")]),
        PathBuf::from("/home/u/.config/decompilation-craft/settings.txt")
    );
    assert_eq!(
        settled(&[]),
        PathBuf::from("./.decompilation-craft-settings.txt")
    );
}

#[test]
fn settings_round_trip_every_registered_backend() {
    use decompilation_craft::decompilers;
    use std::collections::HashSet;

    let backends = decompilers::all();
    assert!(!backends.is_empty(), "no decompiler backends registered");
    let mut seen = HashSet::new();
    for backend in &backends {
        let id = backend.id();
        assert!(seen.insert(id), "duplicate backend id {id}");
        assert!(
            !backend.name().is_empty(),
            "backend {id} has no display name"
        );

        let path = temp_settings_path(&format!("backend-{id}"));
        let mut settings = Settings::defaults();
        settings.backend = id.to_string();
        settings.save(&path).expect("save should succeed");
        let loaded = Settings::load(&path);
        assert_eq!(loaded.backend, id, "backend {id} must survive save/load");
        let _ = std::fs::remove_file(&path);

        let resolved = decompilers::by_id(id);
        assert_eq!(resolved.id(), id, "by_id({id:?}) returned another backend");
        assert_eq!(
            resolved.name(),
            backend.name(),
            "by_id({id:?}) display name differs from all()"
        );
    }
}
