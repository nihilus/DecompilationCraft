mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation-craft") {
        return Command::new(p);
    }
    if let Some(p) = option_env!("CARGO_BIN_EXE_decompilation_craft") {
        return Command::new(p);
    }
    let exe = std::env::current_exe().expect("test exe path");
    let profile = exe.parent().and_then(|p| p.parent()).expect("profile dir");
    Command::new(profile.join("decompilation-craft"))
}

fn run(args: &[&str], settings: Option<&Path>) -> Output {
    let mut cmd = bin();
    cmd.args(args);
    if let Some(path) = settings {
        cmd.env("DC_SETTINGS", path);
    } else {
        cmd.env_remove("DC_SETTINGS");
    }
    cmd.output().expect("run binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn sample_elf() -> PathBuf {
    let path = common::unique_temp_path_with_extension("asmovr-elf");
    let src = common::unique_temp_path_with_extension("asmovr-src.c");
    std::fs::write(&src, "int main(void) { return 42; }\n").expect("write source");
    let out = Command::new("gcc")
        .args(["-O0", "-o"])
        .arg(&path)
        .arg(&src)
        .output()
        .expect("run gcc");
    assert!(
        out.status.success(),
        "gcc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_file(&src);
    path
}

fn config_assembler(out: &Output) -> String {
    let s = stdout(out);
    assert!(
        out.status.success(),
        "dump-config failed: {s} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rest = s
        .strip_prefix('{')
        .and_then(|t| t.split("\"assembler\":").nth(1))
        .expect("assembler field present in dump-config JSON");
    let value = rest.split(',').next().expect("assembler value");
    assert!(
        value.starts_with('"'),
        "assembler should be a JSON string: {value}"
    );
    let end = value[1..].find('"').expect("closing quote");
    let raw = &value[1..1 + end];
    // Unescape the two sequences our json_escape emits for allowed input.
    raw.replace("\\\"", "\"").replace("\\\\", "\\")
}

#[test]
fn dump_config_custom_assembler_and_auto() {
    let elf = sample_elf();
    let path = elf.to_str().expect("utf8 path");
    let auto = config_assembler(&run(&["--dump-config", path], None));
    assert!(
        !auto.is_empty() && auto != "null",
        "auto-detected assembler should be a real label, got {auto:?}"
    );
    let overridden = config_assembler(&run(
        &["--dump-config", path, "--assembler", "Custom As"],
        None,
    ));
    assert_eq!(overridden, "Custom As");
    let cleared = config_assembler(&run(
        &[
            "--dump-config",
            path,
            "--assembler",
            "Custom As",
            "--assembler",
            "auto",
        ],
        None,
    ));
    assert_eq!(cleared, auto, "--assembler auto restores auto-detection");
    let _ = std::fs::remove_file(&elf);
}

#[test]
fn dump_config_preset_with_spaces_and_quotes() {
    let elf = sample_elf();
    let path = elf.to_str().expect("utf8 path");
    let preset = "LLVM / Clang 'as'";
    let from_cli = config_assembler(&run(&["--dump-config", path, "--assembler", preset], None));
    assert_eq!(from_cli, preset);

    let settings = common::unique_temp_path("asmovr-preset");
    let mut s = decompilation_craft::settings::Settings::defaults();
    assert!(s.set_assembler_override(preset));
    s.save(&settings).expect("save settings");
    let from_settings = config_assembler(&run(&["--dump-config", path], Some(&settings)));
    assert_eq!(from_settings, preset);
    assert_eq!(s.assembler_override(), Some(preset));
    let _ = std::fs::remove_file(&settings);
    let _ = std::fs::remove_file(&elf);
}

#[test]
fn assembler_precedence_cli_over_settings_over_detection() {
    let elf = sample_elf();
    let path = elf.to_str().expect("utf8 path");
    let auto = config_assembler(&run(&["--dump-config", path], None));
    let settings = common::unique_temp_path("asmovr-precedence");
    std::fs::write(&settings, "assembler_override\tNASM\n").expect("write settings");
    assert_eq!(
        config_assembler(&run(&["--dump-config", path], Some(&settings))),
        "NASM",
        "Settings override beats loader detection"
    );
    assert_eq!(
        config_assembler(&run(
            &["--assembler", "MASM", "--dump-config", path],
            Some(&settings)
        )),
        "MASM",
        "CLI --assembler beats Settings override"
    );
    assert_eq!(
        config_assembler(&run(
            &["--dump-config", path, "--assembler", "auto"],
            Some(&settings)
        )),
        auto,
        "--assembler auto clears both CLI and Settings overrides"
    );
    let _ = std::fs::remove_file(&settings);
    let _ = std::fs::remove_file(&elf);
}

#[test]
fn assembler_flag_validation_and_headless_guard() {
    let elf = sample_elf();
    let path = elf.to_str().expect("utf8 path");
    let missing = run(&["--dump-config", path, "--assembler"], None);
    assert_eq!(missing.status.code(), Some(2));
    let long = "A".repeat(65);
    let too_long = run(&["--dump-config", path, "--assembler", &long], None);
    assert_eq!(too_long.status.code(), Some(2));
    let bad = run(&["--dump-config", path, "--assembler", "Bad\x01Name"], None);
    assert_eq!(bad.status.code(), Some(2));
    let gui = run(&["--assembler", "NASM"], None);
    assert_eq!(gui.status.code(), Some(2));
    let _ = std::fs::remove_file(&elf);
}
