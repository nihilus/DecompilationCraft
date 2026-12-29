mod common;

use decompilation_craft::plugins::{PluginHost, load_manifest_dir};
use std::fs;
use std::path::{Path, PathBuf};

fn rustc_path() -> std::ffi::OsString {
    if let Some(cargo) = std::env::var_os("CARGO") {
        let candidate = Path::new(&cargo)
            .parent()
            .map(|d| d.join("rustc"))
            .unwrap_or_else(|| PathBuf::from("rustc"));
        if candidate.exists() {
            return candidate.into_os_string();
        }
    }
    "rustc".into()
}

const PLUGIN_SRC: &str = r#"
use std::ffi::{c_char, c_int};

#[repr(C)]
pub struct DcPlugin {
    pub name: *const c_char,
    pub version: *const c_char,
    pub agree: Option<extern "C" fn(*const c_char, *const c_char) -> c_int>,
    pub run: Option<extern "C" fn() -> c_int>,
    pub decompile: Option<extern "C" fn(*const c_char, *mut c_char, c_int) -> c_int>,
    pub term: Option<extern "C" fn() -> c_int>,
}

unsafe impl Sync for DcPlugin {}

static PLUGIN: DcPlugin = DcPlugin {
    name: b"autoload-test\0".as_ptr() as *const c_char,
    version: b"1.0\0".as_ptr() as *const c_char,
    agree: None,
    run: None,
    decompile: None,
    term: None,
};

#[no_mangle]
pub extern "C" fn decompilationcraft_plugin_entry() -> *const DcPlugin {
    &PLUGIN
}
"#;

#[test]
fn load_manifest_dir_loads_native_entry() {
    let dir = common::unique_temp_dir("native");
    let src = dir.join("autoload_test_plugin.rs");
    let lib = dir.join("autoload_test_plugin.so");
    fs::write(&src, PLUGIN_SRC).expect("write plugin source");

    let built = std::process::Command::new(rustc_path())
        .args(["--edition", "2021", "--crate-type", "cdylib"])
        .arg(&src)
        .arg("-o")
        .arg(&lib)
        .output();
    let built = match built {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping: rustc not found ({e})");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("running rustc: {e}"),
    };
    assert!(
        built.status.success(),
        "rustc failed:\n{}",
        String::from_utf8_lossy(&built.stderr)
    );

    fs::write(
        dir.join("autoload_test.dcplugin"),
        "name=autoload-test\nkind=native\nentry=autoload_test_plugin.so\nenabled=true\n",
    )
    .expect("write manifest");

    let mut host = PluginHost::new();
    assert!(
        !host.names().iter().any(|(n, _, _, _)| n == "autoload-test"),
        "plugin must not be registered before manifest load"
    );
    let lines = load_manifest_dir(&mut host, &dir);
    assert!(
        lines.iter().any(|l| l.contains("loaded autoload-test")),
        "load lines missing autoload-test: {lines:?}"
    );
    assert!(
        host.names().iter().any(|(n, v, kind, enabled)| {
            n == "autoload-test" && v == "1.0" && *kind == "native" && *enabled
        }),
        "host does not list autoload-test: {:?}",
        host.names()
    );

    drop(host);
    fs::remove_dir_all(&dir).expect("cleanup temp dir");
}

#[test]
fn load_manifest_dir_missing_dir_is_best_effort() {
    let dir = common::unique_temp_dir("missing").join("no-such-dir");
    let mut host = PluginHost::new();
    let before = host.names().len();
    let lines = load_manifest_dir(&mut host, &dir);
    assert!(lines.is_empty(), "missing dir produced lines: {lines:?}");
    assert_eq!(host.names().len(), before);
}
