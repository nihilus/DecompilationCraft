//! Tests for `.gnu_debuglink` / `.gnu_debugaltlink`
//! separate-debug-file loading in `src/symbols/dwarf.rs`:
//! parsing/CRC/build-id/search-order on synthetic inputs (no tools
//! needed), plus end-to-end `gcc`/`objcopy` builds of a stripped
//! binary whose DWARF lives in sibling `.debug` files, skipped
//! when those tools are unavailable.

use decompilation_craft::formats;
use decompilation_craft::symbols::dwarf::{
    apply_external_debugaltlink, apply_external_debuglink, crc32_ieee, debug_file_candidates,
    elf_gnu_build_id, find_debug_file, parse_debugaltlink, parse_debuglink,
};
use std::path::{Path, PathBuf};
use std::process::Command;

fn debuglink_section(name: &str, crc: u32) -> Vec<u8> {
    let mut v = name.as_bytes().to_vec();
    v.push(0);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v.extend_from_slice(&crc.to_le_bytes());
    v
}

#[test]
fn parse_debuglink_and_crc_on_synthetic_bytes() {
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
    let bytes = debuglink_section("hello.debug", crc32_ieee(b"fake debug file"));
    assert_eq!(
        parse_debuglink(&bytes).unwrap(),
        ("hello.debug".to_string(), crc32_ieee(b"fake debug file"))
    );
    // Name needing padding, and malformed inputs.
    assert_eq!(
        parse_debuglink(&debuglink_section("ab", 7)).unwrap(),
        ("ab".to_string(), 7)
    );
    assert!(parse_debuglink(b"unterminated").is_err());
    assert!(parse_debuglink(b"ab\0\x01\x02").is_err());
}

#[test]
fn parse_debugaltlink_on_synthetic_bytes() {
    let id: Vec<u8> = (0u8..20).collect();
    let mut bytes = b"alt.debug\0".to_vec();
    bytes.extend_from_slice(&id);
    assert_eq!(
        parse_debugaltlink(&bytes).unwrap(),
        ("alt.debug".to_string(), id.clone())
    );
    // No padding between name and build-id, unlike debuglink.
    let mut short = b"ab\0".to_vec();
    short.extend_from_slice(&id);
    assert_eq!(parse_debugaltlink(&short).unwrap(), ("ab".to_string(), id));
    assert!(parse_debugaltlink(b"unterminated").is_err());
    assert!(parse_debugaltlink(b"alt.debug\0").is_err()); // no build-id
    let mut truncated = b"alt.debug\0".to_vec();
    truncated.extend_from_slice(&[0u8; 19]);
    assert!(parse_debugaltlink(&truncated).is_err()); // below the 20-byte floor
}

#[test]
fn find_debug_file_search_order() {
    let main = Path::new("/tmp/main/hello");
    let cands = debug_file_candidates(main, "hello.debug", Some("66c67ae935c3"));
    assert_eq!(
        cands,
        vec![
            PathBuf::from("/tmp/main/hello.debug"),
            PathBuf::from("/tmp/main/.debug/hello.debug"),
            PathBuf::from("/usr/lib/debug/tmp/main/hello.debug"),
            PathBuf::from("/usr/lib/debug/.build-id/66/c67ae935c3.debug"),
        ]
    );

    // On-disk: .debug/ is found when the same-directory slot is empty,
    // and the same-directory slot wins when both exist.
    let root = std::env::temp_dir().join(format!("decomp_debuglink_find_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let main_dir = root.join("main");
    let dot_debug = main_dir.join(".debug");
    std::fs::create_dir_all(&dot_debug).unwrap();
    let main_path = main_dir.join("hello");
    std::fs::write(&main_path, b"elf").unwrap();
    std::fs::write(dot_debug.join("hello.debug"), b"dbg").unwrap();
    assert_eq!(
        find_debug_file(&main_path, "hello.debug", None),
        Some(dot_debug.join("hello.debug"))
    );
    std::fs::write(main_dir.join("hello.debug"), b"dbg").unwrap();
    assert_eq!(
        find_debug_file(&main_path, "hello.debug", None),
        Some(main_dir.join("hello.debug"))
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn tool_ok(prog: &str) -> bool {
    Command::new(prog)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn run(dir: &Path, prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .current_dir(dir)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn separate_debug_file_applies_and_crc_mismatch_skips() {
    if !tool_ok("gcc") || !tool_ok("objcopy") || !tool_ok("strip") {
        return; // skip-if-tools-missing
    }
    let dir = std::env::temp_dir().join(format!("decomp_debuglink_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("hello.c"),
        "static int helper(int x) { int y = x + 41; return y; }\n\
         int main(void) { return helper(1) == 42 ? 0 : 1; }\n",
    )
    .unwrap();
    assert!(
        run(
            &dir,
            "gcc",
            &["-g", "-Wl,--build-id", "-o", "hello", "hello.c"]
        ),
        "gcc build"
    );
    assert!(
        run(
            &dir,
            "objcopy",
            &["--only-keep-debug", "hello", "hello.debug"]
        ),
        "objcopy --only-keep-debug"
    );
    assert!(run(&dir, "strip", &["hello"]), "strip");
    assert!(
        run(
            &dir,
            "objcopy",
            &["--add-gnu-debuglink=hello.debug", "hello"]
        ),
        "objcopy --add-gnu-debuglink"
    );

    let main_path = dir.join("hello");
    let bytes = std::fs::read(&main_path).unwrap();
    let mut db = formats::load(&bytes, Some(main_path.clone())).unwrap();
    // symbols::apply (run by formats::load) follows .gnu_debuglink, so
    // helper is already renamed without an explicit apply call.
    assert!(
        db.functions.iter().any(|f| f.name == "helper"),
        "helper renamed by the load path via .gnu_debuglink"
    );
    assert_eq!(
        db.load_messages
            .iter()
            .filter(|m| m.contains(".gnu_debuglink") && m.contains("CRC"))
            .count(),
        1,
        "debuglink summary logged exactly once, got {:?}",
        db.load_messages
    );

    let msgs = apply_external_debuglink(&mut db, Some(&main_path));
    assert!(
        msgs.iter()
            .any(|m| m.contains(".gnu_debuglink") && m.contains("CRC")),
        "expected a debuglink summary, got {msgs:?}"
    );
    let helper = db
        .functions
        .iter()
        .find(|f| f.name == "helper")
        .expect("helper renamed from the separate debug file");
    assert!(
        helper.debug_locals.iter().any(|l| l == "y"),
        "helper locals copied from external DWARF, got {:?}",
        helper.debug_locals
    );

    // Corrupt the debug file: CRC mismatch must skip it entirely.
    let mut dbg = std::fs::read(dir.join("hello.debug")).unwrap();
    let last = dbg.len() - 1;
    dbg[last] ^= 0xff;
    std::fs::write(dir.join("hello.debug"), &dbg).unwrap();
    let mut db2 = formats::load(&bytes, Some(main_path.clone())).unwrap();
    let msgs2 = apply_external_debuglink(&mut db2, Some(&main_path));
    assert!(
        msgs2.iter().any(|m| m.contains("CRC mismatch")),
        "expected a CRC mismatch message, got {msgs2:?}"
    );
    assert!(db2.functions.iter().all(|f| f.name != "helper"));

    let _ = std::fs::remove_dir_all(&dir);
}

/// The alternate file's GNU build-id, read back with `readelf -n`
/// (independent of the code under test); `None` when unavailable.
fn readelf_build_id(dir: &Path, file: &str) -> Option<Vec<u8>> {
    let out = Command::new("readelf")
        .args(["-n", file])
        .current_dir(dir)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let hex = text
        .lines()
        .find_map(|l| l.split("Build ID:").nth(1))?
        .trim();
    let mut id = Vec::with_capacity(hex.len() / 2);
    let mut chars = hex.chars();
    while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        id.push(u8::from_str_radix(&format!("{a}{b}"), 16).ok()?);
    }
    Some(id)
}

#[test]
fn separate_debugalt_file_applies_when_debuglink_file_removed_and_mismatch_skips() {
    if !tool_ok("gcc") || !tool_ok("objcopy") || !tool_ok("strip") || !tool_ok("readelf") {
        return; // skip-if-tools-missing
    }
    let dir = std::env::temp_dir().join(format!("decomp_debugaltlink_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("hello.c"),
        "static int helper(int x) { int y = x + 41; return y; }\n\
         int main(void) { return helper(1) == 42 ? 0 : 1; }\n",
    )
    .unwrap();
    assert!(
        run(
            &dir,
            "gcc",
            &["-g", "-Wl,--build-id", "-o", "hello", "hello.c"]
        ),
        "gcc build"
    );
    assert!(
        run(
            &dir,
            "objcopy",
            &["--only-keep-debug", "hello", "hello.debug"]
        ),
        "objcopy --only-keep-debug (debuglink file)"
    );
    assert!(
        run(
            &dir,
            "objcopy",
            &["--only-keep-debug", "hello", "alt.debug"]
        ),
        "objcopy --only-keep-debug (altlink file)"
    );
    assert!(run(&dir, "strip", &["hello"]), "strip");
    assert!(
        run(
            &dir,
            "objcopy",
            &["--add-gnu-debuglink=hello.debug", "hello"]
        ),
        "objcopy --add-gnu-debuglink"
    );
    // This objcopy has no --add-gnu-debugaltlink: synthesize the
    // section (file name NUL + the alt file's 20-byte build-id,
    // no padding) and add it as a plain section.
    let Some(alt_id) = readelf_build_id(&dir, "alt.debug") else {
        let _ = std::fs::remove_dir_all(&dir);
        return; // alt file carries no build-id note; nothing to test
    };
    assert_eq!(alt_id.len(), 20, "GNU SHA-1 build-id of alt.debug");
    assert_eq!(
        elf_gnu_build_id(&std::fs::read(dir.join("alt.debug")).unwrap()),
        Some(alt_id.clone()),
        "elf_gnu_build_id agrees with readelf on alt.debug"
    );
    let mut blob = b"alt.debug\0".to_vec();
    blob.extend_from_slice(&alt_id);
    std::fs::write(dir.join("blob.bin"), &blob).unwrap();
    assert!(
        run(
            &dir,
            "objcopy",
            &["--add-section", ".gnu_debugaltlink=blob.bin", "hello"]
        ),
        "objcopy --add-section .gnu_debugaltlink"
    );

    let main_path = dir.join("hello");
    let bytes = std::fs::read(&main_path).unwrap();

    // Altlink merges the alternate file's DWARF; symbols::apply (run
    // by formats::load) already followed .gnu_debugaltlink, so helper
    // is named before the explicit call below.
    let mut db = formats::load(&bytes, Some(main_path.clone())).unwrap();
    assert!(
        db.functions.iter().any(|f| f.name == "helper"),
        "helper renamed by the load path via .gnu_debugaltlink"
    );
    assert_eq!(
        db.load_messages
            .iter()
            .filter(|m| m.contains(".gnu_debugaltlink") && m.contains("ok"))
            .count(),
        1,
        "debugaltlink summary logged exactly once, got {:?}",
        db.load_messages
    );
    let msgs = apply_external_debugaltlink(&mut db, Some(&main_path));
    assert!(
        msgs.iter()
            .any(|m| m.contains(".gnu_debugaltlink") && m.contains("build-id") && m.contains("ok")),
        "expected a debugaltlink summary, got {msgs:?}"
    );
    let helper = db
        .functions
        .iter()
        .find(|f| f.name == "helper")
        .expect("helper renamed from the alternate debug file");
    assert!(
        helper.debug_locals.iter().any(|l| l == "y"),
        "helper locals copied from alternate DWARF, got {:?}",
        helper.debug_locals
    );

    // With the debuglink file gone, the altlink still applies.
    std::fs::remove_file(dir.join("hello.debug")).unwrap();
    let mut db2 = formats::load(&bytes, Some(main_path.clone())).unwrap();
    let link_msgs = apply_external_debuglink(&mut db2, Some(&main_path));
    assert!(
        link_msgs.iter().any(|m| m.contains("not found")),
        "expected a debuglink not-found message, got {link_msgs:?}"
    );
    let alt_msgs = apply_external_debugaltlink(&mut db2, Some(&main_path));
    assert!(
        alt_msgs.iter().any(|m| m.contains(".gnu_debugaltlink")),
        "expected a debugaltlink summary, got {alt_msgs:?}"
    );
    assert!(
        db2.functions.iter().any(|f| f.name == "helper"),
        "helper renamed from alt file after debuglink file removal"
    );

    // Corrupt the alt file's build-id note: mismatch must skip it.
    let mut alt = std::fs::read(dir.join("alt.debug")).unwrap();
    let pos = alt
        .windows(alt_id.len())
        .position(|w| w == alt_id.as_slice())
        .expect("alt build-id bytes present in alt.debug");
    alt[pos] ^= 0xff;
    std::fs::write(dir.join("alt.debug"), &alt).unwrap();
    let mut db3 = formats::load(&bytes, Some(main_path.clone())).unwrap();
    let msgs3 = apply_external_debugaltlink(&mut db3, Some(&main_path));
    assert!(
        msgs3.iter().any(|m| m.contains("build-id mismatch")),
        "expected a build-id mismatch message, got {msgs3:?}"
    );
    assert!(db3.functions.iter().all(|f| f.name != "helper"));

    let _ = std::fs::remove_dir_all(&dir);
}
