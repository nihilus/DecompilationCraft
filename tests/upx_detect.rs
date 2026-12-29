//! Tests for UPX detection (`unpackers::upx::detect`) and the absent-`upx`
//! error path of `try_unpack`. No cargo run was used to produce these;
//! they are plain unit/integration tests using only `std`.

use decompilation_craft::unpackers::upx::{detect, try_unpack};
use std::process::{Command, Stdio};

/// Fake PE-ish buffer: DOS `MZ` header, padding, `PE\0\0` signature,
/// then the `UPX!` marker followed by printable bytes (total >= 7 bytes
/// from the marker, so `version_hint` extraction can also fire).
fn fake_pe_with_upx_marker() -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"MZ"); // DOS magic
    buf.extend_from_slice(&[0x90, 0x00]); // padding / stub bytes
    buf.resize(0x3c, 0x00); // pad up to e_lfanew field offset
    buf.extend_from_slice(&0x80u32.to_le_bytes()); // e_lfanew -> 0x80
    buf.resize(0x80, 0x00);
    buf.extend_from_slice(b"PE\0\0"); // PE signature
    buf.extend_from_slice(&[0x4c, 0x01, 0x05, 0x00]); // machine / sections (arbitrary)
    buf.extend_from_slice(b"UPX!3.96"); // marker + version-ish bytes
    buf.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    buf
}

/// Plain ELF-ish buffer: ELF magic + class/data/version bytes and
/// zeroes. Deliberately contains no `UPX` substring anywhere.
fn plain_elf_buffer() -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"\x7fELF"); // ELF magic
    buf.push(2); // ELFCLASS64
    buf.push(1); // ELFDATA2LSB
    buf.push(1); // EV_CURRENT
    buf.push(0); // EI_OSABI
    buf.resize(64, 0x00); // rest of e_ident + header padding, no stray text
    buf
}

/// True if an `upx` executable can be spawned from PATH on this host.
/// Probing by spawn (rather than shelling out to `which`) keeps the test
/// portable and avoids depending on `which` being installed.
fn upx_on_path() -> bool {
    Command::new("upx")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

#[test]
fn detect_packed_true_for_upx_marker_in_fake_pe() {
    let bytes = fake_pe_with_upx_marker();
    // Sanity: the fixture really does embed the marker.
    assert!(bytes.windows(4).any(|w| w == b"UPX!"));

    let info = detect(&bytes);
    assert!(info.packed, "UPX! marker in PE-ish buffer must be packed");
    // Bonus (deterministic for this fixture): version hint is extracted.
    let hint = info
        .version_hint
        .expect("version_hint should be extracted from UPX! marker");
    assert!(hint.starts_with("UPX!"), "unexpected hint: {hint:?}");
}

#[test]
fn detect_packed_false_for_plain_elf() {
    let bytes = plain_elf_buffer();
    assert!(bytes.starts_with(b"\x7fELF"));
    assert!(!bytes.windows(3).any(|w| w == b"UPX"));

    let info = detect(&bytes);
    assert!(!info.packed, "plain ELF buffer must not be packed");
    assert_eq!(info.version_hint, None);
}

#[test]
fn try_unpack_err_mentions_upx_when_absent() {
    // Skip the assertion entirely when `upx` exists on this host: with the
    // binary present, `try_unpack` would spawn it (and fail on this junk
    // input with a different, still-upx-mentioning error), so the
    // "upx not found on PATH" contract only holds when it is absent.
    if upx_on_path() {
        eprintln!("skipping: `upx` is present on PATH on this host");
        return;
    }

    let bytes = fake_pe_with_upx_marker();
    let err =
        try_unpack(&bytes, None).expect_err("try_unpack must fail when the `upx` binary is absent");
    assert!(
        err.to_lowercase().contains("upx"),
        "error must mention \"upx\", got: {err:?}"
    );
}
