//! Loader-side `#SIG` population: the .NET loader must store each
//! method's signature blob in the `#SIG` debug section (the channel
//! `decompilers::cil` reads for call argument counting) keyed by
//! token, so `method_sig_blob_for_token` returns the blob a real
//! assembly's MethodDef row carries.
//!
//! Exercised through `formats::load` on the synthetic fixture in
//! `/tmp/opencode/minimal-dotnet.exe` (built by
//! `make_dotnet_fixture.py`): its `#~` stream declares only the
//! MethodDef table with one row, whose signature blob at `#Blob`
//! index 1 is `20 00 01` (HASTHIS, zero parameters, void return).
//! Skips when the fixture is absent.

use decompilation_craft::decompilers::cil::{
    METHOD_SIG_SECTION, MethodSig, method_sig_blob_for_token, parse_method_sig,
};
use decompilation_craft::formats::load;

#[test]
fn fixture_methoddef_sig_is_stored_under_sig_section() {
    let Ok(bytes) = std::fs::read("/tmp/opencode/minimal-dotnet.exe") else {
        return;
    };
    let db = load(&bytes, None).expect("fixture loads through formats::load");
    let (_, section) = db
        .debug_sections
        .iter()
        .find(|(n, _)| n == METHOD_SIG_SECTION)
        .expect("loader stores a #SIG section for the fixture's method");
    assert!(!section.is_empty(), "#SIG section must be non-empty");

    // The fixture declares exactly one table (MethodDef, one row),
    // so the section holds exactly one record.
    let mut records = 0usize;
    let mut p = 0usize;
    while p + 6 <= section.len() {
        let len = u16::from_le_bytes(section[p + 4..p + 6].try_into().unwrap()) as usize;
        p += 6 + len;
        records += 1;
    }
    assert_eq!(p, section.len(), "records must exactly tile the section");
    assert_eq!(records, 1, "one MethodDef row stores one #SIG record");

    let blob = method_sig_blob_for_token(section, 0x0600_0001)
        .expect("MethodDef token 0x06000001 resolves to its stored blob");
    assert_eq!(blob, &[0x20, 0x00, 0x01]);
    assert_eq!(
        parse_method_sig(blob),
        Some(MethodSig {
            has_this: true,
            explicit_this: false,
            is_vararg: false,
            generic_arity: 0,
            param_count: 0,
            returns_void: true,
        })
    );
    // Tokens the fixture has no rows for store nothing.
    assert!(method_sig_blob_for_token(section, 0x0A00_0001).is_none());
    assert!(method_sig_blob_for_token(section, 0x1100_0001).is_none());
    assert!(method_sig_blob_for_token(section, 0x2B00_0001).is_none());
}
