//! Library tests for WinZip/PKWARE self-extracting archives: an MZ/PE
//! stub with a ZIP overlay whose payloads are recovered through the
//! shared bounded ZIP parser and RFC 1951 DEFLATE decoder.
//!
//! The two embedded payloads are hand-built tiny x86-64 images
//! (generated with `python3 zlib.compressobj(9, DEFLATED, -15)`), so no
//! external compressor is needed:
//! - `TINY_ELF`: 144-byte ET_EXEC ELF64, one R|X PT_LOAD at 0x400000,
//!   `0xC3` (`ret`) at entry 0x400080 (`_start`).
//! - `TINY_PE`: 1024-byte PE32+, one `.text` section at RVA 0x1000,
//!   export `sfx_payload_fn` at RVA 0x1040 (`0xC3`), entry at 0x1000.

use decompilation_craft::formats::{self, sfx, zip};
use decompilation_craft::symbols::dwarf::crc32_ieee;

const TINY_ELF_HEX: &str = "7f454c4602010100000000000000000002003e00010000008000400000000000400000000000000000000000000000000000000040003800010000000000000001000000050000000000000000000000000040000000000000004000000000009000000000000000900000000000000000100000000000000000000000000000c3000000000000000000000000000000";
const TINY_ELF_DEFLATE_HEX: &str = "ab77f57163626464800126063b0610af81c101cc7760c0040e0c160c301d209a154d16999e00e5c168060154b30ea3990d00";
const TINY_PE_HEX: &str = "4d5a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005045000064860100000000000000000000000000f00022200b02000000000000000000000000000000100000000000000000004001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000100000800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002e7465787400000000020000001000000002000000020000000000000000000000000000200000600000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005010501000000100000030100000341000003810000000000000000000000000000000000000401000005c1000000000000000000000c30000000000000000000000000000007061796c6f61642e646c6c007366785f7061796c6f61645f666e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const TINY_PE_DEFLATE_HEX: &str = "f38d62201b3430500e025c191852da1851c43e3028297033a1291480b31c1819a80b04a04403c3c001bd92d48a12108309ea20262846020a0c0c09b4744300d05e50d8c2b001906f02c41688b0677000b26390f887d1cc2848acccc94f4cd14bc9c961284eab8887f2e3d3f21846c1200400";

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn tiny_elf() -> Vec<u8> {
    hex(TINY_ELF_HEX)
}
fn tiny_elf_deflated() -> Vec<u8> {
    hex(TINY_ELF_DEFLATE_HEX)
}
fn tiny_pe() -> Vec<u8> {
    hex(TINY_PE_HEX)
}
fn tiny_pe_deflated() -> Vec<u8> {
    hex(TINY_PE_DEFLATE_HEX)
}

fn put(b: &mut [u8], off: usize, data: &[u8]) {
    b.get_mut(off..off + data.len())
        .expect("builder write out of bounds")
        .copy_from_slice(data);
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    put(b, off, &v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    put(b, off, &v.to_le_bytes());
}

const STUB_SIZE: usize = 0x400;
const STUB_PE_OFF: usize = 0x80;
const STUB_COFF: usize = STUB_PE_OFF + 4;
const STUB_OPT: usize = STUB_COFF + 20;
const STUB_OPT_SIZE: u16 = 240;
const STUB_SEC: usize = STUB_OPT + STUB_OPT_SIZE as usize;

/// Minimal MZ/PE32+ extraction stub with one `.stub` section and no
/// entry point (so PeLoader produces no functions). `with_start` sets
/// `AddressOfEntryPoint` to 0x1000 and places a single `ret` at file
/// offset 0x200, producing only the generic `start` function.
fn sfx_stub(with_start: bool) -> Vec<u8> {
    let mut b = vec![0u8; STUB_SIZE];
    put(&mut b, 0, b"MZ");
    put32(&mut b, 0x3c, STUB_PE_OFF as u32);
    put(&mut b, STUB_PE_OFF, b"PE\0\0");
    put16(&mut b, STUB_COFF, 0x8664);
    put16(&mut b, STUB_COFF + 2, 1);
    put16(&mut b, STUB_COFF + 16, STUB_OPT_SIZE);
    put16(&mut b, STUB_OPT, 0x20b);
    if with_start {
        put32(&mut b, STUB_OPT + 16, 0x1000);
        b[0x200] = 0xC3;
    }
    put(&mut b, STUB_OPT + 24, &0x1_4000_0000u64.to_le_bytes());
    put32(&mut b, STUB_OPT + 108, 16);
    put(&mut b, STUB_SEC, b".stub\0\0\0");
    put32(&mut b, STUB_SEC + 8, 0x100);
    put32(&mut b, STUB_SEC + 12, 0x1000);
    put32(&mut b, STUB_SEC + 16, 0x100);
    put32(&mut b, STUB_SEC + 20, 0x200);
    put32(&mut b, STUB_SEC + 36, 0x6000_0020);
    b
}

#[derive(Clone)]
struct Spec<'a> {
    name: &'a str,
    /// Raw uncompressed bytes (used for CRC and uncompressed size).
    plain: &'a [u8],
    /// Compressed bytes: `plain` for method 0, raw DEFLATE for method 8.
    comp: &'a [u8],
    method: u16,
    flags: u16,
    crc: Option<u32>,
    uncomp_override: Option<u32>,
    zip64_extra: bool,
}

impl<'a> Spec<'a> {
    fn stored(name: &'a str, plain: &'a [u8]) -> Self {
        Spec {
            name,
            plain,
            comp: plain,
            method: 0,
            flags: 0,
            crc: None,
            uncomp_override: None,
            zip64_extra: false,
        }
    }
    fn deflated(name: &'a str, plain: &'a [u8], comp: &'a [u8]) -> Self {
        Spec {
            name,
            plain,
            comp,
            method: 8,
            flags: 0,
            crc: None,
            uncomp_override: None,
            zip64_extra: false,
        }
    }
}

/// Build a ZIP archive whose internal offsets are relative to
/// `offset_base` (0 for a plain ZIP, `STUB_SIZE` for an unadjusted SFX
/// overlay, or the whole-file offset for a `zip -A` adjusted SFX).
fn build_zip(specs: &[Spec<'_>], comment: &[u8], offset_base: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for s in specs {
        let lfh_off = out.len();
        let crc = s.crc.unwrap_or_else(|| crc32_ieee(s.plain));
        let uncomp = s.uncomp_override.unwrap_or(s.plain.len() as u32);
        out.extend_from_slice(b"PK\x03\x04");
        put16(&mut out, 4, 20);
        put16(&mut out, 6, s.flags);
        put16(&mut out, 8, s.method);
        put32(&mut out, 14, crc);
        put32(&mut out, 18, s.comp.len() as u32);
        put32(&mut out, 22, uncomp);
        put16(&mut out, 26, s.name.len() as u16);
        put16(&mut out, 28, 0);
        out.extend_from_slice(s.name.as_bytes());
        out.extend_from_slice(s.comp);

        central.extend_from_slice(b"PK\x01\x02");
        put16(&mut central, 4, 20);
        put16(&mut central, 6, 20);
        put16(&mut central, 8, s.flags);
        put16(&mut central, 10, s.method);
        put32(&mut central, 16, crc);
        put32(&mut central, 20, s.comp.len() as u32);
        put32(&mut central, 24, uncomp);
        put16(&mut central, 28, s.name.len() as u16);
        put16(&mut central, 30, if s.zip64_extra { 4 } else { 0 });
        put32(&mut central, 42, (lfh_off + STUB_SIZE - offset_base) as u32);
        central.extend_from_slice(s.name.as_bytes());
        if s.zip64_extra {
            central.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // Zip64 extra id, len 0
        }
    }
    let cd_off = out.len() + STUB_SIZE - offset_base;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    put16(&mut out, 8, specs.len() as u16);
    put16(&mut out, 10, specs.len() as u16);
    put32(&mut out, 12, central.len() as u32);
    put32(&mut out, 16, cd_off as u32);
    put16(&mut out, 20, comment.len() as u16);
    out.extend_from_slice(comment);
    out
}

fn sfx(specs: &[Spec<'_>], comment: &[u8]) -> Vec<u8> {
    sfx_with_stub(sfx_stub(false), specs, comment)
}

fn sfx_with_stub(mut stub: Vec<u8>, specs: &[Spec<'_>], comment: &[u8]) -> Vec<u8> {
    stub.extend_from_slice(&build_zip(specs, comment, STUB_SIZE));
    stub
}

fn has_msg(db: &decompilation_craft::model::Database, needle: &str) -> bool {
    db.load_messages.iter().any(|m| m.contains(needle))
}

#[test]
fn detect_and_extract_stored_entries_with_eocd_comment() {
    let readme = b"WinZip SFX payload text\n";
    let second = b"second stored member";
    let data = sfx(
        &[
            Spec::stored("readme.txt", readme),
            Spec::stored("sub/data.bin", second),
        ],
        b"PKWARE SFX archive comment",
    );

    let info = sfx::detect_sfx(&data).expect("SFX detected");
    assert_eq!(info.entries, 2);
    assert_eq!(info.methods, vec![0, 0]);
    assert_eq!(info.methods_label(), "stored (2)");
    assert!(info.eocd_offset >= STUB_SIZE);
    assert!(info.central_dir_offset >= STUB_SIZE);

    let members = sfx::extract_payloads(&data);
    assert_eq!(members.len(), 2);
    assert_eq!(members[0].name, "readme.txt");
    assert_eq!(members[0].data, readme);
    assert_eq!(members[0].kind, sfx::SfxPayloadKind::Text);
    assert_eq!(members[1].name, "sub/data.bin");
    assert_eq!(members[1].data, second);
    assert!(members.iter().all(|m| m.note.is_none()));

    let db = formats::load(&data, None).expect("load SFX");
    assert!(has_msg(
        &db,
        "[SFX] WinZip/PKWARE archive detected (2 entries, stored (2))"
    ));
    assert!(has_msg(&db, "[SFX] extracted readme.txt (24 bytes, Text)"));
    assert_eq!(db.format, "pe");

    // `zip -A` adjustment (offsets relative to the whole executable)
    // is accepted too.
    let mut adjusted = sfx_stub(false);
    adjusted.extend_from_slice(&build_zip(&[Spec::stored("readme.txt", readme)], &[], 0));
    assert!(sfx::detect_sfx(&adjusted).is_some());
    assert_eq!(sfx::extract_payloads(&adjusted)[0].data, readme);
}

#[test]
fn deflated_elf_payload_is_loaded_instead_of_stub() {
    let elf = tiny_elf();
    let deflated = tiny_elf_deflated();
    let data = sfx(
        &[
            Spec::stored("note.txt", b"installer notes"),
            Spec::deflated("payload.elf", &elf, &deflated),
        ],
        b"",
    );

    let info = sfx::detect_sfx(&data).expect("SFX detected");
    assert_eq!(info.entries, 2);
    assert_eq!(info.methods_label(), "stored, deflated");
    let members = sfx::extract_payloads(&data);
    assert_eq!(members[1].data, elf);
    assert_eq!(members[1].kind, sfx::SfxPayloadKind::Elf);
    assert!(sfx::embedded_binary(&members).is_some_and(|m| m.name == "payload.elf"));

    let db = formats::load(&data, None).expect("load SFX with ELF payload");
    assert_eq!(db.format, "elf");
    assert_eq!(db.isa, "x86_64");
    assert!(db.segments.iter().any(|s| s.name == "LOAD0"));
    assert!(
        db.functions
            .iter()
            .any(|f| f.name == "_start" && f.addr == 0x400080)
    );
    assert!(has_msg(
        &db,
        "[SFX] WinZip/PKWARE archive detected (2 entries, stored, deflated)"
    ));

    // A stub with only the generic `start` function (no exports) is
    // still treated as a stub.
    let with_start = sfx_with_stub(
        sfx_stub(true),
        &[Spec::deflated("payload.elf", &elf, &deflated)],
        b"",
    );
    let db2 = formats::load(&with_start, None).expect("load SFX with start stub");
    assert_eq!(db2.format, "elf");
    assert!(db2.functions.iter().any(|f| f.name == "_start"));
}

#[test]
fn deflated_pe_payload_exports_replace_stub() {
    let pe = tiny_pe();
    let deflated = tiny_pe_deflated();
    let data = sfx(&[Spec::deflated("payload.exe", &pe, &deflated)], b"");

    let info = sfx::detect_sfx(&data).expect("SFX detected");
    assert_eq!(info.entries, 1);
    assert_eq!(info.methods_label(), "deflated");
    let members = sfx::extract_payloads(&data);
    assert_eq!(members[0].data, pe);
    assert_eq!(members[0].kind, sfx::SfxPayloadKind::Pe);

    let db = formats::load(&data, None).expect("load SFX with PE payload");
    assert_eq!(db.format, "pe");
    assert!(db.functions.iter().any(|f| f.name == "sfx_payload_fn"));
    assert!(has_msg(
        &db,
        "[SFX] WinZip/PKWARE archive detected (1 entries, deflated)"
    ));
}

#[test]
fn encrypted_zip64_traversal_crc_and_malformed_eocd_are_graceful() {
    let text = b"hello";
    let mut enc = Spec::stored("secret.txt", text);
    enc.flags = 0x0001;
    let mut z64 = Spec::stored("large.bin", text);
    z64.zip64_extra = true;
    let mut bad_crc = Spec::stored("corrupt.txt", text);
    bad_crc.crc = Some(0xDEAD_BEEF);
    let mut unsupported = Spec::stored("lzma.bin", text);
    unsupported.method = 99;
    let data = sfx(
        &[
            enc,
            z64,
            bad_crc,
            unsupported,
            Spec::stored("../escape.txt", text),
            Spec::stored("/absolute.txt", text),
            Spec::stored("C:\\drive.txt", text),
            Spec::stored("good.txt", text),
        ],
        b"",
    );
    let members = sfx::extract_payloads(&data);
    assert_eq!(members.len(), 8);
    let note = |name: &str| {
        members
            .iter()
            .find(|m| m.name == name)
            .and_then(|m| m.note.as_deref())
            .expect("entry note")
    };
    assert!(note("secret.txt").contains("encrypted"));
    assert!(note("large.bin").contains("Zip64"));
    assert!(note("corrupt.txt").contains("CRC-32 mismatch"));
    assert!(note("lzma.bin").contains("unsupported compression method 99"));
    assert!(note("../escape.txt").contains("unsafe path"));
    assert!(note("/absolute.txt").contains("unsafe path"));
    assert!(note("C:\\drive.txt").contains("unsafe path"));
    assert!(members.iter().find(|m| m.name == "good.txt").unwrap().data == text);

    let db = formats::load(&data, None).expect("load SFX with rejected entries");
    assert!(has_msg(
        &db,
        "[SFX] secret.txt: encrypted entry, not unpacked"
    ));
    assert!(has_msg(&db, "[SFX] large.bin: Zip64 entry, not unpacked"));
    assert!(has_msg(&db, "[SFX] ../escape.txt: unsafe path, skipped"));

    // Malformed EOCD: comment length runs past EOF.
    let mut bad_eocd = sfx_stub(false);
    bad_eocd.extend_from_slice(&build_zip(&[Spec::stored("a.txt", text)], b"", 0));
    let eocd_at = bad_eocd.len() - 22;
    put16(&mut bad_eocd, eocd_at + 20, 0xFFFF);
    assert!(sfx::detect_sfx(&bad_eocd).is_none());
    assert!(
        sfx::extract_payloads(&bad_eocd)
            .iter()
            .any(|m| m.note.as_deref().is_some_and(|n| n.contains("EOCD")))
    );
    assert!(formats::load(&bad_eocd, None).is_ok());

    // Zip64 EOCD markers (0xFFFF entry count).
    let mut zip64_eocd = sfx_stub(false);
    zip64_eocd.extend_from_slice(&build_zip(&[Spec::stored("a.txt", text)], b"", 0));
    let eocd_at = zip64_eocd.len() - 22;
    put16(&mut zip64_eocd, eocd_at + 8, 0xFFFF);
    put16(&mut zip64_eocd, eocd_at + 10, 0xFFFF);
    assert!(sfx::detect_sfx(&zip64_eocd).is_none());
    assert!(
        sfx::extract_payloads(&zip64_eocd)
            .iter()
            .any(|m| m.note.as_deref().is_some_and(|n| n.contains("ZIP64")))
    );

    // Central directory offset pointing outside the file.
    let mut bad_cd = sfx_stub(false);
    bad_cd.extend_from_slice(&build_zip(&[Spec::stored("a.txt", text)], b"", 0));
    let eocd_at = bad_cd.len() - 22;
    put32(&mut bad_cd, eocd_at + 16, 0x7FFF_FFFF);
    assert!(sfx::detect_sfx(&bad_cd).is_none());
    assert!(sfx::extract_payloads(&bad_cd).iter().any(|m| {
        m.note
            .as_deref()
            .is_some_and(|n| n.contains("central directory"))
    }));
    assert!(formats::load(&bad_cd, None).is_ok());
}

#[test]
fn caps_bounds_and_recursive_sfx_depth() {
    let text = b"x";
    let mut huge = Spec::stored("bomb.bin", text);
    huge.uncomp_override = Some(16 * 1024 * 1024 + 1);
    let data = sfx(&[huge, Spec::stored("ok.txt", text)], b"");
    let members = sfx::extract_payloads(&data);
    assert!(
        members[0]
            .note
            .as_deref()
            .is_some_and(|n| n.contains("cap"))
    );
    assert_eq!(members[1].data, text);

    // EOCD entry count above the cap.
    let mut too_many = sfx_stub(false);
    too_many.extend_from_slice(&build_zip(&[Spec::stored("a.txt", text)], b"", 0));
    let eocd_at = too_many.len() - 22;
    put16(&mut too_many, eocd_at + 8, 4097);
    put16(&mut too_many, eocd_at + 10, 4097);
    assert!(sfx::detect_sfx(&too_many).is_none());

    assert!(zip::find_eocd(b"not a zip").is_err());
    assert!(zip::is_unsafe_path("a/../b"));
    assert!(zip::is_unsafe_path("a\\..\\b"));
    assert!(!zip::is_unsafe_path("a/b/c.txt"));

    // Nested SFX: outer contains an inner SFX which itself embeds the
    // ELF payload. Recursion is bounded by MAX_SFX_DEPTH.
    let elf = tiny_elf();
    let inner = sfx(
        &[Spec::deflated("payload.elf", &elf, &tiny_elf_deflated())],
        b"",
    );
    let outer = sfx(&[Spec::stored("inner.exe", &inner)], b"");
    assert!(sfx::detect_sfx(&outer).is_some());
    let db = formats::load(&outer, None).expect("nested SFX loads");
    assert!(db.functions.iter().any(|f| f.name == "_start"));
    assert!(
        db.load_messages
            .iter()
            .filter(|m| m.starts_with("[SFX] WinZip/PKWARE"))
            .count()
            <= sfx::MAX_SFX_DEPTH
    );
}

#[test]
fn no_sfx_pe_and_plain_zip_are_unchanged() {
    let plain_pe = sfx_stub(false);
    assert!(sfx::detect_sfx(&plain_pe).is_none());
    assert!(sfx::extract_payloads(&plain_pe).is_empty());
    let db = formats::load(&plain_pe, None).expect("plain PE loads");
    assert!(!has_msg(&db, "[SFX]"));
    assert_eq!(db.format, "pe");

    let plain_zip = build_zip(&[Spec::stored("readme.txt", b"hi")], b"", 0);
    assert!(sfx::detect_sfx(&plain_zip).is_none());
    assert!(sfx::extract_payloads(&plain_zip).is_empty());
}
