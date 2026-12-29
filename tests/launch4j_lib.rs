//! Library tests for Launch4j PE wrapper detection and bounded embedded
//! JAR extraction. The PE stub and ZIP/JAR archives are hand-built with
//! `std` only, following the minimal-PE fixture style of `tests/sfx_lib.rs`.

use decompilation_craft::formats::{self, sfx, zip};
use decompilation_craft::symbols::dwarf::crc32_ieee;
use decompilation_craft::unpackers::launch4j::{self, Launch4jInfo};

const STUB_SIZE: usize = 0x400;
const STUB_PE_OFF: usize = 0x80;
const STUB_COFF: usize = STUB_PE_OFF + 4;
const STUB_OPT: usize = STUB_COFF + 20;
const STUB_OPT_SIZE: u16 = 240;
const STUB_SEC: usize = STUB_OPT + STUB_OPT_SIZE as usize;

const MANIFEST: &[u8] = b"Manifest-Version: 1.0\r\nMain-Class: com.example.App\r\n\r\n";
/// `python3 zlib.compressobj(9, zlib.DEFLATED, -15)` of `MANIFEST`.
const MANIFEST_DEFLATE: &[u8] = &[
    0xf3, 0x4d, 0xcc, 0xcb, 0x4c, 0x4b, 0x2d, 0x2e, 0xd1, 0x0d, 0x4b, 0x2d, 0x2a, 0xce, 0xcc, 0xcf,
    0xb3, 0x52, 0x30, 0xd4, 0x33, 0xe0, 0xe5, 0xf2, 0x4d, 0xcc, 0xcc, 0xd3, 0x75, 0xce, 0x49, 0x2c,
    0x2e, 0xb6, 0x52, 0x48, 0xce, 0xcf, 0xd5, 0x4b, 0xad, 0x48, 0xcc, 0x2d, 0xc8, 0x49, 0xd5, 0x73,
    0x2c, 0x28, 0xe0, 0xe5, 0xe2, 0xe5, 0x02, 0x00,
];

fn put(b: &mut [u8], off: usize, data: &[u8]) {
    b.get_mut(off..off + data.len())
        .expect("fixture write out of bounds")
        .copy_from_slice(data);
}
fn put16(b: &mut [u8], off: usize, v: u16) {
    put(b, off, &v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    put(b, off, &v.to_le_bytes());
}

/// Minimal PE32+ stub with one `.stub` section and an optional Launch4j
/// marker string in its raw data. No entry point, so `PeLoader` produces
/// no functions and PE loading stays out of the way of detection checks.
fn pe_stub(marker: Option<&[u8]>) -> Vec<u8> {
    let mut b = vec![0u8; STUB_SIZE];
    put(&mut b, 0, b"MZ");
    put32(&mut b, 0x3c, STUB_PE_OFF as u32);
    put(&mut b, STUB_PE_OFF, b"PE\0\0");
    put16(&mut b, STUB_COFF, 0x8664);
    put16(&mut b, STUB_COFF + 2, 1);
    put16(&mut b, STUB_COFF + 16, STUB_OPT_SIZE);
    put16(&mut b, STUB_OPT, 0x20b);
    put(&mut b, STUB_OPT + 24, &0x1_4000_0000u64.to_le_bytes());
    put32(&mut b, STUB_OPT + 108, 16);
    put(&mut b, STUB_SEC, b".stub\0\0\0");
    put32(&mut b, STUB_SEC + 8, 0x100);
    put32(&mut b, STUB_SEC + 12, 0x1000);
    put32(&mut b, STUB_SEC + 16, 0x100);
    put32(&mut b, STUB_SEC + 20, 0x200);
    put32(&mut b, STUB_SEC + 36, 0x6000_0020);
    if let Some(m) = marker {
        put(&mut b, 0x210, &m[..m.len().min(0x1e0)]);
    }
    b
}

#[derive(Clone)]
struct ZipSpec<'a> {
    name: &'a str,
    plain: &'a [u8],
    comp: &'a [u8],
    method: u16,
    crc: Option<u32>,
}

impl<'a> ZipSpec<'a> {
    fn stored(name: &'a str, plain: &'a [u8]) -> Self {
        ZipSpec {
            name,
            plain,
            comp: plain,
            method: 0,
            crc: None,
        }
    }
    fn deflated(name: &'a str, plain: &'a [u8], comp: &'a [u8]) -> Self {
        ZipSpec {
            name,
            plain,
            comp,
            method: 8,
            crc: None,
        }
    }
}

/// Build a ZIP whose local/central offsets are relative to `offset_base`
/// (0 for `zip -A` whole-file offsets, `STUB_SIZE` for an unadjusted
/// overlay starting right after the PE stub).
fn build_jar(specs: &[ZipSpec<'_>], offset_base: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for s in specs {
        let lfh_off = out.len();
        let crc = s.crc.unwrap_or_else(|| crc32_ieee(s.plain));
        out.extend_from_slice(zip::LFH_SIG);
        out.resize(lfh_off + 30, 0);
        put16(&mut out, lfh_off + 4, 20);
        put16(&mut out, lfh_off + 8, s.method);
        put32(&mut out, lfh_off + 14, crc);
        put32(&mut out, lfh_off + 18, s.comp.len() as u32);
        put32(&mut out, lfh_off + 22, s.plain.len() as u32);
        put16(&mut out, lfh_off + 26, s.name.len() as u16);
        out.extend_from_slice(s.name.as_bytes());
        out.extend_from_slice(s.comp);

        let cd_entry = central.len();
        central.extend_from_slice(zip::CD_SIG);
        central.resize(cd_entry + 46, 0);
        put16(&mut central, cd_entry + 4, 20);
        put16(&mut central, cd_entry + 6, 20);
        put16(&mut central, cd_entry + 10, s.method);
        put32(&mut central, cd_entry + 16, crc);
        put32(&mut central, cd_entry + 20, s.comp.len() as u32);
        put32(&mut central, cd_entry + 24, s.plain.len() as u32);
        put16(&mut central, cd_entry + 28, s.name.len() as u16);
        put32(
            &mut central,
            cd_entry + 42,
            (lfh_off + STUB_SIZE - offset_base) as u32,
        );
        central.extend_from_slice(s.name.as_bytes());
    }
    let cd_off = out.len() + STUB_SIZE - offset_base;
    out.extend_from_slice(&central);
    let eocd_off = out.len();
    out.extend_from_slice(zip::EOCD_SIG);
    out.resize(eocd_off + 22, 0);
    put16(&mut out, eocd_off + 8, specs.len() as u16);
    put16(&mut out, eocd_off + 10, specs.len() as u16);
    put32(&mut out, eocd_off + 12, central.len() as u32);
    put32(&mut out, eocd_off + 16, cd_off as u32);
    out
}

fn wrapped(
    marker: Option<&[u8]>,
    specs: &[ZipSpec<'_>],
    offset_base: usize,
    gap: usize,
) -> Vec<u8> {
    let mut data = pe_stub(marker);
    data.resize(data.len() + gap, 0);
    data.extend_from_slice(&build_jar(specs, offset_base));
    data
}

fn has_msg(db: &decompilation_craft::model::Database, needle: &str) -> bool {
    db.load_messages.iter().any(|m| m.contains(needle))
}

#[test]
fn stored_manifest_detects_and_extracts_byte_exact() {
    let jar = build_jar(
        &[
            ZipSpec::stored("META-INF/MANIFEST.MF", MANIFEST),
            ZipSpec::stored("com/example/App.class", b"\xca\xfe\xba\xbe class bytes"),
        ],
        STUB_SIZE,
    );
    let mut data = pe_stub(Some(b"Launch4j"));
    data.extend_from_slice(&jar);

    let info = launch4j::detect(&data).expect("Launch4j must be detected");
    assert_eq!(info.marker, "Launch4j");
    assert_eq!(info.jar_offset, STUB_SIZE);
    assert_eq!(info.jar_size, jar.len());
    assert_eq!(info.manifest_main_class.as_deref(), Some("com.example.App"));
    assert_eq!(launch4j::extract_jar(&data, &info, jar.len()).unwrap(), jar);

    let db = formats::load(&data, None).expect("load Launch4j wrapper");
    assert_eq!(db.format, "pe");
    assert!(has_msg(
        &db,
        &format!(
            "[launch4j] Launch4j wrapper detected (JAR at 0x{:x}, {} bytes, main class com.example.App)",
            STUB_SIZE,
            jar.len()
        )
    ));
}

#[test]
fn deflated_manifest_and_adjusted_offsets() {
    let specs = [
        ZipSpec::deflated("META-INF/MANIFEST.MF", MANIFEST, MANIFEST_DEFLATE),
        ZipSpec::stored("data/app.bin", b"payload"),
    ];
    // `zip -A` style: ZIP offsets relative to the whole executable.
    let data = wrapped(Some(b"<launch4jConfig>"), &specs, 0, 0);
    let jar = &data[STUB_SIZE..];

    let info = launch4j::detect(&data).expect("deflated manifest must be detected");
    assert_eq!(info.marker, "<launch4jConfig>");
    assert_eq!(info.jar_offset, STUB_SIZE);
    assert_eq!(info.jar_size, jar.len());
    assert_eq!(info.manifest_main_class.as_deref(), Some("com.example.App"));
    assert_eq!(launch4j::extract_jar(&data, &info, jar.len()).unwrap(), jar);

    let db = formats::load(&data, None).expect("load deflated-manifest wrapper");
    assert_eq!(db.format, "pe");
    assert!(has_msg(&db, "[launch4j] Launch4j wrapper detected"));
}

#[test]
fn configured_offset_gap_and_other_markers() {
    for &marker in &[b"--l4j-debug".as_slice(), b"launch4j.log", b".launch4j"] {
        let specs = [ZipSpec::stored("META-INF/MANIFEST.MF", MANIFEST)];
        let gap = 32;
        let data = wrapped(Some(marker), &specs, STUB_SIZE, gap);
        let jar_offset = STUB_SIZE + gap;
        let info = launch4j::detect(&data).expect("marker with padded JAR offset");
        assert_eq!(info.jar_offset, jar_offset);
        assert_eq!(info.jar_size, data.len() - jar_offset);
        assert_eq!(
            launch4j::extract_jar(&data, &info, info.jar_size).unwrap(),
            &data[jar_offset..]
        );
    }
}

#[test]
fn plain_pe_and_generic_sfx_zip_are_not_launch4j() {
    let specs = [ZipSpec::stored("META-INF/MANIFEST.MF", MANIFEST)];

    let plain = pe_stub(None);
    assert!(launch4j::detect(&plain).is_none());

    let generic_sfx = wrapped(None, &specs, STUB_SIZE, 0);
    assert!(launch4j::detect(&generic_sfx).is_none());
    assert!(sfx::detect_sfx(&generic_sfx).is_some());

    // A Launch4j marker without a PE is not enough.
    let mut not_pe = pe_stub(Some(b"Launch4j"));
    not_pe[0] = 0x00;
    not_pe[1] = 0x00;
    not_pe.extend_from_slice(&build_jar(&specs, STUB_SIZE));
    assert!(launch4j::detect(&not_pe).is_none());

    // A PE + marker with a JAR missing MANIFEST.MF is not a JAR wrapper.
    let no_manifest = wrapped(
        Some(b"Launch4j"),
        &[ZipSpec::stored("readme.txt", b"hi")],
        STUB_SIZE,
        0,
    );
    assert!(launch4j::detect(&no_manifest).is_none());
}

#[test]
fn truncated_overlay_and_malformed_pe_return_none() {
    let specs = [ZipSpec::stored("META-INF/MANIFEST.MF", MANIFEST)];
    let data = wrapped(Some(b"Launch4j"), &specs, STUB_SIZE, 0);

    // Cut off the EOCD: no valid JAR overlay.
    let truncated = &data[..data.len() - 10];
    assert!(launch4j::detect(truncated).is_none());
    // Cut into the manifest payload.
    assert!(launch4j::detect(&data[..STUB_SIZE + 60]).is_none());

    // Section declares raw data past EOF.
    let mut bad_section = data.clone();
    put32(&mut bad_section, STUB_SEC + 16, 0x10_0000);
    assert!(launch4j::detect(&bad_section).is_none());

    // Absurd e_lfanew.
    let mut bad_lfanew = data.clone();
    put32(&mut bad_lfanew, 0x3c, u32::MAX);
    assert!(launch4j::detect(&bad_lfanew).is_none());
}

#[test]
fn bad_manifest_crc_still_detects_without_main_class() {
    let mut bad = ZipSpec::stored("META-INF/MANIFEST.MF", MANIFEST);
    bad.crc = Some(0xDEAD_BEEF);
    let data = wrapped(Some(b"Launch4j"), &[bad], STUB_SIZE, 0);
    let info = launch4j::detect(&data).expect("JAR structure is still valid");
    assert_eq!(info.manifest_main_class, None);
    assert_eq!(
        launch4j::extract_jar(&data, &info, info.jar_size).unwrap(),
        &data[STUB_SIZE..]
    );
}

#[test]
fn extract_jar_rejects_absurd_ranges_without_panic() {
    let specs = [ZipSpec::stored("META-INF/MANIFEST.MF", MANIFEST)];
    let data = wrapped(Some(b"Launch4j"), &specs, STUB_SIZE, 0);
    let good = launch4j::detect(&data).unwrap();

    let bogus = |jar_offset: usize, jar_size: usize| Launch4jInfo {
        jar_offset,
        jar_size,
        ..good.clone()
    };
    assert!(launch4j::extract_jar(&data, &bogus(usize::MAX, 16), usize::MAX).is_err());
    assert!(launch4j::extract_jar(&data, &bogus(STUB_SIZE, usize::MAX), usize::MAX).is_err());
    assert!(launch4j::extract_jar(&data, &bogus(STUB_SIZE + 8, 64), usize::MAX).is_err());
    assert!(launch4j::extract_jar(&data, &good, good.jar_size - 1).is_err());
    assert!(
        launch4j::extract_jar(&data, &bogus(0, good.jar_size + STUB_SIZE), usize::MAX).is_err()
    );
    assert!(launch4j::extract_jar(&[], &good, usize::MAX).is_err());
}
