//! Tests for the extra content unpackers (`deflate`, `lz4`, `packers`)
//! and their integration into `formats::load`.
//!
//! Embedded vectors are independent outputs for one 129-byte minimal
//! x86-64 ELF (`exit(0)` syscall):
//! * gzip: Python 3 stdlib `gzip.compress(elf, compresslevel=9, mtime=0)`
//! * zlib: Python 3 stdlib `zlib.compress(elf, 9)`
//! * raw DEFLATE: Python 3 stdlib `zlib.compressobj(9, DEFLATED, -15)`
//! * LZ4 frame: `/usr/bin/lz4 v1.9.4 -c -BX --content-size`
//!   (FLG=0x7c: content size, block checksum, content checksum)
//! * LZ4 block: bytes after the 8-byte header of `lz4 -l -c`
//!   (legacy LZ4 block format)
//! Host-tool tests below skip gracefully when the tool is absent,
//! following `tests/upx_native_lib.rs`.

mod common;
use common::hex_decode;

use decompilation_craft::formats;
use decompilation_craft::formats::inflate::inflate_bounded_consumed;
use decompilation_craft::unpackers::deflate::{self, DeflateKind, MAX_DEFLATE_OUT};
use decompilation_craft::unpackers::lz4::{self, MAX_LZ4_OUT};
use decompilation_craft::unpackers::packers::{self, PackerKind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MINI_ELF_HEX: &str = concat!(
    "7f454c4602010100000000000000000002003e0001000000780040000000000040000000000000000000000000000000",
    "000000004000380001000000000000000100000005000000000000000000000000004000000000000000400000000000",
    "810000000000000081000000000000000010000000000000b83c00000031ff0f05"
);
const GZIP_HEX: &str = concat!(
    "1f8b0800000000000203ab77f57163626464800126063b0610af82c101cc7760c0040e0c160c301d209a154d16996e84",
    "f26034830084da6103240cfff3b3020013befbeb81000000"
);
const ZLIB_HEX: &str = concat!(
    "78daab77f57163626464800126063b0610af82c101cc7760c0040e0c160c301d209a154d16996e84f26034830084da61",
    "03240cfff3b3020091ea06dd"
);
const RAW_HEX: &str = concat!(
    "ab77f57163626464800126063b0610af82c101cc7760c0040e0c160c301d209a154d16996e84f26034830084da610324",
    "0cfff3b30200"
);
const LZ4_FRAME_HEX: &str = concat!(
    "04224d187c408100000000000000f44d000000847f454c460201010001004002003e000e003178004013000206000a02",
    "00314000382400000200002c001005090005020004320002080013811800040800220010110090b83c00000031ff0f05",
    "5f670bd800000000b2700a90"
);
const LZ4_BLOCK_HEX: &str = concat!(
    "847f454c460201010001004002003e000e003178004013000206000a0200314000382400000200002c00100509000502",
    "0004320002080013811800040800220010110090b83c00000031ff0f05"
);

fn mini_elf() -> Vec<u8> {
    hex_decode(MINI_ELF_HEX)
}

fn spawns_ok(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Run a short Python 3 snippet with `data` on stdin, taking stdout.
fn python_transform(script: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    use std::io::Write;
    child.stdin.take()?.write_all(data).ok()?;
    let out = child.wait_with_output().ok()?;
    out.status.success().then_some(out.stdout)
}

#[test]
fn xxh32_matches_lz4_frame_vectors() {
    // Published xxHash32 vector for the empty string (xxHash spec).
    assert_eq!(lz4::xxh32(b""), 0x02cc_5d05);
    // Header checksum (0xf4) and block checksum (0xd80b675f) computed
    // independently by /usr/bin/lz4 v1.9.4 for LZ4_FRAME_HEX.
    let frame = hex_decode(LZ4_FRAME_HEX);
    let flg_bd_and_size = &frame[4..14];
    assert_eq!((lz4::xxh32(flg_bd_and_size) >> 8) & 0xff, 0xf4);
    assert_eq!(lz4::xxh32(&frame[19..19 + 77]), 0xd80b_675f);
    assert_eq!(
        lz4::xxh32(&mini_elf()),
        u32::from_le_bytes([frame[104], frame[105], frame[106], frame[107]])
    );
}

#[test]
fn gzip_vector_and_system_gzip_roundtrip() {
    let elf = mini_elf();
    let gz = hex_decode(GZIP_HEX);
    assert_eq!(deflate::detect(&gz, None), Some(DeflateKind::Gzip));
    assert_eq!(deflate::try_unpack(&gz, None).expect("gzip vector"), elf);

    // System gzip with a stored filename (FNAME flag), produced from
    // an independent compressor implementation.
    if spawns_ok("gzip") {
        let dir = common::unique_temp_dir("gz");
        let src = dir.join("payload.elf");
        std::fs::write(&src, &elf).unwrap();
        let out = Command::new("gzip")
            .args(["-c", "-N", "-9"])
            .arg(&src)
            .output()
            .expect("run gzip");
        assert!(out.status.success());
        assert!(
            deflate::detect(&out.stdout, None) == Some(DeflateKind::Gzip),
            "gzip -N must be detected"
        );
        assert_eq!(deflate::try_unpack(&out.stdout, None).unwrap(), elf);
        let _ = std::fs::remove_dir_all(dir);
    }
    assert!(deflate::try_unpack(&gz[..gz.len() - 1], None).is_err());
    // Corrupt the CRC32 trailer.
    let mut bad = gz.clone();
    bad[gz.len() - 8] ^= 1;
    assert!(deflate::try_unpack(&bad, None).is_err());
}

#[test]
fn zlib_vector_and_checksum_rejection() {
    let elf = mini_elf();
    let z = hex_decode(ZLIB_HEX);
    assert_eq!(deflate::detect(&z, None), Some(DeflateKind::Zlib));
    assert_eq!(deflate::try_unpack(&z, None).expect("zlib vector"), elf);
    let mut bad = z.clone();
    let n = bad.len();
    bad[n - 1] ^= 0xff;
    assert!(
        deflate::try_unpack(&bad, None)
            .unwrap_err()
            .contains("Adler-32")
    );
    assert!(deflate::try_unpack(&[], None).is_err());
}

#[test]
fn raw_deflate_vector_and_path_hint() {
    let elf = mini_elf();
    let raw = hex_decode(RAW_HEX);
    assert_eq!(deflate::detect(&raw, None), Some(DeflateKind::Raw));
    assert_eq!(deflate::try_unpack(&raw, None).expect("raw vector"), elf);

    if let Some(py_raw) = python_transform(
        "import sys,zlib; c=zlib.compressobj(9,zlib.DEFLATED,-15); sys.stdout.buffer.write(c.compress(sys.stdin.buffer.read())+c.flush())",
        b"plain text without a binary magic",
    ) {
        assert_eq!(deflate::detect(&py_raw, None), None, "no hint, no magic");
        assert_eq!(
            deflate::detect(&py_raw, Some(Path::new("payload.deflate"))),
            Some(DeflateKind::Raw)
        );
        assert_eq!(
            deflate::try_unpack(&py_raw, Some(Path::new("payload.deflate"))).unwrap(),
            b"plain text without a binary magic"
        );
    }
    let (decoded, consumed) = inflate_bounded_consumed(&raw, Some(elf.len())).unwrap();
    assert_eq!(consumed, raw.len());
    assert_eq!(decoded, elf);
    assert!(inflate_bounded_consumed(&raw, Some(elf.len() - 1)).is_err());
}

#[test]
fn deflate_output_cap_blocks_bomb() {
    // 33 MiB of zeros compresses to ~34 KiB. Built with Python zlib
    // (independent compressor) so we never store a huge fixture.
    if let Some(z) = python_transform(
        "import sys,zlib; sys.stdout.buffer.write(zlib.compress(b'\\0' * (33*1024*1024), 9))",
        &[],
    ) {
        assert!(z.len() < 100_000, "bomb fixture should be compact");
        let err = deflate::try_unpack(&z, None).expect_err("cap must reject zip bomb");
        assert!(err.contains("cap"), "error must mention cap: {err}");
    }
    let elf = mini_elf();
    let err = inflate_bounded_consumed(&hex_decode(RAW_HEX), Some(elf.len() - 1))
        .expect_err("small cap must fail");
    assert!(err.contains("cap"), "error must mention cap: {err}");
    assert_eq!(MAX_DEFLATE_OUT, 32 * 1024 * 1024);
}

#[test]
fn lz4_frame_and_block_vectors() {
    let elf = mini_elf();
    let frame = hex_decode(LZ4_FRAME_HEX);
    assert!(lz4::detect(&frame));
    assert_eq!(lz4::try_unpack(&frame).expect("lz4 frame vector"), elf);
    assert_eq!(
        lz4::decompress_lz4_block(&hex_decode(LZ4_BLOCK_HEX), MAX_LZ4_OUT).unwrap(),
        elf
    );
    // Truncated frame / bad header checksum / bad content checksum.
    assert!(lz4::try_unpack(&frame[..frame.len() - 4]).is_err());
    let mut bad_hc = frame.clone();
    bad_hc[13] ^= 1;
    assert!(
        lz4::try_unpack(&bad_hc)
            .unwrap_err()
            .contains("header checksum")
    );
    let mut bad_cc = frame.clone();
    let n = bad_cc.len();
    bad_cc[n - 1] ^= 1;
    assert!(
        lz4::try_unpack(&bad_cc)
            .unwrap_err()
            .contains("content checksum")
    );
    // Hostile block sequences must Err, never panic.
    assert!(lz4::decompress_lz4_block(&[0x10, 0x41, 0x00, 0x00, 0x04], 1024).is_err()); // offset 0
    assert!(lz4::decompress_lz4_block(&[0x10, 0x41, 0xff, 0xff, 0x04], 1024).is_err()); // far offset
    assert!(lz4::decompress_lz4_block(&[], 1024).is_err());
    assert!(lz4::decompress_lz4_block(&hex_decode(LZ4_BLOCK_HEX), 64).is_err());
}

#[test]
fn lz4_system_cli_roundtrips() {
    if !spawns_ok("lz4") {
        eprintln!("skipping lz4 CLI roundtrips: lz4 not installed");
        return;
    }
    let dir = common::unique_temp_dir("lz4");
    // Repetitive payload with a printable marker, plus incompressible data.
    let mut payload = b"LZ4_EXTRA_UNPACKER_TEST ".repeat(64);
    payload.extend_from_slice(&(0u8..=255).cycle().take(4096).collect::<Vec<u8>>());
    let src = dir.join("payload.bin");
    std::fs::write(&src, &payload).unwrap();
    for (name, extra) in [
        ("default", vec![]),
        ("block-crc", vec!["-BX"]),
        ("content-size", vec!["--content-size"]),
        ("no-frame-crc", vec!["--no-frame-crc"]),
        ("small-blocks", vec!["-B4"]),
    ] {
        let dst = dir.join(format!("{name}.lz4"));
        let mut args: Vec<&str> = vec!["-c", "-f"];
        args.extend(extra.iter().copied());
        args.push(src.to_str().unwrap());
        let out = Command::new("lz4").args(&args).output().unwrap();
        assert!(out.status.success(), "lz4 {name}: {:?}", out.status);
        std::fs::write(&dst, &out.stdout).unwrap();
        assert!(lz4::detect(&out.stdout), "lz4 {name}: detect");
        assert_eq!(
            lz4::try_unpack(&out.stdout).unwrap_or_else(|e| panic!("lz4 {name}: {e}")),
            payload,
            "lz4 {name}: roundtrip"
        );
    }
    // Linked-block frames (B.Indep = 0) are explicitly rejected:
    // hand-build the 3-byte header with its XXH32 header checksum.
    // (The 1.9.4 CLI's -BD option still emits B.Indep = 1.)
    let mut linked = vec![0x04, 0x22, 0x4d, 0x18, 0x44, 0x40];
    let hc = ((lz4::xxh32(&linked[4..]) >> 8) & 0xff) as u8;
    linked.push(hc);
    linked.extend_from_slice(&0u32.to_le_bytes());
    assert!(
        lz4::try_unpack(&linked)
            .unwrap_err()
            .contains("linked blocks")
    );
    // Legacy frame (Linux kernel format).
    let legacy = Command::new("lz4")
        .args(["-c", "-l", "-f"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(legacy.status.success());
    assert!(lz4::detect(&legacy.stdout));
    assert_eq!(lz4::try_unpack(&legacy.stdout).unwrap(), payload);
    let _ = std::fs::remove_dir_all(dir);
}

fn synthetic_pe(sections: &[(&str, &[u8])]) -> Vec<u8> {
    let mut pe = vec![0u8; 0x80];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    pe[0x46..0x48].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    pe[0x54..0x56].copy_from_slice(&224u16.to_le_bytes()); // SizeOfOptionalHeader (PE32+)
    pe[0x58..0x5a].copy_from_slice(&0x0002u16.to_le_bytes());
    // Optional header at 0x58: magic PE32+ and entry point RVA 0x1000.
    pe[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes());
    pe[0x68..0x6c].copy_from_slice(&0x1000u32.to_le_bytes());
    let sect_off = 0x58 + 224;
    pe.resize(sect_off + sections.len() * 40, 0);
    for (i, (name, body)) in sections.iter().enumerate() {
        let o = sect_off + i * 40;
        let mut n = [0u8; 8];
        let b = name.as_bytes();
        n[..b.len().min(8)].copy_from_slice(&b[..b.len().min(8)]);
        pe[o..o + 8].copy_from_slice(&n);
        pe[o + 8..o + 12].copy_from_slice(&(body.len() as u32).to_le_bytes());
        pe[o + 12..o + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[o + 16..o + 20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        pe[o + 20..o + 24].copy_from_slice(&0x200u32.to_le_bytes());
    }
    pe.resize(0x200, 0);
    for (i, (_, body)) in sections.iter().enumerate() {
        let at = 0x200 + i * 0x200;
        pe.resize(at + body.len(), 0);
        pe[at..at + body.len()].copy_from_slice(body);
    }
    pe
}

#[test]
fn packer_signatures_detect_and_reject_plain_pe() {
    for (section, expected, kind) in [
        (".MPRESS1", "MPRESS", PackerKind::Packer),
        (".MPRESS2", "MPRESS", PackerKind::Packer),
        (".aspack", "ASPack", PackerKind::Packer),
        (".adata", "ASPack", PackerKind::Packer),
        ("MEW", "MEW", PackerKind::Packer),
        ("FSG!", "FSG", PackerKind::Packer),
        ("NSP0", "NSPack", PackerKind::Packer),
        (".pec", "PECompact", PackerKind::Packer),
        (".petite", "Petite", PackerKind::Packer),
        (".themida", "Themida", PackerKind::Protector),
        (".vmp0", "VMProtect", PackerKind::Protector),
    ] {
        let pe = synthetic_pe(&[(section, b"stub")]);
        let info = packers::detect(&pe).unwrap_or_else(|| panic!("detect {section}"));
        assert_eq!(info.name, expected, "section {section}");
        assert_eq!(info.kind, kind, "section {section}");
    }
    // PEiD ASPack 2.11x entry-point stub (wildcards at bytes 18..19).
    let mut ep = vec![
        0x60, 0xe8, 0x02, 0x00, 0x00, 0x00, 0xeb, 0x09, 0x5d, 0x55, 0x81, 0xed, 0x39, 0x39, 0x44,
        0x00, 0xc3, 0xe9, 0xaa, 0xbb, 0x04, 0x00, 0x00,
    ];
    ep.resize(0x200, 0x90);
    let pe = synthetic_pe(&[(".text", &ep)]);
    assert_eq!(packers::detect(&pe).unwrap().name, "ASPack");

    assert_eq!(packers::detect(&synthetic_pe(&[(".text", b"\xc3")])), None);
    assert_eq!(packers::detect(b"MZ"), None);
    assert_eq!(packers::detect(&mini_elf()), None);
    assert_eq!(packers::detect(&[]), None);
}

#[test]
fn synthetic_packed_elf_loads_through_loader() {
    let elf = mini_elf();
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "gzip",
            hex_decode(GZIP_HEX),
            "[deflate] gzip (RFC 1952) payload unpacked",
        ),
        (
            "zlib",
            hex_decode(ZLIB_HEX),
            "[deflate] zlib (RFC 1950) payload unpacked",
        ),
        (
            "raw",
            hex_decode(RAW_HEX),
            "[deflate] raw DEFLATE (RFC 1951) payload unpacked",
        ),
        ("lz4", hex_decode(LZ4_FRAME_HEX), "[lz4] frame unpacked"),
    ];
    for (name, wrapped, expected_msg) in cases {
        let db = formats::load(&wrapped, None).unwrap_or_else(|e| panic!("load {name}: {e}"));
        assert_eq!(db.format, "elf", "format for {name}");
        assert_eq!(db.entry, 0x400078, "entry for {name}");
        assert!(
            db.load_messages.iter().any(|m| m.contains(expected_msg)),
            "{name}: expected {expected_msg:?}, got {:?}",
            db.load_messages
        );
        let seg = db
            .segments
            .iter()
            .find(|s| s.data.starts_with(b"\x7fELF"))
            .unwrap_or_else(|| panic!("{name}: no segment with unpacked ELF bytes"));
        assert_eq!(seg.data, elf, "{name}: loader must see the unpacked bytes");
        assert!(
            db.functions.iter().any(|f| f.addr == 0x400078),
            "{name}: entry function must be recovered"
        );
    }
}

#[test]
fn hostile_inputs_do_not_panic() {
    let seeds = [
        hex_decode(GZIP_HEX),
        hex_decode(ZLIB_HEX),
        hex_decode(RAW_HEX),
        hex_decode(LZ4_FRAME_HEX),
    ];
    let mut state = 0x9e37_79b9_u64;
    let mut rnd = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for i in 0..2000 {
        let mut v = if i % 2 == 0 {
            seeds[(rnd() as usize) % seeds.len()].clone()
        } else {
            (0..(rnd() % 96)).map(|_| rnd() as u8).collect()
        };
        if !v.is_empty() {
            for _ in 0..(rnd() % 4) {
                let p = (rnd() as usize) % v.len();
                v[p] ^= rnd() as u8;
            }
        }
        if i % 5 == 0 {
            v.truncate((rnd() as usize) % (v.len() + 1));
        }
        let _ = deflate::detect(&v, None);
        let _ = deflate::try_unpack(&v, None);
        let _ = lz4::detect(&v);
        let _ = lz4::try_unpack(&v);
        let _ = packers::detect(&v);
    }
}

#[test]
fn packer_signature_reaches_load_messages() {
    let pe = synthetic_pe(&[(".MPRESS1", b"stub")]);
    let db = formats::load(&pe, None).expect("load synthetic MPRESS PE");
    assert_eq!(db.format, "pe");
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("[packer] MPRESS") && m.contains("signature only")),
        "messages: {:?}",
        db.load_messages
    );
    // A path hint should not suppress detection when the payload is
    // not actually a DEFLATE stream.
    let path: PathBuf = Path::new("sample.deflate").to_path_buf();
    let db2 = formats::load(&pe, Some(path)).expect("load with hint");
    assert_eq!(db2.format, "pe");
    assert!(
        db2.load_messages
            .iter()
            .any(|m| m.contains("[packer] MPRESS"))
    );
}
