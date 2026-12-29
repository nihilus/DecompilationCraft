//! Synthetic tests for Go toolchain version detection in
//! `src/formats/go_pclntab.rs` (`detect_go_version` /
//! `detect_go_version_after`).
//!
//! Like `go_pclntab_lib.rs`, the module is pulled in with
//! `#[path]` so this test compiles and runs with a bare
//! `rustc --test`. Segments are a minimal valid Go 1.20
//! pcHeader table (builder copied from `go_pclntab_lib.rs`)
//! plus appended version-string bytes in the same segment.

#[path = "../src/formats/go_pclntab.rs"]
mod go_pclntab;

use go_pclntab::{detect_go_version, detect_go_version_after};

fn put_u32(buf: &mut [u8], off: usize, v: u32, be: bool) {
    let bytes = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    buf[off..off + 4].copy_from_slice(&bytes);
}

fn put_u64(buf: &mut [u8], off: usize, v: u64, be: bool) {
    let bytes = if be { v.to_be_bytes() } else { v.to_le_bytes() };
    buf[off..off + 8].copy_from_slice(&bytes);
}

fn put_word(buf: &mut [u8], off: usize, v: u64, ptr_size: usize, be: bool) {
    if ptr_size == 4 {
        put_u32(buf, off, v as u32, be);
    } else {
        put_u64(buf, off, v, be);
    }
}

/// Minimal Go 1.20+, 64-bit pcHeader table (three functions);
/// see `go_pclntab_lib.rs` for the layout diagram.
fn build_go120(be: bool) -> Vec<u8> {
    let mut b = vec![0u8; 72];
    let funcname_off = b.len();
    b.extend_from_slice(b"main.main\0runtime.printlock\0main.helper\0");
    let cu_off = b.len();
    b.extend_from_slice(&[0u8; 4]);
    let file_off = b.len();
    b.extend_from_slice(&[0u8; 8]);
    let pctab_off = b.len();
    b.extend_from_slice(&[0u8; 4]);
    let pcln_off = b.len();
    assert_eq!(
        (funcname_off, cu_off, file_off, pctab_off, pcln_off),
        (72, 112, 116, 124, 128)
    );

    let entryoffs = [0u32, 0x20, 0x50];
    let nameoffs = [0i32, 10, 28];
    b.extend_from_slice(&[0u8; 28]);
    for (i, &entryoff) in entryoffs.iter().enumerate() {
        put_u32(&mut b, pcln_off + 8 * i, entryoff, be);
        put_u32(&mut b, pcln_off + 8 * i + 4, (28 + 44 * i) as u32, be);
    }
    put_u32(&mut b, pcln_off + 24, 0x90, be);
    for i in 0..3 {
        let at = pcln_off + 28 + 44 * i;
        b.extend_from_slice(&[0u8; 44]);
        put_u32(&mut b, at, entryoffs[i], be);
        put_u32(&mut b, at + 4, nameoffs[i] as u32, be);
    }
    assert_eq!(b.len(), 288);

    if be {
        b[0..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xF1]);
    } else {
        b[0..4].copy_from_slice(&[0xF1, 0xFF, 0xFF, 0xFF]);
    }
    b[6] = 1;
    b[7] = 8;
    let words = [
        3u64,
        1,
        0x401000,
        funcname_off as u64,
        cu_off as u64,
        file_off as u64,
        pctab_off as u64,
        pcln_off as u64,
    ];
    for (i, &w) in words.iter().enumerate() {
        put_word(&mut b, 8 + 8 * i, w, 8, be);
    }
    b
}

/// Valid pclntab at offset 0 plus `extra` bytes in same segment.
fn segment_with(extra: &[u8]) -> Vec<u8> {
    let mut b = build_go120(false);
    b.extend_from_slice(extra);
    b
}

#[test]
fn detects_version_after_pclntab_in_same_segment() {
    let seg = segment_with(b"go1.22.5\0");
    assert_eq!(detect_go_version(&seg, true).as_deref(), Some("go1.22.5"));
}

#[test]
fn detects_patchless_and_prerelease_versions() {
    let seg = segment_with(b"go1.21rc3\0");
    assert_eq!(detect_go_version(&seg, true).as_deref(), Some("go1.21rc3"));

    let seg = segment_with(b"go1.20\0");
    assert_eq!(detect_go_version(&seg, true).as_deref(), Some("go1.20"));
}

#[test]
fn first_valid_candidate_in_segment_order_wins() {
    let seg = segment_with(b"go1.20\0go1.22.5\0");
    assert_eq!(detect_go_version(&seg, true).as_deref(), Some("go1.20"));
}

#[test]
fn quoted_or_control_terminated_version_counts() {
    let seg = segment_with(b"\"go1.22.5\"\n");
    assert_eq!(detect_go_version(&seg, true).as_deref(), Some("go1.22.5"));
}

#[test]
fn no_pclntab_no_version() {
    // A lone version string without a validated pcHeader anchoring
    // the segment must not match.
    assert_eq!(detect_go_version(b"go1.22.5\0", true), None);
    assert_eq!(detect_go_version(&[0u8; 1024], true), None);
}

#[test]
fn version_before_pclntab_in_same_segment_is_found() {
    // Real Go layout (measured go1.22.5 arm64): the
    // runtime.buildVersion string in .rodata precedes
    // .gopclntab in the same PT_LOAD (segment+0x3b778 vs
    // pcHeader segment+0x3de80), so the segment-level scan
    // covers the whole segment once a pcHeader validates.
    let table = build_go120(false);
    let mut image = vec![0u8; 4096 + table.len()];
    image[0..9].copy_from_slice(b"go1.22.5\0");
    image[4096..4096 + table.len()].copy_from_slice(&table);
    assert_eq!(detect_go_version(&image, true).as_deref(), Some("go1.22.5"));

    // The offset-based primitive still scans only seg[after..].
    let seg = segment_with(b"go1.22.5\0");
    assert_eq!(detect_go_version_after(&seg, seg.len()), None);
    assert_eq!(
        detect_go_version_after(&seg, 0).as_deref(),
        Some("go1.22.5")
    );
}

#[test]
fn ptr_size_mismatch_finds_no_anchor() {
    let seg = segment_with(b"go1.22.5\0");
    assert_eq!(detect_go_version(&seg, false), None);
}

#[test]
fn embedded_tokens_are_rejected() {
    // Preceded by a letter/digit/dot: part of a larger token.
    for extra in [&b"xgo1.22.5\0"[..], b".go1.22.5\0", b"9go1.22.5\0"] {
        assert_eq!(
            detect_go_version(&segment_with(extra), true),
            None,
            "{extra:?}"
        );
    }
    // Followed by token characters: not a bounded version string.
    for extra in [&b"go1.22.5x\0"[..], b"go1.22.5.\0", b"go1.22.5Foo\0"] {
        assert_eq!(
            detect_go_version(&segment_with(extra), true),
            None,
            "{extra:?}"
        );
    }
}

#[test]
fn malformed_version_shapes_are_rejected() {
    for extra in [
        &b"go1..5\0"[..],
        b"go1.22.\0",
        b"go1.\0",
        b"go1.x\0",
        b"go1.22.5.1\0",
    ] {
        assert_eq!(
            detect_go_version(&segment_with(extra), true),
            None,
            "{extra:?}"
        );
    }
}
