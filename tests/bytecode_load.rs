//! Library tests for the bytecode/container loaders behind
//! `decompilation_craft::formats::load`, using synthetic in-memory
//! fixtures only (no files on disk, no cargo fixtures).
//!
//! * .NET: minimal MZ/PE32+ headers whose CLR directory (index 14)
//!   points at a zeroed CLR header inside `.text`.
//! * VB5/VB6: the same PE skeleton with `VB5!`/`MSVBVM60.DLL`
//!   markers embedded in the `.text` raw bytes.
//! * IDA database: a stored (uncompressed) zip whose entry is `x.id0`.
//! * Ghidra database: `GZF` magic plus a version byte.
//!
//! The header builders write through bounds-checked helpers, so a
//! malformed constant truncates/clips instead of panicking.

use decompilation_craft::formats::load;

const PE_OFF: usize = 0x80;
const OPT_OFF: usize = PE_OFF + 4 + 20;
const OPT_SIZE_PE32PLUS: usize = 240; // 112-byte PE32+ header + 16 directories.
const SEC_OFF: usize = OPT_OFF + OPT_SIZE_PE32PLUS;
const SEC_RVA: u32 = 0x1000;
const SEC_RAW: usize = 0x200;
const SEC_SIZE: usize = 0x200;
const IMAGE_BASE: u64 = 0x1_4000_0000;

/// Copy `src` into `buf` at `off` only if the whole range fits.
fn put(buf: &mut [u8], off: usize, src: &[u8]) {
    if let Some(dst) = buf.get_mut(off..off.saturating_add(src.len())) {
        dst.copy_from_slice(src);
    }
}

fn put_u16(buf: &mut [u8], off: usize, value: u16) {
    put(buf, off, &value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    put(buf, off, &value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    put(buf, off, &value.to_le_bytes());
}

/// Minimal PE32+ image: DOS header, one executable `.text` section at
/// RVA `0x1000` / raw offset `0x200`, and (when `clr`) a CLR data
/// directory pointing at RVA `0x1010` — the section bytes there are
/// left zero unless `payload` covers them.
fn synthetic_pe(payload: &[u8], clr: bool) -> Vec<u8> {
    let mut buf = vec![0u8; SEC_RAW + SEC_SIZE];
    put(&mut buf, 0, b"MZ");
    put_u32(&mut buf, 0x3c, PE_OFF as u32);
    put(&mut buf, PE_OFF, b"PE\0\0");

    let coff = PE_OFF + 4;
    put_u16(&mut buf, coff, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    put_u16(&mut buf, coff + 2, 1); // one section
    put_u16(&mut buf, coff + 16, OPT_SIZE_PE32PLUS as u16);

    let opt = coff + 20;
    put_u16(&mut buf, opt, 0x20b); // PE32+
    put_u32(&mut buf, opt + 16, SEC_RVA); // AddressOfEntryPoint
    put_u64(&mut buf, opt + 24, IMAGE_BASE);
    put_u32(&mut buf, opt + 108, 16); // NumberOfRvaAndSizes
    if clr {
        let clr_dir = opt + 112 + 14 * 8; // COM descriptor directory.
        put_u32(&mut buf, clr_dir, SEC_RVA + 0x10);
        put_u32(&mut buf, clr_dir + 4, 0x48);
    }

    put(&mut buf, SEC_OFF, b".text\0\0\0");
    put_u32(&mut buf, SEC_OFF + 8, SEC_SIZE as u32);
    put_u32(&mut buf, SEC_OFF + 12, SEC_RVA);
    put_u32(&mut buf, SEC_OFF + 16, SEC_SIZE as u32);
    put_u32(&mut buf, SEC_OFF + 20, SEC_RAW as u32);
    put_u32(&mut buf, SEC_OFF + 36, 0x6000_0020); // CODE | EXECUTE | READ.

    let payload = &payload[..payload.len().min(SEC_SIZE)];
    put(&mut buf, SEC_RAW, payload);
    buf
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// A one-entry stored zip: local header, central directory, EOCD.
/// CRCs are zero; the IDA loader only scans for the `.id0` entry name.
fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let name = name.as_bytes();
    let size = data.len() as u32;
    let name_len = name.len() as u16;
    let mut out = Vec::new();

    out.extend_from_slice(b"PK\x03\x04");
    push_u16(&mut out, 20); // version needed
    push_u16(&mut out, 0); // flags
    push_u16(&mut out, 0); // method: stored
    push_u16(&mut out, 0); // mod time
    push_u16(&mut out, 0); // mod date
    push_u32(&mut out, 0); // crc32
    push_u32(&mut out, size); // compressed size
    push_u32(&mut out, size); // uncompressed size
    push_u16(&mut out, name_len);
    push_u16(&mut out, 0); // extra length
    out.extend_from_slice(name);
    out.extend_from_slice(data);

    let central_offset = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    push_u16(&mut out, 20); // version made by
    push_u16(&mut out, 20); // version needed
    push_u16(&mut out, 0); // flags
    push_u16(&mut out, 0); // method: stored
    push_u16(&mut out, 0); // mod time
    push_u16(&mut out, 0); // mod date
    push_u32(&mut out, 0); // crc32
    push_u32(&mut out, size);
    push_u32(&mut out, size);
    push_u16(&mut out, name_len);
    push_u16(&mut out, 0); // extra length
    push_u16(&mut out, 0); // comment length
    push_u16(&mut out, 0); // disk number start
    push_u16(&mut out, 0); // internal attributes
    push_u32(&mut out, 0); // external attributes
    push_u32(&mut out, 0); // local header offset
    out.extend_from_slice(name);
    let central_size = out.len() as u32 - central_offset;

    out.extend_from_slice(b"PK\x05\x06");
    push_u16(&mut out, 0); // disk number
    push_u16(&mut out, 0); // central directory disk
    push_u16(&mut out, 1); // entries on this disk
    push_u16(&mut out, 1); // total entries
    push_u32(&mut out, central_size);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0); // comment length
    out
}

#[test]
fn dotnet_pe_with_zeroed_clr_header_loads_or_errors_without_panic() {
    let bytes = synthetic_pe(&[], true);
    assert!(bytes.starts_with(b"MZ"));

    // Zeroed CLR header => metadata RVA is 0, so the .NET loader must
    // either succeed as "dotnet" or fail with a CLR error. Reaching
    // either arm proves the loader handled the stub without panicking.
    match load(&bytes, None) {
        Ok(db) => assert_eq!(db.format, "dotnet"),
        Err(e) => assert!(e.contains("CLR"), "expected a CLR error, got {e:?}"),
    }
}

#[test]
fn vb_pe_with_markers_in_text_loads_as_demo() {
    let mut payload = vec![0u8; SEC_SIZE];
    put(&mut payload, 0, b"VB5!");
    put(&mut payload, 0x40, b"MSVBVM60.DLL\0");

    let bytes = synthetic_pe(&payload, false);
    assert!(bytes.windows(4).any(|w| w == b"VB5!"));
    assert!(bytes.windows(12).any(|w| w == b"MSVBVM60.DLL"));

    let db = load(&bytes, None).expect("synthetic VB PE should load");
    // The VB loader keeps the PE segments but stamps format "demo"
    // (its loader id is "vb6").
    assert!(
        matches!(db.format.as_str(), "demo" | "vb6"),
        "expected VB demo/vb6 format, got {:?}",
        db.format
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("[VB6]")),
        "expected a [VB6] load message, got {:?}",
        db.load_messages
    );
}

#[test]
fn ida_zip_with_id0_entry_loads_as_ida_db() {
    let bytes = stored_zip("x.id0", b"fake ida database payload\0");
    assert!(bytes.starts_with(b"PK\x03\x04"));
    assert!(bytes.windows(4).any(|w| w == b".id0"));

    let db = load(&bytes, None).expect("synthetic IDA zip should load");
    assert_eq!(db.format, "ida-db");
}

#[test]
fn gzf_bytes_load_as_ghidra_db() {
    let mut bytes = b"GZF\x03".to_vec();
    bytes.extend_from_slice(&[0u8; 16]);
    bytes.extend_from_slice(b"synthetic ghidra payload\0");

    let db = load(&bytes, None).expect("synthetic GZF should load");
    assert_eq!(db.format, "ghidra-db");
}
