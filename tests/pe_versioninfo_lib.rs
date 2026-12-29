//! Library test: a hand-built minimal PE32+ with an `.rsrc` section
//! holding one `RT_VERSION` (16) leaf loads through
//! `decompilation_craft::formats::load` and reports the strings of
//! its `VS_VERSIONINFO` blob.
//!
//! The version blob is built node by node below: every node is
//! `wLength`/`wValueLength`/`wType` plus a NUL-terminated UTF-16LE
//! key, padded to a DWORD boundary before its value/children;
//! sibling nodes start at the previous node's declared length
//! rounded up to a DWORD boundary.

use decompilation_craft::formats;

const PE_OFF: usize = 0x80;
const COFF_OFF: usize = PE_OFF + 4;
const OPT_OFF: usize = COFF_OFF + 20;
const OPT_SIZE: u16 = 240;
const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x400;

const ROOT_OFF: u32 = 0x00; // 1 type entry
const NAME_DIR_OFF: u32 = 0x40;
const LANG_DIR_OFF: u32 = 0x60;
const DE_OFF: u32 = 0x80;
const DATA_OFF: u32 = 0x100;

const RT_VERSION: u32 = 16;
const LANG_EN_US: u32 = 0x409;

fn put(b: &mut [u8], off: usize, bytes: &[u8]) {
    let end = off
        .checked_add(bytes.len())
        .expect("builder write overflows usize");
    b.get_mut(off..end)
        .expect("builder write out of bounds")
        .copy_from_slice(bytes);
}

fn put_u16(b: &mut [u8], off: usize, v: u16) {
    put(b, off, &v.to_le_bytes());
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    put(b, off, &v.to_le_bytes());
}

fn put_u64(b: &mut [u8], off: usize, v: u64) {
    put(b, off, &v.to_le_bytes());
}

fn rva_of(section_off: u32) -> u32 {
    SECTION_RVA
        .checked_add(section_off)
        .expect("section offset overflows RVA")
}

fn file_off(section_off: u32) -> usize {
    SECTION_RAW_PTR
        .checked_add(section_off)
        .expect("section offset overflows file offset") as usize
}

/// Directory header (16 bytes) with `n_id_entries` id entries; the
/// entries themselves are written by `put_resource_entry`.
fn put_resource_dir(b: &mut [u8], section_off: u32, n_id_entries: u16) {
    let header = file_off(section_off);
    put_u32(b, header + 12, 0); // NumberOfNamedEntries
    put_u16(b, header + 14, n_id_entries); // NumberOfIdEntries
}

fn put_resource_entry(b: &mut [u8], entry_off: u32, name: u32, target_rel: u32, is_dir: bool) {
    let at = file_off(entry_off);
    put_u32(b, at, name);
    put_u32(
        b,
        at + 4,
        if is_dir {
            target_rel | 0x8000_0000
        } else {
            target_rel
        },
    );
}

fn put_data_entry(b: &mut [u8], de_off: u32, data_off: u32, size: u32, codepage: u32) {
    let at = file_off(de_off);
    put_u32(b, at, rva_of(data_off));
    put_u32(b, at + 4, size);
    put_u32(b, at + 8, codepage);
    put_u32(b, at + 12, 0);
}

// --- VS_VERSIONINFO builder helpers ---------------------------------

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Padding1: zero bytes up to the next DWORD boundary, measured
/// from the start of the version blob.
fn pad4(v: &mut Vec<u8>) {
    while v.len() % 4 != 0 {
        v.push(0);
    }
}

fn put_utf16z(v: &mut Vec<u8>, s: &str) {
    for unit in s.encode_utf16() {
        push_u16(v, unit);
    }
    push_u16(v, 0); // NUL terminator of the key/value string
}

/// Node header (`wLength` placeholder, `wValueLength`, `wType`,
/// NUL-terminated key), then Padding1 to a DWORD boundary before
/// the value/children. Returns the node start offset.
fn begin_node(v: &mut Vec<u8>, value_len: u16, ty: u16, key: &str) -> usize {
    let start = v.len();
    push_u16(v, 0); // wLength, patched by `end_node`
    push_u16(v, value_len);
    push_u16(v, ty);
    put_utf16z(v, key);
    pad4(v);
    start
}

/// Patch `wLength` (bytes from the node start to its end, trailing
/// sibling padding excluded), then pad to a DWORD boundary so the
/// next sibling starts aligned.
fn end_node(v: &mut Vec<u8>, start: usize) {
    let len = v.len() - start;
    let len_u16 = u16::try_from(len).expect("version node fits in u16 length");
    v[start..start + 2].copy_from_slice(&len_u16.to_le_bytes());
    pad4(v);
}

/// One String entry: header + key, padding, then the
/// NUL-terminated UTF-16LE value (`wValueLength` counts WCHARs,
/// terminator included).
fn put_string_entry(v: &mut Vec<u8>, key: &str, value: &str) {
    let value_len =
        u16::try_from(value.encode_utf16().count() + 1).expect("version string fits in u16 length");
    let start = begin_node(v, value_len, 1, key);
    put_utf16z(v, value);
    end_node(v, start);
}

/// The hand-built `VS_VERSIONINFO` blob: fixed file info for
/// 1.2.3.4 / 5.6.7.8, one en-US string table with
/// `CompanyName`/`FileVersion`, and a `Translation` var.
fn version_blob() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();

    // Root: VS_VERSION_INFO, 52-byte binary value (type 0).
    let root = begin_node(&mut v, 52, 0, "VS_VERSION_INFO");
    // VS_FIXEDFILEINFO (13 dwords), at the padded value offset.
    push_u32(&mut v, 0xfeef_04bd); // dwSignature
    push_u32(&mut v, 0x0001_0000); // dwStrucVersion
    push_u32(&mut v, (1 << 16) | 2); // dwFileVersionMS
    push_u32(&mut v, (3 << 16) | 4); // dwFileVersionLS
    push_u32(&mut v, (5 << 16) | 6); // dwProductVersionMS
    push_u32(&mut v, (7 << 16) | 8); // dwProductVersionLS
    for _ in 0..7 {
        push_u32(&mut v, 0); // flags mask/flags/OS/type/subtype/dates
    }

    // StringFileInfo -> StringTable "040904b0" (lang 0409, charset 04b0).
    let sfi = begin_node(&mut v, 0, 1, "StringFileInfo");
    let table = begin_node(&mut v, 0, 1, "040904b0");
    put_string_entry(&mut v, "CompanyName", "ACME Corp");
    put_string_entry(&mut v, "FileVersion", "1.2.3.4");
    end_node(&mut v, table);
    end_node(&mut v, sfi);

    // VarFileInfo -> Translation var: (lang 0x0409, charset 0x04b0).
    let vfi = begin_node(&mut v, 0, 1, "VarFileInfo");
    let var = begin_node(&mut v, 4, 0, "Translation");
    push_u16(&mut v, 0x0409);
    push_u16(&mut v, 0x04b0);
    end_node(&mut v, var);
    end_node(&mut v, vfi);

    end_node(&mut v, root);
    v
}

/// Minimal PE32+: one `.rsrc` section (data directory 2) holding
/// one VERSION leaf (id 1, en-US) with the blob above.
fn pe32_plus_with_version_info() -> Vec<u8> {
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    put_u16(&mut b, COFF_OFF, 0x8664); // AMD64
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);

    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes
    // Data directory 2 (resources) at `opt + 112 + 2 * 8`.
    let rsrc_dir = OPT_OFF + 112 + 2 * 8;
    put_u32(&mut b, rsrc_dir, rva_of(0));
    put_u32(&mut b, rsrc_dir + 4, SECTION_SIZE);

    put(&mut b, SEC_OFF, b".rsrc\0\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040); // initialized data | read

    // Level 1 (type VERSION) -> level 2 (name dir).
    put_resource_dir(&mut b, ROOT_OFF, 1);
    put_resource_entry(&mut b, ROOT_OFF + 16, RT_VERSION, NAME_DIR_OFF, true);

    // Level 2 (id 1) -> level 3 (language dir).
    put_resource_dir(&mut b, NAME_DIR_OFF, 1);
    put_resource_entry(&mut b, NAME_DIR_OFF + 16, 1, LANG_DIR_OFF, true);

    // Level 3 (en-US) -> data entry.
    put_resource_dir(&mut b, LANG_DIR_OFF, 1);
    put_resource_entry(&mut b, LANG_DIR_OFF + 16, LANG_EN_US, DE_OFF, false);

    let blob = version_blob();
    put(&mut b, file_off(DATA_OFF), &blob);
    put_data_entry(&mut b, DE_OFF, DATA_OFF, blob.len() as u32, 0);

    b
}

#[test]
fn pe32_plus_version_info_strings_and_compiler_fallback() {
    let bytes = pe32_plus_with_version_info();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    let joined = db.load_messages.join("\n");
    assert!(
        joined.contains("VERSION×1"),
        "expected the VERSION leaf in the resource summary, got:\n{joined}"
    );
    assert!(
        joined.contains("[PE] version info: CompanyName=ACME Corp FileVersion=1.2.3.4"),
        "expected the version-info summary, got:\n{joined}"
    );
    // No Rich header or banner string names a compiler here, so the
    // version-info company fills the unset compiler field.
    assert_eq!(db.compiler.as_deref(), Some("ACME Corp"));
}
