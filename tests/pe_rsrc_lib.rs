//! Library test: a hand-built minimal PE32+ with a `.rsrc` section
//! loads through `decompilation_craft::formats::load` and reports
//! its resource leaves (MANIFEST, STRING, ICON), the manifest XML
//! snippet, and the decoded string-table samples.
//!
//! Resource offsets are relative to `SECTION_RVA` (the `.rsrc`
//! section): three directory levels (type -> name/id -> language)
//! end in data entries pointing at the data blobs.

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

const ROOT_OFF: u32 = 0x00; // 3 type entries
const MANIFEST_NAME_DIR_OFF: u32 = 0x40;
const STRING_NAME_DIR_OFF: u32 = 0x60;
const ICON_NAME_DIR_OFF: u32 = 0x80;
const MANIFEST_LANG_DIR_OFF: u32 = 0xA0;
const STRING_LANG_DIR_OFF: u32 = 0xC0;
const ICON_LANG_DIR_OFF: u32 = 0xE0;
const MANIFEST_DE_OFF: u32 = 0x100;
const STRING_DE_OFF: u32 = 0x110;
const ICON_DE_OFF: u32 = 0x120;
const MANIFEST_DATA_OFF: u32 = 0x140;
const STRING_DATA_OFF: u32 = 0x180;
const ICON_DATA_OFF: u32 = 0x1A0;

const RT_ICON: u32 = 3;
const RT_STRING: u32 = 6;
const RT_MANIFEST: u32 = 24;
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

/// u16 length prefix + UTF-16LE units; returns the next free
/// section-relative offset.
fn put_len_prefixed_utf16(b: &mut [u8], section_off: u32, s: &str) -> u32 {
    let units: Vec<u16> = s.encode_utf16().collect();
    put_u16(b, file_off(section_off), units.len() as u16);
    let mut cur = section_off + 2;
    for unit in units {
        put_u16(b, file_off(cur), unit);
        cur += 2;
    }
    cur
}

/// Minimal PE32+: one `.rsrc` section (data directory 2) holding
/// one MANIFEST leaf, one STRINGTABLE leaf with "Hello"/"World",
/// and one ICON leaf of dummy bytes.
fn pe32_plus_with_resources() -> Vec<u8> {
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

    // Level 1 (types) -> level 2 (name dirs).
    put_resource_dir(&mut b, ROOT_OFF, 3);
    put_resource_entry(
        &mut b,
        ROOT_OFF + 16,
        RT_MANIFEST,
        MANIFEST_NAME_DIR_OFF,
        true,
    );
    put_resource_entry(&mut b, ROOT_OFF + 24, RT_STRING, STRING_NAME_DIR_OFF, true);
    put_resource_entry(&mut b, ROOT_OFF + 32, RT_ICON, ICON_NAME_DIR_OFF, true);

    // Level 2 (names/ids) -> level 3 (language dirs).
    put_resource_dir(&mut b, MANIFEST_NAME_DIR_OFF, 1);
    put_resource_entry(
        &mut b,
        MANIFEST_NAME_DIR_OFF + 16,
        1,
        MANIFEST_LANG_DIR_OFF,
        true,
    );
    put_resource_dir(&mut b, STRING_NAME_DIR_OFF, 1);
    // String block 1: string ids are (1 << 4) + 0 and (1 << 4) + 1.
    put_resource_entry(
        &mut b,
        STRING_NAME_DIR_OFF + 16,
        1,
        STRING_LANG_DIR_OFF,
        true,
    );
    put_resource_dir(&mut b, ICON_NAME_DIR_OFF, 1);
    put_resource_entry(&mut b, ICON_NAME_DIR_OFF + 16, 7, ICON_LANG_DIR_OFF, true);

    // Level 3 (languages) -> data entries.
    put_resource_dir(&mut b, MANIFEST_LANG_DIR_OFF, 1);
    put_resource_entry(
        &mut b,
        MANIFEST_LANG_DIR_OFF + 16,
        LANG_EN_US,
        MANIFEST_DE_OFF,
        false,
    );
    put_resource_dir(&mut b, STRING_LANG_DIR_OFF, 1);
    put_resource_entry(
        &mut b,
        STRING_LANG_DIR_OFF + 16,
        LANG_EN_US,
        STRING_DE_OFF,
        false,
    );
    put_resource_dir(&mut b, ICON_LANG_DIR_OFF, 1);
    put_resource_entry(&mut b, ICON_LANG_DIR_OFF + 16, 0, ICON_DE_OFF, false);

    // Data blobs + their data entries.
    let manifest = b"<assembly xmlns=\"urn:example\"><identity version=\"1.0.0.0\"/></assembly>";
    put(&mut b, file_off(MANIFEST_DATA_OFF), manifest);
    put_data_entry(
        &mut b,
        MANIFEST_DE_OFF,
        MANIFEST_DATA_OFF,
        manifest.len() as u32,
        0,
    );

    let mut string_end = put_len_prefixed_utf16(&mut b, STRING_DATA_OFF, "Hello");
    string_end = put_len_prefixed_utf16(&mut b, string_end, "World");
    put_data_entry(
        &mut b,
        STRING_DE_OFF,
        STRING_DATA_OFF,
        string_end - STRING_DATA_OFF,
        0,
    );

    let icon = [0x00u8, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    put(&mut b, file_off(ICON_DATA_OFF), &icon);
    put_data_entry(&mut b, ICON_DE_OFF, ICON_DATA_OFF, icon.len() as u32, 0);

    b
}

#[test]
fn pe32_plus_resources_manifest_string_and_icon() {
    let bytes = pe32_plus_with_resources();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    let joined = db.load_messages.join("\n");
    assert_eq!(
        joined.matches("[PE] resources: 3 entries").count(),
        1,
        "expected one singular resource summary, got:\n{joined}"
    );
    for needle in ["MANIFEST×1", "STRING×1", "ICON×1"] {
        assert!(
            joined.contains(needle),
            "expected {needle} in resource summary, got:\n{joined}"
        );
    }
    assert!(
        joined.contains("manifest: <assembly"),
        "expected the manifest snippet, got:\n{joined}"
    );
    assert!(
        joined.contains("urn:example"),
        "expected manifest text past the tag, got:\n{joined}"
    );
    assert!(
        joined.contains("2 strings"),
        "expected the string-table count, got:\n{joined}"
    );
    for needle in ["\"Hello\"", "\"World\""] {
        assert!(
            joined.contains(needle),
            "expected string sample {needle}, got:\n{joined}"
        );
    }
    // Block 1, slots 0 and 1.
    assert!(
        joined.contains("0x0010"),
        "expected the first string id, got:\n{joined}"
    );
}

/// Minimal PE32+ with one GROUP_ICON leaf (two icon entries), one
/// MESSAGETABLE leaf (ids 100..=101), and one PNG-headed ICON leaf.
fn pe32_plus_with_group_icon_message_and_png_icon() -> Vec<u8> {
    // Local offsets shadow the file-global ICON_* ones (0x80/0xE0/
    // 0x120 in the first fixture) so every directory and data
    // entry here is distinct.
    const ICON_NAME_DIR_OFF: u32 = 0x40;
    const GROUP_NAME_DIR_OFF: u32 = 0x60;
    const MSG_NAME_DIR_OFF: u32 = 0x80;
    const ICON_LANG_DIR_OFF: u32 = 0xA0;
    const GROUP_LANG_DIR_OFF: u32 = 0xC0;
    const MSG_LANG_DIR_OFF: u32 = 0xE0;
    const ICON_DE_OFF: u32 = 0x100;
    const GROUP_DE_OFF: u32 = 0x110;
    const MSG_DE_OFF: u32 = 0x120;
    const GROUP_DATA_OFF: u32 = 0x140;
    const MSG_DATA_OFF: u32 = 0x180;
    const ICON_PNG_DATA_OFF: u32 = 0x1C0;
    const RT_GROUP_ICON: u32 = 14;
    const RT_MESSAGETABLE: u32 = 11;

    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];

    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");
    put_u16(&mut b, COFF_OFF, 0x8664);
    put_u16(&mut b, COFF_OFF + 2, 1);
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);
    put_u16(&mut b, OPT_OFF, 0x20b);
    put_u32(&mut b, OPT_OFF + 16, 0);
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16);
    let rsrc_dir = OPT_OFF + 112 + 2 * 8;
    put_u32(&mut b, rsrc_dir, rva_of(0));
    put_u32(&mut b, rsrc_dir + 4, SECTION_SIZE);

    put(&mut b, SEC_OFF, b".rsrc\0\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE);
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA);
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE);
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR);
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040);

    // Types: ICON, GROUP_ICON, MESSAGETABLE.
    put_resource_dir(&mut b, ROOT_OFF, 3);
    put_resource_entry(&mut b, ROOT_OFF + 16, RT_ICON, ICON_NAME_DIR_OFF, true);
    put_resource_entry(
        &mut b,
        ROOT_OFF + 24,
        RT_GROUP_ICON,
        GROUP_NAME_DIR_OFF,
        true,
    );
    put_resource_entry(
        &mut b,
        ROOT_OFF + 32,
        RT_MESSAGETABLE,
        MSG_NAME_DIR_OFF,
        true,
    );

    // Name/id level.
    put_resource_dir(&mut b, ICON_NAME_DIR_OFF, 1);
    put_resource_entry(&mut b, ICON_NAME_DIR_OFF + 16, 7, ICON_LANG_DIR_OFF, true);
    put_resource_dir(&mut b, GROUP_NAME_DIR_OFF, 1);
    put_resource_entry(&mut b, GROUP_NAME_DIR_OFF + 16, 1, GROUP_LANG_DIR_OFF, true);
    put_resource_dir(&mut b, MSG_NAME_DIR_OFF, 1);
    put_resource_entry(&mut b, MSG_NAME_DIR_OFF + 16, 1, MSG_LANG_DIR_OFF, true);

    // Language level -> data entries.
    put_resource_dir(&mut b, ICON_LANG_DIR_OFF, 1);
    put_resource_entry(
        &mut b,
        ICON_LANG_DIR_OFF + 16,
        LANG_EN_US,
        ICON_DE_OFF,
        false,
    );
    put_resource_dir(&mut b, GROUP_LANG_DIR_OFF, 1);
    put_resource_entry(
        &mut b,
        GROUP_LANG_DIR_OFF + 16,
        LANG_EN_US,
        GROUP_DE_OFF,
        false,
    );
    put_resource_dir(&mut b, MSG_LANG_DIR_OFF, 1);
    put_resource_entry(&mut b, MSG_LANG_DIR_OFF + 16, LANG_EN_US, MSG_DE_OFF, false);

    // GRPICONDIR: reserved 0, type 1 (icon), count 2, then two
    // 14-byte entries (ids 7 and 8).
    put_u16(&mut b, file_off(GROUP_DATA_OFF), 0);
    put_u16(&mut b, file_off(GROUP_DATA_OFF + 2), 1);
    put_u16(&mut b, file_off(GROUP_DATA_OFF + 4), 2);
    let e0 = GROUP_DATA_OFF + 6;
    put(&mut b, file_off(e0), &[32, 32, 0, 0]);
    put_u16(&mut b, file_off(e0 + 4), 1);
    put_u16(&mut b, file_off(e0 + 6), 32);
    put_u32(&mut b, file_off(e0 + 8), 24);
    put_u16(&mut b, file_off(e0 + 12), 7);
    let e1 = e0 + 14;
    put(&mut b, file_off(e1), &[16, 16, 0, 0]);
    put_u16(&mut b, file_off(e1 + 4), 1);
    put_u16(&mut b, file_off(e1 + 6), 8);
    put_u32(&mut b, file_off(e1 + 8), 16);
    put_u16(&mut b, file_off(e1 + 12), 8);
    put_data_entry(&mut b, GROUP_DE_OFF, GROUP_DATA_OFF, 6 + 28, 0);

    // MESSAGE_RESOURCE_DATA: one block, ids 100..=101, entries at
    // offset 16; each entry is length/flags + UTF-16LE text, the
    // first padded up to a DWORD boundary.
    put_u32(&mut b, file_off(MSG_DATA_OFF), 1);
    put_u32(&mut b, file_off(MSG_DATA_OFF + 4), 100);
    put_u32(&mut b, file_off(MSG_DATA_OFF + 8), 101);
    put_u32(&mut b, file_off(MSG_DATA_OFF + 12), 16);
    let entry1 = MSG_DATA_OFF + 16;
    put_u16(&mut b, file_off(entry1), 14); // 4 header + 5 UTF-16 units
    put_u16(&mut b, file_off(entry1 + 2), 1); // Unicode text
    for (i, unit) in "Alpha".encode_utf16().enumerate() {
        put_u16(&mut b, file_off(entry1 + 4 + (i as u32) * 2), unit);
    }
    let entry2 = MSG_DATA_OFF + 32;
    put_u16(&mut b, file_off(entry2), 12); // 4 header + 4 UTF-16 units
    put_u16(&mut b, file_off(entry2 + 2), 1);
    for (i, unit) in "Beta".encode_utf16().enumerate() {
        put_u16(&mut b, file_off(entry2 + 4 + (i as u32) * 2), unit);
    }
    put_data_entry(&mut b, MSG_DE_OFF, MSG_DATA_OFF, 32 + 12, 0);

    // PNG-headed icon image: signature, IHDR length/type, 16x16.
    let mut png = vec![137u8, 80, 78, 71, 13, 10, 26, 10];
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&16u32.to_be_bytes());
    png.extend_from_slice(&16u32.to_be_bytes());
    put(&mut b, file_off(ICON_PNG_DATA_OFF), &png);
    put_data_entry(&mut b, ICON_DE_OFF, ICON_PNG_DATA_OFF, png.len() as u32, 0);

    b
}

#[test]
fn pe32_plus_group_icon_message_table_and_png_icon() {
    let bytes = pe32_plus_with_group_icon_message_and_png_icon();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    let joined = db.load_messages.join("\n");
    for needle in ["GROUP_ICON×1", "MESSAGETABLE×1", "ICON×1"] {
        assert!(
            joined.contains(needle),
            "expected {needle} in resource summary, got:\n{joined}"
        );
    }
    assert!(
        joined
            .contains("[PE] group icon: id 1 (lang 1033): 2 icons (7: 32x32 32bpp, 8: 16x16 8bpp)"),
        "expected group-icon detail, got:\n{joined}"
    );
    assert!(
        joined.contains("2 messages"),
        "expected the message-table count, got:\n{joined}"
    );
    assert!(
        joined.contains("0x0064"),
        "expected the first message id, got:\n{joined}"
    );
    assert!(
        joined.contains("\"Alpha\""),
        "expected the message sample, got:\n{joined}"
    );
    assert!(
        joined.contains("icons (sample: 7: PNG 16x16)"),
        "expected the icon dimension sample, got:\n{joined}"
    );
}
