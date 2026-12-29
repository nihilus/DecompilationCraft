//! Synthetic thin Mach-O tests for LC_CODE_SIGNATURE superblob parsing,
//! LC_ENCRYPTION_INFO_64 FairPlay reporting, and LC_RPATH reporting.

use decompilation_craft::formats::BinaryFormat;
use decompilation_craft::formats::macho::MachoLoader;

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

fn build_superblob() -> Vec<u8> {
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>get-task-allow</key><true/></dict></plist>";
    let ident = "MyApp";
    let cd_len = 44 + ident.len() + 1;
    let ent_len = 8 + xml.len();
    let cms_len = 8 + 6;
    let count = 3usize;
    let index_end = 12 + count * 8;
    let cd_off = index_end;
    let ent_off = cd_off + cd_len;
    let cms_off = ent_off + ent_len;
    let total = cms_off + cms_len;
    let mut b = vec![0u8; total];
    put_be32(&mut b, 0, 0xfade_0cc0);
    put_be32(&mut b, 4, total as u32);
    put_be32(&mut b, 8, count as u32);
    // Index: CodeDirectory=0, Entitlements=5, CMS signature=0x10000.
    put_be32(&mut b, 12, 0);
    put_be32(&mut b, 16, cd_off as u32);
    put_be32(&mut b, 20, 5);
    put_be32(&mut b, 24, ent_off as u32);
    put_be32(&mut b, 28, 0x1_0000);
    put_be32(&mut b, 32, cms_off as u32);
    // CodeDirectory blob (CSMAGIC_CODEDIRECTORY), identOffset at +20.
    put_be32(&mut b, cd_off, 0xfade_0c02);
    put_be32(&mut b, cd_off + 4, cd_len as u32);
    put_be32(&mut b, cd_off + 8, 0x20100);
    put_be32(&mut b, cd_off + 12, 0);
    put_be32(&mut b, cd_off + 16, 0);
    put_be32(&mut b, cd_off + 20, 44);
    put_be32(&mut b, cd_off + 24, 0);
    put_be32(&mut b, cd_off + 28, 1);
    put_be32(&mut b, cd_off + 32, 0x1000);
    b[cd_off + 36] = 20;
    b[cd_off + 37] = 2;
    b[cd_off + 39] = 12;
    b[cd_off + 44..cd_off + 44 + ident.len()].copy_from_slice(ident.as_bytes());
    // Entitlements blob (CSMAGIC_EMBEDDED_ENTITLEMENTS) + XML payload.
    put_be32(&mut b, ent_off, 0xfade_7171);
    put_be32(&mut b, ent_off + 4, ent_len as u32);
    b[ent_off + 8..ent_off + 8 + xml.len()].copy_from_slice(xml.as_bytes());
    // CMS blob (CSMAGIC_BLOBWRAPPER): presence noted, bytes skipped.
    put_be32(&mut b, cms_off, 0xfade_0b01);
    put_be32(&mut b, cms_off + 4, cms_len as u32);
    b[cms_off + 8..cms_off + 8 + 6].copy_from_slice(&b"FAKECMS"[..6]);
    b
}

fn lc_code_signature(dataoff: u32, datasize: u32) -> Vec<u8> {
    let mut cmd = vec![0u8; 16];
    put32(&mut cmd, 0, 0x1d);
    put32(&mut cmd, 4, 16);
    put32(&mut cmd, 8, dataoff);
    put32(&mut cmd, 12, datasize);
    cmd
}

fn lc_encryption_info_64(cryptid: u32) -> Vec<u8> {
    let mut cmd = vec![0u8; 24];
    put32(&mut cmd, 0, 0x2c);
    put32(&mut cmd, 4, 24);
    put32(&mut cmd, 8, 0x200);
    put32(&mut cmd, 12, 0x100);
    put32(&mut cmd, 16, cryptid);
    cmd
}

fn lc_rpath(path: &str) -> Vec<u8> {
    let mut size = 12 + path.len() + 1;
    size = size.div_ceil(8) * 8;
    let mut cmd = vec![0u8; size];
    put32(&mut cmd, 0, 0x8000_001c);
    put32(&mut cmd, 4, size as u32);
    put32(&mut cmd, 8, 12);
    cmd[12..12 + path.len()].copy_from_slice(path.as_bytes());
    cmd
}

/// Thin 64-bit LE x86_64 Mach-O with `cmds` appended to the 32-byte
/// header; `blob` (if any) is placed at file offset 0x1000.
fn thin_macho(cmds: &[Vec<u8>], blob: Option<&[u8]>) -> Vec<u8> {
    let sizeofcmds: usize = cmds.iter().map(|c| c.len()).sum();
    let mut file_size = 0x1000usize;
    if let Some(blob) = blob {
        file_size = 0x1000 + blob.len();
    }
    let mut b = vec![0u8; file_size];
    put32(&mut b, 0, 0xfeed_facf);
    put32(&mut b, 4, 0x0100_0007);
    put32(&mut b, 8, 3);
    put32(&mut b, 12, 2);
    put32(&mut b, 16, cmds.len() as u32);
    put32(&mut b, 20, sizeofcmds as u32);
    let mut off = 32usize;
    for cmd in cmds {
        b[off..off + cmd.len()].copy_from_slice(cmd);
        off += cmd.len();
    }
    if let Some(blob) = blob {
        b[0x1000..0x1000 + blob.len()].copy_from_slice(blob);
    }
    b
}

fn messages(db: &decompilation_craft::model::Database) -> String {
    db.load_messages.join("\n")
}

#[test]
fn code_signature_entitlements_and_ident() {
    let superblob = build_superblob();
    let bytes = thin_macho(
        &[
            lc_code_signature(0x1000, superblob.len() as u32),
            lc_rpath("@loader_path/../Frameworks"),
        ],
        Some(&superblob),
    );
    let db = MachoLoader.load(&bytes, None).expect("load thin Mach-O");
    let text = messages(&db);
    assert!(text.contains("get-task-allow"), "messages:\n{text}");
    assert!(text.contains("entitlements"), "messages:\n{text}");
    assert!(text.contains("MyApp"), "messages:\n{text}");
    assert!(text.contains("CodeDirectory"), "messages:\n{text}");
    assert!(text.contains("CMS signature present"), "messages:\n{text}");
    assert!(
        text.contains("@loader_path/../Frameworks"),
        "messages:\n{text}"
    );
}

#[test]
fn encryption_info_reports_fairplay() {
    let bytes = thin_macho(&[lc_encryption_info_64(1)], None);
    let db = MachoLoader.load(&bytes, None).expect("load thin Mach-O");
    let text = messages(&db);
    assert!(text.contains("FairPlay encrypted"), "messages:\n{text}");
    assert!(text.contains("cryptid=1"), "messages:\n{text}");
}

#[test]
fn encryption_info_zero_cryptid_is_not_reported() {
    let bytes = thin_macho(&[lc_encryption_info_64(0)], None);
    let db = MachoLoader.load(&bytes, None).expect("load thin Mach-O");
    assert!(
        !messages(&db).contains("FairPlay encrypted"),
        "messages:\n{}",
        messages(&db)
    );
}
