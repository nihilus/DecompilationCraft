//! Library test: a hand-built minimal PE32+ whose security directory
//! (index 4, a file offset — not an RVA) holds a PKCS#7
//! `WIN_CERTIFICATE` table appended after the section, and whose debug
//! directory (index 6) holds a CodeView (`RSDS`) entry naming
//! `C:\build\app.pdb` plus a VC_FEATURE entry, loads through
//! `decompilation_craft::formats::load` with the Authenticode and
//! CodeView facts in `Database::load_messages` and the PDB path in
//! `Database::pdb_path` (auto-resolved later by `crate::symbols`).

use decompilation_craft::formats;

/// `e_lfanew`; the `PE\0\0` signature lives here.
const PE_OFF: usize = 0x80;
/// COFF header: `pe + 4`.
const COFF_OFF: usize = PE_OFF + 4;
/// Optional header: `coff + 20`.
const OPT_OFF: usize = COFF_OFF + 20;
/// PE32+ optional header size with 16 directories: 112 + 16 * 8.
const OPT_SIZE: u16 = 240;
/// First (only) section header: `opt + OPT_SIZE`.
const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const SECTION_RVA: u32 = 0x1000;
const SECTION_RAW_PTR: u32 = 0x200;
const SECTION_SIZE: u32 = 0x200;

/// Debug directory entries at section offset 0 (2 x 28 bytes).
const DEBUG_OFF: u32 = 0x00;
const DEBUG_SIZE: u32 = 2 * 28;
/// CodeView data at section offset 0x40.
const CODEVIEW_OFF: u32 = 0x40;
const PDB_PATH: &str = r"C:\build\app.pdb";
const PDB_AGE: u32 = 7;
const GUID_BYTES: [u8; 16] = [
    0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
];
const EXPECTED_GUID: &str = "11223344-5566-7788-99AA-BBCCDDEEFF00";

/// Certificate table appended after the section raw data.
const CERT_OFF: usize = (SECTION_RAW_PTR + SECTION_SIZE) as usize;
/// `WIN_CERTIFICATE`: 8-byte header + 16 bytes of payload.
const CERT_LEN: u32 = 24;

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

fn file_off(section_off: u32) -> usize {
    SECTION_RAW_PTR
        .checked_add(section_off)
        .expect("section offset overflows file offset") as usize
}

/// One 28-byte `IMAGE_DEBUG_DIRECTORY` entry: type at +12, size of
/// data at +16, address of raw data (RVA) at +20, pointer to raw
/// data (file offset) at +24.
fn put_debug_entry(
    b: &mut [u8],
    section_off: u32,
    typ: u32,
    size_data: u32,
    addr_rva: u32,
    ptr_file: u32,
) {
    let e = file_off(section_off);
    put_u32(b, e + 12, typ);
    put_u32(b, e + 16, size_data);
    put_u32(b, e + 20, addr_rva);
    put_u32(b, e + 24, ptr_file);
}

/// Minimal PE32+: one `.rdata` section holding the debug directory
/// and the CodeView record, plus the certificate table after it.
fn pe32_plus_with_authenticode_and_codeview() -> Vec<u8> {
    let mut b = vec![0u8; CERT_OFF + CERT_LEN as usize];

    // DOS header + PE signature.
    put(&mut b, 0, b"MZ");
    put_u32(&mut b, 0x3c, PE_OFF as u32);
    put(&mut b, PE_OFF, b"PE\0\0");

    // COFF + PE32+ optional header.
    put_u16(&mut b, COFF_OFF, 0x8664); // AMD64
    put_u16(&mut b, COFF_OFF + 2, 1); // NumberOfSections
    put_u16(&mut b, COFF_OFF + 16, OPT_SIZE);
    put_u16(&mut b, OPT_OFF, 0x20b); // PE32+ magic
    put_u32(&mut b, OPT_OFF + 16, 0); // AddressOfEntryPoint: none
    put_u64(&mut b, OPT_OFF + 24, IMAGE_BASE);
    put_u32(&mut b, OPT_OFF + 108, 16); // NumberOfRvaAndSizes
    // Data directory 4 (security): a FILE OFFSET, not an RVA.
    let sec_dir = OPT_OFF + 112 + 4 * 8;
    put_u32(&mut b, sec_dir, CERT_OFF as u32);
    put_u32(&mut b, sec_dir + 4, CERT_LEN);
    // Data directory 6 (debug): RVA of the entries in the section.
    let dbg_dir = OPT_OFF + 112 + 6 * 8;
    put_u32(&mut b, dbg_dir, SECTION_RVA + DEBUG_OFF);
    put_u32(&mut b, dbg_dir + 4, DEBUG_SIZE);

    // Section header at `opt + OPT_SIZE`: `.rdata`, read-only data.
    put(&mut b, SEC_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE); // VirtualSize
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA); // VirtualAddress
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE); // SizeOfRawData
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR); // PointerToRawData
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040); // initialized data | read

    // CodeView record: "RSDS" + GUID + age + NUL-terminated path.
    let cv = file_off(CODEVIEW_OFF);
    put(&mut b, cv, b"RSDS");
    put(&mut b, cv + 4, &GUID_BYTES);
    put_u32(&mut b, cv + 20, PDB_AGE);
    put(&mut b, cv + 24, PDB_PATH.as_bytes());
    let cv_size = (24 + PDB_PATH.len() + 1) as u32;

    // Debug entry 0: CodeView (type 2) pointing at the record above.
    put_debug_entry(
        &mut b,
        DEBUG_OFF,
        2,
        cv_size,
        SECTION_RVA + CODEVIEW_OFF,
        cv as u32,
    );
    // Debug entry 1: VC_FEATURE (type 12), counted only.
    put_debug_entry(&mut b, DEBUG_OFF + 28, 12, 0, 0, 0);

    // WIN_CERTIFICATE at the file offset: dwLength, wRevision
    // (WIN_CERT_REVISION_2_0), wCertificateType (PKCS_SIGNED_DATA),
    // then payload.
    put_u32(&mut b, CERT_OFF, CERT_LEN);
    put_u16(&mut b, CERT_OFF + 4, 0x0200);
    put_u16(&mut b, CERT_OFF + 6, 0x0002);
    put(&mut b, CERT_OFF + 8, &[0xaau8; 16]);

    b
}

#[test]
fn authenticode_and_codeview_are_surfaced() {
    let bytes = pe32_plus_with_authenticode_and_codeview();
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    assert_eq!(db.format, "pe");
    assert_eq!(
        db.pdb_path.as_deref(),
        Some(PDB_PATH),
        "{:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] Authenticode signature present (PKCS#7, 24 bytes)"),
        "expected Authenticode load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m
                == &format!("[PE] CodeView PDB: {PDB_PATH} (guid {EXPECTED_GUID} age {PDB_AGE})")),
        "expected CodeView load message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m == "[PE] debug directory: 1 other entries (1 VC_FEATURE)"),
        "expected debug-directory summary, got {:?}",
        db.load_messages
    );
}

#[test]
fn pdb_next_to_executable_gets_pdb_hint() {
    let dir = std::env::temp_dir().join(format!("pe_authenticode_test_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(dir.join("app.pdb"), b"stub").expect("write stub PDB");
    let bytes = pe32_plus_with_authenticode_and_codeview();
    let db = formats::load(&bytes, Some(dir.join("app.exe"))).expect("minimal PE32+ should load");
    let _ = std::fs::remove_dir_all(&dir);
    let hint = format!("--pdb {}", dir.join("app.pdb").display());
    assert!(
        db.load_messages.iter().any(|m| m
            .starts_with("[PE] CodeView PDB found next to executable; pass ")
            && m.contains(&hint)),
        "expected --pdb hint containing {hint:?}, got {:?}",
        db.load_messages
    );
}

// --- Hand-built DER / multi-certificate table -----------------------
//
// Small definite-length DER builders for a fake (structurally
// valid, cryptographically meaningless) signer + root certificate
// pair inside a PKCS#7 SignedData, plus a bare-X.509 entry and an
// unknown-type entry. The loader is expected to parse/report the
// signer subject, issuer, serial, validity, and SHA-1 thumbprints;
// it must not verify anything.

const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_O: &[u8] = &[0x55, 0x04, 0x0a]; // 2.5.4.10
const OID_C: &[u8] = &[0x55, 0x04, 0x06]; // 2.5.4.6
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_SPC: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else if content.len() < 0x100 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn seq_of(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend_from_slice(p);
    }
    tlv(0x30, &content)
}

fn set_of(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for p in parts {
        content.extend_from_slice(p);
    }
    tlv(0x31, &content)
}

fn oid_tlv(content: &[u8]) -> Vec<u8> {
    tlv(0x06, content)
}

fn int_tlv(content: &[u8]) -> Vec<u8> {
    tlv(0x02, content)
}

fn alg_id(oid: &[u8]) -> Vec<u8> {
    seq_of(&[oid_tlv(oid), tlv(0x05, &[])])
}

fn name_tlv(avas: &[(&[u8], &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = avas
        .iter()
        .map(|(oid, value)| set_of(&[seq_of(&[oid_tlv(oid), tlv(0x0c, value.as_bytes())])]))
        .collect();
    seq_of(&rdns)
}

fn cert_der(serial: &[u8], issuer: &[u8], subject: &[u8]) -> Vec<u8> {
    let validity = seq_of(&[tlv(0x17, b"250101000000Z"), tlv(0x17, b"350101000000Z")]);
    let tbs = seq_of(&[
        tlv(0xa0, &int_tlv(&[2])),
        int_tlv(serial),
        alg_id(OID_SHA256_RSA),
        issuer.to_vec(),
        validity,
        subject.to_vec(),
    ]);
    seq_of(&[tbs, alg_id(OID_SHA256_RSA), tlv(0x03, &[0x00, 0xaa, 0xbb])])
}

fn pkcs7_der(signer_cert: &[u8], root_cert: &[u8], signer_issuer: &[u8]) -> Vec<u8> {
    let signer_info = seq_of(&[
        int_tlv(&[1]),
        seq_of(&[signer_issuer.to_vec(), int_tlv(&[0x12, 0x34])]),
        alg_id(OID_SHA256),
        alg_id(OID_RSA),
        tlv(0x04, &[0xde, 0xad]),
    ]);
    let mut certs_content = signer_cert.to_vec();
    certs_content.extend_from_slice(root_cert);
    let signed_data = seq_of(&[
        int_tlv(&[1]),
        set_of(&[alg_id(OID_SHA256)]),
        seq_of(&[oid_tlv(OID_SPC)]),
        tlv(0xa0, &certs_content),
        set_of(&[signer_info]),
    ]);
    seq_of(&[oid_tlv(OID_SIGNED_DATA), tlv(0xa0, &signed_data)])
}

fn win_cert_table(entries: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let mut table = Vec::new();
    for (revision, cert_type, payload) in entries {
        table.extend_from_slice(&((8 + payload.len()) as u32).to_le_bytes());
        table.extend_from_slice(&revision.to_le_bytes());
        table.extend_from_slice(&cert_type.to_le_bytes());
        table.extend_from_slice(payload);
        while table.len() % 8 != 0 {
            table.push(0);
        }
    }
    table
}

fn pe32_plus_with_cert_table(table: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; CERT_OFF + table.len()];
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
    let sec_dir = OPT_OFF + 112 + 4 * 8;
    put_u32(&mut b, sec_dir, CERT_OFF as u32);
    put_u32(&mut b, sec_dir + 4, table.len() as u32);
    put(&mut b, SEC_OFF, b".rdata\0\0");
    put_u32(&mut b, SEC_OFF + 8, SECTION_SIZE);
    put_u32(&mut b, SEC_OFF + 12, SECTION_RVA);
    put_u32(&mut b, SEC_OFF + 16, SECTION_SIZE);
    put_u32(&mut b, SEC_OFF + 20, SECTION_RAW_PTR);
    put_u32(&mut b, SEC_OFF + 36, 0x4000_0040);
    put(&mut b, CERT_OFF, table);
    b
}

/// FIPS 180-1 SHA-1, test-local so the expected thumbprints are
/// computed independently of the loader code.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | (!b & d), 0x5A82_7999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6)
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn thumbprint(data: &[u8]) -> String {
    sha1_digest(data)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[test]
fn multi_certificate_table_reports_signer_and_thumbprints() {
    // Known-answer check for the test-local SHA-1 above.
    let abc_hex: String = sha1_digest(b"abc")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(abc_hex, "a9993e364706816aba3e25717850c26c9cd0d89d");

    let root_name = name_tlv(&[
        (OID_CN, "ACME Root CA"),
        (OID_O, "ACME Corp"),
        (OID_C, "US"),
    ]);
    let signer_name = name_tlv(&[
        (OID_CN, "ACME Code Signing"),
        (OID_O, "ACME Corp"),
        (OID_C, "US"),
    ]);
    let signer_cert = cert_der(&[0x12, 0x34], &root_name, &signer_name);
    let root_cert = cert_der(&[0x01], &root_name, &root_name);
    let pkcs7 = pkcs7_der(&signer_cert, &root_cert, &root_name);
    let table = win_cert_table(&[
        (0x0200, 0x0002, pkcs7),
        (0x0200, 0x0001, root_cert.clone()),
        (0x0100, 0x0009, vec![1, 2, 3, 4]),
    ]);
    let bytes = pe32_plus_with_cert_table(&table);
    let db = formats::load(&bytes, None).expect("minimal PE32+ should load");
    let auth: Vec<&String> = db
        .load_messages
        .iter()
        .filter(|m| m.contains("Authenticode"))
        .collect();
    assert_eq!(
        auth.len(),
        3,
        "expected one message per entry, got {:?}",
        db.load_messages
    );

    let signer_tp = thumbprint(&signer_cert);
    assert!(auth[0].contains("(PKCS#7 #1,"), "got {}", auth[0]);
    assert!(
        auth[0].contains("content 1.3.6.1.4.1.311.2.1.4"),
        "got {}",
        auth[0]
    );
    assert!(auth[0].contains("certificates 2"), "got {}", auth[0]);
    assert!(
        auth[0].contains("signer \"CN=ACME Code Signing, O=ACME Corp, C=US\""),
        "got {}",
        auth[0]
    );
    assert!(
        auth[0].contains("issuer \"CN=ACME Root CA, O=ACME Corp, C=US\""),
        "got {}",
        auth[0]
    );
    assert!(auth[0].contains("serial 1234"), "got {}", auth[0]);
    assert!(
        auth[0].contains("valid 2025-01-01T00:00:00Z..2035-01-01T00:00:00Z"),
        "got {}",
        auth[0]
    );
    assert!(
        auth[0].contains(&format!("thumbprint {signer_tp}")),
        "expected signer thumbprint {signer_tp}, got {}",
        auth[0]
    );

    let root_tp = thumbprint(&root_cert);
    assert!(auth[1].contains("(X509 #2,"), "got {}", auth[1]);
    assert!(
        auth[1].contains("subject \"CN=ACME Root CA, O=ACME Corp, C=US\""),
        "got {}",
        auth[1]
    );
    assert!(
        auth[1].contains(&format!("thumbprint {root_tp}")),
        "expected root thumbprint {root_tp}, got {}",
        auth[1]
    );

    assert!(auth[2].contains("type 0x0009 #3"), "got {}", auth[2]);
    assert!(auth[2].contains("revision 0x0100"), "got {}", auth[2]);
}
