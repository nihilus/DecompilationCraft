//! Synthetic VB5/VB6 header-chain tests for the validated walk in
//! `src/formats/vb.rs`, driven through the public `formats::load` API.
//!
//! The fixture is a hand-built PE32 image (image base 0x400000, one
//! executable `.text` section at RVA 0x1000 / raw 0x200) whose section
//! bytes lay out the real VB5/VB6 on-disk graph, with section-relative
//! offsets (S(x) = file offset 0x200 + x, VA = 0x400000 + 0x1000 + x):
//!
//! * S(0x000) VBHeader (0x78): "VB5!", aProjectInfo +0x30 -> S(0x100),
//!   reserved GUID +0x68..0x78 zero (GUID_NULL).
//! * S(0x100) ProjectInfo/ProjectData: version 0x1F4 +0x00,
//!   aObjectTable +0x04 -> S(0x400), lpNativeCode +0x20 == 0 (P-Code).
//! * S(0x400) ObjectTable (0x54): Const1 -1 +0x0C, uuid +0x18,
//!   compile state 0x0A +0x28, ObjectCount1 = 2 +0x2A,
//!   lpObjectArray +0x30 -> S(0x500), identifier 2 +0x50.
//! * S(0x500) tObject[2] (stride 0x30): aObjectInfo +0x00, Const1 -1
//!   +0x04, aObjectName +0x18 ("Module1"/"Form1"), ProcCount +0x1C,
//!   aProcNamesArray +0x20 (0 for the module, S(0x900) for the form),
//!   objectType +0x28 (0x18001 module / 0x18083 form).
//! * S(0x600)/S(0x640) ObjectInfo (0x38): refcount 1, index 0/1,
//!   aObjectTable back-pointer, aObject back-pointer to its tObject,
//!   NumberOfProcs u16 +0x20 (2/1), lpMethods +0x24 -> S(0x700)/S(0x710).
//! * S(0x700) methods: [ProcDscInfo@S(0x804), ProcDscInfo@S(0x844)];
//!   S(0x710): [ProcDscInfo@S(0x884)].
//! * P-Code bodies (LitStr 0x1234; ExitProcHresult = 1B 34 12 13) at
//!   S(0x800), S(0x840), S(0x880), each immediately followed by its
//!   ProcDscInfo: lpObjectInfo back-pointer +0x00, cbCode = 4 +0x08,
//!   wTotalSize = 0x24 +0x0A, primary cleanup table wSize = 0x0C +0x18.
//! * Strings: "Module1" S(0x950), "Form1" S(0x960),
//!   "cmdGo_Click" S(0x970), "SyntheticProj" S(0x980).

use decompilation_craft::formats::load;

const PE_OFF: usize = 0x80;
const OPT_OFF: usize = PE_OFF + 4 + 20;
const OPT_SIZE_PE32: usize = 224;
const SEC_OFF: usize = OPT_OFF + OPT_SIZE_PE32;
const SEC_RVA: u32 = 0x1000;
const SEC_RAW: usize = 0x200;
const SEC_SIZE: usize = 0x2000;
const IMAGE_BASE: u32 = 0x40_0000;

/// VA of a section-relative offset.
fn va(x: usize) -> u32 {
    IMAGE_BASE + SEC_RVA + x as u32
}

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

fn put_cstr(buf: &mut [u8], off: usize, text: &str) {
    put(buf, off, text.as_bytes());
    put(buf, off + text.len(), b"\0");
}

/// Minimal PE32 image: DOS header, one executable `.text` section.
/// Section bytes come from `fill`.
fn pe32<F: FnOnce(&mut [u8])>(fill: F) -> Vec<u8> {
    let mut buf = vec![0u8; SEC_RAW + SEC_SIZE];
    put(&mut buf, 0, b"MZ");
    put_u32(&mut buf, 0x3c, PE_OFF as u32);
    put(&mut buf, PE_OFF, b"PE\0\0");
    let coff = PE_OFF + 4;
    put_u16(&mut buf, coff, 0x014c); // IMAGE_FILE_MACHINE_I386
    put_u16(&mut buf, coff + 2, 1);
    put_u16(&mut buf, coff + 16, OPT_SIZE_PE32 as u16);
    let opt = coff + 20;
    put_u16(&mut buf, opt, 0x10b); // PE32
    put_u32(&mut buf, opt + 16, SEC_RVA); // entry
    put_u32(&mut buf, opt + 28, IMAGE_BASE);
    put_u32(&mut buf, opt + 92, 16); // NumberOfRvaAndSizes
    put(&mut buf, SEC_OFF, b".text\0\0\0");
    put_u32(&mut buf, SEC_OFF + 8, SEC_SIZE as u32);
    put_u32(&mut buf, SEC_OFF + 12, SEC_RVA);
    put_u32(&mut buf, SEC_OFF + 16, SEC_SIZE as u32);
    put_u32(&mut buf, SEC_OFF + 20, SEC_RAW as u32);
    put_u32(&mut buf, SEC_OFF + 36, 0x6000_0020); // CODE | EXECUTE | READ
    let sec = &mut buf[SEC_RAW..SEC_RAW + SEC_SIZE];
    fill(sec);
    buf
}

/// One ProcDscInfo (header 0x18 + empty primary table 0x0C + empty
/// secondary table 0x0C) at section offset `dsc`, owned by `owner`,
/// bracketing a 4-byte P-Code body immediately before it.
fn put_procdsc(sec: &mut [u8], dsc: usize, owner: u32) {
    put_u32(sec, dsc, owner);
    put_u16(sec, dsc + 4, 4); // wArgSize
    put_u16(sec, dsc + 6, 0); // wFrameSize
    put_u16(sec, dsc + 8, 4); // cbCode
    put_u16(sec, dsc + 0x0A, 0x24); // wTotalSize = align4(0x18 + 0x0C)
    put_u16(sec, dsc + 0x18, 0x0C); // primary table wSize
    put_u16(sec, dsc + 0x24, 0x0C); // secondary table wSize
}

/// The fully valid synthetic chain described in the module docs.
fn valid_chain(sec: &mut [u8]) {
    // P-Code bodies: LitStr 0x1234; ExitProcHresult.
    for body in [0x800usize, 0x840, 0x880] {
        put(sec, body, &[0x1B, 0x34, 0x12, 0x13]);
    }
    put_procdsc(sec, 0x804, va(0x600));
    put_procdsc(sec, 0x844, va(0x600));
    put_procdsc(sec, 0x884, va(0x640));

    // Strings.
    put_cstr(sec, 0x950, "Module1");
    put_cstr(sec, 0x960, "Form1");
    put_cstr(sec, 0x970, "cmdGo_Click");
    put_cstr(sec, 0x980, "SyntheticProj");

    // VBHeader at S(0x000).
    put(sec, 0x000, b"VB5!");
    put_u16(sec, 0x004, 8176); // runtime build
    put(sec, 0x006, b"*");
    put(sec, 0x014, b"~");
    put_u16(sec, 0x022, 9);
    put_u32(sec, 0x024, 0x409);
    put_u32(sec, 0x030, va(0x100)); // aProjectInfo
    put_u32(sec, 0x03C, 8); // thread flags
    put_u32(sec, 0x040, 1); // thread count
    put_u16(sec, 0x044, 1); // form count
    put_u32(sec, 0x048, 233); // thunk count
    // +0x68..0x78 reserved GUID stays GUID_NULL (zero).

    // ProjectInfo/ProjectData at S(0x100).
    put_u32(sec, 0x100, 0x1F4); // version
    put_u32(sec, 0x104, va(0x400)); // aObjectTable
    put_u32(sec, 0x10C, va(0xB00)); // code start
    put_u32(sec, 0x110, va(0xB10)); // code end
    put_u32(sec, 0x120, 0); // lpNativeCode == 0 -> P-Code

    // ObjectTable at S(0x400).
    let ot = 0x400;
    put_u32(sec, ot + 0x04, va(0xA00)); // exec proj
    put_u32(sec, ot + 0x08, va(0xA00)); // ProjectInfo2
    put_u32(sec, ot + 0x0C, 0xFFFF_FFFF);
    put_u32(sec, ot + 0x14, va(0x9F0)); // project object
    // uuid {98529654-E4C9-4A84-9C03-1D803895DFC7}, mixed-endian bytes.
    put(
        sec,
        ot + 0x18,
        &[
            0x54, 0x96, 0x52, 0x98, 0xC9, 0xE4, 0x84, 0x4A, 0x9C, 0x03, 0x1D, 0x80, 0x38, 0x95,
            0xDF, 0xC7,
        ],
    );
    put_u16(sec, ot + 0x28, 0x000A); // compile state
    put_u16(sec, ot + 0x2A, 2); // ObjectCount1
    put_u16(sec, ot + 0x2C, 2); // compiled
    put_u16(sec, ot + 0x2E, 2); // in use
    put_u32(sec, ot + 0x30, va(0x500)); // lpObjectArray
    put_u32(sec, ot + 0x40, va(0x980)); // project name
    put_u32(sec, ot + 0x44, 0x409);
    put_u32(sec, ot + 0x48, 0x409);
    put_u32(sec, ot + 0x50, 2); // identifier

    // tObject[0] at S(0x500): standard module "Module1", 2 procs.
    let t0 = 0x500;
    put_u32(sec, t0 + 0x00, va(0x600)); // aObjectInfo
    put_u32(sec, t0 + 0x04, 0xFFFF_FFFF);
    put_u32(sec, t0 + 0x08, va(0xA00)); // public bytes
    put_u32(sec, t0 + 0x10, va(0xA00)); // module public block
    put_u32(sec, t0 + 0x18, va(0x950)); // aObjectName
    put_u32(sec, t0 + 0x1C, 2); // ProcCount
    put_u32(sec, t0 + 0x20, 0); // no proc-names array for a module
    put_u32(sec, t0 + 0x24, 0xFFFF);
    put_u32(sec, t0 + 0x28, 0x0001_8001); // objectType: module
    // tObject[1] at S(0x530): form "Form1", 1 proc.
    let t1 = 0x530;
    put_u32(sec, t1 + 0x00, va(0x640));
    put_u32(sec, t1 + 0x04, 0xFFFF_FFFF);
    put_u32(sec, t1 + 0x08, va(0xA00));
    put_u32(sec, t1 + 0x18, va(0x960));
    put_u32(sec, t1 + 0x1C, 1);
    put_u32(sec, t1 + 0x20, va(0x900)); // aProcNamesArray
    put_u32(sec, t1 + 0x24, 0xFFFF);
    put_u32(sec, t1 + 0x28, 0x0001_8083); // objectType: form

    // ObjectInfo[0] at S(0x600), ObjectInfo[1] at S(0x640).
    let put_objectinfo = |sec: &mut [u8],
                          at: usize,
                          index: u16,
                          tobj: u32,
                          methods: u32,
                          count: u16,
                          private: u32| {
        put_u16(sec, at, 1); // wRefCount
        put_u16(sec, at + 2, index);
        put_u32(sec, at + 4, va(0x400)); // aObjectTable back-pointer
        put_u32(sec, at + 0x0C, private);
        put_u32(sec, at + 0x10, 0xFFFF_FFFF);
        put_u32(sec, at + 0x18, tobj); // aObject back-pointer
        put_u32(sec, at + 0x1C, va(0xA00)); // object data
        put_u16(sec, at + 0x20, count); // NumberOfProcs
        put_u32(sec, at + 0x24, methods); // lpMethods
        put_u32(sec, at + 0x34, methods); // lpConstants (empty pool)
    };
    put_objectinfo(&mut *sec, 0x600, 0, va(0x500), va(0x700), 2, 0xFFFF_FFFF);
    put_objectinfo(&mut *sec, 0x640, 1, va(0x530), va(0x710), 1, va(0xA00));

    // Method arrays and the form's proc-name array.
    put_u32(sec, 0x700, va(0x804));
    put_u32(sec, 0x704, va(0x844));
    put_u32(sec, 0x710, va(0x884));
    put_u32(sec, 0x900, va(0x970));
}

const VALIDATED_SUMMARY: &str = "validated VBHeader->ProjectInfo->ObjectTable walk";

#[test]
fn validated_walk_extracts_module_and_proc_names_and_pcode_addrs() {
    let bytes = pe32(valid_chain);
    let db = load(&bytes, None).expect("synthetic VB PE should load");

    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains(VALIDATED_SUMMARY)),
        "expected validated-walk summary, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("validated object Module1")),
        "expected Module1 validation message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("validated object Form1")),
        "expected Form1 validation message, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages.iter().any(|m| m.contains("best-effort")),
        "validated path must not fall back to the heuristic: {:?}",
        db.load_messages
    );

    // P-Code bodies sit at section offsets 0x800/0x840/0x880.
    let expected: [(u64, &str); 3] = [
        (u64::from(va(0x800)), "Module1_Proc1"),
        (u64::from(va(0x840)), "Module1_Proc2"),
        (u64::from(va(0x880)), "Form1_cmdGo_Click"),
    ];
    for (addr, name) in expected {
        let f = db
            .functions
            .iter()
            .find(|f| f.addr == addr)
            .unwrap_or_else(|| {
                panic!(
                    "no function at {addr:#X}: {:?}",
                    db.functions
                        .iter()
                        .map(|f| (f.addr, &f.name))
                        .collect::<Vec<_>>()
                )
            });
        assert_eq!(f.name, name, "function at {addr:#X}");
        assert_eq!(f.instructions.len(), 2, "{name}: LitStr + ExitProcHresult");
        assert_eq!(f.instructions[0].mnemonic, "LitStr");
        assert_eq!(f.instructions[1].mnemonic, "ExitProcHresult");
    }
    assert!(
        !db.functions.iter().any(|f| f.name == "VB6_Entry"),
        "validated walk must not leave the placeholder"
    );
}

#[test]
fn garbage_buffer_falls_back_without_validated_claim() {
    let bytes = pe32(|sec| {
        for b in sec.iter_mut() {
            *b = 0xAB;
        }
        put(sec, 0, b"VB5!");
    });
    let db = load(&bytes, None).expect("garbage VB PE should still load");

    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("validated VB structure walk failed")),
        "expected validated-failure message, got {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("best-effort")),
        "expected best-effort fallback wording, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.contains(VALIDATED_SUMMARY)),
        "garbage must not claim a validated walk: {:?}",
        db.load_messages
    );
    assert!(
        !db.functions.is_empty(),
        "fallback sweep/placeholder must still produce a function"
    );
}

#[test]
fn corrupted_vbheader_guid_fails_validation_and_falls_back() {
    let bytes = pe32(|sec| {
        valid_chain(sec);
        // Break the GUID_NULL sentinel at VBHeader+0x68.
        put(sec, 0x68, &[0x01]);
    });
    let db = load(&bytes, None).expect("corrupted-GUID VB PE should load");

    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("VBHeader reserved GUID is not GUID_NULL")),
        "expected GUID failure reason, got {:?}",
        db.load_messages
    );
    assert!(
        !db.load_messages
            .iter()
            .any(|m| m.contains(VALIDATED_SUMMARY)),
        "corrupted GUID must not claim a validated walk: {:?}",
        db.load_messages
    );
    assert!(
        db.load_messages.iter().any(|m| m.contains("best-effort")),
        "expected best-effort fallback wording, got {:?}",
        db.load_messages
    );
}
