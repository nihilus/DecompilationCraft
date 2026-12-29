//! Coverage tests for the PDB/MSF/CodeView and STABS checklist gaps
//! closed alongside the audit: strict MSF page sizes, GSI record
//! kinds (`S_PUB32` is 0x110e, not the 0x1108 `S_UDT` the old code
//! matched), the globals stream, DBI dbg-header indices and
//! per-module section contributions, TPI field-list members,
//! PE `NB10` CodeView records, and STABS `N_SLINE`/`N_SOL`/
//! `N_BINCL` line rows plus file-scope globals. Fixtures are
//! hand-built in the style of `pdb_lines_lib`/`pdb_tpi_lib`.
//!
//! Honest residuals (documented unsupported, with reasons):
//! - MSF: only 7.00 (MSF 1.00/2.00 have a different superblock and
//!   directory); FPM pages and the free-page/block map are not
//!   validated, and a directory page list spanning non-consecutive
//!   blocks is unsupported (common layout assumed, see pdb.rs).
//! - DBI: signature/version are not validated (lenient walk);
//!   the section-contribution and section-map substreams are not
//!   decoded (per-module SC comes from ModInfo, lines from C13
//!   contribution headers); the EC substream (imported modules)
//!   is only sized, for the dbg-header offset; the C11 line
//!   substream is skipped over, not decoded; module `DEBUG_S_
//!   SYMBOLS` records are not extracted (publics/globals naming
//!   covers the rename use case).
//! - GSI: hash records/buckets are not consulted (sequential walk
//!   of the serialized records); record kinds other than
//!   PUB32/DataSym/ProcSym/UDT are skipped by length.
//! - TPI: named aggregate/union/enum/alias/named-array records are
//!   reconstructed into `type_layouts` and applied to `local_types`
//!   (sizes, fields/offsets, bitfield widths, enum values in
//!   `enumerators`). Unnamed derivable records (pointer/modifier/
//!   procedure/array/bitfield) only render field-type text into
//!   `derived_types`, never into `local_types` on their own;
//!   bit positions within bitfield storage units are not carried by
//!   `LocalType`, base-class/method/vtable layout is not applied,
//!   and legacy 16-bit or unknown field-list member kinds still
//!   end that list's walk.
//! - CodeView in PE: the PDB's own GUID/age (stream 0) is not
//!   cross-checked against the PE record; search is the direct
//!   path, then the executable's directory, then a same-stem
//!   `.pdb` beside it (no symbol-server/debuglink registry).
//! - STABS: `N_PC` (Pascal; its value is a line number, not a
//!   reliable address) is not treated as a function; `N_BROWS`
//!   (0x48) collides with `N_BSLINE` and is ignored as ambiguous;
//!   Mach-O nlist-embedded stabs are not collected (the apply
//!   path consumes ELF `.stab`/`.stabstr` only); `N_EINCL` has no
//!   name, so the outer file is not restored after an include;
//!   scope records (`N_LBRAC`/`N_RBRAC`/`N_ENTRY`/`N_BCOMM`) are
//!   ignored. `N_SSYM` globals carry the member offset as value.

use decompilation_craft::symbols::pdb;
use decompilation_craft::symbols::stabs::{self, StabSymbol};

const LF_FIELDLIST: u16 = 0x1203;
const LF_STRUCTURE: u16 = 0x1505;
const LF_METHOD: u16 = 0x150f;
const LF_VFTABLE: u16 = 0x151d;

fn record(kind: u16, body: &[u8]) -> Vec<u8> {
    let pad = (4 - (4 + body.len()) % 4) % 4;
    let reclen = (2 + body.len() + pad) as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&reclen.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&vec![0xf0u8; pad]);
    out
}

fn u16s(v: &[u16]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn u32s(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Minimal MSF (page size 512) around the given streams; builder
/// pattern from `pdb_tpi_lib`.
fn build_msf(streams: &[Vec<u8>]) -> Vec<u8> {
    let page_size = 512usize;
    let mut dir: Vec<u8> = Vec::new();
    dir.extend_from_slice(&(streams.len() as u32).to_le_bytes());
    for s in streams {
        dir.extend_from_slice(&(s.len() as u32).to_le_bytes());
    }
    let mut stream_pages: Vec<Vec<usize>> = Vec::new();
    let mut next_page = 2usize;
    for s in streams {
        let mut pages = Vec::new();
        for _ in 0..s.len().div_ceil(page_size) {
            pages.push(next_page);
            next_page += 1;
        }
        stream_pages.push(pages);
    }
    for pages in &stream_pages {
        for p in pages {
            dir.extend_from_slice(&(*p as u32).to_le_bytes());
        }
    }
    let mut dir_pages: Vec<usize> = Vec::new();
    for _ in 0..dir.len().div_ceil(page_size) {
        dir_pages.push(next_page);
        next_page += 1;
    }
    let mut file = vec![0u8; next_page * page_size];
    file[..pdb::MSF_MAGIC.len()].copy_from_slice(pdb::MSF_MAGIC);
    file[32..36].copy_from_slice(&(page_size as u32).to_le_bytes());
    file[44..48].copy_from_slice(&(dir.len() as u32).to_le_bytes());
    file[52..56].copy_from_slice(&1u32.to_le_bytes());
    for (i, pageno) in dir_pages.iter().enumerate() {
        file[page_size + i * 4..page_size + i * 4 + 4]
            .copy_from_slice(&(*pageno as u32).to_le_bytes());
        let chunk_start = i * page_size;
        let chunk_end = (chunk_start + page_size).min(dir.len());
        if chunk_end > chunk_start {
            file[pageno * page_size..pageno * page_size + (chunk_end - chunk_start)]
                .copy_from_slice(&dir[chunk_start..chunk_end]);
        }
    }
    for (i, s) in streams.iter().enumerate() {
        for (j, pageno) in stream_pages[i].iter().enumerate() {
            let start = pageno * page_size;
            let chunk_start = j * page_size;
            let chunk_end = (chunk_start + page_size).min(s.len());
            if chunk_end > chunk_start {
                file[start..start + (chunk_end - chunk_start)]
                    .copy_from_slice(&s[chunk_start..chunk_end]);
            }
        }
    }
    file
}

/// One serialized CV symbol record: RecordLen, kind, body.
fn cv_record(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((2 + body.len()) as u16).to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// GSI stream: header (hr_size 8 = one dummy hash record), hash
/// record, zero bitmap, then the serialized records.
fn gsi_stream(hdr: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    out.extend_from_slice(&hdr.to_le_bytes());
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&0x1000u32.to_le_bytes());
    out.extend_from_slice(&u32s(&[0, 1]));
    out.extend_from_slice(&vec![0u8; 128 * 4]);
    for r in records {
        out.extend_from_slice(r);
    }
    out
}

fn pub32(name: &str, off: u32, seg: u16) -> Vec<u8> {
    cv_record(
        0x110e,
        &[
            &u32s(&[0, off])[..],
            &seg.to_le_bytes()[..],
            name.as_bytes(),
            b"\0",
        ]
        .concat(),
    )
}

fn gdata32(name: &str, off: u32, seg: u16) -> Vec<u8> {
    cv_record(
        0x110d,
        &[
            &u32s(&[0x1000, off])[..],
            &seg.to_le_bytes()[..],
            name.as_bytes(),
            b"\0",
        ]
        .concat(),
    )
}

fn gproc32(name: &str, off: u32, seg: u16) -> Vec<u8> {
    cv_record(
        0x1110,
        &[
            &u32s(&[0, 0, 0, 0x20, 1, 9, 0x1001, off])[..],
            &seg.to_le_bytes()[..],
            &[0u8],
            name.as_bytes(),
            b"\0",
        ]
        .concat(),
    )
}

fn udt(name: &str, ty: u32) -> Vec<u8> {
    cv_record(
        0x1108,
        &[&ty.to_le_bytes()[..], name.as_bytes(), b"\0"].concat(),
    )
}

#[test]
fn gsi_publics_and_globals_recovered() {
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 6];
    streams[0] = vec![0u8; 32];
    let mut dbi = vec![0u8; 64];
    dbi[12..14].copy_from_slice(&5u16.to_le_bytes()); // GlobalStreamIndex
    dbi[16..18].copy_from_slice(&4u16.to_le_bytes()); // PublicStreamIndex
    streams[3] = dbi;
    // Publics stream with the current VerHdr (0xeffe0000+19990810).
    streams[4] = gsi_stream(
        0xeffe_0000u32.wrapping_add(19_990_810),
        &[pub32("helper", 0x1234, 1)],
    );
    // Globals stream with the bare-base VerHdr: data, proc, UDT.
    streams[5] = gsi_stream(
        0xeffe_0000,
        &[
            gdata32("counter", 0x2000, 2),
            gproc32("worker", 0x3000, 1),
            udt("Widget", 0x1000),
        ],
    );
    let info = pdb::parse(&build_msf(&streams)).expect("parse msf");
    assert!(
        info.publics.contains(&("helper".to_string(), 0x1234)),
        "{:?}",
        info.publics
    );
    assert!(
        info.publics
            .contains(&("counter".to_string(), (2u64 << 32) | 0x2000)),
        "{:?}",
        info.publics
    );
    assert!(
        info.publics.contains(&("worker".to_string(), 0x3000)),
        "{:?}",
        info.publics
    );
    assert!(
        info.types.contains(&(0x1000, "Widget".to_string())),
        "{:?}",
        info.types
    );
}

#[test]
fn dbi_dbg_header_and_module_contrib() {
    let mut modinfo = vec![0u8; 64];
    modinfo[4..6].copy_from_slice(&1u16.to_le_bytes()); // SC ISect
    modinfo[8..12].copy_from_slice(&0x1000u32.to_le_bytes()); // SC Off
    modinfo[12..16].copy_from_slice(&0x40u32.to_le_bytes()); // SC Size
    modinfo[34..36].copy_from_slice(&0xffffu16.to_le_bytes()); // no module stream
    modinfo.extend_from_slice(b"m.obj\0m.obj\0");
    while modinfo.len() % 4 != 0 {
        modinfo.push(0);
    }
    let dbg: Vec<u16> = vec![
        6, 0xffff, 0xffff, 0xffff, 0xffff, 7, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
    ];
    let mut dbi = vec![0u8; 64];
    dbi[24..28].copy_from_slice(&(modinfo.len() as u32).to_le_bytes()); // ModiSize
    dbi[48..52].copy_from_slice(&((dbg.len() * 2) as u32).to_le_bytes()); // OptionalDbgHdrSize
    dbi.extend_from_slice(&modinfo);
    for v in &dbg {
        dbi.extend_from_slice(&v.to_le_bytes());
    }
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 4];
    streams[0] = vec![0u8; 32];
    streams[3] = dbi;
    let info = pdb::parse(&build_msf(&streams)).expect("parse msf");
    assert_eq!(info.dbg_header, dbg, "{:?}", info.dbg_header);
    assert_eq!(info.module_contribs, vec![(1u16, 0x1000u32, 0x40u32)]);
    assert!(
        info.modules.contains(&"m.obj".to_string()),
        "{:?}",
        info.modules
    );
}

#[test]
fn rejects_non_msf_page_size() {
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 4];
    streams[0] = vec![0u8; 32];
    streams[3] = vec![0u8; 64];
    let mut bytes = build_msf(&streams);
    bytes[32..36].copy_from_slice(&1000u32.to_le_bytes());
    assert!(pdb::parse(&bytes).is_err());
}

fn tpi_stream(begin: u32, records: &[Vec<u8>]) -> Vec<u8> {
    let record_bytes: usize = records.iter().map(Vec::len).sum();
    let mut out = vec![0u8; 56];
    out[0..4].copy_from_slice(&20040203u32.to_le_bytes());
    out[4..8].copy_from_slice(&56u32.to_le_bytes());
    out[8..12].copy_from_slice(&begin.to_le_bytes());
    out[12..16].copy_from_slice(&(begin + records.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(record_bytes as u32).to_le_bytes());
    out[20..22].copy_from_slice(&0xffffu16.to_le_bytes());
    out[22..24].copy_from_slice(&0xffffu16.to_le_bytes());
    out[24..28].copy_from_slice(&4u32.to_le_bytes());
    for r in records {
        out.extend_from_slice(r);
    }
    out
}

#[test]
fn tpi_fieldlist_members_and_method_vftable_names() {
    let mut point = u16s(&[2, 0]);
    point.extend(u32s(&[0x1001, 0, 0]));
    point.extend_from_slice(&8u16.to_le_bytes());
    point.extend_from_slice(b"Point\0");
    // Field list: BCLASS (skipped), MEMBER x @0, STMEMBER total,
    // MEMBER y @LF_ULONG 4.
    let mut fieldlist = Vec::new();
    fieldlist.extend_from_slice(&0x1400u16.to_le_bytes()); // LF_BCLASS
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x1000]));
    fieldlist.extend_from_slice(&0u16.to_le_bytes()); // offset, inline
    fieldlist.extend_from_slice(&0x150du16.to_le_bytes()); // LF_MEMBER
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x12]));
    fieldlist.extend_from_slice(&0u16.to_le_bytes()); // offset 0, inline
    fieldlist.extend_from_slice(b"x\0");
    fieldlist.extend_from_slice(&0x150eu16.to_le_bytes()); // LF_STMEMBER
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x12]));
    fieldlist.extend_from_slice(b"total\0");
    fieldlist.extend_from_slice(&0x150du16.to_le_bytes()); // LF_MEMBER
    fieldlist.extend_from_slice(&u16s(&[0]));
    fieldlist.extend_from_slice(&u32s(&[0x12]));
    fieldlist.extend_from_slice(&0x8004u16.to_le_bytes()); // LF_ULONG offset
    fieldlist.extend_from_slice(&4u32.to_le_bytes());
    fieldlist.extend_from_slice(b"y\0");
    let mut method = u16s(&[2]);
    method.extend(u32s(&[0x1001]));
    method.extend_from_slice(b"draw\0");
    let vftable = [&u32s(&[0x1000])[..], b"PointVftable\0"].concat();
    let records = vec![
        record(LF_STRUCTURE, &point),
        record(LF_FIELDLIST, &fieldlist),
        record(LF_METHOD, &method),
        record(LF_VFTABLE, &vftable),
    ];
    let tpi = tpi_stream(0x1000, &records);
    let named = pdb::parse_tpi_stream(&tpi);
    assert!(named.contains(&(0x1000, "Point".to_string())), "{named:?}");
    assert!(named.contains(&(0x1002, "draw".to_string())), "{named:?}");
    assert!(
        named.contains(&(0x1003, "PointVftable".to_string())),
        "{named:?}"
    );
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 5];
    streams[0] = vec![0u8; 32];
    streams[2] = tpi;
    streams[3] = vec![0u8; 64];
    let info = pdb::parse(&build_msf(&streams)).expect("parse msf");
    assert_eq!(
        info.members,
        vec!["x".to_string(), "total".to_string(), "y".to_string()],
        "{:?}",
        info.members
    );
    assert!(info.enumerators.is_empty(), "{:?}", info.enumerators);
}

// --- NB10 CodeView in a minimal PE32+ --------------------------------------

fn put(b: &mut [u8], off: usize, bytes: &[u8]) {
    b[off..off + bytes.len()].copy_from_slice(bytes);
}

fn pe_with_nb10() -> Vec<u8> {
    const PE_OFF: usize = 0x80;
    const COFF_OFF: usize = PE_OFF + 4;
    const OPT_OFF: usize = COFF_OFF + 20;
    const OPT_SIZE: u16 = 240;
    const SEC_OFF: usize = OPT_OFF + OPT_SIZE as usize;
    const SECTION_RVA: u32 = 0x1000;
    const SECTION_RAW_PTR: u32 = 0x200;
    const SECTION_SIZE: u32 = 0x200;
    let path = "C:\\build\\old.pdb";
    let mut b = vec![0u8; (SECTION_RAW_PTR + SECTION_SIZE) as usize];
    put(&mut b, 0, b"MZ");
    b[0x3c..0x40].copy_from_slice(&(PE_OFF as u32).to_le_bytes());
    put(&mut b, PE_OFF, b"PE\0\0");
    b[COFF_OFF..COFF_OFF + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[COFF_OFF + 2..COFF_OFF + 4].copy_from_slice(&1u16.to_le_bytes());
    b[COFF_OFF + 16..COFF_OFF + 18].copy_from_slice(&OPT_SIZE.to_le_bytes());
    b[OPT_OFF..OPT_OFF + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[OPT_OFF + 24..OPT_OFF + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    b[OPT_OFF + 108..OPT_OFF + 112].copy_from_slice(&16u32.to_le_bytes());
    let dbg_dir = OPT_OFF + 112 + 6 * 8;
    b[dbg_dir..dbg_dir + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
    b[dbg_dir + 4..dbg_dir + 8].copy_from_slice(&28u32.to_le_bytes());
    put(&mut b, SEC_OFF, b".rdata\0\0");
    b[SEC_OFF + 8..SEC_OFF + 12].copy_from_slice(&SECTION_SIZE.to_le_bytes());
    b[SEC_OFF + 12..SEC_OFF + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
    b[SEC_OFF + 16..SEC_OFF + 20].copy_from_slice(&SECTION_SIZE.to_le_bytes());
    b[SEC_OFF + 20..SEC_OFF + 24].copy_from_slice(&SECTION_RAW_PTR.to_le_bytes());
    b[SEC_OFF + 36..SEC_OFF + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
    // NB10 record at section offset 0x40.
    let cv = (SECTION_RAW_PTR + 0x40) as usize;
    put(&mut b, cv, b"NB10");
    b[cv + 4..cv + 8].copy_from_slice(&0x123u32.to_le_bytes());
    b[cv + 8..cv + 12].copy_from_slice(&0x4455_6677u32.to_le_bytes());
    b[cv + 12..cv + 16].copy_from_slice(&3u32.to_le_bytes());
    put(&mut b, cv + 16, path.as_bytes());
    let cv_size = (16 + path.len() + 1) as u32;
    // Debug entry 0 at section offset 0: type 2 CodeView.
    let e = SECTION_RAW_PTR as usize;
    b[e + 12..e + 16].copy_from_slice(&2u32.to_le_bytes());
    b[e + 16..e + 20].copy_from_slice(&cv_size.to_le_bytes());
    b[e + 20..e + 24].copy_from_slice(&(SECTION_RVA + 0x40).to_le_bytes());
    b[e + 24..e + 28].copy_from_slice(&(cv as u32).to_le_bytes());
    b
}

#[test]
fn nb10_codeview_path_extracted() {
    let db = decompilation_craft::formats::load(&pe_with_nb10(), None).expect("minimal PE32+");
    assert_eq!(db.pdb_path.as_deref(), Some("C:\\build\\old.pdb"));
    let want = "[PE] CodeView PDB: C:\\build\\old.pdb (NB10 offset 291 signature 0x44556677 age 3)";
    assert!(
        db.load_messages.iter().any(|m| m == want),
        "want {want:?}; got {:?}",
        db.load_messages
    );
}

// --- STABS line rows and globals --------------------------------------------

fn stab_sym(name: &str, n_type: u8, n_desc: u16, n_value: u64) -> StabSymbol {
    StabSymbol {
        name: name.to_string(),
        n_type,
        n_other: 0,
        n_desc,
        n_value,
    }
}

#[test]
fn stabs_sline_globals_and_includes() {
    let stabs = vec![
        stab_sym("main.c", 0x64, 0, 0), // N_SO
        stab_sym("int:t1=r1;-2147483648;2147483647;", 0x80, 0, 0),
        stab_sym("char:t2=r2;0;127;", 0x80, 0, 0),
        stab_sym("foo", 0x24, 0, 0x1000),       // N_FUN
        stab_sym("", 0x44, 17, 0x1000),         // N_SLINE
        stab_sym("inc.h", 0x84, 0, 0),          // N_SOL
        stab_sym("", 0x44, 3, 0x1010),          // N_SLINE under inc.h
        stab_sym("defs.h", 0x82, 0, 0),         // N_BINCL
        stab_sym("counter:1", 0x20, 0, 0x5000), // N_GSYM
        stab_sym("fieldx:2", 0x60, 0, 8),       // N_SSYM (value = offset)
        stab_sym("extvar", 0x07, 0, 0x6000),    // DATA|EXT
        stab_sym("old.h", 0xc2, 0, 0),          // N_EXCL
    ];
    let a = stabs::analyze(&stabs);
    assert_eq!(
        a.line_info.get(&0x1000).map(String::as_str),
        Some("main.c:17")
    );
    assert_eq!(
        a.line_info.get(&0x1010).map(String::as_str),
        Some("inc.h:3")
    );
    assert_eq!(
        a.source_files,
        vec![
            "main.c".to_string(),
            "inc.h".to_string(),
            "defs.h".to_string(),
            "old.h".to_string()
        ],
        "{:?}",
        a.source_files
    );
    assert!(
        a.globals.contains(&("int counter".to_string(), 0x5000)),
        "{:?}",
        a.globals
    );
    assert!(
        a.globals.contains(&("char fieldx".to_string(), 8)),
        "{:?}",
        a.globals
    );
    assert!(
        a.globals.contains(&("extvar".to_string(), 0x6000)),
        "{:?}",
        a.globals
    );
}

#[test]
fn stabs_line_rows_reach_database() {
    let entries: &[(&str, u8, u16, u32)] = &[
        ("main.c", 0x64, 0, 0),
        ("foo", 0x24, 0, 0x1000),
        ("", 0x44, 17, 0x1000),
    ];
    let mut stabstr: Vec<u8> = vec![0];
    let mut stab: Vec<u8> = Vec::new();
    for (name, n_type, n_desc, n_value) in entries {
        let off = if name.is_empty() {
            0
        } else {
            let o = stabstr.len() as u32;
            stabstr.extend_from_slice(name.as_bytes());
            stabstr.push(0);
            o
        };
        stab.extend_from_slice(&off.to_le_bytes());
        stab.push(*n_type);
        stab.push(0);
        stab.extend_from_slice(&n_desc.to_le_bytes());
        stab.extend_from_slice(&n_value.to_le_bytes());
    }
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    db.functions.push(decompilation_craft::model::Function {
        addr: 0x1000,
        end: 0x1100,
        name: "foo".to_string(),
        instructions: Vec::new(),
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
    db.debug_sections = vec![("stab".to_string(), stab), ("stabstr".to_string(), stabstr)];
    let msgs = decompilation_craft::symbols::apply(&mut db);
    assert_eq!(
        db.line_info.get(&0x1000).map(String::as_str),
        Some("main.c:17")
    );
    assert!(
        msgs.iter()
            .any(|m| m.contains("[STABS]") && m.contains("1 line rows")),
        "{msgs:?}"
    );
}
