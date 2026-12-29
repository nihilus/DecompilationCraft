//! Library tests for PDB C13 module line-info recovery
//! (`src/symbols/pdb.rs`), exercised through the public
//! `decompilation_craft::symbols::pdb` API on synthetic MSF files.
//! The MSF builder follows the pattern in `tests/symbols_unit_lib.rs`.

use decompilation_craft::symbols::pdb;

/// One C13 subsection: kind, size, data, padded to a multiple of 4.
fn subsection(kind: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

/// Build a minimal MSF with six streams:
/// 0 placeholder, 1 PDBI placeholder, 2 module stream (sym signature +
/// C13 line data), 3 DBI (one ModInfo pointing at stream 2), 4 GSI
/// with one `S_PUB32`, 5 `/names` holding `src/main.c` at index 1.
/// The C13 data holds one LINES subsection (3 rows for the one file)
/// followed by one FILE_CHECKSUMS subsection. With `corrupt_lines`
/// the LINES block size overruns its subsection.
fn build_msf(corrupt_lines: bool) -> Vec<u8> {
    let page_size = 512usize;
    let mut streams: Vec<Vec<u8>> = vec![Vec::new(); 6];
    streams[0] = vec![0u8; 32];
    streams[1] = vec![0u8; 32];
    // Stream 5: /names. String table: empty string, then "src/main.c"
    // at NameIndex 1.
    let mut strings = vec![0u8];
    strings.extend_from_slice(b"src/main.c\0");
    let mut names = Vec::new();
    names.extend_from_slice(&0xEFFE_EFFEu32.to_le_bytes());
    names.extend_from_slice(&1u32.to_le_bytes()); // version V1
    names.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    names.extend_from_slice(&strings);
    streams[5] = names;
    // Stream 2: module stream. Sym substream is the 4-byte C13
    // signature, then the C13 line data.
    let mut checksums = Vec::new();
    checksums.extend_from_slice(&1u32.to_le_bytes()); // NameIndex of src/main.c
    checksums.push(0); // checksum size
    checksums.push(0); // checksum kind (none)
    checksums.extend_from_slice(&[0u8, 0]); // pad record to 4
    let mut lines = Vec::new();
    lines.extend_from_slice(&0x1000u32.to_le_bytes()); // contribution offset
    lines.extend_from_slice(&1u16.to_le_bytes()); // contribution section
    lines.extend_from_slice(&0u16.to_le_bytes()); // flags: no columns
    lines.extend_from_slice(&0x40u32.to_le_bytes()); // contribution size
    let block_size: u32 = if corrupt_lines { 0xffff } else { 12 + 3 * 8 };
    lines.extend_from_slice(&0u32.to_le_bytes()); // file offset 0 in checksums
    lines.extend_from_slice(&3u32.to_le_bytes()); // num_lines
    lines.extend_from_slice(&block_size.to_le_bytes());
    for (offset, line) in [(0u32, 10u32), (4, 11), (9, 42)] {
        lines.extend_from_slice(&offset.to_le_bytes());
        let flags_word = line | (1 << 31); // statement bit, delta_end 0
        lines.extend_from_slice(&flags_word.to_le_bytes());
    }
    let mut c13 = subsection(pdb::DEBUG_S_LINES, &lines);
    c13.extend_from_slice(&subsection(pdb::DEBUG_S_FILE_CHECKSUMS, &checksums));
    let mut module_stream = Vec::new();
    module_stream.extend_from_slice(&4u32.to_le_bytes()); // CV_SIGNATURE_C13
    let sym_size = module_stream.len() as u32;
    module_stream.extend_from_slice(&c13);
    streams[2] = module_stream;
    // Stream 3: DBI. Header 64 + one ModInfo (name "main.obj",
    // stream 2, sym size 4, c13 size as built).
    let mut dbi = vec![0u8; 64];
    dbi[0..4].copy_from_slice(&7u32.to_le_bytes()); // version-ish
    dbi[16..18].copy_from_slice(&4u16.to_le_bytes()); // PublicStreamIndex = 4
    let mut modinfo = vec![0u8; 64];
    modinfo[34..36].copy_from_slice(&2u16.to_le_bytes()); // module stream index
    modinfo[36..40].copy_from_slice(&sym_size.to_le_bytes()); // SymByteSize
    modinfo[44..48].copy_from_slice(&(c13.len() as u32).to_le_bytes()); // C13ByteSize
    modinfo.extend_from_slice(b"main.obj\0");
    modinfo.extend_from_slice(b"main.obj\0");
    while modinfo.len() % 4 != 0 {
        modinfo.push(0);
    }
    dbi[24..28].copy_from_slice(&(modinfo.len() as u32).to_le_bytes());
    dbi.extend_from_slice(&modinfo);
    streams[3] = dbi;
    // Stream 4: GSI with one S_PUB32 "helper" at offset 0x1234 seg 1.
    let mut gsi = Vec::new();
    gsi.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    gsi.extend_from_slice(&0xeffe_0000u32.to_le_bytes());
    gsi.extend_from_slice(&8u32.to_le_bytes()); // hr_size: one record
    gsi.extend_from_slice(&0x1000u32.to_le_bytes()); // num_buckets-ish
    gsi.extend_from_slice(&0u32.to_le_bytes()); // hash record offset
    gsi.extend_from_slice(&1u32.to_le_bytes()); // hash record cref
    gsi.extend_from_slice(&vec![0u8; 128 * 4]); // bitmap, all clear
    // no heads (bitmap empty)
    let mut rec = Vec::new();
    rec.extend_from_slice(&0x110eu16.to_le_bytes()); // S_PUB32
    rec.extend_from_slice(&0u32.to_le_bytes()); // flags
    rec.extend_from_slice(&0x1234u32.to_le_bytes()); // offset
    rec.extend_from_slice(&1u16.to_le_bytes()); // segment
    rec.extend_from_slice(b"helper\0");
    gsi.extend_from_slice(&(rec.len() as u16).to_le_bytes());
    gsi.extend_from_slice(&rec);
    streams[4] = gsi;

    // Directory: stream count, sizes, page numbers.
    let mut dir: Vec<u8> = Vec::new();
    dir.extend_from_slice(&(streams.len() as u32).to_le_bytes());
    for s in &streams {
        dir.extend_from_slice(&(s.len() as u32).to_le_bytes());
    }
    let mut stream_pages: Vec<Vec<usize>> = Vec::new();
    let mut next_page = 2usize;
    for s in &streams {
        let npages = s.len().div_ceil(page_size);
        let mut pages = Vec::new();
        for _ in 0..npages {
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
    // Directory-stream pages follow the stream pages; the directory
    // block at page 1 lists their page numbers.
    let mut dir_pages: Vec<usize> = Vec::new();
    for _ in 0..dir.len().div_ceil(page_size) {
        dir_pages.push(next_page);
        next_page += 1;
    }
    let npages_total = next_page;
    let mut file = vec![0u8; npages_total * page_size];
    file[..pdb::MSF_MAGIC.len()].copy_from_slice(pdb::MSF_MAGIC);
    file[32..36].copy_from_slice(&(page_size as u32).to_le_bytes());
    file[40..44].copy_from_slice(&(npages_total as u32).to_le_bytes());
    file[44..48].copy_from_slice(&(dir.len() as u32).to_le_bytes());
    file[52..56].copy_from_slice(&1u32.to_le_bytes()); // dir_page = 1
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

#[test]
fn c13_lines_recovered_and_merged() {
    let bytes = build_msf(false);
    let info = pdb::parse(&bytes).expect("parse msf");
    assert!(
        info.modules.contains(&"main.obj".to_string()),
        "{:?}",
        info.modules
    );
    assert!(
        info.publics
            .iter()
            .any(|(n, a)| n == "helper" && *a == 0x1234),
        "{:?}",
        info.publics
    );
    assert_eq!(info.source_files, vec!["src/main.c".to_string()]);
    assert_eq!(
        info.line_info.get(&0x1000).map(String::as_str),
        Some("src/main.c:10")
    );
    assert_eq!(
        info.line_info.get(&0x1004).map(String::as_str),
        Some("src/main.c:11")
    );
    assert_eq!(
        info.line_info.get(&0x1009).map(String::as_str),
        Some("src/main.c:42")
    );
    // Merge through the public apply entry, as the load path does.
    let mut db = decompilation_craft::model::Database::new("t", "x86-64");
    let msgs = pdb::apply_line_info(&mut db, &info);
    db.load_messages.extend(msgs);
    assert_eq!(
        db.line_info.get(&0x1009).map(String::as_str),
        Some("src/main.c:42")
    );
    assert!(
        db.load_messages
            .iter()
            .any(|m| m.contains("3 line row") && m.contains("src/main.c")),
        "{:?}",
        db.load_messages
    );
}

#[test]
fn malformed_lines_keep_publics() {
    let bytes = build_msf(true);
    let info = pdb::parse(&bytes).expect("parse msf");
    assert!(
        info.publics
            .iter()
            .any(|(n, a)| n == "helper" && *a == 0x1234),
        "{:?}",
        info.publics
    );
    assert!(info.line_info.is_empty(), "{:?}", info.line_info);
    assert!(info.source_files.is_empty(), "{:?}", info.source_files);
}
