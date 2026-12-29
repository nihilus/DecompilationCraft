//! PDB reader: MSF 7.00 container (superblock, directory, streams),
//! DBI header (module names, per-module section contributions, the
//! optional debug-header stream indices) + ModInfo, GSI hash-table
//! records (publics stream `S_PUB32`, globals stream data/proc/UDT
//! records), C13 module line-info rows (`address -> file:line`, plus
//! each module's source files), and TPI type records (named CodeView
//! leaves; synthesized names for unnamed derivable records such as
//! pointers/procedures/arrays/modifiers/bitfields; reconstructed
//! aggregate/enum/alias/array layouts with sizes, fields and
//! enumerator values; field-list member/enumerator names; plus IPI
//! string IDs). Bounds-checked; the directory layout supported here
//! is the common one where the directory page list fits the
//! directory block (see README for the exact rules).

/// One reconstructed TPI type ready for `Database::local_types`:
/// aggregate/enum/alias/named-array size and fields `(type, name,
/// byte offset)`, plus `(name, value)` enumerators for enums.
/// Bitfield members use the cheader convention of `name:width` with
/// the storage unit's byte offset; the bit position within it is not
/// represented in `LocalType`.
#[derive(Clone, Debug, Default)]
pub struct PdbType {
    pub index: u32,
    pub name: String,
    pub size: usize,
    pub fields: Vec<(String, String, usize)>,
    pub enumerators: Vec<(String, i64)>,
}

#[derive(Clone, Debug, Default)]
pub struct PdbInfo {
    pub streams: Vec<Vec<u8>>,
    /// Stream sizes from the directory (`u32::MAX` = absent stream).
    pub stream_sizes: Vec<u32>,
    pub modules: Vec<String>,
    /// Per-ModInfo section contributions in record order:
    /// (section, offset, size) from each module header's `SC` field.
    pub module_contribs: Vec<(u16, u32, u32)>,
    /// DBI optional-debug-header stream indices (`DbgHeaderType`
    /// order: FPO, exception, fixup, OMAP-to-src, OMAP-from-src,
    /// section headers, token rid map, xdata, pdata, new FPO,
    /// original section headers); `u16::MAX` = absent. Empty when
    /// the DBI header declares no such substream.
    pub dbg_header: Vec<u16>,
    /// (name, address) function/data publics from the GSI streams
    /// (publics stream, plus the globals stream's data/proc records).
    pub publics: Vec<(String, u64)>,
    /// `address -> file:line` rows from the modules' C13 line data.
    /// Keys follow the publics convention: plain offset for section 1,
    /// `(section << 32) | offset` otherwise.
    pub line_info: std::collections::HashMap<u64, String>,
    /// Source files named by the modules' file-checksum tables, in
    /// first-seen order, deduplicated.
    pub source_files: Vec<String>,
    /// (type index, name) for named TPI records (class/struct/union/
    /// enum/array/alias/...), plus IPI `LF_STRING_ID` entries keyed
    /// with the high bit set (see `parse_tpi_stream`).
    pub types: Vec<(u32, String)>,
    /// Reconstructed TPI layouts for named aggregates, enums, aliases
    /// and arrays, merged by name (forward declarations upgraded by
    /// later definitions). Unnamed derivable records are not entries
    /// here; their rendered type text is used for field types.
    pub type_layouts: Vec<PdbType>,
    /// Synthesized names for unnamed but derivable TPI records
    /// (`LF_POINTER`, `LF_MODIFIER`, `LF_PROCEDURE`, `LF_MFUNCTION`,
    /// unnamed `LF_ARRAY`, `LF_BITFIELD`): `(type index, name)`
    /// rendered from the referenced type's name (see
    /// `synthesize_derived`). Kept out of `types` (and therefore out
    /// of `apply_types`) like `enumerators`/`members`; a record
    /// whose references do not resolve contributes no entry.
    pub derived_types: Vec<(u32, String)>,
    /// Enumerator names from `LF_ENUMERATE` members inside
    /// `LF_FIELDLIST` records, in stream order.
    pub enumerators: Vec<String>,
    /// Data/static member and nested-type names from `LF_FIELDLIST`
    /// records (`LF_MEMBER`/`LF_STMEMBER`/`LF_NESTTYPE`), in stream
    /// order. Base-class records carry no name and are skipped.
    pub members: Vec<String>,
}

fn rd32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn rd16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

pub const MSF_MAGIC: &[u8] = b"Microsoft C/C++ MSF 7.00\r\n\x1a\x44\x53\x00\x00\x00";
/// Streams are assembled from pages in the input file, so cap their
/// combined materialised size against a file-provided size field.
const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;

/// C13 subsection kinds (`DEBUG_S_SUBSECTION_TYPE` in microsoft-pdb's
/// `cvinfo.h`); the kind is a `u32`, and bit 31 means "ignore this
/// subsection" (`DEBUG_S_IGNORE = 0x8000_0000`).
pub const DEBUG_S_SYMBOLS: u32 = 0xf1;
pub const DEBUG_S_LINES: u32 = 0xf2;
pub const DEBUG_S_STRING_TABLE: u32 = 0xf3;
pub const DEBUG_S_FILE_CHECKSUMS: u32 = 0xf4;

const SUBSECTION_IGNORE: u32 = 0x8000_0000;
/// `CV_LINES_HAVE_COLUMNS`: a LINES block carries a parallel column array.
const CV_LINES_HAVE_COLUMNS: u16 = 0x0001;
/// Line numbers that encode no source location (not stepped into).
const IGNORED_LINE_NUMBERS: [u32; 2] = [0xfeefee, 0xf00f00];

pub fn parse(bytes: &[u8]) -> Result<PdbInfo, String> {
    if bytes.len() < 56 || &bytes[..MSF_MAGIC.len()] != MSF_MAGIC {
        return Err("not an MSF 7.00 PDB".to_string());
    }
    let page_size = rd32(bytes, 32).ok_or("short superblock")? as usize;
    // MSF 7.00 page sizes are powers of two from 512 to 4096.
    if !matches!(page_size, 512 | 1024 | 2048 | 4096) {
        return Err(format!("implausible page size {page_size}"));
    }
    let dir_size = rd32(bytes, 44).ok_or("short superblock")? as usize;
    let dir_page = rd32(bytes, 52).ok_or("short superblock")? as usize;
    let page = |n: usize| -> Option<&[u8]> { bytes.get(n * page_size..(n + 1) * page_size) };

    // Directory stream: pages listed in the directory block at dir_page.
    // The block holds `ceil(dir_size/page_size)` page numbers; when that
    // list itself spans pages, the extra list pages are the following
    // FPM-style blocks - handled by reading the list across consecutive
    // blocks starting at dir_page, which matches the common layout.
    let dir_pages_needed = dir_size.div_ceil(page_size);
    let mut dir_page_numbers: Vec<u32> = Vec::new();
    let mut block = dir_page;
    while dir_page_numbers.len() < dir_pages_needed {
        let Some(b) = page(block) else {
            return Err("directory block out of range".to_string());
        };
        for chunk in b.chunks_exact(4) {
            if dir_page_numbers.len() >= dir_pages_needed {
                break;
            }
            dir_page_numbers.push(u32::from_le_bytes(chunk.try_into().unwrap()));
        }
        block += 1;
    }
    let mut dir_stream: Vec<u8> = Vec::with_capacity(dir_size.min(bytes.len()));
    for n in &dir_page_numbers {
        match page(*n as usize) {
            Some(p) => dir_stream.extend_from_slice(p),
            None => return Err("directory stream page out of range".to_string()),
        }
    }
    dir_stream.truncate(dir_size);
    if dir_stream.len() < 8 {
        return Err("short stream directory".to_string());
    }
    let nstreams = rd32(&dir_stream, 0).ok_or("short stream directory")? as usize;
    if nstreams > 1_000_000 || dir_stream.len() < 4 + 4 * nstreams {
        return Err("implausible stream count".to_string());
    }
    let mut stream_sizes = Vec::with_capacity(nstreams);
    for i in 0..nstreams {
        stream_sizes.push(rd32(&dir_stream, 4 + i * 4).unwrap_or(u32::MAX));
    }
    let mut page_cursor = 4 + 4 * nstreams;
    let mut streams: Vec<Vec<u8>> = Vec::with_capacity(nstreams);
    let mut total_stream_bytes = 0usize;
    for &size in &stream_sizes {
        if size == u32::MAX {
            streams.push(Vec::new());
            continue;
        }
        let size = size as usize;
        let npages = size.div_ceil(page_size);
        let Some(next_total) = total_stream_bytes.checked_add(size) else {
            return Err("stream sizes overflow".to_string());
        };
        if next_total > MAX_STREAM_BYTES
            || npages
                .checked_mul(4)
                .is_none_or(|need| need > dir_stream.len().saturating_sub(page_cursor))
        {
            return Err("implausible stream size".to_string());
        }
        total_stream_bytes = next_total;
        let mut data: Vec<u8> = Vec::with_capacity(size);
        for _ in 0..npages {
            let Some(pageno) = rd32(&dir_stream, page_cursor) else {
                return Err("stream directory truncated".to_string());
            };
            page_cursor += 4;
            match page(pageno as usize) {
                Some(p) => data.extend_from_slice(p),
                None => return Err("stream page out of range".to_string()),
            }
        }
        data.truncate(size);
        streams.push(data);
    }

    let mut info = PdbInfo {
        streams,
        stream_sizes: stream_sizes.clone(),
        modules: Vec::new(),
        module_contribs: Vec::new(),
        dbg_header: Vec::new(),
        publics: Vec::new(),
        line_info: std::collections::HashMap::new(),
        source_files: Vec::new(),
        types: Vec::new(),
        type_layouts: Vec::new(),
        derived_types: Vec::new(),
        enumerators: Vec::new(),
        members: Vec::new(),
    };
    parse_dbi(
        &info.streams,
        &mut info.modules,
        &mut info.module_contribs,
        &mut info.dbg_header,
        &mut info.publics,
        &mut info.types,
        &mut info.line_info,
        &mut info.source_files,
    );
    parse_tpi_streams(
        &info.streams,
        &mut info.types,
        &mut info.type_layouts,
        &mut info.derived_types,
        &mut info.enumerators,
        &mut info.members,
    );
    Ok(info)
}

/// DBI stream (index 3 byby convention, located by its header version):
/// ModInfo module names and the publics (GSI) stream index.
fn parse_dbi(
    streams: &[Vec<u8>],
    modules: &mut Vec<String>,
    module_contribs: &mut Vec<(u16, u32, u32)>,
    dbg_header: &mut Vec<u16>,
    publics: &mut Vec<(String, u64)>,
    types: &mut Vec<(u32, String)>,
    line_info: &mut std::collections::HashMap<u64, String>,
    source_files: &mut Vec<String>,
) {
    let Some(dbi) = streams.get(3) else { return };
    if dbi.len() < 64 {
        return;
    }
    // Signature (-1) and version at +4 are read leniently: neither
    // gates the ModInfo/GSI walks below. GlobalStreamIndex at +12,
    // PublicStreamIndex at +16, ModInfoSize at +24 (DbiStreamHeader
    // in LLVM's RawTypes.h).
    let globals_stream = rd16(dbi, 12).unwrap_or(u16::MAX) as usize;
    let publics_stream = rd16(dbi, 16).unwrap_or(u16::MAX) as usize;
    let modinfo_size = rd32(dbi, 24).unwrap_or(0) as usize;
    parse_dbg_header(dbi, dbg_header);
    let mut cursor = 64usize;
    let mut module_streams: Vec<(usize, u32, u32, u32)> = Vec::new();
    let end = (64 + modinfo_size).min(dbi.len());
    while cursor + 4 < end {
        // ModInfo header is 64 bytes, then module name and object name,
        // padded to 4. The Sym/C11/C13 byte sizes (at +36/+40/+44) refer
        // to the module's own stream, not bytes following the names.
        let name_at = cursor + 64;
        if name_at >= end {
            break;
        }
        let name = read_cstr(dbi, name_at, end);
        let mut next = name_at + name.len() + 1;
        let obj = read_cstr(dbi, next, end);
        next += obj.len() + 1;
        let display = if name.is_empty() {
            obj.clone()
        } else {
            name.clone()
        };
        if !display.is_empty() && is_plausible_name(&display) {
            modules.push(display);
        }
        // SectionContrib at header +4: ISect u16, Off at +8, Size at +12.
        module_contribs.push((
            rd16(dbi, cursor + 4).unwrap_or(0),
            rd32(dbi, cursor + 8).unwrap_or(0),
            rd32(dbi, cursor + 12).unwrap_or(0),
        ));
        // ModInfo fixed header: stream index at +34, sym/c11/c13 byte
        // sizes at +36/+40/+44 (`DbiModuleInfo` in microsoft-pdb):
        // C13 line data sits at sym+c11 inside that module stream.
        let module_stream = rd16(dbi, cursor + 34).unwrap_or(u16::MAX);
        let sym_size = rd32(dbi, cursor + 36).unwrap_or(0);
        let c11_size = rd32(dbi, cursor + 40).unwrap_or(0);
        let c13_size = rd32(dbi, cursor + 44).unwrap_or(0);
        if module_stream != u16::MAX && c13_size > 0 {
            module_streams.push((module_stream as usize, sym_size, c11_size, c13_size));
        }
        let advance = (next + 3) & !3;
        if advance <= cursor {
            break;
        }
        cursor = advance;
    }
    if modules.is_empty() && modinfo_size > 0 {
        // Fallback: printable strings ending in .obj inside ModInfo.
        let slice = &dbi[64..end];
        for candidate in printable_strings(slice) {
            if candidate.ends_with(".obj") && !modules.contains(&candidate) {
                modules.push(candidate);
            }
        }
    }
    if publics_stream < streams.len() {
        parse_gsi(&streams[publics_stream], publics, types);
    }
    if globals_stream < streams.len() && globals_stream != publics_stream {
        parse_gsi(&streams[globals_stream], publics, types);
    }
    if !module_streams.is_empty() {
        let names = find_names_stream(streams);
        for &(stream, sym_size, c11_size, c13_size) in &module_streams {
            if let Some(mod_stream) = streams.get(stream) {
                parse_module_c13_lines(
                    mod_stream,
                    names,
                    sym_size,
                    c11_size,
                    c13_size,
                    line_info,
                    source_files,
                );
            }
        }
    }
}

/// DBI optional debug header: an array of `u16` stream indices
/// (`DbgHeaderType` order) located after the ModInfo, section
/// contribution, section map, file-info, type-server-map and EC
/// substreams; their sizes are i32 fields at +28/+32/+36/+40/+52
/// and the array size (bytes) at +48. Truncated input yields the
/// whole `u16`s that fit. The EC substream itself (imported-module
/// name map) is not decoded.
fn parse_dbg_header(dbi: &[u8], out: &mut Vec<u16>) {
    let sub_size = |at: usize| rd32(dbi, at).unwrap_or(0) as i32;
    let mut at = 64usize;
    for field in [24usize, 28, 32, 36, 40] {
        at = at.saturating_add(sub_size(field).max(0) as usize);
    }
    at = at.saturating_add(sub_size(52).max(0) as usize);
    let count = sub_size(48).max(0) as usize / 2;
    if count == 0 || count > 64 {
        return;
    }
    for i in 0..count {
        match rd16(dbi, at + i * 2) {
            Some(v) => out.push(v),
            None => break,
        }
    }
}

/// GSI hash stream: header, hash records, bitmap, heads, then
/// serialized symbol records. Extracted kinds (LLVM
/// CodeViewSymbols.def): `S_PUB32` (0x110e, flags/offset/segment),
/// the DataSym family (`S_LDATA32`/`S_GDATA32`/`S_LTHREAD32`/
/// `S_GTHREAD32`, type/offset/segment - same name offsets as
/// PUB32), the ProcSym family (`S_LPROC32`/`S_GPROC32` and their
/// `_ID` forms, name after seven u32s + offset/segment/flags),
/// and `S_UDT` (0x1108, type index + name) into `types`.
fn parse_gsi(gsi: &[u8], publics: &mut Vec<(String, u64)>, types: &mut Vec<(u32, String)>) {
    if gsi.len() < 16 {
        return;
    }
    let sig = rd32(gsi, 0).unwrap_or(0);
    let hdr = rd32(gsi, 4).unwrap_or(0);
    // VerHdr is 0xeffe0000 + 19990810 in current writers; older
    // ones store the bare base.
    if sig != 0xffff_ffff || (hdr != 0xeffe_0000 && hdr != 0xeffe_0000u32.wrapping_add(19_990_810))
    {
        return;
    }
    let hr_size = rd32(gsi, 8).unwrap_or(0) as usize;
    let num_buckets = rd32(gsi, 12).unwrap_or(0) as usize;
    if hr_size % 8 != 0 || hr_size > gsi.len() {
        return;
    }
    // Serialized records follow records + bitmap(128 words) + heads.
    let bitmap_words = 128usize;
    let mut bits_set = 0usize;
    let bitmap_at = 16 + hr_size;
    for wi in 0..bitmap_words {
        if let Some(w) = rd32(gsi, bitmap_at + wi * 4) {
            bits_set += w.count_ones() as usize;
        }
    }
    let heads_size = bits_set * 4;
    let mut cursor = bitmap_at + bitmap_words * 4 + heads_size;
    // Some writers omit empty bitmap/heads framing differences; if the
    // computed spot does not start a plausible record, scan forward is
    // NOT attempted - malformed input simply yields no publics.
    let _ = num_buckets;
    while cursor + 4 <= gsi.len() {
        let reclen = rd16(gsi, cursor).unwrap_or(0) as usize;
        let rectype = rd16(gsi, cursor + 2).unwrap_or(0);
        if reclen < 2 || cursor + 2 + reclen > gsi.len() {
            break;
        }
        // (offset_at, segment_at, name_at) within the record, by kind.
        let layout = match rectype {
            // S_PUB32, S_LDATA32, S_GDATA32, S_LTHREAD32, S_GTHREAD32.
            0x110e | 0x110c | 0x110d | 0x1112 | 0x1113 => {
                Some((cursor + 8, cursor + 12, cursor + 14))
            }
            // S_LPROC32, S_GPROC32, S_LPROC32_ID, S_GPROC32_ID.
            0x110f | 0x1110 | 0x1146 | 0x1147 => Some((cursor + 32, cursor + 36, cursor + 39)),
            _ => None,
        };
        if rectype == 0x1108 {
            // S_UDT: type index u32, name. No address.
            let ty = rd32(gsi, cursor + 4).unwrap_or(0);
            let name = read_cstr(gsi, cursor + 8, cursor + 2 + reclen);
            if ty != 0 && !name.is_empty() && types.len() < MAX_TYPE_NAMES {
                types.push((ty, name));
            }
        } else if let Some((off_at, seg_at, name_at)) = layout {
            let off = rd32(gsi, off_at).unwrap_or(0) as u64;
            let seg = rd16(gsi, seg_at).unwrap_or(0);
            let name = read_cstr(gsi, name_at, cursor + 2 + reclen);
            if !name.is_empty() {
                publics.push((name, ((seg as u64) << 32) | off));
                // Keep plain offset too when segment is the usual 1:
                // callers matching by address expect the RVA-ish offset.
                if seg == 1 {
                    let last = publics.len() - 1;
                    publics[last].1 = off;
                }
            }
        }
        cursor += 2 + reclen;
    }
}

/// Stream indices fixed by the PDB layout (LLVM PDB docs, "The PDB
/// TPI and IPI Streams"): TPI is stream 2, DBI is 3 (as already
/// assumed above), IPI is 4. The DBI header carries no TPI stream
/// index - its stream fields are Global/Public/SymRecord, and
/// `MFCTypeServerIndex` at +44 indexes the type-server map - so the
/// TPI stream is located by this fixed index and then validated by
/// its header.
pub const TPI_STREAM_INDEX: usize = 2;
pub const IPI_STREAM_INDEX: usize = 4;

/// CodeView leaf kinds with names this module extracts (LLVM PDB
/// docs, "CodeView Type Records"; `LEAF_ENUM_e` in microsoft-pdb's
/// `cvinfo.h`). Note `0x1208` is `LF_DIMCONLU`, not a UDT kind:
/// there is no `LF_UDT` TPI leaf - user-defined types are the
/// class/struct/union/enum records below, and `LF_UDT_SRC_LINE`
/// (0x1606, IPI) only references a UDT by type index.
const LF_MODIFIER: u16 = 0x1001;
const LF_POINTER: u16 = 0x1002;
const LF_PROCEDURE: u16 = 0x1008;
const LF_MFUNCTION: u16 = 0x1009;
const LF_ARGLIST: u16 = 0x1201;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BITFIELD: u16 = 0x1205;
const LF_BCLASS: u16 = 0x1400;
const LF_VBCLASS: u16 = 0x1401;
const LF_IVBCLASS: u16 = 0x1402;
const LF_INDEX: u16 = 0x1404;
const LF_VFUNCTAB: u16 = 0x1409;
const LF_FRIENDCLS: u16 = 0x140a;
const LF_VFUNCOFF: u16 = 0x140c;
const LF_ENUMERATE: u16 = 0x1502;
const LF_ARRAY: u16 = 0x1503;
const LF_CLASS: u16 = 0x1504;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_PRECOMP: u16 = 0x1509;
const LF_ALIAS: u16 = 0x150a;
const LF_FRIENDFCN: u16 = 0x150c;
const LF_MEMBER: u16 = 0x150d;
const LF_STMEMBER: u16 = 0x150e;
const LF_METHOD: u16 = 0x150f;
const LF_NESTTYPE: u16 = 0x1510;
const LF_ONEMETHOD: u16 = 0x1511;
const LF_NESTTYPEEX: u16 = 0x1512;
const LF_MEMBERMODIFY: u16 = 0x1513;
const LF_MANAGED: u16 = 0x1514;
const LF_TYPESERVER2: u16 = 0x1515;
const LF_STRIDED_ARRAY: u16 = 0x1516;
const LF_INTERFACE: u16 = 0x1519;
const LF_BINTERFACE: u16 = 0x151a;
const LF_VFTABLE: u16 = 0x151d;
const LF_FUNC_ID: u16 = 0x1601;
const LF_MFUNC_ID: u16 = 0x1602;
const LF_STRING_ID: u16 = 0x1605;
const LF_CLASS2: u16 = 0x1608;
const LF_STRUCTURE2: u16 = 0x1609;
const LF_UNION2: u16 = 0x160a;
const LF_INTERFACE2: u16 = 0x160b;

/// Sanity caps for TPI walking: the header's record count, the
/// number of names collected, one name's length, and the member
/// records scanned inside field lists.
const MAX_TPI_TYPES: u32 = 4_000_000;
const MAX_TYPE_NAMES: usize = 1_000_000;
const MAX_TYPE_NAME_LEN: usize = 4096;
const MAX_FIELDLIST_MEMBERS: usize = 100_000;

/// Named type records in one TPI (or IPI) stream: `(type index,
/// name)` for each record whose leaf kind carries a name, in
/// stream order. Unnamed kinds (`LF_POINTER`, `LF_MODIFIER`,
/// `LF_PROCEDURE`, `LF_ARGLIST`, ...) are skipped by their record
/// length, so the following records keep their correct indices;
/// the derivable ones additionally feed `PdbInfo::derived_types`
/// via the full `parse` path. Malformed input yields whatever was
/// collected before the fault (empty for a bad header); this never
/// panics and never errors.
pub fn parse_tpi_stream(tpi: &[u8]) -> Vec<(u32, String)> {
    collect_tpi(tpi, 0, false).0
}

/// Feed `parse` from the fixed TPI stream (2) and the IPI stream
/// (4). IPI contributes only its `LF_STRING_ID` names, keyed with
/// the high bit set, which is how references to the IPI stream are
/// distinguished from TPI indices (LLVM PDB docs, `TpiStream`).
fn parse_tpi_streams(
    streams: &[Vec<u8>],
    types: &mut Vec<(u32, String)>,
    type_layouts: &mut Vec<PdbType>,
    derived_types: &mut Vec<(u32, String)>,
    enumerators: &mut Vec<String>,
    members: &mut Vec<String>,
) {
    if let Some(tpi) = streams.get(TPI_STREAM_INDEX) {
        let (named, derived, enums, mems, layouts) = collect_tpi(tpi, 0, false);
        types.extend(named);
        derived_types.extend(derived);
        enumerators.extend(enums);
        members.extend(mems);
        type_layouts.extend(layouts);
    }
    if let Some(ipi) = streams.get(IPI_STREAM_INDEX) {
        let (named, _, _, _, _) = collect_tpi(ipi, 0x8000_0000, true);
        types.extend(named);
    }
}

/// One TPI/IPI stream body: the 56-byte header (`Version`,
/// `HeaderSize`, `TypeIndexBegin`, `TypeIndexEnd`,
/// `TypeRecordBytes`, then the hash-stream fields, which a
/// sequential walk does not consult) followed by that many bytes
/// of CodeView records, each `RecordLen`/`RecordKind`-headed and
/// counting up from `TypeIndexBegin`.
fn collect_tpi(
    b: &[u8],
    index_tag: u32,
    string_ids_only: bool,
) -> (
    Vec<(u32, String)>,
    Vec<(u32, String)>,
    Vec<String>,
    Vec<String>,
    Vec<PdbType>,
) {
    let mut types = Vec::new();
    let mut derived = Vec::new();
    let mut enumerators = Vec::new();
    let mut members = Vec::new();
    // TpiStreamVersion values (V40..V80); anything else is not a
    // TPI/IPI stream this layout describes.
    const VERSIONS: [u32; 5] = [19950410, 19951122, 19961031, 19990903, 20040203];
    if b.len() < 56 || !VERSIONS.contains(&rd32(b, 0).unwrap_or(0)) {
        return (types, derived, enumerators, members, Vec::new());
    }
    let header_size = rd32(b, 4).unwrap_or(0) as usize;
    if header_size < 20 || header_size > b.len() || header_size > 1 << 20 {
        return (types, derived, enumerators, members, Vec::new());
    }
    let begin = rd32(b, 8).unwrap_or(0);
    let end = rd32(b, 12).unwrap_or(0);
    let count = end.wrapping_sub(begin);
    if end < begin || count > MAX_TPI_TYPES {
        return (types, derived, enumerators, members, Vec::new());
    }
    let record_bytes = rd32(b, 16).unwrap_or(0) as usize;
    let region_end = if record_bytes == 0 {
        b.len()
    } else {
        header_size
            .checked_add(record_bytes)
            .map_or(b.len(), |e| e.min(b.len()))
    };
    let mut members_seen = 0usize;
    // Unnamed records whose names can be synthesized from the types
    // they reference, plus argument lists for procedure rendering.
    // Collected only outside IPI (`string_ids_only`): IPI records
    // reference TPI indices, not indices in this stream.
    let mut pending: Vec<(u32, DerivedKind)> = Vec::new();
    let mut arglists: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();
    // Raw (index, kind, body start, body end) for records whose
    // layout is reconstructed after the walk resolves all names.
    let mut raw_records: Vec<(u32, u16, usize, usize)> = Vec::new();
    let mut cursor = header_size;
    let mut ordinal = 0u32;
    while ordinal < count && cursor + 4 <= region_end {
        let Some(reclen) = rd16(b, cursor).map(usize::from) else {
            break;
        };
        if reclen < 2 {
            break;
        }
        let Some(rec_end) = cursor.checked_add(2 + reclen) else {
            break;
        };
        if rec_end > region_end {
            break;
        }
        let Some(kind) = rd16(b, cursor + 2) else {
            break;
        };
        let Some(index) = begin.checked_add(ordinal) else {
            break;
        };
        if !(string_ids_only && kind != LF_STRING_ID)
            && types.len() < MAX_TYPE_NAMES
            && let Some(name_at) = type_record_name_offset(b, cursor + 4, rec_end, kind)
            && let Some((name, _)) = cstr_at(b, name_at, rec_end)
        {
            types.push((index | index_tag, name));
        }
        if kind == LF_FIELDLIST && !string_ids_only {
            collect_enumerators(
                b,
                cursor + 4,
                rec_end,
                &mut enumerators,
                &mut members,
                &mut members_seen,
            );
        }
        if !string_ids_only && pending.len() < MAX_TYPE_NAMES {
            record_derived(
                b,
                cursor + 4,
                rec_end,
                kind,
                index,
                &mut pending,
                &mut arglists,
            );
            if raw_records.len() < MAX_TYPE_NAMES
                && matches!(
                    kind,
                    LF_FIELDLIST
                        | LF_CLASS
                        | LF_STRUCTURE
                        | LF_UNION
                        | LF_ENUM
                        | LF_ALIAS
                        | LF_ARRAY
                        | LF_STRIDED_ARRAY
                        | LF_POINTER
                        | LF_MODIFIER
                        | LF_BITFIELD
                        | LF_CLASS2
                        | LF_STRUCTURE2
                        | LF_UNION2
                        | LF_INTERFACE
                        | LF_INTERFACE2
                )
            {
                raw_records.push((index, kind, cursor + 4, rec_end));
            }
        }
        cursor = rec_end;
        ordinal += 1;
    }
    let layouts = if !string_ids_only {
        derived = synthesize_derived(&types, pending, &arglists);
        reconstruct_types(b, &raw_records, &types, &derived)
    } else {
        Vec::new()
    };
    (types, derived, enumerators, members, layouts)
}

/// Unnamed record kinds whose name is derivable from the type
/// indices they reference. Layouts are LLVM/microsoft-pdb
/// CodeView records (`lfPointer`, `lfModifier`, `lfProc`,
/// `lfMFunc`, `lfArray`, `lfBitfield`).
enum DerivedKind {
    Pointer {
        utype: u32,
        attr: u32,
    },
    Modifier {
        ty: u32,
        attr: u16,
    },
    Procedure {
        rv: u32,
        call_conv: u8,
        param_count: u16,
        arglist: u32,
    },
    MFunction {
        rv: u32,
        class: u32,
        call_conv: u8,
        param_count: u16,
        arglist: u32,
    },
    Array {
        elem: u32,
        dim: Option<u64>,
    },
    BitField {
        ty: u32,
        bit_size: u8,
    },
}

fn record_derived(
    b: &[u8],
    p: usize,
    limit: usize,
    kind: u16,
    index: u32,
    pending: &mut Vec<(u32, DerivedKind)>,
    arglists: &mut std::collections::HashMap<u32, Vec<u32>>,
) {
    match kind {
        LF_POINTER => {
            if let (Some(utype), Some(attr)) = (rd32(b, p), rd32(b, p + 4)) {
                pending.push((index, DerivedKind::Pointer { utype, attr }));
            }
        }
        LF_MODIFIER => {
            if let (Some(ty), Some(attr)) = (rd32(b, p), rd16(b, p + 4)) {
                pending.push((index, DerivedKind::Modifier { ty, attr }));
            }
        }
        LF_PROCEDURE => {
            if let (Some(rv), Some(param_count), Some(arglist)) =
                (rd32(b, p), rd16(b, p + 6), rd32(b, p + 8))
            {
                pending.push((
                    index,
                    DerivedKind::Procedure {
                        rv,
                        call_conv: b.get(p + 4).copied().unwrap_or(0),
                        param_count,
                        arglist,
                    },
                ));
            }
        }
        LF_MFUNCTION => {
            if let (Some(rv), Some(class), Some(param_count), Some(arglist)) =
                (rd32(b, p), rd32(b, p + 4), rd16(b, p + 14), rd32(b, p + 16))
            {
                pending.push((
                    index,
                    DerivedKind::MFunction {
                        rv,
                        class,
                        call_conv: b.get(p + 12).copied().unwrap_or(0),
                        param_count,
                        arglist,
                    },
                ));
            }
        }
        LF_ARGLIST => {
            // `count` u32s follow; clamp to the type indices the
            // record body actually holds.
            let count = rd32(b, p).unwrap_or(0) as usize;
            let avail = limit.saturating_sub(p.saturating_add(4)) / 4;
            let params: Vec<u32> = (0..count.min(avail))
                .filter_map(|i| rd32(b, p + 4 + i * 4))
                .collect();
            arglists.insert(index, params);
        }
        LF_ARRAY => {
            if let Some(elem) = rd32(b, p) {
                pending.push((
                    index,
                    DerivedKind::Array {
                        elem,
                        dim: numeric_value(b, p + 8, limit),
                    },
                ));
            }
        }
        LF_BITFIELD => {
            if let (Some(ty), Some(bit_size)) = (rd32(b, p), b.get(p + 4).copied()) {
                pending.push((index, DerivedKind::BitField { ty, bit_size }));
            }
        }
        _ => {}
    }
}

/// Synthesized names for the records collected by
/// `record_derived`, in index order. A name renders only when
/// every referenced index resolves (to a named record, an already
/// synthesized record, or a primitive simple type); writers emit
/// references to earlier indices only, so one pass normally
/// suffices, but resolution iterates (bounded) for out-of-order
/// input. Records already carrying a name (named arrays) are not
/// duplicated.
fn synthesize_derived(
    types: &[(u32, String)],
    mut pending: Vec<(u32, DerivedKind)>,
    arglists: &std::collections::HashMap<u32, Vec<u32>>,
) -> Vec<(u32, String)> {
    let mut names: std::collections::HashMap<u32, String> = types.iter().cloned().collect();
    let mut derived = Vec::new();
    for _ in 0..64 {
        if pending.is_empty() {
            break;
        }
        let mut progress = false;
        let mut remaining = Vec::new();
        for (index, kind) in std::mem::take(&mut pending) {
            if names.contains_key(&index) {
                continue;
            }
            match render_derived(&kind, &names, arglists) {
                Some(name) if plausible_type_name(&name) => {
                    names.insert(index, name.clone());
                    derived.push((index, name));
                    progress = true;
                }
                _ => remaining.push((index, kind)),
            }
        }
        pending = remaining;
        if !progress {
            break;
        }
    }
    derived.sort_by_key(|(index, _)| *index);
    derived
}

fn render_derived(
    kind: &DerivedKind,
    names: &std::collections::HashMap<u32, String>,
    arglists: &std::collections::HashMap<u32, Vec<u32>>,
) -> Option<String> {
    match kind {
        DerivedKind::Pointer { utype, attr } => {
            let base = resolve_type_name(*utype, names)?;
            match (attr >> 5) & 7 {
                0 => {
                    let mut name = format!("{base}*");
                    if attr & (1 << 10) != 0 {
                        name.push_str(" const");
                    }
                    if attr & (1 << 9) != 0 {
                        name.push_str(" volatile");
                    }
                    Some(name)
                }
                1 => Some(format!("{base}&")),
                4 => Some(format!("{base}&&")),
                // Pointer-to-member modes name the containing
                // class too; not rendered here.
                _ => None,
            }
        }
        DerivedKind::Modifier { ty, attr } => {
            let base = resolve_type_name(*ty, names)?;
            let mut name = String::new();
            if attr & 1 != 0 {
                name.push_str("const ");
            }
            if attr & 2 != 0 {
                name.push_str("volatile ");
            }
            if attr & 4 != 0 {
                name.push_str("unaligned ");
            }
            name.push_str(&base);
            Some(name)
        }
        DerivedKind::Procedure {
            rv,
            call_conv,
            param_count,
            arglist,
        } => procedure_name(
            *rv,
            *call_conv,
            *param_count,
            *arglist,
            None,
            names,
            arglists,
        ),
        DerivedKind::MFunction {
            rv,
            class,
            call_conv,
            param_count,
            arglist,
        } => procedure_name(
            *rv,
            *call_conv,
            *param_count,
            *arglist,
            Some(*class),
            names,
            arglists,
        ),
        DerivedKind::Array { elem, dim } => {
            let base = resolve_type_name(*elem, names)?;
            Some(match dim {
                // `dim` is the LF_ARRAY length numeric; writers
                // store byte sizes there, often not element counts.
                Some(dim) => format!("{base}[{dim}]"),
                None => format!("{base}[]"),
            })
        }
        DerivedKind::BitField { ty, bit_size } => {
            let base = resolve_type_name(*ty, names)?;
            Some(format!("{base}:{bit_size}"))
        }
    }
}

fn procedure_name(
    rv: u32,
    call_conv: u8,
    param_count: u16,
    arglist: u32,
    class: Option<u32>,
    names: &std::collections::HashMap<u32, String>,
    arglists: &std::collections::HashMap<u32, Vec<u32>>,
) -> Option<String> {
    let rv_name = resolve_type_name(rv, names)?;
    let args = if param_count == 0 {
        String::new()
    } else {
        // Render the arg list as stored; a count mismatch with
        // `param_count` does not discard resolvable parameters.
        let params = arglists.get(&arglist)?;
        let mut parts = Vec::with_capacity(params.len());
        for &param in params {
            parts.push(resolve_type_name(param, names)?);
        }
        parts.join(", ")
    };
    let cc = match call_conv {
        2 => "__pascal ",
        4 => "__fastcall ",
        7 => "__stdcall ",
        11 => "__thiscall ",
        _ => "",
    };
    let mut name = String::new();
    if let Some(class) = class {
        name.push_str(&resolve_type_name(class, names)?);
        name.push_str("::");
    }
    name.push_str(&rv_name);
    name.push(' ');
    name.push_str(cc);
    name.push('(');
    name.push_str(&args);
    name.push(')');
    Some(name)
}

fn resolve_type_name(index: u32, names: &std::collections::HashMap<u32, String>) -> Option<String> {
    names
        .get(&index)
        .cloned()
        .or_else(|| primitive_type_name(index))
}

/// Primitive ("simple") type indices below 0x1000: kind in the low
/// byte, pointer mode in bits 8-10 (any nonzero mode renders one
/// `*`). Kinds follow LLVM's `SimpleTypeKind` table; kinds outside
/// it (floats, `_128` spellings, ...) do not resolve.
fn primitive_type_name(index: u32) -> Option<String> {
    if index >= 0x1000 {
        return None;
    }
    let base = match index & 0xff {
        0x00 | 0x03 => "void",
        0x08 => "HRESULT",
        0x10 | 0x68 => "signed char",
        0x20 | 0x69 => "unsigned char",
        0x70 => "char",
        0x71 => "wchar_t",
        0x7a => "char16_t",
        0x7b => "char32_t",
        0x7c => "char8_t",
        0x11 | 0x72 => "short",
        0x21 | 0x73 => "unsigned short",
        0x12 => "long",
        0x22 => "unsigned long",
        0x13 | 0x76 => "long long",
        0x23 | 0x77 => "unsigned long long",
        0x14 | 0x78 => "__int128",
        0x24 | 0x79 => "unsigned __int128",
        0x30 | 0x31 | 0x32 | 0x33 => "bool",
        0x40 | 0x45 | 0x46 => "float",
        0x41 => "double",
        0x42 => "long double",
        0x43 => "__float128",
        0x50 => "float _Complex",
        0x51 => "double _Complex",
        0x52 => "long double _Complex",
        0x53 => "__float128 _Complex",
        0x74 => "int",
        0x75 => "unsigned int",
        _ => return None,
    };
    Some(if index & 0x700 != 0 {
        format!("{base}*")
    } else {
        base.to_string()
    })
}

fn primitive_type_size(index: u32) -> Option<usize> {
    if index >= 0x1000 {
        return None;
    }
    let pointer_mode = (index >> 8) & 7;
    if pointer_mode != 0 {
        return Some(match pointer_mode {
            1 => 2,
            2 | 3 | 4 => 4,
            5 => 6,
            6 => 8,
            7 => 16,
            _ => return None,
        });
    }
    match index & 0xff {
        0x00 | 0x03 => Some(0),
        0x08 => Some(4),
        0x10 | 0x20 | 0x30 | 0x68 | 0x69 | 0x70 | 0x7c => Some(1),
        0x11 | 0x21 | 0x31 | 0x46 | 0x71 | 0x72 | 0x73 | 0x7a => Some(2),
        0x12 | 0x22 | 0x32 | 0x40 | 0x45 | 0x74 | 0x75 => Some(4),
        0x13 | 0x23 | 0x33 | 0x41 | 0x42 | 0x50 | 0x76 | 0x77 => Some(8),
        0x14 | 0x24 | 0x43 | 0x51 | 0x52 | 0x53 | 0x78 | 0x79 => Some(16),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct RawAggregate {
    name: String,
    field: u32,
    size: u64,
}

#[derive(Clone, Debug)]
struct RawField {
    type_index: u32,
    name: String,
    offset: usize,
    bit_size: Option<u8>,
}

fn parse_aggregate_record(body: &[u8], kind: u16) -> Option<RawAggregate> {
    let (field, size_off) = match kind {
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE => {
            let _count = rd16(body, 0)?;
            let _property = rd16(body, 2)?;
            let field = rd32(body, 4)?;
            let _derived = rd32(body, 8)?;
            let _vshape = rd32(body, 12)?;
            (field, 16usize)
        }
        LF_CLASS2 | LF_STRUCTURE2 | LF_INTERFACE2 => {
            let _property = rd32(body, 0)?;
            let field = rd32(body, 4)?;
            let _derived = rd32(body, 8)?;
            let _vshape = rd32(body, 12)?;
            let (_count, after_count) = numeric_signed_at(body, 16, body.len())?;
            (field, after_count)
        }
        LF_UNION => {
            let _count = rd16(body, 0)?;
            let _property = rd16(body, 2)?;
            let field = rd32(body, 4)?;
            (field, 8usize)
        }
        LF_UNION2 => {
            let _property = rd32(body, 0)?;
            let field = rd32(body, 4)?;
            let (_count, after_count) = numeric_signed_at(body, 8, body.len())?;
            (field, after_count)
        }
        _ => return None,
    };
    let (size, name_at) = numeric_signed_at(body, size_off, body.len())?;
    if size < 0 {
        return None;
    }
    let (name, _) = cstr_at(body, name_at, body.len())?;
    Some(RawAggregate {
        name,
        field,
        size: size as u64,
    })
}

fn parse_enum_record(body: &[u8]) -> Option<(String, u32, u32)> {
    let _count = rd16(body, 0)?;
    let _property = rd16(body, 2)?;
    let underlying = rd32(body, 4)?;
    let field = rd32(body, 8)?;
    let (name, _) = cstr_at(body, 12, body.len())?;
    Some((name, underlying, field))
}

fn parse_array_record(body: &[u8], kind: u16) -> Option<(String, u64)> {
    let _elem = rd32(body, 0)?;
    let _index = rd32(body, 4)?;
    let size_at = if kind == LF_STRIDED_ARRAY {
        let _stride = rd32(body, 8)?;
        12usize
    } else {
        8usize
    };
    let (size, next) = numeric_signed_at(body, size_at, body.len())?;
    if size < 0 {
        return None;
    }
    let (name, _) = cstr_any_at(body, next, body.len())?;
    Some((name, size as u64))
}

fn parse_alias_record(body: &[u8]) -> Option<(u32, String)> {
    let target = rd32(body, 0)?;
    let (name, _) = cstr_at(body, 4, body.len())?;
    Some((target, name))
}

fn cstr_any_at(b: &[u8], off: usize, limit: usize) -> Option<(String, usize)> {
    let s = b.get(off..limit.min(b.len()))?;
    let end = s.iter().position(|&x| x == 0)?;
    let name = String::from_utf8_lossy(&s[..end]).into_owned();
    if name.len() > MAX_TYPE_NAME_LEN || name.chars().any(|c| c.is_control()) {
        return None;
    }
    Some((name, off + end + 1))
}

fn numeric_signed_at(b: &[u8], off: usize, limit: usize) -> Option<(i64, usize)> {
    if off >= limit || limit > b.len() {
        return None;
    }
    let kind = rd16(b, off)?;
    if kind < 0x8000 {
        return (off + 2 <= limit).then_some((i64::from(kind), off + 2));
    }
    let next = numeric_next(b, off, limit)?;
    let raw = b.get(off + 2..next)?;
    let value = match kind {
        0x8000 => i64::from(raw[0] as i8),
        0x8001 => i64::from(i16::from_le_bytes(raw.try_into().ok()?)),
        0x8002 => i64::from(u16::from_le_bytes(raw.try_into().ok()?)),
        0x8003 => i64::from(i32::from_le_bytes(raw.try_into().ok()?)),
        0x8004 => i64::from(u32::from_le_bytes(raw.try_into().ok()?)),
        0x8009 => i64::from_le_bytes(raw.try_into().ok()?),
        0x800a => i64::try_from(u64::from_le_bytes(raw.try_into().ok()?)).ok()?,
        _ => return None,
    };
    Some((value, next))
}

fn pointer_size(attrs: u32) -> usize {
    let explicit = ((attrs >> 13) & 0xff) as usize;
    if explicit != 0 {
        return explicit;
    }
    match attrs & 0x1f {
        0 => 2,
        1 | 2 => 4,
        3..=9 => 4,
        10 => 4,
        11 => 6,
        12 => 8,
        _ => 8,
    }
}

fn type_size_of(
    index: u32,
    raw: &std::collections::HashMap<u32, (u16, &[u8])>,
    memo: &mut std::collections::HashMap<u32, Option<usize>>,
    visiting: &mut std::collections::HashSet<u32>,
) -> Option<usize> {
    if index < 0x1000 {
        return primitive_type_size(index);
    }
    if let Some(size) = memo.get(&index) {
        return *size;
    }
    if !visiting.insert(index) {
        return None;
    }
    let result =
        match raw.get(&index) {
            Some(&(kind, body)) => match kind {
                LF_CLASS | LF_STRUCTURE | LF_INTERFACE | LF_CLASS2 | LF_STRUCTURE2
                | LF_INTERFACE2 | LF_UNION | LF_UNION2 => parse_aggregate_record(body, kind)
                    .map(|a| a.size.min(usize::MAX as u64) as usize),
                LF_ENUM => parse_enum_record(body)
                    .and_then(|(_, underlying, _)| type_size_of(underlying, raw, memo, visiting)),
                LF_ALIAS => parse_alias_record(body)
                    .and_then(|(target, _)| type_size_of(target, raw, memo, visiting)),
                LF_ARRAY | LF_STRIDED_ARRAY => parse_array_record(body, kind)
                    .map(|(_, size)| size.min(usize::MAX as u64) as usize),
                LF_POINTER => rd32(body, 4).map(pointer_size),
                LF_MODIFIER => {
                    rd32(body, 0).and_then(|target| type_size_of(target, raw, memo, visiting))
                }
                LF_BITFIELD => {
                    rd32(body, 0).and_then(|target| type_size_of(target, raw, memo, visiting))
                }
                _ => None,
            },
            None => None,
        };
    visiting.remove(&index);
    memo.insert(index, result);
    result
}

fn type_ref_name(
    index: u32,
    names: &std::collections::HashMap<u32, String>,
    raw: &std::collections::HashMap<u32, (u16, &[u8])>,
    visiting: &mut std::collections::HashSet<u32>,
) -> String {
    if index < 0x1000 {
        return primitive_type_name(index).unwrap_or_default();
    }
    if let Some(name) = names.get(&index) {
        return name.clone();
    }
    if !visiting.insert(index) {
        return String::new();
    }
    let rendered = match raw.get(&index) {
        Some(&(LF_POINTER, body)) => {
            let base = rd32(body, 0)
                .map(|utype| type_ref_name(utype, names, raw, visiting))
                .unwrap_or_default();
            rd32(body, 4).and_then(|attr| match (attr >> 5) & 7 {
                0 => {
                    let mut name = format!("{base}*");
                    if attr & (1 << 10) != 0 {
                        name.push_str(" const");
                    }
                    if attr & (1 << 9) != 0 {
                        name.push_str(" volatile");
                    }
                    Some(name)
                }
                1 => Some(format!("{base}&")),
                2 | 3 => {
                    let class = rd32(body, 8)
                        .map(|c| type_ref_name(c, names, raw, visiting))
                        .unwrap_or_default();
                    Some(format!("{base} {class}::*"))
                }
                4 => Some(format!("{base}&&")),
                _ => None,
            })
        }
        Some(&(LF_MODIFIER, body)) => {
            let base = rd32(body, 0)
                .map(|target| type_ref_name(target, names, raw, visiting))
                .unwrap_or_default();
            let attr = rd16(body, 4).unwrap_or(0);
            let mut name = String::new();
            if attr & 1 != 0 {
                name.push_str("const ");
            }
            if attr & 2 != 0 {
                name.push_str("volatile ");
            }
            if attr & 4 != 0 {
                name.push_str("unaligned ");
            }
            name.push_str(&base);
            Some(name)
        }
        Some(&(LF_ARRAY, body)) => {
            let base = rd32(body, 0)
                .map(|elem| type_ref_name(elem, names, raw, visiting))
                .unwrap_or_default();
            let dim = numeric_signed_at(body, 8, body.len())
                .filter(|(v, _)| *v >= 0)
                .map(|(v, _)| v as u64);
            Some(match dim {
                Some(dim) => format!("{base}[{dim}]"),
                None => format!("{base}[]"),
            })
        }
        Some(&(LF_BITFIELD, body)) => {
            let base = rd32(body, 0)
                .map(|target| type_ref_name(target, names, raw, visiting))
                .unwrap_or_default();
            let bits = body.get(4).copied().unwrap_or(0);
            Some(format!("{base}:{bits}"))
        }
        Some(&(LF_ALIAS, body)) => {
            rd32(body, 0).map(|target| type_ref_name(target, names, raw, visiting))
        }
        Some(&(kind, body))
            if matches!(
                kind,
                LF_CLASS
                    | LF_STRUCTURE
                    | LF_UNION
                    | LF_INTERFACE
                    | LF_CLASS2
                    | LF_STRUCTURE2
                    | LF_UNION2
                    | LF_INTERFACE2
            ) =>
        {
            parse_aggregate_record(body, kind).map(|a| a.name)
        }
        Some(&(LF_ENUM, body)) => parse_enum_record(body).map(|(name, _, _)| name),
        _ => None,
    }
    .unwrap_or_default();
    visiting.remove(&index);
    rendered
}

fn scan_fieldlist_body(
    b: &[u8],
    raw: &std::collections::HashMap<u32, (u16, &[u8])>,
    fields: &mut Vec<RawField>,
    enumerators: &mut Vec<(String, i64)>,
    scanned: &mut usize,
) -> Option<u32> {
    let mut cursor = 0usize;
    while cursor < b.len() && *scanned < MAX_FIELDLIST_MEMBERS {
        if b[cursor] >= 0xf0 {
            let count = (b[cursor] & 0x0f) as usize;
            cursor = cursor
                .saturating_add(if count == 0 { 1 } else { count })
                .min(b.len());
            continue;
        }
        if cursor + 2 > b.len() {
            break;
        }
        let Some(kind) = rd16(b, cursor) else {
            break;
        };
        *scanned += 1;
        match kind {
            LF_MEMBER => {
                let Some(ty) = rd32(b, cursor + 4) else {
                    break;
                };
                let Some((offset, next)) = numeric_signed_at(b, cursor + 8, b.len()) else {
                    break;
                };
                let Some((name, after)) = cstr_any_at(b, next, b.len()) else {
                    break;
                };
                let mut field_type = ty;
                let mut bit_size = None;
                if let Some(&(LF_BITFIELD, bitfield)) = raw.get(&ty)
                    && let (Some(underlying), Some(&bits)) = (rd32(bitfield, 0), bitfield.get(4))
                {
                    field_type = underlying;
                    bit_size = Some(bits);
                }
                fields.push(RawField {
                    type_index: field_type,
                    name,
                    offset: offset.max(0) as usize,
                    bit_size,
                });
                cursor = after;
            }
            LF_ENUMERATE => {
                let Some((value, next)) = numeric_signed_at(b, cursor + 4, b.len()) else {
                    break;
                };
                let Some((name, after)) = cstr_any_at(b, next, b.len()) else {
                    break;
                };
                if !name.is_empty() {
                    enumerators.push((name, value));
                }
                cursor = after;
            }
            LF_INDEX => {
                let Some(continuation) = rd32(b, cursor + 4) else {
                    break;
                };
                return Some(continuation);
            }
            LF_STMEMBER | LF_NESTTYPE | LF_NESTTYPEEX | LF_FRIENDFCN | LF_FRIENDCLS
            | LF_MEMBERMODIFY | LF_METHOD => {
                let Some((_, after)) = cstr_any_at(b, cursor + 8, b.len()) else {
                    break;
                };
                cursor = after;
            }
            LF_BCLASS | LF_BINTERFACE => {
                let Some((_, next)) = numeric_signed_at(b, cursor + 8, b.len()) else {
                    break;
                };
                cursor = next;
            }
            LF_VBCLASS | LF_IVBCLASS => {
                let Some((_, mid)) = numeric_signed_at(b, cursor + 12, b.len()) else {
                    break;
                };
                let Some((_, next)) = numeric_signed_at(b, mid, b.len()) else {
                    break;
                };
                cursor = next;
            }
            LF_VFUNCTAB => {
                if cursor + 8 > b.len() {
                    break;
                }
                cursor += 8;
            }
            LF_VFUNCOFF => {
                if cursor + 12 > b.len() {
                    break;
                }
                cursor += 12;
            }
            LF_ONEMETHOD => {
                let Some(attr) = rd16(b, cursor + 2) else {
                    break;
                };
                let name_at = cursor
                    + 8
                    + if matches!((attr >> 2) & 7, 4 | 6) {
                        4
                    } else {
                        0
                    };
                let Some((_, after)) = cstr_any_at(b, name_at, b.len()) else {
                    break;
                };
                cursor = after;
            }
            _ => break,
        }
    }
    None
}

fn parse_fieldlist_by_index(
    raw: &std::collections::HashMap<u32, (u16, &[u8])>,
    start: u32,
    fields: &mut Vec<RawField>,
    enumerators: &mut Vec<(String, i64)>,
) {
    let mut pending = Some(start);
    let mut seen = std::collections::HashSet::new();
    let mut scanned = 0usize;
    while let Some(index) = pending.take() {
        if index == 0 || !seen.insert(index) {
            break;
        }
        let Some(&(kind, body)) = raw.get(&index) else {
            break;
        };
        if kind != LF_FIELDLIST {
            break;
        }
        pending = scan_fieldlist_body(body, raw, fields, enumerators, &mut scanned);
    }
}

fn merge_type(existing: &mut PdbType, candidate: PdbType) {
    let mut upgraded = false;
    if existing.size == 0 && candidate.size != 0 {
        existing.size = candidate.size;
        upgraded = true;
    }
    if existing.fields.is_empty() && !candidate.fields.is_empty() {
        existing.fields = candidate.fields;
        upgraded = true;
    }
    if existing.enumerators.is_empty() && !candidate.enumerators.is_empty() {
        existing.enumerators = candidate.enumerators;
        upgraded = true;
    }
    if upgraded && candidate.index != 0 {
        existing.index = candidate.index;
    }
}

fn reconstruct_types(
    b: &[u8],
    raw_records: &[(u32, u16, usize, usize)],
    types: &[(u32, String)],
    derived: &[(u32, String)],
) -> Vec<PdbType> {
    let mut raw_by_index: std::collections::HashMap<u32, (u16, &[u8])> =
        std::collections::HashMap::new();
    for &(index, kind, start, end) in raw_records {
        if let Some(body) = b.get(start..end) {
            raw_by_index.entry(index).or_insert((kind, body));
        }
    }
    let mut names: std::collections::HashMap<u32, String> = types
        .iter()
        .filter(|(index, _)| *index < 0x8000_0000)
        .cloned()
        .collect();
    for (index, name) in derived {
        names.entry(*index).or_insert_with(|| name.clone());
    }
    let mut layouts: Vec<PdbType> = Vec::new();
    let mut layout_by_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut size_memo: std::collections::HashMap<u32, Option<usize>> =
        std::collections::HashMap::new();
    let mut alias_targets: Vec<(String, Option<String>)> = Vec::new();
    for &(index, kind, start, end) in raw_records {
        let Some(body) = b.get(start..end) else {
            continue;
        };
        let candidate = match kind {
            LF_CLASS | LF_STRUCTURE | LF_INTERFACE | LF_CLASS2 | LF_STRUCTURE2 | LF_INTERFACE2
            | LF_UNION | LF_UNION2 => {
                let Some(aggregate) = parse_aggregate_record(body, kind) else {
                    continue;
                };
                let mut fields = Vec::new();
                if aggregate.field != 0 {
                    let mut raw_fields = Vec::new();
                    let mut ignored_enumerators = Vec::new();
                    parse_fieldlist_by_index(
                        &raw_by_index,
                        aggregate.field,
                        &mut raw_fields,
                        &mut ignored_enumerators,
                    );
                    for field in raw_fields {
                        if field.name.is_empty() {
                            continue;
                        }
                        let mut field_name = field.name;
                        if let Some(bits) = field.bit_size {
                            field_name.push_str(&format!(":{bits}"));
                        }
                        let field_type = type_ref_name(
                            field.type_index,
                            &names,
                            &raw_by_index,
                            &mut std::collections::HashSet::new(),
                        );
                        fields.push((field_type, field_name, field.offset));
                    }
                }
                Some(PdbType {
                    index,
                    name: aggregate.name,
                    size: aggregate.size.min(usize::MAX as u64) as usize,
                    fields,
                    enumerators: Vec::new(),
                })
            }
            LF_ENUM => {
                let Some((name, underlying, field)) = parse_enum_record(body) else {
                    continue;
                };
                let mut ignored_fields = Vec::new();
                let mut enumerators = Vec::new();
                if field != 0 {
                    parse_fieldlist_by_index(
                        &raw_by_index,
                        field,
                        &mut ignored_fields,
                        &mut enumerators,
                    );
                }
                let fields = enumerators
                    .iter()
                    .map(|(enumerator, _)| (name.clone(), enumerator.clone(), 0usize))
                    .collect();
                let size = type_size_of(
                    underlying,
                    &raw_by_index,
                    &mut size_memo,
                    &mut std::collections::HashSet::new(),
                )
                .unwrap_or(0);
                Some(PdbType {
                    index,
                    name,
                    size,
                    fields,
                    enumerators,
                })
            }
            LF_ALIAS => {
                let Some((target, name)) = parse_alias_record(body) else {
                    continue;
                };
                let size = type_size_of(
                    target,
                    &raw_by_index,
                    &mut size_memo,
                    &mut std::collections::HashSet::new(),
                )
                .unwrap_or(0);
                alias_targets.push((name.clone(), names.get(&target).cloned()));
                Some(PdbType {
                    index,
                    name,
                    size,
                    fields: Vec::new(),
                    enumerators: Vec::new(),
                })
            }
            LF_ARRAY | LF_STRIDED_ARRAY => {
                let Some((name, size)) = parse_array_record(body, kind) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                Some(PdbType {
                    index,
                    name,
                    size: size.min(usize::MAX as u64) as usize,
                    fields: Vec::new(),
                    enumerators: Vec::new(),
                })
            }
            _ => None,
        };
        let Some(candidate) = candidate else {
            continue;
        };
        if candidate.name.is_empty() {
            continue;
        }
        if let Some(&existing) = layout_by_name.get(&candidate.name) {
            merge_type(&mut layouts[existing], candidate);
        } else {
            layout_by_name.insert(candidate.name.clone(), layouts.len());
            layouts.push(candidate);
        }
    }
    for (alias, target) in alias_targets {
        let Some(target) = target else { continue };
        let Some(&target_index) = layout_by_name.get(&target) else {
            continue;
        };
        let target_layout = layouts[target_index].clone();
        let Some(&alias_index) = layout_by_name.get(&alias) else {
            continue;
        };
        let alias_layout = &mut layouts[alias_index];
        if alias_layout.size == 0 {
            alias_layout.size = target_layout.size;
        }
        if alias_layout.fields.is_empty() {
            alias_layout.fields = target_layout.fields;
        }
        if alias_layout.enumerators.is_empty() {
            alias_layout.enumerators = target_layout.enumerators;
        }
    }
    layouts
}

/// Value of an integer numeric leaf at `off`, for the integer
/// leaf kinds; `None` for real/complex leaves and overflow.
fn numeric_value(b: &[u8], off: usize, limit: usize) -> Option<u64> {
    let kind = rd16(b, off)?;
    if kind < 0x8000 {
        return (off + 2 <= limit).then_some(u64::from(kind));
    }
    let bytes = |n: usize| -> Option<&[u8]> {
        let end = off.checked_add(2 + n)?;
        (end <= limit).then(|| b.get(off + 2..end))?
    };
    let signed = |n: usize| -> Option<u64> {
        let raw = bytes(n)?;
        let v: i64 = match n {
            1 => i64::from(raw[0] as i8),
            2 => i64::from(i16::from_le_bytes(raw.try_into().ok()?)),
            4 => i64::from(i32::from_le_bytes(raw.try_into().ok()?)),
            8 => i64::from_le_bytes(raw.try_into().ok()?),
            _ => return None,
        };
        u64::try_from(v).ok()
    };
    let unsigned = |n: usize| -> Option<u64> {
        let raw = bytes(n)?;
        let v = match n {
            1 | 2 | 4 | 8 => u64::from_le_bytes({
                let mut buf = [0u8; 8];
                buf[..n].copy_from_slice(raw);
                buf
            }),
            _ => return None,
        };
        Some(v)
    };
    match kind {
        0x8000 => signed(1),
        0x8001 => signed(2),
        0x8002 => unsigned(2),
        0x8003 => signed(4),
        0x8004 => unsigned(4),
        0x8009 => signed(8),
        0x800a => unsigned(8),
        _ => None,
    }
}

/// Offset of the name field in a record body starting at `p`
/// (just past `RecordLen`/`RecordKind`), for the leaf kinds that
/// carry one; `None` for the unnamed kinds. Field layouts follow
/// LLVM's CodeView type records and `cvinfo.h` (`lfClass`,
/// `lfUnion`, `lfEnum`, `lfArray`, `lfAlias`, ...); the `*2`
/// class kinds store a 32-bit property and a numeric-leaf member
/// count instead of the 16-bit fields (LLVM `TypeRecordMapping`).
fn type_record_name_offset(b: &[u8], p: usize, limit: usize, kind: u16) -> Option<usize> {
    match kind {
        LF_CLASS | LF_STRUCTURE | LF_INTERFACE => numeric_next(b, p + 16, limit),
        LF_UNION => numeric_next(b, p + 8, limit),
        LF_ENUM => Some(p + 12),
        LF_CLASS2 | LF_STRUCTURE2 | LF_INTERFACE2 => {
            numeric_next(b, numeric_next(b, p + 16, limit)?, limit)
        }
        LF_UNION2 => numeric_next(b, numeric_next(b, p + 8, limit)?, limit),
        LF_ARRAY => numeric_next(b, p + 8, limit),
        LF_STRIDED_ARRAY => numeric_next(b, p + 12, limit),
        LF_ALIAS | LF_STRING_ID => Some(p + 4),
        LF_PRECOMP => Some(p + 12),
        LF_TYPESERVER2 => Some(p + 20),
        LF_MANAGED => Some(p),
        LF_FUNC_ID | LF_MFUNC_ID => Some(p + 8),
        LF_METHOD | LF_NESTTYPE => Some(p + 6),
        LF_VFTABLE => Some(p + 4),
        LF_ENUMERATE => numeric_next(b, p + 2, limit),
        _ => None,
    }
}

/// Offset just past a numeric leaf at `off` (`LF_NUMERIC` below
/// 0x8000 is the value itself in 2 bytes; the `LF_CHAR`.. kinds
/// carry 1/2/4/6/8/10/16-byte payloads). Unsupported kinds yield
/// `None`, so the containing record's name is skipped.
fn numeric_next(b: &[u8], off: usize, limit: usize) -> Option<usize> {
    let kind = rd16(b, off)?;
    if kind < 0x8000 {
        return (off + 2 <= limit).then_some(off + 2);
    }
    let payload = match kind {
        0x8000 => 1,
        0x8001 | 0x8002 => 2,
        0x8003 | 0x8004 | 0x8005 | 0x800c => 4,
        0x800b => 6,
        0x8006 | 0x8009 | 0x800a | 0x800d => 8,
        0x8007 | 0x800e => 10,
        0x8008 | 0x800f | 0x8017 | 0x8018 => 16,
        _ => return None,
    };
    let end = off.checked_add(2 + payload)?;
    (end <= limit).then_some(end)
}

/// NUL-terminated name at `off` within `limit`, with the offset
/// just past the terminator. Unlike `read_cstr` a missing
/// terminator is a failure: record padding after the name must
/// not be mistaken for name bytes.
fn cstr_at(b: &[u8], off: usize, limit: usize) -> Option<(String, usize)> {
    let s = b.get(off..limit.min(b.len()))?;
    let end = s.iter().position(|&x| x == 0)?;
    let name = String::from_utf8_lossy(&s[..end]).into_owned();
    plausible_type_name(&name).then_some((name, off + end + 1))
}

fn plausible_type_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TYPE_NAME_LEN && s.chars().all(|c| !c.is_control())
}

/// Names inside one `LF_FIELDLIST` body. Member records have no
/// length of their own; the widths used here follow LLVM's
/// CodeView member layouts: `LF_ENUMERATE` (attr, numeric value,
/// name) into `enumerators`; `LF_MEMBER` (attr, type index,
/// numeric offset, name), `LF_STMEMBER`, `LF_NESTTYPE` and
/// `LF_FRIENDFCN`/`LF_FRIENDCLS` (attr/padding, type index, name),
/// `LF_ONEMETHOD` (attr, type index, optional vtable offset for
/// introducing-virtual methods, name) and `LF_METHOD` (overload
/// count, method-list index, name) into `members`; `LF_BCLASS`/
/// `LF_BINTERFACE` (attr, type index, numeric offset),
/// `LF_VBCLASS`/`LF_IVBCLASS` (attr, two type indices, two
/// numerics), `LF_VFUNCTAB` (padding, type index), `LF_VFUNCOFF`
/// (padding, type index, u32 offset) and `LF_INDEX` (padding,
/// continuation type index) carry no name and are skipped so the
/// walk continues past them. The first member of any other kind
/// ends the scan of this field list, because its width cannot be
/// known here. `LF_PADn` bytes between members are skipped.
fn collect_enumerators(
    b: &[u8],
    start: usize,
    limit: usize,
    enumerators: &mut Vec<String>,
    members: &mut Vec<String>,
    members_seen: &mut usize,
) {
    const LF_MEMBER: u16 = 0x150d;
    const LF_STMEMBER: u16 = 0x150e;
    const LF_BCLASS: u16 = 0x1400;
    const LF_BINTERFACE: u16 = 0x151a;
    const LF_VBCLASS: u16 = 0x1401;
    const LF_IVBCLASS: u16 = 0x1402;
    const LF_INDEX: u16 = 0x1404;
    const LF_VFUNCTAB: u16 = 0x1409;
    const LF_VFUNCOFF: u16 = 0x140c;
    const LF_FRIENDFCN: u16 = 0x150c;
    const LF_FRIENDCLS: u16 = 0x140a;
    const LF_ONEMETHOD: u16 = 0x1511;
    let mut cursor = start;
    while cursor < limit && *members_seen < MAX_FIELDLIST_MEMBERS {
        if b[cursor] >= 0xf0 {
            let count = (b[cursor] & 0x0f) as usize;
            cursor = cursor
                .saturating_add(if count == 0 { 1 } else { count })
                .min(limit);
            continue;
        }
        if cursor + 2 > limit {
            break;
        }
        let Some(kind) = rd16(b, cursor) else { break };
        *members_seen += 1;
        // Name offset for the named kinds; nameless kinds advance
        // past their numeric fields instead.
        // Offsets are from the kind word: attr(2) [+ type index(4)]
        // precede the numeric/name field.
        let name_at = match kind {
            LF_ENUMERATE => numeric_next(b, cursor + 4, limit),
            LF_MEMBER => numeric_next(b, cursor + 8, limit),
            LF_STMEMBER | LF_NESTTYPE | LF_NESTTYPEEX | LF_MEMBERMODIFY | LF_FRIENDFCN
            | LF_FRIENDCLS => Some(cursor + 8),
            // Overloaded-method group: count(2) + list index(4).
            LF_METHOD => Some(cursor + 8),
            // Attr bits 2-4 are the method kind; introducing
            // virtuals (4, 6) carry a vtable offset before the name.
            LF_ONEMETHOD => rd16(b, cursor + 2).map(|attr| {
                cursor
                    + 8
                    + if matches!((attr >> 2) & 7, 4 | 6) {
                        4
                    } else {
                        0
                    }
            }),
            // Padding(2) + type index(4); no name. `LF_INDEX`
            // normally ends the list (the continuation is walked
            // as its own field-list record), but advancing past a
            // mid-list index is width-correct either way.
            LF_INDEX | LF_VFUNCTAB => {
                if cursor + 8 <= limit {
                    cursor += 8;
                    continue;
                }
                break;
            }
            // Same, plus a plain u32 offset.
            LF_VFUNCOFF => {
                if cursor + 12 <= limit {
                    cursor += 12;
                    continue;
                }
                break;
            }
            LF_BCLASS | LF_BINTERFACE => match numeric_next(b, cursor + 8, limit) {
                Some(next) => {
                    cursor = next;
                    continue;
                }
                None => break,
            },
            LF_VBCLASS | LF_IVBCLASS => {
                // attr(2) + two type indices(8) precede the numerics.
                let Some(mid) = numeric_next(b, cursor + 12, limit) else {
                    break;
                };
                match numeric_next(b, mid, limit) {
                    Some(next) => {
                        cursor = next;
                        continue;
                    }
                    None => break,
                }
            }
            _ => break,
        };
        let Some(name_at) = name_at else { break };
        let Some((name, next)) = cstr_at(b, name_at, limit) else {
            break;
        };
        let out = if kind == LF_ENUMERATE {
            &mut *enumerators
        } else {
            &mut *members
        };
        if out.len() < MAX_TYPE_NAMES {
            out.push(name);
        }
        if next <= cursor {
            break;
        }
        cursor = next;
    }
}

/// Merge a parsed PDB's reconstructed types into `db.local_types`
/// (with sizes and fields; existing size-0/fieldless entries are
/// upgraded like the DWARF apply path) and enum values into
/// `db.enumerators`, returning a `[PDB]` summary message for the
/// caller's `load_messages`, mirroring `apply_line_info`. Named
/// records without a reconstructed layout (e.g. GSI `S_UDT` entries
/// referencing an unnamed derived record) still contribute names with
/// size 0 and no fields. IPI string IDs (high-bit indices) are not
/// types and are skipped. No message when there are no types.
pub fn apply_types(db: &mut crate::model::Database, info: &PdbInfo) -> Vec<String> {
    let mut msgs = Vec::new();
    if info.types.is_empty() {
        return msgs;
    }
    let mut by_index: std::collections::HashMap<u32, &PdbType> = std::collections::HashMap::new();
    let mut by_name: std::collections::HashMap<&str, &PdbType> = std::collections::HashMap::new();
    for layout in &info.type_layouts {
        by_index.entry(layout.index).or_insert(layout);
        by_name.entry(layout.name.as_str()).or_insert(layout);
    }
    let mut have: std::collections::HashSet<String> =
        db.local_types.iter().map(|t| t.name.clone()).collect();
    let mut added = 0usize;
    let mut listed: Vec<&str> = Vec::new();
    for (index, name) in &info.types {
        if *index >= 0x8000_0000 {
            continue;
        }
        if listed.len() < 20 {
            listed.push(name);
        }
        let layout = by_index
            .get(index)
            .filter(|layout| layout.name == *name)
            .copied()
            .or_else(|| by_name.get(name.as_str()).copied());
        let size = layout.map_or(0, |layout| layout.size);
        let fields = layout.map_or_else(Vec::new, |layout| layout.fields.clone());
        if have.insert(name.clone()) {
            db.local_types.push(crate::model::LocalType {
                name: name.clone(),
                size,
                fields,
            });
            added += 1;
            continue;
        }
        if let Some(existing) = db.local_types.iter_mut().find(|t| t.name == *name) {
            if existing.size == 0 && size != 0 {
                existing.size = size;
            }
            if existing.fields.is_empty() && !fields.is_empty() {
                existing.fields = fields;
            }
        }
    }
    for layout in &info.type_layouts {
        for (name, value) in &layout.enumerators {
            if !db.enumerators.iter().any(|(n, _)| n == name) {
                db.enumerators.push((name.clone(), *value));
            }
        }
    }
    let mut summary = format!("[PDB] {} type name(s) ({} added)", info.types.len(), added);
    if !listed.is_empty() {
        summary.push_str(": ");
        summary.push_str(&listed.join(", "));
        if info.types.len() > listed.len() {
            summary.push_str(", …");
        }
    }
    msgs.push(summary);
    msgs
}

/// Merge a parsed PDB's line-info rows into `db.line_info` and return
/// a `[PDB]` summary message (line-row and source-file counts, with a
/// bounded file list) for the caller's `load_messages`, mirroring
/// `symbols::apply_pdb_file`. No message when there is nothing to add.
pub fn apply_line_info(db: &mut crate::model::Database, info: &PdbInfo) -> Vec<String> {
    let mut msgs = Vec::new();
    if info.line_info.is_empty() && info.source_files.is_empty() {
        return msgs;
    }
    db.line_info
        .extend(info.line_info.iter().map(|(a, t)| (*a, t.clone())));
    let listed: Vec<&str> = info
        .source_files
        .iter()
        .take(20)
        .map(String::as_str)
        .collect();
    let mut summary = format!(
        "[PDB] {} line row(s), {} source file(s)",
        info.line_info.len(),
        info.source_files.len()
    );
    if !listed.is_empty() {
        summary.push_str(": ");
        summary.push_str(&listed.join(", "));
        if info.source_files.len() > listed.len() {
            summary.push_str(", …");
        }
    }
    msgs.push(summary);
    msgs
}

/// Recover `address -> file:line` rows and source files from one module
/// stream's C13 line-data substream (at `sym_size + c11_size`, length
/// `c13_size`, per its ModInfo record). Subsections may appear in any
/// order, so FILE_CHECKSUMS is collected in a first pass before LINES
/// blocks resolve their `file_offset` through it (microsoft-pdb
/// `cvinfo.h`: `CV_DebugSLinesHeader_t`,
/// `CV_DebugSLinesFileBlockHeader_t`, `CV_Line_t`). A structurally
/// malformed subsection discards this module's rows; other modules and
/// the publics are unaffected. Column records (when present) are
/// bounds-checked but not emitted: the row map has no column field.
fn parse_module_c13_lines(
    mod_stream: &[u8],
    names: Option<&[u8]>,
    sym_size: u32,
    c11_size: u32,
    c13_size: u32,
    line_info: &mut std::collections::HashMap<u64, String>,
    source_files: &mut Vec<String>,
) {
    let Some(start) = (sym_size as usize).checked_add(c11_size as usize) else {
        return;
    };
    let Some(end) = start.checked_add(c13_size as usize) else {
        return;
    };
    let Some(c13) = mod_stream.get(start..end) else {
        return;
    };
    let mut checksums: Option<&[u8]> = None;
    let mut string_table: Option<&[u8]> = None;
    let mut lines_subsections: Vec<&[u8]> = Vec::new();
    let mut cursor = 0usize;
    while cursor + 8 <= c13.len() {
        let kind = rd32(c13, cursor).unwrap_or(0);
        let size = rd32(c13, cursor + 4).unwrap_or(0) as usize;
        let Some(data_end) = cursor
            .checked_add(8)
            .and_then(|data_start| data_start.checked_add(size))
        else {
            return;
        };
        let Some(data) = c13.get(cursor + 8..data_end) else {
            return;
        };
        if kind & SUBSECTION_IGNORE == 0 {
            match kind {
                DEBUG_S_FILE_CHECKSUMS => checksums = Some(data),
                DEBUG_S_STRING_TABLE => string_table = Some(data),
                DEBUG_S_LINES => lines_subsections.push(data),
                _ => {}
            }
        }
        let next = (data_end + 3) & !3;
        if next <= cursor {
            break;
        }
        cursor = next;
    }
    if lines_subsections.is_empty() {
        return;
    }
    let Some(checksums) = checksums else {
        return;
    };
    // File-checksum records: name index (u32), checksum size/kind
    // (u8 each), checksum bytes, padded to a multiple of 4. LINES
    // blocks point at a record by its byte offset in this table.
    let resolve_name = |name_index: u32| -> Option<String> {
        if let Some(s) = names_string(names, name_index) {
            return Some(s);
        }
        let table = string_table?;
        let s = read_cstr(table, name_index as usize, table.len());
        (!s.is_empty()).then_some(s)
    };
    let mut file_by_offset: std::collections::HashMap<u32, String> =
        std::collections::HashMap::new();
    let mut module_files: Vec<String> = Vec::new();
    let mut off = 0usize;
    while off + 6 <= checksums.len() {
        let name_index = rd32(checksums, off).unwrap_or(0);
        let checksum_len = checksums[off + 4] as usize;
        let Some(rec_end) = off.checked_add(6 + checksum_len) else {
            return;
        };
        if rec_end > checksums.len() {
            return;
        }
        if let Some(file) = resolve_name(name_index) {
            file_by_offset.insert(off as u32, file.clone());
            if !module_files.contains(&file) {
                module_files.push(file);
            }
        }
        let next = (rec_end + 3) & !3;
        if next <= off {
            break;
        }
        off = next;
    }
    // LINES: contribution header (offset, section, flags, size), then
    // file blocks of parallel line records (offset delta, packed
    // line-start/delta-end/statement flags) and optional columns.
    // Rows are staged and committed only if every block parses.
    let mut rows: Vec<(u64, String)> = Vec::new();
    for data in lines_subsections {
        if data.len() < 12 {
            return;
        }
        let contribution_offset = rd32(data, 0).unwrap_or(0) as u64;
        let contribution_section = rd16(data, 4).unwrap_or(0);
        let flags = rd16(data, 6).unwrap_or(0);
        let have_columns = flags & CV_LINES_HAVE_COLUMNS != 0;
        let mut block_at = 12usize;
        while block_at < data.len() {
            if data.len() - block_at < 12 {
                return;
            }
            let file_offset = rd32(data, block_at).unwrap_or(0);
            let num_lines = rd32(data, block_at + 4).unwrap_or(0) as usize;
            let block_size = rd32(data, block_at + 8).unwrap_or(0) as usize;
            let Some(block_end) = block_at.checked_add(block_size) else {
                return;
            };
            if block_size < 12 || block_end > data.len() {
                return;
            }
            let line_bytes = num_lines.checked_mul(8).unwrap_or(usize::MAX);
            let column_bytes = if have_columns {
                num_lines.checked_mul(4).unwrap_or(usize::MAX)
            } else {
                0
            };
            let records_fit = line_bytes
                .checked_add(column_bytes)
                .map_or(false, |n| 12 + n <= block_size);
            if !records_fit {
                return;
            }
            if let Some(file) = file_by_offset.get(&file_offset) {
                for i in 0..num_lines {
                    let at = block_at + 12 + i * 8;
                    let offset = rd32(data, at).unwrap_or(0) as u64;
                    let flags_word = rd32(data, at + 4).unwrap_or(0);
                    let line_start = flags_word & 0x00ff_ffff;
                    if line_start == 0 || IGNORED_LINE_NUMBERS.contains(&line_start) {
                        continue;
                    }
                    let delta_end = (flags_word >> 24) & 0x7f;
                    let addr = contribution_offset + offset;
                    let key = if contribution_section == 1 {
                        addr
                    } else {
                        ((contribution_section as u64) << 32) | (addr & 0xffff_ffff)
                    };
                    let value = if delta_end > 0 {
                        format!("{file}:{line_start}-{}", line_start + delta_end as u32)
                    } else {
                        format!("{file}:{line_start}")
                    };
                    rows.push((key, value));
                }
            }
            block_at = block_end;
        }
    }
    for (addr, text) in rows {
        line_info.insert(addr, text);
    }
    for file in module_files {
        if !source_files.contains(&file) {
            source_files.push(file);
        }
    }
}

/// The `/names` stream: located through the PDBI named-stream map
/// (stream 1) when that parses and the target validates, otherwise by
/// its signature (the only stream carrying `0xEFFEEFFE` at offset 0).
fn find_names_stream(streams: &[Vec<u8>]) -> Option<&[u8]> {
    if let Some(pdbi) = streams.get(1) {
        for idx in named_stream_candidates(pdbi, "/names") {
            if let Some(s) = streams.get(idx).filter(|s| is_names_stream(s)) {
                return Some(s.as_slice());
            }
        }
    }
    streams
        .iter()
        .find(|s| is_names_stream(s))
        .map(|s| s.as_slice())
}

fn is_names_stream(s: &[u8]) -> bool {
    s.len() >= 12
        && rd32(s, 0) == Some(0xEFFE_EFFE)
        && matches!(rd32(s, 4), Some(1 | 2))
        && 12usize
            .checked_add(rd32(s, 8).unwrap_or(u32::MAX) as usize)
            .map_or(false, |end| end <= s.len())
}

/// String at `name_index` in a names stream's string table (offset 0
/// is the empty string by convention).
fn names_string(names: Option<&[u8]>, name_index: u32) -> Option<String> {
    let names = names?;
    if !is_names_stream(names) {
        return None;
    }
    let strings_size = rd32(names, 8)? as usize;
    let start = 12usize.checked_add(name_index as usize)?;
    let limit = (12 + strings_size).min(names.len());
    let s = read_cstr(names, start, limit);
    (!s.is_empty()).then_some(s)
}

/// Stream indices that the PDBI named-stream map assigns to `wanted`.
/// The present/deleted mask sizes are read as word counts and as byte
/// counts (both occur in writers); the caller validates the target.
fn named_stream_candidates(pdbi: &[u8], wanted: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let version = rd32(pdbi, 0).unwrap_or(0);
    let mut cursor = if version >= 20000404 { 28 } else { 12 };
    let Some(keys_size) = rd32(pdbi, cursor).map(|v| v as usize) else {
        return out;
    };
    cursor += 4;
    let Some(keys) = pdbi.get(cursor..cursor + keys_size) else {
        return out;
    };
    cursor += keys_size;
    let Some(name_count) = rd32(pdbi, cursor).map(|v| v as usize) else {
        return out;
    };
    if name_count > 1_000_000 {
        return out;
    }
    cursor += 8; // name_count + hash_size
    let Some(present_size) = rd32(pdbi, cursor).map(|v| v as usize) else {
        return out;
    };
    cursor += 4;
    for present_bytes in [present_size.saturating_mul(4), present_size] {
        let Some(deleted_at) = cursor.checked_add(present_bytes) else {
            continue;
        };
        let Some(deleted_size) = rd32(pdbi, deleted_at).map(|v| v as usize) else {
            continue;
        };
        for deleted_bytes in [deleted_size.saturating_mul(4), deleted_size] {
            let Some(entries_at) = deleted_at
                .checked_add(4)
                .and_then(|v| v.checked_add(deleted_bytes))
            else {
                continue;
            };
            for i in 0..name_count {
                let at = entries_at + i * 8;
                let (Some(key_off), Some(value)) = (rd32(pdbi, at), rd32(pdbi, at + 4)) else {
                    continue;
                };
                if read_cstr(keys, key_off as usize, keys.len()) == wanted {
                    out.push(value as usize);
                }
            }
        }
    }
    out
}

fn read_cstr(b: &[u8], start: usize, limit: usize) -> String {
    match b.get(start..limit.min(b.len())) {
        Some(s) => {
            let end = s.iter().position(|&x| x == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        }
        None => String::new(),
    }
}

fn is_plausible_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.chars().all(|c| !c.is_control())
        && (s.contains('.') || !s.contains(' '))
}

fn printable_strings(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &x) in b.iter().enumerate() {
        let ok = (0x20..0x7f).contains(&x);
        match (ok, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= 4 {
                    out.push(String::from_utf8_lossy(&b[s..i]).into_owned());
                }
                start = None;
            }
            _ => {}
        }
    }
    out
}
