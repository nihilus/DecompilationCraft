//! Unix `ar` archive loader: `!<arch>\n`, 60-byte member headers
//! (name, mtime, uid, gid, mode, decimal size, `` `\n ``), data padded
//! to an even boundary. GNU long names (`//` table, `/<offset>`
//! members) and BSD long names (`#1/<len>` prefixing the data) are
//! resolved; symbol-table members (`/`, `/SYM64/`, `__.SYMDEF`,
//! including a BSD `#1/` name that decodes to `__.SYMDEF`) are
//! skipped. Thin archives (`!<thin>\n`, GNU format only) store no
//! regular-member data: each such member names an external file
//! (the size field is that file's size), resolved relative to the
//! archive's directory when a path was given, otherwise skipped
//! by name; only the symbol-table and `//` string-table members
//! stay inline. AIX big archives (`<aiaff>\n`) use a different
//! header layout and are rejected. Microsoft import-object members
//! (20-byte `IMPORT_OBJECT_HEADER`) become `Import` entries, with the
//! DLL named in `load_messages` (`Import` has no DLL field); BigObj
//! members keep loading as COFF (see `coff::is_bigobj`).
//!
//! Each member is loaded through `super::load` and merged: segments
//! keep their member-relative addresses (relocatable members collide
//! by design, across members and with each other), function names are
//! prefixed with the member name so they stay distinguishable, and
//! imports/strings/types are collected (deduplicated). A member that
//! only reaches the raw fallback is not a recognised object and is
//! skipped rather than merged as a bogus x86 function at the raw base.
//! Note `formats::finalize` dedups functions by address, so
//! same-address functions from different members collapse there.

use super::BinaryFormat;
use crate::model::{Database, Import};
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"!<arch>\n";
const THIN_MAGIC: &[u8] = b"!<thin>\n";
const AIX_MAGIC: &[u8] = b"<aiaff>\n";
const AIX_UNSUPPORTED: &str =
    "AIX big-format archive (<aiaff>) is not supported: its header layout differs from Unix ar";
const HEADER_LEN: usize = 60;
const MAX_MEMBERS: usize = 512;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 8;

pub struct ArchiveLoader;

#[derive(Default)]
struct MergeStats {
    seen: usize,
    loaded: usize,
    skipped: usize,
    truncated: bool,
    adopted_isa: bool,
}

enum Member<'a> {
    SymbolTable,
    LongNames,
    Data {
        name: String,
        data: &'a [u8],
        data_offset: usize,
    },
    // Thin mode is GNU-only, so a BSD `#1/` name has no verified
    // thin encoding; carry the raw field to name the skip.
    UnsupportedThinName(String),
}

fn is_symbol_table(field: &str) -> bool {
    field == "/" || field == "/SYM64/" || field == "/SYM64" || field.starts_with("__.SYMDEF")
}

fn is_long_names(field: &str) -> bool {
    field == "//"
}

fn resolve_thin_member(name: &str, archive_dir: Option<&Path>) -> Result<PathBuf, String> {
    let member = Path::new(name);
    if member.is_absolute() {
        return Ok(member.to_path_buf());
    }
    match archive_dir {
        Some(dir) => Ok(dir.join(member)),
        None => Err("no archive path given to resolve the external file against".to_string()),
    }
}

fn gnu_long_name(table: &[u8], offset: usize) -> String {
    match table.get(offset..) {
        Some(rest) => {
            let end = rest
                .iter()
                .position(|&b| b == b'\n' || b == 0)
                .unwrap_or(rest.len());
            let name = String::from_utf8_lossy(&rest[..end]).into_owned();
            let name = name.strip_suffix('/').unwrap_or(&name).to_string();
            if name.is_empty() {
                format!("/{offset}")
            } else {
                name
            }
        }
        None => format!("/{offset}"),
    }
}

fn classify_member<'a>(
    field: &str,
    data: &'a [u8],
    data_offset: usize,
    long_names: &[u8],
    thin: bool,
) -> Result<Member<'a>, String> {
    let name = field.trim_end_matches(&[' ', '\0'][..]);
    if is_symbol_table(name) {
        return Ok(Member::SymbolTable);
    }
    if is_long_names(name) {
        return Ok(Member::LongNames);
    }
    if let Some(rest) = name.strip_prefix("#1/") {
        if thin {
            return Ok(Member::UnsupportedThinName(name.to_string()));
        }
        let n: usize = rest
            .trim()
            .parse()
            .map_err(|_| "invalid BSD long-name length".to_string())?;
        if n > data.len() {
            return Err("BSD long name longer than member data".to_string());
        }
        let bsd_name = String::from_utf8_lossy(&data[..n])
            .trim_end_matches(&[' ', '\0'][..])
            .to_string();
        if is_symbol_table(&bsd_name) {
            return Ok(Member::SymbolTable);
        }
        return Ok(Member::Data {
            name: bsd_name,
            data: &data[n..],
            data_offset: data_offset + n,
        });
    }
    if name.len() > 1 && name.starts_with('/') && name[1..].bytes().all(|b| b.is_ascii_digit()) {
        let off: usize = name[1..].parse().unwrap_or(usize::MAX);
        return Ok(Member::Data {
            name: gnu_long_name(long_names, off),
            data,
            data_offset,
        });
    }
    let name = name.strip_suffix('/').unwrap_or(name).to_string();
    Ok(Member::Data {
        name,
        data,
        data_offset,
    })
}

/// Merge one loaded member database into `db`; returns
/// (functions, segments, imports, member format) counts for logging.
fn merge_member(
    db: &mut Database,
    mdb: &mut Database,
    member: &str,
    data_offset: usize,
    stats: &mut MergeStats,
) -> (usize, usize, usize, String) {
    if !stats.adopted_isa {
        db.isa = mdb.isa.clone();
        db.arch = mdb.arch.clone();
        stats.adopted_isa = true;
    }
    if db.compiler.is_none() {
        db.compiler = mdb.compiler.clone();
    }
    if db.assembler.is_none() {
        db.assembler = mdb.assembler.clone();
    }
    if db.calling_convention.is_none() {
        db.calling_convention = mdb.calling_convention.clone();
    }
    if db.pdb_path.is_none() {
        db.pdb_path = mdb.pdb_path.clone();
    }
    let format = mdb.format.clone();
    let entry = mdb.entry;
    let n_functions = mdb.functions.len();
    let n_segments = mdb.segments.len();
    let n_imports = mdb.imports.len();

    let prefix = format!("{member}::");
    for mut f in std::mem::take(&mut mdb.functions) {
        if f.name.is_empty() {
            f.name = member.to_string();
        } else if !f.name.starts_with(&prefix) {
            f.name = format!("{prefix}{}", f.name);
        }
        db.functions.push(f);
    }
    for mut seg in std::mem::take(&mut mdb.segments) {
        seg.file_offset = seg.file_offset.saturating_add(data_offset as u64);
        seg.name = if seg.name.is_empty() {
            member.to_string()
        } else {
            format!("{member}:{}", seg.name)
        };
        db.segments.push(seg);
    }
    for imp in std::mem::take(&mut mdb.imports) {
        if !db
            .imports
            .iter()
            .any(|e| e.name == imp.name && e.addr == imp.addr)
        {
            db.imports.push(imp);
        }
    }
    for s in std::mem::take(&mut mdb.strings) {
        if !db
            .strings
            .iter()
            .any(|e| e.addr == s.addr && e.text == s.text)
        {
            db.strings.push(s);
        }
    }
    for lt in std::mem::take(&mut mdb.local_types) {
        if !db.local_types.iter().any(|e| e.name == lt.name) {
            db.local_types.push(lt);
        }
    }
    db.line_info.extend(std::mem::take(&mut mdb.line_info));
    // `debug_sections` are deliberately not merged: the per-member
    // `super::load` already applied them, and re-applying by address
    // on the merged database would misname colliding members.
    for msg in std::mem::take(&mut mdb.load_messages) {
        db.load_messages.push(format!("[archive:{member}] {msg}"));
    }
    if db.entry == 0 {
        db.entry = if entry != 0 {
            entry
        } else {
            db.functions.first().map(|f| f.addr).unwrap_or(0)
        };
    }
    (n_functions, n_segments, n_imports, format)
}

struct ParsedImport {
    name: String,
    dll: String,
    machine: u16,
    ordinal_hint: u16,
    name_type: u16,
    import_type: u16,
}

fn import_rd16(data: &[u8], off: usize) -> u16 {
    let s: [u8; 2] = data
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 2]);
    u16::from_le_bytes(s)
}

fn import_rd32(data: &[u8], off: usize) -> u32 {
    let s: [u8; 4] = data
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0; 4]);
    u32::from_le_bytes(s)
}

/// One NUL-terminated printable-ASCII string at `start`; returns the
/// string and the offset just past its terminator.
fn import_cstr(region: &[u8], start: usize) -> Option<(String, usize)> {
    let rest = region.get(start..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    let bytes = &rest[..end];
    if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }
    Some((String::from_utf8_lossy(bytes).into_owned(), start + end + 1))
}

/// Parse a Microsoft import object (`IMPORT_OBJECT_HEADER`, 20 bytes,
/// followed by symbol-name and DLL-name C strings).
///
/// Disambiguation from BigObj: both start Sig1=0, Sig2=0xFFFF, and
/// their Version fields overlap (import 0..=2, BigObj >= 2), so the
/// discriminant is BigObj's ClassID GUID at offset 12 (see
/// `coff::is_bigobj`), plus the import-only checks here: Version <= 2,
/// SizeOfData (offset 12) bounding the strings, and the reserved
/// TypeInfo bits (offset 18, bits 5..15) zero.
fn parse_import_object(data: &[u8]) -> Option<ParsedImport> {
    if data.len() < 20
        || import_rd16(data, 0) != 0
        || import_rd16(data, 2) != 0xFFFF
        || super::coff::is_bigobj(data)
    {
        return None;
    }
    let version = import_rd16(data, 4);
    let type_info = import_rd16(data, 18);
    let name_type = (type_info >> 2) & 0x7;
    if version > 2 || name_type > 4 || type_info >> 5 != 0 {
        return None;
    }
    let size_of_data = import_rd32(data, 12) as usize;
    let region_end = if size_of_data > 0 {
        let end = 20usize.checked_add(size_of_data)?;
        if end > data.len() {
            return None;
        }
        end
    } else {
        data.len()
    };
    let region = &data[20..region_end];
    let (sym, after_sym) = import_cstr(region, 0)?;
    let (dll, after_dll) = import_cstr(region, after_sym)?;
    if dll.is_empty() {
        return None;
    }
    // NameType 4 (EXPORTAS): a third string names the exported alias.
    let mut name = sym;
    if name_type == 4
        && let Some((export_as, _)) = import_cstr(region, after_dll)
        && !export_as.is_empty()
    {
        name = export_as;
    }
    let ordinal_hint = import_rd16(data, 16);
    if name.is_empty() {
        if name_type != 0 {
            return None;
        }
        name = format!("#{ordinal_hint}");
    }
    Some(ParsedImport {
        name,
        dll,
        machine: import_rd16(data, 6),
        ordinal_hint,
        name_type,
        import_type: type_info & 0x3,
    })
}

fn import_machine_isa(machine: u16) -> (&'static str, String) {
    match machine {
        0x8664 => ("x86_64", "MetaPC (x86-64)".to_string()),
        0x014c => ("i386", "Intel 80386".to_string()),
        0xaa64 => ("aarch64", "ARM AArch64".to_string()),
        0x01c0 | 0x01c2 | 0x01c4 => ("aarch32", "ARM (Windows)".to_string()),
        0x5032 => ("rv32", "RISC-V 32".to_string()),
        0x5064 => ("rv64", "RISC-V 64".to_string()),
        _ => ("", format!("unknown machine 0x{machine:04x}")),
    }
}

fn merge_archive(
    bytes: &[u8],
    db: &mut Database,
    prefix: &str,
    depth: usize,
    stats: &mut MergeStats,
    archive_dir: Option<&Path>,
) -> Result<(), String> {
    if bytes.starts_with(AIX_MAGIC) {
        return Err(AIX_UNSUPPORTED.to_string());
    }
    let thin = bytes.starts_with(THIN_MAGIC);
    let mut long_names: Vec<u8> = Vec::new();
    let mut offset = MAGIC.len();
    while offset < bytes.len() {
        if stats.truncated {
            break;
        }
        if stats.seen >= MAX_MEMBERS {
            stats.truncated = true;
            db.load_messages.push(format!(
                "[archive] member limit ({MAX_MEMBERS}) reached; remaining members skipped"
            ));
            break;
        }
        if offset + HEADER_LEN > bytes.len() {
            return Err(format!("truncated member header at offset {offset}"));
        }
        let header = &bytes[offset..offset + HEADER_LEN];
        if header[58] != b'`' || header[59] != b'\n' {
            return Err(format!(
                "invalid member header terminator at offset {offset}"
            ));
        }
        let size: usize = String::from_utf8_lossy(&header[48..58])
            .trim()
            .parse()
            .map_err(|_| format!("invalid member size at offset {offset}"))?;
        let data_start = offset + HEADER_LEN;
        let field = String::from_utf8_lossy(&header[0..16]).into_owned();
        let trimmed = field.trim_end_matches(&[' ', '\0'][..]);
        // In a thin archive only the metadata members carry inline
        // data; a regular member's size is its external file's size
        // and no bytes follow its header.
        let inline = !thin || is_symbol_table(trimmed) || is_long_names(trimmed);
        let (data, next_offset) = if inline {
            let data_end = data_start
                .checked_add(size)
                .ok_or_else(|| format!("member size overflow at offset {offset}"))?;
            if data_end > bytes.len() {
                return Err(format!(
                    "truncated member data at offset {offset} ({} bytes declared, {} available)",
                    size,
                    bytes.len() - data_start
                ));
            }
            (
                &bytes[data_start..data_end],
                data_end.saturating_add(size & 1),
            )
        } else {
            (&bytes[data_start..data_start], data_start)
        };
        let member = classify_member(&field, data, data_start, &long_names, thin)?;
        offset = next_offset;

        let (name, data, data_offset) = match member {
            Member::SymbolTable => {
                db.load_messages
                    .push("[archive] skipped symbol table member".to_string());
                continue;
            }
            Member::LongNames => {
                long_names = data.to_vec();
                continue;
            }
            Member::UnsupportedThinName(raw) => {
                stats.seen += 1;
                stats.skipped += 1;
                let display = if prefix.is_empty() {
                    raw.clone()
                } else {
                    format!("{prefix}::{raw}")
                };
                db.load_messages.push(format!(
                    "[archive] member '{display}' (thin archive): BSD long name ({raw}) has no supported thin encoding; skipped"
                ));
                continue;
            }
            Member::Data {
                name,
                data,
                data_offset,
            } => (name, data, data_offset),
        };

        stats.seen += 1;
        let name = if name.is_empty() {
            format!("#{}", stats.seen)
        } else {
            name
        };
        let display = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}::{name}")
        };

        // Thin members live in external files: read the named file
        // (relative to this archive's directory) in place of the
        // absent inline data, and keep segment offsets relative to
        // that file rather than to this archive.
        let mut external: Vec<u8> = Vec::new();
        let mut load_path: Option<PathBuf> = None;
        let mut member_dir: Option<PathBuf> = None;
        let data_offset = if thin {
            let resolved = match resolve_thin_member(&name, archive_dir) {
                Ok(p) => p,
                Err(e) => {
                    stats.skipped += 1;
                    db.load_messages.push(format!(
                        "[archive] member '{display}' (thin archive): external file '{name}' skipped ({e})"
                    ));
                    continue;
                }
            };
            let too_large = std::fs::metadata(&resolved)
                .map(|m| m.len() > MAX_TOTAL_BYTES as u64)
                .unwrap_or(false);
            if too_large {
                stats.skipped += 1;
                db.load_messages.push(format!(
                    "[archive] member '{display}' (thin archive): external file '{name}' skipped (larger than the {MAX_TOTAL_BYTES}-byte limit)"
                ));
                continue;
            }
            match std::fs::read(&resolved) {
                Ok(read_bytes) if read_bytes.len() <= MAX_TOTAL_BYTES => {
                    member_dir = resolved.parent().map(|p| p.to_path_buf());
                    load_path = Some(resolved);
                    external = read_bytes;
                }
                Ok(_) => {
                    stats.skipped += 1;
                    db.load_messages.push(format!(
                        "[archive] member '{display}' (thin archive): external file '{name}' skipped (larger than the {MAX_TOTAL_BYTES}-byte limit)"
                    ));
                    continue;
                }
                Err(e) => {
                    stats.skipped += 1;
                    db.load_messages.push(format!(
                        "[archive] member '{display}' (thin archive): external file '{name}' could not be read ({e}); skipped"
                    ));
                    continue;
                }
            }
            0
        } else {
            data_offset
        };
        let data: &[u8] = if thin { &external } else { data };

        if ArchiveLoader.detect(data) {
            if depth >= MAX_DEPTH {
                stats.skipped += 1;
                db.load_messages.push(format!(
                    "[archive] member '{display}' ({} bytes): nested archive exceeds depth limit; skipped",
                    data.len()
                ));
            } else {
                let nested_dir = if thin {
                    member_dir.as_deref()
                } else {
                    archive_dir
                };
                match merge_archive(data, db, &display, depth + 1, stats, nested_dir) {
                    Ok(()) => {
                        stats.loaded += 1;
                        db.load_messages.push(format!(
                            "[archive] member '{display}' ({} bytes, archive): nested archive merged",
                            data.len()
                        ));
                    }
                    Err(e) => {
                        stats.skipped += 1;
                        db.load_messages.push(format!(
                            "[archive] member '{display}': nested archive failed to load ({e}); skipped"
                        ));
                    }
                }
            }
            continue;
        }

        if let Some(imp) = parse_import_object(data) {
            if !stats.adopted_isa {
                let (isa, arch) = import_machine_isa(imp.machine);
                if !isa.is_empty() {
                    db.isa = isa.to_string();
                    db.arch = arch;
                    stats.adopted_isa = true;
                }
            }
            if !db
                .imports
                .iter()
                .any(|e| e.name == imp.name && e.addr.is_none())
            {
                db.imports.push(Import {
                    name: imp.name.clone(),
                    addr: None,
                });
            }
            db.load_messages.push(format!(
                "[archive] member '{display}' ({} bytes, import-object): {}!{} (machine 0x{:04x}, ordinal/hint {}, name-type {}, type {})",
                data.len(),
                imp.dll,
                imp.name,
                imp.machine,
                imp.ordinal_hint,
                imp.name_type,
                imp.import_type
            ));
            stats.loaded += 1;
            continue;
        }

        match super::load(data, load_path) {
            Ok(mut mdb) if mdb.format != "raw" => {
                let (n_functions, n_segments, n_imports, format) =
                    merge_member(db, &mut mdb, &display, data_offset, stats);
                stats.loaded += 1;
                db.load_messages.push(format!(
                    "[archive] member '{display}' ({} bytes{}, {format}): {n_functions} functions, {n_segments} segments, {n_imports} imports",
                    data.len(),
                    if thin { ", thin archive, external file" } else { "" },
                ));
            }
            Ok(_) => {
                stats.skipped += 1;
                db.load_messages.push(format!(
                    "[archive] member '{display}' ({} bytes): not a recognised object format; skipped",
                    data.len()
                ));
            }
            Err(e) => {
                stats.skipped += 1;
                db.load_messages.push(format!(
                    "[archive] member '{display}' ({} bytes): failed to load ({e}); skipped",
                    data.len()
                ));
            }
        }
    }
    Ok(())
}

impl BinaryFormat for ArchiveLoader {
    fn id(&self) -> &'static str {
        "archive"
    }
    fn name(&self) -> &'static str {
        "Unix ar archive"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC) || bytes.starts_with(THIN_MAGIC) || bytes.starts_with(AIX_MAGIC)
    }

    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        if bytes.starts_with(AIX_MAGIC) {
            return Err(AIX_UNSUPPORTED.to_string());
        }
        if !self.detect(bytes) {
            return Err("not a Unix ar archive".to_string());
        }
        if bytes.len() > MAX_TOTAL_BYTES {
            return Err(format!(
                "archive too large: {} bytes (limit {MAX_TOTAL_BYTES})",
                bytes.len()
            ));
        }
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive.a".to_string());
        let mut db = Database::new(&title, "unknown (ar archive)");
        db.path = path;
        db.format = self.id().to_string();

        let archive_dir = db
            .path
            .as_ref()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf());
        let mut stats = MergeStats::default();
        merge_archive(bytes, &mut db, "", 0, &mut stats, archive_dir.as_deref())?;
        db.load_messages.push(format!(
            "[archive] {}{} bytes, {} member(s): {} loaded, {} skipped{}",
            if bytes.starts_with(THIN_MAGIC) {
                "thin "
            } else {
                ""
            },
            bytes.len(),
            stats.seen,
            stats.loaded,
            stats.skipped,
            if stats.truncated {
                " (truncated at member limit)"
            } else {
                ""
            }
        ));
        Ok(db)
    }
}
