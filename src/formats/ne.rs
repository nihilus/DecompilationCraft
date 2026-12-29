//! NE (New Executable) 16-bit Windows/OS/2 loader.
//!
//! Detects an MZ stub with an `NE` header at `e_lfanew` (u32 at 0x3C).
//! Parsed beyond the segment table: target OS (`ne_exetyp` at header+0x36,
//! 1 = OS/2, 2/4 = Windows), module flags/type, expected Windows version,
//! heap/stack/entry CS:IP (mapped through the segment table), segment
//! sector/alignment/length bounds, resident and non-resident name tables,
//! module-reference/imported-name and entry-ordinal tables, per-segment
//! relocation records (additive/internal fixed-offset fixups are applied
//! where safe; the rest are counted and annotated), and both the Windows
//! resource table and the OS/2 per-resource-segment table.
//!
//! Limits: 16-bit x86 segment decoding/address mapping is synthetic
//! (`segment N` is based at `(N-1) * 0x10000`); selectors/far-pointer
//! relocations and movable-segment relocation targets are not resolved,
//! resource payloads are summarised (not materialised), and packed/iterated
//! NE segments are not expanded. The DOS stub between the MZ header and the
//! NE header is decoded as a `dos_stub` function (see `load` for the address
//! convention).

use super::{BinaryFormat, segment};
use crate::model::{Database, Function, Import};
use std::collections::HashSet;
use std::path::PathBuf;

const MZ_HEADER_BYTES: usize = 0x40;
const NE_HEADER_BYTES: usize = 0x40;
const DOS_MODE_MESSAGE: &str = "This program cannot be run in DOS mode";
const DEFAULT_ALIGN_SHIFT: u32 = 9;
const MAX_SEGMENTS: usize = 4096;
const MAX_NAMES: usize = 4096;
const MAX_ENTRIES: usize = 4096;
const MAX_RELOCATIONS: usize = 65_536;
const MAX_RELOCS_PER_SEGMENT: usize = 8192;
const MAX_RESOURCES: usize = 4096;
const MAX_RESOURCE_TYPES: usize = 1024;
const MAX_RELOC_CHAIN: usize = 256;

pub struct NeLoader;

fn u16le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn clean_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .collect()
}

fn read_pascal(bytes: &[u8], off: usize, limit: usize) -> Option<(String, usize)> {
    let limit = limit.min(bytes.len());
    if off >= limit {
        return None;
    }
    let len = *bytes.get(off)? as usize;
    if len == 0 || off.checked_add(1 + len)? > limit {
        return None;
    }
    let name = clean_name(bytes.get(off + 1..off + 1 + len)?);
    Some((name, off + 1 + len))
}

fn target_os_label(exetyp: u8) -> &'static str {
    match exetyp {
        0 => "unknown",
        1 => "OS/2",
        2 => "Windows",
        3 => "European MS-DOS 4.x",
        4 => "Windows 386",
        5 => "BOSS",
        0x81 => "PharLap 286|DOS-Extender (OS/2)",
        0x82 => "PharLap 286|DOS-Extender (Windows)",
        _ => "unknown",
    }
}

fn is_os2_target(exetyp: u8) -> bool {
    matches!(exetyp, 1 | 0x81)
}

fn target_os_short(exetyp: u8) -> &'static str {
    if is_os2_target(exetyp) {
        "OS/2"
    } else if matches!(exetyp, 2 | 4 | 0x82) {
        "Windows"
    } else {
        "unknown"
    }
}

fn module_kind(flags: u16) -> &'static str {
    if flags & 0x8000 != 0 {
        "library (DLL/driver)"
    } else {
        "program"
    }
}

fn data_kind(flags: u16) -> &'static str {
    match flags & 0x0003 {
        0 => "no automatic data segment",
        1 => "single shared data segment",
        2 => "multiple data segments",
        _ => "multiple data segments",
    }
}

fn api_kind(flags: u16) -> &'static str {
    match (flags >> 8) & 0x0007 {
        1 => "full-screen (no PM/Windows API)",
        2 => "compatible with PM/Windows API",
        3 => "uses PM/Windows API",
        _ => "unspecified API",
    }
}

fn collect_names(bytes: &[u8], start: usize, limit: usize) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    let limit = limit.min(bytes.len());
    if start >= limit {
        return out;
    }
    let mut pos = start;
    while pos < limit && out.len() < MAX_NAMES {
        let len = bytes[pos] as usize;
        if len == 0 {
            break;
        }
        let Some(ord_pos) = pos.checked_add(1 + len) else {
            break;
        };
        let Some(end) = ord_pos.checked_add(2) else {
            break;
        };
        if end > limit {
            break;
        }
        let Some(name_bytes) = bytes.get(pos + 1..ord_pos) else {
            break;
        };
        let ord = u16le(bytes, ord_pos).unwrap_or(0);
        out.push((clean_name(name_bytes), ord));
        pos = end;
    }
    out
}

fn push_import(db: &mut Database, seen: &mut HashSet<String>, name: String) {
    if name.is_empty() || !seen.insert(name.clone()) {
        return;
    }
    db.imports.push(Import { name, addr: None });
}

fn summarise_names(names: &[String], cap: usize) -> String {
    if names.len() <= cap {
        names.join(", ")
    } else {
        format!("{}, ... (+{})", names[..cap].join(", "), names.len() - cap)
    }
}

fn win_resource_type_name(id: u16) -> &'static str {
    match id {
        1 => "Cursor",
        2 => "Bitmap",
        3 => "Icon",
        4 => "Menu",
        5 => "Dialog",
        6 => "String",
        7 => "FontDir",
        8 => "Font",
        9 => "Accelerator",
        10 => "RcData",
        11 => "MessageTable",
        12 => "GroupCursor",
        14 => "GroupIcon",
        16 => "Version",
        _ => "Res",
    }
}

fn os2_resource_type_name(id: u16) -> &'static str {
    match id {
        1 => "Pointer",
        2 => "Bitmap",
        3 => "Menu",
        4 => "Dialog",
        5 => "String",
        6 => "FontDir",
        7 => "Font",
        8 => "AccelTable",
        9 => "RcData",
        10 => "Message",
        11 => "DlgInclude",
        12 => "VKeyTbl",
        13 => "KeyTbl",
        14 => "CharTbl",
        15 => "DisplayInfo",
        16 => "FkaShort",
        17 => "FkaLong",
        18 => "HelpTable",
        19 => "HelpSubTable",
        20 => "FdDir",
        21 => "Fd",
        _ => "Res",
    }
}

fn resource_name_at(bytes: &[u8], base: usize, limit: usize, off: usize) -> Option<String> {
    let pos = base.checked_add(off)?;
    if pos >= limit || pos >= bytes.len() {
        return None;
    }
    let len = bytes[pos] as usize;
    if len == 0 || pos.checked_add(1 + len)? > limit.min(bytes.len()) {
        return None;
    }
    Some(clean_name(bytes.get(pos + 1..pos + 1 + len)?))
}

/// Resource IDs: high bit set is a number; otherwise a table-relative
/// offset to a Pascal name.
fn resource_id_label(
    bytes: &[u8],
    base: usize,
    limit: usize,
    id: u16,
    type_id: bool,
    exetyp: u8,
) -> String {
    if id & 0x8000 != 0 {
        let num = id & 0x7fff;
        if type_id {
            let name = if is_os2_target(exetyp) {
                os2_resource_type_name(num)
            } else {
                win_resource_type_name(num)
            };
            format!("{name}({num})")
        } else {
            format!("#{num}")
        }
    } else {
        let named = resource_name_at(bytes, base, limit, id as usize);
        match named {
            Some(name) => format!("\"{name}\""),
            None => {
                if type_id {
                    format!("type@0x{id:X}")
                } else {
                    format!("name@0x{id:X}")
                }
            }
        }
    }
}

fn parse_ne_resources(
    bytes: &[u8],
    ne: usize,
    rsrctab_raw: usize,
    restab_raw: usize,
    exetyp: u8,
    cres: usize,
    seg_count: usize,
) -> Vec<String> {
    let mut msgs = Vec::new();
    if rsrctab_raw == 0 {
        return msgs;
    }
    let Some(base) = ne.checked_add(rsrctab_raw) else {
        return msgs;
    };
    if base >= bytes.len() {
        msgs.push(format!(
            "[NE] resource table offset {rsrctab_raw:#x} is outside the file ({} bytes); skipped.",
            bytes.len()
        ));
        return msgs;
    }
    let restab = ne.checked_add(restab_raw).filter(|&p| p <= bytes.len());
    let limit = if restab_raw > rsrctab_raw {
        restab.unwrap_or(bytes.len())
    } else {
        bytes.len()
    };
    if limit <= base {
        return msgs;
    }

    // OS/2 1.x form: ne_cres 4-byte (type, name) entries, one per resource
    // segment (the last ne_cres segments).
    if is_os2_target(exetyp) && cres > 0 {
        let need = cres.saturating_mul(4);
        let table_len = limit.saturating_sub(base);
        if need <= bytes.len().saturating_sub(base) && (table_len == need || table_len > need) {
            let count = cres.min(MAX_RESOURCES);
            let mut samples = Vec::new();
            for i in 0..count {
                let e = base + i * 4;
                let (type_id, name_id) = (
                    u16le(bytes, e).unwrap_or(0),
                    u16le(bytes, e + 2).unwrap_or(0),
                );
                let seg_no = seg_count
                    .saturating_sub(cres)
                    .saturating_add(i)
                    .saturating_add(1);
                let type_name = match type_id {
                    t if t == 0 => "Res".to_string(),
                    t => format!("{}({t})", os2_resource_type_name(t)),
                };
                samples.push(format!("{type_name} id #{name_id} -> seg {seg_no}"));
            }
            if cres > MAX_RESOURCES {
                msgs.push(format!(
                    "[NE] OS/2 resource table count {cres} exceeds cap {MAX_RESOURCES}; extra entries skipped."
                ));
            }
            msgs.push(format!(
                "[NE] OS/2 resources: {cres} resource segment(s) in {cres} entries: {}{}.",
                samples.join(", "),
                if cres > count { ", ..." } else { "" }
            ));
            return msgs;
        }
    }

    // Windows resource table: alignment shift, TYPEINFO (type ID, count,
    // reserved), NAMEINFO (offset, length, flags, ID, handle, usage), end
    // type 0, then Pascal type/name strings.
    let shift = u16le(bytes, base).unwrap_or(0);
    let shift = if shift > 30 { 30 } else { shift } as u32;
    let mut pos = base + 2;
    let mut type_count = 0usize;
    let mut total = 0usize;
    let mut samples = Vec::new();
    let mut truncated = false;
    while pos + 8 <= limit && type_count < MAX_RESOURCE_TYPES {
        let type_id = u16le(bytes, pos).unwrap_or(0);
        if type_id == 0 {
            break;
        }
        let count = u16le(bytes, pos + 2).unwrap_or(0) as usize;
        pos += 8;
        if count > MAX_RESOURCES || total.saturating_add(count) > MAX_RESOURCES {
            msgs.push(format!(
                "[NE] resource type {type_id:#06x} declares {count} entries, over cap {MAX_RESOURCES}; skipped."
            ));
            break;
        }
        let Some(bytes_needed) = count.checked_mul(12) else {
            break;
        };
        if pos.saturating_add(bytes_needed) > limit {
            truncated = true;
            let available = (limit.saturating_sub(pos) / 12).min(count);
            for j in 0..available {
                parse_resource_entry(
                    bytes,
                    base,
                    limit,
                    pos + j * 12,
                    type_id,
                    shift,
                    exetyp,
                    &mut samples,
                );
            }
            total += available;
            break;
        }
        let type_label = resource_id_label(bytes, base, limit, type_id, true, exetyp);
        for j in 0..count {
            let e = pos + j * 12;
            let (off_units, len_units, flags, id) = (
                u16le(bytes, e).unwrap_or(0),
                u16le(bytes, e + 2).unwrap_or(0),
                u16le(bytes, e + 4).unwrap_or(0),
                u16le(bytes, e + 6).unwrap_or(0),
            );
            let id_label = resource_id_label(bytes, base, limit, id, false, exetyp);
            let unit = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
            let file_off = (off_units as u64).saturating_mul(unit);
            let size = (len_units as u64).saturating_mul(unit);
            if samples.len() < 16 {
                samples.push(format!(
                    "{type_label} {id_label} (size {size}, flags {flags:#06x}, file +{file_off:#x})"
                ));
            }
            total += 1;
        }
        pos += bytes_needed;
        type_count += 1;
    }
    if truncated {
        msgs.push(format!(
            "[NE] Windows resource table truncated at file offset {pos:#x} ({} resource(s) parsed).",
            total
        ));
    }
    if total > 0 || type_count > 0 {
        msgs.push(format!(
            "[NE] Windows resources: {total} resource(s) in {type_count} type(s) (shift {shift}): {}{}.",
            samples.join("; "),
            if total > samples.len() { ", ..." } else { "" }
        ));
    }
    msgs
}

#[allow(clippy::too_many_arguments)]
fn parse_resource_entry(
    bytes: &[u8],
    base: usize,
    limit: usize,
    e: usize,
    type_id: u16,
    shift: u32,
    exetyp: u8,
    samples: &mut Vec<String>,
) {
    let (off_units, len_units, flags, id) = (
        u16le(bytes, e).unwrap_or(0),
        u16le(bytes, e + 2).unwrap_or(0),
        u16le(bytes, e + 4).unwrap_or(0),
        u16le(bytes, e + 6).unwrap_or(0),
    );
    if samples.len() >= 16 {
        return;
    }
    let type_label = resource_id_label(bytes, base, limit, type_id, true, exetyp);
    let id_label = resource_id_label(bytes, base, limit, id, false, exetyp);
    let unit = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    samples.push(format!(
        "{type_label} {id_label} (size {}, flags {flags:#06x}, file +{:#x})",
        (len_units as u64).saturating_mul(unit),
        (off_units as u64).saturating_mul(unit)
    ));
}

fn add_export_symbol(db: &mut Database, addr: u64, name: String) {
    if db.functions.iter().any(|f| f.addr == addr) {
        if !db
            .data_symbols
            .iter()
            .any(|(a, n)| *a == addr && *n == name)
        {
            db.data_symbols.push((addr, name));
        }
        return;
    }
    let instructions = if let Some(seg) = db
        .segments
        .iter()
        .find(|s| s.executable && s.contains(addr))
    {
        let off = (addr - seg.addr) as usize;
        let want = seg.data.len().saturating_sub(off).min(0x1_0000);
        crate::isa::i8086::sweep(&seg.data[off..off + want], addr)
    } else {
        db.data_symbols.push((addr, name.clone()));
        return;
    };
    let end = instructions
        .last()
        .map(|i| i.addr + i.bytes.len() as u64)
        .unwrap_or(addr);
    db.functions.push(Function {
        addr,
        end,
        name,
        instructions,
        pseudo: Vec::new(),
        prototype: String::new(),
        debug_locals: Vec::new(),
        library: None,
    });
}

impl BinaryFormat for NeLoader {
    fn id(&self) -> &'static str {
        "ne"
    }
    fn name(&self) -> &'static str {
        "NE (New Executable)"
    }
    fn detect(&self, bytes: &[u8]) -> bool {
        if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
            return false;
        }
        let off = u16le(bytes, 0x3c).unwrap_or(0) as usize;
        bytes.get(off..off + 2) == Some(b"NE")
    }
    fn load(&self, bytes: &[u8], path: Option<PathBuf>) -> Result<Database, String> {
        let ne = u16le(bytes, 0x3c).unwrap_or(0) as usize;
        if bytes.get(ne..ne + 2) != Some(b"NE") {
            return Err("not NE".into());
        }
        let exetyp = bytes.get(ne + 0x36).copied().unwrap_or(0);
        let os_label = target_os_label(exetyp);
        let title = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "ne.exe".into());
        let mut db = Database::new(&title, "Intel 8086 (NE)");
        db.path = path;
        db.format = "ne".to_string();
        db.isa = "i8086".to_string(); // 16-bit subset decoder (isa::i8086)
        db.arch = format!("Intel 8086 (NE, {os_label})");

        if bytes.len() < ne.saturating_add(NE_HEADER_BYTES) {
            db.load_messages.push(format!(
                "[NE] truncated NE header at {ne:#x}: {} byte(s) available, {NE_HEADER_BYTES} needed; missing fields read as zero.",
                bytes.len().saturating_sub(ne)
            ));
        }

        let enttab_raw = u16le(bytes, ne + 0x04).unwrap_or(0) as usize;
        let cbenttab = u16le(bytes, ne + 0x06).unwrap_or(0) as usize;
        let ne_flags = u16le(bytes, ne + 0x0c).unwrap_or(0);
        let autodata = u16le(bytes, ne + 0x0e).unwrap_or(0);
        let heap = u16le(bytes, ne + 0x10).unwrap_or(0);
        let stack_size = u16le(bytes, ne + 0x12).unwrap_or(0);
        let ip = u16le(bytes, ne + 0x14).unwrap_or(0);
        let cs = u16le(bytes, ne + 0x16).unwrap_or(1);
        let sp = u16le(bytes, ne + 0x18).unwrap_or(0);
        let ss = u16le(bytes, ne + 0x1a).unwrap_or(0);
        let seg_count = u16le(bytes, ne + 0x1c).unwrap_or(0) as usize;
        let mod_count = u16le(bytes, ne + 0x1e).unwrap_or(0) as usize;
        let nrestab_size = u16le(bytes, ne + 0x20).unwrap_or(0) as usize;
        let segtab_raw = u16le(bytes, ne + 0x22).unwrap_or(0) as usize;
        let rsrctab_raw = u16le(bytes, ne + 0x24).unwrap_or(0) as usize;
        let restab_raw = u16le(bytes, ne + 0x26).unwrap_or(0) as usize;
        let modtab_raw = u16le(bytes, ne + 0x28).unwrap_or(0) as usize;
        let imptab_raw = u16le(bytes, ne + 0x2a).unwrap_or(0) as usize;
        let nrestab = u32le(bytes, ne + 0x2c).unwrap_or(0) as usize;
        let _cmovent = u16le(bytes, ne + 0x30).unwrap_or(0);
        let align_shift_raw = u16le(bytes, ne + 0x32).unwrap_or(0) as u32;
        let cres = u16le(bytes, ne + 0x34).unwrap_or(0) as usize;
        let _flags_other = bytes.get(ne + 0x37).copied().unwrap_or(0);
        let expver = u16le(bytes, ne + 0x3e).unwrap_or(0);
        let exp_major = expver >> 8;
        let exp_minor = expver & 0xff;
        let align_shift = if align_shift_raw == 0 {
            DEFAULT_ALIGN_SHIFT
        } else {
            align_shift_raw.min(30)
        };
        let align = 1u64 << align_shift;

        db.load_messages.push(format!(
            "[NE] {} NE executable: target OS {os_label} (ne_exetyp={exetyp:#04x}); module flags {ne_flags:#06x} [{}; {}; {}; expected Windows version {exp_major}.{exp_minor:02x}; linker-errors {}; self-loading {}]; entry CS:IP={cs:#06x}:{ip:#06x}, stack SS:SP={ss:#06x}:{sp:#06x} (stack {stack_size} bytes), heap {heap} bytes, auto data segment {autodata}, align shift {align_shift}.",
            target_os_short(exetyp),
            module_kind(ne_flags),
            data_kind(ne_flags),
            api_kind(ne_flags),
            if ne_flags & 0x2000 != 0 { "yes" } else { "no" },
            if ne_flags & 0x0800 != 0 { "yes" } else { "no" },
        ));

        let seg_table = ne.checked_add(segtab_raw);
        let mut seg_infos: Vec<(u16, u16, Option<usize>, u64)> = Vec::new();
        if seg_count > 0 && segtab_raw == 0 {
            db.load_messages.push(
                "[NE] segment count is non-zero but segment table offset is zero; segment table skipped."
                    .into(),
            );
        } else if seg_count > 0 {
            let count = seg_count.min(MAX_SEGMENTS);
            if seg_count > MAX_SEGMENTS {
                db.load_messages.push(format!(
                    "[NE] segment count {seg_count} exceeds cap {MAX_SEGMENTS}; extra segments skipped."
                ));
            }
            for i in 0..count {
                let Some(e) = seg_table.and_then(|b| b.checked_add(i * 8)) else {
                    break;
                };
                if e + 8 > bytes.len() {
                    db.load_messages.push(format!(
                        "[NE] segment table truncated at entry {i} (file offset {e:#x}); remaining entries skipped."
                    ));
                    break;
                }
                let sector = u16le(bytes, e).unwrap_or(0) as u64;
                let length_field = u16le(bytes, e + 2).unwrap_or(0) as usize;
                let flags = u16le(bytes, e + 4).unwrap_or(0);
                let min_alloc = u16le(bytes, e + 6).unwrap_or(0);
                let declared_len = if length_field == 0 {
                    0x1_0000usize
                } else {
                    length_field
                };
                let file_off = if sector == 0 {
                    0
                } else {
                    sector.saturating_mul(align)
                };
                let data = if sector == 0 {
                    Vec::new()
                } else if let Ok(fo) = usize::try_from(file_off) {
                    let end = fo.saturating_add(declared_len).min(bytes.len());
                    bytes.get(fo..end).map(|s| s.to_vec()).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let executable = (flags & 0x0007) == 0;
                let writable = (flags & 0x0001) != 0;
                let reloc_off = if flags & 0x0100 != 0 && sector != 0 {
                    usize::try_from(file_off.saturating_add(declared_len as u64)).ok()
                } else {
                    None
                };
                let addr = i as u64 * 0x10000;
                if length_field == 0 && min_alloc != 0 && data.is_empty() && sector == 0 {
                    // Still mapped below as an empty segment; min_alloc is
                    // virtual allocation and is not materialised (bounded).
                }
                db.segments.push(segment(
                    &format!("seg{i}"),
                    addr,
                    data,
                    file_off,
                    executable,
                    writable,
                ));
                seg_infos.push((flags, min_alloc, reloc_off, addr));
            }
        }
        if db.segments.is_empty() {
            db.segments
                .push(segment("MZ", 0, bytes.to_vec(), 0, false, false));
        }
        let segment_bases: Vec<u64> = db.segments.iter().map(|s| s.addr).collect();
        let segment_base = |seg_no: u16| -> Option<u64> {
            let idx = (seg_no as usize).checked_sub(1)?;
            segment_bases.get(idx).copied()
        };

        // Resident and non-resident names: first entry is the module name /
        // module description, the rest name entry-table ordinals.
        let mut named_exports: Vec<(String, u16)> = Vec::new();
        let mut export_seen: HashSet<(String, u16)> = HashSet::new();
        if restab_raw != 0 {
            if let Some(start) = ne.checked_add(restab_raw) {
                let resident = collect_names(bytes, start, bytes.len());
                if !resident.is_empty() {
                    db.load_messages.push(format!(
                        "[NE] module name: {} ({} resident name entr{}).",
                        resident[0].0,
                        resident.len(),
                        if resident.len() == 1 { "y" } else { "ies" }
                    ));
                    for (name, ord) in resident.iter().skip(1) {
                        if *ord != 0 && export_seen.insert((name.clone(), *ord)) {
                            named_exports.push((name.clone(), *ord));
                        }
                    }
                }
            }
        }
        if nrestab != 0 {
            let limit = if nrestab_size != 0 {
                nrestab.saturating_add(nrestab_size).min(bytes.len())
            } else {
                bytes.len()
            };
            let nonres = collect_names(bytes, nrestab, limit);
            if !nonres.is_empty() {
                db.load_messages.push(format!(
                    "[NE] non-resident names: {} description; {} additional name entr{}.",
                    nonres[0].0,
                    nonres.len() - 1,
                    if nonres.len() == 2 { "y" } else { "ies" }
                ));
                for (name, ord) in nonres.iter().skip(1) {
                    if *ord != 0 && export_seen.insert((name.clone(), *ord)) {
                        named_exports.push((name.clone(), *ord));
                    }
                }
            }
        }
        if !named_exports.is_empty() {
            let list: Vec<String> = named_exports
                .iter()
                .take(64)
                .map(|(n, o)| format!("{n}#{o}"))
                .collect();
            db.load_messages.push(format!(
                "[NE] exported names ({}): {}{}.",
                named_exports.len(),
                list.join(", "),
                if named_exports.len() > list.len() {
                    format!(", ... (+{})", named_exports.len() - list.len())
                } else {
                    String::new()
                }
            ));
        }

        // Imported names table and module-reference table.
        let imptab_base = ne
            .checked_add(imptab_raw)
            .filter(|&p| imptab_raw != 0 && p < bytes.len());
        let mut module_names: Vec<String> = Vec::new();
        let mut import_seen: HashSet<String> = HashSet::new();
        if mod_count > 0 {
            if modtab_raw == 0 || imptab_raw == 0 {
                db.load_messages.push(format!(
                    "[NE] {mod_count} module reference(s) declared but module/imported-name table offset is zero; names unavailable."
                ));
            } else {
                let count = mod_count.min(MAX_NAMES);
                if mod_count > MAX_NAMES {
                    db.load_messages.push(format!(
                        "[NE] module reference count {mod_count} exceeds cap {MAX_NAMES}; extra entries skipped."
                    ));
                }
                for i in 0..count {
                    let Some(e) = ne
                        .checked_add(modtab_raw)
                        .and_then(|b| b.checked_add(i * 2))
                    else {
                        break;
                    };
                    let name_off = u16le(bytes, e).unwrap_or(0) as usize;
                    let name = imptab_base
                        .and_then(|b| b.checked_add(name_off))
                        .and_then(|off| read_pascal(bytes, off, bytes.len()))
                        .map(|(n, _)| n)
                        .unwrap_or_else(|| format!("module{}", i + 1));
                    module_names.push(name);
                }
                if !module_names.is_empty() {
                    db.load_messages.push(format!(
                        "[NE] imported modules ({}): {}.",
                        module_names.len(),
                        summarise_names(&module_names, 32)
                    ));
                    for name in &module_names {
                        push_import(&mut db, &mut import_seen, name.clone());
                    }
                }
            }
        }
        let module_name = |idx: usize| -> String {
            module_names
                .get(idx.saturating_sub(1))
                .cloned()
                .unwrap_or_else(|| format!("module{idx}"))
        };

        // Entry table (bundles of fixed-segment or movable entries).
        let mut entries: Vec<(u16, u16, u32, u8, bool, bool, Option<u64>)> = Vec::new();
        let mut entry_truncated = false;
        if enttab_raw != 0 && cbenttab != 0 {
            if let Some(start) = ne.checked_add(enttab_raw) {
                let end = start.saturating_add(cbenttab).min(bytes.len());
                let mut p = start;
                let mut ordinal: u32 = 1;
                'bundles: while p < end && entries.len() < MAX_ENTRIES {
                    let count = bytes[p] as usize;
                    p += 1;
                    if count == 0 {
                        break;
                    }
                    if p >= end {
                        entry_truncated = true;
                        break;
                    }
                    let seg_ind = bytes[p];
                    p += 1;
                    if seg_ind == 0 {
                        ordinal = ordinal.saturating_add(count as u32);
                        continue;
                    }
                    if seg_ind == 0xff {
                        for _ in 0..count {
                            if p + 6 > end || entries.len() >= MAX_ENTRIES {
                                entry_truncated = p + 6 > end;
                                break 'bundles;
                            }
                            let flags = bytes[p];
                            let seg = bytes[p + 3] as u16;
                            let offset = u16le(bytes, p + 4).unwrap_or(0) as u32;
                            p += 6;
                            let addr = segment_base(seg).map(|b| b + offset as u64);
                            entries.push((
                                ordinal.min(u16::MAX as u32) as u16,
                                seg,
                                offset,
                                flags,
                                flags & 0x01 != 0,
                                true,
                                addr,
                            ));
                            ordinal = ordinal.saturating_add(1);
                        }
                    } else {
                        let seg = seg_ind as u16;
                        for _ in 0..count {
                            if p + 3 > end || entries.len() >= MAX_ENTRIES {
                                entry_truncated = p + 3 > end;
                                break 'bundles;
                            }
                            let flags = bytes[p];
                            let offset = u16le(bytes, p + 1).unwrap_or(0) as u32;
                            p += 3;
                            let addr = segment_base(seg).map(|b| b + offset as u64);
                            entries.push((
                                ordinal.min(u16::MAX as u32) as u16,
                                seg,
                                offset,
                                flags,
                                flags & 0x01 != 0,
                                false,
                                addr,
                            ));
                            ordinal = ordinal.saturating_add(1);
                        }
                    }
                }
                if entry_truncated {
                    db.load_messages.push(format!(
                        "[NE] entry table truncated at file offset {p:#x} ({} entries parsed).",
                        entries.len()
                    ));
                }
                if entries.len() >= MAX_ENTRIES {
                    db.load_messages
                        .push(format!("[NE] entry table capped at {MAX_ENTRIES} entries."));
                }
                let exported_count = entries.iter().filter(|e| e.4).count();
                let movable_count = entries.iter().filter(|e| e.5).count();
                db.load_messages.push(format!(
                    "[NE] entry table: {} entries ({} exported, {} movable).",
                    entries.len(),
                    exported_count,
                    movable_count
                ));
            }
        }
        let entry_by_ordinal = |ord: u16| entries.iter().find(|e| e.0 == ord).copied();
        let mut export_notes = Vec::new();
        for (name, ord) in &named_exports {
            if let Some(entry) = entry_by_ordinal(*ord) {
                if let Some(addr) = entry.6 {
                    add_export_symbol(&mut db, addr, name.clone());
                    export_notes.push(format!("{name}@{addr:#x} (ordinal {ord})"));
                } else {
                    export_notes.push(format!(
                        "{name} (ordinal {ord}, unmapped segment {})",
                        entry.1
                    ));
                }
            } else {
                export_notes.push(format!("{name} (ordinal {ord}, no entry)"));
            }
        }
        if !export_notes.is_empty() {
            let shown: Vec<String> = export_notes.iter().take(32).cloned().collect();
            db.load_messages.push(format!(
                "[NE] resolved exports ({}): {}{}.",
                export_notes.len(),
                shown.join(", "),
                if export_notes.len() > shown.len() {
                    format!(", ... (+{})", export_notes.len() - shown.len())
                } else {
                    String::new()
                }
            ));
        }
        // Exported entries without names are annotated too.
        let unnamed_exports: Vec<String> = entries
            .iter()
            .filter(|e| e.4 && e.6.is_some())
            .filter(|e| !named_exports.iter().any(|(_, o)| *o == e.0))
            .take(32)
            .map(|e| format!("ordinal {}@{:#x}", e.0, e.6.unwrap_or(0)))
            .collect();
        if !unnamed_exports.is_empty() {
            db.load_messages.push(format!(
                "[NE] unnamed exported entries: {}{}.",
                unnamed_exports.join(", "),
                if entries.iter().filter(|e| e.4).count() > unnamed_exports.len() {
                    ", ..."
                } else {
                    ""
                }
            ));
        }

        // Per-segment relocations: count everything, resolve imported
        // names/ordinals, apply additive or chained fixed-source 16-bit
        // internal offset fixups where the destination is in bounds.
        let mut total_relocs = 0usize;
        let mut total_internal = 0usize;
        let mut total_import_ordinal = 0usize;
        let mut total_import_name = 0usize;
        let mut total_os_fixup = 0usize;
        let mut total_additive = 0usize;
        let mut total_applied = 0usize;
        let mut reloc_segments = 0usize;
        for (idx, &(_flags, _min_alloc, reloc_off, _addr)) in seg_infos.iter().enumerate() {
            let Some(reloc_off) = reloc_off else {
                continue;
            };
            if reloc_off.saturating_add(2) > bytes.len() {
                db.load_messages.push(format!(
                    "[NE] segment {} relocation table offset {reloc_off:#x} is outside the file; skipped.",
                    idx + 1
                ));
                continue;
            }
            let declared = u16le(bytes, reloc_off).unwrap_or(0) as usize;
            let available = bytes.len().saturating_sub(reloc_off + 2) / 8;
            let parse_count = declared
                .min(available)
                .min(MAX_RELOCS_PER_SEGMENT)
                .min(MAX_RELOCATIONS.saturating_sub(total_relocs));
            if parse_count < declared {
                db.load_messages.push(format!(
                    "[NE] segment {} relocation count {declared} truncated/capped to {parse_count}.",
                    idx + 1
                ));
            }
            if parse_count > 0 {
                reloc_segments += 1;
            }
            let mut seg_internal = 0usize;
            let mut seg_ordinal = 0usize;
            let mut seg_name = 0usize;
            let mut seg_os = 0usize;
            let mut seg_additive = 0usize;
            let mut seg_applied = 0usize;
            for j in 0..parse_count {
                let r = reloc_off + 2 + j * 8;
                let source = bytes[r];
                let rflags = bytes[r + 1];
                let source_off = u16le(bytes, r + 2).unwrap_or(0) as usize;
                let target_a = u16le(bytes, r + 4).unwrap_or(0);
                let target_b = u16le(bytes, r + 6).unwrap_or(0);
                let src_type = source & 0x0f;
                let additive = rflags & 0x04 != 0;
                let target_type = rflags & 0x03;
                total_relocs += 1;
                if additive {
                    total_additive += 1;
                    seg_additive += 1;
                }
                match target_type {
                    0 => {
                        total_internal += 1;
                        seg_internal += 1;
                        let target_seg = (target_a & 0xff) as u8;
                        let target_off = target_b;
                        if src_type == 5 && target_seg != 0 && target_seg != 0xff {
                            let seg = &mut db.segments[idx];
                            if additive {
                                if source_off + 2 <= seg.data.len() {
                                    let old = u16::from_le_bytes([
                                        seg.data[source_off],
                                        seg.data[source_off + 1],
                                    ]);
                                    let value = old.wrapping_add(target_off);
                                    seg.data[source_off..source_off + 2]
                                        .copy_from_slice(&value.to_le_bytes());
                                    seg_applied += 1;
                                    total_applied += 1;
                                }
                            } else {
                                let mut off = source_off;
                                for _ in 0..MAX_RELOC_CHAIN {
                                    if off + 2 > seg.data.len() {
                                        break;
                                    }
                                    let next =
                                        u16::from_le_bytes([seg.data[off], seg.data[off + 1]]);
                                    seg.data[off..off + 2]
                                        .copy_from_slice(&target_off.to_le_bytes());
                                    seg_applied += 1;
                                    total_applied += 1;
                                    if next == 0xffff {
                                        break;
                                    }
                                    off = next as usize;
                                }
                            }
                        }
                    }
                    1 => {
                        total_import_ordinal += 1;
                        seg_ordinal += 1;
                        let module = module_name(target_a as usize);
                        let name = format!("{module}.{target_b}");
                        push_import(&mut db, &mut import_seen, name);
                    }
                    2 => {
                        total_import_name += 1;
                        seg_name += 1;
                        let module = module_name(target_a as usize);
                        let proc = imptab_base
                            .and_then(|b| b.checked_add(target_b as usize))
                            .and_then(|off| read_pascal(bytes, off, bytes.len()))
                            .map(|(n, _)| n)
                            .unwrap_or_else(|| format!("name{target_b:#x}"));
                        let name = format!("{module}!{proc}");
                        push_import(&mut db, &mut import_seen, name);
                    }
                    3 => {
                        total_os_fixup += 1;
                        seg_os += 1;
                    }
                    _ => {}
                }
            }
            if parse_count > 0 {
                db.load_messages.push(format!(
                    "[NE] segment {} relocations: {} record(s) (internal {}, import-ordinal {}, import-name {}, OS-fixup {}; additive {}; {seg_applied} applied).",
                    idx + 1,
                    parse_count,
                    seg_internal,
                    seg_ordinal,
                    seg_name,
                    seg_os,
                    seg_additive,
                ));
            }
        }
        if total_relocs > 0 {
            db.load_messages.push(format!(
                "[NE] relocations/fixups: {total_relocs} record(s) in {reloc_segments} segment(s) (internal {total_internal}, import-ordinal {total_import_ordinal}, import-name {total_import_name}, OS-fixup {total_os_fixup}; additive {total_additive}; {total_applied} internal offset fixup(s) applied, remaining annotated only)."
            ));
        }

        // Resources.
        db.load_messages.extend(parse_ne_resources(
            bytes,
            ne,
            rsrctab_raw,
            restab_raw,
            exetyp,
            cres,
            seg_count,
        ));

        db.load_messages.push(format!(
            "[NE] NE executable loaded ({} segment(s)). 16-bit x86 segment decoding is limited; strings/raw bytes shown.",
            db.segments.len()
        ));

        // Entry point CS:IP mapped through the segment table; fall back to
        // the historical synthetic base only when the segment is absent.
        let entry_addr = if cs == 0 {
            ip as u64
        } else {
            segment_base(cs)
                .map(|b| b + ip as u64)
                .unwrap_or_else(|| (cs.saturating_sub(1) as u64) * 0x10000 + ip as u64)
        };
        db.entry = entry_addr;
        let stack_addr = if ss == 0 {
            segment_base(autodata)
                .map(|b| b + sp as u64)
                .unwrap_or(sp as u64)
        } else {
            segment_base(ss)
                .map(|b| b + sp as u64)
                .unwrap_or_else(|| (ss.saturating_sub(1) as u64) * 0x10000 + sp as u64)
        };
        db.load_messages.push(format!(
            "[NE] entry CS:IP={cs:#06x}:{ip:#06x} -> {entry_addr:#x}; stack SS:SP={ss:#06x}:{sp:#06x} -> {stack_addr:#x} ({stack_size} bytes), heap {heap} bytes."
        ));

        db.strings = super::scan_ascii_strings(bytes, 0, 4 * 1024 * 1024, 2000);

        if !db.functions.iter().any(|f| f.addr == db.entry) {
            db.functions.push(Function {
                addr: db.entry,
                end: db.entry,
                name: "start".into(),
                instructions: Vec::new(),
                pseudo: Vec::new(),
                prototype: String::new(),
                debug_locals: Vec::new(),
                library: None,
            });
        }

        // DOS stub: real-mode code between the MZ header and the NE
        // header, starting after the MZ header (e_cparhdr paragraphs
        // when valid, else the fixed 0x40-byte header). This loader
        // has no image base -- segments sit at index * 0x10000 and
        // the fallback MZ segment at 0 -- so the stub's load base is
        // 0, its addr is its file offset, and it ends at ne.
        let hdr_bytes = u16le(bytes, 0x08).unwrap_or(0) as usize * 16;
        let stub_start = if (MZ_HEADER_BYTES..=ne).contains(&hdr_bytes) {
            hdr_bytes
        } else {
            MZ_HEADER_BYTES
        };
        if ne > stub_start {
            if let Some(stub_bytes) = bytes.get(stub_start..ne) {
                let stub_addr = stub_start as u64;
                let has_dos_message = stub_bytes
                    .windows(DOS_MODE_MESSAGE.len())
                    .any(|w| w == DOS_MODE_MESSAGE.as_bytes());
                let suffix = if has_dos_message {
                    format!("; \"{DOS_MODE_MESSAGE}\" string found in stub")
                } else {
                    String::new()
                };
                db.load_messages.push(format!(
                    "[NE] DOS stub: {} bytes at 0x{:X}..0x{:X}{}.",
                    stub_bytes.len(),
                    stub_start,
                    ne,
                    suffix
                ));
                if !db.functions.iter().any(|f| f.name == "dos_stub") {
                    db.functions.push(Function {
                        addr: stub_addr,
                        end: ne as u64,
                        name: "dos_stub".into(),
                        instructions: crate::isa::i8086::sweep(stub_bytes, stub_addr),
                        pseudo: Vec::new(),
                        prototype: String::new(),
                        debug_locals: Vec::new(),
                        library: None,
                    });
                }
            }
        }
        Ok(db)
    }
}
